import copy
import json
from pathlib import Path
import tempfile
import unittest

import app_publication
import catalog


class AppPublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = app_publication.approved_profile(app_publication.PROFILE)
        cls.source = catalog.load_catalog(catalog.ROOT / "data/catalog.json")

    def test_scoped_projection_preserves_identity_and_ignores_public_union(self):
        scoped = app_publication.project(self.source, self.profile)
        prior = {row["id"]: row for row in self.source["services"]}
        emitted = {row["id"]: row for row in scoped["services"]}
        self.assertEqual(len(emitted), len(prior))
        self.assertEqual(len(self.profile), 70)
        for card_id, expected in self.profile.items():
            row = emitted[card_id]
            self.assertEqual(row["prefixes"], expected["prefixes"])
            self.assertEqual(row["sources"], expected["sources"])
        self.assertNotEqual(prior["service-github"]["prefixes"], emitted["service-github"]["prefixes"])
        self.assertNotEqual(prior["service-tuta"]["prefixes"], emitted["service-tuta"]["prefixes"])
        self.assertEqual({key: row for key, row in prior.items() if key not in self.profile},
                         {key: row for key, row in emitted.items() if key not in self.profile})

    def test_requires_exact_approved_roster_origin_count_and_content(self):
        data = json.loads(app_publication.PROFILE.read_bytes())
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "profile.json"
            for defect in ("missing", "duplicate", "one-source", "changed-prefixes"):
                with self.subTest(defect=defect), self.assertRaises(ValueError):
                    altered = copy.deepcopy(data)
                    rows = altered["services"]
                    if defect == "missing":
                        rows.pop()
                    elif defect == "duplicate":
                        rows[-1] = rows[0]
                    elif defect == "one-source":
                        rows[0]["sources"] = rows[0]["sources"][:1]
                    else:
                        rows[0]["prefixes"] = ["23.36.12.0/24"]
                    path.write_bytes(catalog.json_bytes(altered))
                    app_publication.approved_profile(path)

    def test_prevents_renaming_old_bat_and_txt_paths(self):
        altered = copy.deepcopy(self.source)
        row = next(row for row in altered["services"] if row["id"] == "service-github")
        row["stem"] += "_new"
        with self.assertRaisesRegex(ValueError, "Имя выгрузки"):
            app_publication.project(altered, self.profile)

    def test_verified_root_refuses_expanded_descriptor_with_same_path(self):
        manifest = {"services": copy.deepcopy(list(self.profile.values()))}
        for row in manifest["services"]:
            descriptor, _ = app_publication.multipart_files(row)
            if descriptor is not None:
                row["multipart"] = descriptor
        app_publication.verify_app_manifest(manifest, self.profile)
        row = next(row for row in manifest["services"] if row["id"] == "service-github")
        row["files"]["bat"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Манифест изменяет выгрузку"):
            app_publication.verify_app_manifest(manifest, self.profile)

    def test_github_keeps_legacy_file_and_publishes_both_parts(self):
        github = self.profile["service-github"]
        descriptor, payloads = app_publication.multipart_files(github)
        self.assertEqual(len(github["prefixes"]), 1)
        self.assertGreaterEqual(descriptor["routes"], 121)
        self.assertEqual([part["routes"] for part in descriptor["parts"]],
                         [min(64, descriptor["routes"] - i) for i in range(0, descriptor["routes"], 64)])
        bat = b"".join(payloads[part["path"]] for part in descriptor["parts"])
        expanded = next(row for row in self.source["services"] if row["id"] == "service-github")
        actual = catalog.parse_bat(bat)
        self.assertEqual(len(actual), descriptor["routes"])
        self.assertEqual(set(actual), {n for n in catalog.canonical_networks(github["multipart"]["prefixes"]) if n.version == 4})
        self.assertTrue({n for n in catalog.canonical_networks(expanded["prefixes"]) if n.version == 4} <= set(actual))

    def test_meta_ipv6_is_the_only_allowed_override_of_approved_ip_file(self):
        manifest = {"services": copy.deepcopy(list(self.profile.values()))}
        for row in manifest["services"]:
            descriptor, _ = app_publication.multipart_files(row)
            if descriptor is not None:
                row["multipart"] = descriptor
        meta = next(row for row in manifest["services"] if row["id"] == "meta")
        snapshot = {"prefixes": ["2a03:2880::/32"], "updated": "2026-12-11"}
        effective = catalog.with_meta_ipv6(meta, snapshot)
        ip = catalog.file_bytes(effective["prefixes"], effective["domains"])["ip"]
        meta.update(ripestat_ipv6=snapshot, sources=effective["sources"], updated=effective["updated"])
        meta["files"]["ip"].update(bytes=len(ip), sha256=catalog.sha256(ip))
        app_publication.verify_app_manifest(manifest, self.profile, snapshot)
        with self.assertRaisesRegex(ValueError, "Снимки IPv6"):
            app_publication.verify_app_manifest(manifest, self.profile)
        meta["files"]["ip"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Манифест изменяет выгрузку"):
            app_publication.verify_app_manifest(manifest, self.profile, snapshot)
