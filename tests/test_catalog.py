import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

import catalog
from tools.expand_catalog import compact_domains, geosite_hosts


ROOT = Path(__file__).resolve().parents[1]


class CatalogTests(unittest.TestCase):
    def test_exact_roster(self):
        data = catalog.load_catalog(ROOT / "data/catalog.json")
        originals = [item for item in data["services"] if item["id"] in catalog.REQUIRED_INITIAL[item["region"]]]
        self.assertEqual(len(originals), 70)
        published = [item for item in data["services"] if not item.get("unlisted")]
        self.assertTrue(all({s["provider"] for s in item["sources"]} <= {"rockblack", "impdomain"}
                            for item in published))
        self.assertIn("feed-steam", {item["id"] for item in data["services"]})
        self.assertIn("feed-2gis", {item["id"] for item in data["services"]})
        self.assertNotIn("service-facetime", {item["id"] for item in data["services"]})
        self.assertNotIn("service-hornet", {item["id"] for item in data["services"]})

    def test_prefix_rejects_defaults_and_special_networks(self):
        for value in ("0.0.0.0/0", "10.0.0.0/8", "192.168.3.4/32", "::/0", "fc00::/7",
                      "fe80::/64", "2001:db8::/32", "::ffff:8.8.8.8/128"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                catalog.public_prefix(value)

    def test_unrestricted_width_for_public_donor_prefixes(self):
        broad = catalog.public_prefix("57.144.0.0/14")
        ipv6 = catalog.public_prefix("2600::/20")
        self.assertEqual(str(broad), "57.144.0.0/14")
        self.assertEqual(str(ipv6), "2600::/20")
        child = catalog.public_prefix("57.145.3.0/24")
        self.assertEqual(catalog.containing_network(child, {broad}), broad)
        self.assertEqual(catalog.additional_networks(set(), {broad, ipv6}), [broad, ipv6])
        self.assertEqual(catalog.additional_networks({broad}, {child}), [])
        exported = catalog.file_bytes([str(broad), str(ipv6)], [])
        self.assertIn(b"57.144.0.0/14\n", exported["ip"])
        self.assertIn(b"2600::/20\n", exported["ip"])
        self.assertIn(b"route add 57.144.0.0 mask 255.252.0.0", exported["bat"])

    def test_exports_separate_native_bat_and_dual_stack_cidr(self):
        result = catalog.file_bytes(["149.154.160.0/20", "2001:b28:f23d::/48"], ["Telegram.org", "telegram.org"])
        self.assertEqual(result["domains"], b"telegram.org\n")
        self.assertEqual(result["ip"], b"149.154.160.0/20\n2001:b28:f23d::/48\n")
        self.assertEqual(result["bat"], b"route add 149.154.160.0 mask 255.255.240.0 0.0.0.0\r\n")

    def test_build_integrity_and_scope(self):
        data = catalog.load_catalog(ROOT / "data/catalog.json")
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "site"
            catalog.build(ROOT / "data/catalog.json", target, ROOT / "web")
            manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
            active = [row for row in data["services"] if not row.get("unlisted")]
            self.assertEqual(len(manifest["services"]), len(active) + len(list(catalog.combined_cards(data))))
            self.assertEqual(sum(manifest["counts"].values()), len(manifest["services"]))
            for entry in manifest["services"]:
                for file in entry["files"].values():
                    content = (target / file["path"]).read_bytes()
                    self.assertEqual(len(content), file["bytes"])
                    self.assertEqual(hashlib.sha256(content).hexdigest(), file["sha256"])
            foreign = (target / "foreign/index.html").read_text(encoding="utf-8")
            self.assertIn("YouTube_ip.txt", foreign)
            details = re.findall(r'<details class="route-details">(.*?)</details>', foreign)
            self.assertEqual(len(details), manifest["visible_counts"]["foreign"])
            self.assertTrue(all("<a " not in detail for detail in details))
            telegram = next(entry for entry in manifest["services"] if entry["id"] == "telegram")
            self.assertIn(f'{telegram["records"]["ipv4"]} IPv4 · {telegram["records"]["ipv6"]} IPv6', foreign)
            russian = (target / "russian/index.html").read_text(encoding="utf-8")
            self.assertIn("Госуслуги", russian)
            self.assertEqual(catalog.service_title({"slug": "yandex-smartcaptcha", "name": "Yandex@smartcaptcha"}),
                             "Яндекс.Каптча — Yandex@smartcaptcha")
            self.assertIn("Яндекс — yandex.ru", russian)
            self.assertIn("Детский мир — detmir.ru", russian)
            self.assertIn('class="route" id="adobe"', foreign)
            for entry in catalog.visible_cards(manifest["services"]):
                page = foreign if entry["region"] == "foreign" else russian
                for anchor in entry.get("anchors", ()):
                    self.assertIn(f'class="route-alias" id="{anchor}"', page)
                if not entry.get("bat_parts"):
                    continue
                parts = [entry["files"]["bat"], *entry["bat_parts"]]
                self.assertTrue(all(len((target / part["path"]).read_bytes().splitlines()) <= catalog.BAT_LIMIT
                                    for part in parts))
                row = catalog.row(entry, "../")
                bat_size = sum(part["bytes"] for part in parts)
                self.assertIn(f'data-bat-size="{bat_size}"', row)
                downloads = re.findall(r'download aria-label="[^"]+">([^<]+)</a>', row)
                self.assertEqual(downloads[:len(parts)], [part["label"] for part in parts])

    def test_domain_only_and_oversized_ip_export(self):
        self.assertEqual(catalog.file_bytes([], ["example.org"]), {"domains": b"example.org\n"})
        self.assertEqual(catalog.file_bytes(["2001:b28:f23d::/128"], ["example.org"]).keys(), {"domains", "ip"})
        prefixes = [f"23.36.{index // 256}.{index % 256}/32" for index in range(catalog.BAT_LIMIT + 1)]
        self.assertEqual(catalog.file_bytes(prefixes, []).keys(), {"ip"})

    def test_record_counts_and_initial_letter(self):
        files = catalog.file_bytes(["149.154.160.0/20", "2001:b28:f23d::/48"], ["Telegram.org", "telegram.org"])
        self.assertEqual(catalog.record_counts(files), {"bat": 1, "domains": 1, "ipv4": 1, "ipv6": 1})
        for before, after in (("telegram", "Telegram"), ("яндекс", "Яндекс"), ("GitHub", "GitHub"), ("4pda", "4Pda")):
            self.assertEqual(catalog.display_name(before), after)

    def test_domain_labels_keep_the_original_identifier_after_the_title(self):
        self.assertEqual(catalog.service_title({"slug": "detmir", "name": "detmir.ru"}), "Детский мир — detmir.ru")
        self.assertEqual(catalog.service_title({"slug": "some-site", "name": "some-site.net"}), "Some site — some-site.net")

    def test_domain_compaction_does_not_invent_suffixes(self):
        sources = {"test": b"include:other\ninclude:category-wide\nwww.example.org\nregexp:.*\n",
                   "other": b"domain:example.org\nfull:edge.example.net\nad.example.net @ads\ninclude:test\n",
                   "category-wide": b"unrelated.com\n"}
        self.assertEqual(compact_domains(geosite_hosts(sources, "test")), ["edge.example.net", "example.org"])

    def test_incomplete_roster_is_rejected(self):
        data = json.loads((ROOT / "data/catalog.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "catalog.json"
            path.write_text(json.dumps({**data, "services": data["services"][1:]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                catalog.load_catalog(path)
            removed = data["services"].pop(0)
            data["approved_roster"][removed["region"]].remove(removed["id"])
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                catalog.load_catalog(path)

    @unittest.skipUnless(shutil.which("git"), "Нужен Git")
    def test_mirror_keeps_lf_and_crlf(self):
        contents = catalog.file_bytes(["149.154.160.0/20"], ["telegram.org"])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)

            def git(*args):
                return subprocess.check_output(["git", "-C", str(path), *args], stderr=subprocess.STDOUT)

            git("init", "--initial-branch=catalog-data")
            git("config", "core.autocrlf", "true")
            for kind, body in contents.items():
                (path / (kind + ".txt")).write_bytes(body)
            git("-c", "core.autocrlf=false", "add", "--all")
            git("-c", "user.name=Catalog test", "-c", "user.email=catalog-test@example.invalid",
                "commit", "--no-gpg-sign", "-m", "Verify files")
            data = git("-c", "core.autocrlf=false", "archive", "--format=zip", "HEAD")
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for kind, body in contents.items():
                    self.assertEqual(archive.read(kind + ".txt"), body)


if __name__ == "__main__":
    unittest.main()
