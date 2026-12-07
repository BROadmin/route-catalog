import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import catalog


ROOT = Path(__file__).resolve().parents[1]


class CatalogTests(unittest.TestCase):
    def test_exact_roster(self):
        data = catalog.load_catalog(ROOT / "data/catalog.json")
        self.assertEqual(len(data["services"]), 70)
        self.assertEqual({group: sum(x["region"] == group for x in data["services"])
                          for group in ("foreign", "russian")}, {"foreign": 46, "russian": 24})
        self.assertTrue(all(len(item["sources"]) >= 2 for item in data["services"]))
        self.assertNotIn("service-facetime", {item["id"] for item in data["services"]})
        self.assertNotIn("service-hornet", {item["id"] for item in data["services"]})

    def test_prefix_rejects_defaults_special_and_broad(self):
        for value in ("0.0.0.0/0", "10.0.0.0/8", "192.168.3.4/32", "::/0", "fc00::/7",
                      "fe80::/64", "2001:db8::/32", "12.0.0.0/8", "::ffff:8.8.8.8/128"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                catalog.public_prefix(value)

    def test_exports_separate_native_bat_and_dual_stack_cidr(self):
        result = catalog.file_bytes(["149.154.160.0/20", "2001:b28:f23d::/48"], ["Telegram.org", "telegram.org"])
        self.assertEqual(result["domains"], b"telegram.org\n")
        self.assertEqual(result["ip"], b"149.154.160.0/20\n2001:b28:f23d::/48\n")
        self.assertEqual(result["bat"], b"route add 149.154.160.0 mask 255.255.240.0 0.0.0.0\r\n")

    def test_build_integrity_and_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "site"
            catalog.build(ROOT / "data/catalog.json", target, ROOT / "web")
            manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["counts"], {"foreign": 46, "russian": 24})
            self.assertEqual(sum(len(x["files"]) for x in manifest["services"]), 210)
            for entry in manifest["services"]:
                for file in entry["files"].values():
                    content = (target / file["path"]).read_bytes()
                    self.assertEqual(len(content), file["bytes"])
                    self.assertEqual(hashlib.sha256(content).hexdigest(), file["sha256"])
            self.assertIn("YouTube_ip.txt", (target / "foreign/index.html").read_text(encoding="utf-8"))
            self.assertIn("Госуслуги", (target / "russian/index.html").read_text(encoding="utf-8"))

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


if __name__ == "__main__":
    unittest.main()
