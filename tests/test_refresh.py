import copy
import unittest

import refresh


def card():
    return {
        "id": "test",
        "updated": "2026-12-01",
        "prefixes": [f"23.36.163.{i}/32" for i in range(1, 13)] + ["2001:b28:f23d::/48"],
        "watch": ["https://raw.githubusercontent.com/RockBlack-VPN/ip-address/main/test.bat",
                  "https://impdomain.com/api/v1/services/example.org/data/cidr4?format=keenetic_bat"],
        "sources": [
            {"provider": "rockblack", "url": "https://rockbl.info/resolve/", "sha256": "1" * 64},
            {"provider": "impdomain", "url": "https://impdomain.com/services/example.org", "sha256": "2" * 64},
            {"provider": "vendor", "url": "https://example.org/cidr.txt", "sha256": "3" * 64},
        ],
    }


def batch(first=1, last=12):
    return "".join(f"route add 23.36.163.{i} mask 255.255.255.255 0.0.0.0\n"
                   for i in range(first, last + 1)).encode()


class RefreshTests(unittest.TestCase):
    def test_only_small_joint_host_withdrawal_updates_automatically(self):
        source = card()
        updated, report = refresh.compare(source, (batch(2), batch(2)), "2026-12-07")
        self.assertEqual(report["status"], "applied")
        self.assertEqual(report["withdrawn"], ["23.36.163.1/32"])
        self.assertIn("2001:b28:f23d::/48", updated["prefixes"])
        self.assertEqual(len(updated["prefixes"]), 12)
        self.assertEqual(len(updated["sources"]), 3)
        self.assertEqual(source["updated"], "2026-12-01")

    def test_expansion_disagreement_and_loss_all_require_review(self):
        for pair in ((batch(last=13), batch(last=13)), (batch(2), batch()), (batch(4), batch(4))):
            with self.subTest(pair=pair):
                source = card()
                before = copy.deepcopy(source)
                updated, report = refresh.compare(source, pair, "2026-12-07")
                self.assertEqual(report["status"], "review")
                self.assertEqual(updated, before)

    def test_hosting_and_endpoint_are_pinned_to_two_distinct_origins(self):
        self.assertEqual(refresh.watch_provider(card()["watch"][0]), "rockblack")
        self.assertEqual(refresh.watch_provider(card()["watch"][1]), "impdomain")
        self.assertEqual(refresh.watch_provider(
            "https://impdomain.com/api/v1/services/%D0%BC%D0%B2%D0%B4.%D1%80%D1%84/data/cidr4"
        ), "impdomain")
        for bad in ("http://impdomain.com/api/v1/services/a/data/cidr4",
                    "https://github.com.evil.example/RockBlack-VPN/ip-address/main/x",
                    "https://impdomain.com/api/v1/services/../private",
                    "https://impdomain.com/api/v1/services/%2E%2E/data/cidr4",
                    "https://impdomain.com/api/v1/services/a%2Fb/data/cidr4",
                    "https://raw.githubusercontent.com/someone/another/main/test.bat"):
            with self.assertRaises(ValueError):
                refresh.watch_provider(bad)

    def test_snapshot_uses_bounded_inventory_without_marking_card_unavailable(self):
        item = {**card(), "id": "feed-example", "name": "Example", "watch": []}
        pins = "f" * 40
        item["sources"] = [{"url": f"https://raw.githubusercontent.com/v2fly/domain-list-community/{pins}/data/example"},
                           {"url": "https://impdomain.com/sitemap.xml", "sha256": "1" * 64},
                           {"url": "https://impdomain.com/sitemap.xml?other", "sha256": "2" * 64}]
        self.assertEqual(refresh.check(item, "2026-12-07")[1]["status"], "snapshot")
        self.assertEqual(refresh.inventory_targets([item]), {
            "https://api.github.com/repos/v2fly/domain-list-community/commits/master": {pins},
            "https://impdomain.com/sitemap.xml": {"1" * 64},
        })


if __name__ == "__main__":
    unittest.main()
