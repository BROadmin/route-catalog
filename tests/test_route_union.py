import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import catalog
import dns_routes
import route_union


def reference(provider):
    return {"provider": provider, "url": f"https://example.org/{provider}", "sha256": "0" * 64}


class RouteUnionTests(unittest.TestCase):
    def test_merge_keeps_both_sources_and_compacts_only_their_coverage(self):
        card = {"prefixes": ["23.36.163.1/32", "2001:b28:f23d::1/128"], "sources": [], "updated": "2026-12-01",
                "id": "example", "dns_hosts": ["example.org"]}
        left = set(catalog.canonical_networks(["23.36.163.0/31", "23.36.163.4/32"]))
        right = set(catalog.canonical_networks(["23.36.163.0/32", "23.36.163.2/31", "2001:b28:f23d::2/128"]))
        merged = route_union.merge(card, [(left, reference("rockblack")), (right, reference("impdomain"))], "2026-12-08")
        self.assertEqual(merged["prefixes"],
                         ["23.36.163.0/30", "23.36.163.4/32", "2001:b28:f23d::1/128", "2001:b28:f23d::2/128"])
        self.assertEqual(merged["dns_prefixes"], card["prefixes"])
        self.assertEqual([ref["provider"] for ref in merged["sources"]], ["rockblack", "impdomain"])
        self.assertIs(route_union.merge(merged, [(left, reference("rockblack"))], "2026-12-09"), merged)
        proposal = next(dns_routes.proposals([{"id": "example", "prefixes": card["prefixes"], "errors": []}],
                                             {"example": merged}))
        self.assertEqual(proposal["status"], "unchanged")

    def test_impdomain_checks_service_identity_count_and_family(self):
        data = {"name": "chatgpt.com", "source": "service:chatgpt.com", "kind": "ip6",
                "count": 2, "content": "2606:4700::1\n127.0.0.1"}
        self.assertEqual({str(net) for net in route_union.read_imp(json.dumps(data).encode(), "chatgpt.com", "ip6")},
                         {"2606:4700::1/128"})
        with self.assertRaises(ValueError):
            route_union.read_imp(json.dumps(data).encode(), "other.example", "ip6")
        with self.assertRaises(ValueError):
            route_union.read_imp(json.dumps({**data, "count": 3}).encode(), "chatgpt.com", "ip6")

    def test_split_regular_card_keeps_case_sensitive_bat_path_and_complete_ip_txt(self):
        prefixes = [f"23.36.{index // 128}.{(index % 128) * 2}/32" for index in range(catalog.BAT_LIMIT + 1)]
        card = {"id": "sample", "slug": "sample", "stem": "Sample", "region": "foreign", "name": "Sample",
                "description": "Sample", "category": "Sample", "aliases": [], "updated": "2026-12-01",
                "sources": [reference("rockblack")], "prefixes": [prefixes[-1]], "domains": ["example.org"]}
        networks = set(catalog.canonical_networks(prefixes))
        merged = route_union.merge(card, [(networks, reference("rockblack"))], "2026-12-08")
        with tempfile.TemporaryDirectory() as temp, patch.object(catalog, "SERVICE_GROUPS", []):
            manifest = catalog.make_manifest({"services": [merged]}, Path(temp))
            bat = (Path(temp) / "foreign/sample/Sample.bat").read_text(encoding="ascii")
        entry = manifest["services"][0]
        self.assertEqual(entry["files"]["bat"]["path"], "foreign/sample/Sample.bat")
        self.assertEqual(entry["bat_parts"][0]["path"], "foreign/sample/Sample_part2.bat")
        self.assertIn(f"route add {prefixes[-1].split('/')[0]} ", bat)
        self.assertEqual(entry["records"], {"bat": 1025, "ipv4": 1025, "ipv6": 0, "domains": 1})
