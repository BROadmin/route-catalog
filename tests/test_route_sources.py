import unittest
from unittest.mock import patch

import catalog
import route_sources


class RouteSourcesTests(unittest.TestCase):
    def test_replaces_old_coverage_with_the_exact_two_source_union(self):
        card = {"id": "example", "prefixes": ["23.36.12.0/24", "23.36.15.0/24"],
                "domains": ["old.example.org"], "sources": [{"provider": "iplist"}],
                "dns_hosts": ["old.example.org"], "updated": "2026-12-01"}
        rock = set(catalog.canonical_networks(["23.36.12.0/25"]))
        imp = set(catalog.canonical_networks(["2001:b28:f23d::/48"]))
        row = route_sources.reconcile_card(card, [
            (rock, {"example.org"}, {"provider": "rockblack", "url": "rock"}),
            (imp, {"www.example.org"}, {"provider": "impdomain", "url": "imp"}),
        ], {"example.org"}, "2026-12-08")
        self.assertEqual(row["prefixes"], ["23.36.12.0/25", "2001:b28:f23d::/48"])
        self.assertEqual(row["domains"], ["example.org"])
        self.assertEqual([x["provider"] for x in row["sources"]], ["rockblack", "impdomain"])
        self.assertNotIn("dns_hosts", row)
        self.assertTrue(route_sources.reconcile_card(card, [], set(), "2026-12-08")["unlisted"])

    def test_partial_provider_failure_does_not_authorize_deletion(self):
        card = {"id": "example", "prefixes": ["23.36.12.0/24"], "domains": ["example.org"]}
        visits = [("example", "example.org", {"example.org"})]
        rows = [{"id": "example", "label": "example.org", "inputs": {},
                 "errors": [{"family": kind, "code": 404, "reason": "not found"} for kind in route_sources.KINDS]}]
        with patch.object(route_sources, "snapshot", return_value=(b"", "a" * 40, b"", rows, [])), \
             patch.object(route_sources, "targets", return_value=visits), \
             patch.object(route_sources, "rock_read", return_value={"example": []}), \
             patch.object(route_sources.catalog, "validate", side_effect=lambda data: data):
            with patch.object(route_sources, "index_labels", return_value={"example.org"}):
                result, report = route_sources.reconcile({"services": [card]}, "2026-12-08")
                self.assertIsNone(result)
                self.assertEqual(report["deferred"], 1)
            with patch.object(route_sources, "index_labels", return_value={"other.example.org"}):
                result, report = route_sources.reconcile({"services": [card]}, "2026-12-08")
                self.assertTrue(result["services"][0]["unlisted"])
                self.assertEqual(len(report["absent_services"]), 3)
