import unittest
from unittest.mock import patch

import catalog
import route_sources
from tools.expand_catalog import key


class RouteSourcesTests(unittest.TestCase):
    def test_scheduled_meta_ipv6_keeps_current_announcements_only(self):
        body = catalog.json_bytes({"status": "ok", "status_code": 200, "data_call_name": "announced-prefixes",
                                   "data": {"resource": "32934", "latest_time": "2026-12-11T08:00:00",
                                            "query_endtime": "2026-12-11T08:00:00", "prefixes": [
            {"prefix": prefix, "timelines": [{"starttime": "2026-12-10T00:00:00", "endtime": end}]}
            for prefix, end in (("2a03:2880::/32", "2026-12-11T08:00:00"),
                                ("2a03:2880:f013::/48", "2026-12-11T08:00:00"),
                                ("2620:0:1c00::/40", "2026-12-11T00:00:00"),
                                ("31.13.64.0/18", "2026-12-11T08:00:00"))
        ]}})
        cards = [{"id": name, "prefixes": ["31.13.64.0/18"], "domains": [], "updated": "2026-12-10", "sources": []} for name in ("meta", "instagram")]
        data = {"source_policy": route_sources.POLICY, "services": cards}
        with patch.object(route_sources, "snapshot", return_value=(b"", "a" * 40, b"", [], [])), \
                patch.object(route_sources, "targets", return_value=[]), \
                patch.object(route_sources, "rock_read", return_value={"meta": [], "instagram": []}), \
                patch.object(route_sources, "index_labels", return_value=set()), \
                patch.object(route_sources, "reconcile_card", side_effect=lambda card, *_: card), \
                patch.object(catalog, "validate", side_effect=lambda value: value), \
                patch.object(route_sources.route_union, "download", return_value=body) as download:
            result, report = route_sources.reconcile(data, "2026-12-11")
        download.assert_called_once_with(catalog.META_RIPESTAT_URL)
        meta, instagram = result["services"]
        self.assertEqual(meta["ripestat_ipv6"], {"prefixes": ["2a03:2880::/32"], "updated": "2026-12-11"})
        self.assertEqual(meta["prefixes"], cards[0]["prefixes"])
        self.assertEqual(instagram, cards[1])
        self.assertEqual(report["meta_ipv6"]["status"], "updated")
        with patch.object(route_sources.route_union, "download", return_value=body):
            cached, unchanged = route_sources.refresh_meta_ipv6(meta, "2026-12-12")
        self.assertIs(cached, meta)
        self.assertEqual(unchanged["status"], "unchanged")
        invalid = [body.replace(b'"32934"', b'"12345"'), b"{}", b"[]",
                   body.replace(b'2a03:2880', b'2001:db8')]
        for bad in invalid:
            with self.subTest(bad=bad[:20]), patch.object(route_sources.route_union, "download", return_value=bad):
                cached, failure = route_sources.refresh_meta_ipv6(meta, "2026-12-11")
                self.assertIs(cached, meta)
                self.assertEqual(failure["status"], "unavailable")
        with patch.object(route_sources.route_union, "download", side_effect=TimeoutError):
            cached, failure = route_sources.refresh_meta_ipv6(meta, "2026-12-12")
        self.assertIs(cached, meta)
        self.assertEqual(failure["status"], "unavailable")

    def test_published_aliases_match_the_same_service(self):
        cards = [
            {"id": "service-yandex", "slug": "yandex", "domains": ["yandex.ru"],
             "watch": ["https://example.org/yandex.bat", "https://impdomain.com/api/v1/services/yandex.ru/data/cidr4"]},
            {"id": "service-tor", "slug": "tor", "domains": [],
             "watch": ["https://example.org/tor.bat", "https://impdomain.com/api/v1/services/torproject.org/data/cidr4"]},
            {"id": "feed-mosobleirc", "slug": "mosobleirc", "domains": ["xn--90aijkdmaud0d.xn--p1ai"], "watch": []},
        ]
        sitemap = b"<urlset><url><loc>https://impdomain.com/services/xn--90aijkdmaud0d.xn--p1ai</loc></url></urlset>"
        with patch.object(route_sources, "index_labels", return_value={"yandex.com", "xn--90aijkdmaud0d.xn--p1ai"}):
            targets = route_sources.targets(cards, sitemap)
        self.assertEqual({(card, label) for card, label, _ in targets}, {
            ("service-yandex", "yandex.ru"), ("service-yandex", "yandex.com"),
            ("service-tor", "tor.org"), ("feed-mosobleirc", "мособлеирц.рф"),
        })
        self.assertEqual(key("мособлеирц.рф"), "mosobleirc")
        self.assertEqual(key("xn--90aijkdmaud0d.xn--p1ai"), "mosobleirc")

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

    def test_rockblack_keeps_prefixes_and_impdomain_fills_only_missing_coverage(self):
        card = {"prefixes": [], "domains": [], "updated": "2026-12-01"}
        rock = set(catalog.canonical_networks(["23.36.12.0/26", "23.36.12.64/26"]))
        imp = set(catalog.canonical_networks(["23.36.12.0/24", "23.36.12.1/32", "2001:b28:f23d::/48"]))
        row = route_sources.reconcile_card(card, [
            (imp, {"example.org", "other.example.net"}, {"provider": "impdomain", "url": "imp"}),
            (rock, {"www.example.org"}, {"provider": "rockblack", "url": "rock"}),
            ({next(net for net in imp if net.prefixlen == 32)}, {"www.example.org"},
             {"provider": "impdomain", "url": "redundant"}),
        ], set(), "2026-12-08")
        self.assertEqual(row["prefixes"], [
            "23.36.12.0/26", "23.36.12.64/26", "23.36.12.128/25", "2001:b28:f23d::/48",
        ])
        self.assertEqual(row["domains"], ["www.example.org", "example.org", "other.example.net"])
        self.assertEqual(row["rockblack_prefix_count"], 2)
        self.assertEqual(row["rockblack_domain_count"], 1)
        self.assertEqual([ref["url"] for ref in row["sources"]], ["rock", "imp"])

    def test_grouped_download_preserves_primary_routes_from_every_member(self):
        first = {"prefixes": ["23.36.12.0/26", "23.36.12.128/25"], "rockblack_prefix_count": 1,
                 "domains": ["example.org"], "rockblack_domain_count": 1}
        second = {"prefixes": ["23.36.12.128/26", "23.36.12.64/26"], "rockblack_prefix_count": 1,
                  "domains": ["sub.example.org"], "rockblack_domain_count": 0}
        self.assertEqual(catalog.preferred_bundle([first, second]), (
            ["23.36.12.0/26", "23.36.12.64/26", "23.36.12.128/26", "23.36.12.192/26"], ["example.org"],
        ))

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

    def test_batch_is_persistent_and_never_splits_aliases(self):
        visits = [(cid, label, set()) for cid, label in
                  (("a", "1"), ("a", "2"), ("b", "3"), ("c", "4"), ("d", "5"))]
        first = route_sources.select_batch(visits, "", 3)
        second = route_sources.select_batch(visits, first[-1][0], 3)
        self.assertEqual(first + second, visits)
        self.assertEqual(route_sources.select_batch(visits, "d", 1), visits[:2])
        self.assertEqual(route_sources.select_batch(visits, "bb", 1), visits[3:4])

    def test_independent_rock_update_preserves_cached_prefix_and_alias(self):
        card = {"id": "test", "prefixes": ["23.36.12.0/26"], "domains": ["example.org"],
                "updated": "2026-12-01", "imp_labels": ["example.org"],
                "sources": [{"provider": "impdomain", "url": "old"}]}
        offer = (set(catalog.canonical_networks(["23.36.12.0/24"])), set(),
                 {"provider": "rockblack", "url": "new"})
        row = route_sources.preserve_routes(card, [offer], set(), "2026-12-24", True)
        self.assertEqual(row["prefixes"], ["23.36.12.0/24", "23.36.12.0/26"])
        self.assertEqual(row["imp_labels"], ["example.org"])
        self.assertEqual(row["domains"], card["domains"])
        self.assertEqual(len(row["sources"]), 2)
        self.assertEqual(row["updated"], "2026-12-24")

    def test_deferred_batch_does_not_reorder_retained_routes(self):
        card = {"id": "test", "prefixes": ["8.8.8.0/24", "23.36.12.0/26"], "domains": [],
                "updated": "2026-12-01", "imp_labels": [], "sources": [],
                "rockblack_prefix_count": 0, "rockblack_domain_count": 0}
        self.assertEqual(route_sources.preserve_routes(card, [], set(), "2026-12-24", True), card)

    @patch("route_sources.route_union.time.sleep")
    def test_only_transient_timeouts_retry_once(self, sleep):
        from urllib.error import URLError
        from unittest.mock import Mock
        retry = route_sources.route_union.fetch_with_retry
        fetch = Mock(side_effect=[URLError(TimeoutError()), b"ok"])
        self.assertEqual(retry(fetch, "source"), b"ok")
        self.assertEqual(fetch.call_count, 2)
        sleep.assert_called_once()
        fetch = Mock(side_effect=TimeoutError())
        with self.assertRaises(TimeoutError):
            retry(fetch, "source")
        self.assertEqual(fetch.call_count, 2)
        for error in (ValueError(), URLError("untrusted response")):
            fetch = Mock(side_effect=error)
            with self.assertRaises(type(error)):
                retry(fetch, "source")
            fetch.assert_called_once_with("source")
