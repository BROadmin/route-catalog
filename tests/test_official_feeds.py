import json
import unittest

import official_feeds


class OfficialFeedTests(unittest.TestCase):
    def test_scoped_github_and_aws_exports(self):
        github = {"web": ["140.82.112.0/20"], "api": ["140.82.112.0/20"],
                  "git": ["2606:50c0::/32"], "actions": ["13.64.0.0/16"], "hooks": ["185.199.108.0/22"]}
        [(card, _)] = official_feeds.parse("github", json.dumps(github).encode(), "2026-12-07")
        self.assertEqual(card["prefixes"], ["140.82.112.0/20", "2606:50c0::/32"])

        aws = {"prefixes": [{"service": "CLOUDFRONT", "ip_prefix": "54.230.0.0/16"},
                            {"service": "AMAZON", "ip_prefix": "15.190.0.0/16"},
                            {"service": "CLOUDFRONT_ORIGIN_FACING", "ip_prefix": "130.176.0.0/17"}],
               "ipv6_prefixes": [{"service": "CLOUDFRONT", "ipv6_prefix": "2600:9000::/36"}]}
        [(card, _)] = official_feeds.parse("aws", json.dumps(aws).encode(), "2026-12-07")
        self.assertEqual(card["prefixes"], ["54.230.0.0/16", "2600:9000::/36"])

    def test_splits_official_aggregates_without_broadening(self):
        self.assertEqual(official_feeds.networks(["104.16.0.0/15", "104.16.0.0/17"]),
                         ["104.16.0.0/16", "104.17.0.0/16"])
        for prefix in ("0.0.0.0/0", "10.0.0.0/13", "::/0", "fc00::/32", "104.16.0.1/16"):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                official_feeds.networks([prefix])

    def test_microsoft_required_and_domain_pattern_handling(self):
        rows = [{"serviceArea": area, "required": True, "ips": ["52.112.0.0/16"],
                 "urls": ["*.teams.microsoft.com", "autodiscover.*.onmicrosoft.com"]}
                for area in official_feeds.OFFICE_AREAS]
        rows.append({"serviceArea": "Skype", "required": False, "ips": ["20.0.0.0/16"]})
        records = official_feeds.parse("microsoft365", json.dumps(rows).encode(), "2026-12-07")
        self.assertEqual(len(records), 4)
        card, unsupported = records[-1]
        self.assertEqual(card["prefixes"], ["52.112.0.0/16"])
        self.assertEqual(card["domains"], ["teams.microsoft.com"])
        self.assertEqual(unsupported, ["autodiscover.*.onmicrosoft.com"])

    def test_normalized_change_is_a_candidate_and_metadata_churn_is_ignored(self):
        body = b'{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e42::/32"]}'
        records = official_feeds.parse("fastly", body, "2026-12-07")
        card, _ = records[0]
        [unpublished] = official_feeds.compare(records, {})
        self.assertEqual(unpublished["candidate"], card)
        [unchanged] = official_feeds.compare(records, {card["id"]: {**card, "updated": "2026-12-01"}})
        self.assertEqual(unchanged["status"], "unchanged")
        self.assertNotIn("candidate", unchanged)

    def test_collection_keeps_unavailable_provider_out_of_candidates(self):
        def offline(provider):
            raise OSError(f"{provider} unavailable")

        got = official_feeds.collect("2026-12-07", {}, offline, lambda: offline("microsoft365"))
        self.assertEqual(len(got), 5)
        self.assertTrue(all(entry["status"] == "unavailable" and "cards" not in entry for entry in got))

    def test_microsoft_versions_avoid_refetching_accepted_endpoints(self):
        version = "2026120100"
        rows = [{"serviceArea": area, "required": True, "ips": ["52.112.0.0/16"]}
                for area in official_feeds.OFFICE_AREAS]
        records = official_feeds.parse("microsoft365", json.dumps(rows).encode(), "2026-12-08", version)
        accepted = {card["id"]: card for card, _ in records}

        def offline(provider):
            if provider == "microsoft365":
                raise AssertionError("Accepted endpoint version was fetched again")
            raise OSError("Offline in test")

        report = official_feeds.collect("2026-12-08", accepted, offline, lambda: version)
        microsoft = next(entry for entry in report if entry["provider"] == "microsoft365")
        self.assertEqual(microsoft["status"], "unchanged")
        self.assertEqual(microsoft["version"], version)
        self.assertEqual(len(microsoft["cards"]), 4)


if __name__ == "__main__":
    unittest.main()
