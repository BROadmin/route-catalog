import unittest

import dns_routes


class DNSRouteTests(unittest.TestCase):
    def test_answers_are_bound_to_the_question_and_cname_chain(self):
        response = {"Status": 0, "Question": [{"name": "one.example.org.", "type": 1}], "Answer": [
            {"name": "other.example.org.", "type": 1, "data": "9.9.9.9"},
            {"name": "one.example.org.", "type": 5, "data": "edge.example.org."},
            {"name": "edge.example.org.", "type": 1, "data": "23.5.6.7"},
            {"name": "edge.example.org.", "type": 1, "data": "192.168.10.1"},
        ]}
        self.assertEqual(dns_routes.addresses(response, "one.example.org", 1), {"23.5.6.7/32"})
        with self.assertRaises(ValueError):
            dns_routes.addresses(response, "other.example.org", 1)

    def test_parked_names_and_wrong_type_do_not_supply_routes(self):
        response = {"Status": 0, "Question": [{"name": "one.example.org.", "type": 28}], "Answer": [
            {"name": "one.example.org.", "type": 5, "data": "edge.parkingcrew.net."},
            {"name": "edge.parkingcrew.net.", "type": 28, "data": "2001:4860::1"},
        ]}
        self.assertEqual(dns_routes.addresses(response, "one.example.org", 28), set())
        response["Answer"] = [{"name": "one.example.org.", "type": 28, "data": "23.5.6.7"}]
        with self.assertRaises(ValueError):
            dns_routes.addresses(response, "one.example.org", 28)

    def test_only_agreed_addresses_are_proposed(self):
        class FakeResolver:
            def __init__(self, value):
                self.value = value

            def query(self, host, rrtype):
                return ({"23.5.6.7/32", self.value} if rrtype == 1 else set(), {"provider": self.value}, None)

        card = {"id": "feed-one", "slug": "one", "name": "one.example.org", "aliases": [],
                "domains": ["one.example.org", "other.example.org"]}
        result = dns_routes.inspect(card, [FakeResolver("23.5.6.8/32"), FakeResolver("23.5.6.9/32")])
        self.assertEqual(result["hosts"], ["one.example.org"])
        self.assertEqual(result["prefixes"], ["23.5.6.7/32"])

    def test_broadly_shared_addresses_are_excluded(self):
        outcomes = [{"id": name, "prefixes": ["23.5.6.7/32"], "errors": [], "hosts": [], "sources": []}
                    for name in ("one", "two", "three")]
        recorded = {item["id"]: {"prefixes": []} for item in outcomes}
        self.assertEqual([row["status"] for row in dns_routes.proposals(outcomes, recorded)], ["no_agreement"] * 3)


if __name__ == "__main__":
    unittest.main()
