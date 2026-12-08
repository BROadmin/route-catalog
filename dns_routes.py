"""Collect exact public host routes where independent DNS resolvers agree."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.client import HTTPException, HTTPSConnection
import ipaddress
import json
from pathlib import Path
from threading import Lock, local
from time import monotonic, sleep
from urllib.parse import parse_qs, urlencode, urlsplit

import catalog


RESOLVERS = {
    "google-dns": ("dns.google", "/resolve"),
    "cloudflare-dns": ("cloudflare-dns.com", "/dns-query"),
}
PARKING = ("parkingcrew.net", "sedoparking.com", "bodis.com", "afternic.com", "hugedomains.com")
REQUESTS_PER_SECOND = 12
BODY_LIMIT = 65536
REVIEW_BATCH = 60


class Resolver:
    def __init__(self, provider, server, endpoint):
        self.provider = provider
        self.server = server
        self.endpoint = endpoint
        self.local = local()
        self.rate = Lock()
        self.next_request = 0.0

    def query(self, host, rrtype):
        path = self.endpoint + "?" + urlencode({"name": host, "type": rrtype})
        with self.rate:
            delay = self.next_request - monotonic()
            if delay > 0:
                sleep(delay)
            self.next_request = monotonic() + 1 / REQUESTS_PER_SECOND

        con = getattr(self.local, "connection", None)
        if con is None:
            con = self.local.connection = HTTPSConnection(self.server, timeout=7)
        try:
            con.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "RouteCatalog/1.0"})
            with con.getresponse() as reply:
                if reply.status != 200:
                    if reply.status == 429:
                        with self.rate:
                            self.next_request = max(self.next_request, monotonic() + 5)
                    raise ValueError(f"HTTP {reply.status}")
                body = reply.read(BODY_LIMIT + 1)
            if not body or len(body) > BODY_LIMIT:
                raise ValueError("Некорректный размер DNS-ответа")
            found = addresses(json.loads(body), host, rrtype)
        except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
            con.close()
            self.local.connection = None
            return set(), None, f"{self.provider}: {str(error)[:100]}"
        return found, {"provider": self.provider, "url": "https://" + self.server + path,
                       "sha256": catalog.sha256(body)}, None


def addresses(payload, hostname, rrtype):
    if not isinstance(payload, dict) or payload.get("TC") or payload.get("Status") not in (0, 3):
        raise ValueError("Неполный DNS-ответ")
    questions = payload.get("Question", [])
    if len(questions) != 1 or questions[0]["type"] != rrtype or catalog.canonical_domain(questions[0]["name"]) != hostname:
        raise ValueError("DNS-ответ относится к другому запросу")
    if payload["Status"] == 3:
        return set()

    answers = payload.get("Answer", [])
    owners = {hostname}
    chains = [(catalog.canonical_domain(row["name"]), catalog.canonical_domain(row["data"]))
              for row in answers if row["type"] == 5]
    for _ in range(16):
        reached = {target for owner, target in chains if owner in owners}
        if reached <= owners:
            break
        owners.update(reached)
    if any(name == suffix or name.endswith("." + suffix) for name in owners for suffix in PARKING):
        return set()

    result = set()
    for row in answers:
        if row["type"] != rrtype or catalog.canonical_domain(row["name"]) not in owners:
            continue
        address = ipaddress.ip_address(row["data"])
        if (rrtype == 1 and address.version != 4) or (rrtype == 28 and address.version != 6):
            raise ValueError("Семейство адреса не соответствует запросу")
        try:
            result.add(str(catalog.public_prefix(f"{address}/{address.max_prefixlen}")))
        except ValueError:
            continue
    return result


def candidate_hosts(card):
    if card.get("dns_hosts"):
        return card["dns_hosts"]
    domains = set(card["domains"])
    named = {card["name"].lower(), *[alias.lower() for alias in card["aliases"]]}
    key = card["slug"].replace("-", "")
    ranked = sorted(domains, key=lambda host: (host not in named, key not in host.replace("-", "").split("."),
                                              host.count("."), len(host), host))
    if len(ranked) == 1 and not ranked[0].startswith("www."):
        ranked.append("www." + ranked[0])
    return ranked[:2]


def inspect(card, resolvers):
    prefixes = set()
    refs = []
    errors = []
    hosts = []
    for host in candidate_hosts(card):
        hosts.append(host)
        for rrtype in (1, 28):
            first, second = [resolver.query(host, rrtype) for resolver in resolvers]
            errors.extend(error for _, _, error in (first, second) if error)
            matched = first[0] & second[0]
            if matched:
                prefixes.update(matched)
                refs.extend((first[1], second[1]))
        if not card.get("dns_hosts") and any(":" not in net for net in prefixes):
            break
    return {"id": card["id"], "hosts": hosts, "prefixes": sorted(prefixes), "sources": refs, "errors": errors}


def collect(cards):
    resolvers = [Resolver(name, *endpoint) for name, endpoint in RESOLVERS.items()]
    with ThreadPoolExecutor(max_workers=12) as pool:
        return list(pool.map(lambda item: inspect(item, resolvers), cards))


def proposals(results, installed):
    # A host address widely shared by different cards cannot identify a service.
    shared = Counter(net for result in results for net in result["prefixes"])
    for result in results:
        card = installed[result["id"]]
        values = {net for net in result["prefixes"] if shared[net] < 3}
        accepted = set(card.get("dns_prefixes", card["prefixes"]))
        if not values and not accepted:
            status = "unavailable" if result["errors"] else "no_agreement"
        elif result["errors"] and not values:
            status = "unavailable"
        else:
            status = "unchanged" if values == accepted else "review"
        yield {**result, "status": status, "prefixes": sorted(values), "shared_excluded": len(result["prefixes"]) - len(values)}


def enrich(data, results, today):
    installed = {card["id"]: card for card in data["services"]}
    rows = list(proposals(results, installed))
    for row in rows:
        card = installed[row["id"]]
        if card["prefixes"] or not row["prefixes"]:
            continue
        card["prefixes"] = [str(net) for net in catalog.canonical_networks(row["prefixes"])]
        card["sources"] += row["sources"]
        card["dns_hosts"] = list(dict.fromkeys(parse_qs(urlsplit(ref["url"]).query)["name"][0]
                                              for ref in row["sources"]))
        card["updated"] = today
    return catalog.validate(data), rows


def scheduled(data, now):
    cards = sorted((card for card in data["services"] if card.get("dns_hosts") or not card["prefixes"]), key=lambda card: card["id"])
    if not cards:
        return []
    offset = (int(now.timestamp()) // (6 * 3600) * REVIEW_BATCH) % len(cards)
    batch = (cards[offset:] + cards[:offset])[:REVIEW_BATCH]
    return list(proposals(collect(batch), {card["id"]: card for card in batch}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--only", nargs="*")
    args = parser.parse_args()
    data = catalog.load_catalog(args.data)
    cards = [card for card in data["services"] if not card["prefixes"] and (not args.only or card["slug"] in args.only)]
    today = datetime.now(timezone(timedelta(hours=3))).date().isoformat()
    result, report = enrich(data, collect(cards), today)
    args.report.write_bytes(catalog.json_bytes(report))
    args.output.write_bytes(catalog.json_bytes(result))
    print(json.dumps({"checked": len(report), "status": dict(Counter(row["status"] for row in report)),
                      "with_bat": sum(any(":" not in net for net in row["prefixes"]) for row in report),
                      "with_ip": sum(bool(row["prefixes"]) for row in report)}))


if __name__ == "__main__":
    main()
