"""Recheck two live BAT sources for every card and prepare a moderation report."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
import json
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import catalog
import dns_routes
import official_feeds


MAX_BYTES = 2 * 1024 * 1024
INVENTORY_LIMIT = 12 * 1024 * 1024
IPLIST_EXPORTS = {
    f"https://{host}/?format=custom&data={part}&template=%7Bsite%7D%7C%7Bgroup%7D%7C%7Bdata%7D"
    for host in ("iplist.opencck.org", "beta.iplist.opencck.org")
    for part in ("cidr4", "cidr6", "domains")
}
INVENTORY_EXPORTS = IPLIST_EXPORTS | {"https://russia.iplist.opencck.org/?format=json", "https://impdomain.com/sitemap.xml"}
INVENTORY_REPOS = {"RockBlack-VPN/ip-address": "main", "v2fly/domain-list-community": "master",
                   "robocyyp/ip-routes-ru": "main", "hxehex/russia-mobile-internet-whitelist": "main"}


def watch_provider(url):
    uri = urlsplit(url)
    path = unquote(uri.path)
    if (uri.scheme != "https" or uri.username or uri.password or uri.port not in (None, 443)
            or uri.fragment or any(part in {".", ".."} for part in path.split("/"))):
        raise ValueError("Недопустимый адрес источника")
    if (uri.hostname == "raw.githubusercontent.com" and path.startswith("/RockBlack-VPN/ip-address/main/")
            and path.lower().endswith(".bat") and not uri.query):
        return "rockblack"
    if uri.hostname == "rockbl.info" and path == "/resolve/":
        return "rockblack"
    if uri.hostname == "impdomain.com" and re.fullmatch(r"/api/v1/services/[\w.-]+/data/cidr4", path):
        return "impdomain"
    raise ValueError("Адрес отсутствует в списке источников")


class CheckedRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if watch_provider(req.full_url) != watch_provider(newurl):
            raise ValueError("Источник перенаправил запрос к другому поставщику")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url):
    watch_provider(url)
    request = Request(url, headers={"User-Agent": "RouteCatalog/1.0", "Accept": "text/plain, */*;q=0.2"})
    with build_opener(CheckedRedirect()).open(request, timeout=9) as response:
        body = response.read(MAX_BYTES + 1)
    if not body or len(body) > MAX_BYTES:
        raise ValueError("Пустой или слишком большой источник")
    return body


def ordered(networks):
    return [str(net) for net in sorted(networks, key=lambda a: (int(a.network_address), a.prefixlen))]


def compare(card, source_bytes, today, apply_withdrawals=True):
    first, second = (catalog.public_only(catalog.parse_bat(body)) for body in source_bytes)
    if not first or not second:
        raise ValueError("Один из источников не содержит допустимых IPv4-сетей")
    current = {network for network in catalog.canonical_networks(card["prefixes"]) if network.version == 4}
    sets = [
        {network for network in current if any(network.subnet_of(parent) for parent in candidates)}
        for candidates in (first, second)
    ]
    confirmed = sets[0] & sets[1]
    disputed = sets[0] ^ sets[1]
    withdrawn = current - (sets[0] | sets[1])
    extra = {net for net in first & second if not any(net.subnet_of(old) for old in current)}
    details = {
        "id": card["id"], "name": card.get("name", card["id"]),
        "confirmed": len(confirmed), "withdrawn": ordered(withdrawn),
        "disputed": ordered(disputed), "new_count": len(extra),
        "new_sample": ordered(extra)[:40],
        "sources": [{"url": url, "sha256": catalog.sha256(body)} for url, body in zip(card["watch"], source_bytes)],
    }

    if not (withdrawn or disputed or extra):
        return card, {**details, "status": "unchanged"}

    if (apply_withdrawals and not disputed and not extra and len(withdrawn) == 1 and len(confirmed) >= 10
            and all(net.prefixlen == 32 for net in withdrawn)):
        withdrawn_text = {str(net) for net in withdrawn}
        refs = [{"provider": watch_provider(ref["url"]), **ref} for ref in details["sources"]]
        refs += [source for source in card["sources"]
                 if source["provider"] not in {"rockblack", "impdomain"} or source["url"].endswith("_domain")]
        updated = {**card, "prefixes": [value for value in card["prefixes"] if value not in withdrawn_text],
                   "sources": refs, "updated": today}
        return updated, {**details, "status": "applied"}

    return card, {**details, "status": "review"}


def check(card, today, apply_withdrawals=True):
    try:
        urls = card["watch"]
        if not urls:
            return card, {"id": card["id"], "name": card["name"], "status": "snapshot"}
        if len(urls) != 2 or [watch_provider(url) for url in urls] != ["rockblack", "impdomain"]:
            raise ValueError("Нужны два независимых входа в согласованном порядке")
        return compare(card, tuple(fetch(url) for url in urls), today, apply_withdrawals)
    except (OSError, ValueError, TimeoutError) as error:
        return card, {"id": card["id"], "name": card["name"], "status": "unavailable",
                      "reason": str(error)[:200], "sources": card["watch"]}


def refresh(data, today, apply_withdrawals=True):
    with ThreadPoolExecutor(max_workers=6) as pool:
        reviewed = list(pool.map(lambda card: check(card, today, apply_withdrawals), data["services"]))
    services, report = zip(*reviewed)
    result = catalog.validate({**data, "services": list(services)})
    counts = dict(Counter(item["status"] for item in report))
    return result, {"counts": counts, "services": list(report)}


def inventory_targets(services):
    targets = {}
    for card in services:
        for ref in card["sources"]:
            address = ref["url"]
            if address in INVENTORY_EXPORTS:
                targets.setdefault(address, set()).add(ref["sha256"])
            elif card["id"].startswith("feed-") and address.startswith("https://raw.githubusercontent.com/"):
                parts = urlsplit(address).path.split("/")
                repo = "/".join(parts[1:3])
                if len(parts) > 3 and repo in INVENTORY_REPOS and re.fullmatch(r"[a-f0-9]{40}", parts[3]):
                    targets.setdefault(f"https://api.github.com/repos/{repo}/commits/{INVENTORY_REPOS[repo]}", set()).add(parts[3])
    return targets


def inspect_inventory(target):
    url, accepted = target
    entry = {"url": url, "accepted": sorted(accepted)}
    try:
        request = Request(url, headers={"User-Agent": "RouteCatalog/1.0"})
        with build_opener(official_feeds.NoRedirect()).open(request, timeout=15) as response:
            body = response.read(INVENTORY_LIMIT + 1)
        if not body or len(body) > INVENTORY_LIMIT:
            raise ValueError("Пустая или слишком большая выгрузка")
        if url.startswith("https://api.github.com/"):
            latest = json.loads(body)["sha"]
            if not isinstance(latest, str) or not re.fullmatch(r"[a-f0-9]{40}", latest):
                raise ValueError("Некорректная версия источника")
        else:
            latest = catalog.sha256(body)
        return {**entry, "latest": latest, "status": "unchanged" if latest in accepted else "changed"}
    except (OSError, ValueError, KeyError) as error:
        return {**entry, "status": "unavailable", "reason": str(error)[:200]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=catalog.ROOT / "data" / "catalog.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--union-batch", type=int, choices=range(1, 101), metavar="1-100")
    args = parser.parse_args()
    today = date.today().isoformat()
    result, report = refresh(catalog.load_catalog(args.data), today, apply_withdrawals=args.union_batch is None)
    if args.union_batch:
        import route_union

        period = int(datetime.now(timezone.utc).timestamp()) // (6 * 3600)
        result, report["route_union"] = route_union.collect(result, today, args.union_batch, period)
    with ThreadPoolExecutor(max_workers=6) as pool:
        report["inventory"] = list(pool.map(inspect_inventory, sorted(inventory_targets(result["services"]).items())))
    report["official_sources"] = official_feeds.collect(today, {card["id"]: card for card in result["services"]})
    report["dns_snapshots"] = dns_routes.scheduled(result, datetime.now(timezone.utc))
    args.output.write_bytes(catalog.json_bytes(result))
    args.report.write_bytes(catalog.json_bytes(report))
    print(report["counts"])


if __name__ == "__main__":
    main()
