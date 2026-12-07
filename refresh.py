"""Recheck two live BAT sources for every card and prepare a moderation report."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import catalog


MAX_BYTES = 2 * 1024 * 1024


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
    if uri.hostname == "impdomain.com" and re.fullmatch(r"/api/v1/services/[A-Za-z0-9._-]+/data/cidr4", path):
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


def compare(card, source_bytes, today):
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

    if (not disputed and not extra and len(withdrawn) == 1 and len(confirmed) >= 10
            and all(net.prefixlen == 32 for net in withdrawn)):
        withdrawn_text = {str(net) for net in withdrawn}
        refs = [{"provider": watch_provider(ref["url"]), **ref} for ref in details["sources"]]
        refs += [source for source in card["sources"]
                 if source["provider"] not in {"rockblack", "impdomain"} or source["url"].endswith("_domain")]
        updated = {**card, "prefixes": [value for value in card["prefixes"] if value not in withdrawn_text],
                   "sources": refs, "updated": today}
        return updated, {**details, "status": "applied"}

    return card, {**details, "status": "review"}


def check(card, today):
    try:
        urls = card["watch"]
        if len(urls) != 2 or [watch_provider(url) for url in urls] != ["rockblack", "impdomain"]:
            raise ValueError("Нужны два независимых входа в согласованном порядке")
        return compare(card, tuple(fetch(url) for url in urls), today)
    except (OSError, ValueError, TimeoutError) as error:
        return card, {"id": card["id"], "name": card["name"], "status": "unavailable",
                      "reason": str(error)[:200], "sources": card["watch"]}


def refresh(data, today):
    with ThreadPoolExecutor(max_workers=6) as pool:
        reviewed = list(pool.map(lambda card: check(card, today), data["services"]))
    services, report = zip(*reviewed)
    result = catalog.validate({**data, "services": list(services)})
    counts = dict(Counter(item["status"] for item in report))
    return result, {"counts": counts, "services": list(report)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=catalog.ROOT / "data" / "catalog.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result, report = refresh(catalog.load_catalog(args.data), date.today().isoformat())
    args.output.write_bytes(catalog.json_bytes(result))
    args.report.write_bytes(catalog.json_bytes(report))
    print(report["counts"])


if __name__ == "__main__":
    main()
