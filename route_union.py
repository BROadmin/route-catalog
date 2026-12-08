"""Extend published IP lists with the union of service-specific source records."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from io import BytesIO
import json
from pathlib import Path
import re
from urllib.parse import quote, unquote, urlsplit
from urllib.request import Request, build_opener
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

import catalog
from official_feeds import NoRedirect
from tools.expand_catalog import IMP, IPLIST, IPLIST_PRIMARY, ROCK, RUSSIA, key, nets, rock_routes, source


ROCK_COMMIT = "https://api.github.com/repos/RockBlack-VPN/ip-address/commits/main"
ROCK_ARCHIVE = "https://codeload.github.com/RockBlack-VPN/ip-address/zip/"
IPLIST_TEMPLATE = "?format=custom&data={kind}&template=%7Bsite%7D%7C%7Bgroup%7D%7C%7Bdata%7D"
IMP_API = "https://impdomain.com/api/v1/services/"
IMP_ALIASES = {"service-protonmail": "proton.me", "service-windsurf": "windsurf.dev", "service-x": "twitter.com"}
FETCH_ERRORS = (OSError, ValueError, KeyError, TypeError, BadZipFile, ElementTree.ParseError)


def download(url, limit=2 * 1024 * 1024):
    request = Request(url, headers={"User-Agent": "RouteCatalog/1.0"})
    with build_opener(NoRedirect()).open(request, timeout=15) as response:
        body = response.read(limit + 1)
    if not body or len(body) > limit:
        raise ValueError("Некорректный размер выгрузки")
    return body


def read_iplist(url, family, body):
    if url == RUSSIA:
        rows = ((label, values["cidr4"] + values["cidr6"]) for label, values in json.loads(body).items())
    else:
        grouped = defaultdict(list)
        for line in body.decode("utf-8-sig").splitlines():
            if line:
                label, _, net = line.split("|", 2)
                grouped[label].append(net)
        rows = grouped.items()
    by_label = defaultdict(set)
    for label, values in rows:
        by_label[key(label)].update(net for net in nets(values) if not family or net.version == family)
    return dict(by_label)


def read_imp(body, label, kind, domains=()):
    entry = json.loads(body)
    expected_names = {catalog.canonical_domain(label), *domains}
    if (catalog.canonical_domain(entry["name"]) not in expected_names or entry["kind"] != kind
            or entry["source"] != f"service:{label}"):
        raise ValueError("Ответ impDomain относится к другой карточке или семейству")
    lines = entry["content"].splitlines()
    if entry["count"] != len(lines) or len(lines) > 12000:
        raise ValueError("Неполный список impDomain")
    family = 4 if kind == "cidr4" else 6
    return {net for net in nets(lines) if net.version == family}


def imp_targets(cards, body):
    labels = defaultdict(set)
    for node in ElementTree.fromstring(body).iterfind(".//{*}loc"):
        url = urlsplit(node.text or "")
        if url.scheme == "https" and url.netloc == "impdomain.com" and url.path.startswith("/services/"):
            label = unquote(url.path.removeprefix("/services/")).strip("/")
            try:
                catalog.canonical_domain(label)
            except ValueError:
                continue
            labels[key(label)].add(label)
    targets = []
    for card in cards:
        domains = {catalog.canonical_domain(domain) for domain in card["domains"]}
        if card["watch"]:
            url = urlsplit(card["watch"][1])
            if url.scheme == "https" and url.netloc == "impdomain.com":
                label = IMP_ALIASES.get(card["id"], unquote(url.path.split("/")[4]))
                catalog.canonical_domain(label)
                targets.append((card["id"], label, domains))
        else:
            exact = [label for label in labels[card["slug"]] if catalog.canonical_domain(label) in domains]
            targets.extend((card["id"], label, domains) for label in sorted(exact))
    return targets


def imp_routes(target):
    card_id, label, domains = target
    results = []
    errors = []
    for kind in ("cidr4", "ip6"):
        url = f"{IMP_API}{quote(label)}/data/{kind}"
        try:
            body = download(url)
            results.append((read_imp(body, label, kind, domains), source("impdomain", url, body)))
        except FETCH_ERRORS as error:
            errors.append({"id": card_id, "url": url, "reason": str(error)[:200]})
    return card_id, results, errors


def rock_version(file):
    version = re.search(r"_(\d+(?:\.\d+)*)\.bat$", file, re.I)
    return tuple(map(int, version[1].split("."))) if version else (), file


def rock_snapshot(cards):
    commit = json.loads(download(ROCK_COMMIT))["sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("Некорректная версия RockBlack")
    with ZipFile(BytesIO(download(ROCK_ARCHIVE + commit, 12 * 1024 * 1024))) as archive:
        files = {}
        for item in archive.infolist():
            root, _, file = item.filename.partition("/")
            if root == f"ip-address-{commit}" and file.lower().endswith(".bat") and item.file_size <= 2 * 1024 * 1024:
                files[file] = archive.read(item)
    by_slug = defaultdict(list)
    for (_, label), (bat, _) in rock_routes(files).items():
        by_slug[key(label)].append(max(bat, key=lambda pair: rock_version(pair[0])))
    results = defaultdict(list)
    errors = []
    for card in cards:
        candidates = by_slug[card["slug"]]
        if card["watch"] and card["watch"][0].startswith(ROCK + "main/"):
            file = unquote(urlsplit(card["watch"][0]).path.split("/", 4)[4])
            if file in files:
                candidates = [(file, files[file])]
        for file, body in candidates:
            url = ROCK + commit + "/" + quote(file)
            try:
                results[card["id"]].append((catalog.public_only(catalog.parse_bat(body)), source("rockblack", url, body)))
            except FETCH_ERRORS as error:
                errors.append({"id": card["id"], "url": url, "reason": str(error)[:200]})
    return results, errors


def rock_live(card):
    from refresh import fetch

    url = card["watch"][0]
    try:
        body = fetch(url)
        return card["id"], [(catalog.public_only(catalog.parse_bat(body)), source("rockblack", url, body))], []
    except FETCH_ERRORS as error:
        return card["id"], [], [{"id": card["id"], "url": url, "reason": str(error)[:200]}]


def merge(card, offerings, today):
    previous = set(catalog.canonical_networks(card["prefixes"]))
    inputs = [(networks, ref) for networks, ref in offerings if networks]
    if not inputs:
        return card
    supplied = set().union(*(networks for networks, _ in inputs))
    compact = set(catalog.compact_networks(previous | supplied))
    if compact == previous:
        return card
    refs = {ref["url"]: ref for ref in card["sources"]}
    for networks, ref in inputs:
        if any(not catalog.containing_network(net, previous) for net in networks):
            refs[ref["url"]] = ref
    prefixes = [str(net) for net in sorted(compact, key=lambda net: (net.version, net))]
    changed = {**card, "prefixes": prefixes, "sources": list(refs.values()), "updated": today}
    if card.get("dns_hosts"):
        changed["dns_prefixes"] = card.get("dns_prefixes", card["prefixes"])
    if sum(net.version == 4 for net in compact) > catalog.BAT_LIMIT:
        changed["split_bat"] = True
        old_ipv4 = [prefix for prefix in card["prefixes"] if ":" not in prefix]
        if not card.get("split_bat") and len(old_ipv4) <= catalog.BAT_LIMIT:
            changed["bat_priority"] = old_ipv4
    return changed


def collect(data, today, limit=None, start=0):
    cards = data["services"]
    offerings = defaultdict(list)
    errors = []
    urls = {base + IPLIST_TEMPLATE.format(kind=f"cidr{family}"): family
            for base in (IPLIST_PRIMARY, IPLIST) for family in (4, 6)}
    urls[RUSSIA] = None
    with ThreadPoolExecutor(max_workers=6) as pool:
        rock = pool.submit(rock_snapshot, cards)
        live = [pool.submit(rock_live, card) for card in cards
                if card["watch"] and card["watch"][0].startswith("https://rockbl.info/resolve/")]
        sitemap = pool.submit(download, IMP)
        sources = {url: pool.submit(download, url, 12 * 1024 * 1024) for url in urls}
        try:
            targets = imp_targets(cards, sitemap.result())
        except FETCH_ERRORS as error:
            targets = imp_targets([card for card in cards if card["watch"]], b"<urlset/>")
            errors.append({"url": IMP, "reason": str(error)[:200]})
        if limit and targets:
            offset = start * limit % len(targets)
            targets = (targets[offset:] + targets[:offset])[:limit]
        imp = [pool.submit(imp_routes, target) for target in targets]
        try:
            found, failures = rock.result()
            offerings.update(found)
            errors.extend(failures)
        except FETCH_ERRORS as error:
            errors.append({"url": ROCK_COMMIT, "reason": str(error)[:200]})
        for url, pending in sources.items():
            try:
                body = pending.result()
                by_label = read_iplist(url, urls[url], body)
                ref = source("iplist", url, body)
                for card in cards:
                    # The ChatGPT card explicitly uses the RockBlack and impDomain lists.
                    if card["id"] != "chatgpt" and card["slug"] in by_label:
                        offerings[card["id"]].append((by_label[card["slug"]], ref))
            except FETCH_ERRORS as error:
                errors.append({"url": url, "reason": str(error)[:200]})
        for future in live + imp:
            card_id, records, failures = future.result()
            offerings[card_id].extend(records)
            errors.extend(failures)
    result = []
    changes = []
    for card in cards:
        inputs = offerings[card["id"]]
        updated = merge(card, inputs, today)
        result.append(updated)
        if updated is not card:
            changes.append({"id": card["id"], "before": len(card["prefixes"]), "after": len(updated["prefixes"]),
                            "providers": dict(Counter(ref["provider"] for networks, ref in inputs if networks))})
    return catalog.validate({**data, "services": result}), {
        "checked": sum(any(networks for networks, _ in rows) for rows in offerings.values()),
        "impdomain_services": len(targets), "changes": changes, "errors": errors,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=catalog.ROOT / "data/catalog.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--date", type=date.fromisoformat, default=date.today())
    args = parser.parse_args()
    updated, report = collect(catalog.load_catalog(args.data), args.date.isoformat())
    args.output.write_bytes(catalog.json_bytes(updated))
    args.report.write_bytes(catalog.json_bytes(report))
    print({"checked": report["checked"], "updated": len(report["changes"]), "errors": len(report["errors"])})


if __name__ == "__main__":
    main()
