"""Reconcile the public catalog with RockBlack, impDomain and Meta IPv6 from RIPEstat."""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import quote, unquote, urlsplit
from xml.etree import ElementTree
from zipfile import ZipFile

import catalog
import route_union
from tools.expand_catalog import IMP, ROCK, hosts, key, rock_routes, source


POLICY = catalog.ROCKBLACK_PRIMARY_POLICY
KINDS = ("cidr4", "ip6", "domains")
IMP_ADDITIONAL = {"service-yandex": ("yandex.com",), "feed-mosobleirc": ("мособлеирц.рф",)}


def index_labels(body):
    result = set()
    for node in ElementTree.fromstring(body).iterfind(".//{*}loc"):
        url = urlsplit(node.text or "")
        if url.scheme == "https" and url.netloc == "impdomain.com" and url.path.startswith("/services/"):
            result.update(hosts((unquote(url.path.removeprefix("/services/")).strip("/"),)))
    if len(result) < 100:
        raise ValueError("Неполный индекс impDomain")
    return result


def targets(cards, sitemap):
    # Keep provider service identities available even if a later response contains no domains.
    known = [{**card, "domains": list(set(card["domains"]) | set(card.get("imp_labels", ())))} for card in cards]
    result = {(card_id, catalog.canonical_domain(label)): (label, domains)
              for card_id, label, domains in route_union.imp_targets(known, sitemap)}
    advertised = index_labels(sitemap)
    for card in known:
        for label in IMP_ADDITIONAL.get(card["id"], ()):
            canonical = catalog.canonical_domain(label)
            if canonical in advertised:
                names = {catalog.canonical_domain(d) for d in card["domains"]}
                result[card["id"], canonical] = (label, names | {canonical})
    return [(card_id, label, domains) for (card_id, _), (label, domains) in sorted(result.items())]


def fetch_imp(target):
    card_id, label, _ = target
    result = {"id": card_id, "label": label, "inputs": {}, "errors": []}
    for kind in KINDS:
        try:
            result["inputs"][kind] = json.loads(route_union.download(f"{route_union.IMP_API}{quote(label)}/data/{kind}"))
        except route_union.FETCH_ERRORS as error:
            result["errors"].append({"family": kind, "code": getattr(error, "code", None), "reason": str(error)[:200]})
    return result


def read_imp(entry, label, kind, domains):
    if (entry["kind"] != kind or entry["source"] != f"service:{label}" or
            catalog.canonical_domain(entry["name"]) not in ({catalog.canonical_domain(label)} | domains)):
        raise ValueError("Ответ impDomain относится к другой карточке или семейству")
    content = entry["content"]
    if entry["count"] != len(content.splitlines()) or entry["count"] > 12000:
        raise ValueError("Неполный список impDomain")
    body = content.encode(encoding="utf-8")
    if kind == "domains":
        networks, domain_names = set(), hosts(content.splitlines())
    else:
        networks = route_union.read_imp(catalog.json_bytes(entry), label, kind, domains)
        domain_names = set()
    url = f"{route_union.IMP_API}{quote(label)}/data/{kind}"
    return networks, domain_names, source("impdomain", url, body)


def read_meta_ipv6(body, today):
    payload = json.loads(body)
    if (payload["status"] != "ok" or payload["status_code"] != 200
            or payload["data_call_name"] != "announced-prefixes"):
        raise ValueError("RIPEstat вернул ошибку")
    data = payload["data"]
    if data["resource"] != "32934":
        raise ValueError("Ожидался ответ RIPEstat для AS32934")
    observed = min(datetime.fromisoformat(data["latest_time"]), datetime.fromisoformat(data["query_endtime"]))
    build_date = date.fromisoformat(today)
    if not build_date - timedelta(days=2) <= observed.date() <= build_date:
        raise ValueError("Устаревший или будущий снимок RIPEstat")
    rows = data["prefixes"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 4096:
        raise ValueError("Некорректный список анонсов RIPEstat")
    networks = set()
    for row in rows:
        prefix = row["prefix"]
        if not isinstance(prefix, str):
            raise ValueError("Некорректный CIDR RIPEstat")
        if ":" not in prefix:
            continue
        network = catalog.public_prefix(prefix)
        timelines = row["timelines"]
        if not isinstance(timelines, list) or not timelines:
            raise ValueError("RIPEstat не указал период анонса IPv6")
        for period in timelines:
            start = datetime.fromisoformat(period["starttime"])
            end = datetime.fromisoformat(period["endtime"])
            if start > end:
                raise ValueError("Некорректный период анонса IPv6 RIPEstat")
            if start <= observed <= end:
                networks.add(network)
    if not networks:
        raise ValueError("RIPEstat не вернул активных сетей IPv6 Meta")
    return [str(net) for net in sorted(catalog.compact_networks(networks))]


def refresh_meta_ipv6(card, today, directory=None):
    previous = card.get("ripestat_ipv6", {}).get("prefixes", [])
    replay = directory / "ripestat-meta.json" if directory is not None else None
    report = {"id": card["id"], "service": "AS32934", "family": "ip6", "provider": "ripestat",
              "prefixes_before": len(previous), "prefixes_after": len(previous)}
    if replay is not None and not replay.is_file():
        return card, {**report, "status": "not-recorded"}
    try:
        body = replay.read_bytes() if replay is not None else route_union.fetch_with_retry(
            route_union.download, catalog.META_RIPESTAT_URL)
        prefixes = read_meta_ipv6(body, today)
        if prefixes == previous:
            return card, {**report, "status": "unchanged"}
        snapshot = {"prefixes": prefixes, "updated": today}
        catalog.meta_ipv6_source(card["id"], snapshot)
        return {**card, "ripestat_ipv6": snapshot}, {**report, "status": "updated", "prefixes_after": len(prefixes)}
    except route_union.FETCH_ERRORS as error:
        return card, {**report, "status": "unavailable", "reason": str(error)[:200]}


def rock_read(cards, commit, body):
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("Некорректная версия RockBlack")
    files = {}
    with ZipFile(BytesIO(body)) as archive:
        for item in archive.infolist():
            root, _, file = item.filename.partition("/")
            if (root == f"ip-address-{commit}" and file.startswith(("Global/", "RU-RU/"))
                    and file.lower().endswith((".bat", "_domain", "_domains")) and item.file_size <= 2 * 1024 * 1024):
                files[file] = archive.read(item)
    if sum(name.lower().endswith(".bat") for name in files) < 100 or not any(p.startswith("RU-RU/") for p in files):
        raise ValueError("Неполный архив RockBlack")
    groups = defaultdict(list)
    scopes = {}
    for (_, label), (bat, domains) in rock_routes(files).items():
        current = [max(bat, key=lambda pair: route_union.rock_version(pair[0]))] if bat else []
        groups[key(label)].append((current, domains))
        for file, _ in bat:
            scopes[file] = domains
    result = defaultdict(list)
    for card in cards:
        candidates = groups[card["slug"]]
        watch = card["watch"]
        requested = unquote(urlsplit(watch[0]).path.split("/", 4)[4]) if watch and watch[0].startswith(ROCK + "main/") else None
        if requested in scopes:
            candidates = [([(requested, files[requested])], scopes[requested])]
        for bat, domains in candidates:
            for file, raw in bat + domains:
                if file.lower().endswith(".bat"):
                    networks = catalog.public_only(catalog.parse_bat(raw))
                    names = set()
                else:
                    networks = set()
                    names = hosts(raw.decode("utf-8-sig", errors="replace").splitlines())
                result[card["id"]].append((networks, names, source("rockblack", ROCK + commit + "/" + quote(file), raw)))
    return result


def reconcile_card(card, offers, labels, today):
    primary_networks, primary_domains, refs = set(), set(), {}
    fallback = []
    for offered, names, ref in offers:
        if not (offered or names):
            continue
        if ref["provider"] == "rockblack":
            primary_networks.update(offered)
            primary_domains.update(names)
            refs[ref["url"]] = ref
        else:
            fallback.append((offered, names, ref))
    extra_networks, extra_domains = set(), set()
    for offered, names, ref in fallback:
        uncovered = catalog.additional_networks(primary_networks, offered)
        new_names = catalog.additional_domains(primary_domains, names)
        if uncovered or new_names:
            extra_networks.update(uncovered)
            extra_domains.update(new_names)
            refs[ref["url"]] = ref
    primary = sorted(primary_networks, key=lambda net: (net.version, net))
    additions = sorted(catalog.compact_networks(extra_networks), key=lambda net: (net.version, net))
    prefixes = primary + additions
    domains = sorted(primary_domains) + catalog.additional_domains(primary_domains, extra_domains)
    row = {**card, "prefixes": [str(net) for net in prefixes], "domains": domains,
           "rockblack_prefix_count": len(primary), "rockblack_domain_count": len(primary_domains),
           "sources": list(refs.values()), "imp_labels": sorted(labels)}
    for field in ("unlisted", "dns_hosts", "dns_prefixes", "split_bat", "bat_priority"):
        row.pop(field, None)
    if not prefixes and not domains:
        row["unlisted"] = True
    if sum(net.version == 4 for net in prefixes) > catalog.BAT_LIMIT:
        row["split_bat"] = True
    if all(set(row[k]) == set(card[k]) for k in ("prefixes", "domains")):
        return row
    return {**row, "updated": today}


def select_batch(visits, cursor, batch):
    if not batch or not visits:
        return visits
    # Keep every alias of a service in the same batch, including at wraparound.
    groups = defaultdict(list)
    for visit in visits:
        groups[visit[0]].append(visit)
    ids = sorted(groups)
    start = next((i for i, cid in enumerate(ids) if cid > cursor), 0)
    selected = []
    for cid in ids[start:] + ids[:start]:
        if selected and len(selected) + len(groups[cid]) > batch:
            break
        selected.extend(groups[cid])
    return selected


def rock_commit():
    # Git smart HTTP is independent of the shared runner's REST API quota.
    result = subprocess.run(["git", "ls-remote", "--exit-code",
                             "https://github.com/RockBlack-VPN/ip-address.git", "refs/heads/main"],
                            check=True, timeout=30, capture_output=True, text=True)
    match = re.fullmatch(r"([a-f0-9]{40})\s+refs/heads/main\s*", result.stdout)
    if not match:
        raise ValueError("Некорректная версия RockBlack")
    return match[1]


def snapshot(cards, directory=None, batch=0, cursor=""):
    dynamic = [card for card in cards if card["watch"] and card["watch"][0].startswith("https://rockbl.info/resolve/")]
    if directory:
        sitemap = (directory / "sitemap.xml").read_bytes()
        commit = (directory / "rock-commit.txt").read_text(encoding="ascii").strip()
        rock = (directory / "rockblack.zip").read_bytes()
        rows = [json.loads(line) for line in (directory / "imp-results.jsonl").read_text(encoding="utf-8").splitlines()]
        live = json.loads((directory / "rock-live.json").read_bytes())
        live = [(row["id"], [(set(catalog.canonical_networks(entry["networks"])), entry["ref"])
                             for entry in row["inputs"]], row["errors"]) for row in live]
        if {c["id"] for c in dynamic} != {row[0] for row in live}:
            raise ValueError("Неполный снимок RockBlack Resolver")
        return sitemap, commit, rock, rows, live
    commit = rock_commit()
    rock = route_union.download(route_union.ROCK_ARCHIVE + commit, 12 * 1024 * 1024)
    try:
        sitemap = route_union.download(IMP)
        visits = select_batch(targets(cards, sitemap), cursor, batch)
    except route_union.FETCH_ERRORS:
        print("::warning::impDomain sitemap unavailable")
        sitemap, visits = None, []
    with ThreadPoolExecutor(max_workers=8) as pool:
        live = list(pool.map(route_union.rock_live, dynamic))
        rows = list(pool.map(fetch_imp, visits))
    return sitemap, commit, rock, rows, live


def preserve_routes(card, offers, labels, today, deferred):
    # Only an unobserved provider needs its previous domain snapshot.
    if deferred:
        labels = set(card.get("imp_labels", ())) | labels
        offers = [item for item in offers if item[2]["provider"] == "rockblack"]
    row = reconcile_card(card, offers, labels, today)
    previous = set(card["prefixes"])
    row["prefixes"].extend(sorted(previous - set(row["prefixes"])))
    if deferred or not row["domains"]:
        row["domains"].extend(sorted(set(card["domains"]) - set(row["domains"])))
    if row["prefixes"] or row["domains"]:
        row.pop("unlisted", None)
    if sum(":" not in p for p in row["prefixes"]) > catalog.BAT_LIMIT:
        row["split_bat"] = True
    # Retain attribution when a provider was skipped or is unavailable.
    present = {ref["provider"] for ref in row["sources"]}
    row["sources"].extend(ref for ref in card["sources"] if ref["provider"] not in present)
    if previous == set(row["prefixes"]) and set(card["domains"]) == set(row["domains"]):
        row["updated"] = card["updated"]
        # A skipped batch must not reorder the stored fallback or primary boundary.
        for key, size in (("prefixes", "rockblack_prefix_count"), ("domains", "rockblack_domain_count")):
            if size in card and row[key][:row[size]] == card[key][:card[size]]:
                row[key] = card[key][:]
    return row


def reconcile(data, today, directory=None, batch=0):
    cards = data["services"]
    state = data.get("collection", {})
    sitemap, commit, rock, rows, live = snapshot(cards, directory, batch, state.get("cursor", ""))
    advertised = index_labels(sitemap) if sitemap is not None else set()
    visits = {(cid, label): domains for cid, label, domains in targets(cards, sitemap)} if sitemap is not None else {}
    checked = {(row["id"], row["label"]) for row in rows}
    if (len(checked) != len(rows) or not checked <= visits.keys() or (not batch and checked != visits.keys())):
        raise ValueError("Неполный или некорректный снимок карточек impDomain")
    offers = rock_read(cards, commit, rock)
    errors = []
    missing = []
    blocked = {cid for cid, label in visits.keys() - checked}
    if sitemap is None:
        blocked.update(card["id"] for card in cards)
        errors.append({"service": "impDomain", "reason": "Недоступен индекс"})
    labels = defaultdict(set)
    for cid, label in visits:
        labels[cid].add(label)
    for cid, records, failures in live:
        offers[cid].extend((nets, set(), ref) for nets, ref in records)
        if failures:
            blocked.add(cid)
            errors.extend(failures)
    for row in rows:
        cid, label = row["id"], row["label"]
        outputs = row["inputs"]
        failures = {error["family"]: error for error in row["errors"]}
        if set(outputs).intersection(failures) or set(outputs) | set(failures) != set(KINDS):
            raise ValueError("Неполный снимок форматов impDomain")
        for kind, error in failures.items():
            item = {**error, "id": cid, "service": label}
            if error["code"] == 404 and catalog.canonical_domain(label) not in advertised:
                missing.append(item)
            else:
                blocked.add(cid)
                errors.append(item)
        for kind, entry in outputs.items():
            try:
                offers[cid].append(read_imp(entry, label, kind, visits[cid, label]))
            except route_union.FETCH_ERRORS as error:
                blocked.add(cid)
                errors.append({"id": cid, "service": label, "family": kind, "reason": str(error)[:200]})
    result = []
    for card in cards:
        cid = card["id"]
        if data.get("source_policy") == POLICY:
            result.append(preserve_routes(card, offers[cid], labels.get(cid, set()), today, cid in blocked))
        else:
            result.append(card if cid in blocked else reconcile_card(card, offers[cid], labels[cid], today))
    meta_report = None
    for index, card in enumerate(result):
        if card["id"] == "meta":
            result[index], meta_report = refresh_meta_ipv6(card, today, directory)
            if meta_report["status"] == "unavailable":
                errors.append(meta_report)
            break
    changes = [{"id": old["id"], "prefixes_before": len(old["prefixes"]), "prefixes_after": len(new["prefixes"]),
                "domains_before": len(old["domains"]), "domains_after": len(new["domains"]),
                "unlisted": bool(new.get("unlisted"))}
               for old, new in zip(cards, result) if old != new]
    report = {"rockblack_commit": commit, "impdomain_services": len(checked), "changes": changes,
              "errors": errors, "absent_services": missing, "deferred": len(blocked)}
    if meta_report is not None:
        report["meta_ipv6"] = meta_report
    if blocked and data.get("source_policy") != POLICY:
        return None, report
    updated = {**data, "source_policy": POLICY, "services": result}
    if data.get("source_policy") == POLICY:
        last = state.get("checked", {})
        checks = {cid: today if cid not in blocked else last.get(cid) for cid in {cid for cid, _ in visits}}
        if sitemap is None:
            checks = last
        cursor = rows[-1]["id"] if rows else state.get("cursor", "")
        updated["collection"] = {"cursor": cursor, "checked": checks}
        limit = (date.fromisoformat(today) - timedelta(days=5)).isoformat()
        report["stale"] = sorted(cid for cid, when in checks.items() if not when or when <= limit)
        report["cursor"] = cursor
    return catalog.validate(updated), report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=catalog.ROOT / "data/catalog.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--profile-output", type=Path)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--batch", type=int, choices=range(1, 101), default=0, metavar="1-100")
    args = parser.parse_args()
    today = datetime.now(timezone.utc).date().isoformat()
    result, report = reconcile(catalog.load_catalog(args.data), today, args.snapshot, args.batch)
    args.report.write_bytes(catalog.json_bytes(report))
    for key in ("errors", "stale", "absent_services"):
        if report.get(key):
            print(f"::warning::{key}: {len(report[key])}. See catalog-source-review.")
    print({"changes": len(report["changes"]), "errors": len(report["errors"]), "deferred": report["deferred"]})
    if result is None:
        raise SystemExit("Для первого выпуска нужен полный снимок доступных списков")
    if args.profile_output:
        import app_publication
        profile = app_publication.approved_profile(app_publication.PROFILE)
        refreshed = app_publication.refresh_profile(result, profile)
        args.profile_output.write_bytes(catalog.json_bytes(refreshed))
        app_publication.approved_profile(args.profile_output)
    args.output.write_bytes(catalog.json_bytes(result))


if __name__ == "__main__":
    main()
