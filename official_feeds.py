"""Collect scoped IPv4, IPv6 and domain records from first-party feeds."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import date
import ipaddress
import json
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import NAMESPACE_URL, uuid5

import catalog


OFFICE_CLIENT = uuid5(NAMESPACE_URL, "https://routes.brovibe.cloud")
OFFICE_VERSION_URL = f"https://endpoints.office.com/version/worldwide?clientrequestid={OFFICE_CLIENT}"
URLS = {
    "cloudflare": "https://api.cloudflare.com/client/v4/ips",
    "fastly": "https://api.fastly.com/public-ip-list",
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "github": "https://api.github.com/meta",
    "microsoft365": f"https://endpoints.office.com/endpoints/worldwide?clientrequestid={OFFICE_CLIENT}",
}
OFFICE_AREAS = {
    "Common": ("m365-common", "Microsoft 365 — общие службы"),
    "Exchange": ("m365-exchange", "Exchange Online — Microsoft 365"),
    "SharePoint": ("m365-sharepoint", "SharePoint Online и OneDrive — Microsoft 365"),
    "Skype": ("m365-teams", "Microsoft Teams и Skype — Microsoft 365"),
}
LIMIT = 6 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_response(url):
    request = Request(url, headers={"User-Agent": "RouteCatalog/1.0", "Accept": "application/json"})
    with build_opener(NoRedirect()).open(request, timeout=15) as response:
        body = response.read(LIMIT + 1)
    if not body or len(body) > LIMIT:
        raise ValueError("Некорректный размер официальной выгрузки")
    return body


def fetch(provider):
    return read_response(URLS[provider])


def office_version(body=None):
    current = json.loads(read_response(OFFICE_VERSION_URL) if body is None else body)
    if not isinstance(current, dict) or str(current.get("instance", "")).lower() != "worldwide":
        raise ValueError("Некорректный экземпляр Microsoft 365")
    version = current.get("latest")
    if not isinstance(version, str) or len(version) != 10 or not version.isascii() or not version.isdigit():
        raise ValueError("Некорректная версия Microsoft 365 Worldwide")
    return version


def array(value):
    if not isinstance(value, list):
        raise ValueError("Некорректный массив источника")
    return value


def networks(values):
    if len(values) > 4096:
        raise ValueError("Слишком много исходных сетей")
    buckets = {}
    for value in values:
        if not isinstance(value, str):
            raise ValueError("Некорректный CIDR")
        net = ipaddress.ip_network(value, strict=True)
        floor = 16 if net.version == 4 else 32
        if net.prefixlen < floor - 4:
            raise ValueError(f"Слишком широкий префикс: {net}")
        # Partition published aggregates without expanding their address space.
        parts = net.subnets(new_prefix=floor) if net.prefixlen < floor else (net,)
        for part in parts:
            checked = catalog.public_prefix(str(part))
            buckets.setdefault(checked.supernet(new_prefix=floor), set()).add(checked)
    ordered = sorted((net for group in buckets.values() for net in ipaddress.collapse_addresses(group)),
                     key=lambda net: (net.version, int(net.network_address), net.prefixlen))
    if len(ordered) > 4096:
        raise ValueError("Слишком много нормализованных сетей")
    return [str(net) for net in ordered]


def domains(values):
    accepted = set()
    unsupported = set()
    for field in values:
        if not isinstance(field, str):
            raise ValueError("Некорректная запись домена")
        value = field.removeprefix("*.")
        if "*" in value:
            unsupported.add(field)
        else:
            accepted.add(catalog.canonical_domain(value))
    return sorted(accepted), sorted(unsupported)


def scopes(provider, data):
    if provider == "cloudflare":
        if data["success"] is not True:
            raise ValueError("Cloudflare API вернул ошибку")
        result = data["result"]
        yield "cloudflare-edge-official", "Cloudflare — официальные сети CDN", (
            array(result["ipv4_cidrs"]) + array(result["ipv6_cidrs"])), []
    elif provider == "fastly":
        yield "fastly-edge-official", "Fastly — официальные сети CDN", (
            array(data["addresses"]) + array(data["ipv6_addresses"])), []
    elif provider == "aws":
        prefixes = [entry[field] for family, field in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix"))
                    for entry in array(data[family]) if entry["service"] == "CLOUDFRONT"]
        yield "aws-cloudfront-official", "Amazon CloudFront — официальные сети CDN", prefixes, []
    elif provider == "github":
        prefixes = [net for field in ("web", "api", "git") for net in array(data[field])]
        yield "github-core-official", "GitHub — сети Web, API и Git", prefixes, ["github.com", "api.github.com"]
    elif provider == "microsoft365":
        required = [entry for entry in array(data) if entry["required"] is True]
        for area, (slug, name) in OFFICE_AREAS.items():
            rows = [entry for entry in required if entry["serviceArea"] == area]
            prefixes = [net for row in rows for net in array(row.get("ips", []))]
            rules = [host for row in rows for host in array(row.get("urls", []))]
            yield slug, name, prefixes, rules


def parse(provider, body, today, version=None):
    ref = {"provider": provider, "url": URLS[provider], "sha256": catalog.sha256(body)}
    if version is not None:
        ref["version"] = version
    records = []
    for slug, name, raw_prefixes, raw_domains in scopes(provider, json.loads(body)):
        prefixes = networks(raw_prefixes)
        hosts, unsupported = domains(raw_domains)
        if not prefixes or not any(":" not in net for net in prefixes):
            raise ValueError(f"Источник не вернул IPv4-сети для {slug}")
        category = "Офис и совместная работа" if provider == "microsoft365" else "Инфраструктура и CDN"
        card = {"id": f"feed-{slug}", "slug": slug, "stem": slug, "region": "foreign", "name": name,
                "description": "Сети по официальной публикации владельца сервиса." if not hosts
                else "Сети и домены из официального списка конечных точек.",
                "category": category, "updated": today, "aliases": [], "domains": hosts, "prefixes": prefixes,
                "sources": [ref], "watch": []}
        if unsupported:
            card["unsupported_domain_patterns"] = unsupported
        records.append((card, unsupported))
    if not records:
        raise ValueError("Источник не вернул ни одного набора")
    return records


def compare(records, accepted):
    changes = []
    for card, unsupported in records:
        previous = accepted.get(card["id"], {})
        changed = any(set(card[key]) != set(previous.get(key, ())) for key in ("prefixes", "domains"))
        item = {"id": card["id"], "status": "review" if changed else "unchanged",
                "records": catalog.record_counts(catalog.file_bytes(card["prefixes"], card["domains"])),
                "unsupported_domain_patterns": unsupported}
        if changed:
            item["candidate"] = card
        changes.append(item)
    return changes


def collect(today, accepted, read=fetch, read_office_version=office_version):
    def check(provider):
        item = {"provider": provider, "url": URLS[provider]}
        try:
            version = None
            if provider == "microsoft365":
                version = read_office_version()
                item["version"] = version
                known = [accepted.get(f"feed-{slug}") for slug, _ in OFFICE_AREAS.values()]
                if all(card and any(ref["url"] == URLS[provider] and ref.get("version") == version
                                    for ref in card["sources"]) for card in known):
                    records = [(card, card.get("unsupported_domain_patterns", [])) for card in known]
                    return {**item, "status": "unchanged", "cards": compare(records, accepted)}
            payload = read(provider)
            changes = compare(parse(provider, payload, today, version), accepted)
        except (OSError, ValueError, KeyError, TypeError) as error:
            return {**item, "status": "unavailable", "reason": str(error)[:200]}
        return {**item, "status": "review" if any(row["status"] == "review" for row in changes) else "unchanged",
                "sha256": catalog.sha256(payload), "cards": changes}

    with ThreadPoolExecutor(max_workers=5) as pool:
        return list(pool.map(check, URLS))


def seed(data, report):
    if any(entry["status"] == "unavailable" for entry in report):
        raise ValueError("Первичный сбор одного из официальных источников не прошёл")
    candidates = [row["candidate"] for entry in report for row in entry["cards"] if row["status"] == "review"]
    existing = {card["id"] for card in data["services"]}
    if any(card["id"] in existing for card in candidates):
        raise ValueError("Команда первичного сбора не заменяет принятые маршруты")
    roster = {region: ids + [card["id"] for card in candidates if card["region"] == region]
              for region, ids in data["approved_roster"].items()}
    return catalog.validate({**data, "services": data["services"] + candidates, "approved_roster": roster})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--snapshots", type=Path)
    args = parser.parse_args()
    data = catalog.load_catalog(args.data)
    today = date.today().isoformat()
    read = fetch if args.snapshots is None else lambda provider: (args.snapshots / f"{provider}.json").read_bytes()
    read_version = (office_version if args.snapshots is None else
                    lambda: office_version((args.snapshots / "microsoft365-version.json").read_bytes()))
    report = collect(today, {card["id"]: card for card in data["services"]}, read, read_version)
    args.report.write_bytes(catalog.json_bytes(report))
    args.output.write_bytes(catalog.json_bytes(seed(data, report)))
    print(json.dumps({entry["provider"]: entry["status"] for entry in report}))


if __name__ == "__main__":
    main()
