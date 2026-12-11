"""Build and verify a single immutable release of the public route catalog."""

import argparse
from bisect import bisect_left
from collections import Counter
from datetime import date
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
from string import Template
import tempfile
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent
SERVICE_NAMES = json.loads((ROOT / "data" / "service_names.json").read_text(encoding="utf-8"))
SERVICE_GROUPS = json.loads((ROOT / "data" / "service_groups.json").read_text(encoding="utf-8"))
REGIONS = {"foreign": "Иностранные", "russian": "Российские"}
REQUIRED_INITIAL = {
    "foreign": frozenset("""
        service-warehouse service-adobe service-anydesk service-autodesk service-binance chatgpt claude
        service-discord service-element service-envato facebook service-figma service-gemini service-github
        service-grok service-hetzner instagram service-jetbrains service-linkedin service-manus meta netflix
        service-patreon service-pinterest service-protonmail service-qoder service-roblox service-signal
        service-snapchat service-soundcloud speedtest service-spotify telegram tiktok service-tor
        service-trae service-tuta service-twitch service-viber service-wechat whatsapp wikipedia
        service-windsurf service-x youtube service-zoom
    """.split()),
    "russian": frozenset("""
        service-aeroflot service-vk service-gosuslugi service-dzen service-ivi service-kinopoisk
        service-mvd service-mos service-ok service-mail service-rzd service-rosreestr service-smotrim
        service-sfr service-nalog service-yandex service-keenetic service-kion service-okko service-premier
        service-rockblack service-rutube service-viju service-wink
    """.split()),
}
FORMATS = {"bat": ("BAT", ".bat"), "domains": ("Домены TXT", "_domen.txt"), "ip": ("IP-сети TXT", "_ip.txt")}
PROVIDERS = {"rockblack": "RockBlack", "impdomain": "impDomain", "iplist": "iplist", "v2fly": "V2Fly",
             "cloudflare": "Cloudflare", "fastly": "Fastly", "aws": "AWS", "microsoft365": "Microsoft 365",
             "google-dns": "Google Public DNS", "cloudflare-dns": "Cloudflare DNS",
             "robocyyp": "IP Routes RU", "hxehex": "Mobile Internet Whitelist", "github": "GitHub",
             "telegram": "Telegram", "zoom": "Zoom", "ripestat": "RIPEstat"}
LICENSES = ("rockblack-license.txt", "iplist-license.txt", "v2fly-license.txt", "robocyyp-license.txt", "hxehex-license.txt")
BAT_LIMIT = 1024
ROCKBLACK_PRIMARY_POLICY = "rockblack-primary-impdomain-gaps"
TWO_SOURCE_POLICIES = {"rockblack-impdomain", ROCKBLACK_PRIMARY_POLICY}
META_RIPESTAT_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS32934"
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
STEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
BAT_ROUTE = re.compile(r"^\s*route\s+(?:-p\s+)?add\s+([0-9.]+)\s+mask\s+([0-9.]+)\s+",
                       re.IGNORECASE | re.MULTILINE)
EXCLUDED = tuple(ipaddress.ip_network(prefix) for prefix in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "1.1.1.0/24", "1.0.0.0/24", "8.8.8.0/24", "8.8.4.0/24", "9.9.9.0/24",
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32",
    "fc00::/7", "fe80::/10", "ff00::/8",
))


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def public_prefix(value):
    network = ipaddress.ip_network(value, strict=True)
    if (not network.network_address.is_global or not network.broadcast_address.is_global
            or any(net.version == network.version and net.overlaps(network) for net in EXCLUDED)):
        raise ValueError(f"Служебная или непубличная сеть: {value}")
    return network


def canonical_networks(prefixes):
    return sorted({public_prefix(prefix) for prefix in prefixes},
                  key=lambda net: (net.version, int(net.network_address), net.prefixlen))


def compact_networks(networks):
    buckets = {}
    for net in networks:
        # Keep the existing compaction boundaries without rejecting wider inputs.
        boundary = min(net.prefixlen, 16 if net.version == 4 else 32)
        buckets.setdefault(net.supernet(new_prefix=boundary), set()).add(net)
    return [net for bucket in buckets.values() for net in ipaddress.collapse_addresses(bucket)]


def additional_networks(primary, fallback):
    result = []
    grouped = {version: [] for version in (4, 6)}
    for net in compact_networks(fallback):
        grouped[net.version].append(net)
    for version, candidates in grouped.items():
        covered = [(int(net.network_address), int(net.broadcast_address))
                   for net in ipaddress.collapse_addresses(net for net in primary if net.version == version)]
        ends = [last for _, last in covered]
        address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        for net in candidates:
            first, last = int(net.network_address), int(net.broadcast_address)
            index = bisect_left(ends, first)
            while index < len(covered) and covered[index][0] <= last:
                cover_first, cover_last = covered[index]
                if first < cover_first:
                    result.extend(ipaddress.summarize_address_range(address(first), address(cover_first - 1)))
                first = cover_last + 1
                index += 1
            if first <= last:
                result.extend(ipaddress.summarize_address_range(address(first), address(last)))
    return result


def additional_domains(primary, fallback):
    known = primary | fallback
    return sorted(domain for domain in fallback - primary if not any(
        domain.split(".", index)[-1] in known for index in range(1, domain.count("."))))


def containing_network(network, known):
    for length in range(network.prefixlen, -1, -1):
        candidate = network.supernet(new_prefix=length)
        if candidate in known:
            return candidate
    return None


def parse_bat(content):
    networks = set()
    text = content.decode("utf-8-sig", errors="replace")
    for address, mask in BAT_ROUTE.findall(text):
        try:
            networks.add(ipaddress.IPv4Network(f"{address}/{mask}", strict=False))
        except ValueError:
            continue
        if len(networks) > 12000:
            raise ValueError("Источник превысил допустимый размер списка")
    if not networks:
        raise ValueError("Источник не содержит распознанных маршрутов IPv4")
    return networks


def public_only(networks):
    accepted = set()
    for network in networks:
        try:
            accepted.add(public_prefix(str(network)))
        except ValueError:
            continue
    return accepted


def canonical_domain(value):
    domain = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if len(domain) > 253 or not DOMAIN.fullmatch(domain) or domain.rsplit(".", 1)[-1].isdigit():
        raise ValueError(f"Некорректный домен: {value}")
    return domain


def bat_lines(networks):
    return [f"route add {net.network_address} mask {net.netmask} 0.0.0.0\r\n"
            for net in networks if net.version == 4]


def file_bytes(prefixes, domains, *, bat_limit=BAT_LIMIT):
    networks = canonical_networks(prefixes)
    hostnames = sorted({canonical_domain(domain) for domain in domains})
    bat = bat_lines(networks)
    files = {}
    if 0 < len(bat) <= bat_limit:
        files["bat"] = "".join(bat).encode("ascii")
    if hostnames:
        files["domains"] = "".join(domain + "\n" for domain in hostnames).encode("ascii")
    if networks:
        files["ip"] = "".join(str(net) + "\n" for net in networks).encode("ascii")
    if not files:
        raise ValueError("Карточка не содержит маршрутов или доменов")
    return files


def record_counts(files):
    ip_records = files.get("ip", b"").splitlines()
    ipv6 = sum(b":" in value for value in ip_records)
    return {"bat": files.get("bat", b"").count(b"\n"), "domains": files.get("domains", b"").count(b"\n"),
            "ipv4": len(ip_records) - ipv6, "ipv6": ipv6}


def meta_ipv6_source(card_id, snapshot):
    if card_id != "meta" or not isinstance(snapshot, dict):
        raise ValueError("Снимок RIPEstat разрешён только для Meta")
    values = snapshot["prefixes"]
    if not isinstance(values, list) or not 1 <= len(values) <= 4096:
        raise ValueError("Некорректный список IPv6 RIPEstat")
    networks = canonical_networks(values)
    if any(net.version != 6 for net in networks) or values != list(map(str, networks)):
        raise ValueError("Ожидался канонический список IPv6 RIPEstat")
    date.fromisoformat(snapshot["updated"])
    body = "".join(f"{net}\n" for net in networks).encode("ascii")
    return {"provider": "ripestat", "url": META_RIPESTAT_URL, "sha256": sha256(body)}


def with_meta_ipv6(service, snapshot):
    ref = meta_ipv6_source(service["id"], snapshot)
    return {**service, "prefixes": [*service["prefixes"], *snapshot["prefixes"]],
            "sources": [*service["sources"], ref], "updated": max(service["updated"], snapshot["updated"]),
            "unlisted": False}


def validate(raw, *, bat_limits=None):
    if raw.get("schema") != 1 or not isinstance(raw.get("services"), list):
        raise ValueError("Неподдерживаемая схема каталога")
    expected = raw["approved_roster"]
    if set(expected) != REGIONS.keys():
        raise ValueError("Утверждённый список должен содержать два раздела")
    roster = {group: sorted(entry["id"] for entry in raw["services"] if entry["region"] == group)
              for group in REGIONS}
    if any(not REQUIRED_INITIAL[group].issubset(roster[group]) or roster[group] != sorted(expected[group])
           for group in REGIONS):
        raise ValueError("Карточки отличаются от утверждённого списка")
    paths = set()
    ids = set()
    two_sources = raw.get("source_policy") in TWO_SOURCE_POLICIES
    for service in raw["services"]:
        card_id, region, stem, slug = (service[field] for field in ("id", "region", "stem", "slug"))
        if (card_id in ids or not SLUG.fullmatch(card_id) or region not in REGIONS
                or not STEM.fullmatch(stem) or not SLUG.fullmatch(slug) or (region, slug) in paths):
            raise ValueError(f"Недопустимый или повторяющийся идентификатор: {card_id}")
        ids.add(card_id)
        paths.add((region, slug))
        date.fromisoformat(service["updated"])
        if "ripestat_ipv6" in service:
            meta_ipv6_source(card_id, service["ripestat_ipv6"])
        if any(not isinstance(service[key], str) or not service[key].strip()
               for key in ("name", "description", "category")):
            raise ValueError(f"Карточка без обязательного описания: {card_id}")
        if not isinstance(service["aliases"], list) or not all(isinstance(value, str) for value in service["aliases"]):
            raise ValueError(f"Некорректные поисковые имена: {card_id}")
        if raw.get("source_policy") == ROCKBLACK_PRIMARY_POLICY:
            for field, count_key in (("prefixes", "rockblack_prefix_count"), ("domains", "rockblack_domain_count")):
                count = service.get(count_key)
                if type(count) is not int or not 0 <= count <= len(service[field]):
                    raise ValueError(f"Некорректная граница данных RockBlack: {card_id}")
        if service.get("unlisted"):
            if service["prefixes"] or service["domains"] or service["sources"]:
                raise ValueError(f"У скрытой карточки есть данные: {card_id}")
            continue
        if "dns_hosts" in service:
            hosts = service["dns_hosts"]
            allowed = {name for domain in service["domains"] for name in (domain, "www." + domain)}
            dns_nets = canonical_networks(service.get("dns_prefixes", service["prefixes"]))
            if (not isinstance(hosts, list) or not 1 <= len(hosts) <= 4
                    or not all(isinstance(host, str) for host in hosts) or not set(hosts) <= allowed
                    or not dns_nets or any(net.prefixlen != net.max_prefixlen for net in dns_nets)):
                raise ValueError(f"Некорректный DNS-снимок: {card_id}")
            if "dns_prefixes" in service:
                available = canonical_networks(service["prefixes"])
                if any(not any(net.version == other.version and net.subnet_of(other) for other in available)
                       for net in dns_nets):
                    raise ValueError(f"Адрес DNS-снимка отсутствует в выгрузке: {card_id}")
        providers = set()
        for source in service["sources"]:
            address = urlsplit(source["url"])
            if address.scheme != "https" or not address.hostname or address.username:
                raise ValueError(f"Непроверенный URL источника: {card_id}")
            if not re.fullmatch(r"[a-f0-9]{64}", source["sha256"]):
                raise ValueError(f"Некорректная контрольная сумма источника: {card_id}")
            providers.add(source["provider"])
        files = file_bytes(service["prefixes"], service["domains"],
                           bat_limit=(bat_limits or {}).get(card_id, BAT_LIMIT))
        formats = set(files)
        if service.get("split_bat") and record_counts(files)["ipv4"] > BAT_LIMIT:
            formats.add("bat")
        if (not providers or (two_sources and not providers <= {"rockblack", "impdomain"}) or
                (not two_sources and card_id in REQUIRED_INITIAL[region] and
                 (len(providers) < 2 or formats != FORMATS.keys()))):
            raise ValueError(f"Неполный комплект исходной карточки: {card_id}")
        if "dns_hosts" in service and not {"google-dns", "cloudflare-dns"} <= providers:
            raise ValueError(f"У DNS-снимка нет двух резолверов: {card_id}")
    return raw


def load_catalog(path, *, bat_limits=None):
    return validate(json.loads(path.read_text(encoding="utf-8")), bat_limits=bat_limits)


def relative_path(entry, suffix):
    return f"{entry['region']}/{entry['slug']}/{entry['stem']}{suffix}"


def display_name(name):
    for index, character in enumerate(name):
        if character.isalpha():
            return name[:index] + character.upper() + name[index + 1:]
    return name


def service_title(service):
    slug = service["slug"]
    if slug in SERVICE_NAMES:
        return SERVICE_NAMES[slug]
    name = service["name"]
    if DOMAIN.fullmatch(name.lower()):
        label = name.lower().removeprefix("www.").split(".", 1)[0].replace("-", " ")
        if not label.isdigit():
            return f"{display_name(label)} — {name.lower()}"
    if name == slug and "-" in name:
        return display_name(name.replace("-", " "))
    return display_name(name)


def compact_bundle(members):
    hosts = {canonical_domain(domain) for row in members for domain in row["domains"]}
    domains = sorted(host for host in hosts if not any(
        host.split(".", index)[-1] in hosts for index in range(1, host.count("."))))
    networks = (net for row in members for net in canonical_networks(row["prefixes"]))
    prefixes = [str(net) for net in compact_networks(networks)]
    return prefixes, domains


def preferred_bundle(members):
    primary_nets, extra_nets, primary_names, extra_names = set(), set(), set(), set()
    for member in members:
        prefix_count, domain_count = member["rockblack_prefix_count"], member["rockblack_domain_count"]
        primary_nets.update(canonical_networks(member["prefixes"][:prefix_count]))
        extra_nets.update(canonical_networks(member["prefixes"][prefix_count:]))
        primary_names.update(member["domains"][:domain_count])
        extra_names.update(member["domains"][domain_count:])
    networks = primary_nets.union(additional_networks(primary_nets, extra_nets))
    return ([str(net) for net in sorted(networks, key=lambda net: (net.version, net))],
            sorted(primary_names.union(additional_domains(primary_names, extra_names))))


def combined_cards(data):
    cards = {card["id"]: card for card in data["services"]}
    occupied = {(card["region"], card["slug"]) for card in cards.values()}
    claimed = set()
    for group in SERVICE_GROUPS:
        member_ids = group["members"]
        if (len(member_ids) < 2 or len(set(member_ids)) != len(member_ids)
                or not set(member_ids) <= cards.keys() or claimed.intersection(member_ids)):
            raise ValueError(f'Некорректный состав общей карточки: {group["slug"]}')
        member_ids = [card_id for card_id in member_ids if not cards[card_id].get("unlisted")]
        if len(member_ids) < 2:
            continue
        members = [cards[card_id] for card_id in member_ids]
        first = members[0]
        slug = group["slug"]
        if not SLUG.fullmatch(slug) or (first["region"], slug) in occupied or f"bundle-{slug}" in cards:
            raise ValueError(f"Повторяющийся адрес общей карточки: {slug}")
        claimed.update(member_ids)
        occupied.add((first["region"], slug))
        merge = preferred_bundle if data.get("source_policy") == ROCKBLACK_PRIMARY_POLICY else compact_bundle
        prefixes, domains = merge(members)
        sources = {(source["provider"], source["url"], source["sha256"]): source
                   for member in members for source in member["sources"]}
        yield {"id": f"bundle-{slug}", "slug": slug, "stem": slug, "name": group["name"],
               "description": group["description"], "category": first["category"], "region": first["region"],
               "aliases": sorted({value for member in members for value in (
                   member["name"], service_title(member), *member["aliases"])}),
               "updated": max(member["updated"] for member in members), "sources": list(sources.values()),
               "prefixes": prefixes, "domains": domains,
               "dns_hosts": sorted({host for member in members for host in member.get("dns_hosts", [])}),
               "members": member_ids, "anchor": first["slug"],
               "anchors": [member["slug"] for member in members[1:] if member["region"] == first["region"]]}


def split_bat_files(prefixes, priority=()):
    networks = [net for net in canonical_networks(prefixes) if net.version == 4]
    known = set(networks)
    first = {containing_network(net, known) for net in canonical_networks(priority)}
    if None in first or len(first) > BAT_LIMIT:
        raise ValueError("Не удалось сохранить прежние маршруты в первой части BAT")
    networks.sort(key=lambda net: (net not in first, net))
    lines = bat_lines(networks)
    if len(lines) <= BAT_LIMIT:
        return []
    return ["".join(lines[start:start + BAT_LIMIT]).encode("ascii") for start in range(0, len(lines), BAT_LIMIT)]


def write_export(destination, path, body, label):
    saved = destination / path
    saved.parent.mkdir(parents=True, exist_ok=True)
    saved.write_bytes(body)
    return {"path": path, "bytes": len(body), "sha256": sha256(body), "label": label}


def make_manifest(data, destination, *, bat_limits=None):
    entries = []
    for service in (*data["services"], *combined_cards(data)):
        if "ripestat_ipv6" in service:
            service = with_meta_ipv6(service, service["ripestat_ipv6"])
        if service.get("unlisted"):
            continue
        contents = file_bytes(service["prefixes"], service["domains"],
                              bat_limit=(bat_limits or {}).get(service["id"], BAT_LIMIT))
        records = record_counts(contents)
        families = [family for family in (4, 6) if records[f"ipv{family}"]]
        can_split = "members" in service or service.get("split_bat")
        split = split_bat_files(service["prefixes"], service.get("bat_priority", ())) if can_split and "bat" not in contents else []
        if split:
            contents["bat"] = split[0]
            records["bat"] = sum(part.count(b"\n") for part in split)
        files = {}
        for key, (label, suffix) in FORMATS.items():
            if key not in contents:
                continue
            path = relative_path(service, suffix)
            files[key] = write_export(destination, path, contents[key], f"BAT 1/{len(split)}" if key == "bat" and split else label)
        extras = [write_export(destination, relative_path(service, f"_part{index}.bat"), body, f"BAT {index}/{len(split)}")
                  for index, body in enumerate(split[1:], 2)]
        entries.append({
            **{key: service[key] for key in ("id", "slug", "region", "description", "category",
                                             "aliases", "updated", "sources")},
            "name": service_title(service),
            "hosts": sorted({canonical_domain(domain) for domain in service["domains"]}),
            "families": families, "bat_families": [4] if "bat" in files else [], "files": files, "records": records,
            **({key: service[key] for key in ("members", "anchor", "anchors", "ripestat_ipv6") if key in service}),
            **({"dns_hosts": service["dns_hosts"]} if service.get("dns_hosts") else {}),
            **({"bat_parts": extras} if extras else {}),
            **({"bat_priority": service["bat_priority"]} if extras and service.get("bat_priority") else {}),
        })
    counts = dict(Counter(entry["region"] for entry in entries))
    visible = dict(Counter(entry["region"] for entry in visible_cards(entries)))
    return {"schema": 1, "version": sha256(json_bytes(entries))[:16], "counts": counts, "visible_counts": visible,
            "services": entries, **({"source_policy": data["source_policy"]} if "source_policy" in data else {})}


def visible_cards(entries):
    included = {member for entry in entries for member in entry.get("members", [])}
    return [entry for entry in entries if entry["id"] not in included]


def display_bytes(size):
    return str(size) + " Б" if size < 1024 else f"{size / 1024:.1f}".replace(".", ",") + " КБ"


def row(entry, base):
    h = html.escape
    files = entry["files"]
    bat_parts = entry.get("bat_parts", [])
    bat_size = files.get("bat", {}).get("bytes", 0) + sum(part["bytes"] for part in bat_parts)
    name = h(entry["name"])
    attributes = {
        "id": entry.get("anchor", entry["slug"]),
        "data-name": entry["name"],
        "data-search": " ".join([entry["name"], *entry["aliases"], *entry["hosts"]]),
        "data-category": entry["category"],
        "data-updated": entry["updated"],
        "data-bat-size": str(bat_size),
        "data-ipv4": str(4 in entry["families"]).lower(),
        "data-ipv6": str(6 in entry["families"]).lower(),
        "data-formats": " ".join(files),
        "data-providers": " ".join(sorted({source["provider"] for source in entry["sources"]})),
    }
    attrs = " ".join(f'{key}="{h(value, quote=True)}"' for key, value in attributes.items())
    downloads = []
    for kind, file in files.items():
        downloads.append((kind, file))
        if kind == "bat":
            downloads.extend((kind, part) for part in bat_parts)
    links = "".join(
        f'<a class="file{" primary" if kind == "bat" else ""}" href="{h(base + item["path"])}" '
        f'download aria-label="Скачать {h(item["label"])} для {name}">{h(item["label"])}</a>'
        for kind, item in downloads
    )
    records = entry["records"]
    counts = {"bat": f'{records["bat"]} IPv4', "domains": f'записей {records["domains"]}',
              "ip": f'{records["ipv4"]} IPv4 · {records["ipv6"]} IPv6'}
    stats = []
    bat_left = records["bat"]
    for kind, item in downloads:
        count = counts[kind]
        if kind == "bat" and bat_parts:
            part_count = min(BAT_LIMIT, bat_left)
            bat_left -= part_count
            count = f"{part_count} IPv4"
        stats.append(f'<p>{h(item["label"])} · {count} · {display_bytes(item["bytes"])}</p>')
    if 4 in entry["families"] and "bat" not in files:
        stats.append(f'<p>Список превышает {BAT_LIMIT} строк для импорта BAT.</p>')
    if entry.get("dns_hosts"):
        stats.append('<p>Включены адреса из DNS-снимков. Они могут меняться и использоваться несколькими сайтами.</p>')
    anchors = "".join(f'<span class="route-alias" id="{h(alias, quote=True)}" aria-hidden="true"></span>'
                      for alias in entry.get("anchors", []))
    split = " split" if bat_parts else ""
    return (
        f'<li class="route" {attrs}><div class="summary">{anchors}<h2><a href="#{attributes["id"]}">{name}</a></h2>'
        f'<p>{h(entry["description"])}</p><details class="route-details"><summary>О файлах</summary>'
        f'{"".join(stats)}'
        f'<p>Изменено <time datetime="{entry["updated"]}">{entry["updated"]}</time></p>'
        f'</details></div><div class="actions{split}">{links}</div></li>'
    )


def render_page(template, manifest, region, base, repo, alternate=None, download_prefix=""):
    h = html.escape
    entries = [item for item in visible_cards(manifest["services"]) if item["region"] == region]
    entries.sort(key=lambda item: (item["name"].casefold(), item["slug"]))
    tabs = []
    for key, label in REGIONS.items():
        current = ' aria-current="page"' if key == region else ""
        tabs.append(f'<a class="tab" data-region="{key}" href="{base}{key}/"{current}>'
                    f'{label} <span>{manifest.get("visible_counts", manifest["counts"]).get(key, 0)}</span></a>')
    categories = "".join(f"<option>{h(name)}</option>" for name in sorted(
        {item["category"] for item in manifest["services"]}))
    providers = "".join(f'<option value="{h(kind, quote=True)}">{h(PROVIDERS.get(kind, kind))}</option>' for kind in sorted(
        {source["provider"] for item in entries for source in item["sources"]}))
    github = f'<a class="text-button" href="https://github.com/{repo}/tree/catalog-data">GitHub ↗</a>' if repo else ""
    by_id = {entry["id"]: entry for entry in manifest["services"]}
    moved = "".join(f'<p class="moved-target" id="{h(member["slug"], quote=True)}"><a '
                    f'href="{base}{group["region"]}/#{group["anchor"]}">{h(group["name"])}</a></p>'
                    for group in manifest["services"] if group["region"] != region
                    for card_id in group.get("members", []) if (member := by_id[card_id])["region"] == region)
    alternate_link = ''
    if alternate is not None:
        text, relative = alternate
        alternate_link = f'<a class="text-button" href="{h(base + relative, quote=True)}">{h(text)}</a>'
    return template.substitute(base=base, region=region, tabs="".join(tabs), categories=categories, providers=providers, github=github, alternate=alternate_link,
                               count=len(entries), moved=moved, rows="\n".join(row(item, base + download_prefix) for item in entries))


def verify(output, *, verified_subdirectory=None, additional_files=(), bat_limits=None):
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    if manifest["version"] != sha256(json_bytes(manifest["services"]))[:16]:
        raise ValueError("Общий манифест не соответствует версии")
    counts = dict(Counter(entry["region"] for entry in manifest["services"]))
    two_sources = manifest.get("source_policy") in TWO_SOURCE_POLICIES
    if counts != manifest["counts"] or (not two_sources and any(
        not required.issubset(entry["id"] for entry in manifest["services"] if entry["region"] == region)
        for region, required in REQUIRED_INITIAL.items()
    )):
        raise ValueError("Состав карточек в выпуске неполный")
    visible = dict(Counter(entry["region"] for entry in visible_cards(manifest["services"])))
    if manifest.get("visible_counts", visible) != visible:
        raise ValueError("Неверное количество видимых карточек")
    individual = {entry["id"]: entry for entry in manifest["services"] if not entry.get("members")}
    claimed = set()
    for entry in manifest["services"]:
        if not (members := entry.get("members")):
            continue
        if (len(members) < 2 or len(set(members)) != len(members) or not set(members) <= individual.keys()
                or claimed.intersection(members) or entry["anchor"] != individual[members[0]]["slug"]
                or entry["region"] != individual[members[0]]["region"]):
            raise ValueError("Неверные участники общей карточки")
        claimed.update(members)
    expected = {"manifest.json", "index.html", "style.css", "app.js", *LICENSES, ".nojekyll",
                "foreign/index.html", "russian/index.html", *additional_files}
    for entry in manifest["services"]:
        ripe_refs = [ref for ref in entry["sources"] if ref["provider"] == "ripestat"]
        allowed = {"rockblack", "impdomain"}
        if "ripestat_ipv6" in entry:
            ref = meta_ipv6_source(entry["id"], entry["ripestat_ipv6"])
            if ripe_refs != [ref] or entry["updated"] < entry["ripestat_ipv6"]["updated"]:
                raise ValueError("Метаданные RIPEstat не соответствуют снимку")
            allowed.add("ripestat")
        elif ripe_refs:
            raise ValueError("Для RIPEstat отсутствует снимок IPv6")
        if two_sources and (not entry["sources"] or any(ref["provider"] not in allowed for ref in entry["sources"])):
            raise ValueError(f'Карточка использует сторонний источник: {entry["id"]}')
        if (not entry["files"] or not set(entry["files"]) <= FORMATS.keys() or
                (not two_sources and entry["id"] in REQUIRED_INITIAL[entry["region"]] and
                 entry["files"].keys() != FORMATS.keys())):
            raise ValueError(f'Карточка без полного набора файлов: {entry["id"]}')
        loaded = {}
        for key, file in entry["files"].items():
            path = file["path"]
            parts = path.split("/")
            if (len(parts) != 3 or parts[0] != entry["region"] or parts[1] != entry["slug"]
                    or not parts[2].endswith(FORMATS[key][1]) or not STEM.fullmatch(parts[2][:-len(FORMATS[key][1])])):
                raise ValueError(f"Недопустимое имя файла выгрузки: {path}")
            content = (output / path).read_bytes()
            if len(content) != file["bytes"] or sha256(content) != file["sha256"]:
                raise ValueError(f"Контрольная сумма не совпала: {path}")
            loaded[key] = content
            expected.add(path)
        prefixes = loaded.get("ip", b"").decode("ascii").splitlines()
        if "ripestat_ipv6" in entry and not set(entry["ripestat_ipv6"]["prefixes"]).issubset(prefixes):
            raise ValueError("Снимок IPv6 RIPEstat отсутствует в выгрузке")
        rebuilt = file_bytes(prefixes, loaded.get("domains", b"").decode("ascii").splitlines(),
                             bat_limit=(bat_limits or {}).get(entry["id"], BAT_LIMIT))
        counts = record_counts(loaded)
        extras = entry.get("bat_parts", [])
        if entry.get("members") and counts["ipv4"] > BAT_LIMIT and not extras:
            raise ValueError("Не хватает частей BAT общего списка")
        if extras:
            split = split_bat_files(prefixes, entry.get("bat_priority", ()))
            if "bat" not in loaded or not split or len(extras) + 1 != len(split):
                raise ValueError("Некорректные части BAT")
            rebuilt["bat"] = split[0]
            bat_stem = entry["files"]["bat"]["path"].removesuffix(".bat")
            for index, (descriptor, expected_body) in enumerate(zip(extras, split[1:]), 2):
                path = f"{bat_stem}_part{index}.bat"
                if descriptor["path"] != path:
                    raise ValueError(f"Некорректное имя части BAT: {path}")
                body = (output / path).read_bytes()
                if body != expected_body or sha256(body) != descriptor["sha256"] or len(body) != descriptor["bytes"]:
                    raise ValueError(f"Часть BAT отличается: {path}")
                counts["bat"] += body.count(b"\n")
                expected.add(path)
        if rebuilt != loaded:
            raise ValueError(f'Выгрузки карточки отличаются: {entry["id"]}')
        if "records" in entry and entry["records"] != counts:
            raise ValueError(f'Счётчики карточки отличаются: {entry["id"]}')
    actual = {file.relative_to(output).as_posix() for file in output.rglob("*")
              if file.is_file() and file != output / ".git"
              and file.relative_to(output).parts[0] != verified_subdirectory}
    if actual != expected:
        raise ValueError("Состав публикации отличается от манифеста")
    return manifest


def build(data_path, output, web, repo="", *, alternate=None, bat_limits=None):
    data = load_catalog(data_path, bat_limits=bat_limits)
    if repo and not REPOSITORY.fullmatch(repo):
        raise ValueError("Имя GitHub-репозитория должно иметь вид owner/repo")
    if output.exists():
        raise FileExistsError(f"Каталог вывода уже существует: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".catalog-", dir=output.parent) as temp:
        staged = Path(temp) / "site"
        staged.mkdir()
        manifest = make_manifest(data, staged, bat_limits=bat_limits)
        (staged / "manifest.json").write_bytes(json_bytes(manifest))
        (staged / ".nojekyll").touch()
        for asset in ("style.css", "app.js", *LICENSES):
            shutil.copyfile(web / asset, staged / asset)
        template = Template((web / "page.html").read_text(encoding="utf-8"))
        for region in REGIONS:
            (staged / region / "index.html").write_text(
                render_page(template, manifest, region, "../", repo, alternate), encoding="utf-8")
        (staged / "index.html").write_text(
            render_page(template, manifest, "foreign", "./", repo, alternate), encoding="utf-8")
        verify(staged, bat_limits=bat_limits)
        os.rename(staged, output)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build")
    builder.add_argument("--data", type=Path, default=ROOT / "data" / "catalog.json")
    builder.add_argument("--output", type=Path, required=True)
    builder.add_argument("--repo", default="")
    verifier = commands.add_parser("verify")
    verifier.add_argument("output", type=Path)
    args = parser.parse_args()
    result = build(args.data, args.output, ROOT / "web", args.repo) if args.command == "build" else verify(args.output)
    print(json.dumps({"version": result["version"], "counts": result["counts"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
