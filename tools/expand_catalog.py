"""Join public provider snapshots into the standalone routing directory."""

import argparse
from collections import Counter, defaultdict
from datetime import date
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote, unquote, urlsplit
from xml.etree import ElementTree
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import catalog


ROCK = "https://raw.githubusercontent.com/RockBlack-VPN/ip-address/"
V2FLY = "https://raw.githubusercontent.com/v2fly/domain-list-community/"
BUNDLE = "https://raw.githubusercontent.com/robocyyp/ip-routes-ru/"
MOBILE = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/"
IPLIST = "https://beta.iplist.opencck.org/"
IPLIST_PRIMARY = "https://iplist.opencck.org/"
RUSSIA = "https://russia.iplist.opencck.org/?format=json"
IMP = "https://impdomain.com/sitemap.xml"
PINS = {"rockblack": "ea48594f9a3a9ab2df62d454f897b5f69c373ba2",
        "v2fly": "3b638b55da25c985a89e9e00fe124030dea87eab",
        "robocyyp": "c1ac0f4f4ca6e9060aa54bf1de0bc1e3d5a24230",
        "hxehex": "fad3653ebd4b212643774a4d10af3eb33838e4ff"}
EXCLUDED = {"facetime", "hornet"}
AGGREGATES = ("category-", "geolocation-", "tld-", "geoip-", "geosite-")
ALIASES = {
    "3dwarehouse": "warehouse", "3dwarehouse-sketchup": "warehouse", "3dwarehouse.sketchup.com": "warehouse",
    "aliexpress.ru": "aliexpress-ru", "chatgpt-openai": "chatgpt", "openai": "chatgpt",
    "twitter": "x", "x-twitter": "x", "telegramdesktop": "telegram", "playstation": "sonyplaystationnetwork",
    "psn": "sonyplaystationnetwork", "steampowered": "steam", "wildberries": "wb", "wildberries.ru": "wb",
    "sber": "sberbank", "tinkoff": "tbank", "ivi.ru": "ivi", "mvd.ru": "mvd", "мвд.рф": "mvd",
    "xn--b1aew.xn--p1ai": "mvd", "proton": "protonmail", "premiere": "premier", "mailru": "mail",
    "мособлеирц.рф": "mosobleirc", "xn--90aijkdmaud0d.xn--p1ai": "mosobleirc",
    "vk-vkplay": "vkplay", "vk-vkvideo": "vkvideo", "yandex-kinopoisk": "kinopoisk",
    "headhunter": "hh", "s7-airlines": "s7", "russia": "runet-routes", "www": "",
}
NAMES = {
    "adobe": "Adobe", "apple": "Apple", "avito": "Авито", "alfa": "Альфа-Банк", "alfabank": "Альфа-Банк",
    "amazon": "Amazon", "beeline": "Билайн", "bitrix24": "Битрикс24", "cbr": "Банк России",
    "cdek": "СДЭК", "cian": "Циан", "deepl": "DeepL", "github": "GitHub", "gitlab": "GitLab",
    "google": "Google", "google-ai": "Google AI", "habr": "Хабр", "hh": "HeadHunter", "imdb": "IMDb",
    "max": "MAX", "megafon": "МегаФон", "microsoft": "Microsoft", "mts": "МТС", "netcraze": "Netcraze",
    "notion": "Notion", "nvidia": "NVIDIA", "ozon": "Ozon", "pochta": "Почта России", "rt": "Ростелеком",
    "runet-routes": "Набор маршрутов Рунета", "rustore": "RuStore", "sberbank": "СберБанк", "steam": "Steam",
    "t2": "t2", "tbank": "Т-Банк", "vkplay": "VK Play", "vkvideo": "VK Видео", "vtb": "ВТБ",
    "wb": "Wildberries", "2gis": "2ГИС", "4pda": "4PDA", "cloudflare": "Cloudflare", "aws-eu-us": "AWS Europe / US",
}
CATEGORIES = {"adobe": "Программы", "amazon": "Облака и магазины", "apple": "Устройства и ПО", "google": "Интернет-сервисы",
              "microsoft": "Программы", "games": "Игры", "tools": "Инструменты", "anime": "Кино и сериалы",
              "hosting": "Хостинг", "socials": "Соцсети", "messengers": "Мессенджеры", "art": "Культура",
              "video": "Видео", "twitch": "Видео", "shop": "Магазины", "russia": "Российские сервисы"}
RU_TLDS = (".ru", ".su", ".xn--p1ai")
RU_NAMES = {"aniliberty", "anilibria", "animego", "boosty", "hdrezka", "lampa", "lostfilm", "mangalib",
            "netcraze", "nnmclub", "rutor", "wot"}


def key(value):
    text = value.casefold().removeprefix("www.")
    if text in ALIASES:
        return ALIASES[text]
    if "@" in text:
        left, right = text.split("@", 1)
        text = f"{left}-{right.split('.', 1)[0]}"
    elif "." in text and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", text):
        text = text.split(".", 1)[0]
    stem = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return ALIASES.get(stem, stem)


def hosts(values):
    valid = set()
    for raw in values:
        text = raw.removeprefix("*.")
        if text in ("", "localhost"):
            continue
        try:
            domain = catalog.canonical_domain(text)
        except ValueError:
            continue
        if not domain.endswith((".local", ".test", ".example", ".invalid", ".onion")):
            valid.add(domain)
    return valid


def nets(values):
    valid = set()
    for raw in values:
        try:
            valid.add(catalog.public_prefix(raw.strip()))
        except ValueError:
            continue
    return valid


def compact_domains(domains):
    result = []
    for domain in sorted(domains):
        parts = domain.split(".")
        if not any(".".join(parts[index:]) in domains for index in range(1, len(parts) - 1)):
            result.append(domain)
    return result


def source(provider, url, body):
    return {"provider": provider, "url": url, "sha256": catalog.sha256(body)}


def archive(path, name):
    result = {}
    with ZipFile(path / f"{name}.zip") as z:
        for item in z.infolist():
            root, _, file = item.filename.partition("/")
            if not root.endswith(PINS[name]) or not file or item.is_dir():
                continue
            if item.file_size <= 2 * 1024 * 1024:
                result[file] = z.read(item)
    return result


def group_routes(path, portal, base):
    inputs = defaultdict(lambda: {"domains": [], "cidr4": [], "cidr6": []})
    groups = {}
    refs = {}
    for part in ("domains", "cidr4", "cidr6"):
        body = (path / f"iplist-{portal}-{part}.txt").read_bytes()
        refs[part] = source("iplist", f"{base}?format=custom&data={part}&template=%7Bsite%7D%7C%7Bgroup%7D%7C%7Bdata%7D", body)
        for label, group, value in (line.split("|", 2) for line in body.decode("utf-8-sig").splitlines() if line):
            inputs[label][part].append(value)
            groups[label] = group
    return inputs, groups, refs


def rock_routes(files):
    entries = defaultdict(lambda: ([], []))
    for file, body in files.items():
        parts = file.split("/")
        if parts[0] not in {"Global", "RU-RU"} or len(parts) < 2:
            continue
        group = parts[0], parts[1] if len(parts) > 2 else Path(file).stem
        if file.lower().endswith(".bat"):
            entries[group][0].append((file, body))
        elif parts[-1].endswith(("_domain", "_domains")):
            entries[group][1].append((file, body))
    return entries


def geosite_rules(raw):
    lines = (line.split("#", 1)[0].strip().split() for line in raw.decode("utf-8-sig").splitlines())
    for parts in lines:
        if not parts or "@ads" in parts[1:]:
            continue
        token = parts[0]
        prefix, separator, value = token.partition(":")
        if not separator:
            yield "domain", token
        elif prefix in {"full", "domain", "include"} and value:
            yield prefix, value


def geosite_hosts(data, name):
    found = set()
    pending = [name]
    seen = set()
    while pending:
        part = pending.pop()
        if part in seen or part not in data or (part != name and part.startswith(AGGREGATES)):
            continue
        seen.add(part)
        for kind, value in geosite_rules(data[part]):
            if kind == "include":
                pending.append(value)
            else:
                found.add(value)
    return hosts(found)


def combine(baseline, root, today):
    originals = {item["slug"] for item in baseline["services"]}
    added = {}
    counts = defaultdict(Counter)

    def add(label, region, provider, domains, prefixes, refs, group="", title=None, description=None):
        service = key(label)
        if not service or service in EXCLUDED or not catalog.SLUG.fullmatch(service):
            counts[provider]["excluded"] += 1
            return
        if service in originals:
            counts[provider]["baseline"] += 1
            return
        if not domains and not prefixes:
            counts[provider]["empty"] += 1
            return
        counts[provider]["merged" if service in added else "new"] += 1
        if service in RU_NAMES:
            region = "russian"
        item = added.setdefault(service, {"id": f"feed-{service}", "slug": service, "stem": service,
                                          "region": region, "name": title or NAMES.get(service, label),
                                          "category": CATEGORIES.get(group, "Сетевые сервисы"), "updated": today,
                                          "aliases": set(), "domains": set(), "prefixes": set(), "sources": [],
                                          "description": description, "watch": []})
        item["aliases"].add(label)
        item["domains"].update(domains)
        item["prefixes"].update(prefixes)
        item["sources"].extend(refs)

    russian = (root / "iplist-russia.txt").read_bytes()
    for label, entry in sorted(json.loads(russian).items()):
        add(label, "russian", "iplist", hosts(entry["domains"]), nets(entry["cidr4"] + entry["cidr6"]),
            [source("iplist", RUSSIA, russian)], entry["group"])

    for portal, base in (("primary", IPLIST_PRIMARY), ("main", IPLIST)):
        iplist, groups, references = group_routes(root, portal, base)
        for label, entry in sorted(iplist.items()):
            region = "russian" if label.endswith(RU_TLDS) else "foreign"
            refs = [references[part] for part in entry if entry[part]]
            add(label, region, "iplist", hosts(entry["domains"]), nets(entry["cidr4"] + entry["cidr6"]), refs, groups[label])

    for (folder, label), (bat, domain) in sorted(rock_routes(archive(root, "rockblack")).items()):
        if (folder, label) in {("Global", "Rutracker"), ("Global", "Ubiquiti")}:
            continue
        addresses = set()
        found = set()
        refs = []
        for file, body in bat + domain:
            if (file, body) in bat:
                try:
                    addresses.update(catalog.public_only(catalog.parse_bat(body)))
                except ValueError:
                    continue
            else:
                found.update(hosts(body.decode("utf-8-sig", errors="replace").splitlines()))
            refs.append(source("rockblack", ROCK + PINS["rockblack"] + "/" + quote(file), body))
        found.update(hosts((label,)) if "." in label else ())
        region = "russian" if folder == "RU-RU" else "foreign"
        add(label, region, "rockblack", found, addresses, refs)

    bundle = archive(root, "robocyyp")["routes.bat"]
    add("runet-routes", "russian", "robocyyp", set(), catalog.public_only(catalog.parse_bat(bundle)),
        [source("robocyyp", BUNDLE + PINS["robocyyp"] + "/routes.bat", bundle)], "russia",
        description="Набор IPv4-маршрутов российских сервисов по каталогу IP Routes RU.")

    mobile_domains = (root / "hxehex-whitelist.txt").read_bytes()
    mobile_cidr = (root / "hxehex-cidrwhitelist.txt").read_bytes()
    add("ru-mobile-whitelist", "russian", "hxehex", hosts(mobile_domains.decode("utf-8-sig").splitlines()),
        nets(mobile_cidr.decode("utf-8-sig").splitlines()),
        [source("hxehex", MOBILE + PINS["hxehex"] + "/" + name, body)
         for name, body in (("whitelist.txt", mobile_domains), ("cidrwhitelist.txt", mobile_cidr))], "russia",
        title="Список мобильного интернета РФ",
        description="Сводный список доменов и сетей проекта Russia Mobile Internet Whitelist.")

    v2 = {name[5:]: body for name, body in archive(root, "v2fly").items() if name.startswith("data/")}
    for label, body in sorted(v2.items()):
        if label.startswith(AGGREGATES) or label.endswith(("-ads", "-ads-all", "-category")) or label in {"cn", "private", "geosite", "ru"}:
            counts["v2fly"]["aggregate"] += 1
            continue
        domains = geosite_hosts(v2, label)
        region = "russian" if domains and all(host.endswith(RU_TLDS) for host in domains) else "foreign"
        add(label, region, "v2fly", domains, set(),
            [source("v2fly", V2FLY + PINS["v2fly"] + "/data/" + quote(label), body)])

    directory = (root / "impdomain-sitemap.txt").read_bytes()
    for node in ElementTree.fromstring(directory).iterfind(".//{*}loc"):
        address = urlsplit(node.text or "")
        if address.netloc != "impdomain.com" or not address.path.startswith("/services/"):
            continue
        label = unquote(address.path.removeprefix("/services/")).strip("/")
        domains = hosts((label,))
        if not domains:
            counts["impdomain"]["empty"] += 1
            continue
        canonical = next(iter(domains))
        region = "russian" if canonical.endswith(RU_TLDS) else "foreign"
        add(label, region, "impdomain", domains, set(), [source("impdomain", IMP, directory)])

    for record in added.values():
        if not catalog.SLUG.fullmatch(record["id"]):
            record["id"] = "feed-" + catalog.sha256(record["slug"].encode())[:24]
        record["aliases"] = sorted(record["aliases"] - {record["name"]})
        record["domains"] = compact_domains(record["domains"])
        buckets = defaultdict(list)
        for network in record["prefixes"]:
            buckets[network.supernet(new_prefix=16 if network.version == 4 else 32)].append(network)
        collapsed = [net for bucket in buckets.values() for net in ipaddress.collapse_addresses(bucket)]
        record["prefixes"] = [str(net) for net in catalog.canonical_networks(collapsed)]
        if not record["domains"] and not record["prefixes"]:
            continue
        record["sources"] = list({(item["url"], item["sha256"]): item for item in record["sources"]}.values())
        sample = ", ".join(record["domains"][:2])
        record["description"] = record["description"] or (sample if sample else "IPv4-маршруты по данным источника.")
        baseline["services"].append(record)
        baseline["approved_roster"][record["region"]].append(record["id"])
    for section in baseline["approved_roster"].values():
        section.sort()
    return catalog.validate(baseline), counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, required=True)
    parser.add_argument("--snapshots", type=Path, required=True)
    parser.add_argument("--date", required=True, type=date.fromisoformat)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result, counts = combine(catalog.load_catalog(args.seed), args.snapshots, args.date.isoformat())
    args.output.write_bytes(catalog.json_bytes(result))
    print(json.dumps({"cards": len(result["services"]), "providers": counts}))


if __name__ == "__main__":
    main()
