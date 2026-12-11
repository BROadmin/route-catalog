"""Build the compatible BROray catalog together with expanded manual downloads."""

import argparse
import json
import os
from pathlib import Path
from string import Template
import tempfile

import catalog


PROFILE = catalog.ROOT / "data/broray-app-profile.json"
EXPANDED = "expanded"
PARTS_ROOT = "multipart"
MAX_APP_PARTS = 32
MAX_APP_MULTIPART_ROUTES = 10000
# BROray parses this collection before creating native routes. Manual Keenetic
# downloads in /expanded/ continue to use separate files with at most 1024 rows.
APP_BAT_LIMITS = {"netflix": 10000}


def multipart_files(row):
    """Return compatible, full-set descriptors and their exact payloads."""
    spec = row.get("multipart")
    if spec is None:
        return None, {}
    limit = spec["part_limit"]
    if type(limit) is not int or not 1 <= limit <= catalog.BAT_LIMIT:
        raise ValueError(f'Некорректный лимит части BAT: {row["id"]}')
    networks = catalog.canonical_networks(spec["prefixes"])
    ipv4 = [net for net in networks if net.version == 4]
    lines = catalog.bat_lines(ipv4)
    if not limit < len(lines) <= MAX_APP_MULTIPART_ROUTES:
        raise ValueError(f'Некорректный размер комплекта BAT: {row["id"]}')
    parts = []
    payloads = {}
    stem = row["files"]["bat"]["path"].removesuffix(".bat")
    for start in range(0, len(lines), limit):
        segment = lines[start:start + limit]
        path = f"{PARTS_ROOT}/{stem}_part{len(parts) + 1}.bat"
        body = "".join(segment).encode("ascii")
        parts.append({"path": path, "bytes": len(body), "sha256": catalog.sha256(body), "routes": len(segment)})
        payloads[path] = body
    if len(parts) > MAX_APP_PARTS:
        raise ValueError(f'Слишком много частей BAT: {row["id"]}')
    ip = f'{PARTS_ROOT}/{row["files"]["ip"]["path"]}'
    ip_body = "".join(f"{net}\n" for net in networks).encode("ascii")
    if len(ip_body) > 64 * 1024:
        raise ValueError(f'Слишком большой IP TXT комплекта: {row["id"]}')
    payloads[ip] = ip_body
    normalized = "".join(f"{net}\n" for net in sorted(map(str, ipv4))).encode("ascii")
    return {"parts": parts, "routes": len(ipv4), "contentSha256": catalog.sha256(normalized),
            "ip": {"path": ip, "bytes": len(ip_body), "sha256": catalog.sha256(ip_body)}}, payloads


def approved_profile(path):
    profile = json.loads(path.read_bytes())
    if profile["schema"] != 1:
        raise ValueError("Неподдерживаемая версия каталога для BROray")
    rows = {row["id"]: row for row in profile["services"]}
    required = frozenset().union(*catalog.REQUIRED_INITIAL.values())
    if len(profile["services"]) != len(required) or set(rows) != required:
        raise ValueError("Состав встроенных карточек BROray неполон")
    for row in rows.values():
        if row["id"] not in catalog.REQUIRED_INITIAL[row["region"]]:
            raise ValueError(f'Неверный раздел карточки BROray {row["id"]}')
        contents = catalog.file_bytes(row["prefixes"], row["domains"],
                                      bat_limit=APP_BAT_LIMITS.get(row["id"], catalog.BAT_LIMIT))
        if set(contents) != set(row["files"]) or set(contents) != set(catalog.FORMATS):
            raise ValueError(f'Неполная карточка BROray {row["id"]}')
        multipart_files(row)
        if len({ref["provider"] for ref in row["sources"]}) < 2:
            raise ValueError(f'Недостаточно источников для {row["id"]}')
        for kind, body in contents.items():
            ref = row["files"][kind]
            if ref["sha256"] != catalog.sha256(body) or ref["bytes"] != len(body):
                raise ValueError(f'Содержимое карточки BROray изменилось {row["id"]}')
    return rows


def project(data, profile):
    result = []
    for row in data["services"]:
        curated = profile.get(row["id"])
        if curated is None:
            result.append(row)
            continue
        if row["region"] != curated["region"] or row["slug"] != curated["slug"]:
            raise ValueError(f'Путь карточки BROray изменился {row["id"]}')
        for kind, ref in curated["files"].items():
            if catalog.relative_path(row, catalog.FORMATS[kind][1]) != ref["path"]:
                raise ValueError(f'Имя выгрузки BROray изменилось {row["id"]}')
        scoped = {**row, **{key: curated[key] for key in ("prefixes", "domains", "sources", "updated")}}
        for field in ("dns_prefixes", "dns_hosts", "split_bat", "bat_priority", "unlisted"):
            scoped.pop(field, None)
        result.append(scoped)
    return {key: value for key, value in {**data, "services": result}.items() if key != "source_policy"}


def verify_app_manifest(manifest, profile, meta_ipv6=None):
    rows = [row for row in manifest["services"] if row["id"] in profile]
    scoped = {row["id"]: row for row in rows}
    if set(scoped) != set(profile) or len(scoped) != len(rows):
        raise ValueError("Публикация не содержит ровно 70 утверждённых карточек BROray")
    for card_id, expected in profile.items():
        row = scoped[card_id]
        if card_id == "meta":
            if row.get("ripestat_ipv6") != meta_ipv6:
                raise ValueError("Снимки IPv6 Meta в двух каталогах отличаются")
            if meta_ipv6 is not None:
                expected = catalog.with_meta_ipv6(expected, meta_ipv6)
                ip = catalog.file_bytes(expected["prefixes"], expected["domains"])["ip"]
                expected["files"] = {**expected["files"],
                                     "ip": {**expected["files"]["ip"], "bytes": len(ip), "sha256": catalog.sha256(ip)}}
        if any(row[key] != expected[key] for key in ("slug", "region", "updated", "sources")):
            raise ValueError(f"Манифест изменяет описание карточки BROray {card_id}")
        files = {kind: {key: ref[key] for key in ("path", "bytes", "sha256")}
                 for kind, ref in row["files"].items()}
        if files != expected["files"] or row.get("bat_parts") or row.get("multipart") != multipart_files(expected)[0]:
            raise ValueError(f"Манифест изменяет выгрузку BROray {card_id}")


def verify(output, profile_path=PROFILE):
    profile = approved_profile(profile_path)
    expanded = output / EXPANDED
    if not expanded.is_dir() or expanded.is_symlink():
        raise ValueError("Публикация не содержит расширенный каталог")
    manual = catalog.verify(expanded)
    additional_files = set()
    for row in profile.values():
        for path, body in multipart_files(row)[1].items():
            if (output / path).read_bytes() != body:
                raise ValueError(f'Содержимое комплекта BAT изменилось: {path}')
            additional_files.add(path)
    app = catalog.verify(output, verified_subdirectory=EXPANDED, additional_files=additional_files,
                         bat_limits=APP_BAT_LIMITS)
    meta = next((row for row in manual["services"] if row["id"] == "meta"), {})
    verify_app_manifest(app, profile, meta.get("ripestat_ipv6"))
    return {"app": app, "expanded": manual}


def build(data_path, output, web, repo="", profile_path=PROFILE):
    if output.exists():
        raise FileExistsError(f"Каталог вывода уже существует: {output}")
    data = catalog.load_catalog(data_path)
    profile = approved_profile(profile_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".public-", dir=output.parent) as temp:
        temp = Path(temp)
        app_data = temp / "app.json"
        app_data.write_bytes(catalog.json_bytes(project(data, profile)))
        expanded_data = temp / "expanded.json"
        expanded_data.write_bytes(catalog.json_bytes(data))
        staged = temp / "site"
        current_only = data.get("source_policy") in catalog.TWO_SOURCE_POLICIES
        app_manifest = catalog.build(app_data, staged, web, repo,
                                     alternate=None if current_only else ("Расширенный каталог", "expanded/"),
                                     bat_limits=APP_BAT_LIMITS)
        if any(row.get("multipart") for row in profile.values()):
            for row in app_manifest["services"]:
                if row["id"] not in profile:
                    continue
                descriptor, payloads = multipart_files(profile[row["id"]])
                if descriptor is None:
                    continue
                row["multipart"] = descriptor
                for path, body in payloads.items():
                    destination = staged / path
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(body)
            app_manifest["version"] = catalog.sha256(catalog.json_bytes(app_manifest["services"]))[:16]
            (staged / "manifest.json").write_bytes(catalog.json_bytes(app_manifest))
        current = catalog.build(expanded_data, staged / EXPANDED, web, repo,
                                alternate=None if current_only else ("Проверенные маршруты BROray", "../"))
        if current_only:
            template = Template((web / "page.html").read_text(encoding="utf-8"))
            for path, region, base in (("index.html", "foreign", "./"),
                                       ("foreign/index.html", "foreign", "../"),
                                       ("russian/index.html", "russian", "../")):
                page = catalog.render_page(template, current, region, base, repo, download_prefix=f"{EXPANDED}/")
                (staged / path).write_text(page, encoding="utf-8")
        manifests = verify(staged, profile_path)
        os.rename(staged, output)
    return manifests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build")
    builder.add_argument("--data", type=Path, default=catalog.ROOT / "data/catalog.json")
    builder.add_argument("--output", type=Path, required=True)
    builder.add_argument("--repo", default="")
    verifier = commands.add_parser("verify")
    verifier.add_argument("output", type=Path)
    args = parser.parse_args()
    result = (build(args.data, args.output, catalog.ROOT / "web", args.repo)
              if args.command == "build" else verify(args.output))
    print(json.dumps({key: manifest["version"] for key, manifest in result.items()}))


if __name__ == "__main__":
    main()
