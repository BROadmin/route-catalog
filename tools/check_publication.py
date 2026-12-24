"""Compare both public trees and export the exact before/after BAT fixture."""
import hashlib
import ipaddress
import json
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import catalog


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(tree, ref):
    path = (tree / ref["path"]).resolve()
    require(path.is_relative_to(tree.resolve()), path)
    body = path.read_bytes()
    require(len(body) == ref["bytes"] and hashlib.sha256(body).hexdigest() == ref["sha256"], path)
    return body


def inspect(tree, edition, archive=None):
    raw = (tree / "manifest.json").read_bytes()
    if archive:
        require(len(raw) <= 6 << 20, "BROray manifest exceeds 6 MiB")
        archive.writestr(edition + "/manifest.json", raw)
    rows = json.loads(raw)["services"]
    result = {}
    counts = dict(files=0, bat=0, ipv4=0, ipv6=0, multipart=0)
    for row in rows:
        key = row["id"]
        require(key not in result, key)
        group = row["files"]
        refs = ([group["bat"]] if "bat" in group else []) + row.get("bat_parts", [])
        for variant in [None] + ([row["multipart"]] if row.get("multipart") else []):
            if variant:
                refs = variant["parts"]
                group = variant
                counts["multipart"] += 1
            nets = set()
            if "ip" in group:
                lines = read(tree, group["ip"]).decode("ascii").splitlines()
                nets = set(map(ipaddress.ip_network, lines))
                require(len(lines) == len(nets), key + " duplicate IP")
                counts["files"] += 1
            routes = set()
            for ref in refs:
                body = read(tree, ref)
                parsed = catalog.parse_bat(body)
                require(len(parsed) == len(body.splitlines()) == ref.get("routes", len(parsed))
                        and not routes.intersection(parsed), key + " invalid BAT")
                routes.update(parsed)
                counts["files"] += 1
                counts["bat"] += 1
                if archive and (variant or not row.get("multipart")) and key in APPROVED:
                    archive.writestr(edition + "/" + ref["path"], body)
            require(routes == {n for n in nets if n.version == 4}, key + " BAT/IP mismatch")
            if variant:
                require(result[key] <= nets and len(routes) == group["routes"], key + " incomplete multipart")
            result[key] = nets
        counts["ipv4"] += len(routes)
        counts["ipv6"] += len(nets) - len(routes)
    print(edition, tree, len(rows), counts, flush=True)
    return result


APPROVED = frozenset().union(*catalog.REQUIRED_INITIAL.values())


def check(before, after, output):
    require(len(APPROVED) == 70, "roster")
    with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as archive:
        old = inspect(before, "before", archive)
        new = inspect(after, "after", archive)
    site = inspect(after / "expanded", "after")
    previous = inspect(before / "expanded", "before")
    for a, b in ((old, new), (previous, site)):
        require(APPROVED <= a.keys() <= b.keys(), "missing cards")
        for key in a:
            missing = a[key] - b[key]
            if key.startswith("bundle-"):
                missing = catalog.additional_networks(b[key], missing)
            require(not missing, f"{key} lost {len(missing)} prefixes {list(missing)[:3]}")
    for key in sorted(APPROVED):
        missing = catalog.additional_networks(new[key], site[key])
        require(not missing, f"{key} missing site coverage {missing[:3]}")
        print(key, len(old[key]), len(new[key]), len(site[key] - new[key]))
    print("70 / 70 coverage PASS")


if __name__ == "__main__":
    check(*map(Path, sys.argv[1:]))
