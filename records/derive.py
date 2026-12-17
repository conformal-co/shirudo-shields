#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""Derive the `affected` entries of cves.json that no feed the builder reads has.

    records/derive.py            rewrite them in records/cves.json
    records/derive.py --check    exit 1 when cves.json differs from the sources

shirudo-agent's records builder reads OSV.dev, Ubuntu's VEX, Debian's
tracker and Red Hat's VEX. Some packages are only described elsewhere:

- WordPress core: OSV.dev has it only as Bitnami's package, an ecosystem
  the builder does not read. Bitnami's wordpress is upstream WordPress
  under upstream's version numbers, so its ranges are WordPress's, for
  the purl the inventory writes for a WordPress install
  (pkg:generic/wordpress).
- Apache Axis 1.x: no advisory database has a Maven entry; the CNA's CVE
  record (CVE JSON 5) names the Maven packages and their versions.
- Django REST framework: Canonical lists the fixes in the Ubuntu Pro
  entries. The source package and Debian version identify an installed
  build whether or not a subscription delivered it.
- PHP: the PHP Group lists release branches rather than the generic
  PHP identity used by the inventory. For the retired PHP 8.1 line, use
  only reviewed versions in the shield's source list and verify the
  upstream advisory. Supported distro packages come from distro feeds.

Each entry is converted from the source as it is, names the URL it was
read from (database_specific.urls), and the CVE's `modified` is the
newest of its sources' own times, so the same sources give the same
bytes. Nothing here is written by hand: change SOURCES, run this, run the
builder, and review both diffs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SPEC = HERE / "cves.json"
OSV = "https://api.osv.dev/v1/vulns/"
CVE5 = "https://cveawg.mitre.org/api/cve/"
PHP_ADVISORIES = "https://api.github.com/repos/php/php-src/security-advisories/"
PHP_SOURCES = HERE.parent / "shields" / "CVE-2026-109618-php2shell" / "sources.json"

# cve id -> where its entries come from.
#   osv:   an OSV record id; take its entries of `ecosystem`/`name` as `purl`
#   php:   PHP Group release intervals, plus the 8.1 targets of the named advisory
#   cve5:  the CNA's CVE record; take its entries with a packageURL of a type in `types`
SOURCES: dict[str, list[dict[str, Any]]] = {
    "CVE-2026-109618": [{"php": "CVE-2026-109618", "php81": "GHSA-w8hw-w9fx-j79w"}],
    "CVE-2026-109619": [{"php": "CVE-2026-109619", "php81": "GHSA-6wmf-4rv5-p3rp"}],
    "CVE-2026-129182": [{"php": "CVE-2026-129182"}],
    "CVE-2026-114136": [
        {"osv": "UBUNTU-CVE-2026-114136", "ecosystem": f"Ubuntu:Pro:{release}:LTS",
         "name": "djangorestframework", "purl": f"pkg:deb/ubuntu/djangorestframework?distro=ubuntu-{release}"}
        for release in ("24.04", "26.04")
    ],
    "CVE-2026-119977": [{"osv": "BIT-wordpress-2026-119977", "ecosystem": "Bitnami", "name": "wordpress",
                         "purl": "pkg:generic/wordpress"}],
    "CVE-2026-90436": [{"cve5": "CVE-2026-90436", "types": {"maven": "maven"}}],
}


class Refused(RuntimeError):
    pass


def fetch(url: str) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "shirudo-shields-records"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        if resp.status != 200:
            raise Refused(f"{url}: HTTP {resp.status}")
        return json.loads(resp.read(16 << 20))


def rfc3339(t: str) -> str:
    """2026-11-17T13:41:19.248442594Z -> 2026-11-17T13:41:19Z"""
    t = t.strip()
    if len(t) < 19 or t[10] != "T":
        raise Refused(f"{t!r} is not a time")
    return t[:19] + "Z"


def php81(cve: str, advisory: str) -> tuple[dict[str, Any], str, str]:
    """Project mappings for the retired stream, never an open distro range."""
    url = PHP_ADVISORIES + advisory
    doc = fetch(url)
    link = "https://github.com/php/php-src/security/advisories/" + advisory
    if (doc.get("cve_id") != cve or doc.get("state") != "published" or doc.get("withdrawn_at")
            or doc.get("html_url") != link or not any(
                p.get("package") == {"ecosystem": "php", "name": "php-src"}
                and p.get("vulnerable_version_range") == "< 8.2.35" and p.get("patched_versions") == "8.2.35"
                for p in doc.get("vulnerabilities") or [])):
        raise Refused(f"{url}: recheck the retired PHP 8.1 release list for {cve}")

    sources = json.loads(PHP_SOURCES.read_text(encoding="utf-8"))["sources"]

    def selected(name: str) -> list[dict[str, Any]]:
        return [r for r in sources[name] if r["version"].startswith("8.1.") and cve in r["vulnerable_to"]]

    if {r["version"].partition("-")[0] for r in selected("docker")} != {"8.1.34"}:
        raise Refused(f"{cve}: recheck the PHP 8.1 images")
    rpms = {r["version"]: r["packages"]["php"]["url"] for r in selected("rhel-9")}
    if len(rpms) != 4 or not all(u.startswith("https://cdn-ubi.redhat.com/") for u in rpms.values()):
        raise Refused(f"{cve}: review the PHP 8.1 UBI packages and release cases")
    entry = {
        "package": {"purl": "pkg:rpm/redhat/php?distro=rhel-9"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": v}, {"last_affected": v}]}
                   for v in sorted(rpms)],
        "database_specific": {"urls": [link] + [rpms[v] for v in sorted(rpms)]},
    }
    return entry, link, rfc3339(doc["updated_at"])


def from_php(cve: str, src: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """Translate the PHP Group's explicit release lines into disjoint intervals."""
    url = CVE5 + src["php"]
    doc = fetch(url)
    meta = doc.get("cveMetadata") or {}
    if meta.get("cveId") != cve or meta.get("state") != "PUBLISHED":
        raise Refused(f"{url}: expected the published record of {cve}")
    products = doc["containers"]["cna"]["affected"]
    if len(products) != 1 or (products[0].get("vendor"), products[0].get("product"),
                              products[0].get("defaultStatus")) != ("PHP Group", "PHP", "unaffected"):
        raise Refused(f"{url}: expected the PHP Group's PHP release lines")
    lines: dict[tuple[int, int], tuple[str, str]] = {}
    for v in products[0].get("versions") or []:
        # A wildcard on the left means the first release of that minor.
        first = re.fullmatch(r"(\d+)\.(\d+)\.(\*|\d+)", v.get("version", ""))
        last = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", v.get("lessThan", ""))
        if (not first or not last or first.groups()[:2] != last.groups()[:2]
                or v.get("status") != "affected" or v.get("versionType") != "semver"
                or "changes" in v or "lessThanOrEqual" in v):
            raise Refused(f"{url}: unsupported PHP release interval {v!r}")
        line = int(first[1]), int(first[2])
        patch = 0 if first[3] == "*" else int(first[3])
        if line in lines or patch >= int(last[3]):
            raise Refused(f"{url}: repeated or empty PHP release interval {v!r}")
        lines[line] = (f"{line[0]}.{line[1]}.{patch}", last[0])
    if not lines:
        raise Refused(f"{url}: no affected PHP release lines")
    events = []
    urls = [url]
    entries = []
    modified = rfc3339(meta["dateUpdated"])
    if "php81" in src:
        if min(lines) != (8, 2) or lines[(8, 2)] != ("8.2.0", "8.2.35"):
            raise Refused(f"{url}: review the 8.1 exception against the new PHP release lines")
        ubi, link, updated = php81(cve, src["php81"])
        events += [{"introduced": "8.1.34"}, {"last_affected": "8.1.34"}]
        urls += [link, "https://www.php.net/eol.php"]
        entries.append(ubi)
        modified = max(modified, updated)
    for line in sorted(lines):
        start, end = lines[line]
        events += [{"introduced": start}, {"fixed": end}]
    entry = {"package": {"purl": "pkg:generic/php"}, "ranges": [{"type": "ECOSYSTEM", "events": events}],
             "database_specific": {"urls": urls}}
    return [entry, *entries], modified


def from_osv(cve: str, src: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    url = OSV + src["osv"]
    doc = fetch(url)
    # Canonical identifies the CVE by its upstream field, not by alias.
    canonical = doc.get("id") == "UBUNTU-" + cve and cve in (doc.get("upstream") or [])
    if (doc.get("withdrawn") or doc.get("id") != src["osv"]
            or (cve not in (doc.get("aliases") or []) and doc.get("id") != cve and not canonical)):
        raise Refused(f"{url} is not a current record of {cve}")
    out = []
    for a in doc.get("affected") or []:
        pkg = a.get("package") or {}
        if (pkg.get("ecosystem"), pkg.get("name")) != (src["ecosystem"], src["name"]):
            continue
        ranges = []
        for r in a.get("ranges") or []:
            if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            events = [{k: v} for e in r.get("events") or [] for k, v in e.items()
                      if k in ("introduced", "fixed", "last_affected")]
            if events:
                ranges.append({"type": "ECOSYSTEM", "events": events})
        if not ranges:
            raise Refused(f"{url}: {src['ecosystem']}/{src['name']} has no version ranges")
        out.append({"package": {"purl": src["purl"]}, "ranges": ranges,
                    "database_specific": {"urls": [url]}})
    if not out:
        raise Refused(f"{url}: nothing about {src['ecosystem']}/{src['name']}")
    return out, rfc3339(doc["modified"])


def from_cve5(cve: str, src: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    url = CVE5 + src["cve5"]
    doc = fetch(url)
    if (doc.get("cveMetadata") or {}).get("cveId") != cve:
        raise Refused(f"{url} is not the record of {cve}")
    out = []
    for a in ((doc.get("containers") or {}).get("cna") or {}).get("affected") or []:
        purl = a.get("packageURL") or ""
        typ = purl.removeprefix("pkg:").split("/", 1)[0] if purl.startswith("pkg:") else ""
        if typ not in src["types"]:
            continue
        events: list[dict[str, str]] = []
        for v in a.get("versions") or []:
            if v.get("versionType") != src["types"][typ]:
                raise Refused(f"{url}: {purl}: version type {v.get('versionType')!r}")
            if v.get("status") != "affected":
                raise Refused(f"{url}: {purl}: a version of status {v.get('status')!r} is not converted")
            if "lessThan" in v:
                events += [{"introduced": v["version"]}, {"fixed": v["lessThan"]}]
            elif "lessThanOrEqual" in v:
                events += [{"introduced": v["version"]}, {"last_affected": v["lessThanOrEqual"]}]
            else:
                events += [{"introduced": v["version"]}, {"last_affected": v["version"]}]
        entry: dict[str, Any] = {"package": {"purl": purl}}
        default = a.get("defaultStatus", "unknown")
        if default == "affected":
            pass  # every version: the ones listed and the ones not
        elif default in ("unaffected", "unknown") and events:
            entry["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
        else:
            raise Refused(f"{url}: {purl}: no affected versions")
        entry["database_specific"] = {"urls": [url]}
        out.append(entry)
    if not out:
        raise Refused(f"{url}: no package of type {', '.join(src['types'])}")
    return out, rfc3339(doc["cveMetadata"]["dateUpdated"])


def derive() -> dict[str, Any]:
    spec = json.loads(SPEC.read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in spec["cves"]}
    for cve, sources in sorted(SOURCES.items()):
        if cve not in by_id:
            raise Refused(f"{cve} is not in {SPEC.name}")
        affected, times = [], []
        for src in sources:
            if "php" in src:
                got, t = from_php(cve, src)
            elif "osv" in src:
                got, t = from_osv(cve, src)
            else:
                got, t = from_cve5(cve, src)
            affected += got
            times.append(t)
        by_id[cve]["affected"] = affected
        by_id[cve]["modified"] = max(times)
    return spec


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare with cves.json, write nothing")
    args = parser.parse_args(argv)
    try:
        text = json.dumps(derive(), indent=1, ensure_ascii=False) + "\n"
    except (Refused, OSError, ValueError, KeyError) as e:
        print(f"derive: {e}", file=sys.stderr)
        return 1
    if args.check:
        same = SPEC.read_text(encoding="utf-8") == text
        print("derive: cves.json matches its sources" if same else "derive: cves.json differs from its sources")
        return 0 if same else 1
    SPEC.write_text(text, encoding="utf-8")
    print(f"derive: wrote {SPEC.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
