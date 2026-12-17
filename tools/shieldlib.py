# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""Helpers shared by the tools: packages and their builds, staging a build, the display catalog and the README table.

    python3 tools/shieldlib.py binds-doc <package dir> [<variant>]

prints the binds_to document of a build (the first build without a
variant), the one the staging step writes as binds_to.json and appends to
a runtime patch: what the loader tests use.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
# Where packages live, by kind of package.
PACKAGE_ROOTS = ("shields", "runtimes", "support")
VENDOR = ROOT / "vendor"
SCHEMA = ROOT / "schema" / "shield.schema.json"
DISTROS = ROOT / "schema" / "distros.json"
REGISTRY = ROOT / "catalog" / "shield-registry.json"
README = ROOT / "README.md"
DLOCK = ROOT / "tools" / "dlock"
SHIELD_DIR = re.compile(r"^(CVE-\d{4}-\d{4,})-([a-z0-9][a-z0-9-]*)$")
# Program sections the Shirudo stock-kernel port attaches.
ATTACH_EXACT = {"cgroup_skb/ingress", "cgroup_skb/egress", "netfilter"}
ATTACH_PREFIXES = ("lsm/", "lsm.s/", "fentry/", "fentry.s/", "fexit/", "fexit.s/", "tp_btf/",
                   "fmod_ret/", "fmod_ret.s/", "kprobe/", "kretprobe/", "uprobe/", "uprobe.s/",
                   "uretprobe/", "uretprobe.s/", "xdp/")
# Sections of a package's README.md, in this order.
README_SECTIONS = ["How it works", "What breaks", "Not covered", "Builds", "Install", "References"]
TABLE_BEGIN = "<!-- shields:table:begin -->"
TABLE_END = "<!-- shields:table:end -->"
BINDS_SCHEMA = "shirudo-binds-to/1"
# An audit build's document: /1 with "mode": "audit". A loader without an
# audit mode refuses /2, so it leaves an audit build out rather than
# enforce it; an enforce build keeps /1, the bytes it was published with.
BINDS_SCHEMA_MODE = "shirudo-binds-to/2"
# The runtimes whose patches the loaders apply, each with an audit twin.
RUNTIMES = ("python", "node", "php", "java")
# How a runtime patch carries its binds_to document: the last line of its source.
BINDS_LINE = {"python": "# shirudo-binds-to: ", "node": "// shirudo-binds-to: "}
# shield.toml arch -> OCI platform architecture.
OCI_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}
# Directories of a package that are not part of what a build packages.
NOT_STAGED = {"test", "tests", "node_modules", "out", "build", "__pycache__"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def package_dirs() -> list[Path]:
    """Every directory with a shield.toml one level below a package root."""
    out = []
    for root in PACKAGE_ROOTS:
        base = ROOT / root
        if base.is_dir():
            out += [p for p in base.iterdir() if p.is_dir() and (p / "shield.toml").is_file()]
    return sorted(out, key=lambda p: p.relative_to(ROOT).as_posix())


# Kept for the tools that still say shields.
shield_dirs = package_dirs


def load_packages() -> list[tuple[Path, dict[str, Any]]]:
    return [(d, load_toml(d / "shield.toml")) for d in package_dirs()]


load_shields = load_packages


def load_distros() -> dict[str, Any]:
    return json.loads(DISTROS.read_text(encoding="utf-8"))


def record_bytes(path: Path, cve: str) -> bytes:
    """Read the exact OSV bytes to sign and check fields used by the inventory."""
    data = path.read_bytes()
    doc = json.loads(data)
    if not isinstance(doc, dict) or doc.get("id") != cve:
        raise ValueError(f"expected OSV id {cve}")
    modified = doc.get("modified")
    try:
        if not isinstance(modified, str) or "T" not in modified or dt.datetime.fromisoformat(modified).tzinfo is None:
            raise ValueError
    except ValueError as exc:
        raise ValueError("the OSV record needs a modification time with a time zone") from exc
    affected = doc.get("affected")
    if not isinstance(affected, list) or not affected:
        raise ValueError("the OSV record needs at least one affected entry")
    rpm_fixes: dict[str, str] = {}
    for i, entry in enumerate(affected):
        pkg = entry.get("package") if isinstance(entry, dict) else None
        purl = pkg.get("purl") if isinstance(pkg, dict) else None
        if not isinstance(purl, str) or not re.fullmatch(r"pkg:[a-z][a-z0-9.+-]*/[^\s?#]+(?:\?[^\s]+)?", purl):
            raise ValueError(f"affected[{i}] needs a package purl")
        # A previous records builder restarted every distro kernel line at
        # zero. Its later RPM fix silently reclassified the earlier fixed
        # build. Reject this ambiguous input even if that builder is used.
        distro_rpm = purl.startswith(("pkg:rpm/almalinux/", "pkg:rpm/rocky/"))
        ranges = entry.get("ranges", [])
        if not isinstance(ranges, list):
            raise ValueError(f"affected[{i}] needs a list of ranges")
        for span in ranges:
            events = span.get("events") if isinstance(span, dict) else None
            if not isinstance(events, list) or not events:
                raise ValueError(f"affected[{i}] needs range events")
            for event in events:
                if (not isinstance(event, dict) or len(event) != 1
                        or not event.keys() <= {"introduced", "fixed", "last_affected"}
                        or not all(isinstance(v, str) and v for v in event.values())):
                    raise ValueError(f"affected[{i}] has an invalid range event")
            if (distro_rpm and not entry.get("ecosystem_specific")
                    and len(events) == 2 and events[0] == {"introduced": "0"}):
                fixed = events[1].get("fixed")
                if fixed and fixed != "0" and rpm_fixes.setdefault(purl, fixed) != fixed:
                    raise ValueError(f"{purl} has conflicting RPM fixes from zero, review the release lines")
    return data


def version_key(version: str) -> tuple[int, ...]:
    """'1.0.2' or '6.12' -> (1, 0, 2) or (6, 12); for the x.y.z shapes the schema allows."""
    return tuple(int(part) for part in version.split("."))


def attach_supported(section: str) -> bool:
    section = section.removeprefix("?")
    return section in ATTACH_EXACT or any(
        section.startswith(prefix) and len(section) > len(prefix) for prefix in ATTACH_PREFIXES)


def withdrawn_reason(shield: dict[str, Any], version: dict[str, Any] | None = None) -> str | None:
    return shield.get("withdrawn") or (version or {}).get("withdrawn")


def current_version(shield: dict[str, Any]) -> dict[str, Any] | None:
    """The newest version: the one the sources in this tree build."""
    return max(shield["versions"], key=lambda v: version_key(v["version"]), default=None)


def published_version(shield: dict[str, Any]) -> dict[str, Any] | None:
    """The version the tree publishes builds of: the newest, unless it or the package is withdrawn."""
    current = current_version(shield)
    return None if current is None or withdrawn_reason(shield, current) else current


# ------------------------------------------------------------------ builds


@dataclass
class Build:
    """One signed build of a package version: one manifest of its OCI index."""
    package: str
    variant: str
    mode: str                     # enforce | audit
    binds_to: dict[str, Any]
    arch: str                     # shield.toml arch (x86_64, aarch64)
    upatches: list[str] | None    # Beefile [[upatches]] sources; None: all
    requires: str | None = None
    rodata_inputs: dict[str, str] = field(default_factory=dict)  # bpm build --rodata-input
    withdrawn: str | None = None

    @property
    def platform(self) -> dict[str, str]:
        return {"os": "linux", "architecture": OCI_ARCH[self.arch]}

    def tag(self, version: str) -> str:
        return f"{version}-{self.variant}"


def builds(shield: dict[str, Any]) -> list[Build]:
    """shield.toml [[builds]] as builds: each, then its audit counterpart, per architecture."""
    out = []
    for entry in shield.get("builds", []):
        arches = entry.get("arch") or ["x86_64"]
        for arch in arches:
            # More than one architecture: the variant names it, so tags stay unique.
            variant = entry["variant"] if len(arches) == 1 else f"{entry['variant']}-{arch}"
            common = dict(package=shield["package"], binds_to=entry["binds_to"], arch=arch,
                          upatches=entry.get("upatches"), requires=entry.get("requires"),
                          withdrawn=entry.get("withdrawn"))
            out.append(Build(variant=variant, mode="enforce", **common))
            # audit: rodata inputs of a BPF build; true for a runtime
            # patch, whose mode is in its binds_to document.
            audit = entry.get("audit")
            if audit:
                out.append(Build(variant=f"{variant}-audit", mode="audit",
                                 rodata_inputs=dict(audit) if isinstance(audit, dict) else {}, **common))
    return out


def binds_document(shield: dict[str, Any], build: Build) -> dict[str, Any]:
    """The one binds_to document of a build: what loaders and the agent read.

    It is signed with the build (the last line of a Python or Node.js
    patch, binds_to.json in a PHP patch's tar and a Java agent's jar), so
    it carries the build's mode: a loader applies an audit build's patch
    in audit, which counts and logs a hit and lets the call run.
    """
    entry = {"purl": build.binds_to["purl"]}
    for key in ("ranges", "properties"):
        if build.binds_to.get(key):
            entry[key] = build.binds_to[key]
    doc = {"schema": BINDS_SCHEMA, "package": shield["package"], "binds_to": [entry]}
    if build.mode == "audit":
        doc.update(schema=BINDS_SCHEMA_MODE, mode="audit")
    return doc


def binds_json(shield: dict[str, Any], build: Build) -> str:
    return json.dumps(binds_document(shield, build), separators=(",", ":"), sort_keys=True)


def find_build(shield: dict[str, Any], variant: str | None) -> Build:
    candidates = builds(shield)
    for b in candidates:
        if variant is None or b.variant == variant:
            return b
    raise KeyError(f"{shield['package']}: no build {variant!r} (has {[b.variant for b in candidates]})")


# ------------------------------------------------------------------ staging


class StageError(RuntimeError):
    pass


def _beefile_subset(text: str, keep: list[str]) -> str:
    """The Beefile with only the [[upatches]] whose source is in keep, cut as text.

    The fork reads Beefiles line by line in the shape they are written, so
    the kept lines stay as they are: a table header starts a block, and an
    [[upatches]] block not kept goes with its [upatches.*] sub-tables.
    """
    bee = tomllib.loads(text)
    have = [u.get("source") for u in bee.get("upatches", [])]
    missing = sorted(set(keep) - set(have))
    if missing:
        raise StageError(f"Beefile has no [[upatches]] source {', '.join(missing)}")
    out, dropping, block = [], False, []

    def flush() -> None:
        if not dropping:
            out.extend(block)

    for line in text.splitlines(keepends=True):
        header = line.strip()
        if header.startswith("["):
            flush()
            block = []
            name = header.strip("[]").strip()
            if name == "upatches":
                pass  # decided below, once its source is read
            elif not name.startswith("upatches."):
                dropping = False
            if name == "upatches":
                dropping = None  # type: ignore[assignment]
        if dropping is None and header.startswith("source") and "=" in header:
            dropping = tomllib.loads(header)["source"] not in keep
        block.append(line)
    flush()
    result = "".join(out)
    if sorted(u.get("source") for u in tomllib.loads(result).get("upatches", [])) != sorted(keep):
        raise StageError("the Beefile could not be cut to the build's upatches")
    return "# Staged by tools/shieldlib.py: the upatches of one build.\n" + result


def stage(directory: Path, shield: dict[str, Any], build: Build, out: Path, env: dict[str, str] | None = None,
          run_prepare: bool = True) -> Path:
    """Lay out the sources `bpm build` takes for one build in out/<variant>/ and return it.

    The package directory without its tests; the vendor modules shield.toml
    names; binds_to.json, the build's binds_to document, also appended as
    the last line of each python or node upatch source; the Beefile cut to
    the build's upatches; then shield.toml `prepare` run in that directory.
    Generated runtime sources get their binding after prepare. A release
    checks out the same inputs with run_prepare=False and never runs it.
    """
    dest = out / build.variant
    if dest.exists():
        shutil.rmtree(dest)
    # An ignored Java build product may be left in a developer checkout.
    # It is generated per variant, never a source to compare at release.
    generated_jar = None
    if shield.get("runtime") == "java" and shield.get("prepare"):
        jar = shield["package"] + ".jar"
        ignored = directory / ".gitignore"
        if ignored.is_file() and "/" + jar in ignored.read_text(encoding="utf-8").splitlines():
            generated_jar = jar

    def ignore(folder: str, names: list[str]) -> list[str]:
        return [n for n in names if n in NOT_STAGED or n.startswith(".")
                or (n == generated_jar and Path(folder) == directory)]

    shutil.copytree(directory, dest, symlinks=False, ignore=ignore)
    for name in shield.get("vendor", []):
        src = VENDOR / name
        if not src.is_dir():
            raise StageError(f"vendor/{name} does not exist")
        shutil.copytree(src, dest / name, ignore=shutil.ignore_patterns("__pycache__"))
    doc = binds_json(shield, build)
    (dest / "binds_to.json").write_text(doc + "\n", encoding="utf-8")
    beefile = dest / "Beefile"
    if build.upatches is not None:
        beefile.write_text(_beefile_subset(beefile.read_text(encoding="utf-8"), build.upatches), encoding="utf-8")
    runtime = shield.get("runtime")

    def bind(src: Path) -> None:
        text = src.read_text(encoding="utf-8")
        src.write_text(text.rstrip("\n") + "\n" + BINDS_LINE[runtime] + doc + "\n", encoding="utf-8")

    generated = []
    if runtime in BINDS_LINE:
        for up in load_toml(beefile).get("upatches", []):
            src = dest / up["source"]
            if shield.get("prepare") and not src.exists():
                generated.append(src)
            else:
                bind(src)
    if run_prepare and shield.get("prepare"):
        run_env = dict(os.environ, **(env or {}), SHIELD_PACKAGE=shield["package"], SHIELD_VARIANT=build.variant,
                       SHIELD_MODE=build.mode, SHIELD_REPO=str(ROOT), SHIELD_SOURCE=str(directory), DLOCK=str(DLOCK))
        run = subprocess.run(shield["prepare"], cwd=dest, env=run_env)
        if run.returncode:
            raise StageError(f"{shield['package']} {build.variant}: prepare {shield['prepare']} failed "
                             f"(exit {run.returncode})")
        for src in generated:
            if not src.is_file() or src.is_symlink() or not src.resolve().is_relative_to(dest.resolve()):
                raise StageError(f"{shield['package']} {build.variant}: missing generated source {src.name}")
            bind(src)
    return dest


# ------------------------------------------------------------------ display catalog


def _distro_fixes(shield: dict[str, Any], distros: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for row in (shield.get("affected") or {}).get("fixes", []):
        distro = distros[row["distro"]]
        out.append({
            "distro": row["distro"],
            "name": distro["name"],
            "cve": row["cve"],
            "status": row["status"],
            "fixed": list(row.get("fixed") or []),
            "kernel_package": list(row.get("kernel_package") or distro.get("packages") or []),
            "source": row.get("source"),
        })
    return out


def display_package(directory: Path, shield: dict[str, Any]) -> dict[str, Any]:
    """One package of catalog/shield-registry.json: for the website to show, never read by a host."""
    distros = load_distros()["distros"]
    versions = []
    for version in shield["versions"]:
        reason = withdrawn_reason(shield, version)
        entry: dict[str, Any] = {"version": version["version"], "status": "withdrawn" if reason else "published"}
        if reason:
            entry["reason"] = reason
        versions.append(entry)
    package = {
        "package": shield["package"],
        "display_name": shield.get("display_name"),
        "kind": shield["kind"],
        "runtime": shield.get("runtime"),
        "title": shield["title"],
        "cve_ids": list(shield.get("cve_ids", [])),
        "aliases": list(shield.get("aliases", [])),
        "source_path": directory.relative_to(ROOT).as_posix(),
        "hooks": [h["attach"] for h in shield.get("hooks", [])],
        "versions": versions,
        "builds": [{"variant": b.variant, "mode": b.mode, "architecture": b.platform["architecture"],
                    "binds_to": b.binds_to, **({"requires": b.requires} if b.requires else {}),
                    **({"withdrawn": b.withdrawn} if b.withdrawn else {})} for b in builds(shield)],
    }
    fixes = _distro_fixes(shield, distros)
    if fixes:
        package["distro_fixes"] = fixes
    return package


def render_registry() -> str:
    packages = sorted((display_package(d, s) for d, s in load_packages() if s["versions"]),
                      key=lambda p: p["package"])
    return json.dumps({"schema": 2, "packages": packages}, indent=2, ensure_ascii=False) + "\n"


# ------------------------------------------------------------------ README table


def readme_table() -> str:
    rows = ["| Package | Kind | Bug | Builds | Version | Status |", "|---|---|---|---|---|---|"]
    order = {"cve": 0, "runtime-loader": 1, "support": 2}
    packages = sorted(load_packages(), key=lambda item: (published_version(item[1]) is None,
                                                         order.get(item[1]["kind"], 9), item[1]["package"]))
    for directory, shield in packages:
        cves = ", ".join(shield.get("cve_ids", []))
        name = shield.get("display_name") or ", ".join(shield.get("aliases", [])[:1])
        bug = f"{name} ({cves})" if name and cves else (cves or shield["title"])
        kind = shield["kind"] + (f" ({shield['runtime']})" if shield.get("runtime") else "")
        variants = ", ".join(f"`{b.variant}`" for b in builds(shield) if not b.withdrawn)
        newest = current_version(shield)
        version = newest["version"] if newest else "none"
        status = "published" if published_version(shield) else "withdrawn"
        path = directory.relative_to(ROOT).as_posix()
        rows.append(f"| [`{shield['package']}`]({path}/) | {kind} | {bug} | {variants} | {version} | {status} |")
    return "\n".join(rows)


def splice_readme(text: str, table: str) -> str:
    start = text.index(TABLE_BEGIN) + len(TABLE_BEGIN)
    return text[:start] + "\n" + table + "\n" + text[text.index(TABLE_END):]


def main(argv: list[str]) -> int:
    if len(argv) in (2, 3) and argv[0] == "binds-doc":
        directory = Path(argv[1])
        shield = load_toml(directory / "shield.toml")
        print(binds_json(shield, find_build(shield, argv[2] if len(argv) == 3 else None)))
        return 0
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
