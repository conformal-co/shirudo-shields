#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Conformal Shield Registry contributors
"""Write php2shell's signed .rodata configuration from config.list.

`shirudo bpm build` runs this as the [[upatches.rodata]] generator and
`shirudo bpm config update` as its updater, each time with
`--input <file> --symbol php2shell_config --output <file>`. It writes the
raw bytes of `struct p2s_config` in php2shell.bpf.c:

    __u32 nr_roles, nr_names;
    struct p2s_name roles[8];        one per role name
    struct p2s_name names[56];       one per executable name, its classes ORed
    __u32 mode;                      0 enforce, 1 audit

with `struct p2s_name` { __u8 len, wildcard, role, classes, reserved[4];
char name[16]; }, unused slots zero.

Input, one setting per line, `#` starts a comment:

    mode=enforce              or mode=audit; at most once; default enforce
    role.<role>=<name>        role php, php_host or nginx
    name.<class>=<name>       class shell, net_tool, interpreter, allowed,
                              nginx, multicall, loader or php_module

A name is the last component of an executable's path, 1 to 16 bytes
without "/", with an optional "*" at its end for any run of bytes. A name
listed for more than one role or class gets them all, in the slot of its
first line.

Python 3 standard library only. Any invalid line fails the build.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

SYMBOL = "php2shell_config"
ROLES = {"php": 0x1, "nginx": 0x2, "php_host": 0x4}
CLASSES = {"shell": 0x01, "net_tool": 0x02, "interpreter": 0x04, "allowed": 0x08,
           "nginx": 0x10, "multicall": 0x20, "loader": 0x40, "php_module": 0x80}
NAME_LEN = 16
ROLE_NAMES_MAX = 8
EXEC_NAMES_MAX = 56
MODES = {"enforce": 0, "audit": 1}
SLOT = 24
SIZE = 8 + SLOT * (ROLE_NAMES_MAX + EXEC_NAMES_MAX) + 4


class ConfigError(ValueError):
    pass


def pattern(text: str, number: int) -> tuple[bytes, int]:
    """A name, or a prefix with "*", as (bytes, wildcard)."""
    wildcard = text.endswith("*")
    raw = (text[:-1] if wildcard else text).encode()
    if not raw or len(raw) > NAME_LEN or b"*" in raw or b"/" in raw:
        raise ConfigError(f"line {number}: {text!r}: a name of 1 to {NAME_LEN} bytes "
                          "without / and with at most a final *")
    return raw, int(wildcard)


def parse(text: str) -> tuple[int, dict, dict]:
    mode: int | None = None
    roles: dict[tuple[bytes, int], int] = {}
    names: dict[tuple[bytes, int], int] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not value:
            raise ConfigError(f"line {number}: expected key=value, got {raw!r}")
        kind, _, which = key.partition(".")
        if key == "mode":
            if mode is not None:
                raise ConfigError(f"line {number}: mode is set twice")
            if value not in MODES:
                raise ConfigError(f"line {number}: mode must be enforce or audit")
            mode = MODES[value]
        elif kind == "role" and which in ROLES:
            name = pattern(value, number)
            roles[name] = roles.get(name, 0) | ROLES[which]
        elif kind == "name" and which in CLASSES:
            name = pattern(value, number)
            names[name] = names.get(name, 0) | CLASSES[which]
        else:
            raise ConfigError(f"line {number}: unknown setting {key!r}")
    if len(roles) > ROLE_NAMES_MAX:
        raise ConfigError(f"{len(roles)} role names, at most {ROLE_NAMES_MAX}")
    if len(names) > EXEC_NAMES_MAX:
        raise ConfigError(f"{len(names)} names, at most {EXEC_NAMES_MAX}")
    return (MODES["enforce"] if mode is None else mode), roles, names


def pack(entries: dict, maximum: int, is_role: bool) -> bytes:
    out = b""
    for (raw, wildcard), bits in entries.items():
        role, classes = (bits, 0) if is_role else (0, bits)
        out += struct.pack("<BBBB4x16s", len(raw), wildcard, role, classes, raw)
    return out + bytes(SLOT * (maximum - len(entries)))


def encode(mode: int, roles: dict, names: dict) -> bytes:
    data = (struct.pack("<II", len(roles), len(names)) + pack(roles, ROLE_NAMES_MAX, True)
            + pack(names, EXEC_NAMES_MAX, False) + struct.pack("<I", mode))
    assert len(data) == SIZE
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--symbol", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.symbol != SYMBOL:
        parser.error(f"unsupported symbol {args.symbol!r}; expected {SYMBOL}")
    if sys.byteorder != "little":
        parser.error("the BPF object is little endian only (x86_64, aarch64)")
    try:
        args.output.write_bytes(encode(*parse(args.input.read_text(encoding="utf-8"))))
    except (OSError, UnicodeDecodeError, ConfigError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
