#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Put the vendored libraries into the python-runtime upatch source, one
.py file (the python payload type carries one file):
    python3 build_loader.py [<loader> [<output>]]

It replaces the "_VENDORED = {}" line of <loader> (python-runtime.py) with
a dict of the source text of EMBED below, each file verbatim in a raw
string, so that the result reads like the files it was made from, and
writes <output> (default: <loader>, in place). It refuses a file a raw
string cannot hold, and a relative import in an embedded module of a
module that is not embedded (wrapt's C extension excepted: wrapt falls
back to its pure-Python wrappers without it).

The package's prepare step writes build/python-runtime.py, preserving
the checked-in loader as a release input. Staging then appends the
binds_to document. The generated text has no time or path in it.
Python 3.9 or later.
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# The modules the loader imports, and the modules they import in turn.
EMBED = (
    "packaging/__init__.py",
    "packaging/version.py",
    "wrapt/__wrapt__.py",
    "wrapt/exceptions.py",
    "wrapt/importer.py",
    "wrapt/patches.py",
    "wrapt/wrappers.py",
)
NOT_EMBEDDED = {"wrapt/_wrappers"}  # C extension; wrapt runs without it

PLACEHOLDER = "_VENDORED = {}\n"
REL_IMPORT = re.compile(r"^\s*from\s+(\.+)([\w.]*)\s+import\b", re.M)


def check_closure(sources):
    for key, text in sources.items():
        pkg = key.rsplit("/", 1)[0]
        for dots, name in REL_IMPORT.findall(text):
            if len(dots) != 1:
                sys.exit("%s: relative import beyond its package" % key)
            mod = pkg + "/" + name.replace(".", "/") if name else pkg
            if mod in NOT_EMBEDDED:
                continue
            if mod + ".py" not in sources and \
                    mod + "/__init__.py" not in sources:
                sys.exit("%s imports %s, which is not embedded" % (key, mod))


def literal(key, text):
    for quote in ("'''", '"""'):
        if quote not in text:
            break
    else:
        sys.exit("%s: holds both kinds of triple quote" % key)
    if "\r" in text or text.endswith(("\\", quote[0])):
        sys.exit("%s: a raw string cannot hold it verbatim" % key)
    return "r" + quote + text + quote


def build(path):
    with open(path, encoding="utf-8") as f:
        loader = f.read()
    if loader.count(PLACEHOLDER) != 1:
        sys.exit("%s: no single %r line (built already?)"
                 % (path, PLACEHOLDER.strip()))
    sources = {}
    for key in EMBED:
        with open(os.path.join(HERE, "vendor", key), encoding="utf-8") as f:
            sources[key] = f.read()
    check_closure(sources)
    parts = ["_VENDORED = {\n"]
    for key in EMBED:
        parts.append("    %r: %s,\n" % (key, literal(key, sources[key])))
    parts.append("}\n")
    out = loader.replace(PLACEHOLDER, "".join(parts))
    compile(out, path, "exec")
    return out


def main():
    if len(sys.argv) > 3:
        sys.exit(__doc__)
    loader = sys.argv[1] if len(sys.argv) > 1 else "python-runtime.py"
    target = sys.argv[2] if len(sys.argv) > 2 else loader
    text = build(loader)
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    with open(target + ".tmp", "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(target + ".tmp", target)


if __name__ == "__main__":
    main()
