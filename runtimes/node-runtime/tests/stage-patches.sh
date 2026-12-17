#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Write the node patches of shields/ as a built package installs them,
# patches/<package>.js ending in its binds_to document, the line the staging
# step appends (tools/shieldlib.py binds-doc):
#   tests/stage-patches.sh <dir>
set -eu
repo=$(cd "$(dirname "$0")/../../.." && pwd)
mkdir -p "$1"
for toml in "$repo"/shields/*/shield.toml; do
	grep -q '^runtime = "node"' "$toml" || continue
	d=$(dirname "$toml")
	n=$(sed -n 's/^package = "\(.*\)"/\1/p' "$toml")
	{
		cat "$d/$n.js"
		printf '// shirudo-binds-to: %s\n' "$(python3 "$repo/tools/shieldlib.py" binds-doc "$d")"
	} > "$1/$n.js"
done
chmod -R a+rX "$1"
