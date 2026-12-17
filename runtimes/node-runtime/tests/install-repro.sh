#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Install the package versions run-repro.sh runs against, the last affected
# release and the fixed one of each advisory, one directory each:
#   tests/install-repro.sh <workdir>
# npm needs the registry; no install scripts run. DLOCK, when set, is the
# command each docker run runs under.
set -eu
work=$1
mkdir -p "$work"
work=$(cd "$work" && pwd)
img=${NODE_IMAGE:-node:22-bookworm-slim}
set -- \
	forge-1.4.0 node-forge@1.4.0 forge-1.4.1 node-forge@1.4.1 \
	mongoose-8.24.6 mongoose@8.24.6 mongoose-8.24.7 mongoose@8.24.7 \
	mongoose-6.13.11 mongoose@6.13.11 \
	fr-1.16.1 follow-redirects@1.16.1 fr-1.16.2 follow-redirects@1.16.2 \
	hono-2.1.5 "@hono/node-server@2.1.5 hono ws" hono-2.1.6 "@hono/node-server@2.1.6 hono ws" \
	hono-1.19.17 "@hono/node-server@1.19.17 hono@4" hono-1.19.18 "@hono/node-server@1.19.18 hono@4"
while [ $# -ge 2 ]; do
	d=$1 pkgs=$2
	shift 2
	[ -d "$work/$d/node_modules" ] && continue
	mkdir -p "$work/$d"
	${DLOCK:-} docker run --rm --cpus=2 --user "$(id -u):$(id -g)" -e HOME=/tmp \
		-v "$work/$d:/w" -w /w "$img" \
		sh -c "npm init -y >/dev/null && npm i --ignore-scripts --no-audit --no-fund --loglevel=error $pkgs"
done
