#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run the functional reproductions in official node images, without and with
# the loader mounted read-only at /run/shirudo-runtime/node:
#   tests/run-repro.sh <workdir>
# <workdir> holds one directory per installed version, named
# <case>-<version> (forge-1.4.0, mongoose-8.24.6, fr-1.16.1, hono-2.1.5, ...),
# each with a node_modules from `npm i <package>@<version>`
# (tests/install-repro.sh makes them). The scripts are the test/ files of the
# node shields in shields/.

set -eu
work=$1
here=$(cd "$(dirname "$0")" && pwd)
node=$(dirname "$here")
patches=$(mktemp -d /tmp/shirudo-node-patches.XXXXXX)
repro=$(mktemp -d /tmp/shirudo-node-repro.XXXXXX)
trap 'rm -rf "$patches" "$repro"' EXIT
"$node/tests/stage-patches.sh" "$patches"
for t in "$node"/../../shields/*/test/*.js "$node"/../../shields/*/test/*.?js; do
	if grep -q '^runtime = "node"' "$(dirname "$t")/../shield.toml" 2>/dev/null; then
		cp "$t" "$repro/"
	fi
done
chmod -R a+rX "$repro"
images=${IMAGES:-"node:18-bookworm-slim node:20-bookworm-slim node:22-bookworm-slim"}

run() {	# image dir script loader(0|1)
	env=
	[ "$4" = 1 ] && env="-e NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js"
	${DLOCK:-} docker run --rm --cpus=2 --network none --user "$(id -u):$(id -g)" $env \
		-v "$node/node-runtime.js:/run/shirudo-runtime/node/loader.js:ro" \
		-v "$patches:/run/shirudo-runtime/node/patches:ro" \
		-v "$repro:/repro:ro" -v "$work/$2:/w:ro" -w /w \
		"$1" sh -c "cp /repro/$3 /tmp/ 2>/dev/null; ln -s /w/node_modules /tmp/node_modules; node /tmp/$3" 2>&1 |
		tr '\n' ' '
}

for img in $images; do
	nv=$(echo "$img" | sed 's/node:\([0-9]*\).*/\1/')
	for d in $(ls "$work"); do
		case $d in
		forge-*) s=node-forge.js ;;
		mongoose-*) s=mongoose.js ;;
		fr-*) s=follow-redirects.js ;;
		hono-2.*) [ "$nv" -ge 20 ] || continue; s="hono-node-server.mjs hono-node-server.cjs hono-node-server-upgrade.cjs" ;;
		hono-*) s="hono-node-server.mjs hono-node-server.cjs hono-node-server-upgrade.cjs" ;;
		*) continue ;;
		esac
		for f in $s; do
			printf 'node%s %-18s %-22s off: %s\n' "$nv" "$d" "$f" "$(run "$img" "$d" "$f" 0)"
			printf 'node%s %-18s %-22s on:  %s\n' "$nv" "$d" "$f" "$(run "$img" "$d" "$f" 1)"
		done
	done
done
