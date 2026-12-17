#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Startup and per-call overhead of the loader with all patches present:
#   [LOADER=<loader.js>] tests/run-bench.sh <workdir with node-forge@1.4.0 mongoose@8.24.6
#                       @hono/node-server@2.1.5 hono express in node_modules>
set -eu
work=$1
here=$(cd "$(dirname "$0")" && pwd)
node=$(dirname "$here")
loader=${LOADER:-$node/node-runtime.js}
patches=$(mktemp -d /tmp/shirudo-node-patches.XXXXXX)
trap 'rm -rf "$patches"' EXIT
"$node/tests/stage-patches.sh" "$patches"
images=${IMAGES:-"node:18-bookworm-slim node:20-bookworm-slim node:22-bookworm-slim"}
for img in $images; do
	${DLOCK:-} docker run --rm --cpus=2 --network none --user "$(id -u):$(id -g)" \
		-v "$loader:/run/shirudo-runtime/node/loader.js:ro" \
		-v "$patches:/run/shirudo-runtime/node/patches:ro" \
		-v "$here/bench:/bench:ro" -v "$work:/w:ro" "$img" sh -c '
		cp /bench/* /tmp/; ln -s /w/node_modules /tmp/node_modules; cd /tmp
		L="--require=/run/shirudo-runtime/node/loader.js"
		startup() {	# label, node args...
			l=$1; shift
			s=$(date +%s%N); i=0
			while [ $i -lt 30 ]; do node "$@" >/dev/null 2>&1; i=$((i+1)); done
			echo "$l $(( ($(date +%s%N) - s) / 30000 ))us"
		}
		echo "== $(node -v)"
		startup "startup cjs  off" -e 0
		NODE_OPTIONS=$L startup "startup cjs  on " -e 0
		startup "startup esm  off" --input-type=module -e 0
		NODE_OPTIONS=$L startup "startup esm  on " --input-type=module -e 0
		startup "express app off" -e "require(\"express\")"
		NODE_OPTIONS=$L startup "express app on " -e "require(\"express\")"
		node percall.js; NODE_OPTIONS=$L SHIRUDO_RUNTIME_QUIET=1 node percall.js
		if [ "$(node -p process.versions.node.split\(\".\"\)[0])" -ge 20 ]; then
			node http.mjs; NODE_OPTIONS=$L SHIRUDO_RUNTIME_QUIET=1 node http.mjs
		fi'
done
