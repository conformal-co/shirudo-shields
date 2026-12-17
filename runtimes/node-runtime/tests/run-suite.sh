#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run a package's own tests from a checkout placed at
# <dir>/node_modules/<package> (so the loader sees it as that package), in an
# official node image, with or without the loader:
#   tests/run-suite.sh <image> <on|off> <checkout> <command> [docker args...]

set -eu
img=$1 mode=$2 dir=$3 cmd=$4
shift 4
node=$(cd "$(dirname "$0")/.." && pwd)
patches=$(mktemp -d /tmp/shirudo-node-patches.XXXXXX)
trap 'rm -rf "$patches"' EXIT
"$node/tests/stage-patches.sh" "$patches"
env=
[ "$mode" = on ] && env="-e NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js"
${DLOCK:-} docker run --rm --cpus=2 --user "$(id -u):$(id -g)" -e HOME=/tmp -e CI=1 $env "$@" \
	-v "$node/node-runtime.js:/run/shirudo-runtime/node/loader.js:ro" \
	-v "$patches:/run/shirudo-runtime/node/patches:ro" \
	-v "$dir:$dir" -w "$dir" "$img" sh -c "$cmd"
