#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Rebuild node-runtime.js and licenses/ from src/ and the libraries
# package-lock.json pins, in the official node image:
#   runtimes/node-runtime/bundle.sh           write them here
#   runtimes/node-runtime/bundle.sh --check   fail if they differ from here
# `npm ci` (registry access, no install scripts) runs in one container, the
# bundling without network in another. Needs docker; DLOCK, when set, is the
# command each docker run runs under.

set -eu
here=$(cd "$(dirname "$0")" && pwd)
img=${NODE_IMAGE:-node:22-bookworm-slim}
work=$(mktemp -d /tmp/shirudo-node-bundle.XXXXXX)
trap 'rm -rf "$work"' EXIT
cp -R "$here/package.json" "$here/package-lock.json" "$here/bundle.js" "$here/src" "$work/"
mkdir "$work/out"

run() {
	${DLOCK:-} docker run --rm --cpus=2 --user "$(id -u):$(id -g)" -e HOME=/tmp \
		-v "$work:/w" -w /w "$@"
}
run "$img" npm ci --ignore-scripts --no-audit --no-fund --loglevel=error
run --network none "$img" node bundle.js /w/out

if [ "${1:-}" = --check ]; then
	cmp "$work/out/node-runtime.js" "$here/node-runtime.js"
	diff -r "$work/out/licenses" "$here/licenses"
	echo "node-runtime.js and licenses/ are reproduced byte for byte"
else
	cp "$work/out/node-runtime.js" "$here/node-runtime.js"
	rm -rf "$here/licenses"
	cp -R "$work/out/licenses" "$here/licenses"
fi
