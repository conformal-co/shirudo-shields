#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Measure the loader's cost in python:<version>-slim (3.12 by default)
# with all four vulnerable libraries installed and all four patches:
#   runtimes/python-runtime/tests/run-bench.sh [python-version]
# startup (python -c pass), import of the four libraries, and per call.

set -euo pipefail
py=${1:-3.12}
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
repo=$(cd "$top/../.." && pwd)
work=${WORK:-/tmp/shirudo-rp-work}
stage=$work/stage-bench
rm -rf "$stage"
mkdir -p "$stage/patches"
python3 "$top/build_loader.py" "$top/python-runtime.py" "$stage/sitecustomize.py"
for pkg in "$repo"/shields/*/; do
	grep -q '^runtime = "python"' "$pkg/shield.toml" 2>/dev/null || continue
	n=$(sed -n 's/^package = "\(.*\)"$/\1/p' "$pkg/shield.toml")
	{
		cat "$pkg/$n.py"
		printf '# shirudo-binds-to: %s\n' "$(python3 "$repo/tools/shieldlib.py" binds-doc "$pkg")"
	} > "$stage/patches/$n.py"
done

docker volume create shirudo-rp-pipcache >/dev/null
${DLOCK:-} docker run --rm --cpus=2 -v "$stage:/run/shirudo-runtime/python:ro" \
	-v "$here:/t:ro" -v shirudo-rp-pipcache:/root/.cache/pip \
	"python:$py-slim" bash -c '
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
pip install -q "pyjwt[crypto]==2.13.0" authlib==1.8.0 djangorestframework==3.18.1 "django>=5.2,<6" urllib3==2.7.0 >/dev/null 2>&1
python -V
RT=/run/shirudo-runtime/python
IMPORTS="import warnings; warnings.simplefilter(\"ignore\"); import jwt.algorithms, authlib.jose.rfc7515.jws, urllib3.response, django; from django.conf import settings; settings.configure(); django.setup(); import rest_framework.parsers"
# median wall time of N interpreter runs, in ms
med() { python - "$@" <<EOF
import os, subprocess, sys, time, statistics
n = 41
env = dict(os.environ)
code = sys.argv[1]
if sys.argv[2] == "on":
    env["PYTHONPATH"] = "$RT"
else:
    env.pop("PYTHONPATH", None)
ts = []
for _ in range(n):
    t = time.perf_counter()
    subprocess.run([sys.executable, "-c", code], env=env, check=True, stderr=subprocess.DEVNULL)
    ts.append((time.perf_counter() - t) * 1000)
print("median %.1f / min %.1f" % (statistics.median(ts), min(ts)))
EOF
}
for what in "pass" "$IMPORTS"; do
	off=$(med "$what" off); on=$(med "$what" on)
	label=$([ "$what" = pass ] && echo "startup (python -c pass)" || echo "startup + import of the 4 libraries")
	echo "$label: without ${off} ms, with ${on} ms"
done
echo "-- loader import alone (python -X importtime, us):"
PYTHONPATH=$RT python -X importtime -c pass 2>&1 | grep -E "sitecustomize|_shirudo" | tail -12
echo "-- per call, without the loader:"
python -W ignore /t/bench.py
echo "-- per call, with the loader:"
PYTHONPATH=$RT python -W ignore /t/bench.py
'
