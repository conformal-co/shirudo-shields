#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Test one Python runtime patch against its library in a plain container:
#   runtimes/python-runtime/tests/run-case.sh <package dir> [python-version]
#
# <package dir> is shields/CVE-...: its test/<package>.sh names the
# upstream tests, <package>.py is the patch. The library's
# tests are taken from upstream at the last vulnerable release, with the
# fix commit's test changes applied, and run in python:<version>-slim
# (3.12 by default) with the loader and that one patch mounted read-only
# at /run/shirudo-runtime/python:
#
#   a  regression tests, no patch          must fail (vulnerable)
#   b  regression tests, patch             must pass
#   c0 test suite, no patch                for comparison
#   c  test suite, patch                   must pass (no false positives)
#   d  fixed release, patch                must not apply; regression passes
#
# Needs docker and network access to GitHub and PyPI. WORK (default
# /tmp/shirudo-rp-work) holds the upstream clones and staged files.
# Containers start through $DLOCK (the one-container-at-a-time lock) when
# it is set.

set -euo pipefail

pkg=$(cd "$1" && pwd)
py=${2:-3.12}
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
repo=$(cd "$top/../.." && pwd)
work=${WORK:-/tmp/shirudo-rp-work}
case_name=$(sed -n 's/^package = "\(.*\)"$/\1/p' "$pkg/shield.toml")
# shellcheck source=/dev/null
. "$pkg/test/$case_name.sh"

mkdir -p "$work/src"
repo_dir=$work/src/$(basename "$UP_REPO")
[ -d "$repo_dir" ] || git clone -q --filter=blob:none "$UP_REPO" "$repo_dir"

tests=$work/tests-$case_name
rm -rf "$tests"
mkdir -p "$tests"
git -C "$repo_dir" archive "$UP_VULN_TAG" | tar -x -C "$tests" --wildcards \
	'test*' 'dummyserver*' 'pyproject.toml' 2>/dev/null || true
git -C "$repo_dir" diff "$UP_FIX^" "$UP_FIX" -- 'test*' |
	(cd "$tests" && patch -p1 -s --forward -r - --no-backup-if-mismatch) || true
if [ -f "$pkg/test/$case_name.adapt.py" ]; then
	python3 -I "$pkg/test/$case_name.adapt.py" "$tests"
fi

stage=$work/stage-$case_name
rm -rf "$stage"
mkdir -p "$stage/patches"
python3 "$top/build_loader.py" "$top/python-runtime.py" "$stage/sitecustomize.py"
# The patch as its built package carries it: with the binds_to line the
# staging appends, from tools/shieldlib.py.
{
	cat "$pkg/$case_name.py"
	printf '# shirudo-binds-to: %s\n' "$(python3 "$repo/tools/shieldlib.py" binds-doc "$pkg")"
} > "$stage/patches/$case_name.py"

inner=$work/inner-$case_name.sh
{
	echo 'set -u'
	printf 'REGRESS=('; printf '%q ' "${REGRESS[@]}"; echo ')'
	printf 'SUITE=('; printf '%q ' "${SUITE[@]}"; echo ')'
	printf 'VULN=%q FIXED=%q DEPS=%q\n' "$VULN" "$FIXED" "$DEPS"
	printf 'MODULE=%q TARGET=%q CHECK_PRE=%q\n' "$MODULE" "$TARGET" "$CHECK_PRE"
	cat <<'EOF'
export PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
RT=/run/shirudo-runtime/python
pip install -q $VULN $DEPS >/tmp/pip.log 2>&1 || { tail -20 /tmp/pip.log; exit 2; }
cp -r /src /work && cd /work
check() {
	python -c "$CHECK_PRE
import importlib
o = importlib.import_module('$MODULE')
for p in '$TARGET'.split('.'):
    o = getattr(o, p)
print(getattr(getattr(o, '_self_wrapper', None), '__shirudo_patch__', None))"
}
# pt <tag> args...: run pytest, keep the whole output in /tmp/<tag>.out
pt() { local tag=$1; shift; python -m pytest -p no:cacheprovider -q -rfE "$@" >/tmp/$tag.out 2>&1; local rc=$?; tail -n 4 /tmp/$tag.out; return $rc; }
failed() { grep -E '^(FAILED|ERROR) ' /tmp/$1.out | awk '{print $2}' | sort -u; }
res() { echo "RESULT $1 rc=$2 expect=$3 $([ "${4:-}" = 1 ] && echo OK || echo FAIL)"; }

echo "== versions: $(python -V) $(pip list 2>/dev/null | grep -iE "^(${VULN%%[=<>\[]*})[[:space:]]" | tr -s ' ')"
echo "== a: regression tests, no patch"
env -u PYTHONPATH bash -c "$(declare -f pt); pt a \"\$@\"" _ "${REGRESS[@]}"; rc=$?
res a $rc fail $([ $rc -eq 1 ] && echo 1)
echo "== b: regression tests, patch"
echo "patch in place: $(PYTHONPATH=$RT check)"
PYTHONPATH=$RT pt b "${REGRESS[@]}"; rc=$?
res b $rc pass $([ $rc -eq 0 ] && echo 1)
echo "== c0: suite, no patch"
env -u PYTHONPATH bash -c "$(declare -f pt); pt c0 \"\$@\"" _ "${SUITE[@]}"; rc0=$?
echo "RESULT c0 rc=$rc0 (reference)"
echo "== c: suite, patch"
PYTHONPATH=$RT pt c "${SUITE[@]}"; rc=$?
new=$(comm -23 <(failed c) <(failed c0))
pre=$(failed c | wc -l)
[ -n "$new" ] && echo "failing only with the patch:" $new
[ "$pre" -gt 0 ] && echo "failing with and without the patch (environment):" $(failed c)
res c $rc "pass, or only failures c0 has too" $([ -z "$new" ] && { [ $rc -eq 0 ] || [ $rc -eq 1 ]; } && echo 1)
echo "== d: fixed release, patch"
pip install -q "$FIXED" >/tmp/pip2.log 2>&1 || { tail -20 /tmp/pip2.log; exit 2; }
echo "installed: $(pip list 2>/dev/null | grep -iE "^(${FIXED%%[=<>\[]*})[[:space:]]" | tr -s ' ')"
applied=$(SHIRUDO_RUNTIME_DEBUG=1 PYTHONPATH=$RT check 2>/tmp/dbg.txt); cat /tmp/dbg.txt
echo "patch in place: $applied"
PYTHONPATH=$RT pt d "${REGRESS[@]}"; rc=$?
res d $rc "pass,not-applied" $([ $rc -eq 0 ] && [ "$applied" = None ] && echo 1)
EOF
} >"$inner"

docker volume create shirudo-rp-pipcache >/dev/null
${DLOCK:-} docker run --rm --cpus=2 --network bridge \
	-v "$stage:/run/shirudo-runtime/python:ro" \
	-v "$tests:/src:ro" \
	-v "$inner:/inner.sh:ro" \
	-v shirudo-rp-pipcache:/root/.cache/pip \
	"python:$py-slim" bash /inner.sh
