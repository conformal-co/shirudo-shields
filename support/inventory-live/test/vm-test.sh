#!/bin/bash
# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Tests of the inventory-live upatch, run as root in a test VM (never on
# a host you care about: they load BPF). DIR holds inventory-live.upatch,
# its unload directive, small/ (the same built with -DINV_SEEN_MAX=64),
# inv-read.c and inv-bench.c; the signing certificate must already be in
# /etc/shirudo/keys and shirudo initialized.
#
#   vm-test.sh DIR functional   docker exec, cron dlopen, runtime reads,
#                               overlayfs dev/ino against stat()
#   vm-test.sh DIR lru          eviction and ring buffer drops (small build)
#   vm-test.sh DIR bench        overhead, with and without the upatch
set -u
DIR=${1:?dir}
PHASE=${2:?phase}
T=/opt/invtest
FAILS=0

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }

setup_tools() {
	mkdir -p $T
	cc -O2 -o /usr/local/bin/inv-read "$DIR/inv-read.c" -lbpf || exit 1
	cc -O2 -o /usr/local/bin/inv-bench "$DIR/inv-bench.c" -ldl || exit 1
	printf 'int inv_test(void) { return 42; }\n' > $T/lib.c
	cc -shared -fPIC -o $T/libinvcron.so $T/lib.c
	cc -shared -fPIC -o $T/libinvunit.so $T/lib.c
}

loaded() { shirudo upatch list 2>/dev/null | grep -q '^  inventory-live *yes'; }
# The unload directive names the payload, so it goes with the build loaded.
load() {
	loaded && unload
	( ulimit -l unlimited; shirudo upatch load "$1" >/dev/null ) ||
		{ echo "load $1 failed"; exit 1; }
	echo "${1%.upatch}.unload.upatch" > /run/invtest.unload
}
unload() {
	local d
	d=$(cat /run/invtest.unload 2>/dev/null || echo "$DIR/inventory-live.unload.upatch")
	shirudo upatch unload "$d" >/dev/null || { echo "unload $d failed"; exit 1; }
}

# "major:minor ino" of a path as stat() reports it.
devino() { stat -L -c '%Hd:%Ld %i' "$1"; }
cgid_of_pid() { stat -c %i "/sys/fs/cgroup$(cut -d: -f3 "/proc/$1/cgroup")"; }
# Prints the inv_seen line for "major:minor ino" and cgroup id, if any.
seen() {
	inv-read seen 2>/dev/null | awk -v d="${1% *}" -v i="${1#* }" -v c="$2" \
		'$1 == d && $2 == i && $3 == c'
}
counter() { inv-read counters | awk -v n="$1" '$1 == n { print $2 }'; }

test_docker() {
	local cid pid cg di line
	docker rm -f invt >/dev/null 2>&1
	docker run -d --name invt debian:13-slim sleep 3600 >/dev/null || {
		fail "docker run"; return; }
	cid=$(docker inspect -f '{{.Id}}' invt)
	pid=$(docker inspect -f '{{.State.Pid}}' invt)
	cg=$(cgid_of_pid "$pid")
	inv-read events 1 >/dev/null 2>&1
	docker exec invt md5sum /etc/hostname >/dev/null
	di=$(devino "/proc/$pid/root/usr/bin/md5sum")
	line=$(seen "$di" "$cg")
	echo "docker: container ${cid:0:12} cgroup $(cut -d: -f3 /proc/$pid/cgroup) id $cg; md5sum stat via /proc/pid/root: $di"
	if [ -n "$line" ] && [ $(( $(echo "$line" | cut -f4) & 1 )) = 1 ]; then
		pass "docker exec of md5sum recorded with the container's cgroup id: $line"
	else
		fail "docker exec of md5sum not in inv_seen under cgroup $cg"
		inv-read seen 2>/dev/null | awk -v c="$cg" '$3 == c'
	fi
	if inv-read events 1 2>/dev/null | awk -v d="${di% *}" -v i="${di#* }" -v c="$cg" \
		'$1 == d && $2 == i && $3 == c' | grep -q .; then
		pass "docker exec posted to inv_new"
	else
		fail "no inv_new event for the docker exec"
	fi
	overlay_report "$pid" "$cg"
}

# For every file a container process maps: dev/ino from stat() through
# /proc/<pid>/root, from /proc/<pid>/maps, and what inv_seen holds for
# that cgroup.
overlay_report() {
	inv-read seen 2>/dev/null > /tmp/inv-seen.txt
	python3 - "$1" "$2" <<'EOF'
import os, sys
pid, cg = sys.argv[1], sys.argv[2]
seen = {}
for l in open('/tmp/inv-seen.txt').read().splitlines()[1:]:
    f = l.split('\t')
    if f[2] == cg:
        seen[(f[0], int(f[1]))] = int(f[3])
paths = {}
for l in open(f'/proc/{pid}/maps'):
    f = l.split()
    if len(f) >= 6 and f[5].startswith('/') and 'x' in f[1]:
        maj, mi = (int(x, 16) for x in f[3].split(':'))
        paths[f[5]] = (f'{maj}:{mi}', int(f[4]))
ok = bad = 0
print('overlay: path | stat via /proc/pid/root | /proc/pid/maps | in inv_seen as')
for p, m in sorted(paths.items()):
    st = os.stat(f'/proc/{pid}/root{p}')
    s = (f'{os.major(st.st_dev)}:{os.minor(st.st_dev)}', st.st_ino)
    hit = [k for k in seen if k[1] in (s[1], m[1])]
    match = s in seen
    ok += match; bad += not match
    print(f'overlay: {p} | {s[0]} {s[1]} | {m[0]} {m[1]} | {hit} {"MATCH-stat" if match else "NO-MATCH"}')
print(f'overlay: {ok} mapped files match stat() through /proc/pid/root, {bad} do not')
print('PASS' if bad == 0 else 'FAIL', 'overlay dev/ino from BPF equal stat() via /proc/<pid>/root')
EOF
}

test_cron_dlopen() {
	local di line cg_unit
	rm -f /tmp/invcron.out
	echo "* * * * * root /usr/local/bin/inv-bench dlopen $T/libinvcron.so > /tmp/invcron.out 2>&1" \
		> /etc/cron.d/invtest
	systemctl restart cron 2>/dev/null
	for _ in $(seq 80); do [ -s /tmp/invcron.out ] && break; sleep 1; done
	rm -f /etc/cron.d/invtest
	sleep 2
	if pgrep -f libinvcron >/dev/null; then fail "cron job still running"; fi
	di=$(devino $T/libinvcron.so)
	line=$(inv-read seen 2>/dev/null | awk -v d="${di% *}" -v i="${di#* }" '$1 == d && $2 == i')
	if [ -n "$line" ]; then
		pass "library dlopen'd by an exited cron job recorded: $line (cron output: $(cat /tmp/invcron.out))"
		cgid_resolve "$(echo "$line" | head -1 | cut -f3)"
	else
		fail "library dlopen'd by the cron job not in inv_seen"
	fi

	systemd-run --quiet --unit=invt-short --wait /usr/local/bin/inv-bench dlopen $T/libinvunit.so >/dev/null
	di=$(devino $T/libinvunit.so)
	line=$(inv-read seen 2>/dev/null | awk -v d="${di% *}" -v i="${di#* }" '$1 == d && $2 == i')
	if [ -n "$line" ]; then
		pass "library dlopen'd by an exited transient unit recorded: $line"
		cgid_resolve "$(echo "$line" | head -1 | cut -f3)"
	else
		fail "library dlopen'd by the transient unit not in inv_seen"
	fi
}

cgid_resolve() {
	local p
	p=$(find /sys/fs/cgroup -type d -inum "$1" 2>/dev/null | head -1)
	echo "cgroup id $1 resolves to: ${p:-<gone: cgroup removed after the process exited>}"
}

test_runtime() {
	local self di line java mods
	self=$(cgid_of_pid $$)
	head -c 65536 /dev/urandom > $T/data-py.bin
	head -c 65536 /dev/urandom > $T/data-c.bin
	printf 'X = 1\n' > $T/invmod.py
	python3 -c "import mmap; f = open('$T/data-py.bin', 'rb'); m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ); m[0]"
	inv-bench mmap 1 r $T/data-c.bin >/dev/null
	python3 -c "import sys; sys.path.insert(0, '$T'); import invmod"
	if [ -n "$(seen "$(devino $T/data-py.bin)" "$self")" ]; then
		pass "PROT_READ mapping by python3 recorded"
	else
		fail "PROT_READ mapping by python3 not recorded"
	fi
	if [ -z "$(seen "$(devino $T/data-c.bin)" "$self")" ]; then
		pass "PROT_READ mapping by a non-runtime binary not recorded"
	else
		fail "PROT_READ mapping by a non-runtime binary recorded"
	fi
	if [ -z "$(seen "$(devino $T/invmod.py)" "$self")" ]; then
		echo "INFO module $T/invmod.py imported by python3 (read(), not mmap) is not recorded: expected gap"
	else
		echo "INFO $T/invmod.py imported by python3 recorded"
	fi
	python3 -c 'import numpy' 2>/dev/null && {
		local so
		so=$(python3 -c 'import numpy
try:
    import numpy._core._multiarray_umath as m
except ImportError:
    import numpy.core._multiarray_umath as m
print(m.__file__)' 2>/dev/null)
		if [ -n "$so" ] && [ -n "$(seen "$(devino "$so")" "$self")" ]; then
			pass "numpy extension module recorded ($so)"
		else
			fail "numpy extension module not recorded ($so)"
		fi
	}
	java=$(readlink -f "$(command -v java)")
	if [ -n "$java" ]; then
		mods=$(dirname "$java")/../lib/modules
		java -version 2>/dev/null
		if [ -n "$(seen "$(devino "$mods")" "$self")" ]; then
			pass "JDK modules image mapped read-only by java recorded"
		else
			fail "JDK modules image not recorded"
		fi
		inv-bench mmap 1 r "$mods" >/dev/null
		if command -v javac >/dev/null; then
			mkdir -p $T/j && cd $T/j &&
			printf 'public class Hello { public static void main(String[] a) { System.out.println("hi"); } }\n' > Hello.java &&
			javac Hello.java && jar cf hello.jar Hello.class && rm Hello.class &&
			java -cp hello.jar Hello >/dev/null
			cd - >/dev/null
			if [ -n "$(seen "$(devino $T/j/hello.jar)" "$self")" ]; then
				echo "INFO jar on the classpath recorded (java mapped it)"
			else
				echo "INFO jar on the classpath not recorded: java reads jars with read(), not mmap"
			fi
		fi
	fi
	echo "runtime set: $(counter runtime_marked) runtime executables marked, $(counter runtime_read) read-only mappings by them"
}

test_lru() {
	local self n first last hot i
	load "$DIR/small/inventory-live.upatch"
	self=$(cgid_of_pid $$)
	mkdir -p $T/lru
	for i in $(seq 0 299); do [ -f $T/lru/f$i ] || head -c 4096 /dev/zero > $T/lru/f$i; done
	echo hot > $T/lru/hot
	for i in $(seq 0 299); do
		inv-bench mmap 1 x $T/lru/f$i >/dev/null
		[ $((i % 5)) = 0 ] && inv-bench mmap 1 x $T/lru/hot >/dev/null
	done
	n=$(inv-read seen 2>&1 >/dev/null | awk '{ print $2 }')
	first=$(seen "$(devino $T/lru/f0)" "$self")
	last=$(seen "$(devino $T/lru/f299)" "$self")
	hot=$(seen "$(devino $T/lru/hot)" "$self")
	echo "lru: max_entries 64, $n entries after 300+ distinct files; inserts $(counter insert) insert_failed $(counter insert_failed)"
	[ "$n" -le 64 ] && pass "inv_seen holds at most 64 entries ($n)" || fail "inv_seen holds $n entries"
	[ -z "$first" ] && pass "oldest entry evicted" || fail "oldest entry still present"
	[ -n "$last" ] && pass "newest entry present" || fail "newest entry missing"
	[ -n "$hot" ] && pass "entry hit every 5 inserts survived: $hot" || echo "INFO entry hit every 5 inserts was evicted"
	[ "$(counter insert_failed)" = 0 ] && pass "no failed inserts" || fail "failed inserts"
	inv-read events 1 >/dev/null 2>&1
	for _ in $(seq 25); do inv-bench mmap 1 x $T/lru/f* >/dev/null; done
	echo "lru: after 7500 more first sightings undrained: ringbuf_drop $(counter ringbuf_drop), insert $(counter insert)"
	[ "$(counter ringbuf_drop)" -gt 0 ] && pass "ring buffer full counts drops" || fail "no ring buffer drops counted"
	echo "lru: $(inv-read events 1 2>&1 >/dev/null)"
	load "$DIR/inventory-live.upatch"
}

# Overlay mounts outside docker: layers on one file system or on two
# (tmpfs lower, ext4 upper), with xino off and on. Executes a file of
# the lower and one of the upper layer and compares inv_seen with stat().
test_overlay_layers() {
	local self opts f di line
	self=$(cgid_of_pid $$)
	for opts in "same xino=off" "split xino=off" "split xino=on" "split xino=auto"; do
		umount /mnt/invov 2>/dev/null
		rm -rf /opt/invov /run/invov; mkdir -p /opt/invov/up /opt/invov/wk /mnt/invov
		if [ "${opts% *}" = same ]; then mkdir -p /opt/invov/lo; lower=/opt/invov/lo
		else mkdir -p /run/invov/lo; lower=/run/invov/lo; fi
		cp /usr/bin/md5sum $lower/lowerbin
		cp /usr/bin/sha1sum /opt/invov/up/upperbin
		mount -t overlay overlay -o "lowerdir=$lower,upperdir=/opt/invov/up,workdir=/opt/invov/wk,${opts#* }" /mnt/invov || {
			echo "INFO overlay ${opts} not mountable"; continue; }
		for f in lowerbin upperbin; do
			/mnt/invov/$f /etc/hostname >/dev/null
			di=$(devino /mnt/invov/$f)
			line=$(inv-read seen 2>/dev/null | awk -v i="${di#* }" -v c="$self" '$2 == i && $3 == c')
			if [ -n "$(seen "$di" "$self")" ]; then
				pass "overlay $opts $f: stat $di equals inv_seen"
			elif [ "$opts" = "split xino=off" ]; then
				echo "KNOWN overlay $opts $f: stat $di, inv_seen has the overlay's device: [$(echo "$line" | cut -f1,2 | tr '\n\t' '; ')]"
			else
				fail "overlay $opts $f: stat $di, inv_seen has [$(echo "$line" | cut -f1,2 | tr '\n\t' '; ')] (same ino, other dev) / layer file $(devino $( [ $f = lowerbin ] && echo $lower/lowerbin || echo /opt/invov/up/upperbin))"
			fi
		done
		grep " /mnt/invov " /proc/mounts | sed 's/^/INFO mount: /'
		umount /mnt/invov
	done
	rm -rf /opt/invov /run/invov
}

# Three files with one inode number: the top level and two subvolumes of
# a btrfs. stat() gives each its subvolume's device; inv_seen must too.
test_btrfs() {
	local self f di
	command -v mkfs.btrfs >/dev/null || { echo "INFO no mkfs.btrfs"; return; }
	modprobe btrfs || { echo "INFO no btrfs module"; return; }
	load "$DIR/inventory-live.upatch"
	self=$(cgid_of_pid $$)
	truncate -s 1G /opt/btr.img && mkfs.btrfs -q -f /opt/btr.img &&
		mkdir -p /mnt/btr && mount -o loop /opt/btr.img /mnt/btr || {
		fail "btrfs setup"; return; }
	btrfs -q subvolume create /mnt/btr/@a && btrfs -q subvolume create /mnt/btr/@b
	cp /usr/bin/md5sum /mnt/btr/top1
	cp /usr/bin/sha1sum /mnt/btr/@a/bin1
	cp /usr/bin/sha256sum /mnt/btr/@b/bin1
	echo "btrfs: super block device $(grep ' /mnt/btr ' /proc/self/mountinfo | cut -d' ' -f3)"
	for f in /mnt/btr/top1 /mnt/btr/@a/bin1 /mnt/btr/@b/bin1; do
		$f /etc/hostname >/dev/null
		di=$(devino $f)
		if [ -n "$(seen "$di" "$self")" ]; then
			pass "btrfs $f: stat $di equals inv_seen"
		else
			fail "btrfs $f: stat $di not in inv_seen"
		fi
	done
	inv-read seen 2>/dev/null | awk -v c="$self" '$3 == c && $2 == 257' | sed 's/^/btrfs: inv_seen /'
	umount /mnt/btr; rm -f /opt/btr.img
}

prog_stats() {
	bpftool prog show -j 2>/dev/null | python3 -c '
import json, sys
for p in json.load(sys.stdin):
    if p.get("name") in ("inv_exec", "inv_mmap_file"):
        print(p["name"], p.get("run_cnt", 0), p.get("run_time_ns", 0))'
}

workloads() {
	python3 $DIR/exec-bench.py 5000 /bin/true
	python3 $DIR/exec-bench.py 2000 /bin/ls /usr/lib
	local s
	s=$(date +%s.%N)
	for _ in $(seq 40); do python3 -c 'import numpy' 2>/dev/null; done
	echo "numpy n=40 secs=$(awk -v s="$s" -v e="$(date +%s.%N)" 'BEGIN { printf "%.3f", e - s }')"
	inv-bench mmap 200000 rx "$(ldconfig -p | awk '/libc.so.6 .*x86-64/ { print $NF; exit }')"
	inv-bench mmap 200000 r $T/data-c.bin
}

test_bench() {
	local round
	sysctl -qw kernel.bpf_stats_enabled=0
	for round in 1 2 3; do
		load "$DIR/inventory-live.upatch"
		workloads | sed "s/^/bench on  r$round: /"
		unload
		workloads | sed "s/^/bench off r$round: /"
	done
	load "$DIR/inventory-live.upatch"
	sysctl -qw kernel.bpf_stats_enabled=1
	local w before after
	for w in "python3 $DIR/exec-bench.py 5000 /bin/true" \
		"python3 $DIR/exec-bench.py 2000 /bin/ls /usr/lib" \
		"inv-bench mmap 200000 rx $(ldconfig -p | awk '/libc.so.6 .*x86-64/ { print $NF; exit }')" \
		"inv-bench mmap 200000 r $T/data-c.bin"; do
		before=$(prog_stats)
		$w >/dev/null
		after=$(prog_stats)
		paste <(echo "$before") <(echo "$after") | awk -v w="$w" \
			'{ n = $5 - $2; t = $6 - $3; if (n) printf "stats %s: %s runs=%d mean_ns=%.0f\n", w, $1, n, t / n }'
	done
	before=$(prog_stats)
	for _ in $(seq 40); do python3 -c 'import numpy' 2>/dev/null; done
	after=$(prog_stats)
	paste <(echo "$before") <(echo "$after") | awk \
		'{ n = $5 - $2; t = $6 - $3; if (n) printf "stats numpy x40: %s runs=%d mean_ns=%.0f\n", $1, n, t / n }'
	echo "counters: $(inv-read counters | tr '\n' ' ')"
	echo "entries: $(inv-read seen 2>&1 >/dev/null)"
}

setup_tools
case $PHASE in
functional) loaded || load "$DIR/inventory-live.upatch"
	test_docker; test_cron_dlopen; test_runtime; test_overlay_layers ;;
btrfs) test_btrfs ;;
overlay) loaded || load "$DIR/inventory-live.upatch"; test_overlay_layers ;;
lru) test_lru ;;
bench) test_bench ;;
esac
inv-read counters | sed 's/^/counter /'
echo "FAILS $FAILS"
