# inventory-live

The `inventory-live` package installs the `inventory-live` upatch, which
keeps the software inventory of a host live. It records each file that a
task executes and each file that a task maps for execution, once per
file and cgroup, so `shirudo inventory` reports what ran even after the
process exited: a library that a cron job loads at 03:00 shows up as
loaded. It observes and refuses nothing.

## How it works

| Hook | Records |
|---|---|
| `lsm/bprm_committed_creds` | the file the task now runs: the binary, or the interpreter of a script |
| `lsm/mmap_file` | a file mapped with `PROT_EXEC`: shared libraries, `dlopen()`, the binary and its loader |
| `lsm/file_mprotect` | a mapped file made executable with `mprotect()`, as a loader does that maps to read first |
| `lsm/mmap_file` | a file mapped with `PROT_READ` alone, by a task whose executable is a language runtime |

A runtime is an executable whose name, the last part of its path after
symbolic links, is `java`, `dotnet`, `node`, `nodejs`, or begins with
`python3`, `ruby` or `php`. The upatch marks one by its device and inode
when it is executed, in `inv_runtime` (1,024 files, LRU), so the threads
and children it forks without a new `execve()` count too. These read-only
mappings catch the JDK's `lib/modules` image and .NET assemblies. A
runtime executed before the load is marked at its next `execve()`.

### Maps

`inv_seen`, an LRU hash of 65,536 entries, holds one entry per file and
cgroup:

```c
struct inv_key {
	__u64	dev;		/* st_dev, as stat() reports it */
	__u64	ino;		/* st_ino */
	__u64	cgroup_id;	/* cgroup v2 id: inode number of the cgroup directory */
};

struct inv_val {
	__u64	first_ns;	/* CLOCK_BOOTTIME */
	__u64	last_ns;	/* CLOCK_BOOTTIME, moves at most once a second */
	__u32	count;		/* executions and mappings; wraps at 2^32 */
	__u32	kind;		/* 1 executed, 2 mapped, 3 both */
	__u32	last_pid;	/* thread group id, in the initial PID namespace */
	__u32	pad;
};
```

`dev` is the kernel's device number converted the way `stat()` converts
it (`new_encode_dev()`), so it equals `st_dev` and glibc's
`makedev(major, minor)`. On most file systems that is the super block's
device, field 3 of `/proc/<pid>/mountinfo`. stat() reports another
device in two cases:

- On btrfs, stat() reports the device of each subvolume, and the upatch
  reads it as `btrfs_getattr()` does. Without that, files in two
  subvolumes with the same inode number would share a key. This needs
  the types from the btrfs module's BTF, so load the module before the
  upatch. A btrfs mounted after a load that did not have those types
  falls back to the super block's device.
- On an overlayfs whose layers are on different file systems and that
  runs without `xino`, stat() reports a device of the layer for each
  file. The upatch records the overlay's own device, which is the one in
  `mountinfo`. The inode number matches. Docker's and containerd's
  overlay mounts keep every layer on one file system, and `xino=auto`
  matches as well.

A container's files are recorded as the container sees them: the
overlay's device and inode, which equal `stat()` through
`/proc/<pid>/root`, under the container's cgroup id.

`kind` is a bit mask. The ELF loader maps a binary after the
`bprm_committed_creds` hook ran, so an executed binary usually shows up
first as executed (1) and then gains mapped (3).

`inv_new`, a ring buffer of 256 KiB, receives `{struct inv_key; __u32
kind; __u32 pid}` (32 bytes) when an entry is inserted and when an entry
gains a kind bit. Nothing posts on a plain hit. If no reader drains it,
the buffer fills after about 6,500 records and the drops are counted.
`inv_seen` stays complete either way. A key that the LRU evicted is
posted again when it is seen again.

`inv_counters`, a per-CPU array summed by the reader, counts in order:
`hit`, `insert`, `ringbuf_drop`, `insert_failed`, `kind_added`,
`runtime_marked` and `runtime_read` (read-only mappings recorded for a
runtime).

```sh
shirudo upatch map inventory-live inv_seen
shirudo upatch map inventory-live inv_counters
```

`shirudo inventory` reads `inv_seen` the same way and merges it into its
scan.

### Size

The sizes are compiled into the signed object. To change the number of
entries, rebuild with `shirudo build inventory-live.bpf.c
--extra-cflags -DINV_SEEN_MAX=<n>` and sign the result again. An entry
takes about 56 bytes of key and value plus the hash table's overhead, so
65,536 entries take about 6 MiB, preallocated at load. The kernel's LRU
starts to evict before the table is full: in a test with 64 entries it
held 45 to 54. Allow room to spare.

### Preemption model

The programs are written for preemptible RCU, the weakest model, which
distribution kernels boot with `PREEMPT_DYNAMIC`. The code is correct on
every model:

- Other CPUs update the same `inv_seen` value at the same time, so
  `count` is added and `kind` is ORed atomically. `last_ns` and
  `last_pid` are single stores, last writer wins.
- A new key is inserted with `BPF_NOEXIST`. If another run inserted it
  first, the program looks it up again and counts a hit, so each key is
  posted to `inv_new` once.
- With preemptible RCU, another task's `lsm` run can come between on
  the same CPU, so the per-CPU counters are added atomically too.

### Cost

Measured with `kernel.bpf_stats_enabled=1` on Ubuntu 24.04 (6.8) and
Debian 13 (6.12), in 4-vCPU KVM guests on a busy host
(`test/results/2026-11-29`):

| Event | Mean run time |
|---|---|
| `execve()` (`inv_exec`, hit) | 0.85-1.4 us |
| `PROT_EXEC` mapping of a file already seen (hit) | 0.26-0.43 us |
| `PROT_READ` mapping by a task that is not a runtime | 0.12-0.14 us |
| mappings of a numpy import, inserts included | 0.6-1.1 us |

Executing a dynamically linked program costs one `inv_exec` run and
about 17 mappings, some 6 to 8 us in all. That is under 1% of the 1.3 to
4 ms a fork, `execve()` and wait took in these guests, which is less
than the run-to-run noise. A loop of `mmap()` and `munmap()` of libc
took 0.6 to 1.0 us longer per pair with the upatch: the program plus the
BPF LSM trampoline. A hit costs one hash lookup and two atomic adds. A
first sighting adds an insert and a ring buffer record. No program
sleeps, loops over input, or reads user memory.

## What breaks

Nothing is refused: every program returns 0. The cost is the time under
Cost and about 6 MiB of kernel memory for `inv_seen`, preallocated at
load, plus the 256 KiB ring buffer.

## Not covered

- Files that a process reads with `read()` rather than mapping are not
  recorded. That includes Python and Ruby sources and bytecode, Node.js
  modules, and jars, which the JDK reads through its own zip code. The
  inventory finds those by scanning the language trees of a process.
  An interpreter executing in `inv_seen` tells it when to scan.
- A script started through `#!` is recorded as its interpreter. The
  script file is not recorded.
- The map is empty after each load. Unloading, upgrading the package
  and rebooting all lose what was recorded.
- The cgroup id of a process that exited stays in the key. The cgroup
  directory of a transient unit or a stopped container is removed with
  it, so map ids to names while they still exist: when the event
  arrives in `inv_new`, or from a cache.
- A run of `lsm/mmap_file` or `lsm/file_mprotect` happens before the
  mapping or the change. One that fails afterwards is still recorded.
  One that an LSM before this one refused is not.
- A key holds the device and the inode number, not the inode's
  generation: a file that takes the number of a deleted one continues
  its entry, and is not posted to `inv_new` as new.
- The LRU evicts without a count. The entries it dropped are the
  `insert` counter less the entries `inv_seen` holds.

## Builds

One build per supported distribution, bound to its kernels
(`pkg:generic/linux?distro=<release>`) with the BPF LSM active
(`bpf_lsm = ["active"]`), since every program is an LSM program:

| Variant | Kernel lines |
|---|---|
| `ubuntu-24.04` | 6.8, 6.11, 6.14, 6.17, 7.0 |
| `ubuntu-26.04` | 7.0 |
| `debian-12` | 6.1, 6.12 (backports) |
| `debian-13` | 6.12, 7.2, 7.3 (backports) |
| `rhel-9` | 5.14 (RHEL 9.6 and later, and its rebuilds) |
| `rhel-10` | 6.12 |

Each range is closed at its line: a new kernel line gets a build once
the package has loaded there. It was run on Ubuntu 24.04 (6.8) and
Debian 13 (6.12); the other lines have the same LSM hooks and BPF
helpers, which 5.14 already has.

### Test

The tests load BPF and run as root in a test VM, never on a machine you
care about; they are not run by the build:

- `test/vm-test.sh DIR functional|lru|bench`: DIR holds the built
  `inventory-live.upatch` and its unload directive, `small/` (the same
  built with `-DINV_SEEN_MAX=64`, for `lru`), `inv-read.c` and
  `inv-bench.c`; the signing certificate must be in `/etc/shirudo/keys`
  and shirudo initialized. `functional` covers docker exec, a cron
  `dlopen()`, runtime reads and overlayfs and btrfs device and inode
  numbers against `stat()`.
- `test/inv-read.c` reads `inv_seen`; `test/inv-bench.c` and
  `test/exec-bench.py` measure the cost.
- `test/results/2026-11-29/` holds the runs on Ubuntu 24.04 and
  Debian 13.

## Install

shirudo-agent installs the build that fits the host. By hand:

```sh
sudo shirudo bpm install oci://<registry>/<namespace>/inventory-live:1.0.0-<variant>
```

## References

- `shirudo inventory`, which reads `inv_seen` and merges it into its
  scan.
