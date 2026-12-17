// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * inventory-live: records every file a task executes and every file it
 * maps for execution, once per file and cgroup, so that `shirudo
 * inventory` finds what ran even after the process exited. A task whose
 * executable is a language runtime also has its read-only mappings
 * recorded, which catches the JDK's modules image and .NET assemblies.
 * Nothing is refused: every program returns 0. All are lsm programs,
 * whose runs the kernel does not skip.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "misc.h"

char _license[] SEC("license") = "Dual BSD/GPL";

/* Fixed in the signed object: rebuild with -DINV_SEEN_MAX=<n> to change. */
#ifndef INV_SEEN_MAX
#define INV_SEEN_MAX		65536
#endif
#define INV_RUNTIME_MAX		1024
#define INV_RINGBUF_SIZE	(256 * 1024)
#define INV_NAME_LEN		16
/* last_ns and last_pid move on a hit only once this much time passed. */
#define INV_LAST_NS_STEP	1000000000ULL

#define INV_KIND_EXEC		1
#define INV_KIND_MMAP		2

#define PROT_READ		0x1
#define PROT_EXEC		0x4
#define EEXIST			17
#define BTRFS_SUPER_MAGIC	0x9123683e
#define MINORBITS		20
#define MINORMASK		((1U << MINORBITS) - 1)

enum inv_counter {
	INV_C_HIT,
	INV_C_INSERT,
	INV_C_RINGBUF_DROP,
	INV_C_INSERT_FAILED,
	INV_C_KIND_ADDED,
	INV_C_RUNTIME_MARKED,
	INV_C_RUNTIME_READ,
	INV_COUNTERS,
};

/* The layout `shirudo inventory` reads: see README.md. */
struct inv_key {
	__u64	dev;
	__u64	ino;
	__u64	cgroup_id;
};

struct inv_val {
	__u64	first_ns;
	__u64	last_ns;
	__u32	count;
	__u32	kind;
	__u32	last_pid;
	__u32	pad;
};

struct inv_event {
	struct inv_key	key;
	__u32		kind;
	__u32		pid;
};

struct inv_file_id {
	__u64	dev;
	__u64	ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, INV_SEEN_MAX);
	__type(key, struct inv_key);
	__type(value, struct inv_val);
} inv_seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, INV_RINGBUF_SIZE);
} inv_new SEC(".maps");

/* Executables named like a language runtime, by file identity. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, INV_RUNTIME_MAX);
	__type(key, struct inv_file_id);
	__type(value, __u32);
} inv_runtime SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, INV_COUNTERS);
	__type(key, __u32);
	__type(value, __u64);
} inv_counters SEC(".maps");

/*
 * With preemptible RCU another task's run of the lsm program can come
 * between on the CPU, so even the per-CPU counters add atomically.
 */
static __always_inline void count(__u32 counter)
{
	__u64 *value = bpf_map_lookup_elem(&inv_counters, &counter);

	if (value)
		__sync_fetch_and_add(value, 1);
}

/* The kernel's dev_t as stat() reports it in st_dev (new_encode_dev()). */
static __always_inline __u64 encode_dev(dev_t dev)
{
	__u32 major = dev >> MINORBITS;
	__u32 minor = dev & MINORMASK;

	return (minor & 0xff) | (major << 8) | ((__u64)(minor & ~0xffU) << 12);
}

/*
 * btrfs numbers inodes per subvolume and stat() reports each subvolume's
 * own anonymous device, which the super block does not carry: without it
 * the files of two subvolumes with one inode number would share a key.
 * The types come from the btrfs module's BTF, present when the module was
 * loaded before the upatch.
 */
struct btrfs_root___inv {
	dev_t	anon_dev;
} __attribute__((preserve_access_index));

struct btrfs_inode___inv {
	struct btrfs_root___inv	*root;
	struct inode		vfs_inode;
} __attribute__((preserve_access_index));

static __always_inline dev_t inode_stat_dev(struct inode *inode)
{
	bool btrfs_known = bpf_core_type_exists(struct btrfs_inode___inv);
	struct super_block *sb = inode->i_sb;
	struct btrfs_inode___inv *btrfs;
	dev_t dev;

	if (btrfs_known && sb->s_magic == BTRFS_SUPER_MAGIC) {
		btrfs = (void *)inode -
			bpf_core_field_offset(struct btrfs_inode___inv,
					      vfs_inode);
		dev = BPF_CORE_READ(btrfs, root, anon_dev);
		if (dev)
			return dev;
	}
	return sb->s_dev;
}

/*
 * The kernel pointers are read with direct loads, which the JIT inlines,
 * rather than BPF_CORE_READ(), a helper call per field: this runs on
 * every mapping of a file.
 */
static __always_inline bool file_id_of(struct file *file,
				       struct inv_file_id *id)
{
	struct inode *inode = file->f_inode;

	if (!inode)
		return false;
	id->ino = inode->i_ino;
	id->dev = encode_dev(inode_stat_dev(inode));
	return id->ino != 0;
}

static __always_inline void post_event(const struct inv_key *key, __u32 kind,
				       __u32 pid)
{
	struct inv_event event = {
		.key = *key,
		.kind = kind,
		.pid = pid,
	};

	if (bpf_ringbuf_output(&inv_new, &event, sizeof(event), 0))
		count(INV_C_RINGBUF_DROP);
}

/*
 * A hit adds to the count and, at most once a second, moves last_ns:
 * the libraries every process maps are hit on every CPU, and a store
 * each time would bounce their value's cache line between CPUs.
 */
static __always_inline void seen_again(const struct inv_key *key,
				       struct inv_val *val, __u32 kind,
				       __u32 pid, __u64 now)
{
	count(INV_C_HIT);
	__sync_fetch_and_add(&val->count, 1);
	if (now - READ_ONCE(val->last_ns) >= INV_LAST_NS_STEP) {
		WRITE_ONCE(val->last_ns, now);
		WRITE_ONCE(val->last_pid, pid);
	}
	if (READ_ONCE(val->kind) & kind)
		return;
	if (__sync_fetch_and_or(&val->kind, kind) & kind)
		return;
	count(INV_C_KIND_ADDED);
	post_event(key, kind, pid);
}

/* A first sighting: insert, and post the key, unless another run won. */
static void seen_first(const struct inv_key *key, __u32 kind, __u32 pid,
		       __u64 now)
{
	struct inv_val fresh = {
		.first_ns = now,
		.last_ns = now,
		.count = 1,
		.kind = kind,
		.last_pid = pid,
	};
	struct inv_val *val;
	long err;

	err = bpf_map_update_elem(&inv_seen, key, &fresh, BPF_NOEXIST);
	if (!err) {
		count(INV_C_INSERT);
		post_event(key, kind, pid);
		return;
	}
	if (err != -EEXIST) {
		count(INV_C_INSERT_FAILED);
		return;
	}
	val = bpf_map_lookup_elem(&inv_seen, key);
	if (val)
		seen_again(key, val, kind, pid, now);
}

static void record(struct file *file, __u32 kind)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 now = bpf_ktime_get_boot_ns();
	struct inv_file_id id;
	struct inv_key key;
	struct inv_val *val;

	if (!file_id_of(file, &id))
		return;
	key.dev = id.dev;
	key.ino = id.ino;
	key.cgroup_id = bpf_get_current_cgroup_id();

	val = bpf_map_lookup_elem(&inv_seen, &key);
	if (val)
		seen_again(&key, val, kind, pid, now);
	else
		seen_first(&key, kind, pid, now);
}

static __always_inline bool name_is(const char *name, __u32 len,
				    const char *want, __u32 want_len,
				    bool prefix)
{
	__u32 i;

	if (prefix ? len < want_len : len != want_len)
		return false;
	for (i = 0; i < want_len && i < INV_NAME_LEN; i++)
		if (name[i] != want[i])
			return false;
	return true;
}

/*
 * The names of the runtimes whose read-only mappings are recorded: the
 * last component of the executed file, after symbolic links, so
 * python3 is python3.12 and ruby is ruby3.3.
 */
static __always_inline bool runtime_name(const char *name, __u32 len)
{
	return name_is(name, len, "java", 4, false) ||
	       name_is(name, len, "dotnet", 6, false) ||
	       name_is(name, len, "node", 4, false) ||
	       name_is(name, len, "nodejs", 6, false) ||
	       name_is(name, len, "python3", 7, true) ||
	       name_is(name, len, "ruby", 4, true) ||
	       name_is(name, len, "php", 3, true);
}

static void mark_runtime(struct file *file)
{
	struct qstr d_name = file->f_path.dentry->d_name;
	char name[INV_NAME_LEN] = {};
	struct inv_file_id id;
	__u32 one = 1;

	if (d_name.len > INV_NAME_LEN)
		return;
	if (bpf_probe_read_kernel(name, sizeof(name), d_name.name) ||
	    !runtime_name(name, d_name.len) || !file_id_of(file, &id))
		return;
	if (bpf_map_lookup_elem(&inv_runtime, &id))
		return;
	if (!bpf_map_update_elem(&inv_runtime, &id, &one, BPF_NOEXIST))
		count(INV_C_RUNTIME_MARKED);
}

static __always_inline bool current_is_runtime(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct inv_file_id id;
	struct file *exe;

	exe = task->mm->exe_file;
	if (!exe || !file_id_of(exe, &id))
		return false;
	return !!bpf_map_lookup_elem(&inv_runtime, &id);
}

/* A failed execve() never reaches this hook. */
SEC("lsm/bprm_committed_creds")
void BPF_PROG(inv_exec, const struct linux_binprm *bprm)
{
	struct file *file = bprm->file;

	if (!file)
		return;
	record(file, INV_KIND_EXEC);
	mark_runtime(file);
}

/* A file mapped to read and made executable afterwards. */
SEC("lsm/file_mprotect")
int BPF_PROG(inv_file_mprotect, struct vm_area_struct *vma,
	     unsigned long reqprot, unsigned long prot)
{
	struct file *file = vma->vm_file;

	if (file && (prot & PROT_EXEC))
		record(file, INV_KIND_MMAP);
	return 0;
}

SEC("lsm/mmap_file")
int BPF_PROG(inv_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags)
{
	if (!file)
		return 0;
	if (prot & PROT_EXEC) {
		record(file, INV_KIND_MMAP);
		return 0;
	}
	if ((prot & PROT_READ) && current_is_runtime()) {
		count(INV_C_RUNTIME_READ);
		record(file, INV_KIND_MMAP);
	}
	return 0;
}
