// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Conformal Shield Registry contributors
 *
 * php2shell: a task that executed a PHP or web server binary, and every
 * task it starts, carries a role; Apache takes the php role only once it
 * maps a PHP module (mod_php). A task with a role does not execute a
 * program with a network socket on its standard descriptors, an
 * interactive shell, a network tool or a script interpreter, a file
 * without a name on disk or one that a task of its role wrote, and an
 * nginx task executes nothing but nginx. A dynamic loader and a
 * multi-call binary are judged as the program their arguments name.
 * gen_config_rodata.py writes php2shell_config, the names of the roles and
 * classes and the mode, at build time.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

#define P2S_NAME_LEN		16
#define P2S_ROLE_NAMES_MAX	8
#define P2S_EXEC_NAMES_MAX	56
/* A path or an argument is read whole only when shorter than this. */
#define P2S_WORD_LEN		64
/* The longest option of a shell or a loader is shorter than this. */
#define P2S_OPTION_LEN		32
/* The arguments read: a loader's and a shell's options end before it. */
#define P2S_ARGV_MAX		32
#define P2S_ANCESTORS_MAX	8
#define P2S_STDIO_FDS		3
#define P2S_WRITTEN_MAX		65536

#define P2S_ROLE_PHP		0x1
#define P2S_ROLE_NGINX		0x2
/*
 * A web server that may run PHP in its own processes (Apache): it takes
 * the php role once it maps a PHP module for execution (mod_php,
 * php_module), and holds no rule before. An Apache that serves only CGI,
 * proxies or static files is no PHP host.
 */
#define P2S_ROLE_PHP_HOST	0x4

#define P2S_CLASS_SHELL		0x01
#define P2S_CLASS_NET_TOOL	0x02
#define P2S_CLASS_INTERPRETER	0x04
#define P2S_CLASS_ALLOWED	0x08
#define P2S_CLASS_NGINX		0x10
#define P2S_CLASS_MULTICALL	0x20
#define P2S_CLASS_LOADER	0x40
/* A PHP module a web server maps: makes a php_host task a php one. */
#define P2S_CLASS_PHP_MODULE	0x80

/*
 * A class that lets a program run counts only for the file itself. One
 * that restricts it also counts for the name the file was reached by,
 * and one that says how the file reads its arguments is the file's own.
 */
#define P2S_CLASSES_PERMIT	(P2S_CLASS_ALLOWED | P2S_CLASS_NGINX)
#define P2S_CLASSES_RESTRICT	(P2S_CLASS_SHELL | P2S_CLASS_NET_TOOL | \
				 P2S_CLASS_INTERPRETER)
#define P2S_CLASSES_ARGV	(P2S_CLASS_MULTICALL | P2S_CLASS_LOADER)

/* The modes of a rule, and of php2shell_config.mode. */
#define P2S_MODE_ENFORCE	0
#define P2S_MODE_AUDIT		1
#define P2S_MODE_OFF		2

/* The index of a rule in p2s_counts. */
enum p2s_rule {
	P2S_STDIO_SOCKET,
	P2S_INTERACTIVE_SHELL,
	P2S_NET_TOOL,
	P2S_INTERPRETER,
	P2S_ANON_EXEC,
	P2S_WRITTEN_EXEC,
	P2S_NGINX_EXEC,
	P2S_NOT_ALLOWED,
	P2S_RULES,
};

/* What the programs saw besides a rule broken, in p2s_events. */
enum p2s_event {
	P2S_EV_ROLE_PHP,
	P2S_EV_ROLE_NGINX,
	P2S_EV_EXEC_CHECKED,
	P2S_EV_STDIO_LISTENER,
	P2S_EV_ARGV_UNREAD,
	P2S_EV_MARKED,
	P2S_EV_MARK_FAILED,
	P2S_EV_ROLE_ADOPTED,
	/* Audit builds: a call enforce fails without a rule (see fail_call()). */
	P2S_EV_AUDIT_FAILED,
	P2S_EVENTS,
};

/* The rules a name decides, broken by a name that cannot be read. */
#define P2S_NAME_UNJUDGED	(1 << P2S_NET_TOOL | 1 << P2S_INTERACTIVE_SHELL)

/* The programs that give a task its role, in p2s_first_run. */
enum p2s_labeller {
	P2S_AT_FORK,
	P2S_AT_EXEC_CHECK,
	P2S_AT_EXEC_DONE,
	P2S_LABELLERS,
	/* The latest of them, once all ran. */
	P2S_ALL_RAN = P2S_LABELLERS,
	P2S_FIRST_RUNS,
};

#define EACCES			13
#define ENOMEM			12
#define AF_INET			2
#define AF_INET6		10
#define TCP_LISTEN		10
#define FMODE_WRITE		0x2
#define S_IFMT			00170000
#define S_IFSOCK		0140000
#define S_IFREG			0100000
/* The mode bits that let a group or others write. */
#define P2S_NOT_OWNER_WRITES	0022
/* Every page size is a multiple of it. */
#define P2S_PAGE_SIZE		4096
#define PROT_EXEC		0x4
#define TMPFS_MAGIC		0x01021994
#define RAMFS_MAGIC		0x858458f6
#define HUGETLBFS_MAGIC		0x958458f6

/*
 * x86-64 unless the build defines __TARGET_ARCH_arm64: upstream's
 * `shirudo build` defines no __TARGET_ARCH_, and every build binds to
 * x86_64.
 */
#if defined(__TARGET_ARCH_arm64)
#define P2S_ARM64		1
#define NR_EXECVE		221
#define NR_EXECVEAT		281
#else
#define NR_EXECVE		59
#define NR_EXECVEAT		322
#endif

/*
 * A name of an executable, or with wildcard the first len bytes of it.
 * gen_config_rodata.py packs these structs byte for byte.
 */
struct p2s_name {
	__u8	len;
	__u8	wildcard;
	__u8	role;
	__u8	classes;
	__u8	reserved[4];
	char	name[P2S_NAME_LEN];
};

struct p2s_config {
	__u32	nr_roles;
	__u32	nr_names;
	struct p2s_name	roles[P2S_ROLE_NAMES_MAX];
	struct p2s_name	names[P2S_EXEC_NAMES_MAX];
	/* P2S_MODE_AUDIT makes every rule that would refuse count instead. */
	__u32	mode;
};

const volatile struct p2s_config php2shell_config = {};

/*
 * The mode of each rule, compiled in: every rule enforces but
 * not_allowed, the strict mode, which is off. php2shell_config.mode
 * turns each rule that enforces into one that audits. P2S_TRACE writes
 * each rule broken to the kernel's trace buffer.
 */
#define P2S_STDIO_SOCKET_MODE		P2S_MODE_ENFORCE
#define P2S_INTERACTIVE_SHELL_MODE	P2S_MODE_ENFORCE
#define P2S_NET_TOOL_MODE		P2S_MODE_ENFORCE
#define P2S_INTERPRETER_MODE		P2S_MODE_ENFORCE
#define P2S_ANON_EXEC_MODE		P2S_MODE_ENFORCE
#define P2S_WRITTEN_EXEC_MODE		P2S_MODE_ENFORCE
#define P2S_NGINX_EXEC_MODE		P2S_MODE_ENFORCE
#define P2S_NOT_ALLOWED_MODE		P2S_MODE_OFF
#define P2S_TRACE			0

struct p2s_task {
	__u32	roles;
	/*
	 * P2S_CLASS_LOADER while the task runs a dynamic loader it executed
	 * as a program, with P2S_CLASS_SHELL once the program the loader was
	 * asked for passed as a shell.
	 */
	__u32	loader;
	/* What php2shell_exec found for the execve() under way. */
	__u32	exec_roles;
	__u32	exec_loader;
	/* P2S_ROLE_PHP_HOST: a web server that has not mapped a PHP module. */
	__u32	latent;
	__u32	latent_pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct p2s_task);
} p2s_roles SEC(".maps");

/* The roles whose tasks opened an inode for writing. */
struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} p2s_written SEC(".maps");

/* The same, for an inode the kernel evicted and read back since. */
struct p2s_inode_key {
	__u64	ino;
	__u32	dev;
	__u32	generation;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, P2S_WRITTEN_MAX);
	__type(key, struct p2s_inode_key);
	__type(value, __u32);
} p2s_written_ino SEC(".maps");

struct p2s_count {
	__u64	refused;
	__u64	audited;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, P2S_RULES);
	__type(key, __u32);
	__type(value, struct p2s_count);
} p2s_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, P2S_EVENTS);
	__type(key, __u32);
	__type(value, __u64);
} p2s_events SEC(".maps");

/* When each labeller first ran, in boot time. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, P2S_FIRST_RUNS);
	__type(key, __u32);
	__type(value, __u64);
} p2s_first_run SEC(".maps");

struct p2s_fname {
	__u32	len;
	char	s[P2S_NAME_LEN];
};

/* How php2shell_scan_word() reads the next argument. */
enum p2s_scan_state {
	P2S_SCAN_LOADER,
	P2S_SCAN_PROGRAM,
	P2S_SCAN_APPLET,
	P2S_SCAN_SHELL,
	P2S_SCAN_UNJUDGED,
};

/* The value a loader's --argv0 gave was read. */
#define P2S_ARGV0_GIVEN		0x80000000

/*
 * The arguments of an execve(), read one word at a time. word has room
 * for the part of an argument behind a page boundary, read on its own.
 */
struct p2s_scan {
	__u64		argv;
	__u32		index;
	__u32		state;
	__u32		len;
	/* Arguments still to come that are the value of an option. */
	__u32		values;
	__u32		value_of_minus_o;
	__u32		value_is_argv0;
	__u32		argv0;
	/* The classes of the names of the programs the arguments run. */
	__u32		classes;
	__u32		applet;
	__u32		broken;
	struct p2s_fname name;
	char		word[2 * P2S_WORD_LEN];
};

/* A sleepable run can interleave with another on its CPU. */
static __always_inline void count_event(__u32 event)
{
	__u64 *count = bpf_map_lookup_elem(&p2s_events, &event);

	if (count)
		__sync_fetch_and_add(count, 1);
}

/*
 * A value of php2shell_config.mode other than audit enforces: only audit,
 * spelled out, makes a rule refuse less.
 */
static __always_inline __u32 rule_mode(__u32 rule)
{
	__u32 mode = P2S_MODE_OFF;

	if (rule == P2S_STDIO_SOCKET)
		mode = P2S_STDIO_SOCKET_MODE;
	else if (rule == P2S_INTERACTIVE_SHELL)
		mode = P2S_INTERACTIVE_SHELL_MODE;
	else if (rule == P2S_NET_TOOL)
		mode = P2S_NET_TOOL_MODE;
	else if (rule == P2S_INTERPRETER)
		mode = P2S_INTERPRETER_MODE;
	else if (rule == P2S_ANON_EXEC)
		mode = P2S_ANON_EXEC_MODE;
	else if (rule == P2S_WRITTEN_EXEC)
		mode = P2S_WRITTEN_EXEC_MODE;
	else if (rule == P2S_NGINX_EXEC)
		mode = P2S_NGINX_EXEC_MODE;
	else if (rule == P2S_NOT_ALLOWED)
		mode = P2S_NOT_ALLOWED_MODE;
	if (mode == P2S_MODE_OFF)
		return P2S_MODE_OFF;
	if (mode == P2S_MODE_AUDIT || php2shell_config.mode == P2S_MODE_AUDIT)
		return P2S_MODE_AUDIT;
	return P2S_MODE_ENFORCE;
}

static __always_inline bool rule_on(enum p2s_rule rule)
{
	return rule_mode(rule) != P2S_MODE_OFF;
}

/*
 * A call the enforce builds fail without a rule broken: no memory for a
 * role, so the task would run without it, or an execve() without a file.
 * The audit builds refuse nothing: they count it and let it through.
 */
static __always_inline int fail_call(int err)
{
	if (php2shell_config.mode == P2S_MODE_AUDIT) {
		count_event(P2S_EV_AUDIT_FAILED);
		return 0;
	}
	return err;
}

static __always_inline void file_name(struct file *file,
				      struct p2s_fname *name)
{
	struct qstr d_name = BPF_CORE_READ(file, f_path.dentry, d_name);

	name->len = d_name.len;
	bpf_probe_read_kernel(name->s, sizeof(name->s), d_name.name);
}

static __always_inline bool
name_matches(const volatile struct p2s_name *entry,
	     const struct p2s_fname *name)
{
	__u32 len = entry->len;
	__u32 i;

	if (len > P2S_NAME_LEN ||
	    (entry->wildcard ? name->len < len : name->len != len))
		return false;
	for (i = 0; i < P2S_NAME_LEN; i++) {
		if (i >= len)
			break;
		if (entry->name[i] != name->s[i])
			return false;
	}
	return true;
}

/*
 * Global functions, verified once: inlined into a caller, the names of
 * the frozen config multiply the verifier's states.
 */
__noinline __u32 php2shell_role_of(const struct p2s_fname *name)
{
	__u32 nr_roles = php2shell_config.nr_roles;
	__u32 roles = 0;
	__u32 i;

	if (!name)
		return 0;
	for (i = 0; i < P2S_ROLE_NAMES_MAX; i++) {
		if (i >= nr_roles)
			break;
		if (name_matches(&php2shell_config.roles[i], name))
			roles |= php2shell_config.roles[i].role;
	}
	return roles;
}

/* The classes of name number i of the config if it matches, or 0. */
__noinline __u32 php2shell_name_classes(const struct p2s_fname *name, __u32 i)
{
	if (!name || i >= P2S_EXEC_NAMES_MAX ||
	    i >= php2shell_config.nr_names ||
	    !name_matches(&php2shell_config.names[i], name))
		return 0;
	return php2shell_config.names[i].classes;
}

/*
 * The classes of every name that matches, one global call for each name:
 * the verifier of Linux 6.1 then walks the compare once, not once for each
 * name and each set of classes found before it.
 */
__noinline __u32 php2shell_classes_of(const struct p2s_fname *name)
{
	__u32 nr_names = php2shell_config.nr_names;
	__u32 classes = 0;
	__u32 i;

	if (!name || !name->len)
		return 0;
	for (i = 0; i < P2S_EXEC_NAMES_MAX; i++) {
		if (i >= nr_names)
			break;
		classes |= php2shell_name_classes(name, i);
	}
	return classes;
}

/* Where the word ends, P2S_WORD_LEN for one that does not fit. */
__noinline __u32 php2shell_word_len(const struct p2s_scan *scan)
{
	__u32 i;

	if (!scan)
		return 0;
	for (i = 0; i < P2S_WORD_LEN; i++) {
		if (!scan->word[i])
			break;
	}
	return i;
}

/*
 * Set scan->name to the last component of the path that starts at byte
 * from of the word. A multi-call binary takes its applet from a name
 * less one leading dash, as a login shell is started.
 */
__noinline int php2shell_word_name(struct p2s_scan *scan, __u32 from,
				   bool applet)
{
	__u32 len, start, i;

	if (!scan)
		return 0;
	len = scan->len;
	start = from;
	/*
	 * From the end, to the first slash: a walk from the start that
	 * remembers the last one gives the verifier of Linux 6.1 a state
	 * for each place a slash can be, more than it walks.
	 */
	for (i = 0; i < P2S_WORD_LEN; i++) {
		__u32 at = len - 1 - i;

		if (i >= len || at < from)
			break;
		if (scan->word[at & (P2S_WORD_LEN - 1)] == '/') {
			start = at + 1;
			break;
		}
	}
	if (applet && start < len &&
	    scan->word[start & (P2S_WORD_LEN - 1)] == '-')
		start++;
	scan->name.len = start < len ? len - start : 0;
	/*
	 * The bytes past name.len are whatever follows the word, and no
	 * compare reads them: name_matches() looks at name.len first. A copy
	 * that tested each byte against it would give the verifier of Linux
	 * 6.1 a state for each place the name can end.
	 */
	for (i = 0; i < P2S_NAME_LEN; i++)
		scan->name.s[i] = scan->word[(start + i) & (P2S_WORD_LEN - 1)];
	return 0;
}

/*
 * The classes of the last component of a path the kernel holds, which
 * names a link where the file is one, as /bin/nc for busybox. A path
 * that does not fit the word has no name.
 */
static __always_inline __u32 path_classes(struct p2s_scan *scan,
					  const char *path)
{
	long len = bpf_probe_read_kernel_str(scan->word, P2S_WORD_LEN, path);

	if (len <= 1 || len >= P2S_WORD_LEN)
		return 0;
	scan->len = len - 1;
	php2shell_word_name(scan, 0, false);
	return php2shell_classes_of(&scan->name);
}

static __always_inline void inode_key(struct inode *inode,
				      struct p2s_inode_key *key)
{
	key->ino = BPF_CORE_READ(inode, i_ino);
	key->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key->generation = BPF_CORE_READ(inode, i_generation);
}

static __always_inline bool written_by(struct inode *inode, __u32 roles)
{
	struct p2s_inode_key key = {};
	__u32 *written;

	written = bpf_inode_storage_get(&p2s_written, inode, NULL, 0);
	if (written && (*written & roles))
		return true;
	inode_key(inode, &key);
	written = bpf_map_lookup_elem(&p2s_written_ino, &key);
	return written && (*written & roles);
}

/* A memfd, a file on tmpfs or ramfs, or one with no name left. */
static __always_inline bool anonymous(struct inode *inode)
{
	unsigned long magic = BPF_CORE_READ(inode, i_sb, s_magic);

	return !BPF_CORE_READ(inode, __i_nlink) || magic == TMPFS_MAGIC ||
	       magic == RAMFS_MAGIC || magic == HUGETLBFS_MAGIC;
}

static __always_inline bool root_alone_writes(struct inode *inode)
{
	__u32 mode = BPF_CORE_READ(inode, i_mode);

	return !BPF_CORE_READ(inode, i_uid.val) &&
	       !(mode & P2S_NOT_OWNER_WRITES);
}

/*
 * Whether a task of a role cannot have made the file or given it its
 * name: root owns the file and the directory that names it, and neither
 * a group nor others write them. A name a role can give, a link in /tmp
 * or a renamed file, earns no class that permits.
 */
static __always_inline bool beyond_a_role(struct file *file)
{
	struct inode *dir = BPF_CORE_READ(file, f_path.dentry, d_parent,
					  d_inode);

	return root_alone_writes(BPF_CORE_READ(file, f_inode)) &&
	       root_alone_writes(dir);
}

/*
 * The first time a labeller runs. Runs that race here store times a
 * moment apart, each one after its hook was attached: any of them will
 * do for started_unlabelled().
 */
static __always_inline void note_first_run(__u32 labeller)
{
	__u64 *first = bpf_map_lookup_elem(&p2s_first_run, &labeller);

	if (first && !*first)
		*first = bpf_ktime_get_boot_ns();
}

/*
 * When the last of the labellers first ran, 0 until all of them did.
 * Unrolled: a loop whose counter is the key on the stack is refused by
 * Linux 6.1 as an infinite loop, since the spilled counter loses its
 * bounds.
 */
static __noinline __u64 all_labellers_ran(void)
{
	__u64 *first, latest = 0;
	__u32 labeller;

#pragma unroll
	for (labeller = 0; labeller < P2S_LABELLERS; labeller++) {
		__u32 key = labeller;

		first = bpf_map_lookup_elem(&p2s_first_run, &key);
		if (!first || !*first)
			return 0;
		if (*first > latest)
			latest = *first;
	}
	return latest;
}

/*
 * Whether the task started before every labeller ran: its role, if it
 * has one, was never given, as after a load or a reload, which starts
 * with empty task storage.
 */
static __always_inline bool started_unlabelled(struct task_struct *task)
{
	__u32 all = P2S_ALL_RAN;
	__u64 *cached, since;

	cached = bpf_map_lookup_elem(&p2s_first_run, &all);
	if (!cached)
		return true;
	since = *cached;
	if (!since) {
		since = all_labellers_ran();
		if (!since)
			return true;
		*cached = since;
	}
	return task->start_boottime <= since;
}

static __always_inline void exe_name(struct task_struct *task,
				     struct p2s_fname *name)
{
	struct qstr d_name = BPF_CORE_READ(task, mm, exe_file, f_path.dentry,
					   d_name);

	name->len = d_name.len;
	bpf_probe_read_kernel(name->s, sizeof(name->s), d_name.name);
}

/*
 * Give a task that ran before the load the role its executable or that
 * of a parent names, and the storage that says it was looked at. The
 * walk up the parents needs rcu_read_lock(): only programs that do not
 * sleep call it. A task with a role that gets no storage would run
 * unconfined, so that fails its call.
 */
static __noinline int adopt_current(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct task_struct *ancestor = task, *parent;
	struct p2s_fname name = {};
	struct p2s_task *state;
	__u32 roles = 0, loader, latent;
	__u32 depth;

	exe_name(task, &name);
	loader = php2shell_classes_of(&name) & P2S_CLASS_LOADER;
	for (depth = 0; depth < P2S_ANCESTORS_MAX; depth++) {
		exe_name(ancestor, &name);
		roles |= php2shell_role_of(&name);
		parent = BPF_CORE_READ(ancestor, real_parent);
		if (!parent || parent == ancestor)
			break;
		ancestor = parent;
	}
	state = bpf_task_storage_get(&p2s_roles, task, NULL,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	/* A web server that ran before the load maps no module again until
	 * its next graceful restart: it stays a host until then. */
	latent = roles & P2S_ROLE_PHP_HOST;
	roles &= ~P2S_ROLE_PHP_HOST;
	if (!state)
		return roles ? fail_call(-ENOMEM) : 0;
	state->latent = latent;
	if (!roles)
		return 0;
	state->roles = roles;
	state->loader = loader;
	count_event(P2S_EV_ROLE_ADOPTED);
	return 0;
}

/*
 * The role of the current task, for a program that does not sleep. The
 * sleepable php2shell_exec looks the storage up after php2shell_adopt
 * ran for the same execve().
 */
static __always_inline int current_state(struct p2s_task **statep)
{
	struct task_struct *task = bpf_get_current_task_btf();
	int ret;

	*statep = bpf_task_storage_get(&p2s_roles, task, NULL, 0);
	if (*statep || !started_unlabelled(task))
		return 0;
	ret = adopt_current();
	if (ret)
		return ret;
	*statep = bpf_task_storage_get(&p2s_roles, task, NULL, 0);
	return 0;
}

static __always_inline bool stdio_fd_breaks(struct file **fds, __u32 fd)
{
	struct socket *sock;
	struct file *file;
	struct sock *sk;
	__u16 family;
	__u8 state;

	if (bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]) || !file)
		return false;
	if ((BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFSOCK)
		return false;
	sock = BPF_CORE_READ(file, private_data);
	sk = BPF_CORE_READ(sock, sk);
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return false;
	/* PHP-FPM serves on its listening socket as descriptor 0. */
	state = BPF_CORE_READ(sk, __sk_common.skc_state);
	if (state == TCP_LISTEN) {
		count_event(P2S_EV_STDIO_LISTENER);
		return false;
	}
	return true;
}

/*
 * An IPv4 or IPv6 socket other than a listener as fd 0, 1 or 2. Another
 * thread of the task can replace the descriptor table, which the kernel
 * frees after an RCU grace period: only php2shell_stdio, which does not
 * sleep and so runs inside rcu_read_lock(), calls it.
 */
static __noinline bool stdio_on_socket(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct files_struct *files;
	struct file **fds;
	__u32 max_fds, fd;

	files = BPF_CORE_READ(task, files);
	max_fds = BPF_CORE_READ(files, fdt, max_fds);
	fds = BPF_CORE_READ(files, fdt, fd);
	for (fd = 0; fd < P2S_STDIO_FDS; fd++) {
		if (fd >= max_fds)
			break;
		if (stdio_fd_breaks(fds, fd))
			return true;
	}
	return false;
}

/*
 * The argv the task passed to execve(), still in its old memory. False
 * for a call that is neither execve() nor execveat() of the kernel's own
 * word size, a 32-bit task's among them: its argv is not read.
 */
static __always_inline bool user_argv(__u64 *argv)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct pt_regs *regs;
	long nr;

	regs = (struct pt_regs *)bpf_task_pt_regs(task);
#if !defined(P2S_ARM64)
	nr = BPF_CORE_READ(regs, orig_ax);
	if (nr == NR_EXECVE)
		*argv = BPF_CORE_READ(regs, si);
	else if (nr == NR_EXECVEAT)
		*argv = BPF_CORE_READ(regs, dx);
	else
		return false;
#else
	nr = BPF_CORE_READ(regs, syscallno);
	if (nr == NR_EXECVE)
		*argv = BPF_CORE_READ(regs, regs[1]);
	else if (nr == NR_EXECVEAT)
		*argv = BPF_CORE_READ(regs, regs[2]);
	else
		return false;
#endif
	return true;
}

enum p2s_read {
	P2S_READ_END,
	P2S_READ_WORD,
	P2S_READ_FAILED,
};

/*
 * Read the next argument into the word, each byte of it once. A read of
 * P2S_WORD_LEN bytes can run past the argument into a page that is not
 * mapped, so one that would cross a page boundary reads up to it, and
 * then what the next page holds. The kernel copied the arguments before
 * this hook and reads them no more: another thread of the task can
 * change them in between, see README.md.
 */
static __always_inline enum p2s_read read_word(struct p2s_scan *scan)
{
	__u64 arg = 0, room;

	if (!scan->argv)
		return P2S_READ_END;
	if (bpf_copy_from_user(&arg, sizeof(arg),
			       (void *)(scan->argv +
					sizeof(arg) * scan->index)))
		return P2S_READ_FAILED;
	if (!arg)
		return P2S_READ_END;
	scan->index++;
	room = P2S_PAGE_SIZE - (arg & (P2S_PAGE_SIZE - 1));
	if (room >= P2S_WORD_LEN) {
		if (bpf_copy_from_user(scan->word, P2S_WORD_LEN, (void *)arg))
			return P2S_READ_FAILED;
	} else {
		room &= P2S_WORD_LEN - 1;
		if (bpf_copy_from_user(scan->word, room, (void *)arg))
			return P2S_READ_FAILED;
		/* Zeroes on failure, which ends the word at the boundary. */
		bpf_copy_from_user(scan->word + room, P2S_WORD_LEN,
				   (void *)(arg + room));
	}
	scan->len = php2shell_word_len(scan);
	return P2S_READ_WORD;
}

/* A name that is no start of "interactive", for php2shell_option_step(). */
#define P2S_NOT_INTERACTIVE	0xffu

/*
 * The letters of "interactive" matched after one more byte of an option
 * name, from those matched before it: zsh takes a name in any case and
 * with underscores anywhere. A global function, so that the loop below
 * keeps no count of its own: in a register, the verifier of Linux 6.1
 * would keep a state for each place and each count, more than it walks.
 */
__noinline __u32 php2shell_option_step(__u32 matched, __u32 c)
{
	static const char interactive[] = "interactive";

	if (matched >= sizeof(interactive) - 1)
		return P2S_NOT_INTERACTIVE;
	if (c == '_')
		return matched;
	if (c >= 'A' && c <= 'Z')
		c += 'a' - 'A';
	return c == (__u8)interactive[matched] ? matched + 1 :
						 P2S_NOT_INTERACTIVE;
}

/*
 * Whether the word from byte from on names the interactive option. A
 * shell that takes the start of a name needs three bytes to tell it from
 * ignoreeof.
 */
__noinline bool php2shell_names_interactive(const struct p2s_scan *scan,
					    __u32 from)
{
	__u32 matched = 0;
	__u32 i;
	__u8 c;

	if (!scan || from >= P2S_OPTION_LEN)
		return false;
	for (i = 0; i < P2S_OPTION_LEN; i++) {
		c = scan->word[(from + i) & (P2S_WORD_LEN - 1)];
		if (!c)
			return matched >= 3;
		matched = php2shell_option_step(matched, c);
		if (matched == P2S_NOT_INTERACTIVE)
			return false;
	}
	return false;
}

enum p2s_option {
	P2S_OPTION_OTHER,
	P2S_OPTION_BARE,
	P2S_OPTION_WITH_VALUE,
};

/* Whether the word is the option, alone or as option=value. */
static __always_inline enum p2s_option
word_option(const struct p2s_scan *scan, const char *option, __u32 len)
{
	__u32 i;

	for (i = 0; i < P2S_OPTION_LEN; i++) {
		if (i >= len)
			break;
		if (scan->word[i] != option[i])
			return P2S_OPTION_OTHER;
	}
	if (!scan->word[len])
		return P2S_OPTION_BARE;
	return scan->word[len] == '=' ? P2S_OPTION_WITH_VALUE :
					P2S_OPTION_OTHER;
}

#define WORD_OPTION(scan, option) \
	word_option(scan, option, sizeof(option) - 1)

enum p2s_step {
	P2S_STEP_NEXT,
	P2S_STEP_DONE,
	P2S_STEP_INTERACTIVE,
	P2S_STEP_UNJUDGED,
};

/*
 * One cluster of a shell's short options, -x or +x. With - an i makes
 * the shell interactive. An o takes the next argument as the name of
 * an option, or in zsh the rest of the cluster, and bash's O takes the
 * next argument too.
 */
/*
 * One more argument is the value of an option. Through memory each time:
 * a count the loop below kept in a register would be a state of its own
 * for each count to the verifier of Linux 6.1, too many to walk.
 */
static __always_inline void take_value(struct p2s_scan *scan)
{
	volatile __u32 *values = &scan->values;

	*values = *values + 1;
}

static __always_inline enum p2s_step shell_cluster(struct p2s_scan *scan)
{
	bool minus = scan->word[0] == '-';
	__u32 i;
	char c;

	for (i = 1; i < P2S_OPTION_LEN; i++) {
		c = scan->word[i];
		if (!c)
			break;
		if (c == 'O') {
			take_value(scan);
			continue;
		}
		if (!minus && c == 'o')
			take_value(scan);
		if (!minus)
			continue;
		if (c == 'i')
			return P2S_STEP_INTERACTIVE;
		if (c != 'o')
			continue;
		take_value(scan);
		scan->value_of_minus_o = true;
		if (php2shell_names_interactive(scan, i + 1))
			return P2S_STEP_INTERACTIVE;
	}
	return P2S_STEP_NEXT;
}

/*
 * One argument of a shell, by the grammar dash, bash, busybox ash, zsh,
 * mksh and ksh share: options start with - or +, - or -- or the first
 * operand ends them. A value that looks like an option is read as one
 * as well: bash takes -norc for a long option, where this reads a
 * cluster whose o takes a value.
 */
__noinline int php2shell_shell_word(struct p2s_scan *scan)
{
	bool option, value = false;

	if (!scan)
		return P2S_STEP_DONE;
	option = scan->word[0] == '-' || scan->word[0] == '+';
	if (scan->values) {
		value = true;
		scan->values--;
		if (scan->value_of_minus_o) {
			if (scan->len >= P2S_OPTION_LEN)
				return P2S_STEP_UNJUDGED;
			if (php2shell_names_interactive(scan, 0))
				return P2S_STEP_INTERACTIVE;
		}
		if (!scan->values)
			scan->value_of_minus_o = false;
	}
	if (!option)
		return value ? P2S_STEP_NEXT : P2S_STEP_DONE;
	if (scan->len >= P2S_OPTION_LEN)
		return P2S_STEP_UNJUDGED;
	if (scan->word[0] == '+' || scan->word[1] != '-')
		return scan->word[0] == '-' && !scan->word[1] ?
		       P2S_STEP_DONE : shell_cluster(scan);
	if (!scan->word[2])
		return P2S_STEP_DONE;
	if (php2shell_names_interactive(scan, 2))
		return P2S_STEP_INTERACTIVE;
	if (WORD_OPTION(scan, "--rcfile") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--init-file") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--emulate") == P2S_OPTION_BARE)
		scan->values++;
	return P2S_STEP_NEXT;
}

/*
 * The word is the program a loader or a multi-call binary runs, or the
 * argv[0] a loader's --argv0 gives it. A multi-call binary runs the
 * applet argv[0] names, and the one its next argument names when that
 * is its own name.
 */
static __always_inline enum p2s_step scan_name(struct p2s_scan *scan,
					       __u32 from, bool applet)
{
	__u32 classes;

	if (scan->len >= P2S_WORD_LEN)
		return P2S_STEP_UNJUDGED;
	php2shell_word_name(scan, from, applet);
	classes = php2shell_classes_of(&scan->name);
	scan->classes |= classes & (P2S_CLASSES_RESTRICT | P2S_CLASSES_ARGV);
	scan->applet = classes;
	return P2S_STEP_NEXT;
}

static __always_inline enum p2s_step scan_applet(struct p2s_scan *scan)
{
	if (scan_name(scan, 0, true) == P2S_STEP_UNJUDGED)
		return P2S_STEP_UNJUDGED;
	if (scan->applet & P2S_CLASS_MULTICALL)
		return P2S_STEP_NEXT;
	if (!(scan->applet & P2S_CLASS_SHELL))
		return P2S_STEP_DONE;
	scan->state = P2S_SCAN_SHELL;
	return P2S_STEP_NEXT;
}

/*
 * The program a loader was asked to run. A loader runs a loader, which
 * reads its own options next. A multi-call binary gets the word, or the
 * value of --argv0, as its argv[0].
 */
static __always_inline enum p2s_step scan_program(struct p2s_scan *scan)
{
	__u32 argv0 = scan->argv0, program;

	if (scan_name(scan, 0, false) == P2S_STEP_UNJUDGED)
		return P2S_STEP_UNJUDGED;
	program = scan->applet;
	scan->argv0 = 0;
	if (program & P2S_CLASS_LOADER) {
		scan->state = P2S_SCAN_LOADER;
		return P2S_STEP_NEXT;
	}
	if (argv0 & P2S_ARGV0_GIVEN)
		scan->applet = argv0 & ~P2S_ARGV0_GIVEN;
	if (scan->applet & P2S_CLASS_MULTICALL) {
		scan->state = P2S_SCAN_APPLET;
		return P2S_STEP_NEXT;
	}
	if (!((program | scan->applet) & P2S_CLASS_SHELL))
		return P2S_STEP_DONE;
	scan->state = P2S_SCAN_SHELL;
	return P2S_STEP_NEXT;
}

static __always_inline enum p2s_step scan_argv0(struct p2s_scan *scan,
						__u32 from)
{
	if (scan_name(scan, from, true) == P2S_STEP_UNJUDGED)
		return P2S_STEP_UNJUDGED;
	scan->argv0 = scan->applet | P2S_ARGV0_GIVEN;
	return P2S_STEP_NEXT;
}

/*
 * One option of the loaders of glibc and musl, which both end their
 * options at -- or at the first argument that does not start with --.
 * An option neither of them has leaves the program unknown.
 */
static __always_inline enum p2s_step loader_option(struct p2s_scan *scan)
{
	enum p2s_option form;

	form = WORD_OPTION(scan, "--argv0");
	if (form == P2S_OPTION_WITH_VALUE)
		return scan_argv0(scan, sizeof("--argv0=") - 1);
	scan->value_is_argv0 = form == P2S_OPTION_BARE;
	if (form == P2S_OPTION_OTHER)
		form = WORD_OPTION(scan, "--library-path");
	if (form == P2S_OPTION_OTHER)
		form = WORD_OPTION(scan, "--preload");
	if (form == P2S_OPTION_OTHER)
		form = WORD_OPTION(scan, "--audit");
	if (form == P2S_OPTION_OTHER)
		form = WORD_OPTION(scan, "--inhibit-rpath");
	if (form == P2S_OPTION_OTHER)
		form = WORD_OPTION(scan, "--glibc-hwcaps-prepend");
	if (form == P2S_OPTION_OTHER)
		form = WORD_OPTION(scan, "--glibc-hwcaps-mask");
	if (form == P2S_OPTION_BARE)
		scan->values = 1;
	if (form != P2S_OPTION_OTHER)
		return P2S_STEP_NEXT;
	if (WORD_OPTION(scan, "--list") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--verify") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--inhibit-cache") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--list-tunables") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--list-diagnostics") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--help") == P2S_OPTION_BARE ||
	    WORD_OPTION(scan, "--version") == P2S_OPTION_BARE)
		return P2S_STEP_NEXT;
	return P2S_STEP_UNJUDGED;
}

__noinline int php2shell_loader_word(struct p2s_scan *scan)
{
	if (!scan)
		return P2S_STEP_DONE;
	if (scan->values) {
		scan->values = 0;
		return scan->value_is_argv0 ? scan_argv0(scan, 0) :
					      P2S_STEP_NEXT;
	}
	if (scan->word[0] != '-' || scan->word[1] != '-')
		return scan_program(scan);
	if (scan->word[2])
		return loader_option(scan);
	scan->state = P2S_SCAN_PROGRAM;
	return P2S_STEP_NEXT;
}

/*
 * Read one argument and judge it. Returns whether the scan is over,
 * with the rules it found broken in scan->broken. Arguments that cannot
 * be read or judged break the rules they decide: who cannot be told to
 * be harmless is refused.
 */
__noinline bool php2shell_scan_word(struct p2s_scan *scan)
{
	enum p2s_step step = P2S_STEP_UNJUDGED;
	enum p2s_read read;

	if (!scan)
		return true;
	read = read_word(scan);
	if (read == P2S_READ_END)
		return true;
	if (read == P2S_READ_FAILED)
		step = P2S_STEP_UNJUDGED;
	else if (scan->state == P2S_SCAN_SHELL)
		step = php2shell_shell_word(scan);
	else if (scan->state == P2S_SCAN_APPLET)
		step = scan_applet(scan);
	else if (scan->state == P2S_SCAN_PROGRAM)
		step = scan_program(scan);
	else
		step = php2shell_loader_word(scan);
	if (step == P2S_STEP_NEXT)
		return false;
	if (step == P2S_STEP_INTERACTIVE)
		scan->broken |= 1 << P2S_INTERACTIVE_SHELL;
	if (step == P2S_STEP_UNJUDGED)
		scan->state = P2S_SCAN_UNJUDGED;
	return true;
}

/* The rules the arguments the scan could not judge would have decided. */
static __always_inline __u32 unjudged(__u32 state)
{
	count_event(P2S_EV_ARGV_UNREAD);
	return state == P2S_SCAN_SHELL ? 1 << P2S_INTERACTIVE_SHELL :
					 P2S_NAME_UNJUDGED;
}

/*
 * Judge the arguments of the execve() under way from state on, at most
 * P2S_ARGV_MAX of them: more than that are not judged, and break the
 * rules as arguments that cannot be read do.
 */
static __always_inline __u32 scan_argv(struct p2s_scan *scan, __u32 state,
				       __u32 first)
{
	__u32 i;

	scan->state = state;
	scan->index = first;
	scan->applet = 0;
	if (!user_argv(&scan->argv))
		return unjudged(state);
	for (i = 0; i < P2S_ARGV_MAX; i++) {
		state = scan->state;
		if (!php2shell_scan_word(scan))
			continue;
		if (scan->state == P2S_SCAN_UNJUDGED)
			return scan->broken | unjudged(state);
		return scan->broken;
	}
	return unjudged(scan->state);
}

/* The rules on where a file came from, for execve() and mmap() alike. */
static __always_inline __u32 inode_rules(struct inode *inode, __u32 roles)
{
	__u32 broken = 0;

	if (rule_on(P2S_ANON_EXEC) && anonymous(inode))
		broken |= 1 << P2S_ANON_EXEC;
	if (rule_on(P2S_WRITTEN_EXEC) && written_by(inode, roles))
		broken |= 1 << P2S_WRITTEN_EXEC;
	return broken;
}

/*
 * The rules on the names of a program, run for a script and then for
 * its interpreter. The arguments belong to the execve() call, so only
 * the first run, before an interpreter replaced bprm->interp, reads
 * them; an interpreter is named by its path. A loader that interprets
 * a script runs a program this cannot tell. Sets *loader to what the
 * task runs once the execve() is done, see struct p2s_task.
 */
static __always_inline __u32 name_rules(struct linux_binprm *bprm,
					const struct p2s_fname *name,
					__u32 roles, __u32 *loader)
{
	bool direct = bprm->interp == bprm->filename;
	__u32 file, link, classes, permit = 0;
	struct p2s_scan scan = {};
	__u32 broken = 0;
	bool trusted;

	file = php2shell_classes_of(name);
	link = path_classes(&scan, bprm->interp);
	classes = ((file | link) & P2S_CLASSES_RESTRICT) |
		  (file & P2S_CLASSES_ARGV);
	trusted = beyond_a_role(bprm->file);
	if (trusted)
		permit = file & P2S_CLASSES_PERMIT;
	scan.applet = link;
	if ((file & P2S_CLASS_LOADER) && !direct)
		broken |= unjudged(P2S_SCAN_LOADER);
	else if (file & P2S_CLASS_LOADER)
		broken |= scan_argv(&scan, P2S_SCAN_LOADER, 1);
	else if ((file & P2S_CLASS_MULTICALL) && direct)
		broken |= scan_argv(&scan, P2S_SCAN_APPLET, 0);
	else if ((classes & P2S_CLASS_SHELL) && direct &&
		 rule_on(P2S_INTERACTIVE_SHELL))
		broken |= scan_argv(&scan, P2S_SCAN_SHELL, 1);
	classes |= scan.classes;
	if (file & P2S_CLASS_LOADER)
		*loader = P2S_CLASS_LOADER | (scan.classes & P2S_CLASS_SHELL);
	if ((file & P2S_CLASS_MULTICALL) && trusted &&
	    !(scan.applet & P2S_CLASS_MULTICALL))
		permit |= scan.applet & P2S_CLASS_ALLOWED;
	if (classes & P2S_CLASS_NET_TOOL)
		broken |= 1 << P2S_NET_TOOL;
	if (classes & P2S_CLASS_INTERPRETER)
		broken |= 1 << P2S_INTERPRETER;
	if ((roles & P2S_ROLE_NGINX) && !(permit & P2S_CLASS_NGINX))
		broken |= 1 << P2S_NGINX_EXEC;
	if ((roles & P2S_ROLE_PHP) && rule_on(P2S_NOT_ALLOWED) &&
	    !(permit & P2S_CLASS_ALLOWED))
		broken |= 1 << P2S_NOT_ALLOWED;
	return broken;
}

/*
 * Count one rule broken and say whether it refuses, verified once as
 * the functions above.
 */
__noinline int php2shell_count(__u32 rule)
{
	struct p2s_count *count;
	__u32 mode;

	if (rule >= P2S_RULES)
		return 0;
	mode = rule_mode(rule);
	if (mode == P2S_MODE_OFF)
		return 0;
	count = bpf_map_lookup_elem(&p2s_counts, &rule);
	if (count)
		__sync_fetch_and_add(mode == P2S_MODE_ENFORCE ?
				     &count->refused : &count->audited, 1);
	return mode == P2S_MODE_ENFORCE;
}

/*
 * Count each rule broken and return those that refuse. A global function,
 * so that the verifier of Linux 6.1 walks it once for any set of rules
 * broken rather than once for each set a caller can reach.
 */
__noinline __u32 php2shell_judge(__u32 broken)
{
	__u32 rule, refused = 0;

	for (rule = 0; rule < P2S_RULES; rule++) {
		if (broken & (1 << rule))
			refused |= (__u32)php2shell_count(rule) << rule;
	}
	return refused;
}

/* Count each rule broken; refuse if one of them is enforced. */
static __always_inline int verdict(__u32 broken, const char *what)
{
	__u32 refused = php2shell_judge(broken);

	if (P2S_TRACE)
		bpf_printk("php2shell: broken %x refused %x pid %u %s", broken,
			   refused, bpf_get_current_pid_tgid() >> 32, what);
	return refused ? -EACCES : 0;
}

/*
 * Before the kernel looks at the file: a task from before the load has
 * its role by the time php2shell_exec, which cannot find it, runs.
 */
SEC("lsm/bprm_creds_for_exec")
int BPF_PROG(php2shell_adopt, struct linux_binprm *bprm, int ret)
{
	struct p2s_task *state;

	return ret ? ret : current_state(&state);
}

/*
 * The kernel calls it for a script and again for each interpreter, so
 * what the last call leaves in the task's storage is the program the
 * task runs once the execve() is done, for php2shell_assign. A program
 * that gives a role needs the storage here, where the execve() can
 * still fail: php2shell_assign cannot refuse.
 */
SEC("lsm.s/bprm_check_security")
int BPF_PROG(php2shell_exec, struct linux_binprm *bprm, int ret)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 exec_roles, roles, broken, loader = 0;
	struct p2s_fname name = {};
	struct p2s_task *state;

	note_first_run(P2S_AT_EXEC_CHECK);
	if (ret)
		return ret;
	if (bprm->file)
		file_name(bprm->file, &name);
	exec_roles = php2shell_role_of(&name);
	state = bpf_task_storage_get(&p2s_roles, task, NULL, exec_roles ?
				     BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
	if (!state)
		return exec_roles ? fail_call(-ENOMEM) : 0;
	state->exec_roles = exec_roles;
	state->exec_loader = 0;
	roles = state->roles;
	if (!roles)
		return 0;
	if (!bprm->file)
		return fail_call(-EACCES);
	count_event(P2S_EV_EXEC_CHECKED);
	broken = name_rules(bprm, &name, roles, &loader) |
		 inode_rules(bprm->file->f_inode, roles);
	state->exec_loader = loader;
	return broken ? verdict(broken, bprm->filename) : 0;
}

/*
 * The standard descriptors, on the same hook as php2shell_exec but in a
 * program that does not sleep, see stdio_on_socket(). A sleepable one
 * would need the bpf_rcu_read_lock() kfunc, which Linux 6.1 lacks.
 */
SEC("lsm/bprm_check_security")
int BPF_PROG(php2shell_stdio, struct linux_binprm *bprm, int ret)
{
	struct p2s_task *state;

	if (ret || !rule_on(P2S_STDIO_SOCKET))
		return ret;
	if (!bprm->file || bprm->interp != bprm->filename)
		return 0;
	ret = current_state(&state);
	if (ret)
		return ret;
	if (!state || !state->roles || !stdio_on_socket())
		return 0;
	return verdict(1 << P2S_STDIO_SOCKET, bprm->filename);
}

/* A failed exec never reaches this hook; the role holds from here on. */
SEC("lsm/bprm_committed_creds")
void BPF_PROG(php2shell_assign, const struct linux_binprm *bprm)
{
	struct p2s_task *state;
	__u32 roles;

	note_first_run(P2S_AT_EXEC_DONE);
	state = bpf_task_storage_get(&p2s_roles, bpf_get_current_task_btf(),
				     NULL, 0);
	if (!state)
		return;
	/* Only the web server itself is a host, not what it executes. */
	state->latent = state->exec_roles & P2S_ROLE_PHP_HOST;
	roles = state->exec_roles & ~P2S_ROLE_PHP_HOST & ~state->roles;
	if (roles & P2S_ROLE_PHP)
		count_event(P2S_EV_ROLE_PHP);
	if (roles & P2S_ROLE_NGINX)
		count_event(P2S_EV_ROLE_NGINX);
	state->roles |= roles;
	state->loader = state->exec_loader;
}

/* A child without its parent's role would run unconfined: fail its fork. */
SEC("lsm/task_alloc")
int BPF_PROG(php2shell_task_alloc, struct task_struct *child,
	     __u64 clone_flags, int ret)
{
	struct p2s_task *state, *inherited;

	note_first_run(P2S_AT_FORK);
	if (ret)
		return ret;
	ret = current_state(&state);
	if (ret)
		return ret;
	if (!state || !(state->roles || state->latent))
		return 0;
	inherited = bpf_task_storage_get(&p2s_roles, child, NULL,
					 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!inherited)
		return state->roles ? fail_call(-ENOMEM) : 0;	/* a host has no rule yet */
	inherited->roles = state->roles;
	inherited->loader = state->loader;
	inherited->latent = state->latent;
	return 0;
}

/* Whether a mark of the roles is stored, in the inode or in the table. */
static __always_inline bool mark_written(struct inode *inode, __u32 roles)
{
	struct p2s_inode_key key = {};
	bool marked = false;
	__u32 *written;

	written = bpf_inode_storage_get(&p2s_written, inode, NULL,
					BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (written && (*written & roles) == roles)
		return true;
	if (written) {
		__sync_fetch_and_or(written, roles);
		count_event(P2S_EV_MARKED);
		marked = true;
	}
	inode_key(inode, &key);
	written = bpf_map_lookup_elem(&p2s_written_ino, &key);
	if (written) {
		__sync_fetch_and_or(written, roles);
		return true;
	}
	if (!bpf_map_update_elem(&p2s_written_ino, &key, &roles, BPF_NOEXIST))
		return true;
	written = bpf_map_lookup_elem(&p2s_written_ino, &key);
	if (!written)
		return marked;
	__sync_fetch_and_or(written, roles);
	return true;
}

/*
 * An open for writing covers a file created, truncated or rewritten.
 * Without a mark the file would pass written_exec later, so an enforced
 * rule fails the open that cannot be marked.
 */
SEC("lsm/file_open")
int BPF_PROG(php2shell_open, struct file *file, int ret)
{
	struct p2s_task *state;
	struct inode *inode;
	__u32 mode;

	if (ret || !rule_on(P2S_WRITTEN_EXEC) || !(file->f_mode & FMODE_WRITE))
		return ret;
	ret = current_state(&state);
	if (ret)
		return ret;
	if (!state || !state->roles)
		return 0;
	inode = file->f_inode;
	mode = inode->i_mode;
	/*
	 * Without the barrier clang tests the mode with a sign-extending
	 * load, an instruction of set v4 that Linux 6.1 refuses.
	 */
	barrier_var(mode);
	if ((mode & S_IFMT) != S_IFREG || mark_written(inode, state->roles))
		return 0;
	count_event(P2S_EV_MARK_FAILED);
	return rule_mode(P2S_WRITTEN_EXEC) == P2S_MODE_ENFORCE ? -ENOMEM : 0;
}

/*
 * What a loader the task executed as a program maps is the program it
 * runs, whatever name its argument gave it: a link to a shell named
 * otherwise was not judged as a shell when the loader was executed.
 */
static __noinline __u32 loader_map_rules(struct file *file, __u32 loader)
{
	struct p2s_fname name = {};
	__u32 classes, broken = 0;

	file_name(file, &name);
	classes = php2shell_classes_of(&name);
	if (classes & P2S_CLASS_NET_TOOL)
		broken |= 1 << P2S_NET_TOOL;
	if (classes & P2S_CLASS_INTERPRETER)
		broken |= 1 << P2S_INTERPRETER;
	if (classes & P2S_CLASS_SHELL & ~loader)
		broken |= 1 << P2S_INTERACTIVE_SHELL;
	return broken;
}

/* The longest name of the kernel's file behind anonymous memory, and more. */
#define P2S_ANON_NAME_LEN	16

/* Whether the file's name is the kernel's name, len bytes long. */
static __always_inline bool named(struct file *file, const char *kernel,
				  __u32 len)
{
	struct qstr d_name = BPF_CORE_READ(file, f_path.dentry, d_name);
	char name[P2S_ANON_NAME_LEN] = {};
	__u32 i;

	if (d_name.len != len || len >= P2S_ANON_NAME_LEN)
		return false;
	bpf_probe_read_kernel(name, len, d_name.name);
	for (i = 0; i < P2S_ANON_NAME_LEN; i++) {
		if (i >= len)
			break;
		if (name[i] != kernel[i])
			return false;
	}
	return true;
}

/*
 * The file the kernel makes for a MAP_SHARED | MAP_ANONYMOUS mapping,
 * on its internal tmpfs mount, or for MAP_HUGETLB | MAP_ANONYMOUS, which
 * the JIT of PHP's opcache maps and makes executable. Neither name can
 * be a file's in a directory, and a memfd's starts with "memfd:". What
 * such memory holds a task writes as it writes its own private memory,
 * which no rule here judges either.
 */
static __always_inline bool anonymous_memory(struct file *file)
{
	unsigned long magic = BPF_CORE_READ(file, f_inode, i_sb, s_magic);

	if (magic == TMPFS_MAGIC)
		return named(file, "dev/zero", sizeof("dev/zero") - 1);
	if (magic == HUGETLBFS_MAGIC)
		return named(file, "anon_hugepage",
			     sizeof("anon_hugepage") - 1);
	return false;
}

/*
 * A web server maps a PHP module for execution (mod_php at its start or
 * graceful restart, before it forks its children): from here on it, and
 * every task it starts, has the php role.
 */
static __noinline void php_host_maps(struct p2s_task *state, struct file *file)
{
	struct p2s_fname name = {};

	if (!state || !file)
		return;
	file_name(file, &name);
	if (!(php2shell_classes_of(&name) & P2S_CLASS_PHP_MODULE))
		return;
	state->roles |= P2S_ROLE_PHP;
	count_event(P2S_EV_ROLE_PHP);
}

/*
 * The dynamic loader maps a program as a library would, past execve():
 * ld.so /tmp/dropped. Refuse to map such a file for execution.
 */
static __always_inline int map_verdict(struct file *file)
{
	struct p2s_task *state;
	struct qstr d_name;
	__u32 broken;
	int ret;

	if (!file || anonymous_memory(file))
		return 0;
	ret = current_state(&state);
	if (ret)
		return ret;
	if (!state)
		return 0;
	if (state->latent && !(state->roles & P2S_ROLE_PHP))
		php_host_maps(state, file);
	if (!state->roles)
		return 0;
	broken = inode_rules(file->f_inode, state->roles);
	if (state->loader)
		broken |= loader_map_rules(file, state->loader);
	if (!broken)
		return 0;
	d_name = BPF_CORE_READ(file, f_path.dentry, d_name);
	return verdict(broken, (const char *)d_name.name);
}

SEC("lsm/mmap_file")
int BPF_PROG(php2shell_mmap, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags, int ret)
{
	if (ret || !(prot & PROT_EXEC))
		return ret;
	return map_verdict(file);
}

SEC("lsm/file_mprotect")
int BPF_PROG(php2shell_mprotect, struct vm_area_struct *vma,
	     unsigned long reqprot, unsigned long prot, int ret)
{
	if (ret || !(prot & PROT_EXEC))
		return ret;
	return map_verdict(vma->vm_file);
}
