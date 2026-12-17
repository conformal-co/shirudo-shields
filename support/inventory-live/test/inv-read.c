// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * inv-read: print the maps of the inventory-live upatch, for its tests.
 *
 *   inv-read seen              one line per entry of inv_seen
 *   inv-read counters          inv_counters summed over the CPUs
 *   inv-read events [SECONDS]  drain inv_new for SECONDS (default 1)
 *
 * Takes the newest map of each name, so it reads the last load.
 * Build: cc -O2 -o inv-read inv-read.c -lbpf
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/types.h>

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

#define INV_COUNTERS	7

static const char *const counter_names[INV_COUNTERS] = {
	"hit", "insert", "ringbuf_drop", "insert_failed", "kind_added",
	"runtime_marked", "runtime_read",
};

static int map_fd_by_name(const char *name)
{
	struct bpf_map_info info;
	__u32 id = 0, len;
	int fd, newest = -1;

	while (!bpf_map_get_next_id(id, &id)) {
		fd = bpf_map_get_fd_by_id(id);
		if (fd < 0)
			continue;
		memset(&info, 0, sizeof(info));
		len = sizeof(info);
		if (!bpf_map_get_info_by_fd(fd, &info, &len) &&
		    !strcmp(info.name, name)) {
			if (newest >= 0)
				close(newest);
			newest = fd;
			continue;
		}
		close(fd);
	}
	if (newest < 0)
		fprintf(stderr, "inv-read: no map %s loaded\n", name);
	return newest;
}

/* st_dev as stat() gives it, printed as major:minor. */
static void print_dev(__u64 dev)
{
	printf("%llu:%llu", (dev >> 8) & 0xfff,
	       (dev & 0xff) | ((dev >> 12) & 0xfff00));
}

static int dump_seen(void)
{
	struct inv_key key, next, *prev = NULL;
	struct inv_val val;
	int fd = map_fd_by_name("inv_seen");
	unsigned int n = 0;

	if (fd < 0)
		return 1;
	printf("dev\tino\tcgroup_id\tkind\tcount\tlast_pid\tfirst_ns\tlast_ns\n");
	while (!bpf_map_get_next_key(fd, prev, &next)) {
		key = next;
		prev = &key;
		if (bpf_map_lookup_elem(fd, &key, &val))
			continue;
		print_dev(key.dev);
		printf("\t%llu\t%llu\t%u\t%u\t%u\t%llu\t%llu\n",
		       key.ino, key.cgroup_id, val.kind, val.count,
		       val.last_pid, val.first_ns, val.last_ns);
		n++;
	}
	fprintf(stderr, "inv-read: %u entries\n", n);
	close(fd);
	return 0;
}

static int dump_counters(void)
{
	int ncpus = libbpf_num_possible_cpus();
	int fd = map_fd_by_name("inv_counters");
	__u32 i, cpu;
	__u64 *values, sum;

	if (fd < 0 || ncpus <= 0)
		return 1;
	values = calloc(ncpus, sizeof(*values));
	if (!values)
		return 1;
	for (i = 0; i < INV_COUNTERS; i++) {
		if (bpf_map_lookup_elem(fd, &i, values))
			continue;
		for (sum = 0, cpu = 0; cpu < (__u32)ncpus; cpu++)
			sum += values[cpu];
		printf("%s %llu\n", counter_names[i], sum);
	}
	free(values);
	close(fd);
	return 0;
}

static int print_event(void *ctx, void *data, size_t size)
{
	const struct inv_event *e = data;

	if (size < sizeof(*e))
		return 0;
	print_dev(e->key.dev);
	printf("\t%llu\t%llu\tkind=%u\tpid=%u\n", e->key.ino,
	       e->key.cgroup_id, e->kind, e->pid);
	return 0;
}

static int drain_events(int seconds)
{
	int fd = map_fd_by_name("inv_new");
	struct ring_buffer *rb;
	int i, n, total = 0;

	if (fd < 0)
		return 1;
	rb = ring_buffer__new(fd, print_event, NULL, NULL);
	if (!rb)
		return 1;
	for (i = 0; i < seconds * 10; i++) {
		n = ring_buffer__poll(rb, 100);
		if (n < 0 && n != -EINTR)
			break;
		if (n > 0)
			total += n;
	}
	fprintf(stderr, "inv-read: %d events\n", total);
	ring_buffer__free(rb);
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc >= 2 && !strcmp(argv[1], "seen"))
		return dump_seen();
	if (argc >= 2 && !strcmp(argv[1], "counters"))
		return dump_counters();
	if (argc >= 2 && !strcmp(argv[1], "events"))
		return drain_events(argc >= 3 ? atoi(argv[2]) : 1);
	fprintf(stderr, "usage: inv-read seen|counters|events [SECONDS]\n");
	return 2;
}
