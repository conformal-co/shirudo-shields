// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * inv-bench: workloads for the inventory-live tests.
 *
 *   inv-bench mmap N PROT FILE...    map and unmap each FILE N times,
 *                                    PROT "r", "x" or "rx"
 *   inv-bench dlopen LIB             dlopen LIB, call inv_test(), exit
 *
 * mmap prints the rate and the mean time of one operation; exec-bench.py
 * measures executions.
 * Build: cc -O2 -o inv-bench inv-bench.c -ldl
 */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double now_s(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void report(const char *what, long n, double secs)
{
	printf("%s n=%ld secs=%.3f rate=%.0f/s mean_us=%.3f\n", what, n, secs,
	       n / secs, secs * 1e6 / n);
}

static int bench_mmap(long n, const char *prot_name, int nfiles,
		      char **files)
{
	int prot = 0, f;
	double start;
	long i;

	if (strchr(prot_name, 'r'))
		prot |= PROT_READ;
	if (strchr(prot_name, 'x'))
		prot |= PROT_EXEC;
	start = now_s();
	for (f = 0; f < nfiles; f++) {
		int fd = open(files[f], O_RDONLY | O_CLOEXEC);

		if (fd < 0) {
			perror(files[f]);
			continue;
		}
		for (i = 0; i < n; i++) {
			void *p = mmap(NULL, 4096, prot, MAP_PRIVATE, fd, 0);

			if (p == MAP_FAILED) {
				perror("mmap");
				break;
			}
			munmap(p, 4096);
		}
		close(fd);
	}
	report("mmap", n * nfiles, now_s() - start);
	return 0;
}

static int load_lib(const char *path)
{
	void *lib = dlopen(path, RTLD_NOW);
	int (*fn)(void);

	if (!lib) {
		fprintf(stderr, "%s\n", dlerror());
		return 1;
	}
	fn = (int (*)(void))dlsym(lib, "inv_test");
	printf("inv_test() = %d\n", fn ? fn() : -1);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 5 && !strcmp(argv[1], "mmap"))
		return bench_mmap(atol(argv[2]), argv[3], argc - 4, argv + 4);
	if (argc == 3 && !strcmp(argv[1], "dlopen"))
		return load_lib(argv[2]);
	fprintf(stderr, "usage: inv-bench mmap N r|x|rx FILE... | dlopen LIB\n");
	return 2;
}
