#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# exec-bench.py N PROG [ARG...]: execute PROG N times, one at a time, and
# print the rate and the mean time of one execution.
import os
import sys
import time

n, argv = int(sys.argv[1]), sys.argv[2:]
null = os.open(os.devnull, os.O_WRONLY)
actions = [(os.POSIX_SPAWN_DUP2, null, 1), (os.POSIX_SPAWN_DUP2, null, 2)]
start = time.monotonic()
for _ in range(n):
    pid = os.posix_spawn(argv[0], argv, {}, file_actions=actions)
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) not in (0, 1, 2):
        sys.exit(f'{argv[0]} failed')
secs = time.monotonic() - start
print(f'exec n={n} secs={secs:.3f} rate={n / secs:.0f}/s mean_us={secs * 1e6 / n:.3f}')
