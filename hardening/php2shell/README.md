# php2shell: PHP and web server containment

A hardening package, not a fix for one CVE: it keeps a web application
that an attacker runs code in from turning that code into a shell. It
needs no configuration: it recognizes PHP and the web servers by the
names of their executables, gives each task that executes one a role,
and holds the task and every task it starts to the rules of that role.

It does not close a hole in PHP or in the application: a request can
still run the attacker's PHP. It keeps that PHP from starting the
programs an attacker starts next: a reverse shell, an interactive
shell, `nc` or `socat`, Perl or Python, a binary it dropped in `/tmp`
or `/dev/shm`, a memfd. Upgrade PHP and the application as well.

**It needs the BPF LSM, and on most Ubuntu 24.04 hosts a one-time reboot.**
Every program of php2shell is an LSM program, so `bpf` must be in the
kernel's active LSM list (`cat /sys/kernel/security/lsm`). Debian 12/13,
RHEL 9/10 and the 7.0 kernels of Ubuntu 26.04 and 24.04 have it by
default; Ubuntu 24.04's 6.8 and its 6.11, 6.14 and 6.17 kernels do not.
Where it is missing, the load is refused: add `bpf` to `lsm=` on the
kernel command line once and reboot (see Kernels).

## How it works

### Roles

A task takes a role when it executes a file whose name, the last
component of its path, matches one of the role's names:

| Role | Names |
|---|---|
| `php` | `php-fpm*`, `php-cgi*` |
| `nginx` | `nginx` |

Apache (`apache2`, `httpd`) is a PHP host, not yet a `php` task: it
takes the `php` role when it maps a PHP module for execution
(`[names] php_module`: `libphp*`, `mod_php*`), which mod_php does when
Apache reads its configuration, before it starts its children. An Apache
without mod_php (CGI and FastCGI, a proxy, static files: Nagios, munin,
gitweb, Mailman) has no role and is not confined; its `php-cgi` or the
PHP-FPM it passes requests to have theirs. With mod_php loaded, the
role covers every child, so a Perl or Python CGI script of that same
Apache is confined as PHP is: the kernel cannot tell which module of a
child started a program.

A task keeps its role for good and passes it to every task it starts,
so a `php` CLI, a shell or `sendmail` that PHP-FPM starts has the role
too, while a `php` CLI started from cron or a terminal has none.

A task that ran before the load has no role yet. The first time it
forks, executes a program, opens a file for writing or maps one for
execution, php2shell looks at its executable and at those of up to
eight of its parents, and gives it the roles their names stand for. So
PHP-FPM and nginx need no restart after a load, nor after a switch
between the enforce and the audit build: the `role_adopted` event counts the
tasks that took a role this way. The parents are the ones the task has
at that moment: a task its parent left behind, which now belongs to
init, is not found, and in a container whose first process is PHP-FPM
such a task takes PHP-FPM's role. An Apache with mod_php that ran
before the load mapped the module before php2shell could see it, and a
graceful restart (`apachectl graceful`, a reload) keeps that mapping:
it and its children have no role until Apache is restarted
(`systemctl restart apache2` or `httpd`, or a restart of its
container), which maps the module again.
From then on it has the `php` role, across graceful restarts too.

A role only restricts. A program of another name that someone calls
`php-fpm` is confined, not let out: nothing removes a role, so the
names need no signed label on the file.

### Rules

A task with a role does not execute a program when:

| Rule | Refuses | Role |
|---|---|---|
| `stdio_socket` | its standard input, output or error is an IPv4 or IPv6 socket other than a listening one: a reverse shell's descriptors | both |
| `interactive_shell` | the program is a shell (`sh`, `bash`, `dash`, `zsh`, `ash`, `ksh`, `mksh`) and its options make it interactive, see below | both |
| `net_tool` | the program is `nc`, `ncat`, `netcat`, `socat` or `telnet` | both |
| `interpreter` | the program is `perl*`, `python*`, `ruby*` or `lua*` | both |
| `anon_exec` | the file is a memfd, lies on tmpfs, ramfs or hugetlbfs, or has no name left | both |
| `written_exec` | a task of the same role opened the file for writing: a binary dropped in `/tmp`, `/var/tmp`, `/dev/shm` or the document root | both |
| `nginx_exec` | the program is anything but `nginx`, which the master executes on a binary upgrade | `nginx` |
| `not_allowed` | the program is not on the `allowed` list; off unless switched on | `php` |

`anon_exec` and `written_exec` also refuse to map such a file for
execution, with `mmap()` or `mprotect()`, so that the dynamic loader
does not run it as `ld.so /tmp/dropped`. Memory mapped with
`MAP_SHARED | MAP_ANONYMOUS`, which the kernel backs with a file of its
own on tmpfs or hugetlbfs, is not such a file: the JIT of PHP's opcache
makes it executable, and it is no more a dropped file than the private
memory a task writes code into, which no rule judges.

### Names

The name of a program is the last component of the file executed. A
name that restricts, a shell, a network tool or an interpreter, also
counts when it is the last component of the path the file was reached
by, so that a link named `nc` is a network tool whatever it points to;
a path of 64 bytes or more adds no name.
A name that permits, `nginx` for `nginx_exec` and the `allowed` list
for `not_allowed`, counts for the file alone, and only where a task of
a role can neither have written the file nor given it its name: root
owns the file and the directory that holds it, and neither a group nor
others may write them. A link named `nginx`, a copy of a shell under
that name or a file in `/tmp` permits nothing.

Two kinds of program run what their arguments name, and are judged as
that:

- A multi-call binary, `busybox*`, runs the applet that `argv[0]` names,
  or its next argument where that is `busybox` again. The names it is
  judged by are those, less a leading `-`: `busybox sh -i` is an
  interactive shell, `busybox nc` a network tool, and `grep -i` where
  `grep` is a link to busybox is neither.
- A dynamic loader executed as a program, `ld.so`, `ld-linux*`,
  `ld-2.*`, `ld64.so*`, `ld-musl-*`, `libc.so` or `libc.musl-*`, runs the
  program its first argument after its options names. php2shell reads
  the options of the loaders of glibc and musl (`--library-path`,
  `--preload`, `--argv0`, `--audit`, `--inhibit-rpath`,
  `--glibc-hwcaps-prepend` and `--glibc-hwcaps-mask`, each with a value
  as the next argument or after `=`, and `--list`, `--verify`,
  `--inhibit-cache`, `--list-tunables`, `--list-diagnostics`, `--help`,
  `--version` and `--`), and judges the program by its name, with the
  value of `--argv0` as the `argv[0]` of a multi-call binary:
  `ld-linux-x86-64.so.2 /bin/bash -i` is an interactive shell. The name
  in the argument can be a link, so while a task runs a loader it
  executed this way, the files it maps for execution are judged by
  their own names as well: a network tool or an interpreter is refused,
  and so is a shell unless the argument named a shell and its options
  passed.

### Interactive shells

`interactive_shell` reads the options of a shell as dash, bash, busybox
ash, zsh, mksh and ksh take them. Options start with `-` or `+`, and
`-`, `--` or the first other argument ends them. The shell is
interactive with:

- `i` in an argument that starts with one `-`: `-i`, `-xi`, `-ic`;
- `-o` followed by `interactive`, as the next argument or, for zsh, as
  the rest of the same one, and zsh's `--interactive`. The name counts
  in any case, with underscores anywhere, and cut short to three bytes
  or more.

`+B -i`, `-e -u -x -i` and `--rcfile file -i` are interactive: an
option before `-i` does not hide it. `+i` and `+o interactive` are not.
`sh -c 'command' -- -i` and `sh -- script -i` are not either: what
follows the first operand or `--` belongs to the command.

What php2shell cannot judge it refuses, where the rule enforces, and
counts as audited where it audits:

- php2shell reads at most 32 arguments of an `execve()`, the options of
  a loader and the names of applets among them. A shell with more
  options than that is refused under `interactive_shell`, a loader or
  a multi-call binary whose program lies beyond under
  `interactive_shell` and `net_tool`.
- An argument list or an argument that cannot be read, an option of 32
  bytes or more, an option of a loader that is not in the list above, a
  program or applet given as a path of 64 bytes or more, and a loader
  that a script names as its interpreter are refused the same way.
- The arguments of a 32-bit task, whose `execve()` php2shell does not
  read, likewise: a 32-bit task with a role executes no shell, loader
  or multi-call binary.

Each of these counts as the `argv_unread` event.

### Results

A script is checked, and then its interpreter, by the name its `#!`
line gives it. Every refusal is `EACCES`, which PHP's
`proc_open()`, `exec()` and `mail()` report as a failure of the child,
exit status 127, or `proc_open()` returning false. A program
looked up in `PATH` is refused, and counted, once for each directory
that holds it. A refused mapping fails the `mmap()` or `mprotect()`
with `EACCES`: the loader then says that it cannot map the program and
exits.

Without memory for a task's role, php2shell fails the call that needed
it with `ENOMEM` rather than let a task run without its role: the
`fork()` of a task with a role, the `execve()` of a PHP or web server
binary, and for a task from before the load that turns out to have a
role, the call that found it. An open for writing that cannot be
marked for `written_exec` fails with `ENOMEM` where that rule enforces.
A task without a role is never refused. The audit build refuses nothing,
these calls included: they let them through and count them
(`audit_failed`).

A FastCGI process that spawn-fcgi or mod_fcgid starts, such as
`php-cgi`, serves on its listening socket as descriptor 0, and every
command it starts inherits that socket as standard input:
`stdio_socket` lets a listening socket pass and counts it as the
`stdio_listener` event. PHP-FPM gives its workers `/dev/null`.

### Mode and configuration

Every rule but `not_allowed` is on. The package is signed with its
mode in `config.list`: `mode=enforce` refuses, `mode=audit` counts what
each rule would refuse and refuses nothing. Run a new site with an
audit build first and read the counters, then install the enforcing
one. `not_allowed`, the strict mode in which a `php` task executes
only what the `allowed` names list (a multi-call binary only as an
applet on that list), is off. The mode of each rule is compiled in
(`P2S_*_MODE` in `php2shell.bpf.c`), as is `P2S_TRACE`, which writes
each rule broken, with the process ID and the path, to the kernel's
trace buffer.

`config.list` also holds the roles and the names of each class, one
per line (`role.<role>=<name>`, `name.<class>=<name>`), which
`gen_config_rodata.py` turns into the `php2shell_config` variable at
`shirudo bpm build`. A line taken out is the exemption: without
`name.interpreter=python*` a task with a role runs Python, and without
`role.php_host=apache2` Apache's tasks have no role. The generator
fails the build for a mode, role or class it does not know, and a name
longer than 16 bytes. `config-audit.list` is `config.list` with
`mode=audit`. Other settings need a package signed with your own key
(see Install).

### Counters

```sh
shirudo upatch map php2shell p2s_counts
shirudo upatch map php2shell p2s_events
```

`p2s_counts` holds, per rule in the order of the table above,
the executions refused and those audited. Two programs check an
`execve()`, one for `stdio_socket` and one for the other rules; once
one of them refuses, the kernel does not run the other, so an
execution refused for one rule may break others that are not counted.
`p2s_events` counts,
in order, the tasks that took the `php` role at an `execve()` or, for
Apache, when it mapped a PHP module, the tasks that took the `nginx`
role, the executions checked, the listening sockets let pass, the
argument lists it could not judge (`argv_unread`), the files marked as
written, the marks it could not store, the tasks from before the
load that took a role (`role_adopted`), and, in the audit build, the
calls the enforce build would have failed without a rule
(`audit_failed`).

### Concurrency and cost

The task's role sits in task storage that only the task writes, and its
parent before the task runs; the times the programs first ran are
written by whichever run comes first, and any of the times racing runs
store serves; the written marks are set with atomic
ORs, and the per-CPU counters with atomic adds, as the sleepable exec
hook can interleave with another run on its CPU. The code is right on
every preemption model, preemptible RCU included.

A task without a role pays four task-storage lookups at `execve()`, with
`stdio_socket` on, and a scan of eight role names, and one lookup at
`fork()`, at each open for writing and at each mapping of a file for
execution. A task from before the load pays once more, the first time:
the names of its executable and of up to eight parents. A task with a
role pays for the rules at
each `execve()`: the name of the file and of the path matched against
56 names, two lookups for the written mark, three descriptors, and for
a shell, a loader or a multi-call binary up to 32 arguments read from
its memory; and a mark at the first open for writing of each file.

## What breaks

A task with a role, and every task it starts, is refused:

- any `perl*`, `python*`, `ruby*` or `lua*` program, and any `nc`,
  `socat` or `telnet`: an application that runs a script of these
  languages from PHP, or a site tool that does, fails with exit
  status 127;
- a binary or script that PHP, the web server or a task they started
  wrote, and one on tmpfs or in a memfd: an application that unpacks
  and runs its own helper binaries, or caches them in `/tmp`;
- `bash -login` and other long options written with one `-` that hold
  an `i`; write `--login`;
- in a container with a user namespace of its own, nginx's binary
  upgrade, since no file there is owned by root as the kernel sees it;
- every `execve()` of an nginx task but nginx itself.

Out of memory for a role, the call that needed it fails with `ENOMEM`
in the enforce build (see Results); the audit build counts it. A task
without a role is never refused.

Everything else keeps running: `mail()` and `sendmail`, `sh -c` and the
commands applications run with `exec()` (`uname`, `which`, `ps`,
`awk`, `diff`, `gs`, `convert`), Imagick's delegates, a `php` CLI
that PHP-FPM starts, as Matomo does to archive, and composer and
WP-CLI started from PHP; the JIT of PHP's opcache; a reload of PHP-FPM,
nginx's binary upgrade and a graceful restart of Apache with mod_php. A
`php` CLI that cron, systemd or a terminal starts has no role.

## Not covered

- Nothing here keeps a shell that is not interactive from the network:
  `bash -c 'cat </dev/tcp/host/port'`, or a command piped through
  `sh -c`, passes every rule, as `mail()` and `exec()` need
  `sh -c`. `stdio_socket` refuses the shell whose own descriptors are
  the socket; a shell that opens the connection itself is not seen.
  The strict mode narrows what such a shell can start, not what it does.
- A shell is interactive without any option when it has no operand and
  a terminal as standard input. php2shell does not look for that: a
  task with a role has no terminal unless it makes one.
- The options are read as the shells listed take them. bash also takes
  its long options with one `-`, which php2shell reads as a cluster of
  short ones: `bash -login -c command` is refused for the `i` in it,
  write `--login`. Options only one shell has that take a value, such
  as ksh93's `-R file`, end the options for php2shell at the value. A
  `#!` line can hold `-i`; such a script still runs, the shell reads it
  and not a terminal.
- A script whose `#!` line names `busybox` itself with an applet, as
  `#!/bin/busybox sh`, runs whatever the applet: php2shell does not see
  that argument. `written_exec` keeps a task of a role from running a
  script it wrote, and the strict mode refuses such a script.
- A loader is known by its name. One that root installed under another
  name is not judged as a loader. A task that already runs code of its
  own can map a program without a loader; it needs a binary for that,
  which `written_exec` and `anon_exec` refuse.
- A permitting name needs a file that root owns, as the user ID the
  kernel sees: in a container with a user namespace of its own, whose
  root is another user to the kernel, no file permits, so `nginx_exec`
  refuses nginx its own binary upgrade there and `not_allowed` refuses
  everything. Where `fs.protected_hardlinks` is off and a role can write
  to a root-owned directory nobody else writes, a hard link there
  permits what its name says.
- A reload, which an upgrade or a switch between the enforce and the
  audit build is, starts with empty tables:
  the files a role wrote before it are no longer marked for
  `written_exec`, and a task takes its role again from the executables
  of its parents, as above, not from what gave it the role first.
- An Apache with mod_php that ran before the load, or before a reload,
  is not confined until it is restarted: it took its role from mapping
  the module, which a graceful restart does not do again (see Roles).
- The roles follow names. A web server whose executable is named
  otherwise, such as a PHP-FPM built into a single binary of its own
  name, needs its name in `[roles]`.
- A role covers the tasks PHP starts, not the programs it asks others
  to run: a cron entry, a systemd unit, a socket to a Docker or
  database daemon, a file another service executes.
- `interactive_shell`, and the names a loader or a multi-call binary is
  judged by, come from the arguments in the memory of the task, read
  after the kernel copied them; another thread of the task can change
  them in between. `stdio_socket` and the rules on the file do not
  depend on them, and catch the reverse shell such a race would start.
- `written_exec` marks a file the moment a task of the role opens it
  for writing, in the inode and in a table of 65,536 files. A file that
  the kernel evicted from its inode cache and that dropped out of the
  table since is no longer marked.
- `anon_exec` covers a file on tmpfs only where the mount lets it be
  executed at all: Docker mounts `/dev/shm` with `noexec`, which
  refuses before the rule runs.
- An interpreter outside the list, or one compiled into a binary of
  another name, passes `interpreter`; the strict mode refuses it.
- Root that starts a program from outside the role is not held by it.

## Kernels

Needs the BPF LSM: `bpf` in `/sys/kernel/security/lsm`. Without it
`shirudo bpm install` and the update tree cannot attach the programs
and the load is refused; nothing is confined. It is on by default on
Debian 12 and 13 (backports included), RHEL 9 and 10 and their
rebuilds, and the 7.0 kernels of Ubuntu 26.04 and 24.04 (HWE). Ubuntu
24.04's 6.8 and its HWE and OEM 6.11, 6.14 and 6.17 kernels are built
with `CONFIG_BPF_LSM=y` but leave `bpf` out of the default list: add it
once and reboot. The Shirudo installer does it with `--boot-change` (it asks
on a terminal), and `shirudo-uninstall` takes it back. By hand, keep
the list the host has and add `bpf` to it:

```
L="$(cat /sys/kernel/security/lsm),bpf"
echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX lsm=$L\"" | sudo tee /etc/default/grub.d/99-bpf-lsm.cfg
sudo update-grub && sudo reboot
```

On RHEL and its rebuilds: `sudo grubby --update-kernel=ALL --args="lsm=$L"`.

| Kernel line | Hosts |
|---|---|
| 5.14 | RHEL 9 and rebuilds, 9.4 and later minors |
| 6.1 | Debian 12 |
| 6.8 | Ubuntu 24.04 generic |
| 6.11, 6.14, 6.17 | Ubuntu 24.04 HWE and OEM |
| 6.12 | Debian 13, Debian 12 backports, RHEL 10 and rebuilds |
| 7.0 | Ubuntu 26.04, Ubuntu 24.04 HWE 7.0 |
| 7.2, 7.3 | Debian 13 backports |

RHEL 9's 5.14 carries the BPF of later releases. The table of a task's
descriptors is freed under RCU, so `stdio_socket` reads it from a
program that does not sleep and so holds `rcu_read_lock()`, rather than
from the sleepable one that reads the arguments, which would need the
`bpf_rcu_read_lock()` kfunc of Linux 6.2. x86-64. Tested on the vendor
kernels of every line above: the release of each distribution, Ubuntu
24.04's HWE and OEM kernels, Debian's backports and RHEL 9.4, 9.6, 9.7,
9.8, 10.0, 10.1 and 10.2.

## Install

```
sudo shirudo bpm install conformal/php2shell@1.0.1
sudo shirudo upatch map php2shell p2s_counts   # per rule: refused, audited
sudo shirudo upatch map php2shell p2s_events
```

Loaded by the update tree, the upatch is named `php2shell-1.0.1`.

The published package enforces. No restart of PHP-FPM or nginx is
needed: a task from before the load takes its role from its executable
the first time php2shell sees it. Apache with mod_php needs one full
restart after the load (`sudo systemctl restart apache2`, or `httpd`,
or `docker restart`/`podman restart` of its container); a graceful one
is not enough (see Roles).

PHP in containers is held the same way, by the names of the
executables in the container: the official `php` images (Debian and
Alpine, where `sh` and `nc` are busybox applets), `wordpress`, Docker,
podman and rootless podman. What the runtime starts in a container, its
entrypoint, its HEALTHCHECK and `docker exec`/`podman exec`, has no role
unless a PHP or web server task starts it.

The audit build is the same package signed with `config-audit.list`,
with your own key, whose certificate the host trusts:

```
shirudo bpm build hardening/php2shell --version 1.0.1 --keys-dir <your keys> \
  --rodata-input config=hardening/php2shell/config-audit.list
```

Install either build alone, never both. Uninstall with
`sudo shirudo bpm remove php2shell`.

## References

- The rules, the ways around each that php2shell closes and the uses
  beside them that must keep running were tested as tasks with a role
  on every kernel line above, with WordPress, Drupal and Laravel, in
  both modes.
- A reverse shell needs its standard descriptors on a socket; an
  interactive shell its `-i`; a dropped stage its file: each rule takes
  one of these from the code an attacker runs in PHP.
