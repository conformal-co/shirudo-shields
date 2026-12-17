# Contributing

Embargoed bugs never go into a public pull request: see [SECURITY.md](SECURITY.md).

## The bar

- Refuse only the exploit condition, never a whole feature. If it breaks
  legitimate use, it does not ship.
- The hook or patch runs before the vulnerable code on every path, for
  every build it binds to. You are responsible for what `binds_to` names.
- No exploit code anywhere: no proof of concept, payload or anything that
  fetches one. Tests may do what a package refuses, to show the refusal.
- Integrate, don't reimplement: use the established library for a job
  (pinned, vendored with its license and a VENDOR.md line), and keep own
  code to what no library does.
- Audit and enforce are two signed builds (`audit` in shield.toml), not a
  switch set at load time. Every runtime patch has its audit twin.

## Packages

| Where | Kind | Name |
|---|---|---|
| `shields/<CVE>-<slug>/` | `cve` (BPF, or a runtime patch with `runtime`) | the CVE id of the directory in lower case (`cve-2026-31431`); a public name of the bug (`copy-fail`, `sshole`) is an alias, which resolves to it, never the name. `tools/validate` refuses another name, and an alias that only re-encodes the CVE id |
| `runtimes/<lang>-runtime/` | `runtime-loader` | `<lang>-runtime`; its tests in `tests/` |
| `support/<name>/` | `support` | `<name>` |

`tools/new-shield CVE-YYYY-NNNNN <slug> --hook lsm/<hook>` scaffolds a BPF
shield; replace every TODO.

| File | |
|---|---|
| `shield.toml` | Metadata ([schema](schema/shield.schema.json)): kind, CVEs, aliases, `runtime`, `[[versions]]`, `[[builds]]`; for kernel shields also fixes, hooks, vendor fixed packages per distro (`[[affected.fixes]]`) and `[relevance]`. |
| `Beefile` | A plain upstream Beefile (`[package]`, `[[files]]`, `[[upatches]]`, `[[upatches.rodata]]`); nothing of the above. |
| sources | The `.bpf.c`, the patch (`<package>.py`, `.js`, `rules.json`), the agent's `src/`. |
| `README.md` | Sections: How it works, What breaks, Not covered, Builds, Install, References. |
| `test/` | The package's tests. |

**Builds.** Each `[[builds]]` entry is one signed package and one manifest
of the version's OCI index, tagged `<version>-<variant>`:

```toml
[[builds]]
variant = "ubuntu-24.04"        # letters, digits . _ -; kernel builds: one per distribution
binds_to = { purl = "pkg:generic/linux?distro=ubuntu-24.04&arch=x86_64", ranges = [{ introduced = "6.8", fixed = "6.9" }], properties = { bpf_lsm = ["active"] } }
audit = { "config.list" = "config.audit.list" }   # also <variant>-audit, mode audit
# upatches = ["builds/x.bpf.c"]  # only these Beefile upatches (one build per target)
# requires = "python-runtime"    # runtime patches: their loader
# audit = true                   # runtime patches: the audit twin (required)
```

**Audit builds of runtime patches.** A runtime patch (Python, Node.js,
PHP, a Java agent) has `audit = true` on each build: `<variant>-audit` is
the same sources with the build's binds_to document of schema
`shirudo-binds-to/2` and `"mode": "audit"` (an enforce build keeps
`shirudo-binds-to/1`). The document is in the signed payload, so the
mode cannot change without breaking the signature
(`tools/tests/test_audit_signature.py`), and nothing at load or run time
changes it. In audit the loader evaluates the same condition, records
the hit and lets the call run unchanged: no exception, the original's
return value. A patch therefore reports the condition through the
loader and refuses only on its answer:

- Python: `shirudo_refused(id, detail)` (True in enforce, False in
  audit), then raise; the loader undoes a refusal in audit by itself;
- Node.js: `if (ctx.refused(what) !== false) throw ...`;
- PHP: rules, nothing to write;
- Java: the agent reads the document from its jar (see
  `shields/CVE-2026-90436-java-axis-fault`).

A hit, in either mode, is one line on stderr or the PHP error log (never
stdout), the same but for the verb, `refused` or `audited`, with the
request's id where the framework gives one (`X-Request-Id`,
`X-Correlation-Id`, a `traceparent`); and one byte appended to
`/run/shirudo-runtime-counters/<package>.<euid>.refused` or `.audited`,
the counter shirudo-agent reads before it promotes an audit build. An
audit build needs a loader with audit mode (python-runtime and
node-runtime 1.2.0, php-runtime 1.1.0); an older one leaves it out.

`binds_to` has the shape of an OSV `affected` entry (purl without version,
ranges with introduced / fixed / last_affected, properties) and says what
the build was written and tested for; shirudo-agent installs the first
build whose `binds_to` holds for a host. A build is made from staged
sources (`tools/shieldlib.py stage()`): the directory without `test/`,
the `vendor/` modules shield.toml names, `binds_to.json` (the build's
binds_to document, also the last line of a Python or Node.js patch, which
the loader checks with the ecosystem's own version library), the Beefile
cut to the build's upatches, then shield.toml `prepare`, if any (e.g. the
PHP extension, the Java agent jar).

**Versions** are the package's own SemVer revision, `1.0.0` first, never
a kernel or upstream version. A published build is immutable: change a
file of it and the publisher refuses until the version is bumped.
**Withdrawing**: `withdrawn = "<reason>"` on a build (it leaves the index)
or on a version (its index keeps no build).

**Records.** `records/<CVE>.json` is the OSV record of each CVE a package
mitigates, published as `<ns>/records:<cve>`; shirudo-agent decides from
it whether a host needs the package. Update [the record inputs and
release cases](records/README.md) with every new ID, including additional
IDs on an existing shield.

## Checks

```
pip install -r tools/requirements.txt
python3 -m unittest discover -s tools/tests -p test_records.py
python3 -m unittest discover -s tools/tests -p test_staging.py
tools/validate
tools/export-registry --write      # commit the result
docker build -t shield-ci-clang tools/ci
tools/build --unpinned --image shield-ci-clang --libbpf <shirudo>/vendor/libbpf --shirudo-bpf <shirudo>/bpf/lib --vmlinux <vmlinux.h>
tools/bpm-build --shirudo-src <shirudo> --test-key [<package dir>...]
tools/fetch-oci-tools && tools/test-publish --shirudo-src <shirudo> --vmlinux <vmlinux.h>
```

`tools/bpm-build` builds every build with Shirudo's `bpm build` (a
checkout with a built `tools/shirudo-build/shirudo-build`), signed with a
throwaway key in a tmpfs. `tools/test-publish` publishes to a loopback
zot with throwaway keys and checks the layout, the signatures, a second
run, a withdrawal and the immutability check. Containers run one at a
time (`tools/dlock`). Each package's tests are described in its README.

CI runs validate, the compile check and the publisher test. Maintainers
review and test on the targets each build binds to; merging publishes.
A release runs package code (`prepare`, the `.rodata` generators) only
in a job without credentials (`tools/stage-builds`); the job that signs
takes that job's output by its digest, builds from it with `tools/publish
--staged`, and replays the generators' output instead of running them
(`tools/rodata-replay`). So a `.rodata` generator is a `python3` script,
and `prepare` adds files to a build, never changes one of the tree's.

## License and sign-off

The repository is `GPL-2.0 OR BSD-2-Clause`; packages that came from
Shirudo's tree are `BSD-2-Clause`; vendored code keeps its own license.
Code files start with an SPDX line, BPF programs declare
`"Dual BSD/GPL"`. Commits from forks carry a DCO sign-off
(`git commit -s`).
