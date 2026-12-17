# python-runtime: the Python runtime-patch loader

The loader of shirudo's Python runtime patches, for CPython 3.9 to 3.13.
The target installs it as `/run/shirudo-runtime/python/sitecustomize.py`
and puts `/run/shirudo-runtime/python` first on `PYTHONPATH` through
`/run/environment.d/shirudo.conf` and `/run/shirudo-runtime/env`.

## How it works

At startup it reads the `# shirudo-modules:` line of each
`patches/<name>.py`, puts a finder for those modules at the front of
`sys.meta_path`, and imports the `sitecustomize` it shadows. When one of
the modules is imported, or already is, it imports its two vendored
libraries, runs the patch files, and registers a wrapt post-import hook
per module. The hook checks the patch file's binds_to document (the last
line, `# shirudo-binds-to: {...}`, written by the package build) against
the installed distribution's version, compared with
`packaging.version.Version`, and wraps each target with wrapt's
`FunctionWrapper`. A patch's `wrap` is a wrapt wrapper,
`wrap(wrapped, instance, args, kwargs)`; the comment at the top of
`python-runtime.py` describes a patch file.

The python payload is one `.py` file, so the package's `prepare` step,
`build_loader.py`, writes the loader with its vendored modules to
`build/python-runtime.py` (see `VENDOR.md`). Since 1.2.1 the build
keeps the input file intact for release verification. Modules are imported
as `_shirudo_vendor.wrapt` and `_shirudo_vendor.packaging`, apart from
any wrapt or packaging of the program; wrapt runs without its C
extension.

A patch of an application's own code binds to the file it patches, by
path and content, not to a distribution: a binds_to entry
`pkg:generic/<base name>?path=<absolute path>` with
`properties.file_sha256`. Its patches apply to a module only when the
module's `__file__` is that path and the file's SHA-256 is one of the
listed ones (1.1.0): a deploy of changed code is not patched.

**Audit mode** (1.2.0). An audit build's binds_to document is
`shirudo-binds-to/2` with `"mode": "audit"`; it is signed with the patch
like the rest of the file, and no variable or setting changes the mode
(a loader before 1.2.0 refuses `/2`, so it leaves an audit build out
rather than enforce it). A patch reports the exploit condition with
`shirudo_refused(id, detail)`, then refuses; the call returns `True` in
enforce and `False` in audit. A hit is recorded the same way in both
modes, but for the verb:

- the line `shirudo: <id>: refused: <detail>` on stderr, `audited` in
  audit, never on stdout. With ` (request <id>)` when the call is made
  for a web request that carries one (`X-Request-Id`, `X-Correlation-Id`
  or a `traceparent`'s trace id, from the WSGI `environ` or ASGI `scope`
  of a caller's frame, or the current OpenTelemetry span's): such a line
  is written for each hit, at most 100 a minute per patch file; a line
  without one once per process;
- one byte appended to `<package>.<euid>.refused` or `.audited` in
  `/run/shirudo-runtime-counters` (`shirudo-runtime-counters` beside the
  runtime directory), the counter shirudo-agent reads to decide whether
  an audit build may be enforced. The loader creates the file, empty,
  when it reads the patch, and adds nothing past 1 MiB. The directory is
  shirudo-agent's (mode 1733, root's); without it nothing is counted. A
  container that should count mounts it writable beside the read-only
  runtime directory: `-v /run/shirudo-runtime-counters:/run/shirudo-runtime-counters`.

In audit the loader then lets the call run as without the patch, whatever
the wrapper does after a hit: its exception is dropped and its return
value replaced by the original call's outcome, the one of its own call
of the original when it made it with the call's arguments, so that the
original runs once. An exception the wrapper raises without a hit counts
as a hit too (`<type> raised by the patch`). So a patch written for
enforce needs no change for its audit build.

Installed versions are read from the `Version:` line of the
`.dist-info`/`.egg-info` metadata on `sys.path`, with
`importlib.metadata.version()` as fallback: its first call imports and
runs the email parser, about 20 ms.

Nothing in the loader stops the program: a failure is reported once on
stderr with a `shirudo:` prefix and the program runs on unpatched.
`SHIRUDO_RUNTIME_DEBUG=1` also reports each patch applied or left out.

## What breaks

Nothing the program does: the program sees its modules with wrapt
wrappers on the patched functions, which keep the name, docstring,
signature and descriptor behaviour of the original. Cost: compiling the
loader at each interpreter start (about 1 ms, most of it the embedded
source text), and at the first import of a patched module compiling and
importing wrapt and packaging (tens of ms on a cold process; wrapt's
importer imports `importlib.metadata`). `tests/run-bench.sh` measures it.

## Not covered

- Processes started with `python -I` or `-E`, or without the
  environment (started before the loader was installed).
- `importlib.reload()` of a patched module: wrapt's hooks fire once per
  module, so the reloaded module is unpatched.
- In audit, a hit reported after the wrapper returned, by a wrapper that
  is a generator or a coroutine function, is counted but not undone: the
  patch refuses as in enforce. The shipped patches have none.
- The patches are mitigations inside the process, not a boundary: code
  in the process can undo them. Upgrade the library.

## Builds

| Variant | Binds to |
|---|---|
| `any` | `pkg:generic/python` |

Tests: `tests/test_loader.py` (loader unit tests, standard library only;
run it in python:3.9-slim and a current Python; `AuditTest` holds the
audit and enforce builds to the above), `tests/run-case.sh
<shields/CVE-... dir>` (upstream test suite of a patched library with and
without its patch), `tests/run-bench.sh`.

## Install

shirudo-agent installs it with the first Python patch that needs it. By
hand:

```
sudo shirudo bpm install oci://<registry>/<namespace>/python-runtime:1.2.1-any
```

Services started before the install get it at their next start.

## References

- wrapt: https://github.com/GrahamDumpleton/wrapt (post-import hooks, `wrap_function_wrapper`)
- packaging: https://packaging.pypa.io/en/stable/version.html
- Payload types and the environment: `Documentation/upatches/write/runtime-patches.rst` in shirudo
