# node-runtime: the Node.js runtime-patch loader

The loader the `node` runtime patches need. It installs as
`/run/shirudo-runtime/node/loader.js`; Node processes started with
`NODE_OPTIONS=--require /run/shirudo-runtime/node/loader.js` (which
`/run/environment.d/shirudo.conf` and `/run/shirudo-runtime/env` set once
it is loaded) apply the patches in `/run/shirudo-runtime/node/patches/` to
the npm packages and versions they bind to. It does nothing without a
patch.

## How it works

`node-runtime.js` is one generated file: `src/` bundled by esbuild with
require-in-the-middle, import-in-the-middle and npm's `semver`
(`VENDOR.md`). Edit `src/`, run `bundle.sh`, commit both; `bundle.sh
--check` rebuilds it from `package-lock.json` byte for byte.

- Each patch file ends in its binds_to document, the line
  `// shirudo-binds-to: <json>` (schema `shirudo-binds-to/1`, or `/2` with
  a mode, below) the staging
  step appends. A patch without it, or with one the loader cannot read, is
  not applied and is named once on stderr; the others still are.
- A patch applies to a module file `<package root>/<file>` of an npm
  package its `pkg:npm` entries name, at a version (`package.json`) in one
  of the entry's OSV ranges, ordered by `semver`: introduced inclusive
  (`"0"` the first version), fixed exclusive, last_affected inclusive.
- CommonJS: require-in-the-middle hands `wrap()` the exports a `require()`
  loads. ES modules, and CommonJS modules an ES module imports:
  import-in-the-middle wraps only the module files a patch binds to, at a
  bound version, and the loader sets the exports `wrap()` changed on the
  live namespace. Its hooks run in the application's thread
  (`module.registerHooks`) on Node 22.22.3+, 24.11.1+ and 25.1+; on Node
  18.19+/20.6+ and older 22/24/25 releases in the `module.register()`
  hooks thread, started only when the entry point is an ES module
  (`.mjs`, `"type": "module"`, `--import`, `--input-type=module`) or
  `SHIRUDO_RUNTIME_NODE_ESM=1` (`=0` never starts it): the thread costs
  50-100 ms of startup.
- Own code beyond the binds_to gate: where import-in-the-middle's hooks are
  not in the thread, a wrapper of `Module._load` patches a CommonJS file
  Node's ES module loader loads without a parent (a CommonJS app's
  `import()` of a CommonJS package, or of an ES module build that imports
  one), which require-in-the-middle does not see. And on the in-thread
  path the loader passes `require()` resolutions by import-in-the-middle,
  which ignores them anyway but takes a parentless one (`node -e`) for the
  entry point and fails to load a built-in.
- It never throws into the application: every failure is caught and named
  once on stderr with a `shirudo:` prefix; `SHIRUDO_RUNTIME_QUIET=1`
  silences the notices, the patches still refuse.

**Audit mode** (1.2.0). An audit build's binds_to document is
`shirudo-binds-to/2` with `"mode": "audit"`; it is signed with the patch
like the rest of the file, and no variable or setting changes the mode
(a loader before 1.2.0 refuses `/2`, so it leaves an audit build out
rather than enforce it). A patch reports the exploit condition with
`ctx.refused(what)` and refuses only when that does not return `false`
(`if (ctx.refused('...') !== false) throw ...`): `true` in enforce,
`false` in audit, where the patch lets the call run as without it. A hit
is recorded the same way in both modes, but for the verb:

- the line `shirudo: <id> (<cve>) refused <what> in <package>@<version>`
  on stderr, `audited` in audit, never on stdout. With ` (request <id>)`
  when the call is made for an HTTP request that carries one
  (`X-Request-Id`, `X-Correlation-Id` or a `traceparent`'s trace id, taken
  when the server starts the request, through `diagnostics_channel`, into
  an `AsyncLocalStorage` its handler and continuations see; else the
  active OpenTelemetry span's trace id): such a line is written for each
  hit, at most 100 a minute per patch; a line without one once per
  process;
- one byte appended to `<package>.<euid>.refused` or `.audited` in
  `/run/shirudo-runtime-counters` (`shirudo-runtime-counters` beside the
  runtime directory), the counter shirudo-agent reads to decide whether
  an audit build may be enforced. The loader creates the file, empty, when
  it reads the patch, and adds nothing past 1 MiB. The directory is
  shirudo-agent's (mode 1733, root's); without it nothing is counted. A
  container that should count mounts it writable beside the read-only
  runtime directory: `-v /run/shirudo-runtime-counters:/run/shirudo-runtime-counters`.

**Node.js itself** (1.3.0). A patch of a built-in (a global such as
`JSON.parse`) binds to `pkg:generic/node`, with OSV ranges over
`process.versions.node` (ordered by `semver`), and names no `file`: on a
Node in those ranges its `wrap()` gets `globalThis`, once per thread,
before the application's code, and replaces the built-in there; on any
other Node it is not called. Node's own internals keep the originals
they captured at startup. A loader before 1.3.0 applies no such patch.

A patch of an application's own code binds to the file it patches, by
path and content, not to an npm package: a binds_to entry
`pkg:generic/<base name>?path=<absolute path>` with
`properties.file_sha256`. Its patches apply to the module that is that
file at one of those hashes (1.1.0), as Node compiles it (CommonJS) or
imports it (import-in-the-middle); a deploy of changed code is not
patched.

## What breaks

Nothing in an application without a matching package: the hooks pass every
other module through. A patched package behaves like its fixed release in
what the patch covers (see each patch's README). Startup: see
`tests/run-bench.sh`.

## Not covered

- A CommonJS app that `import()`s the ES module build of a patched package
  on Node 18/20 and on 22/24/25 releases without in-thread hook support
  (the hooks thread is not started for it); `require(esm)` of an ES-only
  package on the in-thread path (import-in-the-middle leaves `require()`
  alone).
- Worker threads of an ES module app on Node 18/20 (`tests/esm.test.js`).
- Code a bundler copied into an application's own files (webpack, Next.js
  server chunks, esbuild): it is not seen as the package.
- Processes started before the load, and anything that clears
  `NODE_OPTIONS`. It is a mitigation inside the application, not a
  boundary against root.

## Builds

| Variant | Binds to |
|---|---|
| `any` | `pkg:generic/node` |

Tests (official node images 18, 20 and 22, `--network none`; set `DLOCK`
to the container lock): `node tests/binds.test.js`, `node
tests/semver.test.js`, `node tests/esm.test.js` (module graphs a patch
reaches), `node tests/audit.test.js` (audit and enforce builds: the call,
the lines, the counters, request ids, the shipped patches' audit builds), `tests/install-repro.sh <dir>` then `tests/run-repro.sh <dir>`
(the advisories' reproductions in the shields' `test/`),
`tests/run-bench.sh`, `tests/run-suite.sh` (a package's own test suite with
the loader).

## Install

shirudo-agent installs it with the first node patch that needs it. By hand:

```
sudo shirudo bpm install oci://<registry>/<namespace>/node-runtime:1.3.0-any
```

Only processes started after the load get it: restart the services.

## References

- require-in-the-middle: https://github.com/nodejs/require-in-the-middle
- import-in-the-middle: https://github.com/nodejs/import-in-the-middle
- semver: https://github.com/npm/node-semver
- Node.js module customization hooks: https://nodejs.org/api/module.html#customization-hooks
- OSV range semantics: https://ossf.github.io/osv-schema/#affectedranges-field
