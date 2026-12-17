// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// shirudo Node.js runtime-patch loader.
//
// Installed as /run/shirudo-runtime/node/loader.js and preloaded into every
// Node process started with
//   NODE_OPTIONS=--require /run/shirudo-runtime/node/loader.js
// It reads the patches in ./patches/*.js, each one CommonJS file of the form
//
//   module.exports = {
//     id: 'cve-2026-119192',      // defaults to the file name
//     cve: 'CVE-2026-119192',
//     file: 'lib/rsa.js',                  // or an array, relative to the
//                                          // package root, CJS or ESM
//     exports: ['serve'],                  // applies to ES modules too
//     wrap(exports, ctx) { ... },          // returns the new exports, or
//                                          // undefined to keep them
//   };
//
// Which packages and versions a patch applies to is not written in it: the
// staging step appends the package's binds_to document as the last line of
// the file,
//
//   // shirudo-binds-to: {"schema":"shirudo-binds-to/1","package":...,
//     "binds_to":[{"purl":"pkg:npm/node-forge","ranges":[{"introduced":"0",
//     "fixed":"1.4.1"}]}]}
//
// and a patch without that line is not applied. A patch applies to a module
// whose file is <root>/<file> of a package a "pkg:npm" entry names, at a
// version in one of the entry's ranges, ordered by npm's `semver`
// (src/match.js). The hooks are the established ones, bundled into this
// file (VENDOR.md):
//
// - CommonJS: require-in-the-middle; wrap() sees the exports of a module a
//   require() loads, and what it returns is what require() returns. Where
//   import-in-the-middle's hooks are not in this thread (below), a wrapper
//   of Module._load also patches a CommonJS file Node's ES module loader
//   loads without a parent, which require-in-the-middle does not see.
// - ES modules, and CommonJS modules an ES module imports: import-in-the-
//   middle. wrap() gets a copy of the namespace (of module.exports for
//   CommonJS); the names it changes are set on the live namespace. A patch
//   without `exports` is not applied to an ES module. The hooks run in
//   this thread (module.registerHooks) where import-in-the-middle supports
//   that (Node 22.22.3+, 24.11.1+, 25.1+); elsewhere, from Node 18.19/20.6,
//   in the module.register() hooks thread, which is started only when the
//   entry point is ESM (.mjs, "type": "module", --import,
//   --input-type=module) or SHIRUDO_RUNTIME_NODE_ESM=1: there a CommonJS
//   app that import()s the ES module build of a patched package is not
//   covered (its CommonJS build is, through Module._load).
//
// - An application's own file (a patch of the application's own code): a
//   binds_to entry pkg:generic/<base name>?path=<absolute path> with
//   properties.file_sha256. Its patches apply to the module that is that
//   file, at one of those hashes, as Node compiles it (CommonJS) or
//   imports it (import-in-the-middle); a file with another hash, the code
//   deployed anew, is not patched.
//
// - Node.js itself (1.3.0): a binds_to entry pkg:generic/node, with ranges
//   over process.versions.node. Such a patch needs no `file`: its wrap()
//   gets globalThis, once, when the loader runs, before the application's
//   code, and replaces the built-in it patches there (JSON.parse). Node's
//   own internals keep the originals they captured at startup.
//
// The loader never throws into the application: every failure is caught and
// reported once on stderr with a "shirudo:" prefix. A patch file the loader
// cannot read in any part, its binds_to document included, is not applied,
// "shirudo: patch <name> not applied: <why>", and the files beside it are.
// Set SHIRUDO_RUNTIME_QUIET=1 to silence the notices; the patches still
// refuse.
//
// Audit mode. The mode is the build's: an audit build's binds_to document
// is "shirudo-binds-to/2" with "mode": "audit", signed with the file like
// the rest of it, and no variable or setting changes it. A patch reports
// the exploit condition with ctx.refused(what) and refuses only when that
// returns true:
//
//   if (ctx.refused('a non-canonical DigestInfo') !== false)
//     throw new Error(MESSAGE);
//
// (!== false, so that a loader before audit mode, which returns nothing,
// still refuses). In enforce it returns true; in audit false, and the
// patch lets the call run as without it. Either way the hit is recorded:
//   - a line on stderr, "shirudo: <id> (<cve>) refused <what> in
//     <package>@<version>", "audited" in audit, with " (request <id>)"
//     when the call is made for an HTTP request that carries one
//     (X-Request-Id, X-Correlation-Id or a traceparent's trace id, taken
//     at the request's start through diagnostics_channel, or the active
//     OpenTelemetry span's); a line without a request id is written once
//     per process, one with an id for each hit, at most 100 a minute per
//     patch;
//   - one byte appended to <counters>/<package>.<euid>.refused or
//     .audited, the counter shirudo-agent reads to decide whether an
//     audit build may be enforced; <counters> is shirudo-runtime-counters
//     beside the runtime directory (/run/shirudo-runtime-counters for
//     /run/shirudo-runtime/node). The loader creates the file, empty,
//     when it reads the patch, and adds nothing past 1 MiB. Without that
//     directory, or where it cannot write, nothing is counted.

'use strict';

/* global __SHIRUDO_HOOKS_SOURCE__ */

(function shirudoNodeLoader() {
	const KEY = Symbol.for('shirudo.runtime.node');
	if (globalThis[KEY])
		return;

	let Module, fs, path, url, match;
	try {
		Module = require('module');
		fs = require('fs');
		path = require('path');
		url = require('url');
		match = require('./match.js');
	} catch (e) {
		return;
	}

	const quiet = process.env.SHIRUDO_RUNTIME_QUIET === '1';
	const said = new Set();

	function log(once, msg) {
		if (said.has(once))
			return;
		said.add(once);
		if (quiet)
			return;
		try {
			process.stderr.write('shirudo: ' + msg + '\n');
		} catch (e) {
			// stderr closed: nothing to do.
		}
	}

	// ---- hits: the line, the counter, the request ------------------------

	const COUNTERS = path.join(path.dirname(path.dirname(path.dirname(__filename))),
		'shirudo-runtime-counters');
	const COUNTER_MAX = 1 << 20;
	const LINES = 100;		// lines with a request id, per patch and window
	const WINDOW = 60000;		// ms
	const PACKAGE_NAME = /^[a-z0-9][a-z0-9._+-]{0,127}$/;

	// Create <package>.<euid>.<kind>, and add one to it (one byte) for a
	// hit. Fails silently: no directory, no count.
	function counter(p, kind, hit) {
		if (!p.package || !PACKAGE_NAME.test(p.package) || typeof process.geteuid !== 'function')
			return;
		let fd;
		try {
			const uid = process.geteuid();
			const c = fs.constants;
			fd = fs.openSync(path.join(COUNTERS, p.package + '.' + uid + '.' + kind),
				c.O_WRONLY | c.O_APPEND | c.O_CREAT | (c.O_NOFOLLOW || 0), 0o644);
			if (hit) {
				const st = fs.fstatSync(fd);
				if (st.isFile() && st.uid === uid && st.size < COUNTER_MAX)
					fs.writeSync(fd, '\n');
			}
		} catch (e) {
			// not counted
		} finally {
			if (fd !== undefined) {
				try {
					fs.closeSync(fd);
				} catch (e) {
					// nothing to do
				}
			}
		}
	}

	function cleanId(v) {
		if (Array.isArray(v))
			v = v[0];
		if (typeof v !== 'string')
			return null;
		v = v.trim();
		return /^[A-Za-z0-9._:+=\/-]{1,64}$/.test(v) ? v : null;
	}

	function traceId(tp) {
		const m = typeof tp === 'string' && /^\s*[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}/.exec(tp);
		return m && !/^0+$/.test(m[1]) ? m[1] : null;
	}

	function headerId(headers) {
		if (!headers || typeof headers !== 'object')
			return null;
		return cleanId(headers['x-request-id']) || cleanId(headers['x-correlation-id']) ||
			traceId(headers.traceparent);
	}

	// The request a call is made for: its id is put in an
	// AsyncLocalStorage when the HTTP server starts the request, which
	// the handler's calls and their continuations see.
	let requests = null;

	function trackRequests() {
		try {
			const { AsyncLocalStorage } = require('async_hooks');
			const dc = require('diagnostics_channel');
			if (typeof AsyncLocalStorage !== 'function' || typeof dc.subscribe !== 'function')
				return;
			requests = new AsyncLocalStorage();
			dc.subscribe('http.server.request.start', function (msg) {
				try {
					requests.enterWith(headerId(msg && msg.request && msg.request.headers));
				} catch (e) {
					// no id for this request
				}
			});
		} catch (e) {
			requests = null;
		}
	}

	const OTEL_SPAN = Symbol.for('OpenTelemetry Context Key SPAN');

	function requestId() {
		try {
			const id = requests && requests.getStore();
			if (id)
				return id;
		} catch (e) {
			// none
		}
		try {
			// The OpenTelemetry API's global, when the application has one.
			for (const k of Object.getOwnPropertySymbols(globalThis)) {
				if (!/^Symbol\(opentelemetry\.js\.api\.\d+\)$/.test(String(k)))
					continue;
				const api = globalThis[k];
				const ctx = api && api.context && api.context.active();
				const span = ctx && ctx.getValue(OTEL_SPAN);
				const t = span && span.spanContext && span.spanContext().traceId;
				if (typeof t === 'string' && /^[0-9a-f]{32}$/.test(t) && !/^0+$/.test(t))
					return t;
			}
		} catch (e) {
			// none
		}
		return null;
	}

	function line(msg) {
		if (quiet)
			return;
		try {
			process.stderr.write('shirudo: ' + msg + '\n');
		} catch (e) {
			// stderr closed: nothing to do.
		}
	}

	// ctx.refused(): count and report a hit; true when the call is to be
	// refused (enforce), false when it runs on (audit).
	function hit(p, msg) {
		const audit = p.mode === 'audit';
		try {
			const verb = audit ? 'audited' : 'refused';
			counter(p, verb, true);
			const text = p.id + ' (' + p.cve + ') ' + verb + ' ' + msg;
			const rid = requestId();
			if (!rid) {
				log(p.id + ':' + verb, text);
			} else {
				const now = Date.now();
				if (now - p.window >= WINDOW) {
					p.window = now;
					p.lines = 0;
				}
				if (p.lines < LINES) {
					p.lines++;
					line(text + ' (request ' + rid + ')');
				}
			}
		} catch (e) {
			// recorded as far as it went
		}
		return !audit;
	}

	// ---- patches ----------------------------------------------------------

	const dir = path.join(__dirname, 'patches');
	const patches = [];

	// The record of one patch file, or null for an unloaded patch, which
	// is an empty file and exports {}. Throws what makes the file unusable.
	function readPatch(n) {
		const file = path.join(dir, n);
		const p = require(file);
		if (!p || typeof p.wrap !== 'function')
			return null;
		const files = [].concat(p.file || []).map(function (f) {
			return f.replace(/^\.?\//, '');
		});
		let binds;
		try {
			binds = match.parseBinds(fs.readFileSync(file, 'utf8'));
		} catch (e) {
			throw new Error('bad binds_to document: ' + e.message);
		}
		if (!binds)
			throw new Error('no binds_to document');
		return {
			id: String(p.id || n.slice(0, -3)),
			cve: p.cve || '',
			binds: binds,
			node: binds.node,
			files: files,
			esm: [].concat(p.exports || []).length > 0,
			wrap: p.wrap,
			mode: binds.mode,
			package: binds.package,
			window: 0,
			lines: 0,
		};
	}

	function loadPatches() {
		let names;
		try {
			names = fs.readdirSync(dir).filter(function (n) {
				return n.endsWith('.js');
			}).sort();
		} catch (e) {
			return;		// no patches/ directory: nothing to apply
		}
		for (const n of names) {
			let rec;
			try {
				rec = readPatch(n);
			} catch (e) {
				log('load:' + n, 'patch ' + n.slice(0, -3) + ' not applied: ' +
					(e && e.message));
				continue;
			}
			if (rec) {
				patches.push(rec);
				counter(rec, rec.mode === 'audit' ? 'audited' : 'refused', false);
			}
		}
	}

	// One row per patch and package it binds to; the hooks thread gets the
	// rows without the patch.
	function table() {
		const rows = [];
		for (const p of patches) {
			for (const [name, ranges] of p.binds)
				rows.push({ package: name, files: p.files, ranges: ranges, patch: p });
			for (const app of p.binds.files || [])
				rows.push({ package: null, app: app, files: [], ranges: [], patch: p });
		}
		return rows;
	}

	function context(p, m, filename) {
		return {
			id: p.id,
			cve: p.cve,
			name: m.pkg.name,
			version: m.version,
			root: m.pkg.root,
			filename: filename,
			require: Module.createRequire(filename),
			log: function (msg) { log(p.id + ':' + msg, msg); },
			mode: p.mode,
			refused: function (what) {
				return hit(p, what + ' in ' + m.pkg.name + '@' + m.version);
			},
		};
	}

	function apply(p, m, filename, exports) {
		try {
			const out = p.wrap(exports, context(p, m, filename));
			log(p.id + ':on', 'node patch ' + p.id + ' (' + p.cve + ') active for ' +
				m.pkg.name + '@' + m.version + (p.mode === 'audit' ? ' (audit)' : ''));
			return out === undefined ? exports : out;
		} catch (e) {
			log(p.id + ':err', 'node patch ' + p.id + ' failed, ' + m.pkg.name +
				' left unpatched: ' + (e && e.message));
			return exports;
		}
	}

	// The patches applied to a module.exports object, so that a CommonJS
	// module both required and imported is patched once.
	const applied = new WeakMap();

	function once(exports, p) {
		if (exports === null || (typeof exports !== 'object' && typeof exports !== 'function'))
			return true;
		let set = applied.get(exports);
		if (!set)
			applied.set(exports, set = new Set());
		if (set.has(p.id))
			return false;
		set.add(p.id);
		return true;
	}

	function patchCommonJS(m, filename, exports) {
		for (const row of m.rows) {
			if (!once(exports, row.patch))
				continue;
			const out = apply(row.patch, m, filename, exports);
			if (out !== exports)
				once(out, row.patch);
			exports = out;
		}
		return exports;
	}

	// ---- Node.js itself: its globals ---------------------------------------

	// The patches that bind to pkg:generic/node at this Node's version get
	// globalThis, once per thread, before the application's code runs.
	function patchNode() {
		const version = process.versions && process.versions.node;
		const m = { pkg: { name: 'node', root: path.dirname(process.execPath), rel: '' },
			version: version, rows: [] };
		for (const p of patches) {
			if (p.node && match.inRanges(version, p.node))
				apply(p, m, process.execPath, globalThis);
		}
	}

	// ---- CommonJS: require-in-the-middle ---------------------------------

	// require-in-the-middle names a module file <package>/<path> without
	// ".js" or "/index.js"; the rows of each such name.
	const RITM_NAME = /([/\\]index)?(\.js)?$/;

	function hookCommonJS(m) {
		const byName = new Map();
		for (const p of patches) {
			for (const name of p.binds.keys()) {
				for (const rel of p.files) {
					const n = (name + '/' + rel).replace(RITM_NAME, '');
					if (!byName.has(n))
						byName.set(n, new Set());
					byName.get(n).add(rel);
				}
			}
		}
		const { Hook } = require('require-in-the-middle');
		Hook(Array.from(byName.keys()), { internals: true }, function (exports, name, basedir) {
			try {
				const rels = basedir && byName.get(String(name).replace(RITM_NAME, ''));
				if (!rels)
					return exports;
				for (const rel of rels) {
					// "<pkg>/lib/schema" is both lib/schema.js and
					// lib/schema/index.js: the file is the one whose
					// module.exports these are.
					const filename = path.join(basedir, rel);
					const cached = require.cache[filename];
					if (!cached || cached.exports !== exports)
						continue;
					const hit = m.match(filename);
					if (hit)
						exports = patchCommonJS(hit, filename, exports);
				}
			} catch (e) {
				log('match', 'node patch matching failed: ' + (e && e.message));
			}
			return exports;
		});
	}

	// A CommonJS file of the application a patch binds to by path and
	// content: require-in-the-middle hooks packages by name, so the file is
	// patched as Node compiles it, once its module.exports is there.
	function hookAppFiles(m, rows) {
		const names = new Set(rows.filter(function (r) { return r.app; }).map(function (r) {
			return path.basename(r.app.path);
		}));
		if (!names.size)
			return;
		for (const ext of ['.js', '.cjs']) {
			const compile = Module._extensions[ext];
			if (typeof compile !== 'function')
				continue;
			Module._extensions[ext] = function shirudoAppFile(module, filename) {
				const r = compile.apply(this, arguments);
				try {
					if (names.has(path.basename(filename))) {
						const hit = m.match(filename);
						if (hit)
							module.exports = patchCommonJS(hit, filename, module.exports);
					}
				} catch (e) {
					log('match', 'node patch matching failed: ' + (e && e.message));
				}
				return r;
			};
		}
	}

	// What require-in-the-middle does not see: a CommonJS file Node's ES
	// module loader loads itself, with Module._load and no parent (a CommonJS
	// app's import() of a CommonJS package, or of an ES module build that
	// imports one, such as axios importing follow-redirects). Without
	// import-in-the-middle's hooks in this thread nothing else reaches those,
	// so this wraps Module._load for exactly that call. Patched once per
	// module.exports, like the rest.
	function hookParentlessLoad(m) {
		const load = Module._load;
		if (typeof load !== 'function')
			return;
		Module._load = function shirudoLoad(request, parent) {
			const exports = load.apply(this, arguments);
			if (parent || typeof request !== 'string' || !path.isAbsolute(request) ||
			    request.indexOf('node_modules') < 0)
				return exports;
			try {
				const hit = m.match(request);
				if (!hit)
					return exports;
				const out = patchCommonJS(hit, request, exports);
				const cached = require.cache[request];
				if (out !== exports && cached && cached.exports === exports)
					cached.exports = out;
				return out;
			} catch (e) {
				log('match', 'node patch matching failed: ' + (e && e.message));
				return exports;
			}
		};
	}

	// ---- ES modules: import-in-the-middle --------------------------------

	function setExport(ns, k, v) {
		try {
			ns[k] = v;
		} catch (e) {
			log('esm-set:' + k, 'node patch could not replace the export ' + k + ': ' +
				(e && e.message));
		}
	}

	// import-in-the-middle's hook: called with the live namespace of every
	// module the loader hooks chose to wrap.
	function onImport(m, loadUrl, ns, specifier, format) {
		let filename;
		try {
			filename = url.fileURLToPath(loadUrl);
		} catch (e) {
			return;
		}
		const hit = m.match(filename);
		if (!hit)
			return;
		if (format === 'commonjs') {
			const before = ns.default;
			const after = patchCommonJS(hit, filename, before);
			if (after !== before)
				setExport(ns, 'default', after);
			if (after === null || (typeof after !== 'object' && typeof after !== 'function'))
				return;
			for (const k of Object.keys(ns)) {
				if (k !== 'default' && k !== 'module.exports' && k in after && after[k] !== ns[k])
					setExport(ns, k, after[k]);
			}
			return;
		}
		for (const row of hit.rows) {
			if (!row.patch.esm)
				continue;
			const copy = {};
			for (const k of Object.keys(ns))
				copy[k] = ns[k];
			let out = apply(row.patch, hit, filename, copy);
			if (!out || typeof out !== 'object')
				out = copy;
			for (const k of Object.keys(ns)) {
				if (k in out && out[k] !== ns[k])
					setExport(ns, k, out[k]);
			}
		}
	}

	// Whether this process starts from an ES module, or asked for ESM hooks
	// with SHIRUDO_RUNTIME_NODE_ESM=1 (=0 never starts them). Only for the
	// module.register() thread, which costs 50-100 ms of startup and a round
	// trip per module; import-in-the-middle leaves that choice to its user.
	function esmEntry() {
		const force = process.env.SHIRUDO_RUNTIME_NODE_ESM;
		if (force === '1' || force === '0')
			return force === '1';
		const flags = process.execArgv.concat(String(process.env.NODE_OPTIONS || '').split(/\s+/));
		if (flags.some(function (f) {
			return /^--(import|loader|experimental-loader)\b/.test(f) ||
				/^--(input-type|experimental-default-type)=module$/.test(f);
		}))
			return true;
		let main = process.argv[1];
		if (!main)
			return false;
		try {
			main = fs.realpathSync(main);
		} catch (e) {
			return false;
		}
		if (/\.m[jt]s$/.test(main))
			return true;
		if (/\.c[jt]s$/.test(main))
			return false;
		for (let d = path.dirname(main); ; d = path.dirname(d)) {
			try {
				return JSON.parse(fs.readFileSync(path.join(d, 'package.json'), 'utf8')).type === 'module';
			} catch (e) {
				if (e.code !== 'ENOENT')
					return false;
			}
			if (path.dirname(d) === d)
				return false;
		}
	}

	// The wrappers import-in-the-middle generates import its registry from
	// <hookUrl>/../lib/register.js; this file is one bundle, so the load hook
	// serves that URL as this module, which hands over the registry of the
	// loader in the importing thread (and runs the loader in a thread that
	// has none yet).
	function registerShim() {
		const file = JSON.stringify(__filename);
		return 'import { createRequire } from "node:module";\n' +
			'const K = Symbol.for("shirudo.runtime.node");\n' +
			'if (!globalThis[K]) createRequire(' + file + ')(' + file + ');\n' +
			'const i = globalThis[K].iitm;\n' +
			'export const register = i.register;\n' +
			'export const ModuleBinder = i.ModuleBinder;\n';
	}

	function requireCondition(context) {
		const c = context && context.conditions;
		return Array.isArray(c) && c.indexOf('require') >= 0;
	}

	function addImportHook(m) {
		const { addHook } = require('import-in-the-middle');
		addHook(function (loadUrl, ns, specifier, format) {
			try {
				onImport(m, loadUrl, ns, specifier, format);
			} catch (e) {
				log('esm', 'node patch failed on an ES module: ' + (e && e.message));
			}
		});
	}

	function hookEsm(m, rows) {
		const hookUrl = url.pathToFileURL(__filename).href + '/iitm/hook.mjs';
		const registerUrl = new URL('lib/register.js', hookUrl).href;
		const shim = registerShim();
		const { supportsSyncHooks } = require('import-in-the-middle/supports-sync-hooks.mjs');
		if (typeof Module.registerHooks === 'function' && supportsSyncHooks()) {
			addImportHook(m);
			const { createHook } = require('import-in-the-middle/create-hook.mjs');
			const h = createHook({ url: hookUrl });
			h.applyOptions({ shouldInclude: m.shouldInclude });
			Module.registerHooks({
				resolve: function (specifier, context, next) {
					// import-in-the-middle leaves require() alone, but
					// takes a require() without a parent (node -e) for
					// the entry point and loads a built-in as a file.
					if (requireCondition(context))
						return next(specifier, context);
					try {
						return h.resolveSync(specifier, context, next);
					} catch (e) {
						return next(specifier, context);
					}
				},
				load: function (u, context, next) {
					if (u === registerUrl)
						return { format: 'module', source: shim, shortCircuit: true };
					try {
						return h.loadSync(u, context, next);
					} catch (e) {
						return next(u, context);
					}
				},
			});
			return;
		}
		hookParentlessLoad(m);
		if (typeof Module.register !== 'function') {
			log('esm', 'module.register() missing in Node ' + process.versions.node +
				', ES module patches inactive (CommonJS patches still apply)');
			return;
		}
		if (!require('worker_threads').isMainThread || !esmEntry())
			return;
		addImportHook(m);
		Module.register('data:text/javascript,' + encodeURIComponent(__SHIRUDO_HOOKS_SOURCE__), {
			parentURL: url.pathToFileURL(__filename).href,
			data: {
				table: rows.map(function (r) {
					return { package: r.package, files: r.files, ranges: r.ranges, app: r.app };
				}),
				hookUrl: hookUrl,
				registerShim: shim,
			},
		});
	}

	try {
		Object.defineProperty(globalThis, KEY, {
			value: Object.freeze({
				inRanges: match.inRanges,
				parseBinds: match.parseBinds,
				get iitm() {
					return require('import-in-the-middle/lib/register.js');
				},
			}),
		});
		loadPatches();
		if (!patches.length)
			return;
		trackRequests();
		patchNode();
		const rows = table();
		if (!rows.length)
			return;		// no module to patch: no module hooks
		const m = match.matcher(rows);
		hookCommonJS(m);
		hookAppFiles(m, rows);
		hookEsm(m, rows);
	} catch (e) {
		log('init', 'node runtime loader failed, no patches applied: ' + (e && e.message));
	}
})();
