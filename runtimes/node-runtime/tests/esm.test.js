// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Which module graphs the loader reaches: CommonJS and ES module apps that
// require(), import or import() CommonJS, ES module and dual packages, with
// the patched file the entry point or an internal one. A throwaway runtime
// directory with the loader and three patches, a child node per case.
//   node tests/esm.test.js [loader file]
// Prints one line per case; fails on a case this Node version must cover.
'use strict';
const cp = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const loader = path.resolve(process.argv[2] || path.join(__dirname, '..', 'node-runtime.js'));
const [major, minor, patch] = process.versions.node.split('.').map(Number);
// In-thread hooks (import-in-the-middle's module.registerHooks support).
const sync = major >= 26 || (major === 25 && minor >= 1) ||
	(major === 24 && (minor > 11 || (minor === 11 && patch >= 1))) ||
	(major === 22 && (minor > 22 || (minor === 22 && patch >= 3)));

function binds(purl) {
	return '// shirudo-binds-to: ' + JSON.stringify({ schema: 'shirudo-binds-to/1',
		package: 't', binds_to: [{ purl: purl, ranges: [{ introduced: '0', fixed: '2.0.0' }] }] }) + '\n';
}

const files = {
	'rt/patches/cjs-entry.js': `module.exports = { id: 'cjs-entry', file: 'index.js',
	wrap(e) { globalThis.__n = (globalThis.__n || 0) + 1; e.hello = () => 'patched'; } };
` + binds('pkg:npm/fakecjs'),
	'rt/patches/cjs-inner.js': `module.exports = { id: 'cjs-inner', file: 'lib/inner.js',
	wrap(e) { e.hi = () => 'patched'; } };
` + binds('pkg:npm/fakecjs'),
	'rt/patches/esm.js': `module.exports = { id: 'esm', file: ['index.js', 'index.mjs', 'index.cjs'],
	exports: ['hello'],
	wrap(ns) { return Object.assign({}, ns, { hello: () => 'patched' }); } };
`,
	'app/node_modules/fakecjs/package.json': '{"name":"fakecjs","version":"1.0.0"}',
	'app/node_modules/fakecjs/index.js': `exports.hello = () => 'orig';
exports.inner = require('./lib/inner');
`,
	'app/node_modules/fakecjs/lib/inner.js': "exports.hi = () => 'orig';\n",
	'app/node_modules/fakeesm/package.json': '{"name":"fakeesm","version":"1.0.0","type":"module"}',
	'app/node_modules/fakeesm/index.js': "export function hello() { return 'orig'; }\nexport default { k: 1 };\n",
	'app/node_modules/fakedual/package.json': JSON.stringify({ name: 'fakedual', version: '1.0.0',
		exports: { import: './index.mjs', require: './index.cjs' } }),
	'app/node_modules/fakedual/index.mjs': "export function hello() { return 'orig'; }\n",
	'app/node_modules/fakedual/index.cjs': "exports.hello = () => 'orig';\n",
};

// The esm patch binds two packages, both in its one document.
files['rt/patches/esm.js'] += '// shirudo-binds-to: ' + JSON.stringify({ schema: 'shirudo-binds-to/1', package: 't', binds_to: [
		{ purl: 'pkg:npm/fakeesm', ranges: [{ introduced: '0', fixed: '2.0.0' }] },
		{ purl: 'pkg:npm/fakedual', ranges: [{ introduced: '0', fixed: '2.0.0' }] }] }) + '\n';

// [name, file, source, must cover (true/false/'sync')]
const cases = [
	['cjs app, require cjs entry', 'a.cjs', "console.log(require('fakecjs').hello())", true],
	['cjs app, require cjs internal', 'a.cjs', "console.log(require('fakecjs').inner.hi())", true],
	['esm app, import cjs entry', 'a.mjs', "import { hello } from 'fakecjs'; console.log(hello())", true],
	['esm app, import cjs entry (default)', 'a.mjs', "import m from 'fakecjs'; console.log(m.hello())", true],
	['esm app, import cjs internal', 'a.mjs', "import m from 'fakecjs'; console.log(m.inner.hi())", true],
	['esm app, import esm', 'a.mjs', "import { hello } from 'fakeesm'; console.log(hello())", true],
	['esm app, import() esm', 'a.mjs', "const m = await import('fakeesm'); console.log(m.hello())", true],
	['esm app, import dual', 'a.mjs', "import { hello } from 'fakedual'; console.log(hello())", true],
	['cjs app, require dual', 'a.cjs', "console.log(require('fakedual').hello())", true],
	['cjs app, import() esm', 'a.cjs', "import('fakeesm').then(m => console.log(m.hello()))", 'sync'],
	['cjs app, import() dual', 'a.cjs', "import('fakedual').then(m => console.log(m.hello()))", 'sync'],
	['cjs app, import() cjs entry', 'a.cjs', "import('fakecjs').then(m => console.log(m.hello()))", true],
	['cjs app, require+import() cjs patched once', 'a.cjs',
		"require('fakecjs'); import('fakecjs').then(m => console.log(m.hello() === 'patched' && globalThis.__n === 1 ? 'patched' : 'n=' + globalThis.__n))", true],
	['cjs app, import() cjs entry, required later', 'a.cjs',
		"import('fakecjs').then(m => console.log(m.hello() === 'patched' && require('fakecjs').hello() === 'patched' && globalThis.__n === 1 ? 'patched' : 'n=' + globalThis.__n))", true],
	// Node 18 refuses require() of an ES module itself.
	['cjs app, require(esm)', 'a.cjs', "try { console.log(require('fakeesm').hello()) } catch (e) { console.log(e.code === 'ERR_REQUIRE_ESM' && " + major + " < 20 ? 'n/a' : e.message) }", major >= 20],
	['esm app, worker imports esm', 'a.mjs',
		"import { Worker } from 'node:worker_threads'; new Worker(\"import('fakeesm').then(m => console.log(m.hello()))\", { eval: true });", 'sync'],
	['node -e, require builtin + cjs', null, "require('util'); console.log(require('fakecjs').hello())", true],
];

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'shirudo-node-esm-'));
let bad = 0;
try {
	for (const [f, text] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(tmp, f)), { recursive: true });
		fs.writeFileSync(path.join(tmp, f), text);
	}
	fs.copyFileSync(loader, path.join(tmp, 'rt', 'loader.js'));
	for (const [what, file, src, must] of cases) {
		let args;
		if (file) {
			fs.writeFileSync(path.join(tmp, 'app', file), src + '\n');
			args = [file];
		} else {
			args = ['-e', src];
		}
		const r = cp.spawnSync(process.execPath, args, {
			cwd: path.join(tmp, 'app'), encoding: 'utf8', timeout: 20000,
			env: Object.assign({}, process.env, { NODE_OPTIONS: '--require=' + path.join(tmp, 'rt', 'loader.js'),
				SHIRUDO_RUNTIME_QUIET: '1' }),
		});
		const out = (r.stdout || '').trim();
		const got = out === 'patched' ? 'covered' : out === 'orig' ? 'not covered' : out === 'n/a' ? 'n/a' :
			'BROKE: ' + JSON.stringify((out + ' ' + (r.stderr || '')).trim().slice(0, 300));
		const need = must === 'sync' ? sync : must;
		const ok = got === 'covered' || (!need && (got === 'not covered' || got === 'n/a'));
		if (!ok)
			bad++;
		console.log((ok ? 'ok  ' : 'FAIL') + ' node' + process.versions.node + ' ' + what + ': ' + got);
	}
} finally {
	fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(bad ? bad + ' failed' : cases.length + ' module graph cases pass');
process.exit(bad ? 1 : 0);
