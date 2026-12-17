// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Audit builds: a patch whose binds_to document says "mode": "audit" has
// its hits counted and reported, and the call runs as without it; an
// enforce build refuses as before. A throwaway host layout per case,
// <tmp>/run/shirudo-runtime/node/{loader.js,patches/} and
// <tmp>/run/shirudo-runtime-counters, a package under node_modules, and a
// child node.
//   node tests/audit.test.js
'use strict';
const cp = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PATCH = `'use strict';
module.exports = {
	id: 'test-1',
	cve: 'TEST-1',
	file: 'index.js',
	wrap(exports, ctx) {
		const parse = exports.parse;
		exports.parse = function (s) {
			if (s === 'bad' && ctx.refused('bad input') !== false)
				throw new Error('refused');
			return parse.apply(this, arguments);
		};
	},
};
`;

const LIB = { purl: 'pkg:npm/fakelib', ranges: [{ introduced: '0', fixed: '2.0.0' }] };

function bindsLine(doc) {
	return '// shirudo-binds-to: ' + JSON.stringify(Object.assign(
		{ schema: 'shirudo-binds-to/1', package: 'test', binds_to: [LIB] }, doc)) + '\n';
}
const AUDIT = { schema: 'shirudo-binds-to/2', mode: 'audit' };

// Runs code in a child node with the loader, the patch ending in tail and
// fakelib 1.2.3; returns its output and the counters.
function run(tail, code, patches) {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'shirudo-node-audit-'));
	try {
		const rt = path.join(tmp, 'run', 'shirudo-runtime', 'node');
		const counters = path.join(tmp, 'run', 'shirudo-runtime-counters');
		const pkg = path.join(tmp, 'app', 'node_modules', 'fakelib');
		fs.mkdirSync(path.join(rt, 'patches'), { recursive: true });
		fs.mkdirSync(counters, { mode: 0o1733 });
		fs.mkdirSync(pkg, { recursive: true });
		fs.copyFileSync(path.join(__dirname, '..', 'node-runtime.js'), path.join(rt, 'loader.js'));
		for (const [file, text] of Object.entries(patches || { 'test-1.js': PATCH + tail }))
			fs.writeFileSync(path.join(rt, 'patches', file), text);
		fs.writeFileSync(path.join(pkg, 'package.json'),
			JSON.stringify({ name: 'fakelib', version: '1.2.3', main: 'index.js' }));
		fs.writeFileSync(path.join(pkg, 'index.js'),
			'exports.parse = function (s) { return String(s).toUpperCase(); };\n');
		const r = cp.spawnSync(process.execPath, ['--require', path.join(rt, 'loader.js'), '-e', code],
			{ cwd: path.join(tmp, 'app'), encoding: 'utf8', timeout: 60000 });
		const count = {};
		for (const n of fs.readdirSync(counters))
			count[n] = fs.statSync(path.join(counters, n)).size;
		return {
			status: r.status, stdout: r.stdout,
			// The notice of a patch applied is not a hit.
			stderr: r.stderr.split('\n').filter(function (l) {
				return l && l.indexOf(' active for ') < 0;
			}),
			count: count,
		};
	} finally {
		fs.rmSync(tmp, { recursive: true, force: true });
	}
}

const UID = process.geteuid();
const C = function (kind) { return 'test.' + UID + '.' + kind; };
const LINE = 'shirudo: test-1 (TEST-1) audited bad input in fakelib@1.2.3';
const CALLS = 'const m = require("fakelib"); const out = [];\n' +
	'for (const s of ["ok", "bad", "bad", "bad"]) {\n' +
	'  try { out.push(m.parse(s)); } catch (e) { out.push("refused"); }\n' +
	'}\nconsole.log(out.join("|"));\n';

// An HTTP server whose handler calls parse('bad'), now and after a timer,
// and three requests with ids (and one with an id unfit for a log line).
const SERVER = 'const http = require("http"); const m = require("fakelib");\n' +
	'const srv = http.createServer(function (req, res) {\n' +
	'  const a = m.parse("bad");\n' +
	'  setTimeout(function () { res.end(a + m.parse("bad")); }, 5);\n' +
	'}).listen(0, "127.0.0.1", async function () {\n' +
	'  const port = srv.address().port; const got = [];\n' +
	'  const send = function (h) { return new Promise(function (ok) {\n' +
	'    http.get({ port: port, host: "127.0.0.1", headers: h }, function (r) {\n' +
	'      let b = ""; r.on("data", function (d) { b += d; }); r.on("end", function () { ok(b); }); }); }); };\n' +
	'  got.push(await send({ "x-request-id": "req-1" }));\n' +
	'  got.push(await send({ traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" }));\n' +
	'  got.push(await send({ "x-correlation-id": "corr-3" }));\n' +
	'  got.push(await send({ "x-request-id": "bad id;rm" }));\n' +
	'  console.log(got.join("|")); srv.close();\n' +
	'});\n';

const cases = [
	['audit: the call runs and every hit is counted, reported once', function () {
		const r = run(bindsLine(AUDIT), CALLS);
		return r.status === 0 && r.stdout === 'OK|BAD|BAD|BAD\n' &&
			JSON.stringify(r.stderr) === JSON.stringify([LINE]) &&
			r.count[C('audited')] === 3 && r.count[C('refused')] === undefined;
	}],
	['audit: benign calls are not counted, the counter exists at 0', function () {
		const r = run(bindsLine(AUDIT), 'console.log(require("fakelib").parse("ok"))');
		return r.status === 0 && r.stdout === 'OK\n' && r.stderr.length === 0 &&
			r.count[C('audited')] === 0;
	}],
	['enforce (/1): refused as before, counted as refused', function () {
		const r = run(bindsLine({}), CALLS);
		return r.status === 0 && r.stdout === 'OK|refused|refused|refused\n' &&
			JSON.stringify(r.stderr) === JSON.stringify([LINE.replace('audited', 'refused')]) &&
			r.count[C('refused')] === 3 && r.count[C('audited')] === undefined;
	}],
	['enforce (/2 with mode enforce): refused', function () {
		const r = run(bindsLine({ schema: 'shirudo-binds-to/2', mode: 'enforce' }), CALLS);
		return r.stdout === 'OK|refused|refused|refused\n' && r.count[C('refused')] === 3;
	}],
	['no mode from the environment', function () {
		const tmp = run(bindsLine({}), 'process.env.SHIRUDO_RUNTIME_MODE = "audit";\n' + CALLS);
		return tmp.stdout === 'OK|refused|refused|refused\n';
	}],
	['a mode outside a valid document leaves the patch out', function () {
		return [{ schema: 'shirudo-binds-to/2', mode: 'bogus' },
			{ schema: 'shirudo-binds-to/2' },
			{ mode: 'audit' }].every(function (doc) {
			const r = run(bindsLine(doc), CALLS);
			return r.stdout === 'OK|BAD|BAD|BAD\n' && Object.keys(r.count).length === 0 &&
				r.stderr.join('\n').indexOf('patch test-1 not applied: bad binds_to document') >= 0;
		});
	}],
	['lines on stderr, never on stdout', function () {
		return [AUDIT, {}].every(function (doc) {
			const r = run(bindsLine(doc), 'try { require("fakelib").parse("bad"); } catch (e) {}');
			return r.stdout === '' && r.stderr.length === 1;
		});
	}],
	['request ids from the HTTP request, across a timer', function () {
		const r = run(bindsLine(AUDIT), SERVER);
		const want = [
			LINE + ' (request req-1)', LINE + ' (request req-1)',
			LINE + ' (request 4bf92f3577b34da6a3ce929d0e0e4736)',
			LINE + ' (request 4bf92f3577b34da6a3ce929d0e0e4736)',
			LINE + ' (request corr-3)', LINE + ' (request corr-3)',
			LINE,	// no usable id: once per process
		];
		return r.status === 0 && r.stdout === 'BADBAD|BADBAD|BADBAD|BADBAD\n' &&
			JSON.stringify(r.stderr) === JSON.stringify(want) && r.count[C('audited')] === 8;
	}],
	['the shipped patches load as audit builds', function () {
		const shields = path.join(__dirname, '..', '..', '..', 'shields');
		const patches = {};
		for (const d of fs.readdirSync(shields)) {
			const toml = path.join(shields, d, 'shield.toml');
			if (!fs.existsSync(toml) || fs.readFileSync(toml, 'utf8').indexOf('runtime = "node"') < 0)
				continue;
			const variant = /variant = "([^"]+)"/.exec(fs.readFileSync(toml, 'utf8'))[1];
			const doc = cp.execFileSync('python3', [path.join(shields, '..', 'tools', 'shieldlib.py'),
				'binds-doc', path.join(shields, d), variant + '-audit'], { encoding: 'utf8' }).trim();
			const name = JSON.parse(doc).package;
			if (JSON.parse(doc).mode !== 'audit')
				return false;
			patches[name + '.js'] = fs.readFileSync(path.join(shields, d, name + '.js'), 'utf8') +
				'// shirudo-binds-to: ' + doc + '\n';
		}
		const r = run('', '0', patches);
		return Object.keys(patches).length > 0 && r.status === 0 && r.stderr.length === 0 &&
			Object.keys(r.count).sort().join(' ') === Object.keys(patches).sort().map(function (n) {
				return n.slice(0, -3) + '.' + UID + '.audited';
			}).join(' ');
	}],
];

let bad = 0;
for (const [what, check] of cases) {
	let ok;
	try {
		ok = check();
	} catch (e) {
		ok = false;
		console.log(e);
	}
	if (!ok) {
		bad++;
		console.log('FAIL', what);
	} else {
		console.log('ok  ', what);
	}
}
console.log(bad ? bad + ' failed' : cases.length + ' audit cases pass');
process.exit(bad ? 1 : 0);
