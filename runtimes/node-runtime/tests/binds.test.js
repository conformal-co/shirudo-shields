// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// The loader against patches that end in the binds_to line the staging
// step appends: a throwaway runtime directory with the loader and one
// patch, a package under node_modules, and a child node per case.
//   node tests/binds.test.js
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
	wrap(exports) {
		exports.patched = true;
	},
};
`;

function bindsLine(entries) {
	return '// shirudo-binds-to: ' + JSON.stringify({
		schema: 'shirudo-binds-to/1', package: 'test', binds_to: entries,
	}) + '\n';
}

function run(name, version, tail, others) {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'shirudo-node-test-'));
	try {
		const rt = path.join(tmp, 'rt');
		const pkg = path.join(tmp, 'app', 'node_modules', ...name.split('/'));
		fs.mkdirSync(path.join(rt, 'patches'), { recursive: true });
		fs.mkdirSync(pkg, { recursive: true });
		fs.copyFileSync(path.join(__dirname, '..', 'node-runtime.js'), path.join(rt, 'loader.js'));
		fs.writeFileSync(path.join(rt, 'patches', 'test-1.js'), PATCH + tail);
		for (const [file, text] of Object.entries(others || {}))
			fs.writeFileSync(path.join(rt, 'patches', file), text);
		fs.writeFileSync(path.join(pkg, 'package.json'),
			JSON.stringify({ name: name, version: version, main: 'index.js' }));
		fs.writeFileSync(path.join(pkg, 'index.js'), 'exports.patched = false;\n');
		const r = cp.spawnSync(process.execPath, ['--require', path.join(rt, 'loader.js'),
			'-e', 'console.log(require(' + JSON.stringify(name) + ').patched)'],
			{ cwd: path.join(tmp, 'app'), encoding: 'utf8' });
		return { patched: r.stdout.trim() === 'true', stderr: r.stderr, status: r.status };
	} finally {
		fs.rmSync(tmp, { recursive: true, force: true });
	}
}

const lib = 'pkg:npm/fakelib';
const below2 = [{ introduced: '0', fixed: '2.0.0' }];
const cases = [
	['in range', 'fakelib', '1.2.3', bindsLine([{ purl: lib, ranges: below2 }]), true],
	['fixed version', 'fakelib', '2.0.0', bindsLine([{ purl: lib, ranges: below2 }]), false],
	['before introduced', 'fakelib', '1.2.3',
		bindsLine([{ purl: lib, ranges: [{ introduced: '1.3.0', fixed: '2.0.0' }] }]), false],
	['last_affected is inclusive', 'fakelib', '1.2.3',
		bindsLine([{ purl: lib, ranges: [{ introduced: '0', last_affected: '1.2.3' }] }]), true],
	['no ranges is every version', 'fakelib', '9.9.9', bindsLine([{ purl: lib }]), true],
	['any entry holds', 'fakelib', '1.2.3', bindsLine([
		{ purl: 'pkg:pypi/fakelib' }, { purl: 'pkg:npm/other' },
		{ purl: lib, ranges: [{ introduced: '0', fixed: '1.0.0' }] },
		{ purl: lib + '?x=y', ranges: [{ introduced: '1.2.0', fixed: '1.3.0' }] }]), true],
	['another ecosystem does not bind', 'fakelib', '1.2.3', bindsLine([{ purl: 'pkg:pypi/fakelib' }]), false],
	['scope written %40', '@scope/fakelib', '1.2.3',
		bindsLine([{ purl: 'pkg:npm/%40scope/fakelib', ranges: below2 }]), true],
	['no binds_to line', 'fakelib', '1.2.3', '', false, 'patch test-1 not applied: no binds_to document'],
	['binds_to not the last line', 'fakelib', '1.2.3',
		bindsLine([{ purl: lib }]) + '// end\n', false, 'patch test-1 not applied: no binds_to document'],
	['bad JSON', 'fakelib', '1.2.3', '// shirudo-binds-to: {\n', false,
		'patch test-1 not applied: bad binds_to document'],
	['another schema', 'fakelib', '1.2.3',
		bindsLine([{ purl: lib }]).replace('binds-to/1', 'binds-to/9'), false,
		'patch test-1 not applied: bad binds_to document'],
	['bad bound', 'fakelib', '1.2.3',
		bindsLine([{ purl: lib, ranges: [{ introduced: '0', fixed: '~~1' }] }]), false,
		'patch test-1 not applied: bad binds_to document'],
	['a bound npm would not write', 'fakelib', '1.2.3',
		bindsLine([{ purl: lib, ranges: [{ introduced: '0', fixed: '1.2' }] }]), false,
		'patch test-1 not applied: bad binds_to document: bad version 1.2'],
	['both fixed and last_affected', 'fakelib', '1.2.3',
		bindsLine([{ purl: lib, ranges: [{ introduced: '0', fixed: '2.0.0', last_affected: '1.9.0' }] }]), false,
		'patch test-1 not applied: bad binds_to document'],
	['prerelease below fixed', 'fakelib', '2.0.0-rc.1', bindsLine([{ purl: lib, ranges: below2 }]), true],
	['installed version not SemVer', 'fakelib', '1.2', bindsLine([{ purl: lib }]), false],
	// One patch the loader cannot read leaves the one beside it applied.
	['a patch with a file that is no string', 'fakelib', '1.2.3', bindsLine([{ purl: lib, ranges: below2 }]),
		true, 'patch a-bad not applied: ',
		{ 'a-bad.js': 'module.exports = { file: 7, wrap() {} };\n' + bindsLine([{ purl: lib }]) }],
	['a patch that throws', 'fakelib', '1.2.3', bindsLine([{ purl: lib, ranges: below2 }]),
		true, 'patch a-bad not applied: boom',
		{ 'a-bad.js': 'throw new Error("boom");\n' }],
	['an unloaded patch', 'fakelib', '1.2.3', bindsLine([{ purl: lib, ranges: below2 }]),
		true, '', { 'a-gone.js': '// unloaded by shirudo\n' }],
];
// A patch of the application's own file, by path and content.
function runApp(hashOf, pathOf) {
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'shirudo-node-test-'));
	try {
		const rt = path.join(tmp, 'rt');
		const app = path.join(tmp, 'app');
		fs.mkdirSync(path.join(rt, 'patches'), { recursive: true });
		fs.mkdirSync(path.join(app, 'routes'), { recursive: true });
		fs.copyFileSync(path.join(__dirname, '..', 'node-runtime.js'), path.join(rt, 'loader.js'));
		const file = path.join(fs.realpathSync(app), 'routes', 'users.js');
		fs.writeFileSync(file, 'exports.patched = false;\n');
		const sha = require('crypto').createHash('sha256').update(fs.readFileSync(file)).digest('hex');
		const purl = 'pkg:generic/users.js?path=' + encodeURIComponent(pathOf(file));
		fs.writeFileSync(path.join(rt, 'patches', 'test-1.js'),
			PATCH.replace("file: 'index.js',\n", '') +
			bindsLine([{ purl: purl, properties: { file_sha256: [hashOf(sha)] } }]));
		const r = cp.spawnSync(process.execPath, ['--require', path.join(rt, 'loader.js'),
			'-e', 'console.log(require("./routes/users.js").patched)'], { cwd: app, encoding: 'utf8' });
		return { patched: r.stdout.trim() === 'true', stderr: r.stderr, status: r.status };
	} finally {
		fs.rmSync(tmp, { recursive: true, force: true });
	}
}
const same = function (x) { return x; };
const appCases = [
	['the application file at its hash', runApp(same, same), true],
	['the application file at another hash', runApp(function () { return '0'.repeat(64); }, same), false],
	['another file of the same name', runApp(same, function () { return '/srv/app/routes/users.js'; }), false],
];
let bad = 0;
for (const [what, r, want] of appCases) {
	if (r.status !== 0 || r.patched !== want) {
		bad++;
		console.log('FAIL', what, JSON.stringify(r));
	}
}
for (const [what, name, version, tail, want, notice, others] of cases) {
	const r = run(name, version, tail, others);
	if (r.status !== 0 || r.patched !== want || (notice && r.stderr.indexOf(notice) < 0)) {
		bad++;
		console.log('FAIL', what, JSON.stringify(r));
	}
}
console.log(bad ? bad + ' failed' : (cases.length + appCases.length) + ' binds_to cases pass');
process.exit(bad ? 1 : 0);
