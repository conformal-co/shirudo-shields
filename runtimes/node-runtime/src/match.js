// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Which patch applies to which module file: the binds_to document a patch
// file ends with, and the version of the npm package a file belongs to,
// ordered by npm's own `semver`. Shared by the loader in the application's
// threads and by the module.register() hooks thread (src/hooks.mjs), so it
// keeps no state but caches.

'use strict';

const fs = require('fs');
const path = require('path');
const { fileURLToPath } = require('url');
const moduleDetails = require('module-details-from-path');
const valid = require('semver/functions/valid');
const lt = require('semver/functions/lt');
const lte = require('semver/functions/lte');

const BINDS_MARK = '// shirudo-binds-to:';
const BINDS_SCHEMA = 'shirudo-binds-to/1';		// mode enforce
const BINDS_SCHEMA_MODE = 'shirudo-binds-to/2';	// with "mode"
const MODES = ['enforce', 'audit'];

// The npm package a purl names, or null for another ecosystem. Qualifiers
// and a subpath are not a loader's business; a scope is written %40.
function npmName(purl) {
	if (typeof purl !== 'string' || purl.slice(0, 4) !== 'pkg:')
		throw new Error('not a purl: ' + purl);
	const parts = purl.slice(4).split('#')[0].split('?')[0]
		.replace(/^\/+|\/+$/g, '').split('/');
	if (parts.length < 2)
		throw new Error('purl without a name: ' + purl);
	if (parts[0].toLowerCase() !== 'npm')
		return null;
	parts[parts.length - 1] = parts[parts.length - 1].split('@')[0];
	return parts.slice(1).map(decodeURIComponent).join('/');
}

// A range bound: "0" (the first version) or a SemVer version.
function bound(v) {
	if (v === undefined || v === '0')
		return v;
	const s = typeof v === 'string' ? valid(v) : null;
	if (!s)
		throw new Error('bad version ' + v);
	return s;
}

function checkRange(r) {
	if (!r || typeof r.introduced !== 'string')
		throw new Error("range without 'introduced'");
	if (r.fixed !== undefined && r.last_affected !== undefined)
		throw new Error("range with both 'fixed' and 'last_affected'");
	return {
		introduced: bound(r.introduced),
		fixed: bound(r.fixed),
		last_affected: bound(r.last_affected),
	};
}

// An application file a binds_to entry names, { path, hashes }, or null
// for another entry: a patch of an application's own code binds to the
// file it patches, by content,
//   { purl: "pkg:generic/users.js?path=%2Fsrv%2Fapp%2Fusers.js",
//     properties: { file_sha256: ["5f0e..."] } }
function appFile(entry) {
	const purl = entry && entry.purl;
	if (typeof purl !== 'string' || !/^pkg:generic\//i.test(purl))
		return null;
	const query = purl.split('#')[0].split('?')[1] || '';
	const at = new URLSearchParams(query.replace(/\+/g, '%2B')).get('path');
	const hashes = entry.properties && entry.properties.file_sha256;
	if (at === null && hashes === undefined)
		return null;
	if (!at || !path.isAbsolute(at) || !Array.isArray(hashes) || !hashes.length ||
	    hashes.some(function (h) { return typeof h !== 'string'; }))
		throw new Error('an application file entry needs a path and file_sha256: ' + purl);
	return { path: at, hashes: hashes.map(function (h) { return h.toLowerCase(); }) };
}

// Whether a binds_to entry names Node.js itself, pkg:generic/node: a patch
// of what Node provides (its globals), gated by process.versions.node.
function nodeItself(entry) {
	const purl = entry && entry.purl;
	if (typeof purl !== 'string' || !/^pkg:generic\//i.test(purl))
		return false;
	return purl.slice(4).split('#')[0].split('?')[0].replace(/^\/+|\/+$/g, '')
		.toLowerCase() === 'generic/node';
}

// The ranges per npm package of the binds_to document that is the last
// line of a patch file's text, as a Map, or null when there is none. The
// application files it binds to are the Map's .files, the ranges of
// Node.js itself (pkg:generic/node) its .node (null when it names none),
// the build's mode ("enforce", or "audit" for an audit build's
// shirudo-binds-to/2) its .mode and the package its .package.
function parseBinds(text) {
	const lines = String(text).trimEnd().split('\n');
	const last = lines[lines.length - 1].trim();
	if (last.slice(0, BINDS_MARK.length) !== BINDS_MARK)
		return null;
	const doc = JSON.parse(last.slice(BINDS_MARK.length));
	let mode;
	if (doc && doc.schema === BINDS_SCHEMA && !('mode' in doc))
		mode = 'enforce';
	else if (doc && doc.schema === BINDS_SCHEMA_MODE && MODES.indexOf(doc.mode) >= 0)
		mode = doc.mode;
	if (!mode || !Array.isArray(doc.binds_to))
		throw new Error('not a ' + BINDS_SCHEMA + ' document, or a ' + BINDS_SCHEMA_MODE +
			' one with a mode');
	const binds = new Map();
	binds.files = [];
	binds.node = null;
	binds.mode = mode;
	binds.package = typeof doc.package === 'string' ? doc.package : null;
	for (const entry of doc.binds_to) {
		const file = appFile(entry);
		if (file) {
			binds.files.push(file);
			continue;
		}
		if (nodeItself(entry)) {
			const r = (entry.ranges || []).map(checkRange);
			binds.node = (binds.node || []).concat(r.length ? r : [{ introduced: '0' }]);
			continue;
		}
		const name = npmName(entry && entry.purl);
		if (name === null)
			continue;
		let ranges = (entry.ranges || []).map(checkRange);
		if (!ranges.length)
			ranges = [{ introduced: '0' }];
		binds.set(name, (binds.get(name) || []).concat(ranges));
	}
	return binds;
}

// Whether an installed version is in one of the ranges of a binds_to
// entry, OSV semantics: introduced inclusive ("0" is the first version),
// fixed exclusive, last_affected inclusive; npm's SemVer order.
function inRanges(version, ranges) {
	const v = typeof version === 'string' ? valid(version) : null;
	if (!v)
		return false;
	return ranges.some(function (r) {
		try {
			if (lt(v, low(r.introduced)))
				return false;
			if (r.fixed !== undefined)
				return lt(v, low(r.fixed));
			if (r.last_affected !== undefined)
				return lte(v, low(r.last_affected));
			return true;
		} catch (e) {
			return false;	// a bound that is no version: not in it
		}
	});
}

// "0" is the first version: the lowest SemVer there is.
function low(b) {
	return b === '0' ? '0.0.0-0' : b;
}

// The package a file is in: { name, root, rel } for
// node_modules/<name>/<rel> of the last node_modules in its path, which
// also finds pnpm's node_modules/.pnpm/<x>/node_modules/<name>/...
function packageOf(filename) {
	if (typeof filename !== 'string' || filename.indexOf('node_modules') < 0)
		return null;
	const d = moduleDetails(filename);
	if (!d || !d.path)
		return null;
	return { name: d.name, root: d.basedir, rel: d.path.split(path.sep).join('/') };
}

// A matcher over a table of { package, files, ranges, ... } rows: the rows
// whose package and file a module file is, at a version in their ranges.
function matcher(table) {
	const byPackage = new Map();
	const byApp = new Map();	// real path of an application file -> rows
	const appNames = new Set();	// their base names: a cheap first test
	for (const row of table) {
		if (row.app) {
			let real = row.app.path;
			try {
				real = fs.realpathSync(real);
			} catch (e) {
				// not here: no module will be this file
			}
			if (!byApp.has(real))
				byApp.set(real, []);
			byApp.get(real).push(row);
			appNames.add(path.basename(row.app.path));
			continue;
		}
		if (!byPackage.has(row.package))
			byPackage.set(row.package, []);
		byPackage.get(row.package).push(row);
	}
	const versions = new Map();	// package root -> version or null
	const hashes = new Map();	// application file -> its SHA-256 or null

	function sha256(file) {
		if (hashes.has(file))
			return hashes.get(file);
		let h = null;
		try {
			h = require('crypto').createHash('sha256').update(fs.readFileSync(file)).digest('hex');
		} catch (e) {
			// unreadable: no hash, so no patch
		}
		hashes.set(file, h);
		return h;
	}

	// The rows of an application file a module file is, at a hash they
	// list: a deploy of changed code is not patched.
	function matchApp(filename) {
		if (!appNames.has(path.basename(filename)))
			return null;
		let real;
		try {
			real = fs.realpathSync(filename);
		} catch (e) {
			return null;
		}
		const list = byApp.get(real);
		if (!list)
			return null;
		const h = sha256(real);
		const hits = list.filter(function (row) { return h !== null && row.app.hashes.indexOf(h) >= 0; });
		if (!hits.length)
			return null;
		return { pkg: { name: path.basename(real), root: path.dirname(real), rel: path.basename(real) },
			version: 'sha256:' + h.slice(0, 12), rows: hits };
	}

	function packageVersion(root, name) {
		if (versions.has(root))
			return versions.get(root);
		let v = null;
		try {
			const pj = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
			if (pj.name === name && typeof pj.version === 'string')
				v = pj.version;
		} catch (e) {
			// unreadable: leave the package alone
		}
		versions.set(root, v);
		return v;
	}

	// { pkg, version, rows } for a module file, or null.
	function match(filename) {
		if (byApp.size) {
			const app = matchApp(filename);
			if (app)
				return app;
		}
		const at = packageOf(filename);
		const list = at && byPackage.get(at.name);
		if (!list)
			return null;
		let hits = null;
		let version;
		for (const row of list) {
			if (row.files.indexOf(at.rel) < 0)
				continue;
			if (version === undefined)
				version = packageVersion(at.root, at.name);
			if (version === null || !inRanges(version, row.ranges))
				continue;
			(hits || (hits = [])).push(row);
		}
		return hits && { pkg: at, version: version, rows: hits };
	}

	// For import-in-the-middle: whether to wrap a resolved module URL.
	// Cheap for every URL that is not a file in a bound package.
	function shouldInclude(url) {
		if (typeof url !== 'string' || url.slice(0, 5) !== 'file:')
			return false;
		if (url.indexOf('/node_modules/') < 0 &&
		    !(appNames.size && appNames.has(decodeURIComponent(url.slice(url.lastIndexOf('/') + 1)))))
			return false;
		try {
			return match(fileURLToPath(url)) !== null;
		} catch (e) {
			return false;
		}
	}

	return { match: match, shouldInclude: shouldInclude };
}

module.exports = { parseBinds, inRanges, packageOf, matcher, appFile };
