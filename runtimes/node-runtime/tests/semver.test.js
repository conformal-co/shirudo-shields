// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// How the loader uses npm's `semver` for a binds_to range: OSV semantics
// (introduced inclusive, "0" the first version, fixed exclusive,
// last_affected inclusive) over SemVer's order, and which bounds and
// installed versions it takes. The order itself is semver's and is not
// tested here.
//   node tests/semver.test.js
'use strict';
require('../node-runtime.js');
const { inRanges, parseBinds } = globalThis[Symbol.for('shirudo.runtime.node')];

let bad = 0;
const below = function (fixed, introduced) {
	return [{ introduced: introduced || '0', fixed: fixed }];
};
const mongoose = below('6.13.12').concat(below('7.8.13', '7.0.0'),
	below('8.24.7', '8.0.0'), below('9.11.4', '9.0.0'));
const ranges = [
	// the ranges of the shields in this repo
	['1.4.0', below('1.4.1'), true], ['1.4.1', below('1.4.1'), false],
	['0.10.0', below('1.4.1'), true],
	['1.16.1', below('1.16.2', '1.16.0'), true], ['1.16.2', below('1.16.2', '1.16.0'), false],
	['1.15.9', below('1.16.2', '1.16.0'), false],
	['8.24.6', mongoose, true], ['8.24.7', mongoose, false], ['6.13.12', mongoose, false],
	['5.13.20', mongoose, true], ['10.0.0', mongoose, false], ['7.0.0', mongoose, true],
	// prereleases sort before their release: not range satisfaction
	['2.0.0-beta.1', below('2.1.6', '2.0.0'), false], ['2.1.6-rc.1', below('2.1.6'), true],
	['1.0.0-alpha.10', [{ introduced: '1.0.0-alpha.9', fixed: '1.0.0' }], true],
	['1.0.0-alpha.beta', [{ introduced: '0', fixed: '1.0.0-alpha.1' }], false],
	// build metadata does not order
	['1.4.0+build.7', below('1.4.1'), true], ['1.4.1+build.7', below('1.4.1'), false],
	['1.4.0', [{ introduced: '0', last_affected: '1.4.0' }], true],
	['1.4.1', [{ introduced: '0', last_affected: '1.4.0' }], false],
	['3.0.0', [{ introduced: '2.0.0' }], true], ['1.0.0', [{ introduced: '2.0.0' }], false],
	['3.0.0', [{ introduced: '0' }], true], ['3.0.0', below('0'), false],
	['0.0.0-0', [{ introduced: '0' }], true],
	// installed versions that are not SemVer never match
	['3.0', [{ introduced: '0' }], false], ['garbage', [{ introduced: '0' }], false],
	['', [{ introduced: '0' }], false], [undefined, [{ introduced: '0' }], false],
	['v1.2.3', below('2.0.0'), true],
];
for (const [v, r, want] of ranges) {
	if (inRanges(v, r) !== want) { bad++; console.log('FAIL range', v, JSON.stringify(r), 'want', want); }
}

// Bounds the loader takes from a binds_to document, and those it refuses.
function doc(r) {
	return '// shirudo-binds-to: ' + JSON.stringify({ schema: 'shirudo-binds-to/1', package: 't',
		binds_to: [{ purl: 'pkg:npm/x', ranges: [r] }] });
}
const bounds = [
	[{ introduced: '0', fixed: '1.4.1' }, true], [{ introduced: '1.0.0-rc.1', fixed: '1.0.0' }, true],
	[{ introduced: '0', last_affected: '2.0.0+meta' }, true],
	[{ introduced: '0', fixed: '1.4' }, false], [{ introduced: '0', fixed: '>=1.0.0' }, false],
	[{ introduced: '0', fixed: '^1.0.0' }, false], [{ introduced: 1, fixed: '1.0.0' }, false],
	[{ introduced: '0', fixed: '1.0.0', last_affected: '0.9.0' }, false],
];
for (const [r, ok] of bounds) {
	let got;
	try {
		got = parseBinds(doc(r)).get('x').length === 1;
	} catch (e) {
		got = false;
	}
	if (got !== ok) { bad++; console.log('FAIL bound', JSON.stringify(r), 'want', ok); }
}
// Node.js itself: pkg:generic/node is the patch's .node ranges, no package.
{
	const b = parseBinds('// shirudo-binds-to: ' + JSON.stringify({ schema: 'shirudo-binds-to/1', package: 't',
		binds_to: [{ purl: 'pkg:generic/node', ranges: [{ introduced: '26.0.0', fixed: '26.15.1' }] }] }));
	if (b.size !== 0 || !b.node || !inRanges('26.15.0', b.node) || inRanges('26.15.1', b.node) ||
	    inRanges('24.11.1', b.node)) { bad++; console.log('FAIL pkg:generic/node'); }
	const none = parseBinds(doc({ introduced: '0' }));
	if (none.node !== null) { bad++; console.log('FAIL no pkg:generic/node'); }
}
console.log(bad ? bad + ' failed' : ranges.length + ' range and ' + bounds.length + ' bound cases pass');
process.exit(bad ? 1 : 0);
