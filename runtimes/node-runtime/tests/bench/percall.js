// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Per-call cost of the patched functions; run once with and once without the
// loader and compare. Prints one JSON line.
'use strict';
const { performance } = require('perf_hooks');
const out = { node: process.versions.node, loader: !!process.env.NODE_OPTIONS };

function bench(name, n, fn) {
	for (let i = 0; i < Math.min(n, 200); i++) fn(i);	// warm up
	const t = performance.now();
	for (let i = 0; i < n; i++) fn(i);
	out[name + '_us'] = +((performance.now() - t) * 1000 / n).toFixed(2);
}

let t = performance.now();
const forge = require('node-forge');
out.require_forge_ms = +(performance.now() - t).toFixed(1);
t = performance.now();
const mongoose = require('mongoose');
out.require_mongoose_ms = +(performance.now() - t).toFixed(1);

// RSA-2048, e=65537: a fixed key made once (deterministic PRNG seed).
const prng = forge.random.createInstance();
prng.seedFileSync = () => 'shirudo-bench-seed';
const kp = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001, prng });
const md = forge.md.sha256.create();
md.update('payload');
const sig = kp.privateKey.sign(md);
const digest = md.digest().getBytes();
const pub = forge.pki.setRsaPublicKey(kp.publicKey.n, kp.publicKey.e);
bench('forge_verify', 2000, () => { if (!pub.verify(digest, sig)) throw new Error('verify'); });

bench('mongoose_virtual', 20000, i => new mongoose.Schema({}).virtual('a.b' + (i & 7)));

console.log(JSON.stringify(out));
