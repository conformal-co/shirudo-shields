// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// The module.register() hooks module (Node 18.19+/20.6+, and Node 22/24/25
// releases whose module.registerHooks import-in-the-middle cannot use). The
// loader passes it as a data: URL, bundled with import-in-the-middle's hook
// and src/match.js; `data` is { table, hookUrl, registerShim }. A module is
// wrapped only when it is a patched file of a bound package version, so
// every other import passes through untouched.

import { createHook } from 'import-in-the-middle/create-hook.mjs';
import match from './match.js';

let hook = null;
let registerUrl = null;
let registerShim = null;

export async function initialize(data) {
	try {
		hook = createHook({ url: data.hookUrl });
		hook.applyOptions({ shouldInclude: match.matcher(data.table).shouldInclude });
		registerUrl = new URL('lib/register.js', data.hookUrl).href;
		registerShim = data.registerShim;
	} catch (e) {
		hook = null;
	}
}

export async function resolve(specifier, context, next) {
	const c = context && context.conditions;
	if (!hook || (Array.isArray(c) && c.indexOf('require') >= 0))
		return next(specifier, context);
	try {
		return await hook.resolve(specifier, context, next);
	} catch (e) {
		return next(specifier, context);
	}
}

export async function load(url, context, next) {
	if (!hook)
		return next(url, context);
	if (url === registerUrl)
		return { format: 'module', source: registerShim, shortCircuit: true };
	try {
		return await hook.load(url, context, next);
	} catch (e) {
		return next(url, context);
	}
}
