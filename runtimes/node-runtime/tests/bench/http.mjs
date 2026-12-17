// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Request cost through @hono/node-server's serve(): 3000 keep-alive GETs from
// 10 concurrent clients. Prints one JSON line.
import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import http from 'node:http';
const app = new Hono();
app.get('/x/:id', c => c.text('ok ' + c.req.param('id')));
const server = serve({ fetch: app.fetch, port: 0, hostname: '127.0.0.1' });
await new Promise(r => server.once('listening', r));
const agent = new http.Agent({ keepAlive: true, maxSockets: 10 });
const port = server.address().port;
function get(i) {
	return new Promise((res, rej) => http.get({ host: '127.0.0.1', port, path: '/x/' + i, agent }, r => {
		r.resume(); r.on('end', res);
	}).on('error', rej));
}
async function run(n) {
	let i = 0;
	await Promise.all(Array.from({ length: 10 }, async () => { while (i < n) await get(i++); }));
}
await run(500);
const t = performance.now();
await run(3000);
const ms = performance.now() - t;
console.log(JSON.stringify({ node: process.versions.node, loader: !!process.env.NODE_OPTIONS,
	hono_req_us: +(ms * 1000 / 3000).toFixed(1) }));
agent.destroy(); server.close();
