// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { resetAllRateLimits } from '../src/lib/rate-limiter';
import { resetSessions } from '../src/lib/session';
import { IN_MEMORY_CACHE } from '../src/lib/cache';

const webKey = 'synthetic-web-binding-key';
const ownerKey = 'synthetic-owner-session-key';
const indexKey = 'synthetic-index-reader';
const providerKey = 'synthetic-provider-reader';
const domain = 'example.com';
const name = 'discover_subdomains';
let worker: (typeof import('../src'))['default'];

beforeAll(async () => {
	({ default: worker } = await import('../src'));
}, 60_000);

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	resetSessions();
	resetAllRateLimits();
	IN_MEMORY_CACHE.clear();
});

// Use a young index so the same request exercises the owned reader and both public providers.
function fixture() {
	const calls: { source: string; authorization: string | null; caller: string | null }[] = [];
	function record(source: string, init?: RequestInit) {
		const headers = new Headers(init?.headers);
		calls.push({ source, authorization: headers.get('Authorization'), caller: headers.get('X-BV-Caller') });
	}
	const index = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = new URL(input instanceof Request ? input.url : input);
		record(url.pathname, init);
		if (url.pathname === '/cert-meta') return Response.json({ issuer: 'Example CA' });
		if (url.pathname === '/correlate') return Response.json({ candidates: [] });
		if (url.searchParams.has('since')) {
			return Response.json({ entries: [{ name: 'owned.example.com' }], window: { status: 'covered', since: url.searchParams.get('since') } });
		}
		return Response.json({
			subdomains: ['owned.example.com'],
			certificateCount: 1,
			coverage: {
				source: 'bv-ct-index',
				indexStartedAt: new Date(Date.now() - 86_400_000).toISOString(),
				freshThrough: new Date().toISOString(),
				truncated: false,
			},
		});
	});
	vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
		const host = new URL(input instanceof Request ? input.url : input).hostname;
		if (host === 'crt.sh') {
			record(host, init);
			return Response.json({}, { status: 502 });
		}
		if (host === 'api.certspotter.com') {
			record(host, init);
			if (new URL(input instanceof Request ? input.url : input).searchParams.has('after')) return new Response(null, { status: 429 });
			return Response.json([{ id: '1', dns_names: ['fallback.example.com'] }]);
		}
		return Response.json({ Status: 0, Answer: [] });
	});
	const bindings = {
		...env,
		SCAN_CACHE: undefined,
		BV_WEB_INTERNAL_KEY: webKey,
		BV_INTERNAL_DEV_KEY: ownerKey,
		BV_CERTSTREAM: { fetch: index },
		BV_CERTSTREAM_ADMIN_KEY: indexKey,
		CERTSPOTTER_TOKEN: providerKey,
	} as unknown as Env;
	return { bindings, calls };
}

async function post(path: string, body: unknown, bindings: Env, key: string, session?: string) {
	const ctx = createExecutionContext();
	const request = new Request<unknown, IncomingRequestCfProperties>('https://example.test' + path, {
		method: 'POST',
		headers: {
			'Content-Type': 'application/json',
			Authorization: 'Bearer ' + key,
			...(session && { 'Mcp-Session-Id': session }),
		},
		body: JSON.stringify(body),
	});
	const response = await worker.fetch(request, bindings, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

describe('CT service routing through Worker entry points', () => {
	it.each(['call', 'batch', 'mcp'])('uses the owned index and scopes both credentials on %s', async (route) => {
		const { bindings, calls } = fixture();
		const trace = vi.spyOn(console, 'log').mockImplementation(() => {});
		const tool = { name, arguments: { domain } };
		let response: Response;
		if (route === 'mcp') {
			const init = await post('/mcp', { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, bindings, ownerKey);
			const session = init.headers.get('Mcp-Session-Id');
			if (!session) throw new Error('Missing initialized session');
			response = await post('/mcp', { jsonrpc: '2.0', id: 2, method: 'tools/call', params: tool }, bindings, ownerKey, session);
		} else {
			const body = route === 'call' ? tool : { tool: name, domains: [domain] };
			response = await post('/internal/tools/' + route + '?format=structured', body, bindings, webKey);
		}
		expect(response.status).toBe(200);
		const payload = await response.text();
		for (const token of [indexKey, providerKey, webKey, ownerKey]) {
			expect(payload).not.toContain(token);
			expect(JSON.stringify(trace.mock.calls)).not.toContain(token);
		}
		expect(calls).toEqual([
			{ source: '/enumerate', authorization: 'Bearer ' + indexKey, caller: 'bv-mcp' },
			{ source: 'api.certspotter.com', authorization: 'Bearer ' + providerKey, caller: null },
			{ source: 'api.certspotter.com', authorization: 'Bearer ' + providerKey, caller: null },
			{ source: 'crt.sh', authorization: null, caller: null },
		]);
		expect(payload).toContain('owned.example.com');
		expect(payload).toContain('fallback.example.com');
		expect(payload).toContain('forward-from');
		const events = trace.mock.calls
			.map(([line]) => String(line))
			.filter((line) => line.includes('"category":"ct_source"'))
			.map((line) => JSON.parse(line));
		expect(events.map((event) => event.details.source)).toEqual(['certstream', 'certspotter', 'crtsh']);
		expect(events[0]).toMatchObject({ result: 'ok', details: { attempted: true } });
	});

	it.each([
		{ tool: 'list_certificates_issued', args: { domain, since: '2026-11-01' }, path: '/enumerate', expected: 'owned.example.com' },
		{ tool: 'correlate_certificates', args: { domain, candidate_domains: ['example.org'] }, path: '/correlate', expected: 'example.org' },
	])('routes internal $tool to the index alone', async ({ tool, args, path, expected }) => {
		const { bindings, calls } = fixture();
		const response = await post('/internal/tools/call?format=structured', { name: tool, arguments: args }, bindings, webKey);
		expect(response.status).toBe(200);
		const payload = await response.text();
		expect(calls).toEqual([{ source: path, authorization: 'Bearer ' + indexKey, caller: 'bv-mcp' }]);
		expect(payload).toContain(expected);
		expect(payload).not.toContain('unavailable');
	});

	it('uses the index for certificate metadata on a badge scan without a CDN header', async () => {
		const { bindings, calls } = fixture();
		const ctx = createExecutionContext();
		const request = new Request<unknown, IncomingRequestCfProperties>('https://example.test/badge/example.com');
		const response = await worker.fetch(request, bindings, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(200);
		// The scan's stale-alias sweep also reads its names from the index (one bounded /enumerate).
		expect(calls).toHaveLength(2);
		expect(calls).toEqual(
			expect.arrayContaining([
				{ source: '/enumerate', authorization: 'Bearer ' + indexKey, caller: 'bv-mcp' },
				{ source: '/cert-meta', authorization: 'Bearer ' + indexKey, caller: 'bv-mcp' },
			]),
		);
	});

	it.each(['true', 'false'])('respects WEB_POSTURE_ENABLED=%s on internal scans', async (enabled) => {
		const { bindings, calls } = fixture();
		const response = await post(
			'/internal/tools/call?format=structured',
			{ name: 'scan_domain', arguments: { domain, force_refresh: true } },
			{ ...bindings, WEB_POSTURE_ENABLED: enabled } as Env,
			webKey,
		);
		expect(response.status).toBe(200);
		const payload = await response.json<{ result: { webPosture?: unknown } }>();
		expect(Boolean(payload.result.webPosture)).toBe(enabled === 'true');
		// The CDN fallback can still use the index independently of the optional posture section.
		expect(calls).toContainEqual({ source: '/cert-meta', authorization: 'Bearer ' + indexKey, caller: 'bv-mcp' });
	});

	it('rejects the wrong service credential before contacting any CT provider', async () => {
		const { bindings, calls } = fixture();
		const response = await post('/internal/tools/call', { name, arguments: { domain } }, bindings, 'wrong-key');
		expect(response.status).toBe(401);
		expect(calls).toEqual([]);
	});
});
