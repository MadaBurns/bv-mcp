// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import worker, { handleBoundPublicDoorRequest } from '../src';
import { resetQuotaCoordinatorState } from '../src/lib/quota-coordinator';
import { resetAllRateLimits, resetAllRateLimitsKv } from '../src/lib/rate-limiter';
import { resetSessions, SESSION_TTL_MS } from '../src/lib/session';
import { newJti, signJwt } from '../src/oauth/jwt';

// Exercise the real HTTP, OAuth, session and quota paths without performing a scan.
vi.mock('../src/tools/batch-scan', async (importOriginal) => ({
	...(await importOriginal<typeof import('../src/tools/batch-scan')>()),
	batchScan: vi.fn(async () => []),
}));

const apiKey = 'synthetic-Connector-Key';
const issuer = 'https://example.test';
const signingSecret = 'a'.repeat(32);
const oauthEnv = {
	...env,
	BV_API_KEY: apiKey,
	ENABLE_OAUTH: 'true',
	OAUTH_SIGNING_SECRET: signingSecret,
	OAUTH_ISSUER: issuer,
} as Env;
const challenge = `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource", scope="mcp"`;
const initialize = { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} };
const gated = { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'batch_scan', arguments: { domains: ['example.test'] } } };
const ping = { jsonrpc: '2.0', id: 3, method: 'ping' };
const auth = { Authorization: 'Bearer ' + apiKey };

async function post(body: unknown, headers: Record<string, string> = {}, bindings: Env = oauthEnv): Promise<Response> {
	const ctx = createExecutionContext();
	const request = new Request(issuer + '/mcp', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json', ...headers },
		body: JSON.stringify(body),
	});
	const response = await worker.fetch(request, bindings, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

async function startSession(bindings: Env = oauthEnv): Promise<string> {
	const response = await post(initialize, {}, bindings);
	expect(response.status).toBe(200);
	const session = response.headers.get('mcp-session-id');
	if (!session) throw new Error('Missing initialized session');
	return session;
}

beforeEach(async () => {
	resetSessions();
	resetAllRateLimits();
	await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
	await resetAllRateLimitsKv(env.RATE_LIMIT);
});

describe('MCP sign-in and recovery', () => {
	it('guides a signed-out bulk request through sign-in and only dispatches its authenticated replay', async () => {
		const { batchScan } = await import('../src/tools/batch-scan');
		const { bindings, rows } = capture();
		const handshake = await post(initialize, {}, bindings);
		const session = handshake.headers.get('mcp-session-id');
		if (!session) throw new Error('Missing initialized session');
		const { result } = await handshake.json<{ result: { instructions: string } }>();
		expect(result.instructions).toMatch(/batch_scan.*paid/i);
		expect(result.instructions).toMatch(/401.*wait for sign-in/i);
		const headers = { 'Mcp-Session-Id': session };
		const domains = Array.from({ length: 10 }, (_, i) => `domain-${i}.example.test`);
		const call = { ...gated, params: { name: 'batch_scan', arguments: { domains } } };
		for (let attempt = 0; attempt < 3; attempt++) {
			const denied = await post(call, headers, bindings);
			expect(denied.status).toBe(401);
			expect(denied.headers.get('www-authenticate')).toBe(challenge);
			expect(await denied.json()).toMatchObject({
				id: call.id,
				error: {
					code: -32003,
					message: expect.stringMatching(/^Sign in.*batch_scan.*only after sign-in/i),
					data: { upgrade: { channel: 'self_serve', cta: expect.stringMatching(/^Sign in/i) } },
				},
			});
		}
		expect(batchScan).not.toHaveBeenCalled();
		const token = await signJwt(
			{ sub: 'synthetic', jti: newJti(), tier: 'developer', ver: 1 },
			{ secret: signingSecret, issuer, audience: issuer + '/mcp', ttlSeconds: 60 },
		);
		const replay = await post(call, { ...headers, Authorization: 'Bearer ' + token }, bindings);
		expect(replay.status).toBe(200);
		expect(replay.headers.has('www-authenticate')).toBe(false);
		const payload = await replay.json<{ id: number; result: { content: { type: string }[]; isError?: boolean } }>();
		expect(payload.id).toBe(call.id);
		expect(payload.result.isError).not.toBe(true);
		expect(payload.result.content[0]?.type).toBe('text');
		expect(batchScan).toHaveBeenCalledExactlyOnceWith(domains, expect.anything());
		const outcomes = rows('mcp_request')
			.filter(({ blobs }) => blobs[0] === 'tools/call')
			.map(({ blobs }) => blobs[12]);
		expect(outcomes).toEqual(['auth_required', 'auth_required', 'auth_required', 'tool_ok']);
	});

	it('reserves invalid_token for rejected credentials even when authentication is mandatory', async () => {
		const strict = { ...oauthEnv, REQUIRE_AUTH: 'true' } as Env;
		const missing = await post(initialize, {}, strict);
		expect(missing.status).toBe(401);
		expect(missing.headers.get('www-authenticate')).toBe(challenge);
		const rejected = await post(initialize, { Authorization: 'Bearer invalid' }, strict);
		expect(rejected.status).toBe(401);
		expect(rejected.headers.get('www-authenticate')).toContain('error="invalid_token"');
	});

	it('matches the authentication scheme case-insensitively and keeps token case and precedence', async () => {
		const strict = { ...oauthEnv, REQUIRE_AUTH: 'true' } as Env;
		const valid = await post(initialize, { Authorization: 'bEaReR  ' + apiKey, 'X-API-Key': 'invalid' }, strict);
		expect(valid.status).toBe(200);
		const wrongCase = await post(initialize, { Authorization: 'bearer ' + apiKey.toLowerCase(), 'X-API-Key': apiKey });
		expect(wrongCase.status).toBe(401);
		expect(wrongCase.headers.get('www-authenticate')).toContain('error="invalid_token"');
	});

	it('rejects an empty Bearer without falling through to another credential or anonymous dispatch', async () => {
		const cases: Record<string, string>[] = [{ Authorization: 'Bearer' }, { Authorization: 'BEARER', 'X-API-Key': apiKey }];
		for (const headers of cases) {
			const response = await post(initialize, headers);
			expect(response.status).toBe(401);
			expect(response.headers.get('www-authenticate')).toBe(challenge);
			expect(response.headers.has('mcp-session-id')).toBe(false);
		}
	});

	it.each(['application/json', 'application/json, text/event-stream'])(
		'challenges a mixed batch before any sibling runs (%s)',
		async (accept) => {
			const writeDataPoint = vi.fn();
			const bindings = { ...oauthEnv, MCP_ANALYTICS: { writeDataPoint } } as unknown as Env;
			const session = await startSession(bindings);
			writeDataPoint.mockClear();
			const response = await post([ping, gated, { ...gated, id: 4 }], { Accept: accept, 'Mcp-Session-Id': session }, bindings);
			expect(response.status).toBe(401);
			expect(response.headers.get('www-authenticate')).toBe(challenge);
			const text = await response.text();
			const payload = accept.includes('event-stream')
				? text
						.split('\n')
						.find((line) => line.startsWith('data: '))
						?.slice(6)
				: text;
			expect(JSON.parse(payload ?? '')).toMatchObject([{ id: 2, error: { code: -32003, message: expect.stringMatching(/^Sign in/i) } }]);
			const methods = writeDataPoint.mock.calls.filter(([point]) => point.indexes[0] === 'mcp_request').map(([point]) => point.blobs[0]);
			expect(methods).toEqual(['tools/call']);
		},
	);

	it('preserves discovery and validation behavior when no batch challenge applies', async () => {
		const session = await startSession();
		const headers = { 'Mcp-Session-Id': session };
		const notification = { jsonrpc: '2.0', method: gated.method, params: gated.params };
		const ordinary = await post([ping, notification, { ...gated, id: {} }], headers);
		expect(ordinary.status).toBe(200);
		expect(ordinary.headers.has('www-authenticate')).toBe(false);
		expect(await ordinary.json()).toMatchObject([
			{ id: ping.id, result: {} },
			{ id: null, error: { code: -32600 } },
		]);
		const tooLarge = await post(Array(5).fill(gated), headers);
		expect(tooLarge.status).toBe(400);
		expect(tooLarge.headers.has('www-authenticate')).toBe(false);
		const disabled = await post([gated, ping], headers, { ...oauthEnv, ENABLE_OAUTH: 'false' } as unknown as Env);
		expect(disabled.status).toBe(200);
		expect(disabled.headers.has('www-authenticate')).toBe(false);
		expect(await disabled.json()).toMatchObject([
			{ id: 2, error: { code: -32003 } },
			{ id: ping.id, result: {} },
		]);
	});

	it('honors a supplied session on authenticated discovery, including expiry and reinitialization', async () => {
		const session = await startSession();
		const headers = { ...auth, 'Mcp-Session-Id': session };
		expect((await post(ping, auth)).status).toBe(200);
		expect((await post(ping, headers)).status).toBe(200);
		const ctx = createExecutionContext();
		const terminate = new Request('https://example.test/mcp', { method: 'DELETE', headers });
		expect((await worker.fetch(terminate, oauthEnv, ctx)).status).toBe(204);
		await waitOnExecutionContext(ctx);
		for (const method of ['tools/list', 'resources/list', 'prompts/list', 'prompts/get', 'ping']) {
			const response = await post({ ...ping, method, params: { name: 'example' } }, headers);
			expect(response.status, method).toBe(404);
			expect(response.headers.has('mcp-session-id')).toBe(false);
		}
		const missing = await post([ping]);
		expect(missing.status).toBe(400);
		const mixed = await post([ping, { ...ping, id: {} }], headers);
		expect(mixed.status).toBe(200);
		const batch = await post([ping, { ...ping, id: 4, method: 'tools/list' }], headers);
		expect(batch.status).toBe(404);
		expect(await batch.json()).toMatchObject([
			{ id: 3, error: { code: -32600 } },
			{ id: 4, error: { code: -32600 } },
		]);
		expect((await post(ping, { ...auth, 'Mcp-Session-Id': 'malformed' })).status).toBe(404);
		expect((await post(ping, { ...auth, 'Mcp-Session-Id': '' })).status).toBe(400);
		const fresh = await post(initialize, headers);
		const replacement = fresh.headers.get('mcp-session-id');
		expect(replacement).toBeTruthy();
		expect(replacement).not.toBe(session);
		expect((await post(ping, { ...auth, 'Mcp-Session-Id': replacement! })).status).toBe(200);
	});
});

type Point = { indexes: string[]; blobs: string[]; doubles?: number[] };

function capture() {
	const points: Point[] = [];
	const send = vi.fn(async (_event: { status: string; rateLimited: boolean }) => undefined);
	const bindings = {
		...oauthEnv,
		MCP_ANALYTICS: { writeDataPoint: (point: Point) => points.push(point) },
		MCP_ANALYTICS_QUEUE: { send },
	} as unknown as Env;
	return { bindings, send, rows: (index: string) => points.filter((point) => point.indexes[0] === index) };
}

describe('MCP connector measurements', () => {
	it.each(['GET', 'DELETE'])('accounts for public %s session failures without logging the session', async (method) => {
		const { bindings, rows } = capture();
		async function send(extra: Record<string, string> = {}, bound = false, verb = method) {
			const ctx = createExecutionContext();
			const request = new Request(issuer + '/mcp', {
				method: verb,
				headers: { ...auth, Accept: 'text/event-stream', 'User-Agent': 'Claude-User', ...extra },
			});
			const res = await (bound ? handleBoundPublicDoorRequest(request, bindings, ctx) : worker.fetch(request, bindings, ctx));
			await waitOnExecutionContext(ctx);
			return res;
		}

		expect((await send({}, true)).status).toBe(400);
		expect((await send({ Origin: 'invalid-origin' })).status).toBe(403);
		if (method === 'GET') {
			expect((await send({ Accept: 'text/html' })).status).toBe(405);
			const rejected = await send({ Accept: 'text/event-stream;q=0, */*' });
			expect(rejected.status).toBe(405);
			expect(rejected.headers.get('cache-control')).toBe('no-store');
			expect((await send({ Accept: 'text/event-stream-extra' })).status).toBe(405);
			expect((await send({ Accept: 'text/html, */*', 'Sec-Fetch-Mode': 'navigate' })).status).toBe(400);
			expect((await send({}, false, 'HEAD')).status).toBe(400);
		}
		expect(rows('mcp_http_error')).toEqual([]);

		const missing = await send();
		expect(missing.status).toBe(400);
		expect(missing.headers.get('cache-control')).toBe('no-store');
		expect(await missing.json()).toMatchObject({
			error: { message: expect.stringMatching(/Mcp-Session-Id.*initialize|initialize.*Mcp-Session-Id/i) },
		});
		const closed = await send({ 'Mcp-Session-Id': 'private-marker' });
		expect(closed.status).toBe(404);
		expect(closed.headers.get('cache-control')).toBe('no-store');
		expect(await closed.json()).toMatchObject({ error: { message: expect.stringContaining('initialize') } });
		expect((await send({ 'MCP-Protocol-Version': 'unexpected' })).status).toBe(400);
		expect(rows('mcp_request')).toEqual([]);
		const ok = await send({ 'Mcp-Session-Id': await startSession(bindings) });
		expect(ok.status).toBe(method === 'GET' ? 200 : 204);
		await ok.body?.cancel();
		expect(rows('mcp_http_error')).toEqual([
			{ indexes: ['mcp_http_error'], blobs: [method, 'claude_connector', 'session_missing'], doubles: [400] },
			{ indexes: ['mcp_http_error'], blobs: [method, 'claude_connector', 'session_invalid'], doubles: [404] },
			{ indexes: ['mcp_http_error'], blobs: [method, 'claude_connector', 'protocol_unsupported', 'other'], doubles: [400] },
		]);
	});

	it.each([
		{ jsonrpc: '2.0', method: 'notifications/initialized' },
		{ jsonrpc: '2.0', method: 'tools/list', id: 2 },
	])('requires a fresh handshake after an idle session on $method', async (message) => {
		const { bindings, rows } = capture();
		const session = await startSession(bindings);
		const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + SESSION_TTL_MS + 1);
		try {
			const stale = await post(message, { 'Mcp-Session-Id': session }, bindings);
			expect(stale.status).toBe(404);
			expect(stale.headers.has('mcp-session-id')).toBe(false);
			expect(await stale.json()).toMatchObject({ error: { code: -32600, message: expect.stringContaining('initialize') } });
			expect(rows('mcp_request').map(({ blobs }) => blobs[12])).toEqual(['rpc_ok', 'session_invalid']);
			const fresh = await startSession(bindings);
			expect(fresh).not.toBe(session);
			const list = await post({ ...ping, method: 'tools/list' }, { 'Mcp-Session-Id': fresh }, bindings);
			expect(list.status).toBe(200);
			expect((await list.json<{ result: { tools: unknown[] } }>()).result.tools.length).toBeGreaterThan(0);
		} finally {
			clock.mockRestore();
		}
	});

	it('reports failed session revocation as retryable and only counts a confirmed termination', async () => {
		const { bindings, rows } = capture();
		const records = new Map<string, string>();
		let unavailable = true;
		const store = {
			get: async (key: string, type?: string) => {
				const value = records.get(key);
				if (value === undefined) return null;
				return type === 'json' ? JSON.parse(value) : value;
			},
			put: async (key: string, value: string) => {
				if (unavailable && key.startsWith('session-tombstone:')) throw new Error('Synthetic outage');
				records.set(key, value);
			},
			delete: async (key: string) => records.delete(key),
		};
		const target = { ...bindings, SESSION_STORE: store } as unknown as Env;
		const session = await startSession(target);
		const headers = { ...auth, 'Mcp-Session-Id': session };
		const terminate = async () => {
			const ctx = createExecutionContext();
			const response = await worker.fetch(new Request(issuer + '/mcp', { method: 'DELETE', headers }), target, ctx);
			await waitOnExecutionContext(ctx);
			return response;
		};
		const failed = await terminate();
		expect(failed.status).toBe(503);
		expect(failed.headers.get('retry-after')).toBe('5');
		expect(failed.headers.get('cache-control')).toBe('no-store');
		expect(await failed.text()).not.toContain(session);
		expect(rows('mcp_http_error')).toMatchObject([{ blobs: ['DELETE', 'unknown', 'session_unavailable'], doubles: [503] }]);
		expect(rows('session').some(({ blobs }) => blobs[0] === 'terminated')).toBe(false);
		unavailable = false;
		expect((await terminate()).status).toBe(204);
		expect(rows('session').filter(({ blobs }) => blobs[0] === 'terminated')).toHaveLength(1);
		resetSessions();
		expect((await post(ping, headers, target)).status).toBe(404);
	});

	it('negotiates single and batch replies without caching rejected sessions', async () => {
		const headers = { Accept: 'application/json, text/event-stream;q=0.2' };
		for (const message of [ping, [ping]]) {
			const missing = await post(message, headers);
			expect(missing.status).toBe(400);
			expect(missing.headers.get('cache-control')).toBe('no-store');
			expect(missing.headers.get('content-type')).toContain('application/json');
			expect(await missing.text()).toContain('initialize');
			const stale = await post(message, { ...auth, 'Mcp-Session-Id': 'stale', Accept: 'TEXT/EVENT-STREAM' });
			expect(stale.status).toBe(404);
			expect(stale.headers.get('cache-control')).toBe('no-store');
			expect(stale.headers.get('content-type')).toContain('text/event-stream');
			expect(await stale.text()).toContain('initialize');
			const ok = await post(message, { ...auth, ...headers });
			expect(ok.status).toBe(200);
			expect(ok.headers.get('content-type')).toContain('application/json');
			const reply = { jsonrpc: '2.0', id: ping.id, result: {} };
			expect(await ok.json()).toEqual(Array.isArray(message) ? [reply] : reply);
		}
	});

	it('guides a sessionless modern tools/list toward initialize while keeping the protocol warning', async () => {
		const { bindings, rows } = capture();
		const logs = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		try {
			const headers = { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/list', Accept: 'application/json; q=1, text/event-stream' };
			const list = { ...ping, method: 'tools/list' };
			const response = await post(list, headers, bindings);
			expect(response.status).toBe(400);
			expect(response.headers.get('content-type')).toContain('application/json');
			expect(response.headers.has('mcp-session-id')).toBe(false);
			const body = await response.json<{ error: { message: string } }>();
			expect(body).toMatchObject({ id: ping.id, error: { code: -32600, message: expect.stringContaining('initialize') } });
			expect(body.error).not.toHaveProperty('data');
			expect(rows('mcp_http_error')).toMatchObject([{ blobs: ['tools/list', 'unknown', 'protocol_unsupported', '2026-07-28'], doubles: [400] }]);
			const lines = logs.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('"category":"protocol"'));
			expect(lines).toEqual([expect.stringContaining('"severity":"warn"')]);
			const session = await startSession(bindings);
			const replay = await post(list, { 'Mcp-Session-Id': session, 'MCP-Protocol-Version': '2025-11-25' }, bindings);
			expect((await replay.json<{ result: { tools: unknown[] } }>()).result.tools.length).toBeGreaterThan(0);
		} finally {
			logs.mockRestore();
		}
	});

	it('returns a readable fallback to a dual-format client, then reinitializes and lists tools', async () => {
		const { bindings, rows } = capture();
		const logs = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		try {
			const version = '2026-07-28';
			const request = {
				jsonrpc: '2.0',
				id: 'probe',
				method: 'server/discover',
				params: { _meta: { 'io.modelcontextprotocol/protocolVersion': version } },
			};
			const headers = {
				Accept: 'application/json; charset=utf-8, text/event-stream',
				'MCP-Protocol-Version': version,
				'Mcp-Method': 'server/discover',
			};
			const response = await post(request, headers, bindings);
			expect(response.status).toBe(400);
			expect(response.headers.get('content-type')).toMatch(/^application\/json/);
			expect(response.headers.has('mcp-session-id')).toBe(false);
			const body = await response.json<{ id: string; error: { code: number; message: string } }>();
			expect(body.id).toBe('probe');
			expect(body.error.code).toBe(-32600);
			expect(body.error.message).toContain('initialize');
			expect(body.error).not.toHaveProperty('data');
			expect(rows('mcp_http_error')).toMatchObject([
				{ blobs: ['server/discover', 'unknown', 'protocol_unsupported', version], doubles: [400] },
			]);
			const handshake = await post({ ...initialize, params: { protocolVersion: version } }, {}, bindings);
			const { result } = await handshake.json<{ result: { protocolVersion: string } }>();
			expect(result.protocolVersion).toBe('2025-11-25');
			const session = handshake.headers.get('mcp-session-id');
			if (!session) throw new Error('Missing session after fallback');
			const list = await post(
				{ ...ping, method: 'tools/list' },
				{ 'Mcp-Session-Id': session, 'MCP-Protocol-Version': result.protocolVersion },
				bindings,
			);
			expect((await list.json<{ result: { tools: unknown[] } }>()).result.tools.length).toBeGreaterThan(0);
			expect(logs.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('discovery_fallback'))).toHaveLength(1);
		} finally {
			logs.mockRestore();
		}
	});

	it('keeps SSE-only discovery replies and real protocol errors distinct from negotiation', async () => {
		const logs = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		try {
			const discover = { ...ping, method: 'server/discover' };
			const version = { 'MCP-Protocol-Version': '2026-07-28' };
			for (const accept of ['text/event-stream', 'text/event-stream, application/json;q=0', 'text/event-stream, application/json;q=0.4']) {
				const sse = await post(discover, { ...version, Accept: accept });
				expect(sse.status).toBe(400);
				expect(sse.headers.get('content-type')).toContain('text/event-stream');
				expect(await sse.text()).toContain('"code":-32600');
			}
			const plain = await post(discover);
			expect(await plain.json()).toMatchObject({ error: { code: -32601 } });
			const session = await startSession();
			expect((await post(discover, { ...version, 'Mcp-Session-Id': session })).status).toBe(400);
			const inSession = await post(discover, { 'Mcp-Session-Id': session });
			expect(await inSession.json()).toMatchObject({ error: { code: -32601 } });
			expect((await post(discover, { 'MCP-Protocol-Version': 'other-version' })).status).toBe(400);
			expect((await post(ping, version)).status).toBe(400);
			const unknown = await post({ ...ping, method: 'server/unknown' }, { 'Mcp-Session-Id': session });
			expect(await unknown.json()).toMatchObject({ error: { code: -32601 } });
			const events = logs.mock.calls
				.map(([line]) => String(line))
				.filter((line) => line.startsWith('{'))
				.map((line) => JSON.parse(line));
			expect(events.filter((e) => e.result === 'discovery_fallback').map((e) => e.severity)).toEqual(['info', 'info', 'info', 'info']);
			expect(events.filter((e) => e.category === 'protocol' && e.severity === 'warn')).toHaveLength(3);
			expect(events.filter((e) => e.result === 'method_not_found' && e.severity === 'error').map((e) => e.details)).toEqual([
				{ method: 'server/discover', hasSession: true },
				{ method: 'other', hasSession: true },
			]);
			expect(events.some((e) => e.result === 'discovery_fallback' && e.details?.hasSession === false)).toBe(true);
		} finally {
			logs.mockRestore();
		}
	});

	it.each([
		['invalid JSON-RPC', { jsonrpc: '1.0' }, 'server/discover'],
		['invalid id', { id: {} }, 'server/discover'],
		['notification', { id: undefined }, 'server/discover'],
		['mismatched method', {}, 'tools/list'],
		['mismatched version', { params: { _meta: { 'io.modelcontextprotocol/protocolVersion': 'other' } } }, 'server/discover'],
	] as const)('keeps a warning for malformed discovery (%s)', async (_, overrides, method) => {
		const logs = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		try {
			const response = await post(
				{ ...ping, method: 'server/discover', ...overrides },
				{ 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': method },
			);
			expect(response.status).toBe(400);
			const lines = logs.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('"category":"protocol"'));
			expect(lines).toEqual([expect.stringContaining('"severity":"warn"')]);
		} finally {
			logs.mockRestore();
		}
	});

	it('distinguishes modern discovery probes from a failed initialize and permits fallback', async () => {
		const { bindings, rows } = capture();
		const client = { 'User-Agent': 'Claude-User' };
		const probe = await post(
			{ jsonrpc: '2.0', id: 7, method: 'server/discover', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } } },
			{ ...client, 'MCP-Protocol-Version': '2026-07-28' },
			bindings,
		);
		// This server speaks only the initialize-based revisions. The 2026-07-28 revision leaves such a
		// server no successful answer to a newer probe: it must refuse with a 4xx whose body is not one of
		// that revision's own errors (header mismatch -32020, missing client capability -32021,
		// unsupported version -32022), because any of those tells the client to stay on the newer revision
		// instead of falling back to initialize.
		expect(probe.status).toBe(400);
		const error = (await probe.json()) as { id: unknown; error: { code: number; data?: unknown } };
		expect(error.id).toBe(7);
		expect(error.error.code).toBe(-32600);
		expect([-32020, -32021, -32022]).not.toContain(error.error.code);
		expect(error.error).not.toHaveProperty('data');
		expect(probe.headers.has('mcp-session-id')).toBe(false);
		const handshake = await post(initialize, client, bindings);
		expect(handshake.status).toBe(200);
		const session = handshake.headers.get('mcp-session-id');
		if (!session) throw new Error('Missing session on fallback');
		const discovery = await post({ ...ping, method: 'tools/list' }, { ...client, 'Mcp-Session-Id': session }, bindings);
		expect(discovery.status).toBe(200);
		expect(rows('mcp_http_error')).toMatchObject([
			{ blobs: ['server/discover', 'claude_connector', 'protocol_unsupported', '2026-07-28'], doubles: [400] },
		]);
		expect(rows('mcp_request').map(({ blobs }) => blobs[0])).toEqual(['initialize', 'tools/list']);
	});

	it.each(['2025-11-25', '2025-06-18', '2025-03-26', undefined])(
		'answers a discovery probe on a listed revision without a session (%s)',
		async (version) => {
			const { bindings, rows } = capture();
			const headers: Record<string, string> = { 'User-Agent': 'Claude-User' };
			if (version) headers['MCP-Protocol-Version'] = version;
			const probe = await post({ jsonrpc: '2.0', id: 'probe-1', method: 'server/discover' }, headers, bindings);
			// The earlier revisions define no server/discover, so the answer is the ordinary unknown-method
			// error. It needs no session and creates none, and it is not an HTTP failure.
			expect(probe.status).toBe(200);
			expect(probe.headers.has('mcp-session-id')).toBe(false);
			expect(await probe.json()).toMatchObject({ jsonrpc: '2.0', id: 'probe-1', error: { code: -32601 } });
			expect(rows('mcp_http_error')).toEqual([]);
			expect(rows('mcp_request').map(({ blobs }) => [blobs[0], blobs[12]])).toEqual([['server/discover', 'rpc_error']]);
		},
	);

	it.each(['2025-11-25', '2025-06-18', '2025-03-26'])('serves initialize, tools/list and tools/call on revision %s', async (version) => {
		const { bindings, rows } = capture();
		const handshake = await post({ ...initialize, params: { protocolVersion: version } }, {}, bindings);
		expect(handshake.status).toBe(200);
		expect(await handshake.json()).toMatchObject({ result: { protocolVersion: version } });
		const session = handshake.headers.get('mcp-session-id');
		if (!session) throw new Error('Missing session');
		const headers = { 'Mcp-Session-Id': session, 'MCP-Protocol-Version': version };
		const list = await post({ ...ping, method: 'tools/list' }, headers, bindings);
		expect(list.status).toBe(200);
		expect(((await list.json()) as { result: { tools: unknown[] } }).result.tools.length).toBeGreaterThan(0);
		const call = { ...gated, params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } } };
		const result = await post(call, headers, bindings);
		expect(result.status).toBe(200);
		const payload = (await result.json()) as { id: unknown; result: { content: { type: string }[] } };
		expect(payload.id).toBe(call.id);
		expect(payload.result.content[0]?.type).toBe('text');
		expect(rows('mcp_http_error')).toEqual([]);
	});

	it('still refuses a session-bound method without a session after a discovery probe', async () => {
		const { bindings, rows } = capture();
		const headers = { 'User-Agent': 'Claude-User', 'MCP-Protocol-Version': '2025-11-25' };
		expect((await post({ ...ping, method: 'server/discover' }, headers, bindings)).status).toBe(200);
		expect((await post(ping, headers, bindings)).status).toBe(400);
		expect(rows('mcp_http_error')).toMatchObject([{ blobs: ['ping', 'claude_connector', 'session_missing'], doubles: [400] }]);
	});

	it('validates a session ID that a discovery probe does carry', async () => {
		const { bindings, rows } = capture();
		const headers = { 'User-Agent': 'Claude-User', 'MCP-Protocol-Version': '2025-11-25', 'Mcp-Session-Id': 'f'.repeat(64) };
		const probe = await post({ ...ping, method: 'server/discover' }, headers, bindings);
		expect(probe.status).toBe(404);
		expect(probe.headers.has('mcp-session-id')).toBe(false);
		expect(rows('mcp_http_error')).toMatchObject([{ blobs: ['server/discover', 'claude_connector', 'session_invalid'], doubles: [404] }]);
	});

	it('does not count a discovery probe toward fuzzing detection', async () => {
		const fuzzKeys = async () => (await env.RATE_LIMIT.list({ prefix: 'fuzz:p:' })).keys.map(({ name }) => name);
		for (const key of await fuzzKeys()) await env.RATE_LIMIT.delete(key);
		const headers = { 'User-Agent': 'Claude-User', 'MCP-Protocol-Version': '2025-11-25', 'CF-Connecting-IP': '192.0.2.44' };
		const probe = await post({ ...ping, method: 'server/discover' }, headers);
		expect(probe.status).toBe(200);
		expect(await probe.json()).toMatchObject({ error: { code: -32601 } });
		expect(await fuzzKeys()).toEqual([]);
		// Positive control: any other unknown method from the same caller is still recorded.
		const session = await startSession();
		const unknown = await post({ ...ping, method: 'server/unknown' }, { ...headers, 'Mcp-Session-Id': session });
		expect(await unknown.json()).toMatchObject({ error: { code: -32601 } });
		expect(await fuzzKeys()).toEqual([expect.stringMatching(/:unknown_method$/)]);
	});

	it('reports one bounded HTTP failure per request, including rejections before dispatch', async () => {
		const { bindings, rows } = capture();
		const headers = { 'User-Agent': 'Claude-User private-marker', 'CF-Connecting-IP': '192.0.2.10' };
		const unsupported = { ...headers, 'MCP-Protocol-Version': 'private-marker' };
		expect((await post({ ...ping, id: 'private-marker', method: 'private-marker' }, unsupported, bindings)).status).toBe(400);
		expect((await post(ping, headers, bindings)).status).toBe(400);
		expect((await post(ping, { ...headers, 'Mcp-Session-Id': 'private-marker' }, bindings)).status).toBe(404);
		expect((await post(gated, headers, bindings)).status).toBe(401);
		expect((await post(Array(5).fill(gated), headers, bindings)).status).toBe(400);
		expect((await post(initialize, headers, { ...bindings, REQUIRE_AUTH: 'true' } as Env)).status).toBe(401);
		// The analytics label is internal: the client-visible status, headers and body stay as they were.
		const wrongType = await post(initialize, { ...headers, 'Content-Type': 'text/plain' }, bindings);
		expect(wrongType.status).toBe(415);
		expect(wrongType.headers.get('content-type')).toMatch(/^application\/json/);
		expect(await wrongType.json()).toEqual({
			jsonrpc: '2.0',
			id: null,
			error: { code: -32600, message: 'Unsupported Media Type: Content-Type must be application/json' },
		});
		expect((await post(initialize, headers, bindings)).status).toBe(200);
		expect(rows('mcp_http_error')).toEqual(
			[
				['other', 'protocol_unsupported', 400],
				['ping', 'session_missing', 400],
				['ping', 'session_invalid', 404],
				['tools/call', 'auth_required', 401],
				['batch', 'batch_too_large', 400],
				['initialize', 'auth_missing', 401],
				['initialize', 'content_type_rejected', 415],
			].map(([method, reason, status]) => ({
				indexes: ['mcp_http_error'],
				blobs: [method, 'claude_connector', reason, ...(reason === 'protocol_unsupported' ? ['other'] : [])],
				doubles: [status],
			})),
		);
		expect(rows('mcp_request').map(({ blobs }) => blobs[12])).toEqual(['session_missing', 'session_invalid', 'auth_required', 'rpc_ok']);
		expect(rows('mcp_request').map(({ doubles }) => doubles?.[1])).toEqual([32600, 32600, 32003, 0]);
	});

	it.each([
		['2026-07-28', '2026-07-28'],
		['2024-11-05', 'older_known'],
		['private-marker', 'other'],
	])('records a bounded label for a rejected protocol version %s without changing the response', async (version, label) => {
		const { bindings, rows } = capture();
		const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		try {
			const response = await post({ ...ping, id: 11 }, { 'User-Agent': 'Claude-User', 'MCP-Protocol-Version': version }, bindings);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { id: unknown; error: { code: number; message: string } };
			expect(body.id).toBe(11);
			expect(body.error.code).toBe(-32600);
			expect(body.error.message).toBe(
				`Invalid request. Unsupported MCP-Protocol-Version header: "${version}". Supported versions: 2025-11-25, 2025-06-18, 2025-03-26.`,
			);
			expect(rows('mcp_http_error')).toEqual([
				{ indexes: ['mcp_http_error'], blobs: ['ping', 'claude_connector', 'protocol_unsupported', label], doubles: [400] },
			]);
			const lines = logSpy.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('Unsupported MCP-Protocol-Version header rejected'));
			expect(lines).toHaveLength(1);
			expect(JSON.parse(lines[0]).details.protocolVersion).toBe(label);
			if (label === 'other') {
				expect(JSON.stringify(rows('mcp_http_error'))).not.toContain(version);
				expect(lines[0]).not.toContain(version);
			}
		} finally {
			logSpy.mockRestore();
		}
	});

	it('retains the retry duration when a limiter preempts a protected batch', async () => {
		const { bindings, rows, send } = capture();
		const dispatch = vi.fn(async () => ({
			results: [{ index: 0, kind: 'scoped-rate', result: { allowed: false, minuteRemaining: 0, hourRemaining: 50, retryAfterMs: 15_000 } }],
		}));
		const limited = { ...bindings, QUOTA_COORDINATOR: { getByName: () => ({ dispatch }) } } as unknown as Env;
		const response = await post([ping, gated], {}, limited);
		expect(dispatch).toHaveBeenCalledOnce();
		expect(response.status).toBe(429);
		expect(response.headers.get('retry-after')).toBe('15');
		expect(response.headers.has('www-authenticate')).toBe(false);
		expect(rows('mcp_request').map(({ blobs }) => blobs[12])).toEqual(['rate_limited']);
		expect(rows('mcp_request')[0]?.doubles?.[1]).toBe(32029);
		expect(rows('mcp_http_error')).toMatchObject([{ blobs: ['batch', 'unknown', 'rate_limited'], doubles: [429] }]);
		expect(send.mock.calls.map(([event]) => event.rateLimited)).toEqual([true]);
	});

	it('reports unavailable auth state separately without challenging a valid credential', async () => {
		const { bindings, rows, send } = capture();
		const token = await signJwt(
			{ sub: 'synthetic', jti: newJti(), tier: 'developer', ver: 1 },
			{ secret: signingSecret, issuer, audience: issuer + '/mcp', ttlSeconds: 60 },
		);
		const unavailable = {
			...bindings,
			OAUTH_ISSUER: issuer,
			SESSION_STORE: {
				get: async () => {
					throw new Error('synthetic outage');
				},
			},
		} as unknown as Env;
		const response = await post(initialize, { Authorization: 'Bearer ' + token }, unavailable);
		expect(response.status).toBe(503);
		expect(response.headers.get('retry-after')).toBe('5');
		expect(response.headers.has('www-authenticate')).toBe(false);
		expect(rows('mcp_http_error')).toEqual([
			{ indexes: ['mcp_http_error'], blobs: ['initialize', 'unknown', 'auth_unavailable'], doubles: [503] },
		]);
		expect(rows('mcp_request')).toEqual([]);
		expect(send).not.toHaveBeenCalled();
	});

	it.each(['brand_audit_status', 'brand_audit_get_report', 'discover_brand_domains_status', 'discover_brand_domains_findings'])(
		'prompts for an eligible account on %s without spending a daily tool allowance or promising a reset',
		async (name) => {
			const { bindings, rows } = capture();
			const call = { ...gated, params: { name, arguments: {} } };
			const session = await startSession(bindings);
			const variants: Record<string, string>[] = [{}, { 'Mcp-Session-Id': session }];
			for (const headers of variants) {
				const response = await post(call, headers, bindings);
				expect(response.status).toBe(401);
				expect(response.headers.get('www-authenticate')).toBe(challenge);
				expect(response.headers.has('retry-after')).toBe(false);
				expect(response.headers.has('x-quota-reset')).toBe(false);
				const denied = await response.json<{ error: { code: number; message: string } }>();
				expect(denied.error).toMatchObject({ code: -32001, message: expect.stringMatching(/^Sign in.*eligible account.*only after sign-in/i) });
				expect(denied.error).not.toHaveProperty('data.upgrade');
			}
			const disabled = await post(call, {}, { ...bindings, ENABLE_OAUTH: 'false' } as unknown as Env);
			expect(disabled.status).toBe(403);
			expect(disabled.headers.has('www-authenticate')).toBe(false);
			expect(disabled.headers.has('retry-after')).toBe(false);
			expect(await disabled.json()).toMatchObject({ error: { code: -32001, message: expect.stringMatching(/^Access denied/) } });
			const calls = rows('mcp_request').filter(({ blobs }) => blobs[0] === 'tools/call');
			expect(calls.map(({ blobs }) => blobs[12])).toEqual(['auth_required', 'auth_required', 'forbidden']);
			expect(calls.map(({ doubles }) => doubles?.[1])).toEqual([32001, 32001, 32001]);
			expect(rows('rate_limit').map(({ blobs }) => blobs.slice(0, 2))).toEqual(Array(3).fill(['gated_tool', name]));
			expect(rows('mcp_http_error').map(({ blobs }) => blobs[2])).toEqual(['auth_required', 'auth_required', 'forbidden']);
			expect(rows('tool_call')).toHaveLength(0);
		},
	);

	it('preflights an anonymous zero-limit reader before running any sibling of a retried batch', async () => {
		const { bindings, rows } = capture();
		const reader = { ...gated, params: { name: ' Brand_Audit_Status ', arguments: {} } };
		const denied = await post([ping, reader], {}, bindings);
		expect(denied.status).toBe(401);
		expect(denied.headers.get('www-authenticate')).toBe(challenge);
		expect(rows('mcp_request').map(({ blobs }) => blobs[0])).toEqual(['tools/call']);
		expect(rows('tool_call')).toHaveLength(0);
	});

	it('keeps paid-tool denials out of quota counts while retaining the policy signal', async () => {
		const { bindings, rows, send } = capture();
		expect((await post(gated, {}, bindings)).status).toBe(401);
		expect((await post(gated, {}, { ...bindings, ENABLE_OAUTH: 'false' } as unknown as Env)).status).toBe(403);
		expect(rows('mcp_request').map(({ blobs }) => blobs[12])).toEqual(['auth_required', 'forbidden']);
		expect(rows('rate_limit').map(({ blobs }) => blobs[0])).toEqual(['gated_tool', 'gated_tool']);
		expect(send.mock.calls.map(([event]) => [event.status, event.rateLimited])).toEqual([
			['auth_required', false],
			['forbidden', false],
		]);
	});

	it.each(['application/json', 'text/event-stream'])(
		'joins the newly issued session to actual results across client changes (%s)',
		async (accept) => {
			const { bindings, rows } = capture();
			const original = await startSession(bindings);
			const created = await post(
				{ ...initialize, params: { clientInfo: { name: 'Synthetic' } } },
				{ 'User-Agent': 'Claude-User', 'Mcp-Session-Id': original },
				bindings,
			);
			const session = created.headers.get('mcp-session-id');
			if (!session) throw new Error('Missing replacement session');
			expect(session).not.toBe(original);
			const headers = { 'Mcp-Session-Id': session, 'User-Agent': 'node', Accept: accept };
			const call = { ...gated, params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } } };
			for (const body of [call, { ...call, params: { name: 'explain_finding', arguments: {} } }]) {
				const response = await post(body, headers, bindings);
				expect(response.status).toBe(200);
				await response.text();
			}
			const sessions = rows('session');
			expect(sessions).toHaveLength(2);
			const issued = sessions[1].blobs;
			expect(issued[2]).toBe('claude_connector');
			expect(issued[6]).toBe('synthetic');
			expect(issued[7]).toMatch(/^s_[a-f0-9]+$/);
			expect(issued[7]).not.toBe(sessions[0].blobs[7]);
			const calls = rows('mcp_request').filter(({ blobs }) => blobs[0] === 'tools/call');
			expect(calls.map(({ blobs }) => [blobs[2], blobs[6], blobs[8], blobs[12]])).toEqual([
				['ok', 'unknown', issued[7], 'tool_ok'],
				['ok', 'unknown', issued[7], 'tool_error'],
			]);
			expect(rows('mcp_http_error')).toEqual([]);
			expect(JSON.stringify([...sessions, ...calls])).not.toContain(session);
		},
	);

	it('does not let lost analytics turn a protocol rejection into a server failure', async () => {
		const writeDataPoint = vi.fn(() => {
			throw new Error('synthetic write failure');
		});
		const bindings = { ...oauthEnv, MCP_ANALYTICS: { writeDataPoint } } as unknown as Env;
		const response = await post(ping, { 'MCP-Protocol-Version': 'unexpected' }, bindings);
		expect(response.status).toBe(400);
		expect(writeDataPoint).toHaveBeenCalledOnce();
	});
});
