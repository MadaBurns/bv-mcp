// SPDX-License-Identifier: BUSL-1.1

import { SELF, env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../../src/index';
import { resetSessions } from '../../src/lib/session';
import { resetQuotaCoordinatorState } from '../../src/lib/quota-coordinator';
import { clearKvPrefix } from '../helpers/kv';

const issuer = 'https://example.test';
const callback = 'http://localhost:9876/callback';
const ownerIp = '192.0.2.10';
const ownerKey = 'synthetic-owner-credential';
// The generated public Env pins ENABLE_OWNER_OAUTH to the deployment default
// 'false'. This local test deliberately exercises the opt-in owner consent UI.
const bindings = {
	...env,
	BV_API_KEY: ownerKey,
	OWNER_ALLOW_IPS: ownerIp,
	ENABLE_OAUTH: 'true',
	ENABLE_OWNER_OAUTH: 'true',
	REQUIRE_AUTH: 'true',
	OAUTH_SIGNING_SECRET: 'a'.repeat(32),
	OAUTH_ISSUER: issuer,
} as unknown as Env;

function base64url(buf: ArrayBuffer): string {
	const b = new Uint8Array(buf);
	let s = '';
	for (const x of b) s += String.fromCharCode(x);
	return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

async function pkcePair(): Promise<{ verifier: string; challenge: string }> {
	const buf = new Uint8Array(32);
	crypto.getRandomValues(buf);
	const verifier = base64url(buf.buffer);
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
	return { verifier, challenge: base64url(digest) };
}

// Send to the local Worker entrypoint. Never follow the native client's loopback redirect.
async function request(path: string, init: RequestInit, ip = ownerIp) {
	const headers = new Headers(init.headers);
	headers.set('CF-Connecting-IP', ip);
	const ctx = createExecutionContext();
	const response = await worker.fetch(new Request(issuer + path, { ...init, headers, redirect: 'manual' }), bindings, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

function form(path: string, fields: Record<string, string>, ip = ownerIp) {
	return request(
		path,
		{
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams(fields).toString(),
		},
		ip,
	);
}

async function registerClient() {
	const registration = await request('/oauth/register', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ redirect_uris: [callback], client_name: 'Synthetic connector' }),
	});
	expect(registration.status).toBe(201);
	const { client_id } = await registration.json<{ client_id: string }>();
	return client_id;
}

async function authorization(client_id: string) {
	const { challenge, verifier } = await pkcePair();
	const state = crypto.randomUUID();
	const query = new URLSearchParams({
		client_id,
		redirect_uri: callback,
		response_type: 'code',
		scope: 'mcp',
		state,
		code_challenge: challenge,
		code_challenge_method: 'S256',
	}).toString();
	const consent = await request('/oauth/authorize?' + query, { method: 'GET' });
	expect(consent.status).toBe(200);
	expect(await consent.text()).toContain('Synthetic connector');
	const authorize = async (ip = ownerIp) => {
		const response = await form('/oauth/authorize', { api_key: ownerKey, _q: query }, ip);
		expect(response.status).toBe(302);
		const location = new URL(response.headers.get('location') ?? '');
		expect(location.origin + location.pathname).toBe(callback);
		expect(location.searchParams.get('state')).toBe(state);
		expect(location.searchParams.get('iss')).toBe(issuer);
		return location.searchParams;
	};
	const exchange = (code: string, code_verifier = verifier) =>
		form('/oauth/token', { grant_type: 'authorization_code', client_id, redirect_uri: callback, code, code_verifier });
	return { authorize, exchange };
}

function mcp(method: string, params: Record<string, unknown>, headers: Record<string, string> = {}, ip = ownerIp) {
	return request(
		'/mcp',
		{
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'User-Agent': 'Claude-User', ...headers },
			body: JSON.stringify({ jsonrpc: '2.0', ...(method === 'notifications/initialized' ? {} : { id: 1 }), method, params }),
		},
		ip,
	);
}

beforeEach(async () => {
	resetSessions();
	await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
	await clearKvPrefix(env.SESSION_STORE, 'oauth:');
});
afterEach(async () => {
	vi.restoreAllMocks();
	resetSessions();
	await clearKvPrefix(env.SESSION_STORE, 'oauth:');
});

describe('OAuth end-to-end', () => {
	it('recovers from a denied consent and a spent PKCE grant, then permits one exchange only', async () => {
		const client = await registerClient();
		const first = await authorization(client);
		const denied = await first.authorize('192.0.2.11');
		expect(denied.get('error')).toBe('access_denied');
		expect(denied.has('code')).toBe(false);
		const code = (await first.authorize()).get('code')!;
		expect(code).toMatch(/^[A-Za-z0-9_-]{16,}$/);
		for (const verifier of ['x'.repeat(43), undefined]) {
			const rejected = await first.exchange(code, verifier);
			expect(rejected.status).toBe(400);
			expect(await rejected.json()).toMatchObject({ error: 'invalid_grant' });
		}
		const fresh = await authorization(client);
		const replacement = (await fresh.authorize()).get('code')!;
		expect(replacement).not.toBe(code);
		expect((await fresh.exchange(replacement)).status).toBe(200);
		const replay = await fresh.exchange(replacement);
		expect(replay.status).toBe(400);
		expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });
	});

	it('exchanges an owner grant and completes initialize, recovery, tools/list and a local tool call', async () => {
		const outbound = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Unexpected external request'));
		const challenge = await mcp('initialize', {});
		expect(challenge.status).toBe(401);
		expect(challenge.headers.get('www-authenticate')).toContain(`resource_metadata="${issuer}/.well-known/oauth-protected-resource"`);
		const grant = await authorization(await registerClient());
		const token = await grant.exchange((await grant.authorize()).get('code')!);
		expect(token.status).toBe(200);
		expect(token.headers.get('cache-control')).toContain('no-store');
		const body = await token.json<{ access_token: string }>();
		expect(body).toMatchObject({ token_type: 'Bearer', scope: 'mcp' });
		const auth = { Authorization: 'Bearer ' + body.access_token };
		const protocolVersion = '2025-11-25';
		const start = async () => {
			const response = await mcp(
				'initialize',
				{ protocolVersion, capabilities: {}, clientInfo: { name: 'Synthetic connector', version: '1' } },
				auth,
			);
			expect(response.status).toBe(200);
			expect(await response.json()).toMatchObject({ id: 1, result: { protocolVersion } });
			const id = response.headers.get('mcp-session-id');
			if (!id) throw new Error('Missing MCP session');
			const headers = { ...auth, 'Mcp-Session-Id': id, 'MCP-Protocol-Version': protocolVersion };
			expect((await mcp('notifications/initialized', {}, headers)).status).toBe(202);
			return headers;
		};
		const original = await start();
		expect((await request('/mcp', { method: 'DELETE', headers: original })).status).toBe(204);
		const stale = await mcp('tools/list', {}, original);
		expect(stale.status).toBe(404);
		expect(stale.headers.has('www-authenticate')).toBe(false);
		const headers = await start();
		expect(headers['Mcp-Session-Id']).not.toBe(original['Mcp-Session-Id']);
		const list = await mcp('tools/list', {}, headers);
		expect(list.status).toBe(200);
		const catalog = await list.json<{ result: { tools: { name: string }[] } }>();
		expect(catalog.result.tools.map((tool) => tool.name)).toContain('explain_finding');
		const context = { name: 'get_access_context', arguments: {} };
		const offNetwork = await mcp('tools/call', context, headers, '192.0.2.11');
		expect(offNetwork.status).toBe(200);
		expect(await offNetwork.json()).toMatchObject({
			result: { structuredContent: { authenticated: true, effectiveTier: 'partner', ownerIpGate: 'denied', ownerVerified: false } },
		});
		const receipt = await mcp('tools/call', context, headers);
		expect(receipt.status).toBe(200);
		expect(await receipt.json()).toMatchObject({
			result: {
				structuredContent: {
					authenticated: true,
					effectiveTier: 'owner',
					ownerIpGate: 'allowed',
					ownerVerified: true,
				},
			},
		});
		// The diagnostic above bypasses dispatch. Exercise an ordinary local tool as well.
		const call = await mcp('tools/call', { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } }, headers);
		expect(call.status).toBe(200);
		expect(call.headers.get('x-quota-tier')).toBe('owner');
		const result = await call.json<{ id: number; result: { content: { text: string }[]; isError?: boolean } }>();
		expect(result.id).toBe(1);
		expect(result.result.isError).not.toBe(true);
		expect(result.result.content[0].text).toContain('Recommendation');
		expect(outbound).not.toHaveBeenCalled();
	});

	it('catch-all does not eat /oauth routes', async () => {
		// Regression guard: the Hono catch-all 404 handler must not intercept /oauth/*.
		// No env override needed — registration doesn't consult BV_API_KEY or the signing secret.
		const res = await SELF.fetch('https://example.com/oauth/register', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ redirect_uris: [callback] }),
		});
		expect(res.status).toBe(201);
	});

	it('unknown route still returns 404', async () => {
		const res = await SELF.fetch('https://example.com/nope');
		expect(res.status).toBe(404);
	});
});
