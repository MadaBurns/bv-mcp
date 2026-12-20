import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../../src/index';
import { verifyJwt } from '../../src/oauth/jwt';
import { putClient, raiseMinimumEntitlementGeneration } from '../../src/oauth/storage';
import { OAUTH_KV_PREFIX } from '../../src/lib/config';
import { mockTxtRecords } from '../helpers/dns-mock';
import { clearKvPrefix } from '../helpers/kv';

// Exercise the paid dispatch path without contacting any DNS servers.
vi.mock('../../src/tools/batch-scan', async (importOriginal) => ({
	...(await importOriginal<typeof import('../../src/tools/batch-scan')>()),
	batchScan: vi.fn(async () => []),
}));

const TEST_INTERNAL_KEY = 'mint-capability-test-key-32-bytes-minimum';
const TEST_SIGNING_SECRET = 'a'.repeat(32);

type TestEnv = typeof env & {
	BV_MCP_OAUTH_MINT_KEY?: string;
	OAUTH_SIGNING_SECRET?: string;
	OAUTH_ISSUER?: string;
};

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

async function registerClient(customEnv: TestEnv): Promise<string> {
	const request = new Request<unknown, IncomingRequestCfProperties>('https://example.com/oauth/register', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ redirect_uris: ['https://claude.ai/cb'] }),
	});
	const ctx = createExecutionContext();
	const response = await worker.fetch(request, customEnv, ctx);
	await waitOnExecutionContext(ctx);
	return ((await response.json()) as { client_id: string }).client_id;
}

function makeGrantBody(clientId: string, codeChallenge: string, overrides: Record<string, unknown> = {}) {
	return {
		clientId,
		redirectUri: 'https://claude.ai/cb',
		state: 'stateval',
		codeChallenge,
		codeChallengeMethod: 'S256',
		scope: 'mcp',
		entitlement: {
			subject: 'user_123',
			emailHash: 'a'.repeat(64),
			tier: 'developer',
			stripeCustomerId: 'cus_123',
			stripeSubscriptionId: 'sub_123',
			subscriptionStatus: 'active',
			scopes: ['mcp'],
			entitlementExpiresAt: 1893456000,
		},
		...overrides,
	};
}

async function postGrant(body: unknown, customEnv: TestEnv, headers: HeadersInit = {}): Promise<Response> {
	const request = new Request<unknown, IncomingRequestCfProperties>('https://example.com/internal/oauth/grants', {
		method: 'POST',
		headers: {
			'Content-Type': 'application/json',
			Authorization: `Bearer ${TEST_INTERNAL_KEY}`,
			...headers,
		},
		body: JSON.stringify(body),
		redirect: 'manual',
	});
	const ctx = createExecutionContext();
	const response = await worker.fetch(request, customEnv, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

beforeEach(async () => {
	vi.mocked((await import('../../src/tools/batch-scan')).batchScan).mockClear();
	await clearKvPrefix(env.SESSION_STORE, OAUTH_KV_PREFIX);
});

afterEach(async () => {
	vi.unstubAllGlobals();
	await clearKvPrefix(env.SESSION_STORE, OAUTH_KV_PREFIX);
});

/** Serve one Client ID Metadata Document at its own URL; every other fetch is a 404. */
function stubCimdDocument(clientId: string, redirectUris: string[]): void {
	vi.stubGlobal(
		'fetch',
		vi.fn(async (input: RequestInfo | URL) => {
			const url = typeof input === 'string' ? input : (input as Request).url;
			if (url !== clientId) return new Response('not found', { status: 404 });
			const doc = { client_id: clientId, client_name: 'Claude', redirect_uris: redirectUris, token_endpoint_auth_method: 'none' };
			return new Response(JSON.stringify(doc), { status: 200, headers: { 'content-type': 'application/json' } });
		}),
	);
}

describe('POST /internal/oauth/grants', () => {
	it('creates a one-time developer authorization code and redirects through token exchange', async () => {
		const customEnv = {
			...env,
			BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY,
			OAUTH_SIGNING_SECRET: TEST_SIGNING_SECRET,
			OAUTH_ISSUER: 'https://example.com',
		} as TestEnv;
		const { verifier, challenge } = await pkcePair();
		const clientId = await registerClient(customEnv);

		const grantResponse = await postGrant(makeGrantBody(clientId, challenge), customEnv);
		expect(grantResponse.status).toBe(200);
		expect(grantResponse.headers.get('cache-control')).toContain('no-store');

		const grant = (await grantResponse.json()) as { redirectTo: string; expiresIn: number };
		expect(grant.expiresIn).toBeGreaterThan(0);
		const redirectTo = new URL(grant.redirectTo);
		expect(redirectTo.origin + redirectTo.pathname).toBe('https://claude.ai/cb');
		expect(redirectTo.searchParams.get('state')).toBe('stateval');
		expect(redirectTo.searchParams.get('iss')).toBe('https://example.com');
		const code = redirectTo.searchParams.get('code');
		expect(code).toMatch(/^[A-Za-z0-9_-]{16,}$/);

		const tokenCtx = createExecutionContext();
		const tokenResponse = await worker.fetch(
			new Request<unknown, IncomingRequestCfProperties>('https://example.com/oauth/token', {
				method: 'POST',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: new URLSearchParams({
					grant_type: 'authorization_code',
					code: code ?? '',
					client_id: clientId,
					redirect_uri: 'https://claude.ai/cb',
					code_verifier: verifier,
				}).toString(),
			}),
			customEnv,
			tokenCtx,
		);
		await waitOnExecutionContext(tokenCtx);
		expect(tokenResponse.status).toBe(200);
		const token = (await tokenResponse.json()) as { access_token: string };
		const claims = await verifyJwt(token.access_token, {
			secret: TEST_SIGNING_SECRET,
			issuer: 'https://example.com',
			audience: 'https://example.com/mcp',
		});
		expect(claims?.sub).toBe('user_123');
		expect(claims?.tier).toBe('developer');
	});

	function cimdCustomer(clientName = 'anthropic/claudeai') {
		const clientId = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
		const redirectUri = 'https://claude.ai/api/mcp/auth_callback';
		stubCimdDocument(clientId, [redirectUri]);
		const customEnv = {
			...env,
			BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY,
			OAUTH_SIGNING_SECRET: TEST_SIGNING_SECRET,
			OAUTH_ISSUER: 'https://example.com',
		} as TestEnv;
		const post = async (method: string, params: Record<string, unknown>, headers: Record<string, string> = {}) => {
			const ctx = createExecutionContext();
			const response = await worker.fetch(
				new Request('https://example.com/mcp', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json', 'User-Agent': 'Claude-User', ...headers },
					body: JSON.stringify({ jsonrpc: '2.0', ...(method === 'notifications/initialized' ? {} : { id: 1 }), method, params }),
				}),
				customEnv,
				ctx,
			);
			await waitOnExecutionContext(ctx);
			return response;
		};
		const initialize = async (auth: Record<string, string> = {}) => {
			const init = await post(
				'initialize',
				{
					clientInfo: { name: clientName, version: '1' },
					capabilities: {},
					protocolVersion: '2025-11-25',
				},
				auth,
			);
			expect(init.status).toBe(200);
			const session = init.headers.get('Mcp-Session-Id');
			if (!session) throw new Error('Missing MCP session');
			const headers = { ...auth, 'Mcp-Session-Id': session, 'MCP-Protocol-Version': '2025-11-25' };
			expect((await post('notifications/initialized', {}, headers)).status).toBe(202);
			return headers;
		};
		const authorize = async (tier: 'developer' | 'enterprise', entitlementGeneration = 1) => {
			const { verifier, challenge } = await pkcePair();

			const grant = makeGrantBody(clientId, challenge, { redirectUri });
			Object.assign(grant.entitlement, { tier, entitlementGeneration });
			const grantResponse = await postGrant(grant, customEnv);
			expect(grantResponse.status).toBe(200);
			const code = new URL(((await grantResponse.json()) as { redirectTo: string }).redirectTo).searchParams.get('code') ?? '';

			const tokenCtx = createExecutionContext();
			const tokenResponse = await worker.fetch(
				new Request<unknown, IncomingRequestCfProperties>('https://example.com/oauth/token', {
					method: 'POST',
					headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
					body: new URLSearchParams({
						grant_type: 'authorization_code',
						code,
						client_id: clientId,
						redirect_uri: redirectUri,
						code_verifier: verifier,
					}).toString(),
				}),
				customEnv,
				tokenCtx,
			);
			await waitOnExecutionContext(tokenCtx);
			expect(tokenResponse.status).toBe(200);
			const token = (await tokenResponse.json()) as { access_token: string };
			const claims = await verifyJwt(token.access_token, {
				secret: TEST_SIGNING_SECRET,
				issuer: 'https://example.com',
				audience: 'https://example.com/mcp',
			});
			expect(claims?.client_id).toBe(clientId);
			expect(claims?.tier).toBe(tier);
			return { Authorization: `Bearer ${token.access_token}` };
		};
		return { initialize, authorize, post, customEnv };
	}

	it('replays a challenged batch with a paid CIMD grant in the original session', async () => {
		const { batchScan } = await import('../../src/tools/batch-scan');
		const { initialize, authorize, post } = cimdCustomer();
		const headers = await initialize();
		const domains = Array.from({ length: 10 }, (_, i) => `domain-${i}.example.test`);
		const batch = { name: 'batch_scan', arguments: { domains } };
		const denied = await post('tools/call', batch, headers);
		expect(denied.status).toBe(401);
		expect(denied.headers.get('www-authenticate')).toContain('resource_metadata="https://example.com/.well-known/oauth-protected-resource"');
		expect(batchScan).not.toHaveBeenCalled();

		// The connector's newly issued token must also pass the actual MCP verifier.
		const authenticated = { ...headers, ...(await authorize('developer')) };
		const replay = await post('tools/call', batch, authenticated);
		expect(replay.status).toBe(200);
		expect(replay.headers.get('x-quota-tier')).toBe('developer');
		const payload = await replay.json<{ result: { isError?: boolean } }>();
		expect(payload).toMatchObject({ result: { content: [{ type: 'text' }] } });
		expect(payload.result.isError).not.toBe(true);
		expect(batchScan).toHaveBeenCalledExactlyOnceWith(domains, expect.anything());

		const receipt = await post('tools/call', { name: 'get_access_context', arguments: {} }, authenticated);
		expect(receipt.status).toBe(200);
		expect(await receipt.json()).toMatchObject({
			result: { structuredContent: { available: true, authenticated: true, effectiveTier: 'developer', ownerVerified: false } },
		});
	});

	it('returns a measured policy in compact text for a connector session declaring claude-code', async () => {
		const { initialize, authorize, post } = cimdCustomer('claude-code');
		const headers = await initialize(await authorize('enterprise'));
		mockTxtRecords(['v=DMARC1; p=reject; sp=reject'], '_dmarc.example.com');
		const response = await post('tools/call', {
			name: 'check_dmarc',
			arguments: { domain: 'example.com', format: 'compact', force_refresh: true },
		}, headers);
		expect(response.status).toBe(200);
		expect(response.headers.get('x-quota-tier')).toBe('enterprise');
		const { result } = await response.json<{ result: { content: { text: string }[] } }>();
		expect(result.content[0].text).toContain('**DMARC policy:** p=reject');
		expect(result.content[0].text).toContain('No aggregate reporting');
	});

	it('retains Enterprise CIMD authorization when a terminated MCP session is replaced', async () => {
		const { initialize, authorize, post, customEnv } = cimdCustomer();
		const auth = await authorize('enterprise');
		const first = await initialize(auth);
		mockTxtRecords(['v=spf1 -all']);
		const spf = { name: 'check_spf', arguments: { domain: 'example.com', force_refresh: true } };
		const checkSpf = async (headers: Record<string, string>) => {
			const response = await post('tools/call', spf, headers);
			expect(response.status).toBe(200);
			expect(response.headers.get('x-quota-tier')).toBe('enterprise');
			expect(await response.json()).toMatchObject({
				result: { structuredContent: { passed: true, score: 100 } },
			});
		};
		await checkSpf(first);
		expect(fetch).toHaveBeenCalled();

		const ctx = createExecutionContext();
		const terminated = await worker.fetch(new Request('https://example.com/mcp', { method: 'DELETE', headers: first }), customEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(terminated.status).toBe(204);

		vi.mocked(fetch).mockClear();
		const stale = await post('tools/call', spf, first);
		expect(stale.status).toBe(404);
		expect(stale.headers.has('www-authenticate')).toBe(false);
		expect(fetch).not.toHaveBeenCalled();

		const next = await initialize(auth);
		expect(next['Mcp-Session-Id']).not.toBe(first['Mcp-Session-Id']);
		vi.mocked(fetch).mockClear();
		await checkSpf(next);
		expect(fetch).toHaveBeenCalled();
	});

	it('rechecks customer credentials after upgrades, downgrades and cancellation on an open session', async () => {
		const { batchScan } = await import('../../src/tools/batch-scan');
		const { initialize, authorize, post, customEnv } = cimdCustomer();
		const developer = await authorize('developer');
		const session = await initialize(developer);
		const batch = { name: 'batch_scan', arguments: { domains: ['one.example.test', 'two.example.test'] } };
		const call = (auth: typeof developer) => post('tools/call', batch, { ...session, ...auth });
		const expectTier = async (auth: typeof developer, tier: string) => {
			const response = await call(auth);
			expect(response.status).toBe(200);
			expect(response.headers.get('x-quota-tier')).toBe(tier);
			const payload = await response.json<{ result: { isError?: boolean } }>();
			expect(payload).toMatchObject({ result: { content: [{ type: 'text' }] } });
			expect(payload.result.isError).not.toBe(true);
		};
		const invalidate = async (generation: number, auth: typeof developer) => {
			await raiseMinimumEntitlementGeneration(customEnv.SESSION_STORE, 'user_123', generation, customEnv.QUOTA_COORDINATOR);
			const stale = await call(auth);
			expect(stale.status).toBe(401);
			expect(stale.headers.get('www-authenticate')).toContain('resource_metadata');
		};
		await expectTier(developer, 'developer');
		await invalidate(2, developer);
		const upgraded = await authorize('enterprise', 2);
		await expectTier(upgraded, 'enterprise');
		await invalidate(3, upgraded);
		const downgraded = await authorize('developer', 3);
		await expectTier(downgraded, 'developer');
		await invalidate(4, downgraded);
		expect(batchScan).toHaveBeenCalledTimes(3);
	});

	it.each([
		{ tier: 'free', subscriptionStatus: 'active' },
		{ tier: 'enterprise', subscriptionStatus: 'canceled' },
		{ tier: 'developer', subscriptionStatus: 'paused' },
	])('refuses a customer grant for $tier with subscription $subscriptionStatus', async (entitlement) => {
		const { customEnv } = cimdCustomer();
		const { challenge } = await pkcePair();
		const grant = makeGrantBody('https://claude.ai/oauth/mcp-oauth-client-metadata', challenge, {
			redirectUri: 'https://claude.ai/api/mcp/auth_callback',
		});
		Object.assign(grant.entitlement, entitlement);
		const response = await postGrant(grant, customEnv);
		expect(response.status).toBe(400);
		expect(await response.json()).not.toHaveProperty('redirectTo');
	});

	it('matches a CIMD loopback redirect with the port ignored, as /oauth/authorize does', async () => {
		const clientId = 'https://claude.ai/oauth/claude-code-client-metadata';
		stubCimdDocument(clientId, ['http://localhost/callback', 'http://127.0.0.1/callback']);
		const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY, OAUTH_ISSUER: 'https://example.com' } as TestEnv;
		const { challenge } = await pkcePair();

		const response = await postGrant(makeGrantBody(clientId, challenge, { redirectUri: 'http://localhost:53682/callback' }), customEnv);

		expect(response.status).toBe(200);
		expect(((await response.json()) as { redirectTo: string }).redirectTo).toMatch(/^http:\/\/localhost:53682\/callback\?/);
	});

	it('rejects an unresolvable CIMD client as unknown_client', async () => {
		stubCimdDocument('https://claude.ai/oauth/some-other-document', []);
		const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY, OAUTH_ISSUER: 'https://example.com' } as TestEnv;
		const { challenge } = await pkcePair();
		const response = await postGrant(makeGrantBody('https://claude.ai/oauth/mcp-oauth-client-metadata', challenge), customEnv);
		expect(response.status).toBe(400);
		expect(((await response.json()) as { error: string }).error).toBe('unknown_client');
	});

	it('fails closed before minting a paid grant when the canonical issuer is absent', async () => {
		const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY } as TestEnv;
		const { challenge } = await pkcePair();
		const clientId = await registerClient(customEnv);
		const response = await postGrant(makeGrantBody(clientId, challenge), customEnv);

		expect(response.status).toBe(503);
		expect(await response.json()).toEqual({ error: 'oauth_issuer_not_configured' });
	});

	it('rejects public internet requests before reading the grant body', async () => {
		const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY } as TestEnv;
		const response = await postGrant({}, customEnv, { 'cf-connecting-ip': '198.51.100.10' });
		expect(response.status).toBe(404);
	});

	it('requires the dedicated OAuth grant bearer secret', async () => {
		const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY } as TestEnv;
		const { challenge } = await pkcePair();
		const clientId = await registerClient(customEnv);
		const response = await postGrant(makeGrantBody(clientId, challenge), customEnv, { Authorization: 'Bearer wrong' });
		expect(response.status).toBe(401);
	});

	it('does not accept the shared BV_WEB_INTERNAL_KEY capability', async () => {
		const customEnv = {
			...env,
			BV_MCP_OAUTH_MINT_KEY: undefined,
			BV_WEB_INTERNAL_KEY: TEST_INTERNAL_KEY,
		} as TestEnv & { BV_WEB_INTERNAL_KEY?: string };
		const response = await postGrant({}, customEnv);
		expect(response.status).toBe(503);
	});

	it('rejects redirect URI mismatch without creating a code', async () => {
		const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY } as TestEnv;
		const { challenge } = await pkcePair();
		const clientId = await registerClient(customEnv);
		const response = await postGrant(makeGrantBody(clientId, challenge, { redirectUri: 'https://evil.example/cb' }), customEnv);
		expect(response.status).toBe(400);
		const body = (await response.json()) as { error: string };
		expect(body.error).toBe('redirect_uri_not_registered');
	});

	it.each([
		['a non-allowlisted host', 'https://evil.example/cb'],
		['a plain-http non-loopback host', 'http://claude.ai/cb'],
	])(
		'rejects a registered redirect URI the redirect policy forbids (%s) as invalid_redirect_uri, minting no code',
		async (_label, redirectUri) => {
			const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY, OAUTH_ISSUER: 'https://example.com' } as TestEnv;
			// A legacy registration (or permissive metadata document) that predates the redirect policy.
			const clientId = 'legacy-client-1';
			await putClient(env.SESSION_STORE, { client_id: clientId, client_id_issued_at: 1_700_000_000, redirect_uris: [redirectUri] });
			const { challenge } = await pkcePair();

			const response = await postGrant(makeGrantBody(clientId, challenge, { redirectUri }), customEnv);

			expect(response.status).toBe(400);
			expect(response.headers.get('cache-control')).toContain('no-store');
			expect(await response.json()).toEqual({ error: 'invalid_redirect_uri' });
			expect((await env.SESSION_STORE.list({ prefix: `${OAUTH_KV_PREFIX}code:` })).keys).toHaveLength(0);
		},
	);

	it('rejects owner-tier entitlement escalation', async () => {
		const customEnv = { ...env, BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY } as TestEnv;
		const { challenge } = await pkcePair();
		const clientId = await registerClient(customEnv);
		const response = await postGrant(
			makeGrantBody(clientId, challenge, {
				entitlement: {
					subject: 'user_123',
					tier: 'owner',
					stripeCustomerId: 'cus_123',
					stripeSubscriptionId: 'sub_123',
					subscriptionStatus: 'active',
					scopes: ['mcp'],
				},
			}),
			customEnv,
		);
		expect(response.status).toBe(400);
	});

	it('mints a code from an entitlement with no Stripe IDs (comp)', async () => {
		const customEnv = {
			...env,
			BV_MCP_OAUTH_MINT_KEY: TEST_INTERNAL_KEY,
			OAUTH_SIGNING_SECRET: TEST_SIGNING_SECRET,
			OAUTH_ISSUER: 'https://example.com',
		} as TestEnv;
		const { challenge } = await pkcePair();
		const clientId = await registerClient(customEnv);

		const body = {
			clientId,
			redirectUri: 'https://claude.ai/cb',
			state: 'xyz',
			codeChallenge: challenge,
			codeChallengeMethod: 'S256',
			entitlement: {
				subject: 'tenant_abc',
				tier: 'developer',
				subscriptionStatus: 'active',
				scopes: ['mcp'],
			},
		};
		const res = await postGrant(body, customEnv);
		expect(res.status).toBe(200);
		const json = (await res.json()) as { redirectTo: string };
		expect(json.redirectTo).toContain('code=');
	});
});
