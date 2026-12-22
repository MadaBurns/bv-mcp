import { SELF, env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../../src/index';
import { resetQuotaCoordinatorState, type QuotaCoordinatorRequest } from '../../src/lib/quota-coordinator';
import { putCode, raiseMinimumEntitlementGeneration } from '../../src/oauth/storage';
import { OAUTH_CLIENT_TTL_SECONDS, OAUTH_JWT_TTL_SECONDS } from '../../src/lib/config';
import { clearKvPrefix } from '../helpers/kv';

const TEST_API_KEY = 'testkey';
const TEST_SIGNING_SECRET = 'a'.repeat(32);

type TestEnv = typeof env & { BV_API_KEY?: string; OAUTH_SIGNING_SECRET?: string };
const authEnv = { ...env, BV_API_KEY: TEST_API_KEY, OAUTH_SIGNING_SECRET: TEST_SIGNING_SECRET } as TestEnv;

/**
 * A fresh documentation-range IPv6 address, used as `cf-connecting-ip` so a request lands in
 * its own rate-limit bucket.
 *
 * Every OAuth endpoint this file exercises is rate limited per client IP, and a request with
 * no `cf-connecting-ip` falls back to ONE shared bucket (`unknown` for token/consent,
 * `0.0.0.0` for register). Sharing that bucket made the whole file order- and wall-clock
 * dependent: the consent limiter alone admits only 5 per 15 minutes, and this file requests
 * nine authorization codes. The per-test KV/coordinator reset was the only thing keeping it
 * green, so any incompleteness there surfaced as a 429 inside an assertion about something
 * else (#985). The three helpers below therefore mint a unique IP per call, and the tests
 * that are ABOUT bucket sharing opt into it explicitly.
 */
function uniqueRateLimitIp(): string {
	const words = new Uint16Array(4);
	crypto.getRandomValues(words);
	return `2001:db8:${Array.from(words, (word) => word.toString(16)).join(':')}::1`; // a /64 of its own
}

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

async function registerClient(): Promise<string> {
	// Register doesn't touch BV_API_KEY/OAUTH_SIGNING_SECRET — SELF.fetch is fine.
	const r = await SELF.fetch('https://example.com/oauth/register', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json', 'cf-connecting-ip': uniqueRateLimitIp() },
		body: JSON.stringify({ redirect_uris: ['https://claude.ai/cb'] }),
	});
	return ((await r.json()) as { client_id: string }).client_id;
}

async function getAuthCode(cid: string, challenge: string, customEnv: TestEnv = authEnv): Promise<string> {
	const q = new URLSearchParams({
		client_id: cid,
		redirect_uri: 'https://claude.ai/cb',
		response_type: 'code',
		state: 's',
		code_challenge: challenge,
		code_challenge_method: 'S256',
	}).toString();
	const body = new URLSearchParams({ api_key: TEST_API_KEY, _q: q });
	const req = new Request<unknown, IncomingRequestCfProperties>('https://example.com/oauth/authorize', {
		method: 'POST',
		headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': uniqueRateLimitIp() },
		body: body.toString(),
		redirect: 'manual',
	});
	const ctx = createExecutionContext();
	const res = await worker.fetch(req, customEnv, ctx);
	await waitOnExecutionContext(ctx);
	return new URL(res.headers.get('location') ?? '').searchParams.get('code') ?? '';
}

/**
 * POST /oauth/token exactly as given — no `cf-connecting-ip` is added, so a caller that omits
 * one lands in the shared `unknown` bucket. Only use this from a test that is ABOUT that
 * bucket; everything else wants `postToken`.
 */
async function postTokenRaw(body: URLSearchParams, customEnv: TestEnv = authEnv, headers: Record<string, string> = {}): Promise<Response> {
	const req = new Request<unknown, IncomingRequestCfProperties>('https://example.com/oauth/token', {
		method: 'POST',
		headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
		body: body.toString(),
	});
	const ctx = createExecutionContext();
	const res = await worker.fetch(req, customEnv, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}

/**
 * POST /oauth/token from its own rate-limit bucket. An explicit `cf-connecting-ip` in
 * `headers` wins, so a test can still pin several calls to one bucket on purpose.
 */
async function postToken(body: URLSearchParams, customEnv: TestEnv = authEnv, headers: Record<string, string> = {}): Promise<Response> {
	return postTokenRaw(body, customEnv, { 'cf-connecting-ip': uniqueRateLimitIp(), ...headers });
}

// Retain the real rate limiters and atomic claim, injecting only the targeted fault or delay.
function withCoordinatorHook(beforeDispatch: (request: QuotaCoordinatorRequest) => void): TestEnv {
	const coordinator = {
		getByName(name: string) {
			const stub = env.QUOTA_COORDINATOR.getByName(name);
			return {
				dispatch(request: QuotaCoordinatorRequest) {
					beforeDispatch(request);
					return stub.dispatch(request);
				},
			};
		},
	} as unknown as typeof env.QUOTA_COORDINATOR;
	return { ...authEnv, QUOTA_COORDINATOR: coordinator };
}

/**
 * Runs a count-exact rate-limit burst, retrying with fresh state when the burst straddled a
 * 60-second window boundary.
 *
 * The OAuth window is aligned on wall-clock minutes (`rate-limit.ts`: `Math.floor(now / windowMs)
 * * windowMs`) so every colo derives the same coordination key — that alignment cannot change.
 * But it also means a burst of exact-count assertions is only valid if every request in it lands
 * in the same window; one that happens to straddle the boundary changes the coordination key
 * mid-burst and invalidates a fixed expected count (SQ-99). `run` should mint its own fresh
 * principal/IP each call so a retry is a genuinely new burst, not a re-ask of a still-limited one.
 */
async function withoutWindowStraddle<T>(run: () => Promise<T>): Promise<T> {
	for (let attempt = 0; attempt < 3; attempt++) {
		const windowBefore = Math.floor(Date.now() / 60_000);
		const result = await run();
		const windowAfter = Math.floor(Date.now() / 60_000);
		if (windowBefore === windowAfter || attempt === 2) return result;
	}
	throw new Error('unreachable');
}

beforeEach(async () => {
	await clearKvPrefix(env.SESSION_STORE, 'oauth:');
	await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
});
afterEach(async () => {
	await clearKvPrefix(env.SESSION_STORE, 'oauth:');
	await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
});

describe('POST /oauth/token', () => {
	it.each([
		{ generation: undefined, expected: 400 },
		{ generation: 1, expected: 400 },
		{ generation: 2, expected: 200 },
		{ generation: 3, expected: 200 },
	])('checks the entitlement floor at redemption for generation $generation', async ({ generation, expected }) => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = 'paid-code-transition';
		const subject = 'tenant_transition';
		await putCode(env.SESSION_STORE, code, {
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_challenge: challenge,
			issued_at: Math.floor(Date.now() / 1000),
			subject,
			tier: 'developer',
			...(generation === undefined ? {} : { entitlementGeneration: generation }),
		});
		// A downgrade can land between approval and redemption. Never upgrade a stale grant to the floor.
		await raiseMinimumEntitlementGeneration(env.SESSION_STORE, subject, 2, env.QUOTA_COORDINATOR);
		const form = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: verifier,
		});
		const response = await postToken(form);
		expect(response.status).toBe(expected);
		expect(response.headers.get('cache-control')).toContain('no-store');
		const result = await response.json() as { access_token?: string; error?: string };
		if (expected === 400) {
			expect(result.error).toBe('invalid_grant');
			expect(result).not.toHaveProperty('access_token');
		} else {
			const ctx = createExecutionContext();
			const probe = new Request('https://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + result.access_token },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			expect((await worker.fetch(probe, authEnv, ctx)).status).toBe(200);
			await waitOnExecutionContext(ctx);
		}
		expect((await postToken(form)).status).toBe(400);
	});

	it('issues a JWT for a valid code + verifier', async () => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		expect(code).not.toBe('');
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: verifier,
		});
		const res = await postToken(body);
		expect(res.status).toBe(200);
		expect(res.headers.get('cache-control')).toContain('no-store');
		const tok = (await res.json()) as Record<string, unknown>;
		expect(tok.token_type).toBe('Bearer');
		expect(typeof tok.access_token).toBe('string');
		expect((tok.access_token as string).split('.')).toHaveLength(3);
		expect(tok.expires_in).toBeGreaterThan(0);
	});

	it('issues a developer-tier JWT when the authorization code carries Stripe entitlement metadata', async () => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = 'paid-code-dev';
		await putCode(env.SESSION_STORE, code, {
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_challenge: challenge,
			issued_at: Math.floor(Date.now() / 1000),
			scope: 'mcp',
			subject: 'user_123',
			tier: 'developer',
			stripeCustomerId: 'cus_123',
			stripeSubscriptionId: 'sub_123',
			subscriptionStatus: 'active',
			entitlementExpiresAt: 1893456000,
		});
		const res = await postToken(
			new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				client_id: cid,
				redirect_uri: 'https://claude.ai/cb',
				code_verifier: verifier,
			}),
		);
		expect(res.status).toBe(200);
		const tok = (await res.json()) as { access_token: string };
		const [, payload] = tok.access_token.split('.');
		const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>;
		expect(claims.sub).toBe('user_123');
		expect(claims.tier).toBe('developer');
		expect(claims.client_id).toBe(cid);
		expect(claims.stripeCustomerId).toBeUndefined();
		expect(claims.stripeSubscriptionId).toBeUndefined();
		// Only EMA (jwt-bearer) tokens carry the tenant epoch.
		expect(claims).not.toHaveProperty('tep');
	});

	it('clamps the JWT TTL to entitlementExpiresAt when it is sooner than the short default', async () => {
		// FIND (A01 token-persistence): a paid entitlement that expires in ~10 minutes must mint a
		// JWT whose lifetime is clamped to that window, not the flat default — otherwise a
		// lapsed subscription remains paid beyond its entitlement boundary.
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = 'paid-code-soon-expiry';
		const now = Math.floor(Date.now() / 1000);
		const entitlementWindow = 10 * 60;
		await putCode(env.SESSION_STORE, code, {
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_challenge: challenge,
			issued_at: now,
			scope: 'mcp',
			subject: 'user_soon',
			tier: 'developer',
			stripeCustomerId: 'cus_soon',
			stripeSubscriptionId: 'sub_soon',
			subscriptionStatus: 'active',
			entitlementExpiresAt: now + entitlementWindow,
		});
		// Advance the clock during the atomic claim. A pre-claim TTL must not be added to a later iat.
		const clock = vi.spyOn(Date, 'now').mockReturnValue(now * 1000);
		const bindings = withCoordinatorHook((request) => {
			if (request.kind === 'claim-once') clock.mockReturnValue((now + 10) * 1000);
		});
		let res: Response;
		try {
			res = await postToken(
				new URLSearchParams({
					grant_type: 'authorization_code',
					code,
					client_id: cid,
					redirect_uri: 'https://claude.ai/cb',
					code_verifier: verifier,
				}),
				bindings,
			);
		} finally {
			clock.mockRestore();
		}
		expect(res.status).toBe(200);
		const tok = (await res.json()) as { access_token: string; expires_in: number };
		const [, payload] = tok.access_token.split('.');
		const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as { iat: number; exp: number };
		expect(claims.iat).toBe(now + 10);
		expect(claims.exp).toBe(now + entitlementWindow);
		const lifetime = claims.exp - claims.iat;
		expect(lifetime).toBeLessThanOrEqual(entitlementWindow);
		expect(lifetime).toBeGreaterThan(entitlementWindow - 60);
		expect(lifetime).toBeLessThan(OAUTH_JWT_TTL_SECONDS);
		expect(tok.expires_in).toBe(lifetime);
	});

	it('preserves the short access-token TTL when entitlementExpiresAt is far in the future', async () => {
		// A long-lived entitlement must still cap at the access-token default.
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = 'paid-code-far-expiry';
		const now = Math.floor(Date.now() / 1000);
		await putCode(env.SESSION_STORE, code, {
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_challenge: challenge,
			issued_at: now,
			scope: 'mcp',
			subject: 'user_far',
			tier: 'developer',
			stripeCustomerId: 'cus_far',
			stripeSubscriptionId: 'sub_far',
			subscriptionStatus: 'active',
			entitlementExpiresAt: now + OAUTH_JWT_TTL_SECONDS * 10,
		});
		const res = await postToken(
			new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				client_id: cid,
				redirect_uri: 'https://claude.ai/cb',
				code_verifier: verifier,
			}),
		);
		expect(res.status).toBe(200);
		const tok = (await res.json()) as { access_token: string; expires_in: number };
		const [, payload] = tok.access_token.split('.');
		const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as { iat: number; exp: number };
		expect(claims.exp - claims.iat).toBe(OAUTH_JWT_TTL_SECONDS);
		expect(tok.expires_in).toBe(OAUTH_JWT_TTL_SECONDS);
	});

	it('preserves the short access-token TTL when entitlementExpiresAt is absent', async () => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		expect(code).not.toBe('');
		const res = await postToken(
			new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				client_id: cid,
				redirect_uri: 'https://claude.ai/cb',
				code_verifier: verifier,
			}),
		);
		expect(res.status).toBe(200);
		const tok = (await res.json()) as { access_token: string; expires_in: number };
		const [, payload] = tok.access_token.split('.');
		const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as { iat: number; exp: number };
		expect(claims.exp - claims.iat).toBe(OAUTH_JWT_TTL_SECONDS);
		expect(tok.expires_in).toBe(OAUTH_JWT_TTL_SECONDS);
	});

	it('rejects with invalid_grant when entitlementExpiresAt is already in the past', async () => {
		// A lapsed entitlement must never mint an (already-expired) token — reject the exchange.
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = 'paid-code-lapsed';
		const now = Math.floor(Date.now() / 1000);
		await putCode(env.SESSION_STORE, code, {
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_challenge: challenge,
			issued_at: now,
			scope: 'mcp',
			subject: 'user_lapsed',
			tier: 'developer',
			stripeCustomerId: 'cus_lapsed',
			stripeSubscriptionId: 'sub_lapsed',
			subscriptionStatus: 'active',
			entitlementExpiresAt: now - 3600,
		});
		const res = await postToken(
			new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				client_id: cid,
				redirect_uri: 'https://claude.ai/cb',
				code_verifier: verifier,
			}),
		);
		expect(res.status).toBe(400);
		expect(((await res.json()) as Record<string, unknown>).error).toBe('invalid_grant');
	});

	it.each(['subject', 'subject-entitlement-generation'])('keeps a valid PKCE code retryable after a %s read outage', async (kind) => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		const form = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: verifier,
		});
		let interrupted = false;
		const bindings = withCoordinatorHook((request) => {
			if (!interrupted && request.kind === 'version-get' && request.coordinationKey.startsWith(`oauth:${kind}:`)) {
				interrupted = true;
				throw new Error('synthetic version outage');
			}
		});
		const unavailable = await postToken(form, bindings);
		expect(interrupted).toBe(true);
		expect(unavailable.status).toBe(503);
		expect(unavailable.headers.get('cache-control')).toContain('no-store');
		const failure = await unavailable.json();
		expect(failure).toMatchObject({ error: 'temporarily_unavailable' });
		expect(failure).not.toHaveProperty('access_token');

		// Both retries carry the original code and verifier. Only one may mint.
		const retries = await Promise.all([postToken(form, bindings), postToken(form, bindings)]);
		const [success, replay] = retries.sort((a, b) => a.status - b.status);
		expect([success.status, replay.status]).toEqual([200, 400]);
		expect(await success.json()).toMatchObject({ access_token: expect.any(String), token_type: 'Bearer', scope: 'mcp' });
		expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });
		expect(await (await postToken(form)).json()).toMatchObject({ error: 'invalid_grant' });
	});

	it.each([true, false])('keeps a confirmed claim final when KV cleanup fails (correct verifier: %s)', async (correctVerifier) => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		const form = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: correctVerifier ? verifier : 'v'.repeat(43),
		});
		const deleteCode = vi.fn().mockRejectedValue(new Error('synthetic cleanup outage'));
		const sessionStore = {
			get: env.SESSION_STORE.get.bind(env.SESSION_STORE),
			put: env.SESSION_STORE.put.bind(env.SESSION_STORE),
			delete: deleteCode,
		} as unknown as typeof env.SESSION_STORE;
		const first = await postToken(form, { ...authEnv, SESSION_STORE: sessionStore });
		expect(deleteCode).toHaveBeenCalledWith(`oauth:code:${code}`);
		expect(first.status).toBe(correctVerifier ? 200 : 400);
		if (correctVerifier) {
			expect(await first.json()).toMatchObject({ access_token: expect.any(String), scope: 'mcp' });
		} else {
			expect(await first.json()).toMatchObject({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
		}

		// A fresh request can still read the original record. The authoritative claim must deny it.
		expect(await env.SESSION_STORE.get(`oauth:code:${code}`)).not.toBeNull();
		form.set('code_verifier', verifier);
		const replay = await postToken(form);
		expect(replay.status).toBe(400);
		expect(await replay.json()).toMatchObject({ error: 'invalid_grant', error_description: 'Code unknown, expired, or already used' });
	});

	it('rejects replay of the same code', async () => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: verifier,
		});
		const first = await postToken(body);
		expect(first.status).toBe(200);
		const second = await postToken(body);
		expect(second.status).toBe(400);
		expect(((await second.json()) as Record<string, unknown>).error).toBe('invalid_grant');
	});

	it.each([
		['code_verifier', 'v'.repeat(43), 'PKCE verification failed'],
		['client_id', 'different-client', 'client_id mismatch'],
		['redirect_uri', 'https://example.test/other', 'redirect_uri mismatch'],
	])('rejects a mismatched %s and spends the code', async (field, value, description) => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: verifier,
		});
		const mismatched = new URLSearchParams(body);
		mismatched.set(field, value);
		const res = await postToken(mismatched);
		expect(res.status).toBe(400);
		expect(await res.json()).toMatchObject({ error: 'invalid_grant', error_description: description });
		const retry = await postToken(body);
		expect(retry.status).toBe(400);
		expect(await retry.json()).toMatchObject({ error: 'invalid_grant' });
	});

	it('rejects unsupported grant_type', async () => {
		const body = new URLSearchParams({
			grant_type: 'password',
			code: 'x',
			client_id: 'x',
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: 'y'.repeat(43),
		});
		const res = await postToken(body);
		expect(res.status).toBe(400);
		expect(((await res.json()) as Record<string, unknown>).error).toBe('unsupported_grant_type');
	});

	it('returns 503 service_unavailable when OAUTH_SIGNING_SECRET is missing (v2.10.9 route-layer gate)', async () => {
		// Pre-v2.10.9 this was a 500 from the inner handler (`src/oauth/token.ts:154`).
		// v2.10.9 added a route-layer `oauthAvailability` gate that intercepts FIRST,
		// so the user-visible failure now surfaces as 503 service_unavailable. The
		// inner 500 path remains as defense in depth — exercised by direct handler
		// unit tests, not via worker.fetch.
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		const noSecretEnv = { ...env, BV_API_KEY: TEST_API_KEY, OAUTH_SIGNING_SECRET: undefined } as TestEnv;
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: verifier,
		});
		const res = await postToken(body, noSecretEnv);
		expect(res.status).toBe(503);
		expect(((await res.json()) as Record<string, unknown>).error).toBe('service_unavailable');
	});

	it('returns 503 service_unavailable when OAUTH_SIGNING_SECRET is shorter than 32 bytes', async () => {
		// HS256 requires ≥32 bytes for 256-bit security margin (RFC 7518 §3.2). A too-short
		// secret must be rejected identically to a missing one. Both states are 'misconfigured'
		// per `oauthAvailability` and surface the same wire shape.
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		const shortSecretEnv = { ...env, BV_API_KEY: TEST_API_KEY, OAUTH_SIGNING_SECRET: 'short' } as TestEnv;
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code,
			client_id: cid,
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: verifier,
		});
		const res = await postToken(body, shortSecretEnv);
		expect(res.status).toBe(503);
		const payload = (await res.json()) as Record<string, unknown>;
		expect(payload.error).toBe('service_unavailable');
	});

	it('rejects with invalid_request when the request Host does not match the pinned OAUTH_ISSUER (fail closed)', async () => {
		// Hardening (security-audit item 9): when OAUTH_ISSUER is pinned, a token request arriving
		// on a different Host must NOT mint a JWT. resolveIssuerStrict rejects the Host mismatch
		// instead of silently normalizing to the pinned issuer, so a spoofed Host can never bake an
		// anomalous origin into a minted credential. Cloudflare's route binding already constrains
		// Host in prod — this is the fail-closed defense-in-depth layer behind it.
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		expect(code).not.toBe('');
		// postToken issues to https://example.com/oauth/token → Host ('example.com') ≠ pinned host.
		const pinnedEnv = { ...authEnv, OAUTH_ISSUER: 'https://dns-mcp.blackveilsecurity.com' } as TestEnv;
		const res = await postToken(
			new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				client_id: cid,
				redirect_uri: 'https://claude.ai/cb',
				code_verifier: verifier,
			}),
			pinnedEnv,
		);
		expect(res.status).toBe(400);
		expect(((await res.json()) as Record<string, unknown>).error).toBe('invalid_request');
	});

	it('mints normally when the request Host matches the pinned OAUTH_ISSUER (happy-path regression guard)', async () => {
		const { verifier, challenge } = await pkcePair();
		const cid = await registerClient();
		const code = await getAuthCode(cid, challenge);
		expect(code).not.toBe('');
		// Pinned issuer host == request Host (example.com) → strict resolution succeeds, token mints.
		const pinnedEnv = { ...authEnv, OAUTH_ISSUER: 'https://example.com' } as TestEnv;
		const res = await postToken(
			new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				client_id: cid,
				redirect_uri: 'https://claude.ai/cb',
				code_verifier: verifier,
			}),
			pinnedEnv,
		);
		expect(res.status).toBe(200);
		const tok = (await res.json()) as { access_token: string };
		const [, payload] = tok.access_token.split('.');
		const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>;
		expect(claims.iss).toBe('https://example.com');
		expect(claims.aud).toBe('https://example.com/mcp');
	});

	it('rate-limits token requests at 30/min per IP', async () => {
		// Mirrors the fixed-window limiter pattern in authorize.ts: 30 requests per IP per 60s.
		// The 31st call from the same IP must return 429 with invalid_request. We fire requests
		// with a bogus code so each one short-circuits at invalid_grant (cheap path) — the rate
		// limiter check runs BEFORE content-type / grant-type / Zod parsing, so the status
		// progression is deterministic regardless of downstream validation.
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code: 'never-issued',
			client_id: 'no-such-client',
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: 'v'.repeat(43),
		});

		async function postWithIp(ip: string): Promise<Response> {
			const req = new Request<unknown, IncomingRequestCfProperties>('https://example.com/oauth/token', {
				method: 'POST',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip },
				body: body.toString(),
			});
			const ctx = createExecutionContext();
			const res = await worker.fetch(req, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			return res;
		}

		// This burst assumes all 31 requests land in one 60s coordination window; see
		// withoutWindowStraddle for why that can straddle and how the retry recovers.
		const limited = await withoutWindowStraddle(async () => {
			const ip = uniqueRateLimitIp();
			for (let i = 0; i < 30; i++) {
				const res = await postWithIp(ip);
				expect(res.status).not.toBe(429);
			}
			return postWithIp(ip);
		});
		expect(limited.status).toBe(429);
		const payload = (await limited.json()) as Record<string, unknown>;
		expect(payload.error).toBe('invalid_request');
		expect(payload.error_description).toBe('Too many token requests');
		expect(limited.headers.get('Cache-Control')).toBe('no-store');
		expect(limited.headers.get('Retry-After')).toMatch(/^[1-9]\d*$/);
	});

	it('sends Cache-Control: no-store on 415, 413 and unsupported_grant_type responses', async () => {
		const ip = { 'cf-connecting-ip': uniqueRateLimitIp() };
		const wrongType = await SELF.fetch('https://example.com/oauth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', ...ip },
			body: '{}',
		});
		expect(wrongType.status).toBe(415);
		expect(wrongType.headers.get('Cache-Control')).toBe('no-store');

		const oversize = await postToken(new URLSearchParams({ grant_type: 'authorization_code', pad: 'x'.repeat(20_000) }));
		expect(oversize.status).toBe(413);
		expect(oversize.headers.get('Cache-Control')).toBe('no-store');

		const badGrant = await postToken(new URLSearchParams({ grant_type: 'password' }));
		expect(badGrant.status).toBe(400);
		expect(((await badGrant.json()) as Record<string, unknown>).error).toBe('unsupported_grant_type');
		expect(badGrant.headers.get('Cache-Control')).toBe('no-store');
	});

	it('admits exactly 30 token requests from a concurrent same-IP burst', async () => {
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code: 'never-issued-concurrent',
			client_id: 'no-such-client',
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: 'v'.repeat(43),
		});
		// See withoutWindowStraddle: a concurrent 50-request burst can straddle the 60s
		// coordination window, splitting it across two windows and breaking the exact 30/20 count.
		const statuses = await withoutWindowStraddle(async () => {
			const ip = uniqueRateLimitIp();
			const responses = await Promise.all(Array.from({ length: 50 }, () => postToken(body, authEnv, { 'cf-connecting-ip': ip })));
			return responses.map((response) => response.status);
		});
		expect(statuses.filter((status) => status === 400)).toHaveLength(30);
		expect(statuses.filter((status) => status === 429)).toHaveLength(20);
	});

	it('ignores x-forwarded-for and keeps one cf-connecting-ip in a single rate-limit bucket', async () => {
		// Security: x-forwarded-for is attacker-controlled. Rotating it must NOT mint a fresh
		// bucket — the coordination key comes from cf-connecting-ip alone. Pinning one real IP
		// and rotating only x-forwarded-for proves that directly, instead of relying on the
		// fallback 'unknown' bucket every other test in this file avoids (it is shared across
		// any caller that omits cf-connecting-ip, which made this the file's last exposure to
		// cross-test bucket sharing).
		const body = new URLSearchParams({
			grant_type: 'authorization_code',
			code: 'never-issued',
			client_id: 'no-such-client',
			redirect_uri: 'https://claude.ai/cb',
			code_verifier: 'v'.repeat(43),
		});

		// See withoutWindowStraddle: this burst also assumes one coordination window.
		const differentXff = await withoutWindowStraddle(async () => {
			const ip = uniqueRateLimitIp();
			for (let i = 0; i < 30; i++) {
				const res = await postTokenRaw(body, authEnv, { 'cf-connecting-ip': ip, 'x-forwarded-for': `198.51.100.${i}` });
				expect(res.status).not.toBe(429);
			}
			// Rotating XFF must NOT mint a fresh bucket — the pinned cf-connecting-ip still owns it.
			return postTokenRaw(body, authEnv, { 'cf-connecting-ip': ip, 'x-forwarded-for': '203.0.113.30' });
		});
		expect(differentXff.status).toBe(429);
	});
});

describe('POST /oauth/token — DCR client TTL refresh on use', () => {
	const DAY_SECONDS = 24 * 60 * 60;
	type ClientPut = { key: string; options?: KVNamespacePutOptions };

	/** The SESSION_STORE with every `oauth:client:` put observed (and optionally rejected); all other calls reach the real KV. */
	function envWithClientPutSpy(puts: ClientPut[], rejectClientPut = false): TestEnv {
		const kv = new Proxy(env.SESSION_STORE, {
			get(target, prop) {
				if (prop === 'put') {
					return async (key: string, value: string, options?: KVNamespacePutOptions) => {
						if (key.startsWith('oauth:client:')) {
							puts.push({ key, options });
							if (rejectClientPut) throw new Error('client write outage');
						}
						return target.put(key, value, options);
					};
				}
				const value = Reflect.get(target, prop, target) as unknown;
				return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value;
			},
		});
		return { ...authEnv, SESSION_STORE: kv } as TestEnv;
	}

	/** Register a client, then back-date its record so it was last written `ageDays` ago. */
	async function registerClientAged(ageDays: number): Promise<string> {
		const { getClient, putClient } = await import('../../src/oauth/storage');
		const cid = await registerClient();
		const kv = env.SESSION_STORE as unknown as KVNamespace;
		const rec = await getClient(kv, cid);
		expect(rec, 'registered client readable').not.toBeNull();
		await putClient(kv, { ...rec!, client_id_issued_at: Math.floor(Date.now() / 1000) - ageDays * DAY_SECONDS });
		return cid;
	}

	async function exchange(cid: string, customEnv: TestEnv): Promise<Response> {
		const { verifier, challenge } = await pkcePair();
		const code = await getAuthCode(cid, challenge);
		expect(code).not.toBe('');
		return postToken(
			new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				client_id: cid,
				redirect_uri: 'https://claude.ai/cb',
				code_verifier: verifier,
			}),
			customEnv,
		);
	}

	it('rewrites a client record older than the refresh threshold with the full client TTL', async () => {
		const cid = await registerClientAged(45);
		const puts: ClientPut[] = [];
		const res = await exchange(cid, envWithClientPutSpy(puts));
		expect(res.status).toBe(200);
		expect(puts).toEqual([{ key: `oauth:client:${cid}`, options: { expirationTtl: OAUTH_CLIENT_TTL_SECONDS } }]);
		const { getClient } = await import('../../src/oauth/storage');
		const rec = await getClient(env.SESSION_STORE as unknown as KVNamespace, cid);
		expect(Math.abs((rec?.refreshed_at ?? 0) - Math.floor(Date.now() / 1000))).toBeLessThan(60);
	});

	it('does not rewrite a client record last written within the refresh threshold', async () => {
		const cid = await registerClientAged(5);
		const puts: ClientPut[] = [];
		const res = await exchange(cid, envWithClientPutSpy(puts));
		expect(res.status).toBe(200);
		expect(puts).toEqual([]);
	});

	it('does not rewrite again right after a refresh (refreshed_at, not issued_at, sets the age)', async () => {
		const cid = await registerClientAged(45);
		const puts: ClientPut[] = [];
		const spyEnv = envWithClientPutSpy(puts);
		expect((await exchange(cid, spyEnv)).status).toBe(200);
		expect((await exchange(cid, spyEnv)).status).toBe(200);
		expect(puts).toHaveLength(1);
	});

	it('still issues the token when the refresh write fails', async () => {
		const cid = await registerClientAged(45);
		const puts: ClientPut[] = [];
		const res = await exchange(cid, envWithClientPutSpy(puts, true));
		expect(res.status).toBe(200);
		expect(puts).toHaveLength(1);
		expect(typeof ((await res.json()) as Record<string, unknown>).access_token).toBe('string');
	});
});
