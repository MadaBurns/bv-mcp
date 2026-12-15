import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../../src/index';
import { signJwt, newJti, verifyJwt } from '../../src/oauth/jwt';
import { revokeJti } from '../../src/oauth/storage';
import { OAUTH_JWT_TTL_SECONDS } from '../../src/lib/config';
import { clearKvPrefix } from '../helpers/kv';
import { resetQuotaCoordinatorState } from '../../src/lib/quota-coordinator';

// Phase 8: /mcp must accept a valid OAuth 2.1 JWT issued by /oauth/token in the
// `Authorization: Bearer` header and resolve it as owner tier without re-running
// the OWNER_ALLOW_IPS gate (consent already enforced it — see Phase 6 amendment).
//
// These tests hit the real `/mcp` POST path with a minimal JSON-RPC `initialize`
// body so the auth middleware runs in isolation from DNS / tools dispatch.

const TEST_SIGNING_SECRET = 'a'.repeat(32);
const PREVIOUS_SIGNING_SECRET = 'b'.repeat(32);
const TEST_API_KEY = 'testkey';

type TestEnv = typeof env & { BV_API_KEY?: string; OAUTH_SIGNING_SECRET?: string; OAUTH_ISSUER?: string };

const jwtEnv = {
	...env,
	BV_API_KEY: TEST_API_KEY,
	OAUTH_SIGNING_SECRET: TEST_SIGNING_SECRET,
	OAUTH_ISSUER: 'https://example.com',
} as TestEnv;

async function mintOAuthJwt(opts?: {
	secret?: string;
	now?: number;
	issuer?: string;
	audience?: string;
	jti?: string;
	sub?: string;
	tier?: 'owner' | 'developer' | 'enterprise' | 'agent';
}): Promise<{ token: string; jti: string }> {
	const issuer = opts?.issuer ?? 'https://example.com';
	const audience = opts?.audience ?? `${issuer}/mcp`;
	const jti = opts?.jti ?? newJti();
	const token = await signJwt(
		{ sub: opts?.sub ?? 'owner', jti, tier: opts?.tier ?? 'owner', client_id: 'test-client' },
		{ secret: opts?.secret ?? TEST_SIGNING_SECRET, ttlSeconds: OAUTH_JWT_TTL_SECONDS, issuer, audience, now: opts?.now },
	);
	return { token, jti };
}

const mintOwnerJwt = mintOAuthJwt;

function mcpInitRequest(token: string): Request<unknown, IncomingRequestCfProperties> {
	return new Request<unknown, IncomingRequestCfProperties>('https://example.com/mcp', {
		method: 'POST',
		headers: {
			'Content-Type': 'application/json',
			Authorization: `Bearer ${token}`,
		},
		body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
	});
}

// A normal, positive lifetime ending well outside the verifier's clock-skew window.
function expiredIssuedAt(): number {
	return Math.floor(Date.now() / 1000) - OAUTH_JWT_TTL_SECONDS - 60;
}

async function initializeDuringOpaqueKeyOutage(token: string, oauthEnabled = true) {
	const validateKey = vi.fn(async () => new Response(null, { status: 503 }));
	const bindings = {
		...jwtEnv,
		ENABLE_OAUTH: oauthEnabled ? 'true' : 'false',
		OAUTH_SIGNING_SECRET_PREVIOUS: PREVIOUS_SIGNING_SECRET,
		BV_WEB: { fetch: validateKey } as unknown as Fetcher,
		BV_WEB_INTERNAL_KEY: 'synthetic-validation-key',
	};
	const ctx = createExecutionContext();
	// The test intentionally switches the deployment's literal ENABLE_OAUTH flag.
	const res = await worker.fetch(mcpInitRequest(token), bindings as TestEnv, ctx);
	await waitOnExecutionContext(ctx);
	return { res, validateKey };
}

beforeEach(async () => {
	await clearKvPrefix(env.SESSION_STORE, 'oauth:');
	await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
});
afterEach(async () => {
	await clearKvPrefix(env.SESSION_STORE, 'oauth:');
});

describe('POST /mcp Bearer JWT acceptance', () => {
	it('valid OAuth JWT → authenticated (NOT 401)', async () => {
		const { token } = await mintOwnerJwt();
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).not.toBe(401);
	});

	it('JWT signed with wrong secret → 401', async () => {
		const { token } = await mintOwnerJwt({ secret: 'b'.repeat(32) });
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(401);
	});

	it('rotation window: JWT signed with OAUTH_SIGNING_SECRET_PREVIOUS → authenticated; a third secret → 401', async () => {
		// SQ-586: the retired secret is accepted on verify only while it is configured.
		const rotatingEnv = { ...jwtEnv, OAUTH_SIGNING_SECRET_PREVIOUS: PREVIOUS_SIGNING_SECRET } as TestEnv;
		const retired = await mintOwnerJwt({ secret: PREVIOUS_SIGNING_SECRET });
		const ctx = createExecutionContext();
		const accepted = await worker.fetch(mcpInitRequest(retired.token), rotatingEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(accepted.status).not.toBe(401);

		const unrelated = await mintOwnerJwt({ secret: 'z'.repeat(32) });
		const ctx2 = createExecutionContext();
		const rejected = await worker.fetch(mcpInitRequest(unrelated.token), rotatingEnv, ctx2);
		await waitOnExecutionContext(ctx2);
		expect(rejected.status).toBe(401);
	});

	it('JWT with revoked jti → 401', async () => {
		const { token, jti } = await mintOwnerJwt();
		await revokeJti(env.SESSION_STORE, jti, 60, env.QUOTA_COORDINATOR);
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(401);
	});

	it.each([TEST_API_KEY, 'synthetic.dotted.key'])('accepts the configured static API key %s', async (key) => {
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(key), { ...jwtEnv, BV_API_KEY: key }, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(200);
	});

	it('valid developer-tier OAuth JWT → authenticated (NOT 401)', async () => {
		const { token } = await mintOAuthJwt({ sub: 'user_123', tier: 'developer' });
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).not.toBe(401);
	});

	it('JWT with wrong audience → 401', async () => {
		const { token } = await mintOwnerJwt({ audience: 'https://example.com/wrong' });
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(401);
	});

	it('JWT with wrong issuer → 401', async () => {
		const { token } = await mintOwnerJwt({ issuer: 'https://evil.example' });
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(401);
	});

	// Backward-compat pin for BSL self-hosters who leave OAUTH_ISSUER unset.
	// In that deployment, sign AND verify both derive the issuer from the request
	// Host (resolveIssuer with no envIssuer → `${protocol}//${host}`). The two are
	// symmetric, so a Host-derived-iss token minted for a given Host must still
	// verify when presented to that same Host. This guards against a future change
	// that forces strict issuer-pinning (requiring OAUTH_ISSUER) and would silently
	// 401 every self-hosted OAuth token.
	it('OAUTH_ISSUER unset → Host-derived-iss JWT still authenticates', async () => {
		// No OAUTH_ISSUER → issuer resolves from the request Host (https://example.com).
		const unsetIssuerEnv = {
			...env,
			BV_API_KEY: TEST_API_KEY,
			OAUTH_SIGNING_SECRET: TEST_SIGNING_SECRET,
			// OAUTH_ISSUER intentionally omitted
		} as TestEnv;
		// Mint with the Host-derived issuer the verify path will recompute for this Host.
		const { token } = await mintOAuthJwt({ issuer: 'https://example.com' });
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), unsetIssuerEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).not.toBe(401);
	});

	it('OAUTH_ISSUER unset → JWT whose iss is a different Host → 401', async () => {
		// Symmetric counterpart: even with OAUTH_ISSUER unset, a token whose iss was
		// derived for a DIFFERENT Host must not verify against this Host.
		const unsetIssuerEnv = {
			...env,
			BV_API_KEY: TEST_API_KEY,
			OAUTH_SIGNING_SECRET: TEST_SIGNING_SECRET,
		} as TestEnv;
		const { token } = await mintOAuthJwt({ issuer: 'https://other.example' });
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), unsetIssuerEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(401);
	});

	it('OAUTH_ISSUER pinned → valid JWT presented over a non-canonical Host → 401 (fail closed)', async () => {
		// Hardening (security-audit item 9): with OAUTH_ISSUER pinned, the verify path pins the
		// expected issuer regardless of Host — so Host-injection can't forge acceptance. Wiring
		// resolveIssuerStrict makes it additionally FAIL CLOSED: a request arriving on a Host that
		// differs from the pinned issuer is rejected (falls through to the static-key path, which a
		// 3-segment JWT can't satisfy → 401) rather than silently normalized. Legit OAuth traffic
		// always arrives on the canonical Host, so this only rejects anomalous/alternate-Host calls.
		const { token } = await mintOAuthJwt({ issuer: 'https://example.com' }); // iss = pinned host
		// jwtEnv pins OAUTH_ISSUER to https://example.com, but present the token over a different Host.
		const req = new Request<unknown, IncomingRequestCfProperties>('https://spoofed.example/mcp', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
			body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
		});
		const ctx = createExecutionContext();
		const res = await worker.fetch(req, jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(401);
	});

	it('rejects a JWT whose expiry precedes issuance', async () => {
		const token = await signJwt(
			{ sub: 'owner', jti: newJti(), tier: 'owner', client_id: 'test-client' },
			{ secret: TEST_SIGNING_SECRET, ttlSeconds: -60, issuer: 'https://example.com', audience: 'https://example.com/mcp' },
		);
		const ctx = createExecutionContext();
		const res = await worker.fetch(mcpInitRequest(token), jwtEnv, ctx);
		await waitOnExecutionContext(ctx);
		expect(res.status).toBe(401);
	});

	it.each(['current', 'previous'])('challenges expired JWTs signed by the %s key even during an opaque-key outage', async (key) => {
		const { token } = await mintOAuthJwt({
			sub: 'synthetic-tenant',
			tier: 'developer',
			secret: key === 'current' ? TEST_SIGNING_SECRET : PREVIOUS_SIGNING_SECRET,
			now: expiredIssuedAt(),
		});
		const { res, validateKey } = await initializeDuringOpaqueKeyOutage(token);
		expect(res.status).toBe(401);
		expect(validateKey).not.toHaveBeenCalled();
		const challenge = res.headers.get('www-authenticate');
		expect(challenge).toContain('Bearer error="invalid_token"');
		expect(challenge).toContain('resource_metadata="https://example.com/.well-known/oauth-protected-resource"');
		expect(challenge).toContain('scope="mcp"');
		expect(res.headers.has('mcp-session-id')).toBe(false);
	});

	it('does not advertise sign-in for an expired JWT when OAuth is disabled', async () => {
		const { token } = await mintOAuthJwt({ now: expiredIssuedAt() });
		const { res, validateKey } = await initializeDuringOpaqueKeyOutage(token, false);
		expect(res.status).toBe(401);
		expect(validateKey).not.toHaveBeenCalled();
		expect(res.headers.has('www-authenticate')).toBe(false);
	});

	it.each([
		{ error: 'invalid signature', opts: { secret: 'c'.repeat(32) } },
		{ error: 'invalid issuer', opts: { issuer: 'https://other.example' } },
		{ error: 'invalid audience', opts: { audience: 'https://example.com/other' } },
	])('checks for $error before classifying a JWT as expired', async ({ error, opts }) => {
		const { token } = await mintOAuthJwt({ ...opts, now: expiredIssuedAt() });
		await expect(
			verifyJwt(token, { secret: TEST_SIGNING_SECRET, issuer: 'https://example.com', audience: 'https://example.com/mcp' }),
		).rejects.toThrow(error);
	});

	it('keeps opaque-key validation and its retryable outage response for dotted credentials', async () => {
		const { res, validateKey } = await initializeDuringOpaqueKeyOutage('synthetic.dotted.credential');
		expect(validateKey).toHaveBeenCalledTimes(1);
		expect(res.status).toBe(503);
		expect(res.headers.has('www-authenticate')).toBe(false);
	});
});
