import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import worker from '../../src/index';
import { OAUTH_JWT_TTL_SECONDS, OAUTH_KV_PREFIX } from '../../src/lib/config';
import { verifyJwt } from '../../src/oauth/jwt';
import { firstRenewalCode, grantedScope, nextRenewalCode, parseRenewalCode } from '../../src/oauth/kept-sign-in';
import { bumpTokenVersion } from '../../src/oauth/storage';
import { clearKvPrefix } from '../helpers/kv';

// Kept sign-ins (refresh_token grant). Every case drives the real /internal/oauth/grants and
// /oauth/token routes; only bv-web, on the other end of the BV_WEB binding, is a stand-in.

const ISSUER = 'https://example.com';
const SIGNING_SECRET = 'a'.repeat(32);
const MINT_KEY = 'mint-capability-test-key-32-bytes-minimum';
const WEB_KEY = 'web-internal-test-key-32-bytes-minimum!';
const HANDLE = '0123456789abcdef'.repeat(2);
const VERIFIER = 'v'.repeat(43);
const HEX_64 = /^[0-9a-f]{64}$/;

const ENTITLEMENT = { subject: 'tenant_123', entitlementGeneration: 1, tier: 'enterprise', subscriptionStatus: 'active', scopes: ['mcp'] };

type Call = { op: string; handle: string; clientId: string; codeHash: string; nextHash?: string };
type TokenBody = { access_token?: string; refresh_token?: string; expires_in?: number; scope?: string; error?: string };

/** bv-web's side of the contract, small: one row, one current digest, one replaced digest. */
function standInWeb() {
	const web = {
		calls: [] as Call[],
		auth: [] as (string | null)[],
		/** Set to answer with this response instead (an outage or a malformed body). */
		fault: undefined as (() => Response) | undefined,
		faultOn: undefined as string | undefined,
		refuse: false,
		entitlement: { ...ENTITLEMENT } as Record<string, unknown>,
		current: undefined as string | undefined,
		previous: undefined as string | undefined,
		fetch: async (request: Request) => {
			expect(request.url).toBe('https://internal/api/internal/mcp/kept-sign-in');
			const call = (await request.json()) as Call;
			web.calls.push(call);
			web.auth.push(request.headers.get('authorization'));
			if (web.fault && (web.faultOn ?? call.op) === call.op) return web.fault();
			return Response.json(answer(call));
		},
	};
	const expiresAt = Math.floor(Date.now() / 1000) + 30 * 86_400;
	function answer(call: Call) {
		if (web.refuse || call.handle !== HANDLE) return { ok: false };
		if (call.op === 'start') {
			web.current = call.codeHash;
			return { ok: true, expiresAt };
		}
		if (call.codeHash !== web.current && call.codeHash !== web.previous) return { ok: false };
		if (call.op === 'renew' && call.codeHash === web.current) {
			web.previous = web.current;
			web.current = call.nextHash;
		}
		return { ok: true, expiresAt, entitlement: web.entitlement };
	}
	return web;
}

type TestEnv = typeof env & Record<string, unknown>;
let web: ReturnType<typeof standInWeb>;
let onEnv: TestEnv;

beforeEach(async () => {
	await clearKvPrefix(env.SESSION_STORE, OAUTH_KV_PREFIX);
	web = standInWeb();
	onEnv = {
		...env,
		ENABLE_KEPT_SIGN_IN: 'true',
		OAUTH_ISSUER: ISSUER,
		OAUTH_SIGNING_SECRET: SIGNING_SECRET,
		BV_MCP_OAUTH_MINT_KEY: MINT_KEY,
		BV_WEB_INTERNAL_KEY: WEB_KEY,
		BV_WEB: web as unknown as Fetcher,
	};
});

afterEach(() => clearKvPrefix(env.SESSION_STORE, OAUTH_KV_PREFIX));

async function call(path: string, init: RequestInit, testEnv: TestEnv): Promise<Response> {
	const request = new Request<unknown, IncomingRequestCfProperties>(`${ISSUER}${path}`, init as RequestInit<IncomingRequestCfProperties>);
	const ctx = createExecutionContext();
	const response = await worker.fetch(request, testEnv, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

const json = (body: unknown, headers: Record<string, string> = {}): RequestInit => ({
	method: 'POST',
	headers: { 'Content-Type': 'application/json', ...headers },
	body: JSON.stringify(body),
});

/** A documentation-range address of its own, so no case shares a rate-limit bucket. */
function uniqueIp(): string {
	const words = Array.from(crypto.getRandomValues(new Uint16Array(4)), (word) => word.toString(16));
	return `2001:db8:${words.join(':')}::1`;
}

async function token(fields: Record<string, string>, testEnv = onEnv): Promise<{ status: number; body: TokenBody }> {
	const response = await call(
		'/oauth/token',
		{
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': uniqueIp() },
			body: new URLSearchParams(fields).toString(),
		},
		testEnv,
	);
	expect(response.headers.get('cache-control')).toBe('no-store');
	return { status: response.status, body: (await response.json()) as TokenBody };
}

const renew = (clientId: string, code: string | undefined, testEnv = onEnv) =>
	token({ grant_type: 'refresh_token', client_id: clientId, refresh_token: code ?? '' }, testEnv);

/** Register, approve as bv-web would, and exchange the code. */
async function signIn(testEnv = onEnv, grant: Record<string, unknown> = { keptSignIn: { handle: HANDLE } }) {
	const redirectUri = 'https://claude.ai/api/mcp/auth_callback';
	const registered = await call('/oauth/register', json({ redirect_uris: [redirectUri] }, { 'cf-connecting-ip': uniqueIp() }), testEnv);
	const clientId = ((await registered.json()) as { client_id: string }).client_id;
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(VERIFIER)));
	const codeChallenge = btoa(String.fromCharCode(...digest))
		.replace(/=/g, '')
		.replace(/\+/g, '-')
		.replace(/\//g, '_');
	const body = {
		clientId,
		redirectUri,
		state: 's',
		scope: 'mcp offline_access',
		codeChallenge,
		codeChallengeMethod: 'S256',
		entitlement: ENTITLEMENT,
		...grant,
	};
	const granted = await call('/internal/oauth/grants', json(body, { Authorization: `Bearer ${MINT_KEY}` }), testEnv);
	expect(granted.status).toBe(200);
	const code = new URL(((await granted.json()) as { redirectTo: string }).redirectTo).searchParams.get('code') ?? '';
	const exchange = { grant_type: 'authorization_code', code, redirect_uri: redirectUri, client_id: clientId, code_verifier: VERIFIER };
	return { clientId, ...(await token(exchange, testEnv)) };
}

const claims = (accessToken: string | undefined) =>
	verifyJwt(accessToken ?? '', { secret: SIGNING_SECRET, issuer: ISSUER, audience: `${ISSUER}/mcp` });

describe('while ENABLE_KEPT_SIGN_IN is off', () => {
	it.each([undefined, 'false', 'on', 'TRUE', ' true'])('%s: no renewal code, no bv-web call, and no refresh_token grant', async (value) => {
		const offEnv = { ...onEnv, ENABLE_KEPT_SIGN_IN: value };
		const { clientId, status, body } = await signIn(offEnv);
		expect(status).toBe(200);
		expect(body).not.toHaveProperty('refresh_token');
		expect(body.scope).toBe('mcp offline_access');
		const code = firstRenewalCode(HANDLE, 1).code;
		expect(await renew(clientId, code, offEnv)).toMatchObject({ status: 400, body: { error: 'unsupported_grant_type' } });
		expect(web.calls).toEqual([]);
	});

	it('advertises nothing new', async () => {
		const response = await call('/.well-known/oauth-authorization-server', {}, { ...onEnv, ENABLE_KEPT_SIGN_IN: undefined });
		const metadata = (await response.json()) as Record<string, unknown>;
		expect(metadata.scopes_supported).toEqual(['mcp']);
		expect(metadata.grant_types_supported).not.toContain('refresh_token');
	});
});

describe('discovery while on', () => {
	it('lists renewal in the authorization-server metadata only', async () => {
		const server = (await (await call('/.well-known/oauth-authorization-server', {}, onEnv)).json()) as Record<string, unknown>;
		expect(server.scopes_supported).toEqual(['mcp', 'offline_access']);
		expect(server.grant_types_supported).toContain('refresh_token');
		const resource = (await (await call('/.well-known/oauth-protected-resource', {}, onEnv)).json()) as Record<string, unknown>;
		expect(resource.scopes_supported).toEqual(['mcp']);
	});
});

describe('the first exchange', () => {
	it('gives a one-hour token and a renewal code, and sends bv-web only a digest', async () => {
		const { clientId, status, body } = await signIn();
		expect(status).toBe(200);
		expect(body.expires_in).toBe(OAUTH_JWT_TTL_SECONDS);
		expect(body.scope).toBe('mcp offline_access');
		expect(parseRenewalCode(body.refresh_token ?? '')).toMatchObject({ handle: HANDLE, version: 1 });
		expect(web.calls).toEqual([{ op: 'start', handle: HANDLE, clientId, codeHash: expect.stringMatching(HEX_64) }]);
		expect(web.auth).toEqual([`Bearer ${WEB_KEY}`]);
		expect(JSON.stringify(web.calls)).not.toContain(body.refresh_token);
	});

	it('gives only the hour when the owner did not keep the sign-in', async () => {
		const { body } = await signIn(onEnv, {});
		expect(body).not.toHaveProperty('refresh_token');
		expect(body.scope).toBe('mcp');
		expect(web.calls).toEqual([]);
	});

	it.each([
		['refuses', () => (web.refuse = true)],
		['is down', () => (web.fault = () => new Response('no', { status: 503 }))],
	])('still gives the hour when bv-web %s', async (_what, arrange) => {
		arrange();
		const { status, body } = await signIn();
		expect(status).toBe(200);
		expect(body.access_token).toBeTypeOf('string');
		expect(body).not.toHaveProperty('refresh_token');
		expect(body.scope).toBe('mcp');
	});
});

describe('renewal', () => {
	it('gives a fresh hour and a new code, and the new code renews in turn', async () => {
		const first = await signIn();
		const second = await renew(first.clientId, first.body.refresh_token);
		expect(second.status).toBe(200);
		expect(second.body).toMatchObject({ expires_in: OAUTH_JWT_TTL_SECONDS, scope: 'mcp offline_access' });
		expect(await claims(second.body.access_token)).toMatchObject({ sub: 'tenant_123', tier: 'enterprise', client_id: first.clientId });
		expect(second.body.refresh_token).not.toBe(first.body.refresh_token);
		expect((await renew(first.clientId, second.body.refresh_token)).status).toBe(200);
	});

	it('answers a repeated request with the same new code', async () => {
		const { clientId, body } = await signIn();
		const [one, two] = [await renew(clientId, body.refresh_token), await renew(clientId, body.refresh_token)];
		expect(two.status).toBe(200);
		expect(two.body.refresh_token).toBe(one.body.refresh_token);
	});

	it("carries bv-web's current tier and never outlives the date it gives", async () => {
		const { clientId, body } = await signIn();
		web.entitlement = { ...ENTITLEMENT, tier: 'developer', entitlementExpiresAt: Math.floor(Date.now() / 1000) + 600 };
		const renewed = await renew(clientId, body.refresh_token);
		expect((await claims(renewed.body.access_token)).tier).toBe('developer');
		expect(renewed.body.expires_in).toBeLessThanOrEqual(600);
	});

	it('is refused when bv-web refuses', async () => {
		const { clientId, body } = await signIn();
		web.refuse = true;
		expect(await renew(clientId, body.refresh_token)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } });
	});

	it('is refused after the subject is revoked, without spending the code', async () => {
		const { clientId, body } = await signIn();
		await bumpTokenVersion(env.SESSION_STORE, 'tenant_123', env.QUOTA_COORDINATOR);
		expect(await renew(clientId, body.refresh_token)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } });
		expect(web.calls.map((c) => c.op)).toEqual(['start', 'check']);
	});

	it.each(['', 'nonsense', `bvr_${HANDLE}_0_${'a'.repeat(64)}`, `bvr_${HANDLE}_1_${'A'.repeat(64)}`])(
		'refuses the malformed code %j before asking bv-web',
		async (code) => {
			const answer = await renew('client', code);
			expect(answer.status).toBe(400);
			expect(answer.body).not.toHaveProperty('access_token');
			expect(web.calls).toEqual([]);
		},
	);

	const faults: [string, string, () => Response][] = [
		['a failed check', 'check', () => new Response('no', { status: 500 })],
		['a failed renew', 'renew', () => new Response('no', { status: 503 })],
		['a rejected key', 'check', () => new Response('no', { status: 401 })],
		['an answer that is not JSON', 'check', () => new Response('<html>')],
		['an answer with no entitlement', 'check', () => Response.json({ ok: true, expiresAt: 1 })],
	];
	it.each(faults)('reports %s as retryable, never as a refusal', async (_what, op, fault) => {
		const { clientId, body } = await signIn();
		web.faultOn = op;
		web.fault = fault;
		expect(await renew(clientId, body.refresh_token)).toMatchObject({ status: 503, body: { error: 'temporarily_unavailable' } });
		web.fault = undefined;
		expect((await renew(clientId, body.refresh_token)).status).toBe(200);
	});

	it('is retryable when the binding is missing', async () => {
		const code = firstRenewalCode(HANDLE, 1).code;
		expect((await renew('client', code, { ...onEnv, BV_WEB: undefined } as unknown as TestEnv)).status).toBe(503);
	});
});

describe('renewal codes', () => {
	it('derive one successor that depends on the code and on the signing secret', async () => {
		const code = firstRenewalCode(HANDLE, 7);
		const next = await nextRenewalCode(code, SIGNING_SECRET);
		expect(next).toMatchObject({ handle: HANDLE, version: 7 });
		expect(await nextRenewalCode(code, SIGNING_SECRET)).toEqual(next);
		expect((await nextRenewalCode(code, 'b'.repeat(32))).code).not.toBe(next.code);
		expect((await nextRenewalCode(firstRenewalCode(HANDLE, 7), SIGNING_SECRET)).code).not.toBe(next.code);
	});

	it.each([
		[undefined, false, 'mcp'],
		['mcp offline_access', false, 'mcp'],
		['offline_access', false, 'mcp'],
		['mcp offline_access', true, 'mcp offline_access'],
	])('grants scope %j (renewable: %s) as %j', (requested, renewable, expected) => {
		expect(grantedScope(requested, renewable)).toBe(expected);
	});
});
