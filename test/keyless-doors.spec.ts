// SPDX-License-Identifier: BUSL-1.1

/**
 * The keyless doors: named entry points for this account's own callers. Each serves one path with
 * fixed rights and no API key. The rights belong to the entry point, so nothing a request carries
 * may claim them, and nothing a door's own caller sends may change them.
 */

import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { exports } from 'cloudflare:workers';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker, { handleBoundPublicDoorRequest, handleKeylessDoorRequest } from '../src';
import { KEYLESS_DOORS, type KeylessCaller } from '../src/lib/keyless-door';
import { resetQuotaCoordinatorState } from '../src/lib/quota-coordinator';
import { resetAllRateLimits, resetAllRateLimitsKv } from '../src/lib/rate-limiter';
import { resetLegacySseState } from '../src/lib/legacy-sse';
import { resetSessions } from '../src/lib/session';
import { tierToolDailyLimit } from '../src/lib/config';

const OWNER_KEY = 'owner-key-fixture-for-the-keyless-doors';
const WEB_KEY = 'web-key-fixture-for-the-keyless-doors-0123456789';
const MOBILE_KEY = 'mobile-key-fixture-for-the-keyless-doors-0123456789';
const CALLERS = ['tracker', 'mobile', 'operator'] as const satisfies readonly KeylessCaller[];
const TOOLS_CALL_PATH = '/internal/tools/call';

type Door = (request: Request, doorEnv: Env, ctx: ExecutionContext) => Response | Promise<Response>;

const publicDoor: Door = (request, doorEnv, ctx) => worker.fetch(request as Request<unknown, IncomingRequestCfProperties>, doorEnv, ctx);
const keyless =
	(caller: KeylessCaller): Door =>
	(request, doorEnv, ctx) =>
		handleKeylessDoorRequest(caller, request, doorEnv, ctx);

type LogEvent = { source?: string; clientType?: string; toolName?: string; ipMasked?: string };

/** Every static key configured, owner tier pinned to one address, and a queue that captures access-log events. */
function doorEnv(events: LogEvent[] = [], extra: Record<string, unknown> = {}): Env {
	return {
		...env,
		BV_API_KEY: OWNER_KEY,
		BV_WEB_INTERNAL_KEY: WEB_KEY,
		BV_MOBILE_INTERNAL_KEY: MOBILE_KEY,
		OWNER_ALLOW_IPS: '198.51.100.1',
		MCP_ANALYTICS_QUEUE: {
			send: async (message: unknown) => {
				events.push(message as LogEvent);
			},
		},
		...extra,
	} as unknown as Env;
}

function post(path: string, body: unknown, headers: Record<string, string> = {}): Request {
	return new Request(`http://example.com${path}`, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json', ...headers },
		body: JSON.stringify(body),
	});
}

async function send(door: Door, bindings: Env, request: Request): Promise<Response> {
	const ctx = createExecutionContext();
	const response = await door(request, bindings, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

const initialize = { jsonrpc: '2.0', id: 0, method: 'initialize', params: {} };
const rpcCall = (name: string, args: Record<string, unknown> = {}, id = 1) => ({
	jsonrpc: '2.0',
	id,
	method: 'tools/call',
	params: { name, arguments: args },
});

/** Initialize a session through `door`, then call one tool in it. */
async function callTool(
	door: Door,
	bindings: Env,
	name: string,
	args: Record<string, unknown>,
	headers: Record<string, string> = {},
): Promise<Response> {
	const init = await send(door, bindings, post('/mcp', initialize, headers));
	expect(init.status).toBe(200);
	return send(door, bindings, post('/mcp', rpcCall(name, args), { ...headers, 'Mcp-Session-Id': init.headers.get('mcp-session-id')! }));
}

type Receipt = { authenticated: boolean; effectiveTier: string | null; ownerVerified: boolean; principalReference: string | null };

/** The server's own statement of who the caller is, without the timestamp. */
async function identity(door: Door, bindings: Env, path = '/mcp', headers: Record<string, string> = {}): Promise<Receipt> {
	const response = await send(door, bindings, post(path, rpcCall('get_access_context'), headers));
	expect(response.status).toBe(200);
	const { result } = await response.json<{ result: { structuredContent: Receipt & { observedAt?: string } } }>();
	const { observedAt: _observedAt, ...receipt } = result.structuredContent;
	return receipt;
}

/** A request that claims to be `caller` in every place a door could mistakenly look. */
function claims(caller: KeylessCaller): Record<string, string> {
	const className = `${caller[0].toUpperCase()}${caller.slice(1)}Door`;
	return {
		'x-bv-caller': caller,
		'x-bv-door': caller,
		'x-bv-source': 'binding',
		'x-door': caller,
		'x-caller': caller,
		'x-keyless-door': caller,
		'x-keyless-caller': caller,
		'x-entrypoint': className,
		'cf-worker': className,
		'user-agent': className,
	};
}

/** Credentials and addresses a caller might leave on a request by accident. */
const STRAY: ReadonlyArray<[string, string, Record<string, string>]> = [
	['the owner key as a bearer', '', { Authorization: `Bearer ${OWNER_KEY}` }],
	['an unknown bearer', '', { Authorization: 'Bearer not-a-key' }],
	['an empty bearer', '', { Authorization: 'Bearer ' }],
	['the owner key as X-API-Key', '', { 'X-API-Key': OWNER_KEY }],
	['the owner key in the query', `?api_key=${OWNER_KEY}`, {}],
	['an unknown key in the query', '?api_key=not-a-key', {}],
	['an allowlisted client IP', '', { 'cf-connecting-ip': '198.51.100.1' }],
	['another client IP', '', { 'cf-connecting-ip': '203.0.113.7' }],
	['a retired ownership token', '', { 'X-BV-Legacy-Owner-Token': 'Bearer a.b.c' }],
];

describe('keyless doors', () => {
	beforeEach(async () => {
		resetAllRateLimits();
		resetSessions();
		resetLegacySseState();
		await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
		await resetAllRateLimitsKv(env.RATE_LIMIT);
		// No tool in these tests may reach the network: every lookup gets an empty answer.
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => Response.json({ Status: 0, Answer: [] }, { headers: { 'Content-Type': 'application/dns-json' } })),
		);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	describe('one path per door', () => {
		it.each(['tracker', 'operator'] as const)('%s runs a tool on /mcp with no key', async (caller) => {
			const response = await callTool(keyless(caller), doorEnv(), 'check_spf', { domain: 'example.com' });
			expect(response.status).toBe(200);
			expect(await response.json()).toMatchObject({ result: { content: expect.any(Array) } });
		});

		it('mobile runs scan_domain on its path with no key', async () => {
			const response = await send(
				keyless('mobile'),
				doorEnv(),
				post(`${TOOLS_CALL_PATH}?format=structured`, { name: 'scan_domain', arguments: { domain: 'example.com' } }),
			);
			expect(response.status).toBe(200);
			expect(await response.json()).toMatchObject({ result: { domain: 'example.com' } });
		});

		const paths = [
			'/mcp',
			'/mcp/',
			'/MCP',
			'/mcp/messages',
			'/mcp/sse',
			TOOLS_CALL_PATH,
			`${TOOLS_CALL_PATH}/`,
			'/internal/tools/batch',
			'/internal/analytics/usage',
			'/internal/tenants',
			'/internal/oauth/grants',
			'/health',
			'/reports/x',
			'/oauth/token',
			'/',
		];
		it.each(
			CALLERS.flatMap((caller) => paths.filter((path) => path !== KEYLESS_DOORS[caller].path).map((path) => [caller, path] as const)),
		)('%s answers 404 for %s', async (caller, path) => {
			const response = await send(keyless(caller), doorEnv(), post(path, { name: 'scan_domain', arguments: { domain: 'example.com' } }));
			expect(response.status).toBe(404);
		});

		it('refuses methods a door does not serve', async () => {
			for (const caller of ['tracker', 'operator'] as const) {
				const response = await send(keyless(caller), doorEnv(), new Request('http://example.com/mcp', { method: 'OPTIONS' }));
				expect([response.status, response.headers.get('Allow')]).toEqual([405, 'GET, POST, DELETE']);
			}
			const response = await send(keyless('mobile'), doorEnv(), new Request(`http://example.com${TOOLS_CALL_PATH}`));
			expect([response.status, response.headers.get('Allow')]).toEqual([405, 'POST']);
		});

		it('is reachable by name through the runtime, as a binding would reach it', async () => {
			const entrypoints = exports as unknown as Record<string, Fetcher>;
			const viaRuntime =
				(name: string): Door =>
				(request) =>
					entrypoints[name].fetch(request);
			expect(await identity(viaRuntime('TrackerDoor'), doorEnv())).toMatchObject({ effectiveTier: 'developer' });
			expect(await identity(viaRuntime('OperatorDoor'), doorEnv())).toMatchObject({ effectiveTier: 'owner' });
			const mobile = await entrypoints.MobileDoor.fetch(post(TOOLS_CALL_PATH, { name: 'check_spf' }));
			expect(await mobile.json()).toEqual({ error: 'mobile_tool_not_allowed' });
			// Controls: the default handler and the keyed door give the same keyless request nothing.
			expect(await identity(viaRuntime('default'), doorEnv())).toMatchObject({ authenticated: false });
			expect((await entrypoints.BoundPublicDoor.fetch(post('/mcp', rpcCall('get_access_context')))).status).toBe(401);
		});
	});

	describe('rights', () => {
		it('gives the tracker the developer tier and never owner', async () => {
			const receipt = await identity(keyless('tracker'), doorEnv());
			expect(receipt).toMatchObject({ authenticated: true, effectiveTier: 'developer', ownerVerified: false });
			// A right only higher tiers have is refused inside the tool call.
			const deep = await callTool(keyless('tracker'), doorEnv(), 'discover_brand_domains', { domain: 'example.com', depth: 'deep' });
			expect(await deep.text()).toContain('requires enterprise tier or higher');
		});

		it('serves the tracker a paid-only tool, which an anonymous caller is refused', async () => {
			const viaDoor = await callTool(keyless('tracker'), doorEnv(), 'map_supply_chain', { domain: 'example.com' });
			expect(viaDoor.status).toBe(200);
			const anonymous = await callTool(publicDoor, doorEnv(), 'map_supply_chain', { domain: 'example.com' });
			expect([401, 403]).toContain(anonymous.status);
		});

		it('gives the operator owner rights although OWNER_ALLOW_IPS is set and there is no client IP', async () => {
			expect(await identity(keyless('operator'), doorEnv())).toMatchObject({ effectiveTier: 'owner', ownerVerified: true });
			// Control: the owner key without an address on the list is still not owner on the other doors.
			const auth = { Authorization: `Bearer ${OWNER_KEY}` };
			expect(await identity(publicDoor, doorEnv(), '/mcp', auth)).toMatchObject({ effectiveTier: 'partner' });
			expect(await identity(handleBoundPublicDoorRequest, doorEnv(), '/mcp', auth)).toMatchObject({ effectiveTier: 'partner' });
		});

		it.each([
			['check_spf', {}, 'mobile_tool_not_allowed'],
			['batch_scan', {}, 'mobile_tool_not_allowed'],
			['map_registrar_products', {}, 'mobile_tool_not_allowed'],
			['register_brand_audit_watch', {}, 'mobile_tool_not_allowed'],
			['scan_domain', { 'X-Tenant': 'acme', 'X-Auth-Tier': 'enterprise' }, 'tenant_context_not_allowed'],
		] as const)('refuses mobile %s with %j exactly as the mobile key does', async (name, headers, error) => {
			for (const REQUIRE_INTERNAL_AUTH of [undefined, 'false']) {
				const response = await send(
					keyless('mobile'),
					doorEnv([], { REQUIRE_INTERNAL_AUTH }),
					post(TOOLS_CALL_PATH, { name, arguments: { domain: 'example.com' } }, headers),
				);
				expect(response.status).toBe(403);
				expect(await response.json()).toEqual({ error });
			}
			const withKey = await send(
				publicDoor,
				doorEnv(),
				post(TOOLS_CALL_PATH, { name, arguments: { domain: 'example.com' } }, { ...headers, Authorization: `Bearer ${MOBILE_KEY}` }),
			);
			expect(withKey.status).toBe(403);
			expect(await withKey.json()).toEqual({ error });
		});
	});

	describe('quota', () => {
		it('counts the tracker on its own allowance, apart from another caller of the same tier', async () => {
			// A customer key that resolves to the same tier, so only the principal can keep the counts apart.
			const bindings = doorEnv([], { BV_WEB: { fetch: async () => Response.json({ tier: 'developer' }) } });
			const customer = { Authorization: 'Bearer a-customer-key-of-the-same-tier' };
			const remaining = (response: Response) => [response.headers.get('x-quota-tier'), Number(response.headers.get('x-quota-remaining'))];
			const args = { domain: 'example.com' };
			const limit = tierToolDailyLimit('developer', 'check_spf');

			expect(remaining(await callTool(keyless('tracker'), bindings, 'check_spf', args))).toEqual(['developer', limit - 1]);
			expect(remaining(await callTool(keyless('tracker'), bindings, 'check_spf', args))).toEqual(['developer', limit - 2]);
			expect(remaining(await callTool(handleBoundPublicDoorRequest, bindings, 'check_spf', args, customer))).toEqual([
				'developer',
				limit - 1,
			]);
			expect(remaining(await callTool(keyless('tracker'), bindings, 'check_spf', args))).toEqual(['developer', limit - 3]);
		});

		it('gives the tracker and the operator different principals', async () => {
			const tracker = await identity(keyless('tracker'), doorEnv());
			const operator = await identity(keyless('operator'), doorEnv());
			expect(tracker.principalReference).toMatch(/^acp_v1_/);
			expect(tracker.principalReference).not.toBe(operator.principalReference);
		});
	});

	describe('no other request can obtain a door’s rights', () => {
		describe.each(CALLERS)('claiming to be %s', (caller) => {
			const query = `?door=${caller}&caller=${caller}&entrypoint=${caller}&x-bv-caller=${caller}`;
			const claimedParams = { door: caller, caller, entrypoint: caller };

			it.each([
				['a public request', { 'cf-connecting-ip': '203.0.113.7' }],
				['a plain binding', {}],
			] as const)('%s stays anonymous on /mcp', async (_label, ip) => {
				const receipt = await identity(publicDoor, doorEnv(), `/mcp${query}`, { ...claims(caller), ...ip });
				expect(receipt).toMatchObject({ authenticated: false, effectiveTier: null, principalReference: null });
				const events: LogEvent[] = [];
				const call = await callTool(publicDoor, doorEnv(events), 'check_spf', { domain: 'example.com' }, { ...claims(caller), ...ip });
				expect(call.headers.get('x-quota-tier')).toBe('free');
				expect(events.length).toBeGreaterThan(0);
				expect(events.filter((event) => event.source !== 'public' || event.clientType === caller)).toEqual([]);
			});

			it('BoundPublicDoor still demands a key', async () => {
				const body = { ...initialize, params: claimedParams, ...claimedParams };
				const response = await send(handleBoundPublicDoorRequest, doorEnv(), post(`/mcp${query}`, body, claims(caller)));
				expect(response.status).toBe(401);
			});

			it('the internal route still demands a key, and stays hidden from the public internet', async () => {
				const body = { name: 'scan_domain', arguments: { domain: 'example.com' }, ...claimedParams };
				const bound = await send(publicDoor, doorEnv(), post(`${TOOLS_CALL_PATH}${query}`, body, claims(caller)));
				expect(bound.status).toBe(401);
				const internet = { ...claims(caller), 'cf-connecting-ip': '203.0.113.7' };
				const hidden = await send(publicDoor, doorEnv(), post(`${TOOLS_CALL_PATH}${query}`, body, internet));
				expect(hidden.status).toBe(404);
			});
		});

		it('one door’s caller cannot claim another door’s rights', async () => {
			const plain = await identity(keyless('tracker'), doorEnv());
			expect(await identity(keyless('tracker'), doorEnv(), '/mcp?door=operator', claims('operator'))).toEqual(plain);
			const viaMobile = await send(
				keyless('mobile'),
				doorEnv(),
				post(TOOLS_CALL_PATH, { name: 'check_spf', arguments: { domain: 'example.com' } }, claims('operator')),
			);
			expect(viaMobile.status).toBe(403);
		});
	});

	describe('a stray credential or client IP changes nothing', () => {
		it.each(STRAY)('%s', async (_label, query, headers) => {
			for (const caller of ['tracker', 'operator'] as const) {
				const plain = await identity(keyless(caller), doorEnv());
				expect(await identity(keyless(caller), doorEnv(), `/mcp${query}`, headers)).toEqual(plain);
				// An ordinary call takes a different authentication branch from the diagnostic above.
				const init = await send(keyless(caller), doorEnv(), post(`/mcp${query}`, initialize, headers));
				expect(init.status).toBe(200);
				expect(init.headers.get('Deprecation')).toBeNull();
			}
			const mobile = await send(
				keyless('mobile'),
				doorEnv(),
				post(`${TOOLS_CALL_PATH}${query}`, { name: 'check_spf', arguments: { domain: 'example.com' } }, headers),
			);
			expect(mobile.status).toBe(403);
			expect(await mobile.json()).toEqual({ error: 'mobile_tool_not_allowed' });
		});

		it.each([WEB_KEY, MOBILE_KEY, 'not-a-key'])('mobile still scans, and only scans, with a bearer on the request', async (key) => {
			const headers = { Authorization: `Bearer ${key}`, 'cf-connecting-ip': '203.0.113.7' };
			const scan = { name: 'scan_domain', arguments: { domain: 'example.com' } };
			expect((await send(keyless('mobile'), doorEnv(), post(TOOLS_CALL_PATH, scan, headers))).status).toBe(200);
			const other = { name: 'check_spf', arguments: { domain: 'example.com' } };
			expect((await send(keyless('mobile'), doorEnv(), post(TOOLS_CALL_PATH, other, headers))).status).toBe(403);
		});
	});

	describe('access log', () => {
		it.each(['tracker', 'operator'] as const)('names %s and the binding source, whatever the request says', async (caller) => {
			const events: LogEvent[] = [];
			const headers = { ...claims('mobile'), 'cf-connecting-ip': '203.0.113.7' };
			await callTool(keyless(caller), doorEnv(events), 'check_spf', { domain: 'example.com' }, headers);
			expect(events.map(({ source, clientType, ipMasked }) => ({ source, clientType, ipMasked }))).toEqual([
				{ source: 'binding', clientType: caller, ipMasked: 'unknown' },
			]);
		});

		it('names mobile and the binding source, and is not folded into the internal roll-up', async () => {
			const events: LogEvent[] = [];
			await send(
				keyless('mobile'),
				doorEnv(events, { ANALYTICS_ROLLUP_INTERNAL: 'true' }),
				post(TOOLS_CALL_PATH, { name: 'scan_domain', arguments: { domain: 'example.com' } }, { 'X-BV-Caller': 'someone-else' }),
			);
			expect(events).toHaveLength(1);
			expect(events[0]).toMatchObject({ source: 'binding', clientType: 'mobile', toolName: 'scan_domain' });
		});

		it('control: the same scan with the mobile key stays an internal row named by its header', async () => {
			const events: LogEvent[] = [];
			await send(
				publicDoor,
				doorEnv(events),
				post(
					TOOLS_CALL_PATH,
					{ name: 'scan_domain', arguments: { domain: 'example.com' } },
					{ Authorization: `Bearer ${MOBILE_KEY}`, 'X-BV-Caller': 'someone-else' },
				),
			);
			expect(events).toHaveLength(1);
			expect(events[0]).toMatchObject({ source: 'internal', clientType: 'someone-else' });
		});
	});
});
