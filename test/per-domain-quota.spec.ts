// SPDX-License-Identifier: BUSL-1.1

/**
 * A multi-domain scan counts as one request per domain on an authenticated key's daily counters.
 * Covers the unit count, the three counter stores (coordinator, KV, in-memory) and the request path.
 */
import { env } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	AGGREGATE_QUOTA_COUNTER,
	GATED_PAID_ONLY_TOOLS,
	PER_DOMAIN_QUOTA_TOOLS,
	PORTFOLIO_LEAD_BUDGET,
	TIER_AGGREGATE_DAILY_LIMITS,
	TIER_DAILY_LIMITS,
	type McpApiKeyTier,
} from '../src/lib/config';
import type { JsonRpcRequest } from '../src/lib/json-rpc';
import { resetQuotaCoordinatorState, validateQuotaPayload } from '../src/lib/quota-coordinator';
import { checkToolDailyRateLimit, resetAllRateLimits, resetConcurrencyLimits } from '../src/lib/rate-limiter';
import type { ExecuteMcpRequestOptions } from '../src/mcp/execute';
import { dailyQuotaUnits } from '../src/mcp/quota-units';
import { TOOL_SCHEMA_MAP } from '../src/schemas/tool-args';

const domains = (n: number): string[] => Array.from({ length: n }, (_, i) => `d${i}.example.com`);

beforeEach(() => {
	resetAllRateLimits();
	resetConcurrencyLimits();
});

describe('dailyQuotaUnits', () => {
	it.each([
		['batch_scan', { domains: domains(10) }, 10],
		['batch_scan', { domains: domains(1) }, 1],
		['batch_scan', { domains: ['example.com', 'example.com'] }, 2],
		['batch_scan_start', { domains: domains(7), idempotency_key: 'run-2026-12-23' }, 7],
		['compare_domains', { domains: domains(3) }, 3],
		['prioritize_portfolio_leads', { domains: domains(4) }, 4],
		['prioritize_portfolio_leads', { brand: 'example.com' }, PORTFOLIO_LEAD_BUDGET],
	])('%s counts each domain: %j', (tool, args, units) => {
		expect(dailyQuotaUnits(tool, args)).toBe(units);
	});

	it.each([
		['too many domains', 'batch_scan', { domains: domains(11) }],
		['no idempotency key', 'batch_scan_start', { domains: domains(10) }],
		['too few to compare', 'compare_domains', { domains: domains(1) }],
		['an unknown argument', 'batch_scan', { domains: domains(10), domain: 'example.com' }],
		['a domains value that is not a list', 'batch_scan', { domains: 'example.com' }],
		['no arguments', 'batch_scan', undefined],
	])('a call dispatch refuses scans nothing and counts as one: %s', (_label, tool, args) => {
		expect(dailyQuotaUnits(tool, args)).toBe(1);
	});

	it.each(['scan_domain', 'batch_scan_status', 'batch_scan_findings', 'brand_audit_batch_start', 'constructor'])('%s counts as one', (tool) => {
		expect(dailyQuotaUnits(tool, { domains: domains(10) })).toBe(1);
	});

	it('every tool that takes a domains list counts per domain or has its own per-domain budget', () => {
		// brand_audit_batch_start is charged per target on the monthly brand audit budget.
		const meteredElsewhere = ['brand_audit_batch_start'];
		const shapeOf = (schema: unknown) => (schema as { shape?: Record<string, unknown> }).shape ?? {};
		const takesList = Object.entries(TOOL_SCHEMA_MAP)
			.filter(([, schema]) => 'domains' in shapeOf(schema))
			.map(([name]) => name);
		expect(takesList.sort()).toEqual([...PER_DOMAIN_QUOTA_TOOLS, ...meteredElsewhere].sort());
	});

	it('free and agent callers cannot reach any of these tools, so no free allowance is affected', () => {
		for (const tool of PER_DOMAIN_QUOTA_TOOLS) expect(GATED_PAID_ONLY_TOOLS.has(tool)).toBe(true);
	});
});

describe('units on each counter store', () => {
	afterEach(() => resetQuotaCoordinatorState(env.QUOTA_COORDINATOR));

	function memoryKv(): KVNamespace {
		const store = new Map<string, string>();
		return {
			get: async (key: string) => store.get(key) ?? null,
			put: async (key: string, value: string) => void store.set(key, value),
			delete: async (key: string) => void store.delete(key),
		} as unknown as KVNamespace;
	}

	describe.each([
		['coordinator', () => ({ kv: undefined, coordinator: env.QUOTA_COORDINATOR })],
		['KV', () => ({ kv: memoryKv(), coordinator: undefined })],
		['in-memory', () => ({ kv: undefined, coordinator: undefined })],
	])('%s', (_store, backends) => {
		it('counts all units or none, reports what is left, and a peek counts nothing', async () => {
			const { kv, coordinator } = backends();
			const spend = (charge?: { units?: number; peek?: boolean }) =>
				checkToolDailyRateLimit('units-key', 'batch_scan', 25, kv, coordinator, undefined, charge);

			expect(await spend({ units: 10, peek: true })).toMatchObject({ allowed: true, remaining: 15 });
			expect(await spend({ units: 10 })).toMatchObject({ allowed: true, remaining: 15 });
			expect(await spend({ units: 10 })).toMatchObject({ allowed: true, remaining: 5 });

			for (const peek of [true, false, false]) {
				const refused = await spend({ units: 10, peek });
				expect(refused).toMatchObject({ allowed: false, remaining: 5, limit: 25 });
				expect(refused.retryAfterMs).toBeGreaterThan(0);
			}

			// The refusals above spent nothing: exactly five units still fit, then none.
			expect(await spend({ units: 5 })).toMatchObject({ allowed: true, remaining: 0 });
			expect(await spend()).toMatchObject({ allowed: false, remaining: 0 });
		});
	});

	it('the in-memory store says when enough of a full window will have expired', async () => {
		vi.useFakeTimers();
		try {
			const start = Date.UTC(2026, 0, 5, 1);
			vi.setSystemTime(start);
			await checkToolDailyRateLimit('window-key', 'batch_scan', 10, undefined, undefined, undefined, { units: 4 });
			vi.setSystemTime(start + 3_600_000);
			await checkToolDailyRateLimit('window-key', 'batch_scan', 10, undefined, undefined, undefined, { units: 6 });

			// Four units fit once the first call expires; five also need the second one, an hour later.
			const four = await checkToolDailyRateLimit('window-key', 'batch_scan', 10, undefined, undefined, undefined, { units: 4 });
			const five = await checkToolDailyRateLimit('window-key', 'batch_scan', 10, undefined, undefined, undefined, { units: 5 });
			expect(four.retryAfterMs).toBe(23 * 3_600_000);
			expect(five.retryAfterMs).toBe(24 * 3_600_000);
		} finally {
			vi.useRealTimers();
		}
	});

	it('the coordinator refuses a zero amount', () => {
		const check = { kind: 'tool-daily', principalId: 'p', toolName: 't', limit: 1, amount: 0 };
		const error = 'Invalid amount: must be at least 1';
		expect(validateQuotaPayload(check)).toEqual({ valid: false, error });
		expect(validateQuotaPayload({ ...check, kind: 'tool-daily-peek' })).toEqual({ valid: false, error });
		expect(validateQuotaPayload({ kind: 'evaluate', shardKey: 'p', checks: [check] })).toEqual({ valid: false, error });
		expect(validateQuotaPayload({ ...check, amount: 1 }).valid).toBe(true);
	});
});

// Last in the file: resetting modules invalidates the Durable Object the cases above use.
describe('tools/call with an authenticated key', () => {
	beforeEach(() => vi.resetModules());
	afterEach(() => vi.doUnmock('../src/mcp/dispatch'));

	async function harness(tier: McpApiKeyTier, keyHash: string) {
		const dispatchMcpMethod = vi.fn().mockResolvedValue({ kind: 'success', payload: { jsonrpc: '2.0', id: 1, result: {} }, headers: {} });
		vi.doMock('../src/mcp/dispatch', () => ({ dispatchMcpMethod }));
		const { executeMcpRequest } = await import('../src/mcp/execute');
		const limiter = await import('../src/lib/rate-limiter');
		limiter.resetAllRateLimits();
		limiter.resetConcurrencyLimits();
		const call = async (name: string, args: Record<string, unknown>) => {
			const options: ExecuteMcpRequestOptions = {
				body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } } as JsonRpcRequest,
				allowStreaming: false,
				batchMode: false,
				batchSize: 1,
				responseTransport: 'json',
				startTime: Date.now(),
				ip: '203.0.113.7',
				isAuthenticated: true,
				tierAuthResult: { authenticated: true, tier, keyHash },
				validateSession: false,
				serverVersion: '0.0.0',
			};
			const result = await executeMcpRequest(options);
			if (result.kind !== 'response') throw new Error('expected response');
			return { ...result, message: (result.payload as { error?: { message: string } }).error?.message };
		};
		/** Use up part of a counter directly, so a case can start near a limit. */
		const spend = (counter: string, limit: number, units: number) =>
			limiter.checkToolDailyRateLimit(keyHash, counter, limit, undefined, undefined, undefined, { units });
		return { call, spend, dispatchMcpMethod };
	}

	it('charges a batch of ten as ten on the per-tool limit and on the total', async () => {
		const { call } = await harness('developer', 'k-charge');
		const batch = await call('batch_scan', { domains: domains(10) });
		expect(batch.httpStatus).toBe(200);
		expect(batch.headers['x-quota-limit']).toBe('500');
		expect(batch.headers['x-quota-remaining']).toBe('490');
		expect(batch.headers['x-quota-total-remaining']).toBe('4990');

		const single = await call('scan_domain', { domain: 'example.com' });
		expect(single.headers['x-quota-remaining']).toBe('499');
		expect(single.headers['x-quota-total-remaining']).toBe('4989');
	});

	it('refuses a batch bigger than what is left without spending or scanning, and a smaller one still fits', async () => {
		const { call, spend, dispatchMcpMethod } = await harness('developer', 'k-partial');
		await spend('batch_scan', TIER_DAILY_LIMITS.developer, 496);

		for (let i = 0; i < 2; i++) {
			const refused = await call('batch_scan', { domains: domains(10) });
			expect(refused.httpStatus).toBe(429);
			expect(refused.message).toBe(
				'Rate limit exceeded. This call counts as 10 requests, one for each domain it can scan, and 4 of 500 are left today ' +
					'for batch_scan on the developer tier. Send fewer domains or wait for the daily reset.',
			);
			expect(refused.headers['x-quota-remaining']).toBe('4');
			expect(Number(refused.headers['retry-after'])).toBeGreaterThan(0);
		}
		expect(dispatchMcpMethod).not.toHaveBeenCalled();

		const fits = await call('batch_scan', { domains: domains(4) });
		expect(fits.httpStatus).toBe(200);
		expect(fits.headers['x-quota-remaining']).toBe('0');

		const spent = await call('batch_scan', { domains: domains(2) });
		expect(spent.message).toBe('Rate limit exceeded. developer tier is limited to 500 requests per day.');
	});

	it('a batch the total has no room for leaves the per-tool allowance untouched', async () => {
		const { call, spend } = await harness('developer', 'k-total');
		await spend(AGGREGATE_QUOTA_COUNTER, TIER_AGGREGATE_DAILY_LIMITS.developer, 4_997);

		const refused = await call('compare_domains', { domains: domains(5) });
		expect(refused.httpStatus).toBe(429);
		expect(refused.message).toContain('This call counts as 5 requests');
		expect(refused.message).toContain('3 of 5000 are left today across all tools');
		expect(refused.headers['x-quota-limit']).toBe('5000');
		expect(refused.headers['x-quota-remaining']).toBe('3');

		const fits = await call('compare_domains', { domains: domains(3) });
		expect(fits.httpStatus).toBe(200);
		expect(fits.headers['x-quota-remaining']).toBe('497');
		expect(fits.headers['x-quota-total-remaining']).toBe('0');
	});

	it('partner keys count each domain per tool and on the total; owner keys stay unlimited', async () => {
		const partner = await harness('partner', 'k-partner');
		const batch = await partner.call('batch_scan', { domains: domains(10) });
		expect(batch.headers['x-quota-remaining']).toBe(String(TIER_DAILY_LIMITS.partner - 10));
		expect(batch.headers['x-quota-total-remaining']).toBe(String(TIER_AGGREGATE_DAILY_LIMITS.partner - 10));

		vi.resetModules();
		const owner = await harness('owner', 'k-owner');
		const unlimited = await owner.call('batch_scan', { domains: domains(10) });
		expect(unlimited.httpStatus).toBe(200);
		expect(unlimited.headers['x-quota-remaining']).toBe('Infinity');
	});

	it('a partner key past its total is refused although scan_domain has per-tool allowance left', async () => {
		const { call, spend, dispatchMcpMethod } = await harness('partner', 'k-partner-total');
		await spend(AGGREGATE_QUOTA_COUNTER, TIER_AGGREGATE_DAILY_LIMITS.partner, TIER_AGGREGATE_DAILY_LIMITS.partner - 1);

		const last = await call('scan_domain', { domain: 'example.com' });
		expect(last.httpStatus).toBe(200);
		expect(last.headers['x-quota-total-remaining']).toBe('0');
		expect(Number(last.headers['x-quota-remaining'])).toBeGreaterThan(0);

		const refused = await call('scan_domain', { domain: 'example.org' });
		expect(refused.httpStatus).toBe(429);
		expect(refused.message).toBe('Rate limit exceeded. partner tier is limited to 100000 requests per day across all tools.');
		expect(refused.headers['x-quota-limit']).toBe('100000');
		expect(dispatchMcpMethod).toHaveBeenCalledTimes(1);
	});

	it.each(['free', 'agent'] as const)('a %s key is still refused before any counter', async (tier) => {
		const { call } = await harness(tier, `k-${tier}`);
		expect((await call('batch_scan', { domains: domains(2) })).httpStatus).toBe(403);
	});
});
