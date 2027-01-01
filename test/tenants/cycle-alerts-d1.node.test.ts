// SPDX-License-Identifier: BUSL-1.1

import { readFileSync, readdirSync } from 'node:fs';
import { URL } from 'node:url';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handleTenantCycleAlerts, handleTenantWeeklyRescan, weeklyTenantBatch } from '../../src/tenants/scheduled-handlers';
import { synchronizeCycleProgress } from '../../src/tenants/cycle-progress';
import * as log from '../../src/lib/log';
import { resetTenantResolverCache, resolveTenantUncached } from '../../src/tenants/tenant-resolver';
import type { TenantCycleAlert } from '../../src/schemas/tenant-alerts';
import type { DnsQueryFn } from '../../src/tenants/dns-fingerprint';
import { dnsQueryCacheKey } from '../../src/lib/dns-transport';
import type { ToolRuntimeOptions } from '../../src/handlers/tool-types';
import { emitScanCapture, makeScanDomainResult } from '../helpers/scan-capture';
import { computeScoringConfigHash } from '../../src/lib/scoring-version';
import { parseScoringConfigCached } from '../../src/lib/scoring-config';
import type { Finding } from '../../src/lib/scoring';

// SQ-496: the weekly-rescan coverage cases drive the REAL queue consumer, so only
// the scan engine itself is replaced: it reports a fixed graded result.
const handleToolsCallMock = vi.hoisted(() => vi.fn());
vi.mock('../../src/handlers/tools', () => ({ handleToolsCall: handleToolsCallMock }));
// The consumer's import graph reaches a Durable Object class; Node has no workerd runtime module.
vi.mock('cloudflare:workers', () => ({ DurableObject: class {} }));

let runtime: Miniflare;
let registry: D1Database;
let tenant: D1Database;
const ctx = { waitUntil: (_promise: Promise<unknown>) => undefined };

async function migrate(db: D1Database, kind: 'registry' | 'tenant') {
	const directory = new URL(`../../src/tenants/db/migrations/${kind}/`, import.meta.url);
	for (const file of readdirSync(directory)
		.filter((name) => name.endsWith('.sql'))
		.sort()) {
		await db.exec(
			readFileSync(new URL(file, directory), 'utf8')
				.replace(/--[^\n]*/g, '')
				.replace(/\s+/g, ' ')
				.trim(),
		);
	}
}

function environment() {
	return { TENANT_REGISTRY_DB: registry, TENANT_DB_TENANT_1: tenant, ALERT_WEBHOOK_URL: 'https://example.com/webhook' };
}

async function cycle(id: string, startedAt: number, expected: number, baseline: string | null = 'cycle-baseline') {
	await registry
		.prepare(
			'INSERT INTO tenant_cycles (id, super_tenant_id, sub_tenant_id, started_at, expected_total, baseline_cycle_id) VALUES (?, ?, ?, ?, ?, ?)',
		)
		.bind(id, 'super-1', 'tenant-1', startedAt, expected, baseline)
		.run();
}

async function scan(
	id: string,
	domain: string,
	cycleId: string,
	at: number,
	titles: string[],
	score: number | null = 70,
	expected = titles.length,
) {
	await tenant.prepare('INSERT OR IGNORE INTO domains (domain, source, added_at) VALUES (?, ?, ?)').bind(domain, 'seed', 1).run();
	await tenant
		.prepare('INSERT INTO scans (id, domain, scan_at, score, finding_count, cycle_id) VALUES (?, ?, ?, ?, ?, ?)')
		.bind(id, domain, at, score, expected, cycleId)
		.run();
	for (const [index, title] of titles.entries()) {
		await tenant
			.prepare('INSERT INTO findings (id, scan_id, domain, category, severity, title) VALUES (?, ?, ?, ?, ?, ?)')
			.bind(`${id}-${index}`, id, domain, 'spf', 'high', title)
			.run();
	}
}

beforeEach(async () => {
	runtime = new Miniflare(
		convertV4MiniflareOptions({
			modules: true,
			script: 'export default { fetch() { return new Response("ok") } }',
			d1Databases: { REGISTRY: `registry-${crypto.randomUUID()}`, TENANT: `tenant-${crypto.randomUUID()}` },
		}),
	);
	registry = (await runtime.getD1Database('REGISTRY')) as unknown as D1Database;
	tenant = (await runtime.getD1Database('TENANT')) as unknown as D1Database;
	await migrate(registry, 'registry');
	await migrate(tenant, 'tenant');
	await registry
		.prepare('INSERT INTO super_tenants (id, name, api_key_hash, d1_binding_prefix, created_at) VALUES (?, ?, ?, ?, ?)')
		.bind('super-1', 'Synthetic super tenant', 'synthetic-key-hash', 'TENANT_DB_', 1)
		.run();
	await registry
		.prepare('INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, ?, ?, ?, ?)')
		.bind('tenant-1', 'super-1', 'Synthetic tenant', 'synthetic-db', 1)
		.run();
});

afterEach(async () => {
	await runtime?.dispose();
});

it('retries an active tenant after its binding returns but retires disabled tenants', async () => {
	await cycle('unbound', 1, 0, null);
	const outcome = () => registry.prepare("SELECT alert_outcome FROM tenant_cycles WHERE id = 'unbound'").first('alert_outcome');
	const sweep = (bound: boolean) => handleTenantCycleAlerts(bound ? environment() : { TENANT_REGISTRY_DB: registry }, ctx, { now: () => 1000 });
	await sweep(false);
	expect(await outcome()).toBeNull();
	await sweep(true);
	expect(await outcome()).toBe('skipped_no_baseline');
	await cycle('disabled', 2, 0, null);
	await registry.prepare("UPDATE sub_tenants SET active = 0 WHERE id = 'tenant-1'").run();
	await sweep(true);
	expect(await registry.prepare("SELECT alert_outcome FROM tenant_cycles WHERE id = 'disabled'").first('alert_outcome'))
		.toBe('skipped_no_tenant_binding');
});

it('rotates past a full page of pending alerts even when the first page stays retryable', async () => {
	for (let i = 0; i < 101; i++) await cycle('pending-' + String(i).padStart(3, '0'), 1, 0, null);
	const tick = 15 * 60 * 1000;
	const sent = () => registry.prepare('SELECT id FROM tenant_cycles WHERE alert_sent_at IS NOT NULL ORDER BY id').all();
	await handleTenantCycleAlerts(environment(), ctx, { now: () => 2 * tick });
	expect((await sent()).results).toHaveLength(100);
	await registry.prepare('UPDATE tenant_cycles SET alert_sent_at = NULL, alert_outcome = NULL').run();
	await handleTenantCycleAlerts(environment(), ctx, { now: () => 3 * tick });
	expect((await sent()).results).toEqual([{ id: 'pending-100' }]);
});

describe('weekly rescan when the lookup of a tenant fails', () => {
	const DAY = 24 * 3600 * 1000;

	const ERROR_TEXT = 'D1_ERROR: near "FROM": SELECT d1_db_id, Bearer made-up-credential';

	/** The real registry, whose lookup row for `id`, or for every tenant, cannot be read the first `times` times. */
	function flakyRegistry(id: string | null, times: number) {
		let left = times;
		const prepare = (sql: string) => {
			const statement = registry.prepare(sql);
			if (!sql.includes('routing_mode, active FROM sub_tenants')) return statement;
			return {
				bind: (asked: string) => ({
					first: async () => {
						if ((id === null || asked === id) && left-- > 0) throw new Error(ERROR_TEXT);
						return statement.bind(asked).first();
					},
				}),
			};
		};
		return { prepare } as unknown as D1Database;
	}

	async function weekly(overrides: Record<string, unknown> = {}, at = DAY, alertStatus = 200) {
		const lines: string[] = [];
		for (const method of ['log', 'info', 'warn', 'error'] as const) {
			vi.spyOn(console, method).mockImplementation((...args: unknown[]) => void lines.push(args.map(String).join(' ')));
		}
		const alerts: string[] = [];
		vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
			alerts.push((JSON.parse(String(init?.body)) as { text: string }).text);
			return new Response('ok', { status: alertStatus });
		});
		const queued: string[] = [];
		const pauses: number[] = [];
		await handleTenantWeeklyRescan(
			{
				...environment(),
				BV_SCANNER_QUEUE: { send: async (message) => void queued.push(message.sub_tenant_id) },
				...overrides,
			},
			ctx,
			{
				now: () => at,
				dnsQuery: async () => ({ Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false, Question: [], Answer: [] }),
				sleep: async (ms) => void pauses.push(ms),
			},
		);
		vi.restoreAllMocks();
		const cycles = await registry.prepare('SELECT sub_tenant_id FROM tenant_cycles ORDER BY sub_tenant_id').all<{ sub_tenant_id: string }>();
		return { log: lines.join('\n'), alerts, queued, pauses, cycles: cycles.results.map((row) => row.sub_tenant_id) };
	}

	beforeEach(async () => {
		await tenant.prepare("INSERT INTO domains (domain, source, added_at) VALUES ('example.com', 'seed', 1)").run();
	});
	afterEach(() => vi.restoreAllMocks());

	async function addSecondTenant() {
		await registry
			.prepare('INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, ?, ?, ?, ?)')
			.bind('tenant-2', 'super-1', 'Second synthetic tenant', 'synthetic-db-2', 1)
			.run();
	}

	it.each([
		[1, [500]],
		[2, [500, 2000]],
	])('scans the tenant once when the lookup works after %i failures', async (times, pauses) => {
		const run = await weekly({ TENANT_REGISTRY_DB: flakyRegistry('tenant-1', times) });
		expect(run).toMatchObject({ cycles: ['tenant-1'], queued: ['tenant-1'], alerts: [], pauses });
		expect(run.log).not.toContain('lookup_failed');
	});

	it('creates no second cycle when the trigger is delivered again after a repeated lookup', async () => {
		await weekly({ TENANT_REGISTRY_DB: flakyRegistry('tenant-1', 1) });
		const again = await weekly({ TENANT_REGISTRY_DB: flakyRegistry('tenant-1', 1) }, DAY + 60_000);
		expect(again).toMatchObject({ cycles: ['tenant-1'], queued: [] });
	});

	it('logs an error, sends one alert and still scans the others when the lookup keeps failing', async () => {
		await addSecondTenant();
		const run = await weekly({ TENANT_REGISTRY_DB: flakyRegistry('tenant-1', Infinity), TENANT_DB_TENANT_2: tenant });
		expect(run).toMatchObject({ cycles: ['tenant-2'], queued: ['tenant-2'], pauses: [500, 2000] });
		expect(run.log).toMatch(/"severity":"error","error":"registry_read_failed".*tenant_weekly_rescan_lookup_failed/);
		expect(run.log).not.toContain('skipped_inactive');
		expect(run.alerts).toHaveLength(1);
		expect(run.alerts[0]).toContain('lookup failed for 1 of 2 tenants');
		expect(run.alerts[0]).toContain('sub_tenant_ids: tenant-1\n');
		expect(run.alerts[0]).toContain('reasons: registry_read_failed\n');
		for (const text of ['D1_ERROR', 'SELECT', 'd1_db_id', 'Bearer', 'made-up-credential']) {
			expect(run.alerts[0]).not.toContain(text);
			expect(run.log).not.toContain(text);
		}
	});

	it('does not repeat an id that is not a valid tenant id', async () => {
		await registry
			.prepare('INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, ?, ?, ?, ?)')
			.bind('Bearer made-up', 'super-1', 'Bad synthetic tenant', 'synthetic-db-3', 1)
			.run();
		// The log hides this field as a whole, so look at what it is given as well.
		const given: unknown[] = [];
		const { logError } = log;
		vi.spyOn(log, 'logError').mockImplementation((error, context) => {
			given.push(context?.details);
			logError(error, context);
		});
		const run = await weekly();
		expect(run.queued).toEqual(['tenant-1']);
		expect(given).toEqual([expect.objectContaining({ subTenantId: '(invalid id)' })]);
		expect(run.alerts[0]).toContain('sub_tenant_ids: (invalid id)\n');
		expect(run.log).toContain('tenant_weekly_rescan_lookup_failed');
		expect(run.alerts[0]).toContain('reasons: invalid_tenant_id\n');
		expect(run.alerts[0] + run.log).not.toContain('made-up');
	});

	it('shares the two pauses when all of 100 tenants fail, and sends one alert', async () => {
		await registry.prepare("UPDATE sub_tenants SET active = 0 WHERE id = 'tenant-1'").run();
		const add = registry.prepare("INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, 'super-1', 'Synthetic', 'synthetic', 1)");
		await registry.batch(Array.from({ length: 100 }, (_, i) => add.bind(`many-${i}`)));
		const run = await weekly({ TENANT_REGISTRY_DB: flakyRegistry(null, Infinity) });
		expect(run).toMatchObject({ cycles: [], queued: [], pauses: [500, 2000] });
		expect(run.alerts).toHaveLength(1);
		expect(run.alerts[0]).toContain('lookup failed for 100 of 100 tenants');
		expect(run.alerts[0]).toContain(' and 90 more\n');
		expect(run.log.match(/tenant_weekly_rescan_lookup_failed/g)).toHaveLength(100);
	});

	it('ends the lookups after 60 seconds when they hang, reports the rest as failed and scans what it found', async () => {
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
		try {
			const ids = ['works', ...Array.from({ length: 99 }, (_, i) => `hangs-${i}`)];
			const asked: string[] = [];
			const statement = (sql: string, id?: string) => ({
				all: async () => ({ success: true, results: ids.map((tenantId) => row(ids.length, tenantId)) }),
				first: () => {
					if (!sql.includes('routing_mode, active')) return Promise.resolve(null);
					asked.push(id!);
					return id === 'works' ? Promise.resolve({ active: 1, routing_mode: null }) : new Promise(() => {});
				},
			});
			const TENANT_REGISTRY_DB = { prepare: (sql: string) => ({ bind: (id: string) => statement(sql, id) }) } as unknown as D1Database;
			const dueQuery = vi.fn(() => ({ bind: () => ({ all: async () => ({ success: true, results: [] }) }) }));
			const started = Date.now();
			let alertedAfter = -1;
			let alert = '';
			vi.spyOn(console, 'log').mockImplementation(() => undefined);
			vi.spyOn(console, 'error').mockImplementation(() => undefined);
			vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
				alertedAfter = Date.now() - started;
				alert = String(init?.body);
				return new Response('ok');
			});
			const env = { TENANT_REGISTRY_DB, TENANT_DB_WORKS: { prepare: dueQuery }, ALERT_WEBHOOK_URL: 'https://example.com/webhook' };
			const run = handleTenantWeeklyRescan({ ...env, BV_SCANNER_QUEUE: { send: async () => undefined } }, ctx, { now: () => DAY });
			await vi.advanceTimersByTimeAsync(120_000);
			await run;
			expect(alertedAfter).toBe(60_000);
			expect(alert).toContain('lookup failed for 99 of 100 tenants');
			expect(alert).toContain('timed_out, not_reached');
			expect(new Set(asked).size).toBeLessThan(100);
			expect(dueQuery).toHaveBeenCalledOnce();
		} finally {
			vi.useRealTimers();
		}
	});

	const row = (total: unknown, id = 'tenant-1') => ({ id, super_tenant_id: 'super-1', total });
	const many = (total: number) => Array.from({ length: 100 }, (_, i) => row(total, `many-${i}`));
	const listed = (results: unknown[]) =>
		weeklyTenantBatch({ prepare: () => ({ bind: () => ({ all: async () => ({ success: true, results }) }) }) } as unknown as D1Database, DAY);

	it('accepts an empty list, and 100 different tenants out of 100 or more', async () => {
		for (const results of [[], many(100), many(101)]) expect(await listed(results)).toEqual(results);
	});

	it.each([
		['throws', () => Promise.reject(new Error(ERROR_TEXT))],
		['reports a failed result', async () => ({ success: false, results: [], error: ERROR_TEXT })],
		['gives no rows field', async () => ({ success: true })],
		['gives rows that are not a list', async () => ({ success: true, results: { ...row(1), length: 1 } })],
		['gives a text as its rows', async () => ({ success: true, results: 'tenant-1' })],
		['does not say exactly that it worked', async () => ({ success: 'true', results: [row(1)] })],
		['has an empty row', async () => ({ success: true, results: [row(2), null] })],
		['has a row whose id is not a text', async () => ({ success: true, results: [{ ...row(1), id: 7 }] })],
		['has a row without its parent', async () => ({ success: true, results: [{ id: 'tenant-1', total: 1 }] })],
		['is shorter than its total', async () => ({ success: true, results: [row(2)] })],
		['is longer than its total', async () => ({ success: true, results: [row(1), row(1, 'tenant-2')] })],
		['has no total', async () => ({ success: true, results: [row(undefined)] })],
		['has a total in one row only', async () => ({ success: true, results: [row(2), row(undefined, 'tenant-2')] })],
		['has two totals', async () => ({ success: true, results: [row(2), row(3, 'tenant-2')] })],
		['has a text as its total', async () => ({ success: true, results: [row('1')] })],
		['has zero as its total', async () => ({ success: true, results: [row(0)] })],
		['has a broken number as its total', async () => ({ success: true, results: [row(1.5)] })],
		['has 100 rows and an unsafe total', async () => ({ success: true, results: many(2 ** 53) })],
		['has 99 of 101 tenants', async () => ({ success: true, results: many(101).slice(1) })],
		['names a tenant twice', async () => ({ success: true, results: [row(2), row(2)] })],
	])('sends one alert without a count when the tenant list %s', async (_how, all) => {
		const run = await weekly({ TENANT_REGISTRY_DB: { prepare: () => ({ bind: () => ({ all }) }) } as unknown as D1Database });
		expect(run).toMatchObject({ cycles: [], queued: [], pauses: [] });
		expect(run.alerts).toHaveLength(1);
		expect(run.alerts[0]).toContain('Critical: Tenant weekly rescan did not start: the tenant list could not be read');
		expect(run.log).toContain('tenant_weekly_rescan_tenant_enum_failed');
		expect(run.alerts[0] + run.log).not.toMatch(/D1_ERROR|made-up-credential/);
	});

	it.each([
		['has no address', { ALERT_WEBHOOK_URL: undefined }, 200],
		['is refused', {}, 500],
		['is accepted', {}, 200],
	])('leaves a warning only when the alert was not sent: it %s', async (how, overrides, status) => {
		const run = await weekly({ TENANT_DB_TENANT_1: undefined, ...overrides }, DAY, status);
		const warned = /"severity":"warn".*tenant_weekly_rescan_alert_not_sent/.test(run.log);
		expect(warned).toBe(how !== 'is accepted');
	});

	it('gives the total beside each tenant, so that a short list can be told', async () => {
		expect(await weeklyTenantBatch(registry, DAY)).toEqual([{ id: 'tenant-1', super_tenant_id: 'super-1', total: 1 }]);
	});

	it('sends no alert for a week without tenants', async () => {
		await registry.prepare('UPDATE sub_tenants SET active = 0').run();
		expect(await weekly()).toMatchObject({ alerts: [], pauses: [], queued: [] });
	});

	it('names all failed tenants in one alert', async () => {
		await addSecondTenant();
		const run = await weekly({ TENANT_DB_TENANT_1: undefined });
		expect(run).toMatchObject({ cycles: [], queued: [] });
		expect(run.alerts).toHaveLength(1);
		expect(run.alerts[0]).toContain('sub_tenant_ids: tenant-1, tenant-2\n');
	});

	it('still scans the others when the alert cannot be sent', async () => {
		await addSecondTenant();
		const BV_WEB = { fetch: async () => Promise.reject(new Error('unreachable')) };
		const run = await weekly({ TENANT_DB_TENANT_2: tenant, TENANT_DB_TENANT_1: undefined, ALERT_WEBHOOK_URL: undefined, BV_WEB });
		expect(run).toMatchObject({ cycles: ['tenant-2'], queued: ['tenant-2'], alerts: [] });
		expect(run.log).toContain('tenant_weekly_rescan_lookup_failed');
		expect(run.log).toContain('tenant_weekly_rescan_alert_not_sent');
	});

	it.each([
		['inactive', { active: 0, routing_mode: null }],
		['gone', null],
	])('skips quietly and without a repeat when the tenant is %s by the time it is looked up', async (_why, row) => {
		const prepare = (sql: string) =>
			sql.includes('routing_mode, active FROM sub_tenants') ? { bind: () => ({ first: async () => row }) } : registry.prepare(sql);
		const run = await weekly({ TENANT_REGISTRY_DB: { prepare } as unknown as D1Database });
		expect(run).toMatchObject({ cycles: [], queued: [], alerts: [], pauses: [] });
		expect(run.log).toContain('tenant_weekly_rescan_skipped_inactive');
		expect(run.log).not.toContain('"severity":"error"');
	});
});

describe('Tenant cycle lifecycle against real D1', () => {
	it("never moves another tenant's cycle, even when a caller names its id", async () => {
		await registry
			.prepare('INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, ?, ?, ?, ?)')
			.bind('tenant-2', 'super-1', 'Synthetic tenant 2', 'synthetic-db-2', 1)
			.run();
		await cycle('cycle-of-tenant-1', 1000, 2, null);
		// tenant-2 scanned two of its own domains under tenant-1's cycle id.
		await scan('scan-x', 'x.example.net', 'cycle-of-tenant-1', 1001, []);
		await scan('scan-y', 'y.example.net', 'cycle-of-tenant-1', 1001, []);
		const handle = (await resolveTenantUncached(environment(), 'tenant-1')).db;
		const completed = async () =>
			(
				await registry
					.prepare('SELECT completed_total FROM tenant_cycles WHERE id = ?')
					.bind('cycle-of-tenant-1')
					.first<{ completed_total: number }>()
			)?.completed_total;

		await synchronizeCycleProgress(registry, handle, 'tenant-2', 'cycle-of-tenant-1');
		expect(await completed()).toBe(0);
		// Control: the owner's own sync does move it.
		await synchronizeCycleProgress(registry, handle, 'tenant-1', 'cycle-of-tenant-1');
		expect(await completed()).toBe(2);
	});

	it('persists the full cycle before immediate completions and does not double-count replay', async () => {
		for (const domain of ['a.example.com', 'b.example.com']) {
			await tenant.prepare('INSERT INTO domains (domain, source, added_at) VALUES (?, ?, ?)').bind(domain, 'seed', 1).run();
		}
		const env = environment();
		const handle = (await resolveTenantUncached(env, 'tenant-1')).db;
		const expectedCounts: number[] = [];
		await handleTenantWeeklyRescan(
			{
				...env,
				BV_SCANNER_QUEUE: {
					send: async (message) => {
						const persisted = await registry
							.prepare('SELECT expected_total FROM tenant_cycles WHERE id = ?')
							.bind(message.cycle_id)
							.first<{ expected_total: number }>();
						expectedCounts.push(persisted?.expected_total ?? -1);
						await scan(`scan-${message.domain}`, message.domain, message.cycle_id, 1001, []);
						await synchronizeCycleProgress(registry, handle, 'tenant-1', message.cycle_id);
						await synchronizeCycleProgress(registry, handle, 'tenant-1', message.cycle_id);
					},
				},
			},
			ctx,
			{
				now: () => 1000,
				newCycleId: () => 'cycle-fast',
				dnsQuery: async () => ({ Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false, Question: [], Answer: [] }),
			},
		);
		expect(expectedCounts).toEqual([2, 2]);
		expect(
			await registry.prepare('SELECT expected_total, completed_total FROM tenant_cycles WHERE id = ?').bind('cycle-fast').first(),
		).toEqual({ expected_total: 2, completed_total: 2 });
	});

	it('compares only measured domains with their latest complete pre-cycle observations', async () => {
		await cycle('cycle-current', 1000, 4);
		await scan('a-old', 'a.example.com', 'cycle-baseline', 100, ['Old finding']);
		await scan('a-latest', 'a.example.com', 'cycle-intermediate', 500, ['Current finding']);
		await scan('a-failed', 'a.example.com', 'cycle-failed', 700, ['Failure'], null);
		await scan('a-partial', 'a.example.com', 'cycle-partial', 800, ['Partial finding'], 70, 2);
		await scan('a-future', 'a.example.com', 'cycle-future', 2000, ['Future finding']);
		await scan('a-current', 'a.example.com', 'cycle-current', 1001, ['Current finding']);
		await scan('b-old', 'b.example.com', 'cycle-baseline', 100, ['Unscanned finding']);
		await scan('c-old', 'c.example.com', 'cycle-baseline', 100, ['Resolved finding']);
		await scan('c-current', 'c.example.com', 'cycle-current', 1001, []);
		await scan('d-old', 'd.example.com', 'cycle-baseline', 100, ['Unmeasured finding']);
		await scan('d-current', 'd.example.com', 'cycle-current', 1001, ['queue_dlq'], null);
		await tenant.prepare('UPDATE findings SET category = ? WHERE scan_id = ?').bind('queue', 'd-current').run();
		await scan('e-old', 'e.example.com', 'cycle-baseline', 100, ['Incomplete finding']);
		await scan('e-current', 'e.example.com', 'cycle-current', 1001, [], 70, 1);
		// Exercise the read predicates independently of progress; an already-settled
		// legacy cycle may contain an incomplete row, which must still be excluded.
		await registry.prepare('UPDATE tenant_cycles SET completed_total = 4 WHERE id = ?').bind('cycle-current').run();
		const alerts: TenantCycleAlert[] = [];
		await handleTenantCycleAlerts(environment(), ctx, {
			now: () => 3000,
			sendAlert: async (payload) => {
				alerts.push(payload);
				return { delivered: true };
			},
		});
		expect(alerts).toHaveLength(1);
		expect(alerts[0].highlights).toEqual([
			expect.objectContaining({ domain: 'c.example.com', title: 'Resolved finding', delta: 'lost' }),
			expect.objectContaining({ domain: 'd.example.com', title: 'queue_dlq', delta: 'gained' }),
		]);
	});

	describe('checks that did not complete in a compared week', () => {
		type Row = [category: string, severity: string, title: string];
		const spf: Row = ['spf', 'info', 'SPF record configured'];
		const dmarc: Row[] = [
			['dmarc', 'high', 'DMARC policy set to none'],
			['dmarc', 'medium', 'No aggregate reporting'],
			['bimi', 'low', 'No BIMI record (DMARC not enforcing)'],
		];
		// BIMI errors out or is reworded when the DMARC lookup fails.
		const bimiReworded: Row = ['bimi', 'low', 'No BIMI record found'];

		/** Store one scan with the given findings; `unmeasured` undefined models a row written before the field existed. */
		async function week(n: number, rows: Row[], unmeasured?: string[], resultJson?: string) {
			await scan(`w${n}`, 'a.example.com', `cycle-${n}`, n * 1000 + 1, [], 70, rows.length);
			for (const [index, [category, severity, title]] of rows.entries()) {
				await tenant
					.prepare('INSERT INTO findings (id, scan_id, domain, category, severity, title) VALUES (?, ?, ?, ?, ?, ?)')
					.bind(`w${n}-${index}`, `w${n}`, 'a.example.com', category, severity, title)
					.run();
			}
			const json =
				resultJson ?? JSON.stringify({ score: 70, grade: 'C', maturityStage: 1, findings: [], ...(unmeasured && { unmeasured }) });
			await tenant.prepare('UPDATE scans SET result_json = ? WHERE id = ?').bind(json, `w${n}`).run();
		}

		/** Run the alert sweep for week `n` and return what was sent, as `delta category title`. */
		async function alertFor(n: number, overlap = false): Promise<string[]> {
			await cycle(`cycle-${n}`, n * 1000, 1);
			const sent: string[] = [];
			const sweep = () => handleTenantCycleAlerts(environment(), ctx, {
				now: () => n * 1000 + 500,
				sendAlert: async (payload) => {
					expect(payload.totals.deltas).toBe(payload.highlights.length);
					sent.push(...payload.highlights.map((h) => `${h.delta} ${h.category} ${h.title}`));
					return { delivered: true };
				},
			});
			await Promise.all(overlap ? [sweep(), sweep()] : [sweep()]);
			const row = await registry.prepare('SELECT alert_outcome FROM tenant_cycles WHERE id = ?').bind(`cycle-${n}`).first();
			expect(row).toEqual({ alert_outcome: sent.length > 0 ? 'sent' : 'no_diff' });
			return sent;
		}

		it('records known policy changes separately from measured findings', async () => {
			const policy = (scoringModelVersion: string, scoringConfigHash: string) =>
				JSON.stringify({ score: 70, grade: 'C', scoringModelVersion, scoringConfigHash });
			await week(1, [spf]);
			await week(2, [spf], [], policy('v1', 'first'));
			await week(3, [spf], [], policy('v2', 'first'));
			await week(4, [spf, dmarc[0]], [], policy('v2', 'second'));
			const logs = vi.spyOn(console, 'log');
			try {
				expect(await alertFor(2)).toEqual([]);
				expect(await alertFor(3, true)).toEqual([]);
				expect(await alertFor(4, true)).toEqual(['gained dmarc DMARC policy set to none']);
				const shifts = logs.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('tenant_alert_scoring_change'));
				expect(shifts.map((line) => JSON.parse(line).details)).toEqual([
					{ message: 'tenant_alert_scoring_change', cycleId: 'cycle-3', modelChanges: 1, configChanges: 0 },
					{ message: 'tenant_alert_scoring_change', cycleId: 'cycle-4', modelChanges: 0, configChanges: 1 },
				]);
				expect(shifts.join('')).not.toContain('a.example.com');
			} finally {
				logs.mockRestore();
			}
		});

		it('sends nothing over four weeks of unchanged DNS when the DMARC lookup fails in week 3', async () => {
			await week(1, [spf, ...dmarc], []);
			await week(2, [spf, ...dmarc], []);
			await week(3, [spf, bimiReworded], ['dmarc']);
			await week(4, [spf, ...dmarc], []);
			expect(await alertFor(2)).toEqual([]);
			expect(await alertFor(3)).toEqual([]);
			expect(await alertFor(4)).toEqual([]);
		});

		it('still sends a real change in another check, in the failed week and the week after', async () => {
			await week(1, [spf, ...dmarc], []);
			await week(2, [['spf', 'critical', 'Permissive SPF: +all']], ['dmarc', 'bimi']);
			await week(3, [['spf', 'critical', 'No SPF record found'], ...dmarc], []);
			expect(await alertFor(2)).toEqual(['gained spf Permissive SPF: +all']);
			// The plain SPF finding rests on the DMARC policy too, so its loss waits for week 3.
			expect(await alertFor(3)).toEqual([
				'gained spf No SPF record found',
				'lost spf Permissive SPF: +all',
				'lost spf SPF record configured',
			]);
		});

		const noDmarc: Row[] = [['dmarc', 'high', 'No DMARC record found'], bimiReworded];
		const dmarcRemoved = [
			'lost dmarc DMARC policy set to none',
			'gained dmarc No DMARC record found',
			'lost dmarc No aggregate reporting',
			'lost bimi No BIMI record (DMARC not enforcing)',
			'gained bimi No BIMI record found',
		].sort();

		it('sends a real change once, in the first week that measures the check again', async () => {
			await week(1, [spf, ...dmarc], []);
			await week(2, [spf, bimiReworded], ['dmarc']);
			await week(3, [spf, ...noDmarc], []);
			await week(4, [spf, ...noDmarc], []);
			expect(await alertFor(2)).toEqual([]);
			expect((await alertFor(3)).sort()).toEqual(dmarcRemoved);
			expect(await alertFor(4)).toEqual([]);
		});

		it('looks back past several failed weeks, each with its own failed checks', async () => {
			await week(1, [spf, ...dmarc], []);
			await week(2, [spf, bimiReworded], ['dmarc']);
			await week(3, [spf], ['dmarc', 'bimi']);
			await scan('w3-ungraded', 'a.example.com', 'cycle-ungraded', 3500, ['Failure'], null);
			await week(4, [spf, dmarc[0], dmarc[1]], ['bimi']);
			await week(5, [spf, ...noDmarc], []);
			for (const n of [2, 3, 4]) expect(await alertFor(n)).toEqual([]);
			expect((await alertFor(5)).sort()).toEqual(dmarcRemoved);
		});

		it('sends nothing for a check that no earlier scan measured', async () => {
			await week(1, [spf], ['dmarc', 'bimi']);
			await week(2, [spf, ...dmarc], []);
			expect(await alertFor(2)).toEqual([]);
		});

		describe('SPF that no earlier week read in full', () => {
			const softFail: Row = ['spf', 'low', 'SPF soft fail (~all)'];
			const open: Row = ['spf', 'critical', 'Permissive SPF: +all'];
			const broad: Row = ['spf', 'high', 'Overly broad IP range'];

			it('sends a serious problem once, in the first week that sees it', async () => {
				await week(1, [softFail], ['spf']);
				await week(2, [softFail], ['spf']);
				await week(3, [softFail, open], []);
				await week(4, [softFail, open], []);
				await week(5, [softFail], ['spf']);
				await week(6, [softFail, open], []);
				expect(await alertFor(2)).toEqual([]);
				expect(await alertFor(3)).toEqual(['gained spf Permissive SPF: +all']);
				for (const n of [4, 5, 6]) expect(await alertFor(n)).toEqual([]);
			});

			it('sends one entry for each kind of serious problem, and none for lesser ones', async () => {
				await week(1, [softFail], ['spf']);
				await week(2, [softFail, open, broad, broad, broad, ['spf', 'medium', "No 'all' mechanism"], spf], []);
				expect(await alertFor(2)).toEqual(['gained spf Permissive SPF: +all', 'gained spf Overly broad IP range']);
				await week(3, [softFail], ['spf']);
				await tenant.prepare("DELETE FROM findings WHERE scan_id = 'w2'").run();
				await tenant.prepare("DELETE FROM scans WHERE id = 'w2'").run();
				await week(4, [softFail, broad, broad], ['spf']);
				expect(await alertFor(4)).toEqual(['gained spf Overly broad IP range']);
			});

			it('does not repeat a problem that an incomplete week already showed', async () => {
				await week(1, [softFail], ['spf']);
				await week(2, [softFail, open], ['spf']);
				await week(3, [softFail, open], []);
				expect(await alertFor(2)).toEqual(['gained spf Permissive SPF: +all']);
				expect(await alertFor(3)).toEqual([]);
			});
		});

		it('keeps a website step down to HTTP through weeks that did not see where the redirect ends', async () => {
			const down: Row = ['ssl', 'critical', 'HTTPS redirects to HTTP'];
			const unseen: Row = ['ssl', 'info', 'HTTPS redirect chain not assessable'];
			const clear: Row = ['ssl', 'info', 'HTTPS and HSTS properly configured'];
			await week(1, [down], []);
			await week(2, [unseen], ['ssl']);
			await week(3, [unseen], ['ssl']);
			await week(4, [down], []);
			await week(5, [unseen], ['ssl']);
			await week(6, [clear], []);
			for (const n of [2, 3, 4, 5]) expect(await alertFor(n)).toEqual([]);
			expect(await alertFor(6)).toContain('lost ssl HTTPS redirects to HTTP');
		});

		it('sends nothing for a scan whose findings were not all stored, also after a failed week', async () => {
			await week(1, [spf, ...dmarc], []);
			await week(2, [spf], ['dmarc']);
			await week(3, [spf], []);
			await tenant.prepare("UPDATE scans SET finding_count = 9 WHERE id = 'w3'").run();
			await cycle('cycle-3', 3000, 1);
			await registry.prepare("UPDATE tenant_cycles SET completed_total = 1 WHERE id = 'cycle-3'").run();
			await handleTenantCycleAlerts(environment(), ctx, {
				now: () => 3500,
				sendAlert: async () => expect.unreachable('no alert expected'),
			});
			expect(await registry.prepare("SELECT alert_outcome FROM tenant_cycles WHERE id = 'cycle-3'").first()).toEqual({
				alert_outcome: 'no_diff',
			});
		});

		describe('a takeover sweep that missed names', () => {
			const partial = ['subdomain_takeover'];
			const dangling: Row = ['subdomain_takeover', 'high', 'Dangling CNAME: shop.a.example.com'];
			const clean: Row = ['subdomain_takeover', 'info', 'No dangling aliases among 115 names'];
			const missed = (n: number): Row => ['subdomain_takeover', 'info', `${n} of 115 names were not checked`];

			it('reports neither the note about missed names nor a finding whose own lookup failed', async () => {
				await week(1, [spf, dangling], []);
				await week(2, [spf, missed(1)], partial);
				await week(3, [spf, dangling, missed(4)], partial);
				await week(4, [spf, dangling], []);
				for (const n of [2, 3, 4]) expect(await alertFor(n)).toEqual([]);
			});

			it('sends a dangling alias it did see, once, and its repair when a full sweep confirms it', async () => {
				await week(1, [spf, clean], []);
				await week(2, [spf, dangling, missed(1)], partial);
				await week(3, [spf, dangling, missed(2)], partial);
				await week(4, [spf, missed(3)], partial);
				await week(5, [spf, clean], []);
				expect(await alertFor(2)).toEqual(['gained subdomain_takeover Dangling CNAME: shop.a.example.com']);
				expect(await alertFor(3)).toEqual([]);
				expect(await alertFor(4)).toEqual([]);
				expect(await alertFor(5)).toEqual(['lost subdomain_takeover Dangling CNAME: shop.a.example.com']);
			});

			it('does not report a second alias under the same title that one partial sweep missed', async () => {
				const signal: Row = ['subdomain_takeover', 'high', 'Subdomain possible takeover signal (Heroku)'];
				await week(1, [spf, signal, signal], []);
				await week(2, [spf, signal, missed(1)], partial);
				await week(3, [spf, signal, signal, missed(2)], partial);
				await week(4, [spf, signal, signal], []);
				for (const n of [2, 3, 4]) expect(await alertFor(n)).toEqual([]);
			});

			it('still sends a dangling alias for a domain whose sweep misses a name every week', async () => {
				await week(1, [spf, missed(1)], partial);
				await week(2, [spf, dangling, missed(1)], partial);
				await week(3, [spf, dangling, missed(1)], partial);
				expect(await alertFor(2)).toEqual(['gained subdomain_takeover Dangling CNAME: shop.a.example.com']);
				expect(await alertFor(3)).toEqual([]);
			});
		});

		it('honours the list of a compared week that stored no findings at all', async () => {
			await week(1, dmarc, []);
			await week(2, [], ['dmarc']);
			await week(3, dmarc, []);
			expect(await alertFor(2)).toEqual([]);
			expect(await alertFor(3)).toEqual([]);
		});

		it('compares scans stored before the list existed, and rows without a readable copy, as before', async () => {
			await week(1, [spf]);
			await week(2, [spf, dmarc[0]]);
			await week(3, [spf], undefined, 'not json');
			await week(4, [spf, dmarc[0]], []);
			expect(await alertFor(2)).toEqual(['gained dmarc DMARC policy set to none']);
			expect(await alertFor(3)).toEqual(['lost dmarc DMARC policy set to none']);
			expect(await alertFor(4)).toEqual(['gained dmarc DMARC policy set to none']);
		});
	});

	it('recovers lost registry progress without counting incomplete writes or duplicating completions', async () => {
		await cycle('cycle-recover', 1000, 3, null);
		await scan('complete', 'a.example.com', 'cycle-recover', 1001, ['Measured finding']);
		await scan('dlq', 'b.example.com', 'cycle-recover', 1001, ['queue_dlq'], null);
		await scan('partial', 'c.example.com', 'cycle-recover', 1001, [], 70, 1);
		await handleTenantCycleAlerts(environment(), ctx, { now: () => 2000 });
		expect(
			await registry.prepare('SELECT completed_total, alert_sent_at FROM tenant_cycles WHERE id = ?').bind('cycle-recover').first(),
		).toEqual({ completed_total: 2, alert_sent_at: null });
		await tenant
			.prepare('INSERT INTO findings (id, scan_id, domain, category, severity, title) VALUES (?, ?, ?, ?, ?, ?)')
			.bind('repaired', 'partial', 'c.example.com', 'spf', 'high', 'Measured finding')
			.run();
		await handleTenantCycleAlerts(environment(), ctx, { now: () => 3000 });
		await handleTenantCycleAlerts(environment(), ctx, { now: () => 4000 });
		expect(
			await registry.prepare('SELECT completed_total, alert_sent_at FROM tenant_cycles WHERE id = ?').bind('cycle-recover').first(),
		).toEqual({ completed_total: 3, alert_sent_at: 3000 });
	});

	// SQ-167: the prod tenant DB lacked idx_findings_scan_id (migration 0002). The
	// per-message completion count then did a full `findings` scan per cycle scan,
	// 9.0 s / 24M rows at 240 scans, and the weekly cycle stalled at 240/500.
	it('keeps every per-scan findings access index-bounded when idx_findings_scan_id is missing', async () => {
		await tenant.exec('DROP INDEX idx_findings_scan_id');
		await cycle('cycle-current', 10_000, 2);
		await scan('a-old', 'a.example.com', 'cycle-baseline', 100, ['Old finding']);
		await scan('a-current', 'a.example.com', 'cycle-current', 10_001, ['Current finding']);
		await scan('b-current', 'b.example.com', 'cycle-current', 10_001, []);
		// An unmeasured check in the latest earlier scan makes the sweep read the one before it too.
		await scan('a-older', 'a.example.com', 'cycle-older', 50, ['Old finding']);
		await tenant.prepare('UPDATE scans SET result_json = ? WHERE id = ?').bind('{"unmeasured":["dmarc"]}', 'a-old').run();

		const statements: string[] = [];
		const recordingTenant = {
			prepare(sql: string) {
				statements.push(sql);
				return tenant.prepare(sql);
			},
		} as unknown as D1Database;
		// Built once as a variable (not an inline literal) so the extra tenant binding is
		// not rejected by TypeScript's excess-property check on ResolverEnv / TenantScheduledEnv.
		const recordingEnv = { ...environment(), TENANT_DB_TENANT_1: recordingTenant };
		await synchronizeCycleProgress(registry, (await resolveTenantUncached(recordingEnv, 'tenant-1')).db, 'tenant-1', 'cycle-current');
		await handleTenantCycleAlerts(recordingEnv, ctx, {
			now: () => 20_000,
			sendAlert: async () => ({ delivered: true }),
		});
		expect(
			await registry.prepare('SELECT completed_total, alert_outcome FROM tenant_cycles WHERE id = ?').bind('cycle-current').first(),
		).toEqual({ completed_total: 2, alert_outcome: 'sent' });

		const findingsStatements = [...new Set(statements.filter((sql) => /\bfindings\s+\w+/.test(sql)))];
		// Completion count, current-cycle findings, baseline findings, unmeasured checks, and the two look-back reads.
		expect(findingsStatements).toHaveLength(6);
		for (const sql of findingsStatements) {
			const aliases = [...sql.matchAll(/\bfindings\s+(?!WHERE\b)(\w+)/g)].map((m) => m[1]);
			const placeholders = (sql.match(/\?/g) ?? []).length;
			const plan = await tenant
				.prepare(`EXPLAIN QUERY PLAN ${sql}`)
				.bind(...Array<null>(placeholders).fill(null))
				.all<{ detail: string }>();
			const fullScans = plan.results.map((row) => row.detail).filter((detail) => aliases.some((alias) => detail === `SCAN ${alias}`));
			expect({ sql: sql.replace(/\s+/g, ' ').trim(), fullScans }).toEqual({ sql: sql.replace(/\s+/g, ' ').trim(), fullScans: [] });
		}
	});

	it('settles a stalled cycle as partial once and raises one operator alert', async () => {
		const operatorAlerts: string[] = [];
		vi.stubGlobal('fetch', async (_url: string, init?: RequestInit) => {
			operatorAlerts.push(String(init?.body ?? ''));
			return new Response('ok');
		});
		try {
			const startedAt = 1_000_000;
			const sixHours = 6 * 3600 * 1000;
			await cycle('cycle-stalled', startedAt, 3);
			await scan('a-old', 'a.example.com', 'cycle-baseline', 100, ['Old finding']);
			await scan('a-current', 'a.example.com', 'cycle-stalled', startedAt + 1, ['Old finding']);
			const tenantAlerts: TenantCycleAlert[] = [];
			const sweep = (now: number) =>
				handleTenantCycleAlerts(environment(), ctx, {
					now: () => now,
					sendAlert: async (payload) => {
						tenantAlerts.push(payload);
						return { delivered: true };
					},
				});
			const row = () =>
				registry
					.prepare('SELECT completed_total, errored_total, alert_sent_at, alert_outcome FROM tenant_cycles WHERE id = ?')
					.bind('cycle-stalled')
					.first();

			// Before the deadline a short cycle is only reconciled, never settled.
			await sweep(startedAt + sixHours);
			expect(await row()).toEqual({ completed_total: 1, errored_total: 0, alert_sent_at: null, alert_outcome: null });
			expect(operatorAlerts).toHaveLength(0);

			// Past the deadline the missing domains become errored and the cycle settles.
			await sweep(startedAt + sixHours + 1);
			expect(await row()).toEqual({
				completed_total: 1,
				errored_total: 2,
				alert_sent_at: startedAt + sixHours + 1,
				alert_outcome: 'no_diff',
			});
			expect(operatorAlerts).toHaveLength(1);
			expect(operatorAlerts[0]).toContain('settled partial: 2 of 3 domains never completed');
			expect(operatorAlerts[0]).toContain('cycle_id: cycle-stalled');
			expect(tenantAlerts).toHaveLength(0);

			// A settled cycle is never re-settled or re-alerted.
			await sweep(startedAt + 2 * sixHours);
			expect(operatorAlerts).toHaveLength(1);
		} finally {
			vi.unstubAllGlobals();
		}
	});

	describe('retry budget (SQ-501)', () => {
		const startedAt = 1_000_000;
		const budget = 7 * 24 * 3600 * 1000;

		function captureOperatorAlerts(): string[] {
			const bodies: string[] = [];
			vi.stubGlobal('fetch', async (_url: string, init?: RequestInit) => {
				bodies.push(String(init?.body ?? ''));
				return new Response('ok');
			});
			return bodies;
		}
		const cycleRow = (id: string) =>
			registry.prepare('SELECT alert_sent_at, alert_outcome FROM tenant_cycles WHERE id = ?').bind(id).first();

		it('abandons a cycle whose tenant stays unreconcilable past the budget, with one extra operator alert', async () => {
			const operatorAlerts = captureOperatorAlerts();
			try {
				// 'tenant-2' is registered but has no TENANT_DB_TENANT_2 binding, so every reconcile throws `Tenant not found`.
				await registry
					.prepare('INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, ?, ?, ?, ?)')
					.bind('tenant-2', 'super-1', 'Unbound tenant', 'unbound-db', 1)
					.run();
				await registry
					.prepare('INSERT INTO tenant_cycles (id, super_tenant_id, sub_tenant_id, started_at, expected_total) VALUES (?, ?, ?, ?, ?)')
					.bind('cycle-unbound', 'super-1', 'tenant-2', startedAt, 3)
					.run();
				const sweep = (now: number) => handleTenantCycleAlerts(environment(), ctx, { now: () => now });

				// Exactly at the budget it is still retryable: escalated once, not abandoned.
				await sweep(startedAt + budget);
				expect(await cycleRow('cycle-unbound')).toEqual({ alert_sent_at: null, alert_outcome: 'unreconcilable' });
				expect(operatorAlerts).toHaveLength(1);
				expect(operatorAlerts[0]).toContain('unreconcilable');

				// One tick past the budget it is stamped terminal and raises exactly one more alert.
				await sweep(startedAt + budget + 1);
				expect(await cycleRow('cycle-unbound')).toEqual({ alert_sent_at: startedAt + budget + 1, alert_outcome: 'abandoned_retry_budget' });
				expect(operatorAlerts).toHaveLength(2);
				expect(operatorAlerts[1]).toContain('abandoned after retry budget');
				expect(operatorAlerts[1]).toContain('cycle_id: cycle-unbound');

				// It has left the reconcile loop: no further reads, no further alerts.
				await sweep(startedAt + budget + 2);
				expect(operatorAlerts).toHaveLength(2);
			} finally {
				vi.unstubAllGlobals();
			}
		});

		it('abandons a settled cycle whose findings read keeps failing past the budget, and never earlier', async () => {
			const operatorAlerts = captureOperatorAlerts();
			try {
				await cycle('cycle-pending', startedAt, 1);
				await registry.prepare('UPDATE tenant_cycles SET completed_total = 1 WHERE id = ?').bind('cycle-pending').run();
				const failingTenant = new Proxy(tenant, {
					get(target, prop) {
						if (prop === 'prepare') {
							return (sql: string) => {
								if (/\bFROM findings\b/i.test(sql)) throw new Error('simulated tenant D1 read failure');
								return target.prepare(sql);
							};
						}
						const value = Reflect.get(target, prop, target);
						return typeof value === 'function' ? value.bind(target) : value;
					},
				});
				const env = { ...environment(), TENANT_DB_TENANT_1: failingTenant };
				const sweep = (now: number) => handleTenantCycleAlerts(env, ctx, { now: () => now, sendAlert: async () => ({ delivered: true }) });

				// Within the budget the cycle stays retryable and silent.
				await sweep(startedAt + budget);
				expect(await cycleRow('cycle-pending')).toEqual({ alert_sent_at: null, alert_outcome: null });
				expect(operatorAlerts).toHaveLength(0);

				// Past the budget it is abandoned once.
				await sweep(startedAt + budget + 1);
				expect(await cycleRow('cycle-pending')).toEqual({ alert_sent_at: startedAt + budget + 1, alert_outcome: 'abandoned_retry_budget' });
				expect(operatorAlerts).toHaveLength(1);
				expect(operatorAlerts[0]).toContain('cycle_id: cycle-pending');

				await sweep(startedAt + budget + 2);
				expect(operatorAlerts).toHaveLength(1);
			} finally {
				vi.unstubAllGlobals();
			}
		});
	});
});

describe('Cycle progress from queue consumers running side by side, against real D1', () => {
	const DOMAINS = Array.from({ length: 60 }, (_, i) => `d${i}.example.com`);

	beforeEach(async () => {
		resetTenantResolverCache();
		handleToolsCallMock.mockReset();
		handleToolsCallMock.mockImplementation(async (call: { arguments: { domain: string } }, _kv: unknown, options: unknown) => {
			emitScanCapture(options, call.arguments.domain, {
				score: 90,
				grade: 'A',
				findings: [{ category: 'spf', severity: 'low', title: 'spf_soft', detail: '~all' }],
			});
			return { isError: false, content: [] };
		});
		await tenant.batch(
			DOMAINS.map((domain) => tenant.prepare('INSERT INTO domains (domain, source, added_at) VALUES (?, ?, ?)').bind(domain, 'seed', 1)),
		);
		await cycle('cycle-wide', 1000, 60, null);
	});

	/** The tenant database, counting full recounts. `beforeFindings` can hold one domain's findings write. */
	function watched(beforeFindings: (domain: string) => Promise<void> = async () => undefined) {
		let recounts = 0;
		const findingsDomains = new WeakMap<object, string>();
		const db = {
			prepare(sql: string) {
				if (sql.includes('AS completed_total')) recounts += 1;
				const statement = tenant.prepare(sql);
				if (!sql.startsWith('INSERT INTO findings')) return statement;
				return {
					bind: (...binds: unknown[]) => {
						const bound = statement.bind(...binds);
						findingsDomains.set(bound, binds[2] as string);
						return bound;
					},
				};
			},
			// One statement at a time, as the backends without a batch save, so another scan can land in between.
			async batch(statements: D1PreparedStatement[]) {
				const results: D1Result[] = [];
				for (const statement of statements) {
					const domain = findingsDomains.get(statement);
					if (domain) await beforeFindings(domain);
					results.push(await statement.run());
				}
				return results;
			},
		};
		return { env: { ...environment(), TENANT_DB_TENANT_1: db }, recounts: () => recounts };
	}

	async function consume(env: unknown, domain: string) {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const message = { cycle_id: 'cycle-wide', sub_tenant_id: 'tenant-1', domain, force_refresh: true };
		expect(await processScanMessage(message, 1, env as never, ctx)).toBe('ack');
	}

	const completedTotal = async () =>
		(await registry.prepare("SELECT completed_total FROM tenant_cycles WHERE id = 'cycle-wide'").first<{ completed_total: number }>())
			?.completed_total;

	it('recounts far less often than it consumes and ends exactly at the expected total', async () => {
		const { env, recounts } = watched();
		for (let i = 0; i < DOMAINS.length; i += 8) {
			await Promise.all(DOMAINS.slice(i, i + 8).map((domain) => consume(env, domain)));
		}
		expect(await completedTotal()).toBe(60);
		expect(recounts()).toBeGreaterThan(0);
		expect(recounts()).toBeLessThanOrEqual(20);
	});

	it('still reaches the total when the last two scans finish together', async () => {
		let release!: () => void;
		const held = new Promise<void>((resolve) => (release = resolve));
		let waiting!: () => void;
		const isWaiting = new Promise<void>((resolve) => (waiting = resolve));
		const { env } = watched(async (domain) => {
			if (domain !== DOMAINS[59]) return;
			waiting();
			await held;
		});
		for (const domain of DOMAINS.slice(0, 58)) await consume(env, domain);

		// The last scan has its row but not yet its findings when the one before it recounts.
		const last = consume(env, DOMAINS[59]);
		await isWaiting;
		await consume(env, DOMAINS[58]);
		expect(await completedTotal()).toBe(59);
		release();
		await last;
		expect(await completedTotal()).toBe(60);
	});

	it('counts errored domains as never arriving, so the rest still settle the total', async () => {
		await registry.prepare("UPDATE tenant_cycles SET errored_total = 57 WHERE id = 'cycle-wide'").run();
		const { env } = watched();
		for (const domain of DOMAINS.slice(0, 3)) await consume(env, domain);
		expect(await completedTotal()).toBe(3);
	});
});

describe('Tenant weekly rescan coverage against real D1 (SQ-496)', () => {
	const WEEK_MS = 168 * 3600 * 1000;
	const DAY_MS = 24 * 3600 * 1000;

	/** Every DNS lookup answers one SPF TXT record, so the fingerprint follows `spf`. */
	function dns(spf: string): DnsQueryFn {
		return async (domain) => ({
			Status: 0,
			TC: false,
			RD: true,
			RA: true,
			AD: false,
			CD: false,
			Question: [],
			Answer: [{ name: domain, type: 16, TTL: 300, data: `"${spf}"` }],
		});
	}

	async function seedDomains(domains: string[]) {
		await tenant.batch(
			domains.map((domain) => tenant.prepare('INSERT INTO domains (domain, source, added_at) VALUES (?, ?, ?)').bind(domain, 'seed', 1)),
		);
	}

	it('keeps the prior baseline when a standalone lookup would fail', async () => {
		await seedDomains(['scan.example.com']);
		await cycle('prior', 1, 0, null);
		await registry.prepare("UPDATE tenant_cycles SET alert_sent_at = 2 WHERE id = 'prior'").run();
		const db = {
			prepare(sql: string) {
				if (sql.trimStart().startsWith('SELECT id FROM tenant_cycles') && sql.includes('alert_sent_at IS NOT NULL')) {
					throw new Error('transient read failure');
				}
				return registry.prepare(sql);
			},
		} as D1Database;
		const send = vi.fn().mockResolvedValue(undefined);
		await handleTenantWeeklyRescan(
			{ ...environment(), TENANT_REGISTRY_DB: db, BV_SCANNER_QUEUE: { send } },
			ctx,
			{ now: () => 86400000, newCycleId: () => 'next', dnsQuery: dns('v=spf1 -all') },
		);
		expect(send).toHaveBeenCalledOnce();
		expect(await registry.prepare("SELECT baseline_cycle_id FROM tenant_cycles WHERE id = 'next'").first('baseline_cycle_id')).toBe('prior');
	});

	/**
	 * One cron tick at `now`. Every enqueued message is consumed immediately by the
	 * real `processScanMessage`, which persists the scan and stamps the domain row.
	 * The consumer's clock is injected as `now + stampLagMs`, so a scan "finishes"
	 * `stampLagMs` after its dispatch tick without racing `Date.now()`.
	 * Returns the enqueued domains.
	 */
	async function weeklyTick(now: number, dnsQuery: DnsQueryFn, stampLagMs = 0): Promise<string[]> {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const env = environment();
		const enqueued: string[] = [];
		await handleTenantWeeklyRescan(
			{
				...env,
				BV_SCANNER_QUEUE: {
					send: async (message) => {
						enqueued.push(message.domain);
						expect(await processScanMessage(message, 1, env as never, { ...ctx, dnsQuery, now: () => now + stampLagMs })).toBe('ack');
					},
				},
			},
			ctx,
			{ now: () => now, newCycleId: () => `cycle-${now}`, dnsQuery },
		);
		return enqueued;
	}

	beforeEach(() => {
		resetTenantResolverCache();
		handleToolsCallMock.mockReset();
		handleToolsCallMock.mockImplementation(async (call: { arguments: { domain: string } }, _kv: unknown, runtimeOptions: unknown) => {
			emitScanCapture(runtimeOptions as never, call.arguments.domain, { score: 81, grade: 'B+' });
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
	});

	it('rotates the capped weekly window to reach tenant 101 and keeps retries stable', async () => {
		await registry.batch(
			Array.from({ length: 100 }, (_, i) =>
				registry.prepare('INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, ?, ?, ?, ?)')
					.bind('early-' + i, 'super-1', 'Synthetic ' + i, 'db-' + i, 1),
			),
		);
		const now = 101 * WEEK_MS;
		const first = await weeklyTenantBatch(registry, now);
		expect(first).toHaveLength(100);
		expect(await weeklyTenantBatch(registry, now + 1000)).toEqual(first);
		const second = await weeklyTenantBatch(registry, now + WEEK_MS);
		expect(second).toHaveLength(100);
		expect(second[0].id).toBe('tenant-1');
		expect(new Set([...first, ...second].map((row) => row.id)).size).toBe(101);
	});

	it('scans all 600 watched domains over two weekly ticks; the second tick picks the 100 the first left', async () => {
		const domains = Array.from({ length: 600 }, (_, i) => `d${String(i).padStart(3, '0')}.example.com`);
		await seedDomains(domains);
		const tick1 = Date.now();

		const first = await weeklyTick(tick1, dns('v=spf1 -all'));
		expect(first).toHaveLength(500);
		const stamped = await tenant
			.prepare('SELECT COUNT(*) AS n FROM domains WHERE last_scanned_at IS NOT NULL AND last_score = 81 AND last_grade = ?')
			.bind('B+')
			.first<{ n: number }>();
		expect(stamped?.n).toBe(500);

		const second = await weeklyTick(tick1 + WEEK_MS, dns('v=spf1 -all'));
		expect(second).toHaveLength(100);
		expect(second.filter((domain) => first.includes(domain))).toEqual([]);
		expect(new Set([...first, ...second]).size).toBe(600);
	}, 120_000);

	it('rotates 600 domains when the first 500 repeatedly return SERVFAIL only for DMARC', async () => {
		const domains = Array.from({ length: 600 }, (_, i) => `d${String(i).padStart(3, '0')}.example.com`);
		await seedDomains(domains);
		const saved = 'a'.repeat(32);
		await tenant.prepare('UPDATE domains SET fingerprint = ?').bind(saved).run();
		const broken = new Set(domains.slice(0, 500).map((name) => '_dmarc.' + name));
		const healthy = dns('v=spf1 -all');
		const partial: DnsQueryFn = async (name, type) => {
			const result = await healthy(name, type);
			return broken.has(name) ? { ...result, Status: 2, Answer: [] } : result;
		};
		const now = Date.now();
		const counts = (at: number) => registry.prepare('SELECT expected_total, errored_total FROM tenant_cycles WHERE started_at = ?')
			.bind(at).first();
		expect(await weeklyTick(now, partial)).toEqual([]);
		expect(await counts(now)).toEqual({ expected_total: 500, errored_total: 500 });
		expect(await weeklyTick(now + WEEK_MS, partial)).toEqual(domains.slice(500));
		expect(await counts(now + WEEK_MS)).toEqual({ expected_total: 500, errored_total: 400 });
		expect(await tenant.prepare('SELECT COUNT(*) FROM domains WHERE fingerprint = ? AND fingerprint_at >= ? AND last_scanned_at IS NULL')
			.bind(saved, now).first('COUNT(*)')).toBe(500);
	}, 120_000);

	it('does not re-enqueue a domain scanned yesterday, nor one past its interval whose fingerprint is unchanged', async () => {
		await seedDomains(['steady.example.com']);
		const tick1 = Date.now();
		expect(await weeklyTick(tick1, dns('v=spf1 -all'))).toEqual(['steady.example.com']);

		// Scanned yesterday, unchanged DNS: not due, not re-enqueued.
		expect(await weeklyTick(tick1 + DAY_MS, dns('v=spf1 -all'))).toEqual([]);
		// One week on, inside 2x its interval and unchanged: the fingerprint skip holds it back.
		expect(await weeklyTick(tick1 + WEEK_MS, dns('v=spf1 -all'))).toEqual([]);
		// Positive control at the same point: a DNS change is enqueued. So the domain was due
		// a week on (the due grace), and the skip above came from the fingerprint, not the due query.
		expect(await weeklyTick(tick1 + WEEK_MS + 1, dns('v=spf1 ~all'))).toEqual(['steady.example.com']);
	}, 60_000);

	// The due grace (DUE_GRACE_MS, 6h) lets a scan that finished shortly after its dispatch tick
	// still count as belonging to that tick. The edge is `last_scanned_at + interval < tick + 6h`.
	// Both clocks are injected, so these are exact, not racing `Date.now()`.
	describe('due-grace boundary with an explicit stamp lag', () => {
		const T0 = 1_800_000_000_000;
		const HOUR_MS = 3600 * 1000;
		const MINUTE_MS = 60 * 1000;

		it.each([
			['5h59m', 5 * HOUR_MS + 59 * MINUTE_MS, ['lag.example.com']],
			['6h01m', 6 * HOUR_MS + MINUTE_MS, []],
		])('a scan stamped %s after its dispatch tick is due at the next weekly tick only when inside the grace', async (_label, lag, expected) => {
			await seedDomains(['lag.example.com']);
			expect(await weeklyTick(T0, dns('v=spf1 -all'), lag)).toEqual(['lag.example.com']);
			// Changed DNS would enqueue the domain if the due query returns it, so an empty
			// result below can only come from the due query excluding it.
			expect(await weeklyTick(T0 + WEEK_MS, dns('v=spf1 ~all'))).toEqual(expected);
		}, 60_000);

		it('rescans a domain past 2x its interval even though its fingerprint is unchanged (stale branch)', async () => {
			await seedDomains(['stale.example.com']);
			expect(await weeklyTick(T0, dns('v=spf1 -all'))).toEqual(['stale.example.com']);
			// Inside the stale window (2x interval, less the 6h grace): due, unchanged DNS, skipped.
			expect(await weeklyTick(T0 + 2 * WEEK_MS - 6 * HOUR_MS, dns('v=spf1 -all'))).toEqual([]);
			// Past 2x the interval: forced rescan, with the SAME fingerprint as the skip above.
			expect(await weeklyTick(T0 + 2 * WEEK_MS, dns('v=spf1 -all'))).toEqual(['stale.example.com']);
		}, 60_000);
	});

	describe('ungraded scans and missed stamps', () => {
		const T0 = 1_800_000_000_000;

		async function domainRow(domain: string) {
			return tenant
				.prepare('SELECT last_scanned_at, last_score, last_grade FROM domains WHERE domain = ?')
				.bind(domain)
				.first<{ last_scanned_at: number | null; last_score: number | null; last_grade: string | null }>();
		}

		function mockUngradedScan() {
			handleToolsCallMock.mockReset();
			handleToolsCallMock.mockImplementation(async (call: { arguments: { domain: string } }, _kv: unknown, runtimeOptions: unknown) => {
				const ungraded = makeScanDomainResult(call.arguments.domain);
				(runtimeOptions as { scanResultCapture: (r: unknown) => void }).scanResultCapture({
					...ungraded,
					score: { ...ungraded.score, overall: null, grade: null },
				});
				return { isError: false, content: [{ type: 'text', text: 'ok' }] };
			});
		}

		it('an ungraded scan does not advance last_scanned_at: the domain keeps its prior stamp and stays due next tick', async () => {
			await seedDomains(['dead.example.com']);
			await tenant
				.prepare('UPDATE domains SET last_scanned_at = ?, last_score = 70, last_grade = ? WHERE domain = ?')
				.bind(T0 - 10 * 24 * 3600 * 1000, 'C', 'dead.example.com')
				.run();
			mockUngradedScan();

			// Due (stamped 10 days ago on a 7-day interval) and DNS changed, so it is dispatched and scanned ungraded.
			expect(await weeklyTick(T0, dns('v=spf1 -all'))).toEqual(['dead.example.com']);
			// The scan row is durable, with a null score ...
			expect(
				await tenant.prepare('SELECT score, grade FROM scans WHERE domain = ?').bind('dead.example.com').first(),
			).toEqual({ score: null, grade: null });
			// ... but the stamp, score and grade are untouched.
			expect(await domainRow('dead.example.com')).toEqual({ last_scanned_at: T0 - 10 * 24 * 3600 * 1000, last_score: 70, last_grade: 'C' });
			// So it is still due at the next tick (past the 6h dispatch dedup window), and a changed fingerprint dispatches it again.
			expect(await weeklyTick(T0 + 7 * 3600 * 1000, dns('v=spf1 ~all'))).toEqual(['dead.example.com']);
		}, 60_000);

		it('rotates persistently ungraded domains: 600 that never grade are all inspected over two ticks, not the same 500 twice (L4)', async () => {
			const domains = Array.from({ length: 600 }, (_, i) => `u${String(i).padStart(3, '0')}.example.com`);
			await seedDomains(domains);
			mockUngradedScan();

			const first = await weeklyTick(T0, dns('v=spf1 -all'));
			expect(first).toHaveLength(500);
			// None of them graded, so none is stamped: all 600 stay due.
			expect((await tenant.prepare('SELECT COUNT(*) AS n FROM domains WHERE last_scanned_at IS NULL').first<{ n: number }>())?.n).toBe(600);

			const second = await weeklyTick(T0 + 7 * 24 * 3600 * 1000, dns('v=spf1 -all'));
			const leftOver = domains.filter((domain) => !first.includes(domain));
			expect(leftOver).toHaveLength(100);
			// The 100 the first tick never reached go first, ahead of the 500 it already inspected.
			expect(second.slice(0, 100).sort()).toEqual(leftOver);
			expect(new Set([...first, ...second]).size).toBe(600);
		}, 120_000);

		it('a never-scanned domain whose first scan is ungraded stays unstamped (NULL), not stamped with a fabricated grade', async () => {
			await seedDomains(['never.example.com']);
			mockUngradedScan();
			expect(await weeklyTick(T0, dns('v=spf1 -all'))).toEqual(['never.example.com']);
			expect(await domainRow('never.example.com')).toEqual({ last_scanned_at: null, last_score: null, last_grade: null });
		}, 60_000);

		it('leaves both the stamp and fingerprint intact on a failed final fallback write', async () => {
			const { persistScan } = await import('../../src/tenants/queue-consumer');
			const { db } = await resolveTenantUncached(environment(), 'tenant-1');
			const fallback = { ...db, backend: 'rest' as const };
			const domain = 'fallback.example.com';
			await seedDomains([domain]);
			await tenant.prepare('UPDATE domains SET fingerprint = ?').bind('a'.repeat(32)).run();
			const message = { cycle_id: 'failed', sub_tenant_id: 'tenant-1', domain, force_refresh: true, fingerprint: 'b'.repeat(32), fingerprint_at: T0 };
			const snapshot = { score: 81, grade: 'B+', maturityStage: 2, refusedLookups: 0, findings: [], observedFingerprint: message.fingerprint };
			const read = () => tenant.prepare('SELECT fingerprint, last_scanned_at FROM domains').first();
			await tenant.exec("CREATE TRIGGER fail_hash BEFORE UPDATE OF fingerprint ON domains BEGIN SELECT RAISE(ABORT, 'failed'); END");
			await persistScan(fallback, message, snapshot, () => T0 + 1);
			expect(await read()).toEqual({ fingerprint: 'a'.repeat(32), last_scanned_at: null });
			const result = await tenant.prepare('SELECT result_json FROM scans').first<string>('result_json');
			expect(JSON.parse(result!)).toMatchObject({ observedFingerprint: message.fingerprint });
			await tenant.exec('DROP TRIGGER fail_hash');
			await persistScan(fallback, { ...message, cycle_id: 'ok' }, snapshot, () => T0 + 2);
			expect(await read()).toEqual({ fingerprint: message.fingerprint, last_scanned_at: T0 + 2 });
		});

		it('does not fence off a pending observation on a duplicate cron tick', async () => {
			const domain = 'duplicate.example.com';
			await seedDomains([domain]);
			const messages: unknown[] = [];
			const env = { ...environment(), BV_SCANNER_QUEUE: { send: async (message: unknown) => messages.push(message) } };
			for (const at of [T0, T0 + 1000]) {
				await handleTenantWeeklyRescan(env, ctx, { now: () => at, dnsQuery: dns('v=spf1 -all') });
			}
			expect(messages).toHaveLength(1);
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			expect(await processScanMessage(messages[0], 1, env as never, { ...ctx, dnsQuery: dns('v=spf1 -all'), now: () => T0 + 2000 })).toBe('ack');
			expect(await tenant.prepare('SELECT fingerprint FROM domains').first('fingerprint')).toMatch(/^[a-f0-9]{32}$/);
		});

		it('keeps the last successful fingerprint when DNS changes before delivery and saves the cycle once', async () => {
			const domain = 'delayed.example.com';
			await seedDomains([domain]);
			expect(await weeklyTick(T0, dns('v=spf1 -all'))).toEqual([domain]);
			const saved = () => tenant.prepare('SELECT fingerprint, last_scanned_at FROM domains').first();
			const original = await saved();
			const messages: unknown[] = [];
			const env = { ...environment(), BV_SCANNER_QUEUE: { send: async (message: unknown) => messages.push(message) } };
			await handleTenantWeeklyRescan(env, ctx, { now: () => T0 + WEEK_MS, dnsQuery: dns('v=spf1 ~all') });
			expect(messages).toHaveLength(1);
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			for (const attempt of [1, 2]) {
				expect(await processScanMessage(messages[0], attempt, env as never, {
					...ctx, now: () => T0 + WEEK_MS + 3000, dnsQuery: dns('v=spf1 -all'),
				})).toBe('ack');
			}
			expect(await saved()).toEqual(original);
			expect(await tenant.prepare('SELECT COUNT(*) AS n FROM scans').first('n')).toBe(2);
			const latest = await tenant.prepare('SELECT result_json FROM scans ORDER BY scan_at DESC LIMIT 1').first<string>('result_json');
			expect(JSON.parse(latest!)).toMatchObject({ score: 81, observedFingerprint: null });
		});

		it('publishes only successful fresh observations and rejects stale, tied and duplicate deliveries', async () => {
			const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
			const domain = 'changed.example.com';
			const { computeFingerprint } = await import('../../src/tenants/dns-fingerprint');
			const current = dns('v=spf1 -all');
			const prior = dns('v=spf1 ~all');
			const first = await computeFingerprint(domain, { dnsQuery: prior });
			const second = await computeFingerprint(domain, { dnsQuery: current });
			if (first.kind !== 'ok' || second.kind !== 'ok') throw new Error('fixture fingerprint');
			const a = first.fingerprint;
			const b = second.fingerprint;
			await seedDomains([domain]);
			await tenant.prepare('UPDATE domains SET fingerprint = ?, fingerprint_at = ?, last_scanned_at = ?').bind(a, T0, T0 - DAY_MS).run();
			const saved = () => tenant.prepare('SELECT fingerprint FROM domains WHERE domain = ?').bind(domain).first('fingerprint');
			const consume = (id: string, fingerprint: string, at: number, attempt = 1) =>
				processScanMessage({ cycle_id: id, sub_tenant_id: 'tenant-1', domain, force_refresh: true, fingerprint, fingerprint_at: at },
					attempt, environment() as never, { ...ctx, dnsQuery: fingerprint === b ? current : prior, now: () => T0 + 5000 + handleToolsCallMock.mock.calls.length });
			for (const id of ['current', 'older', 'tie', 'refused']) await cycle(id, T0, 1);
			handleToolsCallMock.mockResolvedValueOnce({ isError: true, content: [] });
			expect(await consume('current', b, T0)).toBe('retry');
			expect(await saved()).toBe(a);
			expect(await consume('current', b, T0, 2)).toBe('ack');
			expect(handleToolsCallMock.mock.calls[1]?.[2]).toMatchObject({ forceRefresh: true });
			expect(await saved()).toBe(b);
			expect(await consume('current', a, T0 + DAY_MS)).toBe('ack');
			expect(handleToolsCallMock).toHaveBeenCalledTimes(2);
			expect(await consume('older', a, T0 - 1)).toBe('ack');
			expect(await consume('tie', a, T0)).toBe('ack');
			expect(await consume('tie', a, T0)).toBe('ack');
			expect((await domainRow(domain))?.last_scanned_at).toBe(T0 + 5002);
			expect(await saved()).toBe(b);
			handleToolsCallMock.mockImplementationOnce(async (_call, _kv, options) => {
				(options as { scanResultCapture: (r: unknown) => void }).scanResultCapture({ ...makeScanDomainResult(domain), refusedLookups: 1 });
				return { isError: false, content: [] };
			});
			expect(await consume('refused', a, T0 + 5004, MAX_ATTEMPTS)).toBe('ack');
			expect(await saved()).toBe(b);
		});

		it('saves nothing when the stamp UPDATE fails, and the retry saves the whole scan once', async () => {
			await seedDomains(['restamp.example.com']);
			await cycle('cycle-restamp', T0, 1);
			await tenant.exec(
				"CREATE TRIGGER fail_stamp BEFORE UPDATE OF last_scanned_at ON domains BEGIN SELECT RAISE(ABORT, 'simulated stamp failure'); END",
			);
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			const message = { cycle_id: 'cycle-restamp', sub_tenant_id: 'tenant-1', domain: 'restamp.example.com' };
			const consume = (at: number) => processScanMessage(message, 1, environment() as never, { ...ctx, now: () => at });
			const rows = async (table: 'scans' | 'findings') =>
				(await tenant.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE domain = ?`).bind('restamp.example.com').first<{ n: number }>())?.n;

			expect(await consume(T0 + 1000)).toBe('retry');
			expect(await rows('scans')).toBe(0);
			expect(await rows('findings')).toBe(0);

			await tenant.exec('DROP TRIGGER fail_stamp');
			expect(await consume(T0 + 2000)).toBe('ack');
			expect(await rows('scans')).toBe(1);
			expect(await domainRow('restamp.example.com')).toEqual({ last_scanned_at: T0 + 2000, last_score: 81, last_grade: 'B+' });
		}, 60_000);

		it('re-stamps from the persisted scan when an earlier stamp was lost, idempotently, without a second scan row', async () => {
			await seedDomains(['restamp.example.com']);
			await cycle('cycle-restamp', T0, 1);
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			const message = { cycle_id: 'cycle-restamp', sub_tenant_id: 'tenant-1', domain: 'restamp.example.com' };
			const consume = (at: number) => processScanMessage(message, 1, environment() as never, { ...ctx, now: () => at });

			// A saved scan whose stamp was lost, as a save made statement by statement can leave it.
			expect(await consume(T0 + 1000)).toBe('ack');
			await tenant.prepare('UPDATE domains SET last_scanned_at = NULL, last_score = NULL, last_grade = NULL').run();
			expect(await domainRow('restamp.example.com')).toEqual({ last_scanned_at: null, last_score: null, last_grade: null });

			// Redelivery takes the 'complete' path and re-stamps from the persisted scan_at (not the redelivery clock).
			expect(await consume(T0 + 99_000)).toBe('ack');
			expect(await domainRow('restamp.example.com')).toEqual({ last_scanned_at: T0 + 1000, last_score: 81, last_grade: 'B+' });

			// A further redelivery is a no-op: same stamp, still one scan row.
			expect(await consume(T0 + 199_000)).toBe('ack');
			expect(await domainRow('restamp.example.com')).toEqual({ last_scanned_at: T0 + 1000, last_score: 81, last_grade: 'B+' });
			expect(
				await tenant.prepare('SELECT COUNT(*) AS n FROM scans WHERE domain = ?').bind('restamp.example.com').first<{ n: number }>(),
			).toEqual({ n: 1 });
		}, 60_000);
	});
});

describe('The scan answer agrees with the cycle report, against real D1', () => {
	const DOMAIN = 'a.example.com';
	const finding = { category: 'spf', severity: 'high', title: 'No SPF record found', detail: 'synthetic' } as Finding;
	let pending: Promise<unknown>[];
	let spf: string | null;
	let dmarcFailure: boolean;
	let measuredAt: number | undefined;
	function answer(name: string, type: string) {
		return {
			Status: dmarcFailure && name === '_dmarc.' + DOMAIN ? 2 : 0,
			TC: false, RD: true, RA: true, AD: false, CD: false, Question: [],
			Answer: name === DOMAIN && type === 'TXT' && spf ? [{ name, type: 16, TTL: 60, data: spf }] : [],
		};
	}

	beforeEach(async () => {
		resetTenantResolverCache();
		pending = [];
		spf = null;
		dmarcFailure = false;
		measuredAt = undefined;
		handleToolsCallMock.mockReset();
		handleToolsCallMock.mockImplementation(async (call: { arguments: { domain: string } }, _kv: unknown, runtimeOptions: unknown) => {
			const options = runtimeOptions as ToolRuntimeOptions;
			const domain = call.arguments.domain;
			for (const type of ['TXT', 'MX', 'NS', 'CAA'] as const) {
				const cache = options.tenantMeasurement?.queryCache;
				cache?.set(dnsQueryCacheKey(domain, type, type === 'CAA'), Promise.resolve(answer(domain, type)));
				const dmarc = '_dmarc.' + domain;
				if (type === 'TXT') cache?.set(dnsQueryCacheKey(dmarc, type), Promise.resolve(answer(dmarc, type)));
			}
			options.scanResultCapture!({
				...makeScanDomainResult(domain, {
					score: 81, grade: 'B+', findings: spf ? [] : [finding], measuredAt: measuredAt ?? options.tenantMeasurement?.now(),
				}),
				scoringConfigHash: computeScoringConfigHash(parseScoringConfigCached(undefined)),
			});
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		vi.stubGlobal('fetch', async (input: string) => {
			const params = new URL(input).searchParams;
			return Response.json(answer(params.get('name')!, params.get('type')!));
		});
		await tenant.prepare('INSERT INTO domains (domain, source, added_at) VALUES (?, ?, ?)').bind(DOMAIN, 'seed', 1).run();
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	async function request(path: string, body?: unknown, env: object = environment(), tenantId = 'tenant-1') {
		const { tenantRoutes } = await import('../../src/tenants/routes');
		const res = await tenantRoutes.request(
			path,
			{
				method: body ? 'POST' : 'GET',
				headers: { 'Content-Type': 'application/json', 'X-Tenant': tenantId, 'X-Tenant-Scope': tenantId },
				...(body ? { body: JSON.stringify(body) } : {}),
			},
			env,
			{ waitUntil: (p: Promise<unknown>) => void pending.push(p), passThroughOnException: () => undefined } as never,
		);
		// The audit row is written behind the answer, and that write queues a second one.
		while (pending.length > 0) await pending.shift();
		return { status: res.status, body: (await res.json()) as Record<string, unknown> };
	}
	const scanCycle = (cycleId: string, body: object = {}, env?: object) => request('/scan', { cycle_id: cycleId, ...body }, env);
	async function reportDomains(cycleId: string) {
		const report = await request(`/report/${cycleId}`);
		return { status: report.status, domains: (report.body.summary as { domains: number } | undefined)?.domains };
	}
	const rows = async (sql: string) => (await tenant.prepare(sql).all()).results;

	it.each([true, false])('never replays B after DNS goes A → B → A (queued middle scan %s)', async (queuedMiddle) => {
		const { computeFingerprint } = await import('../../src/tenants/dns-fingerprint');
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const prior = await computeFingerprint(DOMAIN);
		if (prior.kind !== 'ok') throw new Error('fixture fingerprint');
		await tenant.prepare('UPDATE domains SET fingerprint = ?').bind(prior.fingerprint).run();
		const run = async (id: string, queued: boolean) => {
			if (queued) {
				await cycle(id, Date.now(), 1);
				const message = { cycle_id: id, sub_tenant_id: 'tenant-1', domain: DOMAIN };
				expect(await processScanMessage(message, 1, environment() as never, ctx)).toBe('ack');
			} else {
				expect((await scanCycle(id)).body).toMatchObject({ completed: 1 });
			}
		};
		await run('a1', false);
		spf = 'v=spf1 -all';
		await run('b', queuedMiddle);
		expect(await tenant.prepare('SELECT fingerprint FROM domains').first('fingerprint')).toBe(prior.fingerprint);
		spf = null;
		await run('a2', !queuedMiddle);
		await run('a3', queuedMiddle);
		expect(handleToolsCallMock).toHaveBeenCalledTimes(3);
		expect(await rows('SELECT cycle_id, finding_count FROM scans ORDER BY cycle_id')).toEqual([
			{ cycle_id: 'a1', finding_count: 1 }, { cycle_id: 'a2', finding_count: 1 },
			{ cycle_id: 'a3', finding_count: 1 }, { cycle_id: 'b', finding_count: 0 },
		]);
	});

	it('rescans for an unknown DMARC answer even when the previous observation was empty', async () => {
		const { computeFingerprint } = await import('../../src/tenants/dns-fingerprint');
		const prior = await computeFingerprint(DOMAIN);
		if (prior.kind !== 'ok') throw new Error('fixture fingerprint');
		await tenant.prepare('UPDATE domains SET fingerprint = ?').bind(prior.fingerprint).run();
		await scanCycle('empty');
		await scanCycle('empty-reused');
		expect(handleToolsCallMock).toHaveBeenCalledTimes(1);
		dmarcFailure = true;
		await scanCycle('unknown');
		expect(handleToolsCallMock).toHaveBeenCalledTimes(2);
		const result = await tenant.prepare("SELECT result_json FROM scans WHERE cycle_id = 'unknown'").first<string>('result_json');
		expect(JSON.parse(result!).observedFingerprint).toBeNull();
	});

	it('a save delayed beyond 24 hours cannot renew a fresh scan when a queue cycle follows', async () => {
		const { computeFingerprint } = await import('../../src/tenants/dns-fingerprint');
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const prior = await computeFingerprint(DOMAIN);
		if (prior.kind !== 'ok') throw new Error('fixture fingerprint');
		await tenant.prepare('UPDATE domains SET fingerprint = ?').bind(prior.fingerprint).run();
		measuredAt = Date.now() - 86_400_001;
		expect((await scanCycle('delayed')).body).toMatchObject({ completed: 1 });
		expect(await tenant.prepare('SELECT scan_at FROM scans').first('scan_at')).toBe(measuredAt);
		measuredAt = undefined;
		await cycle('next', Date.now(), 1);
		const message = { cycle_id: 'next', sub_tenant_id: 'tenant-1', domain: DOMAIN };
		expect(await processScanMessage(message, 1, environment() as never, ctx)).toBe('ack');
		expect(handleToolsCallMock).toHaveBeenCalledTimes(2);
	});

	it('puts a second same-day scan with unchanged DNS in its own report, under the time it was measured', async () => {
		const { computeFingerprint } = await import('../../src/tenants/dns-fingerprint');
		const fp = await computeFingerprint(DOMAIN);
		if (fp.kind !== 'ok') throw new Error('expected a fingerprint');
		await tenant.prepare('UPDATE domains SET fingerprint = ? WHERE domain = ?').bind(fp.fingerprint, DOMAIN).run();

		expect((await scanCycle('c1')).body).toMatchObject({ total: 1, completed: 1, errored: 0 });
		expect((await scanCycle('c2')).body).toMatchObject({ total: 1, completed: 1, errored: 0 });
		expect(handleToolsCallMock).toHaveBeenCalledTimes(1);
		expect(await reportDomains('c1')).toEqual({ status: 200, domains: 1 });
		expect(await reportDomains('c2')).toEqual({ status: 200, domains: 1 });
		const [first, second] = await rows('SELECT scan_at, score, grade, finding_count FROM scans ORDER BY cycle_id');
		expect(second).toEqual(first);
		// The domain row shows the scan too.
		expect(await rows('SELECT last_scanned_at, last_score, last_grade FROM domains')).toEqual([
			{ last_scanned_at: first.scan_at, last_score: 81, last_grade: 'B+' },
		]);

		// Reuse does not renew itself: a day after the measurement the domain is scanned again.
		await tenant.exec(`UPDATE scans SET scan_at = scan_at - ${25 * 3600 * 1000}`);
		expect((await scanCycle('c3')).body).toMatchObject({ completed: 1 });
		expect(handleToolsCallMock).toHaveBeenCalledTimes(2);
	});

	it('scans a domain outside the portfolio but does not count it as completed', async () => {
		const res = await scanCycle('adhoc', { domains: ['outside.example.net', DOMAIN] });
		expect(res.body).toMatchObject({ total: 2, completed: 1, errored: 0, not_in_portfolio: ['outside.example.net'] });
		expect(handleToolsCallMock).toHaveBeenCalledTimes(2);
		expect(await reportDomains('adhoc')).toEqual({ status: 200, domains: 1 });

		// Nothing saved at all: the cycle exists and its report is empty, as `completed: 0` says.
		expect((await scanCycle('adhoc-only', { domains: ['outside.example.net'] })).body).toMatchObject({ completed: 0, errored: 0 });
		expect(await reportDomains('adhoc-only')).toEqual({ status: 200, domains: 0 });
	});

	it('names the domains a queued scan will not save, and knows the cycle while it runs', async () => {
		const sendBatch = vi.fn(async (_messages: unknown[]) => undefined);
		const res = await scanCycle('queued', { mode: 'queue', domains: [DOMAIN, 'outside.example.net'] }, { ...environment(), BV_SCANNER_QUEUE: { sendBatch } });
		expect(res).toMatchObject({ status: 202, body: { total: 2, queued: 2, not_in_portfolio: ['outside.example.net'] } });
		expect(sendBatch.mock.calls.flatMap(([messages]) => messages)).toHaveLength(2);
		expect(await reportDomains('queued')).toEqual({ status: 200, domains: 0 });
	});

	it.each(['INSERT INTO scans', 'INSERT INTO findings'])('counts a scan whose save fails at "%s" as errored and leaves no row in the report', async (failing) => {
		const failingTenant = {
			prepare(sql: string) {
				if (sql.startsWith(failing)) throw new Error('simulated write failure');
				return tenant.prepare(sql);
			},
		};
		const res = await scanCycle('broken', {}, { ...environment(), TENANT_DB_TENANT_1: failingTenant });
		expect(res.body).toMatchObject({ total: 1, completed: 0, errored: 1, not_in_portfolio: [] });
		expect(await reportDomains('broken')).toEqual({ status: 200, domains: 0 });
	});

	it('counts a scan with DNS lookups still refused as errored, saves nothing, and completes when the cycle is scanned again', async () => {
		handleToolsCallMock.mockImplementationOnce(async (call: { arguments: { domain: string } }, _kv: unknown, runtimeOptions: unknown) => {
			(runtimeOptions as { scanResultCapture: (r: unknown) => void }).scanResultCapture({
				...makeScanDomainResult(call.arguments.domain, { score: 40, grade: 'F' }),
				refusedLookups: 2,
			});
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const refused = await scanCycle('refused');
		expect(await reportDomains('refused')).toEqual({ status: 200, domains: 0 });
		expect(await registry.prepare("SELECT outcome FROM audit_events WHERE resource_id = 'refused'").first('outcome')).toBe('error');
		expect(refused).toMatchObject({ status: 200, body: { total: 1, completed: 0, errored: 1, not_in_portfolio: [] } });
		expect(await rows('SELECT id FROM scans')).toEqual([]);
		expect(await rows('SELECT last_scanned_at FROM domains')).toEqual([{ last_scanned_at: null }]);

		const again = await scanCycle('refused');
		expect(again.body).toMatchObject({ total: 1, completed: 1, errored: 0 });
		expect(Object.keys(refused.body)).toEqual(Object.keys(again.body));
		expect(await rows('SELECT score FROM scans')).toEqual([{ score: 81 }]);
	});

	it('counts one report row once for a repeated domain and for a repeated cycle id', async () => {
		expect((await scanCycle('again', { domains: [DOMAIN, DOMAIN] })).body).toMatchObject({ total: 1, completed: 1, errored: 0 });
		expect((await scanCycle('again', { force_refresh: true })).body).toMatchObject({ total: 1, completed: 1, errored: 0 });
		expect(await reportDomains('again')).toEqual({ status: 200, domains: 1 });
	});

	it('counts a domain another call saved first as completed', async () => {
		const other = { score: 81, grade: 'B+' };
		handleToolsCallMock.mockImplementationOnce(async () => {
			// The other call with this cycle id finishes while this one is still scanning.
			await tenant
				.prepare("INSERT INTO scans (id, domain, scan_at, score, grade, finding_count, cycle_id) VALUES ('other', ?, ?, ?, ?, 0, 'shared')")
				.bind(DOMAIN, Date.now(), other.score, other.grade)
				.run();
			return { isError: false, content: [] };
		});
		expect((await scanCycle('shared')).body).toMatchObject({ total: 1, completed: 1, errored: 0 });
		expect(await reportDomains('shared')).toEqual({ status: 200, domains: 1 });
	});

	it('answers "not found" for an unknown cycle and for a cycle of another tenant', async () => {
		expect(await request('/report/never-existed')).toEqual({ status: 404, body: { error: 'Cycle not found' } });

		// A weekly cycle and an API cycle of tenant-1, neither with a saved scan yet.
		await cycle('weekly', Date.now(), 1, null);
		await scanCycle('api', { domains: ['outside.example.net'] });
		await registry
			.prepare('INSERT INTO sub_tenants (id, super_tenant_id, name, d1_db_id, created_at) VALUES (?, ?, ?, ?, ?)')
			.bind('tenant-2', 'super-1', 'Synthetic tenant 2', 'synthetic-db-2', 1)
			.run();
		const env = { ...environment(), TENANT_DB_TENANT_2: tenant };
		for (const id of ['weekly', 'api']) {
			expect((await request(`/report/${id}`)).status).toBe(200);
			expect((await request(`/report/${id}`, undefined, env, 'tenant-2')).status).toBe(404);
		}
	});
});
