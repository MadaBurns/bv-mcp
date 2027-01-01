// SPDX-License-Identifier: BUSL-1.1

/**
 * The async-path failure alert runs every 15 minutes. One lasting fault must give one alert at the start and then
 * at most one a day, through the shared repeat cooldown (src/lib/alert-repeat.ts).
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { QUEUE_FAILURE_CAUSES, type QueueFailureCause } from '../src/lib/queue-failure-causes';

const WEBHOOK = 'https://hooks.example.test/test-queue-repeat';
const DAY_SECONDS = 24 * 60 * 60;

interface Row {
	handler: string;
	error_batch_count: number;
	failure_count: number;
	[cause: `cause_${string}`]: number;
}
type Cause = QueueFailureCause | 'batch_threw';
/** One queue in one window, as the alert query answers it. A thrown batch counts its 4 messages as failed. */
const failingFrom = (handler: string, ...causes: Cause[]): Row => {
	const named = causes.filter((cause) => cause !== 'batch_threw');
	const threw = causes.includes('batch_threw');
	return {
		handler,
		error_batch_count: threw ? 1 : 0,
		failure_count: named.length + (threw ? 4 : 0),
		...Object.fromEntries(named.map((cause) => [`cause_${cause}`, 1])),
	};
};
const failing = (handler: string, failures = 1): Row => ({
	...failingFrom(handler, 'receiver_outage'),
	failure_count: failures,
	cause_receiver_outage: failures,
});

/** KV with a clock of its own, so that a day passes without waiting. */
function clockedKv() {
	const entries = new Map<string, { value: string; expiresAt: number }>();
	const state = { seconds: 0, broken: false };
	const kv = {
		get: async (key: string) => {
			if (state.broken) throw new Error('KV down');
			const entry = entries.get(key);
			return entry && entry.expiresAt > state.seconds ? entry.value : null;
		},
		put: async (key: string, value: string, options?: { expirationTtl?: number }) => {
			if (state.broken) throw new Error('KV down');
			entries.set(key, { value, expiresAt: options?.expirationTtl ? state.seconds + options.expirationTtl : Infinity });
		},
		delete: async (key: string) => void entries.delete(key),
	} as unknown as KVNamespace;
	return { kv, state, keys: () => [...entries.keys()] };
}

describe('async-path failure alert repeats', () => {
	const savedFetch = globalThis.fetch;
	afterEach(() => {
		globalThis.fetch = savedFetch;
		vi.restoreAllMocks();
	});

	function setup(withKv = true) {
		const { kv, state, keys } = clockedKv();
		const web = { status: 200, rows: [] as Row[], sent: [] as string[] };
		vi.spyOn(console, 'log').mockImplementation(() => {});
		globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = String(input);
			const body = String(init?.body);
			if (url.includes('analytics_engine/sql')) return Response.json({ data: body.includes("index1 = 'queue_batch'") ? web.rows : [] });
			if (url !== WEBHOOK) return new Response('ok');
			if (body.includes('Async-path failures')) web.sent.push(body);
			return new Response('ok', { status: web.status });
		}) as typeof fetch;
		const tick = async (...rows: Row[]) => {
			web.rows = rows;
			web.sent.length = 0;
			const { handleScheduled } = await import('../src/scheduled');
			await handleScheduled({
				CF_ACCOUNT_ID: 'test-account',
				CF_ANALYTICS_TOKEN: 'test-token',
				SCAN_CANARY_ENABLED: 'false',
				ALERT_WEBHOOK_URL: WEBHOOK,
				...(withKv ? { RATE_LIMIT: kv } : {}),
			});
			state.seconds += 15 * 60;
			return web.sent.length;
		};
		return { tick, state, web, keys };
	}

	it('sends one alert at the start and then one a day while the fault lasts', async () => {
		const { tick } = setup();
		const sent: number[] = [];
		for (let i = 0; i < (2 * DAY_SECONDS) / (15 * 60); i++) sent.push(await tick(failing('brand-audit-queue', 1 + (i % 3))));
		expect(sent.reduce((sum, n) => sum + n, 0)).toBe(2);
		expect(sent[0]).toBe(1);
		expect(sent[96]).toBe(1);
	});

	it('quiet windows between two failures do not start the count again', async () => {
		const { tick } = setup();
		expect(await tick(failing('brand-audit-queue'))).toBe(1);
		expect(await tick()).toBe(0);
		expect(await tick(failing('brand-audit-queue'))).toBe(0);
	});

	it('a fault in another queue still alerts at once, and does not start the first one again', async () => {
		const { tick } = setup();
		const audit = failingFrom('brand-audit-queue', 'binding_missing');
		const pdf = failingFrom('brand-audit-pdf-queue', 'binding_missing');
		expect(await tick(audit)).toBe(1);
		expect(await tick(audit, pdf)).toBe(1);
		expect(await tick(audit)).toBe(0);
		expect(await tick(pdf)).toBe(0);
	});

	it('a signing failure does not hide a receiver outage that starts within 24 hours', async () => {
		const { tick, web } = setup();
		expect(await tick(failingFrom('brand-audit-queue', 'signing_failed'))).toBe(1);
		expect(await tick(failingFrom('brand-audit-queue', 'signing_failed'))).toBe(0);
		expect(await tick(failingFrom('brand-audit-queue', 'signing_failed', 'receiver_outage'))).toBe(1);
		expect(web.sent[0]).toContain('receiver_outage');
		expect(web.sent[0]).not.toContain('signing_failed');
		expect(await tick(failingFrom('brand-audit-queue', 'receiver_outage'))).toBe(0);
		expect(await tick(failingFrom('brand-audit-queue', 'signing_failed'))).toBe(0);
	});

	it('a batch that throws and failed messages do not hide each other, also in one window', async () => {
		const { tick } = setup();
		expect(await tick(failingFrom('bv-scanner-queue', 'batch_threw'))).toBe(1);
		expect(await tick(failingFrom('bv-scanner-queue', 'batch_threw', 'unreadable_message'))).toBe(1);
		expect(await tick(failingFrom('bv-scanner-queue', 'batch_threw', 'unreadable_message'))).toBe(0);
		expect(await tick(failingFrom('bv-scanner-queue', 'batch_threw', 'tenant_lookup_failed'))).toBe(1);
	});

	it('a new cause does not postpone the daily reminder for the first cause', async () => {
		const { tick, state } = setup();
		const signing = failingFrom('brand-audit-queue', 'signing_failed');
		const outage = failingFrom('brand-audit-queue', 'receiver_outage');
		expect(await tick(signing)).toBe(1);
		state.seconds = DAY_SECONDS / 2;
		expect(await tick(failingFrom('brand-audit-queue', 'signing_failed', 'receiver_outage'))).toBe(1);
		state.seconds = DAY_SECONDS;
		expect(await tick(signing)).toBe(1);
		expect(await tick(outage)).toBe(0);
		state.seconds = DAY_SECONDS * 1.5;
		expect(await tick(outage)).toBe(1);
	});

	it.each([
		['failed messages', failing('brand-audit-queue', 1), failing('brand-audit-queue', 50)],
		[
			'thrown batches',
			failingFrom('brand-audit-queue', 'batch_threw'),
			{ ...failingFrom('brand-audit-queue', 'batch_threw'), error_batch_count: 40, failure_count: 160 },
		],
	])('a warning does not hide the same fault when it turns critical: %s', async (_name, small, large) => {
		const { tick, web, state } = setup();
		expect(await tick(small)).toBe(1);
		expect(web.sent[0]).not.toMatch(/critical/i);
		expect(await tick(large)).toBe(1);
		expect(web.sent[0]).toMatch(/critical/i);
		// Moving between the two levels is not news until a day has passed.
		for (const row of [small, large, small, large]) expect(await tick(row)).toBe(0);
		state.seconds += DAY_SECONDS;
		expect(await tick(large)).toBe(1);
		expect(await tick(small)).toBe(0);
	});

	it('a large failure that was already reported does not raise the severity or totals of a small new one', async () => {
		const { tick, web } = setup();
		const large = failing('brand-audit-queue', 50);
		expect(await tick(large)).toBe(1);
		expect(await tick(large, failingFrom('bv-scanner-queue', 'unreadable_message'))).toBe(1);
		expect(web.sent[0]).toContain('Async-path failures: 1 failed message(s)');
		expect(web.sent[0]).not.toMatch(/critical/i);
	});

	it('never uses an address or arbitrary handler text as a cooldown key', async () => {
		const { tick, keys } = setup();
		expect(await tick(failingFrom('https://hooks.example.test/path', 'batch_threw'))).toBe(1);
		expect(await tick(failingFrom('unexpected queue 123', 'batch_threw'))).toBe(0);
		const active = keys().filter((key) => key.startsWith('alert-active:queue_failures:'));
		expect(active).toEqual(['alert-active:queue_failures:unknown:batch_threw']);
	});

	it('a row from before the causes existed still alerts, once', async () => {
		const { tick } = setup();
		const old: Row = { handler: 'brand-audit-queue', error_batch_count: 0, failure_count: 2 };
		expect(await tick(old)).toBe(1);
		expect(await tick(old)).toBe(0);
	});

	it('sends at most 16 alerts in 24 hours when every queue fails in every way it can', async () => {
		const every: Array<[string, Cause[]]> = [
			[
				'brand-audit-queue',
				[
					'batch_threw',
					'binding_missing',
					'receiver_not_configured',
					'signing_failed',
					'receiver_outage',
					'receiver_refused',
					'payload_rejected',
					'notice_step_failed',
				],
			],
			['brand-audit-pdf-queue', ['batch_threw', 'binding_missing']],
			['bv-scanner-queue', ['batch_threw', 'unreadable_message', 'tenant_lookup_failed']],
			['async-batch-scan-queue', ['batch_threw']],
			['mcp-analytics-queue', ['batch_threw']],
			['tenant_weekly_rescan_queue_send', ['batch_threw']],
		];
		expect(new Set(every.flatMap(([, causes]) => causes))).toEqual(new Set(['batch_threw', ...QUEUE_FAILURE_CAUSES]));
		const pairs = every.flatMap(([handler, causes]) => causes.map((cause) => [handler, cause] as const));
		const { tick, keys } = setup();
		let sent = 0;
		// The worst order: each window brings one cause that was not there before, and all come back all day.
		for (let i = 0; i < 96; i++) sent += await tick(failingFrom(...pairs[i % pairs.length]!));
		expect(pairs).toHaveLength(16);
		expect(sent).toBe(16);
		// Only names from the code reach the key, next to the hash of a fixed text.
		const cooldownKeys = keys().filter((key) => key.includes('queue_failures'));
		expect(cooldownKeys).toHaveLength(2 * pairs.length);
		for (const key of cooldownKeys) {
			expect(key).toMatch(/^alert-(active|repeat):queue_failures:[a-z_-]+:[a-z_]+(:[0-9a-f]{64})?$/);
		}
	});

	it('an alert that was not accepted is tried again in the next window', async () => {
		const { tick, web } = setup();
		web.status = 500;
		expect(await tick(failing('brand-audit-queue'))).toBeGreaterThan(0);
		web.status = 200;
		expect(await tick(failing('brand-audit-queue'))).toBe(1);
		expect(await tick(failing('brand-audit-queue'))).toBe(0);
	});

	it('sends rather than stays silent when the cooldown store is absent or down', async () => {
		const absent = setup(false);
		expect(await absent.tick(failing('brand-audit-queue'))).toBe(1);
		expect(await absent.tick(failing('brand-audit-queue'))).toBe(1);
		const down = setup();
		down.state.broken = true;
		expect(await down.tick(failing('brand-audit-queue'))).toBe(1);
		expect(await down.tick(failing('brand-audit-queue'))).toBe(1);
	});
});
