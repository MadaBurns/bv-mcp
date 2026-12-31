// SPDX-License-Identifier: BUSL-1.1

/**
 * The async-path failure alert runs every 15 minutes. One lasting fault must give one alert at the start and then
 * at most one a day, through the shared repeat cooldown (src/lib/alert-repeat.ts).
 */

import { afterEach, describe, expect, it, vi } from 'vitest';

const WEBHOOK = 'https://hooks.slack.com/test-queue-repeat';
const DAY_SECONDS = 24 * 60 * 60;

interface Row {
	handler: string;
	error_batch_count: number;
	failure_count: number;
}
const failing = (handler: string, failures = 1, errors = 0): Row => ({ handler, error_batch_count: errors, failure_count: failures });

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
	return { kv, state };
}

describe('async-path failure alert repeats', () => {
	const savedFetch = globalThis.fetch;
	afterEach(() => {
		globalThis.fetch = savedFetch;
		vi.restoreAllMocks();
	});

	function setup(withKv = true) {
		const { kv, state } = clockedKv();
		const web = { status: 200, rows: [] as Row[], sent: [] as string[] };
		vi.spyOn(console, 'log').mockImplementation(() => {});
		globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = input instanceof Request ? input.url : String(input);
			const body = String(init?.body ?? '');
			if (url.includes('analytics_engine/sql')) return Response.json({ data: body.includes("index1 = 'queue_batch'") ? web.rows : [] });
			if (url === WEBHOOK && body.includes('Async-path failures')) web.sent.push(body);
			return new Response('ok', { status: url === WEBHOOK ? web.status : 200 });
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
		return { tick, state, web };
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
		expect(await tick(failing('brand-audit-queue'))).toBe(1);
		expect(await tick(failing('brand-audit-queue'), failing('scanner-queue'))).toBe(1);
		expect(await tick(failing('brand-audit-queue'))).toBe(0);
		expect(await tick(failing('scanner-queue'))).toBe(0);
	});

	it('failed notices do not hide a batch that throws in the same queue', async () => {
		const { tick } = setup();
		expect(await tick(failing('brand-audit-queue'))).toBe(1);
		expect(await tick(failing('brand-audit-queue', 4, 1))).toBe(1);
		expect(await tick(failing('brand-audit-queue', 4, 1))).toBe(0);
	});

	it('a batch that threw does not hide failed notices in the same queue', async () => {
		const { tick } = setup();
		expect(await tick(failing('brand-audit-queue', 4, 1))).toBe(1);
		expect(await tick(failing('brand-audit-queue'))).toBe(1);
		expect(await tick(failing('brand-audit-queue'))).toBe(0);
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
