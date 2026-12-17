// SPDX-License-Identifier: BUSL-1.1
//
// GET /internal/analytics/health: the directory's two health figures, built from stubbed Analytics Engine rows.
// The stub answers by SQL text: the counts query and the top-reasons query are told apart by their SELECT.

import { afterEach, describe, expect, it, vi } from 'vitest';

afterEach(() => {
	vi.restoreAllMocks();
	vi.useRealTimers();
});

const WEB_KEY = 'web-internal-capability-test-key-32-bytes';
const AUTH = { authorization: `Bearer ${WEB_KEY}` };
const CONFIGURED = { BV_WEB_INTERNAL_KEY: WEB_KEY, CF_ACCOUNT_ID: 'acct-1', CF_ANALYTICS_TOKEN: 'ae-token' };

type Counts = Partial<Record<'executed' | 'pre_execution' | 'http_errors' | 'http_server_errors' | 'tool_calls' | 'tool_errors', number>>;

function stub(counts: Counts, reasons: Array<{ reason: string; error_count: number }> = []) {
	return vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
		const sql = String((init as RequestInit).body);
		// AE returns numbers as strings.
		const row = Object.fromEntries(Object.entries(counts).map(([k, v]) => [k, String(v)]));
		const data = sql.includes('AS reason') ? reasons.map((r) => ({ reason: r.reason, error_count: String(r.error_count) })) : [row];
		return new Response(JSON.stringify({ data }), { status: 200, headers: { 'content-type': 'application/json' } });
	});
}

async function health() {
	const { internalRoutes } = await import('../src/internal');
	const res = await internalRoutes.request('/analytics/health', { headers: AUTH }, CONFIGURED);
	return { res, body: (await res.json()) as any };
}

const window30 = (body: any) => body.windows.find((w: any) => w.days === 30);

describe('GET /internal/analytics/health', () => {
	it('90 executed + 10 rejected sign-ins: 10% request errors, degraded, 0% error rate', async () => {
		stub({ executed: 90, pre_execution: 10, http_errors: 10 });
		const { res, body } = await health();
		expect(res.status).toBe(200);
		expect(body.coverage).toBe('labelled_requests_only');
		expect(body.seriesStart).toBe('2026-12-14');
		expect(body.windows.map((w: any) => w.days)).toEqual([1, 7, 30]);
		expect(window30(body)).toMatchObject({ requests: 100, requestErrors: 10, requestErrorPct: 10, errorPct: 0, band: 'degraded' });
	});

	it('4 tool results marked as errors move errorPct to 4 and leave requestErrorPct at 10', async () => {
		stub({ executed: 90, pre_execution: 10, http_errors: 10, tool_calls: 50, tool_errors: 4 });
		const w = window30((await health()).body);
		expect(w).toMatchObject({ requestErrorPct: 10, errorPct: 4, toolCalls: 50, toolErrors: 4 });
	});

	it('counts 5xx http errors in errorPct', async () => {
		stub({ executed: 100, http_errors: 3, http_server_errors: 3 });
		expect(window30((await health()).body)).toMatchObject({ requestErrorPct: 3, errorPct: 3 });
	});

	it.each([
		[2, 'healthy'],
		[3, 'worth_a_look'],
		[5, 'worth_a_look'],
		[6, 'degraded'],
	])('100 requests with %i failures is %s', async (failures, band) => {
		stub({ executed: 100, http_errors: failures });
		expect(window30((await health()).body).band).toBe(band);
	});

	it('lists reasons in order of count, top five', async () => {
		stub({ executed: 10 }, [
			{ reason: 'b', error_count: 2 },
			{ reason: 'a', error_count: 9 },
			{ reason: 'c', error_count: 1 },
			{ reason: 'd', error_count: 1 },
			{ reason: 'e', error_count: 1 },
			{ reason: 'f', error_count: 1 },
		]);
		const reasons = window30((await health()).body).topErrorReasons;
		expect(reasons).toHaveLength(5);
		expect(reasons.slice(0, 2)).toEqual([
			{ reason: 'a', count: 9 },
			{ reason: 'b', count: 2 },
		]);
	});

	it('marks a window reaching before seriesStart partial, and a later one complete', async () => {
		stub({ executed: 1 });
		vi.useFakeTimers({ toFake: ['Date'] });
		vi.setSystemTime(new Date('2026-12-18T00:00:00Z'));
		let body = (await health()).body;
		expect(body.windows.map((w: any) => w.partial)).toEqual([false, true, true]);
		vi.setSystemTime(new Date('2026-12-25T00:00:00Z'));
		body = (await health()).body;
		expect(body.windows.map((w: any) => w.partial)).toEqual([false, false, true]);
		vi.setSystemTime(new Date('2027-02-01T00:00:00Z'));
		body = (await health()).body;
		expect(body.windows.map((w: any) => w.partial)).toEqual([false, false, false]);
	});

	it('reports zero percentages when there are no requests', async () => {
		stub({});
		expect(window30((await health()).body)).toMatchObject({ requests: 0, requestErrorPct: 0, errorPct: 0, band: 'healthy' });
	});

	it('401s without the web key and never queries', async () => {
		const spy = stub({});
		const { internalRoutes } = await import('../src/internal');
		const res = await internalRoutes.request('/analytics/health', {}, CONFIGURED);
		expect(res.status).toBe(401);
		expect(spy).not.toHaveBeenCalled();
	});

	it('502s when a query fails', async () => {
		vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('bad', { status: 422 }));
		const { res, body } = await health();
		expect(res.status).toBe(502);
		expect(body.error).toBe('Analytics query failed');
	});
});
