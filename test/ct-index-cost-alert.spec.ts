// SPDX-License-Identifier: BUSL-1.1

/**
 * The daily CT index cost check: alert only, through the daily digest cron, from yesterday's ledger row read over
 * the BV_CERTSTREAM binding. Synthetic ledger rows only.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';

const WEBHOOK = 'https://hooks.slack.com/test-ct-cost';

const dayOffset = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
const TODAY = dayOffset(0);
const YESTERDAY = dayOffset(-1);
const TWO_DAYS_AGO = dayOffset(-2);

interface LedgerDay {
	day: string;
	r2ClassA: number;
	r2ClassB: number;
	d1Rows: number;
	killed: boolean;
}

const ledgerDay = (day: string, r2ClassA: number, d1Rows: number): LedgerDay => ({ day, r2ClassA, r2ClassB: 0, d1Rows, killed: false });

/** Webhook bodies that mention the CT index; the SPF canary shares the webhook and is filtered out. */
function installFetch() {
	const bodies: string[] = [];
	globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : (input as Request).url;
		if (url === WEBHOOK) bodies.push(String(init?.body ?? ''));
		return new Response('ok');
	}) as typeof fetch;
	return () => bodies.filter((b) => b.includes('CT index'));
}

function binding(respond: () => Response | Promise<Response>) {
	const calls: Array<{ url: string; headers: Headers }> = [];
	const fetcher = {
		fetch: async (url: string, init?: RequestInit) => {
			calls.push({ url, headers: new Headers(init?.headers) });
			return respond();
		},
	} as unknown as Fetcher;
	return { fetcher, calls };
}

const ledger =
	(...days: LedgerDay[]) =>
	() =>
		Response.json({ days });

async function runDigest(env: Record<string, unknown>) {
	const { handleDailyDigest } = await import('../src/scheduled');
	await handleDailyDigest({ ALERT_WEBHOOK_URL: WEBHOOK, BV_CERTSTREAM_ADMIN_KEY: 'test-key', ...env } as never);
}

describe('daily CT index cost check', () => {
	const originalFetch = globalThis.fetch;
	afterEach(() => {
		globalThis.fetch = originalFetch;
		vi.restoreAllMocks();
	});

	it("alerts when yesterday's R2 writes pass the ceiling", async () => {
		const alerts = installFetch();
		const { fetcher, calls } = binding(ledger(ledgerDay(TODAY, 1, 1), ledgerDay(YESTERDAY, 700_000, 500_000)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		expect(calls[0]!.url).toBe('https://certstream/ops/ledger?days=2');
		expect(calls[0]!.headers.get('authorization')).toBe('Bearer test-key');
		const sent = alerts();
		expect(sent).toHaveLength(1);
		expect(sent[0]).toContain(YESTERDAY);
		expect(sent[0]).toContain('700000');
		expect(sent[0]).toContain('250000');
		expect(sent[0]).toContain('1700000');
	});

	it('alerts at the level the December 2026 rise reached (403,366 R2 writes a day)', async () => {
		const alerts = installFetch();
		const { fetcher } = binding(ledger(ledgerDay(YESTERDAY, 403_366, 500_000)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		expect(alerts()).toHaveLength(1);
	});

	it("alerts when yesterday's ledger D1 rows pass the ceiling", async () => {
		const alerts = installFetch();
		const { fetcher } = binding(ledger(ledgerDay(YESTERDAY, 100_000, 1_800_000)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		const sent = alerts();
		expect(sent).toHaveLength(1);
		expect(sent[0]).toContain('1800000');
	});

	it('stays silent when both ledger counts equal their ceilings', async () => {
		const alerts = installFetch();
		const { fetcher, calls } = binding(ledger(ledgerDay(YESTERDAY, 250_000, 1_700_000)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		expect(calls).toHaveLength(1);
		expect(alerts()).toHaveLength(0);
	});

	it('stays silent at the steady level', async () => {
		const alerts = installFetch();
		const { fetcher } = binding(ledger(ledgerDay(YESTERDAY, 122_498, 832_246)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		expect(alerts()).toHaveLength(0);
	});

	it("ignores today's incomplete row", async () => {
		const alerts = installFetch();
		const { fetcher } = binding(ledger(ledgerDay(TODAY, 900_000, 3_000_000), ledgerDay(YESTERDAY, 100_000, 500_000)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		expect(alerts()).toHaveLength(0);
	});

	it('does not alert on an older day when yesterday has no row, and logs the gap', async () => {
		const alerts = installFetch();
		const logged: string[] = [];
		vi.spyOn(console, 'log').mockImplementation((line: unknown) => void logged.push(String(line)));
		vi.spyOn(console, 'warn').mockImplementation((line: unknown) => void logged.push(String(line)));
		const { fetcher } = binding(ledger(ledgerDay(TODAY, 1, 1), ledgerDay(TWO_DAYS_AGO, 900_000, 3_000_000)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		expect(alerts()).toHaveLength(0);
		const hit = logged.find((l) => l.includes('ct_index_ledger_day_missing'));
		expect(hit).toBeDefined();
		expect(hit).toContain(YESTERDAY);
	});

	it('stays silent and lets the digest finish when the binding is absent or answers 500', async () => {
		const alerts = installFetch();
		await expect(runDigest({})).resolves.toBeUndefined();
		const failing = binding(() => new Response('boom', { status: 500 }));
		await expect(runDigest({ BV_CERTSTREAM: failing.fetcher })).resolves.toBeUndefined();
		expect(failing.calls).toHaveLength(1);
		const throwing = { fetch: async () => Promise.reject(new Error('unreachable')) } as unknown as Fetcher;
		await expect(runDigest({ BV_CERTSTREAM: throwing })).resolves.toBeUndefined();
		expect(alerts()).toHaveLength(0);
	});

	it('logs when the ledger call is refused', async () => {
		const alerts = installFetch();
		const logged: string[] = [];
		vi.spyOn(console, 'log').mockImplementation((line: unknown) => void logged.push(String(line)));
		vi.spyOn(console, 'warn').mockImplementation((line: unknown) => void logged.push(String(line)));
		const refused = binding(() => Response.json({ error: 'unauthorized' }, { status: 401 }));
		await runDigest({ BV_CERTSTREAM: refused.fetcher });
		expect(alerts()).toHaveLength(0);
		const hit = logged.find((l) => l.includes('ct_index_ledger_unavailable'));
		expect(hit).toBeDefined();
		expect(hit).toContain('401');
	});

	it('sends the bv-mcp caller name and the resolved token', async () => {
		installFetch();
		const { fetcher, calls } = binding(ledger(ledgerDay(YESTERDAY, 1, 1)));
		await runDigest({ BV_CERTSTREAM: fetcher });
		expect(calls).toHaveLength(1);
		expect(calls[0]!.headers.get('x-bv-caller')).toBe('bv-mcp');
		expect(calls[0]!.headers.get('authorization')).toBe('Bearer test-key');
	});

	// #1675: a call that never answers is not an error, so the catch around the check never saw it.
	it.each([
		['the call never answers', 'nothing'],
		['the body never ends', 'headers'],
		['the body never ends and ignores the time limit', 'deaf stream'],
	])('still sends the digest and logs one error when %s', async (_name, answers) => {
		vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => {
			const controller = new AbortController();
			setTimeout(() => controller.abort(new DOMException('timed out', 'TimeoutError')), 20);
			return controller.signal;
		});
		const digests: string[] = [];
		globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : (input as Request).url;
			if (url === WEBHOOK) digests.push(String(init?.body ?? ''));
			return url.includes('analytics_engine') ? Response.json({ data: [] }) : new Response('ok');
		}) as typeof fetch;
		const logged: string[] = [];
		vi.spyOn(console, 'log').mockImplementation((line: unknown) => void logged.push(String(line)));
		const hung = {
			fetch: (_url: string, init?: RequestInit) => {
				if (answers === 'deaf stream') return Promise.resolve(new Response(new ReadableStream()));
				const untilAborted = new Promise<never>((_resolve, reject) => {
					init?.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true });
				});
				return answers === 'headers' ? Promise.resolve({ status: 200, json: () => untilAborted }) : untilAborted;
			},
		} as unknown as Fetcher;

		const run = runDigest({ BV_CERTSTREAM: hung, CF_ACCOUNT_ID: 'test-account', CF_ANALYTICS_TOKEN: 'test-token' }).then(() => 'finished');
		const outcome = await Promise.race([run, new Promise((resolve) => setTimeout(() => resolve('still waiting'), 3_000))]);

		expect(outcome).toBe('finished');
		expect(logged.filter((l) => l.includes('CT index cost check failed'))).toHaveLength(1);
		expect(logged.some((l) => l.includes('Daily tier digest sent'))).toBe(true);
		expect(digests.length).toBeGreaterThan(0);
	});
});
