// SPDX-License-Identifier: BUSL-1.1

/** Name server probe timeouts alert on a sustained rate; every other binding failure alerts on the first event. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ScheduledEnv } from '../src/scheduled';

type Row = { component: string; degradation_type: string; event_count: number };

const probeTimeouts = (count: number): Row => ({ component: 'infra_probe', degradation_type: 'binding_timeout', event_count: count });

async function runAlerts(rows: Row[], probeCalls: number | 'query_fails'): Promise<string> {
	const sent: string[] = [];
	globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
		const query = String(init?.body ?? '');
		if (!url.includes('analytics_engine/sql')) {
			sent.push(query);
			return new Response('ok');
		}
		if (query.includes('probe_calls')) {
			if (probeCalls === 'query_fails') return new Response('bad query', { status: 422 });
			return Response.json({ data: [{ probe_calls: probeCalls }] });
		}
		if (query.includes("index1 = 'degradation'")) return Response.json({ data: rows });
		return Response.json({ data: [] });
	}) as typeof fetch;

	const { handleScheduled } = await import('../src/scheduled');
	await handleScheduled({
		CF_ACCOUNT_ID: 'test-account',
		CF_ANALYTICS_TOKEN: 'test-token',
		SCAN_CANARY_ENABLED: 'false',
		ALERT_WEBHOOK_URL: 'https://hooks.slack.com/test',
	} as ScheduledEnv);
	return sent.filter((body) => body.includes('egradation')).join('\n');
}

describe('binding timeout alert', () => {
	let originalFetch: typeof globalThis.fetch;
	beforeEach(() => {
		originalFetch = globalThis.fetch;
		vi.spyOn(console, 'log').mockImplementation(() => {});
	});
	afterEach(() => {
		globalThis.fetch = originalFetch;
		vi.restoreAllMocks();
	});

	it.each([1, 2])('stays silent for %i timeout(s) in a batch of 24 checks', async (count) => {
		expect(await runAlerts([probeTimeouts(count)], 24)).toBe('');
	});

	it('stays silent when three or more timeouts are a low share of a busy window', async () => {
		expect(await runAlerts([probeTimeouts(5)], 100)).toBe('');
	});

	it('alerts when a quarter of a batch times out', async () => {
		const sent = await runAlerts([probeTimeouts(6)], 24);
		expect(sent).toContain('infra_probe:binding_timeout=6');
		expect(sent).toContain('25% of check_ns calls');
		expect(sent).not.toContain('binding_degradation_events');
		expect(sent).not.toMatch(/critical/i);
	});

	it('is critical when half of a batch times out', async () => {
		expect(await runAlerts([probeTimeouts(12)], 24)).toMatch(/critical/i);
	});

	it.each([
		{ component: 'infra_probe', degradation_type: 'binding_5xx', event_count: 1 },
		{ component: 'whois', degradation_type: 'binding_timeout', event_count: 1 },
		{ component: 'tls_probe', degradation_type: 'binding_timeout', event_count: 1 },
	])('still alerts on the first $component $degradation_type', async (row) => {
		expect(await runAlerts([row], 24)).toContain(`${row.component}:${row.degradation_type}=1`);
	});

	it('leaves a below-rate timeout out of an alert raised by another failure', async () => {
		const sent = await runAlerts([probeTimeouts(1), { component: 'infra_probe', degradation_type: 'binding_5xx', event_count: 1 }], 24);
		expect(sent).toContain('1 event(s)');
		expect(sent).not.toContain('binding_timeout');
	});

	it.each(['query_fails' as const, 0])('falls back to the minimum count when the check count is %s', async (calls) => {
		expect(await runAlerts([probeTimeouts(2)], calls)).toBe('');
		expect(await runAlerts([probeTimeouts(3)], calls)).toContain('infra_probe:binding_timeout=3');
	});
});
