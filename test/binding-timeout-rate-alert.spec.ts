// SPDX-License-Identifier: BUSL-1.1

/**
 * Delegation probe timeouts and cut-short answers alert on a sustained rate of that route's calls. Every
 * other binding failure, the other probe routes included, alerts on the first event.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ScheduledEnv } from '../src/scheduled';

type Row = { component: string; degradation_type: string; event_count: number };
type Calls = number | 'query_fails' | 'no_rows' | 'null';

const timeouts = (event_count: number, component = 'infra_probe_delegation'): Row => ({
	component,
	degradation_type: 'binding_timeout',
	event_count,
});
const cutShort = (event_count: number): Row => ({ ...timeouts(event_count), degradation_type: 'binding_partial' });

async function runAlerts(rows: Row[], probeCalls: Calls): Promise<string> {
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
			if (probeCalls === 'no_rows') return Response.json({ data: [] });
			return Response.json({ data: [{ probe_calls: probeCalls === 'null' ? null : probeCalls }] });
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
	return sent.filter((body) => body.includes('Service-binding degradation')).join('\n');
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
		expect(await runAlerts([timeouts(count)], 24)).toBe('');
	});

	it('stays silent when three or more timeouts are a low share of a busy window', async () => {
		expect(await runAlerts([timeouts(5)], 100)).toBe('');
	});

	it('alerts when a quarter of a batch times out', async () => {
		const sent = await runAlerts([timeouts(6)], 24);
		expect(sent).toContain('infra_probe_delegation:binding_timeout=6');
		expect(sent).toContain('25% of delegation probe calls');
		expect(sent).not.toContain('binding_degradation_events');
		expect(sent).not.toMatch(/critical/i);
	});

	it('is critical when half of a batch times out', async () => {
		expect(await runAlerts([timeouts(12)], 24)).toMatch(/critical/i);
	});

	it('is critical when every check of a batch is cut short', async () => {
		const sent = await runAlerts([cutShort(24)], 24);
		expect(sent).toContain('infra_probe_delegation:binding_partial=24');
		expect(sent).toMatch(/critical/i);
	});

	it('adds cut-short answers and timeouts into one rate', async () => {
		expect(await runAlerts([cutShort(3), timeouts(2)], 24)).toBe('');
		expect(await runAlerts([cutShort(3), timeouts(3)], 24)).toContain('6 event(s)');
	});

	it('warns at low traffic when both of two calls fail, but not for a single one', async () => {
		const sent = await runAlerts([timeouts(2)], 2);
		expect(sent).toContain('infra_probe_delegation:binding_timeout=2');
		expect(sent).not.toMatch(/critical/i);
		expect(await runAlerts([timeouts(2)], 3)).toBe('');
		expect(await runAlerts([timeouts(1)], 1)).toBe('');
	});

	it('is critical for ten authoritative-dns timeouts, however many delegation checks are healthy', async () => {
		const sent = await runAlerts([timeouts(10, 'infra_probe')], 50);
		expect(sent).toContain('infra_probe:binding_timeout=10');
		expect(sent).toMatch(/critical/i);
	});

	it.each([
		{ component: 'infra_probe', degradation_type: 'binding_timeout', event_count: 1 },
		{ component: 'infra_probe_delegation', degradation_type: 'binding_5xx', event_count: 1 },
		{ component: 'infra_probe_delegation', degradation_type: 'binding_unavailable', event_count: 1 },
		{ component: 'whois', degradation_type: 'binding_timeout', event_count: 1 },
		{ component: 'tls_probe', degradation_type: 'binding_timeout', event_count: 1 },
	])('still alerts on the first $component $degradation_type', async (row) => {
		expect(await runAlerts([row], 24)).toContain(`${row.component}:${row.degradation_type}=1`);
	});

	it('leaves a below-rate timeout out of an alert raised by another failure, and out of its severity', async () => {
		const sent = await runAlerts([timeouts(1), { component: 'whois', degradation_type: 'binding_5xx', event_count: 1 }], 1);
		expect(sent).toContain('1 event(s)');
		expect(sent).not.toContain('binding_timeout');
		expect(sent).not.toMatch(/critical/i);
	});

	// Without a usable count there is no rate, so the rule for every other binding applies.
	it.each<Calls>(['query_fails', 'no_rows', 'null', 0])('alerts on the first event when the call count is %s', async (calls) => {
		const first = await runAlerts([timeouts(1)], calls);
		expect(first).toContain('infra_probe_delegation:binding_timeout=1');
		expect(first).toContain('binding_degradation_events >= 1');
		expect(first).not.toMatch(/critical/i);
		expect(await runAlerts([timeouts(24)], calls)).toMatch(/critical/i);
		// The severity counts all failures together, as it does for the other bindings.
		expect(await runAlerts([timeouts(3), timeouts(3, 'whois')], calls)).toMatch(/critical/i);
	});

	it('treats a count below the failures it should contain as unusable', async () => {
		expect(await runAlerts([timeouts(6)], 1)).toMatch(/critical/i);
	});
});
