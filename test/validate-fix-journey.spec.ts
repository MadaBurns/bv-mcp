// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, expect, it, vi } from 'vitest';
import worker from '../src';
import { handleToolsCall } from '../src/handlers/tools';
import { createAnalyticsClient } from '../src/lib/analytics';
import { resetSessions } from '../src/lib/session';
import { createDohResponse } from './helpers/dns-mock';

async function resultBody(response: Response): Promise<unknown> {
	if (!response.headers.get('Content-Type')?.includes('text/event-stream')) return response.json();
	const payload = (await response.text()).split('\n').find((line) => line.startsWith('data:'));
	if (!payload) throw new Error('Missing MCP event data');
	return JSON.parse(payload.slice(5));
}

afterEach(() => {
	vi.restoreAllMocks();
	resetSessions();
});

it.each(['application/json', 'application/json, text/event-stream'])(
	'checks, explains, drafts and rechecks a DMARC change in one session (%s)',
	async (accept) => {
		const key = 'x'.repeat(48);
		let seq = 0;
		let session: string | null = null;
		const post = async (method: string, params: object = {}) => {
			const ctx = createExecutionContext();
			const response = await worker.fetch(
				new Request('https://example.test/mcp?tool_profile=core', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						Accept: accept,
						Authorization: 'Bearer ' + key,
						'CF-Connecting-IP': '192.0.2.84',
						...(session && { 'Mcp-Session-Id': session, 'MCP-Protocol-Version': '2025-11-25' }),
					},
					body: JSON.stringify({ jsonrpc: '2.0', ...(method === 'notifications/initialized' ? {} : { id: ++seq }), method, params }),
				}),
				{ ...env, BV_API_KEY: key, REQUIRE_AUTH: 'true' } as Env,
				ctx,
			);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(method === 'notifications/initialized' ? 202 : 200);
			return response;
		};

		const domain = 'mail.example.com';
		const expected = 'v=DMARC1; p=quarantine; rua=mailto:reports@mail.example.com';
		let current: string | null = expected.replace('quarantine', 'none');
		const dns = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
			const name = new URL(input instanceof Request ? input.url : String(input)).searchParams.get('name') ?? '';
			if (name !== '_dmarc.' + domain) return createDohResponse([], []);
			if (current === null) return createDohResponse([{ name, type: 16 }], [], { status: 2 });
			return createDohResponse([{ name, type: 16 }], [{ name, type: 16, TTL: 60, data: '"' + current + '"' }]);
		});
		const init = await post('initialize', {
			protocolVersion: '2025-11-25',
			capabilities: {},
			clientInfo: { name: 'setup-check', version: '1' },
		});
		expect(init.headers.get('Content-Type')).toContain(accept.includes('text/event-stream') ? 'text/event-stream' : 'application/json');
		session = init.headers.get('Mcp-Session-Id');
		expect(session).toBeTruthy();
		expect(await resultBody(init)).toMatchObject({ result: { protocolVersion: '2025-11-25' } });
		await post('notifications/initialized');
		const listing = await post('tools/list');
		expect(await resultBody(listing)).toMatchObject({
			result: {
				tools: expect.arrayContaining(
					['check_dmarc', 'explain_finding', 'generate', 'validate_fix'].map((name) => expect.objectContaining({ name })),
				),
			},
		});
		const check = await resultBody(await post('tools/call', { name: 'check_dmarc', arguments: { domain, format: 'full' } }));
		expect(check).toMatchObject({
			result: { structuredContent: { findings: expect.arrayContaining([expect.objectContaining({ title: 'DMARC policy set to none' })]) } },
		});
		const explanation = await resultBody(
			await post('tools/call', {
				name: 'explain_finding',
				arguments: { checkType: 'DMARC', status: 'high', details: 'DMARC policy set to none (p=none)', format: 'compact' },
			}),
		);
		expect(explanation).toMatchObject({
			result: { content: expect.arrayContaining([expect.objectContaining({ text: expect.stringContaining('DNS cannot confirm') })]) },
		});
		const plan = await resultBody(
			await post('tools/call', { name: 'generate', arguments: { domain, artifact: 'rollout_plan', format: 'full' } }),
		);
		expect(plan).toMatchObject({
			result: {
				structuredContent: {
					currentPolicy: 'none',
					atTarget: false,
					phases: [{ name: 'Monitor' }, { name: 'Quarantine' }, { name: 'Reject' }],
				},
			},
		});
		expect(JSON.stringify([explanation, plan])).not.toMatch(/pct=|remove _dmarc/i);
		dns.mockClear();
		for (const [match, verdict] of [
			[false, 'not_fixed'],
			[true, 'partial'],
		] as const) {
			const response = await post('tools/call', { name: 'validate_fix', arguments: { domain, check: 'dmarc', expected, format: 'full' } });
			const reply = await resultBody(response);
			expect(reply).toMatchObject({
				result: {
					content: expect.arrayContaining([
						expect.objectContaining({ text: expect.stringContaining('Expected Record Match: ' + (match ? 'YES' : 'NO')) }),
					]),
					structuredContent: { expectedMatch: match, verdict, liveRecord: null },
				},
			});
			expect(JSON.stringify(reply)).not.toContain('reports@');
			current = expected;
		}
		expect(dns).toHaveBeenCalledTimes(2);
		current = null;
		const retry = await post('tools/call', { name: 'validate_fix', arguments: { domain, check: 'dmarc', expected, format: 'compact' } });
		const inconclusive = await resultBody(retry);
		expect(inconclusive).toMatchObject({
			result: {
				content: expect.arrayContaining([expect.objectContaining({ text: expect.stringContaining('NOT ASSESSED') })]),
				structuredContent: { verdict: 'not_assessed', expectedMatch: null, liveRecord: null },
			},
		});
		expect(JSON.stringify(inconclusive)).not.toContain('reports@');
		const held = await resultBody(
			await post('tools/call', { name: 'generate', arguments: { domain, artifact: 'dmarc_record', format: 'full' } }),
		);
		expect(held).toMatchObject({
			result: { structuredContent: { value: '', instructions: [], warnings: [expect.stringContaining('incomplete')] } },
		});
	},
);

it.each(['dmarc_record', 'rollout_plan'])('distinguishes a withheld %s from a successful draft in analytics', async (artifact) => {
	const analytics = createAnalyticsClient();
	const event = vi.spyOn(analytics, 'emitToolEvent');
	const domain = 'example.com';
	let failed = true;
	vi.spyOn(globalThis, 'fetch').mockImplementation(async () => createDohResponse([], [], { status: failed ? 2 : 0 }));
	for (const status of ['inconclusive', 'pass']) {
		const result = await handleToolsCall({ name: 'generate', arguments: { domain, artifact } }, undefined, { analytics });
		expect(result.isError).toBeUndefined();
		expect(event).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ toolName: 'generate', status, isError: false }));
		event.mockClear();
		failed = false;
	}
});
