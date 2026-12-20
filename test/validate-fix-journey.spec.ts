// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, expect, it, vi } from 'vitest';
import worker from '../src';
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
	'discovers validate_fix and rechecks a change in one session (%s)',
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
			expect(name).toBe('_dmarc.' + domain);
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
			result: { tools: expect.arrayContaining([expect.objectContaining({ name: 'validate_fix' })]) },
		});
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
	},
);
