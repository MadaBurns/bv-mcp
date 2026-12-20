// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { describe, expect, it, vi } from 'vitest';
import { createDohResponse } from './helpers/dns-mock';
import worker from '../src';
import { handleToolsList } from '../src/handlers/tools';
import { SERVER_INSTRUCTIONS } from '../src/mcp/server-instructions';

const coreNames = [
	'get_access_context', 'scan_domain', 'compare_baseline', 'explain_finding', 'generate', 'validate_fix',
	'check_mx', 'check_spf', 'check_dkim', 'check_dmarc', 'check_dnssec', 'check_ssl',
];
const full = handleToolsList().tools;
const core = full.filter((tool) => coreNames.includes(tool.name));
const list = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };
const initialize = { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} };
const query = '?tool_profile=core';

async function post(suffix: string, body: unknown, session?: string, expectedStatus = 200, targetEnv: Env = env) {
	const ctx = createExecutionContext();
	const request = new Request('https://example.test/mcp' + suffix, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json', ...(session && { 'Mcp-Session-Id': session }) },
		body: JSON.stringify(body),
	});
	const response = await worker.fetch(request, targetEnv, ctx);
	await waitOnExecutionContext(ctx);
	expect(response.status).toBe(expectedStatus);
	return response;
}

describe('Streamable HTTP discovery profiles', () => {
	it('keeps the complete public wire definitions and bounds core discovery cost', () => {
		expect(core.map((tool) => tool.name).sort()).toEqual([...coreNames].sort());
		expect(handleToolsList('core').tools).toEqual(core);
		expect(core.filter((tool) => tool._meta.recommended)).toEqual(full.filter((tool) => tool._meta.recommended));
		const bytes = (tools: typeof full) => new TextEncoder().encode(JSON.stringify(tools)).byteLength;
		console.log('Discovery JSON bytes', JSON.stringify({ full: bytes(full), core: bytes(core) }));
		expect(bytes(core)).toBeLessThan(bytes(full) / 4);
	});

	// Replay expected choices, without pretending the Worker performs model selection.
	it('keeps NXDOMAIN unassessed across shared and specialist checks in both discovery profiles', async () => {
		const checks = ['check_spf', 'check_dmarc', 'check_mx', 'check_dnssec', 'check_mta_sts', 'check_bimi'];
		const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
			createDohResponse([{ name: 'example.com', type: 1 }], [], { status: 3 }),
		);
		try {
			for (const suffix of ['', query]) {
				const session = (await post(suffix, initialize)).headers.get('Mcp-Session-Id')!;
				expect(session).toBeTruthy();
				const catalog = await (await post(suffix, list, session)).json<{ result: { tools: { name: string }[] } }>();
				const visible = new Set(catalog.result.tools.map((tool) => tool.name));
				const selected = checks.filter((name) => visible.has(name));
				expect(selected).toEqual(suffix ? checks.slice(0, 4) : checks);
				const elapsed: number[] = [];
				// Natural and explicit requests target each check once apiece.
				for (const name of [...selected, ...selected]) {
					const call = { ...list, id: elapsed.length + 3, method: 'tools/call', params: { name, arguments: { domain: 'example.com' } } };
					const start = Date.now();
					const reply = await (await post(suffix, call, session)).json<{ result: { isError?: boolean; content: { text: string }[] } }>();
					elapsed.push(Date.now() - start);
					expect(reply.result.isError).not.toBe(true);
					expect(reply.result.content[0].text).toMatch(/not assessed/i);
					expect(reply.result.content[0].text).toMatch(/NXDOMAIN/i);
				}
				console.log('Profile replay', JSON.stringify({ tools: visible.size, elapsedMs: elapsed }));
			}
			expect(fetchMock).toHaveBeenCalled();
		} finally {
			fetchMock.mockRestore();
		}
	});

	it.each(['', query])('explains first use, SPF limits and authenticated refreshes at initialization (%s)', async (suffix) => {
		const { result } = await (await post(suffix, initialize)).json<{ result: { instructions: string } }>();
		expect(result.instructions).toContain('ask for the domain');
		expect(result.instructions).toContain('receiver decides');
		expect(result.instructions).toContain('Only anonymous callers');
		expect(result.instructions).toContain('Do not infer account tier or quota use');
	});

	it('returns consistent core guidance and discovery for single and batch requests', async () => {
		const response = await post(query, initialize);
		const session = response.headers.get('Mcp-Session-Id');
		expect(session).toBeTruthy();
		const { result } = await response.json<{ result: { instructions: string; serverInfo: { description: string } } }>();
		expect(result.serverInfo.description).toContain(`${core.length} tools`);
		for (const tool of core.filter((t) => t._meta.recommended)) expect(result.instructions).toContain(tool.name);
		expect(result.instructions).not.toContain('*_start');
		expect(await (await post(query, list, session!)).json()).toMatchObject({ result: { tools: core } });
		expect(await (await post(query, [list], session!)).json()).toMatchObject([{ result: { tools: core } }]);
		// A request with no profile always gets the complete catalog, even after core initialization.
		expect(await (await post('', list, session!)).json()).toMatchObject({ result: { tools: full } });
	});

	it('advertises only workflows supported by core and keeps direct prompt requests compatible', async () => {
		const session = (await post(query, initialize)).headers.get('Mcp-Session-Id')!;
		const prompts = { ...list, method: 'prompts/list' };
		const names = async (suffix: string) => {
			const data = await (await post(suffix, prompts, session)).json<{ result: { prompts: { name: string }[] } }>();
			return data.result.prompts.map((p) => p.name);
		};
		expect(await names(query)).toEqual(['full-security-audit', 'policy-compliance-check', 'remediation-workflow', 'email-hardening-guide']);
		expect(await names('')).toHaveLength(7);
		const get = { ...list, method: 'prompts/get', params: { name: 'email-auth-check', arguments: { domain: 'example.test' } } };
		expect(await (await post(query, get, session)).json()).toMatchObject({ result: { messages: expect.any(Array) } });
	});

	it('preserves paid-tool refusal for a direct call outside the core list', async () => {
		const call = {
			jsonrpc: '2.0', id: 3, method: 'tools/call',
			params: { name: 'discover_subdomains', arguments: { domain: 'example.test' } },
		};
		const oauthEnv = { ...env, ENABLE_OAUTH: 'true', OAUTH_SIGNING_SECRET: 'a'.repeat(32), OAUTH_ISSUER: 'https://oauth.example.test' } as Env;
		for (const suffix of ['', query]) {
			const response = await post(suffix, initialize, undefined, 200, oauthEnv);
			const session = response.headers.get('Mcp-Session-Id');
			expect(session).toBeTruthy();
			const denied = await post(suffix, call, session!, 401, oauthEnv);
			expect(denied.headers.get('www-authenticate')).toContain('resource_metadata=');
			expect(await denied.json()).toMatchObject({ error: { code: -32003 } });
		}
	});

	it('leaves default initialization and unknown profiles alone', async () => {
		const response = await post('', initialize);
		expect(await response.json()).toMatchObject({ result: { instructions: SERVER_INSTRUCTIONS } });
		const session = response.headers.get('Mcp-Session-Id');
		expect(await (await post('?tool_profile=unknown', list, session!)).json()).toMatchObject({ result: { tools: full } });
	});
});
