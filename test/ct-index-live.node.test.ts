// SPDX-License-Identifier: BUSL-1.1
import { expect, it } from 'vitest';
import { OWNED_INDEX_MAX_STALENESS_MS, ownedIndexIsPartial, parseOwnedIndexCoverage } from '../src/lib/ct-coverage';

// Node only. Keep the bearer out of Vite's exposed variables, redirects and diagnostics.
async function checkIndex(auth: string, request: typeof fetch) {
	const headers = new Headers({ Authorization: auth, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' });
	let id = 0;
	async function rpc(method: string, params: object) {
		const response = await request('https://dns-mcp.blackveilsecurity.com/mcp', {
			method: 'POST',
			headers,
			redirect: 'error',
			signal: AbortSignal.timeout(40_000),
			body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
		});
		if (!response.ok) throw new Error('Index health RPC HTTP ' + response.status);
		const session = response.headers.get('Mcp-Session-Id');
		if (session) headers.set('Mcp-Session-Id', session);
		const body = await response.text();
		const { result } = JSON.parse(/^data: (.+)$/m.exec(body)?.[1] ?? body);
		if (!result || result.isError) throw new Error('Index health RPC failed for ' + method);
		return result;
	}
	const init = await rpc('initialize', {
		protocolVersion: '2025-06-18',
		capabilities: {},
		clientInfo: { name: 'index-health-check', version: '1.0' },
	});
	headers.set('MCP-Protocol-Version', init.protocolVersion);
	const domain = 'example.com';
	const since = new Date(Date.now() - 86_400_000).toISOString().slice(0, 10);
	const list = await rpc('tools/call', { name: 'list_certificates_issued', arguments: { domain, since } });
	const coverage = parseOwnedIndexCoverage(list.structuredContent?.coverage);
	if (!coverage?.freshThrough || !coverage.indexStartedAt) throw new Error('Missing owned coverage');
	expect(coverage.entriesBehind).toBeTypeOf('number');
	expect(Date.now() - Date.parse(coverage.freshThrough)).toBeLessThanOrEqual(OWNED_INDEX_MAX_STALENESS_MS);
	const discovery = await rpc('tools/call', { name: 'discover_subdomains', arguments: { domain } });
	const sources = discovery.structuredContent?.coverage?.perSource;
	const index = sources?.find((s: { source: string }) => s.source === 'certstream');
	expect(index?.historyWindow).toBe('forward-from');
	expect(['ok', 'empty']).toContain(index?.outcome);
	if (ownedIndexIsPartial(coverage)) expect(index.indexExhausted).toBe(false);
}

if (process.env.VITE_LIVE_CT_INDEX === '1') {
	it('uses live bv-ct-index through the certificate and discovery routes', async () => {
		const auth = process.env.BV_MCP_AUTH_HEADER;
		if (!auth) throw new Error('Live index test requires BV_MCP_AUTH_HEADER');
		await checkIndex(auth, fetch);
	}, 125_000);
} else {
	it('checks owned coverage through a synthetic MCP session', async () => {
		const now = new Date().toISOString();
		const replies = [
			{ protocolVersion: '2025-06-18' },
			{ structuredContent: { coverage: { source: 'bv-ct-index', indexStartedAt: now, freshThrough: now, entriesBehind: 10 } } },
			{ structuredContent: { coverage: { perSource: [{ source: 'certstream', historyWindow: 'forward-from', outcome: 'ok', indexExhausted: false }] } } },
		];
		await checkIndex('Bearer synthetic', async () => Response.json({ result: replies.shift() }));
		expect(replies).toHaveLength(0);
	});
}
