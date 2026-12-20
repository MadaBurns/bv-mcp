// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from 'vitest';
import { statements, summarize } from '../../scripts/claude-activation.mjs';

const session = { init_ua: 'claude_connector', sid: 's_example', client: 'anthropic/claudeai', weight: 1 };
const list = { sid: session.sid, method: 'tools/list', auth: 'anon', rpc: 'jsonrpc_ok', outcome: 'unknown', weight: 1 };
const call = { ...list, method: 'tools/call' };
describe('Claude connector activation report', () => {
	it('counts distinct sessions per stage, preserving retries, unknown outcomes and sampling', () => {
		const data = summarize(
			[session],
			[
				list,
				list,
				{ ...call, outcome: 'auth_required', rpc: 'jsonrpc_error' },
				{ ...call, outcome: 'tool_ok', auth: 'auth', weight: 2 },
				call,
			],
		);
		expect(data.totals[0]).toMatchObject({
			created: 1,
			linked: 1,
			listed: 1,
			attempted: 1,
			challenged: 1,
			succeeded: 1,
			authenticatedSuccess: 1,
			unknownOutcome: 1,
		});
		expect(data.totals[0]).toMatchObject({ withRequest: 1, callRows: 3, successRows: 1, challengeRows: 1 });
		expect(data.sampledLinkedRequests).toBe(true);
		expect(JSON.stringify(data)).not.toContain(session.sid);
	});
	it('excludes missing, duplicate and unlinked identifiers and keeps Claude Code separate', () => {
		const data = summarize(
			[
				session,
				{ ...session, sid: 'none' },
				{ ...session, sid: 'collision' },
				{ ...session, sid: 'collision', client: 'claude-code' },
				{ ...session, client: 'claude-code', sid: 'code' },
			],
			[list, ...['none', 'collision', 'other', 'code'].map((sid) => ({ ...call, sid, outcome: 'tool_ok' }))],
		);
		expect(data.unmatchedCalls).toEqual({ missingId: 1, ambiguousId: 1, outsideCohort: 1 });
		expect(data.totals[0]).toMatchObject({ created: 3, linked: 1, listed: 1, attempted: 0 });
		expect(data.totals[1]).toMatchObject({ created: 2, linked: 1, listed: 0, succeeded: 1, authenticatedSuccess: 0 });
	});
	it('distinguishes possible joins from observed discovery and excludes reads and calls from list-only sessions', () => {
		const sessions = ['idle', 'sync', 'read', 'prompt', 'call', 'failed'].map((sid) => ({ ...session, sid }));
		const discovery = sessions.slice(1).flatMap(({ sid }) =>
			['tools/list', 'prompts/list', 'resources/list'].map((method) => ({
				...list, sid, method, rpc: sid === 'failed' && method === 'resources/list' ? 'jsonrpc_error' : 'jsonrpc_ok',
			})),
		);
		const data = summarize(sessions, [
			...discovery,
			{ ...list, sid: 'read', method: 'resources/read' },
			{ ...list, sid: 'prompt', method: 'prompts/get' },
			{ ...call, sid: 'call', outcome: 'tool_error' },
			{ ...call, sid: '', weight: 10 },
		]);
		expect(data.totals[0]).toMatchObject({ linked: 6, withRequest: 5, listedAll: 4, listedAllWithoutCallOrRead: 1, attempted: 1 });
		expect(data.unmatchedCalls.missingId).toBe(1);
		expect(data.sampledRequestStream).toBe(true);
		expect(data.sampledLinkedRequests).toBe(false);
	});
	it('isolates sampling by client and keeps request counts separate from sessions across sign-in', () => {
		const data = summarize(
			[session, { ...session, sid: 'code', client: 'claude-code', weight: 4 }],
			[
				list,
				{ ...list, method: 'resources/list', auth: 'auth' },
				{ ...list, method: 'prompts/list', auth: 'auth' },
				{ ...call, outcome: 'auth_required', rpc: 'jsonrpc_error' },
				{ ...call, auth: 'auth', outcome: 'tool_ok' },
				{ ...call, auth: 'auth', outcome: 'tool_ok' },
				{ ...list, sid: 'code', weight: 3 },
				{ ...call, sid: 'code', weight: 2, outcome: 'tool_ok' },
			],
		);
		expect(data).toMatchObject({ sampledSessionRows: true, sampledLinkedRequests: true, sampledRequestStream: true });
		expect(data.totals[0]).toMatchObject({
			sampledSessionRows: false, sampledLinkedRequests: false, sampledCallRows: false,
			listedAll: 1, attempted: 1, succeeded: 1, callRows: 3,
			byRequestAuth: {
				auth: { listed: 0, listedAll: 0, attempted: 1, callRows: 2, succeeded: 1, successRows: 2, challengeRows: 0 },
				anon: { listed: 1, listedAll: 0, attempted: 1, callRows: 1, succeeded: 0, challenged: 1, challengeRows: 1 },
			},
		});
		expect(data.totals[1]).toMatchObject({
			sampledSessionRows: true, sampledLinkedRequests: true, sampledCallRows: true,
			byRequestAuth: { anon: { listed: 1, successRows: 1 }, auth: { listed: 0, callRows: 0 } },
		});
	});
	it('distinguishes sampled discovery from unsampled calls in a single client cohort', () => {
		const data = summarize([session], [
			{ ...list, auth: 'auth', weight: 2 },
			{ ...list, auth: 'auth', method: 'resources/list' },
			{ ...list, auth: 'auth', method: 'prompts/list' },
			{ ...call, outcome: 'tool_ok' },
		]);
		expect(data.totals[0]).toMatchObject({
			sampledLinkedRequests: true, sampledCallRows: false, authenticatedSuccess: 0,
			byRequestAuth: { auth: { listedAll: 1, attempted: 0 }, anon: { listed: 0, succeeded: 1 } },
		});
	});
	it('keeps declared names separate from proxy classification without inferring a product', () => {
		const proxied = { ...session, sid: 'proxy-example', client: 'claude-code' };
		const other = { ...proxied, sid: 'other-example', init_ua: 'other' };
		const data = summarize([session, proxied, other], [
			list,
			{ ...call, sid: proxied.sid, auth: 'auth', outcome: 'tool_ok' },
			{ ...call, sid: proxied.sid, auth: 'auth', outcome: 'tool_ok' },
			{ ...call, sid: other.sid, outcome: 'auth_required', rpc: 'jsonrpc_error', weight: 2 },
		]);
		expect(data.productScope).toContain('Claude.ai can declare claude-code');
		expect(data.totals[0].byInitUa.claude_connector).toMatchObject({ created: 1, listed: 1, attempted: 0 });
		expect(data.totals[1]).toMatchObject({
			created: 2, attempted: 2, callRows: 3, succeeded: 1, challenged: 1,
			byInitUa: {
				claude_connector: { created: 1, linked: 1, succeeded: 1, successRows: 2, sampledCallRows: false },
				other: { created: 1, linked: 1, challenged: 1, challengeRows: 1, sampledCallRows: true },
			},
			byRequestAuth: { auth: { succeeded: 1 }, anon: { challenged: 1 } },
		});
		expect(JSON.stringify(data)).not.toContain(proxied.sid);
		expect(() => summarize([{ ...session, init_ua: 'raw-client' }], [list])).toThrow(/UA bucket/);
	});
	it('does not use unrelated client activity as a Claude positive control', () => {
		expect(() => summarize([{ ...session, client: 'other' }], [list])).toThrow(/positive control/);
	});
	it('refuses missing, malformed, uncorrelated or capped evidence', () => {
		expect(() => summarize([], [list])).toThrow();
		expect(() => summarize([session], [{ ...list, weight: 0 }])).toThrow();
		expect(() => summarize([session], [{ ...list, auth: '' }])).toThrow();
		expect(() => summarize([session], [{ ...list, sid: 'other' }])).toThrow();
		expect(() => summarize([session], Array(50000).fill(list))).toThrow();
	});
	it('validates bounded UTC windows and permits client changes after initialization', () => {
		const start = '2026-12-01T00:00:00Z',
			end = '2026-12-08T00:00:00Z';
		const [sessions, requests] = statements(start, end);
		expect(sessions).toContain("blob3='claude_connector'");
		const [allSessions, allRequests] = statements(start, end, true);
		expect(allSessions).not.toContain("AND blob3=");
		expect(allSessions).toContain("if(blob3='claude_connector','claude_connector','other') AS init_ua");
		expect(allSessions).toContain("blob7 IN ('anthropic/claudeai','claude-code')");
		expect(allRequests).toBe(requests);
		expect(requests).not.toContain('claude_connector');
		expect(requests).not.toContain('blob9 NOT IN');
		for (const method of ['prompts/list', 'resources/list', 'prompts/get', 'resources/read']) expect(requests).toContain(method);
		expect(requests).toContain("timestamp < toDateTime('2026-12-08 00:00:00')");
		for (const invalid of [end, '2026-11-01T00:00:00Z', '2026-11-31T00:00:00Z', start + "'"])
			expect(() => statements(invalid, end)).toThrow();
	});
});
