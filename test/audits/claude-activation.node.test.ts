// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from 'vitest';
import { statements, summarize } from '../../scripts/claude-activation.mjs';

const session = { sid: 's_example', client: 'anthropic/claudeai', weight: 1 };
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
		expect(data.totals[0]).toMatchObject({ created: 3, linked: 1, listed: 1, attempted: 0 });
		expect(data.totals[1]).toMatchObject({ created: 2, linked: 1, listed: 0, succeeded: 1, authenticatedSuccess: 0 });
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
		expect(allSessions).not.toContain('blob3=');
		expect(allSessions).toContain("blob7 IN ('anthropic/claudeai','claude-code')");
		expect(allRequests).toBe(requests);
		expect(requests).not.toContain('claude_connector');
		expect(requests).toContain("timestamp < toDateTime('2026-12-08 00:00:00')");
		for (const invalid of [end, '2026-11-01T00:00:00Z', '2026-11-31T00:00:00Z', start + "'"])
			expect(() => statements(invalid, end)).toThrow();
	});
});
