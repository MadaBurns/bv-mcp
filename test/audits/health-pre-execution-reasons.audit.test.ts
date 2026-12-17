// SPDX-License-Identifier: BUSL-1.1
//
// The health route adds `mcp_http_error` rows to the request total only when the request never reached
// execution (which writes its own `mcp_request` row). This pins the reason list against the emitting code:
// a reason added where `mcpHttpFailure` is set, or to the `McpHttpFailure` union, must be classified here.

import { describe, expect, it } from 'vitest';
import indexSrc from '../../src/index.ts?raw';
import httpRequestSrc from '../../src/mcp/http-request.ts?raw';
import analyticsSrc from '../../src/lib/analytics.ts?raw';
import { PRE_EXECUTION_HTTP_REASONS, SESSION_HTTP_REASONS } from '../../src/lib/analytics-queries';

function emitted(): Set<string> {
	const found = new Set<string>();
	for (const src of [indexSrc, httpRequestSrc]) {
		for (const m of src.matchAll(/set\('mcpHttpFailure',\s*([^;]+)\);/g)) {
			for (const lit of m[1].matchAll(/'([a-z_]+)'/g)) found.add(lit[1]);
		}
	}
	// Reasons carried through a result object (execute.ts) are covered by the union below.
	return found;
}

function unionMembers(): Set<string> {
	const block = analyticsSrc.match(/export type McpHttpFailure =([^;]+);/)![1];
	return new Set([...block.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]));
}

describe('health request total: pre-execution reasons', () => {
	const classified = new Set<string>([...PRE_EXECUTION_HTTP_REASONS, ...SESSION_HTTP_REASONS]);

	it('every reason set at an emitting site is classified', () => {
		const set = emitted();
		expect(set.size).toBeGreaterThan(5);
		expect([...set].filter((r) => !classified.has(r))).toEqual([]);
	});

	it('every McpHttpFailure member is classified, and nothing classified is stale', () => {
		expect([...unionMembers()].sort()).toEqual([...classified].sort());
	});
});
