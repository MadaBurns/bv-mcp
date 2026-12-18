// SPDX-License-Identifier: BUSL-1.1
//
// The health route's request total is `mcp_request` rows (executed requests) plus the `mcp_http_error` rows of
// requests that never reached execution. For a POST to `/mcp` that second part rests on an explicit failure label
// (`PRE_EXECUTION_HTTP_REASONS`), because a reason derived from the HTTP status alone is also written after
// execution. This pins both halves against the code:
//
// 1. every early return in the `/mcp` POST path that answers before execution, after the method label is set,
//    sets `mcpHttpFailure` (otherwise its row falls back to a status-derived reason and drops out of the total);
// 2. no status-derived reason is in the list (otherwise an executed request would be counted twice);
// 3. every label the code can set is classified as pre-execution or executed.

import { describe, expect, it } from 'vitest';
import indexSrc from '../../src/index.ts?raw';
import httpRequestSrc from '../../src/mcp/http-request.ts?raw';
import analyticsSrc from '../../src/lib/analytics.ts?raw';
import { PRE_EXECUTION_HTTP_REASONS } from '../../src/lib/analytics-queries';

/** POST failures that reach execution: they write an `mcp_request` row, so they are already in the total. */
const EXECUTED_POST_REASONS = ['session_missing', 'session_invalid'];

const LABEL_SET = "c.set('mcpHttpFailure'";

/** A return of a value built by a helper that sets the label itself, e.g. `return versionError;`. */
const DELEGATES: Record<string, { fn: string; src: string }> = {
	versionError: { fn: 'rejectUnsupportedVersion', src: httpRequestSrc },
};

/** Blocks in which the method label is never set, so no failure row is written. */
const UNLABELLED_BLOCK = /accessContextBody|boundDoor/;

function regionOf(src: string, from: string, to: string): [number, number] {
	const start = src.indexOf(from);
	expect(start, `region start not found: ${from}`).toBeGreaterThan(-1);
	const end = src.indexOf(to, start);
	expect(end, `region end not found: ${to}`).toBeGreaterThan(start);
	return [start, end];
}

/** Start index of the innermost `{` enclosing `pos` (template `${}` pairs are balanced, so they cancel out). */
function enclosingBrace(src: string, pos: number): number {
	let depth = 0;
	for (let i = pos - 1; i >= 0; i--) {
		if (src[i] === '}') depth++;
		else if (src[i] === '{') {
			if (depth === 0) return i;
			depth--;
		}
	}
	return -1;
}

const lineStart = (src: string, pos: number) => src.lastIndexOf('\n', pos) + 1;

/** True when the delegate helper sets the label before it returns a response. */
function delegateSetsLabel(name: string): boolean {
	const d = DELEGATES[name];
	if (!d) return false;
	const start = d.src.indexOf(`export function ${d.fn}(`);
	if (start < 0) return false;
	const body = d.src.slice(start, d.src.indexOf('\n}\n', start));
	const set = body.indexOf(LABEL_SET);
	const firstResponse = body.search(/return (?:Response|body|sse)/);
	return set > -1 && firstResponse > set;
}

/** Each pre-execution `return` in [start, end) of `src` that answers without setting the failure label. */
function unlabelledReturns(src: string, start: number, end: number): { checked: number; missing: string[] } {
	let checked = 0;
	const missing: string[] = [];
	const re = /\breturn\b\s*([^;]*);/g;
	re.lastIndex = start;
	for (let m = re.exec(src); m && m.index < end; m = re.exec(src)) {
		const expr = m[1].trim();
		if (expr === 'next()') continue;
		// Walk the enclosing blocks inside the region; skip a return whose path never carries the method label.
		const chain: number[] = [];
		for (let b = enclosingBrace(src, m.index); b >= start; b = enclosingBrace(src, b)) chain.push(b);
		if (chain.some((b) => UNLABELLED_BLOCK.test(src.slice(lineStart(src, b), b)))) continue;
		checked++;
		const where = src.slice(lineStart(src, m.index), m.index + m[0].length).trim();
		// `if (x) return y;` has no block of its own: only a delegate that labels the response is accepted.
		const braceless = /\)\s*$/.test(src.slice(0, m.index));
		const labelled = braceless ? delegateSetsLabel(expr) : src.slice(chain[0] ?? start, m.index).includes(LABEL_SET) || delegateSetsLabel(expr);
		if (!labelled) missing.push(where);
	}
	return { checked, missing };
}

/** The `/mcp` POST path from the moment the method label is set until execution starts. */
function postPathViolations(src: string) {
	const [mwStart, mwEnd] = regionOf(src, "c.set('mcpHttpMethod', mcpMethodLabel(body));", 'return next();');
	const [hStart, hEnd] = regionOf(src, "app.post('/mcp', async (c) => {", 'buildHttpExecutionOptions(c, request');
	const middleware = unlabelledReturns(src, mwStart, mwEnd);
	const handler = unlabelledReturns(src, hStart, hEnd);
	return { middleware, handler, missing: [...middleware.missing, ...handler.missing] };
}

function emitted(): Set<string> {
	const found = new Set<string>();
	for (const src of [indexSrc, httpRequestSrc]) {
		for (const m of src.matchAll(/set\('mcpHttpFailure',\s*([^;]+)\);/g)) {
			for (const lit of m[1].matchAll(/'([a-z_]+)'/g)) found.add(lit[1]);
		}
	}
	return found;
}

function unionMembers(): Set<string> {
	const block = analyticsSrc.match(/export type McpHttpFailure =([^;]+);/)![1];
	return new Set([...block.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]));
}

/** Reasons `emitMcpHttpError` derives from the status when no label is set. */
function statusDerivedReasons(): Set<string> {
	const map = analyticsSrc.match(/const HTTP_ERROR_REASONS = new Map[^;]+;/)![0];
	const fallback = analyticsSrc.match(/const blobs = \[method, client, reason \?\?[^\n]+/)![0];
	return new Set([...`${map}\n${fallback}`.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]));
}

describe('health request total: pre-execution failures on the /mcp POST path', () => {
	it('every early return before execution, after the method label is set, sets a failure label', () => {
		const { middleware, handler, missing } = postPathViolations(indexSrc);
		// Positive control: the sign-in throttle, auth outage, rejected credential and legacy proof in the
		// middleware; content type, owner reconciliation, protocol version and batch size in the handler.
		expect(middleware.checked).toBeGreaterThanOrEqual(4);
		expect(handler.checked).toBeGreaterThanOrEqual(4);
		expect(missing).toEqual([]);
	});

	it('catches a return whose label is removed (negative control)', () => {
		for (const label of ['content_type_rejected', 'owner_reconciliation_failed', 'legacy_owner_proof_invalid', 'batch_too_large']) {
			const mutated = indexSrc.replace(`${LABEL_SET}, '${label}');`, '');
			expect(mutated, label).not.toBe(indexSrc);
			expect(postPathViolations(mutated).missing, label).toHaveLength(1);
		}
		const noDelegateLabel = { ...DELEGATES.versionError };
		expect(delegateSetsLabel('versionError')).toBe(true);
		DELEGATES.versionError = { ...noDelegateLabel, src: httpRequestSrc.replace(`${LABEL_SET}, 'protocol_unsupported');`, '') };
		try {
			expect(postPathViolations(indexSrc).missing).toEqual(['if (versionError) return versionError;']);
		} finally {
			DELEGATES.versionError = noDelegateLabel;
		}
	});

	it('no reason derived from the status alone is counted as pre-execution', () => {
		const derived = statusDerivedReasons();
		expect([...derived]).toEqual(expect.arrayContaining(['invalid_request', 'content_type', 'rate_limited', 'server_error', 'forbidden']));
		expect(PRE_EXECUTION_HTTP_REASONS.filter((r) => derived.has(r))).toEqual([]);
	});

	it('the POST failure emitter labels a server error with no request row pre_execution_error', () => {
		expect(PRE_EXECUTION_HTTP_REASONS).toContain('pre_execution_error');
		expect(unionMembers().has('pre_execution_error')).toBe(true);
		expect(indexSrc).toMatch(/failure = 'pre_execution_error'/);
		expect(statusDerivedReasons().has('pre_execution_error')).toBe(false);
	});

	it('every label set at an emitting site, and every McpHttpFailure member, is classified', () => {
		const classified = new Set<string>([...PRE_EXECUTION_HTTP_REASONS, ...EXECUTED_POST_REASONS]);
		const set = emitted();
		expect(set.size).toBeGreaterThan(5);
		expect([...set].filter((r) => !classified.has(r))).toEqual([]);
		expect([...unionMembers()].sort()).toEqual([...classified].sort());
	});
});
