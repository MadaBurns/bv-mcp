// SPDX-License-Identifier: BUSL-1.1
//
// GET /internal/analytics/health: the directory's two health figures, built from synthetic Analytics Engine
// event rows. The stub runs the counts query's own conditions over those rows (a small evaluator for the
// `SUM(if(<cond>, _sample_interval, 0)) AS name` lines and the WHERE clause), so a wrong condition in the
// query fails here and not only in production. The top-reasons query is answered with a canned list in the
// order its ORDER BY would return.

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { HealthWindow } from '../src/lib/analytics-queries';

afterEach(() => {
	sqlSent.length = 0;
	vi.restoreAllMocks();
	vi.useRealTimers();
});

const WEB_KEY = 'web-internal-capability-test-key-32-bytes';
const AUTH = { authorization: `Bearer ${WEB_KEY}` };
const CONFIGURED = { BV_WEB_INTERNAL_KEY: WEB_KEY, CF_ACCOUNT_ID: 'acct-1', CF_ANALYTICS_TOKEN: 'ae-token' };

type Row = Record<string, string | number>;
type HealthBody = { seriesStart: string; coverage: string; windows: HealthWindow[]; error?: string };

// ─── Synthetic event rows (blob layouts: src/lib/analytics-queries.ts header) ───

const times = (n: number, row: Row): Row[] => Array.from({ length: n }, () => ({ ...row }));
/** An executed request: one `mcp_request` row, outcome in blob13. */
const executed = (n: number, outcome = 'rpc_ok', method = 'tools/call', client = 'unknown', ts?: string) =>
	times(n, { index1: 'mcp_request', blob1: method, blob7: client, blob13: outcome, ...(ts ? { ts } : {}) });
/** A failed HTTP request on the public `/mcp` endpoint: method label, reason, status. */
const httpError = (n: number, method: string, reason: string, status: number, client = 'unknown') =>
	times(n, { index1: 'mcp_http_error', blob1: method, blob2: client, blob3: reason, double1: status });
/** A `tool_call` row, which other doors (internal routes, tenant scans) also write. */
const toolCallRow = (n: number, isError: boolean) => times(n, { index1: 'tool_call', blob1: 'check_spf', blob3: isError ? 'error' : 'ok' });

// ─── A minimal evaluator for the condition subset the counts query uses ───

type Token = string;
function tokenize(src: string): Token[] {
	const out: Token[] = [];
	const re = /\s*(>=|<=|=|\(|\)|,|'[^']*'|\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*)/y;
	const end = src.trimEnd().length;
	let pos = 0;
	while (pos < end) {
		re.lastIndex = pos;
		const m = re.exec(src);
		if (!m) throw new Error(`untokenizable SQL near: ${src.slice(pos)}`);
		out.push(m[1]);
		pos = re.lastIndex;
	}
	return out;
}

function evaluate(cond: string, row: Row): boolean {
	const t = tokenize(cond);
	let i = 0;
	const value = (tok: Token): string | number => (tok.startsWith("'") ? tok.slice(1, -1) : Number(tok));
	const field = (name: string) => row[name] ?? (name.startsWith('double') ? 0 : '');
	const consume = (tok: Token) => {
		if (t[i++] !== tok) throw new Error(`expected ${tok} at ${i - 1} in: ${cond}`);
	};
	const comparison = (): boolean => {
		if (t[i] === '(') {
			i++;
			const r = disjunction();
			consume(')');
			return r;
		}
		const name = t[i++];
		const op = t[i++];
		if (op === 'IN') {
			consume('(');
			const list: Array<string | number> = [value(t[i++])];
			while (t[i] === ',') {
				i++;
				list.push(value(t[i++]));
			}
			consume(')');
			return list.includes(field(name));
		}
		const rhs = value(t[i++]);
		if (op === '=') return field(name) === rhs;
		if (op === '>=') return Number(field(name)) >= Number(rhs);
		if (op === '<=') return Number(field(name)) <= Number(rhs);
		throw new Error(`unsupported operator ${op} in: ${cond}`);
	};
	const conjunction = (): boolean => {
		let r = comparison();
		while (t[i] === 'AND') {
			i++;
			r = comparison() && r;
		}
		return r;
	};
	const disjunction = (): boolean => {
		let r = conjunction();
		while (t[i] === 'OR') {
			i++;
			r = conjunction() || r;
		}
		return r;
	};
	const r = disjunction();
	if (i !== t.length) throw new Error(`trailing tokens in: ${cond}`);
	return r;
}

/** Run the counts query over `rows`: the WHERE clause (minus the time bound) and every SUM(if(...)) column. */
function runCounts(sql: string, rows: Row[]): Array<Record<string, string>> {
	const where = sql.match(/\nWHERE (.+)\n\s+AND timestamp/)![1];
	const kept = rows.filter((r) => evaluate(where, r) && inTimeWindow(sql, r));
	const columns = [...sql.matchAll(/^\s*SUM\(if\((.+), _sample_interval, 0\)\) AS (\w+),?$/gm)];
	expect(columns.length).toBeGreaterThan(0);
	// GROUP BY client: the client expression is blob7 for requests and blob2 for failures.
	const clientOf = (r: Row) => String(r.index1 === 'mcp_request' ? (r.blob7 ?? '') : (r.blob2 ?? ''));
	const groups = new Map<string, Row[]>();
	for (const r of kept) groups.set(clientOf(r), [...(groups.get(clientOf(r)) ?? []), r]);
	return [...groups].map(([client, rs]) => {
		const out: Record<string, string> = { client };
		for (const [, cond, name] of columns) out[name] = String(rs.filter((r) => evaluate(cond, r)).length);
		return out;
	});
}

/** The two timestamp bounds the builders emit: `> NOW() - INTERVAL 'N' DAY` and `>= toDateTime('...')`. Rows without `ts` are "now". */
function inTimeWindow(sql: string, row: Row): boolean {
	const ts = row.ts ? Date.parse(String(row.ts)) : Date.now();
	const days = Number(sql.match(/timestamp > NOW\(\) - INTERVAL '(\d+)' DAY/)![1]);
	const from = Date.parse(sql.match(/timestamp >= toDateTime\('([^']+)'\)/)![1].replace(' ', 'T') + 'Z');
	return ts > Date.now() - days * 86_400_000 && ts >= from;
}

const sqlSent: string[] = [];

function stub(rows: Row[], reasons: Array<{ reason: string; error_count: number; client?: string }> = []) {
	return vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
		const sql = String((init as RequestInit).body);
		// AE returns numbers as strings.
		const data = sql.includes('AS reason')
			? reasons.map((r) => ({ client: r.client ?? 'unknown', reason: r.reason, error_count: String(r.error_count) }))
			: runCounts(sql, rows);
		sqlSent.push(sql);
		return new Response(JSON.stringify({ data }), { status: 200, headers: { 'content-type': 'application/json' } });
	});
}

async function health(): Promise<{ res: Response; body: HealthBody }> {
	const { internalRoutes } = await import('../src/internal');
	const res = await internalRoutes.request('/analytics/health', { headers: AUTH }, CONFIGURED);
	return { res, body: (await res.json()) as HealthBody };
}

const window30 = (body: HealthBody): HealthWindow => body.windows.find((w) => w.days === 30)!;

describe('health counts evaluator (test harness)', () => {
	it('evaluates AND/OR/IN/>= and rejects what it cannot read', () => {
		const row: Row = { index1: 'mcp_http_error', blob1: 'GET', blob3: 'x', double1: 503 };
		expect(evaluate("index1 = 'mcp_http_error' AND (blob1 IN ('GET', 'DELETE') OR blob3 IN ('y'))", row)).toBe(true);
		expect(evaluate("index1 = 'mcp_http_error' AND (blob1 IN ('POST') OR blob3 IN ('y'))", row)).toBe(false);
		expect(evaluate('double1 >= 500', row)).toBe(true);
		expect(() => evaluate('blob1 LIKE 1', row)).toThrow();
	});
});

describe('GET /internal/analytics/health', () => {
	it('90 executed + 10 rejected sign-ins: 100 requests, 10% request errors, degraded, 0% error rate', async () => {
		stub([...executed(90), ...httpError(10, 'initialize', 'credential_rejected', 401)]);
		const { res, body } = await health();
		expect(res.status).toBe(200);
		expect(body.coverage).toBe('public_mcp_failures_only');
		expect(body.seriesStart).toBe('2026-12-14T04:00:00Z');
		expect(body.windows.map((w) => w.days)).toEqual([1, 7, 30]);
		expect(window30(body)).toMatchObject({ requests: 100, requestErrors: 10, requestErrorPct: 10, errorPct: 0, band: 'degraded' });
	});

	it('90 executed + 10 wrong-content-type POSTs: 100 requests, 10%, degraded', async () => {
		stub([...executed(90), ...httpError(10, 'initialize', 'content_type_rejected', 415)]);
		expect(window30((await health()).body)).toMatchObject({ requests: 100, requestErrors: 10, requestErrorPct: 10, band: 'degraded' });
	});

	it('a window holding only rate-limited stream GET failures is 100% request errors, not 0%', async () => {
		stub(httpError(7, 'GET', 'rate_limited', 429));
		expect(window30((await health()).body)).toMatchObject({ requests: 7, requestErrors: 7, requestErrorPct: 100, band: 'degraded' });
	});

	it('counts every session DELETE failure, whatever its reason', async () => {
		stub([...executed(8), ...httpError(1, 'DELETE', 'session_invalid', 404), ...httpError(1, 'DELETE', 'server_error', 500)]);
		expect(window30((await health()).body)).toMatchObject({ requests: 10, requestErrors: 2, requestErrorPct: 20 });
	});

	it('does not add a POST failure written after execution to the total (its mcp_request row already counts it)', async () => {
		stub([
			...executed(90),
			...executed(10, 'rate_limited'),
			...httpError(10, 'tools/call', 'rate_limited', 429),
			...executed(5, 'session_missing', 'ping'),
			...httpError(5, 'ping', 'session_missing', 400),
		]);
		expect(window30((await health()).body)).toMatchObject({ requests: 105, requestErrors: 15 });
	});

	it('99 executed + 1 unlabelled-before-execution failure: 100 requests, 1 request error, 1% on both rates', async () => {
		stub([...executed(99), ...httpError(1, 'tools/call', 'pre_execution_error', 500)]);
		expect(window30((await health()).body)).toMatchObject({ requests: 100, requestErrors: 1, requestErrorPct: 1, errorPct: 1 });
	});

	it('a window holding only pre-execution errors is 100% request errors and degraded, not healthy', async () => {
		stub(httpError(3, 'ping', 'pre_execution_error', 500));
		expect(window30((await health()).body)).toMatchObject({ requests: 3, requestErrorPct: 100, band: 'degraded' });
	});

	it('100 executed requests of which one also has a server_error failure row: 100 requests, not 101', async () => {
		stub([...executed(100), ...httpError(1, 'tools/call', 'server_error', 500)]);
		expect(window30((await health()).body)).toMatchObject({ requests: 100 });
	});

	it('errorPct counts executed requests with outcome tool_error; tool_call rows from other doors do not move it', async () => {
		const base = [...executed(96, 'tool_ok'), ...executed(4, 'tool_error')];
		stub(base);
		const before = window30((await health()).body);
		expect(before).toMatchObject({ requests: 100, toolCalls: 100, toolErrors: 4, errorPct: 4, requestErrorPct: 0 });
		vi.restoreAllMocks();
		stub([...base, ...toolCallRow(30, true), ...toolCallRow(30, false)]);
		expect(window30((await health()).body)).toEqual(before);
	});

	it('counts 5xx failures in errorPct', async () => {
		stub([...executed(97), ...httpError(3, 'tools/call', 'owner_reconciliation_failed', 503)]);
		expect(window30((await health()).body)).toMatchObject({ requests: 100, requestErrorPct: 3, errorPct: 3 });
	});

	it.each([
		[2, 'healthy'],
		[3, 'worth_a_look'],
		[5, 'worth_a_look'],
		[6, 'degraded'],
	])('100 requests with %i failures is %s', async (failures, band) => {
		stub([...executed(100 - failures), ...httpError(failures, 'initialize', 'auth_missing', 401)]);
		const w = window30((await health()).body);
		expect(w.requests).toBe(100);
		expect(w.band).toBe(band);
	});

	it('keeps the reasons in the order the query returned them', async () => {
		const reasons = [
			{ reason: 'a', error_count: 9 },
			{ reason: 'b', error_count: 2 },
			{ reason: 'c', error_count: 1 },
		];
		stub(executed(10), reasons);
		expect(window30((await health()).body).topErrorReasons).toEqual(reasons.map((r) => ({ reason: r.reason, count: r.error_count })));
	});

	it('marks a window reaching before seriesStart partial, and a later one complete', async () => {
		stub(executed(1));
		vi.useFakeTimers({ toFake: ['Date'] });
		vi.setSystemTime(new Date('2026-12-18T00:00:00Z'));
		let body = (await health()).body;
		expect(body.windows.map((w) => w.partial)).toEqual([false, true, true]);
		vi.setSystemTime(new Date('2026-12-25T00:00:00Z'));
		body = (await health()).body;
		expect(body.windows.map((w) => w.partial)).toEqual([false, false, true]);
		vi.setSystemTime(new Date('2027-02-01T00:00:00Z'));
		body = (await health()).body;
		expect(body.windows.map((w) => w.partial)).toEqual([false, false, false]);
	});

	it('reports zero percentages when there are no requests', async () => {
		stub([]);
		expect(window30((await health()).body)).toMatchObject({ requests: 0, requestErrorPct: 0, errorPct: 0, band: 'healthy' });
	});

	it('a 30-day window counts only from the series start and gives the connector slice the directory figures', async () => {
		vi.useFakeTimers({ toFake: ['Date'] });
		vi.setSystemTime(new Date('2026-12-18T00:00:00Z'));
		const before = '2026-12-10T12:00:00Z';
		const after = '2026-12-16T12:00:00Z';
		const conn = 'claude_connector';
		const rows = [
			...executed(1000, 'rpc_ok', 'tools/call', conn, before),
			...executed(1092, 'rpc_ok', 'tools/call', conn, after),
			...httpError(395, 'initialize', 'credential_rejected', 401, conn).map((r) => ({ ...r, ts: after })),
			// 16 further connector failures on requests that executed (their mcp_request rows are already in the total).
			...httpError(16, 'tools/call', 'rate_limited', 429, conn).map((r) => ({ ...r, ts: after })),
		];
		stub(rows, [
			{ client: conn, reason: 'credential_rejected', error_count: 395 },
			{ client: conn, reason: 'rate_limited', error_count: 16 },
		]);
		const w = window30((await health()).body);
		expect(w.partial).toBe(true);
		expect(w.since).toBe('2026-12-14T04:00:00Z');
		expect(w.directory).toMatchObject({ requests: 1487, requestErrors: 411, requestErrorPct: 27.64, band: 'degraded' });
		expect(w.directory.topErrorReasons).toEqual([
			{ reason: 'credential_rejected', count: 395 },
			{ reason: 'rate_limited', count: 16 },
		]);
		expect(w).toMatchObject({ requests: 1487, requestErrors: 411, requestErrorPct: 27.64 });
	});

	it('another client type leaves the connector slice unchanged; the all-clients figures are the sum', async () => {
		const conn = 'claude_connector';
		const base = [...executed(1092, 'rpc_ok', 'tools/call', conn), ...httpError(395, 'initialize', 'credential_rejected', 401, conn), ...httpError(16, 'tools/call', 'rate_limited', 429, conn)];
		const reasons = [{ client: conn, reason: 'credential_rejected', error_count: 395 }];
		stub(base, reasons);
		const alone = window30((await health()).body);
		vi.restoreAllMocks();
		stub([...base, ...executed(500, 'rpc_ok', 'tools/call', 'cursor'), ...httpError(5, 'tools/call', 'rate_limited', 429, 'cursor')], [...reasons, { client: 'cursor', reason: 'rate_limited', error_count: 5 }]);
		const both = window30((await health()).body);
		expect(both.directory).toEqual(alone.directory);
		expect(both).toMatchObject({ requests: alone.requests + 500, requestErrors: alone.requestErrors + 5 });
		expect(both.topErrorReasons[0]).toEqual({ reason: 'credential_rejected', count: 395 });
	});

	it('a window wholly after the series start has the same all-clients figures and no counting-start', async () => {
		vi.useFakeTimers({ toFake: ['Date'] });
		vi.setSystemTime(new Date('2026-12-25T00:00:00Z'));
		stub([...executed(90), ...httpError(10, 'initialize', 'credential_rejected', 401)]);
		const w = (await health()).body.windows.find((x) => x.days === 1)!;
		expect(w).toMatchObject({ requests: 100, requestErrors: 10, requestErrorPct: 10, partial: false, since: null });
	});

	it('isolates connector negotiation and tool outcomes without discounting any request errors', async () => {
		const conn = 'claude_connector';
		stub([
			...httpError(3, 'server/discover', 'protocol_unsupported', 400, conn),
			...httpError(1, 'tools/list', 'protocol_unsupported', 400, conn),
			...httpError(1, 'server/discover', 'protocol_unsupported', 400, 'cursor'),
			...executed(2, 'rpc_ok', 'initialize', conn),
			...executed(1, 'rpc_ok', 'tools/list', conn),
			...executed(1, 'session_invalid', 'tools/list', conn),
			...httpError(1, 'tools/list', 'session_invalid', 404, conn),
			...executed(1, 'auth_required', 'tools/call', conn),
			...httpError(1, 'tools/call', 'auth_required', 401, conn),
			...executed(2, 'tool_ok', 'tools/call', conn),
			...executed(1, 'tool_error', 'tools/call', conn),
			...executed(1, 'tool_ok', 'tools/call', 'cursor'),
		]);
		const w = window30((await health()).body);
		expect(w.directory).toMatchObject({ requests: 12, requestErrors: 6, requestErrorPct: 50, band: 'degraded' });
		expect(w.directoryDiagnostics).toEqual({
			unsupportedDiscoveryRequests: 3,
			invalidSessionRequests: 1,
			successfulInitializations: 2,
			successfulToolListings: 1,
			toolAuthChallenges: 1,
			successfulToolCalls: 2,
			toolErrors: 1,
		});
	});

	it('no connector traffic gives zero figures for the slice', async () => {
		stub([...executed(50), ...httpError(2, 'initialize', 'auth_missing', 401)]);
		const w = window30((await health()).body);
		expect(w.requests).toBe(52);
		expect(w.directory).toEqual({ requests: 0, requestErrors: 0, requestErrorPct: 0, band: 'healthy', topErrorReasons: [] });
	});

	it('sends no more than six SQL statements per call, each free of unsupported syntax', async () => {
		stub(executed(5));
		await health();
		expect(sqlSent).toHaveLength(6);
		for (const sql of sqlSent) expect(sql).not.toMatch(/CASE\s+WHEN|GREATEST|COUNT\(|IN \(SELECT/i);
	});

	it('401s without the web key and never queries', async () => {
		const spy = stub([]);
		const { internalRoutes } = await import('../src/internal');
		const res = await internalRoutes.request('/analytics/health', {}, CONFIGURED);
		expect(res.status).toBe(401);
		expect(spy).not.toHaveBeenCalled();
	});

	it('502s when a query fails', async () => {
		vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('bad', { status: 422 }));
		const { res, body } = await health();
		expect(res.status).toBe(502);
		expect(body.error).toBe('Analytics query failed');
	});
});
