// SPDX-License-Identifier: BUSL-1.1
/** GET /ops/ledger: the read-only ops ledger, the admin caller and the bv-mcp read caller only, over a fake D1. */

import { describe, expect, it } from 'vitest';
import { handleApiRequest } from '../api/handler';
import type { IndexReader } from '../types';

const ADMIN = 'test-admin-key';
const READ_KEY = 'test-read-key';
const reader = {} as IndexReader;

interface Row {
	day: string;
	r2_class_a: number | null;
	r2_class_b: number | null;
	d1_rows: number | null;
	killed: number | null;
}

function fakeDb(rows: Row[]) {
	const seen = { sql: '', limit: -1 };
	const db = {
		prepare(sql: string) {
			seen.sql = sql;
			return {
				bind(limit: number) {
					seen.limit = limit;
					return { all: async () => ({ results: rows.slice(0, limit) }) };
				},
			};
		},
	} as unknown as D1Database;
	return { db, seen };
}

const ROWS: Row[] = [
	{ day: '2026-12-15', r2_class_a: 10, r2_class_b: 20, d1_rows: 30, killed: 0 },
	{ day: '2026-12-14', r2_class_a: 700_000, r2_class_b: 5, d1_rows: 2_600_000, killed: 1 },
];

async function call(db: D1Database, path: string, headers: Record<string, string>) {
	return handleApiRequest(
		new Request(`https://bv-ct-index${path}`, { headers }),
		{ CT_INDEX_ADMIN_KEY: ADMIN, CT_INDEX_KEY_BV_MCP: READ_KEY },
		{ reader, ledgerDb: db },
	);
}

describe('GET /ops/ledger', () => {
	it('returns the newest ledger days for the admin key', async () => {
		const { db, seen } = fakeDb(ROWS);
		const response = await call(db, '/ops/ledger?days=2', { authorization: `Bearer ${ADMIN}` });
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({
			days: [
				{ day: '2026-12-15', r2ClassA: 10, r2ClassB: 20, d1Rows: 30, killed: false },
				{ day: '2026-12-14', r2ClassA: 700_000, r2ClassB: 5, d1Rows: 2_600_000, killed: true },
			],
		});
		expect(seen.sql).toMatch(/^SELECT day, r2_class_a, r2_class_b, d1_rows, killed FROM ops_ledger ORDER BY day DESC LIMIT \?$/);
		expect(seen.sql).not.toMatch(/INSERT|UPDATE|DELETE/i);
	});

	it('returns the ledger for the bv-mcp read caller', async () => {
		const { db } = fakeDb(ROWS);
		const response = await call(db, '/ops/ledger', { authorization: `Bearer ${READ_KEY}`, 'x-bv-caller': 'bv-mcp' });
		expect(response.status).toBe(200);
		expect(((await response.json()) as { days: unknown[] }).days).toHaveLength(2);
	});

	it('refuses another read caller', async () => {
		const { db, seen } = fakeDb(ROWS);
		const response = await handleApiRequest(
			new Request('https://bv-ct-index/ops/ledger', { headers: { authorization: 'Bearer other-key', 'x-bv-caller': 'bv-web-prod' } }),
			{ CT_INDEX_ADMIN_KEY: ADMIN, CT_INDEX_KEY_BV_WEB_PROD: 'other-key' },
			{ reader, ledgerDb: db },
		);
		expect(response.status).toBe(401);
		expect(seen.limit).toBe(-1);
	});

	it('refuses a caller without a key', async () => {
		const { db } = fakeDb(ROWS);
		const response = await call(db, '/ops/ledger', {});
		expect(response.status).toBe(401);
	});

	it('clamps days to 14', async () => {
		const { db, seen } = fakeDb(ROWS);
		await call(db, '/ops/ledger?days=500', { authorization: `Bearer ${ADMIN}` });
		expect(seen.limit).toBe(14);
		await call(db, '/ops/ledger?days=0', { authorization: `Bearer ${ADMIN}` });
		expect(seen.limit).toBe(1);
		await call(db, '/ops/ledger', { authorization: `Bearer ${ADMIN}` });
		expect(seen.limit).toBe(2);
	});

	it('returns zero for a null count', async () => {
		const { db } = fakeDb([{ day: '2026-12-13', r2_class_a: null, r2_class_b: null, d1_rows: null, killed: null }]);
		const response = await call(db, '/ops/ledger?days=1', { authorization: `Bearer ${ADMIN}` });
		expect(await response.json()).toEqual({ days: [{ day: '2026-12-13', r2ClassA: 0, r2ClassB: 0, d1Rows: 0, killed: false }] });
	});
});
