// SPDX-License-Identifier: BUSL-1.1
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PAGE_LIMIT } from '../api/handler';
import { rangeFor } from '../codec';
import { maybeSnapshot } from '../indexer/generations';
import { catalogQuery, createReader, READ_CONCURRENCY } from '../indexer/read';
import type { NameObservation } from '../types';
import { DAY_MS, T, T_S, applyCatalog, catalog, expectedRows, ingest, obs, scanAll, testEnv, withFault } from './indexer-harness';

beforeEach(async () => {
	await applyCatalog();
	let next = 0;
	// Use distinct slots. Eviction is exercised separately, not left to a random collision.
	vi.spyOn(crypto, 'randomUUID').mockImplementation(() => `00000000-0000-4000-8000-${(++next).toString(16).padStart(12, '0')}`);
});
afterEach(() => vi.restoreAllMocks());

const domain = 'busy.test';
const label = (i: number) => String(i).padStart(4, '0');

function measuredReader() {
	const env = testEnv();
	const gets: string[] = [];
	const INDEX = withFault(env.INDEX, 'get', async (...args) => {
		gets.push(String(args[0]));
		return env.INDEX.get(...(args as [string, R2GetOptions]));
	});
	return { gets, reader: createReader(testEnv({ INDEX }), () => T) };
}

/** Both boundary names lie outside the requested prefix. The run's first block starts below the scan. */
async function spanning(i: number, rows: NameObservation[]) {
	await ingest(testEnv(), T + i, [obs('before.test'), ...rows, obs('later.test')]);
}

describe('first page of a frequent prefix', () => {
	it.each(['initial', 'deferred'] as const)('checks the raw count on a complete %s run, including expired rows', async (mode) => {
		const rows = Array.from({ length: 420 }, (_, i) => obs(`n${label(i)}.busy.test`, { issuer: 'T'.repeat(180) }));
		rows[0]!.notAfter = T_S - 1;
		if (mode === 'initial') await spanning(0, rows);
		else await ingest(testEnv(), T, rows);
		const original = (await catalog())[0]!;
		const set = (count: number | null) => testEnv().CURSORS.prepare('UPDATE runs SET rows = ?1 WHERE id = ?2').bind(count, original.id).run();
		await set(original.rows + 1);
		const { reader, gets } = measuredReader();
		// The first page is entirely inside one block. Do not read beyond the evidence needed for it.
		const first = await reader.scan(domain, { limit: 1 });
		expect(first.names).toEqual([rows[1]]);
		expect(first.truncated).toBe(true);
		expect(gets.length).toBeLessThanOrEqual(2);
		await expect(reader.scan(domain, { limit: PAGE_LIMIT })).rejects.toThrow(/row count/);
		await set(original.rows - 1);
		await expect(reader.scan(domain, { limit: PAGE_LIMIT })).rejects.toThrow(/row count/);
		await set(null);
		await expect(reader.scan(domain, { limit: PAGE_LIMIT })).rejects.toThrow(/row count/);
		await set(original.rows);
		expect((await reader.scan(domain, { limit: PAGE_LIMIT })).names).toEqual(rows.slice(1));
		// A resumed range can start in the middle of the object.
		expect(await scanAll(reader, domain, 173)).toEqual(rows.slice(1));
	});

	it('defers broad runs that really contain the domain but only after a full earlier page', async () => {
		const rows = Array.from({ length: PAGE_LIMIT + 1 }, (_, i) => obs(`a${label(i)}.busy.test`));
		await ingest(testEnv(), T, rows);
		for (let i = 1; i <= 24; i++) {
			const later = Array.from({ length: 64 }, (_, j) => obs(`r${label(i)}-${label(j)}.z.busy.test`));
			await spanning(i, later);
			rows.push(...later);
		}
		const expected = expectedRows(rows, T_S);
		const { gets, reader } = measuredReader();
		const first = await reader.scan(domain, { limit: PAGE_LIMIT });
		expect(first.names).toEqual(expected.slice(0, PAGE_LIMIT));
		expect(first.truncated).toBe(true);
		expect(first.cursor).toBe(
			btoa(expected[PAGE_LIMIT - 1]!.key)
				.replace(/\+/g, '-')
				.replace(/\//g, '_')
				.replace(/=+$/, ''),
		);
		const firstReads = gets.length;
		const rest = await reader.scan(domain, { limit: rows.length, cursor: first.cursor });
		expect(rest).toEqual({ names: expected.slice(PAGE_LIMIT), cursor: null, truncated: false });
		expect(firstReads).toBeGreaterThan(0);
		expect(firstReads).toBeLessThanOrEqual(READ_CONCURRENCY + 2);
		expect(await maybeSnapshot(testEnv(), T + 8 * DAY_MS)).toBe(2);
		const copied = measuredReader();
		expect(await copied.reader.scan(domain, { limit: PAGE_LIMIT })).toEqual(first);
		expect(copied.gets.length).toBeLessThanOrEqual(READ_CONCURRENCY + 2);
		await testEnv().CURSORS.prepare("DELETE FROM meta WHERE k LIKE 'ct_first_v2:%'").run();
		const legacy = measuredReader();
		expect(await legacy.reader.scan(domain, { limit: PAGE_LIMIT })).toEqual(first);
		expect(new Set(legacy.gets).size).toBe(25);
	});

	it('folds a first key tied across runs, including a last wildcard and expired observations, without opening each run (#1147)', async () => {
		const rows: NameObservation[] = [];
		for (let i = 0; i < 12; i++) {
			const tie = obs(i === 11 ? '*.a.busy.test' : 'a.busy.test', {
				firstSeen: T_S - 900 - i,
				notAfter: i === 0 ? T_S + 100 : T_S - 1,
			});
			const batch = [tie, ...Array.from({ length: 40 }, (_, j) => obs(`h${label(i)}-${label(j)}.busy.test`))];
			await spanning(i, batch);
			rows.push(...batch);
		}
		const { reader, gets } = measuredReader();
		const page = await reader.scan(domain, { limit: 1 });
		expect(page.names).toEqual(expectedRows(rows, T_S).slice(0, 1));
		expect(page.names[0]).toMatchObject({ wildcard: true, firstSeen: T_S - 911, notAfter: T_S + 100 });
		expect(page.truncated).toBe(true);
		// Every run starts with the same name. Its twelve rows come from the hints; one run is opened to see what follows.
		expect(new Set(gets).size).toBe(1);
		// Without the hints the same page has to open all twelve.
		await testEnv().CURSORS.prepare("DELETE FROM meta WHERE k LIKE 'ct_first_v2:%'").run();
		const legacy = measuredReader();
		expect(await legacy.reader.scan(domain, { limit: 1 })).toEqual(page);
		expect(new Set(legacy.gets).size).toBe(12);
		expect(await scanAll(measuredReader().reader, domain, 7)).toEqual(expectedRows(rows, T_S));
	});

	it('keeps exact apex hits, deeper searches and interleaved pages equal to a raw-row oracle', async () => {
		const rows: NameObservation[] = [];
		for (let i = 0; i < 10; i++) {
			const batch = Array.from({ length: 90 }, (_, j) => obs(`h${label(j * 10 + i)}.long-shared-region.busy.test`));
			if (i === 9) batch.push(obs('*.busy.test'));
			batch.push(obs('aaa.busy.test', { notAfter: T_S - 1 }));
			await spanning(i, batch.reverse());
			rows.push(...batch);
		}
		const expected = expectedRows(rows, T_S);
		const { reader } = measuredReader();
		expect(await scanAll(reader, domain, 173)).toEqual(expected);
		expect(expected[0]).toMatchObject({ name: domain, wildcard: true });
		expect(await scanAll(reader, 'long-shared-region.busy.test', 301)).toEqual(expected.slice(1));
		expect(await scanAll(reader, 'other.busy.test')).toEqual([]);
	});

	it('never borrows a colliding slot from another object, including a write in the same millisecond', async () => {
		vi.mocked(crypto.randomUUID)
			.mockReturnValueOnce('00000000-0000-4000-8000-000000000abc')
			.mockReturnValueOnce('00000000-0000-4000-8000-000000001abc');
		await spanning(
			0,
			Array.from({ length: 40 }, (_, j) => obs(`a${label(j)}.busy.test`)),
		);
		await spanning(
			0,
			Array.from({ length: 40 }, (_, j) => obs(`z${label(j)}.busy.test`)),
		);
		await ingest(testEnv(), T, [obs('m.busy.test'), obs('n.busy.test')]);
		expect((await catalog()).length).toBe(3);
		const hints = await testEnv().CURSORS.prepare("SELECT k, v FROM meta WHERE k LIKE 'ct_first_v2:%'").all<{ k: string; v: string }>();
		expect(hints.results).toHaveLength(1);
		expect(hints.results[0]!.v).toContain(obs('z0000.busy.test').key);
		const { reader } = measuredReader();
		const first = await reader.scan(domain, { limit: 1 });
		expect(first.names).toEqual([obs('a0000.busy.test')]);
		expect(first.truncated).toBe(true);
	});

	it('uses a point lookup for an eligible T0 only, and counts the extra write separately from object PUTs', async () => {
		const db = testEnv().CURSORS;
		await spanning(
			0,
			Array.from({ length: 16 }, (_, i) => obs(`h${label(i)}.busy.test`)),
		);
		const ledger = await db.prepare('SELECT r2_class_a, r2_class_b, d1_rows FROM ops_ledger').first();
		expect(ledger).toEqual({ r2_class_a: 1, r2_class_b: 0, d1_rows: 5 });
		const q = { ...rangeFor(domain), after: null, limit: 10, now: T_S, siblings: false };
		const { sql, params } = catalogQuery(q, true);
		const lookups = async (select: string) => {
			const details = (
				await db
					.prepare('EXPLAIN QUERY PLAN ' + select)
					.bind(...params)
					.all<{ detail: string }>()
			).results.map((x) => x.detail);
			expect(details.some((s) => s.startsWith('SCAN meta'))).toBe(false);
			return details.filter((s) => s.startsWith('SEARCH meta USING INDEX') && s.includes('(k=?)')).length;
		};
		const control = await lookups(catalogQuery(q, false).sql);
		expect(control).toBeGreaterThan(0);
		expect(await lookups(sql)).toBe(control + 1);
		const result = await db
			.prepare(sql)
			.bind(...params)
			.first<string>('first_keys');
		expect(result).toContain(obs('h0000.busy.test').key);
		expect(catalogQuery({ ...q, after: q.lo }, true).sql).not.toContain('first_keys');
		expect(catalogQuery({ ...q, siblings: true }, true).sql).not.toContain('first_keys');
		expect(catalogQuery({ ...q, ...rangeFor('sub.busy.test') }, true).sql).not.toContain('first_keys');
	});
});
