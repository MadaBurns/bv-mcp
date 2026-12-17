// SPDX-License-Identifier: BUSL-1.1
import { beforeEach, describe, expect, it } from 'vitest';
import { encodeRun, rangeFor, serializeBlockIndex } from '../codec';
import { FirstKeys, firstRow } from '../indexer/first-keys';
import { createReader } from '../indexer/read';
import { T, T_S, applyCatalog, catalog, expectedRows, ingest, obs, scanAll, testEnv, withFault } from './indexer-harness';

beforeEach(applyCatalog);

const domain = 'busy.test';
const { lo } = rangeFor(domain);
const clock = () => T;
const data = (prefix: string, count = 20) =>
	Array.from({ length: count }, (_, i) => obs(`${prefix}${String(i).padStart(3, '0')}.busy.test`));
/** The line of a slot value that the catalog query hands the reader for `at`. */
const lineOf = (v: string, at = lo) => v.split('\n').find((line) => line.startsWith(at + '\x01') || line.startsWith(at + '\t'));

async function heads() {
	const db = testEnv().CURSORS;
	const { results } = await db.prepare("SELECT k, v FROM meta WHERE k LIKE 'ct_first_v2:%'").all<{ k: string; v: string }>();
	return results;
}

async function seed(prefix: string) {
	const batch = data(prefix);
	await ingest(testEnv(), T, [obs('a.test'), ...batch, obs('z.test')]);
	const list = await heads();
	expect(list).toHaveLength(1);
	const r2 = (await catalog())[0]!.r2_key;
	const { k, v } = list[0]!;
	expect(await firstRow(lineOf(v), r2, lo)).toEqual({ row: batch[0], next: batch[1]!.key });
	return { r2, k, v, batch };
}

describe('T0 first-key integrity', () => {
	it.each(['wrong object', 'late key', 'truncated', 'over limit', 'binary'] as const)(
		'falls back on a %s hint while keeping earlier hits',
		async (fault) => {
			const { r2, k, v, batch } = await seed('a');
			const env = testEnv();
			await ingest(env, T + 1, [obs('m.busy.test'), obs('n.busy.test')]);
			const late = v.replace(batch[0]!.key, obs('z000.busy.test').key);
			expect(late).not.toBe(v);
			if (fault === 'wrong object') {
				expect(await firstRow(lineOf(v), r2 + '.different', lo)).toBeNull();
				// Keep the slot, but copy the valid payload from a different immutable object.
				const builder = new FirstKeys();
				await encodeRun(data('z'), { onPrefixKey: builder.add.bind(builder) });
				const replacement = await builder.statement(env.CURSORS, 'other-' + r2);
				await replacement!.run();
				expect((await heads())[0]!.v).not.toBe(v);
			} else {
				const wrong = {
					'late key': late,
					truncated: v.slice(0, -1),
					'over limit': v + 'x'.repeat(7000),
					binary: Uint8Array.of(0, 1, 2),
				}[fault];
				expect(await firstRow(typeof wrong === 'string' ? lineOf(wrong) : wrong, r2, lo)).toBeNull();
				await env.CURSORS.prepare('UPDATE meta SET v = ?1 WHERE k = ?2').bind(wrong, k).run();
			}
			const first = await createReader(env, clock).scan(domain, { limit: 1 });
			expect(first.names).toEqual([batch[0]]);
			expect(first.truncated).toBe(true);
		},
	);

	it('validates a late manifest even when earlier rows would have filled the page', async () => {
		const { r2 } = await seed('z');
		const env = testEnv();
		await ingest(env, T + 1, [obs('a.busy.test'), obs('b.busy.test')]);
		await env.CURSORS.prepare("UPDATE runs SET block_index = X'0100' WHERE r2_key = ?1").bind(r2).run();
		await expect(createReader(env, clock).scan(domain, { limit: 1 })).rejects.toThrow('Empty block index');
	});

	it.each(['busy.test', 'a.busy.test'])('does not skip a contradictory block start at %s', async (name) => {
		const { r2, batch } = await seed('z');
		const env = testEnv();
		const before = await encodeRun([obs('a.test')]);
		const after = await encodeRun([...batch, obs('z.test')]);
		expect(after.blockIndex).toHaveLength(1);
		const bytes = new Uint8Array([...before.bytes, ...after.bytes]);
		const index = serializeBlockIndex([
			...before.blockIndex,
			{ firstKey: obs(name).key, offset: before.bytes.length, length: after.bytes.length },
		]);
		await env.INDEX.put(r2, bytes);
		await env.CURSORS.prepare('UPDATE runs SET block_index = ?1, bytes = ?2 WHERE r2_key = ?3').bind(index, bytes.length, r2).run();
		// A trusted 'z' bound would let this other run win without checking the earlier advertised start.
		await ingest(env, T + 1, [obs('m.busy.test'), obs('n.busy.test')]);
		await expect(createReader(env, clock).scan(domain, { limit: 1 })).rejects.toThrow('not key-sorted');
	});

	it('never uses the bound after a first row as a result or as proof of truncation when the object is missing', async () => {
		const { r2, batch } = await seed('z');
		const env = testEnv();
		await ingest(env, T + 1, [obs('a.busy.test')]);
		await env.INDEX.delete(r2);
		// The checksummed first row is a recorded row: it can fill a page and prove that the page is truncated.
		const first = createReader(env, clock);
		expect(await first.scan(domain, { limit: 1 })).toMatchObject({ names: [obs('a.busy.test')], truncated: true });
		expect(first.stats?.catalogRetries).toBe(0);
		// Whether anything follows that row is only known from the object.
		const reader = createReader(env, clock);
		await expect(reader.scan(domain, { limit: 2 })).rejects.toThrow('run object missing');
		expect(reader.stats?.catalogRetries).toBe(1);
		expect(batch).toHaveLength(20);
	});

	it.each(['changed row', 'absent row'] as const)('rejects a run whose block has a %s where the hint put its first row', async (fault) => {
		const { r2, batch } = await seed('z');
		const env = testEnv();
		const changed = fault === 'changed row' ? [{ ...batch[0]!, issuer: 'Someone Else' }, ...batch.slice(1)] : batch.slice(1);
		const run = await encodeRun([obs('a.test'), ...changed, obs('z.test')]);
		await env.INDEX.put(r2, run.bytes);
		await env.CURSORS.prepare('UPDATE runs SET block_index = ?1, bytes = ?2, rows = ?3 WHERE r2_key = ?4')
			.bind(serializeBlockIndex(run.blockIndex), run.bytes.length, run.rows, r2)
			.run();
		await expect(createReader(env, clock).scan(domain, { limit: 2 })).rejects.toThrow('disagrees with its first-row hint');
	});

	it('does not carry a later bound into the next catalog after a swap', async () => {
		const { r2 } = await seed('z');
		const env = testEnv();
		let swapped = false;
		const INDEX = withFault(env.INDEX, 'get', async (...args) => {
			if (args[0] === r2 && !swapped) {
				swapped = true;
				await env.CURSORS.prepare('DELETE FROM runs WHERE r2_key = ?1').bind(r2).run();
				await ingest(env, T + 1, [obs('a.test'), ...data('a'), obs('z.test')]);
				return null;
			}
			return env.INDEX.get(...(args as [string, R2GetOptions]));
		});
		const reader = createReader(testEnv({ INDEX }), clock);
		expect((await reader.scan(domain, { limit: 1 })).names).toEqual([obs('a000.busy.test')]);
		expect(reader.stats?.catalogRetries).toBe(1);
	});

	it('keeps every row when the next key is clipped to a prefix of the first row key', async () => {
		const deep = `${'a'.repeat(60)}.${'c'.repeat(60)}.busy.test`;
		const rows = [obs(`p.${deep}`), obs(`q.${deep}`), ...data('z', 18)];
		await ingest(testEnv(), T, [obs('a.test'), ...rows, obs('z.test')]);
		await ingest(testEnv(), T + 1, [
			obs('a.test'),
			obs(`p.${deep}`, { firstSeen: T_S - 2_000_000 }),
			obs(`pp.${deep}`),
			...data('y', 18),
			obs('z.test'),
		]);
		const expected = expectedRows([...rows, obs(`p.${deep}`, { firstSeen: T_S - 2_000_000 }), obs(`pp.${deep}`), ...data('y', 18)], T_S);
		const found = [];
		for (const hint of await heads()) for (const run of await catalog()) found.push(await firstRow(lineOf(hint.v), run.r2_key, lo));
		const firsts = found.filter((first) => first !== null);
		expect(firsts).toHaveLength(2);
		for (const first of firsts) {
			expect(first.next).toHaveLength(96);
			expect(first.row.key.startsWith(first.next)).toBe(true);
		}
		expect(expected[0]!.firstSeen).toBe(T_S - 2_000_000);
		for (const limit of [1, 2, 7]) expect(await scanAll(createReader(testEnv(), clock), domain, limit)).toEqual(expected);
	});

	it('skips the hinted row once when it is the first row of the second block', async () => {
		const filler = (n: number) =>
			Array.from({ length: n }, (_, i) => obs(`f${String(i).padStart(4, '0')}.a.test`, { issuer: 'T'.repeat(180) }));
		const batch = data('z').map((row) => ({ ...row, issuer: 'T'.repeat(180) }));
		let n = 1;
		while ((await encodeRun([...filler(n), ...batch])).blockIndex[1]?.firstKey !== batch[0]!.key) {
			if (++n > 600) throw new Error('no filler count puts the first row at a block start');
		}
		await ingest(testEnv(), T, [...filler(n), ...batch, obs('z.test')]);
		await ingest(testEnv(), T + 1, [obs('m.busy.test'), obs('z005.busy.test', { firstSeen: T_S - 2_000_000 })]);
		const { r2_key } = (await catalog()).find((run) => run.rows > 2)!;
		expect((await firstRow(lineOf((await heads())[0]!.v), r2_key, lo))!.row).toEqual(batch[0]);
		const expected = expectedRows([...batch, obs('m.busy.test'), obs('z005.busy.test', { firstSeen: T_S - 2_000_000 })], T_S);
		for (const limit of [1, 3, 50]) expect(await scanAll(createReader(testEnv(), clock), domain, limit)).toEqual(expected);
	});

	it('limits the directory after folding duplicates and keeps an exact apex row', async () => {
		const rows = Array.from({ length: 12 }, (_, i) =>
			Array.from({ length: 16 + i }, (_, j) => obs(`long-common-child-${j}.group${i}.test`)),
		).flat();
		rows.push(...Array.from({ length: 30 }, () => obs('repeat.small.test')), obs('busy.test'), ...data('z', 90));
		await ingest(testEnv(), T, rows.reverse());
		const hints = await heads();
		expect(hints).toHaveLength(1);
		const v = hints[0]!.v;
		const r2 = (await catalog())[0]!.r2_key;
		expect(v.length).toBeLessThanOrEqual(8 * 783);
		expect(v.split('\n')).toHaveLength(9);
		expect(await firstRow(lineOf(v), r2, lo)).toEqual({ row: obs('busy.test'), next: obs('z000.busy.test').key });
		expect(lineOf(v, rangeFor('small.test').lo)).toBeUndefined();
		for (let i = 0; i < 12; i++) {
			const group = `group${i}.test`;
			const at = rangeFor(group).lo;
			const first = await firstRow(lineOf(v, at), r2, at);
			const expected = expectedRows(
				rows.filter((r) => r.apex === group),
				T_S,
			);
			expect(expected).toHaveLength(16 + i);
			// The eight largest groups: busy.test and the seven largest of these.
			if (i < 5) expect(first).toBeNull();
			else {
				expect(first!.row).toEqual(expected[0]);
				expect(expected[1]!.key.startsWith(first!.next)).toBe(true);
				expect(first!.next.length).toBeLessThanOrEqual(96);
			}
			expect(await scanAll(createReader(testEnv(), clock), group, 9)).toEqual(expected);
		}
	});
});
