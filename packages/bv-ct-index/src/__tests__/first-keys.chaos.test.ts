// SPDX-License-Identifier: BUSL-1.1
import { beforeEach, describe, expect, it } from 'vitest';
import { encodeRun, rangeFor, serializeBlockIndex } from '../codec';
import { FirstKeys, firstKeyBound } from '../indexer/first-keys';
import { createReader } from '../indexer/read';
import { T, T_S, applyCatalog, catalog, expectedRows, ingest, obs, scanAll, testEnv, withFault } from './indexer-harness';

beforeEach(applyCatalog);

const domain = 'busy.test';
const { lo } = rangeFor(domain);
const clock = () => T;
const data = (prefix: string, count = 20) =>
	Array.from({ length: count }, (_, i) => obs(`${prefix}${String(i).padStart(3, '0')}.busy.test`));

async function heads() {
	const db = testEnv().CURSORS;
	const { results } = await db.prepare("SELECT k, v FROM meta WHERE k LIKE 'ct_first_v1:%'").all<{ k: string; v: string }>();
	return results;
}

async function seed(prefix: string) {
	const batch = data(prefix);
	await ingest(testEnv(), T, [obs('a.test'), ...batch, obs('z.test')]);
	const list = await heads();
	expect(list).toHaveLength(1);
	const r2 = (await catalog())[0]!.r2_key;
	const { k, v } = list[0]!;
	expect(await firstKeyBound(v, r2, lo)).toBe(batch[0]!.key);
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
				expect(await firstKeyBound(v, r2 + '.different', lo)).toBeNull();
				// Keep the slot, but copy the valid payload from a different immutable object.
				const builder = new FirstKeys();
				for (const row of data('z')) builder.add(lo, row.key);
				const replacement = await builder.statement(env.CURSORS, 'other-' + r2);
				await replacement!.run();
				expect((await heads())[0]!.v).not.toBe(v);
			} else {
				const wrong = {
					'late key': late,
					truncated: v.slice(0, -1),
					'over limit': v + 'x'.repeat(900),
					binary: Uint8Array.of(0, 1, 2),
				}[fault];
				expect(await firstKeyBound(wrong, r2, lo)).toBeNull();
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

	it('never uses a bound as a result or as proof of truncation when a required object is missing', async () => {
		const { r2 } = await seed('z');
		const env = testEnv();
		await ingest(env, T + 1, [obs('a.busy.test')]);
		await env.INDEX.delete(r2);
		const reader = createReader(env, clock);
		await expect(reader.scan(domain, { limit: 1 })).rejects.toThrow('run object missing');
		expect(reader.stats?.catalogRetries).toBe(1);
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

	it('limits the directory after folding duplicates, clipping long prefixes and skipping exact apexes', async () => {
		const rows = Array.from({ length: 12 }, (_, i) =>
			Array.from({ length: 16 + i }, (_, j) => obs(`long-common-child-${j}.group${i}.test`)),
		).flat();
		rows.push(...Array.from({ length: 30 }, () => obs('repeat.small.test')), obs('busy.test'), ...data('z', 90));
		await ingest(testEnv(), T, rows.reverse());
		const hints = await heads();
		expect(hints).toHaveLength(1);
		const v = hints[0]!.v;
		const r2 = (await catalog())[0]!.r2_key;
		expect(v.length).toBeLessThanOrEqual(820);
		expect(v.split('\n')).toHaveLength(9);
		expect(await firstKeyBound(v, r2, lo)).toBeNull();
		expect(await firstKeyBound(v, r2, rangeFor('small.test').lo)).toBeNull();
		for (let i = 0; i < 12; i++) {
			const group = `group${i}.test`;
			const bound = await firstKeyBound(v, r2, rangeFor(group).lo);
			const expected = expectedRows(
				rows.filter((r) => r.apex === group),
				T_S,
			);
			expect(expected).toHaveLength(16 + i);
			if (i < 4) expect(bound).toBeNull();
			else {
				expect(bound).not.toBeNull();
				expect(expected[0]!.key.startsWith(bound!)).toBe(true);
				expect(bound!.length).toBeLessThan(expected[0]!.key.length);
			}
			expect(await scanAll(createReader(testEnv(), clock), group, 9)).toEqual(expected);
		}
	});
});
