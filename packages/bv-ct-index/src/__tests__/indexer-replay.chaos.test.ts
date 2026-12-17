// SPDX-License-Identifier: BUSL-1.1
/** Real Miniflare D1 and R2. Fail on either side of the catalog commit, then replay the same observations. */

import { beforeEach, describe, expect, it } from 'vitest';
import { serializeBlockIndex } from '../codec';
import worker from '../index';
import { runCompactionJob } from '../indexer/compact';
import { FULL_PLAN_MINUTE, runCompactionCron } from '../indexer/plan';
import { createReader } from '../indexer/read';
import { KILLED_RETRY_DELAY_SECONDS, indexEntries } from '../indexer/write';
import { encodeMessageBody } from '../queue-envelope';
import {
	DAY_S,
	HOUR_MS,
	T,
	T_S,
	applyCatalog,
	batchBody,
	catalog,
	cronAndDrain,
	expectedRows,
	fakeBatch,
	ingest,
	objectKeys,
	obs,
	sib,
	testEnv,
	withFault,
} from './indexer-harness';

const queue = 'bv-ct-index-entries';
const corrupt = { v: 2, z: '!!!' };

beforeEach(applyCatalog);

describe('queue delivery with nothing to index', () => {
	it.each([
		{ fault: 'corrupt envelope', bodies: [corrupt], rejected: 1 },
		{
			fault: 'invalid rows',
			bodies: [batchBody([obs('a.example.com', { key: 'bad' })], [sib('example.com', 'example.com')])],
			rejected: 2,
		},
		{ fault: 'empty observation list', bodies: [batchBody([])], rejected: 0 },
		{ fault: 'empty delivery', bodies: [], rejected: 0 },
	])('keeps a cold index unavailable after $fault until a valid delivery', async ({ bodies, rejected }) => {
		const env = testEnv();
		const read = () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('https://example.test/enumerate?domain=example.com', {
				headers: { authorization: 'Bearer test-key' },
			});
			return worker.fetch(request, env);
		};
		const batch = fakeBatch(queue, bodies);
		expect(await indexEntries(batch, env, T)).toEqual({ killed: false, names: 0, siblings: 0, rejected });
		expect(batch.ackedAll).toBe(true);
		expect(batch.retriedAll).toBeNull();
		expect(await catalog()).toEqual([]);
		expect(await objectKeys()).toEqual([]);
		const cold = await read();
		expect(cold.status).toBe(503);
		expect(await cold.json()).toEqual({ error: 'index_not_ready' });
		expect(await createReader(env).meta()).toMatchObject({ indexStartedAt: null, freshThrough: null });
		expect(await env.CURSORS.prepare('SELECT * FROM ops_ledger').first()).toBeNull();

		const warm = T + HOUR_MS;
		expect((await ingest(env, warm, [obs('a.example.com')])).ackedAll).toBe(true);
		const recovered = await read();
		expect(recovered.status).toBe(200);
		expect(await recovered.json()).toMatchObject({
			subdomains: ['a.example.com'],
			coverage: { indexStartedAt: new Date(warm).toISOString(), freshThrough: new Date(warm).toISOString() },
		});
	});

	it('respects the kill switch before dropping even an unreadable delivery', async () => {
		const env = testEnv();
		await env.CURSORS.prepare('INSERT INTO ops_ledger (day, killed) VALUES (?1, 1)').bind(new Date(T).toISOString().slice(0, 10)).run();
		const batch = fakeBatch(queue, [corrupt]);
		expect((await indexEntries(batch, env, T)).killed).toBe(true);
		expect(batch.retriedAll).toEqual({ delaySeconds: KILLED_RETRY_DELAY_SECONDS });
		expect(batch.acked).toEqual([]);
		expect(batch.ackedAll).toBe(false);
	});

	it('leaves the last committed freshness and operations intact on a rejected warm delivery', async () => {
		const env = testEnv();
		await ingest(env, T, [obs('a.example.com')]);
		const ledger = () =>
			env.CURSORS.prepare('SELECT * FROM ops_ledger ORDER BY day')
				.all()
				.then((rows) => rows.results);
		const before = await ledger();
		expect(before).toHaveLength(1);
		const batch = fakeBatch(queue, [corrupt, batchBody([obs('invalid.example.com', { apex: 'example.org' })])]);
		expect((await indexEntries(batch, env, T + HOUR_MS)).rejected).toBe(2);
		expect(batch.ackedAll).toBe(true);
		const original = new Date(T).toISOString();
		expect(await createReader(env).meta()).toMatchObject({ indexStartedAt: original, freshThrough: original });
		expect(await ledger()).toEqual(before);
		expect(await catalog()).toHaveLength(1);
	});
});

describe('mixed queue replay and compaction', () => {
	const now = Math.floor(T / HOUR_MS) * HOUR_MS + 2 * HOUR_MS + FULL_PLAN_MINUTE * 60_000;

	it('preserves a populated run with an empty block index until the catalog is repaired', async () => {
		const env = testEnv();
		const names = [obs('a.example.com'), obs('b.example.com')];
		await ingest(env, T, names);
		const before = await catalog();
		expect(before).toHaveLength(1);
		const run = before[0]!;
		const { jobs } = await runCompactionCron(env, now);
		expect(jobs).toMatchObject([{ tier: 1, inputs: [run.id] }]);
		const original = await env.CURSORS.prepare('SELECT block_index FROM runs WHERE id = ?1').bind(run.id).first<number[]>('block_index');
		expect(original).not.toBeNull();
		const replace = (bytes: Uint8Array) => env.CURSORS.prepare('UPDATE runs SET block_index = ?1 WHERE id = ?2').bind(bytes, run.id).run();

		await replace(serializeBlockIndex([]));
		await expect(runCompactionJob(env, jobs[0]!, undefined, now)).rejects.toThrow();
		expect(await catalog()).toEqual(before);
		expect(await objectKeys()).toEqual([run.r2_key]);

		await replace(new Uint8Array(original!));
		expect(await runCompactionJob(env, jobs[0]!, undefined, now)).toBe('applied');
		expect(await catalog()).toMatchObject([{ tier: 1, rows: names.length }]);
		expect(await createReader(env, () => now).scan('example.com', { limit: 10 })).toEqual({ names, truncated: false, cursor: null });
	});

	it.each([
		{ fault: 'second R2 put fails', committed: false },
		{ fault: 'D1 commits but acknowledgement is lost', committed: true },
	])('$fault', async ({ fault, committed }) => {
		const env = testEnv();
		const names = [
			obs('a.example.com', { issuer: 'Old', notAfter: T_S + DAY_S }),
			obs('b.example.com'),
			obs('*.a.example.com', { firstSeen: T_S - 20 * DAY_S, issuer: 'New' }),
			obs('c.example.com'),
			obs('expired.example.com', { notAfter: T_S - 1 }),
		];
		const siblings = [sib('example.com', 'example.org', { apexCount: 5 }), sib('example.com', 'example.org', { apexCount: 2 })];
		const plain = batchBody(names.slice(0, 2), [siblings[0]!]);
		const compressed = await encodeMessageBody(batchBody(names.slice(2), [siblings[1]!]), true);
		expect(compressed).toMatchObject({ v: 2 });

		let puts = 0;
		const broken = testEnv({
			INDEX: withFault(env.INDEX, 'put', async (key, value) => {
				if (++puts === 2 && !committed) throw new Error(fault);
				return env.INDEX.put(key as string, value as Uint8Array);
			}),
			CURSORS: withFault(env.CURSORS, 'batch', async (statements) => {
				await env.CURSORS.batch(statements as D1PreparedStatement[]);
				throw new Error(fault);
			}),
		});
		const first = fakeBatch(queue, [plain, corrupt, compressed]);
		await expect(indexEntries(first, broken, T)).rejects.toThrow(fault);
		expect(puts).toBe(2);
		expect(first.acked).toEqual(['m1']);
		expect(first.ackedAll).toBe(false);
		expect(await objectKeys()).toHaveLength(committed ? 2 : 1);
		expect(await catalog()).toHaveLength(committed ? 2 : 0);
		expect((await createReader(env).meta()).freshThrough).toBe(committed ? new Date(T).toISOString() : null);

		const retry = fakeBatch(queue, [compressed, plain]);
		expect(await indexEntries(retry, env, T + 1_000)).toEqual({
			killed: false,
			names: names.length,
			siblings: siblings.length,
			rejected: 0,
		});
		expect(retry.ackedAll).toBe(true);
		expect(await catalog()).toHaveLength(committed ? 4 : 2);
		const verify = async () => {
			const reader = createReader(env, () => now);
			const expected = expectedRows(names, now / 1000);
			expect(expected).toHaveLength(3);
			let cursor: string | null = null;
			for (const [index, row] of expected.entries()) {
				const page = await reader.scan('example.com', { limit: 1, cursor });
				expect(page.names).toEqual([row]);
				expect(page.truncated).toBe(index < expected.length - 1);
				if (page.truncated) expect(page.cursor).toBeTruthy();
				expect(page.cursor).not.toBe(cursor);
				cursor = page.cursor;
			}
			expect(cursor).toBeNull();
			expect(await reader.siblings('example.com', { limit: 1 })).toEqual({
				siblings: expectedRows(siblings, now / 1000),
				truncated: false,
			});
		};
		await verify();
		expect((await cronAndDrain(env, now)).outcomes).toEqual(['applied']);
		await verify();
	});
});
