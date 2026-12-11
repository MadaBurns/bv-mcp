// SPDX-License-Identifier: BUSL-1.1
/**
 * The T0 indexer (queue consumer of bv-ct-index-entries), the kill switch, and the Worker's queue and
 * compaction cron wiring.
 */

import { beforeEach, describe, expect, it } from 'vitest';
import worker from '../index';
import { runCompactionJob } from '../indexer/compact';
import { COMPACTION_CRON, runCompactionCron } from '../indexer/plan';
import { createReader } from '../indexer/read';
import { KILLED_RETRY_DELAY_SECONDS, MIN_LOGGED_AT, indexEntries } from '../indexer/write';
import { toBatches } from '../tailer/observations';
import type { NameObservation, SiblingObservation } from '../types';
import {
	DAY_S,
	HOUR_MS,
	T,
	T_S,
	applyCatalog,
	batchBody,
	catalog,
	fakeBatch,
	ingest,
	objectKeys,
	obs,
	scanAll,
	sib,
	testEnv,
	withFault,
} from './indexer-harness';

const DAY_MS = 24 * HOUR_MS;

beforeEach(applyCatalog);

async function ledger() {
	const env = testEnv();
	const { results } = await env.CURSORS.prepare('SELECT day, r2_class_a, r2_class_b, d1_rows, killed FROM ops_ledger ORDER BY day').all();
	return results;
}

async function meta() {
	return createReader(testEnv(), () => T).meta();
}

describe('T0 indexer', () => {
	it('writes one names run and one siblings run per batch, and a scan finds them', async () => {
		const env = testEnv();
		const batch = fakeBatch('bv-ct-index-entries', [
			batchBody([obs('www.example.com'), obs('*.example.com', { issuer: 'E5' })], [sib('example.com', 'other.org')]),
			batchBody([obs('api.example.com'), obs('foo.other.org'), obs('example.com', { firstSeen: 1 })]),
		]);
		const outcome = await indexEntries(batch, env, T);

		expect(outcome).toEqual({ killed: false, names: 5, siblings: 1, rejected: 0 });
		expect(batch.ackedAll).toBe(true);
		const runs = await catalog();
		expect(runs.map((run) => [run.generation, run.tier, run.rows])).toEqual([
			[1, 0, 4],
			[1, 0, 1],
		]);
		expect(await objectKeys()).toEqual(runs.map((run) => run.r2_key).sort());

		const reader = createReader(env, () => T);
		const page = await reader.scan('example.com', { limit: 10 });
		expect(page.truncated).toBe(false);
		expect(page.cursor).toBeNull();
		// *.example.com folded into example.com: wildcard ORed, firstSeen min, issuer from the later notAfter (a tie,
		// broken by field order: 'R11' > 'E5').
		expect(page.names.map((row) => [row.name, row.wildcard, row.firstSeen, row.issuer])).toEqual([
			['example.com', true, 1, 'R11'],
			['api.example.com', false, obs('x.example.com').firstSeen, 'R11'],
			['www.example.com', false, obs('x.example.com').firstSeen, 'R11'],
		]);
		expect((await reader.siblings('example.com', { limit: 10 })).siblings.map((row) => row.sibling)).toEqual(['other.org']);
	});

	it('sets index_started_at once, only advances fresh_through, and counts its ops in the ledger', async () => {
		const env = testEnv();
		await ingest(env, T, [obs('a.example.com')]);
		await ingest(env, T + HOUR_MS, [obs('b.example.com')], [sib('example.com', 'x.net')]);
		await ingest(env, T - HOUR_MS, [obs('c.example.com')]);

		expect(await meta()).toEqual({
			indexStartedAt: new Date(T).toISOString(),
			freshThrough: new Date(T + HOUR_MS).toISOString(),
			// The indexer writes no cursors; with none, the backlog is unknown, not zero.
			entriesBehind: null,
			generation: 1,
		});
		// One row per day: 4 puts (3 names runs, 1 siblings run), no GETs, and the D1 rows the batches wrote.
		expect(await ledger()).toEqual([{ day: new Date(T).toISOString().slice(0, 10), r2_class_a: 4, r2_class_b: 0, d1_rows: 13, killed: 0 }]);
	});

	it('acks nothing when the R2 put or the D1 batch fails', async () => {
		const failingPut = testEnv({
			INDEX: withFault(testEnv().INDEX, 'put', async () => Promise.reject(new Error('injected R2 put failure'))),
		});
		const first = fakeBatch('bv-ct-index-entries', [batchBody([obs('www.example.com')])]);
		await expect(indexEntries(first, failingPut, T)).rejects.toThrow('injected R2 put failure');
		expect(first.ackedAll).toBe(false);

		const failingD1 = testEnv({
			CURSORS: withFault(testEnv().CURSORS, 'batch', async () => Promise.reject(new Error('injected D1 failure'))),
		});
		const second = fakeBatch('bv-ct-index-entries', [batchBody([obs('www.example.com')])]);
		await expect(indexEntries(second, failingD1, T)).rejects.toThrow('injected D1 failure');
		expect(second.ackedAll).toBe(false);

		expect(await catalog()).toEqual([]);
		expect(await meta()).toMatchObject({ indexStartedAt: null, freshThrough: null });
	});

	it('drops observations whose key disagrees with the codec, and acks malformed messages alone', async () => {
		const env = testEnv();
		const forged = { ...obs('evil.example.org'), key: obs('www.example.com').key };
		const intoSiblings = { ...obs('www.example.net'), key: sib('example.net', 'a.org').key };
		const badSibling = { ...sib('example.com', 'b.org'), key: sib('example.com', 'c.org').key };
		const batch = fakeBatch('bv-ct-index-entries', [
			batchBody([obs('ok.example.com'), forged, intoSiblings, { ...obs('n.example.com'), notAfter: 1.5 }], [badSibling]),
			{ names: 'not an array' },
			null,
		]);
		const outcome = await indexEntries(batch, env, T);

		expect(outcome).toEqual({ killed: false, names: 1, siblings: 0, rejected: 6 });
		expect(batch.acked).toEqual(['m1', 'm2']);
		expect(batch.ackedAll).toBe(true);
		expect((await createReader(env, () => T).scan('example.com', { limit: 10 })).names.map((row) => row.name)).toEqual(['ok.example.com']);
	});

	it('indexes the compact wire shape (no key, no apex) to exactly the rows of the full shape (SQ-528)', async () => {
		const names = [obs('www.example.com'), obs('*.example.com', { issuer: 'E5' }), obs('a.shop.co.nz')];
		const siblings = [sib('example.com', 'other.org'), sib('other.org', 'example.com')];
		const read = async () => {
			const reader = createReader(testEnv(), () => T);
			return {
				names: [...(await reader.scan('example.com', { limit: 10 })).names, ...(await reader.scan('shop.co.nz', { limit: 10 })).names],
				siblings: [
					...(await reader.siblings('example.com', { limit: 10 })).siblings,
					...(await reader.siblings('other.org', { limit: 10 })).siblings,
				],
			};
		};

		const full = await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody(names, siblings)]), testEnv(), T);
		const fromFull = await read();
		await applyCatalog();

		const compactNames = names.map(({ key: _key, apex: _apex, ...rest }) => rest) as unknown as NameObservation[];
		const compactSiblings = siblings.map(({ key: _key, ...rest }) => rest) as unknown as SiblingObservation[];
		const compact = await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody(compactNames, compactSiblings)]), testEnv(), T);

		expect(compact).toEqual(full);
		expect(compact.rejected).toBe(0);
		expect(await read()).toEqual(fromFull);
		expect(fromFull.names.map((row) => row.apex)).toEqual(['example.com', 'example.com', 'shop.co.nz']);
	});

	it('indexes what the tailer queues (toBatches, no key/apex) to exactly the rows of the full shape (SQ-530)', async () => {
		const names = [obs('www.example.com'), obs('*.example.com', { issuer: 'E5' }), obs('a.shop.co.nz')];
		const siblings = [sib('example.com', 'other.org'), sib('other.org', 'example.com')];
		const read = async () => {
			const reader = createReader(testEnv(), () => T);
			return {
				names: [...(await reader.scan('example.com', { limit: 10 })).names, ...(await reader.scan('shop.co.nz', { limit: 10 })).names],
				siblings: (await reader.siblings('example.com', { limit: 10 })).siblings,
			};
		};

		const full = await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody(names, siblings)]), testEnv(), T);
		const fromFull = await read();
		await applyCatalog();

		const queued = toBatches('log-a', 0, 1, { names, siblings });
		expect(queued.flatMap((batch) => [...batch.names, ...batch.siblings]).some((row) => 'key' in row)).toBe(false);
		const fromTailer = await indexEntries(fakeBatch('bv-ct-index-entries', queued), testEnv(), T);

		expect(fromTailer).toEqual(full);
		expect(fromTailer.rejected).toBe(0);
		expect(await read()).toEqual(fromFull);
	});

	it('derives apex itself: refuses a forged apex, a name with no registrable apex, an over-long issuer and non-string keys (SQ-528)', async () => {
		const env = testEnv();
		const rows = [
			obs('ok.example.com'),
			{ ...obs('www.victim.com'), apex: 'attacker.org' },
			{ ...obs('govt.nz'), apex: 'govt.nz' },
			obs('long.example.com', { issuer: 'x'.repeat(257) }),
			{ ...obs('typed.example.com'), key: 42 },
			{ ...obs('typed2.example.com'), apex: null },
		] as unknown as NameObservation[];
		const outcome = await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody(rows, [])]), env, T);

		expect(outcome).toEqual({ killed: false, names: 1, siblings: 0, rejected: 5 });
		const stored = (await createReader(env, () => T).scan('example.com', { limit: 10 })).names;
		expect(stored.map((row) => row.name)).toEqual(['ok.example.com']);
		expect((await createReader(env, () => T).scan('victim.com', { limit: 10 })).names).toEqual([]);
	});

	it('stores siblings in folded form and refuses sides that are not registrable apexes (SQ-528)', async () => {
		const env = testEnv();
		const siblings = [
			{ apex: 'Example.COM.', sibling: 'Other.org', firstSeen: T_S - DAY_S, notAfter: T_S + 60 * DAY_S },
			sib('example.com', 'www.other.net'),
			sib('co.nz', 'example.com'),
			sib('example.com', 'example.com'),
		] as unknown as SiblingObservation[];
		const outcome = await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody([], siblings)]), env, T);

		expect(outcome).toEqual({ killed: false, names: 0, siblings: 1, rejected: 3 });
		const stored = (await createReader(env, () => T).siblings('example.com', { limit: 10 })).siblings;
		expect(stored).toEqual([sib('example.com', 'other.org')]);
	});

	it('stores certificate details from the queue, and drops malformed details but keeps the row and its names', async () => {
		const env = testEnv();
		const details = {
			notBefore: T_S - DAY_S,
			serial: '0a1b',
			keyType: 'ec' as const,
			keyBits: 256,
			sigAlg: 'ecdsa-with-SHA256',
			sanCount: 3,
		};
		const malformed = [
			{ ...details, serial: 'XYZ' },
			{ ...details, keyType: 'dsa' },
			{ ...details, keyBits: -1 },
			{ ...details, sigAlg: 'x'.repeat(65) },
			{ ...details, sanCount: 1.5 },
			'not an object',
		];
		const rows = [obs('good.example.com', { details }), ...malformed.map((bad, i) => ({ ...obs(`bad${i}.example.com`), details: bad }))];
		const outcome = await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody(rows as NameObservation[], [])]), env, T);

		expect(outcome).toMatchObject({ names: rows.length, rejected: 0 });
		const stored = (await createReader(env, () => T).scan('example.com', { limit: 10 })).names;
		expect(stored.find((row) => row.name === 'good.example.com')?.details).toEqual(details);
		expect(stored.filter((row) => row.name.startsWith('bad')).map((row) => row.details)).toEqual(malformed.map(() => undefined));
	});
});

describe('kill switch', () => {
	it('stops the indexer, the planner and jobs, stays on across midnight, and leaves reads alone', async () => {
		const env = testEnv();
		await ingest(env, T, [obs('www.example.com')]);
		// T is 01:05, so this is the 03:17 tick, which plans every tier.
		const plannedBeforeKill = (await runCompactionCron(env, T + 2 * HOUR_MS + 12 * 60_000)).jobs;
		expect(plannedBeforeKill).toHaveLength(1);
		await env.CURSORS.prepare('UPDATE ops_ledger SET killed = 1').run();

		// Next UTC day: the kill set on an earlier day's row still applies.
		const nextDay = T + DAY_MS;
		const batch = await ingest(env, nextDay, [obs('new.example.com')]);
		expect(batch.retriedAll).toEqual({ delaySeconds: KILLED_RETRY_DELAY_SECONDS });
		expect(batch.ackedAll).toBe(false);
		expect(await runCompactionCron(env, nextDay)).toEqual({ killed: true, snapshot: null, jobs: [] });
		expect(await runCompactionJob(env, plannedBeforeKill[0]!, undefined, nextDay)).toBe('killed');
		expect((await catalog()).map((run) => run.tier)).toEqual([0]);
		expect(await objectKeys()).toHaveLength(1);
		expect((await createReader(env, () => nextDay).scan('example.com', { limit: 10 })).names.map((row) => row.name)).toEqual([
			'www.example.com',
		]);

		// A fresh row for today does not clear an earlier kill; clearing every row resumes the writers.
		await env.CURSORS.prepare('INSERT INTO ops_ledger (day, killed) VALUES (?1, 0)')
			.bind(new Date(nextDay).toISOString().slice(0, 10))
			.run();
		expect((await ingest(env, nextDay, [obs('new.example.com')])).ackedAll).toBe(false);
		await env.CURSORS.prepare('UPDATE ops_ledger SET killed = 0').run();
		expect((await ingest(env, nextDay, [obs('new.example.com')])).ackedAll).toBe(true);
	});
});

describe('queued loggedAt and apexCount', () => {
	// Each pair below differs ONLY in the field under test, so a pass proves the indexer's validation rather
	// than the fixture. The negative half matters most: if a bad value were stored instead of dropped, the
	// codec's MIN merge would make it the row's permanent "earliest log entry" and no later, correct
	// observation could displace it.
	it('stores a plausible loggedAt and DROPS one from before CT existed, without costing the row its names', async () => {
		const env = testEnv();
		const logged = T_S - 5 * DAY_S;
		await indexEntries(
			fakeBatch('bv-ct-index-entries', [
				batchBody([obs('kept.example.com', { loggedAt: logged }), obs('dropped.example.com', { loggedAt: MIN_LOGGED_AT - 1 })]),
			]),
			env,
			T
		);

		const rows = await scanAll(createReader(env, () => T), 'example.com');
		const byName = new Map(rows.map((row) => [row.name, row]));
		expect(byName.get('kept.example.com')?.loggedAt).toBe(logged);
		// Dropped, not zeroed: the key is absent, and the name itself is still indexed.
		expect(byName.get('dropped.example.com')).toBeDefined();
		expect(byName.get('dropped.example.com')?.loggedAt).toBeUndefined();
		expect(Object.keys(byName.get('dropped.example.com')!)).not.toContain('loggedAt');
	});

	it('with LAST_ISSUED on, stores a lastIssued between firstSeen and notAfter and DROPS one outside them, without costing the row its names', async () => {
		const env = testEnv({ LAST_ISSUED: 'on' });
		const firstSeen = T_S - 10 * DAY_S;
		const notAfter = T_S + 80 * DAY_S;
		await indexEntries(
			fakeBatch('bv-ct-index-entries', [
				batchBody([
					obs('kept.example.com', { firstSeen, notAfter, lastIssued: firstSeen + DAY_S }),
					obs('early.example.com', { firstSeen, notAfter, lastIssued: firstSeen - 1 }),
					obs('late.example.com', { firstSeen, notAfter, lastIssued: notAfter + 1 }),
					obs('text.example.com', { firstSeen, notAfter, lastIssued: 'soon' as unknown as number }),
				]),
			]),
			env,
			T
		);

		const rows = await scanAll(createReader(env, () => T), 'example.com');
		const byName = new Map(rows.map((row) => [row.name, row]));
		expect(byName.get('kept.example.com')?.lastIssued).toBe(firstSeen + DAY_S);
		for (const name of ['early.example.com', 'late.example.com', 'text.example.com']) {
			expect(byName.get(name)).toBeDefined();
			expect(Object.keys(byName.get(name)!)).not.toContain('lastIssued');
		}
	});

	describe('the LAST_ISSUED switch', () => {
		const firstSeen = T_S - 10 * DAY_S;
		const notAfter = T_S + 80 * DAY_S;
		const details = { notBefore: firstSeen, serial: '0a1b', keyType: 'ec' as const, keyBits: 256, sigAlg: 'ecdsa-with-SHA256', sanCount: 2 };
		const queued = () => [
			obs('a.example.com', { firstSeen, notAfter, lastIssued: firstSeen + DAY_S }),
			obs('b.example.com', { firstSeen, notAfter, lastIssued: firstSeen + DAY_S, loggedAt: firstSeen + 60 }),
			obs('c.example.com', { firstSeen, notAfter, lastIssued: firstSeen + DAY_S, details }),
			obs('d.example.com', { firstSeen, notAfter, lastIssued: firstSeen + DAY_S, details, loggedAt: firstSeen + 60 }),
		];
		/** The T0 names run as text: one row per line, tab-separated columns. */
		async function storedText(env: ReturnType<typeof testEnv>): Promise<string> {
			const [run] = await catalog();
			const object = await env.INDEX.get(run!.r2_key);
			const stream = new Blob([await object!.arrayBuffer()]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
			return new Response(stream).text();
		}

		it('off (unset or any value but "on"): stores rows exactly as the code before lastIssued did, in 7, 8, 13 and 14 columns', async () => {
			for (const value of [undefined, 'off', 'ON']) {
				await applyCatalog();
				const env = testEnv({ LAST_ISSUED: value });
				await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody(queued())]), env, T);
				// Written out by hand, column by column, in the layout the codec used before lastIssued existed.
				const head = (name: string) => [`com\x01example\x01${name}`, `${name}.example.com`, 'example.com', firstSeen, notAfter, 'R11', '0'];
				const detail = [firstSeen, '0a1b', 'ec', 256, 'ecdsa-with-SHA256', 2];
				const expected = [
					head('a'),
					[...head('b'), firstSeen + 60],
					[...head('c'), ...detail],
					[...head('d'), ...detail, firstSeen + 60],
				]
					.map((columns) => `${columns.join('\t')}\n`)
					.join('');
				expect(await storedText(env)).toBe(expected);
			}
		});

		it('on: stores the same rows in 9 and 15 columns, with an empty loggedAt column when there is none', async () => {
			const env = testEnv({ LAST_ISSUED: 'on' });
			await indexEntries(fakeBatch('bv-ct-index-entries', [batchBody(queued())]), env, T);
			const lines = (await storedText(env)).trimEnd().split('\n').map((line) => line.split('\t'));
			expect(lines.map((columns) => columns.length)).toEqual([9, 9, 15, 15]);
			expect(lines.map((columns) => columns.slice(-2))).toEqual([
				['', String(firstSeen + DAY_S)],
				[String(firstSeen + 60), String(firstSeen + DAY_S)],
				['', String(firstSeen + DAY_S)],
				[String(firstSeen + 60), String(firstSeen + DAY_S)],
			]);
		});
	});

	it('stores an apexCount of two or more and DROPS one below it, without costing the sibling row', async () => {
		const env = testEnv();
		await indexEntries(
			fakeBatch('bv-ct-index-entries', [
				batchBody([], [sib('example.com', 'other.org', { apexCount: 9 }), sib('example.com', 'third.org', { apexCount: 1 })]),
			]),
			env,
			T
		);

		const { siblings } = await createReader(env, () => T).siblings('example.com', { limit: 10 });
		const byName = new Map(siblings.map((row) => [row.sibling, row]));
		expect(byName.get('other.org')?.apexCount).toBe(9);
		expect(byName.get('third.org')).toBeDefined();
		expect(byName.get('third.org')?.apexCount).toBeUndefined();
	});
});

describe('Worker wiring', () => {
	const controller = (cron: string, scheduledTime: number) => ({ cron, scheduledTime, noRetry: () => undefined }) as ScheduledController;

	it('routes each queue to its consumer and plans compaction on the COMPACTION_CRON cron', async () => {
		const env = testEnv();
		await worker.queue(fakeBatch('bv-ct-index-entries', [batchBody([obs('www.example.com')])]), env);
		expect((await catalog()).map((run) => run.tier)).toEqual([0]);

		// The :17 tick two hours on, which plans every T0 run that is due.
		await worker.scheduled(controller(COMPACTION_CRON, Math.floor(Date.now() / HOUR_MS) * HOUR_MS + 2 * HOUR_MS + 17 * 60_000), env);
		expect(env.queue.sent.map((job) => job.tier)).toEqual([1]);

		const jobs = fakeBatch('bv-ct-index-compact', [env.queue.sent[0], { not: 'a job' }]);
		await worker.queue(jobs, env);
		expect(jobs.acked).toEqual(['m0', 'm1']);
		expect((await catalog()).map((run) => run.tier)).toEqual([1]);

		await expect(worker.queue(fakeBatch('some-other-queue', []), env)).rejects.toThrow('no consumer for queue some-other-queue');
	});
});
