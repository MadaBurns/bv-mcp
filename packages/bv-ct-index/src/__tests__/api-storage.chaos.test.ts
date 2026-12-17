// SPDX-License-Identifier: BUSL-1.1
/** Local faults at D1 and R2 boundaries, through the real API, reader, codec and indexer. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PAGE_LIMIT, handleApiRequest } from '../api/handler';
import { CORRELATE_PAGE_LIMIT } from '../api/correlate';
import { encodeRun, parseBlockIndex, serializeBlockIndex } from '../codec';
import { runCompactionJob } from '../indexer/compact';
import { runCompactionCron } from '../indexer/plan';
import { READ_CONCURRENCY, createReader } from '../indexer/read';
import type { IndexReader } from '../types';
import { HOUR_MS, T, T_S, applyCatalog, catalog, ingest, obs, sib, testEnv, withFault } from './indexer-harness';

const domain = 'example.com';
const sensitive = 'synthetic-private-key';
const keys = { CT_INDEX_ADMIN_KEY: sensitive };

function query(reader: IndexReader, queryString = '', budgetMs?: number) {
	const request = new Request(`https://example.test/enumerate?domain=${domain}${queryString}`, {
		headers: { authorization: `Bearer ${sensitive}` },
	});
	return handleApiRequest(request, keys, { reader, budgetMs });
}

function faultLog(route = '/enumerate') {
	const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
	return (reason: 'ct_index_timeout' | 'ct_index_unavailable') => {
		expect(spy).toHaveBeenCalledTimes(1);
		const [line] = spy.mock.calls[0]!;
		expect(JSON.stringify(spy.mock.calls)).not.toMatch(/synthetic-private-key|example\.com|runs\/|Bearer|private detail/i);
		const event = JSON.parse(String(line));
		expect(event).toMatchObject({ event: 'ct_index_api_fault', route, reason, elapsedMs: expect.any(Number) });
		return event;
	};
}

async function recovered(name = domain) {
	const reader = createReader(testEnv(), () => T);
	const response = await query(reader);
	expect(response.status).toBe(200);
	expect(await response.json()).toMatchObject({ subdomains: [name], truncated: false, coverage: { source: 'bv-ct-index' } });
	expect(reader.stats).toMatchObject({ catalogRetries: 0, blocks: { started: 1, pending: 0 } });
}

// Derive the pair with the real encoder so a compression-level change cannot turn
// this into a short-read test. The replacement sorts later, satisfying the old lower bound.
async function equalLengthBlocks(sharedFirst = false) {
	const seen = new Map<number, ReturnType<typeof obs>>();
	for (const prefix of 'abcdefghijklmnopqrstuvwxyz') {
		const row = obs(`${prefix}.example.com`);
		const replacement = await encodeRun(sharedFirst ? [obs(domain), row] : [row]);
		const expected = seen.get(replacement.bytes.byteLength);
		if (expected) return { expected, replacement };
		seen.set(replacement.bytes.byteLength, row);
	}
	throw new Error('Expected two equal-length synthetic CT blocks');
}

beforeEach(applyCatalog);
afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
});

describe('CT storage integrity and recovery', () => {
	it.each(['short', 'error', 'range-error', 'missing'] as const)('rejects %s reads and retries only missing objects', async (fault) => {
		const env = testEnv();
		await ingest(env, T, [obs(domain)]);
		const readLog = faultLog();
		const bucket = withFault(env.INDEX, 'get', async (key) => {
			if (fault === 'missing') return null;
			if (fault === 'short') return { arrayBuffer: async () => new ArrayBuffer(1) };
			const detail = `private detail ${domain} ${sensitive} ${String(key)}`;
			throw fault === 'range-error' ? new RangeError(detail) : new Error(detail);
		});
		const reader = createReader(testEnv({ INDEX: bucket }), () => T);
		const response = await query(reader);
		expect(response.status).toBe(503);
		expect(await response.json()).toEqual({ error: 'ct_index_unavailable' });
		const attempts = fault === 'missing' ? 2 : 1;
		expect(readLog('ct_index_unavailable').storage).toMatchObject({
			catalog: { started: attempts, pending: 0 },
			blocks: { started: attempts, pending: 0, maxMs: expect.any(Number) },
			catalogRetries: attempts - 1,
		});
		await recovered();
	});

	it.each([
		['truncated', domain],
		['empty', domain],
		['empty deferred', 'www.example.com'],
		['zero length', domain],
		['disjoint offset', 'www.example.com'],
		['duplicate lower bound', domain],
		['outside the requested range', domain],
	])('refuses a populated run with a damaged block index (%s), then recovers when repaired', async (fault, name) => {
		const env = testEnv();
		await ingest(env, T, [obs(name)]);
		const readLog = faultLog();
		const original = await env.CURSORS.prepare('SELECT block_index FROM runs').first<number[]>('block_index');
		const replace = (value: Uint8Array) => env.CURSORS.prepare('UPDATE runs SET block_index = ?1').bind(value).run();
		const blob = Uint8Array.from(original!);
		const [block] = parseBlockIndex(blob);
		const broken: Record<string, Uint8Array> = {
			truncated: blob.slice(0, -1),
			'zero length': serializeBlockIndex([{ ...block!, length: 0 }]),
			'disjoint offset': serializeBlockIndex([{ ...block!, offset: 1 }]),
			'duplicate lower bound': serializeBlockIndex([block!, { ...block!, offset: block!.length }]),
			'outside the requested range': serializeBlockIndex([{ ...block!, firstKey: obs('example.org').key }]),
		};
		await replace(broken[fault] ?? serializeBlockIndex([]));
		try {
			const response = await query(createReader(env, () => T));
			expect(response.status).toBe(503);
			expect(await response.json()).toEqual({ error: 'ct_index_unavailable' });
			expect(readLog('ct_index_unavailable').storage).toMatchObject({ blocks: { started: 0 }, catalogRetries: 0 });
		} finally {
			await replace(blob);
		}
		await recovered(name);
	});

	it.each(['enumerate', 'compact', 'misplaced tail'])('refuses a block list that hides the end of a run during %s', async (path) => {
		const env = testEnv();
		const names = Array.from({ length: 400 }, (_, i) => obs(`n${String(i).padStart(3, '0')}.example.com`, { issuer: 'T'.repeat(180) }));
		await ingest(env, T, names);
		const original = await catalog();
		const full = Uint8Array.from((await env.CURSORS.prepare('SELECT block_index FROM runs').first<number[]>('block_index'))!);
		const blocks = parseBlockIndex(full);
		expect(blocks.length).toBeGreaterThan(1);
		const replace = (value: Uint8Array) =>
			env.CURSORS.prepare('UPDATE runs SET block_index = ?1 WHERE id = ?2').bind(value, original[0]!.id).run();
		const now = T + HOUR_MS + 12 * 60_000;
		const [job] = (await runCompactionCron(env, now)).jobs;
		expect(job?.inputs).toEqual([original[0]!.id]);
		const partial = blocks.slice(0, -1);
		if (path === 'misplaced tail') partial.push({ ...blocks.at(-1)!, firstKey: obs('example.org').key });
		await replace(serializeBlockIndex(partial));
		try {
			if (path === 'compact') {
				await expect(runCompactionJob(env, job!, undefined, now)).rejects.toThrow();
				expect(await catalog()).toEqual(original);
			} else {
				const response = await query(createReader(env, () => T));
				expect(response.status).toBe(503);
				expect(await response.json()).toEqual({ error: 'ct_index_unavailable' });
			}
		} finally {
			await replace(full);
		}
		if (path === 'compact') expect(await runCompactionJob(env, job!, undefined, now)).toBe('applied');
		const restored = await query(createReader(env, () => T));
		expect(restored.status).toBe(200);
		expect((await restored.json<{ subdomains: string[] }>()).subdomains).toEqual(names.map((row) => row.name));
	});

	it('replays the catalog once after a transient missing object and serves the real row without emitting a fault', async () => {
		const env = testEnv();
		await ingest(env, T, [obs(domain)]);
		const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
		let gets = 0;
		const bucket = withFault(env.INDEX, 'get', async (...args) => {
			if (++gets === 1) return null;
			return env.INDEX.get(...(args as [string, R2GetOptions]));
		});
		const reader = createReader(testEnv({ INDEX: bucket }), () => T);
		const response = await query(reader);
		expect(response.status).toBe(200);
		expect(await response.json()).toMatchObject({ subdomains: [domain], truncated: false });
		expect(reader.stats).toMatchObject({ catalogRetries: 1, catalog: { started: 2 }, blocks: { started: 2, pending: 0 } });
		expect(gets).toBe(2);
		expect(errors).not.toHaveBeenCalled();
	});

	it.each([
		['enumerate', false],
		['compact', false],
		['enumerate', true],
		['compact', true],
	] as const)('rejects an equal-length R2 substitution during %s (shared first key %s)', async (path, sharedFirst) => {
		const env = testEnv();
		const { expected, replacement } = await equalLengthBlocks(sharedFirst);
		const names = sharedFirst ? [obs(domain), expected] : [expected];
		await ingest(env, T, names);
		const original = await catalog();
		const key = original[0]!.r2_key;
		const bytes = await (await env.INDEX.get(key))!.arrayBuffer();
		expect(replacement.bytes.byteLength).toBe(bytes.byteLength);
		expect(replacement.keyLo === names[0]!.key).toBe(sharedFirst);
		expect(replacement.keyHi > expected.key).toBe(true);
		await env.INDEX.put(key, replacement.bytes);
		const now = T + HOUR_MS + 12 * 60_000;
		const [job] = (await runCompactionCron(env, now)).jobs;
		expect(job?.inputs).toEqual([original[0]!.id]);
		try {
			if (path === 'enumerate') {
				const readLog = faultLog();
				const response = await query(createReader(env, () => T));
				expect(response.status).toBe(503);
				expect(await response.json()).toEqual({ error: 'ct_index_unavailable' });
				expect(readLog('ct_index_unavailable').storage).toMatchObject({ blocks: { started: 1 }, catalogRetries: 0 });
			} else {
				await expect(runCompactionJob(env, job!, undefined, now)).rejects.toThrow();
				expect(await catalog()).toEqual(original);
			}
		} finally {
			await env.INDEX.put(key, bytes);
		}
		if (path === 'compact') expect(await runCompactionJob(env, job!, undefined, now)).toBe('applied');
		const restored = await createReader(env, () => T).scan(domain, { limit: 5 });
		expect(restored).toEqual({ names, truncated: false, cursor: null });
	});

	it.each(['name', 'name apex', 'sibling', 'sibling apex'] as const)(
		'rejects a mismatched %s before serving or compacting',
		async (field) => {
			const env = testEnv();
			const name = obs('*.a.example.com');
			const link = sib(domain, 'a.test');
			const links = field.startsWith('sibling');
			const route = links ? '/sans' : '/enumerate';
			const read = () =>
				handleApiRequest(
					new Request(`https://example.test${route}?domain=${domain}`, { headers: { authorization: `Bearer ${sensitive}` } }),
					keys,
					{
						reader: createReader(env, () => T),
					},
				);
			await ingest(env, T, links ? [] : [name], links ? [link] : []);
			const original = (await catalog())[0]!;
			const good = await encodeRun(links ? [link] : [name]);
			const bad = await encodeRun(
				links
					? [{ ...link, [field === 'sibling' ? 'sibling' : 'apex']: 'other.test' }]
					: [{ ...name, [field === 'name' ? 'name' : 'apex']: 'other.test' }],
			);
			// Keep the exact original keys, ordering and count. Let the catalog describe the actual compressed lengths.
			expect([bad.keyLo, bad.keyHi, bad.rows]).toEqual([original.key_lo, original.key_hi, original.rows]);
			const replace = async (run: typeof good) => {
				await env.INDEX.put(original.r2_key, run.bytes);
				await env.CURSORS.prepare('UPDATE runs SET block_index = ?1, bytes = ?2 WHERE id = ?3')
					.bind(serializeBlockIndex(run.blockIndex), run.bytes.length, original.id)
					.run();
			};
			const now = T + HOUR_MS + 12 * 60_000;
			const [job] = (await runCompactionCron(env, now)).jobs;
			expect(job?.inputs).toEqual([original.id]);
			const readLog = faultLog(route);
			await replace(bad);
			const response = await read();
			expect(response.status).toBe(503);
			expect(await response.json()).toEqual({ error: 'ct_index_unavailable' });
			expect(readLog('ct_index_unavailable').storage.catalogRetries).toBe(0);
			await expect(runCompactionJob(env, job!, undefined, now)).rejects.toThrow(/identity/);
			expect(await catalog()).toEqual([original]);
			expect(await env.INDEX.head(original.r2_key)).not.toBeNull();
			await replace(good);
			expect(await runCompactionJob(env, job!, undefined, now)).toBe('applied');
			const restored = await read();
			expect(restored.status).toBe(200);
			expect(await restored.json()).toMatchObject(links ? { names: [link.sibling] } : { subdomains: [name.name, `*.${name.name}`] });
		},
	);

	it.each([-1, 1])('refuses a compaction input whose recorded count is off by %i before filtering expired rows', async (difference) => {
		const env = testEnv();
		const rows = Array.from({ length: 400 }, (_, i) => obs(`n${i}.example.com`, { issuer: 'T'.repeat(180) }));
		rows[0]!.notAfter = T_S - 1;
		await ingest(env, T, rows);
		const original = (await catalog())[0]!;
		expect(original.rows).toBe(rows.length);
		const index = await env.CURSORS.prepare('SELECT block_index FROM runs').first<number[]>('block_index');
		expect(parseBlockIndex(Uint8Array.from(index!)).length).toBeGreaterThan(1);
		const now = T + HOUR_MS + 12 * 60_000;
		const [job] = (await runCompactionCron(env, now)).jobs;
		expect(job?.inputs).toEqual([original.id]);
		const setCount = (n: number) => env.CURSORS.prepare('UPDATE runs SET rows = ?1 WHERE id = ?2').bind(n, original.id).run();
		await setCount(rows.length + difference);
		await expect(runCompactionJob(env, job!, undefined, now)).rejects.toThrow(/row count/);
		expect(await catalog()).toEqual([{ ...original, rows: rows.length + difference }]);
		expect(await env.INDEX.head(original.r2_key)).not.toBeNull();
		await setCount(rows.length);
		expect(await runCompactionJob(env, job!, undefined, now)).toBe('applied');
		expect((await catalog()).reduce((sum, run) => sum + run.rows, 0)).toBe(rows.length - 1);
	});

	it('rejects a sibling block that ends before the catalogued high key', async () => {
		const env = testEnv();
		const links = [sib(domain, 'a.test'), sib(domain, 'b.test')];
		await ingest(env, T, [], links);
		const replace = (key: string) => env.CURSORS.prepare('UPDATE runs SET key_hi = ?1').bind(key).run();
		await replace(sib(domain, 'c.test').key);
		const reader = createReader(env, () => T);
		await expect(reader.siblings(domain, { limit: 2 })).rejects.toThrow(/key-sorted/);
		await replace(links[1]!.key);
		expect(await reader.siblings(domain, { limit: 2 })).toEqual({ siblings: links, truncated: false });
	});

	it('rejects a block overlapping the next lower bound before returning a short page', async () => {
		const env = testEnv();
		const rows = Array.from({ length: 400 }, (_, i) => obs(`n${String(i).padStart(3, '0')}.example.com`, { issuer: 'T'.repeat(180) }));
		await ingest(env, T, rows);
		const full = Uint8Array.from((await env.CURSORS.prepare('SELECT block_index FROM runs').first<number[]>('block_index'))!);
		const blocks = parseBlockIndex(full);
		expect(blocks[1]!.firstKey > rows[1]!.key).toBe(true);
		blocks[1]!.firstKey = rows[1]!.key;
		const replace = (value: Uint8Array) => env.CURSORS.prepare('UPDATE runs SET block_index = ?1').bind(value).run();
		await replace(serializeBlockIndex(blocks));
		const reader = createReader(env, () => T);
		await expect(reader.scan(domain, { limit: 1 })).rejects.toThrow(/key-sorted/);
		expect(reader.stats?.blocks.started).toBe(1);
		await replace(full);
		expect((await reader.scan(domain, { limit: 1 })).names).toEqual([rows[0]]);
	});

	it('preserves sibling hits and abstains on misses beyond the correlation page limit', async () => {
		const env = testEnv();
		const links = Array.from({ length: CORRELATE_PAGE_LIMIT + 1 }, (_, i) => sib(domain, `s${String(i).padStart(3, '0')}.test`));
		await ingest(env, T, [obs(domain)], links);
		const first = links[0]!.sibling;
		const last = links.at(-1)!.sibling;
		// Both links exist, but the correlation route reads only the first 200 rows.
		const all = await createReader(env, () => T).siblings(domain, { limit: links.length });
		expect(all.siblings).toHaveLength(links.length);
		expect(all.siblings.at(-1)?.sibling).toBe(last);
		const request = new Request(`https://example.test/correlate?domain=${domain}&against=${first},${last}`, {
			headers: { authorization: `Bearer ${sensitive}` },
		});
		const response = await handleApiRequest(request, keys, { reader: createReader(env, () => T) });
		expect(response.status).toBe(200);
		expect(await response.json()).toMatchObject({
			subject: { truncated: false },
			candidates: [
				{ domain: first, siblingLink: { status: 'observed' } },
				{ domain: last, siblingLink: { status: 'not-assessed', reason: 'page-limit-reached' } },
			],
			truncated: true,
			coverage: { truncated: true },
		});
	});

	it('keeps foreign and malformed cursors client errors without reading any blocks', async () => {
		const env = testEnv();
		await ingest(env, T, [obs(domain), obs('example.org'), obs('www.example.org')]);
		const foreign = await createReader(env, () => T).scan('example.org', { limit: 1 });
		expect(foreign.cursor).toBeTruthy();
		for (const cursor of [foreign.cursor, '!']) {
			const reader = createReader(env, () => T);
			const response = await query(reader, '&cursor=' + cursor);
			expect(response.status).toBe(400);
			expect(await response.json()).toMatchObject({ error: expect.stringContaining('invalid_request') });
			expect(reader.stats?.blocks.started).toBe(0);
		}
		await recovered();
	});
});

function latch() {
	let release!: () => void;
	const wait = new Promise<void>((resolve) => {
		release = resolve;
	});
	return { release, wait };
}

describe('CT deadlines and late storage completions', () => {
	it.each(['names', 'siblings', 'expired head'] as const)('proves a full %s page has more without ordering the next page', async (kind) => {
		const env = testEnv();
		const a = obs('a.example.com');
		const b = obs('b.example.com');
		const c = obs('c.example.com', { notAfter: T_S - 1 });
		const d = obs('d.example.com');
		const links = ['a.test', 'b.test', 'd.test'].map((name) => sib(domain, name));
		if (kind === 'siblings') {
			for (const link of links) await ingest(env, T, [], [link]);
		} else {
			await ingest(env, T, kind === 'expired head' ? [a, c, d] : [a]);
			await ingest(env, T, [b]);
			if (kind === 'names') await ingest(env, T, [d]);
		}
		const runs = await catalog();
		const held = runs.find((run) => run.key_lo === (kind === 'siblings' ? links[1]!.key : b.key))!.r2_key;
		const resume = latch();
		const drained = latch();
		let heldReads = 0;
		const bucket = withFault(env.INDEX, 'get', async (...args) => {
			if (args[0] !== held) return env.INDEX.get(...(args as [string, R2GetOptions]));
			heldReads++;
			await resume.wait;
			drained.release();
			return null;
		});
		const reader = createReader(testEnv({ INDEX: bucket }), () => T);
		// The guard releases the stuck GET on a regression. Success must leave it pending.
		const guard = setTimeout(resume.release, 750);
		try {
			const page = await (kind === 'siblings' ? reader.siblings(domain, { limit: 1 }) : reader.scan(domain, { limit: 1 }));
			expect(heldReads).toBe(1);
			expect(reader.stats?.blocks.pending).toBe(1);
			expect(reader.stats?.lookahead).toMatchObject({ started: 1, pending: 0 });
			expect(page.truncated).toBe(true);
			const fresh = createReader(env, () => T);
			if ('names' in page) {
				expect(page.names).toEqual([a]);
				const next = await fresh.scan(domain, { limit: 2, cursor: page.cursor });
				expect(next).toEqual({ names: [b, d], truncated: false, cursor: null });
			} else {
				expect(page.siblings).toEqual([links[0]]);
				expect((await fresh.siblings(domain, { limit: 3 })).siblings).toEqual(links);
			}
		} finally {
			clearTimeout(guard);
			resume.release();
			if (heldReads > 0) await drained.wait;
		}
	});

	it('requires a live in-range row to prove truncation', async () => {
		const env = testEnv();
		const first = obs('a.example.com');
		await ingest(env, T, [first, obs('d.example.com', { notAfter: T_S - 1 }), obs('f.example.org')]);
		await ingest(env, T, [obs('b.example.com', { notAfter: T_S - 1 })]);
		await ingest(env, T, [obs('c.example.com', { notAfter: T_S - 1 })]);
		expect(await createReader(env, () => T).scan(domain, { limit: 1 })).toEqual({ names: [first], cursor: null, truncated: false });
	});

	it.each(['/cert-meta', '/sans', '/correlate'])('does not retry a late missing object after %s timed out', async (route) => {
		const env = testEnv();
		const readLog = faultLog(route);
		await ingest(env, T, [obs(domain)], [sib(domain, 'example.org')]);
		const entered = latch();
		const resume = latch();
		const bucket = withFault(env.INDEX, 'get', async () => {
			entered.release();
			await resume.wait;
			return null;
		});
		const reader = createReader(testEnv({ INDEX: bucket }), () => T);
		const scan = vi.spyOn(reader, 'scan');
		const siblings = vi.spyOn(reader, 'siblings');
		const request = new Request(`https://example.test${route}?domain=${domain}&against=example.org`, {
			headers: { authorization: `Bearer ${sensitive}` },
		});
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		try {
			const pending = handleApiRequest(request, keys, { reader, budgetMs: 500 });
			await Promise.race([entered.wait, pending]);
			expect(reader.stats?.blocks.pending).toBeGreaterThan(0);
			await vi.advanceTimersByTimeAsync(500);
			const response = await pending;
			expect(response.status).toBe(503);
			expect(await response.json()).toEqual({ error: 'ct_index_timeout' });
			expect(readLog('ct_index_timeout').storage).toMatchObject({
				blocks: { pending: expect.any(Number) },
				lookahead: { started: 0, pending: 0 },
			});
		} finally {
			vi.useRealTimers();
			resume.release();
			await Promise.allSettled([...scan.mock.results, ...siblings.mock.results].map(({ value }) => value));
		}
		expect(reader.stats?.catalogRetries).toBe(0);
		expect(reader.stats?.blocks.pending).toBe(0);
	});

	it.each(['metadata', 'catalog', 'object'] as const)('identifies a stalled %s read and stops further reads after abort', async (stage) => {
		const env = testEnv();
		await ingest(env, T, [obs(domain)]);
		const readLog = faultLog();
		const entered = latch();
		const resume = latch();
		// Let Miniflare read real rows first. Delay handing them back to the reader until the API has answered.
		const holdRows = (statement: D1PreparedStatement) =>
			withFault(statement, 'all', async () => {
				const result = await statement.all();
				entered.release();
				await resume.wait;
				return result;
			});
		const db = withFault(env.CURSORS, 'prepare', (sql) => {
			const statement = env.CURSORS.prepare(String(sql));
			if (stage === 'metadata' && String(sql).includes('FROM log_cursors')) return holdRows(statement);
			if (stage === 'catalog' && String(sql).includes('FROM runs')) {
				return withFault(statement, 'bind', (...args) => holdRows(statement.bind(...args)));
			}
			return statement;
		});
		const bucket = withFault(env.INDEX, 'get', async (...args) => {
			if (stage !== 'object') return env.INDEX.get(...(args as [string, R2GetOptions]));
			entered.release();
			await resume.wait;
			return null; // Normally triggers a retry. The expired request must never start it.
		});

		const reader = createReader(testEnv({ CURSORS: db, INDEX: bucket }), () => T);
		const scan = vi.spyOn(reader, 'scan');
		const meta = vi.spyOn(reader, 'meta');
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		try {
			const pending = query(reader, '', 500);
			await Promise.race([entered.wait, pending]);
			// Ensure the other branch completed. Any pending time now belongs to the selected stall.
			await (stage === 'metadata' ? scan : meta).mock.results[0]!.value;
			await vi.advanceTimersByTimeAsync(500);
			const response = await pending;
			expect(response.status).toBe(503);
			expect(await response.json()).toEqual({ error: 'ct_index_timeout' });
			expect(scan.mock.calls[0]![1].signal?.aborted).toBe(true);
			expect(readLog('ct_index_timeout')).toMatchObject({
				windowed: false,
				pages: stage === 'metadata' ? 1 : 0,
				metaMs: stage === 'metadata' ? null : expect.any(Number),
				scanMs: stage === 'metadata' ? expect.any(Number) : null,
				storage: {
					catalog: { started: 1, pending: stage === 'catalog' ? 1 : 0 },
					blocks: { started: stage === 'catalog' ? 0 : 1, pending: stage === 'object' ? 1 : 0 },
					catalogRetries: 0,
				},
			});
		} finally {
			vi.useRealTimers();
			resume.release();
			await Promise.allSettled([...scan.mock.results, ...meta.mock.results].map(({ value }) => value));
		}
		expect(reader.stats).toMatchObject({
			catalog: { started: 1, pending: 0 },
			blocks: { started: stage === 'catalog' ? 0 : 1, pending: 0 },
			catalogRetries: 0,
		});
		await recovered();
	});

	it('shares the read cap across raw pages and resumes after a stalled follow-up without skipping later matches', async () => {
		const env = testEnv();
		// The first run can prove truncation alone. Five higher-key runs stay in flight when the next scan starts.
		const early = Array.from({ length: PAGE_LIMIT }, (_, i) => obs(`a${String(i).padStart(4, '0')}.example.com`));
		const last = obs('b.example.com', { firstSeen: T_S });
		await ingest(env, T, [...early, last]);
		const [first] = await catalog();
		const fast = first!.r2_key;
		const later = Array.from({ length: READ_CONCURRENCY - 1 }, (_, i) => obs(`z${i}.example.com`, { firstSeen: T_S }));
		for (const row of later) await ingest(env, T, [row]);

		const blocked = latch();
		const resume = latch();
		let active = 0;
		let held = 0;
		let peak = 0;
		let starts = 0;
		const bucket = withFault(env.INDEX, 'get', async (...args) => {
			starts++;
			peak = Math.max(peak, ++active);
			try {
				if (args[0] === fast) return await env.INDEX.get(...(args as [string, R2GetOptions]));
				if (++held === READ_CONCURRENCY) blocked.release();
				await resume.wait;
				return null;
			} finally {
				active--;
			}
		});
		const reader = createReader(testEnv({ INDEX: bucket }), () => T);
		const scan = vi.spyOn(reader, 'scan');
		const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		const window = '&since=' + new Date(T - HOUR_MS).toISOString();
		let cursor: string;
		let issued: number;
		vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
		try {
			const pending = query(reader, window, 1000);
			await Promise.race([blocked.wait, pending]);
			await vi.advanceTimersByTimeAsync(600); // The 60% window share, before the hard deadline.
			const response = await pending;
			expect(response.status).toBe(200);
			const body = await response.json<{ cursor: string }>();
			expect(body).toMatchObject({ subdomains: [], truncated: true, coverage: { truncated: true } });
			cursor = body.cursor;
			expect(cursor).toBeTruthy();
			expect(scan).toHaveBeenCalledTimes(2);
			expect(scan.mock.calls[1]![1].cursor).toBe(cursor);
			expect(scan.mock.calls[1]![1].signal?.aborted).toBe(true);
			expect(peak).toBe(READ_CONCURRENCY);
			issued = starts;
			expect(log).toHaveBeenCalledTimes(1);
			const line = String(log.mock.calls[0]![0]);
			expect(line).not.toMatch(/synthetic-private-key|example\.com|runs\/|Bearer/i);
			expect(line).not.toContain(cursor);
			expect(JSON.parse(line)).toMatchObject({
				event: 'ct_index_page_budget',
				route: '/enumerate',
				windowed: true,
				pages: 1,
				storage: { blocks: { pending: READ_CONCURRENCY } },
			});
		} finally {
			vi.useRealTimers();
			resume.release();
			await Promise.allSettled(scan.mock.results.map(({ value }) => value));
		}
		expect(active).toBe(0);
		expect(starts).toBe(issued);
		expect(reader.stats?.catalogRetries).toBe(0);
		const resumed = await query(
			createReader(env, () => T),
			window + '&cursor=' + cursor,
		);
		expect(resumed.status).toBe(200);
		expect(await resumed.json()).toMatchObject({
			subdomains: [last, ...later].map((row) => row.name),
			truncated: false,
			cursor: null,
		});
	});
});
