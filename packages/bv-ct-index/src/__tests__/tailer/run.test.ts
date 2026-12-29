// SPDX-License-Identifier: BUSL-1.1
/**
 * runTailer end to end against miniflare D1, with a fake CT network and a fake ENTRIES queue (no live
 * network): forward-only start, paged RFC 6962 and full-tile static-ct reads, cursor advance only after the
 * send resolves, per-log error isolation, the kill switch, the Geomys/IPng exclusion and the ops ledger.
 */

import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import cursorsSql from '../../../migrations/0001_log_cursors.sql?raw';
import catalogSql from '../../../migrations/0002_catalog.sql?raw';
import cursorErrorsSql from '../../../migrations/0003_cursor_errors.sql?raw';
import type { Env } from '../../index';
import { handleApiRequest } from '../../api/handler';
import { createReader } from '../../indexer/read';
import { indexEntries } from '../../indexer/write';
import { applyCatalog, fakeBatch, testEnv, withFault } from '../indexer-harness';
import { LOG_LIST_URL, TILE_WIDTH, precertTbsFromLeafInput, tilePath } from '../../tailer/ct';
import {
	HEADER_SLOTS,
	LAG_REPORT_THRESHOLD,
	MAX_ENTRIES_PER_VISIT,
	MAX_ENTRIES_PER_VISIT_BEHIND,
	MAX_TIMEOUTS_PER_TICK,
	RFC6962_PAGE,
	STEPPED_DOWN_PAGE,
	STEP_UP_AFTER_PAGES,
	WINDOW,
	entriesPerVisit,
	pageSizeOf,
	resetLogListMemo,
	runTailer,
	type TailerOptions,
} from '../../tailer';
import { readMessageBody } from '../../queue-envelope';
import { windowSizeOf } from '../../tailer/paging';
import type { ObservationBatch } from '../../types';
import {
	MULTI_APEX_TILE_LEAF,
	RFC6962_PRECERT_FACTS,
	RFC6962_PRECERT_LEAF_INPUT,
	RFC6962_X509_LEAF_INPUT,
	STATIC_PRECERT_FACTS,
	STATIC_PRECERT_TILE_LEAF,
	STATIC_X509_TILE_LEAF,
} from './fixtures';

const db = (env as unknown as Env).CURSORS;
/** The fixture leaf's own log timestamp, in seconds: the value the tailer must put on every row it yields. */
const LEAF_LOGGED_AT = Math.floor(precertTbsFromLeafInput(RFC6962_PRECERT_LEAF_INPUT)!.loggedAtMs / 1000);
const NOW = Date.parse('2026-10-17T06:00:00Z');
const DAY = '2026-10-17';
const RFC = { log_id: 'rfc-log-id=', url: 'https://rfc.ct.test/2027h1/' };
const STATIC = { log_id: 'static-log-id=', monitoring_url: 'https://static.ct.test/2027h1/' };
const GEOMYS = { log_id: 'geomys-log-id=', monitoring_url: 'https://tuscolo.geomys.test/2027h1/' };
const interval = { start_inclusive: '2027-01-01T00:00:00Z', end_exclusive: '2027-07-01T00:00:00Z' };
const LIST = {
	operators: [
		{ name: 'DigiCert', logs: [{ ...RFC, state: { usable: {} }, temporal_interval: interval }], tiled_logs: [] },
		{ name: "Let's Encrypt", logs: [], tiled_logs: [{ ...STATIC, state: { usable: {} }, temporal_interval: interval }] },
		{ name: 'Geomys', logs: [], tiled_logs: [{ ...GEOMYS, state: { usable: {} }, temporal_interval: interval }] },
	],
};

const bytes = (base64: string) => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
/** A full data tile from real TileLeaf records: entry 3 a precert, entry 4 the >32-apex precert, the rest x509. */
const TILE = new Uint8Array(
	Array.from({ length: TILE_WIDTH }, (_, i) =>
		i === 3 ? bytes(STATIC_PRECERT_TILE_LEAF) : i === 4 ? bytes(MULTI_APEX_TILE_LEAF) : bytes(STATIC_X509_TILE_LEAF),
	).flatMap((leaf) => [...leaf]),
);

interface Network {
	rfcSize: number;
	staticSize: number;
	/** Entries per get-entries page, like the real logs' caps. */
	pageCap: number;
	failures: Map<string, number>;
	calls: string[];
}

function fakeNetwork(overrides: Partial<Network> = {}): Network & { fetch: typeof fetch } {
	const net: Network = { rfcSize: 1_000, staticSize: 5 * TILE_WIDTH + 17, pageCap: 8, failures: new Map(), calls: [], ...overrides };
	const fetcher = async (input: RequestInfo | URL) => {
		const url = input instanceof Request ? input.url : String(input);
		net.calls.push(url);
		const failure = [...net.failures].find(([prefix]) => url.startsWith(prefix));
		if (failure) return new Response('unavailable', { status: failure[1] });
		if (url === LOG_LIST_URL) return Response.json(LIST);
		if (url === `${RFC.url}ct/v1/get-sth`) return Response.json({ tree_size: net.rfcSize, timestamp: NOW });
		if (url.startsWith(`${RFC.url}ct/v1/get-entries?`)) {
			const query = new URL(url).searchParams;
			const start = Number(query.get('start'));
			const end = Math.min(Number(query.get('end')), start + net.pageCap - 1);
			const entries = Array.from({ length: end - start + 1 }, (_, k) => ({
				leaf_input: (start + k) % 2 === 0 ? RFC6962_PRECERT_LEAF_INPUT : RFC6962_X509_LEAF_INPUT,
				extra_data: '',
			}));
			return Response.json({ entries });
		}
		if (url === `${STATIC.monitoring_url}checkpoint`) return new Response(`static.ct.test/2027h1\n${net.staticSize}\nAAAA\n\n— sig\n`);
		if (url.startsWith(`${STATIC.monitoring_url}tile/data/`)) {
			const full = Math.floor(net.staticSize / TILE_WIDTH);
			const ok = Array.from({ length: full }, (_, t) => `${STATIC.monitoring_url}tile/data/${tilePath(t)}`);
			return ok.includes(url) ? new Response(TILE) : new Response('not found', { status: 404 });
		}
		return new Response('unexpected request', { status: 599 });
	};
	return Object.assign(net, { fetch: fetcher as typeof fetch });
}

/** Wraps the fake network: `answer` may replace the response for a URL. */
const intercept = (net: ReturnType<typeof fakeNetwork>, answer: (url: string) => Response | undefined) => {
	const original = net.fetch;
	net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = String(input);
		const replaced = answer(url);
		if (!replaced) return original(input, init);
		net.calls.push(url);
		return replaced;
	}) as typeof fetch;
	return net;
};

interface FakeQueue {
	queue: Queue<ObservationBatch>;
	sent: ObservationBatch[];
	/** The message bodies as the queue received them. */
	bodies: unknown[];
	options: unknown[];
}

function fakeQueue(onSend: (batch: ObservationBatch) => Promise<void> = async () => {}): FakeQueue {
	const sent: ObservationBatch[] = [];
	const bodies: unknown[] = [];
	const options: unknown[] = [];
	const queue = {
		async send(body: unknown, sendOptions?: unknown) {
			options.push(sendOptions);
			bodies.push(body);
			const batch = (await readMessageBody(body)) as ObservationBatch;
			await onSend(batch);
			sent.push(batch);
		},
		async sendBatch() {
			throw new Error('not used');
		},
	} as unknown as Queue<ObservationBatch>;
	return { queue, sent, bodies, options };
}

async function cursor(logId: string) {
	return db.prepare('SELECT * FROM log_cursors WHERE log_id = ?').bind(logId).first<Record<string, unknown>>();
}

async function seed(logId: string, kind: 'rfc6962' | 'static', url: string, nextIndex: number) {
	await db
		.prepare('INSERT INTO log_cursors (log_id, kind, url, next_index, tree_size, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
		.bind(logId, kind, url, nextIndex, nextIndex, '2026-10-17T05:59:00Z')
		.run();
}

const run = (net: { fetch: typeof fetch }, queue: FakeQueue, scheduledTime = NOW) =>
	runTailer({ CURSORS: db, ENTRIES: queue.queue }, { scheduledTime, now: NOW, fetch: net.fetch });

beforeEach(async () => {
	resetLogListMemo();
	// D1 state persists across the tests of a file: rebuild the schema from the real migrations each time.
	await db.batch(['log_cursors', 'runs', 'meta', 'ops_ledger'].map((table) => db.prepare(`DROP TABLE IF EXISTS ${table}`)));
	for (const sql of [cursorsSql, catalogSql, cursorErrorsSql]) {
		// Comments go first: 0001's comment holds a ';'.
		const statements = sql
			.replace(/--.*$/gm, '')
			.split(';')
			.map((statement) => statement.trim())
			.filter((statement) => statement !== '');
		await db.batch(statements.map((statement) => db.prepare(statement)));
	}
});

describe('tailer to query API replay', () => {
	it('replays a successful send after a cursor commit failure and deduplicates reversed deliveries', async () => {
		// The indexer needs the full set of catalog migrations. All log responses come from fakeNetwork.
		await applyCatalog();
		await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
		const queue = fakeQueue();
		// Replace the local leaf fixture's CN and SANs with equal-length synthetic names to preserve DER lengths.
		const source = RFC6962_PRECERT_FACTS.names[0]!;
		const entries = ['a.t.test', 'b.t.test'].map((name) => {
			expect(name.length).toBe(source.length);
			return { leaf_input: btoa(atob(RFC6962_PRECERT_LEAF_INPUT).replaceAll(source, name)), extra_data: '' };
		});
		const net = intercept(fakeNetwork({ rfcSize: 1 }), (url) => {
			if (!url.startsWith(`${RFC.url}ct/v1/get-entries?`)) return;
			const params = new URL(url).searchParams;
			return Response.json({ entries: entries.slice(Number(params.get('start')), Number(params.get('end')) + 1) });
		});
		const options = { scheduledTime: NOW, now: NOW, fetch: net.fetch, logIds: new Set([RFC.log_id]) };
		const tick = (database: D1Database) => runTailer({ CURSORS: database, ENTRIES: queue.queue }, options);
		const broken = withFault(db, 'batch', async () => {
			expect(queue.sent).toMatchObject([{ startIndex: 0, endIndex: 1, names: [{ name: 'a.t.test' }] }]);
			throw new Error('cursor commit failed after send');
		});
		await expect(tick(broken)).rejects.toThrow('cursor commit failed after send');
		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 0 });

		// The log gained another leaf before retry. The old range must still be included.
		net.rfcSize = 2;
		expect(await tick(db)).toMatchObject({ entries: 2, precerts: 2, cursorsWritten: 1 });
		expect(queue.sent[1]).toMatchObject({ startIndex: 0, endIndex: 2, names: [{ name: 'a.t.test' }, { name: 'b.t.test' }] });
		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 2, tree_size: 2 });
		expect((await tick(db)).entries).toBe(0);
		expect(queue.bodies).toHaveLength(2);

		const index = testEnv();
		for (const body of [...queue.bodies].reverse()) {
			const delivery = fakeBatch('bv-ct-index-entries', [body]);
			expect((await indexEntries(delivery, index, NOW)).rejected).toBe(0);
			expect(delivery.ackedAll).toBe(true);
		}
		const request = new Request('https://example.test/enumerate?domain=t.test', { headers: { authorization: 'Bearer test-key' } });
		const response = await handleApiRequest(request, index, { reader: createReader(index, () => NOW) });
		expect(response.status).toBe(200);
		expect(await response.json()).toMatchObject({
			certificateCount: 2,
			entries: [
				{ name: 'a.t.test', wildcard: true },
				{ name: 'b.t.test', wildcard: true },
			],
			subdomains: ['a.t.test', '*.a.t.test', 'b.t.test', '*.b.t.test'],
			truncated: false,
			cursor: null,
			coverage: { entriesBehind: 0 },
		});
	});
});

describe('runTailer', () => {
	it('starts a log it has never seen at its current tree size and reads no entries (forward-only)', async () => {
		const net = fakeNetwork();
		const queue = fakeQueue();
		const summary = await run(net, queue);

		expect(await cursor(RFC.log_id)).toMatchObject({
			kind: 'rfc6962',
			url: RFC.url,
			next_index: 1_000,
			tree_size: 1_000,
			last_error: null,
		});
		expect(await cursor(STATIC.log_id)).toMatchObject({ kind: 'static', url: STATIC.monitoring_url, next_index: 5 * TILE_WIDTH + 17 });
		expect(net.calls.filter((url) => url.includes('get-entries') || url.includes('/tile/'))).toEqual([]);
		expect(queue.sent).toEqual([]);
		expect(summary).toMatchObject({ killed: false, logs: 2, cursorsWritten: 2, entries: 0 });
		expect(await db.prepare('SELECT COUNT(*) AS n FROM meta').first('n')).toBe(0);
	});

	it('pages RFC 6962 entries and reads full static tiles, sends precert observations, then advances the cursors', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
		await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 3 * TILE_WIDTH + 2); // inside tile 3: entries 2.. of it
		const net = fakeNetwork();
		const queue = fakeQueue();
		const summary = await run(net, queue);

		// 20 RFC entries in 8-entry pages; tiles 3 and 4 (the full ones); never the partial tile 5.
		expect(net.calls.filter((url) => url.includes('get-entries'))).toHaveLength(3);
		expect(net.calls.filter((url) => url.includes('/tile/data/'))).toEqual([
			`${STATIC.monitoring_url}tile/data/${tilePath(3)}`,
			`${STATIC.monitoring_url}tile/data/${tilePath(4)}`,
		]);
		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000, tree_size: 1_000 });
		expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 5 * TILE_WIDTH, tree_size: 5 * TILE_WIDTH + 17 });
		// x509 entries are skipped: 10 of 20 RFC entries, and 2 of the 254 + 256 tile entries, are precerts.
		expect(summary).toMatchObject({ entries: 20 + 254 + 256, precerts: 10 + 4, badEntries: 0 });

		const rfcBatch = queue.sent.find((batch) => batch.logId === RFC.log_id)!;
		expect(rfcBatch).toMatchObject({ startIndex: 980, endIndex: 1_000, siblings: [] });
		expect(rfcBatch.names).toEqual([
			{
				// queued without key and apex: the indexer derives both (SQ-530)
				name: '4f6k.com',
				firstSeen: RFC6962_PRECERT_FACTS.notBefore,
				notAfter: RFC6962_PRECERT_FACTS.notAfter,
				issuer: RFC6962_PRECERT_FACTS.issuer,
				wildcard: true,
				// Derived from the fixture leaf, not hardcoded: this is the log's own timestamp, in seconds.
				loggedAt: LEAF_LOGGED_AT,
			},
		]);
		// Why this field exists, on real bytes: the CA dated this certificate more than six hours before the log
		// recorded it. Comparing two CAs' notBefore values compares two such offsets; the log entry has none.
		expect(LEAF_LOGGED_AT - RFC6962_PRECERT_FACTS.notBefore).toBeGreaterThan(6 * 3_600);
		const staticBatches = queue.sent.filter((batch) => batch.logId === STATIC.log_id);
		expect(staticBatches.every((batch) => batch.startIndex === 3 * TILE_WIDTH + 2 && batch.endIndex === 5 * TILE_WIDTH)).toBe(true);
		const staticNames = staticBatches.flatMap((batch) => batch.names);
		expect(staticNames.find((row) => row.name === 'bluemoonstudio.au')).toMatchObject({
			wildcard: true,
			firstSeen: STATIC_PRECERT_FACTS.notBefore,
		});
		expect(staticNames.some((row) => row.name === 'agoda.com' || row.name.endsWith('.agoda.com'))).toBe(true);
		// Siblings come only from the 2-apex precert; the >32-apex precert contributes names but no pairs.
		expect(staticBatches.flatMap((batch) => batch.siblings).map((row) => `${row.apex}>${row.sibling}`)).toEqual([
			'bluemoonstudio.au>totallyrenewableyack.org.au',
			'totallyrenewableyack.org.au>bluemoonstudio.au',
		]);
		expect(queue.options.every((options) => (options as { contentType?: string }).contentType === 'json')).toBe(true);
	});

	it.each([undefined, 'off', 'ON', 'on'])('sends compressed batches only with QUEUE_COMPRESSION=on (got %s)', async (mode) => {
		await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 3 * TILE_WIDTH + 2);
		const queue = fakeQueue();
		await runTailer(
			{ CURSORS: db, ENTRIES: queue.queue, QUEUE_COMPRESSION: mode, CERT_DETAILS: 'on' },
			{ scheduledTime: NOW, now: NOW, fetch: fakeNetwork().fetch },
		);
		expect(queue.bodies.length).toBeGreaterThan(0);
		for (const body of queue.bodies) {
			if (mode === 'on') expect(body).toEqual({ v: 2, z: expect.any(String) });
			else expect(body).toMatchObject({ names: expect.any(Array), siblings: expect.any(Array) });
		}
		expect(queue.sent.flatMap((batch) => batch.names).length).toBeGreaterThan(1);
		expect(queue.sent.flatMap((batch) => batch.siblings)).toHaveLength(2);
	});

	it('sends certificate details only when CERT_DETAILS is on', async () => {
		const tail = async (certDetails?: string) => {
			resetLogListMemo();
			await db.prepare('DELETE FROM log_cursors').run();
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			const queue = fakeQueue();
			await runTailer(
				{ CURSORS: db, ENTRIES: queue.queue, CERT_DETAILS: certDetails },
				{ scheduledTime: NOW, now: NOW, fetch: fakeNetwork().fetch },
			);
			return queue.sent.flatMap((batch) => batch.names);
		};
		for (const off of [undefined, 'off', 'ON', '1']) expect((await tail(off)).every((row) => row.details === undefined)).toBe(true);
		const on = await tail('on');
		expect(on).toHaveLength(1);
		expect(on[0]!.details).toEqual({
			notBefore: RFC6962_PRECERT_FACTS.notBefore,
			serial: RFC6962_PRECERT_FACTS.serial,
			keyType: 'ec',
			keyBits: 256,
			sigAlg: 'ecdsa-with-SHA256',
			sanCount: RFC6962_PRECERT_FACTS.names.length,
		});
	});

	it('sends lastIssued only when LAST_ISSUED is on', async () => {
		const tail = async (lastIssued?: string) => {
			resetLogListMemo();
			await db.prepare('DELETE FROM log_cursors').run();
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			const queue = fakeQueue();
			await runTailer(
				{ CURSORS: db, ENTRIES: queue.queue, LAST_ISSUED: lastIssued },
				{ scheduledTime: NOW, now: NOW, fetch: fakeNetwork().fetch },
			);
			return queue.sent.flatMap((batch) => batch.names);
		};
		for (const off of [undefined, 'off', 'ON', '1']) {
			const rows = await tail(off);
			expect(rows.length).toBeGreaterThan(0);
			expect(rows.every((row) => !('lastIssued' in row))).toBe(true);
		}
		const on = await tail('on');
		expect(on).toHaveLength(1);
		expect(on[0]!.lastIssued).toBe(RFC6962_PRECERT_FACTS.notBefore);
	});

	it('writes no cursor until the send has resolved', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 990);
		await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 5 * TILE_WIDTH + 17);
		let release!: () => void;
		let sendStarted!: () => void;
		const started = new Promise<void>((resolve) => (sendStarted = resolve));
		const queue = fakeQueue(() => {
			sendStarted();
			return new Promise<void>((resolve) => (release = resolve));
		});
		const tick = run(fakeNetwork(), queue);

		await started;
		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 990 });
		release();
		await tick;
		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000 });
	});

	it('keeps the cursor and records the error when a send fails, and sends nothing for later logs', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 990);
		await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 4 * TILE_WIDTH);
		const queue = fakeQueue(async () => {
			throw new Error('queue unavailable');
		});
		// Tick 0 rotates the log order to [rfc, static] (log ids sort that way): the RFC log sends first and fails.
		const summary = await run(fakeNetwork(), queue, 0);

		expect(await cursor(RFC.log_id)).toMatchObject({
			next_index: 990,
			last_error: 'queue send: queue unavailable',
			last_error_at: '2026-10-17T06:00:00.000Z',
		});
		expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 4 * TILE_WIDTH, last_error: null });
		expect(queue.options).toHaveLength(1);
		expect(summary.errors).toEqual({ [RFC.log_id]: 'queue send: queue unavailable' });
	});

	it('isolates a failing log: its error is recorded and the other log still advances', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 990);
		await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 4 * TILE_WIDTH);
		const net = fakeNetwork({ failures: new Map([[`${RFC.url}ct/v1/get-sth`, 503]]) });
		const summary = await run(net, fakeQueue());

		expect(await cursor(RFC.log_id)).toMatchObject({
			next_index: 990,
			tree_size: 990,
			updated_at: '2026-10-17T05:59:00Z',
			last_error: `HTTP 503 from ${RFC.url}ct/v1/get-sth`,
		});
		expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 5 * TILE_WIDTH, last_error: null });
		expect(Object.keys(summary.errors)).toEqual([RFC.log_id]);
	});

	it('keeps progress up to the last complete page when a later page fails', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
		const net = fakeNetwork();
		const original = net.fetch;
		net.fetch = (async (input: RequestInfo | URL) =>
			String(input).includes('get-entries?start=988') ? new Response('busy', { status: 503 }) : original(input)) as typeof fetch;
		await run(net, fakeQueue());

		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 988, last_error: expect.stringContaining('HTTP 503') });
	});

	// SQ-355: the prod error shapes of 2026-10-17. A log that has not served the next entries yet, or that rate
	// limits, defers: the visit ends, progress stands, no last_error, and the next tick picks up from the cursor.
	describe('deferrals (SQ-355)', () => {
		it('defers a single-entry range at the tree tip that comes back empty (Sectigo Tiger2027h2 31011-31011), then reads it next tick', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 999);
			const lagging = intercept(fakeNetwork(), (url) =>
				url.includes('get-entries?start=999&end=999') ? Response.json({ entries: [] }) : undefined,
			);
			const summary = await run(lagging, fakeQueue());

			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 999, tree_size: 1_000, last_error: null });
			expect(summary.errors).toEqual({});
			expect(summary.deferred).toEqual({ [RFC.log_id]: 'get-entries 999-999: no entries served yet' });

			resetLogListMemo();
			const next = await run(fakeNetwork(), fakeQueue());
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000, last_error: null });
			expect(next).toMatchObject({ entries: 1, deferred: {} });
		});

		it('advances by a short page and defers at the empty one after it (Sectigo Elephant2026h2, 204 of 256)', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 400);
			const net = intercept(fakeNetwork({ pageCap: 256 }), (url) => {
				const query = new URL(url).searchParams;
				if (!url.includes('get-entries?')) return undefined;
				const start = Number(query.get('start'));
				// The replica holds entries below 604: a 204-entry page from 400, then nothing.
				const entries = Array.from({ length: Math.max(0, Math.min(Number(query.get('end')), 603) - start + 1) }, () => ({
					leaf_input: RFC6962_PRECERT_LEAF_INPUT,
					extra_data: '',
				}));
				return Response.json({ entries });
			});
			const summary = await run(net, fakeQueue());

			// Each window asks for up to WINDOW pages at once. The short page is followed by an empty one, so it is a
			// replica lagging, not the log's page cap: the next window still asks for 256-entry pages.
			expect(net.calls.filter((url) => url.includes('get-entries'))).toEqual([
				`${RFC.url}ct/v1/get-entries?start=400&end=655`,
				`${RFC.url}ct/v1/get-entries?start=656&end=911`,
				`${RFC.url}ct/v1/get-entries?start=912&end=999`,
				`${RFC.url}ct/v1/get-entries?start=604&end=859`,
				`${RFC.url}ct/v1/get-entries?start=860&end=999`,
			]);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 604, last_error: null });
			expect(summary).toMatchObject({ entries: 204, errors: {}, deferred: { [RFC.log_id]: 'get-entries 604-859: no entries served yet' } });
		});

		it('still records an error for an entries array longer than the range asked for', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 999);
			const net = intercept(fakeNetwork(), (url) =>
				url.includes('get-entries?')
					? Response.json({ entries: [{ leaf_input: RFC6962_PRECERT_LEAF_INPUT }, { leaf_input: RFC6962_PRECERT_LEAF_INPUT }] })
					: undefined,
			);
			const summary = await run(net, fakeQueue());

			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 999, last_error: 'get-entries 999-999: bad entries array' });
			expect(summary.deferred).toEqual({});
		});

		it('defers a checkpoint-covered data tile the CDN still answers 404 for (TrustAsia Luoshu2027), then reads it next tick', async () => {
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 3 * TILE_WIDTH);
			const tile4 = `${STATIC.monitoring_url}tile/data/${tilePath(4)}`;
			const cached404 = intercept(fakeNetwork(), (url) => (url === tile4 ? new Response('404', { status: 404 }) : undefined));
			const summary = await run(cached404, fakeQueue());

			// Tile 3 is read and kept; tile 4 (full per the checkpoint of 5 * 256 + 17) defers.
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 4 * TILE_WIDTH, tree_size: 5 * TILE_WIDTH + 17, last_error: null });
			expect(summary.errors).toEqual({});
			expect(summary.deferred).toEqual({ [STATIC.log_id]: 'data tile 4: HTTP 404, not served yet' });

			resetLogListMemo();
			await run(fakeNetwork(), fakeQueue());
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 5 * TILE_WIDTH, last_error: null });
		});

		it.each(['checkpoint', 'tile', 'tile after a gap'] as const)('honors a static %s hold across cold ticks', async (where) => {
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 0);
			const head = STATIC.monitoring_url + 'checkpoint';
			const tile = (i: number) => STATIC.monitoring_url + 'tile/data/' + tilePath(i);
			const blocked = where === 'checkpoint' ? head : tile(where === 'tile' ? 1 : 2);
			const first = fakeNetwork({ staticSize: WINDOW * TILE_WIDTH });
			const original = first.fetch;
			first.fetch = (async (input, init) => {
				const url = String(input);
				if (where === 'tile after a gap' && url === tile(1)) return new Response(null, { status: 404 });
				if (url !== blocked) return original(input, init);
				first.calls.push(url);
				if (where === 'tile after a gap') await new Promise((resolve) => setTimeout(resolve, 25));
				return new Response(null, { status: 429, headers: { 'Retry-After': '180' } });
			}) as typeof fetch;
			const tick = (now: number, net: typeof first) => {
				resetLogListMemo();
				return runTailer(
					{ CURSORS: db, ENTRIES: fakeQueue().queue },
					{ now, scheduledTime: now, logIds: new Set([STATIC.log_id]), fetch: net.fetch },
				);
			};
			const prefix = where === 'checkpoint' ? 0 : TILE_WIDTH;
			const refused = await tick(NOW, first);
			expect(first.calls).toContain(blocked);
			expect(refused.entries).toBe(prefix);
			expect(refused.errors).toEqual({});
			expect(refused.deferred[STATIC.log_id]).toContain('429');
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: prefix });

			const retry = fakeNetwork({ staticSize: first.staticSize });
			const held = await tick(NOW + 60_000, retry);
			expect(retry.calls.filter((url) => url.startsWith(STATIC.monitoring_url))).toEqual([]);
			expect(held.deferred[STATIC.log_id]).toContain('Retry-After');
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: prefix });
			const resumed = await tick(NOW + 180_000, retry);
			expect(retry.calls).toContain(head);
			expect(retry.calls.find((url) => url.includes('tile/data/'))).toBe(tile(prefix / TILE_WIDTH));
			expect(resumed.entries).toBe(first.staticSize - prefix);
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: first.staticSize });
		});

		it('still records an error for a 404 on the checkpoint itself', async () => {
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 3 * TILE_WIDTH);
			await run(fakeNetwork({ failures: new Map([[`${STATIC.monitoring_url}checkpoint`, 404]]) }), fakeQueue());
			expect(await cursor(STATIC.log_id)).toMatchObject({
				next_index: 3 * TILE_WIDTH,
				last_error: `HTTP 404 from ${STATIC.monitoring_url}checkpoint`,
			});
		});

		it('skips the rest of the tick on HTTP 429 (TrustAsia log2026a), keeping the pages read before it and recording no error', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			const net = intercept(fakeNetwork(), (url) =>
				url.includes('get-entries?start=988') ? new Response('', { status: 429 }) : undefined,
			);
			const summary = await run(net, fakeQueue());

			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 988, last_error: null });
			expect(net.calls.filter((url) => url.includes('get-entries?start=988'))).toHaveLength(1);
			expect(summary.errors).toEqual({});
			expect(summary.deferred).toEqual({ [RFC.log_id]: `rate limited: HTTP 429 from ${RFC.url}ct/v1/get-entries?start=988&end=999` });
		});

		it('defers a log whose head answers 429 without inventing or moving its cursor', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			const summary = await run(fakeNetwork({ failures: new Map([[`${RFC.url}ct/v1/get-sth`, 429]]) }), fakeQueue());
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 980, tree_size: 980, last_error: null });
			expect(Object.keys(summary.deferred)).toEqual([RFC.log_id]);
		});

		it('a log that hangs until the fetch timeout (Microsec Eszigno2026h2) records a named timeout and does not stall the other log', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 3 * TILE_WIDTH);
			const net = fakeNetwork();
			const original = net.fetch;
			const hanging = `${RFC.url}ct/v1/get-entries?start=980`;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input);
				if (!url.startsWith(hanging)) return original(input, init);
				net.calls.push(url);
				const signal = init!.signal!;
				return new Promise<Response>((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
			}) as typeof fetch;
			// Tick 0 visits the RFC log first, so the hang starts before the static log is read.
			const summary = await runTailer(
				{ CURSORS: db, ENTRIES: fakeQueue().queue },
				{ scheduledTime: 0, now: NOW, fetch: net.fetch, fetchTimeoutMs: 50 },
			);

			// The timeout steps the log down and its visit retries once at the smaller page, which hangs too; then the visit ends.
			expect(net.calls.filter((url) => url.startsWith(hanging))).toHaveLength(2);
			expect(await cursor(RFC.log_id)).toMatchObject({
				next_index: 980,
				last_error: expect.stringMatching(/timeout.*\(https:\/\/rfc\.ct\.test\/2027h1\/ct\/v1\/get-entries\?start=980&end=991\)$/i),
			});
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 5 * TILE_WIDTH, last_error: null });
			expect(Object.keys(summary.errors)).toEqual([RFC.log_id]);
		});
	});

	it('records a head failure for a new log without inventing a cursor, and starts it once the head answers', async () => {
		const failing = fakeNetwork({ failures: new Map([[`${STATIC.monitoring_url}checkpoint`, 500]]) });
		await run(failing, fakeQueue());
		expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: null, last_error: expect.stringContaining('HTTP 500') });

		resetLogListMemo();
		await run(fakeNetwork(), fakeQueue());
		expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 5 * TILE_WIDTH + 17 });
	});

	it('does nothing at all while the ops ledger kill switch is set', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 990);
		await db
			.prepare('INSERT INTO ops_ledger (day, r2_class_a, r2_class_b, d1_rows, killed) VALUES (?, 0, 7, 7, 1)')
			.bind('2026-10-16')
			.run();
		const net = fakeNetwork();
		const queue = fakeQueue();
		const summary = await run(net, queue);

		expect(summary).toMatchObject({ killed: true, logs: 0, subrequests: 0 });
		expect(net.calls).toEqual([]);
		expect(queue.sent).toEqual([]);
		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 990 });
		expect(await db.prepare('SELECT * FROM ops_ledger WHERE day = ?').bind(DAY).first()).toBeNull();
	});

	it('never contacts or records a Geomys or IPng log', async () => {
		const net = fakeNetwork();
		await run(net, fakeQueue());
		expect(net.calls.some((url) => url.includes('geomys'))).toBe(false);
		expect(await cursor(GEOMYS.log_id)).toBeNull();
	});

	it('adds its subrequests (as reads) and D1 rows to the day of the ops ledger', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
		const queue = fakeQueue();
		const first = await run(fakeNetwork(), queue);
		// Log list, two heads, three get-entries pages, one send.
		expect(first.subrequests).toBe(1 + 2 + 3 + 1);
		const second = await run(fakeNetwork(), fakeQueue());
		const ledger = await db.prepare('SELECT * FROM ops_ledger WHERE day = ?').bind(DAY).first<Record<string, number>>();
		expect(ledger).toMatchObject({ r2_class_a: 0, r2_class_b: first.subrequests + second.subrequests, killed: 0 });
		expect(ledger!.d1_rows).toBe(first.d1Rows + second.d1Rows);
		expect(first.d1Rows).toBeGreaterThan(0);
	});

	it('rotates which log is visited first from tick to tick', async () => {
		const firstHead = async (scheduledTime: number) => {
			resetLogListMemo();
			const net = fakeNetwork();
			await run(net, fakeQueue(), scheduledTime);
			return net.calls.find((url) => url !== LOG_LIST_URL);
		};
		expect(await firstHead(0)).toBe(`${RFC.url}ct/v1/get-sth`);
		expect(await firstHead(60_000)).toBe(`${STATIC.monitoring_url}checkpoint`);
	});

	// 2026-10-22: one tick read ~22k entries a minute against ~212k logged, so the 2027h1 shards fell 13M-68M behind.
	describe('throughput', () => {
		const tick = (net: { fetch: typeof fetch }, queue: FakeQueue, options: Partial<TailerOptions> = {}) =>
			runTailer({ CURSORS: db, ENTRIES: queue.queue }, { scheduledTime: NOW, now: NOW, fetch: net.fetch, ...options });

		/** Wraps a fake network so every response's headers arrive after `delayMs`, and counts requests awaiting them. */
		const slow = (net: ReturnType<typeof fakeNetwork>, delayMs: number) => {
			const original = net.fetch;
			const stats = { waiting: 0, maxWaiting: 0, tilesInFlight: 0, maxTilesInFlight: 0 };
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input);
				const tile = url.includes('/tile/data/');
				stats.waiting++;
				stats.maxWaiting = Math.max(stats.maxWaiting, stats.waiting);
				if (tile) stats.maxTilesInFlight = Math.max(stats.maxTilesInFlight, ++stats.tilesInFlight);
				try {
					await new Promise<void>((resolve, reject) => {
						const timer = setTimeout(resolve, delayMs);
						init?.signal?.addEventListener('abort', () => {
							clearTimeout(timer);
							reject(init.signal!.reason);
						});
					});
					return await original(input, init);
				} finally {
					stats.waiting--;
					if (tile) stats.tilesInFlight--;
				}
			}) as typeof fetch;
			return stats;
		};

		it("learns a log's page cap from a short page followed by a full one, and asks for that many per page after", async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 600);
			const net = fakeNetwork({ pageCap: 32 }); // Google's RFC 6962 logs: 32 entries a page whatever is asked for
			const summary = await tick(net, fakeQueue());

			const pages = net.calls
				.filter((url) => url.includes('get-entries'))
				.map((url) => new URL(url).searchParams)
				.map((query) => Number(query.get('end')) - Number(query.get('start')) + 1);
			// The first window asks for 256-entry pages (600-855, 856-999) and gets 32 from each; every later page asks
			// for 32, from 632 to the tree tip (984-999 is the last, clipped to 16).
			expect(pages).toEqual([256, 144, ...Array<number>(11).fill(32), 16]);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000, last_error: null });
			expect(summary).toMatchObject({ entries: 400, errors: {}, deferred: {} });
		});

		it('requests up to WINDOW tiles of one log together and still advances the cursor in order', async () => {
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 0);
			const net = fakeNetwork({ staticSize: 8 * TILE_WIDTH + 17 });
			const stats = slow(net, 5);
			await tick(net, fakeQueue());

			expect(stats.maxTilesInFlight).toBe(WINDOW);
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 8 * TILE_WIDTH, last_error: null });
		});

		it('keeps at most HEADER_SLOTS requests waiting for headers, and a request waiting for a slot does not time out', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 0);
			// Two windows of WINDOW requests (4 pages of 256, 4 tiles) want 8 slots at once. Each request takes 30 ms, so one that waited for a slot
			// would pass the 50 ms timeout if its timer started before it had the slot.
			const net = fakeNetwork({ staticSize: 8 * TILE_WIDTH + 17, pageCap: 256 });
			const stats = slow(net, 30);
			const summary = await tick(net, fakeQueue(), { fetchTimeoutMs: 50 });

			expect(stats.maxWaiting).toBe(HEADER_SLOTS);
			expect(summary.errors).toEqual({});
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000 });
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 8 * TILE_WIDTH });
		});

		it('sends a log’s rows once it holds flushRows of them, before its later pages are fetched', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			const net = fakeNetwork();
			const events: string[] = [];
			const original = net.fetch;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (String(input).includes('get-entries')) events.push('fetch');
				return original(input, init);
			}) as typeof fetch;
			const queue = fakeQueue(async () => {
				events.push('send');
			});
			await tick(net, queue, { flushRows: 1 });

			expect(events.indexOf('send')).toBeGreaterThan(-1);
			expect(events.indexOf('send')).toBeLessThan(events.lastIndexOf('fetch'));
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000 });
		});

		it('stops the tick at a failed mid-tick send and keeps the cursor where the last good send left it', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			const net = fakeNetwork();
			const queue = fakeQueue(async () => {
				throw new Error('queue unavailable');
			});
			const summary = await tick(net, queue, { flushRows: 1 });

			expect(net.calls.filter((url) => url.includes('get-entries'))).toHaveLength(1);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 980, last_error: 'queue send: queue unavailable' });
			expect(summary.errors).toEqual({ [RFC.log_id]: 'queue send: queue unavailable' });
		});

		it('tails only the logs it is given (one shard of a fan-out)', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 980);
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 4 * TILE_WIDTH);
			const net = fakeNetwork();
			const summary = await tick(net, fakeQueue(), { logIds: new Set([STATIC.log_id]) });

			expect(net.calls.some((url) => url.startsWith(RFC.url))).toBe(false);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 980 });
			expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 5 * TILE_WIDTH });
			expect(summary.logs).toBe(1);
		});
	});

	describe('slow logs', () => {
		const timeoutError = () => new DOMException('The operation was aborted due to timeout', 'TimeoutError');
		const pagesAsked = (net: { calls: string[] }) =>
			net.calls
				.filter((url) => url.includes('get-entries'))
				.map((url) => new URL(url).searchParams)
				.map((query) => [Number(query.get('start')), Number(query.get('end'))] as const);

		it('keeps the pages before a timed-out page, steps the log down to aligned 32-entry pages, and finishes at that size', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 100);
			const net = fakeNetwork({ pageCap: 256 });
			const original = net.fetch;
			let failed = false;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (String(input).includes('get-entries?start=612&end=867') && !failed) {
					failed = true;
					net.calls.push(String(input));
					throw timeoutError();
				}
				return original(input, init);
			}) as typeof fetch;
			const queue = fakeQueue();
			const summary = await run(net, queue);

			const pages = pagesAsked(net);
			expect(pages.slice(0, 4)).toEqual([
				[100, 355],
				[356, 611],
				[612, 867],
				[868, 999],
			]);
			// The retry starts where the contiguous good pages ended, at 32 entries and aligned to 32.
			expect(pages[4]).toEqual([612, 639]);
			expect(pages[5]).toEqual([640, 671]);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000, last_error: expect.stringMatching(/timeout/i) });
			expect(summary.errors[RFC.log_id]).toMatch(/timeout/i);
			expect(pageSizeOf(RFC.log_id)).toBe(STEPPED_DOWN_PAGE);
			expect(queue.sent.length).toBeGreaterThan(0);
		});

		it('keeps the progress of the good pages when the log times out again on the retry', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 100);
			const net = fakeNetwork({ pageCap: 256 });
			const original = net.fetch;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (new URL(String(input)).searchParams.get('start') === '612') {
					net.calls.push(String(input));
					throw timeoutError();
				}
				return original(input, init);
			}) as typeof fetch;
			await run(net, fakeQueue());
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 612, last_error: expect.stringMatching(/timeout/i) });
			expect(pagesAsked(net).filter(([start]) => start === 612)).toHaveLength(MAX_TIMEOUTS_PER_TICK);
		});

		it('finishes the contiguous range after a parallel read times out on a log that serves only one page at a time', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = fakeNetwork({ rfcSize: 512, pageCap: RFC6962_PAGE });
			const original = net.fetch;
			let active = 0;
			let timeouts = 0;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (!String(input).includes('get-entries?')) return original(input, init);
				if (active > 0) {
					timeouts++;
					net.calls.push(String(input));
					throw timeoutError();
				}
				active++;
				try {
					return await original(input, init);
				} finally {
					active--;
				}
			}) as typeof fetch;

			const summary = await run(net, fakeQueue());
			expect(timeouts).toBe(1);
			expect(summary.entries).toBe(512);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 512 });
			expect(pagesAsked(net).slice(2)).toEqual(Array.from({ length: 8 }, (_, i) => [256 + i * 32, 287 + i * 32]));
		});

		it.each(['120', new Date(NOW + 120_000).toUTCString()])(
			'honours Retry-After %s on a log head without delaying other logs or losing its next page',
			async (retryAfter) => {
				await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
				await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 4 * TILE_WIDTH);
				const limited = intercept(fakeNetwork(), (url) =>
					url.endsWith('get-sth') ? new Response(null, { status: 429, headers: { 'Retry-After': retryAfter } }) : undefined,
				);
				expect((await run(limited, fakeQueue())).deferred[RFC.log_id]).toContain('429');

				resetLogListMemo(); // The next shard may execute in another isolate.
				const retry = fakeNetwork({ rfcSize: 512, pageCap: RFC6962_PAGE, staticSize: 6 * TILE_WIDTH });
				const nextTick = (now: number) =>
					runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { now, scheduledTime: now, fetch: retry.fetch });
				const held = await nextTick(NOW + 60_000);
				expect(held.deferred[RFC.log_id]).toContain('Retry-After');
				expect(retry.calls.some((url) => url.startsWith(RFC.url))).toBe(false);
				expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 0 });
				expect(await cursor(STATIC.log_id)).toMatchObject({ next_index: 6 * TILE_WIDTH });
				await nextTick(NOW + 120_000);
				expect(pagesAsked(retry)).toEqual([
					[0, 255],
					[256, 511],
				]);
				expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 512 });
			},
		);

		it('backs off after discarded requests time out behind a short successful page, including on the next cold shard', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = fakeNetwork({ rfcSize: 1_024, pageCap: 32 });
			const original = net.fetch;
			let reading = false;
			let refused = 0;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (!String(input).includes('get-entries?')) return original(input, init);
				if (reading) {
					refused++;
					throw timeoutError();
				}
				reading = true;
				try {
					return await original(input, init);
				} finally {
					reading = false;
				}
			}) as typeof fetch;
			const result = await run(net, fakeQueue());
			expect(refused).toBe(WINDOW - 1);
			expect(result.errors[RFC.log_id]).toMatch(/timeout/i);
			expect(result.entries).toBe(net.rfcSize);
			expect(windowSizeOf(RFC.log_id)).toBe(1);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: net.rfcSize });
			resetLogListMemo();
			net.rfcSize += 1_024;
			const next = NOW + 60_000;
			const retry = await runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { scheduledTime: next, now: next, fetch: net.fetch });
			expect(retry.errors).toEqual({});
			expect(refused).toBe(WINDOW - 1);
			expect(retry.entries).toBe(1_024);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: net.rfcSize });
		});

		it('does not turn a one-off single entry into a permanent cap when a later page is larger', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = intercept(fakeNetwork({ rfcSize: 1_024, pageCap: 256 }), (url) =>
				url.includes('get-entries?start=0&') ? Response.json({ entries: [{ leaf_input: RFC6962_PRECERT_LEAF_INPUT }] }) : undefined,
			);
			const result = await run(net, fakeQueue());
			expect(pagesAsked(net).length).toBeLessThanOrEqual(2 * WINDOW);
			expect(pagesAsked(net)[WINDOW]).toEqual([1, 256]);
			expect(result.entries).toBe(net.rfcSize);
			expect(result.precerts).toBe(512);
			expect(pageSizeOf(RFC.log_id)).toBe(RFC6962_PAGE);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: net.rfcSize });
		});

		it('rejects a tiny cap contradicted by an earlier full page in the same window', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = intercept(fakeNetwork({ rfcSize: 4_096, pageCap: RFC6962_PAGE }), (url) => {
				if (!/get-entries\?start=(256|512|768)&/.test(url)) return;
				return Response.json({ entries: Array.from({ length: 8 }, () => ({ leaf_input: RFC6962_X509_LEAF_INPUT })) });
			});
			const result = await run(net, fakeQueue());
			const pages = pagesAsked(net);
			expect(pages[WINDOW]).toEqual([264, 519]);
			expect(pages).toHaveLength(19);
			expect(result.entries).toBe(net.rfcSize);
			expect(pageSizeOf(RFC.log_id)).toBe(RFC6962_PAGE);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: net.rfcSize });
		});

		it('can resume full aligned reads after a provider stops clipping every reply', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const first = fakeNetwork({ rfcSize: 1_024, pageCap: 32 });
			expect((await run(first, fakeQueue())).entries).toBe(1_024);
			const second = fakeNetwork({ rfcSize: 4_096, pageCap: RFC6962_PAGE });
			expect((await run(second, fakeQueue(), NOW + 60_000)).entries).toBe(3_072);
			expect(pagesAsked(second).some(([start, end]) => start % RFC6962_PAGE === 0 && end - start + 1 === RFC6962_PAGE)).toBe(true);
			expect(pageSizeOf(RFC.log_id)).toBe(RFC6962_PAGE);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 4_096 });
		});

		it('honours 503 Retry-After on a discarded page and preserves the contiguous prefix', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = intercept(fakeNetwork({ rfcSize: 1024, pageCap: 32 }), (url) =>
				url.includes('get-entries?start=256&') ? new Response(null, { status: 503, headers: { 'Retry-After': '180' } }) : undefined,
			);
			const summary = await run(net, fakeQueue());
			expect(summary.errors[RFC.log_id]).toContain('503');
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 32 });
			const retry = fakeNetwork({ rfcSize: 1024 });
			const now = NOW + 60_000;
			await runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { scheduledTime: now, now, fetch: retry.fetch });
			expect(pagesAsked(retry)).toEqual([]);
		});

		it('keeps the longest 429 hold even when a sibling times out behind a short page', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = intercept(fakeNetwork({ rfcSize: 1_024, pageCap: 32 }), (url) => {
				if (url.includes('get-entries?start=256&')) throw timeoutError();
				if (url.includes('get-entries?start=512&')) return new Response(null, { status: 429, headers: { 'Retry-After': '180' } });
			});
			const result = await run(net, fakeQueue());
			expect(result.errors[RFC.log_id]).toMatch(/timeout/i);
			expect(result.deferred[RFC.log_id]).toContain('429');
			expect(result.entries).toBe(32);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 32 });
			resetLogListMemo();
			const retry = fakeNetwork({ rfcSize: 1_024, pageCap: 256 });
			const step = (now: number) => runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { scheduledTime: now, now, fetch: retry.fetch });
			expect((await step(NOW + 120_000)).deferred[RFC.log_id]).toContain('Retry-After');
			expect(pagesAsked(retry)).toEqual([]);
			expect((await step(NOW + 180_000)).entries).toBe(992);
			expect(pagesAsked(retry)[0]?.[0]).toBe(32);
		});

		it('defers after a speculative HTTP 429 even if the preceding page was short, then resumes exactly at the gap', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const limited = intercept(fakeNetwork({ rfcSize: 512, pageCap: 32 }), (url) =>
				url.includes('get-entries?start=256&') ? new Response(null, { status: 429, headers: { 'Retry-After': '0' } }) : undefined,
			);
			const summary = await run(limited, fakeQueue());
			expect(summary.deferred[RFC.log_id]).toContain('429');
			expect(pagesAsked(limited)).toEqual([
				[0, 255],
				[256, 511],
			]);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 32 });
			expect(
				await db
					.prepare('SELECT v FROM meta WHERE k = ?')
					.bind('tailer_retry:' + RFC.log_id)
					.first('v'),
			).toBe(String(NOW));

			const next = fakeNetwork({ rfcSize: 512, pageCap: RFC6962_PAGE });
			await run(next, fakeQueue(), NOW + 60_000);
			expect(pagesAsked(next)[0]?.[0]).toBe(32);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 512 });
		});

		it('keeps the longest hold from an interrupted window on a fresh isolate, then reads exactly the unsent suffix', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const limited = intercept(fakeNetwork({ rfcSize: 768, pageCap: RFC6962_PAGE }), (url) => {
				if (url.includes('get-entries?start=256&')) return new Response(null, { status: 429, headers: { 'Retry-After': '180' } });
				if (url.includes('get-entries?start=512&')) return new Response(null, { status: 429, headers: { 'Retry-After': '90' } });
			});
			await run(limited, fakeQueue());
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 256, last_error: null });
			resetLogListMemo();
			const next = fakeNetwork({ rfcSize: 768, pageCap: RFC6962_PAGE });
			const step = (now: number) => runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { now, scheduledTime: now, fetch: next.fetch });
			expect((await step(NOW + 120_000)).deferred[RFC.log_id]).toContain('Retry-After');
			expect(pagesAsked(next)).toEqual([]);
			expect((await step(NOW + 180_000)).entries).toBe(512);
			expect(pagesAsked(next)[0]?.[0]).toBe(256);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 768 });
		});

		it('defers a never-seen log across isolates without seeding a cursor or replaying its history', async () => {
			const limited = intercept(fakeNetwork(), (url) =>
				url.endsWith('get-sth') ? new Response(null, { status: 429, headers: { 'Retry-After': '90' } }) : undefined,
			);
			await run(limited, fakeQueue());
			expect(await cursor(RFC.log_id)).toBeNull();
			resetLogListMemo();
			const net = fakeNetwork();
			const step = (now: number) => runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { now, scheduledTime: now, fetch: net.fetch });
			await step(NOW + 60_000);
			expect(net.calls.some((url) => url.startsWith(RFC.url))).toBe(false);
			expect(await cursor(RFC.log_id)).toBeNull();
			await step(NOW + 120_000);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: net.rfcSize });
			expect(pagesAsked(net)).toEqual([]);
		});

		it('makes progress on a provider that throttles parallel pages, and reopens gradually after clean ticks', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = fakeNetwork({ pageCap: RFC6962_PAGE });
			const original = net.fetch;
			let active = 0;
			let peak = 0;
			let serialOnly = true;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (!String(input).includes('get-entries?')) return original(input, init);
				const slot = ++active;
				peak = Math.max(peak, active);
				try {
					await Promise.resolve();
					if (serialOnly && slot > 1) return new Response(null, { status: 429 });
					return await original(input, init);
				} finally {
					active--;
				}
			}) as typeof fetch;
			const step = async (minute: number, size: number) => {
				peak = 0;
				net.rfcSize = size;
				const now = NOW + minute * 60_000;
				const result = await runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { scheduledTime: now, now, fetch: net.fetch });
				return { peak, next: (await cursor(RFC.log_id))?.next_index, deferred: Boolean(result.deferred[RFC.log_id]) };
			};
			expect(await step(0, 1280)).toEqual({ peak: 4, next: 256, deferred: true });
			expect(await step(1, 1280)).toEqual({ peak: 1, next: 1280, deferred: false });
			expect(await step(2, 2560)).toEqual({ peak: 2, next: 1536, deferred: true });
			serialOnly = false;
			expect(await step(3, 2560)).toEqual({ peak: 1, next: 2560, deferred: false });
			// A second refusal during recovery requires two clean serial ticks.
			expect(await step(4, 3584)).toEqual({ peak: 1, next: 3584, deferred: false });
			expect(await step(5, 4608)).toEqual({ peak: 2, next: 4608, deferred: false });
			expect(await step(6, 5632)).toEqual({ peak: 3, next: 5632, deferred: false });
			expect(await step(7, 6656)).toEqual({ peak: WINDOW, next: 6656, deferred: false });
		});

		it.each([
			['warm', 'timeout'],
			['cold', 'timeout'],
			['cold', '429'],
		])('keeps a working page size on %s isolates after a parallel %s without Retry-After', async (isolate, failure) => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = fakeNetwork({ pageCap: RFC6962_PAGE });
			const original = net.fetch;
			let reading = false;
			let requests = 0;
			let refusals = 0;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (!String(input).includes('get-entries?')) return original(input, init);
				requests++;
				if (reading) {
					refusals++;
					if (failure === '429') return new Response(null, { status: 429 });
					throw timeoutError();
				}
				reading = true;
				try {
					return await original(input, init);
				} finally {
					reading = false;
				}
			}) as typeof fetch;
			for (let minute = 0; minute < 6; minute++) {
				if (isolate === 'cold') resetLogListMemo();
				net.rfcSize = (minute + 1) * 1024;
				const now = NOW + minute * 60_000;
				await runTailer({ CURSORS: db, ENTRIES: fakeQueue().queue }, { scheduledTime: now, now, fetch: net.fetch });
				const firstRefusal = failure === '429' && minute === 0;
				expect((await cursor(RFC.log_id))?.next_index).toBe(firstRefusal ? RFC6962_PAGE : net.rfcSize);
			}
			// Only a warm isolate has observed enough clean ticks to probe with more than one slot.
			expect(refusals).toBe(isolate === 'cold' ? WINDOW - 1 : 5);
			expect(await db.prepare('SELECT COUNT(*) AS n FROM meta').first('n')).toBe(1);
			expect(pageSizeOf(RFC.log_id)).toBe(RFC6962_PAGE);
			expect(requests).toBeLessThan(60);
		});

		it('steps back up to full pages only after sustained success', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const net = fakeNetwork({ rfcSize: 40_000, pageCap: 256 });
			const original = net.fetch;
			let failed = false;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				if (String(input).includes('get-entries?start=0&') && !failed) {
					failed = true;
					net.calls.push(String(input));
					throw timeoutError();
				}
				return original(input, init);
			}) as typeof fetch;
			await run(net, fakeQueue());

			const pages = pagesAsked(net).slice(4); // after the first window, whose first page timed out
			const sizes = pages.map(([start, end]) => end - start + 1);
			const firstBig = sizes.findIndex((size) => size === 256);
			expect(sizes.slice(0, STEP_UP_AFTER_PAGES).every((size) => size <= STEPPED_DOWN_PAGE)).toBe(true);
			expect(firstBig).toBeGreaterThanOrEqual(STEP_UP_AFTER_PAGES);
			expect(pageSizeOf(RFC.log_id)).toBe(RFC6962_PAGE);
		});

		it.each([
			['HTTP 429', () => new Response(null, { status: 429 })],
			['HTTP 503', () => new Response(null, { status: 503 })],
			['an empty page', () => Response.json({ entries: [] })],
			['a malformed page', () => Response.json({})],
		] as const)('requires a fresh streak of successful pages after %s', async (_label, failure) => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const head = STEP_UP_AFTER_PAGES * STEPPED_DOWN_PAGE;
			const interruptedAt = head - STEPPED_DOWN_PAGE;
			const net = intercept(fakeNetwork({ rfcSize: head, pageCap: RFC6962_PAGE }), (url) => {
				if (url.endsWith('get-entries?start=0&end=255')) throw timeoutError();
				if (url.endsWith(`get-entries?start=${interruptedAt}&end=${head - 1}`)) return failure();
			});

			await run(net, fakeQueue());
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: interruptedAt });

			const recovered = fakeNetwork({ rfcSize: head, pageCap: RFC6962_PAGE });
			await run(recovered, fakeQueue());
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: head });
			expect(pageSizeOf(RFC.log_id)).toBe(STEPPED_DOWN_PAGE);

			recovered.rfcSize += (STEP_UP_AFTER_PAGES - 1) * STEPPED_DOWN_PAGE;
			await run(recovered, fakeQueue());
			expect(pageSizeOf(RFC.log_id)).toBe(RFC6962_PAGE);
		});

		it('re-aligns a 32-cut window before retrying a 256-entry page', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 32);
			const net = fakeNetwork({ rfcSize: 2048, pageCap: 256 });
			const original = net.fetch;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = new URL(String(input));
				const start = Number(url.searchParams.get('start'));
				if (start % 256 && Number(url.searchParams.get('end')) >= start + 32) url.searchParams.set('end', String(start + 31));
				return original(url.toString(), init);
			}) as typeof fetch;
			await run(net, fakeQueue());
			expect(pagesAsked(net)).toContainEqual([1024, 1279]);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 2048 });
		});

		it('treats a short page cut at a 32-entry boundary as the log aligning requests, not a page cap', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 100);
			// Like TrustAsia hetu: a request is cut at the next multiple of 32 unless it is a whole aligned 256.
			const net = fakeNetwork({ pageCap: 256 });
			const original = net.fetch;
			net.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input);
				if (!url.includes('get-entries?')) return original(input, init);
				const query = new URL(url).searchParams;
				const start = Number(query.get('start'));
				const end = Math.min(Number(query.get('end')), (Math.floor(start / 32) + 1) * 32 - 1);
				return original(`${RFC.url}ct/v1/get-entries?start=${start}&end=${end}`, init);
			}) as typeof fetch;
			await run(net, fakeQueue());

			// start 100 asks for 100-355 and is cut to 100-127 (28 entries, ends on a 32 boundary): the size must not become 28.
			expect(pagesAsked(net)[4]).toEqual([128, 159]);
			const later = pagesAsked(net).slice(4);
			expect(later.every(([start]) => start % 32 === 0)).toBe(true);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 1_000 });
		});

		it('scales the entries a visit may read with the backlog, between the base cap and the ceiling', () => {
			expect(entriesPerVisit(0)).toBe(MAX_ENTRIES_PER_VISIT);
			expect(entriesPerVisit(8 * MAX_ENTRIES_PER_VISIT)).toBe(MAX_ENTRIES_PER_VISIT);
			expect(entriesPerVisit(16 * MAX_ENTRIES_PER_VISIT)).toBe(2 * MAX_ENTRIES_PER_VISIT);
			expect(entriesPerVisit(437_000_000)).toBe(MAX_ENTRIES_PER_VISIT_BEHIND);
		});

		it('clips the last RFC page to its visit allowance and resumes with full pages at the next index', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			const cap = MAX_ENTRIES_PER_VISIT + 1;
			const net = intercept(fakeNetwork({ rfcSize: 8 * cap, pageCap: RFC6962_PAGE }), (url) => {
				const start = new URL(url).searchParams.get('start');
				if (start !== null && Number(start) >= cap) return new Response(null, { status: 429 });
			});
			const result = await run(net, fakeQueue());

			const pages = pagesAsked(net);
			expect(pages).toContainEqual([cap - 1, cap - 1]);
			expect(pages).toContainEqual([cap, cap + RFC6962_PAGE - 1]);
			expect(result.entries).toBe(cap);
			expect(await cursor(RFC.log_id)).toMatchObject({ next_index: cap });
		});

		it('reports page latency, timeouts, short pages and 429s for a log far behind, and not for one that is near the head', async () => {
			await seed(RFC.log_id, 'rfc6962', RFC.url, 0);
			await seed(STATIC.log_id, 'static', STATIC.monitoring_url, 5 * TILE_WIDTH);
			const net = fakeNetwork({ rfcSize: LAG_REPORT_THRESHOLD + 5_000, pageCap: 32 });
			const summary = await run(net, fakeQueue(), NOW);
			const report = summary.lagging[RFC.log_id]!;
			expect(report.behind).toBeGreaterThanOrEqual(LAG_REPORT_THRESHOLD);
			expect(report.entriesRead).toBeGreaterThan(0);
			expect(report.entriesSent).toBe(report.entriesRead);
			expect(report.entriesSent).toBe((await cursor(RFC.log_id))!.next_index);
			expect(report.pages).toBeGreaterThan(0);
			expect(report.medianMs).toEqual(expect.any(Number));
			expect(report.maxMs).toBeGreaterThanOrEqual(report.medianMs!);
			expect(report.shortPages).toBeGreaterThan(0);
			expect(report).toMatchObject({ timeouts: 0, rateLimited: 0 });
			expect(summary.lagging[STATIC.log_id]).toBeUndefined();
		});
	});

	it('does not move a cursor that another tick moved meanwhile', async () => {
		await seed(RFC.log_id, 'rfc6962', RFC.url, 990);
		const queue = fakeQueue(async () => {
			// An overlapping tick advanced the cursor while this one was sending.
			await db.prepare('UPDATE log_cursors SET next_index = 995 WHERE log_id = ?').bind(RFC.log_id).run();
		});
		const summary = await run(fakeNetwork(), queue);
		expect(await cursor(RFC.log_id)).toMatchObject({ next_index: 995 });
		expect(summary.cursorsWritten).toBe(1); // only the static log, not the rejected compare-and-set
	});
});
