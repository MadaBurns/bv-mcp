// SPDX-License-Identifier: BUSL-1.1
/**
 * /enumerate with `since` / `until`: only names issued in the window, the window edges, paging past the first page
 * with a cursor and no silent cap, and the forward-only coverage statement.
 */

import { describe, expect, it, vi } from 'vitest';
import { PAGE_LIMIT, WINDOW_MAX_RAW_PAGES, handleApiRequest } from '../api/handler';
import { nameKey } from '../codec';
import type { IndexReader, NameObservation } from '../types';

interface WindowBody {
	subdomains: string[];
	certificateCount: number;
	truncated: boolean;
	cursor: string | null;
	entries: Array<{ name: string; firstSeen: string | null; notBefore?: string | null; matchedOn?: string[] }>;
	window?: { since: string | null; until: string | null; status: string; note: string; reissueCaveat: string };
	coverage: { indexStartedAt: string | null; historyWindow: string; truncated: boolean };
	error?: string;
}

const KEY = 'test-admin-key';
const META = {
	indexStartedAt: '2026-10-17T00:00:00.000Z',
	freshThrough: '2026-12-08T00:00:00.000Z',
	entriesBehind: 0,
	generation: 1,
};
const NOT_AFTER = 1_900_000_000;
const epoch = (iso: string) => Date.parse(iso) / 1000;

function row(name: string, firstSeen: string, extra: Partial<NameObservation> = {}): NameObservation {
	const k = nameKey(name);
	return {
		key: k.key,
		name: k.name,
		apex: 'example.com',
		firstSeen: epoch(firstSeen),
		notAfter: NOT_AFTER,
		issuer: 'R11',
		wildcard: k.wildcard,
		...extra,
	};
}

/** A reader over a fixed row list that pages like the real one: `limit` rows, a cursor naming where the next page starts. */
function pagedReader(rows: NameObservation[], meta: Awaited<ReturnType<IndexReader['meta']>> = META) {
	const calls: Array<{ limit: number; cursor: string | null }> = [];
	const reader: IndexReader = {
		async scan(_domain, opts) {
			calls.push({ limit: opts.limit, cursor: opts.cursor ?? null });
			const start = opts.cursor ? Number(opts.cursor) : 0;
			const names = rows.slice(start, start + opts.limit);
			const more = start + opts.limit < rows.length;
			return { names, truncated: more, cursor: more ? String(start + opts.limit) : null };
		},
		async siblings() {
			return { siblings: [], truncated: false };
		},
		async meta() {
			return meta;
		},
	};
	return { reader, calls };
}

async function get(reader: IndexReader, query: string, budgetMs?: number) {
	const response = await handleApiRequest(
		new Request(`https://bv-ct-index/enumerate?domain=example.com${query}`, { headers: { authorization: `Bearer ${KEY}` } }),
		{ CT_INDEX_ADMIN_KEY: KEY },
		{ reader, budgetMs },
	);
	return { response, body: (await response.json()) as WindowBody };
}

describe('GET /enumerate with since and until', () => {
	const rows = [
		row('a.example.com', '2026-10-31T23:59:59Z'),
		row('b.example.com', '2026-11-01T00:00:00Z'),
		row('c.example.com', '2026-11-15T12:00:00Z'),
		row('d.example.com', '2026-11-30T23:59:59Z'),
		row('e.example.com', '2026-12-01T00:00:00Z'),
	];

	it('returns only names issued in the window: since is inclusive, until is exclusive', async () => {
		const { reader } = pagedReader(rows);
		const { response, body } = await get(reader, '&since=2026-11-01T00:00:00Z&until=2026-12-01T00:00:00Z');
		expect(response.status).toBe(200);
		expect(body.subdomains).toEqual(['b.example.com', 'c.example.com', 'd.example.com']);
		expect(body.certificateCount).toBe(3);
		expect(body.entries.every((entry) => entry.matchedOn?.includes('firstSeen'))).toBe(true);
	});

	it('reads a bare until date as the end of that UTC day', async () => {
		const { reader } = pagedReader(rows);
		const { body } = await get(reader, '&since=2026-11-01&until=2026-11-30');
		expect(body.subdomains).toEqual(['b.example.com', 'c.example.com', 'd.example.com']);
		expect(body.window?.until).toBe('2026-12-01T00:00:00.000Z');
	});

	it('takes since alone and until alone', async () => {
		const { reader } = pagedReader(rows);
		expect((await get(reader, '&since=2026-11-30')).body.subdomains).toEqual(['d.example.com', 'e.example.com']);
		expect((await get(reader, '&until=2026-11-01T00:00:00Z')).body.subdomains).toEqual(['a.example.com']);
	});

	it('matches a renewed name on the notBefore of its latest certificate and says which clock matched', async () => {
		const renewed = row('renewed.example.com', '2026-10-20T00:00:00Z', {
			details: {
				notBefore: epoch('2026-11-10T00:00:00Z'),
				serial: 'ab',
				keyType: 'ec',
				keyBits: 256,
				sigAlg: 'ecdsa-sha256',
				sanCount: 2,
			},
		});
		const { reader } = pagedReader([renewed]);
		const { body } = await get(reader, '&since=2026-11-01&until=2026-11-30');
		expect(body.subdomains).toEqual(['renewed.example.com']);
		expect(body.entries[0]).toMatchObject({ matchedOn: ['latestCertificate'], notBefore: '2026-11-10T00:00:00.000Z' });
	});

	it('answers an empty window with an empty list and status, not an error', async () => {
		const { reader } = pagedReader(rows);
		const { response, body } = await get(reader, '&since=2026-11-20&until=2026-11-25');
		expect(response.status).toBe(200);
		expect(body).toMatchObject({ subdomains: [], certificateCount: 0, truncated: false, cursor: null });
		expect(body.window?.status).toBe('covered');
	});

	it('leaves a request with no window exactly as before', async () => {
		const { reader } = pagedReader(rows);
		const { body } = await get(reader, '');
		expect(body.subdomains).toHaveLength(5);
		expect(body.window).toBeUndefined();
		expect(body.entries[0]).not.toHaveProperty('matchedOn');
	});

	it.each([
		['an unparseable since', '&since=yesterday'],
		['an unparseable until', '&until=2026-13-45'],
		['a since that is not before until', '&since=2026-11-05&until=2026-11-05T00:00:00Z'],
		['a since after until', '&since=2026-12-01&until=2026-11-01'],
		['a bare number', '&since=1790000000'],
	])('rejects %s with 400 before any read', async (_label, query) => {
		const { reader, calls } = pagedReader(rows);
		const { response, body } = await get(reader, query);
		expect(response.status).toBe(400);
		expect(body.error).toMatch(/^invalid_request/);
		expect(calls).toEqual([]);
	});
});

describe('GET /enumerate window and the recorded latest issue date', () => {
	const query = '&since=2026-11-01&until=2026-12-01';

	it('returns a name first issued before the window and re-issued inside it, marked as matched on the latest issue date', async () => {
		const reissued = row('reissued.example.com', '2026-09-01T00:00:00Z', { lastIssued: epoch('2026-11-20T00:00:00Z') });
		const { reader } = pagedReader([reissued]);
		const { body } = await get(reader, query);
		expect(body.subdomains).toEqual(['reissued.example.com']);
		expect(body.entries[0]?.matchedOn).toEqual(['lastIssued']);
	});

	it('does not return a name with no recorded latest date and a first date outside the window, and says what that means', async () => {
		const { reader } = pagedReader([row('old.example.com', '2026-09-01T00:00:00Z')]);
		const { body } = await get(reader, query);
		expect(body.subdomains).toEqual([]);
		expect(body.window?.reissueCaveat).toContain('no recorded latest issue date');
		expect(body.window?.reissueCaveat).toContain('says nothing');
	});

	it('carries the caveat on every windowed response, and on none without a window', async () => {
		const { reader } = pagedReader([row('a.example.com', '2026-11-05T00:00:00Z')]);
		expect((await get(reader, query)).body.window?.reissueCaveat).toEqual(expect.any(String));
		expect((await get(reader, '')).body.window).toBeUndefined();
	});

	it('leaves matches on the first date and the certificate detail date unchanged', async () => {
		const detail = {
			notBefore: epoch('2026-11-10T00:00:00Z'),
			serial: 'ab',
			keyType: 'ec' as const,
			keyBits: 256,
			sigAlg: 'ecdsa-sha256',
			sanCount: 2,
		};
		const first = row('first.example.com', '2026-11-05T00:00:00Z', { lastIssued: epoch('2026-11-05T00:00:00Z') });
		const renewed = row('renewed.example.com', '2026-10-20T00:00:00Z', { details: detail });
		const { reader } = pagedReader([first, renewed]);
		const { body } = await get(reader, query);
		expect(body.entries.map((e) => [e.name, e.matchedOn])).toEqual([
			['first.example.com', ['firstSeen']],
			['renewed.example.com', ['latestCertificate']],
		]);
	});

	it('treats a latest issue date exactly at since as inside and exactly at until as outside', async () => {
		const atSince = row('at-since.example.com', '2026-09-01T00:00:00Z', { lastIssued: epoch('2026-11-01T00:00:00Z') });
		const atUntil = row('at-until.example.com', '2026-09-01T00:00:00Z', { lastIssued: epoch('2026-12-01T00:00:00Z') });
		const { reader } = pagedReader([atSince, atUntil]);
		// A bare until date runs to the end of that day, so the exclusive edge is tested with a timestamp.
		const { body } = await get(reader, '&since=2026-11-01T00:00:00Z&until=2026-12-01T00:00:00Z');
		expect(body.entries.map((e) => [e.name, e.matchedOn])).toEqual([['at-since.example.com', ['lastIssued']]]);
	});

	it('adds the latest issue date only when it is in the window and differs from the other two dates', async () => {
		const detail = {
			notBefore: epoch('2026-11-10T00:00:00Z'),
			serial: 'ab',
			keyType: 'ec' as const,
			keyBits: 256,
			sigAlg: 'ecdsa-sha256',
			sanCount: 2,
		};
		const same = row('same.example.com', '2026-10-20T00:00:00Z', { details: detail, lastIssued: epoch('2026-11-10T00:00:00Z') });
		const later = row('later.example.com', '2026-10-20T00:00:00Z', { details: detail, lastIssued: epoch('2026-11-25T00:00:00Z') });
		const outside = row('outside.example.com', '2026-10-20T00:00:00Z', { lastIssued: epoch('2026-12-05T00:00:00Z') });
		const { reader } = pagedReader([same, later, outside]);
		const { body } = await get(reader, query);
		expect(body.entries.map((e) => [e.name, e.matchedOn])).toEqual([
			['same.example.com', ['latestCertificate']],
			['later.example.com', ['latestCertificate', 'lastIssued']],
		]);
	});
});

describe('paging a window', () => {
	// Every third name falls in the window, so one raw page cannot hold all matches.
	const many = Array.from({ length: PAGE_LIMIT * 8 }, (_, i) =>
		row(`h${String(i).padStart(5, '0')}.example.com`, i % 3 === 0 ? '2026-11-10T00:00:00Z' : '2026-09-01T00:00:00Z'),
	);
	const expected = many.filter((_, i) => i % 3 === 0).map((r) => r.name);

	it('limits the final raw read to the remaining capacity without skipping the next match', async () => {
		const rows = Array.from({ length: PAGE_LIMIT * 2 }, (_, i) =>
			row(`a${i}.example.com`, i === 0 ? '2026-09-01T00:00:00Z' : '2026-11-10T00:00:00Z'),
		);
		const { reader, calls } = pagedReader(rows);
		const query = '&since=2026-11-01';
		const first = await get(reader, query);
		expect(first.body).toMatchObject({ certificateCount: PAGE_LIMIT, truncated: true, cursor: String(PAGE_LIMIT + 1) });
		expect(calls[1]).toEqual({ limit: 1, cursor: String(PAGE_LIMIT) });
		const second = await get(reader, query + '&cursor=' + first.body.cursor);
		expect([...first.body.subdomains, ...second.body.subdomains]).toEqual(rows.slice(1).map((r) => r.name));
		expect(second.body.cursor).toBeNull();
	});

	it('does not launch another page when the first one used exactly the window time share', async () => {
		const { reader, calls } = pagedReader(many);
		const scan = reader.scan;
		vi.useFakeTimers({ toFake: ['Date'] });
		try {
			reader.scan = async (domain, opts) => {
				const page = await scan(domain, opts);
				vi.setSystemTime(Date.now() + 600);
				return page;
			};
			const { response, body } = await get(reader, '&since=2026-11-01', 1000);
			expect(response.status).toBe(200);
			expect(calls).toHaveLength(1);
			expect(body).toMatchObject({ cursor: String(PAGE_LIMIT), truncated: true, subdomains: expected.slice(0, Math.ceil(PAGE_LIMIT / 3)) });
		} finally {
			vi.useRealTimers();
		}
	});

	it.each([false, true])('resumes a stalled follow-up scan from the last finished raw page (first page matched: %s)', async (matched) => {
		const raw = many.slice(0, PAGE_LIMIT).map((item) => ({ ...item, firstSeen: epoch('2026-09-01T00:00:00Z') }));
		if (matched) raw[0] = many[0]!;
		const last = row('last.example.com', '2026-11-10T00:00:00Z');
		const { reader } = pagedReader([...raw, last]);
		const scan = reader.scan;
		let attempts = 0;
		reader.scan = async (domain, opts) => {
			if (++attempts === 2) return new Promise<never>(() => undefined);
			return scan(domain, opts);
		};
		// Freeze the elapsed-time check while the first page is being constructed.
		// Only the follow-up deadline should expire in this scenario.
		vi.useFakeTimers({ toFake: ['Date'] });
		const first = await get(reader, '&since=2026-11-01', 100).finally(() => vi.useRealTimers());
		expect(first.response.status).toBe(200);
		expect(attempts).toBe(2);
		expect(first.body).toMatchObject({
			subdomains: matched ? [many[0]!.name] : [],
			cursor: String(PAGE_LIMIT),
			truncated: true,
			coverage: { truncated: true },
		});
		const resumed = await get(reader, '&since=2026-11-01&cursor=' + first.body.cursor);
		expect(resumed.body).toMatchObject({ subdomains: [last.name], truncated: false, cursor: null });
	});

	it('does not convert an actual reader failure into a partial success', async () => {
		const { reader } = pagedReader(many);
		const scan = reader.scan;
		reader.scan = (domain, opts) => (opts.cursor ? Promise.reject(new Error('storage failed')) : scan(domain, opts));
		const { response, body } = await get(reader, '&since=2026-11-01');
		expect(response.status).toBe(503);
		expect(body).toEqual({ error: 'ct_index_unavailable' });
	});

	it.each([null, '', '500'])('rejects a truncated raw page without progress (cursor %j)', async (cursor) => {
		const { reader } = pagedReader(many);
		reader.scan = async () => ({ names: [], cursor, truncated: true });
		const { response, body } = await get(reader, '&since=2026-11-01&cursor=500');
		expect(response.status).toBe(503);
		expect(body).toEqual({ error: 'ct_index_unavailable' });
	});

	it('retains the hard timeout on a stalled first page even with a supplied cursor', async () => {
		const { reader } = pagedReader(many);
		reader.scan = () => new Promise<never>(() => undefined);
		const { response, body } = await get(reader, '&since=2026-11-01&cursor=500', 25);
		expect(response.status).toBe(503);
		expect(body).toEqual({ error: 'ct_index_timeout' });
	});

	it('reaches every match across cursors with no silent cap', async () => {
		const { reader } = pagedReader(many);
		const collected: string[] = [];
		let cursor: string | null = null;
		let requests = 0;
		do {
			const { body } = await get(reader, `&since=2026-11-01&until=2026-12-01${cursor ? `&cursor=${cursor}` : ''}`);
			collected.push(...body.subdomains);
			expect(body.truncated).toBe(body.cursor !== null);
			cursor = body.cursor;
			requests++;
		} while (cursor !== null && requests < 50);
		expect(collected).toEqual(expected);
		expect(new Set(collected).size).toBe(expected.length);
	});

	it('hands back a cursor, truncated, when it stops before the end of the range', async () => {
		const { reader, calls } = pagedReader(many);
		const { body } = await get(reader, '&since=2026-11-01&until=2026-12-01');
		expect(body.truncated).toBe(true);
		expect(body.cursor).not.toBeNull();
		expect(body.coverage.truncated).toBe(true);
		expect(calls.length).toBeLessThanOrEqual(WINDOW_MAX_RAW_PAGES);
		// It read more than one raw page to fill its answer, so the match list is not one raw page's worth.
		expect(body.certificateCount).toBeGreaterThan(0);
	});

	it('caps the raw pages one request reads and still returns a cursor when nothing matched yet', async () => {
		const sparse = Array.from({ length: PAGE_LIMIT * (WINDOW_MAX_RAW_PAGES + 2) }, (_, i) => row(`s${i}.example.com`, '2026-09-01T00:00:00Z'));
		const { reader, calls } = pagedReader(sparse);
		const { body } = await get(reader, '&since=2026-11-01&until=2026-12-01');
		expect(calls).toHaveLength(WINDOW_MAX_RAW_PAGES);
		expect(body).toMatchObject({ subdomains: [], truncated: true });
		expect(body.cursor).toBe(String(PAGE_LIMIT * WINDOW_MAX_RAW_PAGES));
	});

	it('continues from the cursor it was given', async () => {
		const { reader, calls } = pagedReader(many);
		await get(reader, '&since=2026-11-01&until=2026-12-01&cursor=500');
		expect(calls[0]).toEqual({ limit: PAGE_LIMIT, cursor: '500' });
	});
});

describe('forward-only coverage of the window', () => {
	const rows = [row('a.example.com', '2026-11-01T00:00:00Z')];

	it('says a window before the index start is not covered, so empty is not "none issued"', async () => {
		const { reader } = pagedReader([]);
		const { response, body } = await get(reader, '&since=2026-09-01&until=2026-10-01');
		expect(response.status).toBe(200);
		expect(body.subdomains).toEqual([]);
		expect(body.window?.status).toBe('not-covered');
		expect(body.window?.note).toContain('forward-only');
		expect(body.window?.note).toContain('2026-10-17');
		expect(body.window?.note).toContain('NOT covered');
		expect(body.coverage).toMatchObject({ historyWindow: 'forward-from', indexStartedAt: '2026-10-17T00:00:00.000Z' });
	});

	it('treats a window ending exactly at the index start as not covered', async () => {
		const { reader } = pagedReader([]);
		const { body } = await get(reader, '&since=2026-10-01&until=2026-10-17T00:00:00Z');
		expect(body.window?.status).toBe('not-covered');
	});

	it('says a window straddling the start is partly covered', async () => {
		const { reader } = pagedReader(rows);
		const { body } = await get(reader, '&since=2026-10-01&until=2026-11-30');
		expect(body.window?.status).toBe('partly-covered');
		expect(body.window?.note).toContain('Part of this window');
	});

	it('says an open-ended since before the start is partly covered, and a window after freshThrough is not covered', async () => {
		const { reader } = pagedReader(rows);
		expect((await get(reader, '&until=2026-11-30')).body.window?.status).toBe('partly-covered');
		expect((await get(reader, '&since=2026-12-20&until=2026-12-30')).body.window?.status).toBe('not-covered');
	});

	it('says a window inside the index is covered', async () => {
		const { reader } = pagedReader(rows);
		const { body } = await get(reader, '&since=2026-11-01&until=2026-11-30');
		expect(body.window?.status).toBe('covered');
	});

	it('answers 503 for a never-populated index rather than a coverage claim', async () => {
		const { reader } = pagedReader([], { indexStartedAt: null, freshThrough: null, entriesBehind: null, generation: 1 });
		const { response, body } = await get(reader, '&since=2026-11-01&until=2026-11-30');
		expect(response.status).toBe(503);
		expect(body.error).toBe('index_not_ready');
	});
});
