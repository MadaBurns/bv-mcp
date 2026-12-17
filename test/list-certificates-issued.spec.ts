// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it, vi } from 'vitest';
import { formatCertificatesIssued, listCertificatesIssued } from '../src/tools/list-certificates-issued';

const WINDOW_OK = {
	since: '2026-11-01T00:00:00.000Z',
	until: '2026-12-01T00:00:00.000Z',
	status: 'covered',
	note: 'The index is forward-only: it holds certificates logged since 2026-10-17T00:00:00.000Z.',
};

function binding(body: unknown, status = 200) {
	const fetch = vi.fn(async () => Response.json(body, { status }));
	return { fetch: fetch as unknown as typeof globalThis.fetch, spy: fetch };
}

describe('listCertificatesIssued', () => {
	it('sends the window and cursor to the index and maps the entries', async () => {
		const { fetch, spy } = binding({
			entries: [
				{
					name: 'a.example.com',
					firstSeen: '2026-11-02T00:00:00.000Z',
					notBefore: '2026-11-02T00:00:00.000Z',
					notAfter: '2027-02-01T00:00:00.000Z',
					issuer: 'R11',
					wildcard: false,
					matchedOn: ['firstSeen'],
				},
			],
			truncated: true,
			cursor: 'abc',
			window: WINDOW_OK,
			coverage: { indexStartedAt: '2026-10-17T00:00:00.000Z', historyWindow: 'forward-from' },
		});
		const result = await listCertificatesIssued('example.com', { fetch }, 'tok', {
			since: '2026-11-01',
			until: '2026-11-30',
			cursor: 'prev',
		});
		const [url, init] = spy.mock.calls[0] as unknown as [string, RequestInit];
		const params = new URL(url).searchParams;
		expect(new URL(url).pathname).toBe('/enumerate');
		expect(Object.fromEntries(params)).toEqual({ domain: 'example.com', since: '2026-11-01', until: '2026-11-30', cursor: 'prev' });
		expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
		expect(result).toMatchObject({ status: 'ok', returned: 1, truncated: true, nextCursor: 'abc' });
		expect(result.names[0]).toMatchObject({ name: 'a.example.com', matchedOn: ['firstSeen'], issuer: 'R11' });
		expect(result.window?.status).toBe('covered');
	});

	it('carries the not-covered status through, so an empty window before the index reads as not covered', async () => {
		const { fetch } = binding({
			entries: [],
			truncated: false,
			cursor: null,
			window: {
				since: '2026-09-01T00:00:00.000Z',
				until: '2026-10-01T00:00:00.000Z',
				status: 'not-covered',
				note: 'The index is forward-only ... NOT covered',
			},
		});
		const result = await listCertificatesIssued('example.com', { fetch }, undefined, { since: '2026-09-01', until: '2026-09-30' });
		expect(result).toMatchObject({ status: 'ok', returned: 0, truncated: false });
		expect(result.window?.status).toBe('not-covered');
		const text = formatCertificatesIssued(result);
		expect(text).toContain('NOT evidence that no certificate was issued');
		expect(text).toContain('forward-only');
	});

	it('says a covered empty window means none in the index', () => {
		const text = formatCertificatesIssued({
			status: 'ok',
			domain: 'example.com',
			window: { ...WINDOW_OK, status: 'covered' },
			names: [],
			returned: 0,
			truncated: false,
			nextCursor: null,
		});
		expect(text).toContain('No certificate in the index was issued');
	});

	it.each([0, 1])('warns about unread logs inside a covered window with %i names', async (count) => {
		const entries = count ? [{ name: 'a.example.test' }] : [];
		const coverage = { entriesBehind: 500, freshThrough: '2026-12-01T00:00:01Z' };
		const result = await listCertificatesIssued('example.test', binding({ entries, window: WINDOW_OK, coverage }), undefined, {
			since: '2026-11-01',
			until: '2026-11-30',
		});
		expect(result.window?.status).toBe('covered');
		expect(result.coverage).toEqual(coverage);
		expect(result.returned).toBe(count);
		for (const format of ['compact', 'full'] as const) {
			expect(formatCertificatesIssued(result, format)).toContain('unread log entries');
			expect(formatCertificatesIssued({ ...result, coverage: { entriesBehind: 0 } }, format)).not.toContain('unread log entries');
			expect(formatCertificatesIssued({ ...result, coverage: { entriesBehind: null } }, format)).toContain('could not measure log lag');
			expect(formatCertificatesIssued({ ...result, coverage: undefined }, format)).toContain('could not measure log lag');
			expect(formatCertificatesIssued({ ...result, coverage: { entriesBehind: 0 } }, format)).not.toContain('could not measure log lag');
		}
	});

	it.each(['full', 'compact'] as const)('does not assert absence on a covered empty page with more to read (%s)', (format) => {
		const text = formatCertificatesIssued(
			{
				status: 'ok',
				domain: 'example.com',
				window: { ...WINDOW_OK, status: 'covered' },
				names: [],
				returned: 0,
				truncated: true,
				nextCursor: 'NEXT',
			},
			format,
		);
		expect(text).toContain('cursor "NEXT"');
		expect(text).toContain('No matching names on this page');
		expect(text).not.toContain('No certificate in the index was issued');
	});

	it.each([
		['ct_index_timeout', 'upstream_timeout'],
		['ct_index_unavailable', 'upstream_unavailable'],
		['index_not_ready', 'upstream_unavailable'],
		['unknown', 'upstream_unavailable'],
	])('classifies the owned 503 code %s without treating the lookup as empty', async (error, reason) => {
		const onFailure = vi.fn();
		const result = await listCertificatesIssued('example.test', binding({ error }, 503), undefined, { since: '2026-11-01', onFailure });
		expect(result.status).toBe('unavailable');
		expect(onFailure).toHaveBeenCalledExactlyOnceWith(reason);
		if (reason === 'upstream_timeout') expect(result.reason).toContain('timed out');
	});

	it('limits an empty final page to the resumed portion of the window', async () => {
		const result = await listCertificatesIssued('example.test', binding({ entries: [], window: WINDOW_OK, cursor: null }), undefined, {
			since: '2026-11-01',
			cursor: 'next',
		});
		expect(result).toMatchObject({ status: 'ok', truncated: false, continued: true });
		expect(formatCertificatesIssued(result)).toContain('No matching names on this page');
	});

	it.each([null, '', ' ', 'current', 'a'.repeat(513)])('rejects a truncated page with an unusable cursor %j', async (cursor) => {
		const result = await listCertificatesIssued(
			'example.test',
			binding({ entries: [], window: WINDOW_OK, truncated: true, cursor }),
			undefined,
			{
				since: '2026-11-01',
				cursor: 'current',
			},
		);
		expect(result.status).toBe('unavailable');
	});

	it.each([['an unbound index', undefined, 'not bound']])(
		'is unavailable, never an empty window, for %s',
		async (_label, certstream, reason) => {
			const result = await listCertificatesIssued('example.com', certstream, undefined, { since: '2026-11-01' });
			expect(result).toMatchObject({ status: 'unavailable', returned: 0 });
			expect(result.reason).toContain(reason);
			expect(formatCertificatesIssued(result)).toContain('not an empty window');
		},
	);

	it('is unavailable on a non-200, a thrown fetch, and a body with no window', async () => {
		const http = await listCertificatesIssued('example.com', binding({ error: 'ct_index_unavailable' }, 503), undefined, {
			since: '2026-11-01',
		});
		expect(http).toMatchObject({ status: 'unavailable' });
		expect(http.reason).toContain('503');
		const thrown = await listCertificatesIssued(
			'example.com',
			{ fetch: (async () => Promise.reject(new Error('x'))) as unknown as typeof fetch },
			undefined,
			{ since: '2026-11-01' },
		);
		expect(thrown.status).toBe('unavailable');
		const legacy = await listCertificatesIssued('example.com', binding({ subdomains: ['a.example.com'], entries: [] }), undefined, {
			since: '2026-11-01',
		});
		expect(legacy.status).toBe('unavailable');
		expect(legacy.reason).toContain('without a window');
	});

	it('passes a 400 from the index on as the reason', async () => {
		const result = await listCertificatesIssued(
			'example.com',
			binding({ error: 'invalid_request: since must be earlier than until' }, 400),
			undefined,
			{ since: '2026-12-01', until: '2026-11-01' },
		);
		expect(result.status).toBe('unavailable');
		expect(result.reason).toContain('since must be earlier than until');
	});

	it('refuses to query without a window', async () => {
		const { fetch, spy } = binding({});
		const result = await listCertificatesIssued('example.com', { fetch }, undefined, {});
		expect(result.status).toBe('unavailable');
		expect(spy).not.toHaveBeenCalled();
	});
});

describe('reissue caveat and last-issued matches', () => {
	const entry = {
		name: 'a.example.com',
		firstSeen: '2026-01-02T00:00:00.000Z',
		notBefore: '2026-11-02T00:00:00.000Z',
		notAfter: '2027-02-01T00:00:00.000Z',
		issuer: 'R11',
		wildcard: false,
	};

	it('surfaces window.reissueCaveat in the structure and the text, and labels a lastIssued match in plain words', async () => {
		const caveat = 'A name reissued in the window may be missed: the index records its latest issue date only.';
		const { fetch } = binding({
			entries: [{ ...entry, matchedOn: ['lastIssued'] }],
			truncated: false,
			cursor: null,
			window: { ...WINDOW_OK, reissueCaveat: caveat },
		});
		const result = await listCertificatesIssued('example.com', { fetch }, undefined, { since: '2026-11-01', until: '2026-11-30' });
		expect(result.window?.reissueCaveat).toBe(caveat);
		expect(result.names[0]!.matchedOn).toEqual(['lastIssued']);
		for (const format of ['full', 'compact'] as const) {
			const text = formatCertificatesIssued(result, format);
			expect(text).toContain(caveat);
			expect(text).toContain('latest recorded issue date');
			expect(text).not.toContain('| lastIssued |');
		}
	});

	it('behaves exactly as before when the index sends neither', async () => {
		const { fetch } = binding({ entries: [{ ...entry, matchedOn: ['firstSeen'] }], truncated: false, cursor: null, window: WINDOW_OK });
		const result = await listCertificatesIssued('example.com', { fetch }, undefined, { since: '2026-11-01' });
		expect(result.window).not.toHaveProperty('reissueCaveat');
		const text = formatCertificatesIssued(result);
		expect(text).toContain('| firstSeen |');
		expect(text).not.toContain('latest recorded issue date');
	});
});
