// SPDX-License-Identifier: BUSL-1.1
// Keep both ends of the service binding real. Only the storage reader is synthetic.
// In particular, a success at the HTTP layer need not mean complete coverage.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handleApiRequest, PAGE_LIMIT, WINDOW_MAX_RAW_PAGES } from '../../packages/bv-ct-index/src/api/handler';
import { nameKey, siblingKey } from '../../packages/bv-ct-index/src/codec';
import type { IndexReader, NameObservation } from '../../packages/bv-ct-index/src/types';
import { correlateCertificates } from '../../src/tools/correlate-certificates';
import { formatCertificatesIssued, listCertificatesIssued } from '../../src/tools/list-certificates-issued';

const domain = 'example.com';
const key = 'synthetic-read-key';
const keys = { CT_INDEX_ADMIN_KEY: 'synthetic-admin-key', CT_INDEX_KEY_BV_MCP: key };
const window = { since: '2026-11-01', until: '2026-11-30' };
const inside = Date.parse('2026-11-14T00:00:00Z') / 1000;
const outside = Date.parse('2026-10-15T00:00:00Z') / 1000;
const notAfter = Date.parse('2027-05-10T00:00:00Z') / 1000;

function binding(overrides: Partial<IndexReader> = {}) {
	const reader: IndexReader = {
		async meta() {
			return { indexStartedAt: '2026-10-01T00:00:00Z', freshThrough: '2026-12-12T00:00:00Z', entriesBehind: 0, generation: 1 };
		},
		async scan() {
			return { names: [], truncated: false, cursor: null };
		},
		async siblings() {
			return { siblings: [], truncated: false };
		},
		...overrides,
	};
	const statuses: number[] = [];
	const fetch: typeof globalThis.fetch = async (input, init) => {
		const response = await handleApiRequest(new Request(input, init), keys, { reader });
		statuses.push(response.status);
		return response;
	};
	return { fetch, statuses };
}

const network = vi.fn<typeof globalThis.fetch>();
beforeEach(() => {
	network.mockReset().mockRejectedValue(new Error('unexpected direct source'));
	vi.stubGlobal('fetch', network);
});
afterEach(() => {
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('MCP callers through the owned CT HTTP handler', () => {
	it('follows an empty continuation and returns every later match exactly once, in order', async () => {
		const cold = PAGE_LIMIT * WINDOW_MAX_RAW_PAGES;
		const rows: NameObservation[] = Array.from({ length: cold + PAGE_LIMIT + 1 }, (_, i) => ({
			...nameKey(`n${String(i).padStart(5, '0')}.${domain}`),
			apex: domain,
			firstSeen: i < cold ? outside : inside,
			notAfter,
			issuer: 'Example CA',
		}));
		const service = binding({
			async scan(_domain, { cursor, limit }) {
				const offset = Number(cursor ?? 0);
				const end = offset + limit;
				const truncated = end < rows.length;
				return { names: rows.slice(offset, end), truncated, cursor: truncated ? String(end) : null };
			},
		});
		const first = await listCertificatesIssued(domain, service, key, window);
		expect(first).toMatchObject({ status: 'ok', returned: 0, truncated: true, nextCursor: String(cold) });
		expect(formatCertificatesIssued(first, 'compact')).toContain('No matching names on this page.');
		const second = await listCertificatesIssued(domain, service, key, { ...window, cursor: first.nextCursor! });
		expect(second).toMatchObject({ status: 'ok', returned: PAGE_LIMIT, truncated: true });
		const last = await listCertificatesIssued(domain, service, key, { ...window, cursor: second.nextCursor! });
		expect(last).toMatchObject({ status: 'ok', returned: 1, truncated: false, nextCursor: null });
		expect([...second.names, ...last.names].map((row) => row.name)).toEqual(rows.slice(cold).map((row) => row.name));
		expect(service.statuses).toEqual([200, 200, 200]);
	});

	it('keeps an observed sibling link and passes through an unresolved miss on a truncated page', async () => {
		const sibling = 'example.org';
		const service = binding({
			async siblings() {
				return {
					siblings: [{ key: siblingKey(domain, sibling), apex: domain, sibling, firstSeen: inside, notAfter }],
					truncated: true,
				};
			},
		});
		const result = await correlateCertificates(domain, [sibling, 'example.net'], service, key);
		expect(result).toMatchObject({
			status: 'ok',
			truncated: true,
			coverage: { truncated: true },
			candidates: [{ siblingLink: { status: 'observed' } }, { siblingLink: { status: 'not-assessed', reason: 'page-limit-reached' } }],
		});
		expect(service.statuses).toEqual([200]);
	});

	it('refuses a mismatched read key before storage and keeps both tools on the owned index', async () => {
		const scan = vi.fn<IndexReader['scan']>();
		const meta = vi.fn<IndexReader['meta']>();
		const siblings = vi.fn<IndexReader['siblings']>();
		const service = binding({ scan, meta, siblings });
		const refused = 'unmatched-fixture-key';
		expect((await listCertificatesIssued(domain, service, refused, window)).status).toBe('unavailable');
		expect((await correlateCertificates(domain, ['example.net'], service, refused)).status).toBe('unavailable');
		expect(service.statuses).toEqual([401, 401]);
		for (const read of [scan, meta, siblings]) expect(read).not.toHaveBeenCalled();
	});

	it('distinguishes a storage RangeError from bad input and reads successfully after repair', async () => {
		const scan = vi
			.fn<IndexReader['scan']>()
			.mockRejectedValueOnce(new RangeError('private object detail'))
			.mockResolvedValue({ names: [], truncated: false, cursor: null });
		const service = binding({ scan });
		const onFailure = vi.fn();
		const failed = await listCertificatesIssued(domain, service, key, { ...window, onFailure });
		expect(failed.status).toBe('unavailable');
		expect(onFailure).toHaveBeenCalledExactlyOnceWith('upstream_unavailable');
		expect(JSON.stringify(failed)).not.toContain('private object detail');
		const repaired = await listCertificatesIssued(domain, service, key, window);
		expect(repaired).toMatchObject({ status: 'ok', returned: 0, window: { status: 'covered' } });
		expect(service.statuses).toEqual([503, 200]);
	});
});
