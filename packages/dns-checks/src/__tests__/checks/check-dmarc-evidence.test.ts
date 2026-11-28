// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect } from 'vitest';
import { checkDMARC } from '../../checks/check-dmarc';
import { buildCheckResult } from '../../scoring';
import type { DNSQueryFunction } from '../../types';

function mockDNS(records: Record<string, string[]>): DNSQueryFunction {
	return async (name: string) => records[name] ?? [];
}

describe('checkDMARC evidence metadata', () => {
	it('returns the evaluated record and report URIs', async () => {
		const record = 'v=DMARC1; p=reject; rua=mailto:agg@example.com, mailto:agg2@example.com; ruf=mailto:fail@example.com';
		const result = await checkDMARC('example.com', mockDNS({ '_dmarc.example.com': [record] }));
		expect(result.metadata?.dmarcRecord).toBe(record);
		expect(result.metadata?.dmarcRuaUris).toEqual(['mailto:agg@example.com', 'mailto:agg2@example.com']);
		expect(result.metadata?.dmarcRufUris).toEqual(['mailto:fail@example.com']);
	});

	it('returns the organisational record when inherited, with empty arrays when no report tags', async () => {
		const result = await checkDMARC('mail.example.com', mockDNS({ '_dmarc.example.com': ['v=DMARC1; p=reject'] }));
		expect(result.metadata?.dmarcRecord).toBe('v=DMARC1; p=reject');
		expect(result.metadata?.dmarcRuaUris).toEqual([]);
		expect(result.metadata?.dmarcRufUris).toEqual([]);
	});

	it('sanitises hostile characters in a report URI and the record', async () => {
		const record = 'v=DMARC1; p=none; rua=mailto:a@example.com`<script>*[x](y)‮\u0007';
		const result = await checkDMARC('example.com', mockDNS({ '_dmarc.example.com': [record] }));
		const [uri] = result.metadata?.dmarcRuaUris as string[];
		expect(uri).not.toMatch(/[`<>*[\]‮\u0007]/);
		expect(result.metadata?.dmarcRecord as string).not.toMatch(/[`<>*[\]‮\u0007]/);
	});

	it('caps record length, URI count and URI length', async () => {
		const uris = Array.from({ length: 40 }, (_, i) => `mailto:${'a'.repeat(400)}${i}@example.com`);
		const record = `v=DMARC1; p=none; rua=${uris.join(',')}; ruf=${uris.join(',')}`;
		const result = await checkDMARC('example.com', mockDNS({ '_dmarc.example.com': [record] }));
		expect((result.metadata?.dmarcRecord as string).length).toBeLessThanOrEqual(512);
		for (const key of ['dmarcRuaUris', 'dmarcRufUris']) {
			const list = result.metadata?.[key] as string[];
			expect(list.length).toBeLessThanOrEqual(10);
			for (const u of list) expect(u.length).toBeLessThanOrEqual(256);
		}
	});

	it('has no evidence keys when no record exists', async () => {
		const result = await checkDMARC('example.com', mockDNS({}));
		expect(result.metadata).toBeUndefined();
	});

	it('does not change score, passed or findings', async () => {
		const record = 'v=DMARC1; p=quarantine; rua=mailto:agg@example.com; ruf=mailto:fail@example.com';
		const result = await checkDMARC('example.com', mockDNS({ '_dmarc.example.com': [record] }));
		const { dmarcRecord: _a, dmarcRuaUris: _b, dmarcRufUris: _c, ...rest } = result.metadata ?? {};
		const without = buildCheckResult('dmarc', result.findings, result.controlPresent, result.recordPresent, rest);
		expect(without.score).toBe(result.score);
		expect(without.passed).toBe(result.passed);
		expect(without.findings).toEqual(result.findings);
	});
});
