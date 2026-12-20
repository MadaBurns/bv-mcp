// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, vi } from 'vitest';
import { checkDMARC } from '../../checks/check-dmarc';
import type { DNSQueryFunction } from '../../types';

function createMockDNS(records: Record<string, string[]>): DNSQueryFunction {
	return vi.fn(async (domain: string, _type: string) => {
		return records[domain] ?? [];
	});
}

describe('checkDMARC', () => {
	it('returns high when no DMARC record found (scan_domain escalates to critical under impersonation)', async () => {
		const queryDNS = createMockDNS({ '_dmarc.example.com': [] });
		const result = await checkDMARC('example.com', queryDNS);
		expect(result.category).toBe('dmarc');
		expect(result.findings[0].severity).toBe('high');
		expect(result.findings[0].title).toBe('No DMARC record found');
	});

	it.each(['v=DMARC1; p=none', 'v=DMARC1; p=none; rua=mailto:dmarc@example.com'])(
		'does not infer delivery or report receipt from %s',
		async (record) => {
			const result = await checkDMARC('example.com', createMockDNS({ '_dmarc.example.com': [record] }));
			const none = result.findings.find((f) => f.title === 'DMARC policy set to none');
			expect(none).toMatchObject({ severity: 'high', metadata: { missingControl: true } });
			expect(none?.detail).toContain('p=none');
			expect(none?.detail).toMatch(/neither quarantine nor rejection/i);
			expect(none?.detail).toMatch(/cannot confirm whether reports arrive/i);
			expect(none?.detail).not.toMatch(/receivers monitor|take no action|is delivered/i);
			expect(result.score).toBe(0);
		},
	);

	it('flags p=quarantine as medium partial enforcement (scoring model 1.26.0), passing, not a missing control', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com'],
		});
		const result = await checkDMARC('example.com', queryDNS);
		const quarantine = result.findings.find((f) => f.title === 'DMARC policy set to quarantine');
		expect(quarantine).toBeDefined();
		expect(quarantine?.severity).toBe('medium');
		expect(quarantine?.metadata?.partialEnforcement).toBe(true);
		expect(quarantine?.detail).toContain('DMARC policy is "quarantine"');
		expect(quarantine?.detail).toMatch(/asks receivers to treat .* as suspicious/i);
		expect(quarantine?.detail).not.toMatch(/receivers deliver|bounces|rua=|aggregate report|pct=|sp=|p=none/i);
		// The category still passes with an active control.
		expect(result.passed).toBe(true);
		expect(result.controlPresent).toBe(true);
	});

	it('reports properly configured for p=reject with strict alignment', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com; ruf=mailto:ruf@example.com; adkim=s; aspf=s'],
		});
		const result = await checkDMARC('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'DMARC properly configured')).toBe(true);
		expect(result.passed).toBe(true);
	});

	it('flags missing rua', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=reject'],
		});
		const result = await checkDMARC('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'No aggregate reporting')).toBe(true);
	});

	it('flags subdomain policy weaker than parent', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@example.com'],
		});
		const result = await checkDMARC('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'Subdomain policy weaker than parent policy' && f.severity === 'high')).toBe(true);
	});

	it('flags invalid pct value', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=reject; pct=abc'],
		});
		const result = await checkDMARC('example.com', queryDNS);
		const invalid = result.findings.find((f) => f.title === 'Invalid DMARC percentage value');
		expect(invalid?.severity).toBe('medium');
		expect(invalid?.detail).toContain('DMARC pct value "abc" is invalid');
		expect(invalid?.detail).toMatch(/legacy percentage.*RFC 9989 removed/i);
		expect(result.score).toBe(60);
	});

	it.each(['0', '50'])('describes pct=%s as a legacy request without claiming measured coverage', async (pct) => {
		const record = 'v=DMARC1; p=reject; pct=' + pct;
		const result = await checkDMARC('example.com', createMockDNS({ '_dmarc.example.com': [record] }));
		const partial = result.findings.find((f) => f.title === 'DMARC not applied to all emails');
		expect(partial).toMatchObject({ severity: 'medium', metadata: { partialEnforcement: true } });
		expect(partial?.detail).toContain('DMARC pct=' + pct);
		expect(partial?.detail).toMatch(/RFC 9989 removed.*may ignore/i);
		expect(partial?.detail).not.toMatch(/only applies|set pct=100|full coverage/i);
		expect(result.score).toBe(60);
	});

	it.each(['reject', 'quarantine', 'none'])('describes t=y without promising an outcome for p=%s', async (policy) => {
		const record = 'v=DMARC1; p=' + policy + '; t=y';
		const result = await checkDMARC('example.com', createMockDNS({ '_dmarc.example.com': [record] }));
		const test = result.findings.find((f) => f.title === 'DMARC in test mode (t=y)');
		expect(test?.severity).toBe('medium');
		expect(test?.detail).toContain('t=y');
		expect(test?.detail).toMatch(/reject.*quarantine.*none.*none stays unchanged/i);
		expect(test?.detail).toMatch(/does not change reporting/i);
		expect(test?.detail).not.toMatch(/disables policy enforcement|p=none|p=quarantine|pct=|aggregate report/i);
	});

	it('does not flag subdomain RUA as unauthorized (e.g. dmarc.example.com for example.com)', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:dmarc@dmarc.example.com'],
		});
		const result = await checkDMARC('example.com', queryDNS);
		// Should NOT have "Third-party aggregate reporting not authorized"
		expect(result.findings.some((f) => f.title === 'Third-party aggregate reporting not authorized')).toBe(false);
	});

	it('flags true third-party RUA as unauthorized if TXT record missing', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:dmarc@otherbrand.com'],
			'example.com._report._dmarc.otherbrand.com': [], // missing auth
		});
		const result = await checkDMARC('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'Third-party aggregate reporting not authorized')).toBe(true);
	});

	// Authorization lookup establishes a DNS fact, not a report-delivery outcome.
	// Keep the public consequence conditional, cite RFC 9990 §4, and retain the
	// exact record the destination needs to publish. All evidence here is synthetic.
	it('states the RUA-authorization consequence as evidence-bounded, citing the current RFC', async () => {
		const queryDNS = createMockDNS({
			'_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:dmarc@reports.example.net'],
			'example.com._report._dmarc.reports.example.net': [], // missing auth
		});
		const result = await checkDMARC('example.com', queryDNS);
		const finding = result.findings.find((f) => f.title === 'Third-party aggregate reporting not authorized');
		expect(finding).toBeDefined();

		// No unfalsifiable claim of a definite delivery outcome.
		expect(finding!.detail).not.toMatch(/will be silently discarded/i);
		expect(finding!.detail).toMatch(/may be discarded by receivers that enforce/i);

		// Cite the standard that is actually in force.
		expect(finding!.detail).toMatch(/RFC 9990/);

		// The actionable part must survive the rewording: name the exact record to publish.
		expect(finding!.detail).toContain('example.com._report._dmarc.reports.example.net');
		expect(finding!.detail).toContain('v=DMARC1');
	});

	describe('subdomain scanned directly against an enforcing parent (sp=none asymmetry)', () => {
		// The org domain is locked down (p=reject) but hands this child sp=none, so the
		// effective policy for the subdomain is "none". The tree walk resolves the record at
		// the parent, and the parent's own p= must reach the classifier for it to say so.
		const enforcingParent = { '_dmarc.example.com': ['v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@example.com'] };

		it('reports the asymmetry in the detail while keeping the title (severity high since 1.19.0)', async () => {
			const queryDNS = createMockDNS(enforcingParent);
			const result = await checkDMARC('billing.example.com', queryDNS);
			const none = result.findings.find((f) => f.title === 'DMARC policy set to none');
			expect(none?.severity).toBe('high');
			expect(none?.detail).toContain('sp=none');
			expect(none?.detail).toContain('p=reject');
			expect(none?.detail).toContain('example.com');
			expect(none?.detail).toContain('billing.example.com');
			expect(none?.detail).toMatch(/neither quarantine nor rejection/i);
			expect(none?.detail).not.toMatch(/is rejected or quarantined/i);
		});

		it('still reports the subdomain as not enforcing (controlPresent unchanged)', async () => {
			const queryDNS = createMockDNS(enforcingParent);
			const result = await checkDMARC('billing.example.com', queryDNS);
			expect(result.controlPresent).toBe(false);
		});

		it('leaves the parent scan itself untouched — sp= is still the org-domain finding', async () => {
			const queryDNS = createMockDNS(enforcingParent);
			const result = await checkDMARC('example.com', queryDNS);
			expect(result.findings.some((f) => f.title === 'DMARC policy set to none')).toBe(false);
			expect(result.findings.find((f) => f.title === 'Subdomain policy weaker than parent policy')?.severity).toBe('high');
		});

		it('keeps the generic wording when the parent is itself p=none', async () => {
			const queryDNS = createMockDNS({ '_dmarc.example.com': ['v=DMARC1; p=none; sp=none; rua=mailto:dmarc@example.com'] });
			const result = await checkDMARC('billing.example.com', queryDNS);
			expect(result.findings.find((f) => f.title === 'DMARC policy set to none')?.detail).toMatch(/neither quarantine nor rejection/i);
		});
	});

	describe('record selection (RFC 9989 §4.10, multi-record)', () => {
		it('discards non-DMARC TXT records instead of concatenating them into the policy', async () => {
			const queryDNS = createMockDNS({ '_dmarc.example.com': ['v=DMARC1; p=reject', 'other'] });
			const result = await checkDMARC('example.com', queryDNS);
			expect(result.findings.some((f) => f.title === 'Invalid DMARC policy value')).toBe(false);
			expect(result.metadata?.dmarcPolicy).toBe('reject');
			expect(result.controlPresent).toBe(true);
		});

		it('treats two v=DMARC1 records as no valid policy (distinct finding), not an enforcing control', async () => {
			const queryDNS = createMockDNS({ '_dmarc.example.com': ['v=DMARC1; p=reject', 'v=DMARC1; p=none'] });
			const result = await checkDMARC('example.com', queryDNS);
			expect(result.controlPresent).toBe(false);
			expect(result.findings.some((f) => f.title === 'Invalid DMARC policy value')).toBe(false);
			expect(result.findings.some((f) => f.title === 'Multiple DMARC records — no valid policy')).toBe(true);
		});

		it('does not count a non-DMARC record that merely mentions v=DMARC1 as a second record', async () => {
			const queryDNS = createMockDNS({ '_dmarc.example.com': ['v=DMARC1; p=quarantine', 'note: see v=DMARC1 docs'] });
			const result = await checkDMARC('example.com', queryDNS);
			expect(result.metadata?.dmarcPolicy).toBe('quarantine');
			expect(result.findings.some((f) => f.title === 'Multiple DMARC records — no valid policy')).toBe(false);
		});
	});
});
