// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import type { BrandAuditDepthSummary } from '../src/lib/brand-audit-depth';
import { buildDiscoveryReportModel, type BrandAuditFindingLike } from './helpers/discovery-report-model';
import { renderDiscoveryReportBody, renderDiscoveryReportHtml } from './helpers/discovery-report-template';

const DEPTH: BrandAuditDepthSummary = {
	candidateUniverse: { seeded: 40, probed: 30, surfaced: 4, dropped: { cap: 2 }, sources: {} },
	signalCoverage: { requested: 12, ok: 9, failed: 1, partial: 1, timeout: 0, skipped: 1 },
	registrarCoverage: { total: 4, rdap: 3, whois: 0, redacted: 0, notfound: 0, lookup_failed: 0, unknown: 1, knownRatio: 0.75 },
	warnings: ['Registrar coverage is 0.75; ownership classification may require manual review.', 'A warning with no counter.'],
};

function candidate(domain: string, bucket: string, extra: Record<string, unknown> = {}): BrandAuditFindingLike {
	return {
		category: 'brand_discovery',
		title: domain,
		severity: 'low',
		detail: '',
		metadata: { candidate: domain, bucket, signals: ['san'], combinedConfidence: 0.9, registrar: 'Registrar Two', registrarSource: 'rdap', ...extra },
	};
}

function model(findings: BrandAuditFindingLike[] = [], depth: BrandAuditDepthSummary | null = DEPTH, primaryRegistrar = 'Registrar One') {
	const summary = { category: 'brand_discovery', title: 'Summary', severity: 'info', detail: '', metadata: { summary: true, depth } };
	return buildDiscoveryReportModel({ target: 'example.com', primaryRegistrar, result: { category: 'brand_discovery', findings: [summary, ...findings] } });
}

const FULL = [
	candidate('owned.example', 'consolidated'),
	candidate('elsewhere.example', 'shadowIt'),
	candidate('vendor.example', 'indeterminate', { relationshipType: 'authorized_vendor_dependency', signals: ['spf_include_seed'] }),
	candidate('review.example', 'indeterminate', { reasons: ['seen: SAN co-cert; the brand side does not confirm ownership'] }),
	candidate('lookalike.example', 'impersonation', { reasons: ['lookalike name'] }),
];

describe('discovery report template', () => {
	it('keeps every revenue figure out of the customer version', async () => {
		const customer = await renderDiscoveryReportHtml({ model: model(FULL), variant: 'customer', generatedAt: new Date(0) });
		expect(customer).not.toMatch(/revenue|ARR\b|a year|per year|opportunit|sales version|\$\d/i);
	});

	it('adds only the marked revenue estimate to the sales version', async () => {
		const input = { model: model(FULL), generatedAt: new Date(0) };
		const sales = await renderDiscoveryReportHtml({ ...input, variant: 'sales' });
		expect(sales).toContain('Internal sales version. Do not send it to the customer.');
		expect(sales).toContain('$3,350');

		const customerBody = renderDiscoveryReportBody(input.model, 'customer');
		const salesBody = renderDiscoveryReportBody(input.model, 'sales');
		expect(salesBody.replace(/## Revenue estimate \(internal\)[\s\S]*?(?=## Recommendations)/, '')).toBe(customerBody);
	});

	it('shows each finding under its own heading and recommends an action for each', () => {
		const body = renderDiscoveryReportBody(model(FULL), 'customer');
		for (const domain of ['owned', 'elsewhere', 'vendor', 'review', 'lookalike']) expect(body).toContain(`**${domain}.example**`);
		expect(body).toContain('Seen: listed on the same certificate; nothing the target publishes confirms that it owns this domain');
		expect(body.match(/^\d\. \*\*.+?\*\*/gm)).toEqual([
			'1. **Bring domains together:**',
			'2. **Settle ownership:**',
			'3. **Check vendors:**',
			'4. **Look into impersonation:**',
			'5. **Repeat the audit:**',
		]);
	});

	it('claims and recommends nothing for a section with no results', () => {
		const body = renderDiscoveryReportBody(model(), 'customer');
		expect(body.match(/This run found none\./g)).toHaveLength(3);
		expect(body).toContain('1. **Repeat the audit:**');
		expect(body).not.toContain('2. **');
		expect(body).not.toMatch(/registered elsewhere|flagged these domains|definitive/);
		expect(renderDiscoveryReportBody(model(), 'sales')).toContain('no revenue to estimate');
	});

	it('states coverage from the counters and passes other warnings through', () => {
		const body = renderDiscoveryReportBody(model(FULL), 'customer');
		expect(body).toContain('started from 40 possible domains, checked 30 and found 4 to classify');
		expect(body).toContain('9 of 12 discovery methods finished. 2 gave partial results, failed or timed out, so some domains may be missing. 1 did not run.');
		expect(body).toContain('2 possible domains went over the size limit');
		expect(body).toContain('known for 75%');
		expect(body).toContain('- A warning with no counter.');
		expect(body).not.toContain('Registrar coverage is');
		expect(body).toContain('Results can differ between runs');
	});

	it('says so when the run returned no coverage details or no registrar', () => {
		const body = renderDiscoveryReportBody(model([], null, 'Unknown'), 'customer');
		expect(body).toContain('cannot say how complete the list is');
		expect(body).toContain('The registrar of example.com could not be determined.');
	});
});
