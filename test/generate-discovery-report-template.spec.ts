// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import type { BrandAuditDepthSummary } from '../src/lib/brand-audit-depth';
import { buildDiscoveryReportModel, type BrandAuditFindingLike } from './helpers/discovery-report-model';
import { renderDiscoveryReportBody, renderDiscoveryReportHtml } from './helpers/discovery-report-template';

const DEPTH: BrandAuditDepthSummary = {
	candidateUniverse: { seeded: 40, probed: 30, surfaced: 4, dropped: { cap: 2, corroborationGate: 25, belowConfidence: 1 }, sources: {} },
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
		metadata: { candidate: domain, bucket, signals: ['san'], combinedConfidence: 0.9, reasons: [], registrar: 'Registrar One', registrarSource: 'rdap', ...extra },
	};
}

function model(findings: BrandAuditFindingLike[] = [], depth: BrandAuditDepthSummary | null = DEPTH, primaryRegistrar = 'Registrar One', extra = {}) {
	const summary = { category: 'brand_discovery', title: 'Summary', severity: 'info', detail: '', metadata: { summary: true, depth, ...extra } };
	return buildDiscoveryReportModel({ target: 'example.com', primaryRegistrar, result: { category: 'brand_discovery', findings: [summary, ...findings] } });
}

const FULL = [
	candidate('owned.example', 'consolidated'),
	candidate('elsewhere.example', 'shadowIt', { registrar: 'Registrar Two' }),
	candidate('vendor.example', 'indeterminate', { relationshipType: 'authorized_vendor_dependency', reasons: ['seed SPF delegates to candidate', 'authorized vendor dependency via seed SPF delegation'] }),
	candidate('review.example', 'indeterminate', { reasons: ['seen: SAN co-cert; the brand side does not confirm ownership'] }),
	candidate('lookalike.example', 'impersonation', { reasons: ['lookalike score 0.92 ≥ 0.85'] }),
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
		expect(body).toContain('Listed on the same certificate; this run found no confirmation from the audited domain');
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
		expect(body.match(/This run listed none\./g)).toHaveLength(4);
		expect(body).toContain('1. **Repeat the audit:**');
		expect(body).not.toContain('2. **');
		expect(body).not.toMatch(/not at the registrar|flagged these domains|definitive/);
		expect(renderDiscoveryReportBody(model(), 'sales')).toContain('no revenue to estimate');
	});

	it('states coverage from the counters and never prints a raw warning', () => {
		const body = renderDiscoveryReportBody(model(FULL), 'customer');
		expect(body).toContain('considered 40 possible domains at the start and kept 4 after all its searches');
		expect(body).toContain('9 of 12 discovery methods finished. 2 gave partial results, failed or timed out. 1 did not run. Some domains may be missing.');
		expect(body).toContain('2 possible domains went over the size limit');
		expect(body).toContain('known for 75%');
		expect(body).toContain('26 names were left out, because the evidence of a link to example.com was missing or too weak');
		expect(body).not.toMatch(/Registrar coverage is|A warning with no counter/);
		expect(body).toContain('Results can differ between runs');
	});

	it('says so when the run returned no coverage details or no registrar', () => {
		const body = renderDiscoveryReportBody(model([], null, 'Registrar lookup failed'), 'customer');
		expect(body).toContain('cannot say how complete the list is');
		expect(body).toContain('The registrar of example.com could not be determined');
		expect(body).not.toContain('Registrar lookup failed');
	});

	it('lists an owned domain at another registrar once, whatever bucket it came in', () => {
		const other = candidate('app.example', 'consolidated', { registrar: 'Registrar Two', reasons: ['brand app-link declaration'] });
		const report = model([candidate('owned.example', 'consolidated'), other]);
		const body = renderDiscoveryReportBody(report, 'customer');
		const [, first, second] = body.split(/^## \d\. /m);
		expect(first).toContain('owned.example');
		expect(first).not.toContain('app.example');
		expect(second).toContain('| **app.example** | <span class="evidence">Named in an app association file of the audited domain</span> |');
		expect(report.arrOpportunity.domainCount).toBe(1);
		// The JSON list stays equal to `buckets.shadowIt`, which its readers rely on.
		expect(report.registrarSprawl).toEqual([]);
	});

	it('keeps an owned domain in the first section when either registrar is unknown', () => {
		const hidden = candidate('hidden.example', 'consolidated', { registrar: 'Registrar redacted by registry', registrarSource: 'redacted' });
		expect(model([hidden]).ownedElsewhere).toEqual([]);
		expect(model([candidate('a.example', 'consolidated')], DEPTH, 'Registrar unavailable').ownedElsewhere).toEqual([]);
		expect(renderDiscoveryReportBody(model([hidden]), 'customer')).toContain('Hidden by the registry');
	});

	it('never prints a raw classifier reason or graph evidence', () => {
		const failed = candidate('review.example', 'indeterminate', {
			reasons: ['brand-owned domain on off-primary registrar (GoDaddy)', 'sprawl invariants failed: signals must be a string', 'brand new rule 9'],
			graphEvidence: { signalTypes: ['ns'], numSharedSignals: 3, maxSpecificity: 0.9 },
		});
		const body = renderDiscoveryReportBody(model([failed]), 'customer');
		expect(body).toContain('The ownership evidence did not pass every check; other evidence');
		expect(body).not.toMatch(/invariant|GoDaddy|rule 9|Tier 1|specificity/);
	});

	it('states no result when discovery did not complete', () => {
		const candidateUniverse = { ...DEPTH.candidateUniverse, surfaced: 0 };
		for (const failures of [{ requested: 0 }, { requested: 3, failed: 1, timeout: 1, skipped: 1 }]) {
			const signalCoverage = { ok: 0, failed: 0, partial: 0, timeout: 0, skipped: 0, ...failures };
			const body = renderDiscoveryReportBody(model([], { ...DEPTH, candidateUniverse, signalCoverage }), 'customer');
			expect(body).toContain('**Discovery did not complete.**');
			expect(body).toContain('| Possible impersonation | Not known |');
			expect(body).not.toMatch(/listed no|discovery methods|registrar is known/);
		}
	});

	it('names one tie once when it has several verification tokens', () => {
		const reasons = ['seen: shared TXT verification token(s): a=1, b=2, shared MX platform (m365); the brand side does not confirm ownership'];
		const body = renderDiscoveryReportBody(model([candidate('review.example', 'indeterminate', { reasons })]), 'customer');
		expect(body).toContain('>Same verification record; same mail platform; this run found no confirmation from the audited domain<');
	});

	it('says how many domains a truncated audit left off the list', () => {
		const body = renderDiscoveryReportBody(model(FULL, DEPTH, 'Registrar One', { truncated: true, discoveredTotal: 260 }), 'customer');
		expect(body).toContain('lists the first 5 of the 260 domains that were kept');
	});

	it('lists active lookalikes from the impersonation surface', () => {
		const body = renderDiscoveryReportBody(model([candidate('examp1e.example', 'impersonationSurface', { reasons: ['tier 4 (impersonation surface) via x'] })]), 'customer');
		expect(body).toContain('**examp1e.example**');
		expect(body).not.toContain('is not listed in this report');
	});
});
