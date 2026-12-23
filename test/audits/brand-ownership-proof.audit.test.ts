// SPDX-License-Identifier: BUSL-1.1

/**
 * Audit: a brand audit calls a domain owned only on evidence from the brand, from the brand's own
 * nameservers, or from the tenant's declaration.
 *
 * Every signal the scan reads from the candidate's own records leaves the domain in review, alone and in
 * every combination, whatever the registrar, registrant, confidence or name similarity. It never becomes
 * impersonation for that reason either. A signal added to discovery fails the first test here until someone
 * records on which side of that line it belongs.
 */

import { describe, expect, it } from 'vitest';
import discoverSource from '../../src/tools/discover-brand-domains.ts?raw';
import routesSource from '../../src/tenants/routes.ts?raw';
import { classifyCandidate, type CandidateInput, type TargetContext } from '../../src/lib/brand-classification';
import {
	BRAND_PUBLISHED_SIGNALS,
	brandPublishedEvidence,
	namedInBrandSpf,
	type BrandEvidenceObservation,
	type BrandEvidenceSignal,
} from '../../src/lib/brand-evidence';

const OWNED = ['consolidated', 'shadowIt'];

/** Signals that tie a candidate to the brand without coming from the brand. */
const UNPROVEN: BrandEvidenceSignal[] = [
	'dkim_key_reuse',
	'http_redirect',
	'spf_include',
	'cname_alignment',
	'txt_verification',
	'ns',
	'mx_overlap',
	'san',
	'san_recursive',
	'dmarc_rua',
];

const TARGET: TargetContext = {
	domain: 'example.com',
	registrar: 'Registrar One',
	registrarFamily: 'Registrar One',
	registrant: 'Example Organisation',
};

function observation(signal: BrandEvidenceSignal): BrandEvidenceObservation {
	if (signal === 'ns') return { signal, metadata: { matchType: 'in_bailiwick' } };
	// The brand's record names the domain, but the domain has not agreed to receive the reports.
	if (signal === 'dmarc_rua') return { signal, metadata: { classification: 'related', externalAuthorization: 'missing' } };
	return { signal };
}

function classify(signals: BrandEvidenceSignal[], overrides: Partial<CandidateInput> = {}) {
	return classifyCandidate(
		{
			domain: 'candidate.net',
			confidence: 0.99,
			signals,
			registrar: 'Registrar Two',
			evidenceObservations: signals.map(observation),
			...overrides,
		},
		TARGET,
	);
}

describe('ownership proof audit', () => {
	it('places every discovery signal on one side: published by the brand, or not proof', () => {
		const union = discoverSource.match(/export type DiscoverSignal =([^;]+);/)?.[1] ?? '';
		const produced = [...union.matchAll(/'([a-z_]+)'/g)].map((match) => match[1]);
		expect(produced.length).toBeGreaterThan(10);
		// The two generators only guess names. A mail platform and the brand's SPF record are covered separately below.
		const separate = ['markov_gen', 'active_lookalike', 'mx_platform', 'spf_include_seed'];
		const placed = new Set<string>([...UNPROVEN, ...BRAND_PUBLISHED_SIGNALS, ...separate]);
		expect(produced.filter((signal) => !placed.has(signal))).toEqual([]);
	});

	it('the tenant import and the audit read one definition of brand-published evidence', () => {
		expect(routesSource).toContain('brandPublishedEvidence(');
		expect(routesSource).not.toMatch(/new Set[^(]*\(\[\s*'app_links'/);
	});

	const contexts: Array<[string, Partial<CandidateInput>]> = [
		['another registrar', {}],
		['the same registrar and registrant name', { registrar: 'Registrar One', registrant: 'Example Organisation' }],
		['the brand label under another suffix', { domain: 'example.net', registrant: 'Example Organisation' }],
		['a lookalike name supplied by the caller', { domain: 'examp1e.com', lookalikeScore: 0.95, callerAsserted: true }],
		['a combined name with low confidence', { domain: 'example-login.com', confidence: 0.2 }],
		[
			'a shared TXT token and mail platform',
			{ domain: 'example.org', sharedTxtVerifications: ['token=1'], sharedMxPlatform: 'm365', callerAsserted: true },
		],
		['nameservers that could not be checked', { nameserverVerification: { status: 'unavailable' } }],
		['nameservers that are not the brand ones at the parent zone', { nameserverVerification: { status: 'not_confirmed' } }],
	];

	it.each(contexts)('no mix of unproven signals is owned or impersonation, with %s', (_name, overrides) => {
		for (let mask = 1; mask < 1 << UNPROVEN.length; mask++) {
			const signals = UNPROVEN.filter((_, index) => mask & (1 << index));
			const result = classify(signals, overrides);
			if (result.bucket !== 'indeterminate' || result.relationshipType !== 'manual_review') {
				expect.fail(`${signals.join(' + ')} gave ${result.bucket} / ${result.relationshipType}: ${result.reasons.join('; ')}`);
			}
		}
	});

	it('names what was seen and says the brand side did not confirm it', () => {
		const result = classify(['dkim_key_reuse', 'ns'], { nameserverVerification: { status: 'unavailable' } });
		expect(result.reasons).toEqual([
			'seen: shared DKIM key, NS overlap; the brand side does not confirm ownership',
			'the nameserver delegation could not be checked at its source',
		]);
	});

	it('an infrastructure graph match is not proof', () => {
		const result = classify(['ns'], {
			evidenceObservations: [
				{
					signal: 'ns',
					tier: 1,
					specificityScore: 0.99,
					metadata: { source: 'infra_graph_signal', signalTypes: ['ns', 'dmarc_rua'], signalType: 'dmarc_rua', numSharedSignals: 4 },
				},
			],
		});
		expect(result.bucket).toBe('indeterminate');
		expect(result.relationshipType).toBe('manual_review');
	});

	it.each(['app_links', 'bounty_scope'] as const)('%s is owned, also next to unproven signals', (signal) => {
		expect(classify([signal]).bucket).toBe('consolidated');
		expect(classify(['dkim_key_reuse', signal], { nameserverVerification: { status: 'not_confirmed' } }).bucket).toBe('consolidated');
		expect(classify([signal], { domain: 'example.net' }).bucket).toBe('shadowIt');
	});

	it('a report address counts only when the brand names the domain and the domain accepts', () => {
		const withAuthorization = (metadata: Record<string, unknown>, tier?: 1) =>
			classify(['dmarc_rua'], {
				registrar: 'Registrar One',
				evidenceObservations: [{ signal: 'dmarc_rua', metadata, ...(tier === undefined ? {} : { tier }) }],
			}).bucket;
		const confirmed = { classification: 'related', externalAuthorization: 'confirmed' };
		expect(withAuthorization(confirmed)).toBe('consolidated');
		expect(withAuthorization({ ...confirmed, externalAuthorization: 'missing' })).toBe('indeterminate');
		expect(withAuthorization({ ...confirmed, classification: 'third_party_vendor' })).toBe('indeterminate');
		expect(withAuthorization({})).toBe('indeterminate');
		expect(withAuthorization(confirmed, 1)).toBe('indeterminate');
	});

	it('nameservers verified at their source are owned, on one signal', () => {
		const nameserverVerification = { status: 'verified' as const, nameservers: ['ns1.example.com'] };
		expect(classify(['ns'], { nameserverVerification }).bucket).toBe('consolidated');
		expect(classify(['ns'], { nameserverVerification, domain: 'example.net' }).bucket).toBe('shadowIt');
	});

	it('the SPF record of the brand makes a sender a vendor, and is owned only for the brand label it names itself', () => {
		const spf = (depth: number): BrandEvidenceObservation[] => [{ signal: 'spf_include_seed', metadata: { depth } }];
		expect(namedInBrandSpf(spf(1))).toBe(true);
		expect(namedInBrandSpf(spf(2))).toBe(false);
		const bucket = (domain: string, depth: number) => classify(['spf_include_seed'], { domain, evidenceObservations: spf(depth) }).bucket;
		expect(bucket('mailer.net', 1)).toBe('indeterminate');
		expect(bucket('example.net', 2)).toBe('indeterminate');
		expect(bucket('example.net', 1)).toBe('shadowIt');
	});

	it('a shared mail platform is never owned, whoever named the domain', () => {
		for (const domain of ['candidate.net', 'example.net']) {
			for (const callerAsserted of [true, false]) {
				const result = classify(['mx_platform'], { domain, callerAsserted, sharedMxPlatform: 'm365', registrar: 'Registrar One' });
				expect(OWNED).not.toContain(result.bucket);
			}
		}
	});

	it('a tenant declaration keeps its meaning', () => {
		const result = classify(['ns'], { registrar: 'Registrar One', evidenceObservations: [{ signal: 'ns', tier: 0 }] });
		expect(result).toMatchObject({ bucket: 'consolidated', tier: 0 });
	});

	it('brandPublishedEvidence keeps only the signals that hold', () => {
		expect(brandPublishedEvidence(['ns', 'app_links', 'dmarc_rua'], [observation('dmarc_rua')])).toEqual(['app_links']);
	});
});
