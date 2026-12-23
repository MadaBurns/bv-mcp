// Standalone RDAP uses the same narrow category boundary as check-rdap-lookup.
import type { CheckCategory as StandaloneCheckCategory } from '../src/lib/scoring';
// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it, vi } from 'vitest';
import type { CheckResult, Finding } from '../src/lib/scoring';
import { createMemoryBrandAuditStepStore } from '../src/lib/brand-audit-step-store';
import { runBrandAuditPipeline } from '../src/lib/brand-audit-pipeline';
import { CLASSIFICATION_RULE_VERSION } from '../src/lib/brand-classification';

function summaryFinding(seedDomain: string, surfaced: number): Finding {
	return {
		category: 'brand_discovery',
		title: `Brand-domain discovery: ${surfaced} candidate(s) at confidence ≥ 0.5`,
		severity: 'info',
		detail: `Seed=${seedDomain}`,
		metadata: { summary: true, signals: ['ns'], signalStatus: {}, minConfidence: 0.5, totalAggregated: surfaced, surfaced },
	};
}

function candidateFinding(domain: string): Finding {
	return {
		category: 'brand_discovery',
		title: `Discovered candidate: ${domain}`,
		severity: 'low',
		detail: 'Found via ns; combined confidence 0.95.',
		metadata: { candidate: domain, signals: ['ns'], combinedConfidence: 0.95, sources: {} },
	};
}

function discoveryResult(seedDomain: string, candidates: string[]): CheckResult {
	return {
		category: 'brand_discovery',
		passed: true,
		score: 100,
		findings: [summaryFinding(seedDomain, candidates.length), ...candidates.map(candidateFinding)],
	};
}

function tieredEmptyDiscoveryResult(seedDomain: string, tierOverrides: Record<string, unknown> = {}): CheckResult {
	return {
		category: 'brand_discovery',
		passed: true,
		score: 100,
		findings: [
			{
				...summaryFinding(seedDomain, 0),
				metadata: {
					...summaryFinding(seedDomain, 0).metadata,
					discoveryPerformance: {
						tiers: {
							tier0Count: 1,
							tier1Count: 0,
							tier2Count: 1,
							tier3Count: 0,
							tier4Count: 0,
							tier0Status: 'ok',
							tier1Status: 'ok',
							tier2Status: 'ok',
							tier3FallbackTriggered: 0,
							tier1Freshness: { overallStaleness: 'fresh' },
							optOutsFiltered: 0,
							...tierOverrides,
						},
					},
				},
			},
		],
	};
}

function rdapResult(registrar: string, registrant: string, registrarIanaId: string | null = null): CheckResult {
	return {
		category: 'rdap' as StandaloneCheckCategory,
		passed: true,
		score: 100,
		findings: [
			{
				category: 'rdap' as StandaloneCheckCategory,
				title: 'RDAP registrar',
				severity: 'info',
				detail: registrar,
				metadata: { registrar, registrarIanaId, registrarSource: 'rdap', registrant },
			},
		],
	};
}

function rdapUnavailableResult(
	registrarSource: 'lookup_failed' | 'redacted' | 'notfound' | 'unknown',
	registrarFailureReason?: string,
): CheckResult {
	return {
		category: 'rdap' as StandaloneCheckCategory,
		passed: true,
		score: 100,
		findings: [
			{
				category: 'rdap' as StandaloneCheckCategory,
				title: 'Registration details',
				severity: 'info',
				detail: `Source: ${registrarSource}.`,
				metadata: {
					registrar: null,
					registrarIanaId: null,
					registrarSource,
					...(registrarFailureReason ? { registrarFailureReason } : {}),
				},
			},
		],
	};
}

describe('runBrandAuditPipeline', () => {
	it('persists partial discovery progress before discovery completes', async () => {
		const stepStore = createMemoryBrandAuditStepStore();
		const discoverBrandDomains = vi.fn(async (_seed: string, options?: { onProgress?: (event: unknown) => Promise<void> }) => {
			await options?.onProgress?.({
				name: 'signal_sweep',
				status: 'started',
				startedAtMs: 1_800_000_000_050,
				detail: { signals: ['ns'], probedCandidates: 2 },
			});
			const partial = await stepStore.get('aud-progress', 'example.com', 'discovery');
			expect(partial?.status).toBe('partial');
			expect(partial?.payload).toMatchObject({
				telemetry: {
					events: [
						{
							name: 'signal_sweep',
							status: 'started',
							startedAtMs: 1_800_000_000_050,
							detail: { signals: ['ns'], probedCandidates: 2 },
						},
					],
				},
			});
			return discoveryResult('example.com', ['example.net']);
		});
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		await runBrandAuditPipeline(
			'example.com',
			{ auditId: 'aud-progress', stepStore },
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup },
		);

		const completed = await stepStore.get('aud-progress', 'example.com', 'discovery');
		expect(completed?.status).toBe('completed');
		expect(discoverBrandDomains).toHaveBeenCalled();
	});

	it('reuses a completed discovery step and continues with RDAP enrichment', async () => {
		const stepStore = createMemoryBrandAuditStepStore();
		await stepStore.put({
			auditId: 'aud-1',
			target: 'example.com',
			step: 'discovery',
			status: 'completed',
			payload: discoveryResult('example.com', ['example.net']),
		});
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', []));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		const result = await runBrandAuditPipeline('example.com', { auditId: 'aud-1', stepStore }, { discoverBrandDomains, checkRdapLookup });

		expect(discoverBrandDomains).not.toHaveBeenCalled();
		expect(checkRdapLookup).toHaveBeenCalled();
		expect(result.findings.some((f) => f.metadata?.summary === true)).toBe(true);
	});

	it('reuses completed discovery and registrar enrichment steps before classification', async () => {
		const stepStore = createMemoryBrandAuditStepStore();
		await stepStore.put({
			auditId: 'aud-1',
			target: 'example.com',
			step: 'discovery',
			status: 'completed',
			payload: discoveryResult('example.com', ['example.net']),
		});
		await stepStore.put({
			auditId: 'aud-1',
			target: 'example.com',
			step: 'registrar_enrichment',
			status: 'completed',
			payload: {
				targetLookup: { registrar: 'MarkMonitor Inc.', registrarSource: 'rdap', registrant: 'Example Inc.' },
				candidates: [
					{
						candidate: 'example.net',
						lookup: { registrar: 'MarkMonitor Inc.', registrarSource: 'rdap', registrant: 'Example Inc.' },
					},
				],
			},
		});
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', []));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		const result = await runBrandAuditPipeline('example.com', { auditId: 'aud-1', stepStore }, { discoverBrandDomains, checkRdapLookup });

		expect(discoverBrandDomains).not.toHaveBeenCalled();
		expect(checkRdapLookup).not.toHaveBeenCalled();
		expect(result.findings.some((f) => f.metadata?.summary === true)).toBe(true);
	});

	it('applies resumed registrar enrichment by candidate domain instead of array position', async () => {
		const stepStore = createMemoryBrandAuditStepStore();
		await stepStore.put({
			auditId: 'aud-1',
			target: 'example.com',
			step: 'discovery',
			status: 'completed',
			payload: discoveryResult('example.com', ['first.example.net', 'second.example.net']),
		});
		await stepStore.put({
			auditId: 'aud-1',
			target: 'example.com',
			step: 'registrar_enrichment',
			status: 'completed',
			payload: {
				targetLookup: { registrar: 'MarkMonitor Inc.', registrarSource: 'rdap', registrant: 'Example Inc.' },
				candidates: [
					{
						candidate: 'second.example.net',
						lookup: { registrar: 'Cloudflare Registrar LLC', registrarSource: 'rdap', registrant: 'Second LLC' },
					},
					{
						candidate: 'first.example.net',
						lookup: { registrar: 'MarkMonitor Inc.', registrarSource: 'rdap', registrant: 'Example Inc.' },
					},
				],
			},
		});
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', []));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		const result = await runBrandAuditPipeline('example.com', { auditId: 'aud-1', stepStore }, { discoverBrandDomains, checkRdapLookup });
		const first = result.findings.find((f) => f.metadata?.candidate === 'first.example.net');
		const second = result.findings.find((f) => f.metadata?.candidate === 'second.example.net');

		expect(checkRdapLookup).not.toHaveBeenCalled();
		expect(first?.metadata?.registrar).toBe('MarkMonitor Inc.');
		expect(first?.metadata?.registrant).toBe('Example Inc.');
		expect(second?.metadata?.registrar).toBe('Cloudflare Registrar LLC');
		expect(second?.metadata?.registrant).toBe('Second LLC');
	});

	it('propagates registrar IANA IDs into classification and result metadata', async () => {
		const discovery = discoveryResult('example.com', ['example.net']);
		const candidate = discovery.findings.find((f) => f.metadata?.candidate === 'example.net');
		candidate!.metadata = {
			...candidate!.metadata,
			signals: ['ns', 'dmarc_rua'],
			combinedConfidence: 0.6,
			evidenceObservations: [
				{ signal: 'ns' },
				{ signal: 'dmarc_rua', metadata: { classification: 'related', externalAuthorization: 'confirmed' } },
			],
		};
		const checkRdapLookup = vi.fn(async (domain: string) => {
			if (domain === 'example.com') return rdapResult('CSC Corporate Domains, Inc.', 'Target LLC', '299');
			return rdapResult('Corporation Service Company', 'Candidate LLC', '299');
		});

		const result = await runBrandAuditPipeline(
			'example.com',
			{ auditId: 'aud-iana' },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const finding = result.findings.find((f) => f.metadata?.candidate === 'example.net');

		expect(summary?.metadata?.targetRegistrarIanaId).toBe('299');
		expect(finding?.metadata).toMatchObject({
			bucket: 'consolidated',
			registrarIanaId: '299',
			registrar: 'Corporation Service Company',
		});
	});

	describe('nameserver evidence', () => {
		async function auditWithProbe(infraProbe: { fetch: typeof fetch } | undefined, domain = 'candidate.net') {
			const discovery = discoveryResult('example.com', [domain]);
			const candidate = discovery.findings.find((f) => f.metadata?.candidate === domain)!;
			candidate.metadata = { ...candidate.metadata, evidenceObservations: [{ signal: 'ns', metadata: { matchType: 'in_bailiwick' } }] };
			const checkRdapLookup = vi.fn(async (name: string) =>
				name === 'example.com' ? rdapResult('Registrar One', 'Target', '1') : rdapResult('Registrar Two', 'Candidate', '2'),
			);
			const result = await runBrandAuditPipeline(
				'example.com',
				{ auditId: 'aud-ns' },
				{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup, infraProbe },
			);
			return {
				summary: result.findings.find((f) => f.metadata?.summary === true)!.metadata!,
				candidate: result.findings.find((f) => f.metadata?.candidate === domain)!.metadata!,
			};
		}

		function delegation(aaFlag: boolean) {
			const ns = ['ns1.example.com', 'ns2.example.com'];
			return {
				fetch: vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) =>
					Response.json({
						hostname: (JSON.parse(String(init?.body)) as { hostname: string }).hostname,
						parentZone: 'net',
						checkedAt: '2026-01-01T00:00:00.000Z',
						parentNameservers: [],
						parentDelegationNs: ns,
						parentObservations: [],
						childObservations: ns.map((nameserver) => ({ nameserver, aaFlag, publishedNs: ns, rcode: 0 })),
						glue: [],
					}),
				),
			};
		}

		it.each([
			['candidate.net', 'consolidated'],
			['example.net', 'shadowIt'],
		])('%s is %s when the parent delegates it to the brand nameservers and they answer for it', async (domain, bucket) => {
			const { candidate, summary } = await auditWithProbe(delegation(true), domain);
			expect(candidate.bucket).toBe(bucket);
			expect(summary[bucket]).toBe(1);
			expect(summary.classificationRuleVersion).toBe(CLASSIFICATION_RULE_VERSION);
		});

		it('is in review when the brand nameservers do not answer with authority', async () => {
			const { candidate } = await auditWithProbe(delegation(false));
			expect(candidate).toMatchObject({ bucket: 'indeterminate', relationshipType: 'manual_review' });
			expect(candidate.reasons).toContain('the nameserver delegation is not confirmed at its source');
		});

		it.each<[string, { fetch: typeof fetch } | undefined]>([
			['is not bound', undefined],
			['fails', { fetch: async () => Promise.reject(new Error('probe down')) }],
		])('is in review with the reason when the probe %s', async (_name, infraProbe) => {
			const { candidate, summary } = await auditWithProbe(infraProbe);
			expect(candidate).toMatchObject({ bucket: 'indeterminate', relationshipType: 'manual_review' });
			expect(candidate.reasons).toContain('the nameserver delegation could not be checked at its source');
			expect(summary).toMatchObject({ consolidated: 0, shadowIt: 0, indeterminate: 1, impersonation: 0 });
		});
	});

	describe('service calls of one audit', () => {
		async function auditWithWhois(claims: number, others: number) {
			const calls = { whois: 0, probe: 0, tiers: 0 };
			const names = (prefix: string, count: number) => Array.from({ length: count }, (_, index) => `${prefix}${index}.net`);
			const claiming = names('claim', claims);
			const discovery = discoveryResult('example.com', [...claiming, ...names('other', others)]);
			for (const f of discovery.findings) {
				if (claiming.includes(f.metadata?.candidate as string)) {
					f.metadata = { ...f.metadata, evidenceObservations: [{ signal: 'ns', metadata: { matchType: 'in_bailiwick' } }] };
				}
			}
			const tier = async () => {
				calls.tiers++;
				return { observations: [], status: 'ok', optedOut: false };
			};
			const deps = {
				discoverBrandDomains: async (_seed: string, _options: unknown, tiers?: Record<string, (domain: string) => Promise<unknown>>) => {
					await Promise.all([tiers?.tier0Lookup?.('example.com'), tiers?.tier1Lookup?.('example.com'), tiers?.tier2Lookup?.('example.com')]);
					return discovery;
				},
				tier0Lookup: tier,
				tier1Lookup: tier,
				tier2Lookup: tier,
				checkRdapLookup: async (_domain: string, options?: { whoisBinding?: { fetch: typeof fetch } }) => {
					await options?.whoisBinding?.fetch('https://bv-whois/lookup');
					return rdapResult('Registrar One', 'Example');
				},
				whoisBinding: {
					fetch: async () => {
						calls.whois++;
						return new Response('{}');
					},
				},
				infraProbe: {
					fetch: async (_url: RequestInfo | URL, init?: RequestInit) => {
						calls.probe++;
						const ns = ['ns1.example.com'];
						return Response.json({
							hostname: (JSON.parse(String(init?.body)) as { hostname: string }).hostname,
							parentNameservers: [],
							parentDelegationNs: ns,
							parentObservations: [],
							childObservations: ns.map((nameserver) => ({ nameserver, aaFlag: true, publishedNs: ns, rcode: 0 })),
							glue: [],
						});
					},
				},
			} as unknown as Parameters<typeof runBrandAuditPipeline>[2];
			await runBrandAuditPipeline('example.com', { auditId: 'aud-calls' }, deps);
			return calls;
		}

		it('leaves the probes only what the other calls and the webhooks do not need', async () => {
			// One WHOIS call per domain and one for the brand, plus three tier lookups: 28 calls stay below the reserve of 4.
			expect(await auditWithWhois(20, 0)).toEqual({ tiers: 3, whois: 21, probe: 4 });
			expect(await auditWithWhois(3, 0)).toEqual({ tiers: 3, whois: 4, probe: 3 });
		});

		it('makes no probe when the registrar step already used the request up', async () => {
			expect((await auditWithWhois(3, 30)).probe).toBe(0);
		});

		it('probes only the domains whose bucket depends on it', async () => {
			const infraProbe = { fetch: vi.fn(async () => new Response('unavailable', { status: 502 })) };
			const discovery = discoveryResult('example.com', ['declared.net', 'tenant.net', 'sub.example.com', 'open.net']);
			const observation = { signal: 'ns', metadata: { matchType: 'in_bailiwick' } };
			const evidence: Record<string, { signals: string[]; evidenceObservations: unknown[] }> = {
				'declared.net': { signals: ['ns', 'app_links'], evidenceObservations: [observation, { signal: 'app_links' }] },
				'tenant.net': { signals: ['ns'], evidenceObservations: [{ ...observation, metadata: { ...observation.metadata, tier: 0 } }] },
				'sub.example.com': { signals: ['ns'], evidenceObservations: [observation] },
				'open.net': { signals: ['ns'], evidenceObservations: [observation] },
			};
			for (const f of discovery.findings) {
				const extra = evidence[f.metadata?.candidate as string];
				if (extra) f.metadata = { ...f.metadata, ...extra };
			}
			const result = await runBrandAuditPipeline(
				'example.com',
				{ auditId: 'aud-depends' },
				{
					discoverBrandDomains: vi.fn().mockResolvedValue(discovery),
					checkRdapLookup: vi.fn().mockResolvedValue(rdapResult('Registrar One', 'Example')),
					infraProbe,
				},
			);
			const checks = result.findings.filter((f) => f.metadata?.nameserverCheck).map((f) => [f.metadata?.candidate, f.metadata?.nameserverCheck]);
			expect(checks).toEqual([['open.net', 'unavailable']]);
			expect(infraProbe.fetch).toHaveBeenCalledTimes(2);
		});
	});

	it.each<[string, string, string[], unknown[], string]>([
		['a tenant-declared domain', 'tenant.net', ['ns'], [{ signal: 'ns', metadata: { tier: 0 } }], 'consolidated'],
		['a tenant-declared domain without any other signal', 'tenant.net', [], [{ signal: 'markov_gen', metadata: { tier: 0 } }], 'consolidated'],
		['a name under the brand domain', 'shop.example.com', [], [], 'consolidated'],
		['a domain the brand declares', 'declared.net', ['app_links'], [{ signal: 'app_links' }], 'consolidated'],
		['a domain with unproven evidence only', 'copy.net', ['dkim_key_reuse'], [{ signal: 'dkim_key_reuse' }], 'indeterminate'],
	])('registrar step past its deadline: %s', async (_name, domain, signals, evidenceObservations, bucket) => {
		const discovery = discoveryResult('example.com', [domain]);
		const candidate = discovery.findings.find((f) => f.metadata?.candidate === domain)!;
		candidate.metadata = { ...candidate.metadata, signals, evidenceObservations };
		const result = await runBrandAuditPipeline(
			'example.com',
			{ auditId: 'aud-deadline', now: () => 2_000, deadlineMs: 1_000 },
			{
				discoverBrandDomains: vi.fn().mockResolvedValue(discovery),
				checkRdapLookup: vi.fn().mockResolvedValue(rdapResult('Registrar One', 'Example')),
			},
		);
		const finding = result.findings.find((f) => f.metadata?.candidate === domain);
		expect(finding?.metadata).toMatchObject({ bucket, registrarEnrichmentStatus: 'skipped_deadline' });
	});

	it('passes evidence observations into classification for replayed weak-only discovery results', async () => {
		const discovery = discoveryResult('example.com', ['upps.com']);
		const candidate = discovery.findings.find((f) => f.metadata?.candidate === 'upps.com');
		candidate!.metadata = {
			...candidate!.metadata,
			signals: ['markov_gen', 'mx_platform'],
			combinedConfidence: 0.5545,
			sharedMxPlatform: 'm365',
			evidenceObservations: [
				{ signal: 'markov_gen' },
				{ signal: 'mx_platform', metadata: { sharedMxPlatform: 'm365' } },
			],
		};
		const checkRdapLookup = vi.fn(async (domain: string) => {
			if (domain === 'example.com') return rdapResult('CSC Corporate Domains, Inc.', 'Target LLC', '299');
			return rdapResult('GoDaddy.com, LLC', 'Candidate LLC', '146');
		});

		const result = await runBrandAuditPipeline(
			'example.com',
			{ auditId: 'aud-evidence' },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const finding = result.findings.find((f) => f.metadata?.candidate === 'upps.com');

		expect(finding?.metadata).toMatchObject({
			bucket: 'indeterminate',
			reasons: expect.arrayContaining(['weak evidence did not clear ownership gate']),
		});
	});

	it('returns a partial audit result when registrar enrichment hits the deadline after some candidates', async () => {
		const stepStore = createMemoryBrandAuditStepStore();
		const discovery: CheckResult = {
			category: 'brand_discovery',
			passed: true,
			score: 100,
			findings: [
				{
					category: 'brand_discovery',
					title: 'summary',
					severity: 'info',
					detail: 'summary',
					metadata: {
						summary: true,
						candidateUniverse: { seeded: 2, probed: 2, surfaced: 2, sources: {}, dropped: {} },
						signalStatus: {},
					},
				},
				{
					category: 'brand_discovery',
					title: 'candidate 1',
					severity: 'info',
					detail: 'candidate',
					metadata: { candidate: 'example.net', signals: ['txt_verification'], combinedConfidence: 0.9 },
				},
				{
					category: 'brand_discovery',
					title: 'candidate 2',
					severity: 'info',
					detail: 'candidate',
					metadata: { candidate: 'example.org', signals: ['markov_gen'], combinedConfidence: 0.2 },
				},
			],
		};
		let now = 1_800_000_000_000;
		const checkRdapLookup = vi.fn(async (domain: string) => {
			if (domain === 'example.net') now += 200;
			return rdapResult('MarkMonitor Inc.', 'Example Inc.');
		});

		const result = await runBrandAuditPipeline(
			'example.com',
			{ auditId: 'aud-1', deadlineMs: now + 100, now: () => now, stepStore },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const summary = result.findings.find((finding) => finding.metadata?.summary === true);
		const skipped = result.findings.find((finding) => finding.metadata?.candidate === 'example.org');
		const enrichment = await stepStore.get('aud-1', 'example.com', 'registrar_enrichment');

		expect(checkRdapLookup).toHaveBeenCalledTimes(2);
		expect(enrichment?.status).toBe('partial');
		expect(summary?.metadata?.performance).toMatchObject({ stepStatusCounts: { partial: 1 } });
		expect(summary?.metadata?.depth).toMatchObject({
			warnings: expect.arrayContaining([
				'Registrar enrichment completed partially; ownership classification may require manual review.',
			]),
		});
		expect(skipped?.metadata).toMatchObject({
			bucket: 'indeterminate',
			registrar: 'Registrar unavailable',
			registrarSource: 'unknown',
			registrarEnrichmentStatus: 'skipped_deadline',
		});
	});

	it('threads discovery planner efficiency into the depth summary', async () => {
		const discovery = discoveryResult('example.com', ['example.net']);
		const summary = discovery.findings.find((finding) => finding.metadata?.summary === true);
		summary!.metadata = {
			...summary!.metadata,
			candidateUniverse: { seeded: 12, probed: 12, surfaced: 1, dropped: {}, sources: {} },
			signalStatus: { ns: { status: 'ok' } },
			discoveryPerformance: {
				efficiency: {
					candidateSignalProbes: 30,
					baselineCandidateSignalProbes: 120,
					surfacedCandidates: 1,
					probesPerSurfacedCandidate: 30,
					plannerMode: 'enforce',
				},
				planner: {
					mode: 'enforce',
					wouldProbeBySignal: { ns: 12, dkim_key_reuse: 8 },
					wouldDropBySignal: { dkim_key_reuse: 4 },
				},
			},
		};
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		const result = await runBrandAuditPipeline(
			'example.com',
			{ auditId: 'aud-planner-efficiency' },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const pipelineSummary = result.findings.find((finding) => finding.metadata?.summary === true);

		expect(pipelineSummary?.metadata?.depth).toMatchObject({
			plannerEfficiency: {
				mode: 'enforce',
				candidateSignalProbes: 30,
				baselineCandidateSignalProbes: 120,
				surfacedCandidates: 1,
				wouldProbeBySignal: { ns: 12, dkim_key_reuse: 8 },
				wouldDropBySignal: { dkim_key_reuse: 4 },
			},
			warnings: expect.arrayContaining([
				'Discovery planner reduced candidate-backed probes by 75.0%; review recall guard metrics before treating coverage as exhaustive.',
			]),
		});
	});

	it('returns a completed classification step directly', async () => {
		const stepStore = createMemoryBrandAuditStepStore();
		const sentinel: CheckResult = {
			category: 'brand_discovery',
			passed: true,
			score: 100,
			findings: [
				{
					category: 'brand_discovery',
					title: 'sentinel classification',
					severity: 'info',
					detail: 'already classified',
					metadata: { summary: true, sentinel: true },
				},
			],
		};
		await stepStore.put({
			auditId: 'aud-1',
			target: 'example.com',
			step: 'classification',
			status: 'completed',
			payload: sentinel,
		});
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', []));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		const result = await runBrandAuditPipeline('example.com', { auditId: 'aud-1', stepStore }, { discoverBrandDomains, checkRdapLookup });

		expect(discoverBrandDomains).not.toHaveBeenCalled();
		expect(checkRdapLookup).not.toHaveBeenCalled();
		expect(result).toBe(sentinel);
	});

	it.each([
		['lookup_failed', 'Registrar lookup failed', 'whois_error'],
		['redacted', 'Registrar redacted by registry', undefined],
		['notfound', 'Registrar not found in registry', undefined],
		['unknown', 'Registrar unavailable', undefined],
	] as const)('uses a specific registrar display label for %s source', async (source, expectedRegistrar, failureReason) => {
		const discovery = discoveryResult('example.com', ['example.net']);
		const checkRdapLookup = vi.fn(async (domain: string) => {
			if (domain === 'example.com') return rdapResult('Example Registrar Inc.', 'Example Inc.');
			return rdapUnavailableResult(source, failureReason);
		});

		const result = await runBrandAuditPipeline(
			'example.com',
			{ auditId: `aud-registrar-${source}` },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const candidate = result.findings.find((finding) => finding.metadata?.candidate === 'example.net');

		expect(candidate?.metadata).toMatchObject({
			registrar: expectedRegistrar,
			registrarSource: source,
		});
		expect(candidate?.metadata?.registrar).not.toBe('Unknown');
	});
});

describe('runBrandAuditPipeline — certspotterToken forwarding', () => {
	it('forwards deps.certspotterToken into the discoverBrandDomains options', async () => {
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', ['example.net']));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		await runBrandAuditPipeline(
			'example.com',
			{},
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup, certspotterToken: 'cs-token' },
		);

		const [, discoveryOpts] = discoverBrandDomains.mock.calls[0]!;
		expect((discoveryOpts as { certspotterToken?: string }).certspotterToken).toBe('cs-token');
	});

	it('omits certspotterToken from the discovery options when unset (no behaviour change)', async () => {
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', ['example.net']));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		await runBrandAuditPipeline('example.com', {}, { discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup });

		const [, discoveryOpts] = discoverBrandDomains.mock.calls[0]!;
		expect('certspotterToken' in (discoveryOpts as object)).toBe(false);
	});
});

// ----------------------------------------------------------------------------
// T13 — BlackVeil-production env-var override for discovery_mode default.
//
// The public schema default in `src/schemas/tool-args.ts` stays `'classic'`
// permanently — BSL self-hosters get classic mode out of the box. BlackVeil's
// production runtime flips its own default to `'tiered'` via the private
// wrangler overlay (`.dev/wrangler.deploy.jsonc`) by setting
// `BRAND_AUDIT_DISCOVERY_MODE_DEFAULT: "tiered"`. The pipeline reads that env
// var via `options.env` and uses `'tiered'` as the *runtime default* — but
// ONLY when the caller hasn't passed an explicit `discovery_mode`. An
// explicit caller value always wins.
//
// This test pins the BSL boundary: the env-var override is opt-in,
// caller-overridable, and a no-op unless the env var is exactly `'tiered'`.
// ----------------------------------------------------------------------------
describe('runBrandAuditPipeline — T13 BRAND_AUDIT_DISCOVERY_MODE_DEFAULT env override', () => {
	it('uses tiered mode by default when env says tiered and caller omits discovery_mode', async () => {
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', ['example.net']));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		await runBrandAuditPipeline(
			'example.com',
			{ env: { BRAND_AUDIT_DISCOVERY_MODE_DEFAULT: 'tiered' } },
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup },
		);

		expect(discoverBrandDomains).toHaveBeenCalledOnce();
		const [, discoveryOpts] = discoverBrandDomains.mock.calls[0]!;
		expect((discoveryOpts as { discovery_mode?: string }).discovery_mode).toBe('tiered');
	});

	it('explicit caller discovery_mode wins over env override', async () => {
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', ['example.net']));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		await runBrandAuditPipeline(
			'example.com',
			{ discovery_mode: 'classic', env: { BRAND_AUDIT_DISCOVERY_MODE_DEFAULT: 'tiered' } },
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup },
		);

		const [, discoveryOpts] = discoverBrandDomains.mock.calls[0]!;
		expect((discoveryOpts as { discovery_mode?: string }).discovery_mode).toBe('classic');
	});

	it('leaves discovery_mode undefined when env unset (BSL default path)', async () => {
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', ['example.net']));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		await runBrandAuditPipeline(
			'example.com',
			{},
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup },
		);

		const [, discoveryOpts] = discoverBrandDomains.mock.calls[0]!;
		expect((discoveryOpts as { discovery_mode?: string }).discovery_mode).toBeUndefined();
	});

	it('ignores env values other than the literal string "tiered"', async () => {
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', ['example.net']));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		await runBrandAuditPipeline(
			'example.com',
			{ env: { BRAND_AUDIT_DISCOVERY_MODE_DEFAULT: 'classic' } },
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup },
		);

		const [, discoveryOpts] = discoverBrandDomains.mock.calls[0]!;
		expect((discoveryOpts as { discovery_mode?: string }).discovery_mode).toBeUndefined();
	});

	it('stamps discoveryMode metadata when env-defaulted tiered run surfaces candidates', async () => {
		// When env-default flips tiered, the summary finding must still carry
		// `discoveryMode: 'tiered'` — `brand-audit-markdown.ts` reads this field
		// to drive the v3 sections, and an env-defaulted run must not look any
		// different from an explicitly-tiered run at the report layer.
		const discoverBrandDomains = vi.fn().mockResolvedValue(discoveryResult('example.com', ['example.net']));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		const result = await runBrandAuditPipeline(
			'example.com',
			{ env: { BRAND_AUDIT_DISCOVERY_MODE_DEFAULT: 'tiered' } },
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup },
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary?.metadata?.discoveryMode).toBe('tiered');
	});

	it('stamps defensive=true on a classified candidate whose discovery observation carries parking NS', async () => {
		// `brandepsiln.com` vs `brandepsilon.com` — label distance 1, NS at sedoparking.
		// The pipeline must surface `defensive: true` and the precise reason on
		// the classified finding's metadata.
		const discovery = discoveryResult('brandepsilon.com', ['brandepsiln.com']);
		const candidate = discovery.findings.find((f) => f.metadata?.candidate === 'brandepsiln.com');
		candidate!.metadata = {
			...candidate!.metadata,
			signals: ['ns'],
			combinedConfidence: 0.5,
			evidenceObservations: [
				{ signal: 'ns', metadata: { sharedNs: ['ns1.sedoparking.com', 'ns2.sedoparking.com'] } },
			],
		};
		const checkRdapLookup = vi.fn(async (domain: string) => {
			if (domain === 'brandepsilon.com') return rdapResult('CSC Corporate Domains, Inc.', 'Brand Epsilon Inc.', '299');
			return rdapResult('CSC Corporate Domains, Inc.', 'Brand Epsilon Inc.', '299');
		});

		const result = await runBrandAuditPipeline(
			'brandepsilon.com',
			{ auditId: 'aud-defensive' },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const finding = result.findings.find((f) => f.metadata?.candidate === 'brandepsiln.com');

		expect(finding?.metadata?.defensive).toBe(true);
		expect(finding?.metadata?.defensiveReason).toBe('parked-ns');
	});

	it('does NOT stamp defensive on a candidate that is not label-close to the target', async () => {
		// `bigbank.com` vs `brandepsilon.com` — distance far above the threshold,
		// even though the candidate's NS happens to overlap a parking provider.
		const discovery = discoveryResult('brandepsilon.com', ['bigbank.com']);
		const candidate = discovery.findings.find((f) => f.metadata?.candidate === 'bigbank.com');
		candidate!.metadata = {
			...candidate!.metadata,
			signals: ['ns'],
			combinedConfidence: 0.5,
			evidenceObservations: [{ signal: 'ns', metadata: { sharedNs: ['ns1.sedoparking.com'] } }],
		};
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Brand Epsilon Inc.'));

		const result = await runBrandAuditPipeline(
			'brandepsilon.com',
			{ auditId: 'aud-notdefensive' },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const finding = result.findings.find((f) => f.metadata?.candidate === 'bigbank.com');

		expect(finding?.metadata?.defensive).toBeUndefined();
		expect(finding?.metadata?.defensiveReason).toBeUndefined();
	});

	it('stamps discoveryMode and tiers when env-defaulted tiered run surfaces zero candidates', async () => {
		const discoverBrandDomains = vi.fn().mockResolvedValue(tieredEmptyDiscoveryResult('example.com'));
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));

		const result = await runBrandAuditPipeline(
			'example.com',
			{ env: { BRAND_AUDIT_DISCOVERY_MODE_DEFAULT: 'tiered' } },
			{ discoverBrandDomains: discoverBrandDomains as never, checkRdapLookup },
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		// #670: a SUCCESSFUL discovery that surfaced zero candidates is a measured
		// result, so the summary no longer claims a missing control. The tiered
		// stamping this case exists to pin is unaffected.
		expect(summary?.metadata?.missingControl).toBeUndefined();
		expect(summary?.metadata?.discoveryMode).toBe('tiered');
		expect(summary?.metadata?.tiers).toMatchObject({
			tier0Count: 1,
			tier1Status: 'ok',
			tier1Freshness: { overallStaleness: 'fresh' },
		});
	});

	it('carries a well-formed tier1 degraded reason into the audit tiers block and drops a malformed one', async () => {
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Example Inc.'));
		const run = async (reason: unknown) => {
			const discovery = tieredEmptyDiscoveryResult('example.com', { tier1Status: 'degraded', tier1DegradedReason: reason });
			const result = await runBrandAuditPipeline(
				'example.com',
				{ env: { BRAND_AUDIT_DISCOVERY_MODE_DEFAULT: 'tiered' } },
				{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery) as never, checkRdapLookup },
			);
			return result.findings.find((f) => f.metadata?.summary === true)?.metadata?.tiers as Record<string, unknown> | undefined;
		};

		const ok = await run('http_503:optout_service_unavailable');
		expect(ok?.tier1Status).toBe('degraded');
		expect(ok?.tier1DegradedReason).toBe('http_503:optout_service_unavailable');

		const malformed = await run('Lookup failed for victim.example');
		expect(malformed?.tier1Status).toBe('degraded');
		expect(malformed).not.toHaveProperty('tier1DegradedReason');
	});

	it('stamps scoreAlertContext only on impersonationSurface findings whose tier-4 observation carries a string alertType and transition', async () => {
		const seed = 'brandepsilon.com';
		const discovery = discoveryResult(seed, ['alerted.example', 'bare-surface.example', 'owned.example', 'untiered.example']);
		const setObservations = (domain: string, evidenceObservations?: unknown[]): void => {
			const finding = discovery.findings.find((f) => f.metadata?.candidate === domain);
			finding!.metadata = {
				...finding!.metadata,
				signals: ['active_lookalike'],
				combinedConfidence: 0.5,
				...(evidenceObservations ? { evidenceObservations } : {}),
			};
		};
		setObservations('alerted.example', [
			// Non-string alertType and an incomplete pair are skipped; the first complete pair wins.
			{ signal: 'active_lookalike', metadata: { tier: 4, alertType: 7, transition: 'ignored' } },
			{ signal: 'active_lookalike', metadata: { tier: 4, alertType: 'newly_active' } },
			{ signal: 'active_lookalike', metadata: { tier: 4, alertType: 'newly_active', transition: 'parked_to_active' } },
			{ signal: 'active_lookalike', metadata: { tier: 4, alertType: 'later', transition: 'ignored' } },
		]);
		setObservations('bare-surface.example', [{ signal: 'active_lookalike', metadata: { tier: 4 } }]);
		setObservations('owned.example', [
			{ signal: 'dmarc_rua', metadata: { tier: 0, alertType: 'newly_active', transition: 'parked_to_active' } },
		]);
		setObservations('untiered.example');
		const checkRdapLookup = vi.fn().mockResolvedValue(rdapResult('MarkMonitor Inc.', 'Brand Epsilon Inc.'));

		const result = await runBrandAuditPipeline(
			seed,
			{ auditId: 'aud-alert-context' },
			{ discoverBrandDomains: vi.fn().mockResolvedValue(discovery), checkRdapLookup },
		);
		const byCandidate = (domain: string) => result.findings.find((f) => f.metadata?.candidate === domain)?.metadata;

		expect(byCandidate('alerted.example')).toMatchObject({
			bucket: 'impersonationSurface',
			scoreAlertContext: { alertType: 'newly_active', transition: 'parked_to_active' },
		});
		expect(byCandidate('bare-surface.example')?.bucket).toBe('impersonationSurface');
		expect(byCandidate('bare-surface.example')).not.toHaveProperty('scoreAlertContext');
		// Alert metadata on a non-surface bucket is never lifted into scoreAlertContext.
		expect(byCandidate('owned.example')?.bucket).not.toBe('impersonationSurface');
		expect(byCandidate('owned.example')).not.toHaveProperty('scoreAlertContext');
		expect(byCandidate('untiered.example')).not.toHaveProperty('scoreAlertContext');
	});
});
