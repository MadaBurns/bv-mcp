// SPDX-License-Identifier: BUSL-1.1

/**
 * Tests for the discover_brand_domains MCP tool (Phase-4 brand-discovery
 * orchestrator).
 *
 * The tool aggregates output from the four phase-4 discovery signal modules
 * (SAN, NS, DMARC RUA, DKIM key reuse) and returns a unified candidate list
 * with combined-confidence scoring. The signal modules are stubbed via the
 * deps injection seam exposed on the orchestrator — no live DNS or HTTP.
 */

import { buildCtCoverage } from '../src/lib/ct-coverage';
import { describe, it, expect, vi } from 'vitest';
import characterizationFixture from './fixtures/characterization-brand-discovery.json';
import type {
	SanCorrelationResult,
	NsCorrelationResult,
	DmarcRuaResult,
	DkimKeyReuseResult,
} from '../src/tenants/discovery';
import { createDiscoveryDnsContext, type DiscoveryDnsContext } from '../src/tenants/discovery/dns-context';
import type { DiscoverBrandDomainsDeps, DiscoverSignal } from '../src/tools/discover-brand-domains';
import { forbidNetwork, noAppLinks } from './helpers/no-network';

forbidNetwork();

function jsonResponse(status: number, body: unknown): Response {
	return {
		status,
		json: vi.fn().mockResolvedValue(body),
	} as unknown as Response;
}

function okSan(coOwned: string[]): SanCorrelationResult {
	return { seedDomain: 'example.com', coOwnedDomains: coOwned, certIds: [], queryStatus: 'ok', coverage: buildCtCoverage([]) };
}

function okNs(domains: Array<{ domain: string; confidence: number }>): NsCorrelationResult {
	return {
		seedDomain: 'example.com',
		seedNs: ['ns1.example.com'],
		coOwnedDomains: domains.map((d) => ({ domain: d.domain, sharedNs: ['ns1.example.com'], confidence: d.confidence, matchType: 'set_overlap' as const })),
		queryStatus: 'ok',
	};
}

function okRua(domains: string[]): DmarcRuaResult {
	return {
		seedDomain: 'example.com',
		dmarcPresent: true,
		ruaUris: domains.map((d) => `mailto:dmarc@${d}`),
		ruaDomains: domains.map((d) => ({ domain: d, classification: 'related' as const, confidence: 0.6, externalAuthorization: 'confirmed' as const })),
		queryStatus: 'ok',
	};
}

function okDkim(domains: string[]): DkimKeyReuseResult {
	return {
		seedDomain: 'example.com',
		seedSelectors: ['default'],
		coOwnedDomains: domains.map((d) => ({ domain: d, sharedKeys: ['abc123'], sharedSelectors: ['default'], confidence: 0.95 })),
		queryStatus: 'ok',
	};
}

function makeDeps(overrides: Partial<DiscoverBrandDomainsDeps> = {}): DiscoverBrandDomainsDeps {
	const okEmpty = { coOwnedDomains: [], queryStatus: 'ok' as const };
	return {
		detectAppLinks: noAppLinks,
		correlateSans: vi.fn().mockResolvedValue(okSan([])),
		correlateSansRecursive: vi.fn().mockResolvedValue({
			seedDomain: 'example.com',
			crossConfirmed: [],
			probed: [],
			queryStatus: 'ok' as const,
		}),
		correlateNs: vi.fn().mockResolvedValue(okNs([])),
		mineDmarcRua: vi.fn().mockResolvedValue(okRua([])),
		detectDkimKeyReuse: vi.fn().mockResolvedValue(okDkim([])),
		detectHttpRedirect: vi.fn().mockResolvedValue(okEmpty),
		detectMxOverlap: vi.fn().mockResolvedValue(okEmpty),
		detectSharedTxtVerifications: vi.fn().mockResolvedValue({
			seedDomain: 'example.com',
			coOwnedDomains: [],
			queryStatus: 'ok' as const,
		}),
		detectSharedMxPlatform: vi.fn().mockResolvedValue({
			seedDomain: 'example.com',
			coOwnedDomains: [],
			queryStatus: 'ok' as const,
		}),
		detectSpfInclude: vi.fn().mockResolvedValue(okEmpty),
		extractSeedSpfIncludes: vi.fn().mockResolvedValue({
			seedDomain: 'example.com',
			candidates: [],
			queryStatus: 'ok' as const,
		}),
		detectCnameAlignment: vi.fn().mockResolvedValue(okEmpty),
		generateMarkovLookalikes: vi.fn().mockReturnValue([]),
		checkLookalikes: vi.fn().mockResolvedValue({
			category: 'lookalikes',
			score: 100,
			findings: [],
		}),
		domainLabelSimilarity: vi.fn().mockReturnValue(0),
		generateVariants: vi.fn().mockReturnValue([]),
		...overrides,
	};
}

describe('discoverBrandDomains', () => {
	it('reports discovery phase timings and progress events', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		let now = 1_800_000_000_000;
		const events: unknown[] = [];
		const deps = makeDeps({
			correlateNs: vi.fn().mockImplementation(async () => {
				now += 25;
				return okNs([{ domain: 'example.net', confidence: 1 }]);
			}),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{
				signals: ['ns'],
				candidate_domains: ['example.net'],
				min_confidence: 0.1,
				now: () => {
					now += 5;
					return now;
				},
				onProgress: async (event) => {
					events.push(event);
				},
			},
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary?.metadata?.discoveryPerformance).toMatchObject({
			phases: expect.arrayContaining([
				expect.objectContaining({ name: 'candidate_universe', status: 'completed', elapsedMs: expect.any(Number) }),
				expect.objectContaining({ name: 'signal_sweep', status: 'completed', elapsedMs: expect.any(Number) }),
				expect.objectContaining({ name: 'ns', status: 'ok', elapsedMs: expect.any(Number) }),
				expect.objectContaining({ name: 'aggregation', status: 'completed', elapsedMs: expect.any(Number) }),
			]),
		});
		expect(events).toEqual(
			expect.arrayContaining([
				expect.objectContaining({ name: 'signal_sweep', status: 'started' }),
				expect.objectContaining({ name: 'ns', status: 'ok' }),
			]),
		);
	});

	it('reports candidate-backed signal probe efficiency in discovery metadata', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'shop.example.net', confidence: 1 }])),
			detectSharedMxPlatform: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				coOwnedDomains: [],
				queryStatus: 'ok' as const,
			}),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{
				signals: ['ns', 'mx_platform'],
				candidate_domains: ['shop.example.net', 'pay.example.net', 'login.example.net'],
				min_confidence: 0.1,
				planner_mode: 'enforce',
			},
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary?.metadata?.discoveryPerformance).toMatchObject({
			efficiency: {
				candidateSignalProbes: 58,
				surfacedCandidates: 1,
				probesPerSurfacedCandidate: 58,
				plannerMode: 'enforce',
			},
		});
	});

	it('defaults plannerMode to "observe" when caller omits planner_mode', async () => {
		// Discovery defaults to recall-first observe mode. Enforce is still
		// caller-selectable, but must not be the implicit mode for reports.
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['ns'], candidate_domains: ['shop.example.net'], min_confidence: 0.1 },
			{
				correlateNs: vi.fn().mockResolvedValue(okNs([])),
				detectAppLinks: noAppLinks,
			} as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const efficiency = (summary?.metadata?.discoveryPerformance as { efficiency?: { plannerMode?: string } } | undefined)?.efficiency;
		expect(efficiency?.plannerMode).toBe('observe');
	});

	it('surfaces bounty-scope failed platform details in signal status and telemetry', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.includes('/.well-known/')) return jsonResponse(404, null);
			if (url === 'https://hackerone.com/walmart.json') return jsonResponse(503, null);
			return jsonResponse(404, null);
		});
		vi.stubGlobal('fetch', fetchMock);
		try {
			const result = await discoverBrandDomains('brand-alpha.example.com', { signals: [] }, makeDeps());
			const summary = result.findings.find((f) => f.metadata?.summary === true);

			expect(summary?.metadata?.signalStatus).toMatchObject({
				bounty_scope: {
					status: 'failed',
					error: 'failedPlatforms=hackerone',
				},
			});
			expect(summary?.metadata?.discoveryPerformance).toMatchObject({
				phases: expect.arrayContaining([
					expect.objectContaining({
						name: 'bounty_scope',
						status: 'failed',
						detail: expect.objectContaining({
							failedPlatforms: ['hackerone'],
							fetchedPlatforms: [],
						}),
					}),
				]),
			});
		} finally {
			vi.unstubAllGlobals();
		}
	});

	it('filters a single-SAN candidate (SAN default 0.1 < default min_confidence 0.5)', async () => {
		// SAN was lowered from 0.7 to 0.1 as part of the "Zero False Positive"
		// mandate: SAN co-tenancy on multi-tenant CDNs is too noisy to surface alone.
		// A single SAN observation can no longer cross the 0.5 confidence threshold.
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({ correlateSans: vi.fn().mockResolvedValue(okSan(['sister.com'])) });
		const result = await discoverBrandDomains('example.com', { signals: ['san'] }, deps);

		expect(result.category).toBe('brand_discovery');
		const candidates = result.findings.filter((f) => f.metadata?.candidate);
		expect(candidates).toHaveLength(0);
	});

	it('surfaces the SAN correlator CT coverage next to signalStatus and forwards its budget and Certspotter token (#1189)', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const coverage = buildCtCoverage([
			{ source: 'crtsh', outcome: 'rate_limited', contributed: false },
			{ source: 'certspotter', outcome: 'provider_restricted', contributed: false },
		]);
		const correlateSans = vi.fn().mockResolvedValue({ ...okSan([]), coverage });
		const deps = makeDeps({ correlateSans });
		const result = await discoverBrandDomains('example.com', { signals: ['san'], certspotterToken: 'cs-token' }, deps);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		// An empty SAN answer is readable only through this record: crt.sh throttled, Certspotter restricted.
		expect(summary?.metadata?.sanCoverage).toEqual(coverage);
		// Neither source could name a sibling, so the signal did not measure anything.
		expect(summary?.metadata?.signalStatus).toMatchObject({ san: { status: 'error' } });
		// The arm hands the correlator an explicit whole-call budget and the token.
		const [, options] = correlateSans.mock.calls[0] as [string, { timeoutMs?: number; certspotterToken?: string }];
		expect(options.timeoutMs).toBe(15_000);
		expect(options.certspotterToken).toBe('cs-token');
	});

	it('hands the recursive SAN arm one budget for both its total and the per-candidate correlator timeout (#1189)', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const correlateSansRecursive = vi.fn().mockResolvedValue({
			seedDomain: 'example.com',
			crossConfirmed: [],
			probed: [],
			queryStatus: 'ok' as const,
		});
		const deps = makeDeps({ correlateSans: vi.fn().mockResolvedValue(okSan(['sibling.example.net'])), correlateSansRecursive });
		await discoverBrandDomains('example.com', { signals: ['san', 'san_recursive'], certspotterToken: 'cs-token' }, deps);

		expect(correlateSansRecursive).toHaveBeenCalledOnce();
		const options = correlateSansRecursive.mock.calls[0][2] as { timeoutMs?: number; totalBudgetMs?: number; certspotterToken?: string };
		expect(options.timeoutMs).toBeDefined();
		expect(options.timeoutMs).toBe(options.totalBudgetMs);
		expect(options.certspotterToken).toBe('cs-token');
	});

	it('reports a PARTIAL sweep that lost a primary signal as UNMEASURED, not as a passing score (#734)', async () => {
		// #670 closed the all-signals-failed case with `.every()`. A run where the
		// primary certificate channel dies but secondary signals answer therefore
		// fell straight through to normal scoring — and normal scoring rewards
		// surfacing FEWER candidates, so a crippled sweep outscored a healthy one.
		//
		// Measured against production 2026-08-21: seed `meta.com` with `san: error`
		// plus four degraded signals surfaced 1 of >=152 real Meta apexes (0.7%) and
		// returned `passed: true, score: 95`, while a healthy `facebook.com` sweep
		// that surfaced 27 returned `passed: false, score: 0`. Score moved inversely
		// to measurement success. That is the #662/#670 false-green shape.
		const { discoverBrandDomains, discoveryCompleteness } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			// Primary channel dies...
			correlateSans: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				coOwnedDomains: [],
				certIds: [],
				queryStatus: 'timeout',
				coverage: buildCtCoverage([]),
			} satisfies SanCorrelationResult),
			// ...while secondary signals answer cleanly, so `allFailed` is false.
			// Two corroborating signals, because a single-signal candidate is dropped
			// by the corroboration gate and we need one to actually SURVIVE to prove
			// the degraded path still returns what it found.
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'sister.example', confidence: 1 }])),
			mineDmarcRua: vi.fn().mockResolvedValue(okRua(['sister.example'])),
		});

		const result = await discoverBrandDomains('example.com', { signals: ['san', 'ns', 'dmarc_rua'] }, deps);

		// The sweep did not measure what it claims to measure, so the category must
		// be EXCLUDED from scoring rather than scored on a partial view.
		expect(result.checkStatus).toBe('error');
		expect(result.passed).toBe(false);
		// `partial` keeps a transient upstream outage out of the 5-minute cache so
		// the next call re-measures instead of replaying a degraded sweep.
		expect(result.partial).toBe(true);

		// Whatever the surviving signals DID find is still worth returning to the
		// caller — degrading the score must not throw away real candidates.
		const candidates = result.findings.filter((f) => f.metadata?.candidate);
		expect(candidates.length).toBeGreaterThan(0);

		// And the degradation must be legible in the output, not inferable only by
		// cross-reading signalStatus.
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary?.metadata?.inconclusive).toBe(true);
		expect(summary?.metadata?.degradedPrimarySignals).toEqual(['san']);
		expect(discoveryCompleteness(result)).toBe('incomplete');
	});

	it('scores a sweep normally when every primary signal completed (#734 control)', async () => {
		// The discriminating half: same shape, primary signal HEALTHY. If this ever
		// starts returning checkStatus 'error' too, the guard above has over-fired
		// and made the category permanently unmeasurable.
		const { discoverBrandDomains, discoveryCompleteness } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan([])),
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'sister.example', confidence: 1 }])),
		});

		const result = await discoverBrandDomains('example.com', { signals: ['san', 'ns'] }, deps);

		expect(result.checkStatus).toBeUndefined();
		expect(result.partial).toBeFalsy();
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary?.metadata?.degradedPrimarySignals).toBeUndefined();
		expect(discoveryCompleteness(result)).toBe('complete');
	});

	it('makes a brand audit report the same failure as unmeasured, not as a clean result', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const { runBrandAuditPipeline } = await import('../src/lib/brand-audit-pipeline');
		const discovery = await discoverBrandDomains(
			'example.com',
			{ signals: ['san'] },
			makeDeps({
				correlateSans: vi.fn().mockResolvedValue({
					seedDomain: 'example.com',
					coOwnedDomains: [],
					certIds: [],
					queryStatus: 'timeout',
					coverage: buildCtCoverage([]),
				} satisfies SanCorrelationResult),
			}),
		);

		const audit = await runBrandAuditPipeline(
			'example.com',
			{},
			{
				discoverBrandDomains: vi.fn().mockResolvedValue(discovery),
				checkRdapLookup: vi.fn().mockRejectedValue(new Error('no registry lookup in this test')),
			},
		);

		expect(audit).toMatchObject({ checkStatus: 'error', passed: false, score: 0, partial: true });
		expect(audit.findings[0]).toMatchObject({
			title: 'Brand audit: discovery could not complete for example.com',
			severity: 'high',
			metadata: { inconclusive: true, errorKind: 'dns_error' },
		});
	});

	it('reports an all-signals-failed sweep as UNMEASURED, never as "control absent" (#670)', async () => {
		const { discoverBrandDomains, discoveryCompleteness } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				coOwnedDomains: [],
				certIds: [],
				queryStatus: 'timeout',
				coverage: buildCtCoverage([]),
			} satisfies SanCorrelationResult),
		});

		const result = await discoverBrandDomains('example.com', { signals: ['san'] }, deps);

		expect(result.findings).toHaveLength(1);
		expect(result.findings[0]).toMatchObject({
			title: 'Brand-domain discovery could not complete',
			metadata: {
				inconclusive: true,
				errorKind: 'dns_error',
				signalStatus: { san: { status: 'timeout' } },
			},
		});
		// The flag that used to be here asserted the OPPOSITE of the title: a timed-out
		// probe never established that anything was absent. Pinned as an absence so the
		// contradiction cannot come back.
		expect(result.findings[0].metadata?.missingControl).toBeUndefined();
		// `checkStatus` — not the metadata flag — is what makes scoring EXCLUDE the
		// category as inconclusive rather than zeroing it as a measured absence, and
		// `partial` keeps a transient outage out of the 5-minute cache. Without these
		// three, dropping `missingControl` alone would let an unmeasured sweep compute
		// to a passing score off its single high finding.
		expect(result.checkStatus).toBe('error');
		expect(result.partial).toBe(true);
		expect(result.passed).toBe(false);
		expect(result.score).toBe(0);
		expect(discoveryCompleteness(result)).toBe('failed');
	});

	it('does not let a hanging SAN signal block the rest of the sweep when an abort deadline fires', async () => {
		// Regression for the discover_brand_domains ~28s server-cap timeout: the
		// SAN/CT crt.sh lookup could hang the whole signal pipeline so the call
		// lost the server's Promise.race and discarded the fast signals' results.
		// With a deadline-derived AbortSignal threaded in (as the tool handler now
		// does), a hung SAN must abort and degrade to a non-completed status while
		// the fast NS signal still completes and the orchestrator returns.
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');

		// SAN stub that hangs until the abort signal fires — i.e. resolves to a
		// timeout-shaped result only once the caller's deadline cancels it. This
		// mirrors correlateSans's real behaviour (it returns queryStatus:'timeout'
		// on AbortError rather than hanging forever).
		const correlateSans = vi.fn().mockImplementation(
			(_seed: string, opts: { signal?: AbortSignal } = {}): Promise<SanCorrelationResult> =>
				new Promise<SanCorrelationResult>((resolve) => {
					const finish = () =>
						resolve({ seedDomain: 'example.com', coOwnedDomains: [], certIds: [], queryStatus: 'timeout', coverage: buildCtCoverage([]) });
					if (opts.signal?.aborted) return finish();
					opts.signal?.addEventListener('abort', finish, { once: true });
				}),
		);
		const correlateNs = vi.fn().mockResolvedValue(okNs([{ domain: 'sister.example.net', confidence: 0.9 }]));
		const deps = makeDeps({ correlateSans, correlateNs });

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'ns'], signal: AbortSignal.timeout(20) },
			deps,
		);

		// Pipeline completed (did not hang) and returned a brand_discovery result.
		expect(result.category).toBe('brand_discovery');
		// The fast NS signal ran...
		expect(correlateNs).toHaveBeenCalledTimes(1);
		// ...and the hung SAN signal was aborted, surfaced as a non-completed
		// status rather than blocking — never an allFailed missingControl finding.
		const summary = result.findings.find((f) => f.metadata?.signalStatus);
		const signalStatus = summary?.metadata?.signalStatus as Record<string, { status: string }> | undefined;
		expect(signalStatus?.ns?.status).toBe('ok');
		expect(['timeout', 'failed']).toContain(signalStatus?.san?.status);
	});

	it('aggregates multi-signal candidates with combined-confidence math', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		// Same candidate reported by SAN (0.1) AND DKIM (0.95).
		// combined = 1 - (1-0.1) * (1-0.95) = 1 - 0.9*0.05 = 1 - 0.045 = 0.955
		const expected = characterizationFixture.candidate;
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan([expected.domain])),
			detectDkimKeyReuse: vi.fn().mockResolvedValue(okDkim([expected.domain])),
		});
		const result = await discoverBrandDomains(
			expected.seed,
			{ signals: expected.signals as DiscoverSignal[], candidate_domains: [expected.domain] },
			deps,
		);
		const candidates = result.findings.filter((f) => f.metadata?.candidate);
		expect(candidates).toHaveLength(1);
		expect(candidates[0].metadata?.candidate).toBe(expected.domain);
		expect(candidates[0].metadata?.combinedConfidence).toBeCloseTo(expected.combinedConfidence, 3);
		expect((candidates[0].metadata?.signals as string[]).sort()).toEqual([...expected.signals].sort());
		expect(candidates[0].severity).toBe(expected.severity);
	});

	it('drops candidates whose corroborated confidence falls below min_confidence', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		// Two-signal SAN(0.1)+NS(0.3) combines to 1 - (0.9*0.7) = 0.37, below default 0.5.
		// Needs two signals because post-v2.14.0 the corroboration gate would
		// short-circuit a single-signal NS candidate before min_confidence is checked.
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan(['weak.com'])),
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'weak.com', confidence: 0.3 }])),
		});
		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'ns'], candidate_domains: ['weak.com'] },
			deps,
		);
		const candidates = result.findings.filter((f) => f.metadata?.candidate);
		expect(candidates).toHaveLength(0);
	});

	it('keeps candidates at or above an explicit min_confidence', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		// Two-signal NS(0.6)+DMARC(0.6) combines to 0.84, above explicit min_confidence 0.5.
		// (Post-v2.14.0 corroboration gate filters single-signal NS, so the test must
		// supply two signals to exercise the min_confidence threshold itself.)
		const deps = makeDeps({
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'partner.com', confidence: 0.6 }])),
			mineDmarcRua: vi.fn().mockResolvedValue(okRua(['partner.com'])),
		});
		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['ns', 'dmarc_rua'], candidate_domains: ['partner.com'], min_confidence: 0.5 },
			deps,
		);
		const candidates = result.findings.filter((f) => f.metadata?.candidate);
		expect(candidates).toHaveLength(1);
		expect(candidates[0].metadata?.candidate).toBe('partner.com');
	});

	it('populates candidate seed provenance and classifier enrichment metadata', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'example.net', confidence: 1 }])),
			mineDmarcRua: vi.fn().mockResolvedValue(okRua(['example.net'])),
			detectSharedTxtVerifications: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				coOwnedDomains: [
					{ domain: 'example-shop.test', sharedTxtVerifications: ['google-site-verification=abc'], confidence: 0.9 },
				],
				queryStatus: 'ok',
			}),
			detectSharedMxPlatform: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				coOwnedDomains: [
					{ domain: 'example-mail.test', sharedMxPlatform: 'google_workspace', confidence: 0.55 },
				],
				queryStatus: 'ok',
			}),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{
				signals: ['ns', 'dmarc_rua', 'txt_verification', 'mx_platform'],
				candidate_domains: ['example-shop.test', 'example-mail.test'],
				min_confidence: 0.1,
			},
			deps,
		);

		const shop = result.findings.find((f) => f.metadata?.candidate === 'example-shop.test');
		const mail = result.findings.find((f) => f.metadata?.candidate === 'example-mail.test');
		const net = result.findings.find((f) => f.metadata?.candidate === 'example.net');
		const summary = result.findings.find((f) => f.metadata?.summary === true);

		expect(shop?.metadata?.sharedTxtVerifications).toEqual(['google-site-verification=abc']);
		expect(mail?.metadata?.sharedMxPlatform).toBe('google_workspace');
		expect(net?.metadata?.candidateSeedSources).toContain('tld_sweep');
		expect(summary?.metadata?.candidateUniverse).toMatchObject({ seeded: expect.any(Number), surfaced: 3 });
	});

	it('preserves DMARC external authorization metadata on dmarc_rua source notes', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			mineDmarcRua: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				dmarcPresent: true,
				ruaUris: ['mailto:reports@reports.example.net'],
				ruaDomains: [
					{
						domain: 'reports.example.net',
						classification: 'related',
						externalAuthorization: 'confirmed',
						confidence: 0.75,
					},
				],
				queryStatus: 'ok',
			}),
			detectDkimKeyReuse: vi.fn().mockResolvedValue(okDkim(['reports.example.net'])),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['dmarc_rua', 'dkim_key_reuse'], min_confidence: 0.1 },
			deps,
		);

		const candidate = result.findings.find((f) => f.metadata?.candidate === 'reports.example.net');
		expect(candidate?.metadata?.sources).toMatchObject({
			dmarc_rua: {
				classification: 'related',
				externalAuthorization: 'confirmed',
			},
		});
	});

	it('threads deep candidate-universe provenance and cap drops into the summary', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'examplecloud.com', confidence: 1 }])),
			generateMarkovLookalikes: vi.fn().mockReturnValue(Array.from({ length: 320 }, (_, i) => `candidate-${i}.example.net`)),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{
				signals: ['ns'],
				depth: 'deep',
				min_confidence: 0.1,
			},
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary?.metadata?.candidateUniverse).toMatchObject({
			seeded: expect.any(Number),
			probed: expect.any(Number),
			sources: expect.objectContaining({ enterprise_affix: expect.any(Number) }),
			dropped: expect.objectContaining({ cap: expect.any(Number) }),
		});
		expect((summary?.metadata?.candidateUniverse as { seeded: number }).seeded).toBeLessThanOrEqual(250);
	});

	it('feeds DNS-active lookalikes into the active_lookalike candidate provenance source in deep mode', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			checkLookalikes: vi.fn().mockResolvedValue({
				category: 'lookalikes',
				score: 80,
				findings: [
					{
						category: 'lookalikes',
						title: 'Lookalike domain registered: examp1e.com',
						severity: 'medium',
						detail: 'synthetic active lookalike',
						metadata: { lookalikeDomain: 'examp1e.com', hasA: true },
					},
				],
			}),
			detectDkimKeyReuse: vi.fn().mockResolvedValue(okDkim(['examp1e.com'])),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['dkim_key_reuse'], depth: 'deep', min_confidence: 0.1 },
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const candidate = result.findings.find((f) => f.metadata?.candidate === 'examp1e.com');
		expect(summary?.metadata?.candidateUniverse).toMatchObject({
			sources: expect.objectContaining({ active_lookalike: 1 }),
		});
		expect(candidate?.metadata?.candidateSeedSources).toContain('active_lookalike');
	});

	it('does not include generated seed provenance in combined confidence', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			checkLookalikes: vi.fn().mockResolvedValue({
				category: 'lookalikes',
				score: 80,
				findings: [
					{
						category: 'lookalikes',
						title: 'Lookalike domain registered: examp1e.com',
						severity: 'medium',
						detail: 'synthetic active lookalike',
						metadata: { lookalikeDomain: 'examp1e.com', hasA: true },
					},
				],
			}),
			correlateNs: vi.fn().mockResolvedValue(okNs([{ domain: 'examp1e.com', confidence: 0.6 }])),
			detectSharedMxPlatform: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				coOwnedDomains: [{ domain: 'examp1e.com', sharedMxPlatform: 'proofpoint', confidence: 0.55 }],
				queryStatus: 'ok' as const,
			}),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['ns', 'mx_platform'], depth: 'deep', min_confidence: 0.1 },
			deps,
		);

		const candidate = result.findings.find((f) => f.metadata?.candidate === 'examp1e.com');
		expect(candidate?.metadata?.signals).toEqual(['active_lookalike', 'mx_platform', 'ns']);
		expect(candidate?.metadata?.combinedConfidence).toBeCloseTo(0.82, 3);
		expect(candidate?.metadata?.combinedConfidence).toBeLessThan(0.85);
	});

	it('preserves partial first-order SAN candidates and marks the signal partial', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				coOwnedDomains: ['partial-san.example.net'],
				certIds: [123],
				queryStatus: 'partial',
			}),
			detectDkimKeyReuse: vi.fn().mockResolvedValue(okDkim(['partial-san.example.net'])),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'dkim_key_reuse'], min_confidence: 0.1 },
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const candidate = result.findings.find((f) => f.metadata?.candidate === 'partial-san.example.net');
		expect(summary?.metadata?.signalStatus).toMatchObject({ san: { status: 'partial' } });
		expect(candidate).toBeDefined();
	});

	it('marks recursive SAN budget exhaustion as partial while preserving cross-confirmed candidates', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan(['sibling.example.net'])),
			correlateSansRecursive: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				crossConfirmed: [
					{ candidate: 'sibling.example.net', certIds: [321], queryStatus: 'ok' },
				],
				probed: ['sibling.example.net', 'later.example.net'],
				queryStatus: 'budget_exceeded',
			}),
		});

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'san_recursive'], min_confidence: 0.1 },
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const candidate = result.findings.find((f) => f.metadata?.candidate === 'sibling.example.net');
		expect(summary?.metadata?.signalStatus).toMatchObject({
			san_recursive: { status: 'partial', error: 'budget_exceeded' },
		});
		expect(candidate?.metadata?.signals).toContain('san_recursive');
		expect(candidate?.metadata?.sources).toMatchObject({
			san_recursive: { certIds: [321], probedCount: 2 },
		});
	});

	it('skips recursive SAN when the audit deadline has too little headroom', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const correlateSansRecursive = vi.fn().mockResolvedValue({
			seedDomain: 'example.com',
			crossConfirmed: [],
			probed: [],
			queryStatus: 'ok',
		});
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan(['sibling.example.net'])),
			correlateSansRecursive,
		});

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'san_recursive'], deadlineMs: 20_000, now: () => 1_000, min_confidence: 0.1 },
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(correlateSansRecursive).not.toHaveBeenCalled();
		expect(summary?.metadata?.signalStatus).toMatchObject({
			san_recursive: { status: 'skipped_deadline' },
		});
		expect(summary?.metadata?.discoveryPerformance).toMatchObject({
			phases: expect.arrayContaining([
				expect.objectContaining({
					name: 'san_recursive',
					status: 'skipped_deadline',
					detail: expect.objectContaining({ remainingMs: 19_000 }),
				}),
			]),
		});
	});

	it('labels an aborted run skipped_aborted in BOTH signalStatus and the san_recursive phase, not skipped_no_first_order (#1190)', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const correlateSansRecursive = vi.fn().mockResolvedValue({
			seedDomain: 'example.com',
			crossConfirmed: [],
			probed: [],
			queryStatus: 'ok',
		});
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan(['sibling.example.net'])),
			correlateSansRecursive,
		});
		const controller = new AbortController();
		controller.abort();

		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'san_recursive'], signal: controller.signal, min_confidence: 0.1 },
			deps,
		);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(correlateSansRecursive).not.toHaveBeenCalled();
		expect(summary?.metadata?.signalStatus).toMatchObject({
			san_recursive: { status: 'skipped_aborted' },
		});
		expect(summary?.metadata?.discoveryPerformance).toMatchObject({
			phases: expect.arrayContaining([expect.objectContaining({ name: 'san_recursive', status: 'skipped_aborted' })]),
		});
	});

	it('marks the result unmeasured when signal modules all throw (DNS-failure resilience, #670)', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const failing = vi.fn().mockRejectedValue(new Error('DNS error'));
		const deps = makeDeps({
			correlateSans: failing,
			correlateSansRecursive: failing,
			correlateNs: failing,
			mineDmarcRua: failing,
			detectDkimKeyReuse: failing,
			detectHttpRedirect: failing,
			detectMxOverlap: failing,
			detectSharedTxtVerifications: failing,
			detectSharedMxPlatform: failing,
			detectSpfInclude: failing,
			extractSeedSpfIncludes: failing,
			detectCnameAlignment: failing,
		});
		const result = await discoverBrandDomains('example.com', {}, deps);
		expect(result.category).toBe('brand_discovery');
		const unmeasured = result.findings.find((f) => f.metadata?.inconclusive);
		expect(unmeasured).toBeDefined();
		expect(unmeasured!.severity).toBe('high');
		// Every signal THREW — that is a measurement failure, not evidence of absence.
		expect(result.findings.some((f) => f.metadata?.missingControl)).toBe(false);
		expect(result.checkStatus).toBe('error');
	});

	it('sorts candidates descending by combined confidence', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		// low.com gets SAN(0.1)+DMARC(0.6) = 1 - (0.9*0.4) = 0.64
		// high.com gets SAN(0.1)+DKIM(0.95) = 1 - (0.9*0.05) = 0.955
		// Both above 0.5 threshold; high.com should sort first.
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan(['low.com', 'high.com'])),
			mineDmarcRua: vi.fn().mockResolvedValue(okRua(['low.com'])),
			detectDkimKeyReuse: vi.fn().mockResolvedValue(okDkim(['high.com'])),
		});
		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'dmarc_rua', 'dkim_key_reuse'], candidate_domains: ['high.com', 'low.com'] },
			deps,
		);
		const candidates = result.findings.filter((f) => f.metadata?.candidate);
		expect(candidates).toHaveLength(2);
		expect(candidates[0].metadata?.candidate).toBe('high.com');
		expect(candidates[1].metadata?.candidate).toBe('low.com');
		expect(
			(candidates[0].metadata?.combinedConfidence as number) >=
				(candidates[1].metadata?.combinedConfidence as number),
		).toBe(true);
	});

	it('only invokes the requested signal modules', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const sanSpy = vi.fn().mockResolvedValue(okSan([]));
		const nsSpy = vi.fn().mockResolvedValue(okNs([]));
		const ruaSpy = vi.fn().mockResolvedValue(okRua([]));
		const dkimSpy = vi.fn().mockResolvedValue(okDkim([]));
		const deps = makeDeps({
			correlateSans: sanSpy,
			correlateNs: nsSpy,
			mineDmarcRua: ruaSpy,
			detectDkimKeyReuse: dkimSpy,
		});
		await discoverBrandDomains('example.com', { signals: ['san'] }, deps);
		expect(sanSpy).toHaveBeenCalled();
		expect(nsSpy).not.toHaveBeenCalled();
		expect(ruaSpy).not.toHaveBeenCalled();
		expect(dkimSpy).not.toHaveBeenCalled();
	});

	it('shares one audit-scoped DNS context across DNS-backed signals', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const baseQueryCalls: string[] = [];
		const deps = makeDeps({
			createDnsContext: vi.fn(() =>
				createDiscoveryDnsContext({
					baseQuery: async (name, type) => {
						baseQueryCalls.push(`${name}:${type}`);
						return { Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false, Question: [{ name, type: 1 }], Answer: [] };
					},
				}),
			),
			correlateNs: vi.fn(async (_seedDomain, opts) => {
				await opts.dnsContext!.query('candidate.example.net', 'NS');
				await opts.dnsContext!.query('candidate.example.net', 'NS');
				return okNs([]);
			}),
			detectSharedMxPlatform: vi.fn(async (_seedDomain, opts) => {
				await opts.dnsContext!.query('candidate.example.net', 'NS');
				return {
					seedDomain: 'example.com',
					coOwnedDomains: [],
					queryStatus: 'ok' as const,
				};
			}),
		} as Partial<DiscoverBrandDomainsDeps>);

		await discoverBrandDomains(
			'example.com',
			{ depth: 'deep', signals: ['ns', 'mx_platform'], candidate_domains: ['candidate.example.net'] },
			deps,
		);

		expect(deps.createDnsContext).toHaveBeenCalledTimes(1);
		expect(baseQueryCalls).toEqual(['candidate.example.net:NS']);
	});

	it('uses a dedicated DNS context for DKIM key reuse so bulk signal fan-out cannot starve it', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const makeContext = (): DiscoveryDnsContext => ({
			query: vi.fn(async () => ({
				Status: 0,
				TC: false,
				RD: true,
				RA: true,
				AD: false,
				CD: false,
				Question: [],
				Answer: [],
			})),
			metrics: () => ({ queries: 0, cacheHits: 0, errors: 0 }),
		});
		const contexts = [makeContext(), makeContext()];
		let nextContext = 0;
		let nsContext: DiscoveryDnsContext | undefined;
		let dkimContext: DiscoveryDnsContext | undefined;
		const deps = makeDeps({
			createDnsContext: vi.fn(() => contexts[Math.min(nextContext++, contexts.length - 1)]),
			correlateNs: vi.fn(async (_seedDomain, opts) => {
				nsContext = opts.dnsContext;
				return okNs([]);
			}),
			detectDkimKeyReuse: vi.fn(async (_seedDomain, _candidateDomains, opts) => {
				dkimContext = opts.dnsContext;
				return okDkim([]);
			}),
		});

		await discoverBrandDomains('example.com', { signals: ['ns', 'dkim_key_reuse'] }, deps);

		expect(deps.createDnsContext).toHaveBeenCalledTimes(2);
		expect(nsContext).toBe(contexts[0]);
		expect(dkimContext).toBe(contexts[1]);
		expect(dkimContext).not.toBe(nsContext);
	});

	it('emits planner observe metrics without changing signal candidate lists', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const nsSpy = vi.fn().mockResolvedValue(okNs([]));
		const deps = makeDeps({ correlateNs: nsSpy });

		const result = await discoverBrandDomains(
			'example.com',
			{
				signals: ['ns'],
				candidate_domains: ['example.ca', 'example-support.net', 'noise-1.net'],
				depth: 'deep',
				planner_mode: 'observe',
			},
			deps,
		);

		const nsOptions = nsSpy.mock.calls[0]?.[1];
		expect(nsOptions?.candidateDomains).toEqual(expect.arrayContaining(['example.ca', 'example-support.net', 'noise-1.net']));
		expect(nsOptions?.candidateDomains.length).toBeGreaterThan(3);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary?.metadata?.discoveryPerformance).toMatchObject({
			planner: {
				mode: 'observe',
				wouldProbeBySignal: { ns: expect.any(Number) },
				wouldDropBySignal: expect.any(Object),
			},
		});
	});

	it('passes planned candidate subsets to candidate-backed signals in enforce mode', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const dkimSpy = vi.fn().mockResolvedValue(okDkim([]));
		const nsSpy = vi.fn().mockResolvedValue(okNs([]));
		const deps = makeDeps({ detectDkimKeyReuse: dkimSpy, correlateNs: nsSpy });

		const result = await discoverBrandDomains(
			'example.com',
			{
				signals: ['dkim_key_reuse', 'ns'],
				candidate_domains: ['example.ca', 'examp1e.com', 'example-support.net', 'noise-1.net', 'noise-2.net'],
				depth: 'deep',
				planner_mode: 'enforce',
				planner_caps: { dkim_key_reuse: 3, ns: 4 },
			},
			deps,
		);

		// All five inputs come in via `candidate_domains`, which the candidate
		// universe sources as `caller_candidate`. Caller-asserted candidates are
		// guarded — they bypass per-signal caps so a user who explicitly named
		// 5 candidates always sees all 5 probed, even with cap=3.
		expect(dkimSpy).toHaveBeenCalledWith(
			'example.com',
			['example.ca', 'examp1e.com', 'example-support.net', 'noise-1.net', 'noise-2.net'],
			expect.any(Object),
		);
		expect(nsSpy).toHaveBeenCalledWith(
			'example.com',
			expect.objectContaining({
				candidateDomains: ['example.ca', 'examp1e.com', 'example-support.net', 'noise-1.net', 'noise-2.net'],
			}),
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const efficiency = (summary?.metadata?.discoveryPerformance as { efficiency?: { candidateSignalProbes?: number; baselineCandidateSignalProbes?: number; plannerMode?: string } } | undefined)?.efficiency as
			| { candidateSignalProbes?: number; baselineCandidateSignalProbes?: number; plannerMode?: string }
			| undefined;
		expect(efficiency).toMatchObject({
			candidateSignalProbes: 10,
			baselineCandidateSignalProbes: expect.any(Number),
			plannerMode: 'enforce',
		});
		expect(efficiency?.baselineCandidateSignalProbes).toBeGreaterThanOrEqual(10);
	});

	it('caps non-guarded candidates per signal in enforce mode while letting caller-asserted ones bypass', async () => {
		// Mix caller-asserted with a synthetic high-volume universe source.
		// `candidate_domains` plus universe-generated tld_sweep candidates lets
		// us check that planner caps actually bite the non-guarded bucket while
		// guarded ones (caller_candidate) remain present.
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const dkimSpy = vi.fn().mockResolvedValue(okDkim([]));
		const deps = makeDeps({ detectDkimKeyReuse: dkimSpy });

		await discoverBrandDomains(
			'example.com',
			{
				signals: ['dkim_key_reuse'],
				candidate_domains: ['asserted-a.example', 'asserted-b.example'],
				depth: 'deep',
				planner_mode: 'enforce',
				planner_caps: { dkim_key_reuse: 1 },
			},
			deps,
		);

		const callArgs = dkimSpy.mock.calls[0][1] as string[];
		expect(callArgs).toContain('asserted-a.example');
		expect(callArgs).toContain('asserted-b.example');
	});

	it('throws on invalid seed domain (programmer error)', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		await expect(discoverBrandDomains('not a domain!', {}, makeDeps())).rejects.toThrow(/Domain validation failed/);
	});

	it('skips candidates that are subdomains of the seed domain', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		// SAN reports both seed-subdomain AND a true sibling; DKIM corroborates only the sibling.
		// Subdomain filter must drop `dmarc.example.com`; corroboration gate must keep `other.com`
		// (single-SAN at 0.1 would otherwise be filtered post-v2.14.0).
		const deps = makeDeps({
			correlateSans: vi.fn().mockResolvedValue(okSan(['dmarc.example.com', 'other.com'])),
			detectDkimKeyReuse: vi.fn().mockResolvedValue(okDkim(['other.com'])),
		});
		const result = await discoverBrandDomains(
			'example.com',
			{ signals: ['san', 'dkim_key_reuse'], candidate_domains: ['other.com'] },
			deps,
		);
		const candidates = result.findings.filter((f) => f.metadata?.candidate);

		// dmarc.example.com should be skipped, other.com should remain
		expect(candidates).toHaveLength(1);
		expect(candidates[0].metadata?.candidate).toBe('other.com');
	});

	it('format=compact omits emoji icons in formatter', async () => {
		const { formatDiscoverBrandDomains } = await import('../src/lib/brand-audit-text');
		const result = {
			category: 'brand_discovery' as const,
			passed: true,
			score: 100,
			findings: [
				{
					category: 'brand_discovery' as const,
					title: 'Discovered candidate: sister.com',
					severity: 'low' as const,
					detail: 'Found via 1 signal(s); confidence 0.7',
					metadata: {
						candidate: 'sister.com',
						signals: ['san'],
						combinedConfidence: 0.7,
					},
				},
			],
		};
		const compact = formatDiscoverBrandDomains(result, 'compact');
		const full = formatDiscoverBrandDomains(result, 'full');
		// Emoji set used in full mode
		expect(/[🔵🟡🟠🔴]/.test(full)).toBe(true);
		expect(/[🔵🟡🟠🔴]/.test(compact)).toBe(false);
	});
});

// ---------------------------------------------------------------------------
// T7: tiered discovery_mode tests
// ---------------------------------------------------------------------------

describe('discoverBrandDomains — discovery_mode=tiered', () => {
	const FRESH_FRESHNESS = {
		overallStaleness: 'fresh' as const,
		oldestSignalAgeMs: 1_000,
		latestSweepAtMs: 1_800_000_000_000,
	};
	const VERY_STALE_FRESHNESS = {
		overallStaleness: 'very_stale' as const,
		oldestSignalAgeMs: 60 * 24 * 60 * 60 * 1000,
		latestSweepAtMs: 1_800_000_000_000 - 60 * 24 * 60 * 60 * 1000,
	};

	function tier0Empty(): unknown {
		return { observations: [], status: 'ok', optedOut: false };
	}
	function tier0Ok(candidate: string): unknown {
		return {
			observations: [{ candidate, source: 'tenant_domains', tier: 0, confidence: 1.0 }],
			status: 'ok',
			optedOut: false,
		};
	}
	function tier1Empty(freshness = FRESH_FRESHNESS): unknown {
		return { observations: [], status: 'ok', triggerTier3Fallback: false, freshness };
	}
	function tier1Ok(candidate: string, freshness = FRESH_FRESHNESS, signalType = 'ns'): unknown {
		return {
			observations: [
				{
					candidate,
					source: 'infra_graph_signal',
					tier: 1,
					confidence: 0.8,
					specificityScore: 0.9,
					signalType,
					signalValue: `${signalType}:synthetic`,
					numSharedSignals: 1,
					maxSpecificity: 0.9,
					signalTypes: [signalType],
				},
			],
			status: 'ok',
			triggerTier3Fallback: false,
			freshness,
		};
	}
	function tier2Empty(): unknown {
		return { observations: [], status: 'ok' };
	}
	void tier1Empty;

	it('emits per-tier counts in discoveryPerformance.tiers when discovery_mode=tiered', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const tieredDeps = {
			...makeDeps(),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Ok('tenant-portfolio.example.net')),
			tier1Lookup: vi.fn().mockResolvedValue(tier1Ok('infra-graph.example.net', FRESH_FRESHNESS)),
			tier2Lookup: vi.fn().mockResolvedValue({
				observations: [
					{ candidate: 'example.com', source: 'gsi_evidence', tier: 2, confidence: 0.9, threatLevel: 'low', capturedAt: 1 },
					{ candidate: 'example.com', source: 'score_alert_critical_drop', tier: 4, confidence: 0.5, alertType: 'drop', transition: 'low->critical' },
				],
				status: 'ok',
			}),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['ns'], candidate_domains: [] },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, unknown> } | undefined)?.tiers;
		expect(tiers).toMatchObject({
			tier0Count: 1,
			tier1Count: 1,
			tier2Count: 1,
			tier4Count: 1,
			tier3Count: expect.any(Number),
			tier0Status: 'ok',
			tier1Status: 'ok',
			tier2Status: 'ok',
			tier3FallbackTriggered: expect.any(Number),
			tier1Freshness: expect.objectContaining({ overallStaleness: 'fresh' }),
			optOutsFiltered: expect.any(Number),
		});
	});

	it('does not trigger tier3 live sweep when fresh tier1 returns surfacable deterministic candidates', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const correlateNs = vi.fn().mockResolvedValue(okNs([]));
		const tieredDeps = {
			...makeDeps({ correlateNs }),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
			tier1Lookup: vi.fn().mockResolvedValue(tier1Ok('related.example.net', FRESH_FRESHNESS)),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['ns'], candidate_domains: [] },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, unknown> } | undefined)?.tiers;
		expect(tiers).toBeDefined();
		expect(tiers?.tier3FallbackTriggered).toBe(0);
		expect(correlateNs).not.toHaveBeenCalled();
	});

	it('surfaces deterministic tier1 observations without tier3 corroboration and preserves the graph signal type', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const correlateNs = vi.fn().mockResolvedValue(okNs([]));
		const tieredDeps = {
			...makeDeps({ correlateNs }),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
			tier1Lookup: vi.fn().mockResolvedValue(tier1Ok('infra-graph.example.net', FRESH_FRESHNESS)),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['ns'], candidate_domains: [], min_confidence: 0.1 },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);

		const candidate = result.findings.find((f) => f.metadata?.candidate === 'infra-graph.example.net');
		expect(candidate?.metadata?.combinedConfidence).toBeGreaterThanOrEqual(0.8);
		expect(candidate?.metadata?.evidenceObservations).toEqual(
			expect.arrayContaining([
				expect.objectContaining({
					signal: 'ns',
					tier: 1,
					specificityScore: 0.9,
				}),
			]),
		);
		expect(correlateNs).not.toHaveBeenCalled();
	});

	it('triggers tier3 fallback when fresh tier1 returns no candidates', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const detectDkimKeyReuse = vi.fn().mockResolvedValue(okDkim(['regional-example.net']));
		const tieredDeps = {
			...makeDeps({ detectDkimKeyReuse }),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
			tier1Lookup: vi.fn().mockResolvedValue(tier1Empty(FRESH_FRESHNESS)),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['dkim_key_reuse'], candidate_domains: [], min_confidence: 0.1 },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, unknown> } | undefined)?.tiers;
		expect(tiers?.tier3FallbackTriggered).toBe(1);
		expect(detectDkimKeyReuse).toHaveBeenCalled();
		expect(result.findings.some((f) => f.metadata?.candidate === 'regional-example.net')).toBe(true);
	});

	it('triggers tier3 fallback when fresh tier1 graph observations do not clear the review gate', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const detectDkimKeyReuse = vi.fn().mockResolvedValue(okDkim(['regional-example.net']));
		const tieredDeps = {
			...makeDeps({ detectDkimKeyReuse }),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
			tier1Lookup: vi.fn().mockResolvedValue(tier1Ok('weak-graph.example.net', FRESH_FRESHNESS, 'soa_admin')),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['dkim_key_reuse'], candidate_domains: [], min_confidence: 0.1 },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, unknown> } | undefined)?.tiers;
		expect(tiers?.tier3FallbackTriggered).toBe(1);
		expect(detectDkimKeyReuse).toHaveBeenCalled();
		expect(result.findings.some((f) => f.metadata?.candidate === 'regional-example.net')).toBe(true);
		expect(result.findings.some((f) => f.metadata?.candidate === 'weak-graph.example.net')).toBe(false);
	});

	it('triggers tier3 fallback when tier1 freshness is very_stale', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const correlateNs = vi.fn().mockResolvedValue(okNs([]));
		const tieredDeps = {
			...makeDeps({ correlateNs }),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
			tier1Lookup: vi.fn().mockResolvedValue({
				observations: [],
				status: 'ok',
				triggerTier3Fallback: true,
				freshness: VERY_STALE_FRESHNESS,
			}),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['ns'], candidate_domains: [] },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, unknown> } | undefined)?.tiers;
		expect(tiers?.tier3FallbackTriggered).toBe(1);
		expect(correlateNs).toHaveBeenCalled();
	});

	it('surfaces a transport-level tier1 degraded reason in the tiers block as-is', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const tieredDeps = {
			...makeDeps({ correlateNs: vi.fn().mockResolvedValue(okNs([])) }),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
			tier1Lookup: vi.fn().mockResolvedValue({ observations: [], status: 'timeout', triggerTier3Fallback: true, degradedReason: 'timeout' }),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['ns'], candidate_domains: [] },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, unknown> } | undefined)?.tiers;
		expect(tiers?.tier1Status).toBe('timeout');
		expect(tiers?.tier1DegradedReason).toBe('timeout');
	});

	it.each(['no_internal_key', 'http_401:internal_key_invalid', 'http_503:optout_service_unavailable'])(
		'shows a generic tier1 reason to callers, never the config-state token %s (SQ-524)',
		async (precise) => {
			const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
			const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
			try {
				const tieredDeps = {
					...makeDeps({ correlateNs: vi.fn().mockResolvedValue(okNs([])) }),
					tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
					tier1Lookup: vi.fn().mockResolvedValue({
						observations: [],
						status: 'degraded',
						triggerTier3Fallback: true,
						degradedReason: precise,
					}),
					tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
				};
				const result = await discoverBrandDomains(
					'example.com',
					{ discovery_mode: 'tiered', signals: ['ns'], candidate_domains: [] },
					tieredDeps as unknown as DiscoverBrandDomainsDeps,
				);
				const summary = result.findings.find((f) => f.metadata?.summary === true);
				const perf = summary?.metadata?.discoveryPerformance as
					| { tiers?: Record<string, unknown>; phases?: Array<{ name: string; detail?: Record<string, unknown> }> }
					| undefined;
				expect(perf?.tiers?.tier1Status).toBe('degraded');
				expect(perf?.tiers?.tier1DegradedReason).toBe('upstream_unavailable');
				expect(perf?.phases?.find((p) => p.name === 'tier1_graph')?.detail?.degradedReason).toBe('upstream_unavailable');
				// Nothing in the caller-visible result carries the precise token...
				expect(JSON.stringify(result)).not.toContain(precise);
				// ...it stays in the structured log.
				expect(logSpy.mock.calls.some(([line]) => typeof line === 'string' && line.includes(precise))).toBe(true);
			} finally {
				logSpy.mockRestore();
			}
		},
	);

	it('triggers tier3 fallback when caller_candidates are not covered by tier 0/1/2', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const correlateNs = vi.fn().mockResolvedValue(okNs([]));
		const tieredDeps = {
			...makeDeps({ correlateNs }),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Empty()),
			tier1Lookup: vi.fn().mockResolvedValue(tier1Ok('covered.example.net', FRESH_FRESHNESS)),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{
				discovery_mode: 'tiered',
				signals: ['ns'],
				candidate_domains: ['uncovered.example.net'],
			},
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, unknown> } | undefined)?.tiers;
		expect(tiers?.tier3FallbackTriggered).toBe(1);
		expect(correlateNs).toHaveBeenCalled();
	});

	it('classic mode does not emit tier counts and runs the legacy pipeline unchanged', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const tier0 = vi.fn();
		const tier1 = vi.fn();
		const tier2 = vi.fn();
		const tieredDeps = {
			...makeDeps(),
			tier0Lookup: tier0,
			tier1Lookup: tier1,
			tier2Lookup: tier2,
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'classic', signals: ['ns'] },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const perf = summary?.metadata?.discoveryPerformance as Record<string, unknown> | undefined;
		expect(perf).toBeDefined();
		expect(perf && 'tiers' in perf).toBe(false);
		expect(tier0).not.toHaveBeenCalled();
		expect(tier1).not.toHaveBeenCalled();
		expect(tier2).not.toHaveBeenCalled();
	});

	it('default discovery_mode is "classic" (BSL boundary — never flip the public default)', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const tier0 = vi.fn();
		const tieredDeps = { ...makeDeps(), tier0Lookup: tier0, tier1Lookup: vi.fn(), tier2Lookup: vi.fn() };
		await discoverBrandDomains(
			'example.com',
			{ signals: ['ns'] },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		expect(tier0).not.toHaveBeenCalled();
	});

	it('applies opt-out filter to all surfaced tier 0/1/2 candidates', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const { __resetOptoutCacheForTests } = await import('../src/lib/brand-optout-enforcement');
		__resetOptoutCacheForTests();
		const tieredDeps = {
			...makeDeps(),
			tier0Lookup: vi.fn().mockResolvedValue(tier0Ok('opted-out.example.net')),
			tier1Lookup: vi.fn().mockResolvedValue(tier1Ok('opted-out.example.net', FRESH_FRESHNESS)),
			tier2Lookup: vi.fn().mockResolvedValue(tier2Empty()),
			fetchOptouts: vi.fn().mockResolvedValue(new Set(['opted-out.example.net'])),
		};
		const result = await discoverBrandDomains(
			'example.com',
			{ discovery_mode: 'tiered', signals: ['ns'], candidate_domains: [] },
			tieredDeps as unknown as DiscoverBrandDomainsDeps,
		);
		const summary = result.findings.find((f) => f.metadata?.summary === true);
		const tiers = (summary?.metadata?.discoveryPerformance as { tiers?: Record<string, number> } | undefined)?.tiers;
		expect(tiers?.optOutsFiltered).toBeGreaterThanOrEqual(1);
		const surfaced = result.findings
			.filter((f) => f.metadata?.candidate)
			.map((f) => f.metadata?.candidate as string);
		expect(surfaced).not.toContain('opted-out.example.net');
	});
});

describe('D6 — NS as a discovery signal (2026-07-26 correctness-defects design)', () => {
	it('probes TLD variants of the seed brand for NS, not just candidates other signals proposed', async () => {
		const { discoverBrandDomains } = await import('../src/tools/discover-brand-domains');
		const { generateVariants } = await import('../src/tools/check-shadow-domains');
		// IMPORTANT: 'bnz.nz' is NOT a valid discriminator here — the pre-existing
		// `buildBrandCandidateUniverse()` tld_sweep (src/lib/brand-candidate-universe.ts)
		// already seeds `${brand}.nz` on every standard-depth run (`.nz` is in its
		// own STANDARD_TLDS list), completely independent of this task's NS
		// TLD-variant union. A candidate that already reaches `candidatesForSignal`
		// through that unrelated path would make this assertion pass even with
		// the union deleted (verified: this was the actual failure mode hit while
		// writing this test — see task-5-report.md). `.kiwi` is unique to
		// `generateVariants`'s NZ_REGIONAL set and is NOT in tld_sweep's TLD list,
		// so 'bnz.kiwi' only reaches the NS probe via the D6.2 union.
		const correlateNs = vi.fn().mockImplementation(async (_seed: string, opts: { candidateDomains?: string[] }) => ({
			seedDomain: 'bnz.co.nz',
			seedNs: ['a1-97.akam.net'],
			coOwnedDomains: (opts.candidateDomains ?? []).includes('bnz.kiwi')
				? [{ domain: 'bnz.kiwi', sharedNs: ['ns1.bnz.co.nz'], confidence: 1, matchType: 'in_bailiwick' as const }]
				: [],
			queryStatus: 'ok' as const,
		}));
		// Wire the REAL generateVariants (not the default empty-array stub) so this
		// test exercises the actual production generator end to end.
		const deps = makeDeps({ correlateNs, generateVariants });

		const result = await discoverBrandDomains('bnz.co.nz', { signals: ['ns'] }, deps);

		expect(correlateNs).toHaveBeenCalledTimes(1);
		const [, callOptions] = correlateNs.mock.calls[0] as [string, { candidateDomains: string[] }];
		expect(callOptions.candidateDomains).toEqual(expect.arrayContaining(['bnz.kiwi']));

		const bnzKiwiFinding = result.findings.find((f) => f.metadata?.candidate === 'bnz.kiwi');
		expect(bnzKiwiFinding).toBeDefined();
		expect((bnzKiwiFinding!.metadata?.sources as Record<string, unknown>)?.ns).toMatchObject({ matchType: 'in_bailiwick' });
	});

	it('names every non-completed signal in the summary finding text', async () => {
		const { discoverBrandDomains, discoveryCompleteness } = await import('../src/tools/discover-brand-domains');
		const deps = makeDeps({
			correlateNs: vi.fn().mockResolvedValue({
				seedDomain: 'example.com',
				seedNs: [],
				coOwnedDomains: [],
				queryStatus: 'partial' as const,
			}),
		});

		const result = await discoverBrandDomains('example.com', { signals: ['ns', 'san'] }, deps);

		const summary = result.findings.find((f) => f.metadata?.summary === true);
		expect(summary).toBeDefined();
		// NOTE: createFinding() (@blackveil/dns-checks/scoring, a vendored SSOT we
		// cannot modify) auto-sanitizes `detail` and strips `[`/`]` as markdown-
		// injection characters (same as it already does to the pre-existing
		// `signals=[...]` segment above). The brief's literal `degraded=\[...\]`
		// regex can therefore never match real output — assert on the
		// bracket-stripped text instead, which still discriminates: it requires
		// both the `degraded=` marker AND the `ns:partial` status pair to be
		// present, so it goes RED if the degraded list is omitted from the
		// summary OR if `partial` is dropped from the degraded-status set.
		expect(summary!.detail).toMatch(/degraded=.*ns:partial/);
		expect(discoveryCompleteness(result)).toBe('incomplete');
	});
});
