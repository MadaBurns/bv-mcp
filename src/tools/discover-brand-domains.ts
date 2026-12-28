// SPDX-License-Identifier: BUSL-1.1

/**
 * Brand-domain discovery orchestrator (Phase-4 unified tool).
 *
 * Aggregates the four phase-4 discovery signals (SAN co-ownership via crt.sh,
 * NS-record correlation, DMARC RUA mining, DKIM key reuse) into a single
 * candidate list with multi-signal corroborated confidence scoring.
 *
 * The four signal modules already live under `src/tenants/discovery/*` and each
 * exposes its own typed result. This wrapper:
 *   1. Runs the requested signals in parallel via `Promise.allSettled`,
 *      so one failing signal doesn't kill the whole tool call.
 *   2. Aggregates per-candidate signals — when the same domain shows up under
 *      multiple signals, its confidence is corroborated, not averaged.
 *   3. Combines confidences via the design doc §2.4 formula:
 *        combined = 1 - prod(1 - signal_confidence)
 *      i.e. independent-events probability that *any* signal is correct.
 *   4. Filters by `min_confidence`, sorts descending, and returns a CheckResult
 *      with one finding per surviving candidate plus a summary finding.
 *
 * Severity policy on the candidate findings:
 *   - `low` for combined_confidence ≥ 0.85 (auto-include / strong signal)
 *   - `info` for everything else (review queue)
 *
 * DNS-failure resilience: if EVERY requested signal throws (or all return
 * empty without any successes), we surface an INCONCLUSIVE finding (#670)
 * mirroring the `check-spf.ts` reference pattern. Partial failures are noted
 * in metadata but don't degrade the rest of the result.
 */

import {
	correlateSans as defaultCorrelateSans,
	correlateSansRecursive as defaultCorrelateSansRecursive,
	correlateNs as defaultCorrelateNs,
	mineDmarcRua as defaultMineDmarcRua,
	detectDkimKeyReuse as defaultDetectDkimKeyReuse,
	detectHttpRedirect as defaultDetectHttpRedirect,
	detectMxOverlap as defaultDetectMxOverlap,
	detectSharedMxPlatform as defaultDetectSharedMxPlatform,
	detectSharedTxtVerifications as defaultDetectSharedTxtVerifications,
	detectSpfInclude as defaultDetectSpfInclude,
	extractSeedSpfIncludes as defaultExtractSeedSpfIncludes,
	detectCnameAlignment as defaultDetectCnameAlignment,
	sanListIsComplete,
	sanLookupAnswered,
	type SanCorrelationResult,
	type SanRecursiveResult,
	type NsCorrelationResult,
	type DmarcRuaResult,
	type DkimKeyReuseResult,
	type HttpRedirectResult,
	type MxOverlapResult,
	type MxPlatformResult,
	type SpfIncludeResult,
	type SeedSpfWalkResult,
	type TxtVerificationResult,
	type CnameAlignmentResult,
} from '../tenants/discovery';
import type { SanCertificateProvenance } from '../tenants/discovery/san-provenance';
import { summarizeSanCandidateProvenance } from '../tenants/discovery/san-provenance-comparison';
import { createDiscoveryDnsContext, type DiscoveryDnsContext } from '../tenants/discovery/dns-context';
import { buildCheckResult, createFinding, withVerdict, type CheckResult, type Finding, type Severity } from '../lib/scoring';
import type { CtCoverage } from '../lib/ct-coverage';
import { isSubdomainOf } from '../lib/sanitize';
import { generateMarkovLookalikes } from './markov-generator';
import { buildBrandCandidateUniverse, type BrandAuditDepth, type CandidateSeedSource } from '../lib/brand-candidate-universe';
import { planBrandDiscoverySignals, type BrandDiscoverySignalPlan } from '../lib/brand-discovery-planner';
import { domainLabelSimilarity as defaultDomainLabelSimilarity } from '../lib/domain-similarity';
import { checkLookalikes as defaultCheckLookalikes } from './check-lookalikes';
import { clearsReviewGate, type BrandEvidenceObservation } from '../lib/brand-evidence';
import { detectAppLinks } from '../tenants/discovery/app-links-detector';
import { detectBountyScope, type BountyPlatform } from '../tenants/discovery/bounty-scope-detector';
import { generateVariants } from './check-shadow-domains';
import { extractBrandName, getEffectiveTld } from '../lib/public-suffix';
import type { Tier0Result } from '../lib/brand-tier0-enterprise';
import { clientSafeTier1Reason, type Tier1Result } from '../lib/brand-tier1-graph';
import { logEvent } from '../lib/log';
import type { Tier2Result } from '../lib/brand-tier2-evidence';
import { applyOptoutFilter, type OptoutFetcher } from '../lib/brand-optout-enforcement';

/**
 * Discovery mode flag.
 *
 * - `classic` — default. Runs the legacy signal-sweep pipeline byte-identically.
 *   The only mode supported under BSL — public clones never flip the default.
 * - `tiered`  — runs Tier 0 (tenant portfolio), Tier 1 (infrastructure-graph),
 *   Tier 2 (declared evidence) lookups in front of the legacy sweep. Falls
 *   back to Tier 3 (= legacy sweep) only on a stale fingerprint / cache miss /
 *   uncovered caller candidates. Requires private BlackVeil service bindings.
 */
export type DiscoveryMode = 'classic' | 'tiered';

/** Closed enum of drop reasons emitted by the discovery aggregator. */
export type DiscoveryDropReason =
	| 'cap'
	| 'seedOrSubdomain'
	| 'infrastructureProvider'
	| 'corroborationGate'
	| 'belowConfidence'
	| 'optOutRedacted';

export const DISCOVERY_DROP_REASONS: readonly DiscoveryDropReason[] = [
	'cap',
	'seedOrSubdomain',
	'infrastructureProvider',
	'corroborationGate',
	'belowConfidence',
	'optOutRedacted',
] as const;

/**
 * Built-in bug-bounty program handles for the Phase-5 demo brands. Replace
 * with a D1-backed tenant config table once the UI lands. Brands not in the
 * map simply skip the bounty-scope detector; no harm done.
 */
const PHASE5_BOUNTY_HANDLES: Record<string, Partial<Record<BountyPlatform, string>>> = {
	'brand-alpha.example.com': { hackerone: 'brand-alpha' },
	'brand-beta.example.com': { hackerone: 'brand-beta' },
	'brand-gamma.example.com': { hackerone: 'brand-gamma' },
	'brand-delta.example.com': { hackerone: 'brand-delta' },
	'brand-epsilon.example.com': { hackerone: 'brand-epsilon' },
	'brand-eta.example.com': { hackerone: 'brand-eta' },
	'github.com': { hackerone: 'github' },
	'shopify.com': { hackerone: 'shopify' },
	'brand-iota.example.com': { hackerone: 'brand-iota' },
};

/** All supported signal kinds. */
export type DiscoverSignal =
	| 'san'
	| 'san_recursive'
	| 'ns'
	| 'dmarc_rua'
	| 'dkim_key_reuse'
	| 'http_redirect'
	| 'mx_overlap'
	| 'txt_verification'
	| 'mx_platform'
	| 'spf_include'
	| 'spf_include_seed'
	| 'cname_alignment'
	| 'markov_gen'
	| 'active_lookalike'
	// Ground-truth signals (Phase-5): brand-declared scope from
	// `/.well-known/apple-app-site-association`, `assetlinks.json`, and public
	// bug-bounty platforms. These bypass the downstream signal sweep — they
	// don't need NS/SAN/MX corroboration because the brand has authored them.
	| 'app_links'
	| 'bounty_scope';

/** Default signal set used when the caller omits `signals`. */
const ALL_SIGNALS: DiscoverSignal[] = [
	'san',
	'san_recursive',
	'ns',
	'dmarc_rua',
	'dkim_key_reuse',
	'http_redirect',
	'mx_overlap',
	'txt_verification',
	'mx_platform',
	'spf_include',
	'spf_include_seed',
	'cname_alignment',
];

const CANDIDATE_BACKED_SIGNALS = new Set<DiscoverSignal>([
	'ns',
	'dkim_key_reuse',
	'mx_overlap',
	'txt_verification',
	'mx_platform',
	'spf_include',
	'cname_alignment',
]);

/** Signals that look only at the names they are handed. A name nobody hands them gets no answer. */
const SWEPT_SIGNALS: ReadonlySet<string> = new Set<DiscoverSignal>([...CANDIDATE_BACKED_SIGNALS, 'http_redirect']);

/** Default cutoff: a candidate must reach this combined-confidence to surface. */
const DEFAULT_MIN_CONFIDENCE = 0.5;

/** Default per-signal confidence used when the underlying module doesn't supply one. */
const DEFAULT_SIGNAL_CONFIDENCE: Record<DiscoverSignal, number> = {
	san: 0.1, // SAN co-ownership — speculative; multi-tenant CDN risk
	san_recursive: 0.85, // Discovery confidence only: reciprocal SAN co-listing can repeat the same shared certificate; not ownership proof.
	ns: 0.9, // NS overlap — very strong organization signal (module always overrides with shared/seedNs ratio)
	dmarc_rua: 0.6, // DMARC RUA `related` — module always supplies; matches dmarc-rua-miner emission
	dkim_key_reuse: 0.95, // DKIM key reuse — near-deterministic (module always overrides)
	http_redirect: 0.95, // HTTP redirect terminating at seed apex — near-deterministic operational ownership
	mx_overlap: 0.7, // MX hostname overlap — module supplies per-overlap-kind confidence
	txt_verification: 0.9, // Shared site/domain verification token — strong account-control evidence
	mx_platform: 0.55, // Shared mail platform is weak alone but useful when caller/provenance corroborates
	spf_include: 0.85, // Candidate SPF `include:` of seed-rooted policy — near-deterministic
	spf_include_seed: 0.85, // Forward-discovery: seed's own SPF chain delegates to a different registrable apex — authoritative mail-policy delegation, near-deterministic
	cname_alignment: 0.9, // CNAME chain terminating at seed apex/edge — near-deterministic
	markov_gen: 0.01, // speculative generation — purely a candidate seed, provides no weight on its own
	active_lookalike: 0.4, // DNS-active lookalike seed, not ownership evidence
	app_links: 1.0, // brand-authored /.well-known files — Apple/Google verify before publication
	bounty_scope: 1.0, // brand-declared bug-bounty scope — strongest possible ownership signal
};

/** Threshold above which a candidate is considered auto-include rather than review. */
const AUTO_INCLUDE_THRESHOLD = 0.85;

/**
 * Whole-call budget (ms) handed to the SAN correlator by the first-order `san`
 * arm. The correlator splits it between crt.sh and its Certspotter failover
 * (#1189), so this is the one number the arm and the correlator agree on.
 */
const SAN_FIRST_ORDER_BUDGET_MS = 15_000;

/**
 * Total wall-clock budget (ms) of the second-order `san_recursive` arm. The same
 * constant is the per-candidate correlator `timeoutMs`, which
 * `correlateSansRecursive` clamps to the remaining arm budget — a candidate can
 * therefore never be granted more time than the arm has left (#1189).
 */
const SAN_RECURSIVE_BUDGET_MS = 15_000;

/** Per-candidate aggregation state during collection. */
interface CandidateAggregator {
	domain: string;
	/** Per-signal confidences observed. Multiple values from the same signal kind are reduced to max(). */
	perSignalConfidence: Map<DiscoverSignal, number>;
	/** Free-form per-signal source notes — surfaced on the finding's metadata for downstream review. */
	sources: Record<string, unknown>;
	candidateSeedSources: CandidateSeedSource[];
	candidateSeedReasons: string[];
	sharedTxtVerifications: string[];
	sharedMxPlatform: string | null;
	lookalikeScore: number;
}

/**
 * Injectable signal-module dependencies. Tests pass stubs; production omits
 * `deps` and the module-level imports are used.
 */
export interface DiscoverBrandDomainsDeps {
	correlateSans: typeof defaultCorrelateSans;
	correlateSansRecursive: typeof defaultCorrelateSansRecursive;
	correlateNs: typeof defaultCorrelateNs;
	mineDmarcRua: typeof defaultMineDmarcRua;
	detectDkimKeyReuse: typeof defaultDetectDkimKeyReuse;
	detectHttpRedirect: typeof defaultDetectHttpRedirect;
	detectMxOverlap: typeof defaultDetectMxOverlap;
	detectSharedTxtVerifications: typeof defaultDetectSharedTxtVerifications;
	detectSharedMxPlatform: typeof defaultDetectSharedMxPlatform;
	detectSpfInclude: typeof defaultDetectSpfInclude;
	extractSeedSpfIncludes: typeof defaultExtractSeedSpfIncludes;
	detectCnameAlignment: typeof defaultDetectCnameAlignment;
	generateMarkovLookalikes: typeof generateMarkovLookalikes;
	checkLookalikes: typeof defaultCheckLookalikes;
	domainLabelSimilarity: typeof defaultDomainLabelSimilarity;
	generateVariants: typeof generateVariants;
	detectAppLinks: typeof detectAppLinks;
	createDnsContext?: typeof createDiscoveryDnsContext;
	/** Tier 0 lookup (tenant-declared portfolio via bv-enterprise). Tiered mode only. */
	tier0Lookup?: (domain: string) => Promise<Tier0Result>;
	/** Tier 1 lookup (bv-infrastructure-graph). Tiered mode only. */
	tier1Lookup?: (domain: string) => Promise<Tier1Result>;
	/** Tier 2 lookup (bv-intel-gateway). Tiered mode only. */
	tier2Lookup?: (domain: string) => Promise<Tier2Result>;
	/** Opt-out fetcher used by the consumer-side filter. Tiered mode only. */
	fetchOptouts?: OptoutFetcher;
}

/** A domain an earlier run listed, with the signals that found it. */
export interface KnownCandidate {
	domain: string;
	signals: string[];
	/** Runs in a row that had no room to ask for its certificates. The longest waiting is asked first. */
	unaskedRuns?: number;
}

/** One known domain, with those of its signals that gave no answer about it in this run. */
export interface KnownCandidateLookup {
	domain: string;
	unanswered: string[];
	/** This run had no room or time to ask for its certificates, so its silence says nothing. */
	notAsked?: true;
}

/** Tool args shape — the Zod schema lives in `src/schemas/tool-args.ts`. */
export interface DiscoverBrandDomainsOptions {
	signals?: DiscoverSignal[];
	candidate_domains?: string[];
	/**
	 * What an earlier run listed, for a caller that compares the two runs. The lookups that found a domain ask about
	 * it again, and `knownCandidateLookups` on the summary says which of them gave no answer. It is not evidence.
	 */
	known_candidates?: KnownCandidate[];
	brand_aliases?: string[];
	dkim_selectors?: string[];
	min_confidence?: number;
	depth?: BrandAuditDepth;
	planner_mode?: 'off' | 'observe' | 'enforce';
	planner_caps?: Partial<Record<DiscoverSignal, number>>;
	/**
	 * Discovery mode. `'classic'` (default) runs the legacy public pipeline
	 * byte-identically. `'tiered'` layers Tier 0/1/2 lookups in front and
	 * conditionally falls back to Tier 3 (= the legacy sweep). BSL boundary:
	 * the default never flips.
	 */
	discovery_mode?: DiscoveryMode;
	/** Internal clock override for deterministic telemetry tests. */
	now?: () => number;
	/** Epoch-ms deadline for returning partial discovery before the caller's queue/runtime budget expires. */
	deadlineMs?: number;
	/** Internal progress sink used by the async brand-audit pipeline to persist partial discovery telemetry. */
	onProgress?: (event: BrandDiscoveryProgressEvent) => void | Promise<void>;
	/**
	 * Optional bv-certstream-worker service binding. Threaded into the SAN
	 * correlator's primary path — sidesteps crt.sh per-IP throttling and
	 * benefits from the worker's cache when available. Falls back to direct
	 * crt.sh (with retry) if the binding fails.
	 */
	certstream?: { fetch: typeof fetch };
	/**
	 * Bearer token for the bv-certstream-worker. Threaded into the SAN correlator
	 * so its `/sans` call authenticates — without it the worker 401s and falls
	 * back to (rate-limited) direct crt.sh, which errors for large brands.
	 */
	certstreamAuthToken?: string;
	/**
	 * SSLMate Cert Spotter API token. Threaded into the SAN correlator's Certspotter
	 * failover (used only when crt.sh could not answer). Absent → unauthenticated.
	 */
	certspotterToken?: string;
	cacheKv?: KVNamespace;
	/**
	 * Abort signal — checked at major phase boundaries (post-allSettled, before
	 * recursive SAN expansion) so that a budget-exceeded consumer can interrupt
	 * the orchestrator before it launches the next expensive step. In-flight
	 * fetches are not cancelled (DNS transport doesn't accept a signal yet), but
	 * no NEW work starts after the signal fires.
	 */
	signal?: AbortSignal;
}

export interface BrandDiscoveryProgressEvent {
	name: string;
	status: string;
	startedAtMs: number;
	finishedAtMs?: number;
	elapsedMs?: number;
	detail?: Record<string, unknown>;
}

interface BrandDiscoveryTiers {
	tier0Count: number;
	tier1Count: number;
	tier2Count: number;
	tier3Count: number;
	tier4Count: number;
	tier0Status: string;
	tier1Status: string;
	tier2Status: string;
	tier3FallbackTriggered: number;
	tier1Freshness: Record<string, unknown> | null;
	/** Why tier 1 was not `ok` (`timeout`, `upstream_unavailable`, ...; config-state and producer tokens are collapsed by `clientSafeTier1Reason`); absent when ok/skipped. */
	tier1DegradedReason?: string;
	optOutsFiltered: number;
}

interface BrandDiscoveryPerformance {
	elapsedMs: number;
	phases: BrandDiscoveryProgressEvent[];
	efficiency: {
		candidateSignalProbes: number;
		baselineCandidateSignalProbes: number;
		surfacedCandidates: number;
		probesPerSurfacedCandidate: number;
		probeReductionRatio: number;
		plannerMode: 'off' | 'observe' | 'enforce';
	};
	planner: {
		mode: 'off' | 'observe' | 'enforce';
		wouldProbeBySignal: Record<string, number>;
		wouldDropBySignal: Record<string, number>;
	};
	/**
	 * Per-tier metadata. Present iff `discovery_mode === 'tiered'`. Strict
	 * invariance in classic mode: the key is omitted entirely (not `{}`).
	 */
	tiers?: BrandDiscoveryTiers;
}

/** Combine independent-event confidences: P(any signal correct). */
export function combineConfidences(values: number[]): number {
	if (values.length === 0) return 0;
	let product = 1;
	for (const v of values) {
		const clamped = Math.max(0, Math.min(1, v));
		product *= 1 - clamped;
	}
	return 1 - product;
}

/** Round to 4 decimals for stable test/log output. */
export function round4(n: number): number {
	return Math.round(n * 10_000) / 10_000;
}

/** Per-signal default confidences (exported for regression-lock tests). */
export { DEFAULT_SIGNAL_CONFIDENCE };

/** Default deps wiring used when the caller doesn't inject. */
function defaultDeps(): DiscoverBrandDomainsDeps {
	return {
		correlateSans: defaultCorrelateSans,
		correlateSansRecursive: defaultCorrelateSansRecursive,
		correlateNs: defaultCorrelateNs,
		mineDmarcRua: defaultMineDmarcRua,
		detectDkimKeyReuse: defaultDetectDkimKeyReuse,
		detectHttpRedirect: defaultDetectHttpRedirect,
		detectMxOverlap: defaultDetectMxOverlap,
		detectSharedTxtVerifications: defaultDetectSharedTxtVerifications,
		detectSharedMxPlatform: defaultDetectSharedMxPlatform,
		detectSpfInclude: defaultDetectSpfInclude,
		extractSeedSpfIncludes: defaultExtractSeedSpfIncludes,
		detectCnameAlignment: defaultDetectCnameAlignment,
		generateMarkovLookalikes: generateMarkovLookalikes,
		checkLookalikes: defaultCheckLookalikes,
		domainLabelSimilarity: defaultDomainLabelSimilarity,
		detectAppLinks,
		generateVariants: generateVariants,
	};
}

/** Add a per-signal candidate observation to the aggregator. */
function addObservation(
	agg: Map<string, CandidateAggregator>,
	domain: string,
	signal: DiscoverSignal,
	confidence: number,
	sourceNote: unknown,
): void {
	const lower = domain.trim().toLowerCase().replace(/\.$/, '');
	if (!lower) return;
	let entry = agg.get(lower);
	if (!entry) {
		entry = {
			domain: lower,
			perSignalConfidence: new Map(),
			sources: {},
			candidateSeedSources: [],
			candidateSeedReasons: [],
			sharedTxtVerifications: [],
			sharedMxPlatform: null,
			lookalikeScore: 0,
		};
		agg.set(lower, entry);
	}
	const existing = entry.perSignalConfidence.get(signal);
	if (existing === undefined || confidence > existing) {
		entry.perSignalConfidence.set(signal, confidence);
	}
	entry.sources[signal] = sourceNote;
}

function ensureCandidate(agg: Map<string, CandidateAggregator>, domain: string): CandidateAggregator | null {
	const lower = domain.trim().toLowerCase().replace(/\.$/, '');
	if (!lower) return null;
	let entry = agg.get(lower);
	if (!entry) {
		entry = {
			domain: lower,
			perSignalConfidence: new Map(),
			sources: {},
			candidateSeedSources: [],
			candidateSeedReasons: [],
			sharedTxtVerifications: [],
			sharedMxPlatform: null,
			lookalikeScore: 0,
		};
		agg.set(lower, entry);
	}
	return entry;
}

function addCandidateSeed(agg: Map<string, CandidateAggregator>, domain: string, sources: CandidateSeedSource[], reasons: string[]): void {
	const entry = ensureCandidate(agg, domain);
	if (!entry) return;
	for (const source of sources) {
		if (!entry.candidateSeedSources.includes(source)) entry.candidateSeedSources.push(source);
	}
	entry.candidateSeedReasons.push(...reasons);
	if (sources.some((source) => source !== 'caller_candidate')) {
		if (sources.includes('active_lookalike')) {
			addObservation(agg, domain, 'active_lookalike', DEFAULT_SIGNAL_CONFIDENCE.active_lookalike, {
				strategy: 'dns_active_lookalike',
				sources,
			});
		} else {
			addObservation(agg, domain, 'markov_gen', DEFAULT_SIGNAL_CONFIDENCE.markov_gen, {
				strategy: 'candidate_seed',
				sources,
			});
		}
	}
}

/** Run a single signal handler, swallowing errors into a typed status report. */
type SignalOutcome<R> = { ok: true; value: R } | { ok: false; error: string };

/**
 * Every status string `discoverBrandDomains` can put into `signalStatus[signal].status`
 * or hand to `recordInstantPhase` (#1190). It is read off the emission sites, not
 * invented: the module-derived members are the union of each detector's
 * `queryStatus` (san-correlator, dmarc-rua-miner, spf-include-detector, ...), and the
 * `skipped_*` members are this file's own skip branches. `budget_exceeded` is
 * emitted by a detector but the recursive-SAN arm folds it to `partial` before it
 * reaches `signalStatus`; it stays in the union because the other arms forward
 * `queryStatus` verbatim. `skipped_no_handles` is a phase-only status
 * (`bounty_scope` has no `signalStatus` row when the seed has no handles).
 *
 * Output schemas keep `status: z.string()` on purpose: a consumer must tolerate a
 * status this build does not know. The union is an emitter-side contract, enforced
 * by `test/audits/signal-status-vocabulary.audit.test.ts`.
 */
export type SignalStatusValue =
	| 'ok'
	| 'partial'
	| 'failed'
	| 'rate_limited'
	| 'timeout'
	| 'error'
	| 'no_spf'
	| 'no_dmarc'
	| 'budget_exceeded'
	| 'skipped_tiered'
	| 'skipped_no_first_order'
	| 'skipped_aborted'
	| 'skipped_deadline'
	| 'skipped_no_handles';

async function runSignal<R>(fn: () => Promise<R>): Promise<SignalOutcome<R>> {
	try {
		const value = await fn();
		return { ok: true, value };
	} catch (err) {
		return { ok: false, error: err instanceof Error ? err.message : String(err) };
	}
}

/**
 * True when a discovery signal did not produce an answer — it blew up, timed out,
 * or was throttled. Exported because the brand-audit pipeline must draw the SAME
 * line to tell "discovery ran and found nothing" (a measured result) apart from
 * "discovery never ran" (unmeasured); two spellings of that predicate would let
 * the two paths disagree about which one a zero-candidate audit is (#670).
 */
export function signalCouldNotComplete(status: string | undefined): boolean {
	return status === 'failed' || status === 'error' || status === 'timeout' || status === 'rate_limited';
}

/** Statuses that are an answer about every domain. After any other, a domain the lookup used to find may still be there. */
export const ANSWERED_SIGNAL_STATUSES: ReadonlySet<unknown> = new Set<SignalStatusValue>([
	'ok',
	'no_spf',
	'no_dmarc',
	'skipped_no_first_order',
]);

/**
 * Status of the certificate signal. The correlator says `ok` as soon as one source answered, but crt.sh answers
 * without being able to name a sibling. When the source that can was asked and failed, nothing was measured.
 */
function sanSignalStatus(value: SanCorrelationResult): SignalStatusValue {
	if (sanLookupAnswered(value) || signalCouldNotComplete(value.queryStatus)) return value.queryStatus;
	if (value.coOwnedDomains.length > 0) return 'partial';
	const outcome = value.coverage.perSource.find((source) => source.source === 'certspotter')?.outcome;
	return outcome === 'rate_limited' || outcome === 'timeout' ? outcome : 'error';
}

/**
 * How much of a finished sweep was measured: `failed` when every requested signal
 * failed, `incomplete` when at least one signal failed or was cut short. A caller that
 * keeps only the candidates needs this to tell "nothing there" from "could not look".
 */
export function discoveryCompleteness(result: CheckResult): 'complete' | 'incomplete' | 'failed' {
	const metadata = result.findings.find((f) => f.metadata?.summary === true)?.metadata;
	// The all-signals-failed summary carries no `degradedPrimarySignals`; a partial loss does.
	if (metadata?.inconclusive === true && metadata.degradedPrimarySignals === undefined) return 'failed';
	const statuses = Object.values((metadata?.signalStatus ?? {}) as Record<string, { status?: SignalStatusValue }>).map((s) => s.status);
	const cutShort: ReadonlyArray<SignalStatusValue | undefined> = ['partial', 'budget_exceeded', 'skipped_aborted', 'skipped_deadline'];
	return statuses.some((status) => signalCouldNotComplete(status) || cutShort.includes(status)) ? 'incomplete' : 'complete';
}

/**
 * Signals without which a sweep is not a brand discovery at all.
 *
 * Certificate SANs are the highest-yield channel by a wide margin: the other
 * signals corroborate candidates, but SAN is what SUPPLIES most of them. A run
 * that loses SAN does not return a smaller answer, it returns a different and
 * much emptier question — and because the score falls out of how many findings
 * were surfaced, an emptier question scores BETTER (#734).
 *
 * Kept as a named set rather than inlined so the all-failed gate (#670) and the
 * primary-degradation gate below cannot drift apart about which signals matter.
 */
export const PRIMARY_DISCOVERY_SIGNALS: readonly DiscoverSignal[] = ['san', 'san_recursive'];

function isGeneratedSeedSignal(signal: DiscoverSignal): boolean {
	return signal === 'markov_gen' || signal === 'active_lookalike';
}

function tierFromSource(source: unknown): 0 | 1 | 2 | 3 | 4 | undefined {
	if (!source || typeof source !== 'object' || Array.isArray(source)) return undefined;
	const tier = (source as { tier?: unknown }).tier;
	return tier === 0 || tier === 1 || tier === 2 || tier === 3 || tier === 4 ? tier : undefined;
}

function specificityFromSource(source: unknown): number | undefined {
	if (!source || typeof source !== 'object' || Array.isArray(source)) return undefined;
	const specificityScore = (source as { specificityScore?: unknown }).specificityScore;
	return typeof specificityScore === 'number' ? specificityScore : undefined;
}

function graphEvidenceFromObservation(observation: BrandEvidenceObservation | undefined): Record<string, unknown> | undefined {
	const metadata = observation?.metadata;
	if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) return undefined;
	const signalTypes = Array.isArray(metadata.signalTypes)
		? metadata.signalTypes.filter((value): value is string => typeof value === 'string')
		: [];
	const numSharedSignals = metadata.numSharedSignals;
	const maxSpecificity = metadata.maxSpecificity;
	if (signalTypes.length === 0 || typeof numSharedSignals !== 'number' || typeof maxSpecificity !== 'number') {
		return undefined;
	}
	return {
		signalTypes,
		numSharedSignals,
		maxSpecificity,
		...(typeof metadata.signalType === 'string' ? { signalType: metadata.signalType } : {}),
		...(typeof metadata.signalValue === 'string' ? { signalValue: metadata.signalValue } : {}),
	};
}

function isTieredSyntheticObservation(signal: DiscoverSignal, source: unknown): boolean {
	return signal === 'markov_gen' && tierFromSource(source) !== undefined;
}

const TIER1_GRAPH_SIGNAL_MAP: Partial<Record<string, DiscoverSignal>> = {
	ns: 'ns',
	dkim_key_reuse: 'dkim_key_reuse',
	spf_include: 'spf_include',
	txt_verification: 'txt_verification',
	cname_alignment: 'cname_alignment',
	http_redirect: 'http_redirect',
	dmarc_rua: 'dmarc_rua',
	mx_overlap: 'mx_overlap',
	mx_platform: 'mx_platform',
	san: 'san',
	cert_san: 'san',
};

/**
 * Metadata keys that make up a tier-1 graph CLAIM. `clearsTier1GraphEvidence()`
 * (src/lib/brand-evidence.ts) reads exactly these to decide whether a tier-1 observation
 * may bypass N-of-M corroboration: `specificityScore` (lifted onto the observation by
 * `specificityFromSource()` above), `signalTypes` / `signalType`, and `numSharedSignals`.
 * `maxSpecificity` is the same number as `specificityScore` per the Tier 1 contract, so it
 * travels with them rather than being left behind as a re-derivable claim.
 */
const TIER1_GRAPH_CLAIM_KEYS: ReadonlySet<string> = new Set([
	'specificityScore',
	'signalType',
	'signalTypes',
	'numSharedSignals',
	'maxSpecificity',
]);

/**
 * Map a tiered observation onto a reportable `DiscoverSignal`, degrading a tier-1 graph
 * observation whose strongest `signalType` has no supported mapping to the weak seed
 * signal `markov_gen`.
 *
 * ⚠️ #1041 — THE DEGRADE MUST CARRY ITS METADATA WITH IT, and that is why
 * `tieredObservationEvidence()` below (not the review gate) owns the decision.
 *
 * The gate CANNOT be taught to key on `observation.signal`: a LEGITIMATE deterministic
 * tier-1 graph observation is stored with the SAME seed signal (`markov_gen`) and carries
 * its tier-1-ness in `tier` + `metadata` only, so a degraded observation and a legitimate
 * one are byte-identical in that field. PR #1045 tried exactly that — make
 * `clearsTier1GraphEvidence()` return false whenever `isSeedObservation(observation)` — and
 * broke the pinned deterministic-tier-1 routing invariants in
 * src/lib/brand-classification.test.ts and
 * test/audits/brand-discovery-tier-mutual-exclusion.audit.test.ts. Do not re-attempt it.
 *
 * This site is the only one that knows which case it is in, because it is the code
 * performing the degrade — so on the degrade path ONLY the raw graph claim is moved out of
 * the keys the gate reads (see `tieredObservationEvidence()`). Every other path passes its
 * metadata through untouched.
 */
function graphSignalForTieredObservation(obs: { tier: 0 | 1 | 2 | 4; metadata: Record<string, unknown> }): DiscoverSignal {
	if (obs.tier !== 1) return 'markov_gen';
	const raw = typeof obs.metadata.signalType === 'string' ? obs.metadata.signalType.trim().toLowerCase() : '';
	return TIER1_GRAPH_SIGNAL_MAP[raw] ?? 'markov_gen';
}

/**
 * Move a tier-1 graph claim under `degradedGraphSignal`: retained for provenance in the
 * candidate's `sources` metadata, but no longer readable by `clearsTier1GraphEvidence()`.
 */
function withDegradedGraphClaim(metadata: Record<string, unknown>): Record<string, unknown> {
	const kept: Record<string, unknown> = {};
	const degraded: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(metadata)) {
		if (TIER1_GRAPH_CLAIM_KEYS.has(key)) degraded[key] = value;
		else kept[key] = value;
	}
	if (Object.keys(degraded).length === 0) return kept;
	return { ...kept, degradedGraphSignal: degraded };
}

/**
 * Resolve the aggregator signal AND the evidence metadata for one tiered observation.
 * Both come from here because they are a single decision: a tier-1 graph observation that
 * degrades to the weak seed signal must not keep asserting the graph specificity that the
 * review gate reads, or the degrade is inert (#1041). See the WHY note on
 * `graphSignalForTieredObservation()` above. Exported for unit tests.
 */
export function tieredObservationEvidence(obs: { tier: 0 | 1 | 2 | 4; metadata: Record<string, unknown> }): {
	signal: DiscoverSignal;
	metadata: Record<string, unknown>;
} {
	const signal = graphSignalForTieredObservation(obs);
	// Only a DEGRADED tier-1 graph observation loses its claim. Tier 0/2/4 observations
	// (which are `markov_gen` by construction) and successfully mapped tier-1 signals keep
	// their metadata exactly as the producer sent it.
	if (obs.tier !== 1 || signal !== 'markov_gen') return { signal, metadata: obs.metadata };
	return { signal, metadata: withDegradedGraphClaim(obs.metadata) };
}

function buildEvidenceObservations(entry: CandidateAggregator): BrandEvidenceObservation[] {
	return Array.from(entry.perSignalConfidence.entries()).map(([signal, confidence]) => {
		const source = entry.sources[signal];
		const metadata =
			typeof source === 'object' && source !== null && !Array.isArray(source) ? (source as Record<string, unknown>) : undefined;
		const tier = tierFromSource(source);
		const specificityScore = specificityFromSource(source);
		return {
			signal,
			confidence,
			...(metadata ? { metadata } : {}),
			...(tier !== undefined ? { tier } : {}),
			...(specificityScore !== undefined ? { specificityScore } : {}),
		};
	}) satisfies BrandEvidenceObservation[];
}

// Infrastructure-provider allowlist + match helpers live in a shared module so
// the dmarc-rua miner can consume the same source of truth. Re-exported here
// so existing test imports (test/audits/infrastructure-providers.audit.test.ts)
// keep working.
export { INFRASTRUCTURE_PROVIDERS, registeredApex, isInfrastructureProvider } from '../tenants/discovery/infrastructure-providers';
import { isInfrastructureProvider } from '../tenants/discovery/infrastructure-providers';

function extractActiveLookalikeDomains(result: CheckResult): string[] {
	const out = new Set<string>();
	for (const finding of result.findings) {
		const domain = finding.metadata?.lookalikeDomain;
		if (typeof domain === 'string' && domain.length > 0) out.add(domain);
	}
	return Array.from(out).sort();
}

/**
 * Orchestrate brand-domain discovery across the four phase-4 signals.
 *
 * Programmer-error throws (invalid seed domain) propagate from the underlying
 * modules. All other failure modes are surfaced as INCONCLUSIVE (#670)
 * findings or per-signal status metadata, never thrown.
 */
export async function discoverBrandDomains(
	seedDomain: string,
	options: DiscoverBrandDomainsOptions = {},
	deps?: DiscoverBrandDomainsDeps,
): Promise<CheckResult> {
	const d: DiscoverBrandDomainsDeps = { ...defaultDeps(), ...(deps ?? {}) };
	const now = options.now ?? Date.now;
	const discoveryStartedAtMs = now();
	// Minimum time that must remain before `options.deadlineMs` for the recursive-SAN
	// arm to run at all (else `skipped_deadline`). UNDOCUMENTED — value predates this
	// ticket (it arrived with the arm in #143 and carries no derivation); see #1190.
	// It is NOT derivable from the arm's own budget (`totalBudgetMs: 15_000` below), and
	// the cost of what runs after it (remaining signals, aggregation, RDAP enrichment) has
	// not been measured here, so the value is left unchanged. Known consequence: the
	// synchronous `discover_brand_domains` tool path sets a 24s deadline
	// (DISCOVER_BRAND_DOMAINS_SYNC_BUDGET_MS in src/handlers/tool-registry.ts), which is always
	// below this gate, so that path skips this arm with `skipped_deadline` whenever it would
	// otherwise run.
	const RECURSIVE_SAN_MIN_DEADLINE_HEADROOM_MS = 70_000;
	const deadlineRemainingMs = (): number | null => {
		if (typeof options.deadlineMs !== 'number' || !Number.isFinite(options.deadlineMs)) return null;
		return Math.max(0, options.deadlineMs - now());
	};
	const phaseTimings: BrandDiscoveryProgressEvent[] = [];
	const emitProgress = async (event: BrandDiscoveryProgressEvent): Promise<void> => {
		try {
			await options.onProgress?.(event);
		} catch {
			// Discovery telemetry is diagnostic only; never fail the audit because
			// a progress sink is unavailable or the step cache is missing.
		}
	};
	const startPhase = async (name: string, detail?: Record<string, unknown>): Promise<number> => {
		const startedAtMs = now();
		await emitProgress({
			name,
			status: 'started',
			startedAtMs,
			...(detail ? { detail } : {}),
		});
		return startedAtMs;
	};
	const finishPhase = async (
		name: string,
		status: string,
		startedAtMs: number,
		detail?: Record<string, unknown>,
	): Promise<BrandDiscoveryProgressEvent> => {
		const finishedAtMs = now();
		const event: BrandDiscoveryProgressEvent = {
			name,
			status,
			startedAtMs,
			finishedAtMs,
			elapsedMs: Math.max(0, finishedAtMs - startedAtMs),
			...(detail ? { detail } : {}),
		};
		phaseTimings.push(event);
		await emitProgress(event);
		return event;
	};
	const recordInstantPhase = async (name: string, status: string, detail?: Record<string, unknown>): Promise<void> => {
		const atMs = now();
		await finishPhase(name, status, atMs, detail);
	};
	const candidateBackedSignalProbes: Record<string, number> = {};
	let candidateBackedSignalBaselineProbes: Record<string, number> = {};
	let signalPlan: BrandDiscoverySignalPlan = { candidatesBySignal: {}, droppedBySignal: {}, priorityByDomain: {}, guardedByDomain: {} };

	// Tiered discovery state. Populated only when `discovery_mode === 'tiered'`.
	// In classic mode the entire tiered block is skipped and `tieredState` stays
	// null, so `discoveryPerformance.tiers` is omitted (strict BSL invariance).
	const discoveryMode: DiscoveryMode = options.discovery_mode ?? 'classic';
	interface TieredState {
		tier0Count: number;
		tier1Count: number;
		tier2Count: number;
		tier4Count: number;
		tier3Count: number;
		tier0Status: string;
		tier1Status: string;
		tier2Status: string;
		tier3FallbackTriggered: 0 | 1;
		tier1Freshness: Record<string, unknown> | null;
		tier1DegradedReason?: string;
		optOutsFiltered: number;
	}
	let tieredState: TieredState | null = null;
	// Recall-first default. `enforce` remains caller-selectable for benchmarked
	// runs, but reports must not implicitly prune candidate-backed probes.
	const plannerMode = options.planner_mode ?? 'observe';
	const recordCandidateSignalProbes = (signal: DiscoverSignal, candidates: string[]): string[] => {
		candidateBackedSignalProbes[signal] = candidates.length;
		return candidates;
	};
	const countPlannedCandidates = (candidatesBySignal: BrandDiscoverySignalPlan['candidatesBySignal']): Record<string, number> =>
		Object.fromEntries(Object.entries(candidatesBySignal).map(([signal, candidates]) => [signal, candidates.length]));
	const countDroppedCandidates = (droppedBySignal: BrandDiscoverySignalPlan['droppedBySignal']): Record<string, number> =>
		Object.fromEntries(Object.entries(droppedBySignal).map(([signal, dropped]) => [signal, dropped.length]));
	const buildDiscoveryPerformance = (): BrandDiscoveryPerformance => {
		const candidateSignalProbes = Object.values(candidateBackedSignalProbes).reduce((sum, count) => sum + count, 0);
		const baselineCandidateSignalProbes = Object.values(candidateBackedSignalBaselineProbes).reduce((sum, count) => sum + count, 0);
		const surfaced = phaseTimings.find((phase) => phase.name === 'aggregation')?.detail?.surfaced;
		const surfacedCandidates = typeof surfaced === 'number' ? surfaced : 0;
		const out: BrandDiscoveryPerformance = {
			elapsedMs: Math.max(0, now() - discoveryStartedAtMs),
			phases: phaseTimings.slice(),
			efficiency: {
				candidateSignalProbes,
				baselineCandidateSignalProbes,
				surfacedCandidates,
				probesPerSurfacedCandidate: candidateSignalProbes / Math.max(1, surfacedCandidates),
				probeReductionRatio: baselineCandidateSignalProbes > 0 ? 1 - candidateSignalProbes / baselineCandidateSignalProbes : 0,
				plannerMode,
			},
			planner: {
				mode: plannerMode,
				wouldProbeBySignal: countPlannedCandidates(signalPlan.candidatesBySignal),
				wouldDropBySignal: countDroppedCandidates(signalPlan.droppedBySignal),
			},
		};
		// BSL invariance: attach `tiers` ONLY when tiered mode populated state.
		// Classic mode leaves the key absent from the object entirely.
		if (tieredState) {
			out.tiers = {
				tier0Count: tieredState.tier0Count,
				tier1Count: tieredState.tier1Count,
				tier2Count: tieredState.tier2Count,
				tier3Count: tieredState.tier3Count,
				tier4Count: tieredState.tier4Count,
				tier0Status: tieredState.tier0Status,
				tier1Status: tieredState.tier1Status,
				tier2Status: tieredState.tier2Status,
				tier3FallbackTriggered: tieredState.tier3FallbackTriggered,
				tier1Freshness: tieredState.tier1Freshness,
				tier1DegradedReason: tieredState.tier1DegradedReason,
				optOutsFiltered: tieredState.optOutsFiltered,
			};
		}
		return out;
	};
	const runTrackedSignal = async <R>(
		name: DiscoverSignal,
		fn: () => Promise<R>,
		statusForValue: (value: R) => string,
		detailForValue?: (value: R) => Record<string, unknown>,
	): Promise<SignalOutcome<R>> => {
		const startedAtMs = now();
		const out = await runSignal(fn);
		if (out.ok) {
			await finishPhase(name, statusForValue(out.value), startedAtMs, detailForValue?.(out.value));
		} else {
			await finishPhase(name, 'failed', startedAtMs, { error: out.error });
		}
		return out;
	};
	// Thread the caller's signal into the dnsContext factory: every probe that
	// uses `dnsContext.query(...)` then inherits cancellation through Phase 2's
	// signal-forwarding contract. This is the choke-point that makes most of
	// the discovery fan-out abortable without per-probe code changes.
	const createDnsContext = d.createDnsContext ?? createDiscoveryDnsContext;
	const dnsContext: DiscoveryDnsContext = createDnsContext({ signal: options.signal });
	let dkimDnsContext: DiscoveryDnsContext | null = null;
	const getDkimDnsContext = (): DiscoveryDnsContext => {
		if (!dkimDnsContext) {
			dkimDnsContext = createDnsContext({ signal: options.signal, maxConcurrent: 4 });
		}
		return dkimDnsContext;
	};
	const signals = (options.signals && options.signals.length > 0 ? options.signals : ALL_SIGNALS).slice();
	const candidateDomains = options.candidate_domains ?? [];
	// Caller-asserted ownership: bypass the corroboration gate for these.
	// One signal hit is enough when the caller has already named the domain
	// — see the gate below. Unsolicited single-signal discoveries still get
	// dropped per LR-1/LR-2.
	const callerAssertedDomains = new Set(candidateDomains.map((dom) => dom.trim().toLowerCase().replace(/\.$/, '')));
	const dkimSelectors = options.dkim_selectors;
	const minConfidence =
		typeof options.min_confidence === 'number' ? Math.max(0, Math.min(1, options.min_confidence)) : DEFAULT_MIN_CONFIDENCE;

	const depth = options.depth ?? 'standard';
	const candidateUniverseStartedAtMs = await startPhase('candidate_universe', { depth });
	const markovCandidates = d.generateMarkovLookalikes(seedDomain, depth === 'deep' ? 60 : 20);
	let activeLookalikes: string[] = [];
	const preSignalStatus: Record<string, { status: SignalStatusValue; error?: string }> = {};
	if (depth === 'deep') {
		const activeStartedAtMs = await startPhase('active_lookalike');
		const activeOut = await runSignal<CheckResult>(() => d.checkLookalikes(seedDomain));
		if (activeOut.ok) {
			activeLookalikes = extractActiveLookalikeDomains(activeOut.value);
			preSignalStatus.active_lookalike = { status: activeOut.value.partial ? 'partial' : 'ok' };
			await finishPhase('active_lookalike', preSignalStatus.active_lookalike.status, activeStartedAtMs, {
				discovered: activeLookalikes.length,
			});
		} else {
			preSignalStatus.active_lookalike = { status: 'failed', error: activeOut.error };
			await finishPhase('active_lookalike', 'failed', activeStartedAtMs, { error: activeOut.error });
		}
	}
	const universe = buildBrandCandidateUniverse({
		seedDomain,
		candidateDomains,
		markovCandidates,
		activeLookalikes,
		brandAliases: options.brand_aliases,
		depth,
	});
	await finishPhase('candidate_universe', 'completed', candidateUniverseStartedAtMs, {
		seeded: universe.stats.seeded,
		dropped: universe.stats.dropped,
		sources: universe.stats.sources,
	});

	// Pre-validate seed via the SAN correlator's strict guard. correlateSans
	// throws on invalid input (programmer error) — we let that escape.
	// We don't want to call it just for validation when 'san' isn't requested,
	// so reuse `validateDomain` directly.
	const { validateDomain } = await import('../lib/sanitize');
	const v = validateDomain(seedDomain);
	if (!v.valid) {
		throw new Error(`Domain validation failed: ${v.error ?? 'invalid domain'}`);
	}

	interface Job {
		name: DiscoverSignal;
		run: () => Promise<void>;
	}
	const aggregator = new Map<string, CandidateAggregator>();

	for (const candidate of universe.candidates) {
		addCandidateSeed(aggregator, candidate.domain, candidate.sources, candidate.reasons);
	}
	// Generated candidates differ from run to run, so a known domain may be missing from this run's universe.
	const knownCandidates = (options.known_candidates ?? []).map(({ domain, signals: foundBy, unaskedRuns = 0 }) => ({
		unaskedRuns,
		domain: domain.trim().toLowerCase().replace(/\.$/, ''),
		foundBy: foundBy as DiscoverSignal[],
	}));
	const sweptKnownDomains = knownCandidates.filter(({ foundBy }) => foundBy.some((s) => SWEPT_SIGNALS.has(s))).map(({ domain }) => domain);
	const universeDomains = new Set(universe.candidates.map((candidate) => candidate.domain));
	for (const domain of sweptKnownDomains) {
		if (!universeDomains.has(domain)) addCandidateSeed(aggregator, domain, ['markov'], ['listed by an earlier run']);
	}

	// ---------------------------------------------------------------------
	// Tiered discovery (T7) — Tier 0/1/2 run BEFORE the legacy sweep (Tier 3).
	// Tier 3 only fires conditionally: very_stale freshness, Tier 1 returned
	// no candidates AND freshness != fresh, or caller_candidates not covered.
	// Classic mode skips the entire block (strict BSL invariance — public
	// default never flips).
	// ---------------------------------------------------------------------
	const seedNormForTiered = seedDomain.trim().toLowerCase().replace(/\.$/, '');
	const tieredObservations: Array<{
		candidate: string;
		tier: 0 | 1 | 2 | 4;
		source: string;
		confidence: number;
		metadata: Record<string, unknown>;
	}> = [];
	let runTier3 = true;
	if (discoveryMode === 'tiered') {
		tieredState = {
			tier0Count: 0,
			tier1Count: 0,
			tier2Count: 0,
			tier4Count: 0,
			tier3Count: 0,
			tier0Status: 'skipped',
			tier1Status: 'skipped',
			tier2Status: 'skipped',
			tier3FallbackTriggered: 0,
			tier1Freshness: null,
			optOutsFiltered: 0,
		};
		const tieredStartedAtMs = await startPhase('tiered_lookup');
		const tier0Started = now();
		const tier1Started = now();
		const tier2Started = now();
		const [tier0Settled, tier1Settled, tier2Settled] = await Promise.allSettled([
			d.tier0Lookup ? d.tier0Lookup(seedDomain) : Promise.resolve<Tier0Result>({ observations: [], status: 'skipped', optedOut: false }),
			d.tier1Lookup
				? d.tier1Lookup(seedDomain)
				: Promise.resolve<Tier1Result>({ observations: [], status: 'skipped', triggerTier3Fallback: false }),
			d.tier2Lookup ? d.tier2Lookup(seedDomain) : Promise.resolve<Tier2Result>({ observations: [], status: 'skipped' }),
		]);

		if (tier0Settled.status === 'fulfilled') {
			const r = tier0Settled.value;
			tieredState.tier0Status = r.status;
			for (const obs of r.observations) {
				tieredObservations.push({
					candidate: obs.candidate,
					tier: 0,
					source: obs.source,
					confidence: obs.confidence,
					metadata: { tier: 0, source: obs.source, tenantId: obs.tenantId, registeredAt: obs.registeredAt },
				});
			}
			await finishPhase('tier0_tenant', r.status, tier0Started, {
				observations: r.observations.length,
				optedOut: r.optedOut,
			});
		} else {
			tieredState.tier0Status = 'degraded';
			await finishPhase('tier0_tenant', 'failed', tier0Started, { error: String(tier0Settled.reason) });
		}

		if (tier1Settled.status === 'fulfilled') {
			const r = tier1Settled.value;
			tieredState.tier1Status = r.status;
			tieredState.tier1Freshness = (r.freshness as unknown as Record<string, unknown>) ?? null;
			// Precise token (config state, producer codes) goes to logs only; callers get a generic one.
			tieredState.tier1DegradedReason = clientSafeTier1Reason(r.degradedReason);
			if (r.degradedReason !== undefined) {
				logEvent({
					timestamp: new Date().toISOString(),
					severity: 'warn',
					tool: 'discover_brand_domains',
					domain: seedDomain,
					category: 'brand_discovery_tier1',
					result: r.status,
					details: { degradedReason: r.degradedReason },
				});
			}
			for (const obs of r.observations) {
				tieredObservations.push({
					candidate: obs.candidate,
					tier: 1,
					source: obs.source,
					confidence: obs.confidence,
					metadata: {
						tier: 1,
						source: obs.source,
						specificityScore: obs.specificityScore,
						signalType: obs.signalType,
						signalValue: obs.signalValue,
						numSharedSignals: obs.numSharedSignals,
						maxSpecificity: obs.maxSpecificity,
						signalTypes: obs.signalTypes,
					},
				});
			}
			await finishPhase('tier1_graph', r.status, tier1Started, {
				observations: r.observations.length,
				triggerTier3Fallback: r.triggerTier3Fallback,
				degradedReason: tieredState.tier1DegradedReason,
			});
		} else {
			tieredState.tier1Status = 'degraded';
			tieredState.tier1DegradedReason = 'lookup_rejected';
			await finishPhase('tier1_graph', 'failed', tier1Started, { error: String(tier1Settled.reason) });
		}

		if (tier2Settled.status === 'fulfilled') {
			const r = tier2Settled.value;
			tieredState.tier2Status = r.status;
			for (const obs of r.observations) {
				if (obs.tier === 2) {
					tieredObservations.push({
						candidate: obs.candidate,
						tier: 2,
						source: obs.source,
						confidence: obs.confidence,
						metadata: { tier: 2, source: obs.source, threatLevel: obs.threatLevel, capturedAt: obs.capturedAt },
					});
				} else {
					tieredObservations.push({
						candidate: obs.candidate,
						tier: 4,
						source: obs.source,
						confidence: obs.confidence,
						metadata: { tier: 4, source: obs.source, alertType: obs.alertType, transition: obs.transition },
					});
				}
			}
			await finishPhase('tier2_evidence', r.status, tier2Started, { observations: r.observations.length });
		} else {
			tieredState.tier2Status = 'degraded';
			await finishPhase('tier2_evidence', 'failed', tier2Started, { error: String(tier2Settled.reason) });
		}

		// Apply consumer-side opt-out filter to ALL surfaced tiered candidates.
		// 3rd defensive layer: even if both producer-side filters miss an
		// opted-out apex, bv-mcp redacts it here.
		if (d.fetchOptouts && tieredObservations.length > 0) {
			try {
				const candidatesToCheck = Array.from(new Set(tieredObservations.map((o) => o.candidate)));
				const optoutResult = await applyOptoutFilter(candidatesToCheck, d.fetchOptouts);
				const survivors = new Set(optoutResult.filtered.map((c) => c.trim().toLowerCase().replace(/\.$/, '')));
				const beforeLen = tieredObservations.length;
				let writeIdx = 0;
				for (let i = 0; i < tieredObservations.length; i++) {
					const norm = tieredObservations[i].candidate.trim().toLowerCase().replace(/\.$/, '');
					if (survivors.has(norm)) {
						tieredObservations[writeIdx++] = tieredObservations[i];
					}
				}
				tieredObservations.length = writeIdx;
				tieredState.optOutsFiltered = Math.max(beforeLen - writeIdx, optoutResult.redactedCount);
			} catch {
				// Fail-soft: filter unavailable → no redaction, no abort.
			}
		}

		// Land tiered observations in the aggregator BEFORE the Tier 3 decision,
		// so the signal sweep (if it runs) corroborates rather than duplicates.
		// Tenant-declared and declared/witnessed evidence stay caller-asserted.
		// Tier 1 graph candidates must clear the shared graph-quality review
		// gate instead of bypassing corroboration solely because the graph saw them.
		for (const obs of tieredObservations) {
			if (obs.tier === 0 || obs.tier === 2) {
				callerAssertedDomains.add(obs.candidate.trim().toLowerCase().replace(/\.$/, ''));
			}
			// Tier 1 graph observations preserve their supported signal type while
			// retaining graph provenance in metadata for the review gate. An
			// unmapped signal type degrades to the weak seed signal AND surrenders
			// its graph claim, so the degrade is not inert at the gate (#1041).
			const tieredEvidence = tieredObservationEvidence(obs);
			addObservation(aggregator, obs.candidate, tieredEvidence.signal, obs.confidence, {
				tier: obs.tier,
				source: obs.source,
				...tieredEvidence.metadata,
			});
		}

		// Tier counts (post-opt-out).
		for (const obs of tieredObservations) {
			if (obs.tier === 0) tieredState.tier0Count++;
			else if (obs.tier === 1) tieredState.tier1Count++;
			else if (obs.tier === 2) tieredState.tier2Count++;
			else if (obs.tier === 4) tieredState.tier4Count++;
		}

		const hasTieredSurfaceableOwnershipCandidate = (): boolean => {
			for (const entry of aggregator.values()) {
				if (isSubdomainOf(entry.domain, seedDomain)) continue;
				const observations = buildEvidenceObservations(entry);
				const hasTieredOwnershipObservation = observations.some(
					(observation) => observation.tier === 0 || observation.tier === 1 || observation.tier === 2,
				);
				if (!hasTieredOwnershipObservation) continue;
				if (clearsReviewGate(observations, { callerAsserted: callerAssertedDomains.has(entry.domain) })) return true;
			}
			return false;
		};

		// ---- Tier 3 decision ----
		// Run the legacy live sweep when the tiered pre-pass is stale, when it
		// did not produce at least one candidate that can clear the review
		// gate, or when caller-supplied candidates remain uncovered.
		const tier1FreshnessStaleness =
			tieredState.tier1Freshness && typeof tieredState.tier1Freshness.overallStaleness === 'string'
				? (tieredState.tier1Freshness.overallStaleness as string)
				: undefined;
		const tier1VeryStale = tier1FreshnessStaleness === 'very_stale';
		const coveredByTiers = new Set(tieredObservations.map((o) => o.candidate.trim().toLowerCase().replace(/\.$/, '')));
		coveredByTiers.add(seedNormForTiered);
		const callerNorm = candidateDomains.map((dom) => dom.trim().toLowerCase().replace(/\.$/, '')).filter((dom) => dom.length > 0);
		const uncoveredCaller = callerNorm.some((dom) => !coveredByTiers.has(dom));
		const tieredSurfaceable = hasTieredSurfaceableOwnershipCandidate();
		const shouldRunTier3 = tier1VeryStale || !tieredSurfaceable || uncoveredCaller;
		runTier3 = shouldRunTier3;
		tieredState.tier3FallbackTriggered = shouldRunTier3 ? 1 : 0;

		await finishPhase('tiered_lookup', 'completed', tieredStartedAtMs, {
			tier0Count: tieredState.tier0Count,
			tier1Count: tieredState.tier1Count,
			tier2Count: tieredState.tier2Count,
			tier4Count: tieredState.tier4Count,
			tier3FallbackTriggered: tieredState.tier3FallbackTriggered,
			tieredSurfaceable,
			optOutsFiltered: tieredState.optOutsFiltered,
		});
	}

	const signalStatus: Record<string, { status: SignalStatusValue; error?: string }> = { ...preSignalStatus };
	/** Per signal, the domains it gave no answer about. A signal without an entry is judged by its status. */
	const unansweredBySignal: Partial<Record<DiscoverSignal, readonly string[]>> = {};
	const gaveNoAnswer = (signal: DiscoverSignal, domain: string): boolean => {
		const status = signalStatus[signal]?.status;
		if (status === undefined || isGeneratedSeedSignal(signal)) return false;
		return unansweredBySignal[signal]?.includes(domain) ?? !ANSWERED_SIGNAL_STATUSES.has(status);
	};

	// Phase-5 ground-truth signals (app-links + bounty-scope). Their domains
	// land directly in the aggregator as confidence-1.0 observations and join
	// `callerAssertedDomains` so the corroboration gate bypasses them. They are
	// then *excluded* from `mergedCandidates` — the downstream signal sweep
	// skips probing them entirely, since brand-authored declarations need no
	// further proof. Previous attempt (commit 8df859a, reverted) added them via
	// `candidateDomains` instead, blowing the consumer's 300s cap on fan-out.
	const seedNorm = seedDomain.trim().toLowerCase().replace(/\.$/, '');
	const groundTruthBypass = new Set<string>();

	const appLinksStartedAtMs = await startPhase('app_links');
	const appLinksOut = await runSignal(() => d.detectAppLinks(seedDomain));
	if (appLinksOut.ok) {
		signalStatus.app_links = { status: appLinksOut.value.queryStatus };
		// Only the Android file names other domains. The Apple file failing costs no candidate.
		if (!appLinksOut.value.failedSources.includes('android_asset_links')) unansweredBySignal.app_links = [];
		for (const c of appLinksOut.value.coOwnedDomains) {
			if (!c.domain || c.domain === seedNorm) continue;
			addObservation(aggregator, c.domain, 'app_links', DEFAULT_SIGNAL_CONFIDENCE.app_links, c.evidence);
			callerAssertedDomains.add(c.domain);
			groundTruthBypass.add(c.domain);
		}
		await finishPhase('app_links', appLinksOut.value.queryStatus, appLinksStartedAtMs, {
			discovered: appLinksOut.value.coOwnedDomains.length,
		});
	} else {
		signalStatus.app_links = { status: 'failed', error: appLinksOut.error };
		await finishPhase('app_links', 'failed', appLinksStartedAtMs, { error: appLinksOut.error });
	}

	const bountyHandles = PHASE5_BOUNTY_HANDLES[seedNorm] ?? {};
	if (Object.keys(bountyHandles).length > 0) {
		const bountyStartedAtMs = await startPhase('bounty_scope', { handles: Object.keys(bountyHandles) });
		const bountyOut = await runSignal(() => detectBountyScope(seedDomain, { handles: bountyHandles }));
		if (bountyOut.ok) {
			const failedPlatforms = bountyOut.value.failedPlatforms;
			signalStatus.bounty_scope = {
				status: bountyOut.value.queryStatus,
				...(failedPlatforms.length > 0 ? { error: `failedPlatforms=${failedPlatforms.join(',')}` } : {}),
			};
			for (const c of bountyOut.value.coOwnedDomains) {
				if (!c.domain || c.domain === seedNorm) continue;
				addObservation(aggregator, c.domain, 'bounty_scope', DEFAULT_SIGNAL_CONFIDENCE.bounty_scope, c.evidence);
				callerAssertedDomains.add(c.domain);
				groundTruthBypass.add(c.domain);
			}
			await finishPhase('bounty_scope', bountyOut.value.queryStatus, bountyStartedAtMs, {
				discovered: bountyOut.value.coOwnedDomains.length,
				fetchedPlatforms: bountyOut.value.fetchedPlatforms,
				failedPlatforms,
				wildcardScopes: bountyOut.value.wildcardScopes.length,
				outOfScopeDomains: bountyOut.value.outOfScopeDomains.length,
			});
		} else {
			signalStatus.bounty_scope = { status: 'failed', error: bountyOut.error };
			await finishPhase('bounty_scope', 'failed', bountyStartedAtMs, { error: bountyOut.error });
		}
	} else {
		await recordInstantPhase('bounty_scope', 'skipped_no_handles');
	}

	// Universe candidates feed the signal sweep, MINUS the ground-truth
	// bypass set. Bypassed domains stay in the aggregator (already added
	// above) but are never sent to the existing 12 signal probes.
	// Known domains go first, so that no cap further down skips them.
	const knownFirst = (domains: readonly string[]): string[] =>
		Array.from(new Set([...sweptKnownDomains, ...domains])).filter((domain) => !groundTruthBypass.has(domain));
	const mergedCandidates = knownFirst([...universeDomains]);
	candidateBackedSignalBaselineProbes = Object.fromEntries(
		signals.filter((signal) => CANDIDATE_BACKED_SIGNALS.has(signal)).map((signal) => [signal, mergedCandidates.length]),
	);
	if (plannerMode !== 'off') {
		signalPlan = planBrandDiscoverySignals({
			depth,
			candidates: universe.candidates.filter((candidate) => !groundTruthBypass.has(candidate.domain)),
			signals,
			caps: options.planner_caps,
		});
	}
	const candidatesForSignal = (signal: DiscoverSignal): string[] => {
		if (plannerMode !== 'enforce') return mergedCandidates;
		return knownFirst(signalPlan.candidatesBySignal[signal] ?? mergedCandidates);
	};

	const jobs: Job[] = [];

	// Captured first-order SAN hits — fed into the second-order recursive pass below.
	let firstOrderSanCandidates: string[] = [];
	let firstOrderCertificateProvenance: readonly SanCertificateProvenance[] | undefined;
	let firstOrderCertificateProvenanceTruncated: boolean | undefined;
	// What the first-order SAN correlator actually asked (#1189): without it an
	// empty SAN result cannot be told apart from "crt.sh throttled, Certspotter
	// restricted / not consulted".
	let sanCoverage: CtCoverage | undefined;
	// Known certificate siblings that an incomplete first-order list leaves out. Their own certificates are asked instead.
	let unlistedKnownSans: string[] = [];
	/** Those of them that this run did not get to. */
	let unaskedKnownSans: string[] = [];

	if (signals.includes('san')) {
		jobs.push({
			name: 'san',
			run: async () => {
				const out = await runTrackedSignal<SanCorrelationResult>(
					'san',
					() =>
						d.correlateSans(seedDomain, {
							...(options.certstream ? { certstream: options.certstream } : {}),
							...(options.certstreamAuthToken ? { certstreamAuthToken: options.certstreamAuthToken } : {}),
							...(options.certspotterToken ? { certspotterToken: options.certspotterToken } : {}),
							...(options.cacheKv ? { cacheKv: options.cacheKv } : {}),
							timeoutMs: SAN_FIRST_ORDER_BUDGET_MS,
							signal: options.signal,
						}),
					sanSignalStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, certIds: value.certIds.length }),
				);
				if (!out.ok) {
					signalStatus.san = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.san = { status: sanSignalStatus(out.value) };
				if (!sanListIsComplete(out.value)) {
					const listed = new Set(out.value.coOwnedDomains);
					unlistedKnownSans = knownCandidates
						.filter(({ domain, foundBy }) => !listed.has(domain) && foundBy.some((s) => PRIMARY_DISCOVERY_SIGNALS.includes(s)))
						.sort((a, b) => b.unaskedRuns - a.unaskedRuns)
						.map(({ domain }) => domain);
					unansweredBySignal.san = unlistedKnownSans;
				}
				sanCoverage = out.value.coverage;
				firstOrderSanCandidates = out.value.coOwnedDomains.slice();
				firstOrderCertificateProvenance = out.value.certificateProvenance;
				firstOrderCertificateProvenanceTruncated = out.value.certificateProvenanceTruncated;
				for (const dom of out.value.coOwnedDomains) {
					addObservation(aggregator, dom, 'san', DEFAULT_SIGNAL_CONFIDENCE.san, {
						seed: out.value.seedDomain,
						certIds: out.value.certIds.slice(0, 5),
						...(firstOrderCertificateProvenance
							? {
									certificateProvenanceSummary: summarizeSanCandidateProvenance(
										dom,
										firstOrderCertificateProvenance,
										firstOrderCertificateProvenanceTruncated,
									),
								}
							: {}),
					});
				}
			},
		});
	}

	if (signals.includes('ns')) {
		jobs.push({
			name: 'ns',
			run: async () => {
				// D6.2 (2026-07-26 correctness-defects design §3.4) — NS becomes a
				// discovery signal, not only a confirmation signal. TLD variants of
				// the seed's own brand (the same generator check_shadow_domains
				// uses) are probed directly, additive to whatever candidates other
				// signals already proposed — so this signal can find an owned
				// domain no other signal happened to generate. Additive (unioned in
				// after candidatesForSignal), so these precision candidates are
				// never crowded out by planner caps competing with markov_gen noise
				// (D6.4).
				const brand = extractBrandName(seedDomain);
				const effectiveTld = getEffectiveTld(seedDomain);
				const tldVariantCandidates = brand && effectiveTld ? d.generateVariants(brand, effectiveTld, seedDomain) : [];
				const nsCandidates = recordCandidateSignalProbes(
					'ns',
					Array.from(new Set([...candidatesForSignal('ns'), ...tldVariantCandidates])),
				);
				const out = await runTrackedSignal<NsCorrelationResult>(
					'ns',
					() => d.correlateNs(seedDomain, { candidateDomains: nsCandidates, dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, probedCandidates: nsCandidates.length }),
				);
				if (!out.ok) {
					signalStatus.ns = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.ns = { status: out.value.queryStatus };
				unansweredBySignal.ns = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'ns', c.confidence, {
						sharedNs: c.sharedNs,
						nsConfidence: c.confidence,
						matchType: c.matchType,
					});
				}
			},
		});
	}

	if (signals.includes('dmarc_rua')) {
		jobs.push({
			name: 'dmarc_rua',
			run: async () => {
				const out = await runTrackedSignal<DmarcRuaResult>(
					'dmarc_rua',
					() => d.mineDmarcRua(seedDomain, { dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ ruaDomains: value.ruaDomains.length }),
				);
				if (!out.ok) {
					signalStatus.dmarc_rua = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.dmarc_rua = { status: out.value.queryStatus };
				unansweredBySignal.dmarc_rua = out.value.unansweredDomains;
				for (const r of out.value.ruaDomains) {
					if (r.classification !== 'related') continue;
					addObservation(aggregator, r.domain, 'dmarc_rua', r.confidence, {
						classification: r.classification,
						externalAuthorization: r.externalAuthorization,
					});
				}
			},
		});
	}

	if (signals.includes('dkim_key_reuse')) {
		jobs.push({
			name: 'dkim_key_reuse',
			run: async () => {
				const dkimCandidates = recordCandidateSignalProbes('dkim_key_reuse', candidatesForSignal('dkim_key_reuse'));
				const out = await runTrackedSignal<DkimKeyReuseResult>(
					'dkim_key_reuse',
					() =>
						d.detectDkimKeyReuse(seedDomain, dkimCandidates, {
							...(dkimSelectors ? { selectors: dkimSelectors } : {}),
							dnsContext: getDkimDnsContext(),
							maxCandidates: depth === 'deep' ? 40 : 30,
							candidateConcurrency: 4,
							totalBudgetMs: 25_000,
							signal: options.signal,
						}),
					(value) => value.queryStatus,
					(value) => ({
						discovered: value.coOwnedDomains.length,
						probedCandidates: value.probedCandidates ?? dkimCandidates.length,
						skippedCandidates: value.skippedCandidates ?? 0,
						budgetExceeded: value.budgetExceeded === true,
					}),
				);
				if (!out.ok) {
					signalStatus.dkim_key_reuse = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.dkim_key_reuse = { status: out.value.queryStatus };
				unansweredBySignal.dkim_key_reuse = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'dkim_key_reuse', c.confidence, {
						sharedSelectors: c.sharedSelectors,
						sharedKeys: c.sharedKeys,
					});
				}
			},
		});
	}

	if (signals.includes('http_redirect')) {
		jobs.push({
			name: 'http_redirect',
			run: async () => {
				const out = await runTrackedSignal<HttpRedirectResult>(
					'http_redirect',
					() => d.detectHttpRedirect(seedDomain, { candidateDomains: mergedCandidates, dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, probedCandidates: mergedCandidates.length }),
				);
				if (!out.ok) {
					signalStatus.http_redirect = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.http_redirect = { status: out.value.queryStatus };
				unansweredBySignal.http_redirect = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'http_redirect', c.confidence, c.evidence);
				}
			},
		});
	}

	if (signals.includes('mx_overlap')) {
		jobs.push({
			name: 'mx_overlap',
			run: async () => {
				const mxOverlapCandidates = recordCandidateSignalProbes('mx_overlap', candidatesForSignal('mx_overlap'));
				const out = await runTrackedSignal<MxOverlapResult>(
					'mx_overlap',
					() => d.detectMxOverlap(seedDomain, { candidateDomains: mxOverlapCandidates, dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, probedCandidates: mxOverlapCandidates.length }),
				);
				if (!out.ok) {
					signalStatus.mx_overlap = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.mx_overlap = { status: out.value.queryStatus };
				unansweredBySignal.mx_overlap = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'mx_overlap', c.confidence, c.evidence);
				}
			},
		});
	}

	if (signals.includes('txt_verification')) {
		jobs.push({
			name: 'txt_verification',
			run: async () => {
				const txtVerificationCandidates = recordCandidateSignalProbes('txt_verification', candidatesForSignal('txt_verification'));
				const out = await runTrackedSignal<TxtVerificationResult>(
					'txt_verification',
					() => d.detectSharedTxtVerifications(seedDomain, { candidateDomains: txtVerificationCandidates, dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, probedCandidates: txtVerificationCandidates.length }),
				);
				if (!out.ok) {
					signalStatus.txt_verification = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.txt_verification = { status: out.value.queryStatus };
				unansweredBySignal.txt_verification = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'txt_verification', c.confidence, {
						sharedTxtVerifications: c.sharedTxtVerifications,
					});
					const entry = aggregator.get(c.domain.trim().toLowerCase().replace(/\.$/, ''));
					if (entry) {
						entry.sharedTxtVerifications = Array.from(new Set([...entry.sharedTxtVerifications, ...c.sharedTxtVerifications])).sort();
					}
				}
			},
		});
	}

	if (signals.includes('mx_platform')) {
		jobs.push({
			name: 'mx_platform',
			run: async () => {
				const mxPlatformCandidates = recordCandidateSignalProbes('mx_platform', candidatesForSignal('mx_platform'));
				const out = await runTrackedSignal<MxPlatformResult>(
					'mx_platform',
					() => d.detectSharedMxPlatform(seedDomain, { candidateDomains: mxPlatformCandidates, dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, probedCandidates: mxPlatformCandidates.length }),
				);
				if (!out.ok) {
					signalStatus.mx_platform = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.mx_platform = { status: out.value.queryStatus };
				unansweredBySignal.mx_platform = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'mx_platform', c.confidence, {
						sharedMxPlatform: c.sharedMxPlatform,
					});
					const entry = aggregator.get(c.domain.trim().toLowerCase().replace(/\.$/, ''));
					if (entry) entry.sharedMxPlatform = c.sharedMxPlatform;
				}
			},
		});
	}

	if (signals.includes('spf_include')) {
		jobs.push({
			name: 'spf_include',
			run: async () => {
				const spfIncludeCandidates = recordCandidateSignalProbes('spf_include', candidatesForSignal('spf_include'));
				const out = await runTrackedSignal<SpfIncludeResult>(
					'spf_include',
					() => d.detectSpfInclude(seedDomain, { candidateDomains: spfIncludeCandidates, dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, probedCandidates: spfIncludeCandidates.length }),
				);
				if (!out.ok) {
					signalStatus.spf_include = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.spf_include = { status: out.value.queryStatus };
				unansweredBySignal.spf_include = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'spf_include', c.confidence, c.evidence);
				}
			},
		});
	}

	// Forward-discovery: walk the SEED's own SPF chain and surface every
	// different-apex include/redirect target as a same-organization candidate.
	// Unlike `spf_include` (corroboration-only — needs a candidate to probe),
	// this signal MINTS candidates straight from the seed's authoritative
	// mail policy — the path that unlocks consumer-brand families whose
	// regional ccTLD apexes appear only in the seed's `include:` chain.
	if (signals.includes('spf_include_seed')) {
		jobs.push({
			name: 'spf_include_seed',
			run: async () => {
				const out = await runTrackedSignal<SeedSpfWalkResult>(
					'spf_include_seed',
					() => d.extractSeedSpfIncludes(seedDomain, { dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ candidates: value.candidates.length }),
				);
				if (!out.ok) {
					signalStatus.spf_include_seed = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.spf_include_seed = { status: out.value.queryStatus };
				for (const c of out.value.candidates) {
					addObservation(aggregator, c.apex, 'spf_include_seed', c.confidence, {
						via: c.via,
						depth: c.depth,
					});
				}
			},
		});
	}

	if (signals.includes('cname_alignment')) {
		jobs.push({
			name: 'cname_alignment',
			run: async () => {
				const cnameAlignmentCandidates = recordCandidateSignalProbes('cname_alignment', candidatesForSignal('cname_alignment'));
				const out = await runTrackedSignal<CnameAlignmentResult>(
					'cname_alignment',
					() => d.detectCnameAlignment(seedDomain, { candidateDomains: cnameAlignmentCandidates, dnsContext }),
					(value) => value.queryStatus,
					(value) => ({ discovered: value.coOwnedDomains.length, probedCandidates: cnameAlignmentCandidates.length }),
				);
				if (!out.ok) {
					signalStatus.cname_alignment = { status: 'failed', error: out.error };
					return;
				}
				signalStatus.cname_alignment = { status: out.value.queryStatus };
				unansweredBySignal.cname_alignment = out.value.unansweredDomains;
				for (const c of out.value.coOwnedDomains) {
					addObservation(aggregator, c.domain, 'cname_alignment', c.confidence, c.evidence);
				}
			},
		});
	}

	if (!runTier3) {
		// Tiered mode decided Tier 3 (= the legacy sweep) isn't needed. Mark
		// every requested signal as `skipped_tiered` so the allFailed gate
		// below sees a known-good non-failure outcome, then skip the sweep.
		for (const s of signals) {
			signalStatus[s] ??= { status: 'skipped_tiered' };
		}
		await recordInstantPhase('signal_sweep', 'skipped_tiered', { reason: 'tier1_fresh_no_uncovered_caller' });
	} else {
		const signalSweepStartedAtMs = await startPhase('signal_sweep', {
			signals: jobs.map((job) => job.name),
			probedCandidates: mergedCandidates.length,
		});
		await Promise.allSettled(jobs.map((j) => j.run()));
		await finishPhase('signal_sweep', options.signal?.aborted ? 'partial' : 'completed', signalSweepStartedAtMs, {
			completedSignals: phaseTimings.filter((phase) => jobs.some((job) => job.name === phase.name)).map((phase) => phase.name),
		});
	}

	// Budget gate: if the consumer's AbortController has fired while jobs were
	// in flight, skip the recursive SAN expansion (the most expensive single
	// step, ~30s) and head straight to the aggregator pass with whatever we
	// already have. The consumer will flip the row to `failed` once we return.
	const recursiveSanCandidates = [...firstOrderSanCandidates, ...unlistedKnownSans];
	if (!runTier3) {
		// Tiered mode skipped the sweep entirely → nothing to do for san_recursive.
		signalStatus.san_recursive ??= { status: 'skipped_tiered' };
	} else if (options.signal?.aborted) {
		signalStatus.san_recursive ??= { status: 'skipped_aborted' };
		await recordInstantPhase('san_recursive', 'skipped_aborted');
	} else if (signals.includes('san_recursive') && recursiveSanCandidates.length > 0) {
		const remainingMs = deadlineRemainingMs();
		if (remainingMs !== null && remainingMs < RECURSIVE_SAN_MIN_DEADLINE_HEADROOM_MS) {
			unansweredBySignal.san_recursive = recursiveSanCandidates;
			unaskedKnownSans = unlistedKnownSans;
			signalStatus.san_recursive = { status: 'skipped_deadline' };
			await recordInstantPhase('san_recursive', 'skipped_deadline', {
				remainingMs,
				requiredHeadroomMs: RECURSIVE_SAN_MIN_DEADLINE_HEADROOM_MS,
				firstOrderCandidates: firstOrderSanCandidates.length,
			});
		} else {
			const recursiveOut = await runTrackedSignal<SanRecursiveResult>(
				'san_recursive',
				() =>
					d.correlateSansRecursive(seedDomain, recursiveSanCandidates, {
						...(unlistedKnownSans.length > 0 ? { askFirst: unlistedKnownSans } : {}),
						firstOrderCertificateProvenance,
						firstOrderCertificateProvenanceTruncated,
						certstream: options.certstream,
						certstreamAuthToken: options.certstreamAuthToken,
						...(options.certspotterToken ? { certspotterToken: options.certspotterToken } : {}),
						...(options.cacheKv ? { cacheKv: options.cacheKv } : {}),
						timeoutMs: SAN_RECURSIVE_BUDGET_MS,
						// Caps tightened (2026-05-19) to fit Cloudflare Worker CPU budget.
						// Each candidate triggers a fresh crt.sh fetch (~200KB-2MB JSON parse
						// for tier-1 brands), so 20 candidates × 8 concurrency was the single
						// largest CPU sink in the bulk-portfolio wedge. 10/4/15s keeps headroom for
						// the remaining 11 signal probes + RDAP enrichment.
						maxCandidates: 10,
						concurrency: 4,
						totalBudgetMs: SAN_RECURSIVE_BUDGET_MS,
						signal: options.signal,
					}),
				(value) => (value.queryStatus === 'budget_exceeded' ? 'partial' : value.queryStatus),
				(value) => ({
					probed: value.probed.length,
					crossConfirmed: value.crossConfirmed.length,
				}),
			);
			if (!recursiveOut.ok) {
				signalStatus.san_recursive = { status: 'failed', error: recursiveOut.error };
			} else {
				signalStatus.san_recursive =
					recursiveOut.value.queryStatus === 'budget_exceeded'
						? { status: 'partial', error: 'budget_exceeded' }
						: { status: recursiveOut.value.queryStatus };
				const unanswered = recursiveOut.value.unansweredDomains;
				unansweredBySignal.san_recursive = unanswered;
				const asked = recursiveOut.value.probed;
				unaskedKnownSans = unlistedKnownSans.filter((domain) => !asked.includes(domain));
				if (unanswered && unansweredBySignal.san) {
					unansweredBySignal.san = unlistedKnownSans.filter((domain) => unanswered.includes(domain));
				}
				for (const cc of recursiveOut.value.crossConfirmed) {
					if (unlistedKnownSans.includes(cc.candidate)) {
						// Its own certificates name the seed, so the two still share one that the first-order list left out.
						addObservation(aggregator, cc.candidate, 'san', DEFAULT_SIGNAL_CONFIDENCE.san, {
							seed: recursiveOut.value.seedDomain,
							certIds: cc.certIds,
						});
					}
					addObservation(aggregator, cc.candidate, 'san_recursive', DEFAULT_SIGNAL_CONFIDENCE.san_recursive, {
						seed: recursiveOut.value.seedDomain,
						certIds: cc.certIds,
						probedCount: recursiveOut.value.probed.length,
						...(cc.provenanceComparison ? { provenanceComparison: cc.provenanceComparison } : {}),
					});
				}
			}
		}
	} else if (signals.includes('san_recursive')) {
		// Requested but no first-order candidates to probe. If first-order SAN
		// itself failed, propagate failure (its preconditions blew up); else
		// record an empty-input skip for telemetry. The propagation keeps the
		// all-failed gate honest when every signal — including san — broke.
		if (signalStatus.san?.status === 'failed') {
			signalStatus.san_recursive = { status: 'failed', error: 'first_order_san_failed' };
			await recordInstantPhase('san_recursive', 'failed', { error: 'first_order_san_failed' });
		} else {
			signalStatus.san_recursive = { status: 'skipped_no_first_order' };
			await recordInstantPhase('san_recursive', 'skipped_no_first_order');
		}
	}

	// Did every requested signal blow up? If yes, this run measured NOTHING.
	//
	// It used to say so with `missingControl: true`, which asserts the opposite —
	// "we measured, and the control is absent" — while the finding's own title said
	// "could not complete" and its metadata carried `errorKind: 'dns_error'` (#670).
	// Same contradiction #662 removed from check_http_security's budget timeout.
	//
	// The shape below is `buildDnsErrorResult`'s, spelled out because that helper
	// takes a caught Error and this path has structured `signalStatus` worth
	// keeping: `checkStatus: 'error'` is what makes the scoring engine EXCLUDE the
	// category as inconclusive instead of zeroing it as a real absence, `passed:
	// false` because buildCheckResult would otherwise derive `true` from the
	// single-high-finding score, and `partial: true` keeps a transient all-signals
	// outage out of the 5-minute cache (handlers/tools.ts caches on `!r.partial`)
	// so the next call re-measures rather than replaying the failure.
	const allFailed = signals.length > 0 && signals.every((s) => signalCouldNotComplete(signalStatus[s]?.status));
	if (allFailed) {
		const unmeasured = buildCheckResult('brand_discovery', [
			createFinding(
				'brand_discovery',
				'Brand-domain discovery could not complete',
				'high',
				`All ${signals.length} requested signal(s) failed; see signalStatus metadata for details.`,
				{
					// The brand audit finds the discovery status through this flag; without it, it reads a failed sweep as a clean one.
					summary: true,
					inconclusive: true,
					confidence: 'heuristic',
					errorKind: 'dns_error',
					signalStatus,
					...(sanCoverage ? { sanCoverage } : {}),
					discoveryPerformance: buildDiscoveryPerformance(),
				},
			),
		]);
		return withVerdict({ ...unmeasured, score: 0, passed: false, checkStatus: 'error' as const, partial: true });
	}

	// Build candidate findings.
	const aggregationStartedAtMs = await startPhase('aggregation', { aggregatedTotal: aggregator.size });
	const candidateFindings: Finding[] = [];
	const dropCounts = {
		cap: universe.stats.dropped.cap,
		seedOrSubdomain: 0,
		infrastructureProvider: 0,
		corroborationGate: 0,
		belowConfidence: 0,
	};
	const surviving: Array<{
		domain: string;
		combined: number;
		signals: DiscoverSignal[];
		sources: Record<string, unknown>;
		candidateSeedSources: CandidateSeedSource[];
		candidateSeedReasons: string[];
		sharedTxtVerifications: string[];
		sharedMxPlatform: string | null;
		lookalikeScore: number;
		evidenceObservations: BrandEvidenceObservation[];
	}> = [];

	for (const entry of aggregator.values()) {
		// Drop the seed or its subdomains if they accidentally appear (e.g. self-referenced rua=).
		if (isSubdomainOf(entry.domain, seedDomain)) {
			dropCounts.seedOrSubdomain++;
			continue;
		}

		const perSignal = Array.from(entry.perSignalConfidence.entries());

		const signalKinds = perSignal.map(([k]) => k).sort() as DiscoverSignal[];
		const evidenceObservations = buildEvidenceObservations(entry);
		const lookalikeScore = round4(d.domainLabelSimilarity(seedDomain, entry.domain));
		entry.lookalikeScore = lookalikeScore;

		// Only suppress infrastructure providers when the *sole* signal is dmarc_rua
		// (RUA mailboxes are processors, not siblings). Other signals (san, ns,
		// dkim_key_reuse, http_redirect, ...) legitimately surface brand-owned
		// infra like outlook.com / azure.com / amazonaws.com.
		if (isInfrastructureProvider(entry.domain) && signalKinds.every((s) => s === 'dmarc_rua')) {
			dropCounts.infrastructureProvider++;
			continue;
		}

		// Corroboration Requirement: delegated to the shared evidence policy.
		// Clearing it lists the candidate; it does not say the brand owns it.
		if (!clearsReviewGate(evidenceObservations, { callerAsserted: callerAssertedDomains.has(entry.domain) })) {
			dropCounts.corroborationGate++;
			continue;
		}

		const scoredSignals = perSignal.filter(
			([signal]) => !isGeneratedSeedSignal(signal) || isTieredSyntheticObservation(signal, entry.sources[signal]),
		);
		const combined = round4(combineConfidences(scoredSignals.map(([, c]) => c)));
		if (combined < minConfidence) {
			dropCounts.belowConfidence++;
			continue;
		}

		surviving.push({
			domain: entry.domain,
			combined,
			signals: signalKinds,
			sources: entry.sources,
			candidateSeedSources: entry.candidateSeedSources.slice(),
			candidateSeedReasons: Array.from(new Set(entry.candidateSeedReasons)),
			sharedTxtVerifications: entry.sharedTxtVerifications.slice(),
			sharedMxPlatform: entry.sharedMxPlatform,
			lookalikeScore,
			evidenceObservations,
		});
	}

	surviving.sort((a, b) => b.combined - a.combined || a.domain.localeCompare(b.domain));

	for (const cand of surviving) {
		const severity: Severity = cand.combined >= AUTO_INCLUDE_THRESHOLD ? 'low' : 'info';
		const graphEvidence = graphEvidenceFromObservation(cand.evidenceObservations.find((observation) => observation.tier === 1));
		candidateFindings.push(
			createFinding(
				'brand_discovery',
				`Discovered candidate: ${cand.domain}`,
				severity,
				`Found via ${cand.signals.length} signal(s): ${cand.signals.join(', ')}; combined confidence ${cand.combined.toFixed(2)}.`,
				{
					candidate: cand.domain,
					signals: cand.signals,
					combinedConfidence: cand.combined,
					sources: cand.sources,
					candidateSeedSources: cand.candidateSeedSources,
					candidateSeedReasons: cand.candidateSeedReasons,
					sharedTxtVerifications: cand.sharedTxtVerifications,
					sharedMxPlatform: cand.sharedMxPlatform,
					lookalikeScore: cand.lookalikeScore,
					evidenceObservations: cand.evidenceObservations,
					...(graphEvidence ? { graphEvidence } : {}),
				},
			),
		);
	}
	await finishPhase('aggregation', 'completed', aggregationStartedAtMs, {
		surfaced: candidateFindings.length,
		dropped: dropCounts,
	});

	// Tier 3 count: in tiered mode, count surviving candidates that were NOT
	// surfaced by Tier 0/1/2. Identified by domain set membership.
	if (tieredState) {
		const tieredApex = new Set(tieredObservations.map((o) => o.candidate.trim().toLowerCase().replace(/\.$/, '')));
		let tier3Count = 0;
		for (const cand of surviving) {
			if (!tieredApex.has(cand.domain)) tier3Count++;
		}
		tieredState.tier3Count = tier3Count;
	}

	// D6.5 (2026-07-26 correctness-defects design) — name every degraded signal
	// in the human-readable summary text, so "1 candidate" is never read as
	// "this brand owns exactly one other domain" when a precision signal
	// (ns, http_redirect, ...) actually failed or ran out of budget.
	const DEGRADED_STATUSES = new Set(['partial', 'budget_exceeded', 'timeout', 'failed']);
	const degradedSignals = signals.filter((s) => DEGRADED_STATUSES.has(signalStatus[s]?.status ?? ''));
	const degradedNote =
		degradedSignals.length > 0 ? ` degraded=[${degradedSignals.map((s) => `${s}:${signalStatus[s]?.status}`).join(', ')}]` : '';

	// #734 — the subset of degraded signals that this category cannot do without.
	// Narrower than `degradedSignals` on purpose: a degraded *corroborating* signal
	// (ns, mx_overlap, ...) costs precision and is worth naming in the text, but a
	// degraded PRIMARY signal costs the answer itself and must stop the run being
	// scored. `signalCouldNotComplete` is reused rather than re-spelled so this and
	// the all-failed gate (#670) draw exactly the same line — `budget_exceeded` and
	// `partial` are NOT failures here, they are a smaller-but-real measurement.
	const degradedPrimarySignals = signals.filter(
		(s) => PRIMARY_DISCOVERY_SIGNALS.includes(s) && signalCouldNotComplete(signalStatus[s]?.status),
	);

	const listedDomains = new Set(surviving.map((cand) => cand.domain));
	const knownCandidateLookups: KnownCandidateLookup[] = knownCandidates
		.filter(({ domain }) => !listedDomains.has(domain))
		.map(({ domain, foundBy }) => {
			const unanswered = foundBy.filter((signal) => gaveNoAnswer(signal, domain));
			return { domain, unanswered, ...(unaskedKnownSans.includes(domain) ? { notAsked: true as const } : {}) };
		});

	// Always emit a summary finding so the formatter has something to print.
	const summary = createFinding(
		'brand_discovery',
		`Brand-domain discovery: ${candidateFindings.length} candidate(s) at confidence ≥ ${minConfidence}`,
		'info',
		`Seed=${seedDomain.trim().toLowerCase()} signals=[${signals.join(', ')}] aggregated_total=${aggregator.size} surfaced=${candidateFindings.length}${degradedNote}`,
		{
			summary: true,
			signals,
			signalStatus,
			// Additive (#1189): the CT sources the first-order SAN signal consulted.
			...(sanCoverage ? { sanCoverage } : {}),
			...(options.known_candidates ? { knownCandidateLookups } : {}),
			minConfidence,
			totalAggregated: aggregator.size,
			surfaced: candidateFindings.length,
			discoveryPerformance: buildDiscoveryPerformance(),
			candidateUniverse: {
				seeded: universe.stats.seeded,
				probed: mergedCandidates.length,
				surfaced: candidateFindings.length,
				dropped: dropCounts,
				sources: universe.stats.sources,
			},
			...(degradedPrimarySignals.length > 0
				? { inconclusive: true, errorKind: 'dns_error' as const, degradedPrimarySignals }
				: {}),
		},
	);

	const result = buildCheckResult('brand_discovery', [summary, ...candidateFindings]);

	// #734 — a sweep that lost a PRIMARY signal did not measure what this category
	// claims to measure, so it must be EXCLUDED from scoring rather than scored on
	// a partial view. #670 already does this for the all-signals-failed case; the
	// `.every()` there means a partial loss fell through to normal scoring, where
	// the score is derived from how many candidates surfaced — so a crippled sweep
	// outscored a healthy one. Measured 2026-08-21: `meta.com` with `san: error`
	// surfaced 1 of >=152 real apexes and returned passed:true/score:95, while a
	// healthy `facebook.com` sweep surfacing 27 returned passed:false/score:0.
	//
	// The candidate findings are deliberately RETAINED: whatever the surviving
	// signals found is still useful to a caller, and throwing it away would trade
	// one wrong answer for another. `checkStatus: 'error'` is what makes the
	// scoring engine skip the category; `partial: true` keeps a transient upstream
	// outage (crt.sh was returning 502/404 for hours when this was found) out of
	// the 5-minute cache so the next call re-measures instead of replaying it.
	if (degradedPrimarySignals.length > 0) {
		return withVerdict({ ...result, score: 0, passed: false, checkStatus: 'error' as const, partial: true });
	}

	return result;
}
