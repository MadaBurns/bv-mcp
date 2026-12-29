// SPDX-License-Identifier: BUSL-1.1

export type BrandEvidenceSignal =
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
	// Ground-truth Phase-5 signals — brand-authored declarations that bypass
	// the downstream signal sweep but still need a tier classification.
	| 'app_links'
	| 'bounty_scope';

/**
 * How much one observation counts towards LISTING a candidate for review (`clearsReviewGate`):
 *
 * - `strong`: the brand published it. Also ownership proof.
 * - `lead`: one is enough to list the candidate. Never ownership proof.
 * - `medium`: two are needed to list the candidate. Never ownership proof.
 * - `weak`: does not count.
 */
export type BrandEvidenceTier = 'strong' | 'lead' | 'medium' | 'weak';

export interface BrandEvidenceObservation {
	signal: BrandEvidenceSignal;
	confidence?: number;
	metadata?: Record<string, unknown>;
	/**
	 * Brand-discovery tier (0..4). Optional — populated by the tier-aware
	 * discovery pipeline (Task 8+). Tier 0/1/2 = owned-portfolio provenance,
	 * Tier 3 = legacy live signal sweep, Tier 4 = impersonation surface.
	 * See `src/lib/brand-discovery-tiers.ts` for the canonical assignment.
	 */
	tier?: 0 | 1 | 2 | 3 | 4;
	/**
	 * Specificity weight in [0, 1] from the signal-graph (`bv-infrastructure-graph`).
	 * Required for tier-1 observations to qualify as consolidated evidence
	 * (threshold ≥0.5). Undefined when the observation does not come from the
	 * signal-graph pipeline.
	 */
	specificityScore?: number;
}

export interface ReviewGateOptions {
	callerAsserted?: boolean;
}

/**
 * Outcome of checking a candidate's nameserver delegation where it is decided: at the parent zone and at
 * the brand's own nameservers. Produced by `src/lib/brand-nameserver-verification.ts`.
 *
 * - `verified`: the parent delegates the candidate to the brand's nameservers and at least one of them
 *   answers authoritatively for it.
 * - `not_confirmed`: the check ran and did not show that.
 * - `unavailable`: the check could not run or did not finish. Neither for nor against ownership.
 */
export type NameserverVerification =
	{ status: 'verified'; nameservers: string[] } | { status: 'not_confirmed' } | { status: 'unavailable' };

/**
 * Signals the brand itself publishes about another domain. The one definition of brand-side evidence,
 * shared by the ownership verdict and by the tenant portfolio import.
 *
 * - `app_links`: read from the app-association files on the brand's own site.
 * - `bounty_scope`: read from the brand's own bug-bounty programme scope.
 * - `dmarc_rua`: read from the brand's own DMARC record, but only when `isBrandAuthorisedReportAddress` accepts the observation.
 *
 * Why every other signal is left out, by where it is produced:
 *
 * - `dkim_key_reuse`, `http_redirect`, `spf_include`, `cname_alignment`, `txt_verification`: read from the
 *   candidate's own records or site. The brand has no part in publishing them.
 * - `ns`: both match types compare the candidate's own NS answers with the brand. It proves ownership only
 *   through `NameserverVerification`, never as a signal.
 * - `mx_overlap`, `mx_platform`: compare the MX records the candidate publishes with the brand's.
 * - `san`: certificate co-listing. Shared vendor and CDN certificates list unrelated customers together, and
 *   no list-size limit separates them from one owner (#1188, #1192).
 * - `san_recursive`: the same shared certificate can answer both lookups, so it adds nothing to `san`.
 * - `spf_include_seed`: published by the brand, but it authorises a mail sender, which is usually a vendor.
 *   `namedInBrandSpf` covers the one case where it names the brand's own label.
 * - Tier 1 (infrastructure graph): lists domains whose crawled records share a value with the brand. Every
 *   signal type in it, `dmarc_rua` included, is read from the candidate's records.
 */
export const BRAND_PUBLISHED_SIGNALS: ReadonlySet<string> = new Set<BrandEvidenceSignal>(['app_links', 'bounty_scope', 'dmarc_rua']);

/** Signals that list a candidate for review on their own. None of them is ownership proof. */
const LEAD_SIGNALS: ReadonlySet<BrandEvidenceSignal> = new Set([
	'dkim_key_reuse',
	'http_redirect',
	'txt_verification',
	'spf_include',
	'spf_include_seed',
	'cname_alignment',
	'san_recursive',
]);

/** `dmarc_rua` stays here for listing: a report address is often a processor, so it needs a second signal. */
const MEDIUM_SIGNALS: ReadonlySet<BrandEvidenceSignal> = new Set(['dmarc_rua', 'mx_overlap', 'san']);

const GENERATED_SEEDS: ReadonlySet<string> = new Set<BrandEvidenceSignal>(['markov_gen', 'active_lookalike']);

export function isGeneratedSeedSignal(signal: string): boolean {
	return GENERATED_SEEDS.has(signal);
}

const BROAD_MX_PLATFORMS = new Set([
	'm365',
	'microsoft_365',
	'office365',
	'office_365',
	'exchange_online',
	'google_workspace',
	'google',
	'gmail',
]);

function normalizedMetadataValue(metadata: Record<string, unknown> | undefined, key: string): string | null {
	const value = metadata?.[key];
	return typeof value === 'string' ? value.trim().toLowerCase() : null;
}

export function evidenceTier(signal: BrandEvidenceSignal, metadata?: Record<string, unknown>): BrandEvidenceTier {
	if (signal === 'mx_platform') {
		const sharedMxPlatform = normalizedMetadataValue(metadata, 'sharedMxPlatform');
		return sharedMxPlatform && BROAD_MX_PLATFORMS.has(sharedMxPlatform) ? 'weak' : 'medium';
	}
	if (signal === 'ns') {
		// The candidate's own NS answers all sit under the brand's apex: worth listing alone, unlike a plain
		// NS-set overlap, which can land on a shared provider. Neither match type is ownership proof.
		const matchType = normalizedMetadataValue(metadata, 'matchType');
		return matchType === 'in_bailiwick' ? 'lead' : 'medium';
	}
	if (signal === 'app_links' || signal === 'bounty_scope') return 'strong';
	if (LEAD_SIGNALS.has(signal)) return 'lead';
	if (MEDIUM_SIGNALS.has(signal)) return 'medium';
	return 'weak';
}

function isSeedObservation(observation: BrandEvidenceObservation): boolean {
	return isGeneratedSeedSignal(observation.signal);
}

/**
 * True when the brand's own DMARC record names this domain as a report address AND the domain publishes the
 * matching external-reporting record for the brand. The miner is the only producer of these fields. A
 * `dmarc_rua` observation from the infrastructure graph carries a tier and means only that both domains
 * share a report address, so it does not count.
 */
export function isBrandAuthorisedReportAddress(observation: BrandEvidenceObservation): boolean {
	return (
		observation.signal === 'dmarc_rua' &&
		observation.tier === undefined &&
		observation.metadata?.classification === 'related' &&
		observation.metadata?.externalAuthorization === 'confirmed'
	);
}

/** The brand-published signals that hold for one candidate. */
export function brandPublishedEvidence(
	signals: readonly string[],
	observations: readonly BrandEvidenceObservation[] | undefined,
): string[] {
	return signals.filter(
		(signal) =>
			BRAND_PUBLISHED_SIGNALS.has(signal) && (signal !== 'dmarc_rua' || (observations ?? []).some(isBrandAuthorisedReportAddress)),
	);
}

/** True when the brand's own SPF record, not one it includes, names the domain. */
export function namedInBrandSpf(observations: readonly BrandEvidenceObservation[] | undefined): boolean {
	return (observations ?? []).some((observation) => observation.signal === 'spf_include_seed' && observation.metadata?.depth === 1);
}

/**
 * Tier-1 observations only bypass the N-of-M review gate when their signal-graph
 * specificity meets this threshold. Below it (e.g. shared gmail MX), the
 * observation falls through to the legacy corroboration logic.
 */
const TIER_1_SPECIFICITY_THRESHOLD = 0.5;
const TIER_1_HIGH_SPECIFICITY_THRESHOLD = 0.8;

const DETERMINISTIC_GRAPH_SIGNAL_TYPES = new Set([
	'ns',
	'dkim_key_reuse',
	'spf_include',
	'txt_verification',
	'cname_alignment',
	'cert_fingerprint',
	'cert_san',
	'http_redirect',
	'dmarc_rua',
]);

function graphSignalTypes(metadata: Record<string, unknown> | undefined): string[] {
	const raw = metadata?.signalTypes;
	if (Array.isArray(raw)) return raw.filter((value): value is string => typeof value === 'string');
	const single = metadata?.signalType;
	return typeof single === 'string' ? [single] : [];
}

function graphSharedSignalCount(metadata: Record<string, unknown> | undefined): number {
	const raw = metadata?.numSharedSignals;
	return typeof raw === 'number' && Number.isFinite(raw) ? raw : 0;
}

/**
 * Lists a graph candidate for review. It is not ownership proof: see the tier 1 note on `BRAND_PUBLISHED_SIGNALS`.
 *
 * ⚠️ #1041 — this gate reads the graph CLAIM (`specificityScore`, `signalTypes` /
 * `signalType`, `numSharedSignals`) and must NOT be taught to read
 * `observation.signal`: a legitimate deterministic tier-1 graph observation is stored
 * under the seed signal `markov_gen` too, so it is byte-identical to a degraded one in
 * that field (PR #1045 keyed on it via `isSeedObservation()` and broke the pinned
 * deterministic-tier-1 routing). A degraded tier-1 observation arrives here with its
 * claim already withdrawn by `tieredObservationEvidence()` in
 * src/tools/discover-brand-domains.ts — the site that performs the degrade is the only
 * one that can tell the two states apart.
 */
export function clearsTier1GraphEvidence(observation: BrandEvidenceObservation): boolean {
	const specificityScore = observation.specificityScore ?? 0;
	if (specificityScore < TIER_1_SPECIFICITY_THRESHOLD) return false;
	const types = graphSignalTypes(observation.metadata);
	if (types.some((type) => DETERMINISTIC_GRAPH_SIGNAL_TYPES.has(type))) return true;
	const numSharedSignals = graphSharedSignalCount(observation.metadata);
	return numSharedSignals >= 2 && specificityScore >= TIER_1_HIGH_SPECIFICITY_THRESHOLD;
}

/**
 * Whether the evidence is enough to LIST a candidate. Clearing this gate never means the brand owns the
 * domain: discovery uses it to decide what to surface, and `classifyCandidate` decides ownership.
 */
export function clearsReviewGate(observations: BrandEvidenceObservation[], options: ReviewGateOptions = {}): boolean {
	const unique = new Map<BrandEvidenceSignal, BrandEvidenceObservation>();
	for (const observation of observations) {
		if (!unique.has(observation.signal)) unique.set(observation.signal, observation);
	}
	const distinct = Array.from(unique.values());
	if (distinct.length === 0) return false;

	// Tier-aware bypass (T6): Tier 0/1/2 observations carry enough source-side
	// confidence to short-circuit the N-of-M corroboration gate. Tier 3 (the
	// legacy live-signal sweep) falls through to the historic logic below.
	for (const observation of distinct) {
		const { tier } = observation;
		if (tier === 0) return true;
		if (tier === 2) return true;
		if (tier === 1 && clearsTier1GraphEvidence(observation)) {
			return true;
		}
	}

	if (options.callerAsserted === true) {
		return distinct.some((observation) => !isSeedObservation(observation));
	}

	const tiers = distinct.map((observation) => evidenceTier(observation.signal, observation.metadata));
	if (tiers.includes('strong') || tiers.includes('lead')) return true;
	const nonSeed = distinct.filter((observation) => !isSeedObservation(observation));
	const nonSeedTiers = nonSeed.map((observation) => evidenceTier(observation.signal, observation.metadata));
	if (nonSeedTiers.filter((tier) => tier === 'medium').length >= 2) return true;
	return false;
}
