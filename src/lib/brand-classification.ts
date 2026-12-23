// SPDX-License-Identifier: BUSL-1.1
/**
 * Brand-audit classification module.
 *
 * Extracted from `scripts/brand-audit-brand-audit.spec.ts` so the bucketing logic
 * can be unit-tested independently from the live discovery/registrar I/O.
 *
 * A domain is owned (`consolidated` / `shadowIt`) only on evidence from the brand, from its own nameservers,
 * or from the tenant's declaration. `BRAND_PUBLISHED_SIGNALS` in `brand-evidence.ts` records which signals
 * those are and why the others are not. Anything else the scan sees sends the candidate to review.
 *
 * Rule order (first match wins):
 *   0. Tenant-declared (tier 0) → consolidated or shadowIt; only tier-4 evidence → impersonationSurface
 *   1. Subdomain of target → consolidated, 'Organizational Subdomain'
 *   2. App-link or bounty-scope declaration, or nameservers verified at their source → consolidated
 *   3. High-confidence dmarc_rua the brand authorised → consolidated
 *   4. Same normalized registrar family + ≥2 signals, one of them brand-published → consolidated
 *   4.5 The brand's SPF names the domain → vendor dependency, or shadowIt when it is the brand's own label
 *   4.55 Any other tie, in any number → indeterminate / manual_review
 *   4.6 Lookalike or combosquat with no tie at all → impersonation
 *   5. Registrar source is redacted/notfound → indeterminate
 *   6. High confidence + authorised dmarc_rua on a different registrar → vendor dependency or shadowIt
 *   7. Medium confidence → indeterminate
 *   8. Low confidence → impersonation
 */

import { sameRegistrarFamily } from './registrar-identity';
import {
	brandPublishedEvidence,
	clearsReviewGate,
	clearsTier1GraphEvidence,
	namedInBrandSpf,
	type BrandEvidenceObservation,
	type NameserverVerification,
} from './brand-evidence';
import type { BrandDiscoveryTier } from './brand-discovery-tiers';
import { extractBrandName } from './public-suffix';
import { combosquatMatch } from './domain-similarity';

/**
 * Buckets emitted by the classifier.
 *
 * - `consolidated`, `shadowIt`, `indeterminate`, `impersonation` — legacy
 *   Tier-3 classifier outputs, unchanged.
 * - `impersonationSurface` — Task 8 (brand-discovery first-principles). Emitted
 *   ONLY when all observations on a candidate carry `tier === 4` (and no
 *   higher-provenance tier). Mutually exclusive with the Owned buckets:
 *   a domain with any tier 0/1/2 obs routes to `consolidated`, never to
 *   `impersonationSurface`. The invariant is pinned by an audit test.
 */
export type Bucket = 'consolidated' | 'shadowIt' | 'indeterminate' | 'impersonation' | 'impersonationSurface';
export type ConfidenceTier = 'high' | 'medium' | 'low';
export type RegistrarSource = 'rdap' | 'whois' | 'redacted' | 'notfound' | 'lookup_failed' | 'unknown';
export type RelationshipType =
	| 'owned_primary'
	| 'owned_off_primary_registrar'
	| 'authorized_vendor_dependency'
	| 'manual_review'
	| 'impersonation_risk'
	| 'impersonation_surface';

export interface CandidateInput {
	domain: string;
	confidence: number;
	signals: string[];
	registrar: string;
	registrarIanaId?: string | null;
	registrarSource?: RegistrarSource;
	/** Registrant organization (from RDAP entities). null when redacted/unavailable. */
	registrant?: string | null;
	/**
	 * TXT verification tokens (e.g. `google-site-verification=...`, `MS=ms12345`)
	 * present on BOTH the candidate and the target. Sharing such a token is
	 * deterministic evidence that the same operator controls both zones — even
	 * when DNS / certs / DKIM are hosted disjointly (shopify, marketing SaaS).
	 * Empty/undefined → no shared TXT signal. A tie for review, not ownership proof.
	 */
	sharedTxtVerifications?: string[];
	/**
	 * Identifier for a mail platform when the candidate's MX RR set points at
	 * the same provider as the target (e.g. `google_workspace`, `m365`, `proofpoint`).
	 * null/undefined → no shared MX platform. A tie for review, not ownership proof.
	 */
	sharedMxPlatform?: string | null;
	/**
	 * Visual / string-similarity score against the target's effective domain
	 * label, in [0, 1]. Typosquat candidates have ≥0.85. Together with a
	 * registrar-family mismatch (and no shared infrastructure) this signals
	 * impersonation. Defaults to 0 (i.e. not a lookalike) when omitted.
	 */
	lookalikeScore?: number;
	/** True when the caller explicitly supplied this candidate for corroboration. */
	callerAsserted?: boolean;
	/** Optional normalized evidence observations: signal metadata, and the shared review-gate policy. */
	evidenceObservations?: BrandEvidenceObservation[];
	/** Result of checking the candidate's nameservers at their source. Set only when they were worth checking. */
	nameserverVerification?: NameserverVerification;
}

export interface TargetContext {
	domain: string;
	registrar: string;
	registrarFamily: string;
	registrarIanaId?: string | null;
	/** Target's registrant organization (for cross-reference matching). */
	registrant?: string | null;
}

export interface Classification {
	bucket: Bucket;
	confidenceTier: ConfidenceTier;
	relationshipType: RelationshipType;
	note?: string;
	reasons: string[];
	/**
	 * Brand-discovery tier (Task 8). Set only when the candidate routed via the
	 * tier-aware short-circuit (i.e. at least one observation carried a `tier`
	 * field). Unset for legacy Tier-3 / classic-mode classification — the
	 * field's absence is the byte-identical signal that the legacy path ran.
	 */
	tier?: BrandDiscoveryTier;
}

/**
 * Version of the ownership rules, stamped on every audit result. Raise it when a rule change can move a
 * domain between buckets without anything changing on the network: a watch then takes the new result as its
 * baseline instead of alerting on the rule change.
 */
export const CLASSIFICATION_RULE_VERSION = 2;

/** Signals that tie a candidate to the brand's infrastructure. They rule out impersonation; they do not prove ownership. */
const SHARED_INFRA_SIGNALS = new Set([
	'ns',
	'mx_overlap',
	'san',
	'san_recursive',
	'spf_include',
	'spf_include_seed',
	'txt_verification',
	'http_redirect',
	'dkim_key_reuse',
	'cname_alignment',
]);

/** Confidence threshold above which dmarc_rua alone is consolidation evidence. */
const DMARC_CONSOLIDATION_THRESHOLD = 0.85;

/** Confidence threshold above which a candidate without strong signals counts as shadowIt rather than indeterminate. */
const SHADOW_IT_CONFIDENCE_THRESHOLD = 0.7;

/** Confidence threshold above which a candidate without strong signals is indeterminate rather than impersonation. */
const INDETERMINATE_CONFIDENCE_THRESHOLD = 0.5;

/**
 * Lookalike-similarity threshold at which a candidate is plausibly a typosquat.
 * Combined with a registrar-family mismatch and no shared-infra evidence, this
 * tips a candidate into the impersonation bucket.
 */
const IMPERSONATION_LOOKALIKE_THRESHOLD = 0.85;

/**
 * Normalize a registrant organization string for cross-domain comparison.
 * Strips common corporate suffixes (`Inc.`, `Ltd`, `LLC`, `Corp.`, etc.),
 * punctuation, and lowercases. Returns null for empty/null input.
 */
export function normalizeRegistrant(raw: string | null | undefined): string | null {
	if (!raw) return null;
	const cleaned = raw
		.toLowerCase()
		.trim()
		.replace(/\b(inc|incorporated|llc|l\.l\.c\.|ltd|limited|corp|corporation|co|company|gmbh|s\.?a\.?|s\.?l\.?|sas|sarl|plc|ag|bv|nv|kk|ab|oy|as)\.?$/g, '')
		.replace(/[.,'"‘’“”]/g, '')
		.replace(/\s+/g, ' ')
		.trim();
	return cleaned || null;
}

const UNKNOWN_REGISTRAR_SENTINEL = /^Registrar (lookup failed|unavailable|redacted by registry|not found in registry)$/i;

// First match wins — keep this order. The corporate-domains registrar operates
// dozens of regional entities (US, Canada, UK, a Malaysian digital-brand-services
// arm, an Australian Pty Ltd, etc.) all sharing infra. Match the family, not each
// regional variant. A legacy regex used 'BrandAudit' as a placeholder family name —
// see the test for the production incident that surfaced this.
// Regression: a 2026-05 verification of regional-alpha.example.com /
// regional-beta.example.com / regional-gamma.example.com showed the AU subsidiary string
// slipping through and driving false-positive shadowIt findings.
// The WHOIS name patterns are neutral technical data — keep them as observed.
const REGISTRAR_FAMILIES: ReadonlyArray<readonly [RegExp, string]> = [
	[/markmonitor/, 'MarkMonitor'],
	[/com\s*laude|nom[ -]?iq/, 'Com Laude'],
	[/safenames/, 'SafeNames'],
	[/corporate\s*domains/, 'CorporateDomains'],
	[/corporation\s+service\s+company/, 'CorporateDomains'],
	[/csc\s+digital\s+brand\s+services?/, 'CorporateDomains'],
	[/(?:^|\b)csc\s+global(?:\b|$)/, 'CorporateDomains'],
	[/(?:^|\b)cscglobal\.com(?:\b|$)/, 'CorporateDomains'],
	[/cloudflare/, 'Cloudflare'],
	[/tucows/, 'Tucows'],
	[/godaddy/, 'GoDaddy'],
	[/namecheap/, 'Namecheap'],
	[/network solutions|networksolutions/, 'Network Solutions'],
	[/gandi/, 'Gandi'],
];

function isUnknownRegistrar(raw: string): boolean {
	return !raw || raw === 'Unknown' || UNKNOWN_REGISTRAR_SENTINEL.test(raw.trim());
}

export function normalizeRegistrar(raw: string): string {
	if (isUnknownRegistrar(raw)) return 'Unknown';
	const lower = raw.toLowerCase();
	for (const [pattern, family] of REGISTRAR_FAMILIES) {
		if (pattern.test(lower)) return family;
	}
	return raw.trim();
}

export function confidenceTier(c: number): ConfidenceTier {
	if (c >= 0.85) return 'high';
	if (c >= 0.5) return 'medium';
	return 'low';
}

export function isSubdomainOf(candidate: string, target: string): boolean {
	if (candidate === target) return true;
	return candidate.endsWith('.' + target);
}

/** Reason text for a nameserver check that did not prove ownership, or null when there is nothing to add. */
function nameserverReason(verification: NameserverVerification | undefined): string | null {
	if (verification?.status === 'unavailable') return 'the nameserver delegation could not be checked at its source';
	if (verification?.status === 'not_confirmed') return 'the nameserver delegation is not confirmed at its source';
	return null;
}

/**
 * Everything that ties the candidate to the brand without being ownership proof, in words. Empty when nothing does.
 */
function unprovenTies(c: CandidateInput, t: TargetContext): string[] {
	// `isShadowIt` below names the shared TXT tokens themselves when they are known.
	const namesTokens = (c.sharedTxtVerifications ?? []).length > 0;
	const ties = c.signals
		.filter((signal) => SHARED_INFRA_SIGNALS.has(signal) || signal === 'dmarc_rua')
		.filter((signal) => !(namesTokens && signal === 'txt_verification'))
		.map(signalLabel);
	const candidateRegistrant = normalizeRegistrant(c.registrant);
	if (candidateRegistrant && candidateRegistrant === normalizeRegistrant(t.registrant)) ties.push('registrant name match');
	const graph = (c.evidenceObservations ?? []).find((o) => o.tier === 1 && clearsTier1GraphEvidence(o));
	if (graph) ties.push('infrastructure graph match');
	return [...ties, ...isShadowIt(c)];
}

/** `note` and reason for a registrar lookup that gave no registrar, shared by the review rules. */
function registrarGap(source: RegistrarSource | undefined): { note: string; reason: string } | null {
	if (source === 'lookup_failed') return { note: 'needs_retry', reason: 'registrar lookup failed transiently — retry pending' };
	if (source === 'redacted' || source === 'notfound') return { note: source, reason: `registrar source: ${source}` };
	return null;
}

function hasSharedInfrastructureSignal(c: CandidateInput): boolean {
	return c.signals.some((signal) => SHARED_INFRA_SIGNALS.has(signal));
}

function isGeneratedSeedSignal(signal: string): boolean {
	return signal === 'markov_gen' || signal === 'active_lookalike';
}

function nonGeneratedSignals(signals: string[]): string[] {
	return signals.filter((signal) => !isGeneratedSeedSignal(signal));
}

function classification(
	bucket: Bucket,
	confidenceTier: ConfidenceTier,
	relationshipType: RelationshipType,
	reasons: string[],
	extra: Omit<Partial<Classification>, 'bucket' | 'confidenceTier' | 'relationshipType' | 'reasons'> = {},
): Classification {
	return { bucket, confidenceTier, relationshipType, reasons, ...extra };
}

function knownRegistrar(value: string): boolean {
	return normalizeRegistrar(value) !== 'Unknown';
}

function isOffPrimaryRegistrar(c: CandidateInput, t: TargetContext): boolean {
	if (!knownRegistrar(c.registrar) || !knownRegistrar(t.registrar)) return false;
	return !sameRegistrarFamily(
		{ name: c.registrar, ianaId: c.registrarIanaId },
		{ name: t.registrar, ianaId: t.registrarIanaId },
	);
}

function isExactBrandPortfolioDomain(candidateDomain: string, targetDomain: string): boolean {
	const candidateLabel = extractBrandName(candidateDomain)?.toLowerCase();
	const targetLabel = extractBrandName(targetDomain)?.toLowerCase();
	return !!candidateLabel && !!targetLabel && candidateLabel === targetLabel;
}

function realShadowItClassification(
	c: CandidateInput,
	t: TargetContext,
	tier: ConfidenceTier,
	reasons: string[],
	extra: Omit<Partial<Classification>, 'bucket' | 'confidenceTier' | 'relationshipType' | 'reasons'> = {},
): Classification | null {
	if (!isOffPrimaryRegistrar(c, t)) return null;
	reasons.push(`brand-owned domain on off-primary registrar (${normalizeRegistrar(c.registrar)})`);
	return classification('shadowIt', tier, 'owned_off_primary_registrar', reasons, extra);
}

function vendorDependency(tier: ConfidenceTier, reasons: string[]): Classification {
	return classification('indeterminate', tier, 'authorized_vendor_dependency', reasons);
}

/**
 * Cross-channel ties: the candidate sits on disjoint DNS/cert infrastructure but
 * shares a TXT verification token or a mail platform with the target. Both are
 * read from the candidate's own records, so they support `shadowIt` only next
 * to brand-published evidence and otherwise send the candidate to review.
 *
 * Returns the reason strings that drove the match (empty when no match).
 */
export function isShadowIt(c: CandidateInput): string[] {
	const reasons: string[] = [];
	const sharedTxt = c.sharedTxtVerifications ?? [];
	if (sharedTxt.length > 0) {
		reasons.push(`shared TXT verification token(s): ${sharedTxt.join(', ')}`);
	}
	if (c.sharedMxPlatform && !hasSharedInfrastructureSignal(c)) {
		const corroboratedBySignal = c.signals.some((signal) =>
			signal === 'dmarc_rua' ||
			signal === 'txt_verification' ||
			signal === 'ns' ||
			signal === 'san' ||
			signal === 'san_recursive' ||
			signal === 'dkim_key_reuse' ||
			signal === 'spf_include' ||
			signal === 'spf_include_seed' ||
			signal === 'cname_alignment' ||
			signal === 'http_redirect',
		);
		const corroboratedBySimilarity = (c.lookalikeScore ?? 0) >= IMPERSONATION_LOOKALIKE_THRESHOLD && c.signals.length >= 2;
		const corroboratedByCaller = c.callerAsserted === true;
		if (corroboratedBySignal || corroboratedBySimilarity || corroboratedByCaller) {
			reasons.push(`shared MX platform (${c.sharedMxPlatform})`);
			if (corroboratedByCaller) reasons.push('caller asserted candidate domain');
			if (corroboratedBySimilarity) reasons.push(`lookalike score ${(c.lookalikeScore ?? 0).toFixed(2)} corroborates shared MX platform`);
		}
	}
	return reasons;
}

/**
 * Pure impersonation predicate: candidate looks like a typosquat (string
 * similarity ≥ IMPERSONATION_LOOKALIKE_THRESHOLD), the registrar family does
 * NOT match the target's (rules out defensive registration), and there is no
 * shared-infrastructure evidence whatsoever. Caller must have already
 * eliminated the ownership and review branches.
 */
export function isImpersonation(c: CandidateInput, t: TargetContext): string[] {
	const score = c.lookalikeScore ?? 0;
	if (score < IMPERSONATION_LOOKALIKE_THRESHOLD) return [];

	// Registrar-family mismatch — same family signals defensive registration, not impersonation.
	const candFamily = normalizeRegistrar(c.registrar);
	const sameFamily = sameRegistrarFamily(
		{ name: c.registrar, ianaId: c.registrarIanaId },
		{ name: t.registrar, ianaId: t.registrarIanaId },
	);
	if (sameFamily) return [];

	// No shared cross-channel signal — those should have already routed to review;
	// belt-and-braces here so the predicate is callable in isolation.
	const sharedTxt = (c.sharedTxtVerifications ?? []).length > 0;
	const sharedMx = !!c.sharedMxPlatform;
	if (sharedTxt || sharedMx || hasSharedInfrastructureSignal(c)) return [];

	return [
		`lookalike score ${score.toFixed(2)} ≥ ${IMPERSONATION_LOOKALIKE_THRESHOLD}`,
		`registrar mismatch (candidate=${candFamily || 'Unknown'}, target=${t.registrarFamily || 'Unknown'})`,
		'no shared infrastructure signal',
	];
}

/**
 * Pure combosquat predicate: the candidate's registrable label embeds the
 * target's brand token as a bounded segment alongside another token
 * (`paypal-login.com`, `secure-microsoft.net`, `paypallogin.com`). Whole-label
 * edit distance scores these well below `IMPERSONATION_LOOKALIKE_THRESHOLD`, so
 * `isImpersonation` cannot see them — this is a distinct check on token
 * containment (`combosquatMatch`). Gated identically to impersonation: a
 * registrar-family match signals a defensive registration (not abuse), and any
 * shared-infrastructure / cross-channel signal should have routed to review
 * earlier. Caller must have eliminated the ownership and review branches first.
 */
export function isCombosquat(c: CandidateInput, t: TargetContext): string[] {
	const brandToken = extractBrandName(t.domain);
	const candidateLabel = extractBrandName(c.domain);
	if (!brandToken || !candidateLabel) return [];

	const match = combosquatMatch(brandToken, candidateLabel);
	if (!match) return [];

	// FP guard: a brand token beside a *generic* token (`apple-shop`, `apple-cz`)
	// is as often legitimate/defensive as abusive (cf. the thesis's 20-legit +
	// 22-defensive of 50 low-distance hits). Only assert impersonation when a
	// credential-phishing lure keyword corroborates intent; non-lure combos fall
	// through to the indeterminate / manual-review path. The lure set is the
	// tunable knob in `domain-similarity.ts`.
	if (!match.hasLureKeyword) return [];

	// Registrar-family match signals defensive registration, not impersonation.
	const sameFamily = sameRegistrarFamily(
		{ name: c.registrar, ianaId: c.registrarIanaId },
		{ name: t.registrar, ianaId: t.registrarIanaId },
	);
	if (sameFamily) return [];

	// Any shared cross-channel signal should have routed to review already;
	// belt-and-braces so the predicate is callable in isolation.
	const sharedTxt = (c.sharedTxtVerifications ?? []).length > 0;
	const sharedMx = !!c.sharedMxPlatform;
	if (sharedTxt || sharedMx || hasSharedInfrastructureSignal(c)) return [];

	const extra = match.extraTokens.map((tok) => `'${tok}'`).join(', ');
	return [
		`combosquat: label embeds brand token '${match.brandToken}' + ${extra} (${match.matchKind})`,
		'contains credential-phishing lure keyword',
		`registrar mismatch (candidate=${normalizeRegistrar(c.registrar) || 'Unknown'}, target=${t.registrarFamily || 'Unknown'})`,
	];
}

function signalLabel(s: string): string {
	switch (s) {
		case 'san':
			return 'SAN co-cert';
		case 'ns':
			return 'NS overlap';
		case 'dkim_key_reuse':
			return 'shared DKIM key';
		case 'http_redirect':
			return 'HTTP redirect to target';
		case 'spf_include':
			return 'SPF includes target policy';
		case 'spf_include_seed':
			return 'seed SPF delegates to candidate';
		case 'cname_alignment':
			return 'CNAME alignment';
		case 'san_recursive':
			return 'recursive SAN confirmation';
		case 'app_links':
			return 'brand app-link declaration';
		case 'bounty_scope':
			return 'brand-declared bug bounty scope';
		case 'dmarc_rua':
			return 'DMARC RUA reports to target';
		case 'mx_overlap':
			return 'MX overlap';
		case 'txt_verification':
			return 'shared TXT verification token';
		default:
			return s.toUpperCase().replace(/_/g, ' ');
	}
}

export function classifyCandidate(c: CandidateInput, t: TargetContext): Classification {
	const tier = confidenceTier(c.confidence);
	const reasons: string[] = [];

	// Task 8 — brand-discovery tier routing.
	//
	// When ANY observation carries a `tier` field, route by tier provenance
	// BEFORE the legacy classifier rules. Mutual-exclusion rule: Owned tiers
	// (0/2) beat the impersonation surface (4), so a candidate with both a
	// tier-2 dmarc_rua AND a tier-4 active_lookalike obs routes to
	// `consolidated`, never to `impersonationSurface`.
	//
	// If no observation carries a tier, this block is bypassed entirely and the
	// legacy Tier-3 rules below execute byte-identically — that's the invariant
	// the "no tier field" regression test pins.
	const observations = c.evidenceObservations ?? [];
	const anyTierTagged = observations.some((o) => o.tier !== undefined);
	if (anyTierTagged) {
		const tier0 = observations.find((o) => o.tier === 0);
		if (tier0) {
			reasons.push(`tier 0 (tenant-declared) via ${tier0.signal}`);
			return realShadowItClassification(c, t, tier, reasons, { tier: 0 }) ??
				classification('consolidated', tier, 'owned_primary', reasons, { tier: 0 });
		}
		// Tier 1 (infrastructure graph) is no route to ownership: it falls through to the rules below.
		const tier2 = observations.find((o) => o.tier === 2);
		if (tier2) {
			reasons.push(`tier 2 (declared/witnessed) via ${tier2.signal}`);
			return realShadowItClassification(c, t, tier, reasons, { tier: 2 }) ??
				classification('consolidated', tier, 'owned_primary', reasons, { tier: 2 });
		}
		const onlyTier4 = observations.every((o) => o.tier === 4);
		if (onlyTier4) {
			const sample = observations[0];
			reasons.push(`tier 4 (impersonation surface) via ${sample?.signal ?? 'unknown'}`);
			return classification('impersonationSurface', tier, 'impersonation_surface', reasons, { tier: 4 });
		}
		// Tier 1, tier 3-only or tier-3-with-tier-4: fall through to the rules below.
	}

	// Rule 1: Subdomain of target — DNS managed by parent zone, always organizational.
	if (isSubdomainOf(c.domain, t.domain)) {
		reasons.push('subdomain of target');
		return classification('consolidated', tier, 'owned_primary', reasons, { note: 'Organizational Subdomain' });
	}

	// Rule 2: The brand declares the domain, or its nameservers are verified at their source.
	const brandPublished = brandPublishedEvidence(c.signals, c.evidenceObservations);
	const proof = brandPublished.filter((signal) => signal !== 'dmarc_rua').map(signalLabel);
	if (c.nameserverVerification?.status === 'verified') {
		proof.push(`delegated to the brand's nameservers, which answer for it (${c.nameserverVerification.nameservers.join(', ')})`);
	}
	if (proof.length > 0) {
		reasons.push(...proof);
		if (isExactBrandPortfolioDomain(c.domain, t.domain)) {
			const realShadow = realShadowItClassification(c, t, tier, reasons);
			if (realShadow) return realShadow;
		}
		return classification('consolidated', tier, 'owned_primary', reasons);
	}

	// Rule 3: High-confidence DMARC RUA alone — seed receives DMARC reports for this domain.
	const authorisedReportAddress = brandPublished.includes('dmarc_rua');
	if (authorisedReportAddress && c.confidence >= DMARC_CONSOLIDATION_THRESHOLD) {
		reasons.push(signalLabel('dmarc_rua'));
		if (isExactBrandPortfolioDomain(c.domain, t.domain)) {
			const realShadow = realShadowItClassification(c, t, tier, reasons);
			if (realShadow) return realShadow;
		}
		if (isOffPrimaryRegistrar(c, t)) {
			reasons.push('authorized vendor dependency via external DMARC reporting');
			return vendorDependency(tier, reasons);
		}
		return classification('consolidated', tier, 'owned_primary', reasons);
	}

	const candFamily = normalizeRegistrar(c.registrar);

	const ties = unprovenTies(c, t);
	const gap = registrarGap(c.registrarSource);

	if (
		c.evidenceObservations &&
		(ties.length === 0 || authorisedReportAddress) &&
		!clearsReviewGate(c.evidenceObservations, { callerAsserted: c.callerAsserted })
	) {
		reasons.push('weak evidence did not clear ownership gate');
		return classification('indeterminate', tier, 'manual_review', reasons);
	}

	// Rule 4: Same normalized registrar family + ≥2 non-generated signals, one of them published by the brand.
	const exactBrandLabel = isExactBrandPortfolioDomain(c.domain, t.domain);
	const brandLabelInBrandSpf = exactBrandLabel && namedInBrandSpf(c.evidenceObservations);
	if (
		(authorisedReportAddress || brandLabelInBrandSpf) &&
		sameRegistrarFamily(
			{ name: c.registrar, ianaId: c.registrarIanaId },
			{ name: t.registrar, ianaId: t.registrarIanaId },
		) &&
		nonGeneratedSignals(c.signals).length >= 2
	) {
		reasons.push(`shared registrar family (${candFamily}) + ${nonGeneratedSignals(c.signals).length} corroborating signals`);
		return classification('consolidated', tier, 'owned_primary', reasons);
	}

	// Rule 4.5: The brand's SPF chain authorises the domain to send mail. That is a vendor, unless the
	// brand's own record names a domain with the brand's own label.
	if (c.confidence >= SHADOW_IT_CONFIDENCE_THRESHOLD && c.signals.includes('spf_include_seed')) {
		reasons.push(signalLabel('spf_include_seed'));
		if (brandLabelInBrandSpf) {
			const realShadow = realShadowItClassification(c, t, tier, reasons);
			if (realShadow) return realShadow;
		}
		reasons.push('authorized vendor dependency via seed SPF delegation');
		return vendorDependency(tier, reasons);
	}

	// Rule 4.55: Ties without proof. None of them comes from the brand, so no number of them makes the domain
	// owned, and none of them makes it impersonation. It goes to review with what was seen.
	const shadowReasons = isShadowIt(c);
	// A caller-supplied domain whose only tie is a shared mail platform stays listed as a vendor.
	const callerNamedMailVendor =
		c.callerAsserted === true &&
		!exactBrandLabel &&
		!!c.sharedMxPlatform &&
		!c.sharedTxtVerifications?.length &&
		ties.length === shadowReasons.length;
	if (ties.length > 0 && !authorisedReportAddress && !callerNamedMailVendor) {
		reasons.push(`seen: ${ties.join(', ')}; the brand side does not confirm ownership`);
		const checked = nameserverReason(c.nameserverVerification);
		if (checked) reasons.push(checked);
		if (gap) reasons.push(gap.reason);
		return classification('indeterminate', tier, 'manual_review', reasons, gap ? { note: gap.note } : {});
	}

	// Next to an authorised report address, a shared TXT token or mail platform supports `shadowIt`.
	if (shadowReasons.length > 0) {
		reasons.push(...shadowReasons);
		if (exactBrandLabel) {
			const realShadow = realShadowItClassification(c, t, tier, reasons);
			if (realShadow) return realShadow;
		}
		reasons.push('authorized vendor dependency via shared vendor control signal');
		return vendorDependency(tier, reasons);
	}

	// Rule 4.6: Impersonation — lookalike score ≥ threshold + registrar family
	// mismatch + no shared-infrastructure signal. Fires before Rules 5/7 so a
	// clearly typosquatted domain doesn't disappear into indeterminate when the
	// candidate's RDAP is redacted.
	const impersonationReasons = isImpersonation(c, t);
	if (impersonationReasons.length > 0) {
		reasons.push(...impersonationReasons);
		return classification('impersonation', tier, 'impersonation_risk', reasons);
	}

	// Rule 4.7: Combosquat — brand token embedded as a segment in a longer label
	// (`paypal-login.com`). Whole-label edit distance scores these below the
	// impersonation threshold, so Rule 4.6 misses them; detect via token
	// containment. Fires before Rule 5 so a combosquat with redacted RDAP still
	// surfaces as impersonation rather than vanishing into indeterminate.
	const combosquatReasons = isCombosquat(c, t);
	if (combosquatReasons.length > 0) {
		reasons.push(...combosquatReasons);
		return classification('impersonation', tier, 'impersonation_risk', reasons);
	}

	// Rule 5: Registrar source is redacted / notfound / lookup_failed → can't
	// determine ownership from this dimension. Bucket is `indeterminate` for all
	// three (downstream API stays a 4-value enum), but `note` differentiates so
	// the retry hook (Phase 2b) and human reviewers can act:
	//   - lookup_failed → transient; should retry before re-classifying
	//   - redacted     → registry policy hides registrar; ownership unverifiable
	//   - notfound     → registry has no record; usually expired / never registered
	if (gap) {
		reasons.push(gap.reason);
		return classification('indeterminate', tier, 'manual_review', reasons, { note: gap.note });
	}

	// Rule 6: High confidence + dmarc_rua-only on different registrar → genuine sprawl candidate.
	// (Third-party operating on behalf of the brand, or weak coincidence — flag for review.)
	if (authorisedReportAddress && c.confidence >= SHADOW_IT_CONFIDENCE_THRESHOLD) {
		reasons.push(`DMARC RUA on non-aligned registrar (${candFamily})`);
		if (isExactBrandPortfolioDomain(c.domain, t.domain)) {
			const realShadow = realShadowItClassification(c, t, tier, reasons);
			if (realShadow) return realShadow;
		}
		reasons.push('authorized vendor dependency via external DMARC reporting');
		return vendorDependency(tier, reasons);
	}

	// Rule 7: Medium confidence + no strong signals → indeterminate (not enough evidence either way).
	if (c.confidence >= INDETERMINATE_CONFIDENCE_THRESHOLD) {
		reasons.push('medium confidence, no strong infra signal');
		return classification('indeterminate', tier, 'manual_review', reasons);
	}

	// Rule 8: Low confidence + no strong signals → likely parked / unrelated / impersonation.
	//
	// PRECONDITION (#1037): only reachable when `c.confidence < INDETERMINATE_CONFIDENCE_THRESHOLD`
	// (0.5). At every caller's default `min_confidence` (also 0.5 — discover-brand-domains.ts's
	// DEFAULT_MIN_CONFIDENCE, brand-audit-pipeline.ts:1050's `?? 0.5`), the discoverer already drops
	// every candidate with `combined < minConfidence` before it reaches classifyCandidate(), so this
	// rule cannot fire under default configuration. It IS reachable: `min_confidence` is a public,
	// unclamped-below-0.5 (`z.number().min(0).max(1)`) parameter on discover_brand_domains,
	// brand_audit_single, and brand_audit_batch_start (src/schemas/tool-args.ts) — any caller that
	// explicitly lowers it below 0.5 lets [min_confidence, 0.5)-confidence candidates through to this
	// branch. See test/brand-classification.spec.ts for the pinned path.
	reasons.push('low confidence, no strong infra signal');
	return classification('impersonation', tier, 'impersonation_risk', reasons);
}
