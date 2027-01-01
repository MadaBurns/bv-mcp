// SPDX-License-Identifier: BUSL-1.1

/**
 * PER-CANDIDATE finding construction for the lookalike check — one module per
 * emitted Finding shape, extracted VERBATIM from `check-lookalikes.ts` (pure
 * split, no behaviour change). Run-level (summary / `scan_status`) findings
 * live in `lookalike-summary-findings.ts`.
 *
 * TASK 7B TWO-AXIS SPLIT (human-partner ruling, 2026-07-27).
 *
 * The lookalike tool reports on TWO independent axes, and every finding it
 * emits declares which one it belongs to via `metadata.findingAxis`:
 *
 *  - `'attribution'` — WHO owns the candidate. Governed by
 *    `classifyOwnership()` + `capAttributionSeverity()`: every non-
 *    `owned_by_seed` verdict is capped at `info` with neutral wording
 *    (D4's load-bearing safety property — the scanner never claims someone
 *    else's domain is the customer's, and never demands the customer act on
 *    a domain it does not control). UNCHANGED by this task.
 *
 *  - `'threat_observation'` — WHAT the candidate is doing. Carries the #264
 *    calibrated severity from `calibrateLookalikeSeverity()`. Task 7 computed
 *    that severity and then capped it away, which made `highCount`, the HIGH
 *    summary finding, and every sub-100 `lookalikes` category score
 *    unreachable — a live typosquat with active MX on a disposable provider
 *    scored 100/passed. These findings assert NOTHING about ownership (they
 *    say explicitly that ownership has not been established by this check) and demand no action ON that domain; only defensive
 *    options on the scanned organisation's own side are suggested.
 *
 *  - `'scan_status'` — the RUN itself, not any candidate: the "no active
 *    lookalike domains detected" notices and the timeout notice. Always
 *    `info`. Split out in fix round 1 (F2) because forcing these into
 *    `'threat_observation'` made the threat-axis invariants below unstateable.
 *
 * INVARIANTS (true of this module and its summary sibling, pinned by
 * `test/check-lookalikes.spec.ts`, and what Task 8's cross-cutting audit keys
 * on):
 *   1. every finding carries one of the three literals;
 *   2. every `'scan_status'` finding is `info`;
 *   3. no `'threat_observation'` finding carries `ownershipVerdict ===
 *      'owned_by_seed'` — a threat observation is never about a domain the
 *      scanned organisation owns;
 *   4. every `'threat_observation'` finding names the candidate it observed via
 *      `lookalikeDomain` (per candidate, INCLUDING the named-candidate recon CT
 *      corroboration) or `lookalikeDomains` (the aggregate summary). Bare
 *      `domain` metadata (scoped to the scanned domain, not a candidate) only
 *      ever appears on the demoted `'scan_status'` finding emitted when recon
 *      names no specific candidate — never on a `'threat_observation'` finding.
 *
 * The axis marker is STRUCTURAL, not prose: downstream consumers (and Task
 * 8's cross-cutting audit) key on the exact literals, never on wording.
 */

import type { BrandHeldReason } from './lookalike-attribution';
import {
	attributionConfidence,
	buildNonOwnedGateFinding,
	capAttributionSeverity,
	type OwnershipAssessment,
} from '../lib/ownership-attribution';
import type { Finding } from '../lib/scoring';
import { createFinding } from '../lib/scoring';
import type { LookalikeResult, WildcardProbeOutcome } from './lookalike-dns';
import { isLoweredByAge, type LookalikeSeverity, type LookalikeSignals } from './lookalike-severity';
import type { ParkingSignal, RegistrationLookupOutcome, WebPresenceReading } from './lookalike-enrichment';

export type LookalikeFindingAxis = 'attribution' | 'threat_observation' | 'scan_status';

/**
 * Human phrasing for a {@link BrandHeldReason} token. Internal enum values are
 * meaningless in a customer-facing report about a named organisation — the
 * same rule `UNKNOWN_REASON_PHRASES` exists for in `registration-state.ts`.
 *
 * WORDING CONSTRAINT: none of these may contain `missing`, `required`,
 * `not found`, or the `no <...> record` shape. `scoreIndicatesMissingControl()`
 * in the vendored scoring package matches finding TEXT, and a match on a
 * high-severity finding ZEROES the whole category score — the one way a
 * wording change in this file could move a number. Pinned by a boundary test.
 */
export const DEFENSIVE_REASON_PHRASES: Record<BrandHeldReason, string> = {
	'redirect-to-target': 'its web root redirects back to the scanned domain',
	'parked-ns': 'its nameservers are at a domain-parking provider',
	'no-mx': 'it carries no active mail service',
	'seed-platform-mail':
		'its mail is delivered to the same exchange the scanned domain uses, on a platform that does not offer self-service registration',
};

/**
 * The explicit unknown-age marker that travels beside `registrationDays` on
 * every per-candidate finding (#867). A bare `registrationDays: null` was read
 * downstream as "nothing notable" / "not excluded by the age filter"; these two
 * fields let a consumer tell "we could not measure" from "we measured nothing
 * notable". `ageUnknown` is `true` iff the age is `null`; `registrationLookup`
 * says why (`ok` iff the age is a number). A signals bag built without the
 * outcome (see `computeSameEntityCandidates`) is one where no lookup ran.
 */
export function registrationAgeMetadata(signals: LookalikeSignals): { ageUnknown: boolean; registrationLookup: RegistrationLookupOutcome } {
	return {
		ageUnknown: signals.registrationDays === null,
		registrationLookup: signals.registrationLookup ?? 'not_attempted',
	};
}

/**
 * #1202 — the web-reading evidence that travels beside `hasWebContent` on every
 * finding that carries it. A signals bag built without the tri-state (see
 * `computeSameEntityCandidates`) is one where nothing was folded in: absent
 * `webPresence` reads `none` when the boolean says so, else `unmeasured` —
 * never `content`, which would claim a probe answer nobody recorded.
 */
export function webPresenceMetadata(signals: LookalikeSignals): {
	webPresence: WebPresenceReading;
	parkingSignals: ParkingSignal[];
	wildcardProbe: WildcardProbeOutcome;
} {
	return {
		webPresence: signals.webPresence ?? (signals.hasWebContent ? 'unmeasured' : 'none'),
		parkingSignals: signals.parkingSignals ?? [],
		wildcardProbe: signals.wildcardProbe ?? 'not_probed',
	};
}

/** Display order and wording of the parking signals, shared by every prose site. */
const PARKING_SIGNAL_LABELS: ReadonlyArray<readonly [ParkingSignal, string]> = [
	['wildcard_a', 'wildcard DNS'],
	['parking_mx', 'parking MX'],
	['parking_ns', 'parking nameserver'],
];

/** e.g. `wildcard DNS / parking MX`; `parking infrastructure` when no signal is named. */
function describeParkingSignals(parkingSignals: readonly ParkingSignal[] = []): string {
	const labels = PARKING_SIGNAL_LABELS.filter(([signal]) => parkingSignals.includes(signal)).map(([, label]) => label);
	return labels.length > 0 ? labels.join(' / ') : 'parking infrastructure';
}

/**
 * #1202 — the web clause on the INFO-only attribution findings (owned-by-seed,
 * shared registrant org). Never "has web presence" for a parking page or an
 * unprobed or refused host. Info-only matters: the unmeasured wording names "no A record",
 * the `no … record` shape `scoreIndicatesMissingControl()` matches — harmless on
 * an `info` finding, which that gate never reads; do NOT reuse it on a threat
 * observation, which can be `high`.
 */
function webPresenceClause(hasA: boolean, web: Pick<LookalikeSignals, 'webPresence' | 'parkingSignals'> | undefined): string {
	if (web?.webPresence === 'parked') return ` Parked (${describeParkingSignals(web.parkingSignals)}).`;
	if (web?.webPresence === 'none') return ' Web presence not measured — probe refused.';
	if (web?.webPresence === 'unmeasured') {
		return hasA ? ' Web presence unmeasured (A record present, no completed web probe).' : ' Web presence unmeasured (no A record).';
	}
	return hasA ? ' Has web presence.' : '';
}

/**
 * Build a short human-readable list of corroborating signals for the finding
 * detail. Empty string when none apply (mail-infra-alone case).
 *
 * WORDING CONSTRAINT: this text lands on threat observations that can be
 * `high`, so it must avoid the `missing` / `required` / `not found` /
 * `no <...> record` shapes `scoreIndicatesMissingControl()` matches.
 */
export function describeCorroborators(signals: LookalikeSignals): string {
	const parts: string[] = [];
	if (signals.registrationDays !== null && signals.registrationDays < 90) {
		parts.push(`registered ${signals.registrationDays} day${signals.registrationDays === 1 ? '' : 's'} ago`);
	}
	if (signals.mxOnDisposable) parts.push('disposable MX provider');
	if (!signals.hasWebContent) parts.push('no reachable web content');
	if (signals.webPresence === 'parked') parts.push(`parked on ${describeParkingSignals(signals.parkingSignals)} infrastructure`);
	return parts.join(', ');
}

/**
 * AXIS 1 — the candidate is STRUCTURALLY owned by the seed (the customer's own
 * domain). Emitted instead of, never alongside, a threat observation: Task 7b
 * requirement 5 is that an `owned_by_seed` candidate gets no threat finding at
 * all, since the customer's own domain is not an impersonation threat to itself.
 *
 * `web` (#1202) is the candidate's web reading; owned candidates are never
 * HEAD-probed, so the caller supplies the DNS-only reading (`parked` or
 * `unmeasured`). Absent → the pre-#1202 wording.
 */
export function buildOwnedBySeedFinding(
	result: LookalikeResult,
	seedDomain: string,
	ownership: OwnershipAssessment,
	web?: Pick<LookalikeSignals, 'webPresence' | 'parkingSignals'>,
): Finding {
	return createFinding(
		'lookalikes',
		`Lookalike domain likely owned by same entity: ${result.domain}`,
		'info',
		`The domain ${result.domain} is owned by the same organisation as ${seedDomain} (${ownership.rationale}).${result.hasMX ? ' Has active mail infrastructure.' : ''}${webPresenceClause(result.hasA, web)}`,
		{
			lookalikeDomain: result.domain,
			hasA: result.hasA,
			hasMX: result.hasMX,
			ownershipVerdict: ownership.verdict,
			// #864 — name the signal and its strength so a consumer can tell a
			// strong seed-side NS match from the medium in-bailiwick conjunction,
			// and audit the exact records the latter rested on.
			ownershipStrength: ownership.strength,
			ownershipSignals: ownership.signals,
			attributionConfidence: attributionConfidence(ownership.verdict, '', true),
			...(ownership.evidence ? { ownershipEvidence: ownership.evidence } : {}),
			findingAxis: 'attribution' satisfies LookalikeFindingAxis,
		},
	);
}

/**
 * AXIS 1 — a REGISTERED-BUT-DARK candidate (#831): NS resolved, but the A/MX
 * probe measured no web and no mail infrastructure. Before this finding
 * existed, the capability gate dropped such candidates silently, so "held and
 * dark" (e.g. a defensive Azure-DNS registration like febreeze.com) rendered
 * identically to "unregistered" — opposite custody facts, same silence.
 *
 * Always `info` and never a threat observation: a domain with no
 * infrastructure is not impersonation-capable, so it must not move a score.
 * The ownership-attribution lane applies exactly as for active candidates —
 * the verdict (including `unmeasured` under a degraded comparison, #832)
 * travels in metadata and the rationale is quoted. Callers must NOT route a
 * candidate here when `probeDegraded` is set: an absence that was never
 * fetched is unknown, not dark.
 *
 * WORDING CONSTRAINT (same as `DEFENSIVE_REASON_PHRASES` above): no
 * `missing` / `required` / `not found` / `no <...> record` shapes —
 * `scoreIndicatesMissingControl()` matches finding TEXT.
 */
export function buildRegisteredDarkFinding(result: LookalikeResult, seedDomain: string, ownership: OwnershipAssessment): Finding {
	return createFinding(
		'lookalikes',
		`Registered, no active infrastructure: ${result.domain}`,
		'info',
		`The domain ${result.domain} is a confusable variant of ${seedDomain} and is registered (its nameservers resolve), but it carries neither web nor mail infrastructure — it is held and dark. Ownership evidence: ${ownership.rationale} A held-and-dark confusable can be a defensive registration by the brand or a third party's parked asset; it is reported for awareness and is not treated as impersonation-capable while it stays dark.`,
		{
			lookalikeDomain: result.domain,
			hasA: false,
			hasMX: false,
			registeredDark: true,
			ownershipVerdict: ownership.verdict,
			ownershipRationale: ownership.rationale,
			findingAxis: 'attribution' satisfies LookalikeFindingAxis,
		},
	);
}

/**
 * AXIS 1 — the registration record corroborates that this is the scanned
 * organisation's OWN defensive registration. Emitted INSTEAD of the neutral D4
 * gate template. The generic template now abstains on ownership (#1291);
 * this stronger wording additionally records the corroborated defensive shape.
 *
 * `brandHeld.registrarIanaId === null` (#949) marks the ENTERPRISE-GATED
 * NS-SET corroborator form: RDAP published no IANA registrar ID for either
 * domain (routine for `.uk` / `.nz` / `.dk` ccTLDs), so the wording must not
 * cite a registrar ID it doesn't have — it cites the shared, non-self-service
 * nameserver platform instead. A structural `third_party` verdict remains in
 * metadata; neither this annotation nor the generic gate verifies registrant
 * identity.
 *
 * SEVERITY IS `info`, EXACTLY AS {@link applyOwnershipGate} WOULD HAVE CAPPED
 * IT. This branch changes what the report SAYS, never what it SCORES:
 * `capAttributionSeverity()` caps every non-`owned_by_seed` attribution finding
 * at `info` regardless, so swapping the prose moves no penalty. Pinned by the
 * boundary test in `test/ownership-attribution.spec.ts`.
 */
export function buildBrandHeldFinding(
	result: LookalikeResult,
	seedDomain: string,
	ownership: OwnershipAssessment,
	brandHeld: {
		registrarIanaId: string | null;
		registrarName: string | null;
		reason: BrandHeldReason;
		sameEnterpriseGatedPlatform?: boolean;
	},
): Finding {
	const viaRegistrar = brandHeld.registrarIanaId !== null;
	const registrarLabel = brandHeld.registrarName
		? `${brandHeld.registrarName} (IANA ${brandHeld.registrarIanaId})`
		: `IANA registrar ${brandHeld.registrarIanaId}`;
	const title = viaRegistrar
		? `Confusable domain held at the same brand-protection registrar: ${result.domain}`
		: `Confusable domain on the same enterprise-gated nameserver platform: ${result.domain}`;
	const corroborationSentence = viaRegistrar
		? `the registry publishes the SAME brand-protection registrar for both (${registrarLabel})`
		: `both delegate entirely to nameservers on one DNS platform that does not offer self-service registration — a squatter cannot buy onto it, so this is a registrant-grade signal even though neither domain's registration record publishes an IANA registrar ID`;
	const notProofClause = viaRegistrar ? 'one such registrar serves many brands' : 'that platform serves many enterprise brands';
	return createFinding(
		'lookalikes',
		title,
		'info',
		`The domain ${result.domain} is a confusable variant of ${seedDomain}, and ${corroborationSentence}. Its infrastructure also has the shape of a defensive registration — ${DEFENSIVE_REASON_PHRASES[brandHeld.reason]}. This corroborates that ${result.domain} is held by the scanned organisation itself; it is not proof, since ${notProofClause}. The structural nameserver-set ownership check reached a separate conclusion: ${ownership.rationale} Confirm against your own domain portfolio before treating ${result.domain} as an outside party's.`,
		{
			lookalikeDomain: result.domain,
			hasA: result.hasA,
			hasMX: result.hasMX,
			brandHeldRegistration: true,
			...(viaRegistrar
				? { sharedRegistrarIanaId: brandHeld.registrarIanaId }
				: brandHeld.sameEnterpriseGatedPlatform
					? { sharedEnterpriseGatedNsSet: false, sameEnterpriseGatedPlatform: true }
					: { sharedEnterpriseGatedNsSet: true }),
			defensiveReason: brandHeld.reason,
			// Ruling A holds: neither corroborator form manufactures
			// `owned_by_seed`. The STRUCTURAL verdict travels unchanged.
			ownershipVerdict: ownership.verdict,
			ownershipRationale: ownership.rationale,
			findingAxis: 'attribution' satisfies LookalikeFindingAxis,
		},
	);
}

/**
 * AXIS 1 — the registrant-org observation REPLACES the neutral D4 gate
 * template for this candidate (it is strictly more informative), but it
 * is still an attribution statement capped at info.
 *
 * F2 (2026-07-27 fix round 2): a RDAP registrant-org match is DELIBERATELY NOT
 * fed into `classifyOwnership()` as an ownership signal — the org field is
 * self-declared and unverified by most registries, so it must never be able to
 * silently produce an `owned_by_seed` verdict. Every candidate reaching this
 * branch therefore still carries the STRUCTURAL verdict computed earlier
 * (`third_party` here), and the verdict travels on this finding too
 * (`ownershipVerdict` in metadata) per the same "verdict travels on EVERY
 * classified finding" invariant `check-shadow-domains.ts` states for its own
 * emission sites. The title/prose does not assert common ownership outright —
 * it states plainly that this is a registrant-organisation SIGNAL, distinct
 * from (and weaker than) the structural NS-based evidence, whose own finding is
 * quoted verbatim.
 */
export function buildSharedRegistrantOrgFinding(
	result: LookalikeResult,
	seedDomain: string,
	ownership: OwnershipAssessment,
	matchedOrg: string,
	/** #1202 — the candidate's web reading; absent → the pre-#1202 wording. */
	web?: Pick<LookalikeSignals, 'webPresence' | 'parkingSignals'>,
): Finding {
	return createFinding(
		'lookalikes',
		`Lookalike domain shares registrant organisation with scanned domain: ${result.domain}`,
		'info',
		`The domain ${result.domain} shares the same RDAP registrant organisation as ${seedDomain} ("${matchedOrg}"), which may indicate a defensive registration or regional presence by the same owner. This is a registrant-organisation signal, not structural ownership evidence — RDAP registrant fields are self-declared and not independently verified. Nameserver-based evidence: ${ownership.rationale}${result.hasMX ? ' Has active mail infrastructure.' : ''}${webPresenceClause(result.hasA, web)}`,
		{
			lookalikeDomain: result.domain,
			hasA: result.hasA,
			hasMX: result.hasMX,
			sharedRegistrantOrg: matchedOrg,
			ownershipVerdict: ownership.verdict,
			ownershipRationale: ownership.rationale,
			findingAxis: 'attribution' satisfies LookalikeFindingAxis,
		},
	);
}

/**
 * AXIS 1 — the UNGATED attribution finding for a candidate with no
 * registrar/registrant corroboration. Always routed through
 * {@link applyOwnershipGate} before emission: the ownership verdict caps its
 * severity, so a candidate with no ownership signal linking it to the scanned
 * organisation can never surface above info, regardless of how threatening its
 * raw infrastructure signals look. `attributionConfidence()` governs
 * WORDING/CONFIDENCE only — see {@link applyOwnershipGate}'s JSDoc.
 */
export function buildRawAttributionFinding(
	result: LookalikeResult,
	seedDomain: string,
	severity: LookalikeSeverity,
	signals: LookalikeSignals,
	corroboratorReasons: string,
): Finding {
	return result.hasMX
		? createFinding(
				'lookalikes',
				`Lookalike domain with mail infrastructure: ${result.domain}`,
				severity,
				`The domain ${result.domain} is registered with active mail servers (MX records), which could be used for phishing or email spoofing targeting ${seedDomain}.${corroboratorReasons ? ` Corroborating signals: ${corroboratorReasons}.` : ''}`,
				{
					lookalikeDomain: result.domain,
					hasA: result.hasA,
					hasMX: result.hasMX,
					registrationDays: signals.registrationDays,
					...registrationAgeMetadata(signals),
					mxOnDisposable: signals.mxOnDisposable,
					hasWebContent: signals.hasWebContent,
					...webPresenceMetadata(signals),
					findingAxis: 'attribution' satisfies LookalikeFindingAxis,
				},
			)
		: createFinding(
				'lookalikes',
				`Lookalike domain registered: ${result.domain}`,
				severity,
				`The domain ${result.domain} is registered (has web presence) but no mail infrastructure detected. It could still be used for phishing websites targeting ${seedDomain}.${corroboratorReasons ? ` Corroborating signals: ${corroboratorReasons}.` : ''}`,
				{
					lookalikeDomain: result.domain,
					hasA: result.hasA,
					hasMX: result.hasMX,
					registrationDays: signals.registrationDays,
					...registrationAgeMetadata(signals),
					mxOnDisposable: signals.mxOnDisposable,
					hasWebContent: signals.hasWebContent,
					...webPresenceMetadata(signals),
					findingAxis: 'attribution' satisfies LookalikeFindingAxis,
				},
			);
}

/**
 * AXIS 1 (attribution) ONLY — Task 7b. This caps what the report may CLAIM
 * about ownership; it does not and must not cap what the report may say was
 * OBSERVED. The observed-threat severity now travels on a separate finding
 * built by {@link buildThreatObservationFinding}, so capping here no longer
 * makes `highCount`, the HIGH summary finding, and every sub-100 `lookalikes`
 * category score unreachable (the defect the opus review found in Task 7).
 *
 * D4 severity ceiling for a lookalike finding, mirroring `applyOwnershipGate()`
 * in `check-shadow-domains.ts` — see that file's JSDoc for the full rationale;
 * this is the same pattern reused for a second tool so the two stay
 * consistent for downstream consumers. The neutral-wording sentence and
 * metadata shape live in `buildNonOwnedGateFinding()`
 * (`src/lib/ownership-attribution.ts`), shared with `check-shadow-domains.ts`
 * (fix round 2, F1) — the two tools had already drifted apart within this
 * slice when each hand-rolled its own copy.
 *
 * `owned_by_seed` findings pass through unclamped — `checkLookalikesCore`'s
 * main loop already emits its own dedicated "likely owned by same entity"
 * finding for that verdict before this function is ever reached, so in
 * practice every call here receives a non-owned verdict. The passthrough
 * branch exists anyway so the invariant is explicit and enforced at this
 * chokepoint rather than merely assumed by the caller.
 *
 * DEMOTE, NEVER DELETE (binding ruling): this returns a `Finding`, never
 * `null`/`undefined` — a real measurement (an active registration with
 * MX/A records) is never suppressed, only its severity capped and its
 * wording made neutral. `attributionConfidence()` governs WORDING/CONFIDENCE
 * ONLY; it can never move the ceiling, which `capAttributionSeverity()`
 * derives from `ownership.verdict` alone.
 */
export function applyOwnershipGate(finding: Finding, ownership: OwnershipAssessment, brand: string, corroborated: boolean): Finding {
	const ceiling = capAttributionSeverity(ownership.verdict);
	if (ceiling === 'unbounded') return finding;

	// `calibrateLookalikeSeverity()` never returns `'info'`, so unlike
	// `check-shadow-domains.ts` there is no local info-severity branch here —
	// every candidate reaching this point goes through the shared non-owned
	// rewrite. `postureNoun` MUST match `check-shadow-domains.ts`'s value
	// byte-for-byte (parity pinned by `test/ownership-attribution.spec.ts`).
	return buildNonOwnedGateFinding(finding, ownership, brand, corroborated, ceiling, {
		category: 'lookalikes',
		domainMetadataKey: 'lookalikeDomain',
		postureNoun: 'DNS/mail posture',
	});
}

type BrandHeldRegistration = { registrarIanaId: string | null };

function describeMailInfrastructure(signals: LookalikeSignals, seedDomain: string): string {
	return signals.registrarDefaultMail
		? `mail records (MX) that are only the default mail servers that the registrar ${signals.registrarDefaultMail} publishes for its domains; mail forwarding can be switched on without any DNS change, so it is still listed as having mail records`
		: `active mail infrastructure (MX records), so it is capable of sending mail that resembles ${seedDomain}`;
}

/** Observations that do not count against the candidate, or that lowered its rating. */
function describeContext(signals: LookalikeSignals): string {
	const wildcard =
		signals.wildcardProbe === 'wildcard' && signals.webPresence !== 'parked'
			? ' Its zone answers for any subdomain, which ordinary web hosting also does, so that does not raise the rating.'
			: '';
	const age = isLoweredByAge(signals)
		? ` It was registered over two years ago (${signals.registrationDays} days) and the likeness could be chance, so it is rated lower.`
		: '';
	return wildcard + age;
}

/** The observed-infrastructure phrase plus any corroborator reasons. */
function describeObservedInfrastructure(signals: LookalikeSignals, seedDomain: string, corroboratorReasons: string): string {
	const infraPhrase = signals.hasMX
		? describeMailInfrastructure(signals, seedDomain)
		: 'web infrastructure (A records) and no active mail infrastructure';
	const observed = corroboratorReasons ? `${infraPhrase}; also observed: ${corroboratorReasons}` : infraPhrase;
	return observed;
}

// FIX ROUND 1 (F1): when the #263 correlation found a shared registrant-org
// string, it is RECORDED here — as an unverified observation — but it does
// NOT reduce the severity and does not suppress this finding. An org string
// anyone can type into a registrar form earns a sentence, not a discount.
function describeRegistrantNote(seedDomain: string, sharedRegistrantOrg: string | undefined): string {
	return sharedRegistrantOrg
		? ` Its RDAP registrant-organisation string matches the one published for ${seedDomain} ("${sharedRegistrantOrg}"); that field is self-declared, unverified by the registry, and frequently a shared privacy-service placeholder, so it is recorded but does not reduce what was observed here.`
		: '';
}

/** Attribution clause when the registration record corroborates the candidate as the seed's own defensive registration. */
function describeBrandHeldAttribution(seedDomain: string, brandHeld: BrandHeldRegistration): string {
	return brandHeld.registrarIanaId !== null
		? `the registry publishes the same brand-protection registrar for it as for ${seedDomain}, so it is most likely the scanned organisation's own defensive registration`
		: `it delegates to nameservers on the same DNS platform as ${seedDomain}, one that does not offer self-service registration, so it is most likely the scanned organisation's own defensive registration`;
}

function describeAttribution(
	candidateDomain: string,
	seedDomain: string,
	brandHeld: BrandHeldRegistration | undefined,
	seedInfra: boolean,
	labelCohort: boolean,
): string {
	if (brandHeld) return describeBrandHeldAttribution(seedDomain, brandHeld);
	if (seedInfra) {
		return `it resolves to the same web address set and mail hosts as ${seedDomain}, the shape of the scanned organisation's own brand-variant registration, though those records can be copied and ownership is not established`;
	}
	if (labelCohort) {
		return `it resolves to the same web address set as ${seedDomain} and shares identical nameservers and mail hosts with other exact-label variants of it, the shape of the scanned organisation's own brand-variant portfolio, though those records can be copied and ownership is not established`;
	}
	return `ownership of ${candidateDomain} has not been established by this check, this finding claims no control over it, and no change to it is requested`;
}

function describeRemediation(
	candidateDomain: string,
	seedDomain: string,
	brandHeld: BrandHeldRegistration | undefined,
	copyableMatch: boolean,
): string {
	if (brandHeld) {
		return `Because this looks like your own defensive registration, treat it as portfolio hygiene rather than a threat: confirm it against your domain portfolio, and keep it parked with mail explicitly disabled so it cannot be used to send. Do NOT report it for takedown without confirming ownership first.`;
	}
	if (copyableMatch) {
		return `Confirm ${candidateDomain} against your domain portfolio first. If it is yours, no action is needed beyond keeping its mail authentication aligned with ${seedDomain}. If it is not, monitor it and report it to its registrar or a takedown provider. Do NOT block it at the gateway or report it for takedown before confirming ownership.`;
	}
	return `Confirm ownership of ${candidateDomain} before blocking mail or requesting takedown. Monitor while uncertain. If confirmed external and suspected of impersonation, block or quarantine its mail and report it to its registrar or a takedown provider.`;
}

function threatObservationMetadata(
	candidateDomain: string,
	signals: LookalikeSignals,
	ownership: OwnershipAssessment,
	sharedRegistrantOrg: string | undefined,
	brandHeld: BrandHeldRegistration | undefined,
) {
	return {
		...(brandHeld ? { brandHeldRegistration: true } : {}),
		lookalikeDomain: candidateDomain,
		hasA: signals.hasA,
		hasMX: signals.hasMX,
		registrationDays: signals.registrationDays,
		...registrationAgeMetadata(signals),
		mxOnDisposable: signals.mxOnDisposable,
		hasWebContent: signals.hasWebContent,
		...webPresenceMetadata(signals),
		...(signals.registrarDefaultMail ? { registrarDefaultMail: signals.registrarDefaultMail } : {}),
		...(isLoweredByAge(signals) ? { ratingLoweredBy: 'long_registered' } : {}),
		findingAxis: 'threat_observation' satisfies LookalikeFindingAxis,
		// The verdict travels on EVERY classified finding, threat axis
		// included, so a consumer can read "high observed threat, NOT owned by
		// the customer" off a single object rather than correlating two.
		ownershipVerdict: ownership.verdict,
		...(sharedRegistrantOrg ? { sharedRegistrantOrg } : {}),
	};
}

/**
 * AXIS 2 — build the observed-threat finding for a NON-OWNED candidate
 * (Task 7b). Carries the #264 calibrated severity verbatim; the attribution
 * finding built by {@link applyOwnershipGate} carries the `info` cap.
 *
 * WORDING CONTRACT (customer-facing, legal-sensitive — BlackVeil names real
 * third-party organisations in reports). The text:
 *  - states only what was OBSERVED (MX/A presence, registration recency,
 *    disposable MX, absent web content, parking infrastructure) — no claim of
 *    intent.
 *    "Impersonation-shaped" / "consistent with pre-phishing staging" is the
 *    ceiling; the words "malicious"/"attacker" are deliberately absent;
 *  - says EXPLICITLY that ownership has not been established by this check;
 *  - never uses "your", "shadow domain", or any ownership/control framing;
 *  - demands no action ON the observed domain. Only defensive options that
 *    need no access to it are offered; blocking and takedown require ownership
 *    confirmation first.
 *
 * Pinned by `test/check-lookalikes.spec.ts`'s Task 7b block, which asserts
 * both the positive wording and the banned-framing negatives on title AND
 * detail (a split surface — right severity, ownership-framed prose — is the
 * failure mode that bit Task 6's first review pass).
 */
export function buildThreatObservationFinding(
	candidateDomain: string,
	seedDomain: string,
	severity: LookalikeSeverity,
	signals: LookalikeSignals,
	ownership: OwnershipAssessment,
	corroboratorReasons: string,
	sharedRegistrantOrg: string | undefined,
	/**
	 * Set when `isBrandHeldRegistration` corroborated that the candidate is
	 * the scanned organisation's OWN defensive registration. Changes the
	 * closing REMEDIATION sentence only — the observation and its calibrated
	 * severity are emitted unchanged, per the F1 ruling that an attribution
	 * signal may annotate the threat axis but never switch it off or discount
	 * it. Telling a customer to report their own domain for takedown is not a
	 * severity question; it is simply wrong advice. `registrarIanaId: null`
	 * (#949) means the corroborator was the enterprise-gated NS-set leg, not a
	 * shared IANA registrar ID — wording must not claim an ID RDAP never
	 * published for either domain.
	 */
	brandHeld: { registrarIanaId: string | null } | undefined = undefined,
): Finding {
	const observed = describeObservedInfrastructure(signals, seedDomain, corroboratorReasons);
	const registrantNote = describeRegistrantNote(seedDomain, sharedRegistrantOrg);
	// The attribution clause and the closing remediation clause both assume the
	// candidate is an outside party's. When the registration record corroborates
	// that it is the scanned organisation's OWN defensive registration, both are
	// replaced — the observation itself and its calibrated severity are
	// untouched, so nothing here moves a score.
	// #974 — the same substitution when the candidate resolves to the seed's own
	// web address set AND mail hosts (`seed_infrastructure_match`). Those records
	// are copyable, so the observation and its severity stay; only the advice to
	// gateway-block and take down what may be the customer's own domain goes.
	// #974 reopened — and when it is one of 3+ exact-label TLD variants on the
	// seed's web address set and one identical nameserver and mail estate
	// (`seed_label_cohort`). Same posture: the advice changes, nothing else.
	const seedInfra = !brandHeld && ownership.signals.includes('seed_infrastructure_match');
	const labelCohort = !brandHeld && ownership.signals.includes('seed_label_cohort');
	const attributionClause = describeAttribution(candidateDomain, seedDomain, brandHeld, seedInfra, labelCohort);
	const remediationClause = describeRemediation(candidateDomain, seedDomain, brandHeld, seedInfra || labelCohort);
	return createFinding(
		'lookalikes',
		`Impersonation-shaped ${signals.hasMX ? 'infrastructure' : 'web infrastructure'} observed: ${candidateDomain}`,
		severity,
		`${candidateDomain} is a confusable variant of ${seedDomain} and was observed with ${observed}.${describeContext(signals)} This is an infrastructure observation only: ${attributionClause}.${registrantNote} ${remediationClause}`,
		threatObservationMetadata(candidateDomain, signals, ownership, sharedRegistrantOrg, brandHeld),
	);
}
