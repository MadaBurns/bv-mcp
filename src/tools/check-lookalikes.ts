// SPDX-License-Identifier: BUSL-1.1
// bv-oversize-ok: checkLookalikesCore is one phase-ordered probe (Phase 0 seed NS/MX → Phase 1 NS existence → Phase 2 detail probe → ownership/findings); decompose it with the next functional change, behind characterization tests

/**
 * Lookalike domain detection tool.
 * Generates typosquat/lookalike domain permutations and checks for
 * active DNS registrations and mail infrastructure.
 * Standalone check — not included in scan_domain due to query volume.
 *
 * THIS FILE IS THE ORCHESTRATOR AND THE PUBLIC SURFACE. It sequences the
 * pipeline and owns nothing else; each stage lives in a sibling module, split
 * out of this file as a PURE EXTRACTION (no behaviour change):
 *
 *  - `lookalike-analysis.ts` / `markov-generator.ts` — candidate generation.
 *  - `lookalike-dns.ts` — NS-existence filtering, wildcard-parent detection,
 *    the adaptive-batching A/MX probe, and the two seed-side queries.
 *  - `lookalike-enrichment.ts` — the RDAP + HEAD corroborator probes.
 *  - `lookalike-attribution.ts` — the same-entity and brand-held predicates.
 *  - `lookalike-severity.ts` — the #264 severity matrix.
 *  - `lookalike-findings.ts` — the three-axis contract and the per-candidate
 *    Finding builders. READ ITS MODULE JSDOC before touching any emission
 *    site: it carries the four axis invariants `test/check-lookalikes.spec.ts`
 *    pins, including invariant 4 (every `threat_observation` names its subject
 *    via `lookalikeDomain`/`lookalikeDomains`).
 *  - `lookalike-summary-findings.ts` — the aggregate and `scan_status`
 *    Finding builders.
 *
 * Everything the tool exported before the split is still exported from HERE,
 * unchanged, so `src/package.ts`, `src/handlers/tools.ts`,
 * `discover-brand-domains.ts` and the test suite keep one import site.
 */

import { callReconScan, isReconHit } from '../lib/recon-binding';
import type { ReconBinding, BindingDegradationSink, ReconScanResult } from '../lib/recon-binding';
import type { CheckResult, Finding } from '../lib/scoring';
import { buildCheckResult, withVerdict } from '../lib/scoring';
import { attachMxOwnershipPredicateReporting } from '../lib/mx-ownership-predicate';
import {
	generateCognitiveLookalikes,
	generateCombosquats,
	generateLookalikes,
	generateTldVariants,
	generateTranspositions,
} from './lookalike-analysis';
import { calibrateLookalikeSeverity, type LookalikeSignals } from './lookalike-severity';
import { attributionConfidence, classifyOwnership, type LabelCohortMember, type OwnershipAssessment } from '../lib/ownership-attribution';
import {
	enterpriseGatedPlatformOf,
	isEnterpriseGatedNsHost,
	isPooledSharedNsHost,
	isSharedNsHost,
} from '../tenants/discovery/shared-ns-hosts';
import { extractBrandName } from '../lib/public-suffix';
import {
	detectWildcardParents,
	filterByNsExistence,
	getParentDomain,
	labelCount,
	probeWithAdaptiveBatching,
	probeDmarcReportAuthorisation,
	queryPrimaryA,
	queryPrimaryMx,
	queryPrimaryNs,
	type LookalikeResult,
	type UnresolvedByReason,
} from './lookalike-dns';
import {
	collectParkingSignals,
	EMPTY_RDAP_PROBE,
	enrichLookalikes,
	probePrimaryRegistration,
	resolveWebPresence,
} from './lookalike-enrichment';
import {
	computeSameEntityCandidates,
	isBrandHeldRegistration,
	isSameEntityOrgMatch,
	refineOwnershipBySeedAuthorisation,
} from './lookalike-attribution';
import type { BrandHeldReason } from './lookalike-attribution';
import {
	applyOwnershipGate,
	buildBrandHeldFinding,
	buildOwnedBySeedFinding,
	buildRawAttributionFinding,
	buildRegisteredDarkFinding,
	buildSharedRegistrantOrgFinding,
	buildThreatObservationFinding,
	describeCorroborators,
} from './lookalike-findings';
import {
	buildIncompleteEnumerationFinding,
	buildNoActiveInfrastructureFinding,
	buildNoPermutationsFinding,
	buildNoRegisteredCandidatesFinding,
	buildOwnershipUnmeasuredFinding,
	buildReconCandidateFinding,
	buildReconScanStatusFinding,
	buildThreatRollupFinding,
	buildTimeoutFinding,
	type ThreatRollupMember,
} from './lookalike-summary-findings';

// ---------------------------------------------------------------------------
// PUBLIC SURFACE — re-exported from the modules the split moved them to, so no
// consumer (or test) has to know where a symbol now lives. This list is the
// tool's external contract; it is byte-identical to the pre-split one.
// ---------------------------------------------------------------------------
export {
	INITIAL_BATCH_SIZE,
	MIN_BATCH_SIZE,
	BACKOFF_DELAY_MS,
	FAILURE_THRESHOLD,
	WILDCARD_CANARY_LABEL,
	PHASE1_DNS_OPTS,
} from './lookalike-dns';
export { probeHasWebContent } from './lookalike-enrichment';
export { isBrandHeldRegistration, isSameEntityOrgMatch } from './lookalike-attribution';
export { DEFENSIVE_REASON_PHRASES, type LookalikeFindingAxis } from './lookalike-findings';

/** Maximum wall-clock time for the entire lookalike check (ms). */
const LOOKALIKE_TIMEOUT_MS = 20_000;

/**
 * Wall-clock the enrichment phase must leave for what follows it (the seed's
 * own RDAP fetch, the recon call, assembly) so a large candidate set — the
 * #867 shape — cannot run the check into the outer timeout, which discards
 * EVERY finding, not just the unenriched ones. Enrichment is bounded to the
 * platform's six connection slots (`lookalike-enrichment.ts`), so its duration
 * scales with candidate count; the deadline is what turns the tail of a large
 * set into explicit `not_attempted` ages instead of a timed-out check.
 */
const ENRICHMENT_RESERVE_MS = 4_000;

/**
 * Smallest enrichment window the DNS phases must leave open before
 * `enrichmentDeadlineMs`. Sized for the RDAP pool (4-wide, ~0.5s per lookup —
 * #894): a 25-candidate set, the #867 shape, ages in ~3–4s. The DNS phases are
 * cut before they can eat into it; their victims are counted as unresolved
 * with reason `deadline` (`lookalike-dns.ts`).
 */
const ENRICHMENT_MIN_WINDOW_MS = 4_000;

/**
 * Wall-clock budget for the DNS phases (wildcard canary, seed NS/MX, NS
 * existence, A/MX detail), measured from `startedAt`: what remains of the
 * outer timeout once enrichment's window and its reserve are set aside.
 * Both DNS pools run six queries wide (the platform cap — #865), so a
 * 90-permutation seed with 11 hanging names (openai.com, measured) needs
 * ~6s for NS existence and ~5s for the detail probe of 54 registered
 * candidates; a seed larger than that degrades to explicit `deadline` cuts
 * instead of tripping the outer race, which discards every finding.
 */
const DNS_PHASES_BUDGET_MS = LOOKALIKE_TIMEOUT_MS - ENRICHMENT_RESERVE_MS - ENRICHMENT_MIN_WINDOW_MS;

/**
 * Most of {@link DNS_PHASES_BUDGET_MS} the NS-existence phase may consume,
 * counted from the moment IT starts — not from `startedAt`. The wildcard
 * canaries and the seed's own NS/MX lookups run first, and the seed lookups
 * are deliberately resilient (#853: 5s × up to three attempts), so anchoring
 * this phase on `startedAt` let a slow seed zone hand phase 1 a budget that
 * was already spent (measured on a local build: 6 resolved / 83 `deadline`
 * from one run, 54 / 27 from the next, same seed, minutes apart). The
 * absolute {@link DNS_PHASES_BUDGET_MS} boundary still caps it, so enrichment's
 * window is never eaten; the detail probe gets whatever remains, so a fast
 * phase 1 is never penalised and a slow one cannot starve phase 2 of the
 * registered candidates it already found. Sized from measurement: 90
 * permutations at six wide with 11 hanging names (openai.com) took 5.0s.
 */
const NS_PHASE_BUDGET_MS = 6_000;

/** Options accepted by {@link checkLookalikes}. */
export interface CheckLookalikesOptions {
	reconBinding?: ReconBinding;
	reconAuthToken?: string;
	onBindingDegradation?: BindingDegradationSink;
	/**
	 * Override the check's outer wall-clock ceiling (ms). Defaults to
	 * {@link LOOKALIKE_TIMEOUT_MS}. Exists so a caller under its OWN deadline —
	 * and, in practice, the specs that exercise the timeout path — need not sit
	 * through 20s of real time to observe it. Production passes nothing.
	 */
	timeoutMs?: number;
}

/** The outer ceiling plus every sub-budget measured against it. */
interface LookalikeTimeoutBudget {
	timeoutMs: number;
	enrichmentReserveMs: number;
	dnsPhasesBudgetMs: number;
	nsPhaseBudgetMs: number;
}

/**
 * Resolve the outer ceiling and its dependent sub-budgets together.
 *
 * The sub-budgets above are measured absolutes, not fractions of the outer
 * timeout — so they are used AS THEY STAND at the production ceiling, and this
 * returns exactly today's numbers for any `timeoutMs >= LOOKALIKE_TIMEOUT_MS`
 * (the `Math.min(1, …)` cap). The ratio exists solely to keep a SHORTER
 * override internally coherent: scaled down together, the phases keep their
 * relative shape and `dnsPhasesBudgetMs` cannot go negative — which is what a
 * bare `timeoutMs - ENRICHMENT_RESERVE_MS - ENRICHMENT_MIN_WINDOW_MS` would do
 * below 8s, silently deadlining every DNS phase before it started.
 */
function resolveLookalikeTimeoutBudget(timeoutMs: number = LOOKALIKE_TIMEOUT_MS): LookalikeTimeoutBudget {
	const ratio = Math.min(1, Math.max(0, timeoutMs) / LOOKALIKE_TIMEOUT_MS);
	return {
		timeoutMs,
		enrichmentReserveMs: ENRICHMENT_RESERVE_MS * ratio,
		dnsPhasesBudgetMs: DNS_PHASES_BUDGET_MS * ratio,
		nsPhaseBudgetMs: NS_PHASE_BUDGET_MS * ratio,
	};
}

/** Attach the per-reason unresolved tally beside a scan_status finding's `enumeration` (see the comment at the enumeration site below). */
function withUnresolvedReasons(finding: Finding, unresolvedByReason: UnresolvedByReason): Finding {
	finding.metadata = { ...finding.metadata, unresolvedByReason: { ...unresolvedByReason } };
	return finding;
}

/**
 * Extract a specific candidate domain bv-recon's CT_LOOKALIKE hit names, if
 * any (fix round 1, F1). The check response schema's only extension point
 * for this is the passthrough `metadata` bag (`ReconScanResponseSchema` in
 * `../lib/recon-binding`); a `matchedDomain` string there is treated as the
 * named candidate. Defensively normalised (trim/lowercase/strip trailing
 * dot); rejected outright — returns `null` rather than the seed — when it is
 * empty or equal to the SEED domain itself, so a recon response that merely
 * echoes the query target can never satisfy the threat-observation naming
 * invariant without actually naming a distinct candidate.
 */
export function extractReconMatchedDomain(reconResult: ReconScanResult, seedDomain: string): string | null {
	const raw = reconResult.metadata?.matchedDomain;
	if (typeof raw !== 'string') return null;
	const normalized = raw.trim().toLowerCase().replace(/\.$/, '');
	const seedNormalized = seedDomain.trim().toLowerCase().replace(/\.$/, '');
	if (normalized === '' || normalized === seedNormalized) return null;
	return normalized;
}

/**
 * Detect registered lookalike/typosquat domains with DNS or mail infrastructure.
 * Generates domain permutations and checks for active registrations using adaptive batching.
 * Filters out false positives from wildcard DNS on parent domains and null MX records.
 */
export async function checkLookalikes(domain: string, reconOptions: CheckLookalikesOptions = {}): Promise<CheckResult> {
	const budget = resolveLookalikeTimeoutBudget(reconOptions.timeoutMs);
	return Promise.race([
		checkLookalikesCore(domain, reconOptions, budget),
		new Promise<never>((_, reject) => setTimeout(() => reject(new Error('Lookalike check timed out')), budget.timeoutMs)),
	]).catch(() => {
		// #900 — this non-answer used to be a clean one. `buildTimeoutFinding` is `info`,
		// so `buildCheckResult` derived score 100 / `passed: true` for a run that probed
		// nothing: the prose said "results may be incomplete" while the machine-read
		// verdict (`passed` is read by four surfaces — #705 #706 #725 #809) certified no
		// lookalikes. `partial` alone was not enough — it gates the cache, not the verdict.
		return withVerdict({
			...buildCheckResult('lookalikes', [buildTimeoutFinding()]),
			score: 0,
			passed: false,
			checkStatus: 'timeout' as const,
			partial: true,
		});
	});
}

async function checkLookalikesCore(
	domain: string,
	reconOptions: CheckLookalikesOptions = {},
	budget: LookalikeTimeoutBudget = resolveLookalikeTimeoutBudget(reconOptions.timeoutMs),
): Promise<CheckResult> {
	const startedAt = Date.now();
	const findings: Finding[] = [];
	// FIVE disjoint candidate lanes, deduped into one set that flows through the
	// same NS-existence → probe → enrich → severity pipeline:
	//
	//  - `generateLookalikes` — MOTOR errors (keyboard adjacency, omission,
	//    duplication, dot insertion, TLD swap, homoglyph): a slip of the finger
	//    by someone who knows the correct spelling.
	//  - `generateTranspositions` — the MOTOR error `generateLookalikes` was
	//    missing entirely: swapping two adjacent characters (#979). Kept as its
	//    own lane rather than folded into `generateLookalikes` because doing so
	//    was measured to evict OTHER motor candidates for seeds that already
	//    sit near that lane's cap.
	//  - `generateCognitiveLookalikes` — COGNITIVE errors: the spelling a large
	//    population believes IS correct (`sketchers`, `berenstein`), typed
	//    deliberately and repeatedly. The motor set cannot reach these except by
	//    coincidence, so before this lane existed they were simply never probed.
	//  - `generateCombosquats` — brand + lure affix, which defeats edit distance
	//    entirely.
	//  - `generateTldVariants` — the EXACT seed label under the common gTLDs and
	//    the seed's ccTLD family (#974). The motor lane's pairwise TLD swap gave a
	//    `.co.nz` seed only `.com`, so a brand's agency-registered cohort was
	//    invisible to the step-5d cohort corroborator.
	//
	// Each lane carries its OWN cap, so adding one can never evict another's
	// candidates through a shared truncation.
	const permutations = [
		...new Set([
			...generateLookalikes(domain),
			...generateTranspositions(domain),
			...generateCognitiveLookalikes(domain),
			...generateCombosquats(domain),
			...generateTldVariants(domain),
		]),
	];

	if (permutations.length === 0) {
		findings.push(buildNoPermutationsFinding(domain));
		return buildCheckResult('lookalikes', findings);
	}

	// Identify dot-insertion permutations (they have more labels than the original domain)
	const originalLabelCount = labelCount(domain);
	const dotInsertionParents = new Map<string, string[]>(); // parent → [permutations]
	const nonDotInsertionPerms: string[] = [];

	for (const perm of permutations) {
		if (labelCount(perm) > originalLabelCount) {
			const parent = getParentDomain(perm);
			const existing = dotInsertionParents.get(parent);
			if (existing) {
				existing.push(perm);
			} else {
				dotInsertionParents.set(parent, [perm]);
			}
		} else {
			nonDotInsertionPerms.push(perm);
		}
	}

	// Detect wildcard DNS on parent domains of dot-insertion permutations
	const wildcardParents = dotInsertionParents.size > 0 ? await detectWildcardParents([...dotInsertionParents.keys()]) : new Set<string>();

	// Filter out permutations whose parent has wildcard DNS
	const filteredDotInsertionPerms: string[] = [];
	for (const [parent, perms] of dotInsertionParents) {
		if (!wildcardParents.has(parent)) {
			filteredDotInsertionPerms.push(...perms);
		}
	}

	const permsToProbe = [...nonDotInsertionPerms, ...filteredDotInsertionPerms];

	// Phase 0 (#853): resolve the SEED's own NS + MX BEFORE the permutation
	// fan-out, not alongside it. These two queries used to share a Promise.all
	// with `filterByNsExistence`, which dispatches ~66 probes in adaptive
	// batches — so the one lookup that gates every ownership verdict competed
	// with its own burst for resolver budget, and (on PHASE1_DNS_OPTS) had no
	// retry to survive losing. Measured 2026-08-31: meta.com reported
	// `seedNsUnresolved: true` on 2/2 idle runs while a standalone DoH NS query
	// for it returned 4 answers. Sequencing costs one round trip on a check
	// that already takes seconds; a voided attribution costs the whole result.
	// #974 — the seed's A set rides the same phase: the web leg of the step-5c
	// seed-infrastructure match (one query; fail-soft to [] = match unreachable).
	const [primaryNsProbe, primaryMx, primaryA] = await Promise.all([queryPrimaryNs(domain), queryPrimaryMx(domain), queryPrimaryA(domain)]);

	// Phase 1: NS existence check — filter out unregistered domains. Pooled to
	// the platform connection cap and deadline-cut (#865): see lookalike-dns.ts.
	const dnsPhasesDeadlineMs = startedAt + budget.dnsPhasesBudgetMs;
	const nsPhaseDeadlineMs = Math.min(dnsPhasesDeadlineMs, Date.now() + budget.nsPhaseBudgetMs);
	const nsResult = await filterByNsExistence(permsToProbe, { deadlineMs: nsPhaseDeadlineMs });
	const { registered: registeredPerms, nsMap: lookalikeNsMap, unresolved: nsUnresolved } = nsResult;
	const primaryNs = primaryNsProbe.ns;
	// #832 — the seed's own NS lookup failed, so the ownership comparison has
	// nothing to compare against this run. Every set-comparison verdict below
	// becomes `unmeasured` (never the CONTRARY `third_party`), and
	// impersonation-shaped findings are withheld for unmeasured candidates.
	const seedNsUnmeasured = !primaryNsProbe.resolved;

	if (registeredPerms.length === 0) {
		if (nsUnresolved === 0) {
			findings.push(buildNoRegisteredCandidatesFinding(domain, permutations.length));
			return buildCheckResult('lookalikes', findings);
		}
		// #865 follow-up — this return used to say "No active registrations
		// detected", `deterministic`, even when EVERY lookup went unresolved: a
		// run whose phase 1 was entirely cut reported a clean estate, and the
		// unresolved count never reached the response (the enumeration contract
		// below is only built once a candidate exists). Same law as #781: an
		// unmeasured set is a SAMPLE, and a fully unmeasured one is no sample at
		// all. Partial, so the non-answer is not cached for the TTL.
		const nsOnlyEnumeration = {
			permutationsGenerated: permutations.length,
			permutationsProbed: permsToProbe.length,
			candidatesResolved: 0,
			unresolvedCount: nsUnresolved,
			complete: false,
		};
		if (nsUnresolved < permsToProbe.length) {
			// Some lookups DID measure an absence — say so, but not as a certainty
			// about the set.
			const none = buildNoRegisteredCandidatesFinding(domain, permutations.length);
			none.metadata = { ...none.metadata, confidence: 'heuristic' };
			findings.push(none);
		}
		findings.push(withUnresolvedReasons(buildIncompleteEnumerationFinding(domain, nsOnlyEnumeration), nsResult.unresolvedByReason));
		const result = buildCheckResult('lookalikes', findings);
		result.partial = true;
		// #900 — `unresolvedCount === permutationsProbed` means not one candidate
		// resolution was MEASURED: every lookup was a transport failure, so this branch
		// observed nothing about the estate. The incomplete-enumeration finding is `info`,
		// so `buildCheckResult` derived score 100 / `passed: true` — indistinguishable, on
		// the scalars every aggregator reads, from a probed estate with no lookalikes.
		// Abstain (the twin of `measuredNothing` in check-root-server-set.ts). When at
		// least one lookup DID measure an absence, the run has a real (if partial) answer:
		// `partial: true` alone stays, and the heuristic-confidence finding above carries it.
		if (nsUnresolved === permsToProbe.length) {
			result.score = 0;
			result.passed = false;
			result.checkStatus = 'error';
		}
		return result;
	}

	// D4 (2026-07-26 correctness-defects design) — classify every registered
	// candidate's ownership ONCE, up front, reused across all three same-owner
	// decision points below (the enrichment filter, the main classification
	// loop, and the same-entity RDAP-eligibility filter). Replaces
	// sharesNameservers() (SHARED_NS_THRESHOLD = 1 — a single shared NS host,
	// e.g. a pooled Akamai hostname, was already enough to mark two unrelated
	// organisations as the same owner — an even weaker version of the
	// shadow-domains bug this design also fixes). Every registered candidate
	// here was proven registered via NS (filterByNsExistence only returns
	// domains with NS records), so `registration.ns` is always non-empty.
	//
	// #974 — Phase 2 (the A/MX detail probe) now runs BEFORE this pass, so the
	// candidate's own A and MX sets reach `classifyOwnership()` step 5c. Before
	// that, the pass had only NS to go on and its terminal arm claimed
	// "distinct infrastructure" for a candidate on the seed's own A and MX.
	// Phase 2: Detail probe only registered domains (pooled + deadline-cut, #865).
	const probeResults = await probeWithAdaptiveBatching(registeredPerms, { deadlineMs: dnsPhasesDeadlineMs });
	const results: LookalikeResult[] = [];
	for (const result of probeResults) {
		if (result.status === 'fulfilled') {
			results.push(result.value);
		}
	}
	const primaryNsList = Array.from(primaryNs);
	const primaryMxList = Array.from(primaryMx);
	const brand = extractBrandName(domain) ?? '';
	// #974 reopened — every fully-measured candidate's record sets, for the
	// step-5d exact-label cohort corroborator. A degraded probe's empty sets were
	// unfetched, so neither it nor a degraded candidate takes part.
	const labelCohort: LabelCohortMember[] = results
		.filter((r) => !r.probeDegraded)
		.map((r) => ({ domain: r.domain, a: r.aAddresses ?? [], ns: Array.from(lookalikeNsMap.get(r.domain) ?? []), mx: r.mxExchanges }));
	const ownershipByDomain = new Map<string, OwnershipAssessment>();
	for (const perm of registeredPerms) {
		const candidateNs = Array.from(lookalikeNsMap.get(perm) ?? []);
		const probed = results.find((r) => r.domain === perm);
		ownershipByDomain.set(
			perm,
			classifyOwnership({
				seedDomain: domain,
				seedNs: primaryNsList,
				candidateDomain: perm,
				registration: { state: 'registered', ns: candidateNs, evidence: candidateNs.length > 0 ? ['ns'] : ['a'] },
				isSharedNsHost,
				isPooledSharedNsHost,
				seedNsUnresolved: seedNsUnmeasured,
				candidateA: probed?.aAddresses,
				candidateMx: probed?.mxExchanges,
				seedA: primaryA,
				seedMx: primaryMxList,
				labelCohort: probed && !probed.probeDegraded ? labelCohort : undefined,
			}),
		);
	}

	// Second silent-drop site (#781): a candidate already KNOWN registered, whose
	// infrastructure probe failed, disappears here.
	const probeUnresolved = probeResults.filter((r) => r.status === 'rejected').length;
	// Third silent-drop site (#831): a registered candidate whose A/MX lookups
	// REJECTED carries no positive signal and no measured absence — it cannot be
	// classified as active, and it must not be reported as registered-but-dark
	// either (the absence was unfetched). It is counted as unresolved so the
	// run reports itself incomplete instead of erasing the candidate.
	//
	// ⚠️ ANY degraded probe counts, not only the both-legs-empty case (review
	// follow-up): a candidate whose A resolved while its MX rejected is half
	// measured — its mail capability was never observed — so a run containing one
	// is a SAMPLE, not a census. Gating on `!hasA && !hasMX` let those runs report
	// `complete: true`, which is precisely the "partial run looks conclusive"
	// shape this enumeration contract exists to prevent.
	const infraUnknownCount = results.filter((r) => r.probeDegraded).length;
	/**
	 * Enumeration coverage for this run.
	 *
	 * `complete: false` means the candidate set is a SAMPLE, not a census — so a
	 * consumer diffing consecutive runs must not read a shrinking set as a
	 * deregistration, and a report must not present the list as exhaustive.
	 */
	const enumeration = {
		permutationsGenerated: permutations.length,
		permutationsProbed: permsToProbe.length,
		candidatesResolved: results.length,
		unresolvedCount: nsUnresolved + probeUnresolved + infraUnknownCount,
		complete: nsUnresolved + probeUnresolved + infraUnknownCount === 0,
	};
	// WHY the unresolved ones are unresolved (#865 follow-up): a resolver that
	// never answered (`timeout`), a phase deadline cut (`deadline`), or a
	// transport failure (`failed`). Kept BESIDE `enumeration`, not inside it —
	// the five-key enumeration object is the contract #892's rollup reads and
	// consumers diff — and attached to the scan_status findings below, whose
	// builders live in `lookalike-summary-findings.ts` (owned by #865/#863;
	// annotated here rather than there). Sums to `unresolvedCount`.
	const unresolvedByReason: UnresolvedByReason = { ...nsResult.unresolvedByReason };
	for (const r of results) {
		if (r.probeDegraded) unresolvedByReason[r.probeDegradedReason ?? 'failed']++;
	}
	unresolvedByReason.failed += probeUnresolved;

	// #864 — second attribution pass. The NS-only pass above cannot see a
	// same-entity domain on a DIFFERENT DNS platform (amazon.com.au on amzndns.*
	// vs amazon.com on Route 53 — #263's failure mode). For the few candidates
	// whose real MX already routes into the seed apex (a pre-filter with no
	// verdict weight), a bounded SEED-side probe — the RFC 7489 §7.1 DMARC
	// report authorisation only the seed can publish — lets `classifyOwnership()`
	// step 5b decide. Runs BEFORE enrichment so a newly-owned candidate skips it
	// like any other.
	const seedAuthorisation = await refineOwnershipBySeedAuthorisation({
		seedDomain: domain,
		seedNs: primaryNsList,
		seedNsUnresolved: seedNsUnmeasured,
		results,
		nsByDomain: lookalikeNsMap,
		ownershipByDomain,
		isSharedNsHost,
		isPooledSharedNsHost,
		seedA: primaryA,
		seedMx: primaryMxList,
		labelCohort,
		probeAuthorisation: probeDmarcReportAuthorisation,
	});

	// Enrichment (Defect L / issue #264): for each non-defensively-registered
	// lookalike with mail or web infrastructure, gather corroborating signals
	// so the calibrator can pick the right severity tier. Lookalikes the
	// ownership verdict already attributes to the same organisation skip
	// enrichment entirely (they short-circuit to info-severity
	// defensive-registration findings in the main loop below).
	const candidatesToEnrich: LookalikeResult[] = results.filter((r) => {
		const sameOwner = ownershipByDomain.get(r.domain)?.verdict === 'owned_by_seed';
		return !sameOwner && (r.hasMX || r.hasA);
	});
	const enrichmentDeadlineMs = startedAt + budget.timeoutMs - budget.enrichmentReserveMs;
	// #1202 — the phase-1 NS answers ride along for the parking-NS signal; no new query.
	const enrichment = await enrichLookalikes(candidatesToEnrich, { deadlineMs: enrichmentDeadlineMs, candidateNs: lookalikeNsMap });

	// Same-entity correlation (issue #263): a flagged lookalike that shares the
	// scan domain's RDAP registrant org is almost certainly the org's own
	// defensive registration / regional subsidiary (e.g. a vendor's regional
	// presence on a DIFFERENT DNS provider, which the ownership verdict above
	// misses). We only fetch the primary's registrant org — and only apply the
	// correlation — when at least one enriched candidate would surface at
	// medium/high severity, so a clean scan pays no RDAP cost. The candidates'
	// own registrant orgs are already in `enrichment` (harvested from the same
	// fetch as registrationDays), so this adds exactly ONE extra RDAP fetch (the
	// primary), not one-per-candidate. The eligible set is capped at
	// SAME_ENTITY_RDAP_CAP, highest-severity first. Fail-soft: if the primary
	// RDAP org is unknown, NO correlation happens.
	//
	// FIX ROUND 1 (review finding F1): a match here NO LONGER suppresses the
	// threat axis — see the emission site below — and every use of it is gated
	// by `isSameEntityOrgMatch()`, which rejects privacy-proxy / redacted /
	// generic strings on BOTH sides.
	const sameEntityCandidates = computeSameEntityCandidates(results, ownershipByDomain, enrichment);
	// ONE RDAP fetch for the seed, reused for BOTH correlations: the registrant
	// org (unverified, wording-only) and the registry-published registrar ID
	// (the brand-held-registration signal). No extra network cost for the second.
	const primaryRegistration =
		sameEntityCandidates.length > 0
			? await probePrimaryRegistration(domain, { deadlineMs: enrichmentDeadlineMs + budget.enrichmentReserveMs / 2 })
			: EMPTY_RDAP_PROBE;
	const primaryRegistrantOrg = primaryRegistration.registrantOrg;
	const sameEntityMatches = new Map<string, string>();
	/**
	 * Candidates the registration record corroborates as the seed org's own
	 * defensive registrations. `registrarIanaId: null` (#949) marks a candidate
	 * corroborated via the enterprise-gated NS-set leg instead of a shared IANA
	 * registrar ID — RDAP published no such ID for either side.
	 */
	const brandHeldMatches = new Map<
		string,
		{ registrarIanaId: string | null; registrarName: string | null; reason: BrandHeldReason; sameEnterpriseGatedPlatform?: true }
	>();
	for (const candidateDomain of sameEntityCandidates) {
		const candidateOrg = enrichment.get(candidateDomain)?.registrantOrg ?? null;
		if (candidateOrg !== null && isSameEntityOrgMatch(primaryRegistrantOrg, candidateOrg)) {
			sameEntityMatches.set(candidateDomain, candidateOrg);
		}
	}
	// The brand-held check is NOT bound by SAME_ENTITY_RDAP_CAP. That cap bounds
	// which candidates justify the seed's RDAP fetch; every input the check reads
	// (the candidate's registrar ID and redirect) was already gathered by
	// enrichment for EVERY non-owned candidate with infrastructure, so checking
	// all of them costs nothing. Iterating the capped list instead dropped the
	// lowest-ranked candidates — measured on servicenow.com, 18 mail-capable
	// candidates against a cap of 10 — and reported them as third-party.
	// Known limit: a redirect served only on port 80 (servicenow.net, measured
	// 2026-09-24) stays unmeasured — safeFetch is https-only by egress policy.
	for (const { domain: candidateDomain } of primaryRegistration === EMPTY_RDAP_PROBE ? [] : candidatesToEnrich) {
		const corroborators = enrichment.get(candidateDomain);
		const probe = results.find((r) => r.domain === candidateDomain);
		// An ABSENT probe is "we never looked", which is NOT "there is no mail" —
		// and the defensive-shape heuristic fires its `no-mx` reason on an empty
		// array. Defaulting to `[]` here would therefore manufacture a defensive
		// verdict out of a missing measurement, the exact
		// unmeasured-signal-compiled-into-an-affirmative-claim trap. Skip instead.
		// (`computeSameEntityCandidates` only ever names domains drawn from
		// `results`, so this is unreachable today — it is a guard against a
		// future caller widening the eligible set, not a live bug fix.)
		if (probe === undefined) continue;
		const brandHeld = isBrandHeldRegistration({
			seedDomain: domain,
			candidateDomain,
			seedRegistrarIanaId: primaryRegistration.registrarIanaId,
			candidateRegistrarIanaId: corroborators?.registrarIanaId ?? null,
			candidateMxExchanges: probe.mxExchanges,
			candidateNsHosts: Array.from(lookalikeNsMap.get(candidateDomain) ?? []),
			seedNsHosts: primaryNsList,
			isEnterpriseGatedNsHost,
			candidateHttpRedirectLocation: corroborators?.httpRedirectLocation,
			seedMxExchanges: primaryMxList,
			enterpriseGatedPlatformOf,
		});
		if (brandHeld.brandHeld) {
			brandHeldMatches.set(candidateDomain, {
				registrarIanaId: brandHeld.registrarIanaId,
				registrarName: corroborators?.registrarName ?? null,
				reason: brandHeld.reason,
				...(brandHeld.sameEnterpriseGatedPlatform ? { sameEnterpriseGatedPlatform: true as const } : {}),
			});
		}
	}

	// Classify results on BOTH axes (Task 7b). The ownership verdict computed
	// above routes through the D4 gate so an ATTRIBUTION claim about a
	// shared-provider/no-signal candidate can never surface above info (see
	// classifyOwnership()'s JSDoc in ../lib/ownership-attribution); the
	// #264-calibrated OBSERVED-threat severity rides a separate finding that
	// asserts nothing about ownership.
	//
	// The staging count is reachable again as of Task 7b: it counts
	// threat-OBSERVATION highs, which the ownership cap no longer touches. Under
	// Task 7 it could never increment and the summary finding below was dead code.
	//
	// EVERY non-owned, measured candidate that received a threat observation is
	// a rollup member; `buildThreatRollupFinding` derives BOTH counted sets from
	// the one list — the mail-capable set, and its HIGH subset. They used to be
	// collected separately, and the summary finding was TITLED for the wider set
	// ("N lookalike domains with mail capability detected") while COUNTED from
	// the narrower one (#779). Measured on openclaw.ai the title said 2 while six
	// candidates in the SAME response carried `hasMX: true`; on openclaw.org it
	// said 1 against 3. A three-fold undercount, in the one finding a consumer
	// is most likely to read without expanding the per-domain detail — and it
	// propagated into a client-facing report. A domain with working mail AND a
	// live website is not the safer case: the site lends the mail credibility.
	//
	// Each member carries its own `registrationDays` so the rollup can say how
	// many of the domains it counts were never age-checked (#865) — counted
	// still, because the mail host is a real observation; hedged, because the
	// "recent registration" corroborator was unmeasured for them.
	const rollupMembers: ThreatRollupMember[] = [];
	for (const result of results) {
		const ownership: OwnershipAssessment = ownershipByDomain.get(result.domain) ?? {
			verdict: 'unattributed',
			strength: 'none',
			signals: [],
			rationale: `No ownership signal is available for ${result.domain}.`,
		};
		const sameOwner = ownership.verdict === 'owned_by_seed';

		if (sameOwner) {
			// Structurally owned by the seed — the customer's own domain. Never
			// HEAD-probed (it skipped enrichment), so its web reading is the
			// DNS-only one (#1202): parked on parking MX / NS, else unmeasured.
			const parkingSignals = collectParkingSignals(result, lookalikeNsMap.get(result.domain));
			findings.push(
				buildOwnedBySeedFinding(result, domain, ownership, {
					webPresence: resolveWebPresence('unmeasured', parkingSignals),
					parkingSignals,
				}),
			);
			// Task 7b requirement 5: an `owned_by_seed` candidate gets NO
			// threat-observation finding — the customer's own domain is not an
			// impersonation threat to itself. This `continue` (together with the
			// enrichment skip above) is the only thing enforcing that, so the 6(c)
			// test pins it against a disposable-MX fixture that would otherwise
			// calibrate to HIGH.
			continue;
		}

		if (!result.hasMX && !result.hasA) {
			// #831 — registered but dark: NS resolved, and the A/MX probe MEASURED
			// no infrastructure. "Held and dark" and "unregistered" are opposite
			// custody facts, so the candidate is surfaced (info, attribution axis,
			// never impersonation-scored) instead of dropped silently. A DEGRADED
			// probe is the one exception: the absence was unfetched, not measured
			// (#832's law), so the candidate is left to the enumeration
			// incompleteness accounting above rather than recorded as dark.
			if (!result.probeDegraded) {
				findings.push(buildRegisteredDarkFinding(result, domain, ownership));
			}
			continue;
		}

		const corroborators = enrichment.get(result.domain) ?? {
			registrationDays: null,
			registrationLookup: 'not_attempted' as const,
			mxOnDisposable: false,
			hasWebContent: true,
			webPresence: 'unmeasured' as const,
			parkingSignals: [],
			wildcardProbe: 'not_probed' as const,
			registrantOrg: null,
		};
		const signals: LookalikeSignals = {
			hasA: result.hasA,
			hasMX: result.hasMX,
			registrationDays: corroborators.registrationDays,
			registrationLookup: corroborators.registrationLookup,
			mxOnDisposable: corroborators.mxOnDisposable,
			hasWebContent: corroborators.hasWebContent,
			webPresence: corroborators.webPresence,
			parkingSignals: corroborators.parkingSignals,
			wildcardProbe: corroborators.wildcardProbe,
		};
		const severity = calibrateLookalikeSeverity(signals);
		const corroboratorReasons = describeCorroborators(signals);

		// Same-entity correlation (issue #263): the calibrated severity is a
		// threat tier (low/medium/high), but if this lookalike's RDAP registrant
		// org matches the scan domain's, it's PLAUSIBLY the org's own defensive /
		// regional registration. It is REPORTED as such — see
		// `buildSharedRegistrantOrgFinding` — but the threat axis below is
		// emitted regardless. Only medium/high candidates are eligible (see
		// computeSameEntityCandidates); LOW web-only matches stay as-is (cheap,
		// low-noise, not worth the fetch).
		const matchedOrg = sameEntityMatches.get(result.domain);
		const brandHeld = brandHeldMatches.get(result.domain);
		// The D4 MX-overlap corroboration signal feeds `attributionConfidence()`
		// for BOTH the per-domain attribution wording below and the rollup member
		// (#863) — computed once so the two can never disagree.
		// #974 reopened — a `seed_label_cohort` verdict already rests on two agreeing
		// signals (the seed's A set, and the identical sibling cohort), so it
		// corroborates the label match exactly as an MX overlap does.
		const attributionCorroborated = result.mxExchanges.some((ex) => primaryMx.has(ex)) || ownership.signals.includes('seed_label_cohort');
		if (brandHeld !== undefined) {
			findings.push(buildBrandHeldFinding(result, domain, ownership, brandHeld));
		} else if (matchedOrg !== undefined) {
			findings.push(buildSharedRegistrantOrgFinding(result, domain, ownership, matchedOrg, signals));
		} else {
			// AXIS 1 — the ownership verdict caps the ATTRIBUTION finding's
			// severity. `attributionConfidence()` (fed the MX-overlap
			// corroboration signal above) governs WORDING/CONFIDENCE only.
			const rawFinding = buildRawAttributionFinding(result, domain, severity, signals, corroboratorReasons);

			// Attribution pushed FIRST so a consumer scanning for the ownership
			// statement about a candidate finds it ahead of the threat observation.
			findings.push(applyOwnershipGate(rawFinding, ownership, brand, attributionCorroborated));
		}

		// #832 — an UNMEASURED ownership verdict withholds the impersonation-
		// shaped finding (and its counters) for this candidate in this run: the
		// comparison needed to emit an observed-threat finding never completed,
		// and near-complete runs have
		// proven the same candidate `owned_by_seed` (jcpenny.com, full 8/8 NS
		// match). The attribution finding above still names the candidate with
		// its unmeasured verdict, and the run-level scan_status notice below
		// explains the withholding, so the non-answer is visible — not a record.
		if (ownership.verdict === 'unmeasured') continue;

		// AXIS 2 — the observed threat, at the severity the #264 matrix computed
		// and Task 7 used to discard. Emitted for EVERY non-owned candidate,
		// including one whose RDAP registrant org matched the seed's (fix round 1,
		// F1: that string is unverified and collision-prone, so it may annotate the
		// observation but must never switch the axis off). Only `owned_by_seed`
		// candidates (which `continue` above) and `unmeasured` candidates (#832)
		// are exempt.
		findings.push(
			buildThreatObservationFinding(
				result.domain,
				domain,
				severity,
				signals,
				ownership,
				corroboratorReasons,
				matchedOrg,
				brandHeld !== undefined ? { registrarIanaId: brandHeld.registrarIanaId } : undefined,
			),
		);
		// `hasMX` is already false for an RFC 7505 null MX (`0 .`), which is the
		// explicit way a domain declines mail — so the rollup counts real mail
		// hosts, not merely "an MX record exists".
		rollupMembers.push({
			domain: result.domain,
			hasMX: result.hasMX,
			severity,
			ownershipVerdict: ownership.verdict,
			registrationDays: signals.registrationDays,
			// #863 — the row's own hedge travels with it; the rollup excludes and
			// caps on `uncorroborated` so it never out-claims the rows.
			attributionConfidence: attributionConfidence(ownership.verdict, brand, attributionCorroborated),
		});
	}

	// #865 / #863 — the rollup decides for itself whether coverage and the
	// seed label permit a count; otherwise a not-assessed notice, never an
	// integer.
	const rollup = buildThreatRollupFinding({ seedDomain: domain, seedLabel: brand, members: rollupMembers, enumeration });
	if (rollup.finding) {
		findings.push(
			rollup.notAssessedReason === 'enumeration_throttled' ? withUnresolvedReasons(rollup.finding, unresolvedByReason) : rollup.finding,
		);
	}

	// If no active lookalikes found
	if (findings.length === 0) {
		findings.push(buildNoActiveInfrastructureFinding(domain, permutations.length, enumeration));
	}

	// #832 — run-level honesty notice: attribution was declined this run, and a
	// consumer reading findings must be able to tell that from a concluded
	// third-party verdict.
	if (seedNsUnmeasured) {
		// Count the verdicts that actually came out `unmeasured`, NOT the batch size
		// (review follow-up): classifyOwnership() deliberately preserves
		// `owned_by_seed` for an in-bailiwick candidate NS even when the seed lookup
		// failed, so in a mixed batch `registeredPerms.length` overstates — the
		// notice would claim candidates were unattributed that this run did attribute.
		const unmeasuredCandidateCount = [...ownershipByDomain.values()].filter((a) => a.verdict === 'unmeasured').length;
		findings.push(buildOwnershipUnmeasuredFinding(domain, unmeasuredCandidateCount));
	}

	if (!enumeration.complete) {
		findings.push(withUnresolvedReasons(buildIncompleteEnumerationFinding(domain, enumeration), unresolvedByReason));
	}

	// Recon enrichment: additive-only, fail-soft.
	//
	// FIX ROUND 1, F1 (2026-07-27, post-review): this block used to emit a
	// `medium`-severity `threat_observation` with NO `ownershipVerdict` and
	// `domain: domain` (the SEED, not any candidate) — a live violation of
	// this slice's own load-bearing safety property, caught by the Task 8
	// audit's adversarial review (`ownership-severity-gate.audit.test.ts`).
	// bv-recon's CT_LOOKALIKE check is scoped to the seed's own CT-log
	// neighbourhood; it does not always name a specific confusable domain, so
	// `extractReconMatchedDomain()` below may legitimately return null.
	if (reconOptions.reconBinding) {
		const reconResult = await callReconScan(
			reconOptions.reconBinding,
			reconOptions.reconAuthToken,
			'CT_LOOKALIKE',
			{ domain },
			undefined,
			reconOptions.onBindingDegradation,
		);
		const hit = reconResult && isReconHit(reconResult.status);
		if (hit && reconResult) {
			const matchedDomain = extractReconMatchedDomain(reconResult, domain);
			const detail = reconResult.details ?? `Threat intelligence corroborates CT-observed lookalike signal for ${domain}.`;

			if (matchedDomain) {
				// A named candidate — reuse the SAME ownership assessment the local
				// classification loop above computed when we also generated/probed
				// this permutation ourselves. When bv-recon names a domain outside
				// our own generated permutation set, default to `unattributed`
				// (never `owned_by_seed` — an externally-sourced, unverified match
				// is never sufficient to claim the candidate is the customer's own).
				const reconOwnership: OwnershipAssessment = ownershipByDomain.get(matchedDomain) ?? {
					// #832: when the seed's NS lookup failed, an externally-named
					// candidate is exactly as uncomparable as the locally-generated
					// ones — the run's attribution lane is down, so it inherits the
					// unmeasured verdict rather than a definitive-sounding default.
					verdict: seedNsUnmeasured ? 'unmeasured' : 'unattributed',
					strength: 'none',
					signals: [],
					rationale: seedNsUnmeasured
						? `Ownership of ${matchedDomain} was not assessed in this run: the nameserver lookup for ${domain} did not resolve, so no comparison was possible.`
						: `No ownership signal is available for ${matchedDomain}.`,
				};
				// Task 7b requirement 5: a candidate already known to be the
				// customer's own domain gets no threat_observation finding — this
				// enrichment is additive-only and adds nothing new for one.
				// #832: an `unmeasured` candidate gets none either — the recon
				// corroboration is a per-candidate impersonation-shaped claim, and
				// the run's degraded comparison cannot rule out that the candidate
				// is the customer's own (the scan_status notice covers the run).
				if (reconOwnership.verdict !== 'owned_by_seed' && reconOwnership.verdict !== 'unmeasured') {
					findings.push(buildReconCandidateFinding(matchedDomain, detail, reconOwnership));
				}
			} else {
				findings.push(buildReconScanStatusFinding(domain, detail));
			}
		}
	}

	attachMxOwnershipPredicateReporting(findings, results, domain, primaryMxList);
	const result = buildCheckResult('lookalikes', findings);
	// A degraded ownership comparison is TRANSIENT (throttled/timed-out seed NS
	// lookup), but `check_lookalikes` is cached for an hour and the dispatcher
	// skips cache writes only for `partial` results (review follow-up). Without
	// this, the withheld verdicts and suppressed threat observations from one
	// throttled run would be served for the full TTL after DNS recovered — the
	// non-answer outliving the condition that caused it. Same contract the
	// timeout path in checkLookalikes() already honours.
	//
	// #865 — the same law for a THROTTLED rollup abstention: enumeration
	// throttling is transient too, and a cached "not assessed" would outlive
	// it. The #863 abstentions are structural (the seed's own label) and are
	// deliberately NOT partial — every run of that seed abstains, so caching
	// the abstention is correct.
	// #864 — and for a candidate whose SEED-side authorisation probe rejected:
	// the same transient shape as a throttled abstention.
	if (seedNsUnmeasured || rollup.notAssessedReason === 'enumeration_throttled' || seedAuthorisation.unmeasured.length > 0) {
		result.partial = true;
	}
	return result;
}
