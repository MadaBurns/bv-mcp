// SPDX-License-Identifier: BUSL-1.1

/**
 * Shadow domain detection tool.
 * Discovers alternate-TLD variants of a domain and assesses email spoofing risk.
 * For each variant, probes NS, A, MX, SPF, and DMARC records to classify risk.
 */

import { queryDnsRecords, queryMxRecordsWithRcode, queryTxtRecordsWithRcode } from '../lib/dns';
import type { QueryDnsOptions } from '../lib/dns-types';
import type { CheckResult, Finding } from '../lib/scoring';
import { buildCheckResult, createFinding, withVerdict } from '../lib/scoring';
import { withholdCleanVerdict } from '../lib/unmeasured-result';
import { extractBrandName, getEffectiveTld } from '../lib/public-suffix';
import { validateDomain } from '../lib/sanitize';
import {
	resolveRegistration,
	UNKNOWN_REASON_PHRASES,
	type RegistrationCache,
	type RegistrationEvidence,
	type UnknownReason,
} from '../lib/registration-state';
import {
	attributionConfidence,
	buildNonOwnedGateFinding,
	buildOwnershipGateMetadata,
	capAttributionSeverity,
	classifyOwnership,
	type OwnershipAssessment,
} from '../lib/ownership-attribution';
import {
	enterpriseGatedPlatformOf,
	isEnterpriseGatedNsHost,
	isPooledSharedNsHost,
	isSharedNsHost,
} from '../tenants/discovery/shared-ns-hosts';
import { isBrandHeldRegistration, type BrandHeldReason } from './lookalike-attribution';
import { DEFENSIVE_REASON_PHRASES } from './lookalike-findings';
import { probePrimaryRegistration, type RdapProbeResult } from './lookalike-enrichment';

/** Wall-clock timeout for the entire shadow domain check (ms). */
const SHADOW_TIMEOUT_MS = 20_000;

/** Batch size for adaptive batching. */
const INITIAL_BATCH_SIZE = 4;
const MIN_BATCH_SIZE = 2;
const BACKOFF_DELAY_MS = 500;

export const FAILURE_THRESHOLD = 0;

/** Lean DNS options for Phase 1 existence checks. */
export const PHASE1_DNS_OPTS: QueryDnsOptions = {
	timeoutMs: 2000,
	retries: 0,
	skipSecondaryConfirmation: true,
};

/** Global ccTLD set always appended. */
const GLOBAL_TLDS = [
	'.com',
	'.net',
	'.org',
	'.io',
	'.ai',
	'.co',
	'.de',
	'.fr',
	'.nl',
	'.eu',
	'.co.uk',
	'.com.au',
	'.ca',
	'.jp',
	'.in',
	'.sg',
	'.za',
];

/** Regional variant TLD sets by TLD family. */
const NZ_REGIONAL = ['.nz', '.co.nz', '.org.nz', '.net.nz', '.govt.nz', '.ac.nz', '.school.nz', '.gen.nz', '.kiwi'];
const UK_REGIONAL = ['.co.uk', '.org.uk', '.uk'];
const AU_REGIONAL = ['.com.au', '.org.au', '.net.au', '.gov.au'];
const GENERIC_EXTRA = ['.dev', '.app'];

/** Generic TLD family members. */
const GENERIC_TLDS = new Set(['.com', '.org', '.net', '.io', '.dev', '.app', '.co', '.ai']);

/** Probe result for a single variant domain. */
interface VariantProbeResult {
	variant: string;
	ns: string[];
	hasA: boolean;
	mx: string[];
	/** The MX lookup was rejected or answered SERVFAIL/REFUSED, so an empty `mx` says nothing. */
	mxProbeFailed: boolean;
	hasSpf: boolean;
	dmarcPolicy: string | null;
	/** An SPF/DMARC probe was rejected or answered SERVFAIL/REFUSED, so the email-auth ladder cannot be climbed. */
	authProbeFailed: boolean;
}

/** Regional TLD families keyed by a predicate on the (dot-prefixed, lowercase) effective TLD; first match wins. */
const REGIONAL_TLD_FAMILIES: ReadonlyArray<{ matches: (tld: string) => boolean; tlds: readonly string[] }> = [
	{ matches: (tld) => tld.endsWith('.nz') || tld === '.kiwi', tlds: NZ_REGIONAL },
	{ matches: (tld) => UK_REGIONAL.includes(tld), tlds: UK_REGIONAL },
	{ matches: (tld) => tld.endsWith('.au'), tlds: AU_REGIONAL },
	{ matches: (tld) => GENERIC_TLDS.has(tld), tlds: GENERIC_EXTRA },
];

/** Global TLDs first, then the regional family for the effective TLD (insertion order is the dedupe order). */
function candidateTlds(tldLower: string): Set<string> {
	const allTlds = new Set<string>(GLOBAL_TLDS);
	for (const family of REGIONAL_TLD_FAMILIES) {
		if (!family.matches(tldLower)) continue;
		for (const tld of family.tlds) allTlds.add(tld);
		break;
	}
	return allTlds;
}

/**
 * Generate alternate-TLD variants for a given brand name and effective TLD.
 * Excludes the primary domain from the result.
 */
export function generateVariants(brand: string, effectiveTld: string, primaryDomain: string): string[] {
	const rawTld = effectiveTld.toLowerCase();
	// Normalize: getEffectiveTld() returns without leading dot (e.g. 'com', 'co.nz'),
	// but the constant sets use leading dots. Ensure consistent format for comparison.
	const tldLower = rawTld.startsWith('.') ? rawTld : '.' + rawTld;
	const primaryLower = primaryDomain.toLowerCase();

	return [...candidateTlds(tldLower)]
		.map((tld) => `${brand}${tld}`)
		.filter((candidate) => candidate.toLowerCase() !== primaryLower && validateDomain(candidate).valid)
		.sort();
}

/**
 * Probe a single variant domain for NS, A, MX, SPF, and DMARC records.
 * All 5 DNS queries run in parallel with skipSecondaryConfirmation.
 */
async function probeVariant(variant: string, dnsOpts: QueryDnsOptions, prefetchedNs?: string[]): Promise<VariantProbeResult> {
	const nsPromise: Promise<string[]> = prefetchedNs !== undefined ? Promise.resolve(prefetchedNs) : queryDnsRecords(variant, 'NS', dnsOpts);

	const [nsResult, aResult, mxResult, txtResult, dmarcResult] = await Promise.allSettled([
		nsPromise,
		queryDnsRecords(variant, 'A', dnsOpts),
		queryMxRecordsWithRcode(variant, dnsOpts),
		queryTxtRecordsWithRcode(variant, dnsOpts),
		queryTxtRecordsWithRcode(`_dmarc.${variant}`, dnsOpts),
	]);

	const ns = nsResult.status === 'fulfilled' ? nsResult.value : [];
	const hasA = aResult.status === 'fulfilled' && aResult.value.length > 0;
	const mx = mxResult.status === 'fulfilled' ? mxResult.value.records.map((r) => r.exchange) : [];
	// A failed MX lookup is not "takes no mail": read that way, a spoofable owned variant looks clean.
	const mxProbeFailed = mxResult.status !== 'fulfilled' || mxResult.value.inconclusive;

	// A SPF/DMARC probe that was rejected, or answered SERVFAIL/REFUSED, did not measure
	// "no record" — it measured nothing. Folding it into `[]` below let a mail-bearing
	// variant read as "no SPF and no DMARC" (the high `missingControl` rung) on a resolver
	// hiccup. The flag lets `classifyVariant` abstain instead of climbing the ladder.
	const txtFailed = txtResult.status !== 'fulfilled' || txtResult.value.inconclusive;
	const dmarcFailed = dmarcResult.status !== 'fulfilled' || dmarcResult.value.inconclusive;

	// Check for SPF
	const txtValues = txtResult.status === 'fulfilled' ? txtResult.value.records : [];
	const hasSpf = txtValues.some((r) => r.toLowerCase().startsWith('v=spf1'));

	// Parse DMARC policy
	let dmarcPolicy: string | null = null;
	const dmarcValues = dmarcResult.status === 'fulfilled' ? dmarcResult.value.records : [];
	const dmarcRecord = dmarcValues.find((r) => r.toLowerCase().startsWith('v=dmarc1'));
	if (dmarcRecord) {
		const pMatch = dmarcRecord.match(/;\s*p=([^;\s]+)/i);
		dmarcPolicy = pMatch ? pMatch[1].toLowerCase() : 'none';
	}

	// Which failure matters: the ladder reads `hasSpf` only when no DMARC record was found, so
	// a failed SPF probe is harmless beside a DMARC record that was actually observed; a failed
	// DMARC probe never is (it leaves `dmarcPolicy === null`, the "no DMARC" rungs).
	const authProbeFailed = dmarcFailed || (txtFailed && dmarcPolicy === null);

	return { variant, ns, hasA, mx, mxProbeFailed, hasSpf, dmarcPolicy, authProbeFailed };
}

/**
 * What Phase 1 learned about a registered variant.
 *
 * `evidence` is carried alongside `ns` deliberately: an empty `ns` means
 * something completely different depending on whether NS was the record type
 * that PROVED registration. Collapsing the two — passing a bare `string[]`
 * downstream — makes "NS measured and empty" indistinguishable from "NS never
 * measured", which is how an incomplete Phase-1 lookup ended up driving a
 * confident Phase-2 severity.
 */
interface RegisteredVariant {
	/** NS records observed in Phase 1. Empty unless `evidence` includes `'ns'`. */
	ns: string[];
	/** Which record types positively demonstrated the name exists. */
	evidence: RegistrationEvidence[];
}

/** Per-variant registration outcome, partitioned three ways. */
interface VariantRegistrationBuckets {
	/** Registered variants → what proved it, and any NS observed while proving it. */
	registered: Map<string, RegisteredVariant>;
	/** Variants proven non-existent by NXDOMAIN. */
	unregistered: string[];
	/** Variants whose registration could not be determined, with the reason. */
	unknown: Array<{ variant: string; reason: UnknownReason }>;
}

/**
 * Phase 1: resolve registration for every variant.
 *
 * Replaces the previous NS-existence filter, which treated an empty NS result
 * as proof of non-registration and so reported SERVFAILing and slow-resolving
 * domains as available for defensive registration.
 */
async function bucketVariantsByRegistration(
	variants: string[],
	dnsOpts: QueryDnsOptions,
	cache?: RegistrationCache,
): Promise<VariantRegistrationBuckets> {
	const registered = new Map<string, RegisteredVariant>();
	const unregistered: string[] = [];
	const unknown: Array<{ variant: string; reason: UnknownReason }> = [];

	const results = await Promise.allSettled(
		variants.map(async (variant) => ({
			variant,
			state: await resolveRegistration(variant, { ...dnsOpts, ...PHASE1_DNS_OPTS }, cache),
		})),
	);

	for (let i = 0; i < results.length; i++) {
		const outcome = results[i];
		if (outcome.status !== 'fulfilled') {
			// resolveRegistration does not reject, but stay defensive: an unexpected
			// throw is a measurement failure, never evidence of non-registration.
			unknown.push({ variant: variants[i], reason: 'network' });
			continue;
		}
		const { variant, state } = outcome.value;
		if (state.state === 'registered') registered.set(variant, { ns: state.ns, evidence: state.evidence });
		else if (state.state === 'unregistered') unregistered.push(variant);
		else unknown.push({ variant, reason: state.reason });
	}

	return { registered, unregistered, unknown };
}

/**
 * Check whether the variant MX set is a subset of the primary MX set.
 * Compares exchange hostnames case-insensitively, tolerating a trailing root
 * dot on either side.
 *
 * EXPORTED FOR TEST (fix round 1, F3): the trailing-dot normalisation is
 * unobservable through `checkShadowDomains`, because `queryMxRecords` already
 * strips the root dot before either side reaches here — deleting both
 * `.replace(/\.$/, '')` calls leaves every integration test green. The
 * normalisation is still a real part of this predicate's contract for any
 * caller that passes unnormalised hostnames, so it is pinned by a direct unit
 * test instead of by an integration test that cannot see it. Mirrors the
 * existing `canClaimUnregistered` export precedent below.
 */
export function isSameMxInfra(variantMx: string[], primaryMx: string[]): boolean {
	if (variantMx.length === 0) return false;
	const primarySet = new Set(primaryMx.map((h) => h.toLowerCase().replace(/\.$/, '')));
	return variantMx.every((h) => primarySet.has(h.toLowerCase().replace(/\.$/, '')));
}

/**
 * RFC 7505 null MX detection. After `queryMxRecords`'s trailing-dot strip, the canonical
 * null-MX target (`MX 0 .`) appears as an empty exchange; the older `MX 0 localhost.`
 * convention used by some operators for the same intent appears as `'localhost'`. Both
 * are explicit "this domain does not accept mail" declarations and MUST NOT be treated
 * as evidence of a mail-active surface. Misclassifying them as "has mail servers"
 * generates false-positive HIGH/CRITICAL findings on domains that have applied the
 * recommended anti-spoofing posture for non-mail names.
 */
function isNullMxExchange(exchange: string): boolean {
	const lowered = exchange.toLowerCase();
	return lowered === '' || lowered === 'localhost';
}

/**
 * Hard invariant: a domain exhibiting ANY observed record cannot be
 * unregistered. Deliberately a total function over the observed record set
 * rather than a heuristic — there is no threshold to tune.
 *
 * Not called on the current claim path: `RegistrationState`'s `unregistered`
 * arm carries no payload, so the invariant is enforced by the type rather than
 * at runtime. Exported and unit-tested so any FUTURE site that threads real
 * observed records alongside a non-existence claim has a ready predicate to
 * clear rather than reinventing one.
 */
export function canClaimUnregistered(observed: { ns: string[]; mx: string[]; hasSpf: boolean }): boolean {
	return observed.ns.length === 0 && observed.mx.length === 0 && !observed.hasSpf;
}

interface VariantClassifyContext {
	variant: string;
	mx: string[];
	hasSpf: boolean;
	dmarcPolicy: string | null;
	hasNullMxOnly: boolean;
	hasMx: boolean;
	hasNs: boolean;
	authProbeFailed: boolean;
	mxProbeFailed: boolean;
	sameOwner: boolean;
	ownerNote: string;
	ownership: OwnershipAssessment;
	meta: Record<string, unknown>;
}

function buildClassifyContext(probe: VariantProbeResult, ownership: OwnershipAssessment): VariantClassifyContext {
	const { variant, ns, mx, hasSpf, dmarcPolicy } = probe;
	const hasNullMxOnly = mx.length > 0 && mx.every(isNullMxExchange);
	const hasMx = mx.length > 0 && !hasNullMxOnly;
	const hasNs = ns.length > 0;
	const sameOwner = ownership.verdict === 'owned_by_seed';
	// The verdict travels on EVERY classified finding, owned or not, so the
	// structured payload carries the same attribution the prose does.
	const meta = {
		variant,
		ns,
		mx,
		hasSpf,
		dmarcPolicy,
		ownershipVerdict: ownership.verdict,
		ownershipRationale: ownership.rationale,
	};
	// States the evidence that actually produced the verdict rather than a fixed
	// "shared nameservers" sentence, which is wrong for the in-bailiwick case.
	const ownerNote = ` Likely same owner (${ownership.rationale}) — still recommended to add DMARC.`;
	return {
		variant,
		mx,
		hasSpf,
		dmarcPolicy,
		hasNullMxOnly,
		hasMx,
		hasNs,
		authProbeFailed: probe.authProbeFailed,
		mxProbeFailed: probe.mxProbeFailed,
		sameOwner,
		ownerNote,
		ownership,
		meta,
	};
}

function nullMxFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta } = ctx;
	// RFC 7505 explicit non-mail posture — the domain is doing the right thing for a
	// non-mail name. Don't pretend it's spoofable.
	return createFinding(
		'shadow_domains',
		'Shadow domain explicit non-mail (RFC 7505)',
		'info',
		`${variant} declares an RFC 7505 null MX (priority 0 to "." or "localhost"), explicitly refusing mail. This is the recommended anti-spoofing posture for non-mail domains.`,
		meta,
	);
}

function authNotAssessedFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta } = ctx;
	// The SPF/DMARC evidence this ladder climbs on was never measured (probe rejected or
	// SERVFAIL/REFUSED). Reporting "no SPF or DMARC" here would certify absence from a
	// non-answer, and the `high` rung carries `missingControl`. Abstain for this candidate:
	// `info`, `inconclusive` + `errorKind`, and no `missingControl`.
	return createFinding(
		'shadow_domains',
		'Shadow domain email authentication not assessed',
		'info',
		`${variant} has mail servers, but the SPF or DMARC lookup did not complete, so its email-authentication posture could not be assessed. No conclusion is drawn; re-run to complete this probe.`,
		{ ...meta, inconclusive: true, errorKind: 'dns_error' },
	);
}

function fullySpoofableFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta, sameOwner, ownerNote } = ctx;
	// MX present, no SPF AND no DMARC → the top rung, on the seed's own domain.
	return createFinding(
		'shadow_domains',
		'Shadow domain fully spoofable',
		'high',
		`${variant} has mail servers but no SPF or DMARC records. Any sender can forge email from this domain.${sameOwner ? ownerNote : ''}`,
		// SQ-74: mail infra with zero sender-authentication is a genuinely absent control,
		// declared structurally (only this rung — the other rungs below keep plain `meta`)
		// so a reword cannot silently un-zero `shadow_domains`.
		{ ...meta, missingControl: true },
	);
}

function lacksDmarcFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta, sameOwner, ownerNote } = ctx;
	// MX present, SPF but no DMARC.
	return createFinding(
		'shadow_domains',
		'Shadow domain lacks DMARC',
		'medium',
		`${variant} has mail servers and SPF but no DMARC record. Without DMARC, SPF alone cannot prevent spoofing.${sameOwner ? ownerNote : ''}`,
		meta,
	);
}

function dmarcNotEnforcingFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta, sameOwner, ownerNote } = ctx;
	// MX present, DMARC p=none.
	return createFinding(
		'shadow_domains',
		'Shadow domain DMARC not enforcing',
		'medium',
		`${variant} has mail servers with DMARC policy set to "none" — spoofed emails are monitored but not blocked.${sameOwner ? ownerNote.replace('add DMARC', 'enforce DMARC') : ''}`,
		meta,
	);
}

/** Rung for a missing DMARC record: SPF decides between "lacks DMARC" and the top "fully spoofable" rung. */
function missingDmarcFinding(ctx: VariantClassifyContext): Finding {
	return ctx.hasSpf ? lacksDmarcFinding(ctx) : fullySpoofableFinding(ctx);
}

/** The scanned domain's own MX lookup failed, so there is nothing to compare this variant's mail servers with. */
function mailServersNotComparedFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta } = ctx;
	return createFinding(
		'shadow_domains',
		'Shadow domain mail servers not compared',
		'info',
		`${variant} has mail servers and a DMARC record, but the MX lookup of the scanned domain did not complete, so the two could not be compared. Re-run to complete this probe.`,
		{ ...meta, inconclusive: true, errorKind: 'dns_error' },
	);
}

function enforcingDmarcFinding(ctx: VariantClassifyContext, primaryMx: string[]): Finding {
	const { variant, meta, sameOwner, ownership } = ctx;
	if (!isSameMxInfra(ctx.mx, primaryMx)) {
		// Divergent MX infrastructure → medium
		const divergentNote = sameOwner
			? ` Nameserver evidence indicates common ownership (${ownership.rationale}) despite the different mail servers.`
			: '';
		return createFinding(
			'shadow_domains',
			'Shadow domain divergent mail infrastructure',
			'medium',
			`${variant} uses different mail servers than the primary domain despite having enforcing DMARC. This may indicate separate management.${divergentNote}`,
			meta,
		);
	}

	// Same MX infra, properly authenticated → low
	return createFinding(
		'shadow_domains',
		'Shadow domain well-managed',
		'low',
		`${variant} has matching mail infrastructure and enforcing DMARC — properly managed shadow domain.`,
		meta,
	);
}

function unknownDmarcPolicyFinding(ctx: VariantClassifyContext, primaryMx: string[]): Finding {
	const { variant, meta, sameOwner } = ctx;
	// DMARC present with unknown policy — treat as high-ish (SPF but unclear DMARC)
	if (!isSameMxInfra(ctx.mx, primaryMx)) {
		const divergentNote = sameOwner ? ` Shared nameservers suggest common ownership despite different mail servers.` : '';
		return createFinding(
			'shadow_domains',
			'Shadow domain divergent mail infrastructure',
			'medium',
			`${variant} uses different mail servers than the primary domain.${divergentNote}`,
			meta,
		);
	}

	return createFinding(
		'shadow_domains',
		'Shadow domain well-managed',
		'low',
		`${variant} has matching mail infrastructure and DMARC configured.`,
		meta,
	);
}

function isEnforcingDmarc(policy: string | null): boolean {
	return policy === 'quarantine' || policy === 'reject';
}

/**
 * MX present. The SPF/DMARC ladder, top rung down.
 *
 * LADDER ARMS ARE OWNED-ONLY BY CONSTRUCTION (fix round 1, F2). Each rung
 * below used to read `sameOwner ? X : Y`, where the `Y` (non-owned) arm
 * carried the harsher severity — `'critical'` on the rung immediately
 * below. Those arms are now UNREACHABLE in output: `sameOwner` is exactly
 * `verdict === 'owned_by_seed'`, so `Y` is only ever computed for a finding
 * `applyOwnershipGate()` immediately clamps to `info` and re-words. Leaving
 * a live `'critical'` literal here was a latent trap — any future
 * relaxation of the gate would silently resurrect a critical
 * shadow-domain finding about a third party's mail hygiene. The arms are
 * collapsed to the owned-domain severity so the dead arm cannot be reached
 * by construction; the rung itself is still named by the finding title.
 */
function classifyMailLadder(ctx: VariantClassifyContext, primaryMx: string[] | null): Finding {
	if (ctx.dmarcPolicy === null) return missingDmarcFinding(ctx);
	if (ctx.dmarcPolicy === 'none') return dmarcNotEnforcingFinding(ctx);
	// DMARC is quarantine or reject — check MX infrastructure match
	if (primaryMx === null) return mailServersNotComparedFinding(ctx);
	return isEnforcingDmarc(ctx.dmarcPolicy) ? enforcingDmarcFinding(ctx, primaryMx) : unknownDmarcPolicyFinding(ctx, primaryMx);
}

function classifyMailVariant(ctx: VariantClassifyContext, primaryMx: string[] | null): Finding {
	return ctx.authProbeFailed ? authNotAssessedFinding(ctx) : classifyMailLadder(ctx, primaryMx);
}

function mailNotAssessedFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta } = ctx;
	return createFinding(
		'shadow_domains',
		'Shadow domain mail records not assessed',
		'info',
		`${variant} is registered, but its MX lookup did not complete, so whether it takes mail is unknown. Re-run to complete this probe.`,
		{ ...meta, inconclusive: true, errorKind: 'dns_error' },
	);
}

function registeredNoMailFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta } = ctx;
	// Registered but no MX → info
	return createFinding(
		'shadow_domains',
		'Shadow domain registered, no mail',
		'info',
		`${variant} is registered (has NS records) but has no mail infrastructure configured.`,
		meta,
	);
}

function recordsNotObservedFinding(ctx: VariantClassifyContext): Finding {
	const { variant, meta, hasSpf } = ctx;
	// Reached only for a variant Phase 1 proved registered whose detail probe
	// observed no records. That is a measurement gap, never an availability
	// claim — the pre-fix code emitted "unregistered" here while carrying the
	// live probe's own metadata, producing findings that asserted a domain did
	// not exist while reporting its SPF record.
	//
	// No `canClaimUnregistered` guard here: this branch makes no unregistered
	// claim, and a parked defensive registration proven via SOA/A that publishes
	// `v=spf1 -all` legitimately fails that predicate — the guard fired `warn` on
	// every correct result.
	//
	// The detail must describe only what was ACTUALLY observed. `ns` and `mx` are
	// always empty here (both earlier branches return first), but `hasSpf` may be
	// true — a domain registered via an A record can still publish SPF. Asserting
	// "no SPF records were observed" in that case reproduces the same
	// prose-contradicts-metadata defect this task exists to remove.
	return createFinding(
		'shadow_domains',
		'Shadow domain registered, records not observed',
		'info',
		hasSpf
			? `${variant} is registered and publishes an SPF record, but no nameserver or mail records were observed during this scan.`
			: `${variant} is registered but no nameserver, mail or SPF records were observed during this scan.`,
		{ ...meta, registrationState: 'registered', confidence: 'heuristic' },
	);
}

/**
 * Classify a probed variant into a finding based on risk.
 * When the variant is owned by the seed organisation, email-auth findings are
 * downgraded one severity level (it is the customer's own domain to fix, not a
 * hostile shadow).
 *
 * D4 (2026-07-26 correctness-defects design §5) — same-owner detection is
 * driven by `classifyOwnership()`'s structural verdict, replacing the naive
 * `sharesNsWithPrimary()` >=2-shared-hostname set-overlap heuristic. That
 * heuristic was actively dangerous on shared-NS providers (§3.3): two unrelated
 * banks pooled onto Akamai could reach its threshold by luck and have a genuine
 * third party's finding softened, while a customer's own domain delegated
 * in-bailiwick (`ns1.<seed>`) scored zero overlap and was reported to them as a
 * hostile CRITICAL. The severity CEILING is applied separately, by
 * {@link applyOwnershipGate}; this function only computes the unclamped ladder.
 */
function classifyVariant(probe: VariantProbeResult, primaryMx: string[] | null, ownership: OwnershipAssessment): Finding {
	const ctx = buildClassifyContext(probe, ownership);
	if (ctx.hasNullMxOnly) return nullMxFinding(ctx);
	if (ctx.hasMx) return classifyMailVariant(ctx, primaryMx);
	if (ctx.mxProbeFailed) return mailNotAssessedFinding(ctx);
	if (ctx.hasNs) return registeredNoMailFinding(ctx);
	return recordsNotObservedFinding(ctx);
}

/**
 * Neutral replacements for the `info`-severity titles that use ownership
 * framing. "Shadow domain" is a possessive noun phrase: it files the name into
 * the SCANNED organisation's inventory. Applied only to non-owned candidates —
 * an `owned_by_seed` variant genuinely IS a shadow domain of the seed and keeps
 * the original wording.
 */
const NEUTRAL_INFO_TITLES: Record<string, string> = {
	'Shadow domain explicit non-mail (RFC 7505)': 'Confusable domain declares no mail (RFC 7505)',
	'Shadow domain registered, no mail': 'Confusable domain registered, no mail',
	'Shadow domain mail records not assessed': 'Confusable domain mail records not assessed',
	'Shadow domain mail servers not compared': 'Confusable domain mail servers not compared',
};

/**
 * KNOWN RESIDUAL, verified by execution (not by reading): the third
 * ownership-framed `info` title, `'Shadow domain registered, records not
 * observed'` (the Phase-2 fallthrough), is NOT in the map above because
 * `test/audits/registration-invariant.audit.test.ts:163` filters
 * `result.findings` on that exact title literal, and that audit is a slice-3
 * safety net that may not be edited from here. Adding the entry was tried and
 * fails it with `expected 0 to be greater than 0`. The clean fix belongs in a
 * task permitted to touch the audit: re-pin its assertion on
 * `metadata.registrationState === 'registered'` + `confidence === 'heuristic'`
 * instead of the title string, then add the third entry here. Tracked by
 * {@link AUDIT_PINNED_OWNERSHIP_FRAMED_TITLE}, which the D4 title-framing
 * guard carves out explicitly rather than silently.
 */
export const AUDIT_PINNED_OWNERSHIP_FRAMED_TITLE = 'Shadow domain registered, records not observed';

/**
 * D4 severity ceiling. `owned_by_seed` findings pass through untouched —
 * `classifyVariant`'s ladder already applies to a domain the customer controls.
 * Every other verdict is clamped to `info` with wording that never implies the
 * scanned organisation controls the domain or owes it any action.
 *
 * DEMOTE, NEVER DELETE (binding ruling): this returns a `Finding`, never
 * `null`/`undefined`. A real measurement is never suppressed — an unrelated
 * organisation's domain is still reported, just neutrally and at `info`.
 * `attributionConfidence()` is consulted for WORDING ONLY; it can never move
 * the ceiling, which `capAttributionSeverity()` derives from the verdict alone.
 *
 * WORDING, not just severity. "Shadow domain X" files a name into the
 * CUSTOMER's inventory; on a domain that is demonstrably not theirs, that is
 * the same false attribution the severity cap exists to prevent, just spelled
 * in the title. So:
 *   - above `info`: the risk-ladder title AND detail are replaced outright —
 *     they assert a spoofing posture the customer supposedly owns and owes
 *     action on;
 *   - at `info`: the detail is a bare observation and is kept (plus the
 *     attribution sentence), but the TITLE is still remapped through
 *     {@link NEUTRAL_INFO_TITLES} when it uses ownership framing. An earlier
 *     revision claimed info-level titles "are already bare registration
 *     observations"; that was false — two of the three begin with the
 *     ownership noun.
 *
 * The neutral-wording sentence and metadata shape for the ABOVE-`info` case
 * live in `buildNonOwnedGateFinding()` (`src/lib/ownership-attribution.ts`),
 * shared with `check-lookalikes.ts` (fix round 2, F1) — the two tools had
 * already drifted apart within this slice ("Its mail posture" + quoted
 * `"${brand}"` here vs "Its DNS/mail posture" + no brand quote there) before
 * this was noticed. The `'info'`-severity branch below stays LOCAL to this
 * file per the fix-round instruction — `check-lookalikes.ts` never reaches
 * it (`calibrateLookalikeSeverity()` never returns `'info'`), so there is no
 * shared behaviour to extract there, only the four-field metadata shape
 * (`buildOwnershipGateMetadata()`).
 */
function applyOwnershipGate(finding: Finding, ownership: OwnershipAssessment, brand: string, corroborated: boolean): Finding {
	const ceiling = capAttributionSeverity(ownership.verdict);
	if (ceiling === 'unbounded') return finding;

	if (finding.severity === 'info') {
		const confidence = attributionConfidence(ownership.verdict, brand, corroborated);
		return createFinding(
			'shadow_domains',
			NEUTRAL_INFO_TITLES[finding.title] ?? finding.title,
			ceiling,
			`${finding.detail} ${ownership.rationale}`,
			buildOwnershipGateMetadata(finding, ownership, confidence),
		);
	}

	// `postureNoun` MUST match `check-lookalikes.ts`'s value byte-for-byte
	// (parity pinned by `test/ownership-attribution.spec.ts`).
	return buildNonOwnedGateFinding(finding, ownership, brand, corroborated, ceiling, {
		category: 'shadow_domains',
		domainMetadataKey: 'variant',
		postureNoun: 'DNS/mail posture',
	});
}

/**
 * Assess ownership for one probed variant and emit its GATED finding.
 *
 * The single chokepoint through which every `classifyVariant` result reaches
 * `findings` — used by BOTH emission sites (the unknown-bucket re-probe and the
 * Phase-2 completed-probe loop). Wiring the gate at only one of them left the
 * other emitting ungated `critical`/`high` findings with no ownership verdict
 * at all, so the decision is centralised here rather than duplicated per site.
 *
 * `classifyOwnership()` is pure and does no DNS I/O: it is fed from what the
 * probe already resolved.
 */
function classifyAndGate(
	probe: VariantProbeResult,
	seedDomain: string,
	seedNs: string[],
	/** Null when the scanned domain's own MX lookup failed. */
	primaryMx: string[] | null,
	brand: string,
	brandHeld: BrandHeldMatch | null = null,
): Finding {
	// Evidence is recorded for honesty only — `classifyOwnership()` reads
	// `state` and `ns`. A probe proven registered by MX/SPF alone legitimately
	// contributes no NS/SOA/A evidence.
	const evidence: RegistrationEvidence[] = [];
	if (probe.ns.length > 0) evidence.push('ns');
	if (probe.hasA) evidence.push('a');

	const ownership = classifyOwnership({
		seedDomain,
		seedNs,
		candidateDomain: probe.variant,
		registration: { state: 'registered', ns: probe.ns, evidence },
		isSharedNsHost,
		isPooledSharedNsHost,
	});

	// Shared mail infrastructure with the primary is the one corroborating
	// signal available here (neither cert SANs nor page content are fetched).
	const gated = applyOwnershipGate(
		classifyVariant(probe, primaryMx, ownership),
		ownership,
		brand,
		isSameMxInfra(probe.mx, primaryMx ?? []),
	);
	// #1291 — the verdict is never touched (Ruling A / #937); only the prose of a
	// finding the gate already capped at `info` is replaced.
	if (brandHeld !== null && gated.severity === 'info' && ownership.verdict !== 'owned_by_seed') {
		return buildShadowBrandHeldFinding(gated, seedDomain, ownership, brandHeld);
	}
	return gated;
}

/** A variant the registrar's own records corroborate as the scanned organisation's defensive registration (#1291). */
interface BrandHeldMatch {
	registrarIanaId: string | null;
	registrarName: string | null;
	reason: BrandHeldReason;
	sameEnterpriseGatedPlatform?: true;
}

/** Cap on candidate registration lookups per run — bounds the RDAP fan-out. */
const BRAND_HELD_RDAP_CAP = 8;

/**
 * Wall-clock budget for the registration lookups, from the FIRST lookup. The
 * lookups run after the DNS probe phases, so a budget counted from before those
 * phases was already spent when the first lookup started.
 */
const BRAND_HELD_BUDGET_MS = 4000;

const stripDot = (h: string): string => h.toLowerCase().replace(/\.$/, '');

/**
 * #1291 — builds the per-variant brand-held resolver. It mirrors
 * `check_lookalikes` exactly by calling the same `isBrandHeldRegistration()`
 * with the same inputs (registrar IANA ID from RDAP, NS set, MX set), and does
 * no network work unless the SEED itself sits on the enterprise-gated registrar
 * platform: any other seed costs nothing and gets today's wording.
 */
function makeBrandHeldResolver(seedDomain: string, seedNs: string[], seedMx: string[]) {
	const seedNsHosts = seedNs.map(stripDot);
	const eligible = seedNsHosts.length > 0 && seedNsHosts.some(isEnterpriseGatedNsHost);
	let seedRegistration: Promise<RdapProbeResult> | null = null;
	let lookups = 0;
	let deadline: number | null = null;
	return async (probe: VariantProbeResult): Promise<BrandHeldMatch | null> => {
		if (!eligible || probe.ns.length === 0 || lookups >= BRAND_HELD_RDAP_CAP) return null;
		const candidateNsHosts = probe.ns.map(stripDot);
		// Nothing to corroborate unless the candidate is on a gated host too.
		if (!candidateNsHosts.some(isEnterpriseGatedNsHost)) return null;
		lookups++;
		deadline ??= Date.now() + BRAND_HELD_BUDGET_MS;
		seedRegistration ??= probePrimaryRegistration(seedDomain, { deadlineMs: deadline });
		const [seedReg, candidateReg] = await Promise.all([
			seedRegistration,
			probePrimaryRegistration(probe.variant, { deadlineMs: deadline }),
		]);
		const held = isBrandHeldRegistration({
			seedDomain,
			candidateDomain: probe.variant,
			seedRegistrarIanaId: seedReg.registrarIanaId,
			candidateRegistrarIanaId: candidateReg.registrarIanaId,
			candidateMxExchanges: probe.mx.map(stripDot),
			candidateNsHosts,
			seedNsHosts,
			isEnterpriseGatedNsHost,
			seedMxExchanges: seedMx.map(stripDot),
			enterpriseGatedPlatformOf,
		});
		if (!held.brandHeld) return null;
		return {
			registrarIanaId: held.registrarIanaId,
			registrarName: candidateReg.registrarName,
			reason: held.reason,
			...(held.sameEnterpriseGatedPlatform ? { sameEnterpriseGatedPlatform: true as const } : {}),
		};
	};
}

/**
 * #1291 — brand-held wording for a variant on the registrar's own estate. Same
 * `info` severity the ownership gate already imposed and the same metadata
 * (verdict included), so no score moves; the text stops saying the variant is
 * outside the organisation and gives no takedown direction.
 */
function buildShadowBrandHeldFinding(gated: Finding, seedDomain: string, ownership: OwnershipAssessment, held: BrandHeldMatch): Finding {
	const variant = typeof gated.metadata?.variant === 'string' ? gated.metadata.variant : 'This variant';
	const viaRegistrar = held.registrarIanaId !== null;
	const registrarLabel = held.registrarName
		? `${held.registrarName} (IANA ${held.registrarIanaId})`
		: `IANA registrar ${held.registrarIanaId}`;
	const corroboration = viaRegistrar
		? `the registry publishes the SAME brand-protection registrar for both (${registrarLabel})`
		: 'both delegate entirely to nameservers on one DNS platform that does not offer self-service registration — a squatter cannot buy onto it';
	const notProof = viaRegistrar ? 'one such registrar serves many brands' : 'that platform serves many enterprise brands';
	return createFinding(
		'shadow_domains',
		viaRegistrar
			? `Shadow domain held at the same brand-protection registrar: ${variant}`
			: `Shadow domain on the same enterprise-gated nameserver platform: ${variant}`,
		'info',
		`The domain ${variant} is an alternate-TLD variant of ${seedDomain}, and ${corroboration}. Its infrastructure also has the shape of a defensive registration — ${DEFENSIVE_REASON_PHRASES[held.reason]}. This corroborates that ${variant} is held by the scanned organisation itself; it is not proof, since ${notProof}. The structural nameserver-set ownership check reached a separate conclusion: ${ownership.rationale} Confirm against your own domain portfolio before treating ${variant} as an outside party's.`,
		{
			...gated.metadata,
			brandHeldRegistration: true,
			...(viaRegistrar
				? { sharedRegistrarIanaId: held.registrarIanaId }
				: held.sameEnterpriseGatedPlatform
					? { sharedEnterpriseGatedNsSet: false, sameEnterpriseGatedPlatform: true }
					: { sharedEnterpriseGatedNsSet: true }),
			defensiveReason: held.reason,
		},
	);
}

/**
 * Detect shared NS pairs across registered variants.
 * Returns info findings for groups of 2+ variants sharing the same NS pair.
 */
function detectSharedNs(probes: VariantProbeResult[]): Finding[] {
	const nsMap = new Map<string, string[]>();

	for (const probe of probes) {
		if (probe.ns.length < 2) continue;
		const nsKey = probe.ns
			.map((n) => n.toLowerCase().replace(/\.$/, ''))
			.sort()
			.join(',');
		const existing = nsMap.get(nsKey);
		if (existing) {
			existing.push(probe.variant);
		} else {
			nsMap.set(nsKey, [probe.variant]);
		}
	}

	const findings: Finding[] = [];
	for (const [nsKey, variants] of nsMap) {
		if (variants.length >= 2) {
			// #929 — a pair every tenant of a shared platform receives (one.com
			// `ns01`/`ns02`) says nothing about ownership; say so rather than
			// "suggesting common ownership".
			const allShared = nsKey.split(',').every((host) => isSharedNsHost(host));
			findings.push(
				createFinding(
					'shadow_domains',
					'Shared NS across shadow domains',
					'info',
					allShared
						? `${variants.join(', ')} share the same nameserver pair (${nsKey}) on a shared-tenant DNS platform that assigns it to every customer — a hosting choice in common, not evidence of common ownership.`
						: `${variants.join(', ')} share the same nameserver pair (${nsKey}), suggesting common ownership or registrar.`,
					{ variants, nameservers: nsKey, sharedPlatform: allShared },
				),
			);
		}
	}

	return findings;
}

/** Severity order for sorting findings (critical first). */
const SEVERITY_ORDER: Record<string, number> = {
	critical: 0,
	high: 1,
	medium: 2,
	low: 3,
	info: 4,
};

/**
 * Check shadow domains for a given domain.
 * Discovers alternate-TLD variants and assesses email spoofing risk.
 * Uses cooperative timeout with partial result preservation.
 */
export async function checkShadowDomains(domain: string, dnsOptions?: QueryDnsOptions): Promise<CheckResult> {
	const findings: Finding[] = [];
	const startTime = Date.now();
	const deadline = startTime + SHADOW_TIMEOUT_MS;

	const brand = extractBrandName(domain);
	const effectiveTld = getEffectiveTld(domain);

	if (!brand || !effectiveTld) {
		findings.push(
			createFinding(
				'shadow_domains',
				'Unable to extract brand name',
				'info',
				`Could not determine the registrable brand name from \`${domain}\`.`,
			),
		);
		return buildCheckResult('shadow_domains', findings);
	}

	const variants = generateVariants(brand, effectiveTld, domain);

	if (variants.length === 0) {
		findings.push(
			createFinding(
				'shadow_domains',
				'No shadow domain variants generated',
				'info',
				`No alternate-TLD variants could be generated for ${domain}.`,
			),
		);
		return buildCheckResult('shadow_domains', findings);
	}

	// Query primary domain MX and NS for comparison
	const dnsOpts: QueryDnsOptions = { ...dnsOptions, skipSecondaryConfirmation: true };
	let primaryMx: string[] = [];
	let primaryMxFailed = true;
	let primaryNs: string[] = [];
	let primaryDnsUnavailable = false;
	try {
		const [mxResult, nsResult] = await Promise.allSettled([
			queryMxRecordsWithRcode(domain, dnsOpts),
			queryDnsRecords(domain, 'NS', dnsOpts),
		]);
		primaryMx = mxResult.status === 'fulfilled' ? mxResult.value.records.map((r) => r.exchange) : [];
		primaryMxFailed = mxResult.status !== 'fulfilled' || mxResult.value.inconclusive;
		primaryNs = nsResult.status === 'fulfilled' ? nsResult.value : [];
		// If both queries rejected, treat as unavailable
		if (mxResult.status === 'rejected' && nsResult.status === 'rejected') {
			primaryDnsUnavailable = true;
		}
	} catch {
		primaryDnsUnavailable = true;
	}

	const resolveBrandHeld = makeBrandHeldResolver(domain, primaryNs, primaryMx);

	if (primaryDnsUnavailable) {
		findings.push(
			createFinding(
				'shadow_domains',
				'Primary domain DNS unavailable',
				'info',
				`DNS queries for ${domain} failed — shadow domain analysis may be incomplete.`,
			),
		);
	}

	// Phase 1: partition variants by registration state. The cache is scoped to
	// this single invocation, so there is no cross-request state — it exists to
	// dedup repeat lookups of the same variant within one scan and to guarantee
	// two lookups of one name cannot disagree inside a single report.
	const registrationCache: RegistrationCache = new Map();
	const buckets = await bucketVariantsByRegistration(variants, dnsOpts, registrationCache);
	const registeredVariants = buckets.registered;

	// #900 accounting, read by the abstention stamp at the foot of this function.
	// `unknownVerdicts` counts variants left without a registration verdict — the cache
	// predicate. `unmeasuredVerdicts` counts only those whose lookup never settled, because an
	// `empty_noerror` answer IS an observation (the nameservers replied with nothing) and must
	// not read as a total failure. Both are needed because every probe failure in this check is
	// swallowed by `Promise.allSettled` and resurfaces as an `info` finding, which
	// `buildCheckResult` scores as a clean estate.
	let unknownVerdicts = 0;
	let unmeasuredVerdicts = 0;

	// Only NXDOMAIN supports an "unregistered" claim.
	for (const variant of buckets.unregistered) {
		// Nothing was observed for these variants — they are never detail-probed,
		// so `observed` is a constant empty record set.
		//
		// The invariant "an unregistered claim may not carry observed records" is
		// enforced STRUCTURALLY by the `RegistrationState` type, not by a runtime
		// check here: its `unregistered` arm carries no payload, so there is no
		// conflicting evidence for a guard to cross-check. A
		// `canClaimUnregistered(observed)` call at this site read the hardcoded
		// literal below and was therefore unconditionally true — an unreachable,
		// untestable branch. The other half of the net lives in
		// `resolveRegistrationUncached`, where the `unregistered` arm is reachable
		// only from an NXDOMAIN with no contradicting positive record and no
		// failure rcode anywhere in the response set.
		const observed = { ns: [] as string[], mx: [] as string[], hasSpf: false };
		findings.push(
			createFinding(
				'shadow_domains',
				'Brand variant unregistered',
				'info',
				`${variant} returned NXDOMAIN and does not appear to be registered. Consider defensive registration to prevent brand abuse.`,
				{ variant, ...observed, dmarcPolicy: null, registrationState: 'unregistered', confidence: 'deterministic' },
			),
		);
	}

	// Everything else is a measurement failure, NOT an availability claim — but
	// "the NS/SOA/A probe could not settle it" is not the same as "nothing is
	// there". `resolveRegistration` deliberately looks only at NS, SOA and A,
	// which leaves a real blind spot: a MAIL-ONLY registration (MX + SPF, no web
	// A record, NS missed under the tight Phase-1 window) resolves to
	// `empty_noerror` and would be reported as unknown while carrying a hardcoded
	// `hasSpf: false` — suppressing a measurement we can actually make, and
	// asserting a measured-looking negative about a domain that publishes SPF.
	//
	// So each unknown variant is re-probed ONCE at the full timeout. Positive
	// records prove the name exists, so it is classified from its real records;
	// only a variant that still shows nothing keeps the unknown verdict, and even
	// then the finding carries the probe's ACTUAL observations rather than
	// hardcoded falses.
	//
	// This never widens the `unregistered` claim: variants only move from
	// `unknown` to `registered`. NXDOMAIN remains the sole path to "unregistered".
	//
	// The re-probe is BATCHED and DEADLINE-CHECKED exactly like Phase 2 below.
	// Unbatched it would fan out `unknown.length × 5` DoH queries at once (~26
	// variants → ~130 concurrent full-timeout queries); if those burn
	// SHADOW_TIMEOUT_MS, Phase 2 breaks on its first iteration and the REAL
	// criticals from the registered variants are never emitted — trading a
	// cosmetic metadata fix for the loss of the check's actual output. Sharing
	// the same `deadline` keeps this stage from starving the one that matters.
	if (buckets.unknown.length > 0) {
		/** Emit the honest unknown verdict, carrying whatever the probe actually observed. */
		const pushUnknownFinding = (variant: string, reason: UnknownReason, probe?: VariantProbeResult) => {
			unknownVerdicts++;
			// `reason` is Phase 1's answer to "is this registered?", not to "did anything get
			// measured?". They diverge whenever the full-timeout re-probe succeeds after a tight
			// Phase-1 window: the variant's registration still stands unknown, but its SPF and
			// `_dmarc` absence were then MEASURED, and abstaining on the stale reason would throw
			// away a real answer (score 0, `checkStatus: error`, excluded from the scan).
			//
			// `probeVariant` never rejects, so a fulfilled probe is not by itself evidence of a
			// measurement — SERVFAIL folds into `[]` there. `authProbeFailed` is the probe's own
			// statement that its email-auth lookups never concluded, which is what keeps #900 shut
			// through this path (a settled-but-all-SERVFAIL probe still counts as unmeasured).
			// Callers with no probe — an un-re-probed variant at the stage deadline, or one whose
			// re-probe itself failed to settle — fall back to Phase 1's reason.
			// Deliberately monotonic: this predicate can only *reduce* the abstention count
			// relative to Phase 1's reason, never add to it, so no run that abstained before
			// abstains now.
			const measured = reason === 'empty_noerror' || (probe !== undefined && !probe.authProbeFailed);
			if (!measured) unmeasuredVerdicts++;
			findings.push(
				createFinding(
					'shadow_domains',
					'Brand variant registration unknown',
					'info',
					`Could not determine whether ${variant} is registered — ${UNKNOWN_REASON_PHRASES[reason]}. No conclusion is drawn about this domain.`,
					{
						variant,
						ns: probe?.ns ?? [],
						mx: probe?.mx ?? [],
						hasSpf: probe?.hasSpf ?? false,
						dmarcPolicy: probe?.dmarcPolicy ?? null,
						registrationState: 'unknown',
						reason,
						confidence: 'heuristic',
					},
				),
			);
		};

		// STAGE SUB-DEADLINE — this stage may consume at most half the check's budget.
		//
		// Sharing Phase 2's `deadline` bounded the overrun but reserved nothing for
		// Phase 2 itself, and batching (correctly) serialized what used to be one
		// burst, so the wall clock this stage can burn grew. A flaky ccTLD family
		// with ~26 unknowns at ~7s per batch of 4 needs ~7 batches — it would eat
		// the whole 20s, and Phase 2 would then break on its FIRST iteration with
		// `timedOut`, emitting ZERO detail findings. That silently discards the
		// registered variants' fully-spoofable / lacks-DMARC criticals, which are
		// the check's most valuable output — a strictly worse trade than the
		// metadata honesty this stage buys.
		//
		// Derived from the same `startTime` reference `deadline` uses (see the top of
		// this function), so the two can never drift apart. Phase 2 keeps checking
		// the FULL `deadline` and is therefore guaranteed at least half the budget.
		const reprobeDeadline = Math.min(deadline, startTime + SHADOW_TIMEOUT_MS / 2);

		let unknownBatchSize = INITIAL_BATCH_SIZE;
		let unknownDelayMs = 0;
		let unknownCursor = 0;
		while (unknownCursor < buckets.unknown.length) {
			// Capture the batch size BEFORE the adaptive resize at the end of the body
			// can mutate it. A `for (…; i += unknownBatchSize)` advance evaluates the
			// size AFTER that resize: on SHRINK the cursor advances less than the slice
			// consumed, so variants are re-probed and emit DOUBLE findings; on GROW it
			// advances further than the slice consumed, silently SKIPPING a variant —
			// the exact drop the deadline branch below exists to prevent. Latent only
			// while `probeVariant` cannot reject; live the moment it gains a throwing
			// path. Do not fold this back into a for-loop increment.
			const size = unknownBatchSize;

			// Stage budget exhausted: every remaining variant KEEPS its unknown finding
			// (never silently dropped) — it just keeps it un-re-probed, which is the
			// honest pre-re-probe state rather than a fabricated verdict.
			if (Date.now() >= reprobeDeadline) {
				for (const { variant, reason } of buckets.unknown.slice(unknownCursor)) pushUnknownFinding(variant, reason);
				break;
			}

			if (unknownDelayMs > 0) {
				await new Promise((resolve) => setTimeout(resolve, unknownDelayMs));
			}

			const batch = buckets.unknown.slice(unknownCursor, unknownCursor + size);
			const batchResults = await Promise.allSettled(batch.map(({ variant }) => probeVariant(variant, dnsOpts)));

			let failures = 0;
			for (let j = 0; j < batch.length; j++) {
				const { variant, reason } = batch[j];
				const settled = batchResults[j];
				if (settled.status !== 'fulfilled') {
					failures++;
					pushUnknownFinding(variant, reason);
					continue;
				}
				const probe = settled.value;
				// Positive records prove the name exists → classify from its real
				// records. Nothing observed → the unknown verdict stands, carrying the
				// probe's ACTUAL (empty) observations rather than hardcoded literals.
				//
				// There is deliberately NO `unregistered` branch here: this path can
				// only ever move a variant `unknown → registered`. NXDOMAIN, resolved
				// in Phase 1 by `resolveRegistration`, remains the sole path to an
				// "unregistered" claim.
				const hasEvidence = probe.ns.length > 0 || probe.hasA || probe.mx.length > 0 || probe.hasSpf || probe.dmarcPolicy !== null;
				//
				// CALL SITE 1 of 2 for `classifyAndGate` — this path is as capable of
				// emitting a `critical` as Phase 2 is, so it is gated identically.
				if (hasEvidence)
					findings.push(
						classifyAndGate(probe, domain, primaryNs, primaryMxFailed ? null : primaryMx, brand, await resolveBrandHeld(probe)),
					);
				else pushUnknownFinding(variant, reason, probe);
			}

			// Same adaptive sizing as Phase 2. This is the mutation `size` guards against.
			if (failures > FAILURE_THRESHOLD) {
				unknownBatchSize = Math.max(MIN_BATCH_SIZE, Math.floor(unknownBatchSize / 2));
				unknownDelayMs = BACKOFF_DELAY_MS;
			} else if (unknownDelayMs > 0) {
				unknownBatchSize = Math.min(INITIAL_BATCH_SIZE, unknownBatchSize + 1);
				unknownDelayMs = 0;
			}

			// Advance by what was actually consumed, never by the resized value.
			unknownCursor += size;
		}
	}

	// Phase 2: Detail probe only registered variants with NS passthrough
	const registeredList = [...registeredVariants.entries()];
	let batchSize = INITIAL_BATCH_SIZE;
	let delayMs = 0;
	const completedProbes: VariantProbeResult[] = [];
	let timedOut = false;

	let cursor = 0;
	while (cursor < registeredList.length) {
		// Same cursor-capture trap as the unknown re-probe loop above: the adaptive
		// resize at the end of this body mutates `batchSize`, and a
		// `for (…; i += batchSize)` advance would read the RESIZED value — shrinking
		// re-probes variants (duplicate detail findings), growing skips one entirely.
		// Capture what this iteration actually consumes and advance by that.
		const size = batchSize;

		if (Date.now() >= deadline) {
			timedOut = true;
			break;
		}

		if (delayMs > 0) {
			await new Promise((resolve) => setTimeout(resolve, delayMs));
		}

		const batch = registeredList.slice(cursor, cursor + size);
		const batchResults = await Promise.allSettled(
			// Reuse the Phase-1 NS answer ONLY when NS is what proved registration.
			// For soa/a-evidence variants Phase 1 never established an NS answer, so
			// hand `undefined` and let `probeVariant` re-query under full options —
			// at most one extra NS query per variant Phase 2 already probes, with no
			// new fan-out stage.
			batch.map(([variant, reg]) => probeVariant(variant, dnsOpts, reg.evidence.includes('ns') ? reg.ns : undefined)),
		);

		let failures = 0;
		for (const result of batchResults) {
			if (result.status === 'fulfilled') {
				completedProbes.push(result.value);
			} else {
				failures++;
			}
		}

		// Adaptive batch sizing. This is the mutation `size` guards against.
		if (failures > FAILURE_THRESHOLD) {
			batchSize = Math.max(MIN_BATCH_SIZE, Math.floor(batchSize / 2));
			delayMs = BACKOFF_DELAY_MS;
		} else if (delayMs > 0) {
			batchSize = Math.min(INITIAL_BATCH_SIZE, batchSize + 1);
			delayMs = 0;
		}

		// Advance by what was actually consumed, never by the resized value.
		cursor += size;
	}

	// Classify each completed probe.
	// CALL SITE 2 of 2 for `classifyAndGate`.
	for (const probe of completedProbes) {
		findings.push(classifyAndGate(probe, domain, primaryNs, primaryMxFailed ? null : primaryMx, brand, await resolveBrandHeld(probe)));
	}

	// Detect shared NS pairs
	findings.push(...detectSharedNs(completedProbes));

	// Variants this run reached no conclusion on: registration unknown, registered but never
	// detail-probed, or probed with the email-authentication lookups unanswered.
	const uncheckedCount =
		unknownVerdicts +
		(registeredList.length - completedProbes.length) +
		findings.filter((f) => typeof f.metadata?.variant === 'string' && f.metadata.inconclusive === true).length;
	const variantsChecked = variants.length - uncheckedCount;

	if (uncheckedCount > 0) {
		// First among the `info` findings (the sort below is stable), so the count is read
		// before the per-variant list.
		findings.unshift(
			createFinding(
				'shadow_domains',
				'Shadow domain check was incomplete',
				'info',
				`Checked ${variantsChecked} of ${variants.length} alternate-TLD variants of ${domain}. ${uncheckedCount} could not be assessed, so this is not a complete answer. Re-run to check the rest.`,
				{ variantsGenerated: variants.length, variantsChecked, uncheckedCount, complete: false, confidence: 'heuristic' },
			),
		);
	}

	// Add timeout finding if we didn't finish
	if (timedOut) {
		findings.push(
			createFinding(
				'shadow_domains',
				'Shadow domain check timed out',
				'info',
				`Shadow domain check timed out — ${variantsChecked} of ${variants.length} variants were checked.`,
			),
		);
	}

	// Sort findings by severity (critical first)
	findings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 4) - (SEVERITY_ORDER[b.severity] ?? 4));

	// If no findings at all (shouldn't happen, but safeguard)
	if (findings.length === 0) {
		findings.push(
			createFinding(
				'shadow_domains',
				'No shadow domain issues detected',
				'info',
				`Checked ${variants.length} alternate-TLD variants of ${domain}. No email spoofing risks detected.`,
			),
		);
	}

	const result = buildCheckResult('shadow_domains', findings);

	// #900 — a run whose every variant lookup failed is a NON-ANSWER, and until this stamp it
	// read as the cleanest possible estate: every `unknown` finding is `info`, so
	// `buildCheckResult` derived score 100 / `passed: true` (the verdict four surfaces read —
	// #705 #706 #725 #809) and `partial` was never set, so the per-check cache served that
	// fabricated clean verdict for its whole TTL. Abstain when no variant's lookup settled at
	// all — the twin of `measuredNothing` in check-root-server-set.ts. "Settled at all" is the
	// `unmeasuredVerdicts` count above, which is why it is not simply `unknownVerdicts`: an
	// `empty_noerror` verdict keeps this false (nameservers answering with nothing is a
	// measurement, and the check's own prose says so), and so does a re-probe whose SPF and
	// `_dmarc` lookups answered conclusively-empty after Phase 1 failed on its tight window.
	if (unmeasuredVerdicts === variants.length) {
		result.score = 0;
		result.passed = false;
		result.checkStatus = 'error';
	}
	// The cache clause, independently: a variant without a conclusion makes this a partial
	// answer, and both cache predicates are `!partial` — serving it would hide a later,
	// complete one for the TTL. A partial run that found nothing has no clean verdict either.
	if (uncheckedCount > 0) {
		result.partial = true;
		return withholdCleanVerdict(withVerdict(result));
	}

	return result;
}
