// SPDX-License-Identifier: BUSL-1.1

/**
 * Tenant scan snapshot — the compact projection of a `ScanDomainResult` that
 * the per-tenant `scans` table stores and reads back.
 *
 * Both tenant scan paths (the queue consumer and the synchronous scan route)
 * persist `score` / `grade` / `maturity_stage` / `finding_count` columns, fan
 * `findings` out into the `findings` table, and serialise the same projection
 * into `result_json`. The fingerprint pre-flight then reads `result_json` back
 * and re-persists it under a new `cycle_id` when the domain's DNS fingerprint
 * is unchanged, so the written and parsed shapes MUST agree — this module is
 * the single definition of both directions.
 *
 * Deliberately a projection, not the whole `ScanDomainResult`: a full scan
 * carries ~19 `CheckResult`s with per-category findings and metadata, which is
 * far too large to round-trip through a D1 text column on every scan.
 *
 * `grade` is the canonical 9-band `ScanScore.grade` (the scoring SSOT), not the
 * NIST 6-band display letter. Display surfaces derive their own letter from the
 * stored numeric `score`; storing the raw field keeps the row unambiguous.
 */

import type { Finding } from '@blackveil/dns-checks/scoring';
import { SCORING_MODEL_VERSION } from '../lib/scoring-version';
import { unreadParts, unreadSpfTargets, WHOLE_CHECK } from '../lib/partly-measured';
import { isCompletedCheck } from '../lib/ungraded-display';
import type { ScanDomainResult } from '../tools/scan-domain';

/**
 * Compact, round-trippable projection of a completed scan.
 *
 * `score` and `grade` are nullable because `ScanScore.overall` / `.grade` are:
 * a scan whose checks all came back inconclusive (unresolvable zone, NXDOMAIN,
 * scoring-bundle failure) is UNGRADED, and `null` is the single representation
 * of that. Substituting `0` / `'F'` here would persist a fabricated *failing
 * measurement* about a real domain into the tenant's `scans` table — and unlike
 * `null`, `0` survives every null-skipping filter downstream (it is the exact
 * defect `mean_score` and the DLQ writer were fixed for). The columns have
 * always been nullable, so no migration is involved.
 */
export interface TenantScanSnapshot {
	/** Absent on old rows, which remain readable but cannot be reused. */
	scoringModelVersion?: string;
	scoringConfigHash?: string;
	refusedLookups?: number;
	/** Confirmed DNS for this measurement, or null when the observation could not be verified. */
	observedFingerprint?: string | null;
	score: number | null;
	grade: string | null;
	maturityStage: number | null;
	findings: Finding[];
	/**
	 * Categories whose check did not complete (timed out or errored). Their findings are left
	 * out of `findings`, so without this list "could not look" reads as "problem gone" in the
	 * cycle comparison. A takeover sweep that completed only in part is also listed; what it did
	 * find stays in `findings`. So is a website check that did not see the end of an HTTPS redirect.
	 * DKIM, DANE and the website check list the part not read: a selector (`dkim:selector1`) or a
	 * finding that could not be judged (`dane:DANE without DNSSEC`, or `dane:(whole check)` for all of them). Absent on rows written
	 * before the field existed: such a scan is compared as if every check had completed.
	 */
	unmeasured?: string[];
}

/**
 * True for a takeover sweep that counts as completed but could not look everywhere this time:
 * a name's lookup failed, a fingerprint request was cut short, or the certificate index did not
 * answer. A target DNS can never judge does not count, because no later sweep judges it either.
 */
function isPartialTakeoverSweep(check: ScanDomainResult['checks'][number]): boolean {
	return (
		check.category === 'subdomain_takeover' &&
		check.findings.some(
			({ metadata }) =>
				metadata?.reason === 'names_not_checked' || metadata?.errorKind === 'timeout' || metadata?.ctIndexFallback === 'failed',
		)
	);
}

/** What `unmeasured` says about one check: nothing, the check, or the parts of it that were not read. */
function unmeasuredEntries(check: ScanDomainResult['checks'][number]): string[] {
	if (!isCompletedCheck(check) || isPartialTakeoverSweep(check) || unreadSpfTargets([check]).length > 0) return [check.category];
	const parts = unreadParts(check.findings).get(check.category) ?? [];
	// A DANE check that missed some mail hosts still says what it saw at the others.
	return check.category === 'ssl' && parts.includes(WHOLE_CHECK) ? [check.category] : parts.map((part) => `${check.category}:${part}`);
}

/**
 * Project a completed `ScanDomainResult` onto the persisted snapshot.
 *
 * Threads `overall` / `grade` through unchanged, nulls included — never
 * defaulted.
 */
export function toTenantScanSnapshot(result: ScanDomainResult): TenantScanSnapshot {
	return {
		scoringModelVersion: result.cached ? result.scoringModelVersion : SCORING_MODEL_VERSION,
		scoringConfigHash: result.scoringConfigHash,
		refusedLookups: result.refusedLookups ?? 0,
		score: result.score.overall,
		grade: result.score.grade,
		// An INDETERMINATE stage (#574 — a load-bearing check was never measured) is a
		// placeholder, not a posture measurement. Persisting its 0 into the tenant's
		// `scans.maturity_stage` column would bake a fabricated "Unprotected" into
		// history and every trend built off it; `null` is the honest value, and the
		// column has always been nullable.
		//
		// An UNGRADED scan (`score.overall === null` — NXDOMAIN, SERVFAIL, or a scoring
		// failure; see `buildNonResolvingResult` / `buildDnsBrokenResult` in
		// `src/tools/scan-domain.ts`) carries the same trap: those builders still set
		// `maturity.stage: 0` as a placeholder (not an `indeterminate` flag) because a dead
		// domain never reaches the email-auth ladder at all. Without this check a domain
		// that doesn't even resolve is persisted as stage 0 "Unprotected" — the exact
		// dashboard defect this column was fixed for above. A domain with no score has no
		// measured posture, so the stage must be `null` regardless of what the raw stage
		// value is.
		maturityStage: result.score.overall === null || result.maturity?.indeterminate === true ? null : (result.maturity?.stage ?? null),
		findings: result.score.findings ?? [],
		unmeasured: result.checks.flatMap(unmeasuredEntries),
	};
}

/**
 * Parse a `result_json` column back into a snapshot for the fingerprint
 * pre-flight. Returns `null` for anything that isn't a usable snapshot —
 * malformed JSON, a DLQ `{ error }` row, or a legacy row written before this
 * shape existed — so the caller falls through to a full scan rather than
 * re-persisting a broken row.
 */
export function parseTenantScanSnapshot(json: string | null | undefined): TenantScanSnapshot | null {
	if (!json) return null;
	let parsed: unknown;
	try {
		parsed = JSON.parse(json);
	} catch {
		return null;
	}
	if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
	const candidate = parsed as Partial<TenantScanSnapshot>;
	// Recognition is by KEY PRESENCE, not by value type. `score`/`grade` are
	// legitimately `null` on an ungraded scan, so a type-only guard would reject a
	// valid historical snapshot. Reuse has stricter criteria. Requiring the keys still rejects
	// everything this guard exists to reject: a DLQ `{ error }` row (neither key),
	// and a stray `CheckResult` row (`{ category, score, findings }` — has `score`
	// but no `grade`).
	const hasScore = 'score' in candidate && (typeof candidate.score === 'number' || candidate.score === null);
	const hasGrade = 'grade' in candidate && (typeof candidate.grade === 'string' || candidate.grade === null);
	if (!hasScore || !hasGrade) return null;
	return {
		...(typeof candidate.scoringModelVersion === 'string' && { scoringModelVersion: candidate.scoringModelVersion }),
		...(typeof candidate.scoringConfigHash === 'string' && { scoringConfigHash: candidate.scoringConfigHash }),
		...('observedFingerprint' in candidate && {
			observedFingerprint: typeof candidate.observedFingerprint === 'string' ? candidate.observedFingerprint : null,
		}),
		...(typeof candidate.refusedLookups === 'number' && { refusedLookups: candidate.refusedLookups }),
		score: typeof candidate.score === 'number' ? candidate.score : null,
		grade: typeof candidate.grade === 'string' ? candidate.grade : null,
		maturityStage: typeof candidate.maturityStage === 'number' ? candidate.maturityStage : null,
		findings: Array.isArray(candidate.findings) ? (candidate.findings as Finding[]) : [],
		// Carried through so a replayed scan stays as honest as the one it copies.
		...(Array.isArray(candidate.unmeasured) ? { unmeasured: candidate.unmeasured.filter((c) => typeof c === 'string') } : {}),
	};
}
