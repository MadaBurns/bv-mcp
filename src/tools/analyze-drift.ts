// SPDX-License-Identifier: BUSL-1.1

import { hasUnreadSpfTargets, isUnreadSpfMarker } from '../lib/scan-coverage';

/**
 * Drift analysis tool (drift-over-time).
 *
 * Here "baseline" is a **prior-scan reference** — a previous ScanScore JSON
 * string, or the literal `"cached"` to reuse the last cached scan — answering
 * "how has this domain changed vs a prior scan?". It diffs score, findings, and
 * category scores against the current posture, then classifies drift direction.
 *
 * This is NOT a policy/requirements object. For compliance enforcement against
 * required controls (grade/score floors, `require_*` flags), use the
 * `compare_baseline` tool, whose `baseline` parameter is an object, not a string.
 */

import type { OutputFormat } from '../handlers/tool-args';
import { CATEGORY_DISPLAY_WEIGHTS, declaredMissingControl, type Finding, type ScanScore } from '@blackveil/dns-checks/scoring';
import { sanitizeOutputText } from '../lib/output-sanitize';
import { isRedirectEndUnseen, isUnread, mayHaveBeenUnread, unreadParts, unreadSpfNoteFor } from '../lib/partly-measured';
import { isGraded } from '../lib/scoring';
// The leaf module, not the `scan/format-report` re-export: that re-export drags the
// scan orchestrator's import graph in for one string constant.
import { displayGradeFor, UNGRADED_DISPLAY } from '../lib/ungraded-display';

/** Absences that are graded instead of zeroing the category, so they do not declare `missingControl`. */
const ABSENT_CONTROL_TITLES: ReadonlySet<string> = new Set(['DNSSEC not enabled', 'DNSSEC island of trust', 'No CAA records']);

/** Overall drift direction classification. */
export type DriftClassification = 'improving' | 'stable' | 'regressing' | 'mixed' | 'inconclusive';

/** A finding that appeared or disappeared between baseline and current. */
export interface DriftFinding {
	category: string;
	title: string;
	severity: string;
	detail: string;
	/** On a regression that the baseline scan may have missed because it could not read all of SPF, so that it may be older. */
	evidence?: 'incomplete_before';
}

/** Full drift analysis report. */
export interface DriftReport {
	domain: string;
	/**
	 * `'inconclusive'` = a grade is missing, or a partly read SPF or website check prevents a verdict,
	 * so no drift statement can be made. Distinct from `'stable'`, which asserts
	 * that a real measurement did not move.
	 */
	classification: DriftClassification;
	/** Current score minus baseline score, or `null` if ungraded, if SPF coverage is incomplete, or if points came back only because a check was not read in full. */
	scoreDelta: number | null;
	/**
	 * The CUSTOMER-FACING NIST 6-band letters, from `displayGradeFor` — the same
	 * chokepoint `scan_domain`, `batch_scan`, `compare_domains` and `/badge` use, so
	 * one domain reads as one letter everywhere (#727: wiz.io at 92 was `"A"` from
	 * `scan_domain` and `"A+" -> "A+"` here, same score, same session).
	 *
	 * Deliberately NOT accompanied by a second field carrying the engine's canonical
	 * 9-band letters. Nothing here consumes them — `classifyDrift` reads `scoreDelta`,
	 * not the letter — and `scoreDelta` already carries the exact movement at finer
	 * resolution than any band. Shipping both letters in one payload would recreate
	 * the very failure the fix removes: two grades for one domain, disagreeing.
	 *
	 * Either side is `null` when that scan carried no grade. Never a fabricated letter.
	 */
	gradeChange: { from: string | null; to: string | null };
	/** Empty if either scan is ungraded. */
	categoryDeltas: Record<string, { from: number; to: number; delta: number }>;
	/** Empty if either scan is ungraded. */
	improvements: DriftFinding[];
	/** Empty if either scan is ungraded. */
	regressions: DriftFinding[];
	/** Empty if either scan is ungraded. */
	changed: Array<DriftFinding & { previousSeverity: string }>;
	/** Names the current SPF check could not look up. Absent when it read everything. */
	unreadSpfTargets?: string[];
	/** True when a website change was left out because the current scan did not see where the HTTPS redirect ends. */
	redirectEndUnseen?: true;
	/** When the baseline was scanned, or `null` when the baseline carries no usable timestamp. */
	baselineTimestamp: string | null;
	/** Age of the baseline at report time, or `null` when `baselineTimestamp` is. */
	baselineAgeSeconds: number | null;
	timestamp: string;
}

/**
 * The letters either grade scale can emit. The canonical 9-band `scoreToGrade`
 * (A+ A B+ B C+ C D+ D F) is the superset; the NIST 6-band display scale is a
 * strict subset of it. Anything outside this set — a placeholder, an empty
 * string, an invented letter — was never a measured grade.
 *
 * This is INPUT validation and must keep admitting the 9-band letters: a baseline
 * is stored/pasted data carrying `ScanScore.grade`, the internal letter. That is a
 * separate concern from OUTPUT rendering, where `gradeChange` reports only the
 * 6-band display letter recomputed from `overall` (#727). Narrowing this set to
 * the 6 display letters would reject every real baseline written by the engine.
 */
const REAL_GRADE_LETTERS: ReadonlySet<string> = new Set(['A+', 'A', 'B+', 'B', 'C+', 'C', 'D+', 'D', 'F']);

/**
 * Whether a drift baseline carries a real measurement to diff against.
 *
 * Two sources reach {@link computeDrift} and BOTH could smuggle in an ungraded
 * scan: the `"cached"` path (a stored ScanScore) and the caller-supplied JSON
 * path (any object a caller pastes in). A structural `typeof grade === 'string'`
 * check admits the degraded `{ overall: 0, grade: <placeholder> }` pair the scan
 * producers emitted before 3.35.0 — and diffing against it renders a confident
 * fabricated delta ("Score: +73 pts (… → B), IMPROVING") against a baseline that
 * was never measured. Checking the grade is a REAL letter closes both sources
 * with one rule, and needs no reference to the retired sentinel value.
 *
 * `Number.isFinite` is part of the same gate: `JSON.parse('{"overall":1e999}')`
 * yields `Infinity`, whose `typeof` is `'number'`, and every delta computed
 * from it is `NaN`.
 *
 * Layered on {@link isGraded} rather than duplicating it, so "carries a grade"
 * has ONE definition fleet-wide: `isGraded` is the SSOT nullness rule, and the
 * checks below are the extra shape/domain narrowing the untrusted JSON path
 * needs on top of it (`isGraded` alone would accept `overall: "80"`).
 */
export function isUsableDriftBaseline(value: unknown): value is ScanScore & { overall: number; grade: string } {
	if (typeof value !== 'object' || value === null) return false;
	const candidate = value as ScanScore;
	if (!isGraded(candidate)) return false;
	if (typeof candidate.overall !== 'number' || !Number.isFinite(candidate.overall)) return false;
	if (typeof candidate.grade !== 'string' || !REAL_GRADE_LETTERS.has(candidate.grade)) return false;
	if (!isUnreadSpfMarker((candidate as { unreadSpfTargets?: unknown }).unreadSpfTargets)) return false;
	return Array.isArray(candidate.findings);
}

/**
 * True when the baseline names at least one category that scans measure, and every score is a number
 * or `null`. A comparison leaves out every category that one side does not name, so without them it
 * would find nothing, whatever the domain shows now. A category with `null` is compared by its findings.
 */
export function hasCategoryScores({ categoryScores }: { categoryScores?: unknown }): boolean {
	if (typeof categoryScores !== 'object' || categoryScores === null) return false;
	const known = Object.keys(categoryScores).some((category) => Object.hasOwn(CATEGORY_DISPLAY_WEIGHTS, category));
	return known && Object.values(categoryScores).every((score) => score === null || Number.isFinite(score));
}

/** Severity rank for comparing two severities (higher = worse). Unknown severities rank 0. */
const SEVERITY_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Build a unique key for matching findings across snapshots. */
function findingKey(f: { category: string; title: string }): string {
	return `${f.category}::${f.title}`;
}

/**
 * Classify the overall drift direction.
 *
 * @param scoreDelta - Current score minus baseline score, or `null` when either
 *   side was never graded (no score signal — the finding-based rules still apply).
 * @param newCriticalHighCount - Number of new critical/high findings (regressions)
 * @param resolvedCount - Number of resolved findings (improvements)
 */
export function classifyDrift(scoreDelta: number | null, newCriticalHighCount: number, resolvedCount: number): DriftClassification {
	// `null` = no score signal, NOT a delta of zero-meaning-stable. Treating it as 0 here
	// neutralises the score thresholds so only the finding-based rules classify. The
	// ungraded case never reaches those rules anyway: `computeDrift` short-circuits to
	// `'inconclusive'` before calling this function whenever either side carries no grade.
	//
	// NOTE: this `?? 0` is DOCUMENTARY, not load-bearing — `delta` is only ever used in
	// relational comparisons below, and JS already evaluates `null > 2` / `null < -2`
	// identically to `0 > 2` / `0 < -2` (verified exhaustively: no reachable input
	// distinguishes the two forms, so no test can guard it). It is kept so the intent is
	// explicit and so a future refactor that does ARITHMETIC on `delta` gets 0 rather
	// than NaN. Do not read its presence as evidence that a test covers it.
	const delta = scoreDelta ?? 0;
	const hasRegressions = newCriticalHighCount > 0;
	const hasImprovements = resolvedCount > 0 || delta > 2;

	// Mixed: both regressions and improvements present
	if (hasRegressions && hasImprovements) return 'mixed';

	// Regressing: score dropped significantly or has critical/high regressions with no improvements
	if (delta < -2 || (hasRegressions && !hasImprovements)) return 'regressing';

	// Improving: score increased significantly and no critical/high regressions
	if (delta > 2 && !hasRegressions) return 'improving';

	// Stable: within threshold and no regressions
	return 'stable';
}

/**
 * Compute drift between a baseline and current ScanScore.
 *
 * Matches findings by `category + title`. New issues (in current but not baseline)
 * are regressions, always: one that the baseline may have missed carries a mark and counts the same.
 * Vanished issues (in baseline but not current) are improvements.
 * `info` findings are observations ("SPF record configured"), not issues, so neither
 * list carries them. A category whose control the current scan measured as absent
 * resolves nothing: the old record's weaknesses vanished with the record. Neither does an
 * issue the current scan could not look up.
 * Same finding with different severity is reported as changed.
 *
 * @param baselineTakenAt - When the baseline was scanned; untrusted, may be anything.
 */
export function computeDrift(
	domain: string,
	baseline: ScanScore & { unreadSpfTargets?: unknown },
	current: ScanScore & { unreadSpfTargets?: string[]; redirectEndUnseen?: boolean },
	baselineTakenAt?: unknown,
): DriftReport {
	const unreadCurrentSpf = hasUnreadSpfTargets(current);
	const unreadBaselineSpf = hasUnreadSpfTargets(baseline);
	// A website check without a score has no findings here, so its scan says it on its own.
	const endUnseenNow = current.redirectEndUnseen === true || isRedirectEndUnseen(unreadParts(current.findings ?? []));
	const partialSpf = unreadCurrentSpf || unreadBaselineSpf;
	const now = Date.now();
	const takenAt = typeof baselineTakenAt === 'string' ? Date.parse(baselineTakenAt) : Number.NaN;
	const hasTakenAt = Number.isFinite(takenAt) && takenAt <= now;
	// Two separate `const`s, not one combined expression: TypeScript's aliased-
	// condition narrowing (4.4+) then lets the ternary below see both sides as
	// non-null, so no `!` assertion is needed (eslint bans them here).
	const baselineGraded = isGraded(baseline);
	const currentGraded = isGraded(current);
	const bothGraded = baselineGraded && currentGraded;
	const totalDelta = baselineGraded && currentGraded && !partialSpf ? current.overall - baseline.overall : null;
	// The engine's `.grade` is the INTERNAL 9-band letter; every customer-visible
	// letter routes through `displayGradeFor` (see `DriftReport.gradeChange`). It
	// returns `null` for an ungraded scan, which `driftGradeText` renders as
	// UNGRADED_DISPLAY — never a substituted letter.
	const gradeChange = { from: displayGradeFor(baseline), to: displayGradeFor(current) };

	// Every derived comparison below (category deltas, resolved/new/changed findings) is
	// gated on `bothGraded`. An ungraded side has no real categoryScores/findings to diff
	// against — computing "deltas" from an ungraded scan's empty categoryScores/findings
	// would render e.g. `spf: 100 -> 0 (-100)` and a baseline's findings as "RESOLVED" for
	// a domain that simply stopped existing, underneath a classification that already says
	// 'inconclusive'. The label must suppress that content, not just sit above it. Empty
	// arrays/object (not omitted fields) so `DriftReport`'s shape and every existing
	// consumer that iterates these fields unconditionally are unaffected; `classification`
	// is the authoritative signal for "nothing was computed" vs. "computed and empty".
	const categoryDeltas: DriftReport['categoryDeltas'] = {};
	const improvements: DriftFinding[] = [];
	const regressions: DriftFinding[] = [];
	const changed: DriftReport['changed'] = [];
	/** Some of the score change comes from a check that one of the scans could not read in full. */
	let pointsUncertain = false;
	/** Points came back only because a check was not read in full. */
	let pointsWithheld = false;
	let redirectEndUnseen = false;

	if (bothGraded) {
		// --- Category deltas (only changed categories) ---
		// A category scored on only ONE side was not measured on the other (a timed-out check is
		// excluded from categoryScores rather than zeroed), so it has nothing to diff against.
		// Defaulting the missing side to 0 rendered `100 -> 0` and ticked its findings off as
		// "Resolved" (SQ-291). Such a category is not comparable: no delta, no finding diff.
		const baseScores = (baseline.categoryScores ?? {}) as Record<string, number | null>;
		const curScores = (current.categoryScores ?? {}) as Record<string, number | null>;
		const notComparable = new Set<string>();
		for (const cat of new Set([...Object.keys(baseScores), ...Object.keys(curScores)])) {
			if (!(cat in baseScores) || !(cat in curScores)) {
				notComparable.add(cat);
				continue;
			}
			const baseVal = baseScores[cat];
			const curVal = curScores[cat];
			if (cat === 'spf' && partialSpf) continue;
			// `null` is no score, so there is no change to give.
			if (baseVal === null || curVal === null) continue;
			if (baseVal !== curVal) {
				categoryDeltas[cat] = { from: baseVal, to: curVal, delta: curVal - baseVal };
			}
		}

		// --- Finding diffs ---
		const baselineMap = new Map<string, Finding>();
		for (const f of baseline.findings ?? []) {
			if (!notComparable.has(f.category)) baselineMap.set(findingKey(f), f);
		}
		const currentMap = new Map<string, Finding>();
		for (const f of current.findings ?? []) {
			if (!notComparable.has(f.category)) currentMap.set(findingKey(f), f);
		}

		// Going from one of these absences to another loses nothing, e.g. publishing keys before the DS record.
		const wasAbsent = new Set<string>((baseline.findings ?? []).filter((f) => ABSENT_CONTROL_TITLES.has(f.title)).map((f) => f.category));
		const controlAbsent = new Set<string>(
			(current.findings ?? [])
				.filter((f) => declaredMissingControl(f) === true || (ABSENT_CONTROL_TITLES.has(f.title) && !wasAbsent.has(f.category)))
				.map((f) => f.category),
		);

		// An issue that the current scan could not look up is not resolved.
		const unreadNow = unreadParts(current.findings ?? []);
		const unreadBefore = unreadParts(baseline.findings ?? []);
		// Without category scores on both sides the total is all there is to go by.
		const hasCategories = Object.keys(baseScores).length > 0 && Object.keys(curScores).length > 0;
		pointsUncertain = hasCategories && (notComparable.size > 0 || unreadNow.size > 0 || unreadBefore.size > 0);

		const heldBack = new Set<string>();

		// Issues in baseline but not in current → improvements (resolved)
		for (const [key, f] of baselineMap) {
			const cur = currentMap.get(key);
			if (!cur) {
				if (f.severity === 'info' || controlAbsent.has(f.category)) continue;
				if ((unreadCurrentSpf && f.category === 'spf') || isUnread(f, unreadNow, domain)) {
					heldBack.add(f.category);
					continue;
				}
				improvements.push({ category: f.category, title: f.title, severity: f.severity, detail: f.detail });
			} else if (cur.severity !== f.severity) {
				changed.push({
					category: f.category,
					title: f.title,
					severity: cur.severity,
					detail: cur.detail,
					previousSeverity: f.severity,
				});
			}
		}

		// The points an unread issue cost came back only because it was not read.
		for (const cat of endUnseenNow ? [...heldBack, 'ssl'] : heldBack) {
			if ((categoryDeltas[cat]?.delta ?? 0) > 0 && !improvements.some((f) => f.category === cat)) {
				delete categoryDeltas[cat];
				pointsWithheld = true;
				if (cat === 'ssl') redirectEndUnseen ||= endUnseenNow;
			}
		}
		// A website check that has a score in only one of the scans moves the total as well.
		if (endUnseenNow && (heldBack.has('ssl') || notComparable.has('ssl'))) redirectEndUnseen = true;
		if (redirectEndUnseen) pointsUncertain = pointsWithheld = true;
		if (hasCategories && notComparable.has('ssl') && (totalDelta ?? 0) > 0) pointsWithheld = true;

		// Issues in current but not in baseline → regressions (new issues)
		for (const [key, f] of currentMap) {
			if (!baselineMap.has(key) && f.severity !== 'info') {
				const mayBeOlder = unreadBaselineSpf && mayHaveBeenUnread(f);
				regressions.push({
					category: f.category,
					title: f.title,
					severity: f.severity,
					detail: f.detail,
					...(mayBeOlder ? { evidence: 'incomplete_before' } : {}),
				});
			}
		}
	}

	// Count critical/high regressions for classification
	// An escalation (by severity rank) INTO critical/high is a regression for classification just
	// like a new critical/high finding; it used to land only in `changed` and leave the verdict
	// "stable" (SQ-291).
	const newCriticalHighCount =
		regressions.filter((f) => f.severity === 'critical' || f.severity === 'high').length +
		changed.filter(
			(f) =>
				(f.severity === 'critical' || f.severity === 'high') && (SEVERITY_RANK[f.severity] ?? 0) > (SEVERITY_RANK[f.previousSeverity] ?? 0),
		).length;

	// Points that moved because a check was not read say nothing about the domain. When there may be
	// such points, the score counts only in a direction that a category measured both times moved in.
	const points = totalDelta ?? 0;
	const measuredMove = Object.values(categoryDeltas).some(({ delta }) => delta * points > 0);
	const comparableDelta = pointsUncertain && !measuredMove ? 0 : points;
	const verdict = classifyDrift(comparableDelta, newCriticalHighCount, improvements.length);
	// With SPF read only in part there is no score change to go by, so a new problem of medium severity
	// or more decides by itself. The scans after this one no longer show it as a change.
	const worse = regressions.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= SEVERITY_RANK.medium);
	const partialVerdict = !worse ? 'inconclusive' : improvements.length > 0 ? 'mixed' : 'regressing';
	const measuredVerdict = (partialSpf || redirectEndUnseen) && verdict === 'stable' ? partialVerdict : verdict;
	const classification = bothGraded ? measuredVerdict : 'inconclusive';

	return {
		domain,
		classification,
		scoreDelta: pointsWithheld ? null : totalDelta,
		gradeChange,
		categoryDeltas,
		improvements,
		regressions,
		changed,
		...(current.unreadSpfTargets?.length ? { unreadSpfTargets: current.unreadSpfTargets } : {}),
		...(redirectEndUnseen ? { redirectEndUnseen } : {}),
		baselineTimestamp: hasTakenAt ? new Date(takenAt).toISOString() : null,
		baselineAgeSeconds: hasTakenAt ? Math.floor((now - takenAt) / 1000) : null,
		timestamp: new Date(now).toISOString(),
	};
}

const REDIRECT_END_NOTE =
	'This scan could not see where the HTTPS redirect ends, so no website problem is counted as fixed and no change of the total score is given.';
const MAY_BE_OLDER_NOTE = 'Part of SPF could not be read last time, so this may be older.';

/** Format a drift report as readable text for MCP clients. */
export function formatDriftReport(report: DriftReport, format: OutputFormat = 'full'): string {
	if (format === 'compact') {
		return formatDriftCompact(report);
	}
	return formatDriftFull(report);
}

/**
 * Render the score-delta token. `null` (either side ungraded) renders as
 * {@link UNGRADED_DISPLAY} — never as `0 pts`, which would read as "stable".
 */
function driftDeltaText(scoreDelta: number | null): string {
	if (scoreDelta === null) return UNGRADED_DISPLAY;
	return `${scoreDelta > 0 ? '+' : ''}${scoreDelta} pts`;
}

/** Render one side of the grade change; an ungraded scan has no letter to show. */
function driftGradeText(grade: string | null): string {
	return grade ?? UNGRADED_DISPLAY;
}

/** When the baseline was taken and how old it is, so "no change" can be read against the gap it covers. */
function driftBaselineText(report: DriftReport): string {
	const age = report.baselineAgeSeconds;
	if (age === null) return 'age unknown (no timestamp in the baseline)';
	const [value, unit] =
		age < 60
			? [age, 'second']
			: age < 3600
				? [Math.floor(age / 60), 'minute']
				: age < 86_400
					? [Math.floor(age / 3600), 'hour']
					: [Math.floor(age / 86_400), 'day'];
	return `scanned ${report.baselineTimestamp}, ${value} ${unit}${value === 1 ? '' : 's'} old`;
}

function formatDriftCompact(report: DriftReport): string {
	const lines: string[] = [];
	lines.push(
		`Drift: ${report.domain} — ${report.classification.toUpperCase()} (${driftDeltaText(report.scoreDelta)}, ${driftGradeText(report.gradeChange.from)} -> ${driftGradeText(report.gradeChange.to)})`,
	);
	lines.push(`Baseline: ${driftBaselineText(report)}`);
	const unreadSpf = unreadSpfNoteFor(report.unreadSpfTargets ?? []);
	if (unreadSpf) lines.push(unreadSpf);
	if (report.redirectEndUnseen) lines.push(REDIRECT_END_NOTE);

	if (Object.keys(report.categoryDeltas).length > 0) {
		const deltas = Object.entries(report.categoryDeltas)
			.map(([cat, d]) => `${cat}: ${d.from}->${d.to}`)
			.join(', ');
		lines.push(`Categories: ${deltas}`);
	}

	if (report.improvements.length > 0) {
		lines.push(`Resolved (${report.improvements.length}): ${report.improvements.map((f) => sanitizeOutputText(f.title, 60)).join(', ')}`);
	}
	if (report.regressions.length > 0) {
		lines.push(
			`New issues (${report.regressions.length}): ${report.regressions.map((f) => `[${f.severity.toUpperCase()}] ${sanitizeOutputText(f.title, 60)}${f.evidence ? ` (${MAY_BE_OLDER_NOTE})` : ''}`).join(', ')}`,
		);
	}
	if (report.changed.length > 0) {
		lines.push(
			`Changed (${report.changed.length}): ${report.changed.map((f) => `${sanitizeOutputText(f.title, 60)} (${f.previousSeverity}->${f.severity})`).join(', ')}`,
		);
	}

	return lines.join('\n');
}

function formatDriftFull(report: DriftReport): string {
	const lines: string[] = [];

	lines.push(`## Drift Analysis: ${report.domain}`);
	lines.push('');
	lines.push(`**Classification:** ${report.classification.toUpperCase()}`);
	lines.push(
		`**Score:** ${driftDeltaText(report.scoreDelta)} (${driftGradeText(report.gradeChange.from)} → ${driftGradeText(report.gradeChange.to)})`,
	);
	lines.push(`**Baseline:** ${driftBaselineText(report)}`);
	lines.push('');
	const unreadSpf = unreadSpfNoteFor(report.unreadSpfTargets ?? []);
	if (unreadSpf) lines.push(unreadSpf, '');
	if (report.redirectEndUnseen) lines.push(REDIRECT_END_NOTE, '');

	// Category deltas
	const deltaEntries = Object.entries(report.categoryDeltas);
	if (deltaEntries.length > 0) {
		lines.push('### Category Changes');
		for (const [cat, d] of deltaEntries) {
			const catArrow = d.delta > 0 ? '📈' : '📉';
			lines.push(`- ${catArrow} **${cat}**: ${d.from} → ${d.to} (${d.delta > 0 ? '+' : ''}${d.delta})`);
		}
		lines.push('');
	}

	// Improvements
	if (report.improvements.length > 0) {
		lines.push('### ✅ Resolved Findings');
		for (const f of report.improvements) {
			lines.push(`- **[${f.severity.toUpperCase()}]** ${sanitizeOutputText(f.title, 120)}`);
			if (f.detail) lines.push(`  ${sanitizeOutputText(f.detail, 200)}`);
		}
		lines.push('');
	}

	// Regressions
	if (report.regressions.length > 0) {
		lines.push('### ❌ New Findings');
		for (const f of report.regressions) {
			lines.push(`- **[${f.severity.toUpperCase()}]** ${sanitizeOutputText(f.title, 120)}`);
			if (f.detail) lines.push(`  ${sanitizeOutputText(f.detail, 200)}`);
			if (f.evidence) lines.push(`  ${MAY_BE_OLDER_NOTE}`);
		}
		lines.push('');
	}

	// Changed severity
	if (report.changed.length > 0) {
		lines.push('### 🔄 Severity Changes');
		for (const f of report.changed) {
			lines.push(`- **${sanitizeOutputText(f.title, 120)}**: ${f.previousSeverity} → ${f.severity}`);
		}
		lines.push('');
	}

	// Summary
	if (report.improvements.length === 0 && report.regressions.length === 0 && report.changed.length === 0) {
		lines.push('No individual finding changes detected.');
	}

	return lines.join('\n');
}
