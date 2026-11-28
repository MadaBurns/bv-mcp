// SPDX-License-Identifier: BUSL-1.1

/**
 * Convert a saved `scan_domain` structured result (full or compact format) into the
 * ScanScore-shaped baseline that `analyze_drift` diffs against.
 *
 * A structured scan result carries `score`; a drift baseline carries `overall`. This is the
 * single converter shared by the CLI (`drift compare`) and the tool's caller-JSON path, so the
 * two entry points cannot disagree. Pure and dependency-free: safe for the Worker and the CLI.
 *
 * Returns `null` when the scan was never graded (null `score` or `grade`); callers decide how
 * to refuse. It does not decide usability beyond that: `isUsableDriftBaseline` stays the gate.
 */
export interface SavedScanLike {
	score: number | null;
	grade: string | null;
	categoryScores: Record<string, number | null>;
	findings: unknown[];
}

export function driftBaselineFromScan(scan: SavedScanLike): Record<string, unknown> | null {
	if (scan.score === null || scan.grade === null) return null;
	return {
		overall: scan.score,
		grade: scan.grade,
		categoryScores: Object.fromEntries(Object.entries(scan.categoryScores).filter((entry): entry is [string, number] => entry[1] !== null)),
		findings: scan.findings,
	};
}

/**
 * Normalise caller-supplied baseline JSON: a parsed object with a numeric `score` and no
 * `overall` is treated as a saved scan result. Anything else is returned unchanged.
 */
export function normalizeDriftBaselineInput(parsed: unknown): unknown {
	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return parsed;
	const obj = parsed as Record<string, unknown>;
	if (obj.overall !== undefined || typeof obj.score !== 'number') return parsed;
	const categoryScores =
		typeof obj.categoryScores === 'object' && obj.categoryScores !== null ? (obj.categoryScores as Record<string, number | null>) : {};
	return (
		driftBaselineFromScan({
			score: obj.score,
			grade: typeof obj.grade === 'string' ? obj.grade : null,
			categoryScores,
			findings: Array.isArray(obj.findings) ? obj.findings : [],
		}) ?? parsed
	);
}
