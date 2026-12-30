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
	unreadSpfTargets?: unknown;
	/** Carried through so the drift report can state the baseline's age. */
	timestamp?: unknown;
}

const isPlainObject = (value: unknown): value is object => typeof value === 'object' && value !== null && !Array.isArray(value);

/** A category without a score was not measured, which a baseline says by leaving it out. */
const measuredScores = (scores: object) => Object.fromEntries(Object.entries(scores).filter(([, score]) => score !== null));

export function driftBaselineFromScan(scan: SavedScanLike): Record<string, unknown> | null {
	if (scan.score === null || scan.grade === null) return null;
	return {
		overall: scan.score,
		grade: scan.grade,
		categoryScores: measuredScores(scan.categoryScores),
		findings: scan.findings,
		// Kept when malformed too, so that the gate refuses it instead of reading it as a complete scan.
		...(scan.unreadSpfTargets !== undefined ? { unreadSpfTargets: scan.unreadSpfTargets } : {}),
		...(typeof scan.timestamp === 'string' ? { timestamp: scan.timestamp } : {}),
	};
}

/**
 * Normalise caller-supplied baseline JSON: a parsed object with a numeric `score` and no
 * `overall` is treated as a saved scan result. Any other object keeps its shape. In both, one dot at
 * the end of an unread SPF name is taken off: scans saved by 3.142.1 and 3.142.2 can have it.
 */
export function normalizeDriftBaselineInput(parsed: unknown): unknown {
	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return parsed;
	const obj = { ...(parsed as Record<string, unknown>) };
	if (Array.isArray(obj.unreadSpfTargets)) {
		obj.unreadSpfTargets = obj.unreadSpfTargets.map((name: unknown) => (typeof name === 'string' ? name.replace(/\.$/, '') : name));
	}
	if (obj.overall !== undefined || typeof obj.score !== 'number') return obj;
	// Never invent an empty findings list: without the saved findings every current finding would
	// read as new. Leave the input as it is so the gate refuses it.
	if (!Array.isArray(obj.findings)) return obj;
	const categoryScores = isPlainObject(obj.categoryScores) ? measuredScores(obj.categoryScores) : {};
	return (
		driftBaselineFromScan({
			score: obj.score,
			grade: typeof obj.grade === 'string' ? obj.grade : null,
			categoryScores,
			findings: obj.findings,
			unreadSpfTargets: obj.unreadSpfTargets,
			timestamp: obj.timestamp,
		}) ?? obj
	);
}

/**
 * The domain a saved `scan_domain` result was taken for, lower-cased with any trailing dot
 * removed, or `null` when the input carries none (the bare score shape does not).
 */
export function savedScanDomain(parsed: unknown): string | null {
	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
	const domain = (parsed as Record<string, unknown>).domain;
	return typeof domain === 'string' && domain !== '' ? domain.toLowerCase().replace(/\.$/, '') : null;
}
