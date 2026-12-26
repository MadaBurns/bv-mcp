// SPDX-License-Identifier: BUSL-1.1

import { SCORING_MODEL_VERSION } from '../lib/scoring-version';
import type { ScanDomainResult } from '../tools/scan-domain';
import { computeFingerprint, fingerprintsDiffer } from './dns-fingerprint';
import { parseTenantScanSnapshot, type TenantScanSnapshot } from './scan-snapshot';
import type { TenantDbHandle } from './tenant-resolver';

type Measurement = { snapshot: TenantScanSnapshot; measuredAt: number };
type ScanRow = { result_json: string; scan_at: number };

function currentMeasurement(measuredAt: number, now: number): boolean {
	const age = now - measuredAt;
	return Number.isFinite(measuredAt) && age >= 0 && age < 86_400_000;
}

export function reusableScan(row: ScanRow, now: number, configHash: string): Measurement | null {
	if (!currentMeasurement(row.scan_at, now)) return null;
	const snapshot = parseTenantScanSnapshot(row.result_json);
	if (
		!snapshot ||
		snapshot.score === null ||
		!snapshot.grade ||
		snapshot.refusedLookups !== 0 ||
		snapshot.observedFingerprint === null ||
		snapshot.scoringModelVersion !== SCORING_MODEL_VERSION ||
		snapshot.scoringConfigHash !== configHash
	) return null;
	return { snapshot, measuredAt: row.scan_at };
}

// Inspect the original cache entry before scanDomain applies legacy defaults.
// The full scan omits a zero refusal count, unlike the compact D1 snapshot.
export function acceptCachedMeasurement(scan: ScanDomainResult, now: number, configHash: string): boolean {
	return (
		currentMeasurement(Date.parse(scan.timestamp), now) &&
		scan.scoringModelVersion === SCORING_MODEL_VERSION &&
		scan.scoringConfigHash === configHash &&
		scan.score?.overall != null &&
		!!scan.score.grade &&
		(scan.refusedLookups ?? 0) === 0
	);
}

export async function scanPreflight(
	db: TenantDbHandle,
	domain: string,
	clock: () => number,
	configHash: string,
	forceRefresh?: boolean,
): Promise<{ measurement?: Measurement; forceRefresh: boolean }> {
	if (forceRefresh) return { forceRefresh: true };
	try {
		const row = await db.prepare('SELECT result_json, scan_at FROM scans WHERE domain = ? ORDER BY scan_at DESC LIMIT 1')
			.bind(domain).first<ScanRow>();
		// A new domain may already have a valid measurement in the shared cache.
		if (!row) return { forceRefresh: false };
		const measurement = reusableScan(row, clock(), configHash);
		if (measurement) {
			const saved = await db.prepare('SELECT fingerprint FROM domains WHERE domain = ?').bind(domain).first<{ fingerprint: string | null }>();
			// A late delivery or failed fallback stamp can leave the newest scan
			// associated with a different observation from the domain's.
			const observed = measurement.snapshot.observedFingerprint;
			if (observed !== undefined && observed !== saved?.fingerprint) return { forceRefresh: true };
			const fp = await computeFingerprint(domain);
			if (fp.kind === 'ok' && !fingerprintsDiffer(fp.fingerprint, saved?.fingerprint ?? null)) {
				return { measurement, forceRefresh: false };
			}
		}
	} catch {
		// Preflight is best effort. Fall through to a fresh scan.
	}
	return { forceRefresh: true };
}
