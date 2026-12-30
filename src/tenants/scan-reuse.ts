// SPDX-License-Identifier: BUSL-1.1

import { SCORING_MODEL_VERSION } from '../lib/scoring-version';
import { dnsQueryCacheKey } from '../lib/dns-transport';
import type { ScanDomainOptions, ScanDomainResult } from '../tools/scan-domain';
import { computeFingerprint, type DnsQueryFn } from './dns-fingerprint';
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
		snapshot.unmeasured?.includes('spf') ||
		!/^[a-f0-9]{32}$/.test(snapshot.observedFingerprint ?? '') ||
		snapshot.scoringModelVersion !== SCORING_MODEL_VERSION ||
		snapshot.scoringConfigHash !== configHash
	) return null;
	return { snapshot, measuredAt: row.scan_at };
}

type TenantMeasurement = NonNullable<ScanDomainOptions['tenantMeasurement']>;

export function scanTimestamp(scan: ScanDomainResult): number {
	const at = Date.parse(scan.timestamp);
	if (!Number.isFinite(at)) throw new Error('invalid_scan_timestamp');
	return at;
}

// Read only the answers this scan actually used. Missing (including evicted
// SERVFAIL), truncated or late inputs withhold reuse without another DNS trip.
export async function measuredFingerprint(
	domain: string,
	measurement: TenantMeasurement,
	dnsQuery?: DnsQueryFn,
	timeoutMs = 2000,
): Promise<string | null> {
	if (timeoutMs <= 0) return null;
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		const result = await Promise.race([
			computeFingerprint(domain, {
				requireComplete: true,
				dnsQuery: dnsQuery ?? (async (name, type) => {
					// CAA requests validation explicitly (cd=0). Never accept cd=1.
					const response = measurement.queryCache.get(dnsQueryCacheKey(name, type, type === 'CAA'));
					if (!response) throw new Error('unmeasured_dns');
					return response;
				}),
			}),
			new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), timeoutMs); }),
		]);
		return result?.kind === 'ok' ? result.fingerprint : null;
	} catch {
		return null;
	} finally {
		clearTimeout(timer);
	}
}

export async function scanPreflight(
	db: TenantDbHandle,
	domain: string,
	clock: () => number,
	configHash: string,
	forceRefresh?: boolean,
): Promise<Measurement | null> {
	if (forceRefresh) return null;
	try {
		const row = await db.prepare('SELECT result_json, scan_at FROM scans WHERE domain = ? ORDER BY scan_at DESC LIMIT 1')
			.bind(domain).first<ScanRow>();
		// Shared scan cache entries carry no verified DNS observation.
		if (!row) return null;
		const measurement = reusableScan(row, clock(), configHash);
		if (measurement) {
			const saved = await db.prepare('SELECT fingerprint FROM domains WHERE domain = ?').bind(domain).first<{ fingerprint: string | null }>();
			// A late delivery or failed fallback stamp can leave the newest scan
			// associated with a different observation from the domain's.
			const observed = measurement.snapshot.observedFingerprint;
			if (observed !== saved?.fingerprint) return null;
			const fp = await computeFingerprint(domain, { requireComplete: true, dnsOptions: { skipEdgeCache: true } });
			if (fp.kind === 'ok' && fp.fingerprint === observed) return measurement;
		}
	} catch {
		// Preflight is best effort. Fall through to a fresh scan.
	}
	return null;
}
