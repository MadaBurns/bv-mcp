// SPDX-License-Identifier: BUSL-1.1

/**
 * Fast-Flux Detection tool (DoH-adapted).
 * Performs multiple rounds of A/AAAA queries with delays between them,
 * comparing IP answer sets and TTLs across rounds to detect fast-flux behavior.
 *
 * Limitations: DoH resolver caching may mask rotation. Lower fidelity than
 * direct UDP probing.
 *
 * Workers-compatible: uses fetch API only (DNS-over-HTTPS).
 */

import { isInconclusiveRcode } from '@blackveil/dns-checks';
import { queryDns } from '../lib/dns';
import type { QueryDnsOptions } from '../lib/dns-types';
import { buildDnsErrorResult } from '../lib/dns-error-result';
import { buildCheckResult, createFinding } from '../lib/scoring';
import type { CheckResult, CheckCategory, Finding } from '../lib/scoring';
import { SUBJECT_TERMS_METADATA_KEY } from '@blackveil/dns-checks/scoring';

const CATEGORY = 'fast_flux' as CheckCategory;

/** A-record type code */
const TYPE_A = 1;
/** AAAA-record type code */
const TYPE_AAAA = 28;

/**
 * Up to this many addresses of one record type that come and go between rounds, rotation is ordinary: a CDN
 * swapping one answer set of four for another already shows eight. Above it, with a low TTL on that same
 * type, the high finding is raised.
 */
const LOAD_BALANCER_MAX_ADDRESSES = 10;

/** One A or AAAA lookup. `null` means it failed, which is not the same as an empty answer. */
type Lookup = { ips: string[]; minTtl: number } | null;

async function lookup(domain: string, type: 'A' | 'AAAA', dnsOptions?: QueryDnsOptions): Promise<Lookup> {
	try {
		const response = await queryDns(domain, type, false, dnsOptions);
		// SERVFAIL/REFUSED arrives as a successful HTTP response with no answers.
		if (isInconclusiveRcode(response.Status)) return null;
		const answers = (response.Answer ?? []).filter((a) => a.type === (type === 'A' ? TYPE_A : TYPE_AAAA));
		return { ips: answers.map((a) => a.data).sort(), minTtl: Math.min(Infinity, ...answers.map((a) => a.TTL)) };
	} catch {
		return null;
	}
}

/**
 * Detect fast-flux DNS behavior by querying A/AAAA records across multiple rounds.
 *
 * @param domain - The domain to check (must already be validated and sanitized)
 * @param rounds - Number of query rounds (3-5, default 3)
 * @param dnsOptions - Optional DNS query options
 * @param delayMs - Delay between rounds in ms (default 2000; tests can pass 0)
 * @returns CheckResult with fast-flux findings
 */
export async function checkFastFlux(domain: string, rounds?: number, dnsOptions?: QueryDnsOptions, delayMs = 2000): Promise<CheckResult> {
	const effectiveRounds = Math.max(3, Math.min(5, rounds ?? 3));
	const roundResults: [Lookup, Lookup][] = [];

	for (let i = 0; i < effectiveRounds; i++) {
		// Delay between rounds (not before the first)
		if (i > 0 && delayMs > 0) {
			await new Promise((resolve) => setTimeout(resolve, delayMs));
		}

		roundResults.push(await Promise.all([lookup(domain, 'A', dnsOptions), lookup(domain, 'AAAA', dnsOptions)]));
	}

	const lookups = roundResults.flat();
	const completed = lookups.filter((l) => l !== null);
	const failedLookups = lookups.length - completed.length;
	const successfulRounds = completed.filter((l) => l.ips.length > 0);
	// Rotation can only be judged on a record type that returned addresses at least twice.
	const comparable = [0, 1].some((type) => roundResults.filter((round) => (round[type]?.ips.length ?? 0) > 0).length >= 2);

	// Too little was observed: this is a resolver failure, not a measurement. Returning a scored
	// result here would report `passed: true` for a control that never ran (#900).
	if (completed.length === 0 || (failedLookups > 0 && !comparable)) {
		return buildDnsErrorResult(
			CATEGORY,
			'Fast-flux',
			new Error(`DNS query failed: ${failedLookups} of ${lookups.length} A/AAAA lookups across ${effectiveRounds} rounds`),
		);
	}

	if (successfulRounds.length === 0) {
		// Every round answered, and every answer was empty: the domain has no addresses,
		// so it cannot be rotating them. That is a genuine non-flux measurement.
		return buildCheckResult(CATEGORY, [
			createFinding(
				CATEGORY,
				'Stable resolution — no fast-flux indicators',
				'info',
				`${domain} returned no A or AAAA addresses across ${effectiveRounds} rounds. No fast-flux behavior detected.`,
				{
					domain,
					flux_detected: false,
					unique_ips: 0,
					ip_set_changes: 0,
					min_ttl: null,
					rounds: effectiveRounds,
				},
			),
		]) as CheckResult;
	}

	// Compare each record type with its own last completed lookup, so a failed one is never a change.
	const allUniqueIps = new Set<string>();
	const changedRounds = new Set<number>();
	// Low TTL AND many rotating addresses, both on the same record type.
	let fluxDetected = false;
	for (const type of [0, 1]) {
		const roundsSeen = new Map<string, number>();
		let answeredRounds = 0;
		let minTtl = Infinity;
		let previous = '';
		roundResults.forEach((round, i) => {
			const current = round[type];
			if (!current || current.ips.length === 0) return;
			answeredRounds++;
			minTtl = Math.min(minTtl, current.minTtl);
			for (const ip of new Set(current.ips)) {
				roundsSeen.set(ip, (roundsSeen.get(ip) ?? 0) + 1);
				allUniqueIps.add(ip);
			}
			const joined = current.ips.join(',');
			if (previous && previous !== joined) changedRounds.add(i);
			previous = joined;
		});
		const rotating = [...roundsSeen.values()].filter((n) => n < answeredRounds).length;
		if (rotating > LOAD_BALANCER_MAX_ADDRESSES && minTtl < 300) fluxDetected = true;
	}
	const ipSetChanges = changedRounds.size;

	// Find minimum TTL across all rounds
	const overallMinTtl = Math.min(...successfulRounds.map((l) => l.minTtl));

	const findings: Finding[] = [];

	if (fluxDetected) {
		findings.push(
			createFinding(
				CATEGORY,
				'Fast-flux behavior detected',
				'high',
				`${domain} shows fast-flux indicators: ${allUniqueIps.size} unique IPs observed across ${effectiveRounds} rounds with ${ipSetChanges} IP set change(s) and minimum TTL of ${overallMinTtl}s. Rotating IPs with low TTLs are characteristic of fast-flux networks used to evade takedowns.`,
				{
					domain,
					flux_detected: true,
					unique_ips: allUniqueIps.size,
					ip_set_changes: ipSetChanges,
					min_ttl: overallMinTtl,
					rounds: effectiveRounds,
					[SUBJECT_TERMS_METADATA_KEY]: [domain],
				},
			),
		);
	} else {
		findings.push(
			createFinding(
				CATEGORY,
				ipSetChanges > 0 ? 'Address rotation without fast-flux indicators' : 'Stable resolution — no fast-flux indicators',
				'info',
				`${domain}: ${allUniqueIps.size} unique IP(s) and ${ipSetChanges} IP set change(s) across ${effectiveRounds} rounds, minimum TTL ${overallMinTtl === Infinity ? 'N/A' : `${overallMinTtl}s`}. No fast-flux behavior detected${
					ipSetChanges > 0
						? `: ordinary load balancing and CDNs change answers too, and fast-flux is flagged only when more than ${LOAD_BALANCER_MAX_ADDRESSES} addresses of one type rotate with a TTL under 300s`
						: ''
				}.`,
				{
					domain,
					flux_detected: false,
					unique_ips: allUniqueIps.size,
					ip_set_changes: ipSetChanges,
					min_ttl: overallMinTtl === Infinity ? null : overallMinTtl,
					rounds: effectiveRounds,
				},
			),
		);
	}

	if (failedLookups > 0) {
		findings.push(
			createFinding(
				CATEGORY,
				'Some DNS lookups failed',
				'info',
				`${failedLookups} of ${lookups.length} A/AAAA lookups failed. They were not counted as address changes, so rotation may be under-observed.`,
				{ domain, failed_lookups: failedLookups, total_lookups: lookups.length },
			),
		);
	}

	// Disclosure about limitations
	findings.push(
		createFinding(
			CATEGORY,
			'Detection limitations',
			'info',
			'DoH resolver caching may mask IP rotation. This check has lower fidelity than direct UDP probing against authoritative nameservers.',
		),
	);

	const result = buildCheckResult(CATEGORY, findings) as CheckResult;
	// An incomplete run is not cached.
	return failedLookups > 0 ? { ...result, partial: true } : result;
}
