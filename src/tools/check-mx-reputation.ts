// SPDX-License-Identifier: BUSL-1.1

/**
 * MX Reputation check tool.
 * Resolves MX server IPs, checks against major DNSBLs (SpamCop, Barracuda),
 * and validates reverse DNS (PTR) with forward-confirmed rDNS.
 *
 * Spamhaus ZEN is deliberately excluded — bv-mcp queries via shared public
 * resolvers, where ZEN returns refusal codes indistinguishable from a real
 * verdict. See `buildDnsblZones` in `mx-reputation-analysis.ts`.
 *
 * Standalone tool — NOT included in scan_domain due to unpredictable DNSBL
 * response times. Daily quota of 20/day per IP with 60-minute caching.
 *
 * Workers-compatible: uses fetch API only (DNS-over-HTTPS).
 */

import { type CheckResult, type Finding, buildCheckResult, createFinding, withVerdict } from '../lib/scoring';
import { buildDnsErrorResult } from '../lib/dns-error-result';
import { queryDnsRecordsWithRcode, queryMxRecordsWithRcode } from '../lib/dns';
import type { QueryDnsOptions } from '../lib/dns-types';
import { isValidIPv4 } from '../lib/ip-utils';
import {
	analyzePtrRecords,
	analyzeDnsblResults,
	buildDnsblZones,
	classifyDnsblAnswers,
	type DnsblZoneResult,
	reverseIpForDnsbl,
	detectSharedMxProvider,
} from './mx-reputation-analysis';

/** Maximum number of MX hosts to check (bounds outbound query count). */
const MAX_MX_HOSTS = 3;

/** Max PTR names forward-resolved per address. Whoever controls the address decides how many it publishes. */
const MAX_PTR_NAMES_PER_IP = 10;

/** Answer data for one lookup. SERVFAIL/REFUSED rejects: an unanswered query is not an empty answer. */
async function lookup(name: string, type: 'A' | 'AAAA' | 'PTR', dnsOptions?: QueryDnsOptions): Promise<string[]> {
	const outcome = await queryDnsRecordsWithRcode(name, type, dnsOptions);
	if (outcome.inconclusive) throw new Error(`DNS query for ${type} records of ${name} was not answered`);
	return outcome.records;
}

/**
 * Check mail server reputation and reverse DNS for a domain.
 *
 * For each MX host (up to 3):
 * 1. Resolves A records to get server IPs
 * 2. Validates PTR records and FCrDNS consistency
 * 3. Checks IP against major DNSBLs
 *
 * @param domain - The domain to check (must already be validated and sanitized)
 * @param dnsOptions - Optional DNS query options
 * @returns CheckResult with MX reputation findings
 */
export async function checkMxReputation(domain: string, dnsOptions?: QueryDnsOptions): Promise<CheckResult> {
	const findings: Finding[] = [];
	let ptrNamesCut = false;
	let lookupFailed = false;
	let blocklistAnswered = false;

	// Step 1: Query MX records
	let mxRecords: Array<{ priority: number; exchange: string }>;
	try {
		const outcome = await queryMxRecordsWithRcode(domain, dnsOptions);
		if (outcome.inconclusive) throw new Error(`DNS query for MX records of ${domain} was not answered`);
		mxRecords = outcome.records;
	} catch (err) {
		// Nothing was measured. The `medium` finding this branch used to emit scored 85 with
		// `passed: true`, and because this tool caches for 60 minutes and the result was not
		// `partial`, it pinned that non-answer for the whole TTL (#900).
		return buildDnsErrorResult('mx_reputation', 'MX reputation', err) as CheckResult;
	}

	// Step 2: No MX records — nothing to check
	if (mxRecords.length === 0) {
		findings.push(
			createFinding(
				'mx_reputation',
				'No MX records — skipping reputation check',
				'info',
				`${domain} has no MX records. Mail server reputation checks are not applicable.`,
			),
		);
		return buildCheckResult('mx_reputation', findings);
	}

	// Step 3: Check each MX host (limit to first MAX_MX_HOSTS)
	const hostsToCheck = mxRecords.slice(0, MAX_MX_HOSTS);

	for (const mx of hostsToCheck) {
		const mxHost = mx.exchange;
		if (!mxHost || mxHost === '.') continue;

		// Detect shared email provider (Google Workspace, Microsoft 365, etc.)
		// to contextualise DNSBL results — shared-infrastructure IPs don't reflect
		// the individual domain's sending reputation.
		const sharedProvider = detectSharedMxProvider(mxHost);

		try {
			// Resolve A records for MX host
			const rawIps = await lookup(mxHost, 'A', dnsOptions);
			if (rawIps.length === 0) {
				// An IPv6-only host is reachable; only the IPv4 reputation checks cannot run.
				if ((await lookup(mxHost, 'AAAA', dnsOptions)).length > 0) {
					findings.push(
						createFinding(
							'mx_reputation',
							`IPv6-only MX host ${mxHost} — reputation not checked`,
							'info',
							`MX host ${mxHost} publishes only IPv6 addresses. The blocklist and reverse DNS checks cover IPv4, so neither was run for this host.`,
							{ mxHost },
						),
					);
					continue;
				}
				findings.push(
					createFinding(
						'mx_reputation',
						`No A record for MX host ${mxHost}`,
						'medium',
						`MX host ${mxHost} does not resolve to any IP addresses. This mail server is unreachable.`,
						{ mxHost },
					),
				);
				continue;
			}

			const invalidIps = [...new Set(rawIps.filter((ip) => !isValidIPv4(ip)))];
			const ips = [...new Set(rawIps.filter(isValidIPv4))];
			if (ips.length === 0) {
				findings.push(
					createFinding(
						'mx_reputation',
						`No valid IPv4 address for MX host ${mxHost}`,
						'medium',
						`MX host ${mxHost} returned A record data, but none of the values were valid IPv4 addresses. Reputation checks were skipped for this host.`,
						{ mxHost, invalidIps },
					),
				);
				continue;
			}

			// Check the first valid IPv4 address of each MX host.
			const ip = ips[0];

			// PTR check
			try {
				const reverseName = `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
				const publishedPtrNames = (await lookup(reverseName, 'PTR', dnsOptions)).map((name) => name.replace(/\.$/, ''));
				const ptrHostnames = publishedPtrNames.slice(0, MAX_PTR_NAMES_PER_IP);
				if (ptrHostnames.length < publishedPtrNames.length) ptrNamesCut = true;

				// FCrDNS verification: resolve A records for each PTR hostname
				const forwardIps: string[] = [];
				let forwardFailed = false;
				for (const ptrHost of ptrHostnames) {
					try {
						const resolved = await lookup(ptrHost, 'A', dnsOptions);
						forwardIps.push(...resolved);
					} catch {
						// The confirming address may be behind this name, so no mismatch can be claimed.
						forwardFailed = true;
					}
				}

				// `sharedProvider` must be threaded here, not just used for DNSBL below:
				// without it the rDNS findings scored `medium` against infrastructure the
				// domain owner does not operate (Cloudflare Email Security publishes no
				// PTR at all → 3 x medium = -45 on every customer domain).
				if (ptrHostnames.length < publishedPtrNames.length && !forwardIps.includes(ip)) {
					// The confirming name may be one that was not looked up, so no mismatch is claimed.
					findings.push(
						createFinding(
							'mx_reputation',
							`Reverse DNS partly checked for MX server ${ip}`,
							'info',
							`IP ${ip} publishes ${publishedPtrNames.length} reverse DNS names. The first ${ptrHostnames.length} were looked up and none resolves back to it.`,
							{ ip, ptrNameCount: publishedPtrNames.length, ptrNamesChecked: ptrHostnames.length },
						),
					);
				} else if (forwardFailed && !forwardIps.includes(ip)) {
					lookupFailed = true;
					findings.push(
						createFinding(
							'mx_reputation',
							`Forward-confirmed reverse DNS not checked for ${ip}`,
							'info',
							`A forward lookup for a reverse DNS name of ${ip} failed, so it could not be confirmed either way.`,
							{ ip, ptrHostnames },
						),
					);
				} else {
					findings.push(...analyzePtrRecords(ip, ptrHostnames, forwardIps, sharedProvider));
				}
			} catch {
				lookupFailed = true;
				findings.push(
					createFinding(
						'mx_reputation',
						`PTR lookup failed for ${ip}`,
						'info',
						`Could not query reverse DNS for MX server IP ${ip} (host: ${mxHost}), so it was not checked.`,
						{ ip, mxHost },
					),
				);
			}

			// DNSBL checks — classify each zone's answer codes rather than treating
			// any A-record as a listing. Spamhaus returns 127.255.255.254 for queries
			// via public resolvers ("refused, not listed"); the scanner runs through
			// Workers' DoH (a public resolver), so without classification the refusal
			// would silently surface as a high-severity false-positive listing.
			// See `classifyDnsblAnswers` for the 127.0.0.X vs 127.255.255.X semantics.
			const dnsblZones = buildDnsblZones();
			const dnsblResults: DnsblZoneResult[] = [];

			for (const zone of dnsblZones) {
				const queryName = `${reverseIpForDnsbl(ip)}.${zone}`;
				try {
					const answers = await lookup(queryName, 'A', dnsOptions);
					const { status, returnCodes } = classifyDnsblAnswers(answers);
					blocklistAnswered = true;
					dnsblResults.push({
						zone,
						status,
						returnCodes: returnCodes.length > 0 ? returnCodes : undefined,
					});
				} catch {
					// Transport failure or SERVFAIL, NOT NXDOMAIN: the zone gave no verdict, so it must not
					// be scored as `not_listed` — that would let a dead resolver produce an
					// affirmative "not listed on any checked DNSBLs" (#900).
					lookupFailed = true;
					dnsblResults.push({ zone, status: 'error' });
				}
			}

			findings.push(...analyzeDnsblResults(ip, dnsblResults, sharedProvider));
		} catch {
			lookupFailed = true;
			findings.push(
				createFinding(
					'mx_reputation',
					`Reputation check failed for ${mxHost}`,
					'info',
					`A DNS lookup for MX host ${mxHost} failed, so it was not checked. Partial results may be available for other MX hosts.`,
					{ mxHost },
				),
			);
		}
	}

	// Handle edge case where all MX hosts were null/dot
	if (findings.length === 0) {
		findings.push(
			createFinding(
				'mx_reputation',
				'No valid MX hosts to check',
				'info',
				`All MX records for ${domain} point to null hosts. Mail server reputation checks are not applicable.`,
			),
		);
	}

	const result = buildCheckResult('mx_reputation', findings);
	// Lookups failed and no blocklist ever answered: reputation was not measured, so no score.
	if (lookupFailed && !blocklistAnswered) {
		return withVerdict({ ...result, score: 0, passed: false, checkStatus: 'error' as const, partial: true });
	}
	return ptrNamesCut || lookupFailed ? { ...result, partial: true } : result;
}
