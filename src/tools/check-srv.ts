// SPDX-License-Identifier: BUSL-1.1

/**
 * SRV Service Discovery Audit tool.
 * Probes common SRV prefixes to map a domain's DNS-visible service footprint.
 * Flags insecure protocol advertisements (plain-text IMAP/POP3/LDAP without encrypted variants).
 *
 * Workers-compatible: uses fetch API only (DNS-over-HTTPS).
 */

import { type CheckResult, buildCheckResult, createFinding } from '../lib/scoring';
import { buildDnsErrorResult } from '../lib/dns-error-result';
import { querySrvRecordsWithRcode } from '../lib/dns';
import type { QueryDnsOptions } from '../lib/dns-types';
import { SRV_PREFIXES, analyzeSrvResults } from './srv-analysis';
import type { SrvProbeResult } from './srv-analysis';

/**
 * Audit SRV service discovery records for a domain.
 *
 * Probes 19 common SRV prefixes (email, calendar, messaging, directory, web) in parallel
 * and analyzes discovered services for security concerns. See {@link SRV_PREFIXES} for the exact list.
 *
 * @param domain - The domain to check (must already be validated and sanitized)
 * @param dnsOptions - Optional DNS query options (e.g., scan-context optimizations)
 * @returns CheckResult with SRV findings
 */
export async function checkSrv(domain: string, dnsOptions?: QueryDnsOptions): Promise<CheckResult> {
	const probes = SRV_PREFIXES.map(async (prefix) => {
		const name = `${prefix}.${domain}`;
		const { records, inconclusive } = await querySrvRecordsWithRcode(name, dnsOptions);
		// SERVFAIL/REFUSED is empty like "no record", but it answered nothing.
		if (inconclusive) throw new Error(`DNS query for ${name} failed`);
		return { prefix, records } as SrvProbeResult;
	});

	const settled = await Promise.allSettled(probes);

	const successful: SrvProbeResult[] = [];
	const failed: string[] = [];

	settled.forEach((result, i) => {
		if (result.status === 'fulfilled') {
			successful.push(result.value);
		} else {
			failed.push(SRV_PREFIXES[i]);
		}
	});

	// If all probes failed, report a DNS error
	if (successful.length === 0) {
		// `medium` through a bare buildCheckResult scored 85 and `passed: true`, so a direct
		// call reported an unmeasured footprint as passing and cached it for the TTL (#900).
		return buildDnsErrorResult('srv', 'SRV', new Error(`DNS query failed: all ${SRV_PREFIXES.length} prefix queries for ${domain} errored`));
	}

	const findings = analyzeSrvResults(successful, new Set(failed));

	// Name the lookups that failed, and keep the incomplete result out of the cache.
	if (failed.length > 0) {
		findings.push(
			createFinding(
				'srv',
				'Some SRV queries failed',
				'info',
				`${failed.length} of ${SRV_PREFIXES.length} SRV prefix queries failed (${failed.join(', ')}). Results may be incomplete.`,
			),
		);
		return { ...buildCheckResult('srv', findings), partial: true };
	}

	return buildCheckResult('srv', findings);
}
