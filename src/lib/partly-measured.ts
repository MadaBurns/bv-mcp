// SPDX-License-Identifier: BUSL-1.1

/**
 * Which completed checks could not look everywhere. Such a check has a score and findings, but a
 * finding missing from it may only be one it could not read. A comparison of two scans must not
 * call that finding resolved.
 */

import type { Finding } from '@blackveil/dns-checks/scoring';

/** Checks that score what they could read when one of the lookups they depend on failed. */
const LOOKUP_DEPENDENT: ReadonlySet<string> = new Set(['dkim', 'dane', 'dane_https']);

/**
 * True when `findings`, all of one `category`, say that part of the check was not measured this
 * time. For a takeover sweep: a name's lookup failed, a fingerprint request was cut short, or the
 * certificate index did not answer. A target DNS can never judge does not count, because no later
 * sweep judges it either.
 */
export function isPartlyMeasured(category: string, findings: readonly Pick<Finding, 'metadata'>[]): boolean {
	if (category === 'subdomain_takeover') {
		return findings.some(
			({ metadata }) =>
				metadata?.reason === 'names_not_checked' || metadata?.errorKind === 'timeout' || metadata?.ctIndexFallback === 'failed',
		);
	}
	return LOOKUP_DEPENDENT.has(category) && findings.some(({ metadata }) => metadata?.inconclusive === true && metadata.errorKind === 'dns_error');
}
