// SPDX-License-Identifier: BUSL-1.1

/**
 * Wildcard DKIM revocation: a `*._domainkey` TXT record with an empty `p=`.
 *
 * It answers every selector probe, so without this one DNS record reads as one revoked key
 * per name we happened to try. A selector name nobody uses tells the two apart: only a
 * wildcard can answer it.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { DNSQueryFunction, Finding } from '../types';
import { createFinding } from '../check-utils';
import { isInconclusiveRcode, queryWithRcode } from '../dns-rcode';
import { getDkimTagValue } from './dkim-analysis';
import { WILDCARD_PROBE_SELECTOR } from './dkim-selectors';

/** A DKIM key record whose `p=` is present and empty (RFC 6376 §3.6.1 revocation). */
function isRevokedKeyRecord(record: string): boolean {
	const version = getDkimTagValue(record, 'v');
	return getDkimTagValue(record, 'p') === '' && (version === undefined || version.toLowerCase() === 'dkim1');
}

/**
 * One TXT query for the made-up selector. `true` only when it was answered and every record
 * is a revoked key. A failed, inconclusive or empty answer is `false`: nothing was measured,
 * so the caller keeps its ordinary per-selector reading.
 */
export async function detectWildcardRevocation(queryDNS: DNSQueryFunction, domain: string, timeout: number): Promise<boolean> {
	try {
		const { records, rcode } = await queryWithRcode(queryDNS, `${WILDCARD_PROBE_SELECTOR}._domainkey.${domain}`, 'TXT', timeout);
		return !isInconclusiveRcode(rcode) && records.length > 0 && records.every(isRevokedKeyRecord);
	} catch {
		return false;
	}
}

/**
 * Whether the wildcard accounts for everything reported about a selector, given the findings
 * that selector produced. Any other finding means the record says more than "revoked", so the
 * selector keeps its own reporting.
 */
export function isExplainedByWildcard(selectorFindings: Finding[]): boolean {
	return selectorFindings.length === 1 && selectorFindings[0].title.startsWith('Revoked DKIM key:');
}

/**
 * The single finding for a wildcard revocation on a domain that also publishes a real key.
 * The record is described in words because `createFinding` strips `*` from a detail.
 */
export function wildcardRevocationFinding(domain: string): Finding {
	return createFinding(
		'dkim',
		'Wildcard DKIM revocation record',
		'info',
		`The wildcard DKIM record under _domainkey.${domain} has an empty p= tag, so every selector without its own record reads as revoked. This is a deliberate hardening step: a signature made under an unused selector name cannot verify. Selectors with their own record are not affected.`,
		{ signalType: 'dkim', wildcardRevocation: true, detectionMethod: 'selector-probing' },
	);
}

/**
 * Detail for the `DKIM keys revoked` aggregate when a wildcard is behind it. That finding is
 * `high`, so the text must stay clear of the words `scoreIndicatesMissingControl` reads as an
 * absent control ("missing", "required", "not found", "no … record").
 */
export const WILDCARD_KEYS_REVOKED_DETAIL =
	'A wildcard DKIM record has an empty p= tag, which revokes every selector without its own record. None of the selectors tried has a working key. Other selectors may still be active; confirm the selectors used by current senders.';
