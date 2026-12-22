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

import type { CheckResult, DNSQueryFunction, Finding } from '../types';
import { buildNotAssessedResult, createFinding } from '../check-utils';
import { isInconclusiveRcode, queryWithRcode } from '../dns-rcode';
import { type DkimKeyInventoryEntry, getDkimTagValue } from './dkim-analysis';
import { WILDCARD_PROBE_SELECTOR, WILDCARD_RETRY_SELECTOR } from './dkim-selectors';

/** A DKIM key record whose `p=` is present and empty (RFC 6376 §3.6.1 revocation). */
function isRevokedKeyRecord(record: string): boolean {
	const version = getDkimTagValue(record, 'v');
	return getDkimTagValue(record, 'p') === '' && (version === undefined || version.toLowerCase() === 'dkim1');
}

/**
 * What a made-up selector showed. `unread` means the lookup failed or was inconclusive, so
 * nothing was measured; an empty answer is a measurement and reads as `not-revoked`.
 */
export type WildcardReading = 'revoked' | 'not-revoked' | 'unread';

/** One TXT query for a made-up selector. Never rejects. */
async function readMadeUpSelector(queryDNS: DNSQueryFunction, selector: string, domain: string, timeout: number): Promise<WildcardReading> {
	try {
		const { records, rcode } = await queryWithRcode(queryDNS, `${selector}._domainkey.${domain}`, 'TXT', timeout);
		if (isInconclusiveRcode(rcode)) return 'unread';
		return records.length > 0 && records.every(isRevokedKeyRecord) ? 'revoked' : 'not-revoked';
	} catch {
		return 'unread';
	}
}

/** Share of the check's `timeout` after which a first lookup still running gets a second one beside it. */
const SECOND_LOOKUP_SHARE = 0.5;
/** Share of the check's `timeout` after which neither lookup is waited for. Callers may cut the check off at `timeout` itself. */
const GIVE_UP_SHARE = 0.99;

/**
 * Look for a wildcard revocation, with a second lookup when the first fails or is slow.
 *
 * One failed lookup must not decide how every revoked-looking selector is counted. The first
 * lookup keeps its full timeout, and the second runs beside it from halfway, so a slow answer
 * still counts. The first readable answer wins.
 *
 * `selectorsDone` settles with the selector lookups. Until then there is nothing to gain by
 * giving up: the check is waiting anyway, and time spent queued behind them is not a failure.
 */
export async function detectWildcardRevocation(
	queryDNS: DNSQueryFunction,
	domain: string,
	timeout: number,
	selectorsDone: Promise<unknown>,
): Promise<WildcardReading> {
	const startedAt = Date.now();
	const timers: ReturnType<typeof setTimeout>[] = [];
	const elapsed = (share: number) => new Promise<'unread'>((resolve) => timers.push(setTimeout(() => resolve('unread'), timeout * share)));

	const first = readMadeUpSelector(queryDNS, WILDCARD_PROBE_SELECTOR, domain, timeout);
	const second = Promise.race([first, elapsed(SECOND_LOOKUP_SHARE)]).then((reading) => {
		const remaining = Math.floor(timeout * GIVE_UP_SHARE) - (Date.now() - startedAt);
		if (reading !== 'unread' || remaining <= 0) return reading;
		return readMadeUpSelector(queryDNS, WILDCARD_RETRY_SELECTOR, domain, remaining);
	});
	const gaveUp = Promise.all([elapsed(GIVE_UP_SHARE), selectorsDone]).then((): WildcardReading => 'unread');

	try {
		return await Promise.race([
			first.then((reading) => (reading === 'unread' ? second : reading)),
			second.then((reading) => (reading === 'unread' ? first : reading)),
			gaveUp,
		]);
	} finally {
		timers.forEach(clearTimeout);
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

/** Marks the made-up lookup as a failed measurement. Never `missingControl`: nothing was shown absent. */
const UNREAD_METADATA = { signalType: 'dkim', inconclusive: true, errorKind: 'dns_error', detectionMethod: 'selector-probing' };

/**
 * The abstention for a domain whose only fault could be its revoked-looking selectors, which may
 * be one wildcard record or many revoked keys. The two score far apart, so neither is reported.
 * What was read about the working key is kept: its `info` findings, its inventory entry and
 * `controlPresent`.
 */
export function wildcardUnreadResult(
	domain: string,
	revokedSelectors: number,
	keyFindings: Finding[],
	dkimKeys: DkimKeyInventoryEntry[],
): CheckResult {
	const finding = createFinding(
		'dkim',
		'DKIM not assessed — wildcard record could not be read',
		'info',
		`${revokedSelectors} tested DKIM selector(s) for ${domain} read as revoked, and the DNS lookups that tell one wildcard record apart from separate revoked keys failed. A selector with a published key was also seen. This is not evidence of a fault in the domain: the category is excluded from scoring rather than penalised. Re-run the check once name resolution is working.`,
		UNREAD_METADATA,
	);
	return {
		...buildNotAssessedResult('dkim', finding, 'error'),
		findings: [...keyFindings, finding],
		controlPresent: true,
		metadata: { dkimKeys },
	};
}

/** Says the same beside a verdict that stands without the lookup. */
export function wildcardUnreadFinding(revokedSelectors: number, hasValidKey: boolean): Finding {
	const consequence = hasValidKey
		? 'They are left out of this result, which covers only the selectors that publish something else.'
		: 'None of the selectors tried has a working key in either case.';
	return createFinding(
		'dkim',
		'Wildcard DKIM record could not be read',
		'info',
		`${revokedSelectors} tested DKIM selector(s) read as revoked. They may all come from a single wildcard record, but the DNS lookups that would show that failed. ${consequence} Re-run the check once name resolution is working.`,
		UNREAD_METADATA,
	);
}

/**
 * Detail for the `DKIM keys revoked` aggregate when a wildcard is behind it. That finding is
 * `high`, so the text must stay clear of the words `scoreIndicatesMissingControl` reads as an
 * absent control ("missing", "required", "not found", "no … record").
 */
export const WILDCARD_KEYS_REVOKED_DETAIL =
	'A wildcard DKIM record has an empty p= tag, which revokes every selector without its own record. None of the selectors tried has a working key. Other selectors may still be active; confirm the selectors used by current senders.';
