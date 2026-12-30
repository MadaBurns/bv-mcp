// SPDX-License-Identifier: BUSL-1.1

/**
 * SSL/TLS analysis helpers.
 * Pure functions for analyzing HTTPS connectivity and HSTS headers.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { Finding } from '../types';
import { createFinding } from '../check-utils';
import type { RobotsDisallowScope } from '../robots-gate';
import { describeRobotsScope, robotsAbstentionMetadata } from '../robots-gate';

/**
 * Status codes that mean an edge/WAF/rate-limit block intercepted the probe rather than the
 * origin answering normally (issue #972 — a non-Cloudflare, unfingerprinted UA/TLS-based 403 on
 * a plain nginx origin). None of these establish the origin's real HSTS/redirect posture, so a
 * response carrying one must not be read as the site's own answer — the same #638 law that an
 * unmeasured probe is never scored as "absence" applies here exactly as it does to the 204/205
 * no-content lane already handled by both callers of this predicate.
 *
 * 401/403/429 are the generic auth/forbidden/rate-limit codes WAFs and reverse proxies answer
 * with regardless of vendor — issue #972's origin carries no Cloudflare/Akamai fingerprint to
 * match (`src/lib/waf-detection.ts` is vendor-body-keyed and would miss it), so the fix has to
 * be status-shaped, not body-shaped. 202 is the "Accepted" shape some anti-bot/challenge vendors
 * return for an interstitial or queued check instead of an interactive page.
 *
 * Deliberately NOT included: ordinary 4xx that name a genuine origin response (404, 418, ...) —
 * `getHttpRedirectFindings`'s existing coverage for those statuses is pinned by
 * `ssl-no-content.test.ts` and must keep emitting the real finding. `>=500`/`0` (server error /
 * no response) were already routed to the unmeasured lane by callers; folding them in here lets
 * every call site test one predicate instead of duplicating the range check.
 */
export function isBlockedProbeStatus(status: number): boolean {
	return status === 0 || status >= 500 || status === 401 || status === 403 || status === 429 || status === 202;
}

/**
 * A HEAD probe that was refused, so a GET fallback is worth attempting and, failing that, the
 * response measured nothing.
 *
 * This is `isBlockedProbeStatus` PLUS 405. 405 is deliberately absent from that predicate —
 * it is a perfectly real status elsewhere — but on a HEAD probe it means "this method is not
 * allowed", i.e. a refusal to answer, never a measurement of HSTS or of a redirect. Before this,
 * a HEAD 405 was read as the site's own (typically header-free) page, manufacturing a confident
 * "No HSTS header" — the same defect family as #972, reached by a different status. The sibling
 * check-http-security already treats 403/405 alike as "retry with GET".
 */
export function isRefusedHeadStatus(status: number): boolean {
	return isBlockedProbeStatus(status) || status === 405;
}

/** An answer that delivers no page: 204, 205, and a 304, which only says "use your copy". */
export function isNoContentStatus(status: number): boolean {
	return status === 204 || status === 205 || status === 304;
}

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** The address a browser would go to next, or null. Browsers follow only these five statuses, not every 3xx. */
export function redirectLocation(status: number, location: string | null): string | null {
	return REDIRECT_STATUSES.has(status) ? location : null;
}

export function getHttpsFindings(domain: string, responseUrl: string | undefined, hstsHeader: string | null): Finding[] {
	const findings: Finding[] = [];

	if (responseUrl && responseUrl.startsWith('http://')) {
		findings.push(
			createFinding(
				'ssl',
				'HTTPS redirects to HTTP',
				'critical',
				`${domain} redirects HTTPS requests to HTTP. A visitor whose software follows that address as written is not protected by encryption.`,
			),
		);
	}

	if (!hstsHeader) {
		findings.push(
			createFinding(
				'ssl',
				'No HSTS header',
				'medium',
				`${domain} does not set a Strict-Transport-Security header. HSTS prevents browsers from connecting over plain HTTP.`,
			),
		);
		return findings;
	}

	// RFC 6797 §6.1: `max-age` is REQUIRED and its value may be a quoted-string. Match it as a whole
	// directive (anchored on `;` / start) so a name like `x-max-age` does not count.
	const maxAgeMatch = hstsHeader.match(/(?:^|;)\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*(?=;|$)/i);
	if (!maxAgeMatch) {
		// A user agent ignores an HSTS header without a valid max-age, so this is present-but-invalid,
		// not absent; includeSubDomains is moot until max-age exists.
		findings.push(
			createFinding(
				'ssl',
				'Invalid HSTS header (no max-age)',
				'medium',
				`${domain} sends a Strict-Transport-Security header without a valid max-age directive. RFC 6797 §6.1 requires max-age, so browsers ignore the header and HSTS is not enforced.`,
			),
		);
		return findings;
	}

	const maxAge = parseInt(maxAgeMatch[1] ?? maxAgeMatch[2], 10);
	if (maxAge < 31536000) {
		findings.push(
			maxAge === 0
				? createFinding(
						'ssl',
						'HSTS max-age too short',
						'low',
						`HSTS is switched off: max-age=0 tells browsers to discard any stored HSTS policy for ${domain}. Recommended minimum is 31536000 (1 year).`,
					)
				: createFinding(
						'ssl',
						'HSTS max-age too short',
						'low',
						`HSTS max-age is ${maxAge} seconds (${Math.round(maxAge / 86400)} days). Recommended minimum is 31536000 (1 year).`,
					),
		);
	}

	if (!/includeSubDomains/i.test(hstsHeader)) {
		findings.push(
			createFinding(
				'ssl',
				'HSTS missing includeSubDomains',
				'low',
				'HSTS header does not include the includeSubDomains directive. Subdomains are not protected by HSTS.',
			),
		);
	}

	return findings;
}

/**
 * A thrown `fetch` (timeout, TLS/egress failure, connection refusal, DNS resolution
 * failure for the scanned host, ...) means the scanner never reached the origin — we did
 * not MEASURE the TLS/HSTS posture, we failed to observe it. Issue #638 law: an unmeasured
 * probe must never read as a scored security deficiency, so this returns the same `info` +
 * `inconclusive`/`errorKind` abstention shape as the sibling unassessable-origin lanes in
 * this file (`no_content`, `redirect_chain_unresolved`) and in `check-mta-sts.ts`'s
 * `classifyTransportFailure`, not a `high`/`critical` "may not support HTTPS" / "may not
 * have a valid SSL certificate" finding. `checkSSL` (check-ssl.ts) independently sets
 * `checkStatus` from the same timeout/error split to exclude the category from scoring;
 * this finding carries the matching honest label for what's shown to the caller.
 *
 * The raw upstream error message is deliberately NOT interpolated into the detail: a
 * `high`/`critical` finding is tested by `scoreIndicatesMissingControl`
 * (`MISSING_CONTROL_REGEX` — "missing" / "required" / "not found" / "no ... record") and an
 * upstream error string is attacker/environment-controlled prose that could arm it (the
 * `redactSubjectData` incident this regex already survived once, #345-class). Downgrading to
 * `info` already takes this finding out of that gate's severity precondition; omitting the
 * raw text closes it structurally too, so a future severity change can't reopen it.
 */
export function getHttpsErrorFinding(domain: string, message: string): Finding {
	const isTimeout = message.includes('timeout') || message.includes('abort');
	const errorKind = isTimeout ? 'timeout' : 'transport_error';

	return createFinding(
		'ssl',
		isTimeout ? 'HTTPS connection not assessed (scanner timeout)' : 'HTTPS connection not assessed (transport error)',
		'info',
		isTimeout
			? `The scanner's HTTPS connection attempt to ${domain} did not complete before the timeout, so HTTPS/HSTS posture could not be verified on this run. This is not evidence about ${domain}'s TLS configuration. Retry to re-measure.`
			: `The scanner's HTTPS connection attempt to ${domain} failed before any response was received, so HTTPS/HSTS posture could not be verified on this run. This is not evidence about ${domain}'s TLS configuration. Retry to re-measure.`,
		{ inconclusive: true, confidence: 'heuristic', errorKind },
	);
}

/**
 * Neutral, zero-penalty finding for when the target's robots.txt disallows our
 * scanner — the same abstention posture `getHttpsErrorFinding` now takes for a thrown
 * fetch, distinguished only by cause (a policy the scanner honored, not a probe it lost).
 * This is never a security weakness.
 */
export function getRobotsDisallowedFinding(domain: string, scope: RobotsDisallowScope = 'blanket'): Finding {
	return createFinding(
		'ssl',
		'HTTPS check skipped (robots.txt)',
		'info',
		`${domain}'s robots.txt ${describeRobotsScope(scope)}, so HTTPS/HSTS could not be independently verified. Not scored — see https://www.blackveilsecurity.com/bot-policy.`,
		robotsAbstentionMetadata(scope),
	);
}

/**
 * The plain address was asked, but its answer, or the lack of one, says nothing about a redirect.
 * Never a penalty. `checkSSL` asks it only after HTTPS was measured, and the text says so, because
 * the check's verdict is `not_assessed` when this is its only finding.
 */
export function getHttpRedirectNotAssessedFinding(domain: string, reason: string, metadata: Record<string, unknown>): Finding {
	return createFinding(
		'ssl',
		'HTTP to HTTPS redirect not assessed',
		'info',
		`HTTPS was measured. Whether http://${domain} redirects to HTTPS is unknown, because ${reason}.`,
		{ inconclusive: true, confidence: 'heuristic', ...metadata },
	);
}

export function getHttpRedirectFindings(domain: string, status: number, location: string | null): Finding[] {
	// A no-content answer (204/205/304, issue #806), a refused HEAD (405) or a block/challenge/
	// rate-limit answer (202/401/403/429/5xx, issue #972) shows neither a page nor a redirect: it measured an edge
	// decision, not the origin's redirect posture. So it is never read as a missing redirect, and it
	// is never left out either, because silence reads as a redirect that was checked and found good.
	const noContent = isNoContentStatus(status);
	if (noContent || isRefusedHeadStatus(status)) {
		return [
			getHttpRedirectNotAssessedFinding(domain, `it answered with status ${status}, which shows neither a page nor a redirect`, {
				errorKind: noContent ? 'no_content' : 'blocked_probe',
				status,
			}),
		];
	}

	const target = redirectLocation(status, location);
	if (target && URL.parse(target, `http://${domain}`)?.protocol === 'https:') {
		return [];
	}

	if (target) {
		return [
			createFinding(
				'ssl',
				'HTTP does not redirect to HTTPS',
				'medium',
				`HTTP requests to ${domain} redirect to ${target} instead of HTTPS.`,
			),
		];
	}

	return [
		createFinding(
			'ssl',
			'No HTTP to HTTPS redirect',
			'medium',
			`HTTP requests to ${domain} are not redirected to HTTPS (status ${status}).`,
		),
	];
}
