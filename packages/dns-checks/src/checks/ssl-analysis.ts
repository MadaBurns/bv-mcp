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

export function getHttpsFindings(domain: string, responseUrl: string | undefined, hstsHeader: string | null): Finding[] {
	const findings: Finding[] = [];

	if (responseUrl && responseUrl.startsWith('http://')) {
		findings.push(
			createFinding(
				'ssl',
				'HTTPS redirects to HTTP',
				'critical',
				`${domain} redirects HTTPS requests to HTTP, exposing traffic to interception.`,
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

export function getHttpRedirectFindings(domain: string, status: number, location: string | null): Finding[] {
	// Issue #806: a no-content 2xx (204/205) on the plain-HTTP probe delivered no page
	// and measured nothing about redirect posture (observed live: google.com's real
	// http:// answer is a 301, yet an egress anomaly produced "No HTTP to HTTPS
	// redirect (status 204)"). Skip the sub-probe as unmeasured — matching
	// checkHttpRedirect's silent-skip posture for a failed HTTP probe — instead of
	// letting the catch-all below emit a scored claim. Real statuses (200, 4xx,
	// 3xx→http) keep their behavior.
	if (status === 204 || status === 205) {
		return [];
	}

	// Issue #972: a block/challenge/rate-limit response on the plain-HTTP probe (401/403/429/5xx/202)
	// measured an edge decision, not the origin's redirect posture — the catch-all below would
	// otherwise read it as "not redirected" and publish a confident deficiency for a probe that
	// never reached the real vhost (observed live: a 202 interstitial reported as "No HTTP to
	// HTTPS redirect (status 202)" on an origin that does 301 for every honest client). Same
	// unmeasured-not-absent posture as the 204/205 guard above; skip silently exactly like a
	// failed fetch already does in `checkHttpRedirect`'s catch block.
	if (isBlockedProbeStatus(status)) {
		return [];
	}

	if (status >= 300 && status < 400 && location?.startsWith('https://')) {
		return [];
	}

	if (status >= 300 && status < 400 && location && !location.startsWith('https://')) {
		return [
			createFinding(
				'ssl',
				'HTTP does not redirect to HTTPS',
				'medium',
				`HTTP requests to ${domain} redirect to ${location} instead of HTTPS.`,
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
