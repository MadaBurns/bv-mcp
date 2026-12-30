// SPDX-License-Identifier: BUSL-1.1

/**
 * SSL/TLS certificate check.
 * Validates SSL certificate by attempting HTTPS connection,
 * checks HSTS configuration, and verifies HTTP->HTTPS redirect.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { CheckResult, FetchFunction, Finding } from '../types';
import { buildCheckResult, createFinding, withVerdict } from '../check-utils';
import {
	getHttpRedirectFindings,
	getHttpsErrorFinding,
	getHttpsFindings,
	getRobotsDisallowedFinding,
	isBlockedProbeStatus,
} from './ssl-analysis';
import { GET_FALLBACK_MIN_BUDGET_MS, tryGetFallback } from './probe-fetch';
import { RobotsDisallowedError } from '../robots-gate';

/** Sanitized, bounded evidence of the operations used to assess HTTPS. */
interface HttpsOperation {
	host: string;
	method: string;
	elapsedMs: number;
	remainingMs: number;
	outcome: 'response' | 'timeout' | 'robots_disallowed' | 'ssrf_rejected' | 'network_error';
	status?: number;
}

function operationFailure(err: unknown): Exclude<HttpsOperation['outcome'], 'response'> {
	if (err instanceof RobotsDisallowedError) return 'robots_disallowed';
	if (err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError')) return 'timeout';
	// This fixed prefix is emitted by the validated safeFetch boundary; never
	// publish raw exception messages or classify timeouts from a target hostname.
	if (err instanceof TypeError && err.message.startsWith('Outbound fetch blocked:')) return 'ssrf_rejected';
	return 'network_error';
}

/** Default HTTPS timeout (ms) */
const HTTPS_TIMEOUT_MS = 4_000;

/**
 * Statuses that mean "this response is not the site's answer about its HTTPS posture", so a
 * GET fallback is worth attempting and, failing that, the category must abstain.
 *
 * This is `isBlockedProbeStatus` PLUS 405. 405 is deliberately absent from that predicate —
 * it is a perfectly real status elsewhere — but on a HEAD probe it means "this method is not
 * allowed", i.e. a refusal to answer, never a measurement of HSTS. Before this, a HEAD 405
 * fell through to the analysis branch and its (typically header-free) response was read as
 * the site's own, manufacturing a confident "No HSTS header" — the same defect family as
 * #972, reached by a different status. The sibling check-http-security already treats
 * 403/405 alike as "retry with GET".
 */
function needsGetFallback(status: number): boolean {
	return isBlockedProbeStatus(status) || status === 405;
}

/**
 * Check SSL/TLS configuration for a domain.
 * Validates HTTPS connectivity, HSTS headers, and HTTP->HTTPS redirect.
 *
 * Requires a fetch function for making HTTP requests.
 */
export async function checkSSL(domain: string, fetchFn: FetchFunction, options?: { timeout?: number }): Promise<CheckResult> {
	const timeoutMs = options?.timeout ?? HTTPS_TIMEOUT_MS;
	const findings: Finding[] = [];
	const operations: HttpsOperation[] = [];
	const startedAt = Date.now();
	const observedFetch: FetchFunction = async (url, init) => {
		const operationStartedAt = Date.now();
		const base = {
			host: new URL(url).hostname,
			method: init?.method === 'GET' ? 'GET' : 'HEAD',
			remainingMs: Math.max(0, timeoutMs - (operationStartedAt - startedAt)),
		};
		try {
			const response = await fetchFn(url, init);
			if (operations.length < 8) {
				operations.push({ ...base, elapsedMs: Math.max(0, Date.now() - operationStartedAt), outcome: 'response', status: response.status });
			}
			return response;
		} catch (err) {
			if (operations.length < 8) {
				operations.push({ ...base, elapsedMs: Math.max(0, Date.now() - operationStartedAt), outcome: operationFailure(err) });
			}
			throw err;
		}
	};
	const stamp = (result: CheckResult): CheckResult =>
		withVerdict({ ...result, metadata: { ...result.metadata, httpsOperations: operations } });

	const {
		findings: httpsFindings,
		reachable,
		robotsDisallowed,
		inconclusive,
		transient,
	} = await checkHttps(domain, observedFetch, timeoutMs);
	findings.push(...httpsFindings);

	// The entire `ssl` category signal comes from fetching the target — when robots.txt disallows
	// it, exclude the category (checkStatus: 'error') rather than scoring a false pass (no other
	// findings = 100) or letting a downstream check run against a target we were told not to touch.
	if (robotsDisallowed) {
		return stamp({ ...buildCheckResult('ssl', findings, undefined), checkStatus: 'error' });
	}

	// A transient connection failure/timeout, or an origin the server itself could not serve
	// (status 0 / 5xx), means the HTTPS/HSTS posture could not be MEASURED. Exclude the category
	// (checkStatus) so a momentary blip doesn't score a false "No HSTS"/"redirect" deficiency, and
	// skip the HTTP-redirect leg (there's nothing reliable to compare it against).
	//
	// The not-assessed SHAPE matters as much as the status (#900 class, pinned by
	// abstention-shape.audit.test.ts): `checkStatus` alone spread over `buildCheckResult`
	// left `score` at whatever the retained finding derived (60 for the critical
	// connection-failure finding, 100 for the info-only 5xx/204/redirect-chain lanes) and
	// `passed: true`, with no `partial`. So scan_domain's transient-zero retry
	// (`checkStatus === 'error' && score === 0`) never re-ran the leg, the non-answer was
	// written to the 5-minute per-check cache, and a direct check_ssl call read as a pass.
	// `score: 0` + `passed: false` is the same contract every other abstention uses
	// (`buildNotAssessedResult`, `buildDnsErrorResult`). Scoring is unchanged: the category
	// was, and is, EXCLUDED by `checkStatus`.
	//
	// `partial: true` (keeps the result OUT of the 5-minute per-check cache) is scoped to the
	// TRANSIENT lanes — a thrown fetch, a no-content 204/205, an unresolved redirect chain —
	// mirroring the sibling check-http-security's `transientUnmeasured`. An origin that
	// answered 0/5xx is an origin-persistent state (the same posture the sibling takes for
	// its 5xx branch) and caches normally; re-probing it every call would not change the answer.
	if (inconclusive) {
		return stamp({
			...buildCheckResult('ssl', findings, reachable),
			score: 0,
			passed: false,
			checkStatus: inconclusive,
			...(transient ? { partial: true } : {}),
		});
	}

	// Only check HTTP redirect if HTTPS is working (no critical findings)
	const hasCritical = findings.some((f) => f.severity === 'critical');
	if (!hasCritical) {
		const redirectResult = await checkHttpRedirect(domain, fetchFn, timeoutMs);
		findings.push(...redirectResult);
	}

	if (findings.length === 0) {
		findings.push(
			createFinding(
				'ssl',
				'HTTPS and HSTS properly configured',
				'info',
				`HTTPS connection succeeded and HSTS header is properly configured for ${domain}. Note: This check scores HTTPS reachability and HSTS policy only. Certificate issuer and expiry are available separately as non-scoring metadata from Certificate Transparency (see the cert module); negotiated TLS version and cipher suite still require a dedicated TLS scanner.`,
			),
		);
	}

	// controlPresent: HTTPS was reachable (the TLS handshake completed). A connection failure/timeout
	// means no working web TLS endpoint → web control absent for profile detection.
	// `partial` keeps a redirect chain cut by a transient failure out of the per-check cache.
	return stamp({ ...buildCheckResult('ssl', findings, reachable), ...(transient ? { partial: true } : {}) });
}

/**
 * Check HTTPS connectivity by attempting a fetch.
 * `reachable` is true when the TLS handshake completed (any HTTP response was received, including
 * redirects/errors); false when the connection failed or timed out; undefined (with
 * `robotsDisallowed: true`) when robots.txt disallowed the fetch and reachability was never determined.
 */
async function checkHttps(
	domain: string,
	fetchFn: FetchFunction,
	timeoutMs: number,
): Promise<{
	findings: Finding[];
	reachable: boolean | undefined;
	robotsDisallowed: boolean;
	inconclusive?: 'timeout' | 'error';
	/** Set when a probe was cut by a transient cause (see checkSSL's `partial` note). */
	transient?: boolean;
}> {
	const findings: Finding[] = [];
	let reachable = false;
	// Set when the HTTPS/HSTS posture could not actually be MEASURED (execution failure or an
	// unassessable origin), as opposed to a real header gap. checkSSL excludes the category from
	// scoring when this is set — see the scoring-engine transientFailures handling.
	let inconclusive: 'timeout' | 'error' | undefined;
	let transient = false;

	try {
		const headStartedAt = Date.now();
		let response = await fetchFn(`https://${domain}`, {
			method: 'HEAD',
			redirect: 'manual',
			signal: AbortSignal.timeout(timeoutMs),
		});
		reachable = true;

		// A refused or server-failed HEAD is NOT proof the origin is unassessable: plenty of
		// origins reject HEAD (403/405) or 500 on it while serving GET normally. The sibling
		// check-http-security has retried with GET since #806/#972, but this check never did,
		// so the two probed the SAME origin in the SAME scan and disagreed about whether it
		// was measurable — http_security reported real headers while ssl abstained.
		//
		// Adopt the fallback ONLY when it is genuinely better evidence: a GET that lands on
		// the same block class stays unmeasured, so a blocked origin still abstains rather
		// than being scored off a challenge page (#972's law). The 204/205 no-content guard
		// below then applies to the adopted response unchanged (#806).
		if (needsGetFallback(response.status)) {
			// The GET fallback gets what's LEFT of timeoutMs, not a fresh copy of it — the pair
			// is bounded by ONE total budget (#1088). tryGetFallback skips the request (and
			// returns null, same as a fetch error) once too little remains for a real answer.
			const remainingMs = Math.max(0, timeoutMs - (Date.now() - headStartedAt));
			const getResponse = await tryGetFallback(`https://${domain}`, fetchFn, remainingMs);
			if (getResponse && !needsGetFallback(getResponse.status)) {
				// Abandon the HEAD response, adopt the GET one. Only status/headers are read from
				// here on (redirect following issues fresh requests), so release the adopted
				// body immediately rather than leaving a stalled stream.
				void response.body?.cancel().catch(() => undefined);
				response = getResponse;
				void response.body?.cancel().catch(() => undefined);
			} else {
				// NOT adopted (same block class, or the fetch failed). Unlike the HEAD probe above
				// a GET carries a real body, so it must be released here too — otherwise every
				// still-blocked origin leaks a stalled stream for the rest of the scan.
				void getResponse?.body?.cancel().catch(() => undefined);
			}
		}

		if (needsGetFallback(response.status)) {
			// Origin-unreachable / server error (e.g. Cloudflare 530), or an edge/WAF/rate-limit
			// block (401/403/429/202 — issue #972, a non-Cloudflare, unfingerprinted UA/TLS block
			// with no vendor body signature to match): the page is NOT assessable, so do NOT emit
			// the "No HSTS"/redirect scored findings — a blocked or transient probe must not read as
			// a security deficiency. One honest info finding + exclude from scoring.
			inconclusive = 'error';
			findings.push(
				createFinding(
					'ssl',
					`HTTPS endpoint not assessable (status ${response.status})`,
					'info',
					`https://${domain} returned status ${response.status}; the HTTPS endpoint could not be reached to assess HSTS/redirect posture, so this control was not assessed.`,
				),
			);
		} else if (response.status === 204 || response.status === 205) {
			// Issue #806 follow-up: a no-content 2xx satisfies neither the redirect nor the error
			// branch, so before this guard its (by definition empty) header set flowed into
			// getHttpsFindings() and produced a confident scored "No HSTS header" finding from a
			// response that delivered no page — the exact defect family #819 fixed on the http://
			// leg (getHttpRedirectFindings) and in the sibling check-http-security. Route it to
			// the same inconclusive/'error' lane as the unassessable-origin branch above so the
			// category is EXCLUDED from scoring and the transient-zero retry can fire. Never
			// `missingControl`: a 204 measured nothing (issue #638 law) — `inconclusive` +
			// `errorKind` are the honest unmeasured markers.
			inconclusive = 'error';
			transient = true;
			findings.push(
				createFinding(
					'ssl',
					'HTTPS response carried no content',
					'info',
					`https://${domain} answered the scanner with HTTP ${response.status} (no content). No page was delivered, so HSTS/redirect posture could not be verified — the response may be an egress anomaly or challenge rather than the site.`,
					{ inconclusive: true, confidence: 'heuristic', errorKind: 'no_content' },
				),
			);
		} else {
			const isRedirect = response.status >= 300 && response.status < 400;
			const location = isRedirect ? response.headers.get('location') : null;
			const isDowngrade = location?.startsWith('http://') ?? false;
			const isHttpsRedirect = isRedirect && !isDowngrade && location !== null;

			const redirectTarget = isDowngrade ? (location ?? undefined) : undefined;
			const hstsHeader = response.headers.get('strict-transport-security');

			// HTTPS→HTTPS redirects are always followed, because a later hop can drop to http://.
			// HSTS on the redirect hop itself is complete evidence (it is where hstspreload.org
			// requires the header), so it is analyzed directly and the end of the chain does not
			// change it. When the hop lacks HSTS, the header may still live on the terminal response
			// only — a common CDN / bare-domain→www layout — so the final page is scored instead.
			// History: an unconditional read here was reverted once already (642cbb3c, 2026-03)
			// because the hop-only read penalized correctly-configured sites, and the replacement
			// guard silently skipped measurement, which #839 showed reads as a false "properly
			// configured" pass. So an unresolvable chain never scores an absence: without HSTS on
			// the hop it routes to the inconclusive lane below, and with it the measured header
			// keeps its score beside a finding that says the end was not seen.
			if (!isHttpsRedirect) {
				findings.push(...getHttpsFindings(domain, redirectTarget, hstsHeader));
			} else {
				// Bounded by what's LEFT of timeoutMs after the HEAD probe (and any GET fallback)
				// already spent part of it (#1093) — HEAD + GET fallback + this chain share ONE
				// total budget, the same contract #1088 established for HEAD+GET alone.
				const remainingMs = Math.max(0, timeoutMs - (Date.now() - headStartedAt));
				const followed = await followHttpsRedirectChain(response, fetchFn, remainingMs);
				// Terminal statuses that measure nothing: origin-unreachable / server error, an
				// edge/WAF/rate-limit block (401/403/429/202 — issue #972), and the #806/#819
				// no-content pair — the same classes the initial-response branches above route to
				// the inconclusive lane, reached via a redirect instead of directly.
				const terminalUnassessable =
					followed.kind === 'final' &&
					(isBlockedProbeStatus(followed.response.status) || followed.response.status === 204 || followed.response.status === 205);
				if (followed.kind === 'downgrade') {
					// The chain left HTTPS mid-flight — same critical downgrade the first-hop
					// `isDowngrade` branch scores, just discovered a hop later.
					findings.push(...getHttpsFindings(domain, followed.target, hstsHeader));
				} else if (followed.kind === 'final' && !terminalUnassessable) {
					findings.push(...getHttpsFindings(domain, undefined, hstsHeader ?? followed.response.headers.get('strict-transport-security')));
				} else {
					// Chain cut (fetch failure / hop cap / unassessable terminal status). Without HSTS
					// on the first hop it was never measured, so exclude the category (#638 law — a cut
					// probe must not be recorded as absence) instead of scoring "No HSTS header" from a
					// hop nobody would ever land on. With it, the header was measured and stays scored;
					// the finding below keeps the unseen end from reading as a clean pass.
					if (hstsHeader === null) {
						inconclusive = followed.kind === 'unresolved' && followed.reason === 'timeout' ? 'timeout' : 'error';
					} else {
						findings.push(...getHttpsFindings(domain, undefined, hstsHeader));
					}
					// A cut chain or a no-content terminal is transient; a terminal 0/5xx is the
					// origin-persistent class (same split as the first-hop branches above).
					transient = followed.kind !== 'final' || followed.response.status === 204 || followed.response.status === 205;
					findings.push(
						createFinding(
							'ssl',
							'HTTPS redirect chain not assessable',
							'info',
							hstsHeader === null
								? `https://${domain} redirects to another HTTPS URL, and the redirect chain could not be followed to a final response, so HSTS posture could not be verified.`
								: `https://${domain} redirects to another HTTPS URL, and the redirect chain could not be followed to a final response, so a later step down to HTTP could not be ruled out.`,
							{
								inconclusive: true,
								confidence: 'heuristic',
								errorKind: 'redirect_chain_unresolved',
								redirectOutcome: followed.kind === 'unresolved' ? followed.cause : 'terminal_unassessable',
							},
						),
					);
				}
			}
		}
	} catch (err) {
		if (err instanceof RobotsDisallowedError) {
			return {
				findings: [getRobotsDisallowedFinding(domain, err.scope)],
				reachable: undefined,
				robotsDisallowed: true,
			};
		}
		const message = operationFailure(err) === 'timeout' ? 'Connection timeout' : 'Connection failed';
		// A thrown fetch is a transient execution failure — exclude the category rather than scoring
		// the connection-failure finding as a real deficiency. The existing finding is retained.
		inconclusive = message === 'Connection timeout' ? 'timeout' : 'error';
		transient = true;
		findings.push(getHttpsErrorFinding(domain, message));
	}

	return { findings, reachable, robotsDisallowed: false, inconclusive, transient };
}

/** Maximum HTTPS→HTTPS hops to follow when hunting the terminal response's HSTS header. */
const MAX_REDIRECT_HOPS = 3;

type RedirectChainResult =
	| { kind: 'final'; response: Response }
	| { kind: 'downgrade'; target: string }
	| {
			kind: 'unresolved';
			reason: 'timeout' | 'error';
			cause: Exclude<HttpsOperation['outcome'], 'response'> | 'invalid_redirect' | 'hop_cap';
	  };

/**
 * Follow an HTTPS→HTTPS redirect chain to its terminal response, to see a later drop to http://
 * and to read HSTS from the page users actually land on. Mirrors `followRedirects` in
 * check-http-security, with one deliberate divergence: where that check analyzes whatever headers it holds when a chain
 * breaks, this one reports `unresolved` so the caller can route to the inconclusive lane —
 * check-ssl's HSTS verdict is scored, and a broken chain measured nothing.
 *
 * SSRF note (same contract as check-http-security's follower): each hop's target hostname is
 * attacker-controlled (`Location:` header). Callers must pass a `fetchFn` that validates the
 * destination before issuing the request — the bv-mcp Worker passes a safeFetch-based wrapper.
 * Embedders that pass raw `fetch` are responsible for their own SSRF protection.
 */
async function followHttpsRedirectChain(response: Response, fetchFn: FetchFunction, budgetMs: number): Promise<RedirectChainResult> {
	// ONE deadline for the whole chain, not a fresh timeout per hop — and, since #1093, that
	// budget is what's LEFT of the check's total timeoutMs after the HEAD probe (and any GET
	// fallback) already spent part of it, not a fresh copy of it: HEAD + GET fallback + chain
	// share ONE total budget, the same contract #1088 established for HEAD+GET alone. A chain
	// that cannot resolve within the remaining allowance reports `unresolved` — the inconclusive
	// lane — rather than stalling.
	const deadlineAt = Date.now() + budgetMs;
	const chainSignal = AbortSignal.timeout(budgetMs);
	let current = response;
	for (let hop = 0; hop < MAX_REDIRECT_HOPS; hop++) {
		const isRedirect = current.status >= 300 && current.status < 400;
		const location = isRedirect ? current.headers.get('location') : null;
		// A non-redirect (or a 3xx with no Location, which delivers its own headers) terminates
		// the chain: analyzable.
		if (!location) return { kind: 'final', response: current };

		let nextUrl: string;
		try {
			nextUrl = new URL(location, current.url || undefined).href;
		} catch {
			return { kind: 'unresolved', reason: 'error', cause: 'invalid_redirect' };
		}
		if (nextUrl.startsWith('http://')) return { kind: 'downgrade', target: nextUrl };
		if (!nextUrl.startsWith('https://')) return { kind: 'unresolved', reason: 'error', cause: 'invalid_redirect' };

		// Below GET_FALLBACK_MIN_BUDGET_MS remaining, a hop cannot return a genuine answer —
		// abstain rather than spend a fetch doomed to abort almost immediately (#1093, mirroring
		// tryGetFallback's own gate).
		if (deadlineAt - Date.now() < GET_FALLBACK_MIN_BUDGET_MS) {
			return { kind: 'unresolved', reason: 'timeout', cause: 'timeout' };
		}

		try {
			// Release the abandoned hop's body so workerd doesn't cancel a stalled stream.
			void current.body?.cancel().catch(() => undefined);
			current = await fetchFn(nextUrl, {
				method: 'HEAD',
				redirect: 'manual',
				signal: chainSignal,
			});
		} catch (err) {
			// Includes SSRF/robots rejection from a gated fetchFn — the chain is unmeasurable,
			// which the caller must NOT score as a header absence.
			const timedOut = operationFailure(err) === 'timeout';
			return { kind: 'unresolved', reason: timedOut ? 'timeout' : 'error', cause: operationFailure(err) };
		}
	}
	const stillRedirecting = current.status >= 300 && current.status < 400 && current.headers.get('location') !== null;
	return stillRedirecting ? { kind: 'unresolved', reason: 'error', cause: 'hop_cap' } : { kind: 'final', response: current };
}

/** Check if HTTP redirects to HTTPS */
async function checkHttpRedirect(domain: string, fetchFn: FetchFunction, timeoutMs: number): Promise<Finding[]> {
	const findings: Finding[] = [];
	try {
		const response = await fetchFn(`http://${domain}`, {
			method: 'HEAD',
			redirect: 'manual',
			signal: AbortSignal.timeout(timeoutMs),
		});
		findings.push(...getHttpRedirectFindings(domain, response.status, response.headers.get('location')));
	} catch {
		// HTTP not available or blocked — not necessarily an issue, skip silently. (Unreachable in
		// the robots-disallowed case: checkSSL returns before this function is ever called.)
	}
	return findings;
}
