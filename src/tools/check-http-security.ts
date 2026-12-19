// SPDX-License-Identifier: BUSL-1.1

/**
 * HTTP security headers check tool.
 * Thin wrapper around @blackveil/dns-checks — delegates all analysis to the shared package.
 * Post-augments with CDN provider detection from response headers.
 *
 * Dual-fetch with header union (stability fix): fires two parallel HEAD fetches
 * to eliminate score fluctuations caused by CDN edge nodes returning different
 * security header sets. Headers are merged (union semantics) before being
 * passed to the package's analysis layer.
 */

import {
	checkHTTPSecurity,
	withRobotsGate,
	SCANNER_USER_AGENT,
	createRobotsGroupCache,
	HTTP_SECURITY_MAX_REDIRECT_HOPS,
} from '@blackveil/dns-checks';
import type { FetchFunction } from '@blackveil/dns-checks';
import { createRobotsProvenance, type RobotsProvenance } from '../lib/robots-provenance';
import type { CheckResult } from '../lib/scoring';
import { buildCheckResult, createFinding, withVerdict } from '../lib/scoring';
import { HTTPS_TIMEOUT_MS } from '../lib/config';
import { safeFetch } from '../lib/safe-fetch';
import { composeSignal, withAbortSignal } from '../lib/abort-signal';
import { looksLikeWaf, detectWafEvent, buildWafFinding } from '../lib/waf-detection';
import { readBoundedText } from '../lib/response-body';
import { withRobotsFetchMemo, type RobotsFetchMemo } from '../lib/robots-memo';
import { createFetchBudget, type FetchBudget } from '../lib/fetch-budget';

/** Security headers to merge (union) across dual fetches. */
const MERGE_HEADERS = [
	'content-security-policy',
	'x-frame-options',
	'x-content-type-options',
	'permissions-policy',
	'referrer-policy',
	'cross-origin-resource-policy',
	'cross-origin-opener-policy',
	'cross-origin-embedder-policy',
] as const;

/**
 * Maximum manual redirect hops to follow during dual-fetch probes.
 *
 * Imported from the package (SQ-204) rather than hardcoded here — this used to be a separate
 * `= 5` local constant, independent of the package's own `followRedirects` cap (3). A wrapper
 * cap larger than the package's meant the dual-fetch pre-probe could exhaust ITS OWN cap while
 * still redirecting and hand the package a synthetic "final" response that was never actually
 * final, defeating the package's exhausted-cap abstention (see check-http-security.ts there).
 * One constant, imported here, keeps the two hop budgets from disagreeing again.
 */
const MAX_REDIRECT_HOPS = HTTP_SECURITY_MAX_REDIRECT_HOPS;

/**
 * Vendor-specific, origin-set CDN headers worth carrying forward across redirect
 * hops. These are exactly the tier-1 signals `detectCdnProvider` inspects — they
 * cannot be injected by a transit edge (unlike `server`, which the Cloudflare
 * Worker egress rewrites to `cloudflare` on every hop; see v3.3.12 lesson). A CDN
 * commonly fronts the FINAL hop of a chain (e.g. apex → intermediate → CDN-fronted
 * target), but the signal can also appear on an intermediate hop; the final
 * response captured for security analysis would otherwise lose it.
 *
 * `server` is deliberately excluded — carrying it forward would resurrect the
 * 100%-false-positive Cloudflare bug.
 */
const CDN_SIGNAL_HEADERS = [
	'x-cdn',
	'x-iinfo',
	'x-sucuri-id',
	'x-sucuri-cache',
	'x-vercel-id',
	'x-vercel-cache',
	'x-amz-cf-id',
	'via',
	'x-akamai-transformed',
	'x-check-cacheable',
	'x-served-by',
] as const;

/** Copy any CDN-signal headers present on `from` into `into` (first writer wins). */
function accumulateCdnSignals(into: Headers, from: Headers): void {
	for (const header of CDN_SIGNAL_HEADERS) {
		const value = from.get(header);
		if (value !== null && !into.has(header)) into.set(header, value);
	}
}

/**
 * Detect CDN provider from HTTP response headers. Returns provider name or null.
 *
 * Vendor-specific high-precision headers are checked BEFORE generic Cloudflare
 * signals, because `cf-ray` alone is not a reliable origin-CDN signal: the
 * scanner runs inside a Cloudflare Worker, and Cloudflare's edge adds `cf-ray`
 * to the response of every outbound `fetch()` for tracing — even when the
 * origin is on Imperva, Akamai, AWS, etc. Detecting Cloudflare requires an
 * origin-set signal (`server: cloudflare`, `cf-cache-status`, or `cf-mitigated`),
 * not just a `cf-ray` that may have been injected by our own egress.
 */
function detectCdnProvider(headers: Headers): string | null {
	// 1. Vendor-specific headers (high-precision, can't be spoofed by transit edges).
	if (headers.get('x-cdn')?.toLowerCase() === 'imperva' || headers.get('x-iinfo')) {
		return 'Imperva';
	}
	if (headers.get('x-sucuri-id') || headers.get('x-sucuri-cache')) {
		return 'Sucuri';
	}
	if (headers.get('x-vercel-id') || headers.get('x-vercel-cache')) {
		return 'Vercel';
	}
	if (headers.get('x-amz-cf-id') || headers.get('via')?.includes('CloudFront')) {
		return 'CloudFront';
	}
	if (headers.get('x-akamai-transformed') || headers.get('x-check-cacheable')) {
		return 'Akamai';
	}
	const servedBy = headers.get('x-served-by') ?? '';
	if (servedBy.includes('cache') || headers.get('via')?.toLowerCase().includes('varnish')) {
		return 'Fastly';
	}
	// 2. Cloudflare — **removed.** No header-based detection of Cloudflare is
	// possible when the scanner runs from inside a Cloudflare Worker, because
	// CF's outbound `fetch()` infrastructure rewrites the response's `server`
	// header to `cloudflare` on EVERY response — confirmed empirically by
	// v3.3.11's diagnostic instrumentation, which observed `server: cloudflare`
	// on responses from google.com (origin: `server: gws`) and github.com
	// (origin: `server: github.com`). `cf-ray` is added for tracing and
	// `cf-cache-status: DYNAMIC` is added by CF's edge cache layer. None of
	// these signals can distinguish "origin is on CF" from "response transited
	// CF's edge", so this function returns null for Cloudflare. The
	// vendor-specific rules above (Imperva, Sucuri, Vercel, CloudFront,
	// Akamai, Fastly) still work because they use origin-set headers that
	// CF cannot impersonate.
	//
	// NOTE: Cloudflare customers are NOT undetected overall — the header path
	// just abstains. The scan-level CDN attribution closes the CF case via the
	// ASN tier (`src/lib/cdn-asn-detection.ts`, v3.3.20): the apex A-record
	// resolves to AS13335 → "Cloudflare", origin-set and immune to the
	// `server:` rewrite. Verified live (discord.com, 1password.com →
	// "Cloudflare"). That is the IP-range/ASN path foreshadowed here; it lives
	// in the post-processing CDN tier, not in this header function.
	return null;
}

/**
 * The final response of a redirect chain, plus a union of vendor-specific CDN
 * signal headers observed only on the chain's INTERMEDIATE (redirecting) hops.
 * The final response keeps its own headers intact (inspect them directly for the
 * ORIGIN's CDN); `edgeSignals` captures any CDN fronting a redirect hop (e.g. an
 * apex 301 served by CloudFront ahead of a Fastly-served www origin) so the two
 * can be attributed separately ("origin: Fastly, edge: CloudFront") instead of
 * the edge signal shadowing the origin.
 *
 * `hopFailed` is true when a redirect hop's fetch THREW (budget exhaustion, abort,
 * timeout, SSRF or robots rejection) and the chain stopped on the last 3xx it had —
 * as opposed to exhausting MAX_REDIRECT_HOPS on real 3xx answers (SQ-208).
 */
type RedirectResult = { response: Response; edgeSignals: Headers; hopFailed: boolean };

/**
 * Fetch a URL with HEAD and follow up to MAX_REDIRECT_HOPS HTTPS redirects
 * manually. Mirrors the package's own redirect follow logic — used only for the
 * dual-fetch probe ahead of the package call. Accumulates vendor-specific CDN
 * headers from each hop that REDIRECTS (intermediate hops only) into
 * `edgeSignals`; the final (non-redirect) response is returned with its own
 * headers untouched so origin-vs-edge CDN attribution stays distinct.
 */
async function fetchWithRedirects(
	url: string,
	timeoutMs: number,
	gates: GatedFetchers,
	callerSignal?: AbortSignal,
): Promise<RedirectResult> {
	const edgeSignals = new Headers();
	let hopFailed = false;
	// Initial fetch goes to https://<domain> where <domain> is already validated
	// upstream. Use raw fetch to keep the cost off the validation path. Subsequent
	// redirect targets ARE attacker-controlled (Location header) and go via
	// safeFetch (H3 fix from 2026-05-08 security audit).
	//
	// R7: compose the per-fetch timeout with the caller's scan-/per-check-level
	// abort signal so a scan timeout cancels the in-flight HTTPS probe instead of
	// orphaning the subrequest. Absent caller signal → timeout-only (unchanged).
	let response = await gates.gatedFetch(
		url,
		composeSignal(
			{
				method: 'HEAD',
				redirect: 'manual',
				signal: AbortSignal.timeout(timeoutMs),
			},
			callerSignal,
		),
	);

	for (let hop = 0; hop < MAX_REDIRECT_HOPS; hop++) {
		const status = response.status;
		const isRedirect =
			(status >= 300 && status < 400) || String(response.type) === 'opaqueredirect' || (status === 0 && response.headers.get('location'));
		if (!isRedirect) break;

		// This hop redirects, so it is an intermediate/edge hop — harvest its CDN
		// signals into edgeSignals BEFORE following. The hop we eventually stop on
		// (non-redirect) is the origin and is left out of edgeSignals.
		accumulateCdnSignals(edgeSignals, response.headers);
		// Only .headers/.status were ever read on this hop and `response` is about
		// to be overwritten by the next hop's fetch — drain its body so it doesn't
		// trip the platform's "stalled HTTP response" deadlock-prevention warning.
		void response.body?.cancel().catch(() => undefined);

		const location = response.headers.get('location');
		if (!location) break;

		let nextUrl: string;
		try {
			nextUrl = new URL(location, response.url || undefined).href;
		} catch {
			break;
		}
		if (!nextUrl.startsWith('https://')) break;

		try {
			response = await gates.gatedSafeFetch(
				nextUrl,
				composeSignal(
					{
						method: 'HEAD',
						redirect: 'manual',
						signal: AbortSignal.timeout(timeoutMs),
					},
					callerSignal,
				),
			);
		} catch {
			// safeFetch throws TypeError on a blocked target (SSRF protection); withRobotsGate
			// throws RobotsDisallowedError on a disallowed redirect target; the fetch budget
			// rejects with a plain Error once it is spent; a stalled hop aborts. All cases: fall
			// out of the redirect loop and let analysis run with whatever headers we already
			// collected — a hostile, disallowed OR cut redirect hop is treated like a network
			// error, not a crash. `hopFailed` tells the caller the chain ended here, not at the
			// hop cap (see capturingFetch in checkHttpSecurityInner).
			hopFailed = true;
			break;
		}
	}

	return { response, edgeSignals, hopFailed };
}

/**
 * Merge security headers from two responses using union semantics.
 * If a security header exists in either response, it is included in the result.
 * Non-security headers are preserved from the primary response, with any
 * additional non-security headers from the secondary response also included
 * (useful for CDN detection).
 */
function mergeSecurityHeaders(a: Headers, b: Headers): Headers {
	const merged = new Headers();
	// Copy everything from response A first (primary)
	a.forEach((value, key) => merged.set(key, value));
	// Union the security headers from B — only fill gaps, don't overwrite
	for (const header of MERGE_HEADERS) {
		if (!merged.has(header) && b.has(header)) {
			merged.set(header, b.get(header)!);
		}
	}
	// Copy any non-security headers from B that A didn't have (for CDN detection)
	b.forEach((value, key) => {
		if (!merged.has(key)) merged.set(key, value);
	});
	return merged;
}

/**
 * Fire two parallel HEAD fetches and return merged headers when at least one
 * returned a usable (2xx/3xx) response. Returns `null` when neither response
 * is usable so the package's own fetch path (including GET fallback for
 * 403/405) handles the error branch.
 */
async function dualFetchHeaders(
	domain: string,
	timeoutMs: number,
	gates: GatedFetchers,
	callerSignal?: AbortSignal,
): Promise<{ headers: Headers; edgeSignals: Headers; ok: boolean; status: number; usable: boolean; hopFailed: boolean } | null> {
	const url = `https://${domain}`;
	const results = await Promise.allSettled([
		fetchWithRedirects(url, timeoutMs, gates, callerSignal),
		fetchWithRedirects(url, timeoutMs, gates, callerSignal),
	]);

	const settled = results.filter((r): r is PromiseFulfilledResult<RedirectResult> => r.status === 'fulfilled').map((r) => r.value);

	if (settled.length === 0) return null;

	// Union of vendor-specific CDN signals seen on the INTERMEDIATE (redirecting)
	// hops of EITHER probe's chain. Returned alongside (NOT folded into) the
	// analysed headers so the caller can attribute the redirector's CDN (edge)
	// separately from the final origin's own headers, instead of an edge signal
	// shadowing the origin. Not in MERGE_HEADERS, so security analysis is unaffected.
	const edgeSignals = new Headers();
	for (const s of settled) accumulateCdnSignals(edgeSignals, s.edgeSignals);
	const hopFailed = settled.some((s) => s.hopFailed);

	const responses = settled.map((s) => s.response);
	// Only .headers/.status/.ok/.type are ever read below — no caller of this
	// function reads a body. Drain all of them now so an unread HEAD-probe body
	// doesn't trip the platform's "stalled HTTP response" deadlock-prevention warning.
	await Promise.all(
		responses.map(async (response) => {
			if (!response.body || response.body.locked) return;
			await response.body.cancel().catch(() => undefined);
		}),
	);

	// Only treat 2xx/3xx as usable headers for analysis.
	const usable = responses.filter((r) => r.ok || (r.status >= 300 && r.status < 400));
	if (usable.length === 0) {
		// Both probes are 4xx. Surface a Cloudflare-flagged response so WAF-event detection can
		// attribute/short-circuit it; otherwise return null so the package's GET-fallback handles
		// it as a generic block. usable:false means "don't analyze these headers as the site's".
		const cf = responses.find((r) => looksLikeWaf(r.headers));
		if (cf) return { headers: cf.headers, edgeSignals, ok: false, status: cf.status, usable: false, hopFailed };
		return null;
	}

	if (usable.length === 1) {
		return { headers: usable[0].headers, edgeSignals, ok: usable[0].ok, status: usable[0].status, usable: true, hopFailed };
	}

	const merged = mergeSecurityHeaders(usable[0].headers, usable[1].headers);
	// Issue #806 follow-up: `ok` alone let an anomalous no-content 204/205 (which satisfies
	// `response.ok`) win primary over a real 200 whenever it settled into usable[0] — the
	// synthetic Response then carried status 204 with the MERGED real headers, and the
	// package's no-content guard discarded a genuine measurement (order-dependent flap).
	// Prefer a usable probe that actually delivered content; only when EVERY usable probe
	// is no-content does the old preference apply (and the package guard then rightly
	// routes it to the unmeasured lane).
	const isNoContent = (r: Response) => r.status === 204 || r.status === 205;
	const contentful = usable.filter((r) => !isNoContent(r));
	const pool = contentful.length > 0 ? contentful : usable;
	const primary = pool.find((r) => r.ok) ?? pool[0];
	return { headers: merged, edgeSignals, ok: primary.ok, status: primary.status, usable: true, hopFailed };
}

/**
 * Fetch the page body for WAF challenge fingerprinting.
 * Returns an empty string on error (fail-open — WAF detection should not block normal analysis).
 */
const WAF_BODY_MAX_BYTES = 64 * 1024;

/** Read only the prefix needed for WAF challenge fingerprinting. */
export async function readWafResponseBody(response: Response): Promise<string> {
	// Real Fetch responses expose a stream. The fallback keeps lightweight test
	// doubles and non-standard Fetcher implementations compatible.
	if (!response.body) return (await response.text()).slice(0, WAF_BODY_MAX_BYTES);
	return readBoundedText(response.body, WAF_BODY_MAX_BYTES);
}

async function fetchBodyForWafDetection(url: string, timeoutMs: number, gates: GatedFetchers, callerSignal?: AbortSignal): Promise<string> {
	try {
		const response = await gates.gatedFetch(
			url,
			composeSignal(
				{
					method: 'GET',
					redirect: 'manual',
					signal: AbortSignal.timeout(timeoutMs),
				},
				callerSignal,
			),
		);
		return await readWafResponseBody(response);
	} catch {
		return '';
	}
}

/**
 * Check HTTP security headers for a domain.
 *
 * Strategy: fire two parallel HEAD fetches, union the security headers, then
 * pass a synthetic Response with the merged headers to `checkHTTPSecurity()`
 * from the package. If both probes fail (or both return non-usable statuses
 * like 403/405), fall through to the package's own fetch so it can surface
 * the right error finding (connection failed, WAF block with GET fallback,
 * etc.).
 *
 * Also detects CDN provider from the analyzed headers and adds an info
 * finding when a CDN is fronting the origin.
 *
 * WAF/CDN challenge pages are fingerprinted early (after the dual-fetch)
 * and short-circuit the header analysis — returning checkStatus='error'
 * with a single info finding instead of misleading header-missing findings.
 */
/**
 * Total wall-clock budget across all fetches (dual-fetch + WAF body + package
 * GET fallback). Protects against compound timeouts when remote hosts stall
 * partway through the handshake. Production telemetry (2026-04-25 probe)
 * observed a single domain driving p99 to 28s — this cap guarantees any
 * single-domain pathology stays well under the Cloudflare Worker CPU ceiling.
 */
const TOTAL_BUDGET_MS = 10_000;

/**
 * How far behind the per-fetch budget the total-budget race is armed (issue #674).
 *
 * Sized to be comfortably longer than the check's own non-fetch work but still
 * inside the per-check kill: `fetchBudgetFor` already reserves 750ms below
 * `PER_CHECK_TIMEOUT_MS`, so arming the race 400ms after the fetch budget still
 * leaves ~350ms of headroom before `safeCheck` fires.
 */
const BUDGET_RACE_MARGIN_MS = 400;

/**
 * Isolate-lifetime robots.txt decision cache shared by both gate roles (issue #745).
 *
 * Provenance is reported through a construction-time callback, so a gate must be
 * built per invocation to attribute its decisions to the right call. This cache
 * keep the memoization the module-scope gates used to provide: the gate object is
 * new each call, the robots.txt decisions it reads are not. Namespaced keys keep
 * `fetch` and SSRF-validating `safeFetch` outcomes semantically isolated, while
 * one cache makes their count and 4 MiB retained-byte ceiling truly aggregate.
 */
const DEFAULT_GROUP_CACHE = createRobotsGroupCache();

/** The pair of robots-gated fetchers this check's call sites use. */
interface GatedFetchers {
	gatedFetch: FetchFunction;
	gatedSafeFetch: FetchFunction;
}

/**
 * Resolve the gated fetchers for one invocation (issue #641).
 *
 * Every gated fetch these produce reports its robots.txt decision to `provenance`
 * (issue #745) — the gate objects are per invocation for exactly that reason.
 *
 * No memo (direct tool call) → a pair over the isolate-lifetime decision cache
 * above, so robots.txt is still resolved at most once per host per isolate.
 *
 * Memo supplied (a `scan_domain` fan-out) → a fresh gate pair whose inner fetches
 * share the SCAN's robots.txt memo, so `https://<domain>/robots.txt` is fetched once
 * for `ssl` + `http_security` combined instead of once each. This also collapses the
 * two transport roles onto one shared fetch. Building the gates per call is pure
 * closure allocation; the network saving is what matters. Both roles share one
 * per-invocation byte budget while namespaced entries preserve their decisions.
 */
function resolveGates(
	robotsMemo: RobotsFetchMemo | undefined,
	budget: FetchBudget,
	budgeted: boolean,
	provenance: RobotsProvenance,
): GatedFetchers {
	if (!robotsMemo && !budgeted) {
		// Same fetch functions and aggregate decision-cache budget as the module pair;
		// namespaces prevent one transport role's failure from deciding the other.
		return {
			gatedFetch: withRobotsGate((url, init) => fetch(url, init), {
				userAgent: SCANNER_USER_AGENT,
				groupCache: DEFAULT_GROUP_CACHE,
				cacheNamespace: 'plain',
				onRobotsResolution: provenance.onResolution,
			}),
			gatedSafeFetch: withRobotsGate((url, init) => safeFetch(url, init), {
				userAgent: SCANNER_USER_AGENT,
				groupCache: DEFAULT_GROUP_CACHE,
				cacheNamespace: 'safe',
				onRobotsResolution: provenance.onResolution,
			}),
		};
	}
	const invocationGroupCache = createRobotsGroupCache();
	// Budget INNERMOST, as in check-ssl: the gate's own robots.txt fetch and the
	// memo's miss-path both delegate down through it, so every leg is metered —
	// including the one the check does not issue itself. Hoisting it outside the
	// gate would leave the robots fetch unbudgeted, which is the specific cost that
	// pushed the sibling check over its budget in #641.
	return {
		gatedFetch: withRobotsGate(
			withRobotsFetchMemo(
				budget.wrap((url, init) => fetch(url, init)),
				robotsMemo,
			),
			{
				userAgent: SCANNER_USER_AGENT,
				groupCache: invocationGroupCache,
				cacheNamespace: 'plain',
				onRobotsResolution: provenance.onResolution,
			},
		),
		gatedSafeFetch: withRobotsGate(
			withRobotsFetchMemo(
				budget.wrap((url, init) => safeFetch(url, init)),
				robotsMemo,
			),
			{
				userAgent: SCANNER_USER_AGENT,
				groupCache: invocationGroupCache,
				cacheNamespace: 'safe',
				onRobotsResolution: provenance.onResolution,
			},
		),
	};
}

export async function checkHttpSecurity(
	domain: string,
	options: {
		signal?: AbortSignal;
		robotsMemo?: RobotsFetchMemo;
		/**
		 * Wall-clock this check's fetches may collectively consume (issue #674).
		 *
		 * `TOTAL_BUDGET_MS` alone could never fire under `scan_domain`: at 10s it is
		 * LARGER than the 8s `PER_CHECK_TIMEOUT_MS`, so `safeCheck` always won the race
		 * and the guard was dead code on the one path where the check is not the only
		 * thing running. It stays live for direct callers, who are bounded only by the
		 * 28s `TOOL_CALL_TIMEOUT_MS` — the constant was right for one caller and wrong
		 * for the other.
		 *
		 * Supplying this does two things: it clamps the total-budget race below the
		 * per-check kill, and — the part that actually matters — it bounds each
		 * INDIVIDUAL fetch by what remains. Merely lowering the total would swap one
		 * lost category for another; budgeting the fetches lets the check finish and
		 * REPORT what it measured, because `dualFetchHeaders` is `allSettled` and the
		 * redirect loop breaks on a throw, so a budget-cut leg degrades to
		 * "analyse what we have" rather than to nothing.
		 *
		 * Absent (every direct `check_http_security` call) → unchanged behaviour.
		 */
		budgetMs?: number;
	} = {},
): Promise<CheckResult> {
	// One clock for both mechanisms: the per-fetch budget and the total-budget race
	// start together, so the race can never fire before the fetches it is guarding.
	const budget = createFetchBudget(options.budgetMs);
	// ⚠️ The race must sit strictly BEHIND the fetch budget, never level with it.
	// Clamping it to `budgetMs` outright looks right and is wrong: both would then
	// fire on the same tick, the race would frequently win, and the check would
	// return its "could not complete" timeout result — throwing away the headers the
	// graceful path had just salvaged. That converts a category we can still report
	// into one we cannot, which is the opposite of the fix. The margin lets the
	// fetch-level abort land first and leaves the race as what it should be: a
	// backstop for a stall OUTSIDE the fetches (parsing, WAF analysis) that the
	// per-fetch budget cannot see.
	const totalBudgetMs =
		options.budgetMs === undefined ? TOTAL_BUDGET_MS : Math.min(TOTAL_BUDGET_MS, options.budgetMs + BUDGET_RACE_MARGIN_MS);
	let budgetTimeoutId: ReturnType<typeof setTimeout> | undefined;
	// Abort in-flight fetches when the budget is exceeded rather than merely
	// out-racing them: a bare setTimeout race left the loser's fetch running with
	// its eventual Response never read, which is exactly what the platform's
	// "stalled HTTP response ... canceled to prevent deadlock" warning flags.
	const budgetController = new AbortController();
	const budgetExceeded = new Promise<'budget_exceeded'>((resolve) => {
		budgetTimeoutId = setTimeout(() => {
			budgetController.abort();
			resolve('budget_exceeded');
		}, totalBudgetMs);
	});
	const innerSignal = options.signal ? AbortSignal.any([options.signal, budgetController.signal]) : budgetController.signal;
	// Records which branch of the robots gate decided this invocation (issue #745),
	// including the fail-open ones. Observation only: it emits no finding and the
	// stamp lands on `metadata`, which nothing in the scoring path reads.
	const provenance = createRobotsProvenance(domain);
	const innerPromise = checkHttpSecurityInner(
		domain,
		resolveGates(options.robotsMemo, budget, options.budgetMs !== undefined, provenance),
		innerSignal,
	);
	// The abort above makes innerPromise reject shortly after budgetExceeded has
	// already won the race below — attach a no-op catch so that expected,
	// already-handled-via-the-timeout-finding rejection doesn't surface as an
	// unhandled rejection.
	innerPromise.catch(() => undefined);
	try {
		const raced = await Promise.race([innerPromise, budgetExceeded]);
		if (raced === 'budget_exceeded') {
			// No `missingControl: true` (issue #638) — see the contract note on `buildWafFinding`
			// in lib/waf-detection.ts, and the identical repair on the sibling stall path in
			// check-mta-sts.ts. A budget timeout aborted the fetch before any header was read, so
			// it measured NOTHING; asserting absence would be a claim of fact derived from a
			// failed measurement. `checkStatus: 'timeout'` below is what excludes the category
			// from scoring — the metadata never was what drove it.
			//
			// This was latent rather than live: the `isUnanalyzable` guard further down already
			// short-circuits on `checkStatus === 'timeout'` before consulting `missingControl`,
			// so no behaviour changes here. It is repaired because the flag would have zeroed the
			// category as a genuine absence the moment that precedence shifted — the exact trap
			// #638 identified on the WAF path.
			const finding = createFinding(
				'http_security',
				'HTTP security check timed out',
				'high',
				`Could not complete HTTP security header analysis for ${domain} within ${totalBudgetMs}ms. Host was likely unreachable or extremely slow.`,
				{ inconclusive: true, confidence: 'heuristic', errorKind: 'timeout' },
			);
			const base = buildCheckResult('http_security', [finding]);
			// `partial: true` — a budget cut is transient, so the abstention must not be served
			// from the 5-minute per-check cache (#900 class; both cache predicates are `!partial`).
			return provenance.stamp(withVerdict({ ...base, score: 0, passed: false, checkStatus: 'timeout', partial: true }));
		}
		return provenance.stamp(raced);
	} finally {
		if (budgetTimeoutId !== undefined) clearTimeout(budgetTimeoutId);
	}
}

async function checkHttpSecurityInner(domain: string, gates: GatedFetchers, callerSignal?: AbortSignal): Promise<CheckResult> {
	const dualResult = await dualFetchHeaders(domain, HTTPS_TIMEOUT_MS, gates, callerSignal);

	// WAF/CDN event detection — runs on usable (2xx/3xx) AND Cloudflare-flagged 4xx responses,
	// short-circuiting before header analysis so a challenge/block page is never mis-read as the site.
	if (dualResult) {
		const headersForWaf = dualResult.headers;
		const body = looksLikeWaf(headersForWaf)
			? await fetchBodyForWafDetection(`https://${domain}`, HTTPS_TIMEOUT_MS, gates, callerSignal)
			: undefined;
		const event = detectWafEvent(headersForWaf, body, dualResult.status);
		if (event) {
			const provider = event.provider.charAt(0).toUpperCase() + event.provider.slice(1);
			let title: string;
			let detail: string;
			if (event.kind === 'block') {
				title = `${provider} WAF blocked external header inspection`;
				detail = `https://${domain} returned an HTTP ${dualResult.status} ${provider} block page, not the site. Security headers cannot be inspected externally.`;
			} else if (event.kind === 'edge-artifact') {
				// An HTTP 401 carrying edge signals rather than an origin auth requirement (issue #567),
				// so we deliberately avoid the misleading "requires authentication" wording. The detail
				// stays hedged ("may receive a different response"): being stopped at the edge does not
				// establish what any other client class gets at this URL (issue #664).
				title = `${provider} edge challenged the HTTP security probe`;
				detail =
					`https://${domain} returned HTTP ${dualResult.status} to the scanner while presenting ${provider} edge signals; ` +
					`the request was challenged/blocked at the edge, not authenticated at the origin. A normal client may receive a different ` +
					`response at this URL, so security headers are not externally verifiable here.`;
			} else {
				title = `${provider} WAF challenge intercepted`;
				detail = `The fetched response appears to be a ${provider} challenge page, not the real site. Header analysis is inconclusive.`;
			}
			const finding = buildWafFinding('http_security', event, dualResult.status, { title, detail });
			const base = buildCheckResult('http_security', [finding]);
			return withVerdict({ ...base, score: 0, passed: false, checkStatus: 'error' });
		}
	}

	let capturedHeaders: Headers | null = null;
	let servedSynthetic = false;

	const capturingFetch: typeof fetch = async (input, init) => {
		// Only feed the dual-fetch headers to the package when they came from a usable (2xx/3xx)
		// response. A non-event 4xx (usable:false) falls through to the package's GET-fallback,
		// which surfaces the generic "blocked by security appliance" finding.
		if (dualResult && dualResult.usable) {
			// When the synthetic is a 3xx, the package follows its Location and calls back here
			// for each hop, so this must replay how the pre-probe's chain actually ended. Three
			// rulings meet here (SQ-208):
			//   - #674: a stalled/budget-cut hop keeps the category MEASURED from the held 3xx.
			//     So when the pre-probe chain ended on a hop that THREW (any kind: the fetch
			//     budget's plain Error, AbortError, TimeoutError, SSRF/robots rejection), fail
			//     the package's follow-up hop with a NON-abort error. The package then keeps and
			//     analyses the held 3xx instead of re-following the synthetic.
			//   - #1093: the package's own stalled hop is deadlineExceeded → checkStatus
			//     'timeout', excluded from scoring. That path and its `deadlineExceededFinding`
			//     were never reachable through this wrapper (before SQ-204 the package just
			//     re-followed the synthetic 3xx), and a non-abort error keeps it that way.
			//   - SQ-204: abstain (`redirect_chain_unresolved`) only on a real 3xx loop. Re-serving
			//     the synthetic 3xx is correct only when the pre-probe made MAX_REDIRECT_HOPS real
			//     3xx fetches without a throw. Re-serving it after a cut hop made the package
			//     read a stall as a loop.
			if (servedSynthetic && dualResult.hopFailed) {
				throw new Error('HTTP pre-probe redirect hop failed');
			}
			servedSynthetic = true;
			capturedHeaders = dualResult.headers;
			// Synthetic response with the merged headers — the package will
			// analyze this as if it were the real response.
			return new Response(null, {
				status: dualResult.status,
				headers: dualResult.headers,
			});
		}
		// Dual-fetch unusable — delegate to the gated safeFetch so the package's GET
		// fallback (and any redirect target it follows via its own fetchFn) is
		// protected against SSRF redirect targets (H3 fix, 2026-05-08) AND
		// honors robots.txt (the package's own checkHTTPSecurity already turns a
		// RobotsDisallowedError into a checkStatus:'error' exclusion — see
		// packages/dns-checks Task 3).
		// R7: compose the caller signal so the package's GET-fallback fetch is
		// also abortable on a scan-/per-check-level timeout.
		// `gatedSafeFetch` is a package FetchFunction (string url only) — the
		// package's own fetchFn contract (and every real call here) only ever
		// invokes capturingFetch with a string URL, so this narrows a type that
		// was already runtime-guaranteed, matching safeFetch's own internal
		// urlOf() normalization.
		const response = await gates.gatedSafeFetch(input as string, composeSignal(init, callerSignal));
		capturedHeaders = response.headers;
		return response;
	};

	// withAbortSignal is a no-op when callerSignal is undefined, so the package
	// sees the bare capturingFetch (unchanged) on direct/BSL calls.
	const result = (await checkHTTPSecurity(domain, withAbortSignal(capturingFetch, callerSignal), {
		timeout: HTTPS_TIMEOUT_MS,
	})) as CheckResult;

	if (!capturedHeaders) return result;

	// Attribute the ORIGIN's CDN from the final analyzed response's own headers,
	// and any redirector's CDN from the intermediate-hop (edge) signals — kept
	// distinct so an apex 301 fronted by one CDN (e.g. CloudFront) doesn't shadow
	// a different origin CDN (e.g. Fastly serving www). edgeSignals is only
	// populated on the dual-fetch path; the safeFetch fallback has no edge tracking.
	const originCdn = detectCdnProvider(capturedHeaders);
	let edgeCdn = dualResult ? detectCdnProvider(dualResult.edgeSignals) : null;
	// A CDN fronting the whole chain (same front-to-back) is one provider, not an
	// origin/edge split — collapse it so we don't redundantly name it twice.
	if (edgeCdn === originCdn) edgeCdn = null;
	if (!originCdn && !edgeCdn) return result;

	// Only annotate CDN when headers were actually analyzed.
	// If the check was blocked (WAF, connection refused, etc.) or timed out,
	// capturedHeaders may reflect the error response, not the security response.
	const isUnanalyzable =
		result.checkStatus === 'error' || result.checkStatus === 'timeout' || result.findings.some((f) => f.metadata?.missingControl === true);
	if (isUnanalyzable) return result;

	let title: string;
	let detail: string;
	let metadata: Record<string, unknown>;
	if (originCdn && edgeCdn) {
		// Both present and distinct — name the origin as primary, edge separately.
		title = `HTTP headers via ${originCdn} CDN (origin), ${edgeCdn} at edge`;
		detail =
			`Security headers were analyzed from the ${originCdn}-served origin response; an intermediate redirect hop is fronted by ${edgeCdn}. ` +
			`CDN-applied headers do not reflect the origin server's own security configuration.`;
		// cdnProvider stays the ORIGIN so scan-level CDN attribution (format-report)
		// names where the site is actually served from, not the redirector.
		metadata = { cdnProvider: originCdn, edgeCdnProvider: edgeCdn };
	} else if (originCdn) {
		title = `HTTP headers via ${originCdn} CDN`;
		detail = `HTTP security headers may be provided by ${originCdn} CDN rather than the origin server. CDN-applied headers do not reflect the origin server's security configuration.`;
		metadata = { cdnProvider: originCdn };
	} else {
		// edge-only: the origin exposed no recognizable CDN signal; only a redirect
		// hop is CDN-fronted. Flag the role so the provider isn't read as the origin's.
		title = `HTTP headers via ${edgeCdn} CDN (edge/redirect hop)`;
		detail =
			`An intermediate redirect hop for this domain is fronted by ${edgeCdn} CDN; the final origin response exposed no recognizable CDN signal. ` +
			`CDN-applied headers do not reflect the origin server's security configuration.`;
		metadata = { cdnProvider: edgeCdn, cdnRole: 'edge' };
	}

	const cdnFinding = createFinding('http_security', title, 'info', detail, metadata);

	return { ...result, findings: [...result.findings, cdnFinding] };
}
