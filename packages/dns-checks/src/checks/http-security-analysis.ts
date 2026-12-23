// SPDX-License-Identifier: BUSL-1.1

/**
 * HTTP security headers analysis helpers.
 * Pure functions for analyzing browser security headers from HTTP responses.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { Finding } from '../types';
import { createFinding } from '../check-utils';
import { evaluateCsp, parseCsp, type CspRule } from './csp-evaluator';

/** Headers checked by the HTTP security analysis. */
const SECURITY_HEADERS = [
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
 * Referrer-Policy values that leak full URLs to all third-party origins.
 * These values provide no privacy protection and should be flagged.
 */
const UNSAFE_REFERRER_POLICIES = new Set(['unsafe-url', 'no-referrer-when-downgrade']);

/** CSP directive name for dynamic code execution. */
const CSP_UNSAFE_EVAL_DIRECTIVE = "'unsafe-eval'";

/** CSP rules that mean a policy does not stop injected scripts. */
const SCRIPT_OPEN_RULES: ReadonlySet<CspRule> = new Set(['missing-script-src', 'unsafe-inline', 'wildcard-source', 'scheme-source']);

/** `frame-ancestors` sources that let any site frame the page. */
const ANY_FRAMER_SOURCES: ReadonlySet<string> = new Set(['*', 'http:', 'https:']);

/** The `X-Frame-Options` values browsers enforce. */
const ENFORCED_FRAME_OPTIONS: ReadonlySet<string> = new Set(['deny', 'sameorigin']);

/** Most policies read from one header; the site decides how many it sends. */
const MAX_POLICIES = 8;

/** A header value as browsers read a list: comma-separated, trimmed, case-insensitive. */
function headerValues(value: string): string[] {
	return value.split(',').map((v) => v.trim().toLowerCase());
}

/**
 * Headers that are present but do not protect. These carry no penalty of their own; they only
 * decide whether the all-clear can be given.
 */
function protectionGaps(csp: string, xfo: string | null, xcto: string): string[] {
	const gaps: string[] = [];
	// A comma joins several policies. All are enforced, so one that restricts is enough.
	const policies = csp.split(',', MAX_POLICIES);

	if (policies.every((policy) => evaluateCsp(policy).some((i) => SCRIPT_OPEN_RULES.has(i.rule)))) {
		gaps.push('the Content-Security-Policy does not restrict scripts');
	}

	// frame-ancestors takes precedence: browsers ignore X-Frame-Options when it is set.
	const ancestors = policies.flatMap((policy) => {
		const sources = parseCsp(policy).get('frame-ancestors');
		return sources ? [sources] : [];
	});
	const framingProtected = ancestors.length
		? ancestors.some((sources) => !sources.some((s) => ANY_FRAMER_SOURCES.has(s.toLowerCase())))
		: xfo !== null && headerValues(xfo).every((v) => ENFORCED_FRAME_OPTIONS.has(v));
	if (!framingProtected) gaps.push('framing by other sites is not blocked');

	// Fetch standard: only the first value counts.
	if (headerValues(xcto)[0] !== 'nosniff') gaps.push('X-Content-Type-Options is not "nosniff"');

	return gaps;
}

/**
 * Analyze CSP for unsafe directives.
 * Returns findings for unsafe-inline, unsafe-eval, and wildcard sources in script-src.
 */
function analyzeCspQuality(cspValue: string): Finding[] {
	const findings: Finding[] = [];
	const lower = cspValue.toLowerCase();

	// Check for unsafe-inline in script-src (or default-src if no script-src)
	const scriptSrcMatch = lower.match(/script-src\s+([^;]+)/);
	const defaultSrcMatch = lower.match(/default-src\s+([^;]+)/);
	const effectiveScriptSrc = scriptSrcMatch?.[1] ?? defaultSrcMatch?.[1] ?? '';

	// CSP3 §6.7.3: a nonce-source, hash-source or 'strict-dynamic' in the same source list makes a
	// supporting browser ignore 'unsafe-inline' — it is the documented CSP1 back-compat fallback, not a weakness.
	const unsafeInlineIsInert = /'(?:nonce-[^']+|sha(?:256|384|512)-[^']+|strict-dynamic)'/.test(effectiveScriptSrc);

	if (effectiveScriptSrc.includes("'unsafe-inline'") && !unsafeInlineIsInert) {
		findings.push(
			createFinding(
				'http_security',
				'CSP allows unsafe-inline scripts',
				'medium',
				"Content-Security-Policy contains 'unsafe-inline' in the script source, which undermines XSS protection. Use nonces or hashes instead.",
			),
		);
	}

	if (effectiveScriptSrc.includes(CSP_UNSAFE_EVAL_DIRECTIVE)) {
		findings.push(
			createFinding(
				'http_security',
				'CSP allows unsafe-eval',
				'medium',
				`Content-Security-Policy contains ${CSP_UNSAFE_EVAL_DIRECTIVE} in the script source, allowing dynamic code execution. This weakens XSS protection.`,
			),
		);
	}

	// Check for wildcard source in script-src or default-src
	// Match standalone * but not *.example.com
	const sources = effectiveScriptSrc.split(/\s+/);
	if (sources.some((s) => s === '*')) {
		findings.push(
			createFinding(
				'http_security',
				'CSP uses wildcard source',
				'medium',
				'Content-Security-Policy uses a wildcard (*) source, allowing scripts from any origin. This provides minimal XSS protection.',
			),
		);
	}

	return findings;
}

/**
 * Analyze HTTP security headers from a response.
 * Returns findings for missing or misconfigured headers.
 *
 * @param headers - The response headers to analyze
 * @returns Array of findings describing missing or weak security headers
 */
export function analyzeSecurityHeaders(headers: Headers): Finding[] {
	const findings: Finding[] = [];

	const csp = headers.get('content-security-policy');
	const xfo = headers.get('x-frame-options');
	const xcto = headers.get('x-content-type-options');
	const pp = headers.get('permissions-policy');
	const rp = headers.get('referrer-policy');
	const corp = headers.get('cross-origin-resource-policy');
	const coop = headers.get('cross-origin-opener-policy');
	const coep = headers.get('cross-origin-embedder-policy');

	// Track whether we have CSP frame-ancestors (supersedes X-Frame-Options)
	const cspHasFrameAncestors = csp ? /frame-ancestors/i.test(csp) : false;

	// Content-Security-Policy
	if (!csp) {
		findings.push(
			createFinding(
				'http_security',
				'No Content-Security-Policy',
				'high',
				'No Content-Security-Policy header found. CSP is a critical defense against cross-site scripting (XSS) and data injection attacks.',
			),
		);
	} else {
		findings.push(...analyzeCspQuality(csp));
	}

	// X-Frame-Options — only flag if CSP frame-ancestors is also missing
	if (!xfo && !cspHasFrameAncestors) {
		findings.push(
			createFinding(
				'http_security',
				'No X-Frame-Options',
				'medium',
				'No X-Frame-Options header and no CSP frame-ancestors directive found. The page may be vulnerable to clickjacking attacks.',
			),
		);
	}

	// X-Content-Type-Options
	if (!xcto) {
		findings.push(
			createFinding(
				'http_security',
				'No X-Content-Type-Options',
				'low',
				'No X-Content-Type-Options header found. Set to "nosniff" to prevent browsers from MIME-sniffing the content type.',
			),
		);
	}

	// Permissions-Policy
	if (!pp) {
		findings.push(
			createFinding(
				'http_security',
				'No Permissions-Policy',
				'low',
				'No Permissions-Policy header found. This header restricts access to browser features like camera, microphone, and geolocation.',
			),
		);
	}

	// Referrer-Policy — check presence and that the value isn't unsafe
	if (!rp) {
		findings.push(
			createFinding(
				'http_security',
				'No Referrer-Policy',
				'low',
				'No Referrer-Policy header found. Without it, the full URL including query parameters may be leaked to third-party sites via the Referer header.',
			),
		);
	} else if (UNSAFE_REFERRER_POLICIES.has(rp.toLowerCase())) {
		findings.push(
			createFinding(
				'http_security',
				'Unsafe Referrer-Policy value',
				'medium',
				`Referrer-Policy is set to "${rp}", which leaks the full URL including query parameters to all origins. Use "strict-origin-when-cross-origin" or "no-referrer" instead.`,
			),
		);
	}

	// Cross-Origin-Resource-Policy
	if (!corp) {
		findings.push(
			createFinding(
				'http_security',
				'No CORP header',
				'info',
				'No Cross-Origin-Resource-Policy header found. CORP prevents other origins from loading your resources, mitigating Spectre-class side-channel attacks.',
			),
		);
	}

	// Cross-Origin-Opener-Policy
	if (!coop) {
		findings.push(
			createFinding(
				'http_security',
				'No COOP header',
				'info',
				'No Cross-Origin-Opener-Policy header found. COOP isolates the browsing context from cross-origin popups, mitigating cross-origin attacks.',
			),
		);
	}

	// Cross-Origin-Embedder-Policy
	// Required alongside COOP for cross-origin isolation (enables SharedArrayBuffer, high-res timers).
	if (!coep) {
		findings.push(
			createFinding(
				'http_security',
				'No COEP header',
				'info',
				'No Cross-Origin-Embedder-Policy header found. COEP, combined with COOP, enables cross-origin isolation and mitigates Spectre-class side-channel attacks.',
			),
		);
	}

	// All good case: all headers present, CSP has no unsafe directives, and the values protect
	if (findings.length === 0) {
		// No findings above means CSP and X-Content-Type-Options are both present.
		const gaps = protectionGaps(csp!, xfo, xcto!);
		findings.push(
			gaps.length === 0
				? createFinding(
						'http_security',
						'HTTP security headers well configured',
						'info',
						`All ${SECURITY_HEADERS.length} security headers are present and Content-Security-Policy has no unsafe directives.`,
					)
				: createFinding(
						'http_security',
						'HTTP security headers present but protection is incomplete',
						'info',
						`All ${SECURITY_HEADERS.length} security headers are present, but ${gaps.join('; ')}.`,
					),
		);
	}

	return findings;
}
