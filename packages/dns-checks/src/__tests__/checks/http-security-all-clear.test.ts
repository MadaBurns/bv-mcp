// SPDX-License-Identifier: BUSL-1.1

/** The all-clear is given only when the header values protect, not merely when they are present. */

import { describe, it, expect } from 'vitest';
import { buildCheckResult } from '../../check-utils';
import { analyzeSecurityHeaders } from '../../checks/http-security-analysis';
import { getHttpsFindings } from '../../checks/ssl-analysis';

const GOOD: Record<string, string> = {
	'content-security-policy': "default-src 'self'",
	'x-frame-options': 'DENY',
	'x-content-type-options': 'nosniff',
	'permissions-policy': 'geolocation=()',
	'referrer-policy': 'no-referrer',
	'cross-origin-resource-policy': 'same-origin',
	'cross-origin-opener-policy': 'same-origin',
	'cross-origin-embedder-policy': 'require-corp',
};

const ALL_CLEAR = 'HTTP security headers well configured';
const INCOMPLETE = 'HTTP security headers present but protection is incomplete';

function analyze(overrides: Record<string, string | null>) {
	const headers = Object.entries({ ...GOOD, ...overrides }).filter((e): e is [string, string] => e[1] !== null);
	return analyzeSecurityHeaders(new Headers(headers));
}

describe('HTTP security all-clear', () => {
	it.each<[string, Record<string, string>, string]>([
		['frame-ancestors only', { 'content-security-policy': "frame-ancestors 'self'" }, 'does not restrict scripts'],
		['upgrade-insecure-requests only', { 'content-security-policy': 'upgrade-insecure-requests' }, 'does not restrict scripts'],
		['script-src https:', { 'content-security-policy': 'script-src https:' }, 'does not restrict scripts'],
		['script-src data:', { 'content-security-policy': "script-src 'self' data:" }, 'does not restrict scripts'],
		['script-src-elem unsafe-inline', { 'content-security-policy': "script-src-elem 'unsafe-inline'" }, 'does not restrict scripts'],
		['X-Frame-Options ALLOWALL', { 'x-frame-options': 'ALLOWALL' }, 'framing by other sites is not blocked'],
		['frame-ancestors * over DENY', { 'content-security-policy': "default-src 'self'; frame-ancestors *" }, 'framing by other sites'],
		['X-Content-Type-Options banana', { 'x-content-type-options': 'banana' }, 'not "nosniff"'],
	])('withholds it for %s, without a penalty', (_name, overrides, gap) => {
		const findings = analyze(overrides);
		expect(findings.map((f) => [f.title, f.severity])).toEqual([[INCOMPLETE, 'info']]);
		expect(findings[0].detail).toContain(gap);
		expect(buildCheckResult('http_security', findings).score).toBe(100);
	});

	it.each<[string, Record<string, string | null>]>([
		['the baseline', {}],
		['frame-ancestors without X-Frame-Options', { 'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'x-frame-options': null }],
		['a strict-dynamic policy with a CSP2 https: fallback', { 'content-security-policy': "script-src 'nonce-r4nd0m' 'strict-dynamic' https:" }],
		['one restricting policy among two', { 'content-security-policy': "upgrade-insecure-requests, default-src 'self'" }],
		['repeated header values', { 'x-frame-options': 'SAMEORIGIN, SAMEORIGIN', 'x-content-type-options': 'NoSniff, nosniff' }],
	])('keeps it for %s', (_name, overrides) => {
		expect(analyze(overrides).map((f) => f.title)).toEqual([ALL_CLEAR]);
	});

	it('says HSTS is switched off for max-age=0, under the same title and severity', () => {
		const finding = getHttpsFindings('example.com', 'https://example.com/', 'max-age=0; includeSubDomains')[0];
		expect(finding).toMatchObject({ title: 'HSTS max-age too short', severity: 'low' });
		expect(finding.detail).toContain('HSTS is switched off');
	});
});
