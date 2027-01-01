// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, vi } from 'vitest';
import { checkTLSRPT } from '../../checks/check-tlsrpt';
import { checkBIMI } from '../../checks/check-bimi';
import { checkCAA } from '../../checks/check-caa';
import { checkMX } from '../../checks/check-mx';
import { checkNS } from '../../checks/check-ns';
import { checkSVCBHTTPS } from '../../checks/check-svcb-https';
import { checkDANEHTTPS } from '../../checks/check-dane-https';
import { checkDANE } from '../../checks/check-dane';
import { checkSSL } from '../../checks/check-ssl';
import { checkHTTPSecurity } from '../../checks/check-http-security';
import { checkSubdomainTakeover } from '../../checks/check-subdomain-takeover';
import { checkMTASTS } from '../../checks/check-mta-sts';
import type { DNSQueryFunction, FetchFunction, ZoneContext } from '../../types';

function createMockDNS(records: Record<string, string[]>): DNSQueryFunction {
	return vi.fn(async (domain: string, _type: string) => {
		return records[domain] ?? [];
	});
}

describe('checkTLSRPT', () => {
	it('returns low when no TLS-RPT record found', async () => {
		const queryDNS = createMockDNS({ '_smtp._tls.example.com': [] });
		const result = await checkTLSRPT('example.com', queryDNS);
		expect(result.category).toBe('tlsrpt');
		expect(result.findings[0].title).toBe('No TLS-RPT record found');
	});

	it('returns info for valid TLS-RPT', async () => {
		const queryDNS = createMockDNS({
			'_smtp._tls.example.com': ['v=TLSRPTv1; rua=mailto:tls@example.com'],
		});
		const result = await checkTLSRPT('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'TLS-RPT record configured')).toBe(true);
	});
});

describe('checkBIMI', () => {
	it('returns info when no BIMI and no DMARC enforcement', async () => {
		const queryDNS = createMockDNS({
			'default._bimi.example.com': [],
			'_dmarc.example.com': ['v=DMARC1; p=none'],
		});
		const result = await checkBIMI('example.com', queryDNS);
		expect(result.findings[0].title).toBe('No BIMI record (DMARC not enforcing)');
	});

	it('returns low when no BIMI but DMARC is enforcing', async () => {
		const queryDNS = createMockDNS({
			'default._bimi.example.com': [],
			'_dmarc.example.com': ['v=DMARC1; p=reject'],
		});
		const result = await checkBIMI('example.com', queryDNS);
		expect(result.findings[0].title).toBe('No BIMI record found');
		expect(result.findings[0].severity).toBe('low');
	});
});

describe('checkCAA', () => {
	it('returns medium (85, not zeroed) when no CAA records', async () => {
		// RFC 8659: absence is a defense-in-depth gap (any CA may issue), but CAA is
		// CA/B-Forum hardening, not a NIST-DNS baseline → medium (85), not a zeroed control.
		const queryDNS = createMockDNS({ 'example.com': [] });
		const result = await checkCAA('example.com', queryDNS);
		expect(result.findings[0].title).toBe('No CAA records');
		expect(result.findings[0].severity).toBe('medium');
		expect(result.passed).toBe(true);
		expect(result.score).toBe(85);
	});

	it('returns info for properly configured CAA', async () => {
		const queryDNS = createMockDNS({
			'example.com': ['0 issue "letsencrypt.org"', '0 issuewild "letsencrypt.org"', '0 iodef "mailto:security@example.com"'],
		});
		const result = await checkCAA('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'CAA properly configured')).toBe(true);
	});

	it('climbs from the normalized scanned label and never queries below the registrable floor', async () => {
		const queries: string[] = [];
		const queryDNS: DNSQueryFunction = vi.fn(async (domain) => {
			queries.push(domain);
			return [];
		});
		const zone: ZoneContext = {
			scannedLabel: 'deep.sub.example.com',
			registrableDomain: 'example.com',
			isApex: false,
			zoneApex: 'example.com',
			apexNsRecords: ['ns1.example.com'],
			delegationStatus: 'inherited',
		};

		await checkCAA('DEEP.SUB.EXAMPLE.COM.', queryDNS, { zone });

		expect(queries).toEqual(['DEEP.SUB.EXAMPLE.COM.', 'sub.example.com', 'example.com']);
		expect(queries).not.toContain('com');
	});

	it('marks a non-apex unknown zone walk inconclusive without querying CAA', async () => {
		const queryDNS: DNSQueryFunction = vi.fn(async () => ['0 issue "letsencrypt.org"']);
		const zone: ZoneContext = {
			scannedLabel: 'app.example.com',
			registrableDomain: 'example.com',
			isApex: false,
			zoneApex: 'example.com',
			apexNsRecords: [],
			delegationStatus: 'unknown',
		};

		const result = await checkCAA('app.example.com', queryDNS, { zone });

		expect(result.checkStatus).toBe('error');
		expect(result.findings).toEqual([
			expect.objectContaining({
				title: 'CAA records not assessed',
				severity: 'info',
			}),
		]);
		expect(queryDNS).not.toHaveBeenCalled();
	});
});

describe('checkMX', () => {
	it('no MX and no SPF → spoofable (0, missingControl)', async () => {
		// SPF-context (NIST SP 800-177r1): no MX with no SPF policy = genuinely spoofable.
		const queryDNS = createMockDNS({ 'example.com': [] });
		const result = await checkMX('example.com', queryDNS);
		expect(result.findings[0].title).toBe('No MX and no SPF — domain spoofable');
		expect(result.passed).toBe(false);
		expect(result.score).toBe(0);
	});

	it('detects null MX record', async () => {
		const queryDNS = createMockDNS({
			'example.com': ['0 .'],
		});
		const result = await checkMX('example.com', queryDNS);
		expect(result.findings.some((f) => f.title.includes('Null MX'))).toBe(true);
	});

	it('detects single MX', async () => {
		const mockDNS: DNSQueryFunction = vi.fn(async (domain: string, type: string) => {
			if (domain === 'example.com' && type === 'MX') return ['10 mail.example.com'];
			if (domain === 'mail.example.com' && type === 'A') return ['192.0.2.1'];
			return [];
		});
		const result = await checkMX('example.com', mockDNS);
		expect(result.findings.some((f) => f.title === 'Single MX record')).toBe(true);
	});
});

describe('checkNS', () => {
	it('marks the category inconclusive (not a scored deficiency) when the NS query fails transiently', async () => {
		// A thrown NS query is a transient resolver failure — we could not MEASURE the posture, so
		// the category is excluded from scoring (checkStatus 'error') with an info-only finding,
		// rather than penalizing a possibly-healthy domain with a critical "NS query failed".
		const queryDNS: DNSQueryFunction = vi.fn(async () => {
			throw new Error('fail');
		});
		const result = await checkNS('example.com', queryDNS);
		expect(result.checkStatus).toBe('error');
		expect(result.findings[0].severity).toBe('info');
	});

	it('detects single nameserver', async () => {
		const queryDNS = createMockDNS({ 'example.com': ['ns1.example.com.'] });
		const result = await checkNS('example.com', queryDNS);
		expect(result.findings.some((f) => f.title.includes('Single nameserver'))).toBe(true);
	});
});

describe('checkSVCBHTTPS', () => {
	it('treats absent HTTPS record as advisory (low, not a failure)', async () => {
		// RFC 9460: HTTPS/SVCB RRs are a performance/privacy optimization, not a
		// required security control — absence is not a deficiency (no missingControl).
		const queryDNS = createMockDNS({ 'example.com': [] });
		const result = await checkSVCBHTTPS('example.com', queryDNS);
		expect(result.findings[0].title).toBe('No HTTPS record found');
		expect(result.findings[0].severity).toBe('low');
		expect(result.passed).toBe(true);
		expect(result.score).toBe(95);
	});

	it('detects H3 ALPN', async () => {
		const queryDNS = createMockDNS({
			'example.com': ['1 . alpn="h2,h3"'],
		});
		const result = await checkSVCBHTTPS('example.com', queryDNS);
		expect(result.findings.some((f) => f.title.includes('HTTP/3'))).toBe(true);
	});
});

describe('checkDANEHTTPS', () => {
	it('returns low when no TLSA records', async () => {
		const queryDNS = createMockDNS({});
		const result = await checkDANEHTTPS('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'No DANE TLSA for HTTPS')).toBe(true);
	});
});

describe('checkDANE', () => {
	it('returns findings for absent DANE', async () => {
		const mockDNS: DNSQueryFunction = vi.fn(async (domain: string, type: string) => {
			if (type === 'MX') return ['10 mail.example.com'];
			return [];
		});
		const result = await checkDANE('example.com', mockDNS);
		expect(result.findings.some((f) => f.title === 'No DANE TLSA for MX servers')).toBe(true);
	});
});

describe('checkSSL', () => {
	it('reports HTTPS and HSTS configured for valid response', async () => {
		const fetchFn: FetchFunction = vi.fn(async (url: string) => {
			if (url.startsWith('https://')) {
				return new Response('', {
					status: 200,
					headers: { 'strict-transport-security': 'max-age=31536000; includeSubDomains' },
				});
			}
			// HTTP redirect to HTTPS
			return new Response('', {
				status: 301,
				headers: { location: 'https://example.com/' },
			});
		});
		const result = await checkSSL('example.com', fetchFn);
		expect(result.findings.some((f) => f.title === 'HTTPS and HSTS properly configured')).toBe(true);
	});

	it('reports connection failure as an unmeasured abstention, not a scored deficiency', async () => {
		const fetchFn: FetchFunction = vi.fn(async () => {
			throw new Error('Connection failed');
		});
		const result = await checkSSL('example.com', fetchFn);
		const finding = result.findings.find((f) => f.title === 'HTTPS connection not assessed (transport error)');
		expect(finding).toBeDefined();
		expect(finding?.severity).toBe('info');
		expect(finding?.metadata).toMatchObject({ inconclusive: true, errorKind: 'transport_error' });
		expect(result.checkStatus).toBe('error');
	});

	it('reports missing HSTS when an HTTPS redirect chain ends without HSTS anywhere (#839)', async () => {
		const fetchFn: FetchFunction = vi.fn(async (url: string) => {
			if (url.startsWith('http://')) {
				return new Response('', { status: 301, headers: { location: 'https://example.com/' } });
			}
			if (url === 'https://example.com') {
				return new Response('', { status: 307, headers: { location: 'https://www.example.com/' } });
			}
			// Final destination: reachable but no HSTS on the terminal 200 either.
			return new Response('', { status: 200 });
		});

		const result = await checkSSL('example.com', fetchFn);

		expect(result.findings.some((f) => f.title === 'No HSTS header')).toBe(true);
		expect(result.findings.some((f) => f.title === 'HTTPS and HSTS properly configured')).toBe(false);
		expect(result.score).toBeLessThan(100);
	});

	it('passes when the HTTPS redirect target sets HSTS on the final response', async () => {
		const fetchFn: FetchFunction = vi.fn(async (url: string) => {
			if (url.startsWith('http://')) {
				return new Response('', { status: 301, headers: { location: 'https://example.com/' } });
			}
			if (url === 'https://example.com') {
				return new Response('', { status: 307, headers: { location: 'https://www.example.com/' } });
			}
			return new Response('', { status: 200, headers: { 'strict-transport-security': 'max-age=31536000; includeSubDomains' } });
		});

		const result = await checkSSL('example.com', fetchFn);

		expect(result.findings.some((f) => f.title === 'No HSTS header')).toBe(false);
		expect(result.findings.some((f) => f.title === 'HTTPS and HSTS properly configured')).toBe(true);
		expect(result.checkStatus).toBeUndefined();
	});

	it('uses HSTS from the redirect response itself, and still follows the chain', async () => {
		const httpsCalls: string[] = [];
		const fetchFn: FetchFunction = vi.fn(async (url: string) => {
			if (url.startsWith('http://')) {
				return new Response('', { status: 301, headers: { location: 'https://example.com/' } });
			}
			httpsCalls.push(url);
			if (url === 'https://www.example.com/') return new Response('', { status: 200 });
			return new Response('', {
				status: 307,
				headers: { location: 'https://www.example.com/', 'strict-transport-security': 'max-age=31536000; includeSubDomains' },
			});
		});

		const result = await checkSSL('example.com', fetchFn);

		expect(result.findings.some((f) => f.title === 'No HSTS header')).toBe(false);
		// The redirect hop carried HSTS (the hstspreload.org-preferred deployment), so the final page's
		// own header does not matter. The chain is followed because a later hop can drop to http://.
		expect(httpsCalls).toEqual(['https://example.com', 'https://www.example.com/']);
	});

	it('excludes the category when the HTTPS redirect chain cannot be resolved', async () => {
		const fetchFn: FetchFunction = vi.fn(async (url: string) => {
			if (url.startsWith('http://')) {
				return new Response('', { status: 301, headers: { location: 'https://example.com/' } });
			}
			// Every HTTPS response redirects to itself: the chain never terminates.
			return new Response('', { status: 307, headers: { location: 'https://www.example.com/' } });
		});

		const result = await checkSSL('example.com', fetchFn);

		expect(result.checkStatus).toBe('error');
		expect(result.findings.some((f) => f.title === 'No HSTS header')).toBe(false);
		expect(result.findings.some((f) => f.title === 'HTTPS and HSTS properly configured')).toBe(false);
	});

	it('excludes the category when the HTTPS redirect chain terminates in a no-content response', async () => {
		const fetchFn: FetchFunction = vi.fn(async (url: string) => {
			if (url.startsWith('http://')) {
				return new Response('', { status: 301, headers: { location: 'https://example.com/' } });
			}
			if (url === 'https://example.com') {
				return new Response('', { status: 307, headers: { location: 'https://www.example.com/' } });
			}
			// Terminal 204: no page was delivered — same #806/#819 shape as the initial-response
			// no-content branch, reached via a redirect instead.
			return new Response(null, { status: 204 });
		});

		const result = await checkSSL('example.com', fetchFn);

		expect(result.checkStatus).toBe('error');
		expect(result.findings.some((f) => f.title === 'No HSTS header')).toBe(false);
		expect(result.findings.some((f) => f.title === 'HTTPS and HSTS properly configured')).toBe(false);
	});

	it('reports a downgrade when the HTTPS redirect chain lands on HTTP', async () => {
		const fetchFn: FetchFunction = vi.fn(async (url: string) => {
			if (url.startsWith('http://')) {
				return new Response('', { status: 301, headers: { location: 'https://example.com/' } });
			}
			if (url === 'https://example.com') {
				return new Response('', { status: 307, headers: { location: 'https://www.example.com/' } });
			}
			return new Response('', { status: 302, headers: { location: 'http://www.example.com/' } });
		});

		const result = await checkSSL('example.com', fetchFn);

		expect(result.findings.some((f) => f.title === 'HTTPS redirects to HTTP')).toBe(true);
	});
});

describe('checkHTTPSecurity', () => {
	it('reports missing security headers', async () => {
		const fetchFn: FetchFunction = vi.fn(async () => new Response('', { status: 200 }));
		const result = await checkHTTPSecurity('example.com', fetchFn);
		expect(result.findings.some((f) => f.title === 'No Content-Security-Policy')).toBe(true);
	});

	it('reports all headers configured', async () => {
		const fetchFn: FetchFunction = vi.fn(
			async () =>
				new Response('', {
					status: 200,
					headers: {
						'content-security-policy': "default-src 'self'",
						'x-frame-options': 'DENY',
						'x-content-type-options': 'nosniff',
						'permissions-policy': 'geolocation=()',
						'referrer-policy': 'strict-origin-when-cross-origin',
						'cross-origin-resource-policy': 'same-origin',
						'cross-origin-opener-policy': 'same-origin',
						'cross-origin-embedder-policy': 'require-corp',
					},
				}),
		);
		const result = await checkHTTPSecurity('example.com', fetchFn);
		expect(result.findings.some((f) => f.title === 'HTTP security headers well configured')).toBe(true);
	});
});

describe('checkSubdomainTakeover', () => {
	it('returns info when no takeover vectors found', async () => {
		const queryDNS = createMockDNS({});
		const result = await checkSubdomainTakeover('example.com', queryDNS);
		expect(result.findings[0].title).toBe('No dangling aliases among 15 names (built-in list)');
	});

	it('detects dangling CNAME to takeover service', async () => {
		const mockDNS: DNSQueryFunction = vi.fn(async (domain: string, type: string) => {
			if (domain === 'staging.example.com' && type === 'CNAME') return ['example.herokuapp.com.'];
			if (domain === 'example.herokuapp.com' && type === 'A') return [];
			return [];
		});
		const result = await checkSubdomainTakeover('example.com', mockDNS);
		expect(result.findings.some((f) => f.title.includes('Dangling CNAME'))).toBe(true);
	});
});

describe('checkMTASTS', () => {
	it('reports missing MTA-STS and TLS-RPT records (no inbound mail → low, not a zeroing gap)', async () => {
		// No MX in this mock → the domain does not accept inbound email, so missing
		// MTA-STS/TLS-RPT is an informational nudge (low, no missingControl → 95),
		// not a control deficiency. The has-MX path keeps medium + missingControl.
		const queryDNS = createMockDNS({
			'_mta-sts.example.com': [],
			'_smtp._tls.example.com': [],
		});
		const result = await checkMTASTS('example.com', queryDNS);
		const finding = result.findings.find((f) => f.title === 'No MTA-STS or TLS-RPT records found');
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('low');
		expect(result.passed).toBe(true);
		expect(result.score).toBe(95);
	});
});
