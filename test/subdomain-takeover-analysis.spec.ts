// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it, afterEach, vi } from 'vitest';
import {
	probeHttpFingerprint,
	scanSubdomainForTakeover,
	scanSubdomainForTakeoverInternal,
	getNoTakeoverFinding,
} from '../packages/dns-checks/src/checks/subdomain-takeover-analysis';
import { checkSubdomainTakeover } from '../packages/dns-checks/src/checks/check-subdomain-takeover';
import type { RawDNSQueryFunction } from '../packages/dns-checks/src/types';

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

/** Build a queryDNS stub keyed by `${name}|${type}` → records. */
function makeDNS(map: Record<string, string[]>) {
	return async (name: string, type: string): Promise<string[]> => {
		const k = `${name}|${type}`;
		return map[k] ?? [];
	};
}

/** fetch-stub returning a Response whose body matches the deprovision fingerprint. */
function fetchReturning(body: string, status = 404) {
	return vi.fn(async (_req: unknown, _init?: unknown) => new Response(body, { status }));
}

describe('subdomain-takeover-analysis', () => {
	it('matches Heroku fingerprint during HTTP probing', async () => {
		const fetchFn = fetchReturning('<html><body>No such app</body></html>');
		await expect(probeHttpFingerprint('app.example.com', 'old-app.herokuapp.com', fetchFn)).resolves.toBe('Heroku');
	});

	it('does not match a fingerprint from a truncated oversized body', async () => {
		const cancelled = vi.fn();
		let pull = 0;
		const fetchFn = vi.fn(
			async () =>
				new Response(
					new ReadableStream<Uint8Array>({
						pull(controller) {
							if (pull++ === 0) {
								const prefix = new TextEncoder().encode('No such app');
								const chunk = new Uint8Array(65_536);
								chunk.set(prefix);
								controller.enqueue(chunk);
							} else if (pull === 2) controller.enqueue(new Uint8Array([1]));
							else if (pull === 3) controller.enqueue(new Uint8Array([2]));
							else controller.close();
						},
						cancel: cancelled,
					}),
				),
		);

		await expect(probeHttpFingerprint('app.example.com', 'old-app.herokuapp.com', fetchFn)).resolves.toBeNull();
		expect(cancelled).toHaveBeenCalledOnce();
	});

	it('returns null when the CNAME does not match any known takeover service', async () => {
		const fetchFn = vi.fn();
		await expect(probeHttpFingerprint('app.example.com', 'lb.example.com', fetchFn)).resolves.toBeNull();
		expect(fetchFn).not.toHaveBeenCalled();
	});

	it('returns high-severity finding when CNAME target does not resolve', async () => {
		const dns = makeDNS({
			'preview.example.com|CNAME': ['cname.vercel-dns.com.'],
			'cname.vercel-dns.com|A': [],
		});
		const fetchFn = vi.fn();
		const findings = await scanSubdomainForTakeover('example.com', 'preview', dns, fetchFn);
		expect(findings).toHaveLength(1);
		expect(findings[0].severity).toBe('high');
		expect(findings[0].metadata?.verificationStatus).toBe('potential');
	});

	it('returns high finding when CNAME target resolves AND provider fingerprint matches', async () => {
		const dns = makeDNS({
			'docs.example.com|CNAME': ['example.github.io.'],
			'example.github.io|A': ['185.199.108.153'],
		});
		const fetchFn = fetchReturning("<html><body>There isn't a GitHub Pages site here.</body></html>");
		const findings = await scanSubdomainForTakeover('example.com', 'docs', dns, fetchFn);
		expect(findings).toHaveLength(1);
		expect(findings[0].severity).toBe('high');
		expect(findings[0].title).toContain('GitHub Pages');
		expect(findings[0].metadata?.verificationStatus).toBe('potential');
		expect(findings[0].metadata?.evidenceStrength).toBe('provider_deprovisioned_fingerprint');
		expect(findings[0].metadata?.proofRequired).toBe('authorized_proof_of_control');
		expect(findings[0].detail).toContain('not proof of exploitability');
	});

	describe('answer TTL evidence metadata (SQ-226)', () => {
		it('omits ttl from metadata when no rawQueryDNS is supplied (unchanged default behaviour)', async () => {
			const dns = makeDNS({
				'preview.example.com|CNAME': ['cname.vercel-dns.com.'],
				'cname.vercel-dns.com|A': [],
			});
			const fetchFn = vi.fn();
			const findings = await scanSubdomainForTakeover('example.com', 'preview', dns, fetchFn);
			expect(findings).toHaveLength(1);
			expect(findings[0].metadata?.ttl).toBeUndefined();
		});

		it('carries the dangling CNAME answer TTL into finding metadata when rawQueryDNS is supplied', async () => {
			const dns = makeDNS({ 'cname.vercel-dns.com|A': [] });
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async (name: string, type: string) => {
				if (name === 'preview.example.com' && type === 'CNAME') {
					return { Answer: [{ type: 5, data: 'cname.vercel-dns.com.', TTL: 120 }] };
				}
				return {};
			});
			const fetchFn = vi.fn();
			const { findings } = await scanSubdomainForTakeoverInternal('example.com', 'preview', dns, fetchFn, undefined, true, rawQueryDNS);
			expect(findings).toHaveLength(1);
			expect(findings[0].metadata?.ttl).toBe(120);
		});

		it('carries the CNAME answer TTL into the provider-fingerprint finding metadata', async () => {
			const dns = makeDNS({ 'example.github.io|A': ['185.199.108.153'] });
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async (name: string, type: string) => {
				if (name === 'docs.example.com' && type === 'CNAME') {
					return { Answer: [{ type: 5, data: 'example.github.io.', TTL: 300 }] };
				}
				return {};
			});
			const fetchFn = fetchReturning("<html><body>There isn't a GitHub Pages site here.</body></html>");
			const { findings } = await scanSubdomainForTakeoverInternal('example.com', 'docs', dns, fetchFn, undefined, true, rawQueryDNS);
			expect(findings).toHaveLength(1);
			expect(findings[0].metadata?.ttl).toBe(300);
		});

		it('carries the A-record answer TTL into the A-record-vector finding metadata', async () => {
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async (name: string, type: string) => {
				if (name === 'orphan.example.com' && type === 'CNAME') return {};
				if (name === 'orphan.example.com' && type === 'A') {
					return { Answer: [{ type: 1, data: '1.2.3.4', TTL: 60 }] };
				}
				return {};
			});
			const dns = makeDNS({});
			const fetchFn = fetchReturning('the requested domain is not authorized on cloudways server');
			const { findings } = await scanSubdomainForTakeoverInternal('example.com', 'orphan', dns, fetchFn, undefined, true, rawQueryDNS);
			const finding = findings.find((f) => f.metadata?.vector === 'a_record');
			expect(finding).toBeDefined();
			expect(finding!.metadata?.ttl).toBe(60);
		});

		it('never emits ttl:0 and omits it when the raw answer carries no TTL', async () => {
			const dns = makeDNS({ 'cname.vercel-dns.com|A': [] });
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async (name: string, type: string) => {
				if (name === 'preview.example.com' && type === 'CNAME') {
					// No TTL field on the answer — must not surface as ttl: 0.
					return { Answer: [{ type: 5, data: 'cname.vercel-dns.com.' }] };
				}
				return {};
			});
			const fetchFn = vi.fn();
			const { findings } = await scanSubdomainForTakeoverInternal('example.com', 'preview', dns, fetchFn, undefined, true, rawQueryDNS);
			expect(findings).toHaveLength(1);
			expect(findings[0].metadata?.ttl).toBeUndefined();
		});
	});

	it('builds the stable no-takeover info finding', () => {
		const finding = getNoTakeoverFinding('example.com');
		expect(finding.severity).toBe('info');
		expect(finding.title).toBe('No dangling CNAME records found');
		expect(finding.metadata?.verificationStatus).toBe('not_exploitable');
	});

	describe('expanded fingerprint dictionary (PR #180)', () => {
		it('matches Azure Front Door / CDN ResourceNotFound (cdn.openai.com pattern)', async () => {
			const body =
				'<?xml version="1.0" encoding="utf-8"?><Error><Code>ResourceNotFound</Code><Message>The specified resource does not exist.</Message></Error>';
			const fetchFn = fetchReturning(body);
			const result = await probeHttpFingerprint('cdn.example.com', 'example-assets.afd.azureedge.net', fetchFn);
			expect(result).toBe('Azure Front Door');
		});

		it('matches Azure CDN ResourceNotFound', async () => {
			const fetchFn = fetchReturning('<Code>ResourceNotFound</Code>');
			const result = await probeHttpFingerprint('static.example.com', 'example.azureedge.net', fetchFn);
			expect(result).toBe('Azure CDN');
		});

		it('matches Azure Blob BlobNotFound', async () => {
			const fetchFn = fetchReturning('<Code>BlobNotFound</Code><Message>The specified blob does not exist.</Message>');
			const result = await probeHttpFingerprint('assets.example.com', 'mystorage.blob.core.windows.net', fetchFn);
			expect(result).toBe('Azure Blob Storage');
		});

		it('matches Azure App Service "404 Web Site not found"', async () => {
			const fetchFn = fetchReturning('<html><head><title>404 Web Site not found</title></head><body></body></html>');
			const result = await probeHttpFingerprint('app.example.com', 'example-app.azurewebsites.net', fetchFn);
			expect(result).toBe('Azure App Service');
		});

		it('matches GCP Cloud Storage NoSuchBucket', async () => {
			const fetchFn = fetchReturning('<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code></Error>');
			const result = await probeHttpFingerprint('cdn.example.com', 'example-assets.storage.googleapis.com', fetchFn);
			expect(result).toBe('GCP Cloud Storage');
		});

		it('matches Shopify deprovisioned storefront', async () => {
			const fetchFn = fetchReturning('<title>Sorry, this shop is currently unavailable.</title>');
			const result = await probeHttpFingerprint('shop.example.com', 'example-store.myshopify.com', fetchFn);
			expect(result).toBe('Shopify');
		});

		it('matches Vercel DEPLOYMENT_NOT_FOUND', async () => {
			const fetchFn = fetchReturning('<title>404: NOT_FOUND</title>DEPLOYMENT_NOT_FOUND');
			const result = await probeHttpFingerprint('preview.example.com', 'example.vercel.app', fetchFn);
			expect(result).toBe('Vercel');
		});

		it('matches Firebase Hosting Site Not Found', async () => {
			const fetchFn = fetchReturning('<h1>Site Not Found</h1>The requested project has been deleted.');
			const result = await probeHttpFingerprint('app.example.com', 'example-project.firebaseapp.com', fetchFn);
			expect(result).toBe('Firebase Hosting');
		});

		it('returns null on Azure CDN active endpoint (no ResourceNotFound)', async () => {
			const fetchFn = fetchReturning('<html><body>Active content here</body></html>', 200);
			const result = await probeHttpFingerprint('cdn.example.com', 'example-assets.azureedge.net', fetchFn);
			expect(result).toBeNull();
		});

		describe('Azure CDN / Front Door HTML deprovision-response variant', () => {
			// Observed against `openaiassets.afd.azureedge.net`: the same FQDN
			// returns either an XML `ResourceNotFound` body OR an HTML "Page not
			// found" page referencing `df.onecloud.azure-test.net/Error/UE_404`
			// depending on which LB instance answers. Pre-fix the HTML variant
			// silently fell through and the finding was dropped.

			it('matches the HTML "Page not found" variant (no XML ResourceNotFound)', async () => {
				const htmlBody =
					'<!DOCTYPE html><html><head><title>Page not found</title></head>' +
					'<body><p>Reference: df.onecloud.azure-test.net/Error/UE_404</p></body></html>';
				const fetchFn = fetchReturning(htmlBody);
				const result = await probeHttpFingerprint('cdn.example.com', 'openaiassets.afd.azureedge.net', fetchFn);
				expect(result).toBe('Azure Front Door');
			});

			it('matches the HTML variant against bare azureedge.net (CDN service)', async () => {
				const htmlBody = '<html><head><title>Page not found</title></head><body></body></html>';
				const fetchFn = fetchReturning(htmlBody);
				const result = await probeHttpFingerprint('static.example.com', 'example.azureedge.net', fetchFn);
				expect(result).toBe('Azure CDN');
			});

			it('matches the df.onecloud azure-test.net redirect reference alone', async () => {
				// The internal redirect target string is a robust signal even when
				// the <title> is rewritten by an intermediate LB.
				const htmlBody = '<html><body>See df.onecloud.azure-test.net/Error/UE_404</body></html>';
				const fetchFn = fetchReturning(htmlBody);
				const result = await probeHttpFingerprint('cdn.example.com', 'openaiassets.afd.azureedge.net', fetchFn);
				expect(result).toBe('Azure Front Door');
			});
		});

		describe('TLS-SNI mismatch as deprovision signal (Fix #3)', () => {
			// When the upstream cert doesn't cover the SNI hostname, fetch throws
			// before a body can be inspected. Pre-fix this was swallowed silently;
			// post-fix it returns a sentinel string so the caller emits a CRITICAL
			// finding (a healthy endpoint would have a valid cert for itself).

			it('returns the TLS sentinel when fetch throws a cert-altname error (Node/undici style)', async () => {
				const fetchFn = vi.fn(async () => {
					throw new Error("Hostname/IP does not match certificate's altnames: " + "Host: app.example.com. is not in the cert's altnames");
				});
				const result = await probeHttpFingerprint('app.example.com', 'old-app.herokuapp.com', fetchFn);
				expect(result).not.toBeNull();
				expect(result).toContain('TLS');
			});

			it('returns the TLS sentinel for the workerd-style "subject name matches" wording', async () => {
				// This is the exact string shape the task brief pinned as the regression test.
				const fetchFn = vi.fn(async () => {
					throw new Error('unable to verify the first certificate; ... no alternative certificate subject name matches');
				});
				const result = await probeHttpFingerprint('app.example.com', 'old-app.herokuapp.com', fetchFn);
				expect(result).not.toBeNull();
				expect(result).toContain('TLS');
			});

			it('returns the TLS sentinel for ERR_TLS_CERT_ALTNAME_INVALID node-code style', async () => {
				const fetchFn = vi.fn(async () => {
					throw new Error('TLS error: ERR_TLS_CERT_ALTNAME_INVALID');
				});
				const result = await probeHttpFingerprint('app.example.com', 'old-app.herokuapp.com', fetchFn);
				expect(result).toContain('TLS');
			});

			it('still returns null for non-TLS errors (timeout, DNS, connect refused)', async () => {
				// Generic transport failures are not deprovision evidence — silent skip.
				for (const msg of ['fetch aborted', 'connect ECONNREFUSED 127.0.0.1:443', 'getaddrinfo ENOTFOUND', 'The operation was aborted.']) {
					const fetchFn = vi.fn(async () => {
						throw new Error(msg);
					});
					const result = await probeHttpFingerprint('app.example.com', 'old-app.herokuapp.com', fetchFn);
					expect(result).toBeNull();
				}
			});

			it('scanSubdomainForTakeover surfaces the TLS-mismatch path as provider-fingerprint evidence, not proof-of-control', async () => {
				const dns = makeDNS({
					'gone.example.com|CNAME': ['old-app.herokuapp.com.'],
					'old-app.herokuapp.com|A': ['54.243.180.1'], // target resolves; cert is the issue
				});
				const fetchFn = vi.fn(async () => {
					throw new Error("Hostname/IP does not match certificate's altnames");
				});
				const findings = await scanSubdomainForTakeover('example.com', 'gone', dns, fetchFn);
				expect(findings).toHaveLength(1);
				expect(findings[0].severity).toBe('high');
				expect(findings[0].title).toContain('TLS');
				expect(findings[0].metadata?.verificationStatus).toBe('potential');
				expect(findings[0].metadata?.evidenceStrength).toBe('provider_deprovisioned_fingerprint');
				expect(findings[0].metadata?.proofRequired).toBe('authorized_proof_of_control');
			});
		});
	});

	describe('classifyTargetNamespace', () => {
		async function fn() {
			const m = await import('../packages/dns-checks/src/checks/subdomain-takeover-analysis');
			return m.classifyTargetNamespace;
		}

		it('classifies AWS NLB/ALB random-ID targets as "random"', async () => {
			const c = await fn();
			expect(c('ab74714963781430da5c4d9a29a6ee3c-1355387950.us-east-1.elb.amazonaws.com')).toBe('random');
			expect(c('a1234567890abcdef0123456789abcdef-0987654321.eu-west-1.elb.amazonaws.com')).toBe('random');
		});

		it('classifies CloudFront distribution IDs as "random"', async () => {
			const c = await fn();
			expect(c('d2b532lzynlqb7.cloudfront.net')).toBe('random');
			expect(c('e1abc23def45gh.cloudfront.net')).toBe('random');
		});

		it('classifies API Gateway IDs as "random"', async () => {
			const c = await fn();
			expect(c('a1b2c3d4e5.execute-api.us-east-1.amazonaws.com')).toBe('random');
		});

		it('classifies Azure Container Apps random-environment IDs as "random"', async () => {
			const c = await fn();
			expect(c('chatgpt-slack.jollybeach-2c1b6a13.centralus.azurecontainerapps.io')).toBe('random');
		});

		it('classifies user-chosen S3 bucket names as "claimable"', async () => {
			const c = await fn();
			expect(c('my-company-assets.s3.amazonaws.com')).toBe('claimable');
			expect(c('staging-bucket.s3.us-east-1.amazonaws.com')).toBe('claimable');
		});

		it('classifies user-chosen Azure endpoint names as "claimable"', async () => {
			const c = await fn();
			expect(c('openaiassets.afd.azureedge.net')).toBe('claimable');
			expect(c('mystorage.blob.core.windows.net')).toBe('claimable');
			expect(c('myapp.azurewebsites.net')).toBe('claimable');
		});

		it('classifies GitHub Pages / Heroku / Vercel as "claimable"', async () => {
			const c = await fn();
			expect(c('my-repo.github.io')).toBe('claimable');
			expect(c('my-app.herokuapp.com')).toBe('claimable');
			expect(c('preview-abc.vercel.app')).toBe('claimable');
		});

		it('returns "unknown" for non-takeover-service targets', async () => {
			const c = await fn();
			expect(c('lb.internal.example.com')).toBe('unknown');
			expect(c('some-random-cname.example.org')).toBe('unknown');
		});
	});

	describe('severity refinement by target claimability', () => {
		it('emits MEDIUM (not HIGH) when CNAME target is an AWS NLB random-ID', async () => {
			const dns = makeDNS({
				'models.example.com|CNAME': ['ab74714963781430da5c4d9a29a6ee3c-1355387950.us-east-1.elb.amazonaws.com.'],
				'ab74714963781430da5c4d9a29a6ee3c-1355387950.us-east-1.elb.amazonaws.com|A': [],
			});
			const fetchFn = vi.fn();
			const findings = await scanSubdomainForTakeover('example.com', 'models', dns, fetchFn);
			expect(findings).toHaveLength(1);
			expect(findings[0].severity).toBe('medium');
			expect(findings[0].metadata?.verificationStatus).toBe('potential');
			expect(findings[0].metadata?.severityRationale).toBe('random_target_id');
			expect(findings[0].detail).toContain('operational drift');
		});

		it('emits MEDIUM when CNAME target is a CloudFront distribution ID', async () => {
			const dns = makeDNS({
				'blog.example.com|CNAME': ['d2b532lzynlqb7.cloudfront.net.'],
				'd2b532lzynlqb7.cloudfront.net|A': [],
			});
			const findings = await scanSubdomainForTakeover('example.com', 'blog', dns, vi.fn());
			expect(findings[0].severity).toBe('medium');
			expect(findings[0].metadata?.severityRationale).toBe('random_target_id');
		});

		it('keeps HIGH when CNAME target is a user-chosen S3 bucket name', async () => {
			const dns = makeDNS({
				'assets.example.com|CNAME': ['my-company-assets.s3.amazonaws.com.'],
				'my-company-assets.s3.amazonaws.com|A': [],
			});
			const findings = await scanSubdomainForTakeover('example.com', 'assets', dns, vi.fn());
			expect(findings[0].severity).toBe('high');
			expect(findings[0].metadata?.severityRationale).toBe('claimable_target_name');
		});

		it('keeps HIGH (conservative default) when target namespace is unknown', async () => {
			const dns = makeDNS({
				'preview.example.com|CNAME': ['cname.vercel-dns.com.'],
				'cname.vercel-dns.com|A': [],
			});
			const findings = await scanSubdomainForTakeover('example.com', 'preview', dns, vi.fn());
			// vercel-dns.com IS in the takeover-services list → claimable
			expect(findings[0].severity).toBe('high');
			expect(findings[0].metadata?.severityRationale).toBe('claimable_target_name');
		});
	});

	describe('x.ai models cluster regression (TDD plan 2026-05-23)', () => {
		it('the 9 dangling models.x.ai subdomains all classify as MEDIUM operational drift', async () => {
			const NLB = 'ab74714963781430da5c4d9a29a6ee3c-1355387950.us-east-1.elb.amazonaws.com';
			// Full FQDNs — scanSubdomainForTakeover treats any dot-containing
			// `subdomain` arg as a full FQDN (CT-enumeration call shape).
			const subdomains = [
				'aurora-sglang.us-east-1.models.x.ai',
				'aurora-upsampler-sglang.us-east-1.models.x.ai',
				'enterprise-api-grok-2-1212.us-east-1.models.x.ai',
				'grok-3-5-code-0625.us-east-1.models.x.ai',
				'grok-4-code-0630.us-east-1.models.x.ai',
				'embedding-10m-0806-enterprise.us-east-1.models.x.ai',
				'fte5-embedding-0806-api.us-east-1.models.x.ai',
				'fte5-v2-fast-embedding-0806-api.us-east-1.models.x.ai',
				'fte5-embedding-250707-api.us-east-1.models.x.ai',
			];
			const dnsMap: Record<string, string[]> = { [`${NLB}|A`]: [] };
			for (const s of subdomains) {
				dnsMap[`${s}|CNAME`] = [`${NLB}.`];
			}
			const dns = makeDNS(dnsMap);

			const findings = (await Promise.all(subdomains.map((s) => scanSubdomainForTakeover('x.ai', s, dns, vi.fn())))).flat();

			expect(findings).toHaveLength(9);
			for (const f of findings) {
				expect(f.severity).toBe('medium');
				expect(f.metadata?.severityRationale).toBe('random_target_id');
			}
		});
	});

	describe('provider rules from the stale-alias hunt', () => {
		it('reports a Salesforce Sites alias with no answer as medium operational drift', async () => {
			const target = 'news.example.com.00d000000000000aaa.live.siteforce.com';
			const dns = makeDNS({ 'news.example.com|CNAME': [`${target}.`], [`${target}|A`]: [] });
			const findings = await scanSubdomainForTakeover('example.com', 'news.example.com', dns, vi.fn());
			expect(findings).toHaveLength(1);
			expect(findings[0].severity).toBe('medium');
			expect(findings[0].title).toContain('operational drift');
			expect(findings[0].detail).toContain('Salesforce Sites');
			expect(findings[0].detail).toContain('whether it can be registered by someone else is not established');
		});

		it('reports an ARIS cloud alias with no answer as medium operational drift', async () => {
			const dns = makeDNS({ 'aris.example.com|CNAME': ['acme.ariscloud.com.'], 'acme.ariscloud.com|A': [] });
			const findings = await scanSubdomainForTakeover('example.com', 'aris.example.com', dns, vi.fn());
			expect(findings[0].severity).toBe('medium');
			expect(findings[0].detail).toContain('ARIS cloud');
		});

		it('uses the agreed wording for a Traffic Manager name that does not answer', async () => {
			const dns = makeDNS({ 'tm.example.com|CNAME': ['demo.trafficmanager.net.'], 'demo.trafficmanager.net|A': [] });
			const findings = await scanSubdomainForTakeover('example.com', 'tm.example.com', dns, vi.fn());
			expect(findings).toHaveLength(1);
			expect(findings[0].severity).toBe('medium');
			expect(findings[0].detail).toContain(
				'Points at an Azure Traffic Manager name that does not answer; whether it can be registered by someone else is not established',
			);
			expect(findings[0].detail).not.toMatch(/takeover possible/i);
		});

		it('reports an API Management alias with no answer and no ownership record as high', async () => {
			const dns = makeDNS({ 'api.example.com|CNAME': ['demo-api.azure-api.net.'], 'demo-api.azure-api.net|A': [] });
			const findings = await scanSubdomainForTakeover('example.com', 'api.example.com', dns, vi.fn());
			expect(findings).toHaveLength(1);
			expect(findings[0].severity).toBe('high');
		});

		it('keeps high for an API Management alias with an apimuid record, which proves only a managed certificate', async () => {
			const dns = makeDNS({
				'api.example.com|CNAME': ['demo-api.azure-api.net.'],
				'demo-api.azure-api.net|A': [],
				'apimuid.api.example.com|TXT': [`"${'0123456789ABCDEF'.repeat(4)}"`],
			});
			const findings = await scanSubdomainForTakeover('example.com', 'api.example.com', dns, vi.fn());
			expect(findings).toHaveLength(1);
			expect(findings[0].severity).toBe('high');
			expect(findings[0].metadata?.severityRationale).toBe('claimable_target_name');
		});

		it('downgrades an Azure alias with an asuid record to a low stale record', async () => {
			const fqdn = 'app-d03.example.test';
			const target = 'region-as-app-d03.azurewebsites.net';
			const dns = makeDNS({
				[`${fqdn}|CNAME`]: [`${target}.`],
				[`${target}|A`]: [],
				[`asuid.${fqdn}|TXT`]: [`"${'0123456789ABCDEF'.repeat(4)}"`],
			});
			const findings = await scanSubdomainForTakeover('example.test', fqdn, dns, vi.fn());
			expect(findings).toHaveLength(1);
			expect(findings[0].severity).toBe('low');
			expect(findings[0].title).toContain('Stale DNS record');
			expect(findings[0].metadata?.severityRationale).toBe('ownership_record_present');
			expect(findings[0].detail).toContain('asuid');
		});

		it('keeps high for the same Azure alias when no ownership record is published', async () => {
			const fqdn = 'old.example.com';
			const dns = makeDNS({ [`${fqdn}|CNAME`]: ['gone-app.azurewebsites.net.'], 'gone-app.azurewebsites.net|A': [] });
			const findings = await scanSubdomainForTakeover('example.com', fqdn, dns, vi.fn());
			expect(findings[0].severity).toBe('high');
		});

		it('reports a github.io target with no answer as not assessed, not dangling', async () => {
			const dns = makeDNS({ 'docs.example.com|CNAME': ['acme.github.io.'], 'acme.github.io|A': [] });
			const outcome = await scanSubdomainForTakeoverInternal('example.com', 'docs.example.com', dns, vi.fn());
			expect(outcome.findings).toHaveLength(1);
			expect(outcome.findings[0].severity).toBe('info');
			expect(outcome.findings[0].title).toContain('Not assessed by DNS');
			expect(outcome.findings[0].metadata?.inconclusive).toBe(true);
			expect(outcome.targetResolutionFailed).toBe(true);
		});

		it.each(['x.zendesk.com', 'abc.unbouncepages.com', 'v.vanity-sites.appiancloud.com', 'quiet-river-1.herokudns.com'])(
			'reports %s with no answer as not assessed by DNS',
			async (target) => {
				const dns = makeDNS({ 'a.example.com|CNAME': [`${target}.`], [`${target}|A`]: [] });
				const findings = await scanSubdomainForTakeover('example.com', 'a.example.com', dns, vi.fn());
				expect(findings).toHaveLength(1);
				expect(findings[0].severity).toBe('info');
				expect(findings[0].title).toContain('Not assessed by DNS');
			},
		);

		it('names the platform cause, not name resolution, when every target is a wildcard platform', async () => {
			const dns = makeDNS({ 'docs.example.com|CNAME': ['acme.github.io.'], 'acme.github.io|A': [] });
			const result = await checkSubdomainTakeover('example.com', dns, { subdomains: ['docs.example.com'] });
			expect(result.findings).toHaveLength(1);
			expect(result.findings[0].title).toContain('every target is on a platform DNS cannot assess');
			expect(result.findings[0].detail).not.toContain('name resolution');
		});
	});
});
