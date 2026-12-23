import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

function cnameResponse(name: string, cname: string) {
	return createDohResponse(
		[{ name, type: 5 }],
		[{ name, type: 5, TTL: 300, data: `${cname}.` }],
	);
}

function aResponse(name: string, ips: string[]) {
	return createDohResponse(
		[{ name, type: 1 }],
		ips.map((ip) => ({ name, type: 1, TTL: 300, data: ip })),
	);
}

function emptyResponse(name: string, type: number) {
	return createDohResponse([{ name, type }], []);
}

describe('caller-supplied names stay inside the checked domain', () => {
	/** Every name resolves to a live host on a takeover-prone platform, so each swept name is probed over HTTP. */
	function recordTraffic() {
		const dns = new Set<string>();
		const http: string[] = [];
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
			const name = url.searchParams.get('name');
			if (name === null) {
				http.push(url.href);
				return Promise.resolve(new Response('ok', { status: url.pathname === '/robots.txt' ? 404 : 200 }));
			}
			dns.add(name.replace(/\.$/, ''));
			const type = url.searchParams.get('type');
			if (name.includes('herokuapp')) return Promise.resolve(type === 'A' ? aResponse(name, ['203.0.113.10']) : emptyResponse(name, 5));
			return Promise.resolve(type === 'CNAME' ? cnameResponse(name, 'live-app.herokuapp.com') : emptyResponse(name, 1));
		});
		return { dns, http };
	}

	async function sweep(domain: string, subdomains: string[]) {
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		return checkSubdomainTakeover(domain, { skipSecondaryConfirmation: true }, { subdomains });
	}

	it('sweeps only names of the same registered domain and reports the rest', async () => {
		const { dns, http } = recordTraffic();
		const result = await sweep('example.com', ['app', 'shop.example.com', '*.wild.example.com', '_svc.example.com', 'www.victim.org', 'notexample.com']);
		const swept = [...dns].filter((name) => !name.includes('herokuapp')).sort();
		expect(swept).toEqual(['_svc.example.com', 'app.example.com', 'shop.example.com', 'wild.example.com']);
		expect(http.filter((url) => !new URL(url).hostname.endsWith('.example.com'))).toEqual([]);
		expect(http.length).toBeGreaterThan(0);
		expect(result.partial).toBe(true);
		const note = result.findings.find((f) => f.title === 'Some supplied names were not swept');
		expect(note?.metadata).toMatchObject({ requestedCount: 6, sweptCount: 4, refusedCount: 2 });
	});

	it.each([
		'victim.test:8443/admin?x=1#.example.com',
		'user@www.example.com',
		'www.example.com/path',
		'www.example.com:8443',
		'127.0.0.1',
		'[::1]',
		'a b.example.com',
		'%77ww.example.com',
		'-bad.example.com',
	])('never sends a request for %s', async (name) => {
		const { dns, http } = recordTraffic();
		const result = await sweep('example.com', [name]);
		expect([...dns]).toEqual([]);
		expect(http).toEqual([]);
		expect(result).toMatchObject({ checkStatus: 'error', partial: true, passed: false });
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].metadata).toMatchObject({ reason: 'caller_list_out_of_scope', refusedCount: 1, inconclusive: true });
	});

	it.each([
		['co.uk', 'www.bbc.co.uk'],
		['github.io', 'someone.github.io'],
		['alice.github.io', 'bob.github.io'],
	])('a public suffix does not make every site under it one domain: %s', async (domain, name) => {
		const { dns } = recordTraffic();
		const result = await sweep(domain, [name]);
		expect([...dns]).toEqual([]);
		expect(result.checkStatus).toBe('error');
	});

	it('keeps siblings of a checked subdomain and says nothing when all names are swept', async () => {
		const { dns } = recordTraffic();
		const result = await sweep('mail.example.co.uk', ['www.example.co.uk', 'x']);
		expect(dns).toContain('www.example.co.uk');
		expect(dns).toContain('x.mail.example.co.uk');
		expect(result.partial).toBeUndefined();
		expect(result.findings.some((f) => f.metadata?.refusedCount !== undefined)).toBe(false);
	});
});

describe('checkSubdomainTakeover', () => {
	async function run(domain: string) {
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		return checkSubdomainTakeover(domain);
	}

	it('returns info when no CNAME records found on any subdomain', async () => {
		// All CNAME queries return empty
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			if (url.includes('type=CNAME') || url.includes('type=5')) {
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 5));
			}
			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');
		expect(result.category).toBe('subdomain_takeover');
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].severity).toBe('info');
		expect(result.findings[0].title).toContain('No dangling aliases');
		expect(result.findings[0].metadata?.verificationStatus).toBe('not_exploitable');
	});

	it('detects dangling CNAME to third-party service (high finding)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				// staging.example.com has a CNAME pointing to herokuapp.com
				if (url.includes('staging.example.com')) {
					return Promise.resolve(cnameResponse('staging.example.com', 'old-app.herokuapp.com'));
				}
				// All other subdomains return empty
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 5));
			}

			// A-record lookup for the CNAME target returns empty (dangling)
			if (url.includes('type=A') || url.includes('type=1')) {
				if (url.includes('old-app.herokuapp.com')) {
					return Promise.resolve(emptyResponse('old-app.herokuapp.com', 1));
				}
			}

			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');
		expect(result.category).toBe('subdomain_takeover');
		const high = result.findings.find((f) => f.severity === 'high');
		expect(high).toBeDefined();
		expect(high!.title).toContain('Dangling CNAME');
		expect(high!.title).toContain('staging.example.com');
		expect(high!.title).toContain('herokuapp.com');
		expect(high!.detail).toContain('subdomain takeover');
		expect(high!.metadata?.verificationStatus).toBe('potential');
	});

	it('does not flag third-party CNAME that resolves successfully and has no fingerprint', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			// DNS-over-HTTPS queries go to cloudflare-dns.com
			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					if (url.includes('app.example.com')) {
						return Promise.resolve(cnameResponse('app.example.com', 'my-app.herokuapp.com'));
					}
					const nameMatch = url.match(/name=([^&]+)/);
					const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
					return Promise.resolve(emptyResponse(name, 5));
				}

				// A-record lookup resolves successfully
				if (url.includes('type=A') || url.includes('type=1')) {
					if (url.includes('my-app.herokuapp.com')) {
						return Promise.resolve(aResponse('my-app.herokuapp.com', ['54.243.123.45']));
					}
				}

				return Promise.resolve(emptyResponse('unknown', 1));
			}

			// HTTP fingerprint probe — return healthy page (no takeover fingerprint)
			return Promise.resolve(new Response('<html><body>Welcome to my app</body></html>', { status: 200 }));
		});

		const result = await run('example.com');
		// Should only have the "no dangling CNAME" info finding
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].severity).toBe('info');
	});

	it('abstains instead of scoring when the CNAME TARGET query throws (#983)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				if (url.includes('portal.example.com')) {
					return Promise.resolve(cnameResponse('portal.example.com', 'old-site.azurewebsites.net'));
				}
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 5));
			}

			// A-record lookup throws an error
			if (url.includes('type=A') || url.includes('type=1')) {
				if (url.includes('old-site.azurewebsites.net')) {
					return Promise.reject(new Error('DNS resolution failed'));
				}
			}

			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');

		// The probe never reached the origin, so nothing may be scored on it: the finding is
		// an `info` disclosure carrying `inconclusive` + `errorKind`, never a scored `high`
		// and never `missingControl` (#638 law). The title is stable because
		// `parseTakeoverTarget` in brand-audit recovers the FQDN from it.
		expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
		const failed = result.findings.find((f) => f.title.includes('CNAME resolution failed'));
		expect(failed).toBeDefined();
		expect(failed!.severity).toBe('info');
		expect(failed!.metadata?.inconclusive).toBe(true);
		expect(failed!.metadata?.errorKind).toBe('dns_error');
		expect(failed!.metadata?.missingControl).toBeUndefined();
		expect(failed!.detail).toContain('NOT assessed');

		// Other subdomains DID answer, so the clean verdict still stands — narrowed to the
		// subdomains actually swept, with the unassessed one disclosed.
		const clean = result.findings.find((f) => f.title.includes('No dangling aliases'));
		expect(clean).toBeDefined();
		expect(clean!.metadata?.subdomainsUnmeasured).toContain('portal');

		// The category is not penalized for a measurement that never completed.
		expect(result.checkStatus).toBeUndefined();
		expect(result.score).toBe(100);
		expect(result.passed).toBe(true);
	});

	it('excludes the category when EVERY probe fails, target-resolution throws included (#983)', async () => {
		// The issue's scenario: one subdomain's CNAME answers but its target query throws,
		// while every other sweep query throws too. Before the fix the answered CNAME leg made
		// `answeredCount` non-zero, so the scored `high` stood alone as the whole verdict for a
		// sweep in which nothing was actually assessed.
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				if (url.includes('www.example.com')) {
					return Promise.resolve(cnameResponse('www.example.com', 'd123.cloudfront.net'));
				}
				return Promise.reject(new Error('resolver unreachable'));
			}
			return Promise.reject(new Error('resolver unreachable'));
		});

		const result = await run('example.com');

		// `checkStatus: 'error'` is what makes the scoring engine EXCLUDE the category and
		// arms scan_domain's transient retry; `partial: true` keeps the non-answer out of the
		// 5-minute cache.
		expect(result.checkStatus).toBe('error');
		expect(result.partial).toBe(true);
		expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
		const notAssessed = result.findings.find((f) => f.title.includes('not assessed'));
		expect(notAssessed).toBeDefined();
		expect(notAssessed!.metadata?.inconclusive).toBe(true);
		expect(notAssessed!.metadata?.missingControl).toBeUndefined();
		expect(notAssessed!.metadata?.subdomainsUnmeasured).toContain('www');
	});

	it('ignores non-third-party CNAME records (no finding)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				// CNAME pointing to own infrastructure, not a third-party takeover service
				if (url.includes('www.example.com')) {
					return Promise.resolve(cnameResponse('www.example.com', 'lb.example.com'));
				}
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 5));
			}

			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');
		// Non-third-party CNAME should not trigger any findings
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].severity).toBe('info');
		expect(result.findings[0].title).toContain('No dangling aliases');
	});

	it('abstains when every outer CNAME query fails (#948)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				// All CNAME queries fail
				return Promise.reject(new Error('Network timeout'));
			}

			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');
		// Nothing was measured, so the clean "no dangling CNAME" verdict must NOT be
		// issued: the category abstains and is excluded from scoring instead.
		expect(result.category).toBe('subdomain_takeover');
		expect(result.checkStatus).toBe('error');
		expect(result.score).toBe(0);
		expect(result.passed).toBe(false);
		expect(result.partial).toBe(true);
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].severity).toBe('info');
		expect(result.findings[0].title).toContain('not assessed');
		expect(result.findings[0].metadata?.inconclusive).toBe(true);
		expect(result.findings[0].metadata?.errorKind).toBe('dns_error');
		// #638 law: an unmeasured probe may never claim the control is absent.
		expect(result.findings[0].metadata?.missingControl).toBeUndefined();
		expect((result.findings[0].metadata?.subdomainsUnmeasured as string[]).length).toBeGreaterThan(0);
	});

	it('withholds the clean verdict on a direct sweep when only SOME subdomain probes fail, and leaves the scan path alone (#948)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				// One subdomain's probe fails; every other answers empty.
				if (url.includes('www.example.com')) return Promise.reject(new Error('Network timeout'));
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 5));
			}

			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');
		// A partial failure still emits the verdict — narrowed to what answered.
		expect(result.checkStatus).toBeUndefined();
		expect(result.partial).toBe(true);
		expect(result.findings).toHaveLength(2);
		expect(result.findings[0].title).toContain('No dangling aliases');
		expect(result.findings[0].metadata?.subdomainsUnmeasured).toEqual(['www']);
		expect(result.findings[1].title).toBe('1 of 15 names were not checked');
		expect(result.verdict).toBe('not_assessed');
		expect(result.score).toBe(100);

		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const inScan = await checkSubdomainTakeover('example.com', undefined, { budgetMs: 7000 });
		expect(inScan.partial).toBe(true);
		expect(inScan.verdictWithheld).toBeUndefined();
	});

	it('detects multiple dangling CNAMEs across subdomains', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				if (url.includes('staging.example.com')) {
					return Promise.resolve(cnameResponse('staging.example.com', 'old.herokuapp.com'));
				}
				if (url.includes('api.example.com')) {
					return Promise.resolve(cnameResponse('api.example.com', 'dead.cloudfront.net'));
				}
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 5));
			}

			// Both A-record lookups return empty
			if (url.includes('type=A') || url.includes('type=1')) {
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 1));
			}

			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');
		const highs = result.findings.filter((f) => f.severity === 'high');
		expect(highs).toHaveLength(2);
		expect(highs.some((f) => f.title.includes('staging.example.com'))).toBe(true);
		expect(highs.some((f) => f.title.includes('api.example.com'))).toBe(true);
	});

	it('detects HTTP fingerprint takeover signal on resolving CNAME (Heroku)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					if (url.includes('app.example.com')) {
						return Promise.resolve(cnameResponse('app.example.com', 'old-app.herokuapp.com'));
					}
					const nameMatch = url.match(/name=([^&]+)/);
					const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
					return Promise.resolve(emptyResponse(name, 5));
				}

				if (url.includes('type=A') || url.includes('type=1')) {
					if (url.includes('old-app.herokuapp.com')) {
						return Promise.resolve(aResponse('old-app.herokuapp.com', ['75.2.60.5']));
					}
				}

				return Promise.resolve(emptyResponse('unknown', 1));
			}

			// HTTP probe returns Heroku deprovisioned fingerprint
			return Promise.resolve(
				new Response('<html><head><title>no-such-app</title></head><body>No such app</body></html>', { status: 404 }),
			);
		});

		const result = await run('example.com');
		const finding = result.findings.find((f) => f.title.includes('Heroku'));
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('high');
		expect(finding!.title).toContain('possible takeover signal');
		expect(finding!.detail).toContain('deprovisioned');
		expect(finding!.detail).toContain('not proof of exploitability');
		expect(finding!.metadata?.verificationStatus).toBe('potential');
		expect(finding!.metadata?.evidenceStrength).toBe('provider_deprovisioned_fingerprint');
		expect(finding!.metadata?.proofRequired).toBe('authorized_proof_of_control');
	});

	describe('generic fingerprints are gated on the provider status / markers', () => {
		function runWithHttpProbe(cname: string, httpResponse: () => Response) {
			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
				if (url.includes('cloudflare-dns.com')) {
					if (url.includes('type=CNAME') || url.includes('type=5')) {
						if (url.includes('app.example.com')) return Promise.resolve(cnameResponse('app.example.com', cname));
						const nameMatch = url.match(/name=([^&]+)/);
						return Promise.resolve(emptyResponse(nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown', 5));
					}
					if ((url.includes('type=A') || url.includes('type=1')) && url.includes(cname)) {
						return Promise.resolve(aResponse(cname, ['203.0.113.7']));
					}
					return Promise.resolve(emptyResponse('unknown', 1));
				}
				return Promise.resolve(httpResponse());
			});
			return run('example.com');
		}

		it('does not flag a live Render app whose own API answers {"detail":"Not Found"}', async () => {
			const result = await runWithHttpProbe(
				'my-api.onrender.com',
				() => new Response('{"detail":"Not Found"}', { status: 404, headers: { 'content-type': 'application/json' } }),
			);
			expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
			expect(result.findings.some((f) => f.title.includes('Render'))).toBe(false);
		});

		it('still flags a Render hostname the platform reports as having no server', async () => {
			const result = await runWithHttpProbe(
				'gone-app.onrender.com',
				() => new Response('Not Found', { status: 404, headers: { 'x-render-routing': 'no-server' } }),
			);
			expect(result.findings.find((f) => f.title.includes('Render'))?.severity).toBe('high');
		});

		it('does not flag a live Fastly service whose body merely says "unknown domain" on a 200', async () => {
			const result = await runWithHttpProbe(
				'example.global.ssl.fastly.net',
				() => new Response('<html>Please enter an unknown domain name to continue</html>', { status: 200 }),
			);
			expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
		});

		it('still flags the Fastly 500 "unknown domain" error page', async () => {
			const result = await runWithHttpProbe(
				'example.global.ssl.fastly.net',
				() => new Response('Fastly error: unknown domain: app.example.com.', { status: 500 }),
			);
			expect(result.findings.find((f) => f.title.includes('Fastly'))?.severity).toBe('high');
		});
	});

	it('detects HTTP fingerprint takeover signal on resolving CNAME (GitHub Pages)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					if (url.includes('docs.example.com')) {
						return Promise.resolve(cnameResponse('docs.example.com', 'example.github.io'));
					}
					const nameMatch = url.match(/name=([^&]+)/);
					const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
					return Promise.resolve(emptyResponse(name, 5));
				}

				if (url.includes('type=A') || url.includes('type=1')) {
					if (url.includes('example.github.io')) {
						return Promise.resolve(aResponse('example.github.io', ['185.199.108.153']));
					}
				}

				return Promise.resolve(emptyResponse('unknown', 1));
			}

			// HTTP probe returns GitHub Pages 404 fingerprint
			return Promise.resolve(
				new Response("<html><body>There isn't a GitHub Pages site here.</body></html>", { status: 404 }),
			);
		});

		const result = await run('example.com');
		const finding = result.findings.find((f) => f.title.includes('GitHub Pages'));
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('high');
		expect(finding!.title).toContain('possible takeover signal');
		expect(finding!.metadata?.verificationStatus).toBe('potential');
	});

	it('silently skips HTTP fingerprint probe on timeout/error', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					if (url.includes('blog.example.com')) {
						return Promise.resolve(cnameResponse('blog.example.com', 'example.ghost.io'));
					}
					const nameMatch = url.match(/name=([^&]+)/);
					const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
					return Promise.resolve(emptyResponse(name, 5));
				}

				if (url.includes('type=A') || url.includes('type=1')) {
					if (url.includes('example.ghost.io')) {
						return Promise.resolve(aResponse('example.ghost.io', ['178.128.1.2']));
					}
				}

				return Promise.resolve(emptyResponse('unknown', 1));
			}

			// HTTP probe fails with network error
			return Promise.reject(new Error('Connection refused'));
		});

		const result = await run('example.com');
		// Should not produce a critical finding since the probe errored out
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].severity).toBe('info');
		expect(result.findings[0].title).toContain('No dangling aliases');
	});

	it('detects A/AAAA-only host pointing to unclaimed Cloudways infrastructure (#973)', async () => {
		// `app` has NO CNAME (empty CNAME answer) but its A record resolves to shared
		// Cloudways infrastructure that serves the provider's verbatim "unmapped
		// domain" page — the reproduction from issue #973.
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					const nameMatch = url.match(/name=([^&]+)/);
					const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
					return Promise.resolve(emptyResponse(name, 5));
				}
				if (url.includes('type=A') || url.includes('type=1')) {
					if (url.includes('app.example.com')) {
						return Promise.resolve(aResponse('app.example.com', ['45.77.51.111']));
					}
				}
				return Promise.resolve(emptyResponse('unknown', 1));
			}

			// HTTP fingerprint probe — Cloudways' verbatim unmapped-domain block page.
			return Promise.resolve(
				new Response(
					'The request was unfortunately blocked by our system because the requested domain is not authorized on Cloudways server i.e. The domain has been successfully pointed to a Cloudways server but it is not mapped to an application.',
					{ status: 403 },
				),
			);
		});

		const result = await run('example.com');
		const finding = result.findings.find((f) => f.title.includes('Cloudways'));
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('high');
		expect(finding!.title).toContain('possible takeover signal');
		expect(finding!.detail).toContain('no CNAME');
		expect(finding!.detail).toContain('not proof of exploitability');
		expect(finding!.metadata?.verificationStatus).toBe('potential');
		expect(finding!.metadata?.vector).toBe('a_record');
	});

	it('does not flag an A/AAAA-only host serving a normal page (no fingerprint)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					const nameMatch = url.match(/name=([^&]+)/);
					const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
					return Promise.resolve(emptyResponse(name, 5));
				}
				if (url.includes('type=A') || url.includes('type=1')) {
					if (url.includes('app.example.com')) {
						return Promise.resolve(aResponse('app.example.com', ['203.0.113.10']));
					}
				}
				return Promise.resolve(emptyResponse('unknown', 1));
			}

			// A normally-serving origin — no takeover fingerprint anywhere in the body.
			return Promise.resolve(new Response('<html><body>Welcome to our site</body></html>', { status: 200 }));
		});

		const result = await run('example.com');
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].severity).toBe('info');
		expect(result.findings[0].title).toContain('No dangling aliases');
	});

	describe('Cloudways iframe-marker live miss (#973 reopen, 2026-09-15)', () => {
		// Production reproduction: toolbelt/intranet.ltmcguinness.co.nz resolve via
		// A record only (no CNAME) to shared Cloudways infrastructure. HTTPS fails
		// outright (TLS/connect failure, no response); HTTP answers 403 with a
		// body whose ENTIRE content is an <iframe> pointing at Cloudways'
		// S3-hosted maintenance page — the "not mapped to an application" wording
		// the 3.81.0 fix looked for lives only inside that iframe document, never
		// fetched. The exact 343-byte body from the issue.
		const iframeOnlyBody =
			'<!DOCTYPE html>\n<html>\n    <iframe src="https://cloudways-static-content.s3.us-east-1.amazonaws.com/error_page/maintenance-domain-mapping.html" frameborder="0" style="overflow:hidden;overflow-x:hidden;overflow-y:hidden;height:100%;width:100%;position:absolute;top:0px;left:0px;right:0px;bottom:0px" height="100%" width="100%"></iframe>\n</html>';

		function dohMock(getFetch: () => (input: string | URL | Request) => Promise<Response>) {
			return vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

				if (url.includes('cloudflare-dns.com')) {
					if (url.includes('type=CNAME') || url.includes('type=5')) {
						const nameMatch = url.match(/name=([^&]+)/);
						const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
						return Promise.resolve(emptyResponse(name, 5));
					}
					if (url.includes('type=A') || url.includes('type=1')) {
						if (url.includes('app.example.com')) {
							return Promise.resolve(aResponse('app.example.com', ['45.77.51.111']));
						}
					}
					return Promise.resolve(emptyResponse('unknown', 1));
				}

				return getFetch()(url);
			});
		}

		it('matches the iframe marker on a direct HTTPS 403 (no fallback needed)', async () => {
			globalThis.fetch = dohMock(() => (_url) => Promise.resolve(new Response(iframeOnlyBody, { status: 403 })));

			const result = await run('example.com');
			const finding = result.findings.find((f) => f.title.includes('Cloudways'));
			expect(finding).toBeDefined();
			expect(finding!.severity).toBe('high');
			expect(finding!.metadata?.verificationStatus).toBe('potential');
			expect(finding!.metadata?.vector).toBe('a_record');
		});

		it('falls back to plain HTTP when HTTPS fails outright, and matches the iframe marker', async () => {
			globalThis.fetch = dohMock(() => (url) => {
				// HTTPS (including the robots.txt probe it gates behind) fails with
				// no response at all — the live reproduction's exact wording.
				if (String(url).startsWith('https://')) {
					return Promise.reject(new Error('connect ECONNREFUSED'));
				}
				// The HTTP fallback reaches the origin and gets the iframe-only 403 body.
				return Promise.resolve(new Response(iframeOnlyBody, { status: 403 }));
			});

			const result = await run('example.com');
			const finding = result.findings.find((f) => f.title.includes('Cloudways'));
			expect(finding).toBeDefined();
			expect(finding!.severity).toBe('high');
			expect(finding!.detail).toContain('no CNAME');
			expect(finding!.metadata?.verificationStatus).toBe('potential');
			expect(finding!.metadata?.vector).toBe('a_record');
		});

		it.each([526, 525])(
			'falls back to plain HTTP when the Cloudflare edge answers the HTTPS leg with a synthetic %i (production shape, 3.81.1 live miss)',
			async (edgeStatus) => {
				// Production Workers do NOT reject a fetch to an origin with a broken certificate:
				// the edge returns a 525/526 Response (measured live: check_ssl on the same host
				// reports "status 526"). The robots.txt fetch gets the same page. Local workerd
				// rejects instead, which is why the rejection-shaped test above passed while prod
				// still returned "No dangling CNAME records found".
				globalThis.fetch = dohMock(() => (url) => {
					if (String(url).startsWith('https://')) {
						return Promise.resolve(new Response('<html><title>Invalid SSL certificate | Error code 526</title></html>', { status: edgeStatus }));
					}
					return Promise.resolve(new Response(iframeOnlyBody, { status: 403 }));
				});

				const result = await run('example.com');
				const finding = result.findings.find((f) => f.title.includes('Cloudways'));
				expect(finding).toBeDefined();
				expect(finding!.severity).toBe('high');
				expect(finding!.metadata?.vector).toBe('a_record');
			},
		);

		it('stays silent when both HTTPS and the HTTP fallback fail', async () => {
			globalThis.fetch = dohMock(() => (_url) => Promise.reject(new Error('connect ECONNREFUSED')));

			const result = await run('example.com');
			expect(result.findings).toHaveLength(1);
			expect(result.findings[0].severity).toBe('info');
			expect(result.findings[0].title).toContain('No dangling aliases');
		});

		it('control: a normal page with an unrelated iframe produces no finding', async () => {
			globalThis.fetch = dohMock(
				() => (_url) =>
					Promise.resolve(
						new Response('<!DOCTYPE html><html><body><iframe src="https://maps.example.com/embed"></iframe></body></html>', {
							status: 200,
						}),
					),
			);

			const result = await run('example.com');
			expect(result.findings).toHaveLength(1);
			expect(result.findings[0].severity).toBe('info');
			expect(result.findings[0].title).toContain('No dangling aliases');
		});
	});

	it('fetches each host robots.txt once across a multi-host A-vector sweep (HTTPS + HTTP fallback share one decision)', async () => {
		// Regression: every in-flight robots.txt cache entry used to reserve ~2 MiB of the
		// 4 MiB cache, so a sibling host's pending entry evicted the first one and the
		// HTTP fallback leg re-fetched robots.txt for the same host.
		const hosts = ['www.example.com', 'app.example.com', 'api.example.com'];
		const robotsFetches = new Map<string, number>();
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					const nameMatch = url.match(/name=([^&]+)/);
					const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
					return Promise.resolve(emptyResponse(name, 5));
				}
				if (url.includes('type=A') || url.includes('type=1')) {
					const host = hosts.find((h) => url.includes(`name=${h}`));
					if (host) return Promise.resolve(aResponse(host, ['203.0.113.10']));
				}
				return Promise.resolve(emptyResponse('unknown', 1));
			}

			const parsed = new URL(url);
			if (parsed.pathname === '/robots.txt') {
				robotsFetches.set(parsed.hostname, (robotsFetches.get(parsed.hostname) ?? 0) + 1);
			}
			// HTTPS fails outright so every host also takes the HTTP fallback leg.
			if (url.startsWith('https://')) return Promise.reject(new Error('connect ECONNREFUSED'));
			return Promise.resolve(new Response('<html><body>Welcome</body></html>', { status: 200 }));
		});

		const result = await run('example.com');
		expect(result.findings[0].title).toContain('No dangling aliases');
		expect(robotsFetches).toEqual(new Map(hosts.map((h) => [h, 1])));
	});

	it('detects dangling CNAME to newly added service (Vercel)', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('type=CNAME') || url.includes('type=5')) {
				if (url.includes('staging.example.com')) {
					return Promise.resolve(cnameResponse('staging.example.com', 'cname.vercel-dns.com'));
				}
				const nameMatch = url.match(/name=([^&]+)/);
				const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
				return Promise.resolve(emptyResponse(name, 5));
			}

			if (url.includes('type=A') || url.includes('type=1')) {
				if (url.includes('cname.vercel-dns.com')) {
					return Promise.resolve(emptyResponse('cname.vercel-dns.com', 1));
				}
			}

			return Promise.resolve(emptyResponse('unknown', 1));
		});

		const result = await run('example.com');
		const high = result.findings.find((f) => f.severity === 'high');
		expect(high).toBeDefined();
		expect(high!.title).toContain('Dangling CNAME');
		expect(high!.title).toContain('vercel-dns.com');
	});
});

// #1201 — the Worker wrapper must not strip the package's sweep descriptor on either path.
describe('checkSubdomainTakeover wrapper sweep descriptor (#1201)', () => {
	function mockAllEmpty() {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			const nameMatch = url.match(/name=([^&]+)/);
			const name = nameMatch ? decodeURIComponent(nameMatch[1]) : 'unknown';
			return Promise.resolve(emptyResponse(name, url.includes('type=CNAME') || url.includes('type=5') ? 5 : 1));
		});
	}

	const callerNames = ['a.example.com', 'b.example.com', 'c.example.com', 'd.example.com', 'e.example.com'];

	it('scan path (budgetMs set): preserves the descriptor and discloses the 2-name A/AAAA sample', async () => {
		mockAllEmpty();
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover('example.com', undefined, { subdomains: callerNames, budgetMs: 5_000 });
		const clean = result.findings.find((f) => f.title.includes('No dangling aliases'));
		expect(clean).toBeDefined();
		expect(clean!.metadata?.sweptCount).toBe(5);
		expect(clean!.metadata?.sweepSource).toBe('caller');
		expect(clean!.metadata?.requestedCount).toBe(5);
		expect(clean!.metadata?.aRecordVectorSampledTo).toBe(2);
		expect(clean!.detail).toContain('among the 5 subdomains swept (caller-supplied list)');
	});

	it('direct path (no budgetMs): descriptor present, A/AAAA vector not sampled', async () => {
		mockAllEmpty();
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover('example.com', undefined, { subdomains: callerNames });
		const clean = result.findings.find((f) => f.title.includes('No dangling aliases'));
		expect(clean!.metadata?.sweptCount).toBe(5);
		expect(clean!.metadata).not.toHaveProperty('aRecordVectorSampledTo');
	});

	it('scan path, built-in list: sweptCount 15 and aRecordVectorSampledTo 2', async () => {
		mockAllEmpty();
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover('example.com', undefined, { budgetMs: 5_000 });
		const meta = result.findings[0].metadata;
		expect(meta?.sweptCount).toBe(15);
		expect(meta?.sweepSource).toBe('builtin');
		expect(meta?.aRecordVectorSampledTo).toBe(2);
	});

	it('an unusable caller list reaches the client as not-assessed, never as the built-in sweep', async () => {
		mockAllEmpty();
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover('example.com', undefined, { subdomains: ['  ', ''] });
		expect(result.checkStatus).toBe('error');
		expect(result.partial).toBe(true);
		expect(result.findings[0].metadata?.reason).toBe('caller_list_unusable');
		expect(result.findings.some((f) => f.title.includes('No dangling aliases'))).toBe(false);
	});

	it('a budget-cut probe note carries the sweep descriptor', async () => {
		// `app.example.com` → a resolving takeover-service target, so the fingerprint probe
		// fires; robots.txt answers fast and the probe itself stalls until aborted.
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					return Promise.resolve(
						url.includes('name=app.example.com') ? cnameResponse('app.example.com', 'live-app.herokuapp.com') : emptyResponse('unknown', 5),
					);
				}
				return Promise.resolve(
					url.includes('live-app.herokuapp.com') ? aResponse('live-app.herokuapp.com', ['203.0.113.10']) : emptyResponse('unknown', 1),
				);
			}
			if (url.endsWith('/robots.txt')) return Promise.resolve(new Response('User-agent: *\nDisallow:\n', { status: 200 }));
			return new Promise<Response>((_resolve, reject) => {
				const signal = init?.signal;
				const fail = () => reject(Object.assign(new Error('aborted (timeout)'), { name: 'AbortError' }));
				if (!signal) return;
				if (signal.aborted) return fail();
				signal.addEventListener('abort', fail, { once: true });
			});
		});
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover('example.com', undefined, {
			subdomains: ['app.example.com', 'www.example.com'],
			budgetMs: 1_000,
		});
		const note = result.findings.find((f) => f.metadata?.inconclusive === true);
		expect(note, 'the cut probe must be reported').toBeDefined();
		expect(note!.metadata?.errorKind).toBe('timeout');
		expect(note!.metadata?.sweptCount).toBe(2);
		expect(note!.metadata?.sweepSource).toBe('caller');
		expect(note!.metadata?.requestedCount).toBe(2);
		expect(result.findings.some((f) => f.title.includes('No dangling aliases'))).toBe(false);
	}, 15_000);

	it('a budget-cut probe note keeps the certificate-index counts', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					return Promise.resolve(
						url.includes('name=app.example.com') ? cnameResponse('app.example.com', 'live-app.herokuapp.com') : emptyResponse('unknown', 5),
					);
				}
				return Promise.resolve(
					url.includes('live-app.herokuapp.com') ? aResponse('live-app.herokuapp.com', ['203.0.113.10']) : emptyResponse('unknown', 1),
				);
			}
			if (url.endsWith('/robots.txt')) return Promise.resolve(new Response('User-agent: *\nDisallow:\n', { status: 200 }));
			return new Promise<Response>((_resolve, reject) => {
				const signal = init?.signal;
				const fail = () => reject(Object.assign(new Error('aborted (timeout)'), { name: 'AbortError' }));
				if (!signal) return;
				if (signal.aborted) return fail();
				signal.addEventListener('abort', fail, { once: true });
			});
		});
		const certstream = {
			fetch: vi.fn().mockResolvedValue(
				new Response(JSON.stringify({ subdomains: ['a.example.com', 'b.example.com'] }), {
					status: 200,
					headers: { 'content-type': 'application/json' },
				}),
			),
		};
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover('example.com', undefined, { certstream: certstream as never, budgetMs: 1_000 });
		const note = result.findings.find((f) => f.metadata?.inconclusive === true);
		expect(note, 'the cut probe must be reported').toBeDefined();
		expect(note!.metadata?.sweepSource).toBe('ct-index');
		expect(note!.metadata?.ctIndexAvailable).toBe(2);
	}, 15_000);

	it('a budget-cut probe note keeps the fallback reason when the index is unbound', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=CNAME') || url.includes('type=5')) {
					return Promise.resolve(
						url.includes('name=app.example.com') ? cnameResponse('app.example.com', 'live-app.herokuapp.com') : emptyResponse('unknown', 5),
					);
				}
				return Promise.resolve(
					url.includes('live-app.herokuapp.com') ? aResponse('live-app.herokuapp.com', ['203.0.113.10']) : emptyResponse('unknown', 1),
				);
			}
			if (url.endsWith('/robots.txt')) return Promise.resolve(new Response('User-agent: *\nDisallow:\n', { status: 200 }));
			return new Promise<Response>((_resolve, reject) => {
				const signal = init?.signal;
				const fail = () => reject(Object.assign(new Error('aborted (timeout)'), { name: 'AbortError' }));
				if (!signal) return;
				if (signal.aborted) return fail();
				signal.addEventListener('abort', fail, { once: true });
			});
		});
		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover('example.com', undefined, { budgetMs: 1_000 });
		const note = result.findings.find((f) => f.metadata?.inconclusive === true);
		expect(note, 'the cut probe must be reported').toBeDefined();
		expect(note!.metadata?.ctIndexFallback).toBe('unbound');
	}, 15_000);
});
