import { describe, it, expect, afterEach } from 'vitest';
import { vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

/**
 * Helper: set up fetch mock that responds to TXT queries based on domain.
 * Accepts a map of domain -> SPF/TXT records.
 * Falls back to empty answers for unmapped domains.
 */
function mockMultiDomainTxt(domainRecords: Record<string, string[]>) {
	globalThis.fetch = vi.fn().mockImplementation((url: string | URL) => {
		const u = new URL(typeof url === 'string' ? url : url.toString());
		const name = u.searchParams.get('name') ?? '';
		const records = domainRecords[name] ?? [];
		const answers = records.map((data) => ({
			name,
			type: 16,
			TTL: 300,
			data: `"${data}"`,
		}));
		return Promise.resolve(createDohResponse([{ name, type: 16 }], answers));
	});
}

/** Simple single-domain TXT mock (matches original mockTxtRecords behavior) */
function mockTxtRecords(records: string[], domain = 'example.com') {
	mockMultiDomainTxt({ [domain]: records });
}

describe('checkSpf', () => {
	async function run(domain = 'example.com') {
		const { checkSpf } = await import('../src/tools/check-spf');
		return checkSpf(domain);
	}

	it('should return critical finding when no SPF record exists', async () => {
		mockTxtRecords([]);
		const result = await run();
		expect(result.category).toBe('spf');
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].severity).toBe('critical');
		expect(result.findings[0].title).toMatch(/No SPF/i);
	});

	it('should return high finding for multiple SPF records', async () => {
		mockTxtRecords(['v=spf1 -all', 'v=spf1 ~all']);
		const result = await run();
		const finding = result.findings.find((f) => /Multiple SPF/i.test(f.title));
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('high');
	});

	it('should return critical finding for +all', async () => {
		mockTxtRecords(['v=spf1 +all']);
		const result = await run();
		const finding = result.findings.find((f) => /Permissive/i.test(f.title));
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('critical');
	});

	it('should return critical finding for ?all', async () => {
		mockTxtRecords(['v=spf1 ?all']);
		const result = await run();
		const finding = result.findings.find((f) => /Permissive/i.test(f.title));
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('critical');
	});

	it('should return low finding for ~all (soft fail)', async () => {
		mockTxtRecords(['v=spf1 include:_spf.google.com ~all']);
		const result = await run();
		const finding = result.findings.find((f) => /soft fail/i.test(f.title));
		expect(finding).toBeDefined();
		expect(finding!.severity).toBe('low');
	});

	it('should return info finding for -all (hard fail, best practice)', async () => {
		mockMultiDomainTxt({
			'example.com': ['v=spf1 include:_spf.google.com -all'],
			'_spf.google.com': ['v=spf1 ip4:192.0.2.0/24 ~all'],
			'_dmarc.example.com': ['v=DMARC1; p=reject; adkim=s; aspf=s'],
		});
		const result = await run();
		// Shared-platform delegation remains informational when strong DMARC is present.
		const trustFinding = result.findings.find((f) => /SPF delegates to shared platform/i.test(f.title));
		expect(trustFinding).toBeDefined();
		expect(trustFinding!.severity).toBe('info');
		// SPF record configured info finding is still present because only informational trust-surface findings remain.
		const infoFinding = result.findings.find((f) => /SPF record configured/i.test(f.title));
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.severity).toBe('info');
		expect(infoFinding!.metadata?.includeDomains).toContain('_spf.google.com');
	});

	/**
	 * #637 — INVERTED, not deleted.
	 *
	 * This case used to assert the per-platform finding was elevated to `medium` (−15) when
	 * DMARC is missing. That per-platform charge duplicated the aggregate "N shared platforms"
	 * finding, and stacked linearly: github.com paid 6 × −15 on top of the aggregate's −25 and
	 * its valid, working SPF record scored 0 — identical to publishing no SPF at all. Only the
	 * aggregate is scored now.
	 *
	 * Note the single-platform shape this case exercises: the aggregate fires only at 2+
	 * platforms, so ONE shared-platform include is now entirely unscored, and the
	 * "SPF record configured" info finding is therefore no longer suppressed.
	 */
	it('does not penalise a single shared-platform include, even with DMARC missing (#637)', async () => {
		mockMultiDomainTxt({
			'example.com': ['v=spf1 include:_spf.google.com -all'],
			'_spf.google.com': ['v=spf1 ip4:192.0.2.0/24 ~all'],
		});

		const result = await run();
		const trustFinding = result.findings.find((f) => /SPF delegates to shared platform/i.test(f.title));
		expect(trustFinding).toBeDefined();
		expect(trustFinding!.severity).toBe('info');
		// The corroboration signal is still detected and still recorded — only the penalty went.
		expect(trustFinding!.metadata?.dmarcPolicy).toBe('missing');
		expect(trustFinding!.metadata?.dmarcCorroborated).toBe(true);
		// Nothing scored remains for this record at all.
		expect(result.findings.every((f) => f.severity === 'info')).toBe(true);
		// NOTE: the resulting `spf` category SCORE is deliberately not asserted here. This is the
		// WORKER wrapper, and `augmentTrustSurface` never recomputes the score — it passes through
		// `core.score` from the BUILT `@blackveil/dns-checks` dist. The score consequence of #637 is
		// therefore asserted against the package SOURCE, in
		// packages/dns-checks/src/__tests__/checks/spf-trust-surface.test.ts.
	});

	it('handles case-insensitive SPF prefix', async () => {
		mockTxtRecords(['V=spf1 -all']);
		const r = await run();
		expect(r.findings).toHaveLength(1);
		expect(r.findings[0].severity).toBe('info');
	});

	it('detects exactly 10 DNS lookups as acceptable', async () => {
		const mechs = Array.from({ length: 10 }, (_, i) => `include:spf${i}.example.com`).join(' ');
		// Each included domain has no further lookups
		const domainMap: Record<string, string[]> = {
			'example.com': [`v=spf1 ${mechs} -all`],
		};
		for (let i = 0; i < 10; i++) {
			domainMap[`spf${i}.example.com`] = ['v=spf1 -all'];
		}
		mockMultiDomainTxt(domainMap);
		const r = await run();
		const f = r.findings.find((f) => f.title.includes('Too many DNS'));
		expect(f).toBeUndefined();
	});

	it('flags 9 DNS lookups as near-limit high risk', async () => {
		const mechs = Array.from({ length: 9 }, (_, i) => `include:spf${i}.example.com`).join(' ');
		const domainMap: Record<string, string[]> = {
			'example.com': [`v=spf1 ${mechs} -all`],
		};
		for (let i = 0; i < 9; i++) {
			domainMap[`spf${i}.example.com`] = ['v=spf1 -all'];
		}
		mockMultiDomainTxt(domainMap);
		const r = await run();
		const f = r.findings.find((f) => /lookup budget near limit/i.test(f.title));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('high');
	});

	it('counts mixed lookup mechanisms (include, a, mx) and ignores redirect= beside -all', async () => {
		// A redirect= modifier that is in effect DOES count toward the §4.6.4 limit, but RFC 7208
		// §6.1 says it MUST be ignored when the record has an `all` mechanism — as here (-all) —
		// so it is neither counted nor followed (SQ-556, matching resolve_spf_chain).
		// 11 mechanisms (9 includes + a + mx) still exceeds the 10-lookup limit.
		const mechs =
			'include:a.com include:b.com include:c.com include:d.com include:e.com a:f.com mx:g.com redirect=h.com include:i.com include:j.com include:k.com include:l.com';
		const domainMap: Record<string, string[]> = {
			'example.com': [`v=spf1 ${mechs} -all`],
		};
		// Each included domain resolves to a simple SPF (h.com is never queried: the redirect is ignored)
		for (const d of ['a.com', 'b.com', 'c.com', 'd.com', 'e.com', 'i.com', 'j.com', 'k.com', 'l.com']) {
			domainMap[d] = ['v=spf1 -all'];
		}
		mockMultiDomainTxt(domainMap);
		const r = await run();
		const f = r.findings.find((f) => f.title.includes('Too many DNS'));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('high');
		expect(f!.metadata?.lookupCount).toBe(11);
	});

	it("carries a subdomain's inherited organisational-domain DMARC into the worker trust surface (SQ-556)", async () => {
		// augmentTrustSurface rebuilds its DMARC context from the core findings' metadata, so the
		// core's inherited p=reject must reach the worker-derived aggregate unchanged.
		mockMultiDomainTxt({
			'news.example.com': ['v=spf1 include:_spf.google.com include:sendgrid.net include:spf.protection.outlook.com ~all'],
			'_dmarc.example.com': ['v=DMARC1; p=reject'],
		});
		const r = await run('news.example.com');
		const summary = r.findings.find((f) => /^SPF trust surface: \d+ shared platforms$/.test(f.title));
		expect(summary).toBeDefined();
		expect(summary!.severity).toBe('info');
		expect(summary!.metadata?.dmarcPolicy).toBe('reject');
		expect(r.findings.some((f) => /No DMARC record is published/i.test(f.detail))).toBe(false);
	});

	// ---- New tests for recursive include expansion ----

	it('counts recursive include lookups across nested SPF records', async () => {
		// example.com -> 3 includes, each with 3 more includes = 3 + 9 = 12 (top-level 3 + nested 3*3)
		mockMultiDomainTxt({
			'example.com': ['v=spf1 include:a.com include:b.com include:c.com -all'],
			'a.com': ['v=spf1 include:a1.com include:a2.com include:a3.com -all'],
			'b.com': ['v=spf1 include:b1.com include:b2.com include:b3.com -all'],
			'c.com': ['v=spf1 include:c1.com include:c2.com include:c3.com -all'],
			'a1.com': ['v=spf1 -all'],
			'a2.com': ['v=spf1 -all'],
			'a3.com': ['v=spf1 -all'],
			'b1.com': ['v=spf1 -all'],
			'b2.com': ['v=spf1 -all'],
			'b3.com': ['v=spf1 -all'],
			'c1.com': ['v=spf1 -all'],
			'c2.com': ['v=spf1 -all'],
			'c3.com': ['v=spf1 -all'],
		});

		const r = await run();
		const f = r.findings.find((f) => f.title.includes('Too many DNS'));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('high');
		// Total: 3 (top-level includes) + 3*3 (nested includes) = 12
		expect(f!.metadata?.lookupCount).toBe(12);
	});

	it('detects circular SPF includes', async () => {
		mockMultiDomainTxt({
			'example.com': ['v=spf1 include:loop.com -all'],
			'loop.com': ['v=spf1 include:example.com -all'],
		});

		const r = await run();
		const f = r.findings.find((f) => /circular/i.test(f.title));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('high');
	});

	it('does not flag missing all when redirect= is present (RFC 7208 §6.1)', async () => {
		mockMultiDomainTxt({
			'example.com': ['v=spf1 redirect=_spf.other.com'],
			'_spf.other.com': ['v=spf1 -all'],
		});

		const r = await run();
		const noAllFinding = r.findings.find((f) => /No 'all' mechanism/i.test(f.title));
		expect(noAllFinding).toBeUndefined();
	});

	it('reports ip4:0.0.0.0/0 as open to every sender, once', async () => {
		mockTxtRecords(['v=spf1 ip4:0.0.0.0/0 -all']);
		const r = await run();
		const f = r.findings.find((f) => f.title === 'Permissive SPF: every IPv4 address');
		expect(f?.severity).toBe('critical');
		expect(f?.metadata?.allowsAnySender).toBe(true);
		expect(r.findings.some((f) => /Overly broad IP range/i.test(f.title))).toBe(false);
	});

	it('detects overly broad IPv4 range with small prefix', async () => {
		mockTxtRecords(['v=spf1 ip4:10.0.0.0/8 -all']);
		const r = await run();
		const f = r.findings.find((f) => /Overly broad IP range/i.test(f.title));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('high');
	});

	it('does not flag ip4 with reasonable prefix length', async () => {
		mockTxtRecords(['v=spf1 ip4:192.168.1.0/24 -all']);
		const r = await run();
		const f = r.findings.find((f) => /Overly broad IP range/i.test(f.title));
		expect(f).toBeUndefined();
	});

	it('reports ip6:::/0 as open to every sender, once', async () => {
		mockTxtRecords(['v=spf1 ip6:::/0 -all']);
		const r = await run();
		const f = r.findings.find((f) => f.title === 'Permissive SPF: every IPv6 address');
		expect(f?.severity).toBe('critical');
		expect(r.findings.some((f) => /Overly broad IPv6 range/i.test(f.title))).toBe(false);
	});

	it('detects overly broad IPv6 range with small prefix', async () => {
		mockTxtRecords(['v=spf1 ip6:2001::/16 -all']);
		const r = await run();
		const f = r.findings.find((f) => /Overly broad IPv6 range/i.test(f.title));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('high');
	});

	it('does not flag ip6 with reasonable prefix length', async () => {
		mockTxtRecords(['v=spf1 ip6:2001:db8::/32 -all']);
		const r = await run();
		const f = r.findings.find((f) => /Overly broad IPv6 range/i.test(f.title));
		expect(f).toBeUndefined();
	});

	it('handles deep nesting that exceeds DNS lookup budget', async () => {
		// Chain: example.com -> a.com -> b.com -> c.com, each with additional mechanisms
		mockMultiDomainTxt({
			'example.com': ['v=spf1 include:a.com a mx exists:verify.com -all'],
			'a.com': ['v=spf1 include:b.com a mx -all'],
			'b.com': ['v=spf1 include:c.com a mx ptr -all'],
			'c.com': ['v=spf1 a mx exists:test.com -all'],
		});

		const r = await run();
		const f = r.findings.find((f) => f.title.includes('Too many DNS'));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('high');
		// example.com: include + a + mx + exists = 4
		// a.com: include + a + mx = 3
		// b.com: include + a + mx + ptr = 4
		// c.com: a + mx + exists = 3
		// Total: 4 + 3 + 4 + 3 = 14
		expect(f!.metadata?.lookupCount).toBe(14);
	});

	it('should flag noSendPolicy metadata for v=spf1 -all', async () => {
		mockTxtRecords(['v=spf1 -all']);
		const result = await run();
		expect(result.passed).toBe(true);
		const infoFinding = result.findings.find((f) => f.title === 'SPF record configured');
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.metadata?.noSendPolicy).toBe(true);
	});

	it('should flag noSendPolicy metadata for v=spf1 ~all with no mechanisms', async () => {
		mockTxtRecords(['v=spf1 ~all']);
		const result = await run();
		const findings = result.findings.filter((f) => f.metadata?.noSendPolicy === true);
		expect(findings.length).toBeGreaterThan(0);
	});

	it('should NOT flag noSendPolicy when include mechanisms exist', async () => {
		mockMultiDomainTxt({
			'example.com': ['v=spf1 include:_spf.google.com -all'],
			'_spf.google.com': ['v=spf1 ip4:209.85.128.0/17 ~all'],
		});
		const result = await run();
		const noSendFindings = result.findings.filter((f) => f.metadata?.noSendPolicy === true);
		expect(noSendFindings).toHaveLength(0);
	});

	it('should NOT flag noSendPolicy for +all or ?all', async () => {
		mockTxtRecords(['v=spf1 +all']);
		const result = await run();
		const noSendFindings = result.findings.filter((f) => f.metadata?.noSendPolicy === true);
		expect(noSendFindings).toHaveLength(0);
	});

	it('should NOT flag noSendPolicy when redirect= exists', async () => {
		mockMultiDomainTxt({
			'example.com': ['v=spf1 redirect=_spf.other.com'],
			'_spf.other.com': ['v=spf1 -all'],
		});
		const result = await run();
		const noSendFindings = result.findings.filter((f) => f.metadata?.noSendPolicy === true);
		expect(noSendFindings).toHaveLength(0);
	});

	it('should NOT flag noSendPolicy when ip4/ip6/a/mx mechanisms exist', async () => {
		mockTxtRecords(['v=spf1 ip4:192.168.1.0/24 -all']);
		const result = await run();
		const noSendFindings = result.findings.filter((f) => f.metadata?.noSendPolicy === true);
		expect(noSendFindings).toHaveLength(0);
	});

	it('returns a transient-error CheckResult when the top-level DNS query throws', async () => {
		// Top-level DNS failure (e.g. DoH HTTP 500, SERVFAIL, network error) must not
		// propagate out of the tool wrapper — it surfaces via buildDnsErrorResult as a
		// `checkStatus: 'error'` + score 0 + passed false result with a high finding, so
		// the caller sees a structured result AND scan_domain's transient-zero retry fires.
		globalThis.fetch = vi.fn().mockRejectedValue(new Error('DoH returned HTTP 503'));

		const { checkSpf } = await import('../src/tools/check-spf');
		const result = await checkSpf('example.com');

		expect(result.category).toBe('spf');
		expect(result.passed).toBe(false);
		expect(result.checkStatus).toBe('error');
		expect(result.score).toBe(0);
		expect(result.partial).toBe(true);
		const errFinding = result.findings.find((f) => /SPF check error/i.test(f.title));
		expect(errFinding).toBeDefined();
		expect(errFinding!.severity).toBe('high');
		expect(errFinding!.metadata?.errorKind).toBe('dns_error');
		// Detail is allowlist-sanitized — a non-allowlisted message collapses to "Check failed".
		expect(errFinding!.detail).toMatch(/Check failed/);
	});

	it('surfaces a DNS timeout as the same transient-error shape (no timeout-specific classification)', async () => {
		// Timeouts are no longer special-cased: buildDnsErrorResult emits a uniform
		// `errorKind: 'dns_error'` + `checkStatus: 'error'` for every transient failure,
		// matching the dmarc/tlsrpt/bimi corpus. Retry behaviour is identical either way.
		globalThis.fetch = vi.fn().mockRejectedValue(new Error('DNS query timed out after 5000ms'));

		const { checkSpf } = await import('../src/tools/check-spf');
		const result = await checkSpf('slow.example.com');

		expect(result.category).toBe('spf');
		expect(result.passed).toBe(false);
		expect(result.checkStatus).toBe('error');
		const errFinding = result.findings.find((f) => f.metadata?.errorKind === 'dns_error');
		expect(errFinding).toBeDefined();
		// The allowlisted "DNS query ..." message is preserved in the detail.
		expect(errFinding!.detail).toMatch(/timed? out|timeout/i);
	});

	it('handles failed nested DNS queries gracefully', async () => {
		globalThis.fetch = vi.fn().mockImplementation((url: string | URL) => {
			const u = new URL(typeof url === 'string' ? url : url.toString());
			const name = u.searchParams.get('name') ?? '';

			if (name === 'example.com') {
				return Promise.resolve(
					createDohResponse([{ name, type: 16 }], [{ name, type: 16, TTL: 300, data: '"v=spf1 include:failing.com include:ok.com -all"' }]),
				);
			}
			if (name === 'failing.com') {
				return Promise.reject(new Error('DNS timeout'));
			}
			if (name === 'ok.com') {
				return Promise.resolve(createDohResponse([{ name, type: 16 }], [{ name, type: 16, TTL: 300, data: '"v=spf1 -all"' }]));
			}
			return Promise.resolve(createDohResponse([{ name, type: 16 }], []));
		});

		const r = await run();
		// Should not crash — should still complete the check
		expect(r.category).toBe('spf');
		// The include count should still be present (2 top-level includes counted)
		expect(r.findings.length).toBeGreaterThan(0);
	});
});

describe('checkSpf observed record metadata', () => {
	async function runWith(records: string[], includeRecord: boolean) {
		mockTxtRecords(records);
		const { checkSpf } = await import('../src/tools/check-spf');
		const fetchSpy = globalThis.fetch as ReturnType<typeof vi.fn>;
		fetchSpy.mockClear();
		const result = await checkSpf('example.com', undefined, { includeRecord });
		return { result, queries: fetchSpy.mock.calls.length };
	}

	it('returns the sanitised record in metadata.spfRecord for standalone callers', async () => {
		const { result } = await runWith(['v=spf1 include:_spf.example.net -all'], true);
		expect(result.metadata?.spfRecord).toBe('v=spf1 include:_spf.example.net -all');
	});

	it('strips control and markup characters from the record', async () => {
		const { result } = await runWith(['v=spf1 include:a.example.net `x` <b>y</b> [z] -all'], true);
		const record = result.metadata?.spfRecord as string;
		expect(record).toMatch(/^v=spf1 include:a\.example\.net/);
		expect(record).not.toMatch(/[`<>[\]]/);
	});

	it('removes bidi, zero-width, C1 and fullwidth markup characters from the record', async () => {
		const hostile = 'v=spf1 include:a.example.net\u202E\u200B\u009B31m \uFF1Cscript\uFF1E -all';
		const { result } = await runWith([hostile], true);
		const record = result.metadata?.spfRecord as string;
		expect(record).toMatch(/^v=spf1 include:a\.example\.net/);
		expect(record).not.toMatch(/[\u0080-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFF1C\uFF1E<>]/);
	});

	it('omits the key when several SPF records are published', async () => {
		const { result } = await runWith(['v=spf1 include:a.example.net -all', 'v=spf1 -all'], true);
		expect(result.metadata ?? {}).not.toHaveProperty('spfRecord');
	});

	it('caps the record at 512 characters', async () => {
		const long = `v=spf1 ${'ip4:192.0.2.1 '.repeat(80)}-all`;
		const { result } = await runWith([long], true);
		expect((result.metadata?.spfRecord as string).length).toBeLessThanOrEqual(512);
	});

	it('omits the key when no SPF record exists', async () => {
		const { result } = await runWith([], true);
		expect(result.metadata ?? {}).not.toHaveProperty('spfRecord');
	});

	it('does not add the record unless asked (scan path)', async () => {
		const { result } = await runWith(['v=spf1 -all'], false);
		expect(result.metadata ?? {}).not.toHaveProperty('spfRecord');
	});

	it('issues the same number of DNS queries with and without the record', async () => {
		for (const records of [['v=spf1 include:a.example.net -all'], []]) {
			const off = await runWith(records, false);
			const on = await runWith(records, true);
			expect(on.queries).toBe(off.queries);
		}
	});
});
