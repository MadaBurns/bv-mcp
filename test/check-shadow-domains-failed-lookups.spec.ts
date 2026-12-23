import { describe, it, expect, afterEach } from 'vitest';
import { vi } from 'vitest';
import { setupFetchMock, createDohResponse, servfailResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

/** Helper to parse the DoH query name and type from a fetch URL */
function parseDohQuery(input: string | URL | Request): { name: string; type: string } | null {
	const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
	try {
		const parsed = new URL(url);
		if (parsed.hostname.includes('cloudflare-dns') || parsed.hostname.includes('dns.google')) {
			return { name: parsed.searchParams.get('name') ?? '', type: parsed.searchParams.get('type') ?? '' };
		}
	} catch {}
	return null;
}

// ---------- helpers for DNS mock routing ----------

function emptyResponse() {
	return createDohResponse([], []);
}

function nsRecords(domain: string, nameservers: string[]) {
	return createDohResponse(
		[{ name: domain, type: 2 }],
		nameservers.map((ns) => ({ name: domain, type: 2, TTL: 300, data: ns })),
	);
}

function aRecords(domain: string, ips: string[]) {
	return createDohResponse(
		[{ name: domain, type: 1 }],
		ips.map((ip) => ({ name: domain, type: 1, TTL: 300, data: ip })),
	);
}

function mxRecords(domain: string, records: string[]) {
	return createDohResponse(
		[{ name: domain, type: 15 }],
		records.map((data) => ({ name: domain, type: 15, TTL: 300, data })),
	);
}

function txtRecords(domain: string, records: string[]) {
	return createDohResponse(
		[{ name: domain, type: 16 }],
		records.map((data) => ({ name: domain, type: 16, TTL: 300, data: `"${data}"` })),
	);
}

describe('checkShadowDomains — failed SPF/DMARC probes abstain (T6 item 5)', () => {
	const sharedNs = ['ns1.shared-registrar.com.', 'ns2.shared-registrar.com.'];

	/** An owned (shared-NS) example.net with MX; `txt`/`dmarc` decide how those two probes behave. */
	function mockVariant(opts: {
		txt: 'empty' | 'reject' | 'servfail' | 'spf';
		dmarc: 'empty' | 'reject' | 'servfail' | 'enforcing';
		mx?: 'reject' | 'servfail';
		primaryMx?: 'reject' | 'servfail';
		noNs?: boolean;
	}) {
		const target = 'example.com';
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const q = parseDohQuery(input);
			if (!q) return Promise.resolve(emptyResponse());
			const { name, type } = q;
			if (name === target) {
				if (type === 'NS' || type === '2') return Promise.resolve(nsRecords(name, sharedNs));
				if (type === 'MX' || type === '15') {
					if (opts.primaryMx === 'reject') return Promise.reject(new Error('DNS query failed'));
					if (opts.primaryMx === 'servfail') return Promise.resolve(servfailResponse(name, 15));
					return Promise.resolve(mxRecords(target, ['10 mail.example.com.']));
				}
			}
			if (name === 'example.net') {
				if (opts.noNs && (type === 'NS' || type === '2')) return Promise.resolve(emptyResponse());
				if (type === 'NS' || type === '2') return Promise.resolve(nsRecords(name, sharedNs));
				if (type === 'A' || type === '1') return Promise.resolve(aRecords(name, ['192.0.2.1']));
				if (type === 'MX' || type === '15') {
					if (opts.mx === 'reject') return Promise.reject(new Error('DNS query failed'));
					if (opts.mx === 'servfail') return Promise.resolve(servfailResponse(name, 15));
					return Promise.resolve(mxRecords(name, ['10 mail.shadow.com.']));
				}
				if (type === 'TXT' || type === '16') {
					if (opts.txt === 'reject') return Promise.reject(new Error('DNS query failed'));
					if (opts.txt === 'servfail') return Promise.resolve(servfailResponse(name, 16));
					if (opts.txt === 'spf') return Promise.resolve(txtRecords(name, ['v=spf1 -all']));
					return Promise.resolve(emptyResponse());
				}
			}
			if (name === '_dmarc.example.net' && (type === 'TXT' || type === '16')) {
				if (opts.dmarc === 'reject') return Promise.reject(new Error('DNS query failed'));
				if (opts.dmarc === 'servfail') return Promise.resolve(servfailResponse(name, 16));
				if (opts.dmarc === 'enforcing') return Promise.resolve(txtRecords(name, ['v=DMARC1; p=reject']));
				return Promise.resolve(emptyResponse());
			}
			return Promise.resolve(emptyResponse());
		});
		return target;
	}

	async function run(domain: string) {
		const { checkShadowDomains } = await import('../src/tools/check-shadow-domains');
		return checkShadowDomains(domain);
	}

	function netFindings(result: Awaited<ReturnType<typeof run>>) {
		return result.findings.filter((f) => (f.metadata as { variant?: string } | undefined)?.variant === 'example.net');
	}

	it('control: genuinely empty SPF + DMARC answers still produce the high "fully spoofable" finding', async () => {
		const target = mockVariant({ txt: 'empty', dmarc: 'empty' });
		const result = await run(target);
		const spoofable = netFindings(result).find((f) => /fully spoofable/i.test(f.title));
		expect(spoofable).toBeDefined();
		expect(spoofable!.severity).toBe('high');
		expect(spoofable!.metadata?.missingControl).toBe(true);
	});

	it('does not report "fully spoofable" (or missingControl) when both SPF and DMARC probes were rejected', async () => {
		const target = mockVariant({ txt: 'reject', dmarc: 'reject' });
		const result = await run(target);
		const found = netFindings(result);
		expect(found.length).toBeGreaterThan(0);
		expect(found.some((f) => /fully spoofable/i.test(f.title))).toBe(false);
		expect(found.some((f) => f.metadata?.missingControl === true)).toBe(false);
		const abstain = found.find((f) => f.metadata?.inconclusive === true);
		expect(abstain).toBeDefined();
		expect(abstain!.metadata?.errorKind).toBe('dns_error');
		expect(abstain!.severity).toBe('info');
	});

	it('does not report "lacks DMARC" when SPF was found but the DMARC probe was rejected', async () => {
		const target = mockVariant({ txt: 'spf', dmarc: 'reject' });
		const result = await run(target);
		const found = netFindings(result);
		expect(found.some((f) => /lacks DMARC|fully spoofable/i.test(f.title))).toBe(false);
		expect(found.some((f) => f.metadata?.inconclusive === true)).toBe(true);
	});

	it.each(['reject', 'servfail'] as const)(
		'does not call a variant mail-free, or the run clean, when its MX lookup ends in %s',
		async (mx) => {
			const target = mockVariant({ txt: 'empty', dmarc: 'empty', mx });
			const result = await run(target);
			const found = netFindings(result);
			expect(found.some((f) => /no mail/i.test(f.title))).toBe(false);
			expect(found.some((f) => f.metadata?.inconclusive === true && f.metadata?.errorKind === 'dns_error')).toBe(true);
			expect(result.verdict).toBe('not_assessed');
			expect(result.partial).toBe(true);
		},
	);

	it('says the mail lookup failed for a variant seen only through its A record', async () => {
		const result = await run(mockVariant({ txt: 'empty', dmarc: 'empty', mx: 'servfail', noNs: true }));
		const found = netFindings(result);
		expect(found.some((f) => /mail records not assessed/i.test(f.title))).toBe(true);
		expect(found.some((f) => f.metadata?.inconclusive === true && f.metadata?.errorKind === 'dns_error')).toBe(true);
	});

	it.each(['reject', 'servfail'] as const)(
		'does not call mail servers different when the scanned domain MX lookup ends in %s',
		async (primaryMx) => {
			const result = await run(mockVariant({ txt: 'spf', dmarc: 'enforcing', primaryMx }));
			const found = netFindings(result);
			expect(found.some((f) => /mail servers not compared/i.test(f.title))).toBe(true);
			expect(found.every((f) => f.severity === 'info')).toBe(true);
		},
	);

	it('treats SERVFAIL on the SPF/DMARC probes as unmeasured, not as absent records', async () => {
		const target = mockVariant({ txt: 'servfail', dmarc: 'servfail' });
		const result = await run(target);
		const found = netFindings(result);
		expect(found.some((f) => /fully spoofable/i.test(f.title))).toBe(false);
		expect(found.some((f) => f.metadata?.missingControl === true)).toBe(false);
		expect(found.some((f) => f.metadata?.inconclusive === true)).toBe(true);
	});
});
