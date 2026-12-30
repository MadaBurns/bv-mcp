// SPDX-License-Identifier: BUSL-1.1

/**
 * One failed DNS lookup must not read as a change of the domain.
 *
 * Every case scans the same zone twice with the real checks, once with a single lookup
 * failing, and compares the two stored scan copies the way the weekly alert does. The
 * plain comparison has to show the dependent check moving (otherwise the case proves
 * nothing, for example after a reworded title); the real one has to show no change.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createDohResponse, setupFetchMock } from '../../helpers/dns-mock';
import type { TenantScanSnapshot } from '../../../src/tenants/scan-snapshot';

const { restore } = setupFetchMock();

const TYPE_NUMBERS: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, TLSA: 52 };
/** Record data by `name TYPE`; everything else answers empty. */
type Zone = Record<string, string[]>;

const DOMAIN = 'example.com';
const SITE: Zone = {
	'example.com NS': ['ns1.dns.example.net.', 'ns2.dns.example.net.'],
	'example.com A': ['93.184.216.34'],
};
const MAIL: Zone = { ...SITE, 'example.com MX': ['10 mx.mail.example.net.'], 'mx.mail.example.net A': ['192.0.2.25'] };
const RELAY: Zone = {
	'sendgrid.net TXT': ['"v=spf1 ip4:192.0.2.0/24 ~all"'],
	'_spf.google.com TXT': ['"v=spf1 ip4:198.51.100.0/24 ~all"'],
};
const SOFT_FAIL: Zone = {
	...SITE,
	...RELAY,
	'example.com MX': ['10 aspmx.l.google.com.'],
	'aspmx.l.google.com A': ['192.0.2.26'],
	'example.com TXT': ['"v=spf1 include:_spf.google.com include:sendgrid.net ~all"'],
	'_dmarc.example.com TXT': ['"v=DMARC1; p=none"'],
};

let zone: Zone;
let page: 'missing-header' | 'refused' | 'fixed' | undefined;
/** The one `name TYPE` whose lookup fails. */
let failing: string | null;
/** SERVFAIL reaches a check as an empty answer with an error code; `throw` as a rejected query. */
let failure: 'servfail' | 'throw';

beforeEach(() => {
	page = undefined;
	failing = null;
	failure = 'servfail';
	globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = new URL(input instanceof Request ? input.url : String(input));
		const name = url.searchParams.get('name')?.toLowerCase().replace(/\.$/, '');
		if (!name && page && url.origin === 'https://example.com') {
			if (url.pathname === '/') return new Response(null, { status: 301, headers: { location: 'https://example.com/home' } });
			if (url.pathname === '/home') {
				if (init?.method === 'HEAD' || page === 'refused') return new Response(null, { status: 403 });
				return new Response('page', { headers: page === 'fixed' ? { 'x-content-type-options': 'nosniff' } : {} });
			}
			return new Response('OK');
		}
		if (!name) throw new TypeError('no web server');
		const type = url.searchParams.get('type') ?? 'A';
		const key = `${name} ${type}`;
		const typeNumber = TYPE_NUMBERS[type] ?? 1;
		if (key === failing) {
			if (failure === 'throw') throw new TypeError('no answer');
			return createDohResponse([{ name, type: typeNumber }], [], { status: 2 });
		}
		return createDohResponse(
			[{ name, type: typeNumber }],
			(zone[key] ?? []).map((data) => ({ name, type: typeNumber, TTL: 300, data })),
		);
	}) as typeof fetch;
});
afterEach(() => restore());

async function storedScan(indexFailed = false): Promise<TenantScanSnapshot> {
	const { scanDomain } = await import('../../../src/tools/scan-domain');
	const { parseTenantScanSnapshot, toTenantScanSnapshot } = await import('../../../src/tenants/scan-snapshot');
	const result = await scanDomain(DOMAIN, undefined, { forceRefresh: true });
	if (indexFailed) {
		// The local scan has no certificate index binding. Simulate its failure note before storage.
		const takeover = result.checks.find((check) => check.category === 'subdomain_takeover')!;
		takeover.findings.push({
			category: 'subdomain_takeover', severity: 'info', title: 'Index unavailable', detail: '', metadata: { ctIndexFallback: 'failed' },
		});
	}
	const stored = parseTenantScanSnapshot(JSON.stringify(toTenantScanSnapshot(result)));
	expect(stored?.score, 'an ungraded scan is never compared').not.toBeNull();
	return stored!;
}

const toStored = (scan: TenantScanSnapshot) => ({
	findings: scan.findings.map(({ category, severity, title }) => ({ domain: DOMAIN, category, severity, title })),
	unmeasured: new Set(scan.unmeasured),
});

/** What the alert would list for `after`, given the earlier scans newest first; `plain` ignores the unmeasured checks. */
async function changes(after: TenantScanSnapshot, earlier: TenantScanSnapshot[], plain = false): Promise<string[]> {
	const { comparableFindings, computeCycleDiff } = await import('../../../src/tenants/alerts');
	const sides = plain
		? { current: toStored(after).findings, baseline: toStored(earlier[0]).findings }
		: comparableFindings(toStored(after), earlier.map(toStored));
	return computeCycleDiff(sides.current, sides.baseline, {
		currentCycleId: 'after',
		baselineCycleId: 'before',
		superTenantId: 'super-1',
		subTenantId: 'tenant-1',
		domainsScanned: 1,
		scanAt: 1,
		webhookUrl: 'https://hooks.example.com/x',
	}).highlights.map((h) => `${h.delta} ${h.category} ${h.title}`);
}

describe('a failed lookup against unchanged DNS', () => {
	it.each<[failed: string, dependent: string, lookup: string, zone: Zone, failure?: 'throw']>([
		['dmarc', 'bimi', '_dmarc.example.com TXT', { ...MAIL, '_dmarc.example.com TXT': ['"v=DMARC1; p=none"'] }],
		['dmarc', 'spf', '_dmarc.example.com TXT', SOFT_FAIL],
		[
			'dmarc',
			'spf',
			'_dmarc.example.com TXT',
			{ ...SOFT_FAIL, 'example.com TXT': ['"v=spf1 include:_spf.google.com include:sendgrid.net -all"'] },
		],
		['dnssec', 'dane_https', 'example.com A', { ...MAIL, '_443._tcp.example.com TLSA': [`3 1 1 ${'ab'.repeat(32)}`] }, 'throw'],
		['tlsrpt', 'mta_sts', '_smtp._tls.example.com TXT', MAIL],
		['mx', 'mta_sts', 'example.com MX', MAIL],
		['mx', 'dkim', 'example.com MX', SOFT_FAIL],
		[
			'mx',
			'dkim',
			'example.com MX',
			{ ...SITE, 'example.com MX': ['0 .'], 'example.com TXT': ['"v=spf1 -all"'], 'google._domainkey.example.com TXT': ['"v=DKIM1; p="'] },
		],
		['spf', 'dkim', 'example.com TXT', { ...MAIL, 'example.com TXT': ['"v=spf1 -all"'] }],
	])('%s not measured: no change is reported for %s', async (failed, dependent, lookup, records, how) => {
		zone = records;
		const good = await storedScan();
		failing = lookup;
		failure = how ?? 'servfail';
		const partial = await storedScan();
		expect(good.unmeasured).not.toContain(failed);
		expect(partial.unmeasured).toContain(failed);
		// The web DANE check asks for that same A record, so it is read only in part itself.
		expect(partial.unmeasured?.filter((entry) => entry.startsWith(`${dependent}:`) || entry === dependent)).toEqual(
			dependent === 'dane_https' ? ['dane_https:DANE without DNSSEC'] : [],
		);

		expect((await changes(partial, [good], true)).filter((change) => change.split(' ')[1] === dependent)).not.toEqual([]);
		expect(await changes(partial, [good])).toEqual([]);
		// The week after, with and without an older scan that measured everything.
		expect(await changes(good, [partial, good])).toEqual([]);
		expect(await changes(good, [partial])).toEqual([]);
	});

	it('still reports a real SPF and DKIM change made in the week the DMARC lookup failed', async () => {
		zone = SOFT_FAIL;
		const good = await storedScan();
		zone = { ...zone, 'example.com TXT': ['"v=spf1 +all"'], 'google._domainkey.example.com TXT': ['"v=DKIM1; p="'] };
		failing = '_dmarc.example.com TXT';
		const changed = await storedScan();
		const reported = await changes(changed, [good]);
		expect(reported).toContain('gained spf Permissive SPF: +all');
		expect(reported.some((change) => change.startsWith('gained dkim'))).toBe(true);
		expect(reported.filter((change) => /^\S+ (dmarc|bimi) /.test(change))).toEqual([]);
		// Once DMARC answers again, only what had to wait for it is left to report.
		failing = null;
		const later = await changes(await storedScan(), [changed, good]);
		expect(later).toContain('lost spf SPF soft fail (~all) during DMARC monitoring');
		expect(later.filter((change) => reported.includes(change))).toEqual([]);
	});

	it('reports a DMARC change made in the week its lookup failed once it answers again, with the checks that rest on it', async () => {
		zone = { ...MAIL, '_dmarc.example.com TXT': ['"v=DMARC1; p=reject"'] };
		const good = await storedScan();
		zone = MAIL;
		failing = '_dmarc.example.com TXT';
		const failed = await storedScan();
		failing = null;
		const removed = await storedScan();
		expect(await changes(failed, [good])).toEqual([]);
		const reported = await changes(removed, [failed, good]);
		expect(reported).toEqual(await changes(removed, [good]));
		expect(reported).toContain('gained dmarc No DMARC record found');
		expect(reported.some((change) => change.split(' ')[1] === 'bimi')).toBe(true);
		expect(await changes(removed, [removed, failed, good])).toEqual([]);
	});

	it.each([
		['its own +all', { 'example.com TXT': ['"v=spf1 include:_spf.google.com +all"'] }],
		['the include that failed', { '_spf.google.com TXT': ['"v=spf1 +all"'] }],
	])('reports once that anyone can send, by %s, when every earlier scan read SPF only in part', async (_by, opened) => {
		zone = SOFT_FAIL;
		failing = '_spf.google.com TXT';
		const partial = await storedScan();
		expect(partial.unmeasured).toContain('spf');
		zone = { ...SOFT_FAIL, ...opened };
		failing = null;
		const complete = await storedScan();
		const spfChanges = async (after: TenantScanSnapshot, earlier: TenantScanSnapshot[]) =>
			(await changes(after, earlier)).filter((change) => change.startsWith('gained spf'));
		expect(await spfChanges(complete, [partial, partial])).toEqual(['gained spf Permissive SPF: +all']);
		expect(await spfChanges(complete, [complete, partial, partial])).toEqual([]);
	});

	it('still reports a DMARC record removed in the week the MX lookup failed', async () => {
		zone = SOFT_FAIL;
		const good = await storedScan();
		zone = { ...zone, '_dmarc.example.com TXT': [] };
		failing = 'example.com MX';
		const changed = await storedScan();
		expect(changed.unmeasured).toContain('mx');
		expect(await changes(changed, [good])).toContain('gained dmarc No DMARC record found');
	});

	it('defers only unread selector, certificate index and refused redirect findings until verified', async () => {
		const selector = 'google._domainkey.example.com TXT';
		const mail = { ...SOFT_FAIL, 'default._domainkey.example.com TXT': ['"v=DKIM1; k=ed25519; p=' + 'A'.repeat(43) + '="'] };
		zone = {
			...mail,
			[selector]: ['"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'A'.repeat(100) + '"'],
			'www.example.com CNAME': ['gone-site.azurewebsites.net.'],
		};
		page = 'missing-header';
		const measured = await storedScan();
		zone = { ...mail, 'example.com TXT': ['"v=spf1 +all"'] };
		failing = selector;
		page = 'refused';
		const partial = await storedScan(true);
		expect(partial.unmeasured).toEqual(expect.arrayContaining(['dkim:google', 'subdomain_takeover', 'http_security']));
		const losses = [
			'lost dkim Malformed DKIM key: google',
			'lost subdomain_takeover Dangling CNAME: www.example.com → gone-site.azurewebsites.net',
			'lost http_security No X-Content-Type-Options',
		];
		expect(await changes(partial, [measured], true)).toEqual(expect.arrayContaining(losses));
		const reported = await changes(partial, [measured]);
		expect(reported).toContain('gained spf Permissive SPF: +all');
		for (const loss of losses) expect(reported).not.toContain(loss);

		page = 'fixed';
		failing = null;
		const fixed = await storedScan();
		expect(await changes(fixed, [measured])).toEqual(expect.arrayContaining(losses));
		const recovered = await changes(fixed, [partial, measured]);
		expect(recovered).toEqual(expect.arrayContaining(losses));
		expect(recovered).not.toContain('gained spf Permissive SPF: +all');
	});

	it('reports a dangling alias once when the sweep cannot look up its name, or another one, in some weeks', async () => {
		zone = { ...MAIL, 'www.example.com CNAME': ['gone-site.azurewebsites.net.'] };
		const dangling = 'subdomain_takeover Dangling CNAME: www.example.com → gone-site.azurewebsites.net';
		const good = await storedScan();
		expect(good.unmeasured).not.toContain('subdomain_takeover');
		failing = 'www.example.com CNAME';
		const missedIt = await storedScan();
		failing = 'mail.example.com CNAME';
		const missedAnother = await storedScan();
		for (const scan of [missedIt, missedAnother]) {
			expect(scan.unmeasured).toContain('subdomain_takeover');
			expect(scan.findings.some((f) => /names were not checked/.test(f.title))).toBe(true);
		}

		expect(await changes(missedIt, [good], true)).toContain(`lost ${dangling}`);
		expect(await changes(missedIt, [good])).toEqual([]);
		expect(await changes(missedAnother, [missedIt, good])).toEqual([]);
		expect(await changes(good, [missedAnother, missedIt, good])).toEqual([]);

		zone = MAIL;
		failing = null;
		const clean = await storedScan();
		expect(await changes(missedAnother, [clean])).toEqual([`gained ${dangling}`]);
		expect(await changes(missedIt, [missedAnother, clean])).toEqual([]);
		expect(await changes(clean, [missedIt, missedAnother, clean])).toEqual([`lost ${dangling}`]);
	});
});
