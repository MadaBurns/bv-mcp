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
/** The one `name TYPE` whose lookup fails. */
let failing: string | null;
/** SERVFAIL reaches a check as an empty answer with an error code; `throw` as a rejected query. */
let failure: 'servfail' | 'throw';

beforeEach(() => {
	failing = null;
	failure = 'servfail';
	globalThis.fetch = (async (input: RequestInfo | URL) => {
		const url = new URL(input instanceof Request ? input.url : String(input));
		const name = url.searchParams.get('name')?.toLowerCase().replace(/\.$/, '');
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

async function storedScan(): Promise<TenantScanSnapshot> {
	const { scanDomain } = await import('../../../src/tools/scan-domain');
	const { parseTenantScanSnapshot, toTenantScanSnapshot } = await import('../../../src/tenants/scan-snapshot');
	const result = await scanDomain(DOMAIN, undefined, { forceRefresh: true });
	const stored = parseTenantScanSnapshot(JSON.stringify(toTenantScanSnapshot(result)));
	expect(stored?.score, 'an ungraded scan is never compared').not.toBeNull();
	return stored!;
}

async function changes(before: TenantScanSnapshot, after: TenantScanSnapshot, unmeasured?: Set<string>): Promise<string[]> {
	const { computeCycleDiff } = await import('../../../src/tenants/alerts/diff');
	const rows = (scan: TenantScanSnapshot) =>
		scan.findings.map(({ category, severity, title }) => ({ domain: DOMAIN, category, severity, title }));
	return computeCycleDiff(rows(after), rows(before), {
		currentCycleId: 'after',
		baselineCycleId: 'before',
		superTenantId: 'super-1',
		subTenantId: 'tenant-1',
		domainsScanned: 1,
		scanAt: 1,
		webhookUrl: 'https://hooks.example.com/x',
		...(unmeasured && { unmeasured: new Map([[DOMAIN, unmeasured]]) }),
	}).highlights.map((h) => `${h.delta} ${h.category} ${h.title}`);
}

const unmeasuredIn = (...scans: TenantScanSnapshot[]) => new Set(scans.flatMap((scan) => scan.unmeasured ?? []));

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
		expect(partial.unmeasured).not.toContain(dependent);

		expect((await changes(good, partial)).filter((change) => change.split(' ')[1] === dependent)).not.toEqual([]);
		const unmeasured = unmeasuredIn(good, partial);
		expect(await changes(good, partial, unmeasured)).toEqual([]);
		expect(await changes(partial, good, unmeasured)).toEqual([]);
	});

	it('still reports a real SPF and DKIM change made in the week the DMARC lookup failed', async () => {
		zone = SOFT_FAIL;
		const good = await storedScan();
		zone = { ...zone, 'example.com TXT': ['"v=spf1 +all"'], 'google._domainkey.example.com TXT': ['"v=DKIM1; p="'] };
		failing = '_dmarc.example.com TXT';
		const changed = await storedScan();
		const reported = await changes(good, changed, unmeasuredIn(good, changed));
		expect(reported).toContain('gained spf Permissive SPF: +all');
		expect(reported.some((change) => change.startsWith('gained dkim'))).toBe(true);
		expect(reported.filter((change) => /^\S+ (dmarc|bimi) /.test(change))).toEqual([]);
	});

	it('still reports a DMARC record removed in the week the MX lookup failed', async () => {
		zone = SOFT_FAIL;
		const good = await storedScan();
		zone = { ...zone, '_dmarc.example.com TXT': [] };
		failing = 'example.com MX';
		const changed = await storedScan();
		expect(changed.unmeasured).toContain('mx');
		expect(await changes(good, changed, unmeasuredIn(good, changed))).toContain('gained dmarc No DMARC record found');
	});
});
