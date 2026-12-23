// SPDX-License-Identifier: BUSL-1.1

/**
 * Synthetic zones that make each email check emit its real findings. DNS answers come from a
 * fake DoH endpoint and policy files from a fake web server, so the finding text a test reads is
 * the text the shipped check writes, not a copy of it.
 */

import { createDohResponse } from './dns-mock';
import type { CheckResult, Finding } from '../../src/lib/scoring';

const TYPE_CODES: Record<string, number> = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, TLSA: 52 };

/** `name/TYPE` to record data, or `'fail'` for a SERVFAIL answer. */
type Zone = Record<string, string[] | 'fail'>;
/** URL to response, or `'throw'` for a transport error. */
type Web = Record<string, { status?: number; body?: string; type?: string } | 'throw'>;

interface Scenario {
	zone: Zone;
	web?: Web;
	/** Zone lookup for names the table does not list (`fail` = every unlisted name SERVFAILs). */
	unlisted?: 'fail';
	/** Treat every answer as DNSSEC-validated. */
	ad?: boolean;
	run: () => Promise<CheckResult>;
}

/** Install the fake DoH + web fetch for one scenario. */
function install({ zone, web = {}, unlisted, ad = false }: Scenario): void {
	globalThis.fetch = (async (input: RequestInfo | URL) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name');
		if (name === null) {
			const page = web[url.href];
			if (page === 'throw') throw new TypeError('connection refused');
			return new Response(page?.body ?? '', {
				status: page?.status ?? (page ? 200 : 404),
				headers: { 'content-type': page?.type ?? 'text/plain' },
			});
		}
		const type = (url.searchParams.get('type') ?? 'A').toUpperCase();
		const code = TYPE_CODES[type] ?? Number(type);
		const answer = zone[`${name.replace(/\.$/, '').toLowerCase()}/${type}`] ?? (unlisted === 'fail' ? 'fail' : []);
		const question = [{ name, type: code }];
		if (answer === 'fail') return createDohResponse(question, [], { status: 2 });
		return createDohResponse(
			question,
			answer.map((data) => ({ name, type: code, TTL: 300, data: type === 'TXT' ? `"${data}"` : data })),
			{ ad },
		);
	}) as typeof fetch;
}

async function scenarios(): Promise<Scenario[]> {
	const { checkSpf } = await import('../../src/tools/check-spf');
	const { checkDmarc } = await import('../../src/tools/check-dmarc');
	const { checkDkim, applyProviderDkimContext } = await import('../../src/tools/check-dkim');
	const { checkMx } = await import('../../src/tools/check-mx');
	const { checkMtaSts } = await import('../../src/tools/check-mta-sts');
	const { checkTlsrpt } = await import('../../src/tools/check-tlsrpt');
	const { checkBimi } = await import('../../src/tools/check-bimi');
	const { checkDane } = await import('../../src/tools/check-dane');
	const { checkSubdomailing } = await import('../../src/tools/check-subdomailing');
	const { checkRbl } = await import('../../src/tools/check-rbl');
	const { checkMxReputation } = await import('../../src/tools/check-mx-reputation');

	const out: Scenario[] = [];
	let n = 0;
	const add = (build: (d: string) => Omit<Scenario, 'run'>, run: (d: string) => Promise<CheckResult>): void => {
		const d = `z${n++}.test`;
		out.push({ ...build(d), run: () => run(d) });
	};

	// --- SPF ---
	const spf = (records: string[], extra: (d: string) => Zone = () => ({})) =>
		add((d) => ({ zone: { [`${d}/TXT`]: records, ...extra(d) } }), checkSpf);
	spf([]);
	spf(['v=spf1 -all', 'v=spf1 ~all']);
	spf(['v=spf1 +all']);
	spf(['v=spf1 ?all']);
	spf(['v=spf1 ~all']);
	spf(['v=spf1 ~all'], (d) => ({ [`_dmarc.${d}/TXT`]: ['v=DMARC1; p=reject'] }));
	spf(['v=spf1 ~all'], (d) => ({ [`_dmarc.${d}/TXT`]: ['v=DMARC1; p=none'] }));
	spf(['v=spf1 ip4:192.0.2.1']);
	spf(['v=spf1 ptr -all']);
	spf(['v=spf1 ip4:10.0.0.0/4 ip6:2001:db8::/8 -all']);
	spf(['v=spf1 bogus:: ipv4:1.2.3.4 -all']);
	spf(['v=spf1 include:nospf.example -all']);
	spf(['v=spf1 redirect=open.example'], () => ({ 'open.example/TXT': ['v=spf1 +all'] }));
	spf(['v=spf1 include:gone.example -all'], () => ({ 'gone.example/TXT': 'fail' }));
	spf(['v=spf1 include:loop.example -all'], () => ({ 'loop.example/TXT': ['v=spf1 include:loop.example -all'] }));
	spf(['v=spf1 include:sendgrid.net include:servers.mcsv.net include:spf.mailer.example -all'], () => ({
		'sendgrid.net/TXT': ['v=spf1 ip4:192.0.2.1 -all'],
		'servers.mcsv.net/TXT': ['v=spf1 ip4:192.0.2.2 -all'],
		'spf.mailer.example/TXT': ['v=spf1 ip4:192.0.2.3 -all'],
	}));
	for (const count of [9, 12]) {
		const includes = Array.from({ length: count }, (_, i) => `i${i}.example`);
		spf([`v=spf1 ${includes.map((i) => `include:${i}`).join(' ')} -all`], () =>
			Object.fromEntries(includes.map((i) => [`${i}/TXT`, ['v=spf1 ip4:192.0.2.1 -all']])),
		);
	}
	spf(['v=spf1 -all', `padding=${'x'.repeat(420)}`]);
	spf(['v=spf1 -all', `padding=${'x'.repeat(600)}`]);
	spf(['v=spf1 ip4:192.0.2.1 -all']);

	// --- DMARC ---
	const dmarc = (records: string[], extra: Zone = {}) =>
		add((d) => ({ zone: { [`_dmarc.${d}/TXT`]: records, ...extra } }), checkDmarc);
	dmarc([]);
	dmarc(['v=DMARC1; p=reject', 'v=DMARC1; p=none']);
	dmarc(['v=DMARC1; rua=mailto:a@z.test']);
	dmarc(['v=DMARC1; p=bogus']);
	dmarc(['v=DMARC1; p=none']);
	dmarc(['v=DMARC1; p=none; sp=none']);
	dmarc(['v=DMARC1; p=quarantine; sp=none; t=y; pct=50; ri=x; fo=9; adkim=x; aspf=x; rua=http://a; ruf=http://b']);
	dmarc(['v=DMARC1; p=reject; sp=none; np=reject; pct=abc; fo=0; rua=mailto:a@dmarcian.com; ruf=mailto:a@dmarcian.com']);
	dmarc(['v=DMARC1; p=reject; sp=none; fo=0; rua=mailto:a@dmarcian.com']);
	dmarc(['v=DMARC1; p=reject; sp=quarantine']);
	dmarc(['v=DMARC1; p=reject; sp=wrong']);
	dmarc(['v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:a@other.example']);
	add(
		(d) => ({ zone: { [`_dmarc.${d}/TXT`]: ['v=DMARC1; p=reject; rua=mailto:a@unread.example'] }, unlisted: 'fail' }),
		checkDmarc,
	);
	add((d) => ({ zone: { [`_dmarc.${d}/TXT`]: ['v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:a@' + d] } }), checkDmarc);

	// --- DKIM ---
	const rsa = (bytes: number) => btoa(String.fromCharCode(...new Uint8Array(bytes).fill(65)));
	const dkim = (records: string[]) =>
		add((d) => ({ zone: { [`s1._domainkey.${d}/TXT`]: records } }), (d) => checkDkim(d, 's1'));
	dkim([]);
	dkim(['v=DKIM1; p=']);
	dkim(['v=DKIM1; k=rsa']);
	dkim([`v=DKIM1; k=dsa; t=y; p=${rsa(294)}`]);
	dkim([`v=DKIM1; k=ed25519; p=${rsa(32)}`]);
	dkim([`v=DKIM1; p=${rsa(40)}`]);
	// A DER header that announces a 2048-bit key with most of the body cut off.
	dkim([`v=DKIM1; k=rsa; p=${btoa('\x30\x82\x01\x22\x30\x0d' + 'A'.repeat(60))}`]);
	dkim([`v=DKIM1; k=rsa; p=${rsa(40)}`]);
	dkim([`v=DKIM1; k=rsa; p=${rsa(94)}`]);
	dkim([`v=DKIM1; k=rsa; p=${rsa(162)}`]);
	dkim([`v=DKIM1; k=rsa; p=${rsa(226)}`]);
	dkim([`v=DKIM1; k=rsa; p=${rsa(294)}`, `v=DKIM1; k=rsa; p=${rsa(294)}; n=two`]);
	dkim([`k=rsa; p=${rsa(294)}`]);
	dkim([`v=DKIM1; k=rsa; h=sha1; p=${rsa(294)}`]);
	dkim([`v=DKIM1; k=rsa; h=sha384; p=${rsa(294)}`]);
	dkim([`v=DKIM1; k=rsa; h=sha1:sha256; p=${rsa(294)}`]);
	dkim([`v=DKIM1; k=rsa; s=tlsrpt; p=${rsa(294)}`]);
	dkim([`v=DKIM1; k=rsa; p=${rsa(294)}`]);
	add(
		(d) => ({
			zone: {
				[`s1._domainkey.${d}/TXT`]: [`k=rsa; p=${rsa(162)}`],
				[`s1._domainkey.${d}/CNAME`]: ['s1.domainkey.sendgrid.net.'],
			},
		}),
		(d) => checkDkim(d, 's1'),
	);
	add(
		(d) => ({ zone: { [`google._domainkey.${d}/TXT`]: ['v=DKIM1; p='], [`default._domainkey.${d}/TXT`]: ['v=DKIM1; p='] } }),
		(d) => checkDkim(d),
	);
	add(() => ({ zone: {} }), (d) => checkDkim(d));
	add(() => ({ zone: {}, unlisted: 'fail' }), (d) => checkDkim(d));
	for (const provider of ['google workspace', 'microsoft 365', 'zoho', 'fastmail', 'amazon ses', 'proofpoint', 'mimecast']) {
		add(() => ({ zone: {} }), async (d) => applyProviderDkimContext(await checkDkim(d), provider));
	}

	// --- MX ---
	const mx = (records: string[] | 'fail', extra: (d: string) => Zone = () => ({})) =>
		add((d) => ({ zone: { [`${d}/MX`]: records, ...extra(d) } }), (d) => checkMx(d));
	mx([]);
	mx([], (d) => ({ [`${d}/TXT`]: ['v=spf1 -all'] }));
	mx([], (d) => ({ [`${d}/TXT`]: ['v=spf1 ~all'] }));
	mx([], (d) => ({ [`${d}/TXT`]: 'fail' }));
	mx('fail');
	mx(['0 .']);
	mx(['10 localhost.']);
	mx(['10 192.0.2.1.']);
	mx(['10 bad_host!.']);
	mx(['10 gone.example.']);
	mx(['10 aspmx.l.google.com.', '20 alt1.aspmx.l.google.com.'], () => ({
		'aspmx.l.google.com/A': ['192.0.2.1'],
		'alt1.aspmx.l.google.com/A': ['192.0.2.2'],
	}));
	mx(['10 feedback-smtp.us-east-1.amazonses.com.'], () => ({ 'feedback-smtp.us-east-1.amazonses.com/A': ['192.0.2.1'] }));
	mx(Array.from({ length: 40 }, (_, i) => `10 mx${i}.example.`));

	// --- MTA-STS ---
	const sts = (policy: { status?: number; body?: string } | 'throw' | undefined, zone: (d: string) => Zone) =>
		add(
			(d) => ({
				zone: zone(d),
				web: policy ? { [`https://mta-sts.${d}/.well-known/mta-sts.txt`]: policy } : {},
			}),
			(d) => checkMtaSts(d),
		);
	const withTxt =
		(tlsrpt: string[] = ['v=TLSRPTv1; rua=mailto:a@z.test'], txt: string[] = ['v=STSv1; id=1']) =>
		(d: string): Zone => ({
			[`_mta-sts.${d}/TXT`]: txt,
			[`_smtp._tls.${d}/TXT`]: tlsrpt,
			[`${d}/MX`]: [`10 mx.${d}.`],
		});
	const policy = (lines: string[]) => ({ body: lines.join('\n') });
	const good = policy(['version: STSv1', 'mode: enforce', 'mx: *.example.net', 'max_age: 604800']);
	sts(undefined, () => ({}));
	sts(undefined, (d) => ({ [`${d}/MX`]: [`10 mx.${d}.`] }));
	sts(undefined, (d) => ({ [`_smtp._tls.${d}/TXT`]: ['v=TLSRPTv1; rua=mailto:a@z.test'] }));
	sts(undefined, (d) => ({ [`_mta-sts.${d}/TXT`]: 'fail', [`_smtp._tls.${d}/TXT`]: 'fail' }));
	sts(good, withTxt([], ['v=STSv1; id=1', 'v=STSv1; id=2']));
	sts(good, withTxt(['v=TLSRPTv1'], ['v=STSv1;']));
	sts(good, withTxt(['v=TLSRPTv1; rua=ftp://x']));
	sts({ status: 301 }, withTxt());
	sts({ status: 500 }, withTxt());
	sts({ body: 'x'.repeat(70_000) }, withTxt());
	sts('throw', withTxt());
	sts(policy(['hello']), withTxt());
	sts(policy(['version: STSv1', 'mode: testing', 'mx: nomatch.example', 'max_age: 60']), withTxt());
	sts(policy(['version: STSv1', 'mode: none', 'mx: *.example', 'max_age: 99999999']), withTxt());
	sts(
		policy(['version: STSv1', 'mode: enforce', 'mx: *.z.test', 'max_age: 604800']),
		(d) => ({ ...withTxt()(d), [`${d}/MX`]: ['10 mx.z.test.'] }),
	);
	add(
		(d) => ({
			zone: { [`sub.${d}/A`]: ['192.0.2.1'] },
		}),
		(d) => checkMtaSts(`sub.${d}`),
	);

	// --- TLS-RPT ---
	const rpt = (records: string[] | 'fail') => add((d) => ({ zone: { [`_smtp._tls.${d}/TXT`]: records } }), (d) => checkTlsrpt(d));
	rpt([]);
	rpt(['v=TLSRPTv1; rua=mailto:a@z.test', 'v=TLSRPTv1; rua=mailto:b@z.test']);
	rpt(['v=TLSRPTv1']);
	rpt(['v=TLSRPTv1; rua=ftp://x']);
	rpt(['v=TLSRPTv1; rua=mailto:a@z.test']);

	// --- BIMI ---
	const svg = '<svg xmlns="http://www.w3.org/2000/svg" baseProfile="tiny-ps"><title>x</title></svg>';
	const bimi = (
		records: string[],
		logo: Web[string] | undefined,
		dmarcRecord: string[] | 'fail' = ['v=DMARC1; p=reject'],
	) =>
		add(
			(d) => ({
				zone: { [`default._bimi.${d}/TXT`]: records, [`_dmarc.${d}/TXT`]: dmarcRecord, 'logo.example/A': ['93.184.216.34'] },
				web: (logo ? { 'https://logo.example/l.svg': logo } : {}) as Web,
			}),
			(d) => checkBimi(d),
		);
	const rec = ['v=BIMI1; l=https://logo.example/l.svg'];
	const image = (body: string) => ({ body, type: 'image/svg+xml' });
	bimi([], undefined);
	bimi([], undefined, ['v=DMARC1; p=none']);
	bimi([], undefined, 'fail');
	bimi(rec, image(svg), ['v=DMARC1; p=none']);
	bimi(rec, image(svg), 'fail');
	bimi([rec[0], rec[0]], image(svg));
	bimi(['v=BIMI1; a=https://vmc.example/c.pem'], undefined);
	bimi(['v=BIMI1; l=http://logo.example/l.png'], undefined);
	bimi([`${rec[0]}; a=https://vmc.example/c.pem`], image(svg));
	bimi(rec, { status: 302 });
	bimi(rec, { status: 500 });
	bimi(rec, { body: svg, type: 'text/html' });
	bimi(rec, image(`<svg><script></script>${'x'.repeat(40_000)}</svg>`));
	bimi(rec, 'throw');

	// --- DANE ---
	const dane = (zone: (d: string) => Zone, ad = false) => add((d) => ({ zone: zone(d), ad }), (d) => checkDane(d));
	const tlsa = (data: string) => (d: string) => ({ [`${d}/MX`]: [`10 mx.${d}.`], [`_25._tcp.mx.${d}/TLSA`]: [data] });
	const digest = 'ab'.repeat(32);
	dane(() => ({}));
	dane((d) => ({ [`${d}/MX`]: [`10 mx.${d}.`] }));
	dane((d) => ({ [`${d}/MX`]: [`10 mx.${d}.`], [`_25._tcp.mx.${d}/TLSA`]: 'fail' }));
	dane((d) => ({ [`${d}/MX`]: [`10 mx.${d}.`], [`_25._tcp.mx.${d}/TLSA`]: 'fail', [`_443._tcp.${d}/TLSA`]: 'fail' }));
	dane((d) => ({ [`${d}/MX`]: 'fail' }));
	dane(tlsa(`3 1 1 ${digest}`));
	dane(tlsa(`3 1 1 ${digest}`), true);
	dane(tlsa(`3 1 0 ${digest}`), true);
	dane(tlsa(`9 1 1 ${digest}`));
	dane(tlsa(`3 9 1 ${digest}`));
	dane(tlsa(`3 1 9 ${digest}`));
	dane(tlsa('nonsense'));

	// --- SubdoMailing ---
	const mail = (record: string[] | 'fail', extra: Zone = {}, unlisted?: 'fail') =>
		add((d) => ({ zone: { [`${d}/TXT`]: record, ...extra }, unlisted }), (d) => checkSubdomailing(d));
	mail('fail');
	mail([]);
	mail(['v=spf1 -all']);
	mail(['v=spf1 include:ok.example -all'], { 'ok.example/TXT': ['v=spf1 -all'] });
	mail(['v=spf1 include:nospf.example -all'], { 'nospf.example/A': ['192.0.2.1'], 'nospf.example/NS': ['ns.example.'] });
	mail(['v=spf1 include:dead.example -all'], { 'dead.example/NS': ['ns.gone.example.'] });
	mail(['v=spf1 include:dangling.example -all'], { 'dangling.example/CNAME': ['gone.herokuapp.com.'] });
	mail(['v=spf1 include:%{i}.example -all']);
	mail(['v=spf1 include:%{i}.example include:ok.example -all'], { 'ok.example/TXT': ['v=spf1 -all'] });
	mail(['v=spf1 include:x.example -all'], {}, 'fail');
	mail(['v=spf1 include:ok.example include:x.example -all'], { 'ok.example/TXT': ['v=spf1 -all'], 'x.example/TXT': 'fail' });

	// --- RBL and MX reputation ---
	const reversed = '10.2.0.192';
	const hosted = (d: string): Zone => ({ [`${d}/MX`]: [`10 mx.${d}.`], [`mx.${d}/A`]: ['192.0.2.10'] });
	const rbl = (zone: (d: string) => Zone, unlisted?: 'fail') => add((d) => ({ zone: zone(d), unlisted }), (d) => checkRbl(d));
	rbl(() => ({}));
	rbl((d) => ({ [`${d}/A`]: ['192.0.2.10'] }));
	rbl((d) => ({ [`${d}/A`]: ['not-an-ip', '10.0.0.1'] }));
	rbl((d) => ({ [`${d}/A`]: ['not-an-ip'] }));
	rbl((d) => ({ ...hosted(d), [`${reversed}.bl.spamcop.net/A`]: ['127.0.0.2'] }));
	rbl((d) => ({
		...hosted(d),
		[`${reversed}.bl.spamcop.net/A`]: ['127.0.0.2'],
		[`${reversed}.psbl.surriel.com/A`]: ['127.0.0.2'],
		[`${reversed}.b.barracudacentral.org/A`]: ['127.0.0.1'],
		[`${reversed}.bl.mailspike.net/A`]: ['127.0.0.12'],
	}));
	rbl((d) => ({ ...hosted(d), [`${reversed}.bl.spamcop.net/A`]: 'fail' }));
	rbl((d) => ({ ...hosted(d), [`${reversed}.b.barracudacentral.org/A`]: ['127.0.0.1'] }));
	rbl(hosted, 'fail');

	const rep = (zone: (d: string) => Zone, unlisted?: 'fail') =>
		add((d) => ({ zone: zone(d), unlisted }), (d) => checkMxReputation(d));
	const ptr = (names: string[] | 'fail'): Zone => ({ [`${reversed}.in-addr.arpa/PTR`]: names });
	rep(() => ({}));
	rep((d) => ({ [`${d}/MX`]: ['0 .'] }));
	rep((d) => ({ [`${d}/MX`]: [`10 mx.${d}.`] }));
	rep((d) => ({ [`${d}/MX`]: [`10 mx.${d}.`], [`mx.${d}/AAAA`]: ['2001:db8::1'] }));
	rep((d) => ({ [`${d}/MX`]: [`10 mx.${d}.`], [`mx.${d}/A`]: ['not-an-ip'] }));
	rep((d) => ({ [`${d}/MX`]: [`10 mx.${d}.`], [`mx.${d}/A`]: 'fail' }));
	rep(hosted);
	rep((d) => ({ ...hosted(d), ...ptr('fail') }));
	rep((d) => ({ ...hosted(d), ...ptr(['other.example.']), 'other.example/A': ['192.0.2.99'] }));
	rep((d) => ({ ...hosted(d), ...ptr(['other.example.']), 'other.example/A': 'fail' }));
	rep((d) => ({ ...hosted(d), ...ptr(Array.from({ length: 30 }, (_, i) => `n${i}.example.`)) }));
	rep((d) => ({ ...hosted(d), ...ptr(['192-0-2-10.dynamic.example.']), '192-0-2-10.dynamic.example/A': ['192.0.2.10'] }));
	rep((d) => ({ ...hosted(d), [`${reversed}.zen.spamhaus.org/A`]: ['127.0.0.2'], [`${reversed}.bl.spamcop.net/A`]: ['127.0.0.2'] }));
	rep((d) => ({
		...hosted(d),
		[`${reversed}.zen.spamhaus.org/A`]: ['127.255.255.254'],
		[`${reversed}.bl.spamcop.net/A`]: 'fail',
	}));
	rep((d) => ({
		[`${d}/MX`]: ['10 aspmx.l.google.com.'],
		'aspmx.l.google.com/A': ['192.0.2.10'],
		[`${reversed}.bl.spamcop.net/A`]: ['127.0.0.2'],
		[`${reversed}.b.barracudacentral.org/A`]: ['127.0.0.2'],
	}));

	return out;
}

/** Run every scenario and return each finding the shipped checks emitted. */
export async function collectEmailFindings(): Promise<Finding[]> {
	const findings: Finding[] = [];
	for (const scenario of await scenarios()) {
		install(scenario);
		findings.push(...(await scenario.run()).findings);
	}
	return findings;
}
