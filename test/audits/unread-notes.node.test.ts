// SPDX-License-Identifier: BUSL-1.1

/**
 * Every note by which the SPF, DKIM, DANE, website and takeover checks say that something was not
 * read is either known to `src/lib/partly-measured.ts`, or comes from a check that a comparison
 * leaves out as a whole. A note that neither holds for lets a problem that nobody looked up count
 * as fixed. The sources are searched for notes, so a new one fails here until it has a row.
 */

import { generateKeyPairSync } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { checkDANE, checkDANEHTTPS, checkDKIM, checkSPF, checkSSL, checkSubdomainTakeover, withRobotsGate } from '@blackveil/dns-checks';
import type { DNSQueryFunction, FetchFunction, RawDNSQueryFunction } from '@blackveil/dns-checks';
import { createFinding, type CheckCategory, type CheckResult, type Finding } from '@blackveil/dns-checks/scoring';
import ts from 'typescript';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { isPartlyRead, isUnread, mayHideProblem, unreadParts, unreadSpfTargets } from '../../src/lib/partly-measured';
import { isCompletedCheck } from '../../src/lib/ungraded-display';
import { toTenantScanSnapshot } from '../../src/tenants/scan-snapshot';
import { checkSubdomainTakeover as checkTakeoverInScan } from '../../src/tools/check-subdomain-takeover';
import type { ScanDomainResult } from '../../src/tools/scan-domain';
import { createDohResponse } from '../helpers/dns-mock';

const DOMAIN = 'example.com';
const TIMEOUT = 60;

type Zone = (name: string, type: string) => string[] | 'fails' | undefined;
const zoneOf =
	(records: Record<string, string[] | 'fails'>): Zone =>
	(name, type) =>
		records[`${name} ${type}`];
const dns =
	(zone: Zone): DNSQueryFunction =>
	async (name, type) => {
		const answer = zone(name, type);
		if (answer === 'fails') throw new Error('DNS query failed');
		return answer ?? [];
	};
const raw =
	(signed: 'fails' | boolean): RawDNSQueryFunction =>
	async () => {
		if (signed === 'fails') throw new Error('DNS query failed');
		return { AD: signed, Status: 0, Answer: [{ type: 1, data: '192.0.2.1' }] };
	};
const web =
	(answers: Record<string, () => Response>): FetchFunction =>
	async (url) =>
		(answers[url.replace(/\/$/, '')] ?? (() => new Response('OK')))();
const status = (code: number) => () => new Response(null, { status: code });
const HSTS = { 'strict-transport-security': 'max-age=31536000; includeSubDomains' };
const moved =
	(headers = {}) =>
	() =>
		new Response(null, { status: 301, headers: { location: 'https://www.example.com/', ...headers } });

const PIN = '3 1 1 ' + 'ab'.repeat(32);
const TWO_HOSTS = { 'example.com MX': ['10 mx1.example.net.', '20 mx2.example.net.'] };
const rsa = (modulusLength: number) =>
	`v=DKIM1; k=rsa; p=${generateKeyPairSync('rsa', { modulusLength }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64')}`;
const WEAK = rsa(1024);
const STRONG = rsa(2048);
/** One real key, and a revoked record at every other name, while the lookups that would show a wildcard fail. */
const revokedAround =
	(key: string): Zone =>
	(name, type) => {
		if (type !== 'TXT') return [];
		if (name === `selector1._domainkey.${DOMAIN}`) return [key];
		return name.includes('not-a-real-selector') ? 'fails' : ['v=DKIM1; p='];
	};

const takeover = (zone: Zone, options = {}) => checkSubdomainTakeover(DOMAIN, dns(zone), { timeout: TIMEOUT, ...options });

/** The check as a scan runs it, with a time budget that a fingerprint request uses up. `cname` maps names to targets that resolve. */
async function takeoverInScan(records: Record<string, string>): Promise<CheckResult> {
	const saved = globalThis.fetch;
	globalThis.fetch = vi.fn().mockImplementation(async (input: string | URL | Request, init?: RequestInit) => {
		const url = new URL(input instanceof Request ? input.url : String(input));
		const name = url.searchParams.get('name')?.replace(/\.$/, '');
		if (!name) {
			if (url.pathname === '/robots.txt') return new Response('', { status: 404 });
			return new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(new DOMException('cut', 'AbortError'))));
		}
		const type = url.searchParams.get('type') ?? '';
		const data = /^(CNAME|5)$/.test(type) ? records[name] : /^(A|1)$/.test(type) && name.startsWith('live') ? '192.0.2.1' : undefined;
		const code = data === records[name] ? 5 : 1;
		return createDohResponse([{ name, type: code }], data ? [{ name, type: code, TTL: 300, data }] : []);
	});
	try {
		return await checkTakeoverInScan(DOMAIN, { skipSecondaryConfirmation: true }, { budgetMs: 400 });
	} finally {
		globalThis.fetch = saved;
	}
}

const found = (category: CheckCategory, title: string, severity: Finding['severity'] = 'high') =>
	createFinding(category, title, severity, 'x');
const signal = found('subdomain_takeover', 'Subdomain possible takeover signal (Heroku)');
const dangling = (name: string) => found('subdomain_takeover', `Dangling CNAME: ${name}.${DOMAIN} → gone.herokuapp.com`);

interface Row {
	category: CheckCategory;
	/** The titles as the source has them, with `…` for each inserted value. */
	notes: string[];
	run: () => Promise<CheckResult>;
	/** Problems of an earlier scan that this result says nothing about, and ones that it does show to be gone. */
	hides?: Finding[];
	settles?: Finding[];
}

/** The check completed, and `partly-measured.ts` must know what it did not read. */
const KNOWN: Row[] = [
	{
		category: 'spf',
		notes: ['SPF record configured'],
		run: () =>
			checkSPF(DOMAIN, dns(zoneOf({ 'example.com TXT': ['v=spf1 include:mail.example.net -all'], 'mail.example.net TXT': 'fails' })), {
				timeout: TIMEOUT,
			}),
	},
	{
		category: 'dkim',
		notes: ['Some DKIM selectors could not be looked up'],
		run: () =>
			checkDKIM(
				DOMAIN,
				dns(zoneOf({ 'selector1._domainkey.example.com TXT': [STRONG], 'selector2._domainkey.example.com TXT': 'fails' })),
				{
					timeout: TIMEOUT,
				},
			),
		hides: [found('dkim', 'Weak RSA key: selector2')],
		settles: [found('dkim', 'Weak RSA key: selector1')],
	},
	{
		category: 'dkim',
		notes: ['Wildcard DKIM record could not be read'],
		run: () => checkDKIM(DOMAIN, dns(revokedAround(WEAK)), { timeout: TIMEOUT }),
		hides: [found('dkim', 'Revoked DKIM key: selector2', 'medium')],
		settles: [found('dkim', 'Malformed DKIM key: selector2')],
	},
	{
		category: 'dane',
		notes: ['Some mail servers could not be checked for DANE'],
		run: () =>
			checkDANE(DOMAIN, dns(zoneOf({ ...TWO_HOSTS, '_25._tcp.mx2.example.net TLSA': 'fails' })), {
				timeout: TIMEOUT,
				rawQueryDNS: raw(false),
			}),
		hides: [
			found('dane', 'DANE without DNSSEC'),
			found('dane', 'Malformed TLSA record', 'medium'),
			found('dane', 'DANE TLSA pin does not match the served certificate for _25._tcp.mx2.example.net'),
		],
		settles: [found('dane', 'No DANE TLSA for MX servers', 'medium')],
	},
	{
		category: 'dane',
		notes: ['Mail hosts only partly checked'],
		run: () =>
			checkDANE(DOMAIN, dns(zoneOf({ 'example.com MX': Array.from({ length: 31 }, (_, at) => `${at} mx${at}.example.net.`) })), {
				timeout: TIMEOUT,
				rawQueryDNS: raw(false),
			}),
		hides: [found('dane', 'DANE without DNSSEC')],
	},
	{
		category: 'dane',
		notes: ['DNSSEC status not determined'],
		run: () =>
			checkDANE(DOMAIN, dns(zoneOf({ ...TWO_HOSTS, '_25._tcp.mx2.example.net TLSA': [PIN] })), {
				timeout: TIMEOUT,
				rawQueryDNS: raw('fails'),
			}),
		hides: [found('dane', 'DANE without DNSSEC')],
		settles: [found('dane', 'Malformed TLSA record', 'medium')],
	},
	{
		category: 'dane_https',
		notes: ['DNSSEC status not determined'],
		run: () =>
			checkDANEHTTPS(DOMAIN, dns(zoneOf({ '_443._tcp.example.com TLSA': [PIN] })), { timeout: TIMEOUT, rawQueryDNS: raw('fails') }),
		hides: [found('dane_https', 'DANE without DNSSEC')],
	},
	{
		category: 'ssl',
		notes: ['HTTPS redirect chain not assessable'],
		run: () => checkSSL(DOMAIN, web({ 'https://example.com': moved(HSTS), 'https://www.example.com': status(503) })),
		hides: [found('ssl', 'HTTPS redirects to HTTP', 'critical')],
	},
	{
		category: 'ssl',
		notes: ['HTTP to HTTPS redirect not assessed'],
		run: () =>
			checkSSL(DOMAIN, web({ 'https://example.com': () => new Response('OK', { headers: HSTS }), 'http://example.com': status(503) })),
		hides: [found('ssl', 'No HTTP to HTTPS redirect', 'medium')],
		settles: [found('ssl', 'HTTPS redirects to HTTP', 'critical')],
	},
	{
		category: 'subdomain_takeover',
		notes: ['… of … names were not checked', 'CNAME resolution failed: … → …'],
		run: () => takeover(zoneOf({ 'app.example.com CNAME': ['gone.herokuapp.com'], 'gone.herokuapp.com A': 'fails' })),
		hides: [dangling('app'), signal],
		settles: [dangling('shop')],
	},
	{
		category: 'subdomain_takeover',
		notes: ['… of … names were not checked', 'A/AAAA resolution failed: …'],
		run: () => takeover(zoneOf({ 'app.example.com A': 'fails' })),
		hides: [signal, dangling('app')],
	},
	{
		category: 'subdomain_takeover',
		// The certificate index did not answer: said by the metadata of every finding.
		notes: ['No dangling aliases among … (…)'],
		run: () => takeover(zoneOf({}), { discoveryFallback: 'failed' }),
		hides: [dangling('shop'), signal],
		settles: [dangling('app')],
	},
	{
		category: 'subdomain_takeover',
		notes: ['Takeover fingerprint probe did not complete'],
		run: () => takeoverInScan({ 'www.example.com': 'gone.herokuapp.com', 'app.example.com': 'live.herokuapp.com' }),
		hides: [signal],
		settles: [dangling('app')],
	},
];

/** The check says that it measured nothing. It has no score, and a comparison leaves its findings out. */
const LEFT_OUT: Row[] = [
	{ category: 'spf', notes: ['… check error'], run: () => checkSPF(DOMAIN, withRcode(2), { timeout: TIMEOUT }) },
	{
		category: 'dkim',
		notes: ['DKIM not assessed — every selector probe failed'],
		run: () =>
			checkDKIM(
				DOMAIN,
				dns(() => 'fails'),
				{ timeout: TIMEOUT },
			),
	},
	{
		category: 'dkim',
		notes: ['DKIM not assessed — a selector lookup failed'],
		run: () => checkDKIM(DOMAIN, dns(zoneOf({ 'selector2._domainkey.example.com TXT': 'fails' })), { timeout: TIMEOUT }),
	},
	{
		category: 'dkim',
		notes: ['DKIM not assessed — wildcard record could not be read'],
		run: () => checkDKIM(DOMAIN, dns(revokedAround(STRONG)), { timeout: TIMEOUT }),
	},
	{
		category: 'dane_https',
		notes: ['DANE HTTPS not assessed — TLSA query failed'],
		run: () => checkDANEHTTPS(DOMAIN, dns(zoneOf({ '_443._tcp.example.com TLSA': 'fails' })), { timeout: TIMEOUT }),
	},
	{ category: 'dane_https', notes: ['… check error'], run: () => checkDANEHTTPS(DOMAIN, withRcode(5), { timeout: TIMEOUT }) },
	{
		category: 'ssl',
		notes: ['HTTPS endpoint not assessable (status …)'],
		run: () => checkSSL(DOMAIN, web({ 'https://example.com': status(503) })),
	},
	{
		category: 'ssl',
		notes: ['HTTPS response carried no content'],
		run: () => checkSSL(DOMAIN, web({ 'https://example.com': status(204) })),
	},
	{
		category: 'ssl',
		notes: ['HTTPS redirect chain not assessable'],
		run: () => checkSSL(DOMAIN, web({ 'https://example.com': moved(), 'https://www.example.com': status(503) })),
	},
	{
		category: 'ssl',
		notes: ['HTTPS connection not assessed (transport error)'],
		run: () =>
			checkSSL(DOMAIN, async () => {
				throw new Error('refused');
			}),
	},
	{
		category: 'ssl',
		notes: ['HTTPS connection not assessed (scanner timeout)'],
		run: () =>
			checkSSL(DOMAIN, async () => {
				throw new DOMException('too slow', 'TimeoutError');
			}),
	},
	{
		category: 'ssl',
		notes: ['HTTPS check skipped (robots.txt)'],
		run: () =>
			checkSSL(DOMAIN, withRobotsGate(web({ 'https://example.com/robots.txt': () => new Response('User-agent: *\nDisallow: /\n') }))),
	},
	{
		category: 'subdomain_takeover',
		notes: ['Subdomain takeover not assessed — every subdomain probe failed'],
		run: () => takeover(() => 'fails'),
	},
	{
		category: 'subdomain_takeover',
		notes: ['Subdomain takeover not assessed — every target is on a platform DNS cannot assess'],
		run: () => takeover(zoneOf({ 'help.example.com CNAME': ['example.zendesk.com'] }), { subdomains: ['help.example.com'] }),
	},
	{
		category: 'subdomain_takeover',
		notes: ['Subdomain takeover not assessed — caller subdomain list unusable'],
		run: () => takeover(zoneOf({}), { subdomains: [' '] }),
	},
	{
		category: 'subdomain_takeover',
		notes: ['Subdomain takeover not assessed: no supplied name belongs to this domain'],
		run: () => checkTakeoverInScan(DOMAIN, undefined, { subdomains: ['www.example.net'] }),
	},
	{
		category: 'subdomain_takeover',
		notes: ['Takeover fingerprint probe did not complete'],
		run: () => takeoverInScan({ 'app.example.com': 'live.herokuapp.com' }),
	},
];

/** Notes that no comparison has to know, each with the reason. */
const NOT_COMPARED: Record<string, string> = {
	'Not assessed by DNS: … → …': 'DNS can never judge this target, in no scan, so no problem at it is ever found or lost.',
	'DANE TLSA configured for …': 'The record was read. Whether it matches the certificate was not, and a scan never compares the two.',
	'Some supplied names were not swept': 'Only a direct call with its own list of names gives this, never a scan or validate_fix.',
	'DANE check inconclusive': 'A problem of its own, of medium severity, so it never counts as fixed or clean.',
	'DANE HTTPS check inconclusive': 'A problem of its own, of medium severity, so it never counts as fixed or clean.',
};

/** Findings that say what was read. A new `info` finding belongs here or in a table above. */
const READ = [
	'DANE for HTTPS not applicable (no web address)',
	'DANE TLSA verified against the served certificate for …',
	'DKIM configured',
	'Dangling CNAME (operational drift): … → …',
	'Dangling CNAME: … → …',
	'Ed25519 key detected: …',
	'HTTPS and HSTS properly configured',
	'Missing DKIM version tag: …',
	'No dangling CNAME records found',
	'Outbound email provider inferred',
	'SMTP DANE not applicable (no inbound mail)',
	'SPF delegates to shared platform: …',
	'SPF delegates to shared sending platform (unrecognized): …',
	'SPF soft fail (~all) during DMARC monitoring',
	'SPF trust surface: … shared platforms',
	'Similar DKIM key-strength findings consolidated',
	'Stopped Azure site: … → …',
	'Wildcard DKIM revocation record',
	'… RSA key: …',
];

/** Findings made for any category. Each file is named, so that a new one is looked at. */
const FOR_ANY_CATEGORY: Record<string, string> = {
	'packages/dns-checks/src/dns-rcode.ts': 'left out: status `error`',
	'src/lib/apex-resolution.ts': 'left out: status `error`',
	'src/lib/dns-error-result.ts': 'left out: status `error`',
	'src/lib/ownership/gate.ts': 'names of other domains, not these checks',
	'src/lib/waf-detection.ts': 'HTTP security and MTA-STS only, with status `error`',
	'src/lib/zone-apex.ts': 'says which zone was read',
	'src/tools/async-start-error-result.ts': 'long jobs only',
	'src/tools/scan-domain.ts': 'left out: status `timeout`',
	'src/tools/scan/check-retry.ts': 'left out: status `error` or `timeout`',
	'src/tools/scan/web-posture.ts': 'other checks, with status `error` or `timeout`',
};

function withRcode(rcode: number): DNSQueryFunction {
	const query: DNSQueryFunction = async () => [];
	query.withRcode = async () => ({ records: [], rcode });
	return query;
}

const patternOf = (note: string) =>
	new RegExp(
		`^${note
			.split('…')
			.map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
			.join('.+')}$`,
	);

afterEach(() => vi.restoreAllMocks());

describe('a check that completed, but did not read everything', () => {
	it.each(KNOWN.map((row) => [row.category, row.notes.at(-1), row] as const))(
		'%s: %s',
		async (category, _, { notes, run, hides = [], settles = [] }) => {
			const result = await run();
			for (const note of notes) expect(result.findings.map(({ title }) => title)).toContainEqual(expect.stringMatching(patternOf(note)));
			expect(isCompletedCheck(result)).toBe(true);
			expect(isPartlyRead([result], category)).toBe(true);
			if (category === 'spf') {
				expect(unreadSpfTargets([result])).toEqual(['mail.example.net']);
				return;
			}
			// Each note says it alone, whatever stands beside it.
			for (const note of notes) {
				const own = result.findings.filter(({ title }) => patternOf(note).test(title));
				expect({ note, known: isPartlyRead([{ category, findings: own }], category) }).toEqual({ note, known: true });
			}
			const parts = unreadParts(result.findings);
			expect(hides.filter((finding) => !isUnread(finding, parts, DOMAIN))).toEqual([]);
			expect(settles.filter((finding) => isUnread(finding, parts, DOMAIN))).toEqual([]);
			for (const severity of ['critical', 'high'] as const) {
				if (hides.some((finding) => finding.severity === severity))
					expect({ severity, may: mayHideProblem([result], severity) }).toEqual({ severity, may: true });
			}
			const snapshot = toTenantScanSnapshot({
				score: { overall: 80, grade: 'B', findings: result.findings },
				checks: [result],
			} as unknown as ScanDomainResult);
			expect(snapshot.unmeasured).not.toEqual([]);
		},
	);
});

describe('a check that measured nothing', () => {
	it.each(LEFT_OUT.map((row) => [row.category, row.notes[0], row] as const))('%s: %s', async (_category, _note, { notes, run }) => {
		const result = await run();
		for (const note of notes) expect(result.findings.map(({ title }) => title)).toContainEqual(expect.stringMatching(patternOf(note)));
		expect(isCompletedCheck(result)).toBe(false);
	});
});

describe('the sources of these checks', () => {
	const CATEGORIES = ['spf', 'dkim', 'dane', 'dane_https', 'ssl', 'subdomain_takeover'];
	const SAYS_UNREAD =
		/inconclusive|errorKind|UNREAD|not (been )?(assessed|assessable|checked|determined|measured|read|looked up|swept|verified)|(could|can|did) ?not|unable|partly|failed for/i;
	const root = resolve(__dirname, '../..');
	const files = ['packages/dns-checks/src', 'src'].flatMap((dir) =>
		readdirSync(join(root, dir), { recursive: true, encoding: 'utf8' })
			.map((name) => join(dir, name).replaceAll('\\', '/'))
			.filter((name) => name.endsWith('.ts') && !/__tests__|\.(test|spec|suite)\.ts$/.test(name)),
	);

	/** The texts that a title expression can have, with `…` for each inserted value. */
	function titlesOf(node: ts.Expression): string[] {
		if (ts.isConditionalExpression(node)) return [...titlesOf(node.whenTrue), ...titlesOf(node.whenFalse)];
		if (ts.isParenthesizedExpression(node)) return titlesOf(node.expression);
		if (ts.isStringLiteralLike(node)) return [node.text];
		if (ts.isTemplateExpression(node)) return [node.head.text + node.templateSpans.map((span) => `…${span.literal.text}`).join('')];
		return [`(${node.getText()})`];
	}

	const notes = new Set<string>();
	const generic = new Set<string>();
	let calls = 0;
	for (const file of files) {
		const source = ts.createSourceFile(file, readFileSync(join(root, file), 'utf8'), ts.ScriptTarget.Latest, true);
		const visit = (node: ts.Node): void => {
			ts.forEachChild(node, visit);
			if (!ts.isCallExpression(node)) return;
			const maker = node.expression.getText();
			if (maker !== 'createFinding' && maker !== 'createTakeoverFinding') return;
			const args = [...node.arguments];
			const category = maker === 'createFinding' ? args.shift()! : undefined;
			if (category && ts.isStringLiteralLike(category) && !CATEGORIES.includes(category.text)) return;
			// A tool with a category of its own, written as a constant.
			if (category?.getText() === 'CATEGORY') return;
			// `createTakeoverFinding` passes its own arguments on.
			if (category && args[0].getText() === 'title' && file.endsWith('/subdomain-takeover-analysis.ts')) return;
			calls++;
			if (category && !ts.isStringLiteralLike(category) && !file.startsWith('packages/dns-checks/src/checks/')) {
				generic.add(file);
				return;
			}
			const scored = ts.isStringLiteralLike(args[1]) && args[1].text !== 'info';
			if (!scored || SAYS_UNREAD.test(titlesOf(args[0]).join(' ')) || /inconclusive|errorKind|UNREAD/.test(node.getText())) {
				titlesOf(args[0]).forEach((title) => notes.add(title));
			}
		};
		visit(source);
	}

	it('have no note without a row, and no row without a note', () => {
		expect(calls).toBeGreaterThan(80);
		const listed = new Set([...KNOWN, ...LEFT_OUT].flatMap((row) => row.notes).filter((note) => note !== '… check error'));
		const all = [...listed, ...Object.keys(NOT_COMPARED), ...READ];
		expect([...notes].filter((note) => !all.includes(note)).sort()).toEqual([]);
		expect(all.filter((note) => !notes.has(note)).sort()).toEqual([]);
	});

	it('make findings for any category only where that was looked at', () => {
		expect([...generic].sort()).toEqual(Object.keys(FOR_ANY_CATEGORY).sort());
	});
});
