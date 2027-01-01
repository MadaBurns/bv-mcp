// SPDX-License-Identifier: BUSL-1.1

/**
 * A lookalike is called pre-phishing only on evidence that supports
 * it. Record shapes recorded on 2027-01-01, re-staged on invented names around
 * the seed testco.com: a wildcard zone on ordinary hosting, a registrar's
 * default mail records, a long registration, and the DMARC advice.
 */

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';
import type { Finding } from '../src/lib/scoring';

const { restore } = setupFetchMock();

afterEach(() => {
	restore();
	vi.restoreAllMocks();
});

const SEED = 'testco.com';
const SITE_IP = '192.0.2.80';
const HOSTED_MAIL = ['0 testco-net.hosted-mail.com.'];
const PORKBUN_DEFAULT_MAIL = ['10 fwd1.porkbun.com.', '20 fwd2.porkbun.com.'];
const TYPE_CODE: Record<string, number> = { A: 1, NS: 2, MX: 15, TXT: 16 };

interface Shape {
	domain: string;
	mx: string[];
	/** Registration age; `null` = the registry did not answer. */
	ageDays: number | null;
	wildcard?: boolean;
	web?: 'ok' | 'refused';
	/** The address lookup fails, so the candidate is only half read. */
	addressFails?: boolean;
	/** Further registry events: action → days ago. */
	events?: Record<string, number>;
	/** TXT answers per name; `'reject'` = the lookup failed. */
	txt?: Record<string, string[] | 'reject'>;
}

function recordsFor(shape: Shape, name: string, type: string): string[] | 'reject' {
	if (type === 'TXT') return shape.txt?.[name] ?? [];
	if (type === 'NS' && name === SEED) return ['ns1.primary-dns.com.'];
	if (type === 'A' && shape.wildcard && name.startsWith('_bv-probe-') && name.endsWith(`.${shape.domain}`)) return [SITE_IP];
	if (name !== shape.domain) return [];
	if (type === 'A' && shape.addressFails) return 'reject';
	return { NS: ['ns1.unrelated-dns.com.'], MX: shape.mx, A: [SITE_IP] }[type] ?? [];
}

function mockDoh(shape: Shape, url: URL): Promise<Response> {
	const name = (url.searchParams.get('name') ?? '').toLowerCase().replace(/\.$/, '');
	const raw = url.searchParams.get('type') ?? '';
	const type = Object.keys(TYPE_CODE).find((t) => t === raw || String(TYPE_CODE[t]) === raw) ?? raw;
	const records = recordsFor(shape, name, type);
	if (records === 'reject') return Promise.reject(new Error('DNS timeout'));
	const code = TYPE_CODE[type] ?? 0;
	return Promise.resolve(
		createDohResponse(
			[{ name, type: code }],
			records.map((data) => ({ name, type: code, TTL: 300, data: type === 'TXT' ? `"${data}"` : data })),
		),
	);
}

function mockRdap({ ageDays, events = {} }: Shape): Promise<Response> {
	if (ageDays === null) return Promise.resolve(new Response('', { status: 429 }));
	const published = Object.entries({ registration: ageDays, ...events }).map(([eventAction, daysAgo]) => ({
		eventAction,
		eventDate: new Date(Date.now() - daysAgo * 86_400_000).toISOString(),
	}));
	return Promise.resolve(new Response(JSON.stringify({ events: published }), { status: 200 }));
}

function mockShape(shape: Shape): void {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		if (url.searchParams.has('name')) return mockDoh(shape, url);
		if (url.pathname.includes('/domain/')) return mockRdap(shape);
		if (shape.web === 'refused') return Promise.reject(new TypeError('connection refused'));
		return Promise.resolve(new Response(null, { status: 200 }));
	});
}

async function check(shape: Shape): Promise<{ threat: Finding; rollup: Finding; findings: Finding[] }> {
	mockShape(shape);
	const { checkLookalikes } = await import('../src/tools/check-lookalikes');
	const { findings } = await checkLookalikes(SEED);
	const observed = findings.filter((f) => f.metadata?.findingAxis === 'threat_observation');
	const threat = observed.find((f) => f.metadata?.lookalikeDomain === shape.domain);
	const rollup = observed.find((f) => Array.isArray(f.metadata?.lookalikeDomains));
	expect(threat, 'threat observation').toBeDefined();
	expect(rollup, 'rollup').toBeDefined();
	return { threat: threat!, rollup: rollup!, findings };
}

/** The established-business shape: wildcard zone, page served, ordinary mail. */
const ESTABLISHED: Shape = { domain: 'testco.net', mx: HOSTED_MAIL, ageDays: 9048, wildcard: true };
/** The personal-site shape: one letter off, under a year old. */
const PERSONAL: Shape = { domain: 'twstco.com', mx: ['10 mx.ordinary-mail.com.'], ageDays: 337, wildcard: true };
/** The registrar-parked shape: a stock page and the registrar's own mail defaults. */
const STOCK_PARKED: Shape = { domain: 'twstco.com', mx: PORKBUN_DEFAULT_MAIL, ageDays: 352, wildcard: true };

describe('check_lookalikes — a wildcard zone is an observation, not proof of parking', () => {
	it.each([
		['established business, hosted mail', ESTABLISHED],
		['the same business, age not read', { ...ESTABLISHED, ageDays: null }],
		['personal site, 337 days old', PERSONAL],
	])('%s: not high, no pre-phishing wording', async (_label, shape) => {
		const { threat, rollup, findings } = await check(shape);
		expect(threat.severity).not.toBe('high');
		expect(rollup.severity).not.toBe('high');
		for (const f of findings) expect(`${f.title} ${f.detail}`).not.toMatch(/pre-phishing|parked/i);
		expect(threat.metadata).toMatchObject({ webPresence: 'content', wildcardProbe: 'wildcard' });
		expect(threat.detail).toContain('answers for any subdomain');
	});

	it('a parking network mail server still gives high', async () => {
		const { threat, rollup } = await check({ ...ESTABLISHED, mx: ['10 park-mx.above.com.'] });
		expect(threat.severity).toBe('high');
		expect(threat.metadata).toMatchObject({ webPresence: 'parked' });
		expect(rollup.title).toBe('1 lookalike domain showing pre-phishing staging signals');
	});

	it.each([
		['under 90 days old', { ...PERSONAL, ageDays: 30 }],
		['throwaway mail provider, even when long registered', { ...ESTABLISHED, mx: ['10 mx.mailinator.com.'] }],
		['web probe refused, even when long registered', { ...ESTABLISHED, web: 'refused' as const }],
	])('still high: %s', async (_label, shape) => {
		expect((await check(shape)).threat.severity).toBe('high');
	});
});

describe("check_lookalikes — a registrar's default mail records", () => {
	it('are named as defaults, still listed as mail records, and not high', async () => {
		const { threat, rollup } = await check(STOCK_PARKED);
		expect(threat.severity).toBe('medium');
		expect(threat.metadata).toMatchObject({ hasMX: true, registrarDefaultMail: 'Porkbun' });
		expect(threat.detail).toContain('default mail servers that the registrar Porkbun publishes');
		expect(threat.detail).toContain('switched on without any DNS change');
		expect(rollup.metadata?.mailCapableDomains).toEqual(['twstco.com']);
		expect(rollup.detail).toContain("only a registrar's default mail servers");
	});

	it.each([
		['one default removed', ['10 fwd1.porkbun.com.']],
		['another mail server beside them', [...PORKBUN_DEFAULT_MAIL, '5 mx.ordinary-mail.com.']],
		['an unrelated mail server', ['10 mx.ordinary-mail.com.']],
	])('are not claimed for %s', async (_label, mx) => {
		const { threat } = await check({ ...STOCK_PARKED, mx });
		expect(threat.metadata).toMatchObject({ hasMX: true });
		expect(threat.metadata).not.toHaveProperty('registrarDefaultMail');
		expect(threat.detail).not.toContain('Porkbun');
	});
});

describe('check_lookalikes — a long registration', () => {
	it('lowers a chance likeness below the same name with an unread age, and says why', async () => {
		const unread = await check({ ...ESTABLISHED, ageDays: null });
		const old = await check(ESTABLISHED);
		expect(unread.threat.severity).toBe('medium');
		expect(old.threat.severity).toBe('low');
		expect(old.rollup.severity).toBe('low');
		expect(old.threat.metadata).toMatchObject({ ratingLoweredBy: 'long_registered' });
		expect(old.threat.detail).toContain('registered over two years ago');
		expect(unread.threat.metadata).not.toHaveProperty('ratingLoweredBy');
	});

	it.each([
		['a word added to the brand', 'testco-login.com'],
		['a letter swapped for a digit', 'testc0.com'],
	])('does not lower %s', async (_label, domain) => {
		expect((await check({ ...ESTABLISHED, domain })).threat.severity).toBe('medium');
	});

	it('does not lower a name whose own records could not all be read', async () => {
		const { threat } = await check({ ...ESTABLISHED, addressFails: true });
		expect(threat.severity).toBe('medium');
		expect(threat.metadata).not.toHaveProperty('ratingLoweredBy');
	});

	it.each([
		['transferred 5 days ago', { transfer: 5 }, 'medium'],
		['transferred 89 days ago', { transfer: 89 }, 'medium'],
		['transferred 90 days ago', { transfer: 90 }, 'low'],
		['only changed 5 days ago, as a renewal does', { 'last changed': 5 }, 'low'],
	])('%s: %j gives %s', async (_label, events, severity) => {
		expect((await check({ ...ESTABLISHED, events })).threat.severity).toBe(severity);
	});
});

describe('check_lookalikes — the DMARC advice', () => {
	const DMARC = `_dmarc.${SEED}`;
	const advice = async (shape: Shape, dmarc: string[] | 'reject') => (await check({ ...shape, txt: { [DMARC]: dmarc } })).rollup.detail;
	const SHAPES: Array<[string, Shape]> = [
		['staging rollup', { ...PERSONAL, ageDays: 30 }],
		['mail-capable rollup', PERSONAL],
	];

	describe.each(SHAPES)('%s', (_label, shape) => {
		it('says DMARC does not stop mail from the lookalike', async () => {
			expect(await advice(shape, [])).toContain(`does not stop mail sent from a lookalike domain`);
		});

		it('on reject: states it, and does not advise it', async () => {
			const detail = await advice(shape, ['v=DMARC1; p=reject']);
			expect(detail).toContain(`${SEED} already has a DMARC policy of p=reject`);
			expect(detail).not.toMatch(/enforc|moving to|publishing one/i);
		});

		it.each(['none', 'quarantine'])('on %s: advises reject for the domain itself', async (policy) => {
			const detail = await advice(shape, [`v=DMARC1; p=${policy}`]);
			expect(detail).toContain(`has a DMARC policy of p=${policy}; moving to p=reject`);
			expect(detail).toContain(`forges ${SEED} itself`);
		});

		it('with no policy published: says so', async () => {
			expect(await advice(shape, [])).toContain(`${SEED} has no DMARC policy`);
		});

		it.each([
			['the lookup failed', 'reject' as const],
			['two records conflict', ['v=DMARC1; p=reject', 'v=DMARC1; p=none']],
			['the policy is not a valid one', ['v=DMARC1; p=rejct']],
		])('claims neither way when %s', async (_why, dmarc) => {
			const detail = await advice(shape, dmarc);
			expect(detail).toContain(`policy of ${SEED} was not established`);
			expect(detail).not.toContain('p=');
		});
	});
});

describe('check_lookalikes — the DMARC read costs no lookalike coverage', () => {
	it('starts after the last lookalike lookup, stays within six connections, and a hang makes no claim', async () => {
		mockShape(PERSONAL);
		const serve = globalThis.fetch;
		const log: string[] = [];
		let inFlight = 0;
		let peak = 0;
		globalThis.fetch = vi.fn().mockImplementation(async (input: string | URL | Request, init?: RequestInit) => {
			const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
			const policyRead = (url.searchParams.get('name') ?? '').startsWith('_dmarc.');
			log.push(policyRead ? 'policy' : url.pathname.endsWith(`/domain/${SEED}`) ? 'seed registration' : 'lookalike');
			peak = Math.max(peak, ++inFlight);
			try {
				await new Promise((resolve) => setTimeout(resolve, 1));
				if (!policyRead) return await serve(input, init);
				return await new Promise<Response>((_, reject) =>
					init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true }),
				);
			} finally {
				inFlight--;
			}
		});
		const { checkLookalikes } = await import('../src/tools/check-lookalikes');
		const result = await checkLookalikes(SEED, { timeoutMs: 4_000 });

		expect(log.indexOf('policy')).toBeGreaterThan(log.lastIndexOf('lookalike'));
		expect(peak).toBeLessThanOrEqual(6);
		expect(result.partial).not.toBe(true);
		const rollup = result.findings.find((f) => Array.isArray(f.metadata?.lookalikeDomains));
		expect(rollup?.detail).toContain(`policy of ${SEED} was not established`);
	});

	it('is not made when no lookalike can receive mail', async () => {
		mockShape({ ...PERSONAL, mx: [] });
		const { checkLookalikes } = await import('../src/tools/check-lookalikes');
		await checkLookalikes(SEED);
		const asked = vi.mocked(globalThis.fetch).mock.calls.map(([input]) => String(input instanceof Request ? input.url : input));
		expect(asked.filter((url) => url.includes('_dmarc'))).toEqual([]);
	});
});
