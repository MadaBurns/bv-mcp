// SPDX-License-Identifier: BUSL-1.1

/**
 * The scanned domain's own DMARC policy. "No policy" may be said only
 * when every level that could supply one was read and is empty; anything this
 * reader does not work out is `unread`.
 */

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => {
	restore();
	vi.restoreAllMocks();
});

type Answer = string[] | 'fail' | 'servfail' | 'hang';

/** Serve TXT answers per name; every other name is empty. Returns the names asked. */
function mockTxt(answers: Record<string, Answer>): Set<string> {
	const asked = new Set<string>();
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request, init?: RequestInit) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = (url.searchParams.get('name') ?? '').toLowerCase().replace(/\.$/, '');
		asked.add(name);
		const answer = answers[name] ?? [];
		if (answer === 'fail') return Promise.reject(new Error('network error'));
		if (answer === 'hang') {
			return new Promise((_, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true }));
		}
		if (answer === 'servfail') return Promise.resolve(new Response(JSON.stringify({ Status: 2 }), { status: 200 }));
		return Promise.resolve(
			createDohResponse(
				[{ name, type: 16 }],
				answer.map((data) => ({ name, type: 16, TTL: 300, data: `"${data}"` })),
			),
		);
	});
	return asked;
}

async function read(domain: string, answers: Record<string, Answer>, deadlineMs?: number) {
	const asked = mockTxt(answers);
	const { querySeedDmarcPolicy } = await import('../src/tools/lookalike-seed-dmarc');
	return { policy: await querySeedDmarcPolicy(domain, deadlineMs), asked };
}

describe('querySeedDmarcPolicy', () => {
	it.each([
		['testco.gov', '_dmarc.gov', 'v=DMARC1; p=reject; sp=none; np=reject; psd=y'],
		['testco.bank', '_dmarc.bank', 'v=DMARC1; p=reject; sp=reject'],
		['testco.gov.uk', '_dmarc.gov.uk', 'v=DMARC1; p=reject'],
		['testco.gov.uk', '_dmarc.uk', 'v=DMARC1; p=none'],
	])('%s with a record at %s: unread, never absent', async (domain, level, record) => {
		expect((await read(domain, { [level]: [record] })).policy).toBe('unread');
	});

	it.each(['fail', 'servfail'] as const)('a registry-level lookup that ends in %s: unread', async (answer) => {
		expect((await read('testco.gov', { '_dmarc.gov': answer })).policy).toBe('unread');
	});

	it('a level between a subdomain and its registrable domain: unread when it has a record or fails', async () => {
		const apex = { '_dmarc.testco.com': ['v=DMARC1; p=reject'] };
		expect((await read('a.b.testco.com', { ...apex, '_dmarc.b.testco.com': ['v=DMARC1; p=none'] })).policy).toBe('unread');
		expect((await read('a.b.testco.com', { ...apex, '_dmarc.b.testco.com': 'fail' })).policy).toBe('unread');
	});

	it('inherits from the registrable domain when every level between is empty', async () => {
		expect((await read('a.b.testco.com', { '_dmarc.testco.com': ['v=DMARC1; p=reject; sp=none'] })).policy).toBe('none');
		expect((await read('a.testco.com', { '_dmarc.testco.com': ['v=DMARC1; p=reject'] })).policy).toBe('reject');
	});

	it('absent only after every level was read and is empty', async () => {
		const { policy, asked } = await read('a.b.testco.co.nz', {});
		expect(policy).toBe('absent');
		expect([...asked].sort()).toEqual(
			['a.b.testco.co.nz', 'b.testco.co.nz', 'testco.co.nz', 'co.nz', 'nz'].map((level) => `_dmarc.${level}`).sort(),
		);
	});

	it('a repeated sp= is unread, like a repeated p=', async () => {
		const apex = '_dmarc.testco.com';
		expect((await read('mail.testco.com', { [apex]: ['v=DMARC1; p=none; sp=none; sp=reject'] })).policy).toBe('unread');
		expect((await read('mail.testco.com', { [apex]: ['v=DMARC1; p=none; p=reject'] })).policy).toBe('unread');
	});

	it("the domain's own record settles it without reading further", async () => {
		const { policy, asked } = await read('testco.gov', { '_dmarc.testco.gov': ['v=DMARC1; p=quarantine'], '_dmarc.gov': 'fail' });
		expect(policy).toBe('quarantine');
		expect([...asked]).toEqual(['_dmarc.testco.gov']);
	});

	it('a hanging lookup is cut at the deadline, and nothing is sent once it has passed', async () => {
		const startedAt = Date.now();
		expect((await read('testco.com', { '_dmarc.testco.com': 'hang' }, startedAt + 150)).policy).toBe('unread');
		expect(Date.now() - startedAt).toBeLessThan(1_500);
		const late = await read('testco.com', { '_dmarc.testco.com': ['v=DMARC1; p=reject'] }, Date.now() - 1);
		expect(late.policy).toBe('unread');
		expect(late.asked.size).toBe(0);
	});
});
