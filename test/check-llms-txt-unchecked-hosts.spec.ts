// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

const DOC = '- [Old](https://old.example.com/a)\n- [Flaky](https://flaky.example.com/b)\n';

describe('checkLlmsTxt linked hosts that could not be looked up', () => {
	it('lists the unchecked host even when another host is dangling', async () => {
		globalThis.fetch = vi.fn().mockImplementation(async (input: string | URL | Request) => {
			const u = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
			const name = u.searchParams.get('name');
			if (name === 'flaky.example.com') throw new Error('resolver unreachable');
			if (name === 'old.example.com' && u.searchParams.get('type') === 'CNAME') {
				return createDohResponse([{ name, type: 5 }], [{ name, type: 5, TTL: 300, data: 'gone.herokuapp.com.' }]);
			}
			if (name !== null) return createDohResponse([{ name, type: 1 }], []);
			return u.pathname === '/llms.txt' ? new Response(DOC, { status: 200 }) : new Response('not found', { status: 404 });
		});

		const { checkLlmsTxt } = await import('../src/tools/check-llms-txt');
		const result = await checkLlmsTxt('example.com');

		expect(result.findings.some((f) => f.severity === 'high')).toBe(true);
		expect(result.notAssessed).toContainEqual({ target: 'flaky.example.com', reason: 'DNS lookup failed; not assessed for takeover' });
		expect(result.partial).toBe(true);
	});
});
