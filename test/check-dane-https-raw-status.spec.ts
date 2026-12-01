// SPDX-License-Identifier: BUSL-1.1

/**
 * The DANE-HTTPS wrapper hands the package a raw resolver. That resolver must keep the DNS
 * response code (`Status`) alongside `AD` and `Answer`: an empty answer set means "no such
 * record" only under NOERROR or NXDOMAIN, and the package can tell those apart from a
 * SERVFAIL/REFUSED (HTTP 200, same empty set) only through `Status`.
 *
 * Uses a hoisted vi.mock to capture the options the wrapper passes to `checkDANEHTTPS`,
 * because the Workers pool caches module namespaces.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import type { RawDNSQueryFunction } from '@blackveil/dns-checks';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

const mockCheckDANEHTTPS = vi.fn();

vi.mock('@blackveil/dns-checks', async (importOriginal) => {
	const orig = await importOriginal<typeof import('@blackveil/dns-checks')>();
	return {
		...orig,
		checkDANEHTTPS: (...args: unknown[]) => mockCheckDANEHTTPS(...args),
	};
});

afterEach(() => {
	restore();
	mockCheckDANEHTTPS.mockReset();
});

async function capturedRawQueryDNS(): Promise<RawDNSQueryFunction> {
	mockCheckDANEHTTPS.mockResolvedValue({ category: 'dane_https', score: 100, passed: true, findings: [] });
	const { checkDaneHttps } = await import('../src/tools/check-dane-https');
	await checkDaneHttps('example.com');
	const options = mockCheckDANEHTTPS.mock.calls[0][2] as { rawQueryDNS: RawDNSQueryFunction };
	return options.rawQueryDNS;
}

describe('checkDaneHttps raw resolver', () => {
	it('passes an NXDOMAIN response code through to the package', async () => {
		globalThis.fetch = vi
			.fn()
			.mockImplementation(() => Promise.resolve(createDohResponse([{ name: 'example.com', type: 1 }], [], { status: 3 })));

		const rawQueryDNS = await capturedRawQueryDNS();
		const resp = await rawQueryDNS('example.com', 'A', true);

		expect(resp.Status).toBe(3);
		expect(resp.Answer).toEqual([]);
	});

	it('passes a NOERROR response code through with the AD flag and answers', async () => {
		globalThis.fetch = vi
			.fn()
			.mockImplementation(() =>
				Promise.resolve(
					createDohResponse([{ name: 'example.com', type: 1 }], [{ name: 'example.com', type: 1, TTL: 300, data: '192.0.2.1' }], {
						status: 0,
						ad: true,
					}),
				),
			);

		const rawQueryDNS = await capturedRawQueryDNS();
		const resp = await rawQueryDNS('example.com', 'A', true);

		expect(resp.Status).toBe(0);
		expect(resp.AD).toBe(true);
		expect(resp.Answer?.map((a) => a.data)).toEqual(['192.0.2.1']);
	});
});
