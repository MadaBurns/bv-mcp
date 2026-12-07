// SPDX-License-Identifier: BUSL-1.1
/**
 * The Worker's fetch handler end to end: the real reader (createReader) over runs written by the real indexer
 * in miniflare D1/R2, behind the bearer key.
 */

import { beforeEach, describe, expect, it } from 'vitest';
import worker from '../index';
import { T, T_S, applyCatalog, ingest, obs, sib, testEnv, withFault } from './indexer-harness';

/** Response-body shape the assertions read; fields are optional because each route returns a subset. */
interface ApiBody {
	domain?: string;
	subdomains?: string[];
	names?: string[];
	entries?: Array<Record<string, unknown>>;
	issuer?: string | null;
	error?: string;
	cursor?: string | null;
	truncated?: boolean;
	coverage: { source?: string; historyWindow?: string; truncated?: boolean; indexStartedAt?: string | null; freshThrough?: string | null };
}

/** /correlate's own body (api/correlate.ts); each signal is a status object, never a boolean. */
interface CorrelateBody {
	subject?: { domain: string; apex: string | null; names: number; truncated: boolean; certificateDetails: boolean };
	candidates?: Array<{
		domain: string;
		sharedCertificate: { status: string; serials: string[]; reason?: string };
		siblingLink: { status: string };
		coIssuance: { status: string; nearestSeconds: number | null; withinWindow: boolean };
		sharedIssuers: string[];
	}>;
	truncated?: boolean;
}

beforeEach(applyCatalog);

const authed = (path: string) =>
	new Request<unknown, IncomingRequestCfProperties>(`https://bv-ct-index${path}`, { headers: { authorization: 'Bearer test-key' } });

describe('bv-ct-index query API over the real reader', () => {
	it('answers /enumerate, /sans and /cert-meta from indexed observations, govt.nz included', async () => {
		const env = testEnv();
		await ingest(
			env,
			T,
			[
				obs('dia.govt.nz', { issuer: 'R11' }),
				obs('www.dia.govt.nz', { issuer: 'R10' }),
				obs('health.govt.nz', { issuer: 'E6' }),
				obs('example.com', { issuer: 'Old CA', notAfter: Math.floor(T / 1000) + 5 * 86_400 }),
				obs('api.example.com'),
			],
			[sib('example.com', 'example.org')],
		);
		// A later observation of example.com with a larger notAfter wins the issuer.
		await ingest(env, T + 1000, [obs('example.com', { issuer: 'New CA', notAfter: Math.floor(T / 1000) + 90 * 86_400 })]);

		const suffix = await (await worker.fetch(authed('/enumerate?domain=govt.nz'), env)).json<ApiBody>();
		expect(suffix.subdomains).toEqual(['dia.govt.nz', 'www.dia.govt.nz', 'health.govt.nz']);
		expect(suffix.coverage).toMatchObject({ source: 'bv-ct-index', historyWindow: 'forward-from', truncated: false });
		expect(typeof suffix.coverage.indexStartedAt).toBe('string');
		expect(typeof suffix.coverage.freshThrough).toBe('string');

		const siblings = await (await worker.fetch(authed('/sans?domain=www.example.com'), env)).json<ApiBody>();
		expect(siblings.names).toEqual(['example.org']);

		const meta = await (await worker.fetch(authed('/cert-meta?domain=example.com'), env)).json<ApiBody>();
		expect(meta.issuer).toBe('New CA');
	});

	it('correlates two domains from indexed runs: shared serial, sibling row and issuance gap', async () => {
		const env = testEnv();
		const serial = '055bf4de24ff381e55aa9eef77d338c94f9e';
		const issuedAt = T_S - 10 * 86_400;
		const certDetails = { notBefore: issuedAt, serial, keyType: 'ec' as const, keyBits: 256, sigAlg: 'ecdsa-with-SHA384', sanCount: 4 };
		await ingest(
			env,
			T,
			[
				obs('shop.example', { details: certDetails, firstSeen: issuedAt }),
				obs('blog.example', { details: certDetails, firstSeen: issuedAt + 3 }),
				// A third domain on its own certificate, issued far from the pair: the control for every signal.
				// Its issuer differs, so its notBefore is on another CA's clock and co-issuance cannot be measured.
				obs('unrelated.example', { firstSeen: issuedAt - 40 * 86_400, issuer: 'Other CA' }),
				// The same control on the SUBJECT's own CA: one clock, so a far-apart miss is still measurable.
				// Without this row the suite could not show that 'absent' is reachable at all.
				obs('samecapart.example', { firstSeen: issuedAt - 40 * 86_400 }),
			],
			[sib('shop.example', 'blog.example')],
		);

		const body = await (
			await worker.fetch(authed('/correlate?domain=shop.example&against=blog.example,unrelated.example,samecapart.example'), env)
		).json<CorrelateBody>();
		expect(body.subject).toMatchObject({ domain: 'shop.example', apex: 'shop.example', names: 1, certificateDetails: true });

		const linked = body.candidates?.[0];
		expect(linked?.domain).toBe('blog.example');
		expect(linked?.sharedCertificate).toEqual({ status: 'observed', serials: [serial] });
		expect(linked?.siblingLink.status).toBe('observed');
		expect(linked?.coIssuance).toMatchObject({ status: 'observed', nearestSeconds: 3, withinWindow: true });
		expect(linked?.sharedIssuers).toEqual(['R11']);

		// The cross-CA control: negative where it can be measured, and OPEN on co-issuance rather than negative.
		// These rows carry no loggedAt, so the only clock left is notBefore, and the two sides are on different
		// CAs' clocks -- so the honest answer is that the question cannot be settled, not that there is no link.
		const control = body.candidates?.[1];
		expect(control?.domain).toBe('unrelated.example');
		expect(control?.sharedCertificate.status).toBe('not-assessed'); // it carries no details at all
		expect(control?.sharedCertificate.reason).toBe('no-certificate-details');
		expect(control?.siblingLink.status).toBe('absent');
		expect(control?.coIssuance).toMatchObject({
			status: 'not-assessed',
			reason: 'issuance-clocks-not-comparable',
			basis: null,
			nearestSeconds: null,
		});
		expect(control?.sharedIssuers).toEqual([]);

		// The same-CA control, 40 days apart on ONE clock: a measured negative, with the basis named.
		const sameCa = body.candidates?.[2];
		expect(sameCa?.domain).toBe('samecapart.example');
		expect(sameCa?.coIssuance).toMatchObject({
			status: 'absent',
			basis: 'not-before-same-issuer',
			nearestSeconds: 40 * 86_400,
			withinWindow: false,
		});
		expect(body.truncated).toBe(false);
	});

	it('answers 503 (not an empty 200) when R2 faults while serving /enumerate', async () => {
		const seeded = testEnv();
		await ingest(seeded, T, [obs('example.com')]);
		const faulty = testEnv({
			INDEX: withFault(seeded.INDEX, 'get', () => Promise.reject(new Error('R2 unavailable'))),
		});
		const response = await worker.fetch(authed('/enumerate?domain=example.com'), faulty);
		expect(response.status).toBe(503);
		expect(await response.json()).toEqual({ error: 'ct_index_unavailable' });
	});

	it('answers 503 index_not_ready before anything was indexed', async () => {
		const response = await worker.fetch(authed('/enumerate?domain=example.com'), testEnv());
		expect(response.status).toBe(503);
		expect(await response.json()).toEqual({ error: 'index_not_ready' });
	});

	it('answers 401 without the key, and keeps /health open', async () => {
		const env = testEnv();
		expect((await worker.fetch(new Request('https://bv-ct-index/enumerate?domain=example.com'), env)).status).toBe(401);
		expect((await worker.fetch(new Request('https://bv-ct-index/health'), env)).status).toBe(200);
		expect((await worker.fetch(authed('/enumerate?domain=bad%20name'), env)).status).toBe(400);
	});
});
