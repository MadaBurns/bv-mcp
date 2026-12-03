// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, vi } from 'vitest';
import { checkDKIM } from '../../checks/check-dkim';
import type { DNSQueryFunction } from '../../types';
import baseline from './fixtures/dkim-pre-inventory-baseline.json';

// Real RSA SubjectPublicKeyInfo base64 (2048-bit), generated with openssl.
const REAL_2048 =
	'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAscfuKyPiWgOCZZ9swgCi4A96RmZadSQeVBH5UfaRuMs1NNh2Se+wewffsV/2XNNrquxh9eZXW/dVK5wztMX4lFzaSL7XWg5coxxvbe88z2eQT8wkLSFTNSRsc+fFb7xny56IEi2iqfV9BHzL25Eh/prfpqHz8Tm08plQ5UkcNJXNagPXOp2mZBAKyWcdO+0gDVrBRdDZyxjYUxlr6rp0zxGtyotVMCQHWx3JjGxABWkMnkf0+w6oeyWeYyrecZMCR244C/yw1b68POoy5HdaBisbFQwHz8hfBnzkYgjHQiYIRQYxBa3akGFwkwap4dTNfiHj4Q1mWNr7IFFR8iy11wIDAQAB';
const KEY_1024 = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCB' + 'A'.repeat(186);
const TRUNCATED_2048 = REAL_2048.slice(0, 120);
// 32 raw bytes in base64 (an Ed25519 public key has this shape).
const ED25519 = 'A'.repeat(43) + '=';

function mockDNS(records: Record<string, string[]>): DNSQueryFunction {
	return vi.fn(async (domain: string) => records[domain] ?? []);
}

async function run(txt: string, selector = 'sel') {
	return checkDKIM('example.com', mockDNS({ [`${selector}._domainkey.example.com`]: [txt] }), { selector });
}

describe('checkDKIM — key inventory metadata', () => {
	it('reports type rsa and size 2048 for a healthy 2048-bit RSA selector', async () => {
		const result = await run(`v=DKIM1; k=rsa; p=${REAL_2048}`);
		expect(result.metadata?.dkimKeys).toEqual([{ selector: 'sel', status: 'assessed', keyType: 'rsa', bits: 2048 }]);
	});

	it('reports 1024-bit RSA, Ed25519 and a record with no k= tag', async () => {
		expect((await run(`v=DKIM1; k=rsa; p=${KEY_1024}`)).metadata?.dkimKeys).toEqual([
			{ selector: 'sel', status: 'assessed', keyType: 'rsa', bits: 1024 },
		]);
		expect((await run(`v=DKIM1; k=ed25519; p=${ED25519}`)).metadata?.dkimKeys).toEqual([
			{ selector: 'sel', status: 'assessed', keyType: 'ed25519', bits: 256 },
		]);
		// RFC 6376 §3.6.1: k= defaults to rsa.
		expect((await run(`v=DKIM1; p=${REAL_2048}`)).metadata?.dkimKeys).toEqual([
			{ selector: 'sel', status: 'assessed', keyType: 'rsa', bits: 2048 },
		]);
	});

	it('gives a distinct not-assessed value, never a size, when the key cannot be measured', async () => {
		const reasons: Array<[string, string]> = [
			['v=DKIM1; k=rsa; p=', 'revoked'],
			['v=DKIM1; k=rsa', 'no-key-material'],
			[`v=DKIM1; k=rsa; p=${TRUNCATED_2048}`, 'truncated-key'],
			[`v=DKIM1; k=dsa; p=${REAL_2048}`, 'unknown-key-type'],
			['v=DKIM1; p=AAAA', 'unparseable-key'],
		];
		for (const [txt, reason] of reasons) {
			const keys = (await run(txt)).metadata?.dkimKeys as Array<Record<string, unknown>>;
			expect(keys, txt).toEqual([{ selector: 'sel', status: 'not-assessed', reason }]);
			expect(keys[0]).not.toHaveProperty('bits');
		}
	});

	it('lists every selector found, one entry per key record', async () => {
		const queryDNS = mockDNS({
			'google._domainkey.example.com': [`v=DKIM1; k=rsa; p=${REAL_2048}`],
			'selector1._domainkey.example.com': [`v=DKIM1; k=rsa; p=${KEY_1024}`],
		});
		const result = await checkDKIM('example.com', queryDNS);
		expect(result.metadata?.dkimKeys).toEqual(
			expect.arrayContaining([
				{ selector: 'google', status: 'assessed', keyType: 'rsa', bits: 2048 },
				{ selector: 'selector1', status: 'assessed', keyType: 'rsa', bits: 1024 },
			]),
		);
		expect(result.metadata?.dkimKeys).toHaveLength(2);
	});

	it('adds no metadata when no key record was found', async () => {
		const result = await checkDKIM('example.com', mockDNS({}), { selector: 'sel' });
		expect(result.metadata).toBeUndefined();
	});
});

describe('checkDKIM — score, findings and status are unchanged by the inventory', () => {
	// The fixture was captured from the check BEFORE the inventory existed (same inputs,
	// selector `sel`): score, passed, controlPresent and every finding's severity, title,
	// detail and metadata. `${NAME}` placeholders stand for the key constants above.
	const keys: Record<string, string> = { REAL_2048, KEY_1024, ED25519 };
	const fill = (txt: string) => txt.replace(/\$\{(\w+)\}/g, (_m, k: string) => keys[k]);

	it.each(baseline.map((b) => [b.name, b] as const))('%s', async (_name, b) => {
		const result = await run(fill(b.txt));
		expect(result.score).toBe(b.score);
		expect(result.passed).toBe(b.passed);
		expect(result.controlPresent).toBe(b.controlPresent);
		expect(result.checkStatus).toBeUndefined();
		expect(result.findings.map((f) => ({ severity: f.severity, title: f.title, detail: f.detail, metadata: f.metadata }))).toEqual(
			b.findings,
		);
	});
});
