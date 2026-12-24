// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, vi } from 'vitest';
import { analyzeKeyStrength } from '../../checks/dkim-analysis';
import { checkDKIM } from '../../checks/check-dkim';
import { WILDCARD_PROBE_SELECTOR, WILDCARD_RETRY_SELECTOR } from '../../checks/dkim-selectors';
import type { DNSQueryFunction } from '../../types';
import generatedKeys from './fixtures/dkim-rsa-public-keys.json';

// Real RSA SubjectPublicKeyInfo base64, generated with openssl.
const REAL_512 =
	'MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBANtwUuPMzIURXcYu/62Q/q8CNmoqMWL+hJeBnDFjurqU28y02wO6fUMQcBs5oHN/32qa9VGDE6BgnABPd0GWDwECAwEAAQ==';
const REAL_2048 =
	'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAscfuKyPiWgOCZZ9swgCi4A96RmZadSQeVBH5UfaRuMs1NNh2Se+wewffsV/2XNNrquxh9eZXW/dVK5wztMX4lFzaSL7XWg5coxxvbe88z2eQT8wkLSFTNSRsc+fFb7xny56IEi2iqfV9BHzL25Eh/prfpqHz8Tm08plQ5UkcNJXNagPXOp2mZBAKyWcdO+0gDVrBRdDZyxjYUxlr6rp0zxGtyotVMCQHWx3JjGxABWkMnkf0+w6oeyWeYyrecZMCR244C/yw1b68POoy5HdaBisbFQwHz8hfBnzkYgjHQiYIRQYxBa3akGFwkwap4dTNfiHj4Q1mWNr7IFFR8iy11wIDAQAB';
// A 2048-bit key truncated in DNS — the real-world failure mode (zerojet.com: single
// truncated RR; aryde.io: key split across 3 separate TXT RRs so only a fragment is read).
// The DER header still declares 2048-bit; only the modulus data is missing.
const TRUNCATED_2048 = REAL_2048.slice(0, 120);

function createMockDNS(records: Record<string, string[]>): DNSQueryFunction {
	return vi.fn(async (domain: string, _type: string) => records[domain] ?? []);
}

describe('analyzeKeyStrength — malformed/truncated RSA keys', () => {
	it('classifies a truncated 2048-bit-header key as malformed, not a weak ~512-bit key', () => {
		const result = analyzeKeyStrength(TRUNCATED_2048, 'rsa');
		expect(result.keyType).toBe('rsa-malformed');
		expect(result.strength).not.toBe('critical');
		expect(result.bits).toBe(2048); // declared size from the DER header
	});

	it('still flags a genuine complete 512-bit RSA key as critical', () => {
		const result = analyzeKeyStrength(REAL_512, 'rsa');
		expect(result).toMatchObject({ bits: 512, strength: 'critical', keyType: 'rsa' });
	});

	it('still treats a genuine complete 2048-bit RSA key as strong', () => {
		const result = analyzeKeyStrength(REAL_2048, 'rsa');
		expect(result).toMatchObject({ bits: 2048, strength: 'info', keyType: 'rsa' });
	});
});

/** base64 <-> bytes without Node built-ins (the package is runtime-agnostic). */
function toBase64(bytes: Uint8Array): string {
	let binary = '';
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary);
}

/** A freshly generated RSA public key's SubjectPublicKeyInfo DER, base64 — never a published key. */
async function generateSpkiBase64(modulusLength: number): Promise<string> {
	const pair = (await crypto.subtle.generateKey(
		{ name: 'RSASSA-PKCS1-v1_5', modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
		true,
		['sign', 'verify'],
	)) as CryptoKeyPair;
	return toBase64(new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer));
}

describe('analyzeKeyStrength — 3072-bit RSA keys (SQ-556)', () => {
	it('reads a complete generated 3072-bit SPKI key as 3072 bits, not 4096', async () => {
		const key = await generateSpkiBase64(3072);
		// The measured shape the header table relies on: fixed DER prefix, fixed length.
		expect(key.startsWith('MIIBojANBgkqhkiG9w0BAQEFAAOCAY8A')).toBe(true);
		expect(key).toHaveLength(564);

		expect(analyzeKeyStrength(key, 'rsa')).toMatchObject({ bits: 3072, strength: 'info', keyType: 'rsa' });
	});

	it('classifies a truncated 3072-bit-header key as malformed with its declared size', async () => {
		const key = await generateSpkiBase64(3072);
		expect(analyzeKeyStrength(key.slice(0, 200), 'rsa')).toMatchObject({ bits: 3072, keyType: 'rsa-malformed' });
	});

	it('the length heuristic (no recognised header) reports 3072 for 3072-bit encodings, still 4096 above', async () => {
		// A 3072-bit key in PKCS#1 RSAPublicKey form: the same generated SPKI with its fixed
		// 24-byte AlgorithmIdentifier + BIT STRING prefix removed. 532 base64 chars, header-less.
		const spki = Uint8Array.from(atob(await generateSpkiBase64(3072)), (c) => c.charCodeAt(0));
		const pkcs1 = toBase64(spki.slice(24));
		expect(pkcs1).toHaveLength(532);

		expect(analyzeKeyStrength(pkcs1, 'rsa')).toMatchObject({ bits: 3072, strength: 'info', keyType: 'rsa' });
		// SPKI-length (~564 chars) body without a recognised header — the reported defect.
		expect(analyzeKeyStrength('A'.repeat(564), 'rsa')).toMatchObject({ bits: 3072, strength: 'info', keyType: 'rsa' });
		// 4096-bit encodings start at 704 chars; the long synthetic fixtures stay 4096.
		expect(analyzeKeyStrength('A'.repeat(600), 'rsa')).toMatchObject({ bits: 4096, strength: 'info', keyType: 'rsa' });
	});
});

// Freshly generated public keys, never published. Each `bits` was confirmed at generation from
// the JWK modulus and Node's `asymmetricKeyDetails`, not from the DER this module reads.
describe('analyzeKeyStrength — exact modulus size of generated RSA keys', () => {
	const strengthOf = (bits: number) => (bits < 1024 ? 'critical' : bits < 2048 ? 'medium' : 'info');
	const encodings = generatedKeys.flatMap(({ bits, exponent, spki, pkcs1 }) => [
		[bits, exponent, 'SPKI', spki] as const,
		[bits, exponent, 'PKCS#1', pkcs1] as const,
	]);

	it.each(encodings)('reads a %i-bit key (exponent %i, %s) exactly', (bits, _exponent, _encoding, key) => {
		expect(analyzeKeyStrength(key, 'rsa')).toEqual({ bits, strength: strengthOf(bits), keyType: 'rsa' });
		expect(analyzeKeyStrength(key.replace(/=+$/, ''), 'rsa-default')).toMatchObject({ bits });
		expect(analyzeKeyStrength(key.replace(/(.{60})/g, '$1 \t'), 'rsa')).toMatchObject({ bits });
	});

	it('reads a 2048-bit key exactly without the usual leading zero byte, or with an extra one', () => {
		const { pkcs1 } = generatedKeys.find((k) => k.bits === 2048)!;
		const der = Uint8Array.from(atob(pkcs1), (c) => c.charCodeAt(0));
		// 30 82 LLLL | 02 82 0101 | 00 <256-byte modulus> | exponent
		const modulusOn = der.slice(9);
		const noZero = toBase64(new Uint8Array([0x30, 0x82, 0x01, 0x09, 0x02, 0x82, 0x01, 0x00, ...modulusOn]));
		const twoZeros = toBase64(new Uint8Array([0x30, 0x82, 0x01, 0x0b, 0x02, 0x82, 0x01, 0x02, 0, 0, ...modulusOn]));
		expect(analyzeKeyStrength(noZero, 'rsa')).toMatchObject({ bits: 2048, strength: 'info' });
		expect(analyzeKeyStrength(twoZeros, 'rsa')).toMatchObject({ bits: 2048, strength: 'info' });
	});

	it.each([
		// The modulus ends five bytes before the key does: 265 of 270 bytes, and 288 of 293.
		['2048-bit PKCS#1', 2048, 'pkcs1', [64, 251, 252, 340, 349, 353], 354, 'info'],
		['2047-bit SPKI', 2047, 'spki', [120, 380, 383], 384, 'medium'],
	] as const)('reads a %s key that ends inside its modulus as truncated', (_name, bits, encoding, cuts, whole, strength) => {
		const key = generatedKeys.find((k) => k.bits === bits)![encoding];
		for (const cut of cuts) {
			expect(analyzeKeyStrength(key.slice(0, cut), 'rsa'), `${cut} characters`).toEqual({
				bits,
				strength: 'high',
				keyType: 'rsa-malformed',
			});
		}
		expect(analyzeKeyStrength(key.slice(0, whole), 'rsa')).toEqual({ bits, strength, keyType: 'rsa' });
	});

	it('keeps the 70% rule for a cut key with a standard header', () => {
		const { spki } = generatedKeys.find((k) => k.bits === 2048)!;
		expect(analyzeKeyStrength(spki.slice(0, 274), 'rsa')).toMatchObject({ keyType: 'rsa-malformed' });
		expect(analyzeKeyStrength(spki.slice(0, 275), 'rsa')).toEqual({ bits: 2048, strength: 'info', keyType: 'rsa' });
	});

	it.each([
		['a modulus longer than the structure around it', [0x30, 0x20, 0x02, 0x82, 0x01, 0x00, 0xff]],
		['an indefinite length', [0x30, 0x80, 0x02, 0x82, 0x01, 0x00, 0xff]],
		['an elliptic-curve key', [0x30, 0x59, 0x30, 0x13, ...Array(19).fill(1), 0x03, 0x42, 0x00, 0x04, 0xff]],
	])('keeps the length estimate for %s', (_name, head) => {
		const key = toBase64(new Uint8Array([...head, ...Array(300 - head.length).fill(0xff)]));
		expect(analyzeKeyStrength(key, 'rsa')).toEqual({ bits: 2048, strength: 'info', keyType: 'rsa' });
	});

	it('reads a very long key record in linear time', () => {
		const { pkcs1 } = generatedKeys.find((k) => k.bits === 2047)!;
		const long = `${pkcs1.slice(0, 64)}${'='.repeat(60_000)}A`;
		const started = performance.now();
		expect(analyzeKeyStrength(long, 'rsa')).toEqual({ bits: 2047, strength: 'medium', keyType: 'rsa' });
		// About 1 ms when linear, and seconds when the time grows with the square of the length.
		expect(performance.now() - started).toBeLessThan(500);
	});
});

describe('checkDKIM — RSA keys just under 2048 bits', () => {
	const record = (bits: number) => `v=DKIM1; k=rsa; p=${generatedKeys.find((k) => k.bits === bits)!.spki}`;

	it.each([
		[1816, 85],
		[2040, 85],
		[2047, 85],
		[2048, 100],
	])('lists a %i-bit key at its real size and scores %i', async (bits, score) => {
		const result = await checkDKIM('example.com', createMockDNS({ 'sel._domainkey.example.com': [record(bits)] }), { selector: 'sel' });
		expect(result.metadata?.dkimKeys).toEqual([{ selector: 'sel', status: 'assessed', keyType: 'rsa', bits }]);
		expect(result.findings.some((f) => f.title === 'Below recommended RSA key: sel' && f.severity === 'medium')).toBe(bits < 2048);
		expect(result.score).toBe(score);
	});
});

describe('checkDKIM — several short RSA keys', () => {
	const spkiOf = (bits: number) => generatedKeys.find((k) => k.bits === bits)!.spki;
	const run = (first: number, second: number) =>
		checkDKIM(
			'example.com',
			createMockDNS({
				'selector1._domainkey.example.com': [`v=DKIM1; k=rsa; p=${spkiOf(first)}`],
				'selector2._domainkey.example.com': [`v=DKIM1; k=rsa; p=${spkiOf(second)}`],
			}),
		);

	it.each([
		[2044, 2046, 85],
		[1020, 1022, 60],
		[1152, 1536, 85],
		[1024, 1024, 85],
		[1024, 2048, 85],
	])('%i and %i bits score %i, as one such key does, in either order', async (small, large, score) => {
		for (const result of [await run(small, large), await run(large, small)]) {
			expect(result.score).toBe(score);
			const keyFindings = result.findings.filter((f) => / RSA key: /.test(f.title));
			expect(keyFindings.map((f) => f.metadata?.estimatedBits)).toEqual([small]);
			// The size left out of the findings is still in the inventory.
			expect((result.metadata?.dkimKeys as Array<{ bits: number }>).map((k) => k.bits).sort()).toEqual([small, large].sort());
		}
	});

	it('says that similar keys were grouped, not that they were identical', async () => {
		const note = (await run(2044, 2046)).findings.find((f) => f.title === 'Similar DKIM key-strength findings consolidated')!;
		expect(note.detail).toContain('smallest key');
		expect(note.detail).not.toMatch(/identical|duplicate/);
	});

	it('counts two short keys once beside a wildcard revocation record', async () => {
		const keys: Record<string, string[]> = {
			'selector1._domainkey.example.com': [`v=DKIM1; k=rsa; p=${spkiOf(2044)}`],
			'selector2._domainkey.example.com': [`v=DKIM1; k=rsa; p=${spkiOf(2046)}`],
		};
		const result = await checkDKIM('example.com', async (name, type) => (type === 'TXT' ? (keys[name] ?? ['v=DKIM1; p=']) : []));
		expect(result.findings.map((f) => [f.severity, f.title])).toEqual([
			['medium', 'Below recommended RSA key: selector1'],
			['info', 'Wildcard DKIM revocation record'],
			['info', 'Similar DKIM key-strength findings consolidated'],
		]);
		expect((result.metadata?.dkimKeys as Array<{ bits: number }>).map((k) => k.bits)).toEqual([2044, 2046]);
		expect(result.score).toBe(85);
	});
});

describe('checkDKIM — a short RSA key beside a failed lookup', () => {
	const record = (bits: number) => `v=DKIM1; k=rsa; p=${generatedKeys.find((k) => k.bits === bits)!.spki}`;
	/** `selector1` publishes the key, names in `failed` never answer, and every other name answers `rest`. */
	const run = (bits: number, failed: string[], rest: string[]) =>
		checkDKIM('example.com', async (name, type) => {
			const label = name.split('.')[0];
			if (type !== 'TXT') return [];
			if (failed.includes(label)) throw new Error('timeout');
			return label === 'selector1' ? [record(bits)] : rest;
		});

	it('keeps the short-key finding and names the selector that was not read', async () => {
		const result = await run(2047, ['selector2'], []);
		expect(result.findings.map((f) => [f.severity, f.title])).toEqual([
			['medium', 'Below recommended RSA key: selector1'],
			['info', 'Some DKIM selectors could not be looked up'],
		]);
		expect(result.findings[1].metadata?.selectorsUnmeasured).toEqual(['selector2']);
		expect(result).toMatchObject({ score: 85, partial: true });
		expect(result.checkStatus).not.toBe('error');
	});

	it('scores a 2047-bit key when the wildcard record could not be read, and does not assess a 2048-bit one', async () => {
		const wildcardNames = [WILDCARD_PROBE_SELECTOR, WILDCARD_RETRY_SELECTOR];
		const short = await run(2047, wildcardNames, ['v=DKIM1; p=']);
		expect(short.findings.map((f) => [f.severity, f.title])).toEqual([
			['medium', 'Below recommended RSA key: selector1'],
			['info', 'Wildcard DKIM record could not be read'],
		]);
		expect(short).toMatchObject({ score: 85, partial: true });
		expect(short.checkStatus).not.toBe('error');
		expect(await run(2048, wildcardNames, ['v=DKIM1; p='])).toMatchObject({ checkStatus: 'error', partial: true });
	});
});

describe('checkDKIM — an RSA key that declares an impossible size', () => {
	it.each([
		['34359738240 bits', [0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02, 0x84, 0xff, 0xff, 0xff, 0xe0, 0xff]],
		['16392 bits', [0x30, 0x82, 0x08, 0x0c, 0x02, 0x82, 0x08, 0x02, 0x00, 0xff]],
	])('reports %s as unreadable and never prints the size', async (_name, head) => {
		const key = toBase64(new Uint8Array([...head, ...Array(300).fill(0xff)]));
		const result = await checkDKIM('example.com', createMockDNS({ 'sel._domainkey.example.com': [`v=DKIM1; k=rsa; p=${key}`] }), {
			selector: 'sel',
		});
		const finding = result.findings.find((f) => f.title === 'Malformed DKIM key: sel')!;
		expect(finding.severity).toBe('high');
		expect(finding.detail).toContain('could not be read');
		expect(finding.detail).not.toMatch(/\d{4,}/);
		expect(finding.metadata).not.toHaveProperty('estimatedBits');
		expect(result.metadata?.dkimKeys).toEqual([{ selector: 'sel', status: 'not-assessed', reason: 'unparseable-key' }]);
	});

	it('still reads a 16384-bit modulus', () => {
		const key = toBase64(new Uint8Array([0x30, 0x82, 0x08, 0x0a, 0x02, 0x82, 0x08, 0x01, 0x00, ...Array(2048).fill(0xff), 2, 3, 1, 0, 1]));
		expect(analyzeKeyStrength(key, 'rsa')).toEqual({ bits: 16384, strength: 'info', keyType: 'rsa' });
	});
});

describe('checkDKIM — truncated key does not produce a false weak-key critical', () => {
	it('reports a malformed/truncated finding instead of "Weak RSA key (~512 bits)"', async () => {
		const queryDNS = createMockDNS({
			'google._domainkey.example.com': [`v=DKIM1; k=rsa; p=${TRUNCATED_2048}`],
		});
		const result = await checkDKIM('example.com', queryDNS);

		const weakCritical = result.findings.find((f) => /weak rsa key/i.test(f.title) && f.severity === 'critical');
		expect(weakCritical).toBeUndefined();

		const malformed = result.findings.find((f) => /malformed/i.test(f.title));
		expect(malformed).toBeDefined();
		expect(malformed?.severity).toBe('high');
	});
});

describe('DKIM RFC 8301 severity and score calibration (#902)', () => {
	const key1024 = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCB' + 'A'.repeat(186);
	it.each([
		['2048', REAL_2048, 100],
		['1024', key1024, 85],
		['512', REAL_512, 60],
		['truncated', TRUNCATED_2048, 75],
		['revoked', '', 75],
	] as const)('%s key has the calibrated category score', async (_kind, key, score) => {
		const result = await checkDKIM('example.com', createMockDNS({ 'sel._domainkey.example.com': [`v=DKIM1; k=rsa; p=${key}`] }), {
			selector: 'sel',
		});
		expect(result.score).toBe(score);
	});
	it('offers provider-aware advice for a TXT-hosted 1024-bit key without claiming provider ownership', async () => {
		const result = await checkDKIM('example.com', createMockDNS({ 'resend._domainkey.example.com': [`v=DKIM1; k=rsa; p=${key1024}`] }), {
			selector: 'resend',
		});
		const finding = result.findings.find((f) => f.metadata?.estimatedBits === 1024)!;
		expect(finding.severity).toBe('medium');
		expect(finding.detail).toContain('RFC 8301');
		expect(finding.detail).toContain('if your mail provider');
		expect(finding.metadata?.delegatedTo).toBeUndefined();
	});
});
