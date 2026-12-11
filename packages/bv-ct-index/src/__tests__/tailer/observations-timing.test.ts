// SPDX-License-Identifier: BUSL-1.1
/** observeCert's timing fields: `loggedAt` (epoch seconds of the log entry) and `apexCount` (apexes on the certificate). */

import { describe, expect, it } from 'vitest';
import { MAX_SIBLING_APEXES, newObservationSet, observeCert } from '../../tailer/observations';
import type { CertFacts } from '../../tailer/x509';

const NOT_BEFORE = 1792195200;

function certOf(names: string[]): CertFacts {
	return {
		names,
		notBefore: NOT_BEFORE,
		notAfter: 1800057599,
		issuer: 'Test CA',
		serial: 'abcd',
		sigAlg: 'sha256WithRSAEncryption',
		keyType: 'rsa',
		keyBits: 2048,
	};
}

function observe(names: string[], loggedAtMs?: number) {
	const set = newObservationSet();
	observeCert(certOf(names), set, { badNames: 0, noApex: 0 }, false, loggedAtMs);
	return set;
}

describe('observeCert loggedAt', () => {
	it('sets loggedAt to the floored epoch seconds of the millisecond timestamp on every name row', () => {
		const set = observe(['example.com', 'www.example.com', '*.example.org'], 1792300000999);
		expect(set.names.size).toBe(3);
		for (const row of set.names.values()) expect(row.loggedAt).toBe(1792300000);
	});

	it('leaves loggedAt undefined when no timestamp is given, never 0 and never notBefore', () => {
		const set = observe(['example.com', 'www.example.com']);
		for (const row of set.names.values()) {
			expect(row.loggedAt).toBeUndefined();
			expect('loggedAt' in row).toBe(false);
			expect(row.firstSeen).toBe(NOT_BEFORE);
		}
	});

	it('keeps a legitimate zero timestamp as 0 seconds rather than dropping it', () => {
		const set = observe(['example.com'], 0);
		expect([...set.names.values()][0]?.loggedAt).toBe(0);
	});
});

describe('observeCert lastIssued', () => {
	const observeLast = (names: string[], notBefore: number, into = newObservationSet()) => {
		observeCert({ ...certOf(names), notBefore }, into, { badNames: 0, noApex: 0 }, false, undefined, true);
		return into;
	};

	it('sets lastIssued to the certificate notBefore on every name row when asked to', () => {
		for (const row of observeLast(['example.com', 'www.example.com'], NOT_BEFORE).names.values()) {
			expect(row.firstSeen).toBe(NOT_BEFORE);
			expect(row.lastIssued).toBe(NOT_BEFORE);
		}
	});

	it('sets no lastIssued at all by default (the LAST_ISSUED switch off)', () => {
		for (const row of observe(['example.com', 'www.example.com']).names.values()) expect('lastIssued' in row).toBe(false);
	});

	it('folds two certificates for one name with different issue dates into one row: first the earlier, latest the later', () => {
		const reissued = NOT_BEFORE + 5 * 86_400;
		for (const order of [
			[NOT_BEFORE, reissued],
			[reissued, NOT_BEFORE],
		]) {
			const set = newObservationSet();
			for (const notBefore of order) observeLast(['example.com'], notBefore, set);
			expect(set.names.size).toBe(1);
			const [row] = [...set.names.values()];
			expect(row!.firstSeen).toBe(NOT_BEFORE);
			expect(row!.lastIssued).toBe(reissued);
		}
	});
});

describe('observeCert apexCount', () => {
	it('sets apexCount 2 on both rows of a two-apex certificate', () => {
		const set = observe(['example.com', 'www.example.com', 'example.org']);
		expect(set.siblings.size).toBe(2);
		for (const row of set.siblings.values()) expect(row.apexCount).toBe(2);
	});

	it('sets apexCount to the certificate apex count at the MAX_SIBLING_APEXES boundary', () => {
		const names = Array.from({ length: MAX_SIBLING_APEXES }, (_, i) => `site${i}.com`);
		const set = observe(names);
		expect(set.siblings.size).toBe(MAX_SIBLING_APEXES * (MAX_SIBLING_APEXES - 1));
		for (const row of set.siblings.values()) expect(row.apexCount).toBe(MAX_SIBLING_APEXES);
	});

	it('emits no sibling rows one apex past the cap', () => {
		const names = Array.from({ length: MAX_SIBLING_APEXES + 1 }, (_, i) => `site${i}.com`);
		expect(observe(names).siblings.size).toBe(0);
	});
});
