// SPDX-License-Identifier: BUSL-1.1

/** Synthetic DNSKEY records and the DS records that match them (RFC 4034 §5.1.4 and appendix B). */

const ALGORITHM_NUMBERS: Record<string, number> = { RSASHA256: 8, ECDSAP256SHA256: 13 };
const HASHES: Record<number, string> = { 1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384' };

export function dnskeyRecord(algorithm = '13', flags = 257, seed = 'synthetic-key'): string {
	return `${flags} 3 ${algorithm} ${btoa(seed)}`;
}

/** The DS record the parent of `zone` publishes for `dnskey`. */
export async function dsRecord(zone: string, dnskey: string, digestType = 2): Promise<string> {
	const [flags, protocol, algorithm, pubkey] = dnskey.split(' ');
	const number = ALGORITHM_NUMBERS[algorithm] ?? Number(algorithm);
	const rdata = [Number(flags) >> 8, Number(flags) & 0xff, Number(protocol), number, ...Array.from(atob(pubkey), (c) => c.charCodeAt(0))];
	let sum = rdata.reduce((total, byte, i) => total + (i % 2 ? byte : byte * 256), 0);
	sum = (sum + Math.floor(sum / 65536)) % 65536;
	const owner = zone.split('.').flatMap((label) => [label.length, ...new TextEncoder().encode(label)]);
	const digest = await crypto.subtle.digest(HASHES[digestType], new Uint8Array([...owner, 0, ...rdata]));
	const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
	return `${sum} ${algorithm} ${digestType} ${hex.toUpperCase()}`;
}
