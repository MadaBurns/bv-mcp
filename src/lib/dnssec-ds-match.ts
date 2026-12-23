// SPDX-License-Identifier: BUSL-1.1

/**
 * Does a parent DS record point at a key the child zone publishes?
 * Key tag (RFC 4034 appendix B) and digest (RFC 4034 §5.1.4) comparison only;
 * no RRSIG verification.
 */

export interface DsFields {
	keyTag: number;
	algorithm: number;
	digestType: number;
	digest: string;
}

export interface DnskeyFields {
	flags: number;
	protocol: number;
	algorithm: number;
	/** Base64 public key. */
	pubkey: string;
}

/** DS digest types the Workers runtime can compute. */
const DIGEST_HASHES: Record<number, string> = { 1: 'SHA-1', 2: 'SHA-256', 4: 'SHA-384' };

/** RDATA of a DNSKEY record, or null when the key is not valid base64. */
function dnskeyRdata(key: DnskeyFields): Uint8Array | null {
	try {
		const pubkey = Uint8Array.from(atob(key.pubkey), (c) => c.charCodeAt(0));
		return new Uint8Array([key.flags >> 8, key.flags & 0xff, key.protocol, key.algorithm, ...pubkey]);
	} catch {
		return null;
	}
}

function computeKeyTag(rdata: Uint8Array): number {
	let sum = 0;
	for (let i = 0; i < rdata.length; i++) sum += i & 1 ? rdata[i] : rdata[i] << 8;
	return (sum + ((sum >> 16) & 0xffff)) & 0xffff;
}

/** Owner name in canonical (lowercase) wire format. */
function wireName(zone: string): number[] {
	const labels = zone.toLowerCase().split('.').filter(Boolean);
	return [...labels.flatMap((label) => [label.length, ...new TextEncoder().encode(label)]), 0];
}

async function digestMatches(zone: string, ds: DsFields, rdata: Uint8Array): Promise<boolean> {
	const hash = DIGEST_HASHES[ds.digestType];
	// A digest type we cannot compute: the key tag and algorithm are all there is to compare.
	if (!hash) return true;
	const digest = new Uint8Array(await crypto.subtle.digest(hash, new Uint8Array([...wireName(zone), ...rdata])));
	return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('') === ds.digest.toLowerCase();
}

/** True when at least one DS record matches at least one DNSKEY of the zone. */
export async function anyDsMatchesDnskey(zone: string, dsRecords: DsFields[], dnskeys: DnskeyFields[]): Promise<boolean> {
	for (const key of dnskeys) {
		const rdata = dnskeyRdata(key);
		if (!rdata) continue;
		const keyTag = computeKeyTag(rdata);
		for (const ds of dsRecords) {
			if (ds.keyTag === keyTag && ds.algorithm === key.algorithm && (await digestMatches(zone, ds, rdata))) return true;
		}
	}
	return false;
}
