// SPDX-License-Identifier: BUSL-1.1

/**
 * Which servers the address terms of an SPF record let in: `ip4:` and `ip6:` ranges, and `a` and
 * `mx` with a prefix length of zero. Together they can let in every server without a `+all`.
 *
 * Terms are taken as valid: a record with a syntax error is a PermError and is not read here.
 */

import type { DNSQueryFunction } from '../types';
import { isInconclusiveRcode, queryWithRcode } from '../dns-rcode';

export type AddressFamily = '4' | '6';

export interface AddressRange {
	family: AddressFamily;
	first: bigint;
	last: bigint;
}

/** An `a` or `mx` term with a prefix length of zero: every server matches when the name has an address. */
export interface HostTerm {
	mechanism: 'a' | 'mx';
	host: string;
	family: AddressFamily;
}

/** What the lookups said about each {@link HostTerm}, by {@link hostTermKey}. */
export type HostTermMatches = Map<string, 'match' | 'no-match' | 'unread'>;

const FAMILY_BITS: Record<AddressFamily, number> = { '4': 32, '6': 128 };

/** Address lookups for one record. RFC 7208 §4.6.4 allows a receiver ten terms that ask DNS. */
const MAX_ADDRESS_QUERIES = 10;

function ip4Value(address: string): bigint {
	return address.split('.').reduce((value, octet) => (value << 8n) | BigInt(octet), 0n);
}

function ip6Value(address: string): bigint {
	// The URL parser writes every form the same way: hexadecimal groups with at most one `::`.
	const [head, tail] = new URL(`http://[${address}]`).hostname.slice(1, -1).split('::');
	const left = head ? head.split(':') : [];
	const right = tail ? tail.split(':') : [];
	const groups = [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right];
	return groups.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n);
}

/** The whole range that covers every address of one family. */
export function everyAddress(family: AddressFamily): AddressRange {
	return { family, first: 0n, last: (1n << BigInt(FAMILY_BITS[family])) - 1n };
}

/** The addresses an `ip4:` or `ip6:` term matches, or `undefined` for any other term. */
export function addressRange(term: string): AddressRange | undefined {
	const match = term.match(/^[+?~-]?ip([46]):([^/]+)(?:\/(\d+))?$/i);
	if (!match) return undefined;
	const family = match[1] as AddressFamily;
	const bits = FAMILY_BITS[family];
	const hostBits = BigInt(bits - Number(match[3] ?? bits));
	const value = family === '4' ? ip4Value(match[2]) : ip6Value(match[2]);
	const first = (value >> hostBits) << hostBits;
	return { family, first, last: first + (1n << hostBits) - 1n };
}

function coversFamily(ranges: readonly AddressRange[], family: AddressFamily): boolean {
	const sorted = ranges.filter((range) => range.family === family).sort((a, b) => (a.first < b.first ? -1 : a.first > b.first ? 1 : 0));
	let next = 0n;
	for (const { first, last } of sorted) {
		if (first > next) return false;
		if (last >= next) next = last + 1n;
	}
	return next > everyAddress(family).last;
}

/**
 * The family whose every address is in the ranges. One is enough to let any server in: a sender
 * picks whether to connect over IPv4 or IPv6.
 */
export function coveredFamily(ranges: readonly AddressRange[]): AddressFamily | undefined {
	return (['4', '6'] as const).find((family) => coversFamily(ranges, family));
}

/** The {@link HostTerm}s in one term of the record at `recordName`. A name with a macro is per message, so it gives none. */
export function hostTerms(term: string, recordName: string): HostTerm[] {
	const match = term.match(/^\+?(a|mx)(?::([^/]+))?(?:\/(\d+))?(?:\/\/(\d+))?$/i);
	if (!match) return [];
	const [, mechanism, name, prefix4, prefix6] = match;
	const host = (name ?? recordName).replace(/\.$/, '').toLowerCase();
	if (host.includes('%')) return [];
	const families = (['4', '6'] as const).filter((family) => Number((family === '4' ? prefix4 : prefix6) ?? NaN) === 0);
	return families.map((family) => ({ mechanism: mechanism.toLowerCase() as HostTerm['mechanism'], host, family }));
}

export function hostTermKey({ mechanism, host, family }: HostTerm): string {
	return `${mechanism}${family}:${host}`;
}

/** Whether the name of each term has an address of its family. Asks nothing when there is no term. */
export async function readHostTerms(terms: readonly HostTerm[], queryDNS: DNSQueryFunction, timeout: number): Promise<HostTermMatches> {
	let queries = 0;
	/** `undefined` when the lookup was not answered, or was one too many. */
	const ask = async (name: string, type: string): Promise<string[] | undefined> => {
		if (queries >= MAX_ADDRESS_QUERIES) return undefined;
		queries++;
		try {
			const { records, rcode } = await queryWithRcode(queryDNS, name, type, timeout);
			return isInconclusiveRcode(rcode) ? undefined : records;
		} catch {
			return undefined;
		}
	};
	/** `true` when any of the names has an address, `undefined` when none was seen and a lookup was not answered. */
	const anyHasAddress = async (names: readonly string[], family: AddressFamily): Promise<boolean | undefined> => {
		let answered = true;
		for (const name of names) {
			const records = await ask(name, family === '4' ? 'A' : 'AAAA');
			// The answer can also hold the names of a CNAME chain.
			const isAddress = family === '4' ? /^\d+(\.\d+){3}$/ : /^[0-9a-f.]*:[0-9a-f:.]*$/i;
			if (records?.some((record) => isAddress.test(record.trim()))) return true;
			if (records === undefined) answered = false;
		}
		return answered ? false : undefined;
	};
	const mailHosts = async (name: string): Promise<string[] | undefined> =>
		(await ask(name, 'MX'))?.map((record) => record.trim().split(/\s+/).pop()!.replace(/\.$/, '')).filter((host) => host !== '');

	const matches: HostTermMatches = new Map();
	for (const term of terms) {
		const key = hostTermKey(term);
		if (matches.has(key)) continue;
		const names = term.mechanism === 'mx' ? await mailHosts(term.host) : [term.host];
		const found = names && (await anyHasAddress(names, term.family));
		matches.set(key, found === undefined ? 'unread' : found ? 'match' : 'no-match');
	}
	return matches;
}
