// SPDX-License-Identifier: BUSL-1.1

import { isInconclusiveRcode } from '@blackveil/dns-checks';
import { queryDns } from './dns-transport';
import { RecordType, type DohResponse, type QueryDnsOptions, type RecordTypeName } from './dns-types';
import { CaaRecordSchema, TlsaRecordSchema } from '../schemas/dns';

/** Parsed CAA record with flags, tag, and value */
export interface CaaRecord {
	flags: number;
	tag: string;
	value: string;
}

/** Parsed PTR record hostname */
export interface PtrRecord {
	hostname: string;
}

/** Parsed SRV record with priority, weight, port, and target */
export interface SrvRecord {
	priority: number;
	weight: number;
	port: number;
	target: string;
}

/** Parsed TLSA record with usage, selector, matching type, and certificate data */
export interface TlsaRecord {
	usage: number;
	selector: number;
	matchingType: number;
	certData: string;
}

/**
 * An answer projection that keeps the DoH response code alongside the data strings.
 *
 * `queryDnsRecords`' `string[]` ERASES the difference between NOERROR-with-no-answers
 * ("this name publishes no such record" — a measurement) and SERVFAIL/REFUSED ("the
 * resolver could not answer" — no measurement at all). A DoH endpoint returns HTTP 200
 * for both, so nothing throws, and a check reading only the strings files a confident
 * absence for a control it never observed.
 */
export interface DnsRecordsOutcome {
	/** Answer `data` strings of the requested type — identical to `queryDnsRecords`' return. */
	records: string[];
	/** The DoH `Status` field: the RFC 1035 §4.1.1 response code the records came from. */
	rcode: number;
	/**
	 * `true` when `rcode` means the resolver never concluded (SERVFAIL, REFUSED, …), so an
	 * empty `records` array is NOT evidence of absence and the caller must abstain rather
	 * than record a missing control. NOERROR and NXDOMAIN are conclusions — see
	 * `isInconclusiveRcode` in `@blackveil/dns-checks`, the single rule both sides share.
	 */
	inconclusive: boolean;
}

function projectRecords(resp: DohResponse, type: RecordTypeName): DnsRecordsOutcome {
	return {
		records: (resp.Answer ?? []).filter((answer) => answer.type === RecordType[type]).map((answer) => answer.data),
		rcode: resp.Status,
		inconclusive: isInconclusiveRcode(resp.Status),
	};
}

/**
 * Query DNS and return just the answer data strings.
 * Returns an empty array if no answers are found.
 *
 * ⚠️ A SERVFAIL/REFUSED is indistinguishable from "no such record" in this return shape.
 * A caller that draws a conclusion from an EMPTY result must use
 * {@link queryDnsRecordsWithRcode} instead.
 */
export async function queryDnsRecords(domain: string, type: RecordTypeName, opts?: QueryDnsOptions): Promise<string[]> {
	return (await queryDnsRecordsWithRcode(domain, type, opts)).records;
}

/**
 * Query DNS and return the answer data strings TOGETHER with the response code, so a
 * caller can tell a measured absence from a probe that never concluded.
 *
 * Same query, same cost and same options as {@link queryDnsRecords} — it is the identical
 * lookup with the rcode kept instead of discarded, so switching a call site over costs
 * nothing and needs no second probe.
 */
export async function queryDnsRecordsWithRcode(domain: string, type: RecordTypeName, opts?: QueryDnsOptions): Promise<DnsRecordsOutcome> {
	const resp = await queryDns(domain, type, false, opts);
	return projectRecords(resp, type);
}

/**
 * Query TXT records, concatenate multi-string values, and unescape DNS
 * presentation-format backslash sequences.
 *
 * Cloudflare DoH returns TXT data with surrounding quotes and multiple
 * strings separated by `" "`.  Per RFC 7208 §3.3, multi-string TXT records
 * MUST be concatenated without adding spaces.  Some nameservers also emit
 * RFC 1035 §5.1 backslash escapes (e.g. `\;` for a literal semicolon);
 * we unescape both `\X` (single-char) and `\DDD` (decimal octet) forms.
 */
export async function queryTxtRecords(domain: string, opts?: QueryDnsOptions): Promise<string[]> {
	return (await queryTxtRecordsWithRcode(domain, opts)).records;
}

/**
 * {@link queryTxtRecords} with the response code kept, so a caller can tell an absent TXT
 * record from a lookup that never concluded.
 *
 * This is the funnel that matters most: every TXT-published control — DMARC, SPF, DKIM,
 * BIMI, TLS-RPT, MTA-STS — reaches its classifier through here, so a `_dmarc` SERVFAIL
 * read as `[]` becomes "no DMARC record", zeroes a Core category and caps the scan.
 */
export async function queryTxtRecordsWithRcode(domain: string, opts?: QueryDnsOptions): Promise<DnsRecordsOutcome> {
	const outcome = await queryDnsRecordsWithRcode(domain, 'TXT', opts);
	return {
		...outcome,
		records: outcome.records.map((record) =>
			unescapeDnsTxt(
				record
					.replace(/" "/g, '')
					.replace(/^"|"$/g, ''),
			),
		),
	};
}

/**
 * Unescape DNS presentation-format backslash sequences in TXT record data.
 * Handles `\DDD` (decimal octet 000–255) and `\X` (literal character).
 *
 * Some DoH providers double-escape (e.g. `\\;` in the JS string for what
 * should be a plain `;`), so we loop until the string stabilises.
 *
 * After unescaping, any high-byte (0x80–0xFF) characters produced by `\DDD`
 * sequences are re-decoded as UTF-8 so that multi-byte codepoints (e.g.
 * U+202E encoded as `\226\128\174`) arrive as proper Unicode rather than
 * mojibake.
 */
export function unescapeDnsTxt(text: string): string {
	const unescape = (s: string) =>
		s.replace(/\\(\d{3})|\\(.)/g, (_, decimal, ch) => {
			if (decimal !== undefined) {
				const code = parseInt(decimal, 10);
				return code <= 255 ? String.fromCharCode(code) : `\\${decimal}`;
			}
			return ch;
		});

	let result = text;
	for (let i = 0; i < 2; i++) {
		const next = unescape(result);
		if (next === result) break;
		result = next;
	}
	return redecodeBinaryStringAsUtf8(result);
}

/**
 * Re-interpret a "binary string" (each char code 0–255 = one raw byte) as
 * UTF-8 and return the decoded Unicode string.
 *
 * DoH providers emit non-ASCII TXT rdata bytes as `\DDD` decimal octets per
 * RFC 1035 §5.1.  After `String.fromCharCode(octet)` each such byte becomes
 * an isolated Latin-1 char, so multi-byte UTF-8 groups (e.g. `e2 80 ae` for
 * U+202E) arrive as sequences of Latin-1 chars instead of a single codepoint.
 * Converting the whole string as a byte-per-char buffer and running UTF-8
 * decoding restores the intended Unicode codepoints.
 *
 * Guards:
 * - Pure ASCII (no chars in 0x80–0xFF): fast-path, returned unchanged.
 * - Any char > 0xFF: the string already carries proper Unicode codepoints
 *   from the transport layer and must NOT be re-decoded as bytes.
 */
function redecodeBinaryStringAsUtf8(s: string): string {
	// Fast-path: pure ASCII — no multi-byte sequences possible.
	if (!/[\u0080-\u00ff]/.test(s)) return s;
	// Any char outside the Latin-1 range (including supplementary-plane chars
	// such as emoji delivered as surrogate pairs) means the transport already
	// gave us real Unicode; byte-re-decoding would corrupt those codepoints.
	if (/[^\u0000-\u00ff]/.test(s)) return s;
	const bytes = new Uint8Array(s.length);
	for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
	try {
		return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
	} catch {
		// Not valid UTF-8 — return the original string unchanged rather than
		// silently substituting U+FFFD replacement characters.
		return s;
	}
}

/**
 * Check if a domain has valid DNSSEC by examining the AD (Authenticated Data) flag.
 * Returns true if the response was DNSSEC-validated.
 */
export async function checkDnssec(domain: string, opts?: QueryDnsOptions): Promise<boolean> {
	const resp = await queryDns(domain, 'A', true, opts);
	return resp.AD === true;
}

/** Drop one optional leading and one optional trailing quote (with any whitespace after it). `null` when a quote remains inside. */
function unquoteCaaValue(raw: string): string | null {
	const body = raw.startsWith('"') ? raw.slice(1) : raw;
	const trimmed = body.trimEnd();
	const value = trimmed.endsWith('"') ? trimmed.slice(0, -1) : body;
	return value.includes('"') ? null : value;
}

function isHexByte(value: string): boolean {
	return /^[0-9a-fA-F]{2}$/.test(value);
}

function parseUnsignedInteger(value: string, max = Number.MAX_SAFE_INTEGER): number | null {
	if (!/^\d+$/.test(value)) return null;
	const parsed = Number.parseInt(value, 10);
	if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > max) return null;
	return parsed;
}

/**
 * Parse a single CAA record data string.
 * Handles both human-readable format (e.g. `0 issue "letsencrypt.org"`)
 * and Cloudflare DoH hex wire format (e.g. `\# 19 00 05 69 73 73 75 65...`).
 *
 * Wire format bytes: flags(1) + tag_length(1) + tag(tag_length) + value(rest)
 */
export function parseCaaRecord(data: string): CaaRecord | null {
	if (data.startsWith('\\#') || data.startsWith('#')) {
		const parts = data.trim().split(/\s+/);
		const hexStart = parts[0] === '\\#' || parts[0] === '#' ? 2 : 1;
		const hexBytes = parts.slice(hexStart);
		if (hexBytes.length < 3) return null;
		if (!hexBytes.every(isHexByte)) return null;

		const flags = parseInt(hexBytes[0], 16);
		const tagLen = parseInt(hexBytes[1], 16);
		if (isNaN(flags) || isNaN(tagLen) || hexBytes.length < 2 + tagLen) return null;

		const tag = hexBytes
			.slice(2, 2 + tagLen)
			.map((hexByte) => String.fromCharCode(parseInt(hexByte, 16)))
			.join('');
		const value = hexBytes
			.slice(2 + tagLen)
			.map((hexByte) => String.fromCharCode(parseInt(hexByte, 16)))
			.join('');

		const record = { flags, tag: tag.toLowerCase(), value };
		return CaaRecordSchema.safeParse(record).success ? record : null;
	}

	// Only the `<flags> <tag> ` prefix uses a regex. Matching the value as `"?([^"]*)"?\s*$` backtracks
	// polynomially on a crafted record; dns-checks' parseCaaRecord carries the same fix.
	const prefix = data.match(/^(\d+)\s+(\S+)\s+/);
	const value = prefix && unquoteCaaValue(data.slice(prefix[0].length));
	if (prefix && value !== null) {
		const record = {
			flags: parseInt(prefix[1], 10),
			tag: prefix[2].toLowerCase(),
			value,
		};
		return CaaRecordSchema.safeParse(record).success ? record : null;
	}

	return null;
}

/**
 * Query CAA records and parse them into structured objects.
 * Handles both human-readable and hex wire format from DoH.
 */
export async function queryCaaRecords(domain: string, opts?: QueryDnsOptions): Promise<CaaRecord[]> {
	const records = await queryDnsRecords(domain, 'CAA', opts);
	return records.map(parseCaaRecord).filter((record): record is CaaRecord => record !== null);
}

/**
 * Query MX records and parse them into priority + exchange pairs.
 */
export async function queryMxRecords(domain: string, opts?: QueryDnsOptions): Promise<Array<{ priority: number; exchange: string }>> {
	return (await queryMxRecordsWithRcode(domain, opts)).records;
}

/**
 * {@link queryMxRecords} with the "resolver could not answer" signal kept. An empty `records`
 * with `inconclusive: true` is a SERVFAIL/REFUSED, NOT a domain that publishes no MX — a caller
 * concluding "no inbound mail" from emptiness must check it. Same lookup, same cost.
 */
export async function queryMxRecordsWithRcode(
	domain: string,
	opts?: QueryDnsOptions,
): Promise<{ records: Array<{ priority: number; exchange: string }>; inconclusive: boolean }> {
	const outcome = await queryDnsRecordsWithRcode(domain, 'MX', opts);
	const records = outcome.records.flatMap((record) => {
		const parts = record.trim().split(/\s+/);
		const priority = parseUnsignedInteger(parts[0], 65_535);
		const rawExchange = parts.slice(1).join(' ');
		if (priority === null || rawExchange.length === 0) return [];
		const exchange = rawExchange.replace(/\.$/, '');
		return {
			priority,
			exchange,
		};
	});
	return { records, inconclusive: outcome.inconclusive };
}

/**
 * Query PTR records for an IP address by constructing the reverse DNS name.
 * For IPv4 address `192.0.2.1`, queries `1.2.0.192.in-addr.arpa`.
 * Returns an array of PTR hostnames with trailing dots stripped.
 */
export async function queryPtrRecords(ip: string, opts?: QueryDnsOptions): Promise<string[]> {
	const reverseName = ip.split('.').reverse().join('.') + '.in-addr.arpa';
	const records = await queryDnsRecords(reverseName, 'PTR', opts);
	return records.map((record) => record.replace(/\.$/, ''));
}

/**
 * Query SRV records and parse them into structured objects.
 * SRV data format: `priority weight port target`
 */
export async function querySrvRecords(name: string, opts?: QueryDnsOptions): Promise<SrvRecord[]> {
	return (await querySrvRecordsWithRcode(name, opts)).records;
}

/**
 * {@link querySrvRecords} with the "resolver could not answer" signal kept, so an empty
 * SERVFAIL/REFUSED is not read as "no such service". Same lookup, same cost.
 */
export async function querySrvRecordsWithRcode(
	name: string,
	opts?: QueryDnsOptions,
): Promise<{ records: SrvRecord[]; inconclusive: boolean }> {
	const outcome = await queryDnsRecordsWithRcode(name, 'SRV', opts);
	const records = outcome.records.flatMap((record) => {
		const parts = record.trim().split(/\s+/);
		const priority = parseUnsignedInteger(parts[0], 65_535);
		const weight = parseUnsignedInteger(parts[1], 65_535);
		const port = parseUnsignedInteger(parts[2], 65_535);
		const target = parts.slice(3).join(' ').replace(/\.$/, '');
		if (priority === null || weight === null || port === null || target.length === 0) return [];
		return {
			priority,
			weight,
			port,
			target,
		};
	});
	return { records, inconclusive: outcome.inconclusive };
}

/**
 * Parse a TLSA record data string into structured fields.
 * Handles both human-readable format (`usage selector matchingType certData`)
 * and hex wire format (data starting with `\#`).
 *
 * Returns null if the data cannot be parsed.
 */
export function parseTlsaRecord(data: string): TlsaRecord | null {
	const parts = data.trim().split(/\s+/);
	if (!data.startsWith('\\#') && !data.startsWith('#')) return tlsaFromFields(parts, 10);
	const hexBytes = parts.slice(isHexLengthMarker(parts[0]) ? 2 : 1);
	return hexBytes.every(isHexByte) ? tlsaFromFields(hexBytes, 16) : null;
}

/** True for the RFC 3597 `\#` (or bare `#`) token that precedes the wire-format length. */
function isHexLengthMarker(token: string | undefined): boolean {
	return token === '\\#' || token === '#';
}

/** Build a schema-valid TLSA record from `usage selector matchingType certData...` fields in the given radix. */
function tlsaFromFields(fields: string[], radix: number): TlsaRecord | null {
	if (fields.length < 4) return null;
	const usage = parseInt(fields[0], radix);
	const selector = parseInt(fields[1], radix);
	const matchingType = parseInt(fields[2], radix);
	if ([usage, selector, matchingType].some(Number.isNaN)) return null;

	const certData = fields.slice(3).join('');
	const record = { usage, selector, matchingType, certData };
	return TlsaRecordSchema.safeParse(record).success ? record : null;
}
