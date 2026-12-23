// SPDX-License-Identifier: BUSL-1.1

/**
 * DKIM key analysis helpers.
 * Pure functions for analyzing DKIM key strength and consolidating findings.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { Finding } from '../types';
import { createFinding } from '../check-utils';

export type DkimKeyStrength = 'critical' | 'high' | 'medium' | 'info';

export type DkimKeyAnalysis = {
	bits: number | null;
	strength: DkimKeyStrength;
	keyType: 'rsa' | 'ed25519' | 'unknown' | 'rsa-malformed';
};

/**
 * Canonical SubjectPublicKeyInfo DER prefixes (base64) that identify the declared RSA
 * modulus size. These bytes precede the modulus, so they survive truncation: a key whose
 * data is cut short — or split across multiple TXT RRs (RFC 6376 §3.6.2 violation), so the
 * resolver returns only a fragment — still carries its declared-size header. `fullChars` is
 * the base64 length of a *complete* key of that size (deterministic for DER).
 */
const RSA_SPKI_HEADERS: ReadonlyArray<{ prefix: string; bits: number; fullChars: number }> = [
	{ prefix: 'MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBA', bits: 512, fullChars: 128 },
	{ prefix: 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCB', bits: 1024, fullChars: 216 },
	{ prefix: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A', bits: 2048, fullChars: 392 },
	{ prefix: 'MIIBojANBgkqhkiG9w0BAQEFAAOCAY8A', bits: 3072, fullChars: 564 },
	{ prefix: 'MIICIjANBgkqhkiG9w0BAQEFAAOCAg8A', bits: 4096, fullChars: 736 },
];

/**
 * Parsed RFC 6376 §3.6.1 `t=` flag list (colon-separated).
 *
 * Parsing goes through {@link getDkimTagValue} rather than a bare `/t=y/` scan so that
 * (a) flags declared in any order are seen (`t=s:y` is as valid as `t=y:s`),
 * (b) surrounding whitespace (`; t = y ;`) does not hide the flag, and
 * (c) a `t=y` substring inside another tag's value (notably the free-text `n=` notes
 *     tag) cannot manufacture a phantom test-mode finding.
 */
export type DkimFlags = {
	/** `t=y` — test mode. Verifiers are told to treat a failure as if DKIM were not deployed. */
	testMode: boolean;
	/** `t=s` — strict mode: the signature's `i=` domain must not be a subdomain of `d=`. */
	strictSubdomain: boolean;
	/** Every parsed flag token, lowercased (unknown flags included; RFC 6376 says ignore them). */
	flags: string[];
};

/** Parse the DKIM `t=` flag list from a record. Absent/empty `t=` yields all-false. */
export function parseDkimFlags(record: string): DkimFlags {
	const raw = getDkimTagValue(record, 't');
	const flags = raw
		? raw
				.split(':')
				.map((f) => f.trim().toLowerCase())
				.filter(Boolean)
		: [];
	return { testMode: flags.includes('y'), strictSubdomain: flags.includes('s'), flags };
}

/**
 * Classification of an `h=` (acceptable hash algorithms) restriction, per RFC 8301.
 *
 * - `sha1-only`     — sha1 listed, sha256 absent. RFC 8301 §3.1: rsa-sha1 MUST NOT be used and
 *                     such signatures "have permanently failed evaluation" — the key cannot
 *                     verify a conforming signature at all.
 * - `no-sha256`     — the restriction lists neither sha256 nor sha1 (e.g. `h=sha512`). sha256 is
 *                     the only mandatory-to-implement hash (RFC 8301 §3.2), so a signer/verifier
 *                     pair using it is turned away by the key record.
 * - `sha1-permitted`— sha256 IS listed but sha1 is listed alongside it. The key still verifies
 *                     modern signatures, but it also advertises acceptance of a hash RFC 8301
 *                     prohibits, leaving a downgrade surface for a forged sha1 signature.
 */
export type DkimHashRestriction = {
	algorithms: string[];
	kind: 'sha1-only' | 'no-sha256' | 'sha1-permitted';
};

/** Classify a record's `h=` restriction, or `null` when `h=` is absent, empty, or healthy. */
export function analyzeHashRestriction(record: string): DkimHashRestriction | null {
	const raw = getDkimTagValue(record, 'h');
	if (!raw) return null;
	const algorithms = raw
		.split(':')
		.map((h) => h.trim().toLowerCase())
		.filter(Boolean);
	if (algorithms.length === 0) return null;

	const hasSha256 = algorithms.includes('sha256');
	const hasSha1 = algorithms.includes('sha1');
	if (!hasSha256) return { algorithms, kind: hasSha1 ? 'sha1-only' : 'no-sha256' };
	if (hasSha1) return { algorithms, kind: 'sha1-permitted' };
	return null;
}

/** Parsed RFC 6376 §3.6.1 `s=` service-type list. */
export type DkimServiceTypes = {
	services: string[];
	/** True when the list admits email — i.e. contains `email` or the `*` wildcard. */
	coversEmail: boolean;
};

/**
 * Parse the `s=` service-type restriction. Returns `null` when `s=` is absent or empty
 * (both mean the `*` default, which covers email).
 *
 * RFC 6376 §6.1.2 requires a verifier to ignore a key record whose service-type list does
 * not admit email — so a mistyped or over-narrow `s=` silently disables the selector for
 * mail while leaving a perfectly well-formed-looking record published in DNS.
 */
export function analyzeServiceTypes(record: string): DkimServiceTypes | null {
	const raw = getDkimTagValue(record, 's');
	if (!raw) return null;
	const services = raw
		.split(':')
		.map((s) => s.trim().toLowerCase())
		.filter(Boolean);
	if (services.length === 0) return null;
	return { services, coversEmail: services.includes('*') || services.includes('email') };
}

export function getDkimTagValue(record: string, tag: string): string | undefined {
	if (!/^[a-zA-Z0-9]+$/.test(tag)) return undefined;
	// `\s*` on BOTH sides of the `=`: RFC 6376 §3.2 defines `tag-spec = [FWS] tag-name [FWS]
	// "=" [FWS] tag-value [FWS]`, so folding whitespace around the equals sign is valid and
	// `t = y` / `p = <key>` must parse. Requiring a bare `tag=` silently returned undefined
	// for every tag on such a record — for `p=` that reads as "no key material".
	// nosemgrep: detect-non-literal-regexp -- `tag` is guarded to /^[a-zA-Z0-9]+$/ above (no metachars);
	// pattern has no nested quantifiers, so it is linear-time (verified <2ms @ 500K chars). Not ReDoS.
	const match = record.match(new RegExp(`(?:^|;)\\s*${tag}\\s*=([^;]*)`, 'i'));
	return match?.[1]?.trim();
}

/**
 * Length of `text` without its trailing `=` padding. Counted from the end, so the time grows with
 * the padding alone; `/=+$/` rescans every inner run of `=` and is quadratic on a long one.
 */
function unpaddedLength(text: string): number {
	let length = text.length;
	while (length > 0 && text[length - 1] === '=') length--;
	return length;
}

/** Content bounds of the DER element with `tag` at `at`, or `null` unless it fits inside `limit`. */
function readDer(bytes: Uint8Array, at: number, tag: number, limit: number): { start: number; end: number } | null {
	if (bytes[at] !== tag) return null;
	let start = at + 2;
	let length = bytes[at + 1];
	if (length > 0x80 && length <= 0x84) {
		const lengthEnd = start + length - 0x80;
		for (length = 0; start < lengthEnd; start++) length = length * 256 + bytes[start];
	} else if (length >= 0x80) {
		return null;
	}
	const end = start + length;
	// A missing byte makes `end` NaN, which fails this comparison too.
	return end <= limit ? { start, end } : null;
}

/**
 * Exact modulus size an RSA public key declares, and the byte offset where that modulus ends.
 * Accepts SubjectPublicKeyInfo and bare PKCS#1 RSAPublicKey. Everything it reads precedes the
 * modulus data, so 64 characters are enough and a truncated key still reports its declared size.
 * `null` when the bytes are not one of those structures.
 */
function readRsaModulus(cleanKey: string): { bits: number; end: number } | null {
	let head = cleanKey.slice(0, 64);
	head = head.slice(0, unpaddedLength(head));
	if (head.length % 4 === 1) head = head.slice(0, -1);
	let bytes: Uint8Array;
	try {
		bytes = Uint8Array.from(atob(head), (c) => c.charCodeAt(0));
	} catch {
		return null;
	}

	const outer = readDer(bytes, 0, 0x30, Infinity);
	if (!outer) return null;
	let key: { start: number; end: number } | null = outer;
	const algorithm = readDer(bytes, outer.start, 0x30, outer.end);
	if (algorithm) {
		const bitString = readDer(bytes, algorithm.end, 0x03, outer.end);
		// The first content byte of a BIT STRING counts its unused bits.
		key = bitString && readDer(bytes, bitString.start + 1, 0x30, bitString.end);
	}
	const modulus = key && readDer(bytes, key.start, 0x02, key.end);
	if (!modulus) return null;

	let first = modulus.start;
	while (first < modulus.end && bytes[first] === 0) first++;
	if (first >= modulus.end || first >= bytes.length) return null;
	return { bits: (modulus.end - first) * 8 - (Math.clz32(bytes[first]) - 24), end: modulus.end };
}

/** Largest RSA modulus OpenSSL accepts. A bigger declared size is not a usable key. */
const MAX_RSA_BITS = 16384;

/**
 * Analyze key strength from the declared key type and the key material.
 * RSA policy (RFC 8301 §3.2): <1024 bits violates the mandatory minimum;
 * 1024 meets the minimum but falls below the recommended 2048 bits (medium).
 * Complete 2048+ keys are info. Truncated DER is high because it cannot verify.
 * RSA size is the exact modulus length read from the DER. Only when that cannot be read does
 * it fall back to the known header table, then to an estimate from base64 character count.
 * For Ed25519 keys, always returns info (strong by design).
 */
export function analyzeKeyStrength(publicKeyBase64: string | undefined, declaredKeyType: string): DkimKeyAnalysis {
	if (!publicKeyBase64) {
		return { bits: null, strength: 'info', keyType: 'unknown' };
	}

	if (declaredKeyType === 'ed25519') {
		return { bits: 256, strength: 'info', keyType: 'ed25519' };
	}

	const cleanKey = publicKeyBase64.replace(/\s/g, '');
	const charCount = cleanKey.length;

	// Determine the declared modulus size from the DER header when recognizable. This is
	// authoritative and survives truncation, so it stops a truncated or fragmented key (e.g.
	// a 2048-bit key split across multiple TXT records, where the resolver returns only a
	// short fragment) from being mis-measured as a weak short key by the char-count heuristic.
	const header = RSA_SPKI_HEADERS.find((h) => cleanKey.startsWith(h.prefix));
	const modulus = readRsaModulus(cleanKey);
	const bits = modulus?.bits ?? header?.bits;
	if (bits !== undefined) {
		if (bits > MAX_RSA_BITS) return { bits: null, strength: 'high', keyType: 'rsa-malformed' };
		// Standard header: a complete key has ~fullChars base64 chars. Real truncations seen in
		// the wild are short fragments (≤60% of full); requiring <70% flags those as malformed
		// — rather than inventing a small bit-count and escalating to a false "weak key"
		// critical — while leaving near-complete keys to the normal strength mapping.
		// Any other key: the text must reach the end of the modulus it declares.
		const truncated = header
			? charCount < header.fullChars * 0.7
			: modulus !== null && Math.floor((unpaddedLength(cleanKey) * 3) / 4) < modulus.end;
		if (truncated) return { bits, strength: 'high', keyType: 'rsa-malformed' };
		if (bits < 1024) return { bits, strength: 'critical', keyType: 'rsa' };
		if (bits < 2048) return { bits, strength: 'medium', keyType: 'rsa' };
		return { bits, strength: 'info', keyType: 'rsa' };
	}

	if (declaredKeyType === 'rsa-default' && charCount < 50) {
		return { bits: null, strength: 'medium', keyType: 'unknown' };
	}

	if (charCount < 150) {
		return { bits: 512, strength: 'critical', keyType: 'rsa' };
	}

	if (charCount < 230) {
		return { bits: 1024, strength: 'medium', keyType: 'rsa' };
	}

	if (charCount < 350) {
		return { bits: 2048, strength: 'medium', keyType: 'rsa' };
	}

	return { bits: strongRsaBitsFromLength(charCount), strength: 'info', keyType: 'rsa' };
}

/**
 * Why a published DKIM key record carries no measured type/size. A distinct value, so a
 * consumer never reads an unmeasured key as a small (or zero-bit) one.
 */
export type DkimKeyNotAssessedReason =
	| 'revoked'
	| 'no-key-material'
	| 'unknown-key-type'
	| 'truncated-key'
	| 'unparseable-key';

/**
 * One entry of the structured key inventory at `CheckResult.metadata.dkimKeys`: one per
 * published key record, healthy or not. Score-neutral and additive — nothing in scoring
 * reads it. `bits` is present only on an `assessed` entry (Ed25519 is 256 by construction).
 */
export type DkimKeyInventoryEntry =
	| { selector: string; status: 'assessed'; keyType: 'rsa' | 'ed25519'; bits: number }
	| { selector: string; status: 'not-assessed'; reason: DkimKeyNotAssessedReason };

/**
 * Describe one key record for the inventory, reusing the exact classification the findings
 * use (`analyzeKeyStrength`). `declaredKeyTypeTag` is the raw `k=` value, `undefined` when absent.
 */
export function describeDkimKey(
	selector: string,
	publicKey: string | undefined,
	declaredKeyTypeTag: string | undefined,
): DkimKeyInventoryEntry {
	const notAssessed = (reason: DkimKeyNotAssessedReason): DkimKeyInventoryEntry => ({ selector, status: 'not-assessed', reason });
	if (publicKey === undefined) return notAssessed('no-key-material');
	if (publicKey === '') return notAssessed('revoked');

	const declared = declaredKeyTypeTag ? declaredKeyTypeTag.toLowerCase() : null;
	if (declared !== null && declared !== 'rsa' && declared !== 'ed25519') return notAssessed('unknown-key-type');

	const analysis = analyzeKeyStrength(publicKey, declared ?? 'rsa-default');
	if (analysis.keyType === 'unknown' || analysis.bits === null) return notAssessed('unparseable-key');
	if (analysis.keyType === 'rsa-malformed') return notAssessed('truncated-key');
	return { selector, status: 'assessed', keyType: analysis.keyType, bits: analysis.bits };
}

/**
 * Modulus size of a complete RSA key (≥350 base64 chars) with no recognised SPKI header.
 *
 * Complete-key base64 lengths, measured from generated keys (PKCS#1 / SubjectPublicKeyInfo):
 * 2048-bit 360 / 392, 3072-bit 532 / 564, 4096-bit 704 / 736. Each bound sits between one
 * size's longest encoding and the next size's shortest, so a ~564-char 3072-bit key is not
 * reported as 4096 bits (SQ-556).
 */
function strongRsaBitsFromLength(charCount: number): number {
	if (charCount < 460) return 2048;
	if (charCount < 600) return 3072;
	return 4096;
}

/**
 * Keep one short-key finding per severity and title ("Below recommended RSA key"), the one with
 * the smallest key, so that one weakness repeated across selectors is penalized once.
 */
export function consolidateSelectorProbeKeyStrengthFindings(findings: Finding[]): void {
	const smallest = new Map<string, { finding: Finding; bits: number }>();
	let removed = 0;

	for (let index = findings.length - 1; index >= 0; index--) {
		const finding = findings[index];
		if (!/rsa key:/i.test(finding.title)) continue;
		if (!['critical', 'high', 'medium'].includes(finding.severity)) continue;
		const estimatedBits = finding.metadata?.estimatedBits;
		const keyType = finding.metadata?.keyType;
		if (typeof estimatedBits !== 'number' || keyType !== 'rsa') continue;

		// The title ends with the selector, so group on the part before it.
		const group = `${finding.severity}:${finding.title.split(':')[0]}`;
		const kept = smallest.get(group);
		if (kept) {
			findings.splice(estimatedBits < kept.bits ? findings.indexOf(kept.finding) : index, 1);
			removed += 1;
			if (estimatedBits >= kept.bits) continue;
		}
		smallest.set(group, { finding, bits: estimatedBits });
	}

	if (removed > 0) {
		findings.push(
			createFinding(
				'dkim',
				'Similar DKIM key-strength findings consolidated',
				'info',
				`Consolidated ${removed} similar selector-probe key-strength finding(s) across selectors, so the same weakness is penalized once. The finding for the smallest key is kept.`,
			),
		);
	}
}
