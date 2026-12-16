// SPDX-License-Identifier: BUSL-1.1

/**
 * ASN-based CDN attribution fallback.
 *
 * Header-based CDN detection (see check-http-security.ts) can miss CDNs that
 * don't emit a vendor-specific header — eg. Akamai serving with `Server:
 * AkamaiGHost` but no `x-akamai-transformed` / `x-check-cacheable` header. The
 * `server` header is also unusable from inside a Cloudflare Worker, whose
 * outbound fetch() rewrites it to `cloudflare`. The CF NS+IP+cert heuristic
 * (cdn-fallback-detection.ts) closes the Cloudflare case, but Akamai has
 * thousands of dynamic prefixes — a hardcoded CIDR list would be unmaintainable.
 *
 * This module attributes a CDN by resolving each A-record IP to its origin
 * ASN via team-cymru's DoH endpoint, then mapping ASN -> CDN provider:
 *
 *   <reversed-ip>.origin.asn.cymru.com  TXT  ->  "16625 | <origin-prefix> | SG | apnic | ..."
 *                                                 ^^^^^ ASN
 *
 * Why ASN over per-provider IP-range lists:
 *   - Origin-set: the ASN derives from the *resolved IP*, not a response header
 *     — immune to the CF-Worker `server:` rewrite that killed header detection.
 *   - Generalizes: one ASN_TO_CDN table covers Akamai, Cloudflare, Fastly,
 *     Imperva, etc. — no per-provider CIDR maintenance.
 *   - No new dependency: the scanner already does DoH TXT lookups; this is just
 *     a new query name passed to the same resolver.
 *
 * CRITICAL scoping rule — only map ASNs that are CDN-EXCLUSIVE. AS16509 (AWS)
 * is deliberately EXCLUDED: it covers all EC2/ELB, not just CloudFront, so
 * mapping it would false-positive every EC2-hosted app. CloudFront is reliably
 * caught by the existing `x-amz-cf-id` header check.
 *
 * Best-effort and fail-soft: bounded to MAX_ASN_LOOKUPS outbound queries,
 * short-circuits on the first CDN match, and any DoH error falls through to the
 * next IP (never throws). The caller owns the deadline shared by its queries.
 */

import { isValidIPv4, reverseIPv4 } from './ip-utils';

/**
 * CDN-exclusive origin ASNs -> canonical provider name.
 *
 * Akamai operates many ASNs (acquisitions + regional registries); the set
 * below covers the common origin ASNs observed for Akamai edge IPs. AS16509
 * (AWS) is deliberately absent — see the module docblock.
 */
export const ASN_TO_CDN: ReadonlyMap<number, string> = new Map([
	[13335, 'Cloudflare'],
	[16625, 'Akamai'],
	[20940, 'Akamai'],
	[16702, 'Akamai'],
	[21342, 'Akamai'],
	[21357, 'Akamai'],
	[23454, 'Akamai'],
	[35994, 'Akamai'],
	[34164, 'Akamai'],
	[43639, 'Akamai'],
	[54113, 'Fastly'],
	[19551, 'Imperva'],
	[15133, 'Edgecast'],
	[60068, 'CDN77'],
	// AS16509 (AWS) deliberately excluded — not CDN-exclusive; CloudFront caught by x-amz-cf-id header.
]);

/**
 * Cloud-HOSTING (compute/IaaS) origin ASNs -> canonical provider name.
 *
 * Distinct from ASN_TO_CDN on purpose. These ASNs (AWS/GCP/Azure/…) are NOT
 * CDN-exclusive — they host arbitrary compute — so they must NEVER feed CDN
 * attribution (that's why AS16509 is absent from ASN_TO_CDN). They are useful
 * only as a LOW-confidence "where is the origin hosted" supply-chain signal,
 * and only when no CDN fronts the origin. CDN-exclusive ASNs (Cloudflare,
 * Akamai, Fastly, …) are intentionally absent here — they belong to the CDN
 * tier, not the hosting tier.
 */
export const ASN_TO_HOSTING: ReadonlyMap<number, string> = new Map([
	[16509, 'AWS'],
	[14618, 'AWS'],
	[15169, 'GCP'],
	[396982, 'GCP'],
	[8075, 'Azure'],
	[8068, 'Azure'],
	[16276, 'OVH'],
	[14061, 'DigitalOcean'],
	[24940, 'Hetzner'],
	[20473, 'Vultr'],
]);

/** Bound on outbound team-cymru queries per detection run. */
const MAX_ASN_LOOKUPS = 3;

/** team-cymru origin-ASN reverse-DNS zone (queried over DoH TXT). */
const CYMRU_ORIGIN_ZONE = 'origin.asn.cymru.com';

/**
 * A minimal DoH-resolver seam: `queryTxt(name)` resolves a TXT query to its
 * answer strings. Matches the real `queryTxtRecords(name) => Promise<string[]>`
 * helper (concatenated, unquoted answer strings) so the call site can pass the
 * production resolver directly.
 */
export interface AsnDohResolver {
	queryTxt: (name: string) => Promise<string[]>;
	signal?: AbortSignal;
}

/** Result of a successful ASN-based CDN attribution. */
export interface AsnCdnResult {
	provider: string;
	confidence: 'heuristic';
	asn: number;
}

/**
 * Parse the origin ASN from a team-cymru origin TXT answer.
 *
 * The answer's first `|`-delimited field holds one or more space-separated
 * ASNs (multi-origin prefixes list several). We take the first ASN token.
 * Returns null for empty / malformed answers (no leading numeric token).
 */
export function parseAsnFromCymru(txt: string): number | null {
	const firstField = txt.split('|')[0]?.trim() ?? '';
	if (firstField.length === 0) return null;
	const firstToken = firstField.split(/\s+/)[0] ?? '';
	if (!/^\d+$/.test(firstToken)) return null;
	const asn = Number.parseInt(firstToken, 10);
	return Number.isSafeInteger(asn) ? asn : null;
}

/** Map an origin ASN to its canonical CDN provider name, or null if not CDN-exclusive. */
export function mapAsnToCdn(asn: number): string | null {
	return ASN_TO_CDN.get(asn) ?? null;
}

/** Map an origin ASN to its canonical cloud-hosting provider name, or null if not a known host. */
export function mapAsnToHosting(asn: number): string | null {
	return ASN_TO_HOSTING.get(asn) ?? null;
}

type UnresolvedAsn = 'inconclusive' | 'rejected';

/** Count distinct addresses, stopping as soon as a fourth would exceed the lookup budget. */
function sampleAddresses(aRecords: string[]) {
	const addresses = new Set<string>();
	for (const ip of aRecords) {
		if (addresses.has(ip)) continue;
		if (addresses.size === MAX_ASN_LOOKUPS) return { addresses, truncated: true };
		addresses.add(ip);
	}
	return { addresses, truncated: false };
}

async function resolveOriginAsn(ip: string, doh: AsnDohResolver): Promise<number | UnresolvedAsn> {
	if (!isValidIPv4(ip)) return 'inconclusive';
	try {
		const answers = await doh.queryTxt(`${reverseIPv4(ip)}.${CYMRU_ORIGIN_ZONE}`);
		return parseAsnFromCymru(answers[0] ?? '') ?? 'inconclusive';
	} catch {
		return 'rejected';
	}
}

/**
 * Check the CDN and hosting maps with the same answers. A later CDN wins
 * over an earlier hosting match. If a lookup fails, the edge may still be a
 * CDN, so a hosting-only inference is unsafe.
 */
export async function detectSupplyChainAsn(
	aRecords: string[],
	doh: AsnDohResolver,
): Promise<{ cdn: string | null; hosting: string | null; unmeasured?: UnresolvedAsn }> {
	let hosting: string | null = null;
	let unmeasured: UnresolvedAsn | undefined;
	const { addresses, truncated } = sampleAddresses(aRecords);
	for (const ip of addresses) {
		if (doh.signal?.aborted) {
			unmeasured = 'rejected';
			break;
		}
		const asn = await resolveOriginAsn(ip, doh);
		if (typeof asn !== 'number') {
			unmeasured = asn;
			continue;
		}
		const cdn = mapAsnToCdn(asn);
		if (cdn) return { cdn, hosting: null };
		hosting ??= mapAsnToHosting(asn);
	}
	// An unexamined edge could be a CDN even if every sampled address belongs to a hosting provider.
	if (truncated) unmeasured ??= 'inconclusive';
	return unmeasured ? { cdn: null, hosting: null, unmeasured } : { cdn: null, hosting };
}

/**
 * Resolve up to MAX_ASN_LOOKUPS A-record IPs to their origin ASN and map each
 * against `asnMap`. Short-circuits on the first match. Fail-soft: any DoH error
 * or unparseable answer falls through to the next IP; returns null when no IP
 * maps to an entry in `asnMap`.
 */
async function detectFromAsn(aRecords: string[], doh: AsnDohResolver, asnMap: ReadonlyMap<number, string>): Promise<AsnCdnResult | null> {
	for (const ip of sampleAddresses(aRecords).addresses) {
		if (doh.signal?.aborted) break;
		const asn = await resolveOriginAsn(ip, doh);
		if (typeof asn !== 'number') continue;
		const provider = asnMap.get(asn);
		if (provider) return { provider, confidence: 'heuristic', asn };
	}
	return null;
}

/**
 * Attribute a CDN provider by resolving A-record IPs to their origin ASN and
 * mapping ASN -> CDN (CDN-exclusive ASNs only). Bounded, short-circuiting,
 * fail-soft. Returns null when no IP maps to a known CDN ASN.
 */
export function detectCdnFromAsn(aRecords: string[], doh: AsnDohResolver): Promise<AsnCdnResult | null> {
	return detectFromAsn(aRecords, doh, ASN_TO_CDN);
}

/**
 * Attribute a cloud-HOSTING provider (AWS/GCP/Azure/…) the same way. Intended
 * as a LOW-confidence supply-chain signal used only when no CDN fronts the
 * origin — callers must apply that guard (a CDN is the meaningful edge
 * dependency; the origin host behind it is shared infrastructure).
 */
export function detectHostingFromAsn(aRecords: string[], doh: AsnDohResolver): Promise<AsnCdnResult | null> {
	return detectFromAsn(aRecords, doh, ASN_TO_HOSTING);
}
