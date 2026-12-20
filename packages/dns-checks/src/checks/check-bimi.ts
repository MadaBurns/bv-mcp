// SPDX-License-Identifier: BUSL-1.1

/**
 * BIMI (Brand Indicators for Message Identification) check.
 * Queries TXT records at default._bimi.<domain> and validates
 * logo URL and authority evidence configuration.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { CheckResult, DNSQueryFunction, FetchFunction, Finding } from '../types';
import { buildCheckResult, createFinding } from '../check-utils';
import { buildRcodeAbstentionResult, isInconclusiveRcode, queryWithRcode } from '../dns-rcode';
import { RobotsDisallowedError, describeRobotsScope, robotsAbstentionMetadata } from '../robots-gate';
import { readResponseTextCapped } from '../response-body';
import { isDmarcRecord, parseDmarcTags } from './dmarc-utils';
import { isNoSendPolicy } from './spf-analysis';

/** BIMI logo fetch timeout (ms). */
const BIMI_FETCH_TIMEOUT_MS = 4_000;

/**
 * Best-effort probe for "this domain cannot send email".
 *
 * Reads the apex TXT RRset and looks for an SPF record with a no-send policy.
 * Fail-soft in every direction: a query failure, a missing SPF record, or any
 * SPF that authorizes a sender all return `false` (= "assume it may send"), so
 * the pre-existing wording is what a degraded lookup falls back to.
 */
async function detectNoSendPolicy(domain: string, queryDNS: DNSQueryFunction, timeout: number): Promise<boolean> {
	try {
		const txtRecords = await queryDNS(domain, 'TXT', { timeout });
		const spf = txtRecords.find((record) => record.toLowerCase().startsWith('v=spf1'));
		return spf ? isNoSendPolicy(spf) : false;
	} catch {
		return false;
	}
}

/** BIMI group recommendation: logos should be ≤ 32 KB. */
const BIMI_SVG_MAX_BYTES = 32 * 1024;

/**
 * Fetch and validate a BIMI SVG logo per the BIMI SVG Tiny PS specification.
 * Checks Content-Type, file size, baseProfile attribute, and absence of script tags.
 */
async function validateBimiSvg(logoUrl: string, fetchFn: FetchFunction, timeout: number): Promise<Finding[]> {
	const findings: Finding[] = [];

	try {
		const response = await fetchFn(logoUrl, {
			method: 'GET',
			redirect: 'manual',
			signal: AbortSignal.timeout(timeout),
		});

		if (response.status >= 300 && response.status < 400) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo URL redirects',
					'low',
					`BIMI logo URL "${logoUrl}" returns a redirect (HTTP ${response.status}). The logo should be served directly without redirects.`,
				),
			);
			// Consume the unread body so workerd doesn't cancel a "stalled HTTP response".
			void response.body?.cancel().catch(() => undefined);
			return findings;
		}

		if (!response.ok) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo URL not accessible',
					'low',
					`BIMI logo URL "${logoUrl}" returned HTTP ${response.status}. The logo must be publicly accessible over HTTPS.`,
				),
			);
			void response.body?.cancel().catch(() => undefined);
			return findings;
		}

		// Validate Content-Type
		const contentType = response.headers.get('content-type') ?? '';
		if (!contentType.toLowerCase().includes('image/svg+xml')) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo wrong Content-Type',
					'medium',
					`BIMI logo at "${logoUrl}" is served with Content-Type "${contentType || '(none)'}". BIMI logos must be served as "image/svg+xml".`,
				),
			);
		}

		const body = await readResponseTextCapped(response, BIMI_SVG_MAX_BYTES);
		if (body === null) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo exceeds 32 KB',
					'low',
					'BIMI logo exceeds 32 KB. The BIMI specification recommends logos be under 32 KB for reliable display in email clients.',
				),
			);
			return findings;
		}

		// Security check: script tags are prohibited in BIMI SVG
		if (/<script[\s>]/i.test(body)) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo contains script tags',
					'high',
					`BIMI logo at "${logoUrl}" contains <script> elements. Scripts are prohibited in BIMI SVG files and will cause mail clients to reject the logo.`,
				),
			);
		}

		// Format check: SVG Tiny PS profile declaration required by BIMI spec
		if (!/baseProfile\s*=\s*["']tiny-ps["']/i.test(body)) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo missing baseProfile="tiny-ps"',
					'medium',
					`BIMI logo at "${logoUrl}" does not declare baseProfile="tiny-ps". The BIMI specification requires SVG Tiny 1.2 Profile (PS subset). Add baseProfile="tiny-ps" to the root <svg> element.`,
				),
			);
		}

		if (findings.length === 0) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo SVG validated',
					'info',
					`BIMI logo at "${logoUrl}" passed Content-Type, size, security, and SVG Tiny PS format checks.`,
				),
			);
		}
	} catch (err) {
		if (err instanceof RobotsDisallowedError) {
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo not independently validated (robots.txt)',
					'info',
					`${logoUrl} could not be fetched: the domain's robots.txt ${describeRobotsScope(err.scope)}. The BIMI record itself is still validated from DNS; only the logo file's own contents were not checked.`,
					robotsAbstentionMetadata(err.scope),
				),
			);
			return findings;
		}
		const isTimeout = err instanceof Error && (err.message.includes('timeout') || err.message.includes('abort'));
		findings.push(
			createFinding(
				'bimi',
				`BIMI logo fetch ${isTimeout ? 'timed out' : 'failed'}`,
				'low',
				`Could not fetch BIMI logo from "${logoUrl}". The logo URL must be publicly accessible over HTTPS.`,
			),
		);
	}

	return findings;
}

/**
 * Split a BIMI record into its tag list.
 *
 * Values keep their case. The DMARC analogue in `dmarc-utils.ts` lowercases, which would
 * corrupt a URL: `l=` and `a=` carry hrefs whose path is case-sensitive. Surrounding
 * whitespace and the optional quoting the BIMI draft allows for a URL containing spaces
 * are removed.
 *
 * Tag lookup is anchored on the `;` delimiter, which is the whole point of this parser.
 * The scans it replaces (`/\bl=/i`, `/\ba=/i`) matched those two characters wherever they
 * fell, and `?` and `=` are both non-word characters, so `\b` did not anchor anything: a
 * record publishing `l=https://cdn.example.com/mark.svg?source=a=1` was read as carrying
 * a mark certificate, and reported "authority evidence present" for a value of `1`.
 */
export function parseBimiTags(record: string): Map<string, string> {
	const tags = new Map<string, string>();
	for (const part of record.split(';')) {
		const trimmed = part.trim();
		const eq = trimmed.indexOf('=');
		if (eq <= 0) continue;
		const key = trimmed.slice(0, eq).trim().toLowerCase();
		let value = trimmed.slice(eq + 1).trim();
		if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
			value = value.slice(1, -1);
		}
		if (key) tags.set(key, value);
	}
	return tags;
}

/**
 * The `l=` tag is a URI list: the BIMI draft separates multiple logo locations with
 * commas so a domain can offer more than one. Splitting it is what lets each entry be
 * judged on its own — a single greedy capture took the whole list as one URL, which then
 * failed the fetch as a malformed target.
 */
export function parseBimiLogoUrls(value: string | undefined): string[] {
	if (!value) return [];
	return value
		.split(',')
		.map((entry) => entry.trim())
		.filter((entry) => entry.length > 0);
}

/**
 * Whether a logo reference points at an SVG.
 *
 * Judged on the URL path, not the whole string: a CDN- or SAS-signed logo URL such as
 * `https://cdn.example.com/mark.svg?Policy=abc&Signature=xyz` is a normal way to publish a
 * BIMI logo, and `endsWith(".svg")` called it invalid format.
 */
export function logoReferenceIsSvg(url: string): boolean {
	let path = url;
	try {
		path = new URL(url).pathname;
	} catch {
		// Not a parseable URL — fall back to the raw string so a genuinely broken
		// reference still reads as broken rather than silently passing.
	}
	return path.toLowerCase().endsWith('.svg');
}

/** What the `_dmarc` lookup established about BIMI's prerequisite. `unknown` = the lookup never concluded. */
type DmarcEnforcement = 'enforcing' | 'not-enforcing' | 'unknown';

/**
 * BIMI requires DMARC at p=quarantine or p=reject. A SERVFAIL / REFUSED `_dmarc` answer arrives
 * as an EMPTY record set, byte-identical to a domain with no DMARC, and reading it as
 * "not enforcing" turns a resolver failure into a `missingControl` finding on a record that may
 * be fully functional — so it is reported as `unknown`, never as absence.
 */
async function probeDmarcEnforcement(domain: string, queryDNS: DNSQueryFunction, timeout: number): Promise<DmarcEnforcement> {
	const outcome = await queryWithRcode(queryDNS, `_dmarc.${domain}`, 'TXT', timeout);
	const records = outcome.records.filter(isDmarcRecord);
	if (records.length !== 1) return isInconclusiveRcode(outcome.rcode) ? 'unknown' : 'not-enforcing';
	const policy = parseDmarcTags(records[0]).get('p');
	return policy === 'reject' || policy === 'quarantine' ? 'enforcing' : 'not-enforcing';
}

/** Findings about DMARC enforcement for a domain that DOES publish a BIMI record. */
function dmarcPrerequisiteFindings(dmarc: DmarcEnforcement, bimiDomain: string): Finding[] {
	if (dmarc === 'enforcing') return [];
	if (dmarc === 'unknown') {
		return [
			createFinding(
				'bimi',
				'BIMI DMARC prerequisite not determined',
				'info',
				`BIMI record found at ${bimiDomain}, but the DMARC lookup failed before any resolver answered, so whether DMARC enforcement is in place could not be determined. This is not evidence that DMARC is missing or not enforcing — no penalty is applied. Re-run the check once name resolution is working.`,
				{ inconclusive: true, errorKind: 'dns_error' },
			),
		];
	}
	// BIMI record exists but DMARC is not enforcing — record is non-functional
	return [
		createFinding(
			'bimi',
			'BIMI record ineffective (DMARC not enforcing)',
			'medium',
			`BIMI record found at ${bimiDomain} but DMARC policy is not set to quarantine or reject. Mail clients will not display the BIMI logo until DMARC enforcement is enabled.`,
			{ missingControl: true },
		),
	];
}

/**
 * The single finding for a domain with NO BIMI record. Severity is `low` on every branch — BIMI is
 * an advisory brand-display control (IETF draft, no RFC/NIST mandate), so absence is not a
 * deficiency and never carries `missingControl` (~95). Only the wording varies with DMARC state.
 */
async function absentBimiFinding(
	domain: string,
	bimiDomain: string,
	dmarc: DmarcEnforcement,
	queryDNS: DNSQueryFunction,
	timeout: number,
): Promise<Finding> {
	if (dmarc === 'not-enforcing') {
		// (The DMARC-not-enforcing aspect belongs to the DMARC check, not double-counted here.)
		return createFinding(
			'bimi',
			'No BIMI record (DMARC not enforcing)',
			'low',
			`No BIMI record found at ${bimiDomain}. BIMI requires DMARC enforcement (p=quarantine or p=reject) before a BIMI record can be validated by mail clients. Set up DMARC enforcement first.`,
		);
	}
	if (dmarc === 'unknown') {
		// The DMARC lookup never concluded: claim nothing about enforcement in either direction.
		return createFinding(
			'bimi',
			'No BIMI record found',
			'low',
			`No BIMI record found at ${bimiDomain}. The DMARC lookup failed before any resolver answered, so whether DMARC enforcement (BIMI's prerequisite) is in place could not be determined.`,
		);
	}
	// DMARC is enforcing, which is BIMI's *prerequisite* — but it is not the whole eligibility test.
	// BIMI logos only ever render beside mail the domain SENDS, so a domain that publishes an explicit
	// no-send SPF policy is not "eligible for BIMI" in any useful sense, and telling it to publish a
	// BIMI record is bad advice. Probe for that before recommending BIMI (wording only, not scoring).
	const cannotSend = await detectNoSendPolicy(domain, queryDNS, timeout);
	return createFinding(
		'bimi',
		'No BIMI record found',
		'low',
		cannotSend
			? `No BIMI record found at ${bimiDomain}. This domain publishes an SPF policy that authorizes no senders ("-all" with no authorizing mechanisms), so it does not send email and BIMI is not applicable — BIMI logos are only displayed beside messages a domain sends. No action is needed unless this domain starts sending mail.`
			: `No BIMI record found at ${bimiDomain}. This domain has DMARC enforcement and is eligible for BIMI. Publishing a BIMI record allows email clients like Gmail and Apple Mail to display your brand logo next to your emails.`,
	);
}

/**
 * Check BIMI records for a domain.
 * Validates the presence and configuration of BIMI TXT records,
 * including logo URL format and mark-certificate authority evidence.
 */
export async function checkBIMI(
	domain: string,
	queryDNS: DNSQueryFunction,
	options?: { timeout?: number; fetchFn?: FetchFunction },
): Promise<CheckResult> {
	const timeout = options?.timeout ?? 5000;
	const fetchFn = options?.fetchFn;
	const findings: Finding[] = [];
	const bimiDomain = `default._bimi.${domain}`;
	const bimiOutcome = await queryWithRcode(queryDNS, bimiDomain, 'TXT', timeout);

	// The BIMI record lookup never concluded, so "No BIMI record found" would be an
	// absence nobody measured. (The apex-SPF lookup below stays fail-soft: it only shapes the
	// wording of a verdict this record lookup has already earned. The `_dmarc` lookup is
	// three-state — an unanswered one is `unknown`, never "DMARC not enforcing".)
	if (isInconclusiveRcode(bimiOutcome.rcode)) {
		return buildRcodeAbstentionResult('bimi', 'BIMI', bimiDomain, 'TXT', bimiOutcome.rcode);
	}

	const txtRecords = bimiOutcome.records;

	// Concatenate all TXT records to handle cases where BIMI data is split across multiple records
	const concatenatedTxt = txtRecords.join('');

	// Extract BIMI record from concatenated TXT data
	const bimiMatch = concatenatedTxt.match(/v=bimi1[^]*/i);
	const bimiRecords = bimiMatch ? [bimiMatch[0]] : [];

	// Check DMARC enforcement status — BIMI requires p=quarantine or p=reject
	const dmarc = await probeDmarcEnforcement(domain, queryDNS, timeout);

	if (bimiRecords.length === 0) {
		findings.push(await absentBimiFinding(domain, bimiDomain, dmarc, queryDNS, timeout));
		// No BIMI record observed → control absent.
		return buildCheckResult('bimi', findings, false, false);
	}

	// BIMI record exists: report whether DMARC (its prerequisite) is enforcing, not enforcing or unmeasured
	findings.push(...dmarcPrerequisiteFindings(dmarc, bimiDomain));

	// Check for multiple BIMI records in the concatenated data
	const bimiMatches = concatenatedTxt.match(/v=bimi1/gi);
	if (bimiMatches && bimiMatches.length > 1) {
		findings.push(
			createFinding(
				'bimi',
				'Multiple BIMI records',
				'medium',
				`Found ${bimiMatches.length} BIMI records at ${bimiDomain}. There should be exactly one BIMI record.`,
			),
		);
	}

	const bimi = bimiRecords[0];
	const bimiTags = parseBimiTags(bimi);

	// Extract l= tag — a URI list, so more than one logo location is legal.
	const logoUrls = parseBimiLogoUrls(bimiTags.get('l'));
	const logoUrl = logoUrls[0];

	if (logoUrls.length === 0) {
		findings.push(
			createFinding(
				'bimi',
				'BIMI record missing logo URL',
				'medium',
				`BIMI record at ${bimiDomain} does not contain a logo URL (l= tag). The logo URL is required for email clients to display your brand indicator.`,
			),
		);
	} else {
		// Validate every logo URL format. Only the first is content-validated below (one
		// outbound fetch per check), but a malformed second entry is a real defect and
		// must not pass because the first one happened to be well-formed.
		const invalid = logoUrls.filter((url) => !url.toLowerCase().startsWith('https://') || !logoReferenceIsSvg(url));
		if (invalid.length > 0) {
			const first = invalid[0];
			const issues: string[] = [];
			if (!first.toLowerCase().startsWith('https://')) issues.push('must use HTTPS');
			if (!logoReferenceIsSvg(first)) issues.push('must be an SVG file (SVG Tiny PS format)');
			const extra = invalid.length > 1 ? ` (${invalid.length} of ${logoUrls.length} logo URLs are invalid)` : '';
			findings.push(
				createFinding(
					'bimi',
					'BIMI logo URL invalid format',
					'medium',
					`BIMI logo URL "${first}" is invalid: ${issues.join(' and ')}. BIMI requires an HTTPS URL pointing to an SVG Tiny PS image.${extra}`,
				),
			);
		}
	}

	// Extract a= tag (mark-certificate / authority evidence URL).
	//
	// The a= tag carries a URL and nothing else. A Common Mark Certificate (CMC)
	// publishes it identically to a Verified Mark Certificate (VMC), and telling
	// the two apart would mean fetching and parsing the certificate — a live PKI
	// fetch this DNS check has no budget for. So this branch reports PRESENCE
	// only and must not name the certificate type. Wording-only: severities,
	// finding count and controlPresent/recordPresent are unchanged on both
	// branches, so no score moves (check-bimi-remediation-accuracy.test.ts).
	const authUrl = bimiTags.get('a');

	if (!authUrl) {
		findings.push(
			createFinding(
				'bimi',
				'No BIMI authority evidence (VMC or CMC)',
				'low',
				`BIMI record at ${bimiDomain} does not include an authority evidence URL (a= tag). Gmail displays BIMI logos backed by either a Verified Mark Certificate (VMC) or the lower-cost Common Mark Certificate (CMC); Apple Mail accepts a VMC only. Without a mark certificate, BIMI logos will not appear in most major email clients. Both certificate types are issued by CAs such as DigiCert; check current issuers before purchasing, as the market changes.`,
			),
		);
	} else {
		findings.push(
			createFinding(
				'bimi',
				'BIMI authority evidence present',
				'info',
				`BIMI record includes a mark certificate reference (a= authority evidence): ${authUrl}. The certificate type is not determined from the URL alone.`,
			),
		);
	}

	// If the logo URL is a valid HTTPS SVG reference, validate the SVG content it points at.
	if (logoUrl && logoUrl.toLowerCase().startsWith('https://') && logoReferenceIsSvg(logoUrl)) {
		if (fetchFn) {
			findings.push(...(await validateBimiSvg(logoUrl, fetchFn, BIMI_FETCH_TIMEOUT_MS)));
		} else {
			findings.push(
				createFinding(
					'bimi',
					'BIMI record configured',
					'info',
					`BIMI record found and configured at ${bimiDomain} with a valid HTTPS SVG logo reference.`,
				),
			);
		}
	}

	// controlPresent: a BIMI record exists AND DMARC is enforcing (the record can actually function).
	// A record published without DMARC enforcement is non-functional → not an active hardening signal.
	// recordPresent is the orthogonal publication question and is unconditionally true here: this
	// branch is only reached with a BIMI record in hand, DMARC enforcement notwithstanding.
	return buildCheckResult('bimi', findings, dmarc === 'unknown' ? undefined : dmarc === 'enforcing', true);
}
