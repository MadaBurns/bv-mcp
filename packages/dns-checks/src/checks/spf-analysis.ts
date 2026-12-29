// SPDX-License-Identifier: BUSL-1.1

/**
 * SPF record analysis helpers.
 * Pure functions for analyzing SPF lookup budgets, extracting signal domains,
 * and checking broad IP ranges.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { DNSQueryFunction, Finding } from '../types';
import { createFinding } from '../check-utils';
import { isInconclusiveRcode, queryWithRcode } from '../dns-rcode';
import {
	type AddressFamily,
	type AddressRange,
	addressRange,
	coveredFamily,
	everyAddress,
	hostTermKey,
	type HostTerm,
	type HostTermMatches,
	hostTerms,
} from './spf-address-coverage';

/** Known risky SPF mechanisms that allow broad sending. */
export const RISKY_MECHANISMS = ['+all', '?all'];

/**
 * UDP payload threshold (bytes) above which a DNS response is truncated and
 * forces TCP fallback (classic 512-byte limit, RFC 1035 §4.2.1 / RFC 7208 §3.4).
 */
export const DNS_UDP_LIMIT_BYTES = 512;

/** Warning threshold: TXT RRset approaching the 512-byte UDP limit. */
export const DNS_UDP_WARN_BYTES = 450;

/** Fixed per-resource-record wire overhead (bytes) assuming answer-section name compression. */
const TXT_RR_OVERHEAD_BYTES = 12; // 2 (compressed NAME ptr) + 2 TYPE + 2 CLASS + 4 TTL + 2 RDLENGTH

/** Maximum payload of a single DNS character-string (RFC 1035 §3.3.14). */
const MAX_CHARACTER_STRING_BYTES = 255;

/**
 * Estimate the answer-section wire size (bytes) of a domain's full TXT RRset.
 *
 * A DoH-based scanner always receives the full (TCP-equivalent) response, so it
 * never observes UDP truncation directly. This estimator reconstructs the size a
 * legacy resolver would see over UDP, where exceeding 512 bytes forces a TCP
 * retry that some restrictive middleboxes / legacy resolvers never perform —
 * silently dropping part of the SPF policy (RFC 7208 §3.4).
 *
 * Per TXT record: fixed RR overhead + the string payload + one length octet per
 * 255-byte character-string chunk (a TXT RDATA is one or more length-prefixed
 * character-strings; strings longer than 255 bytes are split). String byte length
 * is measured as UTF-8 to match wire encoding.
 */
export function estimateTxtRrsetBytes(records: string[]): number {
	return records.reduce((total, record) => {
		const byteLength = new TextEncoder().encode(record).length;
		// At least one character-string even for an empty record.
		const chunks = Math.max(1, Math.ceil(byteLength / MAX_CHARACTER_STRING_BYTES));
		return total + TXT_RR_OVERHEAD_BYTES + byteLength + chunks;
	}, 0);
}

/** Maximum recursion depth for SPF include expansion. */
export const MAX_RECURSION_DEPTH = 10;

/** Maximum total DNS queries during recursive expansion. */
export const MAX_RECURSIVE_QUERIES = 10;

/** Terms that query DNS in one evaluation; one more is a PermError (RFC 7208 §4.6.4). */
const SPF_LOOKUP_LIMIT = 10;

export type SpfLookupAnalysis = {
	count: number;
	mechanisms: string[];
};

/** What the include/redirect walk read at one target name. */
export type SpfTargetObservation =
	| { status: 'record'; record: string; /** More than one SPF record: a PermError (RFC 7208 §4.5). */ multiple?: true }
	| { status: 'no-record' }
	| { status: 'unreadable' };

/**
 * What a TXT answer says about SPF at one name. Every element of `txtRecords` is one whole record.
 * One that does not begin with the version is not SPF, a leading space included (RFC 7208 §4.5).
 */
export function observeSpfRecord(txtRecords: string[]): SpfTargetObservation {
	const [record, ...others] = txtRecords.filter((txt) => /^v=spf1(\s|$)/i.test(txt));
	if (record === undefined) return { status: 'no-record' };
	return { status: 'record', record, ...(others.length > 0 ? { multiple: true } : {}) };
}

export type RecursiveState = {
	/** Filled by the walk with what each queried target answered. */
	targets?: Map<string, SpfTargetObservation>;
	totalQueries: number;
	visited: Set<string>;
	cache: Map<string, SpfLookupAnalysis>;
	findings: Finding[];
	circularDetected: boolean;
};

/**
 * The record's terms as an evaluator sees them: RFC 7208 §6.1 says a `redirect=` modifier
 * MUST be ignored when the record has an `all` mechanism anywhere, so it is dropped here —
 * neither counted toward the §4.6.4 budget nor followed. Matches `resolve_spf_chain`.
 * A record without an `all` term is returned unchanged.
 */
function withoutIgnoredRedirect(spfRecord: string): string {
	const terms = spfRecord.split(/\s+/);
	if (!terms.some((term) => /^[+?~-]?all$/i.test(term))) return spfRecord;
	return terms.filter((term) => !/^[+?~-]?redirect=/i.test(term)).join(' ');
}

/**
 * Count SPF mechanisms that consume DNS lookups in a single record (non-recursive).
 * RFC 7208 limits evaluation to 10 DNS-mechanism lookups.
 */
export function analyzeSpfLookupBudget(spfRecord: string): SpfLookupAnalysis {
	const mechanisms: string[] = [];
	for (const token of withoutIgnoredRedirect(spfRecord).split(/\s+/)) {
		if (!token) continue;
		const normalized = token.replace(/^[+\-~?]/, '').toLowerCase();
		if (normalized.startsWith('include:')) mechanisms.push('include');
		else if (normalized === 'a' || normalized.startsWith('a:') || normalized.startsWith('a/')) mechanisms.push('a');
		else if (normalized === 'mx' || normalized.startsWith('mx:') || normalized.startsWith('mx/')) mechanisms.push('mx');
		else if (normalized === 'ptr' || normalized.startsWith('ptr:')) mechanisms.push('ptr');
		else if (normalized.startsWith('exists:')) mechanisms.push('exists');
		else if (normalized.startsWith('redirect=')) mechanisms.push('redirect');
		// Note: a redirect= that is in effect is counted as a lookup-consuming term per
		// RFC 7208 §4.6.4 (the lookup-limit rule explicitly counts the redirect modifier).
		// This +1 is the redirect term's own lookup; the target record's mechanisms are
		// added separately when countRecursiveLookups recurses into it (no double-count).
		// One ignored beside an `all` mechanism never reaches this loop (withoutIgnoredRedirect).
	}

	return { count: mechanisms.length, mechanisms };
}

/**
 * Extract include domains and redirect domain from an SPF record.
 * Used by scan-domain provider inference — do not change the return shape.
 */
export function extractSpfSignalDomains(spfRecord: string): { includeDomains: string[]; redirectDomain?: string } {
	const includeDomains = Array.from(spfRecord.matchAll(/\binclude:([^\s]+)/gi))
		.map((match) => match[1].trim().toLowerCase())
		.filter((domain) => domain.length > 0);

	const redirectMatch = spfRecord.match(/\bredirect=([^\s]+)/i);
	const redirectDomain = redirectMatch?.[1]?.trim().toLowerCase();

	return {
		includeDomains,
		...(redirectDomain ? { redirectDomain } : {}),
	};
}

/** Extract domains referenced by include: and redirect= mechanisms. */
export function extractLookupDomains(spfRecord: string): { includes: string[]; redirect?: string } {
	const includes: string[] = [];
	let redirect: string | undefined;

	for (const token of spfRecord.split(/\s+/)) {
		if (!token) continue;
		const normalized = token.replace(/^[+\-~?]/, '').toLowerCase();
		if (normalized.startsWith('include:')) {
			const domain = normalized.slice('include:'.length);
			if (domain) includes.push(domain);
		} else if (normalized.startsWith('redirect=')) {
			const domain = normalized.slice('redirect='.length);
			if (domain) redirect = domain;
		}
	}

	return { includes, redirect };
}

/**
 * Recursively count all DNS-lookup-generating mechanisms across SPF include chains.
 * Tracks visited domains to detect circular includes.
 */
export async function countRecursiveLookups(
	spfRecord: string,
	depth: number,
	state: RecursiveState,
	queryDNS: DNSQueryFunction,
	timeout?: number,
): Promise<number> {
	const local = analyzeSpfLookupBudget(spfRecord);
	let totalCount = local.count;

	if (depth >= MAX_RECURSION_DEPTH) {
		return totalCount;
	}

	const { includes, redirect } = extractLookupDomains(withoutIgnoredRedirect(spfRecord));
	const domainsToResolve = [...includes];
	if (redirect) domainsToResolve.push(redirect);

	for (const targetDomain of domainsToResolve) {
		if (state.visited.has(targetDomain)) {
			if (!state.circularDetected) {
				state.circularDetected = true;
				state.findings.push(
					createFinding(
						'spf',
						'Circular SPF include detected',
						'high',
						`SPF include chain contains a circular reference involving ${targetDomain}. This will cause SPF evaluation to fail.`,
					),
				);
			}
			continue;
		}

		if (state.cache.has(targetDomain)) {
			totalCount += state.cache.get(targetDomain)!.count;
			continue;
		}

		if (state.totalQueries >= MAX_RECURSIVE_QUERIES) {
			break;
		}

		state.visited.add(targetDomain);
		state.totalQueries++;

		try {
			const { records: txtRecords, rcode } = await queryWithRcode(queryDNS, targetDomain, 'TXT', timeout ?? 5000);
			state.targets?.set(targetDomain, isInconclusiveRcode(rcode) ? { status: 'unreadable' } : observeSpfRecord(txtRecords));
			const nestedSpf = txtRecords.find((record) => record.toLowerCase().startsWith('v=spf1'));

			if (nestedSpf) {
				const nestedCount = await countRecursiveLookups(nestedSpf, depth + 1, state, queryDNS, timeout);
				state.cache.set(targetDomain, { count: nestedCount, mechanisms: [] });
				totalCount += nestedCount;
			}
		} catch {
			state.targets?.set(targetDomain, { status: 'unreadable' });
			// DNS query failed for nested domain — local mechanism count already includes the lookup.
		}

		state.visited.delete(targetDomain);
	}

	return totalCount;
}

/**
 * Check for overly broad IP ranges in SPF record.
 * Returns findings for ip4 prefixes <= /8 and ip6 prefixes <= /16.
 */
export function checkBroadIpRanges(spfRecord: string, metadata: Record<string, unknown>): Finding[] {
	const findings: Finding[] = [];

	for (const token of spfRecord.split(/\s+/)) {
		if (!token) continue;
		const normalized = token.replace(/^[+\-~?]/, '').toLowerCase();

		const ip4Match = normalized.match(/^ip4:([^/]+)(?:\/(\d+))?$/);
		if (ip4Match) {
			const prefix = ip4Match[2] ? parseInt(ip4Match[2], 10) : 32;
			if (prefix <= 8) {
				findings.push(
					createFinding(
						'spf',
						'Overly broad IP range',
						'high',
						`SPF record contains "${token}" which authorizes an extremely large IP range (/${prefix}). This undermines SPF protection by allowing too many servers to send mail.`,
						metadata,
					),
				);
			}
		}

		const ip6Match = normalized.match(/^ip6:([^/]+)(?:\/(\d+))?$/);
		if (ip6Match) {
			const prefix = ip6Match[2] ? parseInt(ip6Match[2], 10) : 128;
			if (prefix <= 16) {
				findings.push(
					createFinding(
						'spf',
						'Overly broad IPv6 range',
						'high',
						`SPF record contains "${token}" which authorizes an extremely large IPv6 range (/${prefix}). This undermines SPF protection by allowing too many servers to send mail.`,
						metadata,
					),
				);
			}
		}
	}

	return findings;
}

/**
 * Detect a no-send SPF policy: `-all`/`~all` with zero mechanisms authorizing
 * any sender. Such a domain has declared that nothing may send mail as it.
 *
 * Lives here rather than in `check-spf.ts` because two checks reason about it:
 * `check-spf` surfaces it as `metadata.noSendPolicy` (which the Worker's scan
 * post-processing reads), and `check-bimi` uses it to avoid recommending BIMI to
 * a domain that cannot send email. It was briefly duplicated across the two —
 * the same drift hazard that required a tripwire for the SPF trust-surface
 * catalog. One definition, imported twice.
 */
export function isNoSendPolicy(spf: string): boolean {
	const allMatch = spf.match(/[+?~-]all/i);
	if (!allMatch) return false;
	const qualifier = allMatch[0][0];
	if (qualifier !== '-' && qualifier !== '~') return false;
	const hasAuthorizing = /\b(include:|a[:/\s]|a$|mx[:/\s]|mx$|ptr[:/\s]|ptr$|ip4:|ip6:|redirect=|exists:)/i.test(spf);
	return !hasAuthorizing;
}

/** `ip4` address: four decimal octets without leading zeros. */
function isIp4Address(address: string): boolean {
	const octets = address.split('.');
	return octets.length === 4 && octets.every((octet) => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255);
}

/** `ip6` address, parsed by the URL standard's IPv6 parser. */
function isIp6Address(address: string): boolean {
	if (!/^[0-9a-f:.]+$/i.test(address)) return false;
	try {
		new URL(`http://[${address}]`);
		return true;
	} catch {
		return false;
	}
}

/** A well-formed macro (§7.1). */
const SPF_MACRO = /%(?:\{[slodiphcrtv]\d*r?[-.+,/_=]*\}|[%_-])/gi;

/** `domain-spec`, with each macro already replaced by a space: ends in a macro, or in a dot and a last label that is not all digits. */
function isSpfDomainSpec(spec: string): boolean {
	if (spec.endsWith(' ')) return true;
	const label = spec.replace(/\.$/, '').match(/\.([a-z0-9-]+)$/i)?.[1];
	return label !== undefined && !/^-|-$|^\d+$/.test(label);
}

/** One term against the RFC 7208 §12 grammar. */
function isValidSpfTerm(rawTerm: string): boolean {
	// Every term is visible ASCII.
	if (/[^\x21-\x7e]/.test(rawTerm)) return false;
	// A term holds no space, so a space can stand for a macro. A `%` left over is malformed.
	const term = rawTerm.replace(SPF_MACRO, ' ');
	if (term.includes('%')) return false;
	// A modifier takes no qualifier; unknown modifiers are allowed (§6).
	const modifier = term.match(/^([a-z][a-z0-9_.-]*)=(.*)$/i);
	if (modifier) return !/^(redirect|exp)$/i.test(modifier[1]) || isSpfDomainSpec(modifier[2]);

	const mechanism = term.replace(/^[+?~-]/, '');
	if (/^(all|ptr)$/i.test(mechanism)) return true;
	const named = mechanism.match(/^(?:include|exists|ptr):(.+)$/i);
	if (named) return isSpfDomainSpec(named[1]);
	const host = mechanism.match(/^(?:a|mx)(?::([^/]+))?(\/(\d|[12]\d|3[0-2]))?(\/\/(\d|[1-9]\d|1[01]\d|12[0-8]))?$/i);
	if (host) return host[1] === undefined || isSpfDomainSpec(host[1]);
	const ip = mechanism.match(/^ip([46]):([^/]+)(?:\/(0|[1-9]\d{0,2}))?$/i);
	if (!ip) return false;
	const [, family, address, prefix] = ip;
	if (prefix !== undefined && Number(prefix) > (family === '4' ? 32 : 128)) return false;
	return family === '4' ? isIp4Address(address) : isIp6Address(address);
}

/** Terms that make a receiver return PermError: malformed, unknown, or a repeated `redirect=`/`exp=`. */
export function findSpfSyntaxErrors(spfRecord: string): string[] {
	const seenModifiers = new Set<string>();
	// Only a space separates terms (§12). `\s` and `trim()` would also drop a tab or a no-break space.
	return spfRecord
		.replace(/^\s*v=spf1/i, '')
		.split(' ')
		.filter((term) => {
			if (term === '') return false;
			const name = term.match(/^(redirect|exp)=/i)?.[1].toLowerCase();
			if (name !== undefined) {
				if (seenModifiers.has(name)) return true;
				seenModifiers.add(name);
			}
			return !isValidSpfTerm(term);
		});
}

/**
 * Metadata for a finding about a record that does not work as published. Advisory: it changes no
 * score, and declares `missingControl: false` so its wording is never read as an absent control.
 */
function defectMetadata(metadata: Record<string, unknown>): Record<string, unknown> {
	return { ...metadata, spfDefect: true, missingControl: false, penaltyOverride: 0 };
}

/**
 * Include/redirect targets whose lookup did not complete. A note, not a finding: a failed lookup
 * comes and goes between runs, and a finding that does reads as a change. Macro targets are skipped.
 */
export function unreadableSpfTargets(targets: Map<string, SpfTargetObservation>): string[] {
	return [...targets].filter(([target, observed]) => observed.status === 'unreadable' && !target.includes('%')).map(([target]) => target);
}

/** What lets every server in: an `all` that passes, or ranges that cover every address of a family. */
type OpenBy = 'all' | AddressFamily;

/**
 * What a record answers for a server that no narrower rule lists. `via` names the include and
 * redirect targets that lead to the open rule, nearest first. `unknown` means a lookup that was not
 * answered could decide the result. `not-asked` means the walk stopped before a name the evaluation
 * needs. `ranges` are addresses that pass although the result is not a pass for everyone.
 */
type UnlistedSenderResult =
	| { result: 'pass'; via: string[]; by: OpenBy }
	| { result: 'no-pass' | 'permerror' | 'unknown' | 'not-asked'; ranges: AddressRange[] };

/** What one evaluation reads and counts. */
interface SpfEvaluation {
	targets: Map<string, SpfTargetObservation>;
	hosts: HostTermMatches;
	lookups: number;
}

/** The result at one name, from what the lookup walk observed there. */
function evaluateTarget(target: string, evaluation: SpfEvaluation): UnlistedSenderResult {
	// A macro target is expanded per message, so the literal name says nothing.
	if (target.includes('%')) return { result: 'unknown', ranges: [] };
	const observed = evaluation.targets.get(target);
	if (observed === undefined) return { result: 'not-asked', ranges: [] };
	if (observed.status === 'unreadable') return { result: 'unknown', ranges: [] };
	if (observed.status === 'no-record' || observed.multiple) return { result: 'permerror', ranges: [] };
	const nested = evaluateUnlistedSender(observed.record, target, evaluation);
	return nested.result === 'pass' ? { ...nested, via: [target, ...nested.via] } : nested;
}

/**
 * Evaluate a record as RFC 7208 does for a server that no address term lists, then for its address
 * terms together. Ranges that a term lets in are settled where the term stands, so nothing after
 * them, a PermError included, takes them back.
 */
function evaluateUnlistedSender(spfRecord: string, name: string, evaluation: SpfEvaluation): UnlistedSenderResult {
	if (findSpfSyntaxErrors(spfRecord).length > 0) return { result: 'permerror', ranges: [] };
	const outcome = evaluateTerms(spfRecord, name, evaluation);
	if (outcome.result === 'pass') return outcome;
	const family = coveredFamily(outcome.ranges);
	return family ? { result: 'pass', via: [], by: family } : outcome;
}

/** The addresses that a passing `ip4:`, `ip6:`, `a` or `mx` term lets in, and whether a lookup it needed was not answered. */
function termAddresses(term: string, name: string, hosts: HostTermMatches): { ranges: AddressRange[]; unread: boolean } {
	const range = addressRange(term);
	if (range) return { ranges: [range], unread: false };
	const readings = hostTerms(term, name).map((host) => ({ family: host.family, match: hosts.get(hostTermKey(host)) ?? 'unread' }));
	return {
		ranges: readings.filter(({ match }) => match === 'match').map(({ family }) => everyAddress(family)),
		unread: readings.some(({ match }) => match === 'unread'),
	};
}

/**
 * The terms in order: the first `all`, or include whose target passes, decides, and `redirect=`
 * applies only when none did. Asks nothing: it reads what the lookups already observed. A loop ends
 * at the lookup limit.
 */
function evaluateTerms(spfRecord: string, name: string, evaluation: SpfEvaluation): UnlistedSenderResult {
	const isRedirect = (term: string) => /^redirect=/i.test(term);
	const terms = withoutIgnoredRedirect(spfRecord).split(/\s+/);
	const ranges: AddressRange[] = [];
	let unread = false;
	// A term that refuses some servers takes them out of any range after it, so no later range counts.
	let refused = false;
	for (const term of [...terms.filter((t) => !isRedirect(t)), ...terms.filter(isRedirect)]) {
		const passes = !/^[?~-]/.test(term);
		if (/^[+?~-]?all$/i.test(term)) {
			if (passes) return { result: 'pass', via: [], by: 'all' };
			break;
		}
		if (analyzeSpfLookupBudget(term).count > 0 && ++evaluation.lookups > SPF_LOOKUP_LIMIT) return { result: 'permerror', ranges };
		if (!passes) refused = true;

		const { includes, redirect } = extractLookupDomains(term);
		const target = redirect ?? includes[0];
		if (target === undefined) {
			const matched = termAddresses(term, name, evaluation.hosts);
			if (passes && !refused) ranges.push(...matched.ranges);
			unread ||= passes && matched.unread;
			continue;
		}
		const nested = evaluateTarget(target, evaluation);
		if (nested.result === 'pass') {
			if (!passes) break;
			if (nested.by === 'all' || !refused) return nested;
			continue;
		}
		if (passes && !refused) ranges.push(...nested.ranges);
		if (nested.result === 'permerror' || nested.result === 'not-asked') return { result: nested.result, ranges };
		if (nested.result === 'unknown') {
			// A working rule behind a plain include either passes or is stepped over, so a later
			// pass still holds. One with a qualifier could refuse the server first.
			if (!passes) return { result: 'unknown', ranges };
			unread = true;
		}
	}
	return { result: unread ? 'unknown' : 'no-pass', ranges };
}

/** Where a record that lets every server send is, and what in it does. */
export interface OpenSpf {
	/** The names from the domain to that record. The domain alone means its own record, with what it includes. */
	path: string[];
	by: OpenBy;
}

/**
 * What lets every server pass SPF for `domain`, or `undefined` when nothing shows that every server
 * does. `observed` holds what each name answered, `domain` included, keyed in lower case. `hosts`
 * holds what was looked up for {@link openHostTerms}; without it no `a` or `mx` term counts.
 */
export function findOpenSpf(
	domain: string,
	observed: Map<string, SpfTargetObservation>,
	hosts: HostTermMatches = new Map(),
): OpenSpf | undefined {
	const evaluated = evaluateTarget(domain.toLowerCase(), { targets: observed, hosts, lookups: 0 });
	return evaluated.result === 'pass' ? { path: evaluated.via, by: evaluated.by } : undefined;
}

/** The `path` of {@link findOpenSpf}. */
export function findOpenSpfPath(domain: string, observed: Map<string, SpfTargetObservation>): string[] | undefined {
	return findOpenSpf(domain, observed)?.path;
}

/** The terms in the observed records that let every server in when their name has an address. */
export function openHostTerms(observed: Map<string, SpfTargetObservation>): HostTerm[] {
	return [...observed].flatMap(([name, seen]) =>
		seen.status === 'record' ? seen.record.split(/\s+/).flatMap((term) => hostTerms(term, name)) : [],
	);
}

/**
 * Syntax errors, unusable include/redirect targets and a redirect that lands on a permissive
 * record. Reads only what the lookup walk already observed; a target the walk never queried
 * (query budget) is not judged. `openReported` says the permissive record already has its own
 * finding, so it is not named again.
 */
export function findSpfDefects(
	spfRecord: string,
	targets: Map<string, SpfTargetObservation>,
	metadata: Record<string, unknown>,
	openReported: boolean,
): Finding[] {
	const findings: Finding[] = [];

	const errors = findSpfSyntaxErrors(spfRecord);
	if (errors.length > 0) {
		const listed = errors
			.slice(0, 5)
			.map((term) => `"${term.slice(0, 60)}"`)
			.join(', ');
		findings.push(
			createFinding(
				'spf',
				'SPF syntax error',
				'low',
				`The SPF record contains terms that are not valid SPF: ${listed}. RFC 7208 has receivers return PermError for a record with a syntax error, so the policy is not applied as written.`,
				defectMetadata(metadata),
			),
		);
	}

	const redirects = new Set<string>();
	for (const observed of targets.values()) {
		if (observed.status === 'record') {
			const { redirect } = extractLookupDomains(withoutIgnoredRedirect(observed.record));
			if (redirect) redirects.add(redirect);
		}
	}
	const { redirect: apexRedirect } = extractLookupDomains(withoutIgnoredRedirect(spfRecord));
	if (apexRedirect) redirects.add(apexRedirect);

	for (const [target, observed] of targets) {
		// A macro target is expanded per message, so the literal name says nothing.
		if (target.includes('%')) continue;
		const term = redirects.has(target) ? 'redirect' : 'include';
		if (observed.status === 'no-record') {
			findings.push(
				createFinding(
					'spf',
					`SPF ${term} points to a name without SPF`,
					'low',
					`The SPF ${term} target ${target} publishes no SPF policy. RFC 7208 has receivers return PermError when evaluation reaches it.`,
					defectMetadata(metadata),
				),
			);
		}
	}

	if (openReported) return findings;

	// Follow the apex record's own redirect chain to the record that decides the result.
	const followed = new Set<string>();
	let next = apexRedirect;
	while (next !== undefined && !followed.has(next)) {
		followed.add(next);
		const observed = targets.get(next);
		if (observed?.status !== 'record') break;
		const all = observed.record.split(/\s+/).find((term) => /^[+?~-]?all$/i.test(term));
		if (all !== undefined) {
			const qualifier = all.toLowerCase() === 'all' ? '+all' : all.toLowerCase();
			if (RISKY_MECHANISMS.includes(qualifier)) {
				findings.push(
					createFinding(
						'spf',
						`SPF redirect target allows any sender: ${qualifier}`,
						'low',
						`The SPF record redirects to ${next}, whose record ends in "${qualifier}". That policy applies to this domain, so ${qualifier === '+all' ? 'any server is allowed to send as it' : 'no server is refused'}.`,
						defectMetadata(metadata),
					),
				);
			}
			break;
		}
		next = extractLookupDomains(observed.record).redirect;
	}

	return findings;
}
