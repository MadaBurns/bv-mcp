// SPDX-License-Identifier: BUSL-1.1

/**
 * DNSSEC (DNS Security Extensions) check tool.
 * Thin wrapper around @blackveil/dns-checks — delegates all logic to the shared package.
 */

import { checkDNSSEC, isInconclusiveRcode } from '@blackveil/dns-checks';
import type { DNSQueryFunction, ZoneContext } from '@blackveil/dns-checks';
import { queryDns, DnsQueryError, RecordType } from '../lib/dns';
import { makeQueryDNS } from '../lib/dns-query-adapter';
import { confirmWithSecondaryResolvers } from '../lib/dns-transport';
import { DNS_TIMEOUT_MS } from '../lib/config';
import { resolveZoneApex } from '../lib/zone-apex';
import type { QueryDnsOptions } from '../lib/dns-types';
import { buildCheckResult, createFinding, withVerdict } from '../lib/scoring';
import type { CheckResult, Finding } from '../lib/scoring';
import { buildDnsErrorResult } from '../lib/dns-error-result';
import { readJsonResponseCapped } from '../lib/response-body';

export { parseDnskeyAlgorithm, parseDsRecord } from '@blackveil/dns-checks';

const GOOGLE_DOH_ENDPOINT = 'https://dns.google/resolve';
const AD_CONFIRM_TIMEOUT_MS = 3000;
const DOH_MAX_BODY_BYTES = 512 * 1024;

/** RCODE 2. A validating resolver answers it for a zone whose signatures do not check out. */
const RCODE_SERVFAIL = 2;

/**
 * Outcome of the second-opinion AD probe.
 *
 * ⚠️ FOUR states, and only `refused` supports a broken verdict. `confirmed`: Google validated the
 * zone. `resolves`: Google answered without the AD flag — a validating resolver that hands out the
 * answer has NOT found the zone bogus. `refused`: SERVFAIL, what a bogus zone gets. `unavailable`:
 * no usable answer, so we learned nothing (#1065).
 */
type AdConfirmation = 'confirmed' | 'resolves' | 'refused' | 'unavailable';

/**
 * Ask Google DoH for a validated A answer (CD=0).
 *
 * Returns `unavailable` on transport failure, a non-2xx response, an unusable body or any other
 * inconclusive rcode: "we could not ask" is not "the answer was no".
 */
async function confirmAdWithGoogle(domain: string, timeoutMs = AD_CONFIRM_TIMEOUT_MS): Promise<AdConfirmation> {
	try {
		const url = `${GOOGLE_DOH_ENDPOINT}?name=${encodeURIComponent(domain)}&type=A&cd=0`;
		const resp = await fetch(url, {
			method: 'GET',
			redirect: 'manual',
			headers: { Accept: 'application/dns-json' },
			signal: AbortSignal.timeout(timeoutMs),
		});
		if (!resp.ok) {
			void resp.body?.cancel().catch(() => undefined);
			return 'unavailable';
		}
		const data = await readJsonResponseCapped<{ AD?: boolean; Status?: number }>(resp, DOH_MAX_BODY_BYTES);
		// A capped/unparseable body yields undefined — that is a non-answer, not a negative.
		if (data === undefined || data === null) return 'unavailable';
		if (data.AD === true) return 'confirmed';
		if (data.Status === RCODE_SERVFAIL) return 'refused';
		return typeof data.Status === 'number' && !isInconclusiveRcode(data.Status) ? 'resolves' : 'unavailable';
	} catch {
		return 'unavailable';
	}
}

/**
 * Second opinion on an empty DNSKEY answer beside a published DS. Cloudflare intermittently answers
 * NOERROR with no keys for correctly signed zones, and a scan turns the transport's own empty-answer
 * confirmation off. Asked with CD=1, so a zone with bad signatures still shows its keys. Google only:
 * a configured secondary may forward to Cloudflare, which would not be an independent opinion.
 *
 * Returns the keys, an empty array when the second resolver concluded there are none, or `null` when
 * it could not say.
 */
async function confirmDnskey(target: string, dnsOptions?: QueryDnsOptions): Promise<string[] | null> {
	const answer = await confirmWithSecondaryResolvers(
		target,
		'DNSKEY',
		false,
		dnsOptions?.timeoutMs ?? DNS_TIMEOUT_MS,
		dnsOptions?.dnsSemaphore,
		{ checkingDisabled: true, ...(dnsOptions?.signal ? { signal: dnsOptions.signal } : {}) },
	);
	if ('kind' in answer) return null;
	const keys = (answer.Answer ?? []).filter((record) => record.type === RecordType.DNSKEY).map((record) => record.data);
	return keys.length === 0 && isInconclusiveRcode(answer.Status) ? null : keys;
}

/** Serve `keys` for the target's DNSKEY lookup and pass every other query through. */
function withKnownDnskey(queryDNS: DNSQueryFunction, target: string, keys: string[]): DNSQueryFunction {
	const isTarget = (name: string, type: string): boolean => name === target && type === 'DNSKEY';
	const wrapped: DNSQueryFunction = async (name, type, options) => (isTarget(name, type) ? keys : queryDNS(name, type, options));
	const withRcode = queryDNS.withRcode;
	if (withRcode) {
		wrapped.withRcode = async (name, type, options) =>
			isTarget(name, type) ? { records: keys, rcode: 0 } : withRcode(name, type, options);
	}
	return wrapped;
}

/**
 * The resolvers disagree or did not answer, so there is no DNSSEC verdict to score. Same retryable,
 * non-cacheable shape the package uses for a transient DNS failure (#900): `checkStatus: 'error'`
 * keeps the category OUT of the score, it does not zero it. `observed` carries what was measured
 * regardless of the verdict, such as a deprecated algorithm.
 */
function notAssessed(detail: string, observed: Finding[] = []): CheckResult {
	return withVerdict({
		category: 'dnssec',
		findings: [createFinding('dnssec', 'DNSSEC not assessed', 'info', detail, { errorKind: 'transport_error' }), ...observed],
		score: 0,
		passed: false,
		partial: true,
		checkStatus: 'error' as const,
	});
}

/**
 * Augment a validated DNSSEC result with source metadata.
 *
 * The shared check's structured presence flags are the source of truth: after #793,
 * `controlPresent: true` requires AD + DNSKEY + DS. Re-querying those records here
 * duplicated network work and could mislabel a transient/partial second observation as
 * TLD-inherited, so source attribution is derived from the completed check instead.
 */

function augmentWithSource(domain: string, baseResult: CheckResult): CheckResult {
	if (baseResult.controlPresent !== true || baseResult.recordPresent !== true) return baseResult;

	// Never tag the non-apex attribution note: that finding describes
	// the scanned label's inheritance relationship, while this metadata describes the
	// evaluated zone apex. Tag the first actual DNSSEC verdict/audit finding instead.
	const sourceCarrierIndex = baseResult.findings.findIndex((finding) => finding.title !== 'DNSSEC posture inherited from zone apex');
	if (sourceCarrierIndex >= 0) {
		const findings = baseResult.findings.map((finding, index) =>
			index === sourceCarrierIndex ? { ...finding, metadata: { ...(finding.metadata ?? {}), dnssecSource: 'domain_configured' } } : finding,
		);
		return buildCheckResult('dnssec', findings, baseResult.controlPresent, baseResult.recordPresent);
	}

	const configuredFinding = createFinding(
		'dnssec',
		'DNSSEC configured by domain owner',
		'info',
		`${domain} has DNSKEY and DS records — DNSSEC is explicitly configured by the domain owner.`,
		{ dnssecSource: 'domain_configured' },
	);
	return buildCheckResult('dnssec', [configuredFinding], baseResult.controlPresent, baseResult.recordPresent);
}

/**
 * Check DNSSEC configuration for a domain.
 * Verifies the AD (Authenticated Data) flag, checks for DNSKEY/DS records,
 * and audits algorithm and digest type security.
 * Augments validated results with `dnssecSource: 'domain_configured'` metadata.
 *
 * Neither broken-chain verdict is scored on the primary resolver's word alone:
 *  - "chain of trust incomplete" (DS, no DNSKEY) stands only if a second resolver also sees no key.
 *  - "validation failing" (DS + DNSKEY, no AD) stands only if both resolvers refuse to resolve the
 *    zone. If Google validates it, the check re-runs with the corrected flag.
 * Anything in between is reported as not assessed and left out of the score.
 */
export async function checkDnssec(domain: string, dnsOptions?: QueryDnsOptions, zone?: ZoneContext): Promise<CheckResult> {
	const resolvedZone = zone ?? (await resolveZoneApex(domain, dnsOptions));
	// A non-apex label with no zone of its own inherits DNSSEC posture from its
	// signed zone apex — thread the same target into the source-labelling
	// (augmentWithSource) and AD-confirmation (confirmAdWithGoogle) helpers so
	// they operate on the apex, not the empty subdomain. Apex targets (or an
	// unresolved zone) are unaffected: dnssecTarget === domain.
	const dnssecTarget =
		resolvedZone && !resolvedZone.isApex && resolvedZone.delegationStatus === 'inherited' ? resolvedZone.zoneApex : domain;
	try {
		const queryDNS = makeQueryDNS(dnsOptions);
		let primaryRefused = false;
		const evaluate = async (query: DNSQueryFunction, adOverride?: true): Promise<CheckResult> =>
			(await checkDNSSEC(domain, query, {
				timeout: dnsOptions?.timeoutMs ?? 5000,
				zone: resolvedZone,
				rawQueryDNS: async (d, type, dnssecFlag) => {
					const resp = await queryDns(d, type as Parameters<typeof queryDns>[1], dnssecFlag ?? false, dnsOptions);
					primaryRefused = resp.Status === RCODE_SERVFAIL;
					return { AD: adOverride ?? resp.AD, Answer: resp.Answer };
				},
			})) as CheckResult;

		let activeQuery = queryDNS;
		let baseResult = await evaluate(activeQuery);

		if (baseResult.findings.some((f) => f.title === 'DNSSEC chain of trust incomplete')) {
			const keys = await confirmDnskey(dnssecTarget, dnsOptions);
			if (keys === null) {
				return notAssessed(
					`A DS record is published for ${dnssecTarget}, but one resolver returned no DNSKEY and a second one gave no usable answer. A single unconfirmed reading is not sufficient to report a DNSSEC defect; this control was not assessed.`,
				);
			}
			// Both resolvers see a DS and no key: the chain really is broken.
			if (keys.length === 0) return baseResult;
			activeQuery = withKnownDnskey(queryDNS, dnssecTarget, keys);
			baseResult = await evaluate(activeQuery);
		}

		// checkDNSSEC marks a transient transport failure as inconclusive (checkStatus:'error' + an
		// info "DNSSEC not assessed" finding) rather than throwing — propagate that so a transient DNS
		// failure is excluded from scoring, not misread as "no DNSSEC deployed".
		if (baseResult.checkStatus === 'error') {
			return baseResult;
		}

		// Skip augmentation when DNSSEC is definitively absent, failed, or misconfigured at the domain level.
		// 'DNSSEC island of trust' means the domain has DNSKEY but no parent DS — it is
		// domain-operator-configured but not anchored, rather than TLD-inherited.
		// (A transient transport failure already returned above via checkStatus:'error'.)
		const dnssecAbsent =
			baseResult.findings.some((f) => f.title === 'DNSSEC not enabled') ||
			baseResult.findings.some((f) => f.title === 'DNSSEC island of trust');
		if (dnssecAbsent) {
			return baseResult;
		}

		// The primary resolver's AD flag flaps, so a lone AD=false is not trustworthy enough to score.
		if (baseResult.findings.some((f) => f.title === 'DNSSEC validation failing')) {
			const adConfirmation = await confirmAdWithGoogle(dnssecTarget, dnsOptions?.timeoutMs ?? AD_CONFIRM_TIMEOUT_MS);
			if (adConfirmation === 'confirmed') {
				return augmentWithSource(dnssecTarget, await evaluate(activeQuery, true));
			}
			// Neither resolver will hand out an answer for the zone: it is broken.
			if (adConfirmation === 'refused' && primaryRefused) return baseResult;
			return notAssessed(
				adConfirmation === 'unavailable'
					? `The primary resolver reported DNSSEC validation failing for ${dnssecTarget}, but the independent confirmation lookup did not answer. The AD flag is known to flap between resolvers, so this single unconfirmed reading is not sufficient to report a DNSSEC defect; this control was not assessed.`
					: `DNSKEY and DS records are published for ${dnssecTarget} and neither resolver confirmed validation, but at least one validating resolver still answers for it, which it would not do for a broken zone. This control was not assessed.`,
				baseResult.findings.filter((f) => f.title !== 'DNSSEC validation failing'),
			);
		}

		return augmentWithSource(dnssecTarget, baseResult);
	} catch (err) {
		// Defense-in-depth: the package check swallows its own DNS failures today, so this is
		// latent — but it must still produce the documented Worker-side abstention (score 0 +
		// partial + checkStatus 'error', see CLAUDE.md "DNS-failure resilience"), never an
		// info-only score-100 result that scan_domain would neither retry nor keep out of cache.
		if (err instanceof DnsQueryError) {
			return buildDnsErrorResult('dnssec', 'DNSSEC', err);
		}
		throw err;
	}
}
