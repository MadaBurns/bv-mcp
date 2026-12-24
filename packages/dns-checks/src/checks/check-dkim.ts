// SPDX-License-Identifier: BUSL-1.1

/**
 * DKIM (DomainKeys Identified Mail) check.
 * Queries common DKIM selector TXT records and validates configuration.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { CheckResult, DNSQueryFunction, Finding } from '../types';
import { buildCheckResult, buildNotAssessedResult, createFinding } from '../check-utils';
import { isInconclusiveRcode, queryWithRetry } from '../dns-rcode';
import { SUBJECT_TERMS_METADATA_KEY } from '../scoring/model';
import { sanitizeStructuredString } from '../scoring/metadata-sanitize';
import {
	analyzeHashRestriction,
	analyzeKeyStrength,
	analyzeServiceTypes,
	consolidateSelectorProbeKeyStrengthFindings,
	describeDkimKey,
	type DkimKeyInventoryEntry,
	getDkimTagValue,
	parseDkimFlags,
} from './dkim-analysis';
import { COMMON_DKIM_SELECTORS } from './dkim-selectors';
import { attributeCnameChain } from './dkim-saas-attribution';
import {
	detectWildcardRevocation,
	isExplainedByWildcard,
	WILDCARD_KEYS_REVOKED_DETAIL,
	wildcardRevocationFinding,
	wildcardUnreadFinding,
	wildcardUnreadResult,
} from './dkim-wildcard-revocation';

/** Maximum CNAME hops to follow when probing a selector. */
const MAX_CNAME_HOPS = 5;

/**
 * Probe a selector's TXT record and, only if records are found, walk the
 * CNAME chain to populate `chain` for SaaS attribution.
 *
 * The DNS query function may transparently follow CNAMEs when answering a
 * TXT query (most DoH resolvers do), so the chain walk via explicit CNAME
 * queries is the only way to recover the delegation path. We restrict
 * those extra queries to selectors that actually returned TXT records, so
 * the negative-probe path (the common case) still costs one query per
 * selector.
 *
 * `answered` records whether the TXT probe actually reached a resolver and
 * came back with a CONCLUSION (issue #948). A thrown TXT query is NOT "no record
 * published" — it is no measurement at all, and treating the two alike let a total
 * resolver failure read as 41 absent selectors and score a confident 50. A SERVFAIL
 * or REFUSED is the same non-measurement wearing an HTTP 200, so it clears `answered`
 * too. Only the TXT probe clears it: the CNAME chain walk below runs solely to
 * attribute an already-found record to a SaaS provider, so a failure there loses
 * attribution detail, never the evidence that the selector answered.
 */
async function probeSelectorWithCname(
	queryDNS: DNSQueryFunction,
	name: string,
	timeout: number,
): Promise<{ records: string[]; chain: string[]; answered: boolean }> {
	let records: string[] = [];
	let answered = true;
	try {
		const outcome = await queryWithRetry(queryDNS, name, 'TXT', timeout);
		// A SERVFAIL/REFUSED arrives as an EMPTY answer set over HTTP 200, so without the
		// rcode it is byte-identical to "this selector publishes no key" — the same
		// zero-evidence state as the throw below, and it clears `answered` the same way.
		if (isInconclusiveRcode(outcome.rcode)) {
			return { records: [], chain: [], answered: false };
		}
		records = outcome.records.filter((r) => r.toLowerCase().includes('v=dkim1') || r.includes('p='));
	} catch {
		records = [];
		answered = false;
	}
	if (records.length === 0) return { records, chain: [], answered };

	const chain: string[] = [];
	let current = name;
	for (let hop = 0; hop < MAX_CNAME_HOPS; hop++) {
		let target: string | undefined;
		try {
			const cnameAnswers = await queryDNS(current, 'CNAME', { timeout });
			target = cnameAnswers[0]?.replace(/\.$/, '');
		} catch {
			target = undefined;
		}
		if (!target) break;
		chain.push(target);
		current = target;
	}
	return { records, chain, answered };
}

/**
 * Check DKIM records for a domain.
 * Probes common selectors at <selector>._domainkey.<domain>.
 * Optionally accepts a specific selector to check.
 */
export async function checkDKIM(
	domain: string,
	queryDNS: DNSQueryFunction,
	options?: { timeout?: number; selector?: string },
): Promise<CheckResult> {
	const timeout = options?.timeout ?? 5000;
	const selector = options?.selector;
	const findings: Finding[] = [];
	const selectorsToCheck = selector ? [selector] : [...COMMON_DKIM_SELECTORS];
	const foundSelectors: string[] = [];
	let hasValidKey = false;
	// Structured key type/size for every published key record (result.metadata.dkimKeys).
	// Observational only: nothing below reads it, so it cannot move a score or a finding.
	const keyInventory: DkimKeyInventoryEntry[] = [];

	// Check each selector in parallel (TXT + CNAME chain for SaaS attribution), plus one
	// or two made-up names when probing, to recognise a wildcard revocation record.
	const selectorLookups = Promise.all(
		selectorsToCheck.map(async (sel) => {
			const name = `${sel}._domainkey.${domain}`;
			const { records, chain, answered } = await probeSelectorWithCname(queryDNS, name, timeout);
			return { selector: sel, records, chain, answered };
		}),
	);
	const [results, wildcardReading] = await Promise.all([
		selectorLookups,
		selector ? 'not-revoked' : detectWildcardRevocation(queryDNS, domain, timeout, selectorLookups),
	]);
	// Selectors that read as nothing more than a revoked key, which is what a wildcard gives.
	const revokedOnly = new Map<string, Finding>();

	// Issue #948 — how much of the selector set actually got measured.
	const answeredSelectors = results.filter((r) => r.answered).map((r) => r.selector);
	const unmeasuredSelectors = results.filter((r) => !r.answered).map((r) => r.selector);

	for (const result of results) {
		if (result.records.length > 0) {
			const findingsBefore = findings.length;
			foundSelectors.push(result.selector);
			const delegatedTo = attributeCnameChain(result.chain);

			// Multiple DKIM RRs published at one selector.
			// RFC 6376 §3.6.2 (Resource Record Types for Key Storage) leaves verifier
			// behaviour undefined when a selector resolves to
			// more than one key record, so which key validates a signature is not something the
			// domain owner controls. This is NOT the long-key-split case: the resolver layer
			// rejoins the multiple character-strings of a single TXT RR before we see it, so two
			// surviving DKIM-shaped entries here are two distinct RRs — the shape a stale key left
			// behind by a half-finished rotation takes, and the shape an injected rogue key would
			// take alongside the legitimate one.
			if (result.records.length > 1) {
				findings.push(
					createFinding(
						'dkim',
						`Multiple DKIM records at one selector: ${result.selector}`,
						'low',
						`DKIM selector "${result.selector}" publishes ${result.records.length} separate key records. RFC 6376 §3.6.2 leaves it undefined which one a verifier uses, so signing outcomes are not deterministic — a stale key from an incomplete rotation can validate signatures the current key would reject. Publish exactly one key record per selector and use a fresh selector name to rotate.`,
						{
							recordCount: result.records.length,
							selector: result.selector,
							...(delegatedTo ? { delegatedTo } : {}),
						},
					),
				);
			}

			// Validate each DKIM record
			for (const record of result.records) {
				const publicKey = getDkimTagValue(record, 'p');
				const isRevoked = publicKey === '';
				// RFC 6376 §3.6.1 makes `p=` a REQUIRED tag, so a key record that omits it carries
				// no key material and cannot verify a signature. Absent (`undefined`) and
				// present-but-empty (`''`, a deliberate revocation) are both non-functional, but
				// only the second is an administrative act, so they are reported separately and
				// only real key material counts as a valid key.
				const hasKeyMaterial = publicKey !== undefined && publicKey !== '';
				keyInventory.push(describeDkimKey(sanitizeStructuredString(result.selector), publicKey, getDkimTagValue(record, 'k')));

				// Check for empty public key (revoked)
				if (isRevoked) {
					findings.push(
						createFinding(
							'dkim',
							`Revoked DKIM key: ${result.selector}`,
							'medium',
							`DKIM selector "${result.selector}" has an empty public key (p=), indicating the key has been revoked.`,
						),
					);
				} else if (!hasKeyMaterial) {
					findings.push(
						createFinding(
							'dkim',
							`DKIM key record has no public key: ${result.selector}`,
							// Mirrors the revoked-key rating exactly: `medium` while another selector still
							// verifies, escalated to `high` by the !hasValidKey pass below. A keyless record and
							// a revoked one are equally unable to verify a signature; only the intent differs,
							// and intent does not move the score.
							'medium',
							`DKIM selector "${result.selector}" publishes a key record with no key material — RFC 6376 §3.6.1 requires a "p=" tag carrying the base64 public key, so nothing can verify a signature made with this selector. Publish the full key, or remove the record if the selector is retired.`,
							{
								selector: result.selector,
								// A graded deficiency in a record that IS published, not an absent
								// control — declaring it keeps the score off the prose-inference
								// zeroing path (see findingsIndicateMissingControl).
								missingControl: false,
								[SUBJECT_TERMS_METADATA_KEY]: [result.selector],
							},
						),
					);
				} else {
					hasValidKey = true;
				}

				// Check key type (should be rsa or ed25519).
				// Tag-aware parse, as `t=` already uses below: a bare `/k=/i` scan matches `k=`
				// wherever the two characters appear, including inside another tag's value, and
				// base64 key material ending in `k==` makes it read the padding itself as a
				// declared key type — inventing a medium finding on a healthy record.
				const declaredKeyTypeTag = getDkimTagValue(record, 'k');
				const parsedKeyType = declaredKeyTypeTag ? declaredKeyTypeTag.toLowerCase() : null;
				if (parsedKeyType !== null && !['rsa', 'ed25519'].includes(parsedKeyType)) {
					findings.push(
						createFinding(
							'dkim',
							`Unknown DKIM key type: ${declaredKeyTypeTag}`,
							'medium',
							`DKIM selector "${result.selector}" uses unknown key type "${declaredKeyTypeTag}". Expected "rsa" or "ed25519".`,
						),
					);
				}

				// Check for testing mode.
				// Tag-aware parse rather than a bare /t=y/ scan: RFC 6376 §3.6.1 makes `t=` a
				// colon-separated flag list in ANY order, so `t=s:y` is exactly as much test
				// mode as `t=y:s` — the old substring test saw only the latter. It also stops a
				// `t=y` substring inside the free-text `n=` notes tag from inventing a finding.
				if (parseDkimFlags(record).testMode) {
					findings.push(
						createFinding(
							'dkim',
							`DKIM in testing mode: ${result.selector}`,
							'low',
							`DKIM selector "${result.selector}" is in testing mode (t=y). Verifiers may treat failures as non-fatal.`,
						),
					);
				}

				// Analyze key strength (only if key is valid/not revoked)
				if (!isRevoked && publicKey) {
					const declaredKeyType = parsedKeyType ?? 'rsa-default';
					const keyAnalysis = analyzeKeyStrength(publicKey, declaredKeyType);

					if (keyAnalysis.keyType === 'ed25519') {
						findings.push(
							createFinding(
								'dkim',
								`Ed25519 key detected: ${result.selector}`,
								'info',
								`DKIM selector "${result.selector}" uses Ed25519, a strong elliptic-curve key type.`,
								{
									keyType: 'ed25519',
									selector: result.selector,
								},
							),
						);
					} else if (keyAnalysis.keyType === 'unknown') {
						findings.push(
							createFinding(
								'dkim',
								`Short key material: ${result.selector}`,
								'medium',
								`DKIM selector "${result.selector}" has very short key material without a k= tag. Consider adding "k=ed25519" or "k=rsa" for clarity.`,
								{
									selector: result.selector,
								},
							),
						);
					} else if (keyAnalysis.keyType === 'rsa-malformed' && keyAnalysis.bits === null) {
						findings.push(
							createFinding(
								'dkim',
								`Malformed DKIM key: ${result.selector}`,
								'high',
								`DKIM selector "${result.selector}" publishes an RSA key that could not be read: the size it declares is far larger than any usable RSA key. Republish the public key supplied by your mail system.`,
								{
									keyType: 'rsa-malformed',
									selector: result.selector,
									[SUBJECT_TERMS_METADATA_KEY]: [result.selector],
									...(delegatedTo ? { delegatedTo } : {}),
								},
							),
						);
					} else if (keyAnalysis.keyType === 'rsa-malformed') {
						findings.push(
							createFinding(
								'dkim',
								`Malformed DKIM key: ${result.selector}`,
								'high',
								`DKIM selector "${result.selector}" declares a ~${keyAnalysis.bits}-bit RSA key but the published key material is truncated or incomplete in DNS — commonly caused by splitting the key across multiple TXT records instead of one. DKIM signature verification fails until the full public key is republished as a single TXT record (RFC 6376 §3.6.2).`,
								{
									estimatedBits: keyAnalysis.bits,
									keyType: 'rsa-malformed',
									selector: result.selector,
									// `high` severity, target-controlled bare label in the prose — see the
									// subjectTerms note on the "No DKIM records found" finding below.
									[SUBJECT_TERMS_METADATA_KEY]: [result.selector],
									...(delegatedTo ? { delegatedTo } : {}),
								},
							),
						);
					} else if (keyAnalysis.keyType === 'rsa') {
						const severityMsg =
							keyAnalysis.strength === 'critical'
								? 'weak'
								: keyAnalysis.bits === 1024
									? 'legacy'
									: keyAnalysis.strength === 'medium'
										? 'below recommended'
										: 'strong';
						const descriptions: Record<string, string> = {
							critical: `DKIM RSA key for "${result.selector}" is ${severityMsg} (~${keyAnalysis.bits} bits). Upgrade to 2048-bit RSA or use Ed25519 for better security.`,
							high: `DKIM RSA key for "${result.selector}" is ${severityMsg} (${keyAnalysis.bits} bits). Consider upgrading to 2048-bit RSA or Ed25519.`,
							medium: `DKIM RSA key for "${result.selector}" is ${severityMsg} (${keyAnalysis.bits} bits). RFC 8301 §3.2 requires at least 1024-bit RSA and recommends at least 2048 bits. Plan an upgrade to 2048-bit RSA or Ed25519 where supported; if your mail provider manages this key, ask about its supported key sizes.`,
							info: `DKIM RSA key for "${result.selector}" is strong (${keyAnalysis.bits} bits).`,
						};

						if (keyAnalysis.strength !== 'info') {
							// Delegation changes who can remediate, not the RFC key-size policy.
							const severity = keyAnalysis.strength;
							let description = descriptions[keyAnalysis.strength];
							if (delegatedTo && severity === 'medium') {
								description = `DKIM RSA key for "${result.selector}" is ${severityMsg} (${keyAnalysis.bits} bits). The selector is CNAME-delegated to ${delegatedTo} — only ${delegatedTo} can rotate this key; raise it with your provider.`;
							}
							findings.push(
								createFinding(
									'dkim',
									`${severityMsg.charAt(0).toUpperCase() + severityMsg.slice(1)} RSA key: ${result.selector}`,
									severity,
									description,
									{
										estimatedBits: keyAnalysis.bits,
										keyType: keyAnalysis.keyType,
										selector: result.selector,
										// Reaches `critical`/`high` for weak keys — same target-controlled label.
										[SUBJECT_TERMS_METADATA_KEY]: [result.selector],
										...(delegatedTo ? { delegatedTo } : {}),
									},
								),
							);
						}
					}
				}

				// Check for missing v= tag (should be v=DKIM1)
				const versionTag = getDkimTagValue(record, 'v');
				if (!versionTag) {
					if (delegatedTo) {
						// SaaS providers (notably SendGrid) ship records without v=DKIM1
						// by design — RFC 6376 §3.6.1 tolerates this. Downgrade to info
						// and credit the provider so the tenant doesn't waste cycles on
						// a record they can't change.
						findings.push(
							createFinding(
								'dkim',
								`Missing DKIM version tag: ${result.selector}`,
								'info',
								`DKIM selector "${result.selector}" is CNAME-delegated to ${delegatedTo} and the upstream record omits the v=DKIM1 tag. This is RFC 6376 §3.6.1-tolerated; only ${delegatedTo} can change it.`,
								{ delegatedTo, selector: result.selector },
							),
						);
					} else {
						findings.push(
							createFinding(
								'dkim',
								`Missing DKIM version tag: ${result.selector}`,
								'medium',
								`DKIM selector "${result.selector}" is missing the v= tag. Should be set to v=DKIM1.`,
							),
						);
					}
				}

				// Check the h= hash-algorithm restriction (RFC 8301).
				// h= restricts which hash algorithms this key will verify. Three unhealthy
				// shapes, only the first of which was previously detected.
				const hashRestriction = analyzeHashRestriction(record);
				if (hashRestriction) {
					if (hashRestriction.kind === 'sha1-only') {
						findings.push(
							createFinding(
								'dkim',
								`Deprecated hash algorithm (h=sha1): ${result.selector}`,
								// RFC 8301 §3.1: rsa-sha1 "MUST NOT be used" and signatures with it
								// "have permanently failed evaluation" → high, not medium.
								'high',
								`DKIM selector "${result.selector}" only accepts SHA-1 signatures (h=sha1). RFC 8301 §3.1 states SHA-1 MUST NOT be used and such signatures have permanently failed evaluation. Add sha256 to the h= tag or remove the restriction.`,
								// `high` severity, target-controlled bare label in the prose — same reason.
								{ selector: result.selector, [SUBJECT_TERMS_METADATA_KEY]: [result.selector] },
							),
						);
					} else if (hashRestriction.kind === 'no-sha256') {
						findings.push(
							createFinding(
								'dkim',
								`Hash restriction excludes SHA-256: ${result.selector}`,
								'medium',
								`DKIM selector "${result.selector}" restricts acceptable hash algorithms to "${hashRestriction.algorithms.join(':')}", which omits sha256. RFC 8301 §3.2 makes rsa-sha256 the mandatory-to-implement algorithm, so conforming signers and verifiers are turned away by this key. Add sha256 to the h= tag or drop the restriction.`,
								{
									hashAlgorithms: hashRestriction.algorithms,
									selector: result.selector,
									...(delegatedTo ? { delegatedTo } : {}),
								},
							),
						);
					} else {
						findings.push(
							createFinding(
								'dkim',
								`SHA-1 permitted alongside SHA-256: ${result.selector}`,
								'low',
								`DKIM selector "${result.selector}" advertises "${hashRestriction.algorithms.join(':')}", accepting SHA-1 in addition to SHA-256. Modern signatures still verify, but the key tells verifiers it will honour a hash RFC 8301 §3.1 prohibits — an avoidable downgrade surface. Remove sha1 from the h= tag.`,
								{
									hashAlgorithms: hashRestriction.algorithms,
									selector: result.selector,
									...(delegatedTo ? { delegatedTo } : {}),
								},
							),
						);
					}
				}

				// Check the s= service-type restriction (RFC 6376 §3.6.1, §6.1.2).
				// A list that admits neither "email" nor the "*" wildcard obliges verifiers to
				// ignore the key for mail — the record looks healthy in DNS while the selector
				// is inert for the one service it was almost certainly published to serve.
				const serviceTypes = analyzeServiceTypes(record);
				if (serviceTypes && !serviceTypes.coversEmail) {
					findings.push(
						createFinding(
							'dkim',
							`Service type excludes email: ${result.selector}`,
							'medium',
							`DKIM selector "${result.selector}" declares s=${serviceTypes.services.join(':')}, which admits neither "email" nor the "*" wildcard. RFC 6376 §6.1.2 obliges a verifier to ignore this key when validating mail, so signatures made with it do not authenticate. Set s=email or s=* (the default).`,
							{
								selector: result.selector,
								serviceTypes: serviceTypes.services,
								...(delegatedTo ? { delegatedTo } : {}),
							},
						),
					);
				}
			}

			if (isExplainedByWildcard(findings.slice(findingsBefore))) revokedOnly.set(result.selector, findings[findingsBefore]);
		}
	}
	const wildcardRevocation = wildcardReading === 'revoked' && revokedOnly.size > 0;

	// No made-up name could be read, so a wildcard may be behind the revoked selectors.
	// A wildcard answers every name without its own record, so when most selectors answered
	// empty there is none, and the revoked ones stand as read. A few empty answers do not rule
	// one out: a selector that is a CNAME to a deleted target is empty under a wildcard too.
	const emptySelectors = results.filter((r) => r.answered && r.records.length === 0).length;
	const wildcardUnread = wildcardReading === 'unread' && revokedOnly.size > 0 && revokedOnly.size >= emptySelectors;

	// Take back what the wildcard explains, or may explain beside a working key. A selector's own
	// revoked record reads the same and means the same to a verifier, so it goes too.
	if (wildcardRevocation || (wildcardUnread && hasValidKey)) {
		const explained = new Set(revokedOnly.values());
		findings.splice(0, findings.length, ...findings.filter((f) => !explained.has(f)));
		keyInventory.splice(0, keyInventory.length, ...keyInventory.filter((key) => !revokedOnly.has(key.selector)));
		foundSelectors.splice(0, foundSelectors.length, ...foundSelectors.filter((name) => !revokedOnly.has(name)));
	}

	// Issue #948 — abstain when no working key was seen and any selector probe went unanswered.
	//
	// A failed query is not a selector without a key: the key may sit at exactly the name that
	// could not be looked up. So neither "no DKIM records found" nor "every key is revoked" was
	// measured. `checkStatus: 'error'` is what makes the scoring engine EXCLUDE the category
	// (`isCheckMeasured`, scoring/evidence.ts) and what arms scan_domain's transient-zero retry
	// (`shouldRetry` requires `'error'` — a `'timeout'` status is never retried); `partial: true`
	// keeps the non-answer out of the cache.
	//
	// The finding deliberately carries NO `missingControl` — a probe that never reached a
	// resolver cannot assert the control is absent (#638 law, enforced by both #946 audits).
	//
	// A working key is not gated on this: an unmeasured sibling cannot invalidate it, and the
	// unanswered names are listed in a note below instead.
	if (!hasValidKey && unmeasuredSelectors.length > 0) {
		const allFailed = answeredSelectors.length === 0;
		const revokedSeen = foundSelectors.length > 0 || wildcardRevocation;
		return buildNotAssessedResult(
			'dkim',
			createFinding(
				'dkim',
				allFailed ? 'DKIM not assessed — every selector probe failed' : 'DKIM not assessed — a selector lookup failed',
				'info',
				allFailed
					? `No DKIM selector probe for ${domain} completed: all ${selectorsToCheck.length} DNS query/queries for <selector>._domainkey.${domain} failed, so DKIM was not measured. This is not evidence that DKIM is missing — the category is excluded from scoring rather than penalised. Re-run the check once name resolution is working.`
					: `${revokedSeen ? `The DKIM keys that could be read for ${domain} cannot verify a signature` : `No DKIM key was seen for ${domain}`}, but ${unmeasuredSelectors.length} of ${selectorsToCheck.length} selector lookups failed (${unmeasuredSelectors.join(', ')}), so DKIM was not measured. This is not evidence that DKIM is missing — the category is excluded from scoring rather than penalised. Re-run the check once name resolution is working.`,
				{
					signalType: 'dkim',
					inconclusive: true,
					errorKind: 'dns_error',
					detectionMethod: 'selector-probing',
					selectorsUnmeasured: unmeasuredSelectors,
				},
			),
			'error',
		);
	}

	const anyKeyRecord = foundSelectors.length > 0 || wildcardRevocation;

	// Retiring an old selector alongside an active one keeps its existing medium
	// rating. Only an observation with no verifying key at all gets the stronger
	// unavailable-key rating, whether every selector was revoked or simply keyless.
	if (!hasValidKey) {
		for (const finding of findings) {
			if (finding.title.startsWith('Revoked DKIM key:') || finding.title.startsWith('DKIM key record has no public key:')) {
				finding.severity = 'high';
			}
		}
	}

	// Consolidate unverifiable selectors without claiming that the domain does not send.
	// Selector probing cannot rule out active keys under other names.
	//
	// A selector with no `p=` tag is unverifiable in exactly the way a revoked one is, so it
	// belongs in this aggregate. Counting only the revoked titles used to emit "All 0 observed
	// DKIM selector(s) have revoked keys" for a domain whose every probed selector was keyless,
	// while the per-selector findings stayed in the list alongside it.
	const UNVERIFIABLE_KEY_TITLES = ['Revoked DKIM key:', 'DKIM key record has no public key:'];
	if ((foundSelectors.length > 1 || wildcardRevocation) && !hasValidKey) {
		const isUnverifiable = (title: string) => UNVERIFIABLE_KEY_TITLES.some((prefix) => title.startsWith(prefix));
		const unverifiableCount = findings.filter((f) => isUnverifiable(f.title)).length;
		if (unverifiableCount > 0 || wildcardRevocation) {
			// Remove the individual findings this aggregate replaces.
			for (let i = findings.length - 1; i >= 0; i--) {
				if (isUnverifiable(findings[i].title)) {
					findings.splice(i, 1);
				}
			}
			findings.push(
				createFinding(
					'dkim',
					'DKIM keys revoked',
					'high',
					wildcardRevocation
						? WILDCARD_KEYS_REVOKED_DETAIL
						: `All ${unverifiableCount} observed DKIM selector(s) publish keys that cannot verify a signature — an empty p= tag (revoked) or no p= tag at all. Other unprobed selectors may still be active; confirm the selectors used by current senders.`,
				),
			);
		}
	} else if (wildcardRevocation) {
		findings.push(wildcardRevocationFinding(domain));
	}

	// In selector-probing mode, multiple selectors can expose the same key weakness.
	if (!selector && foundSelectors.length > 1) {
		consolidateSelectorProbeKeyStrengthFindings(findings);
	}

	if (wildcardUnread) {
		// A fault read in a published key stands whatever the wildcard is, and dropping it would
		// let a failed lookup improve the result. With none, a full score would be a guess.
		if (hasValidKey && findings.every((f) => f.severity === 'info')) {
			return wildcardUnreadResult(domain, revokedOnly.size, findings, keyInventory);
		}
		findings.push(wildcardUnreadFinding(revokedOnly.size, hasValidKey));
	}

	if (!anyKeyRecord) {
		findings.push(
			createFinding(
				'dkim',
				'No DKIM records found among tested selectors',
				'high',
				`No DKIM records were found for ${domain} among the tested selector set (${answeredSelectors.join(', ')}). This result is based on selector probing and may miss custom selector names. DKIM helps verify email authenticity and integrity.`,
				{
					signalType: 'dkim',
					confidence: 'heuristic',
					// NOT-DISCOVERED IS NOT ABSENT, AND THIS IS THE STRUCTURAL SAYING-SO.
					//
					// This title and detail both MATCH `MISSING_CONTROL_REGEX` ("No DKIM records…").
					// Until scoring model 1.35.0 the only thing standing between them and a zeroed
					// core category was the `confidence: 'heuristic'` line above, backed by a
					// literal `text.includes('among tested selectors')` inside
					// `inferFindingConfidence` — a prose defence against a prose trigger. `dkim` is
					// a critical category in `mail_enabled`/`enterprise_mail`, so an accidental
					// reword would have zeroed the category AND capped those domains at the 64
					// critical-gap ceiling (prints C on `ScanScore.grade`, D on the NIST scale).
					//
					// `false` is the correct value on the merits, not just the safe one: DKIM is
					// INFERRED here from a selector wordlist plus a provider guess, never
					// enumerated. "None of the selectors we thought to try answered with a key" is
					// a bounded, honest observation; "this domain does not sign its mail" is a
					// claim this probe cannot support. The deficiency is still scored — the
					// category is floored at 50 below — it is simply graded rather than zeroed.
					//
					// A probe that never REACHED a resolver takes the abstention path above
					// instead; see the #948 block.
					missingControl: false,
					detectionMethod: 'selector-probing',
					// Every probe answered here; a failed one takes the abstention above (#948).
					selectorsChecked: answeredSelectors,
					selectorsFound: [],
					selectorsUnmeasured: unmeasuredSelectors,
					// Selector names are TARGET-CONTROLLED single-label tokens interpolated into the
					// sentence above, and `redactSubjectData` cannot recognise a bare label as
					// subject data on its own (only hosts/URLs/emails). Declare them so a selector
					// called `missing` cannot supply a trigger word to the finding's own prose.
					[SUBJECT_TERMS_METADATA_KEY]: answeredSelectors,
				},
			),
		);
	} else if (foundSelectors.length > 0 && hasValidKey && findings.every((f) => f.severity === 'info')) {
		findings.push(
			createFinding('dkim', 'DKIM configured', 'info', `DKIM records found for selectors: ${foundSelectors.join(', ')}`, {
				signalType: 'dkim',
				selectorsChecked: selectorsToCheck,
				selectorsFound: foundSelectors,
			}),
		);
	}

	// A key was found, so the verdict stands; the names that were never looked up are named.
	if (unmeasuredSelectors.length > 0) {
		findings.push(
			createFinding(
				'dkim',
				'Some DKIM selectors could not be looked up',
				'info',
				`The DNS lookup failed for these DKIM selectors of ${domain}: ${unmeasuredSelectors.join(', ')}. This result covers only the selectors that answered. Re-run the check once name resolution is working.`,
				{
					signalType: 'dkim',
					inconclusive: true,
					errorKind: 'dns_error',
					detectionMethod: 'selector-probing',
					selectorsUnmeasured: unmeasuredSelectors,
				},
			),
		);
	}

	// controlPresent: an ACTIVE DKIM key was observed. All-revoked (empty p=) selectors count as
	// absent for profile detection — a revoked key is not a working hardening signal.
	const dkimControlPresent = foundSelectors.length > 0 && hasValidKey;
	// The wildcard is flagged beside the inventory, not in it: `dkimKeys` entries name a selector.
	const metadata = {
		...(keyInventory.length > 0 ? { dkimKeys: keyInventory } : {}),
		...(wildcardRevocation ? { wildcardRevocation: true } : {}),
	};
	const result = buildCheckResult(
		'dkim',
		findings,
		dkimControlPresent,
		undefined,
		Object.keys(metadata).length > 0 ? metadata : undefined,
	);

	// Defect E — score floor on probe miss.
	// A HIGH "No DKIM records found" finding scores 75 by default (100 - 25),
	// which contradicts the HIGH severity. Cap at 50 when probing turned up
	// nothing so the score reflects the severity surface.
	if (!anyKeyRecord && result.score > 50) {
		return { ...result, score: 50 };
	}

	// `partial` keeps a result with an unread lookup out of the per-check cache.
	return wildcardUnread || unmeasuredSelectors.length > 0 ? { ...result, partial: true } : result;
}
