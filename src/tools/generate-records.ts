// SPDX-License-Identifier: BUSL-1.1

/**
 * DNS record generators for remediation workflows.
 *
 * Each generator runs the relevant check_* function (cached), inspects the
 * CheckResult findings and metadata, then produces a corrected record value
 * with warnings for any edge cases.
 *
 * These are pure computation over existing check data — no additional DNS queries.
 */

import type { OutputFormat } from '../handlers/tool-args';
import { deriveCheckVerdict, dmarcPolicyTag, dmarcRecordInheritedFromParent, type CheckResult } from '@blackveil/dns-checks/scoring';
import { checkBroadIpRanges, findSpfSyntaxErrors, isDmarcRecord } from '@blackveil/dns-checks';
import { queryMxRecords, queryTxtRecordsWithRcode, type DohResponse, type QueryDnsOptions } from '../lib/dns';
import { checkDmarc, hasRepeatedDmarcPolicy } from './check-dmarc';
import { checkMtaSts } from './check-mta-sts';
import { RUA_EMAIL_PATTERN } from '../schemas/tool-args';

/** Result from a record generator. */
export interface GeneratedRecord {
	recordType: 'TXT' | 'CNAME' | 'MTA-STS';
	name: string;
	value: string;
	warnings: string[];
	instructions: string[];
}

// ─── SPF Record Generator ─────────────────────────────────────────────

/**
 * Well-known include domains for major email providers. Exported so
 * `test/audits/disposable-mx-providers.audit.test.ts` can pin that no provider
 * recommended here is also a lookalike "disposable MX" corroborator (#1198).
 */
export const KNOWN_SPF_INCLUDES: Record<string, string> = {
	'google': '_spf.google.com',
	'google workspace': '_spf.google.com',
	'microsoft': 'spf.protection.outlook.com',
	'microsoft 365': 'spf.protection.outlook.com',
	'outlook': 'spf.protection.outlook.com',
	'sendgrid': 'sendgrid.net',
	'mailchimp': 'servers.mcsv.net',
	'amazon ses': 'amazonses.com',
	'zoho': '_spf.zoho.com',
	'postmark': 'spf.mtasv.net',
	'mailgun': 'mailgun.org',
	'freshdesk': 'email.freshdesk.com',
	'zendesk': 'mail.zendesk.com',
	'salesforce': '_spf.salesforce.com',
	'hubspot': '_spf.hubspot.com',
};

/**
 * Generate a corrected SPF record for a domain.
 *
 * @param domain - Validated, sanitized domain
 * @param includeProviders - Optional explicit provider include domains
 * @param dnsOptions - DNS query options for the underlying check
 */
export async function generateSpfRecord(
	domain: string,
	includeProviders?: string[],
	dnsOptions?: QueryDnsOptions,
): Promise<GeneratedRecord> {
	const warnings: string[] = [];
	const instructions: string[] = [];

	// Detect the domain's existing authorizing mechanisms directly from live DNS.
	// We must preserve ALL authorizing mechanisms (ip4, ip6, a, mx, include, exists,
	// redirect) — not just include: — or a generated record would silently drop a
	// domain's legitimate senders and hard-fail their mail.
	const existing = await detectExistingSpfMechanisms(domain, dnsOptions);
	// Without one readable current record, any draft could drop legitimate senders.
	if (existing.hold) {
		return { recordType: 'TXT', name: domain, value: '', warnings: [existing.hold], instructions: [] };
	}

	// Build the authorizing-mechanism list, preserving existing mechanisms verbatim.
	// Use insertion-ordered de-dup so the live record's structure is retained.
	const mechanisms: string[] = [];
	const seen = new Set<string>();
	const addMechanism = (mech: string): void => {
		const trimmed = mech.trim();
		if (trimmed.length === 0 || seen.has(trimmed.toLowerCase())) return;
		seen.add(trimmed.toLowerCase());
		mechanisms.push(trimmed);
	};

	for (const mech of existing.mechanisms) {
		addMechanism(mech);
	}

	// Layer in explicitly requested providers (in addition to detected senders).
	if (includeProviders) {
		for (const provider of includeProviders) {
			const normalized = provider.toLowerCase().trim();
			const known = KNOWN_SPF_INCLUDES[normalized];
			if (known) {
				addMechanism(`include:${known}`);
			} else if (normalized.includes('.')) {
				// Treat as raw include domain
				addMechanism(`include:${normalized}`);
			} else {
				warnings.push(`Unknown provider "${provider}" — skipped. Use a full include domain instead.`);
			}
		}
	}

	// A redirect= modifier replaces the entire record (RFC 7208 §6.1), so 'all'
	// is irrelevant and must not be appended.
	const hasRedirect = mechanisms.some((m) => /^redirect=/i.test(m));

	const leftAfterAll = (existing.ignoredAfterAll ?? []).filter((term) => !seen.has(term.toLowerCase()));
	if (leftAfterAll.length > 0) {
		warnings.push(
			`Left out ${leftAfterAll.join(', ')}: receivers stop reading at the "all" term, so these terms after it never ` +
				'applied. If one of them is a real sender, add it before "all".',
		);
	}
	if (existing.unrecognized) {
		const { count, named } = existing.unrecognized;
		warnings.push(
			`Left out ${count} term(s) of the current record that this draft cannot carry over${named.length > 0 ? `, including ${named.join(', ')}` : ''}. ` +
				'Each may be a mistyped sender. Correct it and regenerate before publishing.',
		);
	}

	// HARD GUARD: never introduce a bare "v=spf1 -all" (one already published is kept).
	// Publishing an SPF record with no authorizing mechanisms and a hard fail (-all) rejects ALL of the domain's mail.
	// This is the safety net the detection step backstops — detection can fail
	// (timeout / DoH error) and we must refuse rather than break delivery silently.
	if (mechanisms.length === 0 && !hasRedirect && !existing.noSend) {
		if (existing.present) {
			const hold =
				'Your current SPF record names no sender this draft can carry over. Pass include_providers for every ' +
				'legitimate sending source, or, if the domain sends no mail, publish "v=spf1 -all".';
			return { recordType: 'TXT', name: domain, value: '', warnings: [...warnings, hold], instructions: [] };
		}
		warnings.push(
			'No email senders detected for this domain and no include_providers were supplied. ' +
				'Refusing to emit a bare "v=spf1 -all" because publishing it would REJECT ALL mail for the domain. ' +
				'Pass include_providers (e.g. your email provider) or run a scan first so existing senders can be preserved.',
		);
		const safeValue = 'v=spf1 ?all';
		instructions.push(
			`No SPF record could be generated safely for ${domain}.`,
			'No existing SPF record was found and no senders were provided.',
			'Provide include_providers for every legitimate sending source, then regenerate.',
			'A neutral "v=spf1 ?all" is shown only as a non-breaking placeholder — it does NOT protect against spoofing.',
		);
		return {
			recordType: 'TXT',
			name: domain,
			value: safeValue,
			warnings,
			instructions,
		};
	}

	// Build the SPF record. Join with single spaces to avoid the double-space defect.
	const parts = ['v=spf1', ...mechanisms];
	if (!hasRedirect) {
		parts.push('-all');
	}
	const spfValue = parts.join(' ');

	// Count DNS-lookup-incurring mechanisms (10 maximum per RFC 7208 §4.6.4):
	// include, a, mx, ptr, exists, redirect. ip4/ip6 do NOT incur lookups.
	const lookupMechanisms = mechanisms.filter((m) => /^(include:|a[:/\s]?|a$|mx[:/\s]?|mx$|ptr|exists:|redirect=)/i.test(m));
	if (lookupMechanisms.length > 10) {
		warnings.push(`SPF record has ${lookupMechanisms.length} lookup-incurring mechanisms — exceeds the 10-lookup limit (RFC 7208). Consider consolidating.`);
	}

	if (existing.ignoredRedirect) {
		warnings.push(
			`Left out "${existing.ignoredRedirect}": receivers ignore redirect= when a record has an "all" term, ` +
				'so carrying it over without that term would activate it.',
		);
	}
	const broad = mechanisms.filter((mechanism) => !/^[-~?]/.test(mechanism) && checkBroadIpRanges(mechanism, {}).length > 0);
	if (broad.length > 0) {
		warnings.push(`Kept ${broad.join(', ')}, which lets a very large range of addresses send as ${domain}. Replace it with the addresses you use.`);
	}
	if (existing.present && !hasRedirect && existing.all !== '-all') {
		const current = existing.all ? `ends in "${existing.all}"` : 'has no "all" term';
		warnings.push(
			`Your current record ${current} and this draft ends in "-all", so mail from any sender not listed will fail SPF. ` +
				'Confirm every legitimate sender is listed before publishing.',
		);
	}

	instructions.push(`Publish the following TXT record at ${domain}:`);
	instructions.push(`  Type: TXT`);
	instructions.push(`  Name: ${domain}`);
	instructions.push(`  Value: ${spfValue}`);
	instructions.push('');
	if (hasRedirect) {
		instructions.push('This record uses a "redirect=" modifier, which delegates the policy to another domain. No "all" mechanism is added.');
	} else if (mechanisms.length === 0) {
		instructions.push('Your current record says this domain sends no mail. This draft keeps "-all" and authorizes no sender.');
	} else {
		instructions.push('The "-all" suffix means emails from servers not listed will be rejected (hard fail).');
	}

	return {
		recordType: 'TXT',
		name: domain,
		value: spfValue,
		warnings,
		instructions,
	};
}

/** Result of detecting a domain's existing SPF authorizing mechanisms. */
interface ExistingSpfMechanisms {
	/** Authorizing/policy mechanisms in record order (ip4, ip6, a, mx, include, exists, redirect=). */
	mechanisms: string[];
	/** True if the domain publishes an SPF record. */
	present: boolean;
	/** True if that record authorizes no sender and ends in "-all". */
	noSend: boolean;
	/** The record's "all" term, with the implicit "+" made explicit. */
	all?: string;
	/** A redirect= that receivers ignore because the record also has an "all" term. */
	ignoredRedirect?: string;
	/** Mechanisms that receivers never reach because they come after the "all" term. */
	ignoredAfterAll?: string[];
	/** Terms before "all" that are not a known mechanism, or hold characters SPF does not allow. Only plain ones are named. */
	unrecognized?: { count: number; named: string[] };
	/** Why no draft can be made: the record was not read, is not valid SPF, or there is more than one. */
	hold?: string;
}

/**
 * Read the domain's live SPF record and extract every authorizing mechanism
 * verbatim. This preserves ip4/ip6/a/mx/include/exists/redirect so a regenerated
 * record does not silently drop legitimate senders.
 */
async function detectExistingSpfMechanisms(
	domain: string,
	dnsOptions?: QueryDnsOptions,
): Promise<ExistingSpfMechanisms> {
	const none = { mechanisms: [], present: false, noSend: false };
	const unread = {
		...none,
		hold: 'The current SPF record could not be read from DNS (lookup failed or timed out). Retry before making a DNS change.',
	};
	let txtRecords: string[];
	try {
		const answer = await queryTxtRecordsWithRcode(domain, dnsOptions);
		if (answer.inconclusive) return unread;
		txtRecords = answer.records;
	} catch {
		return unread;
	}

	// Each TXT record stands alone; only one that begins with the version token is SPF (RFC 7208 §4.5).
	const spfRecords = txtRecords.map((record) => record.trim()).filter((record) => /^v=spf1(\s|$)/i.test(record));
	if (spfRecords.length === 0) return none;
	if (spfRecords.length > 1) {
		return {
			...none,
			hold: `${domain} publishes ${spfRecords.length} SPF records. Merge them into one record, keeping every legitimate sender, then regenerate.`,
		};
	}

	const tokens = spfRecords[0].split(/\s+/).slice(1);
	// SPF is visible ASCII only (RFC 7208 §12). Anything else, and markup no sender name uses, must not reach the draft.
	const isPlain = (token: string): boolean => /^[\x21-\x7e]+$/.test(token) && !/["#*<>[\]`|]/.test(token);

	// A term that is not valid SPF may be a mistyped sender. Dropping it or copying it would both break mail.
	const errors = findSpfSyntaxErrors(spfRecords[0]);
	if (errors.length > 0) {
		const named = errors.filter(isPlain).slice(0, 5).map((term) => `"${term.slice(0, 60)}"`);
		return {
			...none,
			present: true,
			hold:
				`The current SPF record has a syntax error${named.length > 0 ? ` in ${named.join(', ')}` : ''}. ` +
				'Correct each term, because it may be a legitimate sender, then regenerate.',
		};
	}

	const allIndex = tokens.findIndex((token) => /^[+?~-]?all$/i.test(token));
	const allTerm = tokens[allIndex]?.toLowerCase();
	const all = allTerm === 'all' ? '+all' : allTerm;
	const mechanisms: string[] = [];
	const ignoredAfterAll: string[] = [];
	const unrecognized: string[] = [];
	let ignoredRedirect: string | undefined;
	for (const [index, token] of tokens.entries()) {
		const reached = allIndex < 0 || index < allIndex;
		if (!isPlain(token)) {
			if (reached) unrecognized.push(token);
			continue;
		}
		// redirect= has no effect beside an "all" term (RFC 7208 §6.1).
		if (all && /^redirect=/i.test(token)) {
			ignoredRedirect = token;
			continue;
		}
		// Keep authorizing/policy mechanisms only; the terminating 'all' is re-added by the caller.
		if (/^([+?~-]?)(ip4:|ip6:|a([:/]|$)|mx([:/]|$)|include:|exists:|ptr|redirect=)/i.test(token)) {
			// Copying a term from behind "all" to in front of it would switch it on (RFC 7208 §5.1).
			(reached ? mechanisms : ignoredAfterAll).push(token);
		} else if (reached && !/^exp=/i.test(token)) {
			unrecognized.push(token);
		}
	}

	const effective = allIndex >= 0 ? tokens.slice(0, allIndex) : tokens;
	const noSend = all === '-all' && effective.every((token) => /^(redirect=.*|exp=.*)$/i.test(token));
	return {
		mechanisms,
		present: true,
		noSend,
		all,
		ignoredRedirect,
		...(ignoredAfterAll.length > 0 ? { ignoredAfterAll } : {}),
		...(unrecognized.length > 0
			? {
					unrecognized: {
						count: unrecognized.length,
						named: unrecognized
							.filter(isPlain)
							.slice(0, 5)
							.map((term) => `"${term.slice(0, 60)}"`),
					},
				}
			: {}),
	};
}

// ─── DMARC Record Generator ──────────────────────────────────────────

/**
 * Both generators need an unambiguous policy at the requested name. A parent
 * record, an inconclusive lookup and an absent local policy require different
 * actions. Finding prose and the pass flag cannot distinguish these outcomes.
 */
export function readDmarcForDraft(result: CheckResult):
	| { policy: 'absent' | 'none' | 'quarantine' | 'reject'; hold?: undefined }
	| { policy: 'inherited' | 'unknown'; hold: string } {
	if (deriveCheckVerdict(result) === 'not_assessed' || result.partial || result.recordPresent === undefined) {
		return { policy: 'unknown', hold: 'DMARC evidence is incomplete. Retry the check before making a DNS change.' };
	}
	if (!result.recordPresent) return { policy: 'absent' };
	const inherited = dmarcRecordInheritedFromParent(result);
	if (inherited) {
		return { policy: 'inherited', hold: 'Review the parent policy and subdomain overrides before making a local change.' };
	}
	const policy = dmarcPolicyTag(result);
	if (inherited === false && (policy === 'none' || policy === 'quarantine' || policy === 'reject')) return { policy };
	return { policy: 'unknown', hold: 'Check for a single local DMARC record with a valid policy before making a change.' };
}

// The policy map cannot distinguish repeated tags. Reuse the same TXT response
// for this decision, with no additional request or dependence on display text.
export async function checkDmarcForDraft(domain: string, dnsOptions?: QueryDnsOptions): Promise<ReturnType<typeof readDmarcForDraft>> {
	const options = { ...dnsOptions, queryCache: dnsOptions?.queryCache ?? new Map<string, Promise<DohResponse>>() };
	const state = readDmarcForDraft(await checkDmarc(domain, options));
	if (state.hold || state.policy === 'absent') return state;

	const answer = await queryTxtRecordsWithRcode(`_dmarc.${domain}`, options);
	const records = answer.records.filter(isDmarcRecord);
	if (answer.rcode !== 0 || records.length !== 1 || hasRepeatedDmarcPolicy(records[0])) {
		return { policy: 'unknown', hold: 'Confirm a single local record with exactly one p= tag before making a DNS change.' };
	}
	return state;
}

/**
 * Generate a DMARC record for a domain.
 *
 * @param domain - Validated, sanitized domain
 * @param policy - DMARC policy (default: 'reject')
 * @param ruaEmail - Aggregate report email (default: `dmarc-reports@{domain}`)
 * @param dnsOptions - DNS query options
 */
export async function generateDmarcRecord(
	domain: string,
	policy?: 'none' | 'quarantine' | 'reject',
	ruaEmail?: string,
	dnsOptions?: QueryDnsOptions,
): Promise<GeneratedRecord> {
	const { hold } = await checkDmarcForDraft(domain, dnsOptions);
	if (hold) {
		return { recordType: 'TXT', name: `_dmarc.${domain}`, value: '', warnings: [hold], instructions: [] };
	}
	const warnings: string[] = [];
	const instructions: string[] = [];

	const effectivePolicy = policy ?? 'reject';

	// Defense-in-depth: re-validate rua_email at the interpolation site so any
	// future caller path (not just the Zod-guarded tool args) is safe. DMARC tags
	// are semicolon-separated, so an unsafe value (e.g. "user@example.com; p=none;
	// ruf=mailto:attacker@example.invalid") would inject extra tags into the generated
	// record. On a malicious/invalid value, fall back to the safe domain default
	// and warn rather than throw — keeping the GeneratedRecord contract intact.
	let reportEmail: string;
	if (ruaEmail === undefined) {
		reportEmail = `dmarc-reports@${domain}`;
	} else if (RUA_EMAIL_PATTERN.test(ruaEmail)) {
		reportEmail = ruaEmail;
	} else {
		reportEmail = `dmarc-reports@${domain}`;
		warnings.push(
			`Invalid report email was ignored; using the safe default "${reportEmail}" instead. ` +
				'Provide a single, well-formed address (no spaces, ";", "," or control characters).',
		);
	}

	// Build DMARC record.
	//
	// Alignment is RELAXED, not strict (#842). This tool emits a draft record
	// while knowing nothing about who sends for the domain.
	//
	// ⚠️ Precise mechanics, because the loose version of this claim is wrong: DMARC
	// passes when EITHER SPF or DKIM passes AND aligns, and strict mode narrows each
	// mechanism's comparison independently. So `aspf=s` does not by itself break a
	// sender whose DKIM d= is aligned. What it does is DELETE ONE LEG: an ESP that
	// bounces from a subdomain (Resend, SendGrid, Mailchimp, SES with a custom MAIL
	// FROM) loses SPF alignment entirely, leaving DKIM as the sole authenticator with
	// no margin. That is exactly the failure measured on our own production domain —
	// every ESP-sent message failed SPF alignment under `aspf=s`, and on the 21
	// occasions DKIM also failed, those legitimate messages were rejected outright.
	// Relaxed is the RFC 7489 default and still requires an organizational-domain
	// match; strict is a hardening step to adopt AFTER aggregate reports confirm which
	// senders still align — which is exactly what check_dmarc now advises.
	const tags: string[] = [
		`v=DMARC1`,
		`p=${effectivePolicy}`,
		`rua=mailto:${reportEmail}`,
		`adkim=r`,
		`aspf=r`,
	];

	// Add subdomain policy
	tags.push(`sp=${effectivePolicy}`);

	const dmarcValue = tags.join('; ');

	warnings.push(
		'Draft only. Preserve existing reporting, alignment and subdomain settings unless you intend to change them.',
		'Confirm every legitimate sender passes with either SPF or DKIM aligned. Review aggregate reports before enforcement.',
		'Relaxed alignment is the default. Strict alignment requires an exact domain match for each mechanism independently. ' +
			'A sender using a subdomain for its return path can lose SPF alignment and depend entirely on DKIM.',
	);

	if (effectivePolicy === 'none') {
		warnings.push('p=none requests no enforcement. Confirm that you receive aggregate reports before relying on monitoring.');
	} else {
		warnings.push(`p=${effectivePolicy} requests a response to DMARC failures. Each receiving service decides how to handle the message.`);
	}

	instructions.push(`Verify that "${reportEmail}" can receive reports. Confirm authorisation for an external destination.`);
	instructions.push(`Save the current DNS state and review this draft for _dmarc.${domain}. Keep a single DMARC record.`);
	instructions.push('After an administrator publishes an approved change, recheck the record and review mail delivery.');

	return {
		recordType: 'TXT',
		name: `_dmarc.${domain}`,
		value: dmarcValue,
		warnings,
		instructions,
	};
}

// ─── DKIM Config Generator ──────────────────────────────────────────

/** Provider-specific DKIM setup instructions. */
const DKIM_PROVIDER_INSTRUCTIONS: Record<string, string[]> = {
	'google': [
		'1. Go to Google Admin Console → Apps → Google Workspace → Gmail → Authenticate email',
		'2. Select your domain and click "Generate new record"',
		'3. Choose 2048-bit key length',
		'4. Copy the TXT record name and value',
		'5. Add the TXT record to your DNS provider',
		'6. Return to Google Admin and click "Start authentication"',
	],
	'microsoft': [
		'1. Go to Microsoft 365 Defender → Email & collaboration → Policies → DKIM',
		'2. Select your domain',
		'3. Toggle "Sign messages for this domain with DKIM signatures" to Enabled',
		'4. Microsoft creates two CNAME records: selector1._domainkey and selector2._domainkey',
		'5. Add both CNAME records to your DNS provider',
		'6. Return to Microsoft 365 and confirm DKIM is enabled',
	],
	'default': [
		'1. Generate a 2048-bit RSA key pair for DKIM signing',
		'2. Publish the public key as a TXT record at {selector}._domainkey.{domain}',
		'3. Configure your mail server to sign outgoing emails with the private key',
		'4. Verify with: dig TXT {selector}._domainkey.{domain}',
	],
};

/**
 * Generate DKIM configuration instructions for a domain.
 *
 * @param domain - Validated, sanitized domain
 * @param provider - Optional email provider name (e.g., "google", "microsoft")
 */
export async function generateDkimConfig(
	domain: string,
	provider?: string,
): Promise<GeneratedRecord> {
	const warnings: string[] = [];
	const normalizedProvider = provider?.toLowerCase().trim() ?? 'default';

	const providerInstructions = DKIM_PROVIDER_INSTRUCTIONS[normalizedProvider]
		?? DKIM_PROVIDER_INSTRUCTIONS['default'];

	const instructions = providerInstructions.map((step) =>
		step.replace('{domain}', domain).replace('{selector}', 'default'),
	);

	if (normalizedProvider === 'default' && !provider) {
		warnings.push('No email provider specified. Showing generic DKIM setup. Specify your provider for tailored instructions.');
	}

	// Generate a placeholder record for reference
	const selectorName = normalizedProvider === 'google' ? 'google' :
		normalizedProvider === 'microsoft' ? 'selector1' : 'default';

	return {
		recordType: 'TXT',
		name: `${selectorName}._domainkey.${domain}`,
		value: 'v=DKIM1; k=rsa; p=<YOUR_PUBLIC_KEY>',
		warnings,
		instructions,
	};
}

// ─── MTA-STS Policy Generator ────────────────────────────────────────

/**
 * Generate MTA-STS TXT record and policy file content.
 *
 * @param domain - Validated, sanitized domain
 * @param mxHosts - Optional explicit MX hostnames. If omitted, attempts to extract from check.
 * @param dnsOptions - DNS query options
 */
export async function generateMtaStsPolicy(
	domain: string,
	mxHosts?: string[],
	dnsOptions?: QueryDnsOptions,
): Promise<GeneratedRecord> {
	const checkResult = await checkMtaSts(domain, dnsOptions);
	const warnings: string[] = [];
	const instructions: string[] = [];

	// Resolve MX hosts. When mx_hosts is omitted, auto-detect from live DNS (the
	// schema documents "Omit to detect from DNS"). Fall back to parsing the
	// MTA-STS check findings only if a direct MX query yields nothing.
	let effectiveMxHosts = mxHosts ?? [];
	if (effectiveMxHosts.length === 0) {
		effectiveMxHosts = await detectMxHosts(domain, dnsOptions);
	}
	if (effectiveMxHosts.length === 0) {
		effectiveMxHosts = extractMxHostsFromFindings(checkResult);
	}

	if (effectiveMxHosts.length === 0) {
		warnings.push('No MX hosts found in DNS or provided. The domain appears to have no MX records — specify mx_hosts to generate a usable policy file.');
		effectiveMxHosts = ['mail.example.com'];
	}

	// Generate policy ID (timestamp-based)
	const policyId = new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14);

	// TXT record value
	const txtValue = `v=STSv1; id=${policyId}`;

	// Policy file content
	const policyLines = [
		'version: STSv1',
		'mode: enforce',
		`max_age: 86400`,
	];
	for (const mx of effectiveMxHosts) {
		policyLines.push(`mx: ${mx}`);
	}
	const policyContent = policyLines.join('\n');

	instructions.push(`Step 1: Publish TXT record at _mta-sts.${domain}:`);
	instructions.push(`  Type: TXT`);
	instructions.push(`  Name: _mta-sts.${domain}`);
	instructions.push(`  Value: ${txtValue}`);
	instructions.push('');
	instructions.push(`Step 2: Host the policy file at https://mta-sts.${domain}/.well-known/mta-sts.txt`);
	instructions.push('  Content:');
	for (const line of policyLines) {
		instructions.push(`    ${line}`);
	}
	instructions.push('');
	instructions.push('Step 3: Ensure mta-sts.{domain} has a valid HTTPS certificate.');
	instructions.push('');
	instructions.push('Note: Start with mode "testing" before switching to "enforce" to avoid delivery issues.');
	instructions.push(`Update the "id" value in the TXT record whenever the policy changes.`);

	if (!checkResult.passed) {
		warnings.push('Your current MTA-STS configuration has issues. Review the instructions carefully.');
	}

	return {
		recordType: 'MTA-STS',
		name: `_mta-sts.${domain}`,
		value: txtValue,
		warnings,
		instructions: [
			...instructions,
			'',
			'--- Policy file content (mta-sts.txt) ---',
			policyContent,
		],
	};
}

/**
 * Auto-detect a domain's MX hostnames directly from live DNS.
 * Returns lowercased, trailing-dot-stripped exchange hostnames sorted by priority.
 */
async function detectMxHosts(domain: string, dnsOptions?: QueryDnsOptions): Promise<string[]> {
	try {
		const records = await queryMxRecords(domain, dnsOptions);
		const seen = new Set<string>();
		const hosts: string[] = [];
		for (const { exchange } of [...records].sort((a, b) => a.priority - b.priority)) {
			const host = exchange.trim().replace(/\.$/, '').toLowerCase();
			// A single "." exchange is RFC 7505 "null MX" — the domain does not receive mail.
			if (host.length === 0 || host === '.' || seen.has(host) || !/^[a-z0-9._-]+$/.test(host)) continue;
			seen.add(host);
			hosts.push(host);
		}
		return hosts;
	} catch {
		return [];
	}
}

/** Extract MX hostnames from MTA-STS check findings. */
function extractMxHostsFromFindings(result: CheckResult): string[] {
	const hosts: string[] = [];
	for (const finding of result.findings) {
		if (finding.metadata?.mxHosts && Array.isArray(finding.metadata.mxHosts)) {
			hosts.push(...(finding.metadata.mxHosts as string[]));
		}
		// Try to parse MX hosts from detail text
		const mxMatches = finding.detail.match(/mx:\s*([^\s,]+)/gi);
		if (mxMatches) {
			for (const match of mxMatches) {
				const host = match.replace(/^mx:\s*/i, '').trim();
				if (host && host !== 'example.com') {
					hosts.push(host);
				}
			}
		}
	}
	return [...new Set(hosts)];
}

// ─── Format helpers ──────────────────────────────────────────────────

/** Format a generated record as a human-readable text block. */
export function formatGeneratedRecord(record: GeneratedRecord, format: OutputFormat = 'full'): string {
	const lines: string[] = [];

	if (!record.value) {
		return [`No draft for ${record.name}.`, ...record.warnings].join('\n');
	}

	if (format === 'compact') {
		lines.push(`${record.recordType}: ${record.name}`);
		lines.push(record.value);
		for (const w of record.warnings) {
			lines.push(`⚠ ${w}`);
		}
		return lines.join('\n');
	}

	lines.push(`# Generated ${record.recordType} Record`);
	lines.push(`Name: ${record.name}`);
	lines.push(`Value: ${record.value}`);
	lines.push('');

	if (record.warnings.length > 0) {
		lines.push('## Warnings');
		for (const w of record.warnings) {
			lines.push(`- ${w}`);
		}
		lines.push('');
	}

	if (record.instructions.length > 0) {
		lines.push('## Instructions');
		for (const inst of record.instructions) {
			lines.push(inst);
		}
	}

	return lines.join('\n');
}
