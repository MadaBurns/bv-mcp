// SPDX-License-Identifier: BUSL-1.1

/**
 * Machine-readable cohort fields on the structured scan result: the DMARC policy in force,
 * the inbound mail provider and the DNSSEC state. A count across a list of domains reads these
 * instead of parsing finding text.
 *
 * Every field is a two-member union. `assessed` carries a value taken from a check that
 * COMPLETED; `not_assessed` carries a reason and is used whenever the check did not complete or
 * did not run. The decision rests on the check's completion status, never on its score, so a
 * zero-scored completed check is still a measurement and a timed-out check never reads as `none`,
 * `unrecognized` or `unsigned`. There is no boolean and no `null` standing for absent.
 *
 * Observational only: nothing here is read by the scoring path.
 */

import type { CheckResult } from '../../lib/scoring';
import { isCompletedCheck, normalizeCheckStatus } from '../../lib/ungraded-display';

/** Why a cohort field carries no measurement. */
export type CohortNotAssessedReason =
	/** The check for this field is absent from the scan (never attempted, or the scan short-circuited). */
	| 'check_not_run'
	/** The check hit its per-check timeout. */
	| 'timeout'
	/** The check threw or abstained on a resolver failure. */
	| 'error'
	/** The check completed but its output does not establish the state. */
	| 'indeterminate'
	/** Mail provider only: signature lookup was degraded and no provider matched. */
	| 'provider_detection_failed';

export type CohortField<T> = { status: 'assessed'; value: T } | { status: 'not_assessed'; reason: CohortNotAssessedReason };

/**
 * `no_record` is a measured absence (the DMARC lookup concluded and found nothing); it is a
 * different member from `none` (a published `p=none`) and from `not_assessed`. `invalid` is a
 * published record with no usable `p` tag, or more than one record.
 */
export type DmarcPolicyValue = 'none' | 'quarantine' | 'reject' | 'no_record' | 'invalid';

/**
 * `detected` names the inbound provider(s) from MX signature matches. `unrecognized` means MX
 * records exist and none matched an inbound signature (a bounce route for a sending service
 * never counts as inbound). `no_inbound_mail` means the domain publishes no MX, a null MX, or an
 * MX set whose every exchange is invalid.
 */
export type MailProviderValue = { kind: 'detected'; providers: string[] } | { kind: 'unrecognized' } | { kind: 'no_inbound_mail' };

/**
 * `not_validating` is DNSSEC material published but not forming a validating chain. It covers two
 * different cases: keys published with no DS at the parent (an island of trust), and an anchored
 * chain that fails (incomplete chain, validation failing). The check exposes no structured signal
 * separating them (only a finding title does), so they are not split here.
 */
export type DnssecStateValue = 'signed' | 'unsigned' | 'not_validating';

export type DmarcPolicyField = CohortField<DmarcPolicyValue>;
export type MailProviderField = CohortField<MailProviderValue>;
export type DnssecStateField = CohortField<DnssecStateValue>;

export interface CohortFields {
	dmarcPolicy: DmarcPolicyField;
	mailProvider: MailProviderField;
	dnssecState: DnssecStateField;
}

const ENFORCEMENT_TOKENS = new Set(['none', 'quarantine', 'reject']);
/** How the DMARC check's metadata marks a tag the published record omits. */
const SP_ABSENT = 'not-specified';

function notAssessed(reason: CohortNotAssessedReason): { status: 'not_assessed'; reason: CohortNotAssessedReason } {
	return { status: 'not_assessed', reason };
}

/** The shared gate: a missing or incomplete check yields a reason, a completed one yields `null`. */
function gate(check: CheckResult | undefined): CohortNotAssessedReason | null {
	if (check === undefined) return 'check_not_run';
	if (isCompletedCheck(check)) return null;
	return normalizeCheckStatus(check.checkStatus) === 'timeout' ? 'timeout' : 'error';
}

function dmarcPolicyField(check: CheckResult | undefined): DmarcPolicyField {
	const blocked = gate(check);
	if (blocked !== null || check === undefined) return notAssessed(blocked ?? 'check_not_run');

	const meta = check.metadata as { dmarcPolicy?: unknown; dmarcSubdomainPolicy?: unknown; dmarcInheritedFromParent?: unknown } | undefined;
	if (typeof meta?.dmarcPolicy === 'string') {
		// A name that inherits its record from the org domain is governed by the org domain's `sp`
		// whatever its value (a bad `sp` is the policy in force, so it reads `invalid`), falling back
		// to `p` only when `sp` is absent. The check marks an absent or empty tag `not-specified`,
		// which is not a value.
		const inherited = meta.dmarcInheritedFromParent === true;
		const sp = typeof meta.dmarcSubdomainPolicy === 'string' ? meta.dmarcSubdomainPolicy : undefined;
		const tag = inherited && sp !== undefined && sp !== SP_ABSENT ? sp : meta.dmarcPolicy;
		return { status: 'assessed', value: ENFORCEMENT_TOKENS.has(tag) ? (tag as DmarcPolicyValue) : 'invalid' };
	}
	// No metadata: the tree walk concluded with no record only when the check says so explicitly.
	if (check.recordPresent === false) return { status: 'assessed', value: 'no_record' };
	return notAssessed('indeterminate');
}

function inboundProviderNames(check: CheckResult): string[] {
	const names = new Set<string>();
	for (const finding of check.findings) {
		if (finding.metadata?.detectionType !== 'inbound') continue;
		const providers = finding.metadata.providers;
		if (!Array.isArray(providers)) continue;
		for (const provider of providers) {
			const name = (provider as { name?: unknown } | null)?.name;
			if (typeof name === 'string' && name.length > 0) names.add(name);
		}
	}
	return [...names];
}

function mailProviderField(check: CheckResult | undefined): MailProviderField {
	const blocked = gate(check);
	if (blocked !== null || check === undefined) return notAssessed(blocked ?? 'check_not_run');

	const providers = inboundProviderNames(check);
	if (providers.length > 0) return { status: 'assessed', value: { kind: 'detected', providers } };
	if (check.controlPresent === false) return { status: 'assessed', value: { kind: 'no_inbound_mail' } };
	if ((check.metadata as { providerDetectionFailed?: boolean } | undefined)?.providerDetectionFailed === true) {
		return notAssessed('provider_detection_failed');
	}
	if (check.controlPresent === true) return { status: 'assessed', value: { kind: 'unrecognized' } };
	return notAssessed('indeterminate');
}

function dnssecStateField(check: CheckResult | undefined): DnssecStateField {
	const blocked = gate(check);
	if (blocked !== null || check === undefined) return notAssessed(blocked ?? 'check_not_run');

	// `recordPresent` is the check's own presence signal: false is a measured empty DNSKEY and DS,
	// undefined is "could not be determined". The score is not consulted (an unsigned zone sits at 60).
	if (check.recordPresent === undefined) return notAssessed('indeterminate');
	if (check.recordPresent === false) return { status: 'assessed', value: 'unsigned' };
	if (check.controlPresent === true) return { status: 'assessed', value: 'signed' };
	// Without a raw resolver the AD flag is never observed and the check leaves controlPresent
	// unset: published material then neither proves a validating chain nor a failing one.
	if (check.controlPresent === undefined) return notAssessed('indeterminate');
	return { status: 'assessed', value: 'not_validating' };
}

/** Derive the three cohort fields from a scan's checks. Pure; reads no score. */
export function deriveCohortFields(checks: readonly CheckResult[]): CohortFields {
	const byCategory = (category: string): CheckResult | undefined => checks.find((c) => c.category === category);
	return {
		dmarcPolicy: dmarcPolicyField(byCategory('dmarc')),
		mailProvider: mailProviderField(byCategory('mx')),
		dnssecState: dnssecStateField(byCategory('dnssec')),
	};
}
