// SPDX-License-Identifier: BUSL-1.1

/**
 * Security Maturity Staging.
 *
 * Classifies a domain's security posture into a maturity stage (0-4). The
 * specific ladder depends on the scoring profile:
 *
 * - **mail-enabled** (and legacy default): email-centric ladder (SPF → DMARC
 *   monitoring → enforcement → hardened with transport/integrity signals).
 * - **web_only** (no MX): web-centric ladder. Web-only domains with strong
 *   web posture (SSL + HSTS + DNSSEC) but no email service should not be capped
 *   at "DNS-Only" just because they lack DKIM/MTA-STS — those don't apply.
 *
 * Defect I, cluster 3 (plan §5.3): the profile is now a first-class input.
 * Backward-compatibility: omitting `profile` yields the legacy mail-enabled
 * inference (including the historical "no-MX → DNS-Only" shortcut).
 */

import type { CheckResult, Finding } from '../../lib/scoring';
import type { DomainProfile } from '../../lib/scoring';
import { nistScoreToGrade } from '../../lib/scoring';
import { isCompletedCheck } from '../../lib/ungraded-display';
import { declaredMissingControl, dmarcPolicyTag, spfAllowsAnySender, spfAllQualifier } from '@blackveil/dns-checks/scoring';
// `passed` means "did not penalize", NOT "the control exists" (CLAUDE.md). The
// three signals below (DNSSEC, CAA, MTA-STS) each have a graded-not-zeroed
// absence path — an unsigned zone, no CAA, or no MTA-STS all still score
// `passed: true` — so a bare `check?.passed` reads an absent control as
// present. `isSatisfiedControl` is the shared structural predicate
// (`recordPresent`/`controlPresent` + a disqualifying-finding floor) that
// answers "does the control actually exist" instead.
import { hasDisqualifyingFinding, isSatisfiedControl } from '../../lib/control-presence';
// Single SSOT for "this domain accepts no inbound mail" — shared with scan
// post-processing so staging and severity-downgrading can never diverge (#643).
import { mxDeclaresNoInboundMail } from './post-processing';

export interface MaturityStage {
	stage: number;
	label: string;
	description: string;
	nextStep: string;
	/**
	 * ADDITIVE-OPTIONAL (issue #574). `true` when the ladder could not determine a
	 * stage because a LOAD-BEARING input was never measured (its `checkStatus` is
	 * `'error'`/`'timeout'`, or the check is absent entirely). The `stage` number
	 * on such a result is a placeholder with NO measurement behind it, and the
	 * render layer (`format-report.ts`) withholds it exactly as it withholds the
	 * stage of an ungraded scan — the LABEL is kept, because "not determined" is
	 * information.
	 *
	 * Optional so every existing producer and consumer is unaffected; absent means
	 * "the stage is a measurement", which is what every pre-#574 result asserted
	 * implicitly.
	 */
	indeterminate?: true;
}

/**
 * Which ladder a profile is graded on. Two exist (see the file header): the
 * email-centric MAIL ladder and the WEB-ONLY ladder for domains that do not
 * accept mail.
 */
export type MaturityLadder = 'mail' | 'web_only';

/**
 * Per-ladder stage labels, indexed by stage number. SSOT for the WORDS attached
 * to a stage, read by both the ladders themselves and by
 * {@link capMaturityStage}.
 *
 * The cap previously hard-coded the MAIL ladder's words ('Monitoring',
 * 'Enforcing') no matter which ladder produced the stage, so a capped
 * `web_only` domain was told it was "Enforcing" — an affirmative claim about
 * DMARC enforcement on a domain that accepts no mail and was never graded on
 * email authentication at all. That is the same defect class as recommending
 * BIMI to a non-sending domain: a control statement that does not apply.
 * Resolving the label through this table keeps the two ladders' vocabularies
 * from leaking into each other.
 */
const MAIL_LADDER_LABELS = ['Unprotected', 'Basic', 'Monitoring', 'Enforcing', 'Hardened'] as const;
const WEB_ONLY_LADDER_LABELS = ['Unprotected', 'Basic', 'Transport-Hardened', 'Defensive', 'Comprehensive'] as const;

export const LADDER_STAGE_LABELS: Record<MaturityLadder, readonly string[]> = {
	mail: MAIL_LADDER_LABELS,
	web_only: WEB_ONLY_LADDER_LABELS,
};

/**
 * THE ladder selector — the single place a profile is mapped to a ladder.
 *
 * `computeMaturityStage` dispatches on it and `capMaturityStage` resolves its
 * replacement label through it, so the capped stage can never be worded by a
 * different ladder than the uncapped stage would have been. Do not re-spell
 * this predicate at a call site; call this.
 *
 * An absent profile keeps the legacy mail-enabled inference (see the file
 * header), which is also what every pre-#640 `capMaturityStage(m, s)` call
 * assumed — so omitting the argument is byte-identical to the old behaviour.
 */
export function ladderForProfile(profile?: DomainProfile): MaturityLadder {
	return profile === 'web_only' || profile === 'non_mail' ? 'web_only' : 'mail';
}

/**
 * Was this check actually MEASURED?
 *
 * The ladder used to read `passed` alone — but `scan-domain.ts` forcibly stamps
 * `score: 0, passed: false` onto every INCONCLUSIVE check (`degradedStatuses`),
 * so an edge-blocked probe was indistinguishable from a control that is
 * genuinely absent. That collapsed the two states the rest of the codebase works
 * hard to separate (`packages/dns-checks/src/scoring/evidence.ts`): INCONCLUSIVE
 * ("we could not measure it") vs NOT APPLICABLE / ABSENT ("we measured, and the
 * control is not there").
 *
 * The completed/not-completed predicate itself is NOT re-derived here — it is the
 * SSOT `isCompletedCheck` from `src/lib/ungraded-display.ts` (`checkStatus`
 * absent or `'completed'`), which is equivalent to excluding `'error'`/`'timeout'`
 * over the `CheckStatus` union and is enforced as the single definition by
 * `test/audits/completed-evidence-predicate-ssot.audit.test.ts`. This wrapper adds
 * only the presence check, which that predicate deliberately does not cover.
 */
function measured(check?: CheckResult): boolean {
	return check != null && isCompletedCheck(check);
}

/**
 * The DMARC policy a MEASURED dmarc result actually publishes, read from the
 * structured `dmarcPolicy` metadata `check-dmarc` emits — not from finding titles.
 *
 * The old inference was "no 'policy set to none|quarantine' title, so it must be
 * reject", which staged every record that merely LACKED those titles as enforcing:
 * multiple records ("no valid policy"), a record with no `p=` tag and an invalid
 * `p=` value all reached Stage 4. Here a policy counts only when the tag parsed to
 * none/quarantine/reject (`not-specified` and `invalid` match nothing) AND no
 * finding declares the record unusable (`missingControl: true` — how the multiple-
 * record case is flagged; its `p=` tag still reads as the first record's value).
 * The `p=none` finding carries the same flag to say that nothing is ENFORCED; the
 * record itself is valid, so it must not discard the policy.
 *
 * LEGACY FALLBACK: results with no `dmarcPolicy` metadata at all (hand-built or
 * pre-#991 cached results; a real no-record result is gated out by `hasDmarc`) keep
 * the previous title inference so they stage exactly as before.
 */
function dmarcPublishedPolicy(dmarcCheck: CheckResult | undefined): { none: boolean; quarantine: boolean; reject: boolean } {
	if (!dmarcCheck || !measured(dmarcCheck)) return { none: false, quarantine: false, reject: false };
	const tag = dmarcPolicyTag(dmarcCheck);
	if (tag === undefined) {
		const titles = dmarcCheck.findings;
		const none = titles.some((f: Finding) => /policy set to none/i.test(f.title));
		const quarantine = titles.some((f: Finding) => /policy set to quarantine/i.test(f.title));
		const present = !titles.some((f: Finding) => /No DMARC record/i.test(f.title));
		return { none, quarantine, reject: present && !none && !quarantine };
	}
	const usable = !dmarcCheck.findings.some((f: Finding) => declaredMissingControl(f) === true && !/policy set to none/i.test(f.title));
	return { none: usable && tag === 'none', quarantine: usable && tag === 'quarantine', reject: usable && tag === 'reject' };
}

/**
 * Was this check ATTEMPTED and yet did not complete?
 *
 * Narrower than `!measured()`: it excludes a check that is simply absent from the
 * roster. Used only where an absent entry has a long-standing contracted meaning
 * that must not change (see the mail ladder's stage-0 abstention).
 *
 * Same SSOT as {@link measured} — the negation is taken here rather than
 * re-spelling the status comparison, per the completed-evidence-predicate audit.
 */
function attemptedButInconclusive(check?: CheckResult): boolean {
	return check != null && !isCompletedCheck(check);
}

/**
 * Cap the maturity stage based on the overall scan score.
 * Prevents a domain from being labeled "Hardened" or "Enforcing"
 * when the actual security score indicates significant issues.
 *
 * The cap is expressed in terms of the **displayed** grade band, i.e. the
 * customer-facing NIST 6-band {@link nistScoreToGrade} — the same letter
 * `format-report.ts` prints next to the maturity label:
 *
 * - Displayed grade F (score < 60): cap at Stage 2 maximum
 * - Displayed grade D (score 60-69): cap at Stage 3 maximum
 * - Displayed grade C or better (score >= 70): no cap applied
 *
 * Issue #640: this used to read the INTERNAL canonical 9-band `scoreToGrade`
 * boundaries (F < 50 → stage 2, D/D+ < 63 → stage 3) while the report rendered
 * the NIST band. The two scales disagree in the 50-59 and 63-69 windows, so a
 * scan could print "grade D" and "Stage 4 — Hardened" side by side and both be
 * individually correct (github.com: score 67 → NIST D, canonical C → uncapped
 * stage 4). Reading the DISPLAY scale here makes the contradiction structurally
 * impossible instead of coincidentally absent.
 *
 * This deliberately consults `nistScoreToGrade` rather than re-spelling its
 * thresholds, so the cap can never drift from the band that is actually shown.
 * The canonical 9-band scale is untouched and still governs every other
 * consumer (`compare_baseline` ordering, `/badge`, `analyze_drift`,
 * `map_compliance`, `generate_fix_plan`, cohort percentiles, `ScanScore.grade`).
 *
 * `profile` selects the LADDER whose vocabulary the capped stage is worded in,
 * via the same {@link ladderForProfile} selector `computeMaturityStage` uses —
 * a capped `web_only` domain reads "Transport-Hardened (score-capped)", not the
 * mail ladder's "Monitoring". Omitting it keeps the legacy mail wording.
 *
 * Stages already at or below the cap are returned unchanged.
 */
export function capMaturityStage(maturity: MaturityStage, score: number, profile?: DomainProfile): MaturityStage {
	// A stage that was never DETERMINED cannot be score-capped — there is no
	// measurement to lower. Returning it untouched also stops the cap branches
	// below from dropping the `indeterminate` flag on the way out.
	if (maturity.indeterminate) return maturity;

	const displayGrade = nistScoreToGrade(score);
	// Same selector as the uncapped path — NOT a second copy of the predicate.
	const labels = LADDER_STAGE_LABELS[ladderForProfile(profile)];

	if (displayGrade === 'F' && maturity.stage > 2) {
		return {
			stage: 2,
			// The "(score-capped)" suffix is load-bearing: it marks the stage as
			// imposed by the score rather than earned by the controls.
			label: `${labels[2]} (score-capped)`,
			description: 'Controls are present but the overall security score is too low for a higher maturity rating.',
			nextStep: 'Address critical and high-severity findings to improve the overall score before advancing maturity.',
		};
	}

	if (displayGrade === 'D' && maturity.stage > 3) {
		return {
			stage: 3,
			label: `${labels[3]} (score-capped)`,
			description: 'Controls are present but the overall security score is too low for the highest maturity rating.',
			nextStep: 'Resolve remaining findings to raise the score out of the D band (60-69) and achieve full hardening.',
		};
	}

	return maturity;
}

/**
 * How the measured SPF record treats an unlisted sender when it refuses none, directly or through
 * an include or `redirect=`. `pass` (`+all`, or addresses that cover every server) lets anyone send, and so satisfies an aligned DMARC check. `neutral`
 * (`?all`) states no opinion: it refuses nobody, but DMARC still fails the message.
 */
function spfOpenness(check: CheckResult | undefined): 'pass' | 'neutral' | null {
	if (!measured(check)) return null;
	// The domain's own `+all` earns no credit either, even where an error keeps receivers from reaching it.
	if (spfAllowsAnySender(check!) || spfAllQualifier(check!) === '+all') return 'pass';
	return check!.findings.some((f: Finding) => /^(Permissive SPF|SPF redirect target allows any sender)/i.test(f.title)) ? 'neutral' : null;
}

/** The step that closes an open SPF record. Its own `all` is not the fault when an include, a redirect or an address range is what passes everyone. */
function closeSpfStep(check: CheckResult | undefined): string {
	return spfOpenness(check) === 'pass' && spfAllQualifier(check!) !== '+all'
		? 'remove the SPF include or redirect, or the address range, that lets any server send, and end the record with -all'
		: 'replace the permissive SPF "all" term with -all';
}

/** The site sends HTTPS visitors back to plain HTTP. */
function httpsDowngrades(check: CheckResult | undefined): boolean {
	return check?.findings.some((f: Finding) => f.title === 'HTTPS redirects to HTTP') ?? false;
}

/**
 * Did the HTTPS probe read an HSTS header the browser will honour? Only a real
 * probe (`controlPresent: true`) can answer: the header's absence is reported as
 * a finding, and a sound header as no finding at all.
 */
function sslObservedHsts(check: CheckResult | undefined): boolean {
	return (
		measured(check) &&
		check!.controlPresent === true &&
		!httpsDowngrades(check) &&
		!check!.findings.some((f: Finding) => /^(No HSTS header|Invalid HSTS header)/i.test(f.title) || /max-age=0\b/i.test(f.detail))
	);
}

/** A validated BIMI logo, or a record taken as configured when no logo fetch was available. */
function hasUsableBimi(check: CheckResult | undefined): boolean {
	return (
		measured(check) &&
		check!.findings.some((f: Finding) => /^BIMI (record configured|logo SVG validated)$/i.test(f.title)) &&
		!hasDisqualifyingFinding(check!)
	);
}

/**
 * Advice for the controls a domain does not yet have in effect. A published but
 * deficient record is to be fixed, never "added"; a control the scan could not
 * measure is not named at all. Empty when there is nothing to name.
 */
function hardeningAdvice(controls: ReadonlyArray<{ name: string; check: CheckResult | undefined; inEffect: boolean }>): string {
	const add: string[] = [];
	const fix: string[] = [];
	for (const { name, check, inEffect } of controls) {
		if (inEffect || attemptedButInconclusive(check)) continue;
		if (check?.findings.some((f: Finding) => f.metadata?.inconclusive === true || /fetch\s(?:failed|timed out)/i.test(f.title))) continue;
		(check?.recordPresent === true ? fix : add).push(name);
	}
	const list = (names: string[]) => (names.length > 2 ? `${names.slice(0, -1).join(', ')}, and ${names.at(-1)}` : names.join(' and '));
	const parts = [add.length > 0 ? `add ${list(add)}` : '', fix.length > 0 ? `fix the published ${list(fix)}` : ''].filter(Boolean);
	const advice = parts.join(' and ');
	return advice.charAt(0).toUpperCase() + advice.slice(1);
}

/** `advice` followed by its purpose, or nothing when there is no advice. */
function toReach(advice: string, goal: string): string {
	return advice ? `${advice} to ${goal}.` : '';
}

/**
 * Web-only maturity ladder (no-MX domains with real web posture).
 *
 * Stages credit transport (SSL), DNS integrity (DNSSEC), browser hardening
 * (HSTS via http_security), and optional add-ons (CAA, anti-spoof SPF/DMARC).
 * Mail categories (DKIM, MTA-STS, BIMI, MX) are intentionally excluded — they
 * don't apply to a domain that doesn't accept email.
 */
function computeWebOnlyMaturity(checks: CheckResult[]): MaturityStage {
	const byCategory = new Map(checks.map((c) => [c.category, c]));
	const httpSecurityCheck = byCategory.get('http_security');
	const staged = computeWebOnlyLadder(byCategory);

	// Secondary instance of the same defect (issue #574 §"Silent ceiling"): HSTS is
	// read off `http_security` finding titles, so an inconclusive probe yields no
	// HSTS finding and stage 4 silently becomes unreachable. The stage below the
	// ceiling is still HONEST as a lower bound — it is derived from signals that
	// WERE measured — so the number stays; what was missing is the disclosure that
	// the top rung was never assessable.
	//
	// Gated on ATTEMPTED-but-inconclusive rather than `!measured`: a roster that
	// never included `http_security` has nothing to disclose, and every pre-existing
	// caller passing a partial check set keeps its exact wording.
	if (staged.indeterminate || staged.stage >= 4 || !attemptedButInconclusive(httpSecurityCheck)) return staged;
	// The HTTPS probe answers HSTS on its own; nothing went unmeasured when it did.
	if (byCategory.get('ssl')?.controlPresent === true && measured(byCategory.get('ssl'))) return staged;
	return {
		...staged,
		description: `${staged.description} NOTE: the HTTP security probe did not complete, so HSTS could not be measured and the top maturity stage was not assessable — this stage is a lower bound.`,
		nextStep: `${staged.nextStep} Re-scan from an unblocked network to assess HSTS.`.trim(),
	};
}

/** The ladder proper. `computeWebOnlyMaturity` wraps it to add the unmeasured-HSTS disclosure. */
function computeWebOnlyLadder(byCategory: Map<string, CheckResult>): MaturityStage {
	const sslCheck = byCategory.get('ssl');
	const dnssecCheck = byCategory.get('dnssec');
	const httpSecurityCheck = byCategory.get('http_security');
	const spfCheck = byCategory.get('spf');
	const dmarcCheck = byCategory.get('dmarc');

	// Every signal is now gated on the check having been MEASURED. For the
	// `passed`-derived ones this is belt-and-braces (the pipeline already forces
	// `passed: false` on an inconclusive check); for the finding-title ones below
	// it is load-bearing, because an inconclusive check emits a "check error"
	// finding rather than the "No X record" finding those probes look for — so
	// they read TRUE and a measurement failure inflated maturity UPWARD.
	const sslMeasured = measured(sslCheck);
	const hasSsl = sslMeasured && (sslCheck?.passed ?? false);
	const hasDnssec = measured(dnssecCheck) && isSatisfiedControl(dnssecCheck!);
	const hasHsts =
		sslObservedHsts(sslCheck) ||
		((measured(httpSecurityCheck) &&
			httpSecurityCheck?.findings.some((f: Finding) => /HSTS/i.test(f.title) && !/missing|no HSTS|no\s+HSTS/i.test(f.title))) ??
			false);
	// Anti-spoof posture: a published SPF -all (or restrictive include) + DMARC reject is
	// strong evidence even on a non-sending domain (defence against impersonation).
	const hasSpfRecord = measured(spfCheck) && !spfCheck!.findings.some((f: Finding) => /No SPF record/i.test(f.title));
	const hasDmarcReject = dmarcPublishedPolicy(dmarcCheck).reject;
	// An open SPF record passes SPF (and so aligned DMARC) for any sender: no anti-spoof credit at all.
	// A neutral one refuses nobody, so only DMARC reject can earn the credit.
	const spfOpen = spfOpenness(spfCheck);
	const hasAntiSpoof = spfOpen !== 'pass' && ((hasSpfRecord && spfOpen === null) || hasDmarcReject);
	const spfUnmeasured = attemptedButInconclusive(spfCheck);
	const dmarcUnmeasured = attemptedButInconclusive(dmarcCheck);
	const policyUnmeasured = spfOpen !== 'pass' && (spfUnmeasured || dmarcUnmeasured);
	const hasDmarcRecord = measured(dmarcCheck) && !dmarcCheck!.findings.some((f: Finding) => /No DMARC record/i.test(f.title));
	const dnssecControl = { name: 'DNSSEC', check: dnssecCheck, inEffect: hasDnssec };
	// A header the browser ignores or that switches HSTS off is published: fix it, do not "add" it.
	const hstsBroken = sslCheck?.findings.some((f: Finding) => /^Invalid HSTS header/i.test(f.title) || /max-age=0\b/i.test(f.detail));
	// A redirect the HTTPS probe could not see says nothing about HSTS, which a completed check did read.
	const hstsCheck = sslCheck && { ...sslCheck, findings: sslCheck.findings.filter((f: Finding) => f.metadata?.inconclusive !== true) };
	const hstsControl = httpsDowngrades(sslCheck)
		? { name: 'HTTPS-to-HTTP redirect', check: { ...sslCheck!, recordPresent: true }, inEffect: false }
		: { name: 'HSTS', check: hstsBroken ? { ...hstsCheck!, recordPresent: true } : hstsCheck, inEffect: hasHsts };
	const caaCheck = byCategory.get('caa');
	const caaControl = { name: 'CAA records', check: caaCheck, inEffect: measured(caaCheck) && isSatisfiedControl(caaCheck!) };

	// Stage 4 — Comprehensive: SSL + DNSSEC + HSTS + anti-spoof email policy.
	// Anti-spoof (SPF -all / DMARC reject) is REQUIRED for the top tier. A no-MX domain
	// is still freely impersonated in the From: header without it, so infrastructure
	// hardening alone (TLS/DNSSEC/HSTS/CAA) does not make the posture "comprehensive".
	if (hasSsl && hasDnssec && hasHsts && hasAntiSpoof) {
		return {
			stage: 4,
			label: WEB_ONLY_LADDER_LABELS[4],
			description:
				// "full transport (SSL)" overstated the scored `ssl` surface — it is HSTS +
				// HTTP→HTTPS redirect + reachability only. Certificate data (issuer/expiry/SANs)
				// comes from Certificate Transparency and is explicitly non-scoring; negotiated
				// TLS version/cipher suite is not assessed (kill-switched, see
				// TLS_VERSION_ENRICHMENT_ENABLED). No chain, hostname, expiry or protocol enters
				// this label — say what was measured, not "full". (HSTS itself stays in its own
				// clause below — that signal is the HSTS header the same HTTPS probe read.)
				'This web-only domain has HTTPS reachability (SSL), DNS integrity (DNSSEC), browser hardening (HSTS), and an anti-spoof email policy (SPF -all / DMARC reject).',
			nextStep: '',
		};
	}

	// Stage 3 — Defensive: SSL + DNSSEC + anti-spoof email policy.
	// Anti-spoof is required here too — a spoofable domain is not "defensive" no matter how
	// strong its transport/DNS hardening is. HSTS/CAA push toward Comprehensive (stage 4).
	if (hasSsl && hasDnssec && hasAntiSpoof) {
		return {
			stage: 3,
			label: WEB_ONLY_LADDER_LABELS[3],
			description:
				'This web-only domain has SSL, DNSSEC, and an anti-spoof email policy (SPF -all / DMARC reject). Strong defensive posture.',
			nextStep: toReach(hardeningAdvice([hstsControl, caaControl]), 'reach full hardening'),
		};
	}

	// Stage 2 — Transport-Hardened: SSL plus a DNS/browser/anti-spoof control, but not a
	// complete defensive stack. Renamed from the former "Hardened" — that label both
	// overstated a mid-tier rung ("resists most passive attacks" for a domain that may be
	// fully spoofable) and COLLIDED with the mail ladder's Stage 4 "Hardened", so a
	// spoofable web-only domain displayed the same word as a protected mail domain.
	if (hasSsl && (hasDnssec || hasHsts || hasAntiSpoof)) {
		const spfStep = spfOpen ? closeSpfStep(spfCheck) : hasSpfRecord || spfUnmeasured ? '' : 'publish SPF (-all)';
		const dmarcStep = hasDmarcReject || dmarcUnmeasured ? '' : hasDmarcRecord ? 'move DMARC to p=reject' : 'publish DMARC (p=reject)';
		const spoofSteps = [spfStep, dmarcStep].filter(Boolean).join(' and ');
		const hardening = hardeningAdvice([dnssecControl, hstsControl]);
		const thenHardening = hardening ? `, then ${hardening.charAt(0).toLowerCase()}${hardening.slice(1)}` : '';
		// With `+all` the answer is known, whatever DMARC says.
		const unmeasured = [policyUnmeasured && spfUnmeasured ? 'SPF' : '', policyUnmeasured && dmarcUnmeasured ? 'DMARC' : '']
			.filter(Boolean)
			.join(' and ');
		return {
			stage: 2,
			label: WEB_ONLY_LADDER_LABELS[2],
			description: hasAntiSpoof
				? 'Transport (TLS) plus an anti-spoof email policy (SPF -all / DMARC reject).'
				: unmeasured
					? `Transport (TLS) plus a DNS- or browser-hardening control. NOTE: the ${unmeasured} lookup did not complete, so whether an anti-spoof email policy is in place was not measured.`
					: 'Transport (TLS) plus a DNS- or browser-hardening control. NOTE: without an anti-spoof email policy (SPF -all + DMARC reject) the domain name can still be impersonated in email, even though it sends no mail.',
			nextStep: hasAntiSpoof
				? toReach(hardening, 'reach a full defensive posture')
				: spoofSteps
					? `${spoofSteps.charAt(0).toUpperCase()}${spoofSteps.slice(1)} to block impersonation${thenHardening}.`
					: `Re-scan to assess the anti-spoof email policy${thenHardening}.`,
		};
	}

	// Stage 1 — Basic: SSL present, nothing else
	if (hasSsl) {
		return {
			stage: 1,
			label: WEB_ONLY_LADDER_LABELS[1],
			description: 'TLS is configured. No additional DNS or browser hardening detected.',
			nextStep: toReach(hardeningAdvice([dnssecControl, hstsControl]), 'layer protection above plain TLS'),
		};
	}

	// Not determined — the TLS probe was never measured (issue #574).
	//
	// This ladder is STRICTLY NESTED on `hasSsl`: rungs 4/3/2/1 are all gated on it,
	// so an unmeasured `ssl` is not "one signal missing", it is an unconditional
	// fallthrough to the bottom rung. And the bottom rung's description is an
	// affirmative, falsifiable factual claim published on a public report URL. When
	// an edge/CDN blocks or times out the HTTPS probe (22+ named consumer-banking
	// hosts in a single 2026-07-27 sweep) that claim is simply false: those hosts
	// demonstrably do serve TLS.
	//
	// The claim must therefore be UNREACHABLE without a TLS measurement — hence a
	// replacement, not an annotation. `capMaturityStage` cannot rescue this: it only
	// ever LOWERS a stage (and since #640 abstains entirely on an `indeterminate`
	// result), so it can neither retract nor qualify a false bottom-rung claim.
	if (!sslMeasured) {
		return {
			stage: 0,
			indeterminate: true,
			label: 'Not determined (TLS not measured)',
			// Deliberately states NO cause. `check-ssl.ts` funnels every thrown fetch into
			// one catch: an edge/WAF block, a network timeout and a plain ECONNREFUSED (no
			// HTTPS listener at all) are ALL reported as checkStatus 'error'/'timeout' and
			// are not distinguishable from here. Naming a cause would re-introduce exactly
			// the unsupported public claim this abstention exists to remove. The retained
			// connection finding carries the raw probe result for anyone who needs it.
			description:
				'The TLS probe for this domain did not complete, so its transport security was not measured. A probe can fail because an edge/CDN/WAF blocked the automated request, because the connection timed out, or because no HTTPS service responded at all — these are not distinguishable from the outside. This is a measurement gap, NOT a security verdict: no conclusion can be drawn from it in either direction. See the connection finding for the raw probe result.',
			nextStep:
				'Re-scan later, or verify HTTPS directly from an unblocked network (for example `openssl s_client -connect <domain>:443`), before reading anything into this result.',
		};
	}

	// Stage 0 — Unprotected. Reachable only when the TLS probe COMPLETED and found
	// no usable HTTPS; that zero is a measurement.
	return {
		stage: 0,
		label: WEB_ONLY_LADDER_LABELS[0],
		description: 'No TLS detected on this web-only domain. Traffic is not authenticated or encrypted.',
		nextStep: 'Configure HTTPS with a valid certificate before adding hardening layers.',
	};
}

/**
 * Compute the email security maturity stage from scan check results.
 * Stages range from 0 (Unprotected) to 4 (Hardened).
 */
export function computeMaturityStage(checks: CheckResult[], profile?: DomainProfile): MaturityStage {
	const byCategory = new Map(checks.map((c) => [c.category, c]));

	const mxCheck = byCategory.get('mx');
	const spfCheck = byCategory.get('spf');
	const dmarcCheck = byCategory.get('dmarc');
	const dkimCheck = byCategory.get('dkim');
	const mtaStsCheck = byCategory.get('mta_sts');
	const dnssecCheck = byCategory.get('dnssec');
	const bimiCheck = byCategory.get('bimi');

	// Profile-aware dispatch: explicit web_only domains use the web-only ladder.
	// Non_mail also routes through web-only — both share the "no mail service" shape.
	// The predicate itself lives in `ladderForProfile` so `capMaturityStage` selects
	// the SAME ladder when it words a capped stage (#640 follow-up).
	if (ladderForProfile(profile) === 'web_only') {
		return computeWebOnlyMaturity(checks);
	}

	// Non-mail domains should not receive email maturity stages.
	// The numeric stage values here (0 = "Unprotected", 1 = "DNS-Only") intentionally
	// reuse the same numbers as the mail-domain scale. This is safe because `stage` is
	// only ever rendered as a display value alongside `label` — it is never used as a
	// numeric index or compared against mail-domain stages in any downstream logic.
	//
	// Legacy fallback: when `profile` is undefined (older callers) and MX records are
	// missing, classify under the historical "DNS-Only" branch to preserve existing
	// behaviour and test coverage.
	// #643 — this tested for a finding titled 'No MX records found', which no
	// production code path emits, so the legacy no-MX branch below was unreachable
	// on real DNS and non-mail domains were staged on the MAIL ladder. Now keyed on
	// the same structural predicate the scoring half uses (`controlPresent` +
	// completed measurement), so staging and post-processing cannot disagree about
	// whether a domain handles mail. An inconclusive MX lookup still stages as
	// mail — the predicate refuses to assert absence from a failed probe.
	const hasNoMx = mxDeclaresNoInboundMail(mxCheck);
	if (hasNoMx && profile === undefined) {
		const hasDnssec = measured(dnssecCheck) && isSatisfiedControl(dnssecCheck!);
		return {
			stage: hasDnssec ? 1 : 0,
			label: hasDnssec ? 'DNS-Only' : 'Unprotected',
			description: hasDnssec
				? 'This domain does not accept email. DNS security (DNSSEC) is in place.'
				: 'This domain does not accept email and has no DNSSEC.',
			nextStep: hasDnssec ? '' : 'Enable DNSSEC to protect DNS resolution integrity.',
		};
	}

	// Every presence probe below is gated on the check having been MEASURED (issue
	// #574). These are ABSENCE-OF-FINDING tests, which is the OPPOSITE polarity to
	// the web-only ladder's `hasSsl` and arguably worse: an inconclusive spf/dmarc/
	// dkim/bimi/dane emits a "check error" finding rather than the "No SPF record"
	// finding these probes look for, so they read TRUE and a measurement failure
	// inflated maturity UPWARD — false reassurance published as a posture verdict.
	// Determine SPF presence
	// A `+all` record authorizes everyone, so it earns no SPF credit.
	const openSpf = spfOpenness(spfCheck) === 'pass';
	const hasSpf = measured(spfCheck) && !openSpf && !spfCheck!.findings.some((f: Finding) => /No SPF record/i.test(f.title));

	// Determine DMARC presence and policy
	const hasDmarc = measured(dmarcCheck) && !dmarcCheck!.findings.some((f: Finding) => /No DMARC record/i.test(f.title));
	const { none: dmarcPolicyNone, quarantine: dmarcPolicyQuarantine, reject: dmarcPolicyReject } = dmarcPublishedPolicy(dmarcCheck);
	const hasRua = measured(dmarcCheck) && !dmarcCheck!.findings.some((f: Finding) => /No aggregate reporting/i.test(f.title));

	// Determine MTA-STS, DNSSEC, BIMI
	const hasMtaSts = measured(mtaStsCheck) && isSatisfiedControl(mtaStsCheck!);
	const hasDnssec = measured(dnssecCheck) && isSatisfiedControl(dnssecCheck!);
	const hasBimi = hasUsableBimi(bimiCheck);

	// DANE presence — a pin counts ONLY when it was VERIFIED against the served certificate
	// (#841, scoring model 1.22.0). Before, a title regex (`DANE TLSA configured`) matched the
	// honest "present, not verified" finding too, so an unreadable or stale pin bought a
	// Stage-4 promotion. `check_dane` (SMTP/25) is never verified today — the browser probe
	// is HTTPS-only — so it contributes nothing here until a port-25 capture exists; a
	// verified `dane_https` pin IS a DANE transport signal and does count.
	const hasVerifiedDanePin = (check?: CheckResult): boolean =>
		measured(check) && (check?.findings.some((f: Finding) => f.metadata?.certificateMatchVerified === true) ?? false);
	const hasDane = hasVerifiedDanePin(byCategory.get('dane')) || hasVerifiedDanePin(byCategory.get('dane_https'));

	// CAA presence (passed = CAA records found)
	const caaCheck = byCategory.get('caa');
	const hasCaa = measured(caaCheck) && isSatisfiedControl(caaCheck!);

	// DKIM "discovered" = at least one selector physically found (not provider-implied)
	// Provider-implied findings have metadata.detectionMethod === 'provider-implied'
	const hasDkimDiscovered =
		measured(dkimCheck) &&
		!dkimCheck!.findings.some((f: Finding) => /No DKIM records found|DKIM selector not discovered/i.test(f.title)) &&
		!dkimCheck!.findings.some((f: Finding) => f.metadata?.detectionMethod === 'provider-implied');

	// Stage 4 — Hardened: Stage 3 + at least 2 of (MTA-STS, DNSSEC, BIMI, DANE, CAA, DKIM-discovered)
	// AND at least one TRANSPORT/INTEGRITY signal: DNSSEC, MTA-STS, or DANE.
	//
	// Defect I (cluster 3): the 2026-05-28 fact-check showed a payments-platform domain
	// being labelled "Hardened" with only `CAA + DKIM-discovered = 2` hardening signals,
	// despite missing DNSSEC, MTA-STS, BIMI, and DANE. Both CAA and DKIM-discovery are
	// valuable but neither is a transport-encryption or DNS-integrity signal. Requiring
	// at least one of {DNSSEC, MTA-STS, DANE} keeps full-stack mail providers at stage 4
	// and drops the bare-DMARC-only stack to 3.
	// DKIM is no longer required for Stage 3 — enforcement alone (SPF + DMARC p=quarantine/reject) qualifies
	const isEnforcing = hasSpf && hasDmarc && (dmarcPolicyReject || dmarcPolicyQuarantine);
	const hardeningCount = [hasMtaSts, hasDnssec, hasBimi, hasDane, hasCaa, hasDkimDiscovered].filter(Boolean).length;
	const hasTransportOrIntegrityHardening = hasDnssec || hasMtaSts || hasDane;

	if (isEnforcing && hardeningCount >= 2 && hasTransportOrIntegrityHardening) {
		return {
			stage: 4,
			label: MAIL_LADDER_LABELS[4],
			description: 'Comprehensive email and DNS security posture with defense in depth.',
			nextStep: '',
		};
	}

	// Stage 3 — Enforcing: DMARC p=quarantine or p=reject, SPF exists, DKIM exists
	if (isEnforcing) {
		return {
			stage: 3,
			label: MAIL_LADDER_LABELS[3],
			description: 'Email authentication is actively enforcing — spoofed emails are blocked or quarantined.',
			nextStep: toReach(
				hardeningAdvice([
					{ name: 'MTA-STS', check: mtaStsCheck, inEffect: hasMtaSts },
					{ name: 'DNSSEC', check: dnssecCheck, inEffect: hasDnssec },
					{ name: 'BIMI', check: bimiCheck, inEffect: hasBimi },
				]),
				'reach full hardening',
			),
		};
	}

	// Stage 2 — Monitoring: SPF + DMARC with p=none and rua= present
	if (hasSpf && hasDmarc && dmarcPolicyNone && hasRua) {
		return {
			stage: 2,
			label: MAIL_LADDER_LABELS[2],
			description: 'Email authentication is published and being monitored but not enforcing.',
			nextStep: `After reviewing DMARC reports, move to p=quarantine${hasDkimDiscovered ? '' : ' and ensure DKIM is active'}.`,
		};
	}

	// Stage 1 — Basic: SPF exists but DMARC is p=none or DMARC has no rua=
	if (hasSpf && hasDmarc) {
		return {
			stage: 1,
			label: MAIL_LADDER_LABELS[1],
			description: 'Basic email records exist but are not enforcing or monitoring.',
			// With reports already configured, only a record without one valid policy lands here.
			nextStep: hasRua
				? 'Fix the DMARC record so that there is exactly one with a valid p= policy.'
				: 'Add DMARC aggregate reporting (rua=) and monitor for 2-4 weeks before enforcing.',
		};
	}

	// Not determined — an email-authentication probe was attempted and did not
	// complete (issue #574). Gating the presence probes on `measured()` above closes
	// the false-REASSURANCE path, but without this branch it would simply convert
	// that into a false ALARM: the bottom rung's description is the same class of
	// affirmative, falsifiable claim as the web-only ladder's "No TLS detected", and
	// an inconclusive spf or dmarc cannot support it. (A domain with a real
	// `p=reject` whose DMARC probe timed out would be told any server can send as
	// it.) The unmeasured input abstains at BOTH ends.
	//
	// Deliberately keyed on ATTEMPTED-but-inconclusive, not `!measured`: an ABSENT
	// spf/dmarc entry is the long-standing contracted meaning of this rung ("nothing
	// is published"), locked by `test/maturity-staging.spec.ts` — including the
	// empty-check-set case, which `format-report.ts` already withholds one layer up
	// via `isGraded`.
	if (attemptedButInconclusive(spfCheck) || attemptedButInconclusive(dmarcCheck)) {
		return {
			stage: 0,
			indeterminate: true,
			label: 'Not determined (email authentication not measured)',
			description:
				'The SPF and/or DMARC lookup for this domain did not complete, so its email-authentication posture could not be measured. This is a measurement gap, NOT a security verdict — no conclusion can be drawn from it in either direction.',
			nextStep: 'Re-scan later, or verify the SPF/DMARC TXT records directly, before reading anything into this result.',
		};
	}

	// Stage 0 — Unprotected. Reachable only when SPF/DMARC were measured.
	if (openSpf) {
		const step = closeSpfStep(spfCheck);
		return {
			stage: 0,
			label: MAIL_LADDER_LABELS[0],
			description: 'The SPF record allows any server to send email as this domain, so it earns no credit.',
			nextStep: `${step.charAt(0).toUpperCase()}${step.slice(1)}${hasDmarc ? '' : ' and publish a DMARC record'}.`,
		};
	}
	if (hasSpf || hasDmarc) {
		const [present, absent] = hasSpf ? ['SPF', 'DMARC'] : ['DMARC', 'SPF'];
		return {
			stage: 0,
			label: MAIL_LADDER_LABELS[0],
			description: `${present} is published but ${absent} is not, so this domain is not protected against spoofing.`,
			nextStep: `Publish ${absent === 'SPF' ? 'an SPF' : 'a DMARC'} record to begin protecting your domain.`,
		};
	}
	return {
		stage: 0,
		label: MAIL_LADDER_LABELS[0],
		description: 'No email authentication — any server can send email as this domain.',
		nextStep: 'Publish SPF and DMARC records to begin protecting your domain.',
	};
}
