// SPDX-License-Identifier: BUSL-1.1

import { dmarcPolicyTag, dmarcRecordInheritedFromParent, dmarcSubdomainPolicy } from '@blackveil/dns-checks/scoring';
import { deriveCheckVerdict } from '../lib/scoring';
import type { CheckResult, CheckVerdict } from '../lib/scoring';
import type { OutputFormat } from './tool-args';
import { sanitizeOutputText } from '../lib/output-sanitize';
import { brandAuditDetailLines, isBrandWatchList } from '../lib/brand-audit-text';
import { isCompletedCheck, UNGRADED_DISPLAY } from '../lib/ungraded-display';
import { isSatisfiedControl } from '../lib/control-presence';
import { unreadSpfNote } from '../lib/partly-measured';
import { resolveImpactNarrative } from '../tools/explain-finding';

export interface McpContent {
	type: 'text';
	text: string;
}

export function mcpError(message: string): McpContent {
	return { type: 'text', text: `Error: ${message}` };
}

export function mcpText(text: string): McpContent {
	return { type: 'text', text };
}

/**
 * Build MCP content array with human-readable text and, for non-interactive clients (format=full),
 * an appended structured JSON block for machine-readable consumption.
 *
 * Emission is format-driven here; whether a given client still *needs* this backward-compat comment
 * is decided downstream at the dispatch boundary — `stripRedundantStructuredComment` in `mcp/dispatch.ts`
 * removes it for clients that read the MCP-standard `structuredContent` field (protocol >= 2025-06-18,
 * excluding any client listed in `STRUCTURED_COMMENT_LEGACY_CLIENTS` — currently none).
 */
export function buildToolContent(text: string, structuredData: unknown, format: OutputFormat): McpContent[] {
	const content: McpContent[] = [mcpText(text)];
	if (format === 'full') {
		content.push(mcpText(`<!-- STRUCTURED_RESULT\n${JSON.stringify(structuredData)}\nSTRUCTURED_RESULT -->`));
	}
	return content;
}

/**
 * Coerce arbitrary structured tool data into the MCP-standard `structuredContent`
 * shape — which MUST be a JSON object (not an array or scalar) per MCP 2025-06-18.
 *
 * - `null`/`undefined` → `undefined` (field is omitted from the result).
 * - array → `{ results: <array> }` (objects-only constraint).
 * - plain object → returned as-is.
 * - scalar (string/number/boolean) → `{ value: <scalar> }`.
 */
export function toStructuredContent(data: unknown): Record<string, unknown> | undefined {
	if (data === null || data === undefined) return undefined;
	if (Array.isArray(data)) return { results: data };
	if (typeof data === 'object') return data as Record<string, unknown>;
	return { value: data };
}

/**
 * Build a full MCP tool-call result: the human-readable `content` array (with the
 * backward-compat `STRUCTURED_RESULT` comment in `full` format) plus the
 * MCP-standard `structuredContent` machine-readable channel.
 *
 * `structuredContent` is set regardless of `format` — it is a separate channel
 * from `content`, and clients that don't support it simply ignore it.
 */
export function buildToolResult(
	text: string,
	structuredData: unknown,
	format: OutputFormat,
): { content: McpContent[]; structuredContent?: Record<string, unknown> } {
	const content = buildToolContent(text, structuredData, format);
	const sc = toStructuredContent(structuredData);
	return sc === undefined ? { content } : { content, structuredContent: sc };
}

/**
 * The scanner supports domains outside the public scorecard corpus. A successful
 * MCP check does not establish that a persisted /security-report page exists.
 */
const PUBLIC_REPORT_BASE_URL = 'https://www.blackveilsecurity.com/scanner';

/**
 * Public scanner fallback URL for a domain. `domain` has already passed
 * `extractAndValidateDomain` (validateDomain + sanitizeDomain) upstream;
 * `encodeURIComponent` is defence-in-depth against any stray character.
 */
export function buildReportUrl(domain: string): string {
	return `${PUBLIC_REPORT_BASE_URL}?domain=${encodeURIComponent(domain)}`;
}

/**
 * Attach a link to the public scanner, which does not require corpus membership. Emitted ONLY
 * for a domain-bearing, non-error result — non-domain tools (`domain` undefined)
 * and error results are a no-op. Additive: the `source`/`report_url` keys ride
 * through the `.loose()` CheckResult outputSchema, so strict MCP clients that
 * validate against the schema still pass.
 */
export function withReportCitation<T extends { structuredContent?: Record<string, unknown>; isError?: boolean }>(
	result: T,
	domain: string | undefined,
): T {
	if (!domain || result.isError) return result;
	const reportUrl = buildReportUrl(domain);
	return {
		...result,
		structuredContent: {
			...(result.structuredContent ?? {}),
			source: reportUrl,
			report_url: reportUrl,
		},
	};
}

/**
 * Render an ACCESS REFUSAL — a tier denial or an ownership mismatch. Deliberately not
 * `formatCheckResult`: that function opens with a Status/Score verdict, and a refusal has no
 * verdict to report. Nothing was measured; the caller was turned away.
 *
 * Paired with `isError: true` at the dispatch site, this makes a refusal read the way a free
 * caller's paid-gated 403 already does, instead of a green "✅ Passed / 100/100" (#695).
 */
export function formatAccessRefusal(result: CheckResult): string {
	const lines: string[] = [`## ${result.category.toUpperCase()} Check`, '**Status:** request refused', ''];
	for (const finding of result.findings) {
		lines.push(`- ${sanitizeOutputText(finding.title, 120)} — ${sanitizeOutputText(finding.detail, 600)}`);
	}
	return lines.join('\n');
}

/**
 * Optional presentation overrides for {@link formatCheckResult}. Used by tools
 * whose compact view renders a SUBSET of findings (#1130, `check_lookalikes`):
 * the Status/Score verdict is still computed from the complete `result`, so
 * a shortlist can never change the verdict a caller reads.
 */
export interface FormatCheckResultOptions {
	/** Findings to list instead of `result.findings`. */
	findings?: CheckResult['findings'];
	/** Lines appended after the findings section. */
	trailerLines?: string[];
}

const VERDICT_LABEL: Record<CheckVerdict, string> = { clean: 'Clean', findings: 'Findings', not_assessed: 'Not assessed' };

// Text-only clients cannot see the structured tags when a finding replaces the clean
// summary. Report the configured tag without claiming enforcement or echoing record text.
function appendDmarcPolicy(lines: string[], result: CheckResult): void {
	if (result.category !== 'dmarc' || result.recordPresent !== true || result.verdictWithheld) return;
	const p = dmarcPolicyTag(result);
	const inherited = dmarcRecordInheritedFromParent(result);
	if (!p || p === 'invalid' || p === 'not-specified' || inherited === undefined) return;
	if (!inherited) {
		lines.push(`**DMARC policy:** p=${p}`);
		return;
	}

	// Only an explicitly absent sp tag permits fallback to the parent's p tag.
	const sp = dmarcSubdomainPolicy(result);
	if (!sp || sp === 'invalid') return;
	const tag = sp === 'not-specified' ? `p=${p}` : `sp=${sp}`;
	lines.push(`**DMARC policy:** ${tag} (inherited from parent)`);
}

/** The lines that say how the check came out: verdict, status and score. */
function appendVerdict(lines: string[], result: CheckResult): void {
	// The verdict leads the headline, ahead of status and score. Plain words, no severity icons:
	// compact mode is asserted to carry none in its status lines. A result without the field
	// (re-read from a cache written before it existed) is derived, never assumed clean.
	const verdict = deriveCheckVerdict(result);
	// A completed website check read HTTPS and HSTS. Without a verdict, only a redirect stayed unknown.
	const onlyRedirectUnknown =
		verdict === 'not_assessed' && result.category === 'ssl' && isCompletedCheck(result) && !result.verdictWithheld;
	lines.push(
		`**Verdict:** ${onlyRedirectUnknown ? 'Partly assessed. HTTPS was measured, a redirect could not be checked' : VERDICT_LABEL[verdict]}`,
	);
	// A check that did not COMPLETE has no verdict to report. `buildCheckResult` derives
	// `passed`/`score` from finding severities, so a lane that was never measured -- whose only
	// finding is an `info` "unavailable" note -- renders as "✅ Passed / 100/100": an affirmative
	// clean bill of health for something nobody observed (#695). Abstaining mirrors
	// `displayGradeFor`'s rule for an ungraded scan, which returns null rather than letting
	// `nistScoreToGrade(0)` fabricate an `F`. Same principle, same vocabulary
	// (`UNGRADED_DISPLAY`), one layer down.
	//
	// The predicate MUST come from `isCompletedCheck`; re-deriving it here is banned by
	// `test/audits/completed-evidence-predicate-ssot.audit.test.ts`.
	if (isCompletedCheck(result) && result.verdictWithheld === true) {
		// Part of the run was measured, so "not measured" would be wrong too.
		lines.push('**Status:** incomplete, only part of this check finished');
	} else if (isCompletedCheck(result)) {
		// #809: `result.passed` means "did not penalize", not "the control exists" -- the same
		// defect #705/#706/#725 closed on map_compliance/compare_baseline/the deploy verifier by
		// routing through `isSatisfiedControl` (src/lib/control-presence.ts). This is the fourth
		// and broadest surface: EVERY check_* tool's rendered Status line, via the generic
		// dispatch in handlers/tools.ts. `!passed` still means Failed unambiguously. `passed` that
		// also satisfies `isSatisfiedControl` (no unrebutted absence, no measured medium+ finding)
		// keeps the plain "✅ Passed". `passed` that does NOT satisfy it -- a measured medium+
		// finding survived under a profile that didn't penalize enough to flip `passed`, or an
		// unrebutted absence -- gets a status that cannot be read as a control verdict: it is
		// still "did not penalize" (not a fabricated Failed), but it must not say bare "Passed"
		// either. Deliberately 🟡, NOT ⚠️/🔶/🔴/🚨/ℹ️ -- those are the per-finding severity icons
		// rendered below, and `format: "compact"` is asserted (test/handlers-tools.spec.ts) to
		// carry NONE of them in the Status line; reusing one here would make a compact-mode
		// caller's "no severity icons" check see one that isn't describing a finding. The score
		// line and structured/JSON channel are untouched -- this is display-only.
		const statusLabel = result.passed ? (isSatisfiedControl(result) ? '✅ Passed' : '🟡 Passed with findings') : '❌ Failed';
		lines.push(`**Status:** ${statusLabel}`);
		lines.push(`**Score:** ${result.score}/100`);
		appendDmarcPolicy(lines, result);
	} else {
		lines.push(`**Status:** ${UNGRADED_DISPLAY}`);
	}
}

export function formatCheckResult(result: CheckResult, format: OutputFormat = 'full', options: FormatCheckResultOptions = {}): string {
	const lines: string[] = [];
	const listedFindings = options.findings ?? result.findings;
	lines.push(`## ${result.category.toUpperCase()} Check`);
	if (!isBrandWatchList(result)) appendVerdict(lines, result);
	const unread = unreadSpfNote([result]);
	if (unread) lines.push(unread);
	lines.push('');

	if (listedFindings.length > 0) {
		lines.push('### Findings');
		for (const finding of listedFindings) {
			if (format === 'compact') {
				const isHighPriority = finding.severity === 'critical' || finding.severity === 'high';
				const detailLimit = isHighPriority ? 4000 : 300;
				lines.push(
					`- [${finding.severity.toUpperCase()}] ${sanitizeOutputText(finding.title, 120)} — ${sanitizeOutputText(finding.detail, detailLimit)}`,
				);
				continue;
			}

			const icon =
				finding.severity === 'info'
					? 'ℹ️'
					: finding.severity === 'low'
						? '⚠️'
						: finding.severity === 'medium'
							? '🔶'
							: finding.severity === 'high'
								? '🔴'
								: '🚨';
			lines.push(`- ${icon} **[${finding.severity.toUpperCase()}]** ${sanitizeOutputText(finding.title, 120)}`);
			lines.push(`  ${sanitizeOutputText(finding.detail)}`);

			const verificationStatus =
				finding.category === 'subdomain_takeover' && finding.metadata?.verificationStatus
					? String(finding.metadata.verificationStatus)
					: undefined;
			if (verificationStatus) {
				lines.push(`  Takeover Verification: ${sanitizeOutputText(verificationStatus, 80)}`);
			}

			const proofRequired =
				finding.category === 'subdomain_takeover' && finding.metadata?.proofRequired ? String(finding.metadata.proofRequired) : undefined;
			if (proofRequired) {
				lines.push(`  Proof Required: ${sanitizeOutputText(proofRequired, 120)}`);
			}

			const confidence = finding.metadata?.confidence ? String(finding.metadata.confidence) : undefined;
			if (confidence) {
				lines.push(`  Confidence: ${sanitizeOutputText(confidence, 80)}`);
			}

			if (finding.severity !== 'info') {
				const narrative = resolveImpactNarrative({
					category: finding.category,
					severity: finding.severity,
					title: finding.title,
					detail: finding.detail,
				});
				if (narrative.impact) {
					lines.push(`  Potential Impact: ${narrative.impact}`);
				}
				if (narrative.adverseConsequences) {
					lines.push(`  Adverse Consequences: ${narrative.adverseConsequences}`);
				}
			}
		}
	}

	if (options.trailerLines) lines.push(...options.trailerLines);

	lines.push(...brandAuditDetailLines(result, format));
	appendCertificateSection(lines, result);
	appendServedCertificateSection(lines, result);

	return lines.join('\n');
}

/**
 * Narrate `CheckResult.metadata.certificate` into the human-readable channel.
 *
 * WHY. `check_ssl`'s description promises the issuer and expiry date. The
 * enrichment attaches them to `metadata`, which reaches the caller on the
 * MCP-standard `structuredContent` field — but a client that reads only the
 * `content` text saw nothing, and in `compact` format there is no appended
 * STRUCTURED_RESULT blob to fall back on either. The promise was kept on one
 * channel and silently broken on the other.
 *
 * NON-SCORING, and it must stay that way: this renders metadata, never a
 * `Finding`, so nothing here can move a domain's score or grade.
 *
 * An unmeasured field prints `unknown` rather than being omitted — a missing row
 * reads as "we did not look", which is a different claim from "there is no
 * expiry date". Absence of the whole block adds nothing at all: no CT record is
 * not a finding about the certificate.
 */
function appendCertificateSection(lines: string[], result: CheckResult): void {
	const cert = (result as { metadata?: { certificate?: unknown } }).metadata?.certificate;
	if (!cert || typeof cert !== 'object') return;
	const c = cert as Record<string, unknown>;

	const str = (v: unknown): string => (typeof v === 'string' && v.trim() !== '' ? sanitizeOutputText(v, 200) : 'unknown');
	const expires =
		typeof c.notAfter === 'string' && c.notAfter.trim() !== ''
			? // Date-only: the time component is noise for an expiry, and CT precision
				// does not warrant implying it.
				sanitizeOutputText(c.notAfter.slice(0, 10), 20)
			: 'unknown';
	const remaining = typeof c.daysRemaining === 'number' && Number.isFinite(c.daysRemaining) ? `${c.daysRemaining} days` : 'unknown';

	lines.push('');
	lines.push('### Certificate');
	lines.push(`- Issuer: ${str(c.issuer)}`);
	lines.push(`- Expires: ${expires} (${remaining} remaining, band: ${str(c.expiryBand)})`);
	if (typeof c.sanCount === 'number' && Number.isFinite(c.sanCount)) {
		// Count only — publishing the SAN list would hand out an enumerated
		// subdomain inventory.
		lines.push(`- Subject alternative names: ${c.sanCount}`);
	}
	// Never drop this line: without it a reader takes "logged" to mean "served"
	// and draws a wrong conclusion from a correct answer.
	lines.push(
		'- Source: Certificate Transparency logs — describes the most recently logged certificate, which may differ from the certificate currently served.',
	);
}

const SERVED_NOT_ASSESSED_TEXT: Record<string, string> = {
	no_public_address: 'the name has no public address',
	runtime_blocked_address: 'this scanner cannot open a direct connection to that network',
	connect_failed: 'the connection to port 443 failed',
	timeout: 'the server did not answer in time',
	tls12_refused: 'the server would not negotiate TLS 1.2, the only version whose certificate can be read without completing the handshake',
	handshake_unreadable: 'the server did not send a readable handshake',
	certificate_unparseable: 'the certificate sent could not be decoded',
	socket_unavailable: 'this runtime has no raw-socket support',
	probe_not_configured: 'this deployment has no direct-connection probe configured',
	probe_unavailable: 'the direct-connection probe did not return a usable answer',
};

/**
 * Narrate `CheckResult.metadata.servedCertificate`: the certificate read from a live
 * connection, shown beside the logged one so a reader can see when they differ.
 *
 * NON-SCORING. A `not_assessed` block is printed with its reason, never dropped: a
 * missing section would read as "served matches logged".
 */
function appendServedCertificateSection(lines: string[], result: CheckResult): void {
	const served = (result as { metadata?: { servedCertificate?: unknown } }).metadata?.servedCertificate;
	if (!served || typeof served !== 'object') return;
	const s = served as Record<string, unknown>;
	const str = (v: unknown): string => (typeof v === 'string' && v.trim() !== '' ? sanitizeOutputText(v, 200) : 'unknown');

	lines.push('');
	lines.push('### Served certificate');
	if (s.status !== 'observed') {
		const reason = typeof s.reason === 'string' ? s.reason : '';
		lines.push(`- Not assessed: ${SERVED_NOT_ASSESSED_TEXT[reason] ?? 'the certificate could not be read'}.`);
		return;
	}
	const expires = typeof s.notAfter === 'string' && s.notAfter.trim() !== '' ? sanitizeOutputText(s.notAfter.slice(0, 10), 20) : 'unknown';
	const remaining = typeof s.daysRemaining === 'number' && Number.isFinite(s.daysRemaining) ? `${s.daysRemaining} days` : 'unknown';
	lines.push(`- Issuer: ${str(s.issuer)}`);
	lines.push(`- Expires: ${expires} (${remaining} remaining, band: ${str(s.expiryBand)})`);
	lines.push(
		'- Source: a direct connection to port 443 from this scanner. Another network location may be served a different certificate.',
	);
}
