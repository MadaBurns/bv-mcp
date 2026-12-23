// SPDX-License-Identifier: BUSL-1.1

/**
 * The readable part of the brand-audit readers' answers: which domains were found, how each target
 * ended, and how each watch is doing. The same data is in the summary finding's metadata; a client
 * that shows only text would otherwise see none of it.
 */

import type { OutputFormat } from '../handlers/tool-args';
import { BRAND_DISCOVERY_CATEGORY } from './brand-audit-category';
import { formatBrandAuditMarkdown } from './brand-audit-markdown';
import { asStoredResult, CANDIDATE_GROUPS, isRecord, type CandidateGroup } from './brand-audit-stored-result';
import { sanitizeOutputText } from './output-sanitize';
import type { CheckResult } from './scoring';

const GROUP_LABEL: Record<CandidateGroup, string> = {
	impersonation: 'possible impersonation',
	impersonationSurface: 'lookalike domains',
	shadowIt: 'owned, other registrar',
	indeterminate: 'needs review',
	consolidated: 'owned',
	vendorDependency: 'authorized vendors',
	unclassified: 'found, not classified',
};

function summaryMetadata(result: CheckResult): Record<string, unknown> | undefined {
	if (result.category !== BRAND_DISCOVERY_CATEGORY) return undefined;
	return result.findings.find((f) => f.metadata?.summary === true)?.metadata;
}

/** True for the watch list. It lists what the caller set up and measures nothing, so it has no verdict or score. */
export function isBrandWatchList(result: CheckResult): boolean {
	return Array.isArray(summaryMetadata(result)?.watches);
}

/** Lines naming what a brand-audit reader's answer holds. Empty for every other result. */
export function brandAuditDetailLines(result: CheckResult, format: OutputFormat): string[] {
	const metadata = summaryMetadata(result);
	if (!metadata) return [];
	if (Array.isArray(metadata.watches)) return section('Watches', metadata.watches.filter(isRecord).map(watchLine));

	const stored = metadata.status === 'completed' ? asStoredResult(metadata.result) : null;
	if (stored) {
		return [
			'',
			isClassified(stored) ? formatBrandAuditMarkdown(stored, String(metadata.target)) : formatDiscoverBrandDomains(stored, format),
		];
	}

	const targets = isRecord(metadata.aggregate) ? metadata.aggregate.targets : metadata.targets;
	if (!Array.isArray(targets)) return [];
	// `brand_audit_batch_start` lists plain names under the same key.
	return section('Targets', targets.filter((t): t is Record<string, unknown> => isRecord(t) && 'status' in t).flatMap(targetLines));
}

function section(title: string, lines: string[]): string[] {
	return lines.length === 0 ? [] : ['', `### ${title}`, ...lines];
}

/** An audit classifies its candidates; a discovery run only lists them. */
function isClassified(stored: CheckResult): boolean {
	return stored.findings.some(
		(f) => f?.metadata?.bucket !== undefined || (f?.metadata?.summary === true && f.metadata.target !== undefined),
	);
}

function targetLines(entry: Record<string, unknown>): string[] {
	const counts = isRecord(entry.candidateCounts) ? entry.candidateCounts : undefined;
	const domains = isRecord(entry.candidateDomains) ? entry.candidateDomains : {};
	const groups = CANDIDATE_GROUPS.flatMap((group) => {
		const names = domains[group];
		if (!Array.isArray(names) || names.length === 0) return [];
		const count = Number(counts?.[group] ?? names.length);
		const more = count > names.length ? `, and ${count - names.length} more` : '';
		return [`  - ${GROUP_LABEL[group]} (${count}): ${names.map((name) => sanitizeOutputText(String(name), 253)).join(', ')}${more}`];
	});
	const status = String(entry.status);
	let outcome = status;
	if (status === 'completed' && entry.measured === false) outcome = 'finished, but could not look everywhere, so it has no score';
	else if (status === 'completed' && counts && groups.length === 0) outcome = 'completed, no related domains found';
	if (typeof entry.error === 'string' && status === 'failed') outcome += `. ${entry.error}`;
	return [`- ${sanitizeOutputText(String(entry.target), 253)}: ${sanitizeOutputText(outcome, 200)}`, ...groups];
}

function utcDate(epochMs: unknown): string {
	return typeof epochMs === 'number' ? new Date(epochMs).toISOString().slice(0, 10) : 'unknown date';
}

const RUN_OUTCOME: Record<string, string> = {
	queued: 'waiting to start',
	running: 'still running',
	completed: 'completed',
	incomplete: 'finished, but could not look everywhere',
	failed: 'failed',
};

function watchLine(watch: Record<string, unknown>): string {
	const run = isRecord(watch.lastRun) ? watch.lastRun : undefined;
	const lastRun =
		typeof watch.lastRunAt !== 'number'
			? 'has not run yet'
			: `last run ${utcDate(watch.lastRunAt)} ${run ? `${RUN_OUTCOME[String(run.status)] ?? 'unknown'} (auditId ${sanitizeOutputText(String(run.auditId), 64)})` : 'has no recorded outcome'}`;
	const notes = [
		...(typeof watch.budgetPlan === 'string' ? [`Runs use the ${sanitizeOutputText(watch.budgetPlan, 20)} plan's monthly budget.`] : []),
		...(watch.active === false ? ['Inactive, so it does not run.'] : []),
		...(watch.deliveryPending === true
			? ['A change report has not reached the webhook yet; it is sent again at the next scheduled run.']
			: []),
	];
	return [
		`- ${sanitizeOutputText(String(watch.domain), 253)} (${sanitizeOutputText(String(watch.interval), 20)}): ${lastRun}.`,
		...notes,
	].join(' ');
}

/** Format a discoverBrandDomains CheckResult as human-readable text. */
export function formatDiscoverBrandDomains(result: CheckResult, format: OutputFormat = 'full'): string {
	const summary = result.findings.find((f) => f.metadata?.summary === true);
	const candidates = result.findings.filter((f) => f.metadata?.candidate);
	const incomplete =
		summary?.metadata?.inconclusive === true
			? 'Incomplete: a lookup this list depends on failed, so related domains may be missing.'
			: undefined;

	if (format === 'compact') {
		const lines: string[] = [];
		lines.push(`Brand discovery — ${candidates.length} candidate(s)`);
		if (summary) {
			lines.push(`  ${sanitizeOutputText(summary.detail, 240)}`);
		}
		if (incomplete) lines.push(`  ${incomplete}`);
		for (const c of candidates) {
			const conf = c.metadata?.combinedConfidence as number | undefined;
			const signals = (c.metadata?.signals as string[] | undefined)?.join(',') ?? '';
			lines.push(`  - ${sanitizeOutputText(c.metadata?.candidate as string, 253)} (conf=${conf?.toFixed(2) ?? '?'}, signals=${signals})`);
		}
		return lines.join('\n');
	}

	const lines: string[] = [];
	lines.push('# Brand-Domain Discovery');
	if (summary) {
		lines.push(sanitizeOutputText(summary.detail, 400));
	}
	if (incomplete) lines.push(incomplete);
	lines.push('');
	if (candidates.length === 0 && !incomplete) {
		lines.push('No candidate domains surfaced above the confidence threshold.');
	} else if (candidates.length > 0) {
		lines.push('## Candidates');
		for (const c of candidates) {
			const icon = c.severity === 'low' ? '🟡' : '🔵';
			const conf = c.metadata?.combinedConfidence as number | undefined;
			const signals = (c.metadata?.signals as string[] | undefined)?.join(', ') ?? '';
			lines.push(`${icon} **${sanitizeOutputText(c.metadata?.candidate as string, 253)}** — confidence ${conf?.toFixed(2) ?? '?'}`);
			lines.push(`  signals: ${signals}`);
		}
	}
	const missing = result.findings.find((f) => f.metadata?.missingControl);
	if (missing) {
		lines.push('');
		lines.push(`🔴 ${sanitizeOutputText(missing.title, 200)}: ${sanitizeOutputText(missing.detail, 400)}`);
	}
	return lines.join('\n');
}
