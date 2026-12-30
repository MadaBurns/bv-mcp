// SPDX-License-Identifier: BUSL-1.1

import { hasUnreadSpfTargets } from './scan-coverage';

// Keep this projection independent of the Worker and scoring engine. Saved
// evidence and live scans must produce the same shortlist without rescoring.
interface BriefInput {
	grade: string | null;
	score: number | null;
	measured: boolean;
	evidenceInsufficient: boolean;
	evidence: { attempted: number; completed: number };
	checkStatuses: Record<string, string>;
	categoryScores: Record<string, number | null>;
	inconclusiveCategories: string[];
	/** Names an SPF check could not look up. */
	unreadSpfTargets?: string[];
	notApplicableCategories: string[];
	findings: Array<{ category: string; title: string; severity: 'critical' | 'high' | 'medium' | 'low' | 'info' }>;
	error?: string;
}

function assignment(category: string) {
	switch (category) {
		case 'spf':
			return {
				owner: 'Email administrator',
				action: 'Compare approved senders with the SPF record. Include billing and payroll providers before removing any sender.',
			};
		case 'dkim':
			return {
				owner: 'Email administrator',
				action: 'Ask each provider for its active signing selectors and verify signatures on sample customer messages.',
			};
		case 'dmarc':
			return {
				owner: 'Email administrator',
				action: 'Review authentication reports for invoice and payroll senders before changing how failed messages are handled.',
			};
		case 'dnssec':
		case 'dnskey_strength':
			return {
				owner: 'Domain administrator',
				action: 'Review signing with the registrar and DNS provider together. Confirm the domain still resolves after changes.',
			};
		case 'ssl':
			return {
				owner: 'Web team',
				action: 'Check the certificate and renewal process with the hosting provider. Retest customer access after changes.',
			};
		case 'mx':
		case 'mx_reputation':
		case 'mta_sts':
		case 'tlsrpt':
		case 'dane':
		case 'ptr':
			return {
				owner: 'Mail operations',
				action: 'Protect mail delivery. Review the affected route with the mail provider and confirm delivery with a test message.',
			};
		case 'http_security':
		case 'dane_https':
		case 'svcb_https':
			return {
				owner: 'Web team',
				action: 'Protect customer access. Review the affected site configuration and test the customer journey after changes.',
			};
		case 'brand_discovery':
		case 'lookalikes':
		case 'shadow_domains':
		case 'subdomailing':
		case 'subdomain_takeover':
			return {
				owner: 'Security lead',
				action: 'Check for brand misuse. Confirm ownership and active dependencies before escalating or retiring a domain.',
			};
		default:
			return {
				owner: 'Domain administrator',
				action: 'Protect service continuity. Confirm the intended configuration and agree on a rollback plan with the provider.',
			};
	}
}

const priority = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function businessBrief(scan: BriefInput) {
	const gaps = new Set(scan.inconclusiveCategories);
	for (const [category, status] of Object.entries(scan.checkStatuses)) {
		if (status !== 'completed') gaps.add(category);
	}
	const { completed, attempted } = scan.evidence;
	const measured = scan.measured && completed > 0 && completed <= attempted && !scan.error;
	const incomplete =
		!measured ||
		scan.evidenceInsufficient ||
		scan.grade === null ||
		scan.score === null ||
		completed !== attempted ||
		gaps.size > 0 ||
		hasUnreadSpfTargets(scan);
	const excluded = new Set(scan.notApplicableCategories);
	const ranked = scan.findings
		.filter(
			({ category, severity }) =>
				measured &&
				severity !== 'info' &&
				!excluded.has(category) &&
				!gaps.has(category) &&
				scan.checkStatuses[category] === 'completed' &&
				typeof scan.categoryScores[category] === 'number',
		)
		.sort((a, b) => priority[a.severity] - priority[b.severity]);

	// Give each control one slot, even when it has multiple related findings.
	const seen = new Set<string>();
	const actions = [];
	for (const { category, severity, title } of ranked) {
		if (seen.has(category)) continue;
		seen.add(category);
		actions.push({ category, severity, title, ...assignment(category) });
		if (actions.length === 3) break;
	}
	const followUp = incomplete
		? 'Repeat the scan to fill evidence gaps before signing off.'
		: actions.length
			? 'After changes take effect, repeat the scan. Close each item only when its check completes and the finding clears.'
			: 'Keep this snapshot for comparison and recheck after changes.';
	return { actions, gaps: [...gaps], incomplete, followUp };
}
