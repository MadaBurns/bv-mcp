// SPDX-License-Identifier: BUSL-1.1

import { marked } from 'marked';
import type { DiscoveryReportCandidate, DiscoveryReportModel } from './discovery-report-model';

/**
 * `customer` is the report a customer receives. `sales` is the same report plus
 * the revenue estimate, marked as internal. Both render from one discovery run.
 */
export type DiscoveryReportVariant = 'customer' | 'sales';

export interface DiscoveryReportTemplateInput {
	model: DiscoveryReportModel;
	variant: DiscoveryReportVariant;
	generatedAt: Date;
	logoBase64?: string;
}

/** Depth warnings the report states itself from the counters; any other warning is printed as it came. */
const WARNINGS_STATED_FROM_COUNTERS = /^(SAN signal|Recursive SAN signal|Discovery signals|Registrar coverage|Candidate universe)/;

function plural(count: number, one: string, many = `${one}s`): string {
	return `${count.toLocaleString('en-US')} ${count === 1 ? one : many}`;
}

function sentenceCase(text: string): string {
	return text.charAt(0).toUpperCase() + text.slice(1);
}

function registrarCell(candidate: DiscoveryReportCandidate): string {
	if (candidate.registrar !== 'Unknown') return candidate.registrar;
	if (candidate.registrarSource === 'redacted') return 'Hidden by the registry';
	if (candidate.registrarSource === 'notfound') return 'No registration record found';
	return 'Not determined';
}

function vendorReason(candidate: DiscoveryReportCandidate): string {
	if (candidate.signals.includes('spf_include_seed')) return 'The SPF record lets it send mail for the domain';
	if (candidate.signals.includes('dmarc_rua')) return 'It receives DMARC reports for the domain';
	return sentenceCase(candidate.reasons[0] ?? candidate.evidence);
}

function reviewReason(candidate: DiscoveryReportCandidate): string {
	const reasons = candidate.reasons.length > 0 ? candidate.reasons : [candidate.evidence];
	return sentenceCase(
		reasons
			.join('; ')
			.replace('SAN co-cert', 'listed on the same certificate')
			.replace('recursive SAN confirmation', 'confirmed by a second certificate lookup')
			.replace('the brand side does not confirm ownership', 'nothing the target publishes confirms that it owns this domain'),
	);
}

function table(header: string[], rows: string[][]): string {
	return [header, header.map(() => ':---'), ...rows].map((cells) => `| ${cells.join(' | ')} |`).join('\n');
}

function domainRows(
	candidates: DiscoveryReportCandidate[],
	reason: (candidate: DiscoveryReportCandidate) => string,
	status: string,
	statusClass: string,
): string[][] {
	return candidates.map((candidate) => [
		`**${candidate.domain}**`,
		`<span class="evidence">${reason(candidate)}</span>`,
		registrarCell(candidate),
		`<span class="${statusClass}">${status}</span>`,
	]);
}

/** What the run covered, in numbers. Says so when the run returned no coverage details. */
function coverageSection(model: DiscoveryReportModel): string {
	const caveat =
		'Results can differ between runs, because the public sources can change, limit requests or time out. A domain missing from this report can still exist.';
	const { depth } = model;
	if (!depth) return `This run returned no coverage details, so this report cannot say how complete the list is.\n\n${caveat}`;

	const { candidateUniverse, signalCoverage, registrarCoverage } = depth;
	const incomplete = signalCoverage.partial + signalCoverage.failed + signalCoverage.timeout;
	const lines = [
		`The run started from ${plural(candidateUniverse.seeded, 'possible domain')}, checked ${candidateUniverse.probed.toLocaleString('en-US')} and found ${candidateUniverse.surfaced.toLocaleString('en-US')} to classify.`,
		`${signalCoverage.ok} of ${plural(signalCoverage.requested, 'discovery method')} finished.` +
			(incomplete > 0 ? ` ${incomplete} gave partial results, failed or timed out, so some domains may be missing.` : '') +
			(signalCoverage.skipped > 0 ? ` ${signalCoverage.skipped} did not run.` : ''),
	];
	const capped = candidateUniverse.dropped.cap ?? 0;
	if (capped > 0) lines.push(`${plural(capped, 'possible domain')} went over the size limit of the run and were not checked.`);
	if (registrarCoverage.total > 0) {
		lines.push(`The registrar is known for ${Math.round(registrarCoverage.knownRatio * 100)}% of the domains looked up.`);
	}
	lines.push(...depth.warnings.filter((warning) => !WARNINGS_STATED_FROM_COUNTERS.test(warning)));
	return `${lines.map((line) => `- ${line}`).join('\n')}\n\n${caveat}`;
}

function revenueSection(model: DiscoveryReportModel): string {
	const { arrOpportunity } = model;
	const heading = '## Revenue estimate (internal)';
	if (arrOpportunity.domainCount === 0) {
		return `${heading}\nThis run found no domains owned by ${model.target} at another registrar, so there is no revenue to estimate.`;
	}
	const domains = plural(arrOpportunity.domainCount, 'domain');
	return `${heading}
This estimate covers ${domains} at another registrar. It leaves out vendors and domains that need review. The unit prices are assumptions, not a quote.

${table(
	['Service', 'Assumption', 'Per year'],
	[
		['Domain transfer and renewal', `${domains} at $150 a year`, `$${arrOpportunity.domainRenewals.toLocaleString('en-US')}`],
		['Managed DNS', `${domains} at $2,000 a year`, `$${arrOpportunity.managedDns.toLocaleString('en-US')}`],
		['Security monitoring', `${domains} at $1,200 a year`, `$${arrOpportunity.securityMonitoring.toLocaleString('en-US')}`],
		['**Total**', '', `**$${arrOpportunity.total.toLocaleString('en-US')}**`],
	],
)}`;
}

/** The report body as markdown, without styling. Pure, so the wording is testable without a browser. */
export function renderDiscoveryReportBody(model: DiscoveryReportModel, variant: DiscoveryReportVariant): string {
	const { target, registrarSprawl, vendorDependencies } = model;
	const { consolidated, impersonation } = model.buckets;
	const review = model.buckets.indeterminate.filter((candidate) => candidate.relationshipType !== 'authorized_vendor_dependency');
	const registrarKnown = model.primaryRegistrar !== 'Unknown';
	const primaryRegistrar = registrarKnown ? model.primaryRegistrar : 'Not determined';
	const byEvidence = (candidate: DiscoveryReportCandidate) => candidate.evidence;

	const owned = [
		[`**${target}**`, '<span class="evidence">The domain this report is about</span>', primaryRegistrar, '<span class="status-pass">Audited domain</span>'],
		...domainRows(consolidated, byEvidence, 'Owned', 'status-pass'),
	];

	const recommendations: string[] = [];
	if (registrarSprawl.length > 0) {
		recommendations.push(
			`**Bring domains together:** Confirm the domains in section 2 with the team that manages ${target}, then decide whether to transfer them.`,
		);
	}
	if (review.length > 0) {
		recommendations.push(`**Settle ownership:** Ask the team that manages ${target} about the domains in section 4.`);
	}
	if (vendorDependencies.length > 0) {
		recommendations.push('**Check vendors:** Confirm with the mail and security owners that the vendors in section 3 still need this access.');
	}
	if (impersonation.length > 0) {
		recommendations.push(
			'**Look into impersonation:** Have the brand protection or legal team review the domains in section 5 before any takedown request.',
		);
	}
	recommendations.push('**Repeat the audit:** Run it again regularly, and compare the lists, to catch new domains and vendors.');

	const sections = [
		`# Infrastructure Audit: ${target}

## Summary
This report lists the domains and vendors that public records connect to **${target}**.

${table(
	['What was found', 'Count'],
	[
		['Other owned domains', String(consolidated.length)],
		['Owned domains at another registrar', String(registrarSprawl.length)],
		['Authorized vendors', String(vendorDependencies.length)],
		['Domains that need review', String(review.length)],
		['Possible impersonation', String(impersonation.length)],
	],
)}`,
		`## What this run covered\n${coverageSection(model)}`,
		`## 1. Owned domains
${registrarKnown ? `Registrar of ${target}: **${model.primaryRegistrar}**` : `The registrar of ${target} could not be determined.`}

${
			consolidated.length > 0
				? 'The number after the evidence is its strength, from 0 to 1.'
				: 'This run confirmed no other owned domains.'
		}

${table(['Domain', 'Evidence', 'Registrar', 'Status'], owned)}`,
		registrarSprawl.length > 0
			? `## 2. Owned domains at another registrar
The evidence connects these domains to ${target}, but they are registered elsewhere.

${table(['Domain', 'Evidence', 'Registrar', 'Status'], domainRows(registrarSprawl, byEvidence, 'Other registrar', 'status-warn'))}`
			: '## 2. Owned domains at another registrar\nThis run found none.',
		`## 3. Authorized vendors
${
	vendorDependencies.length > 0
		? `${target} gives these outside services access through its own DNS records. They are not owned by ${target}.

${table(['Vendor domain', 'How it is authorized', 'Registrar', 'Status'], domainRows(vendorDependencies, vendorReason, 'Vendor', 'status-warn'))}`
		: 'This run found none to list.'
}

This list leaves out large shared platforms, such as Google, Microsoft, Mailchimp and Salesforce, even when the DNS records name them.`,
		review.length > 0
			? `## 4. Domains that need review
These domains share something with ${target}, but this run found no proof of who owns them.

${table(['Domain', 'What was seen', 'Registrar', 'Status'], domainRows(review, reviewReason, 'Needs review', 'status-warn'))}`
			: '## 4. Domains that need review\nThis run found none.',
		impersonation.length > 0
			? `## 5. Possible impersonation
This run flagged these domains as possible impersonation and found no evidence that ${target} owns them. That does not prove harmful use.

${table(['Domain', 'Evidence', 'Registrar', 'Status'], domainRows(impersonation, (candidate) => sentenceCase(candidate.reasons.join('; ') || candidate.evidence), 'Possible impersonation', 'status-fail'))}`
			: '## 5. Possible impersonation\nThis run found none.',
		...(variant === 'sales' ? [revenueSection(model)] : []),
		`## Recommendations\n${recommendations.map((text, index) => `${index + 1}. ${text}`).join('\n')}`,
	];
	return sections.join('\n\n');
}

const STYLE = `<style>
  @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;500;700&family=JetBrains+Mono:wght@400;700&family=Manrope:wght@200;400;600&display=swap');

  html, body { background-color: #000000; }
  body {
    font-family: 'Manrope', sans-serif;
    color: #E0E0E0;
    line-height: 1.6;
    font-weight: 400;
    margin: 0;
    padding: 28px 48px;
    -webkit-box-decoration-break: clone;
    box-decoration-break: clone;
  }
  .header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    border-bottom: 1px solid #2A2A2A;
    padding-bottom: 32px;
    margin-bottom: 48px;
  }
  .header-info {
    text-align: right;
    color: #AAAAAA;
    font-size: 0.75rem;
    font-family: 'JetBrains Mono', monospace;
    line-height: 1.8;
  }
  .header-info strong { color: #00FF9D; font-weight: 700; }
  .header img { border-radius: 8px; }
  .internal {
    border: 1px solid #FFB300;
    border-radius: 6px;
    color: #FFB300;
    font-weight: 600;
    padding: 12px 16px;
    margin-bottom: 32px;
  }
  h1, h2 {
    font-family: 'Space Grotesk', sans-serif;
    color: #FFFFFF;
    break-after: avoid;
  }
  h1 { font-size: 2.4rem; font-weight: 700; line-height: 1.1; margin: 0 0 1em; }
  h2 {
    font-size: 1.4rem;
    font-weight: 500;
    border-left: 3px solid #00FF9D;
    padding-left: 16px;
    margin: 2em 0 0.8em;
  }
  h2 + p { break-after: avoid; }
  p, li { orphans: 3; widows: 3; }
  p { margin: 0 0 1em; }
  li { margin-bottom: 0.4em; }
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 20px 0;
    background-color: #0A0A0A;
    border: 1px solid #2A2A2A;
  }
  thead { display: table-header-group; }
  tr { break-inside: avoid; }
  tr:last-child { break-before: avoid; }
  th {
    background-color: #161616;
    color: #AAAAAA;
    text-align: left;
    padding: 10px 14px;
    font-size: 0.75rem;
    font-weight: 700;
  }
  td {
    padding: 12px 14px;
    border-top: 1px solid #1F1F1F;
    font-size: 0.85rem;
    vertical-align: top;
    overflow-wrap: break-word;
  }
  .status-pass, .status-warn, .status-fail { font-weight: 600; white-space: nowrap; }
  .status-pass { color: #00FF9D; }
  .status-warn { color: #FFB300; }
  .status-fail { color: #FF6B60; }
  .evidence { color: #C4C4C4; font-size: 0.8rem; }
</style>`;

export async function renderDiscoveryReportHtml(input: DiscoveryReportTemplateInput): Promise<string> {
	const { model, variant, generatedAt, logoBase64 } = input;
	const reference = `BV-${model.target.substring(0, 3).toUpperCase()}-${generatedAt.getTime().toString().slice(-6)}`;
	const body = await marked.parse(renderDiscoveryReportBody(model, variant));
	return `${STYLE}
<div class="header">
  <div>${logoBase64 ? `<img src="data:image/png;base64,${logoBase64}" width="220" alt="Blackveil Security" />` : ''}</div>
  <div class="header-info"><strong>Domain discovery report</strong><br>${model.target}<br>Ref: ${reference}</div>
</div>
${variant === 'sales' ? '<div class="internal">Internal sales version. Do not send it to the customer.</div>' : ''}
${body}`;
}
