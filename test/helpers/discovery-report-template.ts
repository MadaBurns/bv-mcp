// SPDX-License-Identifier: BUSL-1.1

import { marked } from 'marked';
import { normalizeRegistrar } from '../../src/lib/brand-classification';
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

/**
 * Classifier reasons in plain words. The report never prints a raw reason: one with no entry here
 * is counted as other evidence, and the JSON file has the original text.
 */
const PLAIN_REASONS: ReadonlyArray<readonly [RegExp, string]> = [
	[/^subdomain of target/, 'a subdomain of the audited domain'],
	[/^tier 0 /, 'declared in the account portfolio'],
	[/^tier 2 /, 'declared or observed ownership evidence'],
	[/^tier 4 /, 'an active domain with a similar name'],
	[/^brand app-link declaration/, 'named in an app association file of the audited domain'],
	[/^brand-declared bug bounty scope/, 'named in the published bug bounty scope of the audited domain'],
	[/^delegated to the brand's nameservers/, 'uses nameservers of the audited domain, which answer for it'],
	[/^DMARC RUA reports to target/, 'linked through a DMARC report address'],
	[/^shared registrar family/, 'same registrar and other shared records'],
	[/^seed SPF delegates to candidate/, 'named in the SPF record of the audited domain, or in a record it includes'],
	[/^shared TXT verification token/, 'same verification record'],
	[/^shared MX platform/, 'same mail platform'],
	[/^SAN co-cert/, 'listed on the same certificate'],
	[/^recursive SAN confirmation/, 'also seen in a second certificate lookup'],
	[/^NS overlap/, 'shared nameservers'],
	[/^shared DKIM key/, 'same DKIM key'],
	[/^HTTP redirect to target/, 'redirects to the audited domain'],
	[/^SPF includes target policy/, 'its SPF record includes the audited domain'],
	[/^CNAME alignment/, 'a DNS alias connected to the audited domain'],
	[/^MX overlap/, 'shared mail servers'],
	[/^registrant name match/, 'same registrant name'],
	[/^infrastructure graph match/, 'shared infrastructure'],
	[/^lookalike score .*≥/, 'a very similar name'],
	[/^combosquat:/, 'the brand name with other words added'],
	[/^contains credential-phishing lure keyword/, 'a word often used in phishing names'],
	[/^registrar mismatch/, 'not known to be at the same registrar'],
	[/^no shared infrastructure signal/, 'no shared infrastructure'],
	[/^the brand side does not confirm ownership/, 'this run found no confirmation from the audited domain'],
	[/^the nameserver delegation could not be checked/, 'its nameservers could not be checked'],
	[/^the nameserver delegation is not confirmed/, 'its nameservers do not confirm the link'],
	[/^registrar lookup failed/, 'the registrar lookup failed'],
	[/^registrar source: redacted/, 'the registry hides the registrar'],
	[/^registrar source: notfound/, 'no registration record was found'],
	[/^registrar enrichment skipped/, 'the registrar was not checked in time'],
	[/^weak evidence did not clear/, 'only weak evidence'],
	[/^(medium|low) confidence, no strong infra signal/, 'only weak evidence'],
	[/^sprawl invariants failed/, 'the ownership evidence did not pass every check'],
];

/** Reasons that only repeat the section a domain is listed in. */
const SECTION_REASONS = /^(brand-owned domain on off-primary registrar|authorized vendor dependency)/;
function plural(count: number, one: string, many = `${one}s`): string {
	return `${count.toLocaleString('en-US')} ${count === 1 ? one : many}`;
}

function sentenceCase(text: string): string {
	return text.charAt(0).toUpperCase() + text.slice(1);
}

function registrarCell(candidate: DiscoveryReportCandidate): string {
	if (candidate.registrarSource === 'redacted') return 'Hidden by the registry';
	if (candidate.registrarSource === 'notfound') return 'No registration record found';
	return normalizeRegistrar(candidate.registrar) === 'Unknown' ? 'Not determined' : candidate.registrar;
}

function plainReasons(candidate: DiscoveryReportCandidate): string {
	const parts = candidate.reasons
		.filter((reason) => !SECTION_REASONS.test(reason))
		// A review reason lists its ties as "seen: a, b; the brand side ...". The token list is cut first, because it uses commas too.
		.flatMap((reason) => (reason.startsWith('seen: ') ? reason
						.slice('seen: '.length)
						.replace(/(shared TXT verification token\(s\)): .*?(?=, shared MX platform|; |$)/, '$1')
						.split(/, |; /) : [reason]))
		.map((reason) => PLAIN_REASONS.find(([pattern]) => pattern.test(reason))?.[1] ?? 'other evidence');
	return sentenceCase([...new Set(parts)].join('; ') || 'Other evidence');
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

/** False when no discovery method gave a result, so the run cannot support any "listed none" statement. */
function discoveryRan(model: DiscoveryReportModel): boolean {
	if (model.depth === null || model.depth.candidateUniverse.surfaced > 0) return true;
	const { ok, partial } = model.depth.signalCoverage;
	return ok + partial > 0;
}

function emptySection(model: DiscoveryReportModel): string {
	return discoveryRan(model) ? 'This run listed none.' : 'Discovery did not complete, so this run cannot say whether there are any.';
}

/** What the run covered, in numbers. Says so when the run returned no coverage details. */
function coverageSection(model: DiscoveryReportModel): string {
	const caveat =
		'Results can differ between runs, because the public sources can change, limit requests or time out. A domain missing from this report can still exist.';
	const { depth } = model;
	if (!depth) return `This run returned no coverage details, so this report cannot say how complete the list is.\n\n${caveat}`;
	if (!discoveryRan(model)) return `**Discovery did not complete.** Run the audit again before you rely on this report.\n\n${caveat}`;

	const { candidateUniverse, signalCoverage, registrarCoverage } = depth;
	const { dropped } = candidateUniverse;
	const incomplete = signalCoverage.partial + signalCoverage.failed + signalCoverage.timeout;
	const lines = [
		`The run considered ${plural(candidateUniverse.seeded, 'possible domain')} at the start and kept ${candidateUniverse.surfaced.toLocaleString('en-US')} after all its searches.`,
		[
			`${signalCoverage.ok} of ${plural(signalCoverage.requested, 'discovery method')} finished.`,
			incomplete > 0 ? `${incomplete} gave partial results, failed or timed out.` : '',
			signalCoverage.skipped > 0 ? `${signalCoverage.skipped} did not run.` : '',
			incomplete + signalCoverage.skipped > 0 ? 'Some domains may be missing.' : '',
		]
			.filter(Boolean)
			.join(' '),
	];
	const withoutEvidence = (dropped.corroborationGate ?? 0) + (dropped.belowConfidence ?? 0);
	if (withoutEvidence > 0) {
		lines.push(`${plural(withoutEvidence, 'name was', 'names were')} left out, because the evidence of a link to ${model.target} was missing or too weak.`);
	}
	if ((dropped.cap ?? 0) > 0) {
		lines.push(`${plural(dropped.cap, 'possible domain')} went over the size limit of the run and were not checked.`);
	}
	if (model.truncatedFrom !== null) {
		const listed =
			Object.values(model.counts).reduce((sum, count) => sum + count, 0) + model.impersonationSurfaceCandidates.length;
		lines.push(`This report lists the first ${listed.toLocaleString('en-US')} of the ${model.truncatedFrom.toLocaleString('en-US')} domains that were kept.`);
	}
	if (registrarCoverage.total > 0) {
		lines.push(`The registrar is known for ${Math.round(registrarCoverage.knownRatio * 100)}% of the domains looked up.`);
	}
	return `${lines.map((line) => `- ${line}`).join('\n')}\n\n${caveat}`;
}

function revenueSection(model: DiscoveryReportModel): string {
	const { arrOpportunity } = model;
	const heading = '## Revenue estimate (internal)';
	if (arrOpportunity.domainCount === 0) {
		return `${heading}\nThis run listed no owned domains at another registrar, so there is no revenue to estimate.`;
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

const NAME_ONLY_NOTE = 'A domain that only has a similar name, with no technical link, is not listed in this report.';

/** The report body as markdown, without styling. Pure, so the wording is testable without a browser. */
export function renderDiscoveryReportBody(model: DiscoveryReportModel, variant: DiscoveryReportVariant): string {
	const { target, ownedElsewhere, vendorDependencies } = model;
	const elsewhere = new Set(ownedElsewhere.map((candidate) => candidate.domain));
	const consolidated = model.buckets.consolidated.filter((candidate) => !elsewhere.has(candidate.domain));
	const impersonation = [...model.buckets.impersonation, ...model.impersonationSurfaceCandidates];
	const review = model.buckets.indeterminate.filter((candidate) => candidate.relationshipType !== 'authorized_vendor_dependency');
	const primaryRegistrar = model.primaryRegistrarKnown ? model.primaryRegistrar : 'Not determined';
	const none = emptySection(model);

	const count = (rows: unknown[]) => (discoveryRan(model) ? String(rows.length) : 'Not known');

	const owned = [
		[`**${target}**`, '<span class="evidence">The domain this report is about</span>', primaryRegistrar, '<span class="status-pass">Audited domain</span>'],
		...domainRows(consolidated, plainReasons, 'Owned', 'status-pass'),
	];

	const recommendations: string[] = [];
	if (ownedElsewhere.length > 0) {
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
		['Other owned domains at the same or an unknown registrar', count(consolidated)],
		['Owned domains at another registrar', count(ownedElsewhere)],
		['Authorized vendors', count(vendorDependencies)],
		['Domains that need review', count(review)],
		['Possible impersonation', count(impersonation)],
	],
)}`,
		`## What this run covered\n${coverageSection(model)}`,
		`## 1. Owned domains
${model.primaryRegistrarKnown ? `Registrar of ${target}: **${model.primaryRegistrar}**` : `The registrar of ${target} could not be determined, so this report cannot say which owned domains are at another registrar.`}
${consolidated.length > 0 ? '' : `\n${discoveryRan(model) ? 'This run listed no others here.' : none}\n`}
${table(['Domain', 'Evidence', 'Registrar', 'Status'], owned)}`,
		ownedElsewhere.length > 0
			? `## 2. Owned domains at another registrar
These owned domains are not at the registrar of ${target}.

${table(['Domain', 'Evidence', 'Registrar', 'Status'], domainRows(ownedElsewhere, plainReasons, 'Other registrar', 'status-warn'))}`
			: `## 2. Owned domains at another registrar\n${none}`,
		`## 3. Authorized vendors
${
	vendorDependencies.length > 0
		? `DNS records link ${target} to these services, directly or through a record they include. This run found no proof that ${target} owns them.

${table(['Vendor domain', 'Evidence', 'Registrar', 'Status'], domainRows(vendorDependencies, plainReasons, 'Vendor', 'status-warn'))}`
		: none
}

This list leaves out large shared platforms, such as Google, Microsoft, Mailchimp and Salesforce, even when the DNS records name them.`,
		review.length > 0
			? `## 4. Domains that need review
These domains have a link to ${target}, but this run did not find enough proof that ${target} owns them.

${table(['Domain', 'What was seen', 'Registrar', 'Status'], domainRows(review, plainReasons, 'Needs review', 'status-warn'))}`
			: `## 4. Domains that need review\n${none}`,
		impersonation.length > 0
			? `## 5. Possible impersonation
This run flagged these domains as possible impersonation and found no evidence that ${target} owns them. That does not prove harmful use.

${table(['Domain', 'Evidence', 'Registrar', 'Status'], domainRows(impersonation, plainReasons, 'Possible impersonation', 'status-fail'))}${model.impersonationSurfaceCandidates.length > 0 ? '' : `\n\n${NAME_ONLY_NOTE}`}`
			: `## 5. Possible impersonation\n${none}\n\n${NAME_ONLY_NOTE}`,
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
