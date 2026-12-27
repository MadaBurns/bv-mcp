// SPDX-License-Identifier: BUSL-1.1

import { businessBrief } from '../lib/business-brief';
import { actionRows, escapeText, reportDocument } from './brief';
import type { ScanResult } from './schemas';

export interface ReviewSnapshot {
	scan: ScanResult;
	digest: string;
	origin: string;
}

function comparison(prior: ReviewSnapshot | undefined, latest: ReviewSnapshot) {
	if (!prior) return { label: 'No prior snapshot' };
	const a = prior.scan;
	const b = latest.scan;
	if (businessBrief(a).incomplete || businessBrief(b).incomplete || a.score === null || b.score === null)
		return { label: 'Incomplete checks' };
	if (
		prior.origin !== latest.origin ||
		a.scoringConfigHash !== b.scoringConfigHash ||
		a.scoringModelVersion !== b.scoringModelVersion ||
		a.dnsChecksPackageVersion !== b.dnsChecksPackageVersion ||
		a.scoringProfile !== b.scoringProfile
	)
		return { label: 'Scoring source changed' };
	const roster = (scan: ScanResult) =>
		Object.keys(scan.categoryScores)
			.filter(
				(key) =>
					scan.categoryScores[key] !== null && scan.checkStatuses[key] === 'completed' && !scan.notApplicableCategories.includes(key),
			)
			.sort();
	const before = roster(a);
	const after = roster(b);
	if (!before.length || JSON.stringify(before) !== JSON.stringify(after) || a.evidence.attempted !== b.evidence.attempted)
		return { label: 'Check coverage changed' };
	const delta = b.score - a.score;
	const changes = before
		.filter((key) => a.categoryScores[key] !== b.categoryScores[key])
		.map((key) => `${escapeText(key.toUpperCase())} ${a.categoryScores[key]} → ${b.categoryScores[key]}`);
	return {
		label: delta === 0 ? 'Unchanged' : `${delta > 0 ? '+' : ''}${delta} points`,
		detail: changes.length ? `Control scores · ${changes.join(' · ')}` : 'No control score changes recorded.',
	};
}

function evidenceIndex(records: ReviewSnapshot[]) {
	return records
		.map(
			({ scan, digest }) => `<p>${escapeText(scan.timestamp)} · ${scan.evidence.completed}/${scan.evidence.attempted} checks
		<br><code>${escapeText(digest)}</code></p>`,
		)
		.join('');
}

function domainReview(domain: string, records: ReviewSnapshot[], month: string, index: number) {
	const current = records.filter((record) => record.scan.timestamp.startsWith(month));
	const latest = current.at(-1);
	const prior = records.filter((record) => !record.scan.timestamp.startsWith(month)).at(-1);
	const brief = latest && businessBrief(latest.scan);
	const pending = !brief || brief.incomplete;
	const rows = brief && actionRows(brief);
	const score = latest && !pending ? `${latest.scan.score} / 100` : 'Not assessed';
	const change = latest ? comparison(prior, latest) : { label: 'Missing snapshot' };
	const days = new Set(current.map((record) => record.scan.timestamp.slice(0, 10))).size;
	const gaps = current.filter((record) => businessBrief(record.scan).incomplete).length;
	const heading = escapeText(domain);
	return {
		pending: pending || gaps > 0,
		line: `<tr><th scope="row"><a href="#domain-${index}">${heading}</a></th><td>${days}</td><td>${score}</td><td>${change.label}</td></tr>`,
		page: `<article id="domain-${index}">
			<div class="label">Review ${index + 1} · ${days} ${days === 1 ? 'day' : 'days'} sampled</div>
			<h2>${heading}</h2>
			${latest ? `<p>Latest observation · ${escapeText(latest.scan.timestamp)} · ${score}</p>` : ''}
			<p>Change · ${change.label}</p>
			${change.detail ? `<p>${change.detail}</p>` : ''}
			${gaps ? `<p class="pending">${gaps} incomplete ${gaps === 1 ? 'snapshot' : 'snapshots'} this month</p>` : ''}
			${brief?.gaps.length ? `<p>Pending checks · ${brief.gaps.map(escapeText).join(', ')}</p>` : ''}
			${rows ? `<ol>${rows}</ol>` : ''}
			<aside><div class="label">Follow-up</div>
			<p>${brief?.followUp ?? 'No scan supplied for this month. Request current evidence before sign-off.'}</p>
			<div class="record">
				<label>Owner <input autocomplete="off" maxlength="24"></label>
				<label>Due <input autocomplete="off" maxlength="12"></label>
				<label>Rechecked <input autocomplete="off" maxlength="12"></label>
			</div></aside>
			<footer><strong>Evidence record · SHA-256</strong>${evidenceIndex(records)}</footer>
		</article>`,
	};
}

/** Input is verified scan evidence from the requested and immediately preceding UTC months. */
export function renderMonthlyReview(month: string, records: ReviewSnapshot[]) {
	const groups = new Map<string, ReviewSnapshot[]>();
	for (const record of records) {
		const domain = record.scan.domain.toLowerCase().replace(/\.$/, '');
		const group = groups.get(domain) ?? [];
		group.push(record);
		groups.set(domain, group);
	}
	const domains = [...groups.keys()].sort().map((domain, index) => {
		const ordered = groups.get(domain)!.sort((a, b) => Date.parse(a.scan.timestamp) - Date.parse(b.scan.timestamp));
		return domainReview(domain, ordered, month, index);
	});
	const pending = domains.filter((domain) => domain.pending).length;
	const html = reportDocument(
		month,
		`
		<header><span>BlackVeil</span><span>${escapeText(month)} · UTC</span></header>
		<h1>Monthly business security review</h1>
		<p>${domains.length} ${domains.length === 1 ? 'domain' : 'domains'} · ${records.length} supplied ${records.length === 1 ? 'snapshot' : 'snapshots'} · ${pending} ${pending === 1 ? 'domain' : 'domains'} with missing or incomplete scans</p>
		<table>
			<thead><tr><th>Domain</th><th>Days sampled</th><th>Latest score</th><th>Change</th></tr></thead>
			<tbody>${domains.map((domain) => domain.line).join('')}</tbody>
		</table>
		<aside><div class="label">Decisions for this review</div>
		<p>Confirm missing observations. Agree on owners and due dates for priority work.
		Request updated evidence from suppliers before accepting outstanding risks.</p>
		<p>Fill in the follow-up fields, then print to keep your notes. Entries are not saved when you close this page.</p></aside>
		<footer>Only supplied domains appear here. Change compares the last supplied scan in each month.
		A sample describes the time of observation. It cannot establish continuous coverage or insurance eligibility.
		Keep the original files with the review. Digests identify snapshots but cannot prove who created them.</footer>
		${domains.map((domain) => domain.page).join('')}`,
	);
	return { html, incomplete: pending > 0 };
}
