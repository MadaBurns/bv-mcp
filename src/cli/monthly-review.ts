// SPDX-License-Identifier: BUSL-1.1

import { businessBrief } from '../lib/business-brief';
import { actionRows, escapeText, reportDocument } from './brief';
import type { ScanResult } from './schemas';
import type { Supplier } from './supplier-roster';
import { insurerForms, supplierChecklist, type Insurer } from './insurer-forms';
import { agenda, kinds, reminderAgenda, type Deadline } from './renewals';
import { statusOf, controlReadiness, type EvidencePack } from './vault-format';
import { forReview, type Accountability } from './accountability';

// Static code only. Neither questionnaire answers nor scan content is interpolated into JavaScript.
const saveCopy = `document.querySelector('#save').addEventListener('click', () => {
  const copy = document.documentElement.cloneNode(true);
  const fields = document.querySelectorAll('input,textarea');
  copy.querySelectorAll('input,textarea').forEach((el,i) => {
    if(el.type === 'checkbox') el.toggleAttribute('checked',fields[i].checked);
    else if(el.tagName === 'TEXTAREA') el.textContent = fields[i].value;
    else el.setAttribute('value',fields[i].value);
  });
  const url = URL.createObjectURL(new Blob(['<!doctype html>',copy.outerHTML],{type:'text/html;charset=utf-8'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = document.title.slice(0,7) + '-private-review.html';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url),60000);
});`;

function questionnaire(insurer: Insurer) {
	const form = insurerForms[insurer];
	return `<article><div class="label">Insurance preparation · New Zealand</div>
	<h2>${form.name}</h2><p>Selected topics from the <a href="${form.source}" target="_blank" rel="noopener noreferrer">original form</a>.
	Verify the applicable edition with your broker. Leave unknown answers blank. No answers are submitted or inferred from scans.</p>
	${form.questions.map(([key, ref, question]) => `<label><strong>${ref}</strong> · ${question}<textarea name="${key}" rows="3" maxlength="1500" autocomplete="off"></textarea></label>`).join('')}</article>`;
}

function onboarding(supplier: Supplier) {
	return `<section><h2>Supplier onboarding</h2><p>${escapeText(supplier.name)} · ${escapeText(supplier.category || 'Service to confirm')}</p>
	${supplierChecklist
		.split('\n')
		.map((task) => `<p><label><input autocomplete="off" type="checkbox"> ${task}</label></p>`)
		.join('')}</section>`;
}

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

function domainReview(domain: string, records: ReviewSnapshot[], month: string, index: number, supplier?: Supplier) {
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
			${supplier ? onboarding(supplier) : ''}
			<aside><div class="label">Follow-up</div>
			<p>${brief?.followUp ?? 'No scan supplied for this month. Request current evidence before sign-off.'}</p>
			<div class="record">
				<label>Owner <input autocomplete="off" maxlength="24"></label>
				<label>Due <input autocomplete="off" maxlength="12"></label>
				<label>Rechecked <input autocomplete="off" maxlength="12"></label>
			</div><label>Decision and follow-up<textarea rows="2" maxlength="1200" autocomplete="off"></textarea></label></aside>
			${records.length ? `<footer><strong>Evidence record · SHA-256</strong>${evidenceIndex(records)}</footer>` : ''}
		</article>`,
	};
}

/** Input is verified scan evidence from the requested and immediately preceding UTC months. */
type Calendar = { events: Deadline[]; now: number; live?: boolean; accountability?: Accountability | undefined };
function taskSection(data: Accountability, month: string) {
	const { policy, tasks } = forReview(data, month);
	const stamp = (at: number) => new Date(at).toISOString().slice(0, 16).replace('T', ' ');
	const rows = tasks.map((t) => {
		const outcome =
			t.completedAt !== null
				? `${t.kind === 'remediation' ? 'Evidence submitted' : 'Completed'} ${stamp(t.completedAt)}<br>${escapeText(t.evidence ?? '')}`
				: t.endedAt !== null
					? 'Ended ' + stamp(t.endedAt)
					: 'Open';
		return `<tr><td>${escapeText(t.title)}<br>${t.due ?? 'Undated'}</td><td>${escapeText(t.assignee)}<br>Assigned by ${escapeText(t.assignedBy)} · ${stamp(t.assignedAt)}</td><td>${t.ackAt === null ? 'None recorded' : stamp(t.ackAt)}</td><td>${outcome}</td></tr>`;
	});
	return `<section><h2>Task accountability</h2><p>Open assignments at export and outcomes in ${month} UTC. Reminders start ${policy.leadDays} days ahead. Escalate after ${policy.overdueDays} days overdue or ${policy.ackDays} days without acknowledgement.</p>
 <p>Evidence references are assignee records. Confirm remediation in the register. Original scan digests do not cover this export.</p>
 <table><thead><tr><th>Task</th><th>Assignment</th><th>Acknowledgement</th><th>Outcome and evidence</th></tr></thead><tbody>${rows.join('')}</tbody></table></section>`;
}
function renewalSection({ events, now, live, accountability }: Calendar) {
	const items = agenda(events, now);
	const escalations = reminderAgenda(events, now, accountability).managementEscalations.length;
	const rows = items.map(
		(item) =>
			`<tr><td>${item.due ?? 'Unscheduled'}<br>${item.label}</td><td>${kinds[item.kind]}</td><td>${escapeText(item.title)}</td><td>${live ? 'Private' : escapeText(item.owner || 'Unassigned')}</td></tr>`,
	);
	return `<section><h2>Renewal calendar</h2><p>Supplied open work as of ${new Date(now).toISOString().slice(0, 10)} UTC. Confirm changes in the workspace before signing.</p>
<p>Items requiring management review · ${escalations}. ${live ? 'The live subscription hides assignments and uses default thresholds.' : ''}</p>
<table><thead><tr><th>Due</th><th>Type</th><th>Work</th><th>Owner</th></tr></thead><tbody>${rows.join('')}</tbody></table></section>`;
}
function packSection({ manifest, digest, files }: EvidencePack, now: number) {
	const rows = manifest.records.map(
		(r) =>
			`<tr><td>${escapeText(r.label)}<br>${escapeText(r.subject?.title ?? 'Monthly review')}<br>${r.id}</td><td>${statusOf(r, now)}<br>Valid through ${r.expires}</td><td>${escapeText(r.submittedBy)}<br>${r.decision ? 'Reviewed by ' + escapeText(r.decision.by) : 'Awaiting review'}</td><td>${files.some((f) => f.id === r.id) ? 'Checked' : 'Outside this volume'}</td></tr>`,
	);
	const controls = controlReadiness(manifest.records, now);
	const signals = controls
		.map(
			(c) =>
				`<li>${c.source} · ${c.failed} failed · ${c.unknown} unknown of ${c.checked} checked · ${c.ready && files.some((f) => f.id === c.id) ? 'Current' : 'Needs attention'} · ${c.id}</li>`,
		)
		.join('');
	return `<section><h2>Evidence vault</h2><p>Ed25519 signature verified · Volume ${manifest.volume} of ${manifest.volumes} · ${files.length} attachment checks passed. Files remain in the private pack.</p>
 ${signals ? '<h3>Latest control observations</h3><ul>' + signals + '</ul>' : ''}
 <p>Manifest SHA-256 · <code>${digest}</code></p><table><thead><tr><th>Record</th><th>Current status</th><th>Submission and review</th><th>Attachment</th></tr></thead><tbody>${rows.join('')}</tbody></table></section>`;
}
export async function renderMonthlyReview(
	month: string,
	records: ReviewSnapshot[],
	suppliers: Supplier[] = [],
	insurer?: Insurer,
	calendar?: Calendar,
	pack?: EvidencePack,
	now = Date.now(),
) {
	const groups = new Map<string, ReviewSnapshot[]>();
	const roster = new Map(suppliers.map((supplier) => [supplier.primaryDomain, supplier]));
	for (const domain of roster.keys()) groups.set(domain, []);
	for (const record of records) {
		const domain = record.scan.domain.toLowerCase().replace(/\.$/, '');
		const group = groups.get(domain) ?? [];
		group.push(record);
		groups.set(domain, group);
	}
	const domains = [...groups.keys()].sort().map((domain, index) => {
		const ordered = groups.get(domain)!.sort((a, b) => Date.parse(a.scan.timestamp) - Date.parse(b.scan.timestamp));
		return domainReview(domain, ordered, month, index, roster.get(domain));
	});
	const pending = domains.filter((domain) => domain.pending).length;
	const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(saveCopy));
	const scriptHash = btoa(String.fromCharCode(...new Uint8Array(hash)));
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
		<p>Save a private copy before closing. It includes your notes and answers in plain text. Keep it with the original evidence.</p>
		<button type="button" id="save">Save private copy</button></aside>
		<footer>Only supplied domains appear here. Change compares the last supplied scan in each month.
		A sample describes the time of observation. It cannot establish continuous coverage or insurance eligibility.
		Keep the original files with the review. Digests identify snapshots but cannot prove who created them.</footer>
		${calendar ? renewalSection(calendar) : ''}
		${pack ? packSection(pack, now) : ''}
		${calendar?.accountability ? taskSection(calendar.accountability, month) : ''}
		${insurer ? questionnaire(insurer) : ''}
		${domains.map((domain) => domain.page).join('')}
		<script>${saveCopy}</script>`,
		scriptHash,
	);
	return {
		html,
		incomplete:
			pending > 0 ||
			(!!pack &&
				(pack.manifest.volumes > 1 ||
					controlReadiness(pack.manifest.records, now).some((c) => !c.ready) ||
					pack.manifest.records.some((r) => statusOf(r, now) !== 'verified'))),
	};
}
