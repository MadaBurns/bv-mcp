// SPDX-License-Identifier: BUSL-1.1
import { escapeText } from './brief';
import { exposure, names, priorities, type Operations } from './operations-format';

export function renderOperations(s: Operations, stale: boolean) {
	const { calendar: c, review: r, scenario: m, vendors: v, work: w } = s;
	const utc = (at: number) => new Date(at).toISOString().slice(0, -8).replace('T', ' ') + ' UTC';
	const list = priorities(s);
	const row = (left: string, right: string | number) => '<div class="row"><span>' + left + '</span><b>' + right + '</b></div>';
	const missing = 'Unavailable';
	return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none'">
<title>Security operations centre · ${escapeText(s.workspace)}</title>
<style>
*{box-sizing:border-box}body{background:#edf3f5;color:#142f42;font:15px/1.55 system-ui;margin:0;padding:4vw 5vw;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}main{max-width:1100px;margin:auto}header,.row{display:flex;gap:12px;justify-content:space-between;align-items:baseline;flex-wrap:wrap}header{color:#096862;font-weight:700;letter-spacing:.09em;font-size:12px;text-transform:uppercase}h1{font-size:clamp(28px,4vw,48px);letter-spacing:-.045em;margin:14px 0 0;line-height:1.15}h2{font-size:20px;letter-spacing:-.02em;margin:0 0 16px}p{margin:8px 0 18px}article{display:grid;grid-template-columns:1.1fr 1fr;gap:16px;margin:16px 0}section{padding:clamp(18px,2.5vw,32px);border:1px solid #d6e2e5;border-radius:16px;background:white;break-inside:avoid}.health{background:linear-gradient(130deg,#112c40,#114955);color:white}.row{padding:9px 0;border-top:1px solid #b6cbd066}.queue b{color:#993a1c;font-size:17px}small{font-size:13px;opacity:.84}strong{font-size:clamp(24px,3vw,36px);letter-spacing:-.03em}i{display:block;height:8px;border-radius:8px;margin-bottom:8px}footer{margin:16px 0;color:#466571;font-size:13px} @media(max-width:720px){article{grid-template-columns:100%}}@media print{body{background:white;padding:0;font-size:11px}.health{background:white;color:#142f42}section{padding:12px}article{grid-template-columns:1fr 1fr}}
</style><main><header>BlackVeil / Executive briefing <span>Signature verified · ${stale ? 'Stale snapshot' : 'Offline snapshot'}</span></header>
<h1>Security operations centre</h1><p>${escapeText(s.workspace)} &nbsp; / &nbsp; ${utc(s.at)}</p>
<section><h2>Incident response</h2>${s.incidents ? s.incidents.active + ' active · ' + s.incidents.overdue + ' overdue · ' + s.incidents.unassigned + ' unassigned · ' + s.incidents.reviews + ' awaiting review' : 'Unavailable at capture'}</section>
<article><section class="health"><h2>Control health</h2>${
		s.controls
			?.map((a) => {
				const clear = Math.max(0, a.checked - a.failed - a.unknown),
					pct = 100 / (a.checked || 1);
				return (
					row(names[a.source], a.current ? 'Current at capture' : 'Stale or missing') +
					`<i style="background:linear-gradient(to right,#55ddc7 ${clear * pct}%,#ff876d ${clear * pct}% ${(clear + a.failed) * pct}%,#ffd276 0)"></i>
${clear} clear · ${a.failed} failed · ${a.unknown} unknown · ${a.unresolved} unresolved
<p><small>${a.observed !== null ? utc(a.observed) : 'No observation'} · ${a.proof ? 'Verified proof' : 'Proof unconfirmed'}</small></p>`
				);
			})
			.join('') || (s.controls ? 'No sources configured' : missing)
	}</section>
<section class="queue"><h2>Management decisions</h2>${list.map((item) => row(item.label, item.value)).join('') || 'No requests flagged by available sources.'}
<p><small>${s.changes ? 'Latest 100 changes' : 'Changes unavailable'} · ${w ? w.open + ' register items (up to 500)' : 'Register unavailable'} · ${c ? 'Calendar connected' : 'Calendar unavailable'}</small></p></section></article>
<article><section><h2>Financial exposure</h2>${m ? `<strong>${m.currency} ${exposure(m).toLocaleString('en-US')}</strong><p>Gross disruption scenario before insurance</p>${row('Loss per hour', m.hourly.toLocaleString('en-US'))}${row('Downtime', m.hours + ' hours')}${row('Recovery cost', m.recovery.toLocaleString('en-US'))}<small>Saved ${utc(m.updated)}</small>` : 'No saved estimate available'}</section>
<section><h2>Supplier risk</h2><p>${v ? v.total + ' tracked · ' + v.elevated + ' elevated · ' + v.watch + ' on watch' : missing}<br>${c ? c.suppliers + ' reassessments overdue or due within 30 days' : 'Calendar unavailable'}</p>
<h2>Insurance readiness</h2><p>${c ? (c.insurance ? (c.covered ?? 'Unknown') + ' of ' + c.insurance + ' renewals have verified evidence through the due date. Earliest due ' + (c.next ?? 'undated') + '.' : 'No renewals registered') : missing}</p>
${s.drafts?.map((d) => row(d.name + ' · ' + utc(d.at), d.answered + '/' + d.total + ' drafted')).join('') || (s.drafts ? 'No drafts' : missing)}</section></article>
<section><h2>Executive review ${r?.month ?? ''}</h2>${r ? r.status + ' · ' + r.recorded + '/' + r.days + ' days recorded' + row('Closing score', r.score ?? '—') + row('Score change', r.scoreChange ?? '—') + row('Open findings', r.open ?? '—') + row('Fixes', r.fixes ?? '—') : missing}</section>
<footer>Confidential · Figures reflect the signed capture time. Reopen the workspace for current approvals and decisions. Evidence and draft counts do not establish insurance coverage.</footer></main></html>`;
}
