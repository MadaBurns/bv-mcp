// SPDX-License-Identifier: BUSL-1.1

import { businessBrief } from '../lib/business-brief';
import type { ScanResult } from './schemas';

// A valid snapshot digest does not make DNS or file content trusted HTML.
export function escapeText(value: string): string {
	return value
		.replace(/[\p{Cc}\p{Cf}]/gu, ' ')
		.replaceAll('&', '&amp;')
		.replaceAll('<', '&lt;')
		.replaceAll('>', '&gt;');
}

export function actionRows(brief: ReturnType<typeof businessBrief>) {
	return brief.actions
		.map(
			({ owner, action, title, category, severity }, index) => `
		<li>
			<div class="number">0${index + 1}</div>
			<div>
				<div class="label">${severity} &nbsp; / &nbsp; ${escapeText(category)}</div>
				<h2>${escapeText(title)}</h2>
				<p><strong>${owner}</strong> &mdash; ${action}</p>
			</div>
		</li>`,
		)
		.join('');
}

export function reportDocument(title: string, content: string, scriptHash?: string) {
	return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'${scriptHash ? `; script-src 'sha256-${scriptHash}'` : ''}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeText(title)} | BlackVeil business brief</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#eeefea;color:#162e30;font:16px/1.45 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:850px;margin:3vw auto;padding:clamp(20px,6vw,64px);background:white;border-top:8px solid #126455}
header,.meta{display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
.label,header{font:700 12px/1.5 ui-monospace,monospace;letter-spacing:.09em;text-transform:uppercase;color:#126455}
h1,.number{font:normal clamp(32px,6vw,56px)/1.1 Georgia,serif;margin:28px 0 12px;letter-spacing:-.03em}
.meta,footer{font-size:14px;color:#425956}
.pending{color:#943d14}
ol{list-style:none;padding:0;margin:30px 0 0}
li{display:grid;grid-template-columns:auto 1fr;gap:4%;padding:20px 0;border-top:1px solid #bfcdc8;break-inside:avoid}
.number{font-size:32px;color:#126455;margin:0}
h2{font-size:20px;line-height:1.25;margin:4px 0}
p{margin:6px 0}
aside{border-left:4px solid #126455;padding:12px 16px;background:#eff6f2;break-inside:avoid}
footer{margin-top:24px;border-top:1px solid #bfcdc8;padding-top:12px}
code{font-size:11px}
article{margin:28px 0;border-top:2px solid #126455;padding-top:16px}
article h2{font-size:26px}
article li h2{font-size:18px}
.record{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}
.record label{flex:1 1 120px;font-weight:600;font-size:14px}
.record label:first-child{flex:2 1 180px}
.record input{display:block;width:100%;font:inherit;font-weight:400;color:inherit;background:transparent;border:0;border-bottom:1px solid #425956;padding:6px 0}
a{color:#126455;text-underline-offset:3px}
textarea{display:block;width:100%;margin:6px 0 15px;font:inherit;color:inherit;padding:8px;border:1px solid #90aaa2}
button{background:#126455;color:white;font:inherit;font-weight:bold;padding:8px 16px;border:0;cursor:pointer}
@media print{button{display:none}textarea{field-sizing:content}label{break-inside:avoid}}
table{border-collapse:collapse;width:100%;text-align:left;margin:16px 0}
th,td{border-bottom:1px solid #bfcdc8;padding:8px 4px;font-size:14px}
@media(max-width:480px){th,td{font-size:12px}}
@media print{article{break-before:page}article h2{break-after:avoid}}
@media print{main{margin:0;padding:0}body{background:white;font-size:11pt}h1{font-size:28pt}li{padding:12px 0}}
</style>
<main>
	${content}
</main>
</html>`;
}

export function renderBrief(scan: ScanResult, digest: string) {
	const brief = businessBrief(scan);
	const rows = actionRows(brief);
	const gaps = brief.gaps.map(escapeText).join(', ');
	const html = reportDocument(
		scan.domain,
		`
	<header><span>BlackVeil</span><span>Domain security / Business brief</span></header>
	<h1>${escapeText(scan.domain)}</h1>
	<div class="meta"><time>${escapeText(scan.timestamp)}</time>
	<strong class="${brief.incomplete ? 'pending' : ''}">${scan.evidence.completed} of ${scan.evidence.attempted} checks complete &middot; ${brief.incomplete ? 'Review pending' : 'Grade ' + escapeText(scan.grade ?? '')}</strong></div>
	${rows ? `<ol aria-label="Suggested assignments by severity">${rows}</ol>` : '<p>No priority items selected from completed checks.</p>'}
	<aside>
		<div class="label">Next review</div>
		${gaps ? `<p>Pending checks &mdash; ${gaps}</p>` : ''}
		<p>${brief.followUp}</p>
	</aside>
	<footer>
		<p>Up to three priorities, one per control. See the original scan for all findings.
		Domain checks cannot authenticate an invoice or payment request.</p>
		<code>Snapshot SHA-256 &nbsp; ${escapeText(digest)}</code>
	</footer>`,
	);
	return { html, incomplete: brief.incomplete };
}
