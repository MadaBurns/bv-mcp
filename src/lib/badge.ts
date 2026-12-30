// SPDX-License-Identifier: BUSL-1.1

/**
 * SVG badge generator for DNS security grades.
 * Produces shields.io-style flat badges compatible with Cloudflare Workers runtime.
 */

/** Escape XML special characters to prevent SVG injection */
function escapeXml(str: string): string {
	return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
}

/** Grade-to-color mapping for the badge right side */
const GRADE_COLORS: Record<string, string> = {
	'A+': '#4c1',
	A: '#4c1',
	'B+': '#a4a61d',
	B: '#a4a61d',
	'C+': '#dfb317',
	C: '#dfb317',
	'D+': '#fe7d37',
	D: '#fe7d37',
	E: '#e05d44',
	F: '#e05d44',
};

/** Color used for error badges */
const ERROR_COLOR = '#9f9f9f';

/**
 * Generate a shields.io-style flat SVG badge.
 *
 * @param label - Left side text (e.g., "DNS Security")
 * @param value - Right side text (e.g., "A+", "error")
 * @param color - Hex color for the right side background
 * @returns SVG string
 */
function renderBadge(label: string, value: string, color: string, titleOverride?: string): string {
	// Approximate character widths for Verdana 11px
	const charWidth = 6.5;
	const padding = 10;
	const labelWidth = Math.round(label.length * charWidth + padding * 2);
	const valueWidth = Math.round(value.length * charWidth + padding * 2);
	const totalWidth = labelWidth + valueWidth;

	const labelX = labelWidth / 2;
	const valueX = labelWidth + valueWidth / 2;

	const safeLabel = escapeXml(label);
	const safeValue = escapeXml(value);
	const safeColor = /^#[0-9a-f]{3,6}$/i.test(color) ? color : ERROR_COLOR;
	// The accessible name defaults to "label: value". `titleOverride` lets a caller state
	// something the two visible strings cannot — currently the exact evidence ratio behind a
	// partial grade. Escaped on the same path as everything else: it reaches both the <title>
	// and the aria-label, so an unescaped caller string would be SVG injection in two places.
	const safeTitle = titleOverride === undefined ? `${safeLabel}: ${safeValue}` : escapeXml(titleOverride);

	return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${safeTitle}">
  <title>${safeTitle}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="${totalWidth}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="${labelWidth}" height="20" fill="#555"/>
    <rect x="${labelWidth}" width="${valueWidth}" height="20" fill="${safeColor}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">
    <text aria-hidden="true" x="${labelX * 10}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${(labelWidth - padding) * 10}">${safeLabel}</text>
    <text x="${labelX * 10}" y="140" transform="scale(.1)" fill="#fff" textLength="${(labelWidth - padding) * 10}">${safeLabel}</text>
    <text aria-hidden="true" x="${valueX * 10}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${(valueWidth - padding) * 10}">${safeValue}</text>
    <text x="${valueX * 10}" y="140" transform="scale(.1)" fill="#fff" textLength="${(valueWidth - padding) * 10}">${safeValue}</text>
  </g>
</svg>`;
}

/**
 * How much of the scan behind a badge actually completed. Both counts come from
 * `computeScanEvidence` at the call site.
 */
export interface BadgeEvidence {
	attempted: number;
	completed: number;
}

/**
 * Generate an SVG grade badge.
 *
 * A `null` grade means the domain was NOT measured — the badge says so
 * explicitly rather than defaulting to a letter. Rendering `F` here would
 * publish a fabricated failing measurement on a public, embeddable image.
 *
 * `evidence` marks the third state, between those two (issue #638). A scan can
 * clear the 0.6 sufficiency threshold — so it IS graded — while still having
 * failed to measure some categories: a WAF challenge, a timeout, an unreachable
 * host. blackveilsecurity.com's own A+ rests on 17 of 19 checks, because our
 * WAF blocks our own scanner. Publishing that as a bare "A+" on an embeddable
 * image invites it to be read as 19-of-19, which is the specific thing #638
 * objected to.
 *
 * The badge is the surface that most needs this: unlike the scan report — which
 * has printed "Checks completed: 17/19 (89%)" since the evidence gate landed —
 * an SVG embedded in a README carries no surrounding prose to qualify it.
 *
 * The grade and its COLOR are unchanged by partial evidence. Coverage and
 * quality are different axes, and dimming an A+ to amber would assert a worse
 * posture than was measured — the mirror of the overclaim being fixed. Only the
 * confidence is annotated.
 *
 * @param grade - Customer-facing NIST 6-band display letter, or `null` when ungraded.
 *   Callers MUST pass `displayGradeFor(score)`, never `score.grade` — the latter is the
 *   internal 9-band letter, and rendering it here made one domain advertise C on its
 *   badge while its report said D (#663). `GRADE_COLORS` still keys every 9-band letter,
 *   so a regression would colour correctly and stay invisible; the wiring is pinned by
 *   `test/audits/display-grade-ssot.audit.test.ts`.
 * @param evidence - Optional scan coverage; annotates when `completed < attempted`
 * @param spfPartlyRead - The SPF check completed but could not look up an include, redirect or host
 * @returns SVG string
 */
export function gradeBadge(grade: string | null, evidence?: BadgeEvidence, spfPartlyRead = false): string {
	if (grade === null) {
		return renderBadge('DNS Security', 'unknown', ERROR_COLOR);
	}
	const color = GRADE_COLORS[grade] ?? ERROR_COLOR;

	// `attempted > 0` guards the degenerate zero-check scan, which would otherwise
	// render "0 of 0 checks measured" as though coverage were the story. Mirrors the
	// same guard format-report.ts applies before its own coverage line.
	const reasons: string[] = [];
	if (evidence !== undefined && evidence.attempted > 0 && evidence.completed < evidence.attempted) {
		reasons.push(`${evidence.completed} of ${evidence.attempted} checks measured`);
	}
	if (spfPartlyRead) reasons.push('SPF was only partly read');
	if (reasons.length === 0) return renderBadge('DNS Security', grade, color);

	return renderBadge('DNS Security', `${grade} partial`, color, `DNS Security: ${grade} — ${reasons.join(', ')}`);
}

/**
 * Generate an SVG error badge.
 *
 * @returns SVG string with "error" as the value
 */
export function errorBadge(): string {
	return renderBadge('DNS Security', 'error', ERROR_COLOR);
}
