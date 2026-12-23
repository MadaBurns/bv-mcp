// SPDX-License-Identifier: BUSL-1.1

import { PER_DOMAIN_QUOTA_TOOLS, PORTFOLIO_LEAD_BUDGET } from '../lib/config';
import { TOOL_SCHEMA_MAP } from '../schemas/tool-args';

/**
 * How many requests one `tools/call` counts as on an authenticated key's daily counters: one per listed
 * domain for the tools in PER_DOMAIN_QUOTA_TOOLS, one for everything else. A `brand` portfolio call counts
 * as the most domains it can scan. The arguments are checked against the tool's own schema, so a call that
 * dispatch will refuse (too many domains, a missing key) scans nothing and still counts as one.
 */
export function dailyQuotaUnits(toolName: string, rawArgs: unknown): number {
	if (!PER_DOMAIN_QUOTA_TOOLS.has(toolName)) return 1;
	const parsed = TOOL_SCHEMA_MAP[toolName].safeParse(rawArgs ?? {});
	if (!parsed.success) return 1;
	const { domains } = parsed.data as { domains?: string[] };
	return domains ? domains.length : PORTFOLIO_LEAD_BUDGET;
}
