// SPDX-License-Identifier: BUSL-1.1

import type { ToolName } from '../schemas/tool-definitions';

export type ToolProfile = 'full' | 'core';

// Discovery preference only. Never use this in place of call-time authorization.
export function resolveToolProfile(value?: string): ToolProfile {
	return value === 'core' ? 'core' : 'full';
}

// One domain: inspect, explain, plan remediation, then verify. Keep registry order.
export const CORE_TOOLS: ReadonlySet<string> = new Set([
	'get_access_context',
	'scan_domain',
	'compare_baseline',
	'explain_finding',
	'generate',
	'validate_fix',
	'check_mx',
	'check_spf',
	'check_dkim',
	'check_dmarc',
	'check_dnssec',
	'check_ssl',
] satisfies ToolName[]);

// A connector can show the same tools to signed-in and anonymous callers.
export const CHECK_GUIDANCE =
	'For a walkthrough, offer to check SPF or DMARC and ask for the domain before running a check. ' +
	'SPF fail means the sender is unauthorized for the checked identity. The receiver decides whether to reject mail. ' +
	'Use force_refresh to bypass the cache when requested. Only anonymous callers have a daily free refresh limit. ' +
	'Do not infer account tier or quota use from tool availability or a successful check.';

export const CORE_INSTRUCTIONS =
	'Use get_access_context to check access. Start with scan_domain for a full audit or a check_* tool for one control. ' +
	'Use compare_baseline for policy compliance, explain_finding for impact and remediation, and generate to draft records or plans. ' +
	'Changes are never applied by these tools. After a change, use validate_fix to recheck it. ' +
	'The core profile limits discovery. Reconnect to /mcp without tool_profile=core for specialist checks, multi-domain jobs and monitoring. ' +
	CHECK_GUIDANCE;
