// Audit test: the GLOBAL_DAILY_TOOL_LIMIT env override must stay WIRED.
//
// Background (2026-07-08 audit finding): parseGlobalDailyLimit() existed and
// was unit-tested, but no runtime call site used it — the global daily cap was
// un-overridable without a deploy. This audit greps the source so the knob
// can't silently regress to dead code again.

import { describe, it, expect } from 'vitest';

const sources = import.meta.glob(['../../src/index.ts', '../../src/mcp/http-request.ts', '../../src/mcp/execute.ts'], {
	query: '?raw',
	import: 'default',
	eager: true,
}) as Record<string, string>;

function source(suffix: string): string {
	const key = Object.keys(sources).find((k) => k.endsWith(suffix));
	if (!key) throw new Error(`source not globbed: ${suffix}`);
	return sources[key];
}

describe('GLOBAL_DAILY_TOOL_LIMIT env override wiring', () => {
	it('the HTTP options builder and badge route both parse the env override', () => {
		// The request-context tests also exercise both HTTP transports with a non-default cap.
		const http = source('src/mcp/http-request.ts');
		expect(http).toContain('globalDailyLimit: parseGlobalDailyLimit(c.env.GLOBAL_DAILY_TOOL_LIMIT)');
		const idx = source('src/index.ts');
		expect(idx).toMatch(/checkGlobalDailyLimit\(\s*parseGlobalDailyLimit\(c\.env\.GLOBAL_DAILY_TOOL_LIMIT\),/);
		expect(idx).not.toMatch(/checkGlobalDailyLimit\(\s*GLOBAL_DAILY_TOOL_LIMIT/);
	});

	it('execute.ts honors options.globalDailyLimit with the constant as fallback', () => {
		const exec = source('src/mcp/execute.ts');
		expect(exec).toContain('options.globalDailyLimit ?? GLOBAL_DAILY_TOOL_LIMIT');
	});
});
