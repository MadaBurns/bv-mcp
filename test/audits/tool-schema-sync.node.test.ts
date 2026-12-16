// SPDX-License-Identifier: BUSL-1.1

import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';

// Simulate an incomplete edit in a separate process, before the catalog is built.
function check(mode: 'hook' | 'ci', dropSchema: boolean) {
	const source = `
		import { TOOL_SCHEMA_MAP } from './src/schemas/tool-args.ts';
		${dropSchema ? 'delete TOOL_SCHEMA_MAP.check_spf;' : ''}
		${mode === 'hook' ? "process.argv.push('--hook');" : ''}
		await import('./scripts/check-tool-schema-sync.ts');
	`;
	return spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', source], { encoding: 'utf8' });
}

describe('tool schema parity checker', () => {
	it('names a missing schema and blocks the commit through the hook response', () => {
		const result = check('hook', true);
		expect(result.status).toBe(0);
		expect(JSON.parse(result.stdout)).toEqual({ continue: false, stopReason: expect.stringContaining('check_spf') });
	});

	it('fails CI with the missing tool name', () => {
		const result = check('ci', true);
		expect(result.status).toBe(1);
		expect(result.stderr).toContain('check_spf');
	});

	it('leaves hook output empty for a complete catalog', () => {
		const result = check('hook', false);
		expect(result.status).toBe(0);
		expect(result.stdout).toBe('');
	});
});
