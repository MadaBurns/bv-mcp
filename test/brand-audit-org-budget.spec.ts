// SPDX-License-Identifier: BUSL-1.1

/** The monthly brand-audit budget counts against the organisation when one is set, never the single employee. */
import { describe, expect, it } from 'vitest';

async function budgetKeyFor(principals: { principalId: string; quotaPrincipalId?: string }): Promise<string[]> {
	const { TOOL_REGISTRY } = await import('../src/handlers/tool-registry');
	const keys: string[] = [];
	const rateLimitKv = {
		get: async (key: string) => {
			keys.push(key);
			throw new Error('stop after the budget key is known');
		},
	} as unknown as KVNamespace;
	// `then` must stay undefined, or awaiting the stub never settles.
	const unused: object = new Proxy({}, { get: (_target, key) => (key === 'then' ? undefined : () => unused) });
	await TOOL_REGISTRY.brand_audit_batch_start
		.execute('', { domains: ['example.com'] }, { ...principals, authTier: 'enterprise', rateLimitKv, brandAuditDb: unused, brandAuditQueue: unused } as never)
		.catch(() => undefined);
	return keys.filter((key) => key.startsWith('brand_audit:'));
}

describe('monthly brand-audit budget principal', () => {
	it('uses the organisation principal when present', async () => {
		expect(await budgetKeyFor({ principalId: 'employee', quotaPrincipalId: 'organisation' })).toEqual([expect.stringMatching(/^brand_audit:organisation:/)]);
	});

	it('uses the caller principal otherwise', async () => {
		expect(await budgetKeyFor({ principalId: 'employee' })).toEqual([expect.stringMatching(/^brand_audit:employee:/)]);
	});
});
