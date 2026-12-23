// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it, vi } from 'vitest';

import {
	REQUIRED_BRAND_AUDIT_WATCH_COLUMNS,
	assertRequiredBrandAuditColumns,
	resolveBrandAuditDatabase,
	runBrandAuditSchemaPreflight,
} from '../../scripts/brand-audit-schema-preflight.mjs';

const CONFIG = JSON.stringify({
	d1_databases: [{ binding: 'BRAND_AUDIT_DB', database_name: 'brand-audit-prod', database_id: 'db-id' }],
});

describe('brand-audit remote schema preflight', () => {
	it('uses the exact BRAND_AUDIT_DB deployment binding and a read-only remote query', () => {
		const spawnSync = vi.fn((_command: string, _args: string[]) => ({
			status: 0,
			stdout: JSON.stringify([
				{
					success: true,
					results: REQUIRED_BRAND_AUDIT_WATCH_COLUMNS.map((name) => ({ name })),
				},
			]),
			stderr: '',
		}));

		expect(
			runBrandAuditSchemaPreflight('wrangler.production.jsonc', {
				readFileSync: () => CONFIG,
				spawnSync,
				wranglerCliPath: '/safe/wrangler-cli.js',
			}),
		).toEqual({ database: 'brand-audit-prod' });
		const [, args] = spawnSync.mock.calls[0];
		expect(args).toContain('d1');
		expect(args).toContain('execute');
		expect(args).toContain('--remote');
		expect(args).toContain('--json');
		expect(args.join(' ')).toContain("pragma_table_info('brand_audit_watches')");
		expect(args).not.toContain('--file');
	});

	it('names the migration to apply when only the quota columns are absent', () => {
		const present = [{ name: 'last_classification_result_json' }, { name: 'pending_webhook_json' }];
		expect(() => assertRequiredBrandAuditColumns(JSON.stringify([{ success: true, results: present }]))).toThrow(
			/quota_principal_id, quota_tier, quota_resume_at\. Apply scripts\/brand-audit\/sql\/0002_watch_quota_identity\.sql before/,
		);
	});

	it('fails closed when any required column is absent', () => {
		expect(() =>
			assertRequiredBrandAuditColumns(JSON.stringify([{ success: true, results: [{ name: 'last_classification_result_json' }] }])),
		).toThrow(/pending_webhook_json/);
	});

	it('fails closed when the deployment config omits the binding', () => {
		expect(() => resolveBrandAuditDatabase({ d1_databases: [] })).toThrow(/BRAND_AUDIT_DB/);
	});

	it('fails closed on a Wrangler query error or invalid output', () => {
		expect(() => assertRequiredBrandAuditColumns('not-json')).toThrow(/invalid JSON/);
		expect(() => assertRequiredBrandAuditColumns(JSON.stringify([{ success: false, results: [] }]))).toThrow(/query failed/);
	});
});
