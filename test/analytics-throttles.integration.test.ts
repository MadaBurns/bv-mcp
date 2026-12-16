// SPDX-License-Identifier: BUSL-1.1

import { env } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import {
	queryAnonGatedRefusalsByCountry,
	queryRateLimitHits,
	queryRateLimitSurge,
	queryTierRateLimits,
} from '../src/lib/analytics-queries';

// Exercise the generated filters against actual SQLite in the local Workers pool.
// Only replace AE's time expression. No state, real requests or external dataset.
const samples = `WITH fixture(index1,blob1,blob2,blob3,blob4,double1,_sample_interval) AS (VALUES
	('rate_limit','gated_tool','brand_audit_status','ZZ','anon',0,20),
	('rate_limit','daily_tool','brand_audit_status','ZZ','anon',0,31),
	('rate_limit','daily_tool','brand_audit_get_report','ZZ','anon',0,32),
	('rate_limit','daily_tool','discover_brand_domains_status','ZZ','anon',0,33),
	('rate_limit','daily_tool','discover_brand_domains_findings','ZZ','anon',0,34),
	('rate_limit','daily_tool','brand_audit_status','ZZ','agent',0,35),
	('rate_limit','daily_tool','brand_audit_get_report','ZZ','agent',0,36),
	('rate_limit','daily_tool','brand_audit_status','ZZ','anon',5,1),
	('rate_limit','minute','n/a','ZZ','anon',50,2),
	('rate_limit','daily_tool','check_spf','ZZ','anon',0,3),
	('rate_limit','daily_tool','brand_audit_status','ZZ','',0,4),
	('rate_limit','daily_tool','brand_audit_status','ZZ','developer',500,5),
	('rate_limit','daily_tool','__all_tools__','ZZ','agent',2000,6),
	('rate_limit','daily_tool','discover_brand_domains_findings','ZZ','agent',0,7),
	('rate_limit','daily_tool','brand_audit_get_report','ZZ','free',0,8)
)`;

async function rows(sql: string) {
	const db = (env as unknown as { BRAND_AUDIT_DB: D1Database }).BRAND_AUDIT_DB;
	const query = sql.replace(/timestamp > NOW\(\) - INTERVAL '\d+' (?:DAY|HOUR|MINUTE)/, '1=1');
	return (await db.prepare(samples + ' ' + query).all<Record<string, string | number>>()).results;
}

describe('Throttle history', () => {
	it('excludes only known zero-allowance denials, preserving weighted volume and ambiguous legacy rows', async () => {
		expect(await rows(queryRateLimitSurge('15', 'fixture'))).toEqual([{ total_hits: 36 }]);
		for (const query of [queryRateLimitHits('1', 'fixture'), queryTierRateLimits('1', undefined, 'fixture')]) {
			const counts = await rows(query);
			expect(counts.reduce((sum, row) => sum + Number(row.hit_count), 0)).toBe(36);
		}
		expect(await rows(queryTierRateLimits('1', 'agent', 'fixture'))).toMatchObject([
			{ tool_name: 'discover_brand_domains_findings', hit_count: 7 },
			{ tool_name: '__all_tools__', hit_count: 6 },
		]);
		expect(await rows(queryTierRateLimits('1', 'free', 'fixture'))).toMatchObject([{ tool_name: 'brand_audit_get_report', hit_count: 8 }]);
		expect(await rows(queryAnonGatedRefusalsByCountry('24', 'fixture'))).toEqual([{ country: 'ZZ', refusals: 20, tools: 1 }]);
	});
});
