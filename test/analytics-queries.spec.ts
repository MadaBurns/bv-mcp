import { describe, it, expect, vi } from 'vitest';
import { createAnalyticsClient } from '../src/lib/analytics';
import { QUEUE_FAILURE_CAUSES } from '../src/lib/queue-failure-causes';
import {
	queryDailyActiveUsers,
	queryToolPopularity,
	queryErrorRate,
	queryLatencyPercentiles,
	queryClientBreakdown,
	queryGeoDistribution,
	queryRateLimitHits,
	queryAnonGatedRefusalsByCountry,
	queryTierBreakdown,
	queryRecentAnomalies,
	queryRecentAnomaliesByColo,
	queryRateLimitSurge,
	queryTierToolUsage,
	queryTierLatency,
	queryTierErrorRate,
	queryTierCachePerformance,
	queryTierRateLimits,
	queryTierSessions,
	queryTierDailyTrend,
	queryTierTopTools,
	queryKeyUsage,
	queryTierDigest,
	queryBindingDegradation,
	queryDelegationProbeCalls,
	queryQueueFailures,
	queryTailExceptions,
	queryToolOutcomeReasons,
} from '../src/lib/analytics-queries';

describe('analytics query builders', () => {
	it('queryDailyActiveUsers returns valid SQL referencing the AE dataset (not the binding name)', () => {
		const sql = queryDailyActiveUsers('1');
		// AE queries by DATASET name; the binding name MCP_ANALYTICS returns 0 rows.
		expect(sql).toContain('FROM bv_dns_security_mcp');
		expect(sql).not.toContain('MCP_ANALYTICS');
		expect(sql).toContain('blob9'); // session hash
		expect(sql).toContain('SUM(_sample_interval)');
		expect(sql).toContain("INTERVAL '1' DAY");
	});

	it('queryToolPopularity accepts custom interval', () => {
		const sql = queryToolPopularity('7');
		expect(sql).toContain("INTERVAL '7' DAY");
		expect(sql).toContain("index1 = 'tool_call'");
	});

	it('queryErrorRate returns rate calculation', () => {
		const sql = queryErrorRate('1');
		expect(sql).toContain("blob3 = 'error'");
		expect(sql).toContain('tool_call');
	});

	it('queryErrorRate splits input-validation vs real errors', () => {
		const sql = queryErrorRate('1');
		// input_errors = errored WITH no domain dispatched (blob4='none' → pre-dispatch rejection)
		expect(sql).toContain('input_errors');
		expect(sql).toContain("blob4 = 'none'");
		// real_errors / real_error_pct = the tool actually ran and errored (blob4!='none')
		expect(sql).toContain('real_errors');
		expect(sql).toContain('real_error_pct');
		expect(sql).toContain("blob4 != 'none'");
		expect(sql).toContain('error_pct'); // back-compat column retained
	});

	it('queryLatencyPercentiles uses quantile function', () => {
		const sql = queryLatencyPercentiles('1');
		expect(sql).toMatch(/quantile/i);
	});

	it('queryClientBreakdown groups by blob7', () => {
		const sql = queryClientBreakdown('1');
		expect(sql).toContain('blob7'); // client type
	});

	it('queryGeoDistribution groups by blob6', () => {
		const sql = queryGeoDistribution('1');
		expect(sql).toContain('blob6'); // country
	});

	it('separates policy refusals from 429 reporting without losing the abuse-watch signal', () => {
		for (const sql of [queryRateLimitHits('1'), queryRateLimitSurge('15'), queryTierRateLimits('1'), queryTierRateLimits('1', 'developer')]) {
			expect(sql).toContain("blob1 != 'gated_tool'");
		}
		const watch = queryAnonGatedRefusalsByCountry('24');
		expect(watch).toContain("blob1 = 'gated_tool'");
		expect(watch).not.toContain("blob1 != 'gated_tool'");
	});

	it('queryRateLimitHits filters rate_limit index', () => {
		const sql = queryRateLimitHits('1');
		expect(sql).toContain("index1 = 'rate_limit'");
	});

	it('sanitizes interval parameter to prevent injection', () => {
		const sql = queryDailyActiveUsers("1'; DROP TABLE --");
		expect(sql).toContain("INTERVAL '1' DAY");
		expect(sql).not.toContain('DROP');
	});

	it('queryTierBreakdown reads blob8 from mcp_request events', () => {
		const sql = queryTierBreakdown('7');
		expect(sql).toContain("index1 = 'mcp_request'");
		expect(sql).toContain('blob8 AS tier');
		expect(sql).toContain("INTERVAL '7' DAY");
		expect(sql).toContain('SUM(_sample_interval)');
	});

	it('queryRecentAnomalies returns error rate and p95 for tool_call events', () => {
		const sql = queryRecentAnomalies('15');
		expect(sql).toContain("index1 = 'tool_call'");
		expect(sql).toContain("blob3 = 'error'");
		expect(sql).toContain('error_pct');
		expect(sql).toContain('p95_ms');
		expect(sql).toContain("INTERVAL '15' MINUTE");
		// Divide-by-zero guard. NOT GREATEST() — AE's SQL API rejects it with a 422
		// ("unknown function call: GREATEST"), which is what had every alert dead.
		// See analytics-queries-ae-dialect.spec.ts for the measured dialect limits.
		expect(sql).toContain('if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1)');
	});

	it('queryRecentAnomalies sanitizes minutes parameter', () => {
		const sql = queryRecentAnomalies("10'; DROP TABLE --");
		expect(sql).toContain("INTERVAL '10' MINUTE");
		expect(sql).not.toContain('DROP');
	});

	it('queryRecentAnomalies stays unchanged (no colo grouping leaks into the global aggregate query)', () => {
		// Append-only guard: the global anomaly query must NOT start grouping by colo —
		// it remains the global p95/error-rate aggregate. Per-colo lives in its own variant.
		const sql = queryRecentAnomalies('15');
		expect(sql).not.toContain('blob11');
		expect(sql).not.toMatch(/GROUP BY\s+colo/);
	});

	it('queryRecentAnomaliesByColo groups error rate + p95 by edge colo (blob11)', () => {
		const sql = queryRecentAnomaliesByColo('15');
		expect(sql).toContain("index1 = 'tool_call'");
		expect(sql).toContain('blob11 AS colo');
		expect(sql).toContain("blob11 != 'unknown'");
		expect(sql).toContain('GROUP BY colo');
		expect(sql).toContain('error_pct');
		expect(sql).toContain('p95_ms');
		expect(sql).toContain("INTERVAL '15' MINUTE");
		// Divide-by-zero guard. NOT GREATEST() — AE's SQL API rejects it with a 422
		// ("unknown function call: GREATEST"), which is what had every alert dead.
		// See analytics-queries-ae-dialect.spec.ts for the measured dialect limits.
		expect(sql).toContain('if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1)');
	});

	it('queryRecentAnomaliesByColo sanitizes minutes parameter', () => {
		const sql = queryRecentAnomaliesByColo("10'; DROP TABLE --");
		expect(sql).toContain("INTERVAL '10' MINUTE");
		expect(sql).not.toContain('DROP');
	});

	it('queryRateLimitSurge returns total hits for rate_limit events', () => {
		const sql = queryRateLimitSurge('15');
		expect(sql).toContain("index1 = 'rate_limit'");
		expect(sql).toContain('total_hits');
		expect(sql).toContain("INTERVAL '15' MINUTE");
	});

	it('queryRateLimitSurge sanitizes minutes parameter', () => {
		const sql = queryRateLimitSurge('abc');
		expect(sql).toContain("INTERVAL '1' MINUTE");
	});

	it('queryToolOutcomeReasons groups fixed terminal reasons with completion counters', () => {
		const sql = queryToolOutcomeReasons('15');
		expect(sql).toContain('blob16 AS outcome_reason');
		expect(sql).toContain('double3 * _sample_interval');
		expect(sql).toContain('double4 * _sample_interval');
		expect(sql).toContain("blob16 != 'completed'");
		expect(sql).toContain('GROUP BY outcome_reason');
		expect(sql).toContain("INTERVAL '15' MINUTE");
	});

	it('queryBindingDegradation counts present-binding degradation events, excluding kv_fallback', () => {
		const sql = queryBindingDegradation('15');
		expect(sql).toContain("index1 = 'degradation'");
		expect(sql).toContain("blob1 != 'kv_fallback'");
		expect(sql).toContain('blob2 AS component');
		expect(sql).toContain('blob1 AS degradation_type');
		expect(sql).toContain('event_count');
		expect(sql).toContain("INTERVAL '15' MINUTE");
	});

	it('queryDelegationProbeCalls counts the recorded calls of the delegation route, not tool calls', () => {
		const sql = queryDelegationProbeCalls('15');
		expect(sql).toContain("index1 = 'binding_call'");
		expect(sql).toContain("blob1 = 'infra_probe_delegation'");
		expect(sql).toContain('SUM(_sample_interval) AS probe_calls');
		expect(sql).not.toContain('tool_call');
		expect(sql).toContain("INTERVAL '15' MINUTE");
	});

	it('queryBindingDegradation does NOT exclude cost_ceiling_degraded — it reaches the cron alert (R9)', () => {
		const sql = queryBindingDegradation('15');
		// The ONLY excluded degradationType is the session-store kv_fallback noise.
		// The cost-ceiling guardrail must NOT be dropped (the whole point of using a
		// distinct degradationType instead of riding on kv_fallback).
		expect(sql).toContain("blob1 != 'kv_fallback'");
		expect(sql).not.toContain("blob1 != 'cost_ceiling_degraded'");
		expect(sql).not.toContain("blob1 = 'kv_fallback'");

		// Simulate the WHERE clause's degradationType predicate against synthetic rows
		// (blob1 = degradationType). The query keys on degradationType (blob1), not
		// component (blob2) — so a cost_ceiling_degraded row survives while kv_fallback
		// is dropped. This is the exact path scheduled.ts sums into totalDegradations.
		const rows = [
			{ blob1: 'kv_fallback', blob2: 'session_store' },
			{ blob1: 'cost_ceiling_degraded', blob2: 'global_cost_ceiling' },
			{ blob1: 'binding_5xx', blob2: 'recon' },
		];
		const kept = rows.filter((r) => r.blob1 !== 'kv_fallback');
		expect(kept.map((r) => r.blob1)).toContain('cost_ceiling_degraded');
		expect(kept.map((r) => r.blob1)).not.toContain('kv_fallback');
		// The cost-ceiling row is counted (it would contribute to totalDegradations).
		expect(kept.some((r) => r.blob1 === 'cost_ceiling_degraded' && r.blob2 === 'global_cost_ceiling')).toBe(true);
	});

	it('queryBindingDegradation excludes the benign shard_below_benchmark_floor warm-up signal (T10)', () => {
		// With PROFILE_ACCUMULATOR_SHARDING='profile' a cold shard emits this once per warm-up read;
		// the alert threshold is 1, so counting it pages "Service-binding degradation" for a
		// documented, expected state. Same blob1 (degradationType) exclusion shape as the others.
		const sql = queryBindingDegradation('15');
		expect(sql).toContain("blob1 != 'shard_below_benchmark_floor'");
		// ...without dropping the genuine binding-failure members.
		expect(sql).not.toContain("blob1 != 'binding_5xx'");
		expect(sql).not.toContain("blob1 != 'cost_ceiling_degraded'");
	});

	it('queryBindingDegradation excludes binding_route_absent (recon 404 on /osint/check) but still counts a real binding_5xx (SQ-514)', () => {
		// A recon 404 is the standing "bv2-recon does not serve /osint/check yet" condition: recorded in AE
		// (queryable) but must not page. A 5xx / timeout / unavailable is a genuine outage and must still alert.
		const sql = queryBindingDegradation('15');
		expect(sql).toContain("blob1 != 'binding_route_absent'");
		expect(sql).not.toContain("blob1 != 'binding_5xx'");
		expect(sql).not.toContain("blob1 != 'binding_timeout'");
		expect(sql).not.toContain("blob1 != 'binding_unavailable'");
	});

	it('queryRecentAnomalies splits input vs real errors on the outcome reason (blob16), not on blob4=none (T10)', () => {
		// blob4 is the domain fingerprint: it is 'none' for EVERY tool without a required domain
		// (batch_scan, scan_buckets_*, osint_*, brand_audit_*), so keying "no tool ran" on it counted
		// real failures of those tools as input errors and kept them out of real_error_count.
		const sql = queryRecentAnomalies('15');
		expect(sql).toContain("blob3 = 'error' AND blob16 = 'input_error'");
		expect(sql).toContain("blob3 = 'error' AND blob16 != 'input_error'");
		expect(sql).not.toContain("blob4 = 'none'");
		expect(sql).not.toContain("blob4 != 'none'");
		expect(sql).toContain('input_error_count');
		expect(sql).toContain('real_error_count');
		expect(sql).toContain('real_error_pct');
	});

	it('queryBindingDegradation sanitizes minutes parameter', () => {
		const sql = queryBindingDegradation("10'; DROP TABLE --");
		expect(sql).toContain("INTERVAL '10' MINUTE");
		expect(sql).not.toContain('DROP TABLE');
	});

	it('queryQueueFailures aggregates queue_batch errors + failure counts per handler', () => {
		const sql = queryQueueFailures('15');
		expect(sql).toContain("index1 = 'queue_batch'");
		expect(sql).toContain('blob1 AS handler');
		expect(sql).toContain('error_batch_count');
		expect(sql).toContain('failure_count');
		// double2 carries the per-batch failure count.
		expect(sql).toContain('double2');
		// Only surface handlers that actually saw a failure.
		expect(sql).toContain('HAVING error_batch_count > 0 OR failure_count > 0');
		expect(sql).toContain("INTERVAL '15' MINUTE");
	});

	it('queryQueueFailures reads each cause from the position that the writer uses', () => {
		const sql = queryQueueFailures('15');
		const writeDataPoint = vi.fn<(point: { doubles?: number[] }) => void>();
		const failureCauses = Object.fromEntries(QUEUE_FAILURE_CAUSES.map((cause, i) => [cause, i + 1]));
		createAnalyticsClient({ writeDataPoint }).emitQueueBatchEvent({
			handler: 'brand-audit-queue',
			outcome: 'ok',
			durationMs: 1,
			messageCount: 1,
			failureCount: 1,
			failureCauses,
		});
		const doubles = writeDataPoint.mock.calls[0]![0].doubles!;
		// Analytics Engine takes at most 20 numbers a row and drops the rest.
		expect(doubles.length).toBeLessThanOrEqual(20);
		for (const [i, cause] of QUEUE_FAILURE_CAUSES.entries()) {
			const position = Number(new RegExp(`SUM\\(double(\\d+) \\* _sample_interval\\) AS cause_${cause}\\b`).exec(sql)?.[1]);
			expect(doubles[position - 1], cause).toBe(i + 1);
		}
	});

	it('queryQueueFailures sanitizes minutes parameter', () => {
		const sql = queryQueueFailures("10'; DROP TABLE --");
		expect(sql).toContain("INTERVAL '10' MINUTE");
		expect(sql).not.toContain('DROP TABLE');
	});

	it('queryTailExceptions counts fatal Worker exceptions exported by the tail consumer', () => {
		const sql = queryTailExceptions('15');
		expect(sql).toContain("index1 = 'tail'");
		// The tail emitter writes blob1=colo, blob2=outcome (emitTailAggregate in
		// analytics.ts); a fatal invocation lands in an outcome='exception' bucket
		// whose double1 carries the invocation count. Multiply by _sample_interval
		// for AE sampling correctness (same pattern as queryQueueFailures).
		expect(sql).toContain("blob2 = 'exception'");
		expect(sql).not.toContain("blob1 = 'exception'");
		expect(sql).toContain('SUM(double1 * _sample_interval) AS exception_count');
		expect(sql).toContain("INTERVAL '15' MINUTE");
	});
});

describe('per-tier analytics query builders', () => {
	it('queryTierToolUsage groups by tier when no tier specified', () => {
		const sql = queryTierToolUsage('7');
		expect(sql).toContain("index1 = 'tool_call'");
		expect(sql).toContain('blob7 AS tier');
		expect(sql).toContain("INTERVAL '7' DAY");
		expect(sql).not.toContain("blob7 = '");
	});

	it('queryTierToolUsage filters by tier when specified', () => {
		const sql = queryTierToolUsage('7', 'developer');
		expect(sql).toContain("blob7 = 'developer'");
		expect(sql).not.toContain('blob7 AS tier');
	});

	it('queryTierToolUsage sanitizes tier parameter', () => {
		const sql = queryTierToolUsage('7', "developer'; DROP TABLE --");
		expect(sql).not.toContain('DROP');
		expect(sql).not.toContain('TABLE');
	});

	it('queryTierLatency includes percentile functions', () => {
		const sql = queryTierLatency('7');
		expect(sql).toMatch(/quantile/i);
		expect(sql).toContain('p50_ms');
		expect(sql).toContain('p95_ms');
	});

	it('queryTierErrorRate calculates error percentage', () => {
		const sql = queryTierErrorRate('7');
		expect(sql).toContain("blob3 = 'error'");
		expect(sql).toContain('error_pct');
		// Divide-by-zero guard. NOT GREATEST() — AE's SQL API rejects it with a 422
		// ("unknown function call: GREATEST"), which is what had every alert dead.
		// See analytics-queries-ae-dialect.spec.ts for the measured dialect limits.
		expect(sql).toContain('if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1)');
	});

	it('queryTierErrorRate splits input-validation vs real errors', () => {
		const sql = queryTierErrorRate('7');
		expect(sql).toContain('input_errors');
		expect(sql).toContain('real_errors');
		expect(sql).toContain('real_error_pct');
		expect(sql).toContain("blob4 != 'none'");
	});

	it('queryTierCachePerformance groups by cache status', () => {
		const sql = queryTierCachePerformance('7');
		expect(sql).toContain('cache_status');
		expect(sql).toContain('call_count');
	});

	it('queryTierRateLimits reads rate_limit events', () => {
		const sql = queryTierRateLimits('7');
		expect(sql).toContain("index1 = 'rate_limit'");
	});

	it('queryTierSessions reads session events', () => {
		const sql = queryTierSessions('7');
		expect(sql).toContain("index1 = 'session'");
	});

	it('queryTierDailyTrend groups by date', () => {
		const sql = queryTierDailyTrend('7');
		expect(sql).toContain('toStartOfDay');
		expect(sql).toContain('day');
	});

	it('queryTierTopTools groups by tier and tool', () => {
		const sql = queryTierTopTools('24');
		expect(sql).toContain('blob7 AS tier');
		expect(sql).toContain('blob1 AS tool_name');
		expect(sql).toContain("INTERVAL '24' HOUR");
	});

	it('queryKeyUsage groups by key hash prefix', () => {
		const sql = queryKeyUsage('7');
		expect(sql).toContain('blob9 AS key_hash');
		expect(sql).toContain("index1 = 'tool_call'");
	});

	it('queryKeyUsage filters by specific key hash', () => {
		const sql = queryKeyUsage('7', 'abc123');
		expect(sql).toContain("blob9 = 'abc123'");
	});

	it('queryTierDigest returns per-tier summary', () => {
		const sql = queryTierDigest('24');
		expect(sql).toContain("SUM(if(blob8 = 'stale', _sample_interval, 0)) AS cache_stale");
		expect(sql).toContain('blob7 AS tier');
		expect(sql).toContain('total_calls');
		expect(sql).toContain('error_pct');
		expect(sql).toContain("INTERVAL '24' HOUR");
	});

	it('tier queries sanitize days parameter', () => {
		const sql = queryTierToolUsage("1'; DROP TABLE --");
		expect(sql).toContain("INTERVAL '1' DAY");
		expect(sql).not.toContain('DROP');
	});
});

describe('health builders', () => {
	it('queryHealthCounts weights by _sample_interval, uses the pre-execution reason list and no unsupported syntax', async () => {
		const { queryHealthCounts, PRE_EXECUTION_HTTP_REASONS } = await import('../src/lib/analytics-queries');
		const sql = queryHealthCounts('30');
		expect(sql).toContain("INTERVAL '30' DAY");
		expect(sql).not.toMatch(/CASE\s+WHEN|GREATEST|COUNT\(\*\)/i);
		expect(sql).not.toMatch(/\bCOUNT\(/i);
		for (const reason of PRE_EXECUTION_HTTP_REASONS) expect(sql).toContain(`'${reason}'`);
		expect(sql).toContain("blob13 = 'tool_error'");
		expect(sql).toContain("blob1 IN ('GET', 'DELETE')");
		// tool_call rows are also written by the internal door and tenant scans: never part of this query.
		expect(sql).not.toContain("'tool_call'");
		expect(sql).toContain('double1 >= 500');
		// Client type: mcp_request blob7, mcp_http_error blob2; one GROUP BY serves both.
		expect(sql).toContain("if(index1 = 'mcp_request', blob7, blob2) AS client");
		expect(sql).toContain('GROUP BY client');
		// Never count from before the series began.
		expect(sql).toContain("timestamp >= toDateTime('2026-12-14 04:00:00')");
	});

	it('queryHealthTopErrorReasons groups mcp_http_error by reason, top five', async () => {
		const { queryHealthTopErrorReasons } = await import('../src/lib/analytics-queries');
		const sql = queryHealthTopErrorReasons('7');
		expect(sql).toContain("index1 = 'mcp_http_error'");
		expect(sql).toContain('blob2 AS client');
		expect(sql).toContain('GROUP BY client, reason');
		expect(sql).toContain('ORDER BY error_count DESC');
		expect(sql).toContain("timestamp >= toDateTime('2026-12-14 04:00:00')");
	});

	it('buildHealthWindow converts string counts with Number()', async () => {
		const { buildHealthWindow } = await import('../src/lib/analytics-queries');
		const w = buildHealthWindow(7, [{ client: 'unknown', executed: '90', pre_execution: '10', http_errors: '10' }], [], Date.parse('2027-03-01T00:00:00Z'));
		expect(w).toMatchObject({ requests: 100, requestErrors: 10, requestErrorPct: 10, partial: false, since: null });
		expect(w.directory).toMatchObject({ requests: 0, requestErrorPct: 0, band: 'healthy' });
	});
});
