// SPDX-License-Identifier: BUSL-1.1

/**
 * Cloudflare Analytics Engine helpers.
 *
 * All emits are fail-open: write errors are logged and ignored so MCP flows
 * are never blocked by telemetry issues.
 *
 * Schema: Each event type uses a distinct index1 value. See the analytics
 * observability plan for the full blob/double positional schema.
 */

import { QUEUE_FAILURE_CAUSES, type QueueFailureCauseCounts } from './queue-failure-causes';
import { logError } from './log';
import type { McpClientType } from './client-detection';

/** Minimal shape used by Cloudflare Analytics Engine dataset bindings. */
interface AnalyticsDatasetLike {
	writeDataPoint: (point: { indexes?: string[]; blobs?: string[]; doubles?: number[] }) => void;
}

/** Enriched context dimensions threaded from the request handler. */
export interface AnalyticsContext {
	country?: string;
	clientType?: McpClientType;
	authTier?: string;
	sessionHash?: string;
	/** Truncated SHA-256 hash of the API key (first 16 chars). Enables per-customer analytics. */
	keyHash?: string;
	/**
	 * FNV-1a hash of the cf-connecting-ip (`i_` prefix). Lossy by design — groups equal IPs
	 * for analytics queries but is trivially reversible if the IP is already known. We
	 * deliberately accept this property because the alternative (raw IP in telemetry) is
	 * what we want to avoid; a defender investigating a known suspect IP can hash it
	 * client-side and filter, while a leak of the analytics dataset doesn't directly
	 * expose addresses.
	 */
	ipHash?: string;
	/**
	 * Cloudflare edge colo (`request.cf.colo`, e.g. `AKL`, `SYD`) the request landed
	 * on. Captured at the Worker entry point so per-datacenter p95/error-rate can be
	 * isolated — a single-colo regression otherwise averages out across the global
	 * aggregate and never trips ALERT_P95_THRESHOLD. Undefined in tests/local →
	 * stored as `'unknown'`. Appended as the trailing blob on `mcp_request` and
	 * `tool_call` (append-only — never reorder existing positions).
	 */
	colo?: string;
	/** Geo enrichment for AE aggregate dashboards (append-only blobs on tool_call). */
	region?: string;
	city?: string;
	asn?: number;
}

/** Privacy-safe terminal reason for a tool call. Append-only on tool_call blob16. */
export type ToolOutcomeReason =
	| 'completed'
	| 'input_error'
	| 'upstream_timeout'
	| 'scan_timeout'
	| 'batch_budget_exceeded'
	| 'upstream_rate_limited'
	| 'upstream_unavailable'
	| 'client_aborted'
	| 'internal_error';

// The JSON-RPC envelope can succeed even when a tool reports isError.
export type McpRequestOutcome =
	| 'rpc_ok'
	| 'rpc_error'
	| 'notification'
	| 'tool_ok'
	| 'tool_error'
	| 'auth_required'
	| 'forbidden'
	| 'session_missing'
	| 'session_invalid'
	| 'rate_limited'
	| 'invalid_request'
	| 'server_error';

export type McpHttpFailure =
	| 'auth_missing'
	| 'credential_rejected'
	| 'auth_throttled'
	| 'auth_unavailable'
	| 'protocol_unsupported'
	| 'batch_too_large'
	| 'session_unavailable'
	| 'session_missing'
	| 'session_invalid'
	| 'content_type_rejected'
	| 'owner_reconciliation_failed'
	| 'legacy_owner_proof_invalid'
	/** A POST that threw before any request row was written: answered 500, counted in the health total. */
	| 'pre_execution_error';

const HTTP_ERROR_REASONS = new Map<number, string>([
	[400, 'invalid_request'],
	[401, 'auth_required'],
	[403, 'forbidden'],
	[415, 'content_type'],
	[429, 'rate_limited'],
]);

const HTTP_METHODS = new Set([
	// Modern discovery probes can precede a successful handshake fallback.
	'server/discover',
	'initialize',
	'notifications/initialized',
	'ping',
	'tools/list',
	'tools/call',
	'prompts/list',
	'prompts/get',
	'resources/list',
	'resources/read',
	'resources/templates/list',
]);

/** No caller-provided labels in the HTTP series, even for malformed requests. */
export function mcpMethodLabel(body: unknown): string {
	if (Array.isArray(body)) return 'batch';
	const method = (body as { method?: unknown } | undefined)?.method;
	return typeof method === 'string' && HTTP_METHODS.has(method) ? method : 'other';
}

/** One per failed public RPC POST, stream GET or session DELETE. No identifiers, raw headers or payload. */
export function emitMcpHttpError(
	dataset: AnalyticsDatasetLike | undefined,
	method: string,
	client: McpClientType,
	status: number,
	reason?: McpHttpFailure,
	/** Bounded label for a rejected protocol-version header (blob4); set only for `protocol_unsupported`. */
	protocolVersionLabel?: string,
): void {
	if (!dataset || status < 400) return;
	const blobs = [method, client, reason ?? HTTP_ERROR_REASONS.get(status) ?? (status >= 500 ? 'server_error' : 'other')];
	if (protocolVersionLabel) blobs.push(protocolVersionLabel);
	safeWrite(dataset, {
		indexes: ['mcp_http_error'],
		blobs,
		doubles: [status],
	});
}

export interface AnalyticsClient {
	enabled: boolean;
	emitRequestEvent(
		event: {
			method: string;
			status: 'ok' | 'error';
			durationMs: number;
			isAuthenticated: boolean;
			hasJsonRpcError: boolean;
			outcome?: McpRequestOutcome;
			/** JSON-RPC error code (negative per spec); stored as abs() in double2, 0 when absent. */
			jsonRpcErrorCode?: number;
			transport: 'json' | 'sse';
		} & AnalyticsContext,
	): void;
	emitToolEvent(
		event: {
			toolName: string;
			/** `'inconclusive'` = ran cleanly but produced no gradeable measurement (ungraded scan). */
			status: 'pass' | 'fail' | 'error' | 'unknown' | 'inconclusive';
			durationMs: number;
			domain?: string;
			isError: boolean;
			score?: number;
			cacheStatus?: 'hit' | 'miss' | 'stale' | 'n/a';
			/**
			 * blob12 — canonical name of the tool called immediately before this one
			 * in the same MCP session. 'none' = first call; 'unknown' = continuity
			 * unavailable (cross-isolate, no session, etc.). Best-effort; never blocks.
			 */
			priorTool?: string;
			/** Machine-queryable terminal reason; never contains user input or upstream text. */
			outcomeReason?: ToolOutcomeReason;
			/** Optional bounded work-unit counters (double3/double4, append-only). */
			unitsAttempted?: number;
			unitsCompleted?: number;
		} & AnalyticsContext,
	): void;
	/**
	 * SQ-214: a scan result was refused by the scan-cache admission predicate
	 * (`score.overall === null`), so the next identical call re-runs the full scan.
	 * `repeat` = an identical-key scan was refused within the previous 5 minutes
	 * (per-isolate memory). Measurement only — informs whether a negative TTL is worth it.
	 */
	emitUngradedNotCachedEvent(event: { domain: string; repeat: boolean } & AnalyticsContext): void;
	emitRateLimitEvent(
		event: {
			limitType: 'minute' | 'hour' | 'daily_tool' | 'daily_global' | 'daily_ip' | 'distinct_domain' | 'gated_tool';
			toolName: string;
			limit: number;
			remaining: number;
		} & AnalyticsContext,
	): void;
	emitSessionEvent(
		event: {
			action: 'created' | 'terminated' | 'revived';
			method?: string;
			/**
			 * MCP `initialize` params.clientInfo.name as DECLARED by the client
			 * (blob7, append-only). Distinct from `clientType` (derived from the
			 * UA): the claude.com/claude.ai connector surge lands in `unknown`
			 * clientType because its UA isn't keyable, but well-behaved clients
			 * still declare an identity here. Attribution/analytics only — never
			 * an auth or tier signal (the declared name is client-controlled and
			 * spoofable). Bounded + normalized by `normalizeIndex`.
			 */
			declaredClient?: string;
		} & AnalyticsContext,
	): void;
	emitDegradationEvent(
		event: {
			/**
			 * Degradation members:
			 *  - `kv_fallback` — a KV write threw (emitted from session.ts).
			 *  - `binding_unavailable` / `binding_5xx` / `binding_timeout` — a PRESENT
			 *    operator-only service binding (BV_RECON / BV_TLS_PROBE / BV_INFRA_PROBE /
			 *    BV_WHOIS / BV_CERTSTREAM) failed at call time. Absent-on-self-host is
			 *    deliberately NOT emitted (expected, not alertable). `component` carries
			 *    which binding (`recon` | `tls_probe` | `infra_probe` | `whois` | `certstream`),
			 *    or `infra_probe_delegation` for BV_INFRA_PROBE's delegation route.
			 *  - `binding_partial` — the delegation route answered a 200 cut short at its own
			 *    time limit. It and that route's `binding_timeout` alert on their share of
			 *    the route's `binding_call` events, not on the first event.
			 *  - `binding_route_absent` — recon answered 404 on `/osint/check` (the route
			 *    is not served upstream, SQ-502). Emitted so the condition stays queryable,
			 *    but `queryBindingDegradation` excludes it (standing, not an outage).
			 *  - `quota_coordinator_fallback` — the batched per-IP QuotaCoordinator
			 *    evaluation was bypassed (breaker open, malformed-but-non-empty response,
			 *    or the DO errored) and the request fell back to the serial / fail-soft
			 *    path. Lets an operator see the quota guardrail is degraded (ADAM #6).
			 *    `component` carries the reason (`breaker_open` | `malformed_response`
			 *    | `evaluate_error`).
			 *  - `shard_below_benchmark_floor` — a per-profile ProfileAccumulator shard
			 *    is in its cold-start warm-up window (sampleCount < MIN_BENCHMARK_SCANS)
			 *    while write-sharding is ON. Adaptive uplift is TEMPORARILY degraded
			 *    toward static weights for that profile until the shard re-clears its
			 *    threshold. `component` carries `profile_accumulator:<shardName>`. Only
			 *    emitted in `PROFILE_ACCUMULATOR_SHARDING='profile'` mode — observable so
			 *    an operator can watch the warm-up drain after a flip.
			 *  - `quota_shard_salt_missing` — R8 quota-sharding is ENABLED but
			 *    `QUOTA_SHARD_SALT` is unset, so the shard mapping degrades to the
			 *    precomputable unsalted hash (the salt should be a deploy Secret).
			 *    `component` carries `quota_coordinator`. A config-misconfiguration
			 *    signal, not a runtime failure — `queryBindingDegradation` excludes it
			 *    (like the other quota-guardrail members); query it directly.
			 */
			degradationType:
				| 'kv_fallback'
				| 'binding_unavailable'
				| 'binding_5xx'
				| 'binding_timeout'
				| 'binding_partial'
				| 'binding_route_absent'
				| 'cost_ceiling_degraded'
				| 'quota_coordinator_fallback'
				| 'shard_below_benchmark_floor'
				| 'quota_shard_salt_missing';
			component: string;
			domain?: string;
			// `cost_ceiling_degraded` (component `global_cost_ceiling`) is emitted by
			// rate-limiter.ts when the QuotaCoordinator DO breaker is OPEN and the global
			// cost ceiling falls to KV/in-memory. Intentionally a DISTINCT degradationType
			// (not `kv_fallback`) so queryBindingDegradation's `blob1 != 'kv_fallback'`
			// exclusion does NOT swallow it and it reaches the 15-min cron alert. The alert
			// keys on degradationType (blob1), not component (blob2) -- a new alertable
			// signal must carry a non-excluded degradationType.
		} & AnalyticsContext,
	): void;
	/**
	 * `binding_call`: one row per call of a binding route whose failures alert on a rate, whatever
	 * the outcome. The denominator for that rate. Its own index, so that a healthy call never
	 * reaches the binding-degradation alert query. Today only `infra_probe_delegation` is counted.
	 *
	 * Blob positions (binding_call): blob1=component, blob2=country, blob3=clientType, blob4=authTier.
	 */
	emitBindingCallEvent(event: { component: string } & AnalyticsContext): void;
	/**
	 * `doh_primary` summary — ONE row per completed (non-cached) scan with the
	 * counts of PRIMARY DoH resolver attempts and failures by class (SQ-209).
	 * Measures the single-resolver incident rate behind the SQ-202 failover
	 * decision: a primary 5xx / network error / timeout / 429 refusal abstains by design
	 * (no secondary failover). Deliberately a SEPARATE index from `degradation` so
	 * the 15-min binding-degradation alert query is unaffected; a clean scan
	 * still emits a row (all failure counts 0) so a rate has a denominator.
	 *
	 * Blob positions (doh_primary): blob1=outcome (`clean` | `failures`),
	 * blob2=domain fingerprint, blob3=country, blob4=clientType, blob5=authTier.
	 * Doubles: double1=attempts, double2=http5xx, double3=network, double4=timeout,
	 * double5=http429 (append-only; rows written before it existed read 0).
	 */
	emitDohPrimarySummary(
		event: {
			attempts: number;
			http5xx: number;
			network: number;
			timeout: number;
			http429?: number;
			domain?: string;
		} & AnalyticsContext,
	): void;
	/**
	 * R8 per-shard observability. Emits the resolved QuotaCoordinator shard index
	 * (0 .. QUOTA_SHARD_COUNT-1) for an unauthenticated quota check so an operator can
	 * watch shard-load distribution and detect SKEW (a hot shard) after flipping
	 * `QUOTA_SHARDING_ENABLED`. LOW-CARDINALITY by construction: blob1 is the small
	 * integer shard index. Only emitted when sharding is ON. No new binding — rides the
	 * existing MCP_ANALYTICS dataset under the `quota_shard` index. Fail-open.
	 *
	 * Blob positions (quota_shard): blob1=shardIndex, blob2=country, blob3=tier.
	 */
	emitQuotaShardEvent(
		event: {
			/** Resolved shard index (0-based, < QUOTA_SHARD_COUNT). */
			shardIndex: number;
		} & AnalyticsContext,
	): void;
	/**
	 * Async-path (cron/queue/DO) batch outcome counter. The cron handler, the
	 * queue consumer, and the DOs otherwise log to console only, so a brand-audit
	 * queue batch that throws (or a cron sweep that fails) is structurally outside
	 * `queryRecentAnomalies` (which filters `index1='tool_call'`). This event makes
	 * those failures queryable + alertable.
	 *
	 * `handler` identifies the source (e.g. queue name `brand-audit-queue`,
	 * `tenant-scan-queue`, or a cron route). `outcome` is `ok` when the batch
	 * completed without throwing, `error` when it threw. `messageCount` is the
	 * batch size (0 for cron); `failureCount` is how many messages/sub-tasks
	 * failed (for a whole-batch throw, the consumer reports the batch size).
	 *
	 * Blob positions (queue_batch): blob1=handler, blob2=outcome, blob3=country,
	 *   blob4=authTier. Doubles: double1=durationMs, double2=failureCount,
	 *   double3=messageCount, double4 and up=one count per `QUEUE_FAILURE_CAUSES`
	 *   entry, in list order. Without `failureCauses` the row ends at double3.
	 */
	emitQueueBatchEvent(
		event: {
			handler: string;
			outcome: 'ok' | 'error';
			durationMs: number;
			messageCount: number;
			failureCount: number;
			failureCauses?: QueueFailureCauseCounts;
		} & AnalyticsContext,
	): void;
	/**
	 * `tail` event — one aggregated row per (colo, outcome, scriptName) bucket of
	 * a tail-consumer trace batch. Captures invocation outcomes (incl. `exception`)
	 * that never reach the in-band emit path — a durable export of the otherwise
	 * dashboard-only, head-sampled structured logs.
	 *
	 * No AnalyticsContext: tail traces carry no per-request country/client/auth
	 * dimensions (the consumer runs outside the request). `country` is set to the
	 * `colo` so existing colo-grouped queries can pivot on blob (`country` slot).
	 */
	emitTailAggregate(event: {
		/** Cloudflare colo where the traced invocations ran (or `unknown`). */
		colo: string;
		/** Invocation outcome bucket (`ok` | `exception` | `canceled` | …). */
		outcome: string;
		/** Traced Worker script name (or `unknown`). */
		scriptName: string;
		/** Number of traced invocations folded into this bucket. */
		invocations: number;
		/** Number of those invocations that surfaced ≥1 exception. */
		exceptions: number;
	}): void;
}

/**
 * Build an analytics client from the optional dataset binding.
 * If the binding is unavailable, emit functions become no-ops.
 */
export function createAnalyticsClient(dataset?: AnalyticsDatasetLike): AnalyticsClient {
	const noop = () => {
		// no-op when analytics dataset is not configured
	};

	if (!dataset) {
		return {
			enabled: false,
			emitRequestEvent: noop,
			emitToolEvent: noop,
			emitUngradedNotCachedEvent: noop,
			emitRateLimitEvent: noop,
			emitSessionEvent: noop,
			emitDegradationEvent: noop,
			emitBindingCallEvent: noop,
			emitDohPrimarySummary: noop,
			emitQuotaShardEvent: noop,
			emitQueueBatchEvent: noop,
			emitTailAggregate: noop,
		};
	}

	return {
		enabled: true,
		emitRequestEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['mcp_request'],
				blobs: [
					normalizeIndex(event.method),
					event.transport,
					event.status,
					event.isAuthenticated ? 'auth' : 'anon',
					event.hasJsonRpcError ? 'jsonrpc_error' : 'jsonrpc_ok',
					event.country ?? 'unknown',
					event.clientType ?? 'unknown',
					event.authTier ?? 'anon',
					event.sessionHash ?? 'none',
					event.keyHash ?? 'none',
					event.ipHash ?? 'none',
					event.colo ?? 'unknown', // blob12
					event.outcome ?? 'unknown', // blob13, independent of the envelope status
				],
				// double2: abs(JSON-RPC error code) — codes are negative per spec and
				// sanitizeNumber clamps <0 to 0, so we store the magnitude (0 = no error).
				doubles: [sanitizeNumber(event.durationMs), sanitizeNumber(Math.abs(event.jsonRpcErrorCode ?? 0))],
			});
		},
		emitToolEvent: (event) => {
			safeWrite(dataset, toolEventDataPoint(event));
		},
		emitUngradedNotCachedEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['scan_ungraded'],
				// blob1 = outcome, blob2 = domain fingerprint (never the raw domain),
				// blob3 = 'repeat' | 'first', then the standard country/clientType/authTier.
				blobs: [
					'ungraded_not_cached',
					domainFingerprint(event.domain),
					event.repeat ? 'repeat' : 'first',
					event.country ?? 'unknown',
					event.clientType ?? 'unknown',
					event.authTier ?? 'anon',
				],
			});
		},
		emitRateLimitEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['rate_limit'],
				blobs: [event.limitType, normalizeIndex(event.toolName), event.country ?? 'unknown', event.authTier ?? 'anon'],
				doubles: [sanitizeNumber(event.limit), sanitizeNumber(event.remaining)],
			});
		},
		emitSessionEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['session'],
				blobs: [
					event.action,
					event.country ?? 'unknown',
					event.clientType ?? 'unknown',
					event.authTier ?? 'anon',
					event.method ?? 'unknown',
					event.keyHash ?? 'none',
					// blob7 (append-only) — declared clientInfo.name, de-fogs the
					// unknown-clientType surge. normalizeIndex trims/lowercases/caps at 64.
					normalizeIndex(event.declaredClient ?? 'unspecified'),
					// Join to mcp_request blob9 even when the data-plane User-Agent changes.
					event.sessionHash ?? 'none',
				],
			});
		},
		emitDegradationEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['degradation'],
				blobs: [
					event.degradationType,
					normalizeIndex(event.component),
					event.domain ? domainFingerprint(event.domain) : 'none',
					event.country ?? 'unknown',
					event.clientType ?? 'unknown',
					event.authTier ?? 'anon',
				],
			});
		},
		emitBindingCallEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['binding_call'],
				blobs: [normalizeIndex(event.component), event.country ?? 'unknown', event.clientType ?? 'unknown', event.authTier ?? 'anon'],
			});
		},
		emitDohPrimarySummary: (event) => {
			safeWrite(dataset, dohPrimaryDataPoint(event));
		},
		emitQuotaShardEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['quota_shard'],
				// blob1 = small integer shard index (low cardinality, 0..QUOTA_SHARD_COUNT-1).
				// sanitizeNumber clamps non-finite/negative to 0; Math.trunc drops any fraction.
				blobs: [String(Math.trunc(sanitizeNumber(event.shardIndex))), event.country ?? 'unknown', event.authTier ?? 'anon'],
			});
		},
		emitQueueBatchEvent: (event) => {
			safeWrite(dataset, {
				indexes: ['queue_batch'],
				blobs: [normalizeIndex(event.handler), event.outcome, event.country ?? 'unknown', event.authTier ?? 'anon'],
				doubles: [
					sanitizeNumber(event.durationMs),
					sanitizeNumber(event.failureCount),
					sanitizeNumber(event.messageCount),
					...(event.failureCauses ? QUEUE_FAILURE_CAUSES.map((cause) => sanitizeNumber(event.failureCauses?.[cause] ?? 0)) : []),
				],
			});
		},
		emitTailAggregate: (event) => {
			safeWrite(dataset, {
				indexes: ['tail'],
				// blob1=colo, blob2=outcome, blob3=scriptName. colo is also mirrored
				// into the `country` blob slot (blob6, 'unknown'-padding the request
				// dimensions absent on a tail trace) so colo-grouped dashboards that
				// pivot on the country column still resolve.
				blobs: [
					normalizeIndex(event.colo),
					normalizeIndex(event.outcome),
					normalizeIndex(event.scriptName),
					'none',
					'unknown',
					normalizeIndex(event.colo),
					'unknown',
					'anon',
				],
				// double1=invocations folded into the bucket, double2=invocations that
				// surfaced ≥1 exception.
				doubles: [sanitizeNumber(event.invocations), sanitizeNumber(event.exceptions)],
			});
		},
	};
}

function safeWrite(
	dataset: AnalyticsDatasetLike,
	point: {
		indexes?: string[];
		blobs?: string[];
		doubles?: number[];
	},
): void {
	try {
		dataset.writeDataPoint(point);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'analytics',
			details: {
				event: point.indexes?.[0] ?? 'unknown',
			},
		});
	}
}

function normalizeIndex(value: string): string {
	return value.trim().toLowerCase().slice(0, 64) || 'unknown';
}

function sanitizeNumber(value: number): number {
	return Number.isFinite(value) ? Math.max(0, value) : 0;
}

type AnalyticsDataPoint = Parameters<AnalyticsDatasetLike['writeDataPoint']>[0];
type ToolEvent = Parameters<AnalyticsClient['emitToolEvent']>[0];
type DohPrimaryEvent = Parameters<AnalyticsClient['emitDohPrimarySummary']>[0];

/** Domain fingerprint blob, or `'none'` when no domain applies. */
function fingerprintOrNone(domain: string | undefined): string {
	return domain ? domainFingerprint(domain) : 'none';
}

/** The standard country / clientType / authTier blob triple shared by most event types. */
function contextBlobs(event: AnalyticsContext): string[] {
	return [event.country ?? 'unknown', event.clientType ?? 'unknown', event.authTier ?? 'anon'];
}

/** tool_call blobs 8-10: cacheStatus, keyHash, ipHash. */
function toolEventKeyBlobs(event: ToolEvent): string[] {
	return [event.cacheStatus ?? 'n/a', event.keyHash ?? 'none', event.ipHash ?? 'none'];
}

/** tool_call blobs 13-15 — geo aggregate dimensions (append-only; positions 1-12 unchanged). */
function toolEventGeoBlobs(event: ToolEvent): string[] {
	return [
		normalizeIndex(event.region ?? 'unknown'),
		normalizeIndex(event.city ?? 'unknown'),
		event.asn != null ? String(event.asn) : 'unknown',
	];
}

/** tool_call blob16 — bounded terminal reason (append-only; no raw error text/PII). */
function toolEventOutcomeReason(event: ToolEvent): string {
	return event.outcomeReason ?? (event.isError ? 'internal_error' : 'completed');
}

/** tool_call blobs 1-16, in positional order. */
function toolEventBlobs(event: ToolEvent): string[] {
	return [
		normalizeIndex(event.toolName),
		event.status,
		event.isError ? 'error' : 'ok',
		fingerprintOrNone(event.domain),
		...contextBlobs(event),
		...toolEventKeyBlobs(event),
		// blob11 — Cloudflare edge colo (append-only; existing queries unaffected).
		event.colo ?? 'unknown',
		// blob12 — priorTool: canonical name of the immediately-preceding tool in
		// the same MCP session. 'none' = first call; 'unknown' = continuity
		// unavailable. Computed synchronously from in-memory session state
		// (readAndUpdateLastTool) — zero I/O, O(1), never blocks the hot path.
		// Append-only; blobs 1–11 and doubles 1–2 UNCHANGED.
		event.priorTool ?? 'unknown',
		...toolEventGeoBlobs(event),
		toolEventOutcomeReason(event),
	];
}

/** tool_call doubles 1-4: duration, score, unitsAttempted, unitsCompleted. */
function toolEventDoubles(event: ToolEvent): number[] {
	return [
		sanitizeNumber(event.durationMs),
		sanitizeNumber(event.score ?? 0),
		sanitizeNumber(event.unitsAttempted ?? 0),
		sanitizeNumber(event.unitsCompleted ?? 0),
	];
}

function toolEventDataPoint(event: ToolEvent): AnalyticsDataPoint {
	return { indexes: ['tool_call'], blobs: toolEventBlobs(event), doubles: toolEventDoubles(event) };
}

/** doh_primary data point: blob1=outcome, blob2=domain fingerprint, blob3-5=context; doubles 1-5 = attempts / http5xx / network / timeout / http429. */
function dohPrimaryDataPoint(event: DohPrimaryEvent): AnalyticsDataPoint {
	const http429 = event.http429 ?? 0;
	return {
		indexes: ['doh_primary'],
		blobs: [
			event.http5xx + event.network + event.timeout + http429 > 0 ? 'failures' : 'clean',
			fingerprintOrNone(event.domain),
			...contextBlobs(event),
		],
		doubles: [event.attempts, event.http5xx, event.network, event.timeout, http429].map(sanitizeNumber),
	};
}

/**
 * Computes a stable 32-bit fingerprint for aggregate grouping.
 * Not a privacy control — FNV-1a is trivially reversible for known domain sets.
 */
export function hashDomain(domain: string): string {
	return fnv1aHash(domain, 'd_');
}

function domainFingerprint(domain: string): string {
	return hashDomain(domain);
}

/**
 * FNV-1a hash for session ID anonymization.
 * Exported for use in index.ts; prefixed with 's_' to distinguish from domain hashes.
 */
export function hashForAnalytics(value: string): string {
	return fnv1aHash(value, 's_');
}

/**
 * FNV-1a hash for cf-connecting-ip — `i_` prefix to distinguish from session/domain hashes.
 * Lossy aggregation key; not a security control. See AnalyticsContext.ipHash for rationale.
 */
export function hashIpForAnalytics(ip: string): string {
	return fnv1aHash(ip, 'i_');
}
/** Inputs for {@link hashNetworkLocalityForAnalytics} — the `request.cf` fields a no-header row already stores in plaintext. */
export interface NetworkLocalityInput {
	asn?: number | null;
	colo?: string | null;
	country?: string | null;
}

/**
 * FNV-1a hash of `asn|colo|country` — `n_` prefix so it can never be mistaken
 * for an `i_` IP hash. Fallback attribution key for public-path access-log rows
 * whose request carried NO `cf-connecting-ip` but did carry `request.cf` (#876).
 * Deliberately built ONLY from fields the row already stores in plaintext at the
 * `coarse` PII level, so it adds no dimension the row lacks. Coarse by design:
 * every caller in one ASN behind one colo shares a key. Not a trust source —
 * the IP-source rule (cf-connecting-ip only) is unchanged; this is attribution.
 */
export function hashNetworkLocalityForAnalytics(input: NetworkLocalityInput): string {
	const asn = typeof input.asn === 'number' && Number.isFinite(input.asn) ? String(input.asn) : '-';
	return fnv1aHash(`${asn}|${input.colo || '-'}|${input.country || '-'}`, 'n_');
}

/** Shared FNV-1a hash with configurable prefix. */
function fnv1aHash(value: string, prefix: string): string {
	let hash = 0x811c9dc5;
	const normalized = value.trim().toLowerCase();
	for (let i = 0; i < normalized.length; i += 1) {
		hash ^= normalized.charCodeAt(i);
		hash = Math.imul(hash, 0x01000193);
	}
	return `${prefix}${(hash >>> 0).toString(16)}`;
}
