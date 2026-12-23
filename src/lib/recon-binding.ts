// SPDX-License-Identifier: BUSL-1.1
/**
 * Fail-soft client for the operator-only bv-recon service binding.
 *
 * Fail-soft: no function throws, so callers degrade to their pre-binding behavior.
 * Mirrors the BV_WHOIS fail-soft pattern in check-rdap-lookup.ts.
 *
 * The async (investigation / bucket-scan) calls return a discriminated
 * `ReconOutcome<T>` rather than `T | null`, so a caller can tell "not provisioned"
 * from "no such id" from "upstream is down" — see `ReconFailureReason`. The
 * synchronous `callReconScan` keeps `T | null`: its one caller (the realtime
 * threat feed) only asks "did I get intel?". A 404 there is a failure, not a no-match (SQ-502).
 */
import { z } from 'zod';

import { logEvent } from './log';
import type { BindingDegradationKind, BindingDegradationSink } from './binding-degradation';
import { disposeUnreadResponseBody, readJsonResponseCapped } from './response-body';

// Re-export the shared telemetry types so existing importers of these symbols
// from `recon-binding` keep working; the canonical definition lives in
// `./binding-degradation` (unified with the tls-probe client to prevent drift).
export type { BindingDegradationKind, BindingDegradationSink } from './binding-degradation';

/** Minimal Fetcher shape — matches a Cloudflare service binding. */
export interface ReconBinding {
	fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

const RECON_COMPONENT = 'recon';

/** Map a thrown fetch error to a degradation kind. AbortSignal.timeout → timeout. */
function errorToKind(err: unknown): BindingDegradationKind {
	const name = err instanceof Error ? err.name : '';
	return name === 'TimeoutError' || name === 'AbortError' ? 'binding_timeout' : 'binding_unavailable';
}

/**
 * Emit a structured warn log AND invoke the optional sink for a present-but-failing
 * binding. Fail-soft: a throwing sink can never break the fail-soft contract.
 */
function recordReconDegradation(
	kind: BindingDegradationKind,
	telemetry: BindingDegradationSink | undefined,
	context: { route: string; status?: number; domain?: string; errorName?: string },
): void {
	logEvent({
		timestamp: new Date().toISOString(),
		severity: 'warn',
		category: 'binding_degradation',
		result: kind,
		details: {
			component: RECON_COMPONENT,
			route: context.route,
			...(context.status !== undefined ? { status: context.status } : {}),
			...(context.errorName ? { errorName: context.errorName } : {}),
		},
	});
	try {
		telemetry?.({ degradationType: kind, component: RECON_COMPONENT, domain: context.domain });
	} catch {
		// Telemetry must never break the fail-soft binding contract.
	}
}

const RECON_TIMEOUT_MS = 8_000;
const RECON_MAX_BODY_BYTES = 5 * 1024 * 1024;

export type ReconScanType = 'MALICIOUS_ASN' | 'CT_LOOKALIKE' | 'ATTACKER_INFRASTRUCTURE' | 'REALTIME_THREAT_FEED';

/** Defensive shape of a bv-recon /osint/check DNSCheckResult response.
 *  All fields optional/lenient so unknown extra fields never fail validation. */
const ReconScanResponseSchema = z
	.object({
		checkType: z.string().optional(),
		status: z.string().optional(),
		score: z.number().nullable().optional(),
		details: z.string().optional(),
		records: z.array(z.unknown()).optional(),
		metadata: z.record(z.string(), z.unknown()).optional(),
	})
	.passthrough();
export type ReconScanResult = z.infer<typeof ReconScanResponseSchema>;

/**
 * Returns true when a DNSCheckResult status indicates a threat signal.
 * Benign statuses ('info', 'pass', 'ok', 'low', undefined) return false.
 */
export function isReconHit(status: string | undefined): boolean {
	return !!status && ['warning', 'fail', 'critical', 'high', 'medium'].includes(status.toLowerCase());
}

function composeSignal(caller?: AbortSignal): AbortSignal {
	const t = AbortSignal.timeout(RECON_TIMEOUT_MS);
	return caller ? AbortSignal.any([t, caller]) : t;
}

export async function callReconScan(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	type: ReconScanType,
	target: { domain?: string; ip?: string; asn?: number },
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconScanResult | null> {
	// Absent binding (BSL self-host) is expected, NOT a degradation — stay silent.
	if (!binding) return null;
	try {
		const qs = new URLSearchParams({ type });
		if (target.domain) qs.set('domain', target.domain);
		if (target.ip) qs.set('ip', target.ip);
		if (target.asn != null) qs.set('asn', String(target.asn));
		const resp = await binding.fetch(`https://bv-recon/osint/check?${qs.toString()}`, {
			method: 'GET',
			headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
			signal: composeSignal(signal),
		});
		// Any non-2xx — 404 included — is a present-binding failure: record + null, so
		// callers report the enrichment as unavailable, never as a clean "no match".
		// A data miss is a 200 with a benign `status` ('info'); a 404 means the route
		// is absent. SQ-502: bv2-recon (bv-web-prod cloudflare/recon) has never served
		// /osint/check, and the former 404 => benign shortcut turned that missing
		// route into a permanent false "no threat-intelligence match" on all four
		// callers. SQ-514: that standing condition is recorded as its own
		// `binding_route_absent` kind (excluded from the paging alert, still queryable)
		// so it stays observable without paging; every other non-2xx stays `binding_5xx`.
		if (!resp.ok) {
			await disposeUnreadResponseBody(resp);
			recordReconDegradation(resp.status === 404 ? 'binding_route_absent' : 'binding_5xx', telemetry, {
				route: '/osint/check',
				status: resp.status,
				domain: target.domain,
			});
			return null;
		}
		const parsed = ReconScanResponseSchema.safeParse(await readJsonResponseCapped(resp, RECON_MAX_BODY_BYTES));
		return parsed.success ? parsed.data : null;
	} catch (err) {
		recordReconDegradation(errorToKind(err), telemetry, {
			route: '/osint/check',
			domain: target.domain,
			errorName: err instanceof Error ? err.name : undefined,
		});
		return null;
	}
}

export type ReconInvestigationType = 'domain' | 'deep_infrastructure' | 'supply_chain' | 'username' | 'email';

const InvestigationStartSchema = z
	.object({
		investigationId: z.string(),
		workflowId: z.string().optional(),
		status: z.string().optional(),
		pollUrl: z.string().optional(),
	})
	.passthrough();
export type InvestigationStart = z.infer<typeof InvestigationStartSchema>;

const BucketScanStartSchema = z.object({ scanId: z.string(), status: z.string().optional() }).passthrough();
export type BucketScanStart = z.infer<typeof BucketScanStartSchema>;

/** Status/report/findings bodies pass through opaquely. Require an object (rejects null/array/scalar). */
const OpaqueObjectSchema = z.record(z.string(), z.unknown());
export type ReconOpaque = Record<string, unknown>;

/**
 * Why an async recon call produced no data.
 *
 * These are NOT interchangeable, and collapsing them is what #695 was really about:
 *
 * - `unbound`      — no BV_RECON binding (BSL self-host). Structural + permanent. Expected,
 *                    so it is SILENT: not a degradation, never alertable.
 * - `not_found`    — upstream answered **definitively** with 404: no such investigation/scan,
 *                    or it has expired, or the caller raced a `*_start`. Also SILENT — a data
 *                    miss is not a binding failure: these routes exist on bv2-recon, so a 404
 *                    is the id lookup missing, not the route. Before this discriminant every
 *                    poll of an unknown id emitted a false `binding_5xx` into the operator
 *                    degradation alert. (`callReconScan` is the opposite case: its route is
 *                    absent upstream, so its 404 IS a failure — SQ-502.)
 * - `unauthorized` — 401. The binding is bound but the credential was rejected: an operator
 *                    misconfiguration, distinct from an outage and from a data miss.
 * - `target_not_authorized` — 403. The credential was ACCEPTED; bv-recon's second gate
 *                    (`isTargetAuthorized`, the operator-curated `recon_watchlist` D1 table) refused
 *                    this target. A by-design policy answer from a healthy upstream — not an outage and
 *                    not a credential problem — so it is SILENT like `not_found` (no degradation).
 * - `upstream_status` — any other non-2xx. Genuine upstream failure.
 * - `malformed`    — 2xx whose body failed schema validation. Contract drift, not an outage.
 * - `transport`    — the fetch threw (network, timeout, abort).
 *
 * Everything except `unbound`, `not_found` and `target_not_authorized` still records a degradation, with the SAME
 * `BindingDegradationKind` mapping as before this refactor — the discriminant is for callers;
 * re-tuning alert routing is a separate, operator-visible decision and is deliberately not
 * bundled in here.
 */
export type ReconFailureReason =
	| 'unbound'
	| 'not_found'
	| 'unauthorized'
	| 'target_not_authorized'
	| 'upstream_status'
	| 'malformed'
	| 'transport';

/** Discriminated result of an async recon call. Replaces the former `T | null`. */
export type ReconOutcome<T> = { ok: true; data: T } | { ok: false; reason: ReconFailureReason; status?: number };

/** True when the failure is a transient upstream condition worth retrying on the next poll. */
export function isRetryableReconFailure(reason: ReconFailureReason): boolean {
	return reason === 'upstream_status' || reason === 'transport' || reason === 'not_found';
}

function reconFailure<T>(reason: ReconFailureReason, status?: number): ReconOutcome<T> {
	return status === undefined ? { ok: false, reason } : { ok: false, reason, status };
}

async function reconJson(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	path: string,
	init: RequestInit,
	schema: z.ZodType,
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconOutcome<unknown>> {
	// Absent binding (BSL self-host) is expected, NOT a degradation — stay silent.
	if (!binding) return reconFailure('unbound');
	try {
		const resp = await binding.fetch(`https://bv-recon${path}`, {
			...init,
			headers: { ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}), ...(init.headers ?? {}) },
			signal: composeSignal(signal),
		});
		// A 404 is a DATA MISS (unknown/expired id, or a poll that raced its own start), not a
		// binding failure. Stay SILENT, per the contract documented on `BindingDegradationKind`.
		if (resp.status === 404) {
			await disposeUnreadResponseBody(resp);
			return reconFailure('not_found', 404);
		}
		// 403 is bv-recon's watchlist gate (`isTargetAuthorized`, `recon_watchlist`): the key was
		// accepted and the target is simply not operator-authorized. A policy answer from a healthy
		// upstream, so SILENT like the 404 above — recording `binding_5xx` would page the operator
		// on every customer query about a non-watchlisted target.
		if (resp.status === 403) {
			await disposeUnreadResponseBody(resp);
			return reconFailure('target_not_authorized', 403);
		}
		// 401 is a rejected bearer (`requireReconKey`): a genuine operator misconfiguration.
		if (resp.status === 401) {
			await disposeUnreadResponseBody(resp);
			recordReconDegradation('binding_5xx', telemetry, { route: path, status: resp.status });
			return reconFailure('unauthorized', resp.status);
		}
		if (!resp.ok) {
			await disposeUnreadResponseBody(resp);
			recordReconDegradation('binding_5xx', telemetry, { route: path, status: resp.status });
			return reconFailure('upstream_status', resp.status);
		}
		// `.catch(() => null)` matches `callReconScan`: a 2xx whose body is not even JSON (an HTML
		// error page, a truncated response) is CONTRACT DRIFT, not an outage. Without the guard the
		// throw escapes to the outer catch and is reported as `transport` WITH a `binding_unavailable`
		// degradation — a false operator alert, the same defect class as the 404 this refactor fixed.
		const parsed = schema.safeParse(await readJsonResponseCapped(resp, RECON_MAX_BODY_BYTES));
		return parsed.success ? { ok: true, data: parsed.data } : reconFailure('malformed', resp.status);
	} catch (err) {
		recordReconDegradation(errorToKind(err), telemetry, { route: path, errorName: err instanceof Error ? err.name : undefined });
		return reconFailure('transport');
	}
}

export function callReconInvestigateStart(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	type: ReconInvestigationType,
	query: string,
	options?: Record<string, unknown>,
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconOutcome<InvestigationStart>> {
	return reconJson(
		binding,
		authToken,
		`/osint/api/investigate/${type}`,
		{ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ query, options: options ?? {} }) },
		InvestigationStartSchema,
		signal,
		telemetry,
	) as Promise<ReconOutcome<InvestigationStart>>;
}

export function callReconInvestigationStatus(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	id: string,
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconOutcome<ReconOpaque>> {
	return reconJson(
		binding,
		authToken,
		`/osint/api/investigation/${encodeURIComponent(id)}`,
		{ method: 'GET' },
		OpaqueObjectSchema,
		signal,
		telemetry,
	) as Promise<ReconOutcome<ReconOpaque>>;
}

export function callReconInvestigationReport(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	id: string,
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconOutcome<ReconOpaque>> {
	return reconJson(
		binding,
		authToken,
		`/osint/api/investigation/${encodeURIComponent(id)}/findings`,
		{ method: 'GET' },
		OpaqueObjectSchema,
		signal,
		telemetry,
	) as Promise<ReconOutcome<ReconOpaque>>;
}

export function callReconBucketScanStart(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	body: Record<string, unknown>,
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconOutcome<BucketScanStart>> {
	return reconJson(
		binding,
		authToken,
		`/buckets/api/scan/trigger`,
		{ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
		BucketScanStartSchema,
		signal,
		telemetry,
	) as Promise<ReconOutcome<BucketScanStart>>;
}

export function callReconBucketScanStatus(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	scanId: string,
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconOutcome<ReconOpaque>> {
	return reconJson(
		binding,
		authToken,
		`/buckets/api/scan/status/${encodeURIComponent(scanId)}`,
		{ method: 'GET' },
		OpaqueObjectSchema,
		signal,
		telemetry,
	) as Promise<ReconOutcome<ReconOpaque>>;
}

export function callReconBucketFindings(
	binding: ReconBinding | undefined,
	authToken: string | undefined,
	scanId: string | undefined,
	signal?: AbortSignal,
	telemetry?: BindingDegradationSink,
): Promise<ReconOutcome<ReconOpaque>> {
	const qs = scanId ? `?scanId=${encodeURIComponent(scanId)}` : '';
	return reconJson(binding, authToken, `/buckets/api/findings${qs}`, { method: 'GET' }, OpaqueObjectSchema, signal, telemetry) as Promise<
		ReconOutcome<ReconOpaque>
	>;
}
