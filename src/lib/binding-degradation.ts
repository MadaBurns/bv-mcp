// SPDX-License-Identifier: BUSL-1.1
/**
 * Shared binding-degradation telemetry for operator-only service bindings
 * (BV_RECON / BV_TLS_PROBE report from their own clients; BV_INFRA_PROBE /
 * BV_WHOIS / BV_CERTSTREAM through `withSidecarDegradationTelemetry`). Unified
 * here so every client imports ONE definition and cannot drift.
 */

import { logEvent } from './log';

/**
 * Binding-degradation kinds for a PRESENT-but-failing operator service binding.
 * Deliberately excludes absent-binding (BSL self-host — expected, not alertable).
 * Mirrors the matching members on the analytics `degradation` event
 * (`binding_unavailable` | `binding_5xx` | `binding_timeout` | `binding_partial` | `binding_route_absent`).
 *
 * `binding_partial` is a delegation probe that reached its own time limit and answered
 * with what it had. It is a 200, so only the reader of the body can report it
 * (`recordPartialAnswer`). Without it a lasting run of slow probes would leave no trace.
 *
 * `binding_route_absent` is a recon 404 on `/osint/check`: the binding answered but
 * the upstream does not serve that route (SQ-502/SQ-514). The caller still reports
 * the enrichment as unavailable, but it is a known standing condition rather than an
 * outage, so `queryBindingDegradation` excludes it from the paging alert while it
 * stays queryable in Analytics Engine (and is the signal that bv2-recon has started
 * serving the route once it stops appearing).
 */
export type BindingDegradationKind = 'binding_unavailable' | 'binding_5xx' | 'binding_timeout' | 'binding_partial' | 'binding_route_absent';

/**
 * Optional telemetry callback invoked ONLY when a present binding fails. The
 * caller forwards a sink that emits the analytics `degradation` event; the
 * binding additionally emits a structured warn log on its own. Fail-soft: the
 * binding never throws if the sink does.
 *
 * `component` carries which binding failed (`recon` | `tls_probe` | `infra_probe` |
 * `infra_probe_delegation` | `whois` | `certstream`).
 */
export type BindingDegradationSink = (event: { degradationType: BindingDegradationKind; component: string; domain?: string }) => void;

/** A fetch-only service binding, as the sidecar runtime options type them. */
export interface FetchBinding {
	fetch: typeof fetch;
}

/** The BV_INFRA_PROBE route that asks a zone's delegated name servers. */
export const DELEGATION_PROBE_PATH = '/probe/delegation-consistency';
/**
 * That route's own component name. Slow name servers belong to the domain being checked, so its
 * timeouts are normal up to a rate. The other BV_INFRA_PROBE routes stay `infra_probe`.
 */
export const DELEGATION_PROBE_COMPONENT = 'infra_probe_delegation';

/** The analytics events a probed route needs: its failures, and its calls to divide them by. */
export interface BindingAnalytics {
	emitDegradationEvent: BindingDegradationSink;
	emitBindingCallEvent(event: { component: string }): void;
}

/** One path of a binding that reports under its own component and counts its calls. */
interface CountedRoute {
	path: string;
	component: string;
	sink: BindingDegradationSink | undefined;
	onCall: (() => void) | undefined;
}

/**
 * Wrappers already instrumented, so a nested tool call cannot report one failure twice, each with
 * the reporter that `recordPartialAnswer` uses.
 */
const INSTRUMENTED = new WeakMap<FetchBinding, (path: string, kind: BindingDegradationKind) => void>();

function pathOf(input: RequestInfo | URL): string {
	try {
		return new URL(input instanceof Request ? input.url : input).pathname;
	} catch {
		return '';
	}
}

/**
 * Wrap a PRESENT sidecar binding so a failed call reaches the binding-degradation
 * alert path: a structured warn log plus the optional sink. The response or the
 * rejection is passed through untouched, so each caller keeps its own fail-soft
 * handling. Recorded: a thrown fetch (`binding_timeout` for a timeout, else
 * `binding_unavailable`) and HTTP >= 500 (`binding_5xx`). Not recorded: a 4xx (a
 * sidecar answering "no data" or "bad input" is up) and a caller abort (the caller
 * stopped, the binding did not fail). An absent binding stays absent and silent.
 */
export function withBindingDegradationTelemetry(
	binding: FetchBinding | undefined,
	component: string,
	sink: BindingDegradationSink | undefined,
	domain?: () => string | undefined,
	counted?: CountedRoute,
): FetchBinding | undefined {
	if (!binding || INSTRUMENTED.has(binding)) return binding;
	const report = (path: string, kind: BindingDegradationKind, details: { status?: number; errorName?: string } = {}) => {
		const target = path === counted?.path ? counted : { component, sink };
		try {
			logEvent({
				timestamp: new Date().toISOString(),
				severity: 'warn',
				category: 'binding_degradation',
				result: kind,
				details: { component: target.component, ...details },
			});
			const d = domain?.();
			target.sink?.({ degradationType: kind, component: target.component, ...(d ? { domain: d } : {}) });
		} catch {
			// Telemetry must never change what the caller sees from the binding.
		}
	};
	const wrapped: FetchBinding = {
		fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
			const path = counted ? pathOf(input) : '';
			const record = (kind: BindingDegradationKind, details: { status?: number; errorName?: string }) => report(path, kind, details);
			let response: Response;
			try {
				response = await binding.fetch(input, init);
			} catch (err) {
				const errorName = typeof (err as { name?: unknown })?.name === 'string' ? (err as { name: string }).name : '';
				const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
				if (signal?.aborted) {
					// Some bindings reject with AbortError even for an explicit local timeout.
					if (signal.reason?.name === 'TimeoutError') record('binding_timeout', { errorName: 'TimeoutError' });
				} else if (errorName !== 'AbortError') {
					record(errorName === 'TimeoutError' ? 'binding_timeout' : 'binding_unavailable', errorName ? { errorName } : {});
				}
				throw err;
			} finally {
				// Counted when it ends, not when it starts, so that a call and its failure fall in the same alert window.
				if (path === counted?.path) {
					try {
						counted.onCall?.();
					} catch {
						// As in `report`.
					}
				}
			}
			if (response.status >= 500) record('binding_5xx', { status: response.status });
			return response;
		}) as typeof fetch,
	};
	INSTRUMENTED.set(wrapped, report);
	return wrapped;
}

/** Report that `path` answered a 200 cut short at its own time limit. Silent for a binding that is not instrumented. */
export function recordPartialAnswer(binding: FetchBinding, path: string): void {
	INSTRUMENTED.get(binding)?.(path, 'binding_partial');
}

/**
 * Instrument BV_INFRA_PROBE. The delegation route reports under its own component and counts
 * its calls, because its timeouts alert on their share of those calls. Every caller of the
 * route must come through here with `analytics`: one that reports failures but no calls, or
 * calls but no failures, skews the rate. So the route falls back to `analytics` where the
 * caller has no `sink` (the internal door and the queues). The other routes do not, and
 * report exactly where they did before.
 */
export function withInfraProbeTelemetry(
	binding: FetchBinding | undefined,
	sink: BindingDegradationSink | undefined,
	analytics: BindingAnalytics | undefined,
	domain?: () => string | undefined,
): FetchBinding | undefined {
	return withBindingDegradationTelemetry(binding, 'infra_probe', sink, domain, {
		path: DELEGATION_PROBE_PATH,
		component: DELEGATION_PROBE_COMPONENT,
		sink: sink ?? (analytics && ((event) => analytics.emitDegradationEvent(event))),
		onCall: analytics && (() => analytics.emitBindingCallEvent({ component: DELEGATION_PROBE_COMPONENT })),
	});
}

/**
 * Instrument the sidecar bindings on a tool call's runtime options: BV_INFRA_PROBE
 * (`infra_probe`), BV_WHOIS (`whois`) and BV_CERTSTREAM (`certstream`). Their callers
 * degrade fail-soft on their own, so without this a sidecar outage raised no alert.
 * Recon and tls-probe report from inside their own clients and are not wrapped here.
 */
export function withSidecarDegradationTelemetry<
	T extends {
		onBindingDegradation?: BindingDegradationSink;
		analytics?: BindingAnalytics;
		infraProbe?: FetchBinding;
		whoisBinding?: FetchBinding;
		certstream?: FetchBinding;
	},
>(options: T, domain?: () => string | undefined): T {
	if (!options.infraProbe && !options.whoisBinding && !options.certstream) return options;
	const sink = options.onBindingDegradation;
	return {
		...options,
		...(options.infraProbe ? { infraProbe: withInfraProbeTelemetry(options.infraProbe, sink, options.analytics, domain) } : {}),
		...(options.whoisBinding ? { whoisBinding: withBindingDegradationTelemetry(options.whoisBinding, 'whois', sink, domain) } : {}),
		...(options.certstream ? { certstream: withBindingDegradationTelemetry(options.certstream, 'certstream', sink, domain) } : {}),
	} as T;
}
