// SPDX-License-Identifier: BUSL-1.1

/**
 * Counts the service-binding calls one audit makes, so that optional calls leave room for the ones after them.
 *
 * Cloudflare allows 32 Worker invocations per request, each service-binding call included, and later calls
 * throw (https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/#limits).
 */

/** Service-binding calls one request may make. */
const SERVICE_CALLS_PER_REQUEST = 32;
/**
 * Calls the audit cannot see: on a queue message the pending and the new watch webhook, on a tool call the
 * key check, the entitlement check and the usage event. One is spare.
 */
const SERVICE_CALLS_RESERVED = 4;

interface ServiceBinding {
	fetch: typeof fetch;
}

export interface ServiceCallMeter {
	/** The same binding, counted. An absent binding stays absent. */
	binding<T extends ServiceBinding | undefined>(binding: T): T;
	/** Count calls made through something other than a wrapped binding. */
	add(calls: number): void;
	/** Calls an optional step may still make. */
	remaining(): number;
}

export function createServiceCallMeter(): ServiceCallMeter {
	let used = 0;
	return {
		binding<T extends ServiceBinding | undefined>(binding: T): T {
			if (!binding) return binding;
			const counted: ServiceBinding = {
				fetch: (input, init) => {
					used++;
					return binding.fetch(input, init);
				},
			};
			return counted as T;
		},
		add(calls) {
			used += calls;
		},
		remaining: () => Math.max(0, SERVICE_CALLS_PER_REQUEST - SERVICE_CALLS_RESERVED - used),
	};
}
