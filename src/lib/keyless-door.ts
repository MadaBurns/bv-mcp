// SPDX-License-Identifier: BUSL-1.1

/**
 * The keyless doors: one named entry point per trusted caller on this Cloudflare
 * account, each usable without an API key and each with fixed rights.
 *
 * Only a Worker (or a local process) that can bind to this Worker by service name
 * and entry point name can reach one; the public internet reaches the default
 * handler. Recognition is by OBJECT IDENTITY, like the bound public door
 * (`bound-door.ts`): the entry point records the `Request` object it hands to the
 * app in a module-private `WeakMap`. No header, query string or body can add an
 * entry, so none can claim a door's rights.
 */

import type { McpApiKeyTier } from './config';
import type { TierAuthResult } from './tier-auth';
import { BOUND_DOOR_METHODS, BOUND_DOOR_PATH, markBoundDoorRequest } from './bound-door';
import { LEGACY_BRAND_OWNER_PROOF_HEADER } from './brand-audit-legacy-owner-proof';

/** Who is calling. Also the stable name written to the access log's `client_type` column. */
export type KeylessCaller = 'tracker' | 'mobile' | 'operator';

interface KeylessDoorRights {
	/** The only path the door serves. Exact match. */
	path: string;
	methods: readonly string[];
	/** Tier on `/mcp`. `null` = no rights there; the door's path is authorized by its own route. */
	tier: McpApiKeyTier | null;
}

/** The whole grant of each door. A new caller gets its own row and its own entry point class. */
export const KEYLESS_DOORS: Readonly<Record<KeylessCaller, KeylessDoorRights>> = {
	/** `developer`: the lowest tier that includes every tool this caller uses (`map_supply_chain` is paid-only). */
	tracker: { path: BOUND_DOOR_PATH, methods: BOUND_DOOR_METHODS, tier: 'developer' },
	/** Runs as the internal door's `mobile` principal (`src/internal.ts`): `scan_domain` only, no batch. */
	mobile: { path: '/internal/tools/call', methods: ['POST'], tier: null },
	/** Owner rights. `OWNER_ALLOW_IPS` does not apply: a bound call has no client IP to check. */
	operator: { path: BOUND_DOOR_PATH, methods: BOUND_DOOR_METHODS, tier: 'owner' },
};

/** Everything a caller could send that the app reads as a credential or a client IP. */
const DROPPED_HEADERS = ['cf-connecting-ip', 'authorization', 'x-api-key', LEGACY_BRAND_OWNER_PROOF_HEADER] as const;

const KEYLESS_REQUESTS = new WeakMap<Request, KeylessCaller>();

/**
 * Copy `request` without credentials or a claimed client IP, and record the copy as `caller`'s.
 * Called by the named entry points only.
 */
export function admitKeylessRequest(request: Request, caller: KeylessCaller): Request {
	const url = new URL(request.url);
	url.searchParams.delete('api_key');
	const headers = new Headers(request.headers);
	for (const name of DROPPED_HEADERS) headers.delete(name);
	const admitted = new Request(new Request(url, request), { headers });
	markBoundDoorRequest(admitted);
	KEYLESS_REQUESTS.set(admitted, caller);
	return admitted;
}

/** The caller whose keyless door admitted this `Request` object, or `undefined` for every other request. */
export function keylessDoorCaller(request: Request): KeylessCaller | undefined {
	return KEYLESS_REQUESTS.get(request);
}

/** Rate-limit bucket for a keyless caller, in place of the client IP it does not have. */
export function keylessRatePrincipal(caller: KeylessCaller): string {
	return `keyless-door:${caller}`;
}

/**
 * The caller's `/mcp` identity. The principal is a domain-separated digest, the same shape as every
 * other principal, so quotas, concurrency, session-creation limits and ownership are the door's own.
 * It carries no `credentialHash`, because there is no credential to look up downstream.
 */
export async function keylessDoorAuth(caller: KeylessCaller): Promise<TierAuthResult> {
	const { tier } = KEYLESS_DOORS[caller];
	if (!tier) return { authenticated: false };
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`keyless-door\0${caller}`)));
	const keyHash = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
	return { authenticated: true, tier, keyHash, ownerIpGate: tier === 'owner' ? 'not_required' : 'not_applicable' };
}
