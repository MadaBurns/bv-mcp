// SPDX-License-Identifier: BUSL-1.1
/**
 * Kept sign-ins: the `refresh_token` grant behind ENABLE_KEPT_SIGN_IN.
 *
 * bv-web owns every kept sign-in: who approved it, when it ends, and whether the person and the
 * plan still stand. This Worker makes the renewal codes and asks bv-web before each renewal, over
 * the BV_WEB binding and with the key it already uses for entitlements. Only SHA-256 digests of a
 * code cross that binding, and nothing here stores one.
 *
 * A code is `bvr_<handle>_<version>_<secret>`. The handle finds bv-web's row. The version is the
 * subject's token version when it was issued, so `/internal/oauth/revoke-subject` ends renewals as
 * well as access tokens. The digest covers the whole code, so no part can be swapped.
 *
 * Each code's successor is derived from the code with the signing secret. A client that lost an
 * answer and asks again gets the same successor, and nothing has to be stored to allow that.
 */
import { z } from 'zod';
import { PaidOAuthEntitlementResponseSchema } from '../schemas/oauth';
import { disposeUnreadResponseBody, readJsonResponseCapped } from '../lib/response-body';
import { sha256Hex } from './jwks';

export const RENEWAL_SCOPE = 'offline_access';
export const RENEWAL_GRANT_TYPE = 'refresh_token';

const TIMEOUT_MS = 5_000;
const MAX_ANSWER_BYTES = 64 * 1024;
const CODE_SHAPE = /^bvr_([0-9a-f]{32})_([1-9][0-9]{0,14})_[0-9a-f]{64}$/;

export interface KeptSignInEnv {
	ENABLE_KEPT_SIGN_IN?: string;
	BV_WEB?: Fetcher;
	BV_WEB_INTERNAL_KEY?: string;
}

/** Only exactly 'true' turns kept sign-ins on; unset, blank or anything else is off. */
export function keptSignInEnabled(env: KeptSignInEnv): boolean {
	return env.ENABLE_KEPT_SIGN_IN === 'true';
}

/** bv-web could not answer. Always reported as retryable, never as a refusal. */
export class KeptSignInUnavailableError extends Error {}

export interface RenewalCode {
	code: string;
	handle: string;
	version: number;
}

function toHex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function formatCode(handle: string, version: number, secret: Uint8Array): RenewalCode {
	return { code: `bvr_${handle}_${version}_${toHex(secret)}`, handle, version };
}

/** The first code of a kept sign-in: 256 random bits. */
export function firstRenewalCode(handle: string, version: number): RenewalCode {
	return formatCode(handle, version, crypto.getRandomValues(new Uint8Array(32)));
}

export function parseRenewalCode(code: string): RenewalCode | null {
	const match = CODE_SHAPE.exec(code);
	if (!match) return null;
	const version = Number(match[2]);
	return Number.isSafeInteger(version) ? { code, handle: match[1], version } : null;
}

/** The one code that may follow `current`. Useless to anyone without both it and the signing secret. */
export async function nextRenewalCode(current: RenewalCode, signingSecret: string): Promise<RenewalCode> {
	const encoder = new TextEncoder();
	const key = await crypto.subtle.importKey('raw', encoder.encode(signingSecret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
	const mac = await crypto.subtle.sign('HMAC', key, encoder.encode(`bv-mcp/renewal-code/v1\n${current.code}`));
	return formatCode(current.handle, current.version, new Uint8Array(mac));
}

const AnswerSchema = z.discriminatedUnion('ok', [
	z.object({
		ok: z.literal(true),
		/** Epoch seconds at which the kept sign-in ends for good. */
		expiresAt: z.number().int().positive(),
		entitlement: PaidOAuthEntitlementResponseSchema.optional(),
	}),
	z.object({ ok: z.literal(false) }),
]);
type Answer = z.infer<typeof AnswerSchema>;
export type Entitlement = z.infer<typeof PaidOAuthEntitlementResponseSchema>;

type Call = { op: 'start' | 'check'; codeHash: string } | { op: 'renew'; codeHash: string; nextHash: string };

async function ask(env: KeptSignInEnv, body: Call & { handle: string; clientId: string }): Promise<Answer> {
	if (!env.BV_WEB || !env.BV_WEB_INTERNAL_KEY) throw new KeptSignInUnavailableError('BV_WEB is not configured');
	let response: Response;
	let raw: unknown;
	try {
		const signal = AbortSignal.timeout(TIMEOUT_MS);
		response = await env.BV_WEB.fetch(
			new Request('https://internal/api/internal/mcp/kept-sign-in', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${env.BV_WEB_INTERNAL_KEY}` },
				body: JSON.stringify(body),
				signal,
				redirect: 'manual',
			}),
		);
		raw = response.ok ? await readJsonResponseCapped(response, MAX_ANSWER_BYTES, signal) : await disposeUnreadResponseBody(response);
	} catch {
		throw new KeptSignInUnavailableError('kept sign-in call failed');
	}
	const answer = AnswerSchema.safeParse(raw);
	if (!answer.success) throw new KeptSignInUnavailableError(`kept sign-in answer unusable (status ${response.status})`);
	return answer.data;
}

/** Hand bv-web the first code's digest. False when bv-web refuses. */
export async function startKeptSignIn(env: KeptSignInEnv, first: RenewalCode, clientId: string): Promise<boolean> {
	return (await ask(env, { op: 'start', handle: first.handle, clientId, codeHash: await sha256Hex(first.code) })).ok;
}

function entitlementOf(answer: Answer): Entitlement | null {
	if (!answer.ok) return null;
	if (!answer.entitlement) throw new KeptSignInUnavailableError('kept sign-in answer has no entitlement');
	return answer.entitlement;
}

/** The entitlement a renewal would carry now, or null when refused. Spends nothing. */
export async function checkKeptSignIn(env: KeptSignInEnv, current: RenewalCode, clientId: string): Promise<Entitlement | null> {
	const codeHash = await sha256Hex(current.code);
	return entitlementOf(await ask(env, { op: 'check', handle: current.handle, clientId, codeHash }));
}

/** Spend `current` for `next`. Null when refused. */
export async function renewKeptSignIn(
	env: KeptSignInEnv,
	current: RenewalCode,
	next: RenewalCode,
	clientId: string,
): Promise<Entitlement | null> {
	const [codeHash, nextHash] = await Promise.all([sha256Hex(current.code), sha256Hex(next.code)]);
	return entitlementOf(await ask(env, { op: 'renew', handle: current.handle, clientId, codeHash, nextHash }));
}

/** The scope to grant. `offline_access` is granted only together with a renewal code. */
export function grantedScope(requested: string | undefined, renewable: boolean): string {
	const scopes = (requested ?? 'mcp').split(' ').filter((scope) => scope && (renewable || scope !== RENEWAL_SCOPE));
	return scopes.length > 0 ? scopes.join(' ') : 'mcp';
}
