// SPDX-License-Identifier: BUSL-1.1

import { readJsonResponseCapped } from './response-body';

/** Only the owned index's fixed 503 codes identify its sibling-only /sans route.
 * Legacy bindings may return arbitrary error bodies. Bound the time and bytes
 * spent identifying the source, and never forward upstream error text. */
export async function readCtIndexFault(response: Response, signal: AbortSignal) {
	const deadline = AbortSignal.any([signal, AbortSignal.timeout(250)]);
	const body = await readJsonResponseCapped<{ error?: unknown }>(response, 1024, deadline);
	const code = body?.error;
	return code === 'ct_index_timeout' || code === 'ct_index_unavailable' || code === 'index_not_ready' ? code : null;
}
