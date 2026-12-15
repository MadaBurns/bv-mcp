// SPDX-License-Identifier: BUSL-1.1
/**
 * The compressed form of an ObservationBatch on the `bv-ct-index-entries` queue. Queues counts operations per 64 KB
 * written, read and deleted, so a batch cut at 120 KB of JSON costs two of each; deflated it fits in one.
 *
 * Wire form: `{ v: 2, z }`, where `z` is the base64 of the batch's JSON deflated with `deflate-raw` (the codec's own
 * compression). A message without `v` is a plain batch from before this form and is read as it always was, so
 * messages already queued during a deploy are still accepted.
 *
 * The tailer cuts batches on the plain JSON size (tailer/observations.ts MAX_MESSAGE_BYTES), so the compressed body is
 * always far below the message limit and needs no second size pass.
 */

import type { ObservationBatch, QueueEnvelope } from './types';

/** Most bytes an envelope may inflate to: a bad or hostile message cannot cost the consumer more memory than this. */
export const MAX_INFLATED_BYTES = 8 * 1024 * 1024;
/** The `v` of the compressed form. */
export const ENVELOPE_VERSION = 2;

/** Bytes to base64 in slices, so no argument list passed to String.fromCharCode grows with the batch. */
const SLICE = 0x8000;

function toBase64(bytes: Uint8Array): string {
	let binary = '';
	for (let i = 0; i < bytes.length; i += SLICE) binary += String.fromCharCode(...bytes.subarray(i, i + SLICE));
	return btoa(binary);
}

/** The bytes of a base64 string; throws on invalid base64. */
function fromBase64(text: string): Uint8Array {
	const binary = atob(text);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}

/** The message body for a cut batch: its JSON, deflated and base64-encoded. */
export async function toEnvelope(batch: ObservationBatch): Promise<QueueEnvelope> {
	const stream = new Blob([JSON.stringify(batch)]).stream().pipeThrough(new CompressionStream('deflate-raw'));
	return { v: ENVELOPE_VERSION, z: toBase64(new Uint8Array(await new Response(stream).arrayBuffer())) };
}

/** Whether a message body is the compressed form (v 2 with a string z). Anything without `v` is a plain batch. */
export function isEnvelope(body: unknown): body is QueueEnvelope {
	if (typeof body !== 'object' || body === null || Array.isArray(body)) return false;
	const fields = body as Record<string, unknown>;
	return fields.v === ENVELOPE_VERSION && typeof fields.z === 'string';
}

/** Inflates `bytes`, reading in chunks and stopping with an error once more than `limit` bytes have come out. */
async function inflate(bytes: Uint8Array, limit: number): Promise<string> {
	const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > limit) {
			await reader.cancel().catch(() => undefined);
			throw new RangeError(`envelope inflates past ${limit} bytes`);
		}
		chunks.push(value);
	}
	const out = new Uint8Array(total);
	let at = 0;
	for (const chunk of chunks) {
		out.set(chunk, at);
		at += chunk.byteLength;
	}
	return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(out);
}

/**
 * The plain batch body a message carries: an envelope is decoded and inflated (throws on invalid base64, a corrupt
 * stream, a body past the cap or invalid JSON); any other body is returned unchanged for the caller's shape check.
 */
export async function readMessageBody(body: unknown, limit = MAX_INFLATED_BYTES): Promise<unknown> {
	if (!isEnvelope(body)) return body;
	return JSON.parse(await inflate(fromBase64(body.z), limit));
}
