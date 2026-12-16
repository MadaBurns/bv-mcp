// SPDX-License-Identifier: BUSL-1.1
/**
 * The compressed form of an ObservationBatch on the `bv-ct-index-entries` queue. Queues counts operations per 64 KB
 * written, read and deleted, so a batch cut at 120 KB of JSON costs two of each; deflated it fits in one.
 *
 * Wire form: `{ v: 2, z }`, where `z` is the base64 of the batch's JSON deflated with `deflate-raw` (the codec's own
 * compression). A message without `v` is a plain batch from before this form and is read as it always was, so
 * messages already queued during a deploy are still accepted.
 *
 * Both producers default to plain writes during the reader rollout. When enabled, send an envelope only if the
 * entire serialized message (including base64 overhead) is smaller than the plain batch.
 */

import { MAX_MESSAGE_BYTES } from './tailer/observations';
import type { ObservationBatch, QueueEnvelope } from './types';

/** No legitimate sender compresses more than one cut batch per queue message. */
export const MAX_INFLATED_BYTES = MAX_MESSAGE_BYTES;
/** The `v` of the compressed form. */
export const ENVELOPE_VERSION = 2;
const ENVELOPE_OVERHEAD = JSON.stringify({ v: ENVELOPE_VERSION, z: '' }).length;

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

/** Serialize inside the producer's concurrency limit, before committing its cursor. */
export async function encodeMessageBody(batch: ObservationBatch, compress: boolean): Promise<ObservationBatch | QueueEnvelope> {
	if (!compress) return batch;
	const plain = new Blob([JSON.stringify(batch)]);
	if (plain.size > MAX_MESSAGE_BYTES) throw new RangeError('entries batch exceeds the queue byte budget');
	const stream = plain.stream().pipeThrough(new CompressionStream('deflate-raw'));
	const z = toBase64(new Uint8Array(await new Response(stream).arrayBuffer()));
	// The envelope contains only ASCII, so its string and UTF-8 byte lengths agree.
	return ENVELOPE_OVERHEAD + z.length < plain.size ? { v: ENVELOPE_VERSION, z } : batch;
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
export async function readMessageBody(body: unknown): Promise<unknown> {
	if (!isEnvelope(body)) return body;
	return JSON.parse(await inflate(fromBase64(body.z), MAX_INFLATED_BYTES));
}
