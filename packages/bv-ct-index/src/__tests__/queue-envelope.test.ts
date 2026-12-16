// SPDX-License-Identifier: BUSL-1.1
/**
 * The compressed queue message (src/queue-envelope.ts) and the indexer's two ways of reading a message body: the
 * `{ v: 2, z }` envelope and the plain batch from before it.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { indexEntries } from '../indexer/write';
import { MAX_INFLATED_BYTES, encodeMessageBody, readMessageBody } from '../queue-envelope';
import { MAX_MESSAGE_BYTES, toBatches } from '../tailer/observations';
import type { NameObservation, ObservationBatch } from '../types';
import { T, applyCatalog, batchBody, catalog, fakeBatch, obs, sib, testEnv } from './indexer-harness';

beforeEach(applyCatalog);

const encoder = new TextEncoder();

/** A message body as the queue delivers it: the JSON the producer sent, parsed again. */
const delivered = (body: unknown): unknown => JSON.parse(JSON.stringify(body));

async function deflateToBase64(text: string): Promise<string> {
	const stream = new Blob([text]).stream().pipeThrough(new CompressionStream('deflate-raw'));
	const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
	let binary = '';
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary);
}

/** Deterministic pseudo-random hex, so a batch is not made of repeats a compressor would flatten. */
function hex(seed: number, length: number): string {
	let state = seed >>> 0 || 1;
	let out = '';
	while (out.length < length) {
		state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
		out += state.toString(16).padStart(8, '0');
	}
	return out.slice(0, length);
}

/** Synthetic name rows with random labels and certificate details, cut into batches at the tailer's limit. */
function fullSizeBatch(): ObservationBatch {
	const names: NameObservation[] = [];
	for (let i = 0; i < 1_200; i++) {
		names.push(
			obs(`${hex(i * 7 + 1, 12)}.${hex(i * 13 + 5, 9)}.example.com`, {
				issuer: 'Synthetic CA',
				firstSeen: 1_700_000_000 + i,
				details: {
					notBefore: 1_700_000_000 + i,
					serial: hex(i * 31 + 3, 32),
					keyType: 'ec',
					keyBits: 256,
					sigAlg: 'ecdsa-with-SHA256',
					sanCount: 2,
				},
			}),
		);
	}
	const [first] = toBatches('synthetic-log', 0, names.length, { names, siblings: [] });
	return first!;
}

describe('queue envelope', () => {
	it('a compressed batch round-trips to the same observations', async () => {
		const batch = batchBody([obs('www.example.com'), obs('*.example.com', { issuer: 'E5' })], [sib('example.com', 'example.org')]);
		const body = delivered(await encodeMessageBody(batch, true));
		expect(body).toEqual({ v: 2, z: expect.any(String) });
		expect(await readMessageBody(body)).toEqual(JSON.parse(JSON.stringify(batch)));

		const env = testEnv();
		const queue = fakeBatch('bv-ct-index-entries', [body]);
		expect(await indexEntries(queue, env, T)).toEqual({ killed: false, names: 2, siblings: 1, rejected: 0 });
		expect(queue.ackedAll).toBe(true);
		expect((await catalog()).map((run) => run.rows)).toEqual([2, 1]);
	});

	it('a plain batch from before the change is still accepted', async () => {
		const env = testEnv();
		const queue = fakeBatch('bv-ct-index-entries', [batchBody([obs('www.example.com')], [sib('example.com', 'example.org')])]);
		expect(await indexEntries(queue, env, T)).toEqual({ killed: false, names: 1, siblings: 1, rejected: 0 });
		expect(queue.ackedAll).toBe(true);
		expect(queue.acked).toEqual([]);
		expect((await catalog()).map((run) => run.rows)).toEqual([1, 1]);
	});

	it('indexes both formats together and drops only the corrupt body without logging its contents', async () => {
		const compressed = await encodeMessageBody(batchBody([obs('v2.example.com'), obs('another.example.com')]), true);
		expect(compressed).toMatchObject({ v: 2 });
		const malformed = { v: 2, z: await deflateToBase64('synthetic-private-marker') };
		const queue = fakeBatch('bv-ct-index-entries', [batchBody([obs('plain.example.com')]), malformed, compressed]);
		const log = vi.spyOn(console, 'error').mockImplementation(() => {});
		try {
			expect(await indexEntries(queue, testEnv(), T)).toEqual({ killed: false, names: 3, siblings: 0, rejected: 1 });
			expect(queue.acked).toEqual(['m1']);
			expect(queue.ackedAll).toBe(true);
			expect(log).toHaveBeenCalledWith('bv-ct-index indexer: dropping malformed message m1');
			expect(JSON.stringify(log.mock.calls)).not.toContain('synthetic-private');
		} finally {
			log.mockRestore();
		}
	});

	it('does not inflate a single message beyond the producer byte budget', () => {
		expect(MAX_INFLATED_BYTES).toBe(MAX_MESSAGE_BYTES);
	});

	it('an envelope that inflates past the cap is rejected and not retried', async () => {
		const oversized = JSON.stringify({
			logId: 'x',
			startIndex: 0,
			endIndex: 0,
			names: [],
			siblings: [],
			pad: 'a'.repeat(MAX_INFLATED_BYTES),
		});
		expect(oversized.length).toBeGreaterThan(MAX_INFLATED_BYTES);
		const z = await deflateToBase64(oversized);
		expect(z.length).toBeLessThan(100_000); // small on the wire, which is what the cap is for
		const env = testEnv();
		const queue = fakeBatch('bv-ct-index-entries', [{ v: 2, z }, batchBody([obs('www.example.com')])]);
		const outcome = await indexEntries(queue, env, T);

		expect(outcome).toEqual({ killed: false, names: 1, siblings: 0, rejected: 1 });
		expect(queue.acked).toEqual(['m0']);
		expect(queue.retriedAll).toBeNull();
		expect(queue.ackedAll).toBe(true);
	});

	it('an envelope with invalid base64 is rejected and not retried', async () => {
		const env = testEnv();
		const notDeflate = btoa('this is base64 but not a deflate stream');
		const queue = fakeBatch('bv-ct-index-entries', [
			{ v: 2, z: '!!! not base64 !!!' },
			{ v: 2, z: notDeflate },
			batchBody([obs('www.example.com')]),
		]);
		const outcome = await indexEntries(queue, env, T);

		expect(outcome).toEqual({ killed: false, names: 1, siblings: 0, rejected: 2 });
		expect(queue.acked).toEqual(['m0', 'm1']);
		expect(queue.retriedAll).toBeNull();
	});

	it('an envelope whose contents fail the batch shape check is rejected and not retried', async () => {
		const env = testEnv();
		const queue = fakeBatch('bv-ct-index-entries', [{ v: 2, z: await deflateToBase64(JSON.stringify({ names: 'no', siblings: [] })) }]);
		expect(await indexEntries(queue, env, T)).toMatchObject({ names: 0, siblings: 0, rejected: 1 });
		expect(queue.acked).toEqual(['m0']);
		expect(queue.retriedAll).toBeNull();
	});

	it('stays plain for an expanding envelope or a disabled writer', async () => {
		const small = batchBody([]);
		expect(await encodeMessageBody(small, true)).toBe(small);
		const batch = fullSizeBatch();
		expect(await encodeMessageBody(batch, false)).toBe(batch);
	});

	it('refuses to queue an envelope larger than its consumer can decode', async () => {
		const batch = { ...batchBody([]), logId: 'x'.repeat(MAX_MESSAGE_BYTES) };
		await expect(encodeMessageBody(batch, true)).rejects.toThrow('byte budget');
	});

	it('a full-size batch compresses to under the message limit', async () => {
		const batch = fullSizeBatch();
		const plainBytes = encoder.encode(JSON.stringify(batch)).byteLength;
		// Cut at the limit: the first of several batches, so it is as full as a batch gets.
		expect(plainBytes).toBeGreaterThan(MAX_MESSAGE_BYTES - 2_000);
		expect(plainBytes).toBeLessThanOrEqual(MAX_MESSAGE_BYTES);

		const body = await encodeMessageBody(batch, true);
		const sentBytes = encoder.encode(JSON.stringify(body)).byteLength;
		expect(body).toMatchObject({ v: 2 });
		expect(sentBytes).toBeLessThan(64_000);
		expect(await readMessageBody(delivered(body))).toEqual(JSON.parse(JSON.stringify(batch)));
	});
});
