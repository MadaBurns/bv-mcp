// SPDX-License-Identifier: BUSL-1.1

import { SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';

const url = 'https://example.test/favicon.ico';

describe('Public connector favicon', () => {
	it('serves a cacheable multi-size ICO without MCP credentials', async () => {
		const response = await SELF.fetch(url);
		expect(response.status).toBe(200);
		expect(response.headers.get('content-type')).toBe('image/x-icon');
		expect(response.headers.get('cache-control')).toBe('public, max-age=86400');
		expect(response.headers.get('x-content-type-options')).toBe('nosniff');
		const icon = new DataView(await response.arrayBuffer());
		expect(icon.getUint16(0, true)).toBe(0);
		expect(icon.getUint16(2, true)).toBe(1);
		const count = icon.getUint16(4, true);
		expect(count).toBeGreaterThan(1);
		for (let i = 0; i < count; i++) {
			const entry = 6 + i * 16;
			const size = icon.getUint32(entry + 8, true);
			const offset = icon.getUint32(entry + 12, true);
			expect(size).toBeGreaterThan(0);
			expect(offset).toBeGreaterThanOrEqual(6 + count * 16);
			expect(offset + size).toBeLessThanOrEqual(icon.byteLength);
		}
	});

	it('answers HEAD with the same image metadata and no body', async () => {
		const response = await SELF.fetch(url, { method: 'HEAD' });
		expect(response.status).toBe(200);
		expect(response.headers.get('content-type')).toBe('image/x-icon');
		expect(response.headers.get('cache-control')).toBe('public, max-age=86400');
		expect((await response.arrayBuffer()).byteLength).toBe(0);
	});

	it('leaves unrelated paths and unsupported methods unhandled', async () => {
		expect((await SELF.fetch(url + '/extra')).status).toBe(404);
		expect((await SELF.fetch(url, { method: 'POST' })).status).toBe(404);
	});
});
