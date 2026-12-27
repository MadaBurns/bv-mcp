// SPDX-License-Identifier: BUSL-1.1
// Loopback only. Terminate HTTPS at the private reverse proxy.
import { scanWithClam } from '../src/cli/clamav.mjs';
import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const limit = 2 * 1024 * 1024;
const fingerprint = (value) => createHash('sha256').update(value).digest();

export function createScanner(token, scan = scanWithClam) {
	if (!token || token.length < 32) throw new Error('Set a dedicated VAULT_SCAN_TOKEN of at least 32 characters');
	let busy = false;
	return createServer({ requestTimeout: 15000, headersTimeout: 5000 }, async (req, res) => {
		const deny = (status) => res.writeHead(status, { Connection: 'close' }).end();
		if (req.method !== 'POST' || req.url !== '/scan') return deny(404);
		if (!timingSafeEqual(fingerprint(req.headers.authorization ?? ''), fingerprint('Bearer ' + token))) return deny(403);
		if (req.headers['content-type'] !== 'application/octet-stream' || req.headers['content-encoding']) return deny(415);
		if (busy) return deny(503);
		busy = true;
		try {
			const chunks = [];
			let length = 0;
			for await (const chunk of req) {
				length += chunk.length;
				if (length > limit) return deny(413);
				chunks.push(chunk);
			}
			if (!length) return deny(400);
			const bytes = Buffer.concat(chunks);
			const result = await scan(bytes);
			if (result !== 'clean' && result !== 'infected') return deny(503);
			res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
			res.end(JSON.stringify({ result, engine: 'ClamAV', sha256: fingerprint(bytes).toString('hex') }));
		} catch {
			deny(503);
		} finally {
			busy = false;
		}
	});
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	createScanner(process.env.VAULT_SCAN_TOKEN).listen(Number(process.env.PORT ?? 8789), '127.0.0.1');
}
