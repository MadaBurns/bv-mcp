// SPDX-License-Identifier: BUSL-1.1
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { once } from 'node:events';
import { scanWithClam } from '../src/cli/clamav.mjs';
import { createScanner } from './vault-scanner.mjs';

test('checks positive engine controls, infection and failure', async () => {
	const run = (count, exit) =>
		scanWithClam(Buffer.from('sample'), () =>
			spawn(process.execPath, [
				'-e',
				`process.stdin.resume();process.stdin.on('end',()=>{console.log('stdin: OK\\nKnown viruses: ${count}\\nScanned files: 1\\nInfected files: 0');process.exitCode=${exit}})`,
			]),
		);
	assert.equal(await run(1, 0), 'clean');
	assert.equal(await run(1, 1), 'infected');
	await assert.rejects(run(0, 0));
	await assert.rejects(run(1, 2));
});
test('authenticates requests and returns a digest of precisely the streamed input', async () => {
	const token = randomBytes(32).toString('hex');
	const server = createScanner(token, async () => 'clean');
	server.listen(0, '127.0.0.1');
	await once(server, 'listening');
	try {
		const request = (secret) =>
			fetch('http://127.0.0.1:' + server.address().port + '/scan', {
				method: 'POST',
				headers: { Authorization: 'Bearer ' + secret, 'Content-Type': 'application/octet-stream' },
				body: 'proof',
			});
		assert.equal((await request('wrong')).status, 403);
		assert.deepEqual(await (await request(token)).json(), {
			engine: 'ClamAV',
			result: 'clean',
			sha256: createHash('sha256').update('proof').digest('hex'),
		});
	} finally {
		server.close();
	}
});
