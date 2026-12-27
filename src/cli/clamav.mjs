// SPDX-License-Identifier: BUSL-1.1
import { spawn } from 'node:child_process';

export function scanWithClam(bytes, launch = spawn) {
	return new Promise((resolve, reject) => {
		const child = launch('clamscan', ['--stdout', '--alert-encrypted=yes', '--alert-exceeds-max=yes', '--fail-if-cvd-older-than=2', '-'], {
			stdio: ['pipe', 'pipe', 'ignore'],
			timeout: 25000,
			killSignal: 'SIGKILL',
			env: { PATH: process.env.PATH },
		});
		let output = '';
		child.stdout.on('data', (part) => {
			output += part.toString();
			if (output.length > 4096) child.kill('SIGKILL');
		});
		child.on('error', reject);
		child.stdin.on('error', reject);
		child.on('close', (code) => {
			if (code === 1) return resolve('infected');
			// Even 'stdin: OK' can accompany an empty engine. Require positive controls.
			if (
				code === 0 &&
				/^stdin: OK$/m.test(output) &&
				/^Known viruses: [1-9]\d*$/m.test(output) &&
				/^Scanned files: [1-9]\d*$/m.test(output) &&
				/^Infected files: 0$/m.test(output) &&
				!/ERROR|WARNING|FOUND/i.test(output)
			)
				return resolve('clean');
			reject(new Error('Inconclusive malware scan'));
		});
		child.stdin.end(bytes);
	});
}
