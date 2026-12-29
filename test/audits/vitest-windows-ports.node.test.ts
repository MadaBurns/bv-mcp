// SPDX-License-Identifier: BUSL-1.1
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:net';
import { expect, it } from 'vitest';
import { miniflareBlockedPorts } from '../../scripts/vitest-windows-ports.mjs';

function canBind(port: number): Promise<boolean> {
	return new Promise((resolve, reject) => {
		const server = createServer();
		server.once('error', (error: NodeJS.ErrnoException) => {
			if (error.code === 'EADDRINUSE' || error.code === 'EACCES') resolve(false);
			else reject(error);
		});
		server.listen(port, '127.0.0.1', () => server.close(() => resolve(true)));
	});
}

it('keeps Fetch-blocked ports out of the Windows Miniflare allocation range', async () => {
	const ports = miniflareBlockedPorts();
	expect(ports).toContain(6667);
	expect(await canBind(0)).toBe(true);
	if (process.platform !== 'win32') return;

	const range = execFileSync(
		'powershell.exe',
		[
			'-NoProfile',
			'-NonInteractive',
			'-Command',
			'$tcp = Get-NetTCPSetting -SettingName Internet; $tcp.DynamicPortRangeStartPort; $tcp.DynamicPortRangeNumberOfPorts',
		],
		{ encoding: 'utf8', windowsHide: true },
	);
	const [start, count] = range.trim().split(/\s+/).map(Number);
	expect(start).toBeGreaterThan(0);
	expect(count).toBeGreaterThan(0);
	for (const port of ports) {
		if (port >= start && port < start + count) expect(await canBind(port), `unreserved port ${port}`).toBe(false);
	}
});
