// SPDX-License-Identifier: BUSL-1.1
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createRequire } from 'node:module';

// workerd asks Windows for a free loopback port (port 0). On machines whose
// dynamic range starts at 1024, that can give Miniflare a URL Fetch rejects.
// Bind without listening so the allocator skips these ports. No system-wide
// port exclusions, open servers, or changes to Fetch's blocked-port policy.
const reserve = String.raw`
$ErrorActionPreference = 'Stop'
$held = @()
try {
    $range = Get-NetTCPSetting -SettingName Internet
    $start = $range.DynamicPortRangeStartPort
    $end = $start + $range.DynamicPortRangeNumberOfPorts
    if ($start -le 0 -or $end -le $start) { throw 'Invalid Windows TCP dynamic port range' }
    foreach ($port in [int[]]($env:VITEST_FETCH_PORTS -split ',')) {
        if ($port -lt $start -or $port -ge $end) { continue }
        $socket = [Net.Sockets.Socket]::new('InterNetwork', 'Stream', 'Tcp')
        $socket.ExclusiveAddressUse = $true
        try {
            $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, $port))
            $held += $socket
        } catch [Net.Sockets.SocketException] {
            $socket.Dispose()
            # Ports already in use or reserved are unavailable to workerd too.
            if ($_.Exception.SocketErrorCode -notin 'AddressAlreadyInUse', 'AccessDenied') { throw }
        }
    }
    [Console]::WriteLine('ready')
    [void][Console]::ReadLine()
} finally {
    foreach ($socket in $held) { $socket.Dispose() }
}
`;

export function miniflareBlockedPorts() {
	// Use the same Undici installation as Miniflare, including nested installs.
	const require = createRequire(createRequire(import.meta.url).resolve('miniflare'));
	const { badPorts } = require('undici/lib/web/fetch/constants.js');
	return badPorts.map(Number);
}

export default async function setup() {
	if (process.platform !== 'win32') return;
	const guard = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', reserve], {
		env: { ...process.env, VITEST_FETCH_PORTS: miniflareBlockedPorts().join(',') },
		stdio: ['pipe', 'pipe', 'inherit'],
		windowsHide: true,
	});
	const closed = once(guard, 'close');
	const ready = await Promise.race([once(guard.stdout, 'data'), closed]);
	if (String(ready[0]).trim() !== 'ready') {
		guard.stdin.end();
		throw new Error('Failed to reserve Windows test ports before Miniflare startup');
	}
	return async () => {
		if (guard.exitCode !== null || guard.signalCode !== null) throw new Error('Windows test port guard stopped before teardown');
		// Closing stdin also releases the sockets if the Vitest parent dies.
		guard.stdin.end();
		const [code] = await closed;
		if (code !== 0) throw new Error(`Windows test port guard exited with code ${code}`);
	};
}
