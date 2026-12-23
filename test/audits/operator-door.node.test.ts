// SPDX-License-Identifier: BUSL-1.1

/**
 * The keyless helper for operator scripts: only the holder of the run token gets through its
 * loopback port, the command it runs finds the door in its environment, and nothing is left
 * running when the command ends or the helper is interrupted. The service binding itself is
 * replaced by a stand-in here.
 */

import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { doorEnvironment, runThroughDoor, startDoorServer } from '../../scripts/operator-door.mjs';

const echo = vi.fn(
	async (url: string, init: { headers: Record<string, string> }) =>
		new Response(JSON.stringify({ url, headers: init.headers }), { headers: { 'content-type': 'application/json' } }),
);

const dirs: string[] = [];
afterEach(() => {
	echo.mockClear();
	for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
	const dir = mkdtempSync(join(tmpdir(), 'bv-door-test-'));
	dirs.push(dir);
	return dir;
}

const alive = (pid: number): boolean => {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
};

describe('operator door server', () => {
	it('listens on loopback and refuses a request without the run token', async () => {
		const server = await startDoorServer(echo, 'run-token');
		try {
			expect(server.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
			for (const authorization of [undefined, 'Bearer wrong-toke', 'Bearer other', 'run-token']) {
				const response = await fetch(`${server.url}/mcp`, { method: 'POST', headers: authorization ? { authorization } : {} });
				expect(response.status).toBe(401);
			}
			expect(echo).not.toHaveBeenCalled();
		} finally {
			await server.close();
		}
	});

	it('forwards an admitted request without the token, keeping the path on the door host', async () => {
		const server = await startDoorServer(echo, 'run-token');
		try {
			const response = await fetch(`${server.url}//elsewhere.example/mcp`, {
				method: 'POST',
				headers: { authorization: 'Bearer run-token', 'mcp-session-id': 's1' },
				body: '{}',
			});
			const seen = (await response.json()) as { url: string; headers: Record<string, string> };
			expect(new URL(seen.url).host).toBe('dns-mcp.blackveilsecurity.com');
			expect(seen.headers['mcp-session-id']).toBe('s1');
			expect(seen.headers).not.toHaveProperty('authorization');
		} finally {
			await server.close();
		}
	});
});

describe('running a command through the door', () => {
	it('hands the command the door address and a fresh token in place of any real key, then stops', async () => {
		const out = join(scratch(), 'env.json');
		const dispose = vi.fn(async () => {});
		const script = `
			fetch(process.env.BV_MCP_ENDPOINT, { headers: { authorization: 'Bearer ' + process.env.BV_API_KEY } }).then((r) => {
				require('node:fs').writeFileSync(${JSON.stringify(out)}, JSON.stringify({ status: r.status, env: process.env }));
				process.exit(3);
			});`;
		const code = await runThroughDoor(['--', process.execPath, '-e', script], {
			connect: async () => ({ fetch: echo, dispose }),
			env: { ...process.env, BV_API_KEY: 'ambient', BV_INTERNAL_DEV_KEY: 'ambient' },
		});

		expect(code).toBe(3);
		expect(dispose).toHaveBeenCalledOnce();
		const { status, env } = JSON.parse(readFileSync(out, 'utf8'));
		expect(status).toBe(200);
		expect(env.BV_API_KEY).toMatch(/^[0-9a-f]{64}$/);
		expect(env.BV_INTERNAL_DEV_KEY).toBe(env.BV_API_KEY);
		expect(env.BV_MCP_ENDPOINT).toBe(`${env.BV_DOOR_URL}/mcp`);
		await expect(fetch(env.BV_MCP_ENDPOINT)).rejects.toThrow();
	});

	it('sets every key and endpoint variable the listed scripts read', () => {
		const env = doorEnvironment({}, 'http://127.0.0.1:1', 't');
		for (const name of ['BV_API_KEY', 'BV_INTERNAL_DEV_KEY', 'BV_VERIFY_KEY', 'BV_MCP_TOKEN']) expect(env[name]).toBe('t');
		for (const name of ['BV_MCP_ENDPOINT', 'BV_MCP_URL', 'VERIFY_URL']) expect(env[name]).toBe('http://127.0.0.1:1/mcp');
	});

	it.each(['SIGINT', 'SIGTERM'] as const)('stops the command and its children on %s', async (signal) => {
		const pids = join(scratch(), 'pids');
		// The command starts a child of its own, and both ignore the polite signals.
		const command = `
			process.on('SIGINT', () => {}); process.on('SIGTERM', () => {});
			const child = require('node:child_process').spawn(process.execPath, ['-e', "process.on('SIGINT',()=>{});process.on('SIGTERM',()=>{});setInterval(()=>{},1000)"]);
			setTimeout(() => require('node:fs').writeFileSync(${JSON.stringify(pids)}, process.pid + ' ' + child.pid), 300);
			setInterval(() => {}, 1000);`;
		const helper = `
			import { runThroughDoor } from ${JSON.stringify(new URL('../../scripts/operator-door.mjs', import.meta.url).href)};
			const connect = async () => ({ fetch: async () => new Response(''), dispose: async () => {} });
			process.exit(await runThroughDoor([process.execPath, '-e', ${JSON.stringify(command)}], { connect }));`;
		const running = spawn(process.execPath, ['--input-type=module', '-e', helper], { stdio: 'ignore' });
		const exited = new Promise<number | null>((resolve) => running.once('exit', (code) => resolve(code)));
		const started = await vi.waitFor(() => readFileSync(pids, 'utf8').split(' ').map(Number), { timeout: 15_000, interval: 100 });

		running.kill(signal);

		expect(await exited).toBe(signal === 'SIGINT' ? 130 : 143);
		await vi.waitFor(() => expect(started.filter(alive)).toEqual([]), { timeout: 5000 });
	}, 30_000);
});

describe('operator scripts', () => {
	it.each(['scripts/chaos-100-domains.mjs', 'scripts/tenants/calibrate.mjs'])('%s opens no key file', (path) => {
		expect(readFileSync(path, 'utf8')).not.toContain('.dev.vars');
	});

	it.each(['scripts/generate-report.sh', '.claude/skills/bv-mcp-release/scripts/verify-release.sh'])(
		'%s does not pick an owner key out of a file',
		(path) => {
			expect(readFileSync(path, 'utf8')).not.toContain('BV_INTERNAL_DEV_KEY');
		},
	);
});
