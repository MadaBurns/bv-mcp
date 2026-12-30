// SPDX-License-Identifier: BUSL-1.1

/**
 * The keyless helper for operator scripts: only the holder of the run token gets through its
 * loopback port, the command it runs finds the door in its environment, and nothing is left
 * running when the command ends or the helper is interrupted. The service binding itself is
 * replaced by a stand-in here.
 */

import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { constants, tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { doorEnvironment, runThroughDoor, startDoorServer } from '../../scripts/operator-door.mjs';
import { isInternalOnlyTool } from '../../src/lib/config';
import { TOOLS } from '../../src/schemas/tool-definitions';
import { bash } from '../helpers/bash';

const echo = vi.fn(
	async (url: string, init: { headers: Record<string, string> }) =>
		new Response(JSON.stringify({ url, headers: init.headers }), { headers: { 'content-type': 'application/json' } }),
);

const dirs: string[] = [];
// On Windows child.kill() terminates unconditionally. Model a console event
// in each attached process so that its actual signal listeners get to run.
const windows = process.platform === 'win32';
function consoleEvent(marker: string, signal: string) {
	if (!windows) return '';
	return `
		const watchInterrupt = setInterval(() => {
			if (!process.getBuiltinModule('node:fs').existsSync(${JSON.stringify(marker)})) return;
			clearInterval(watchInterrupt);
			process.emit('${signal}', '${signal}');
		}, 25);
	`;
}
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
		const env = doorEnvironment({}, 'http://127.0.0.1:1', 't', 'production');
		for (const name of ['BV_API_KEY', 'BV_INTERNAL_DEV_KEY', 'BV_VERIFY_KEY', 'BV_MCP_TOKEN']) expect(env[name]).toBe('t');
		for (const name of ['BV_MCP_ENDPOINT', 'BV_MCP_URL', 'VERIFY_URL']) expect(env[name]).toBe('http://127.0.0.1:1/mcp');
	});

	it.each(['SIGINT', 'SIGTERM'] as const)(
		'stops the command and its children on %s',
		async (signal) => {
			const pids = join(scratch(), 'pids');
			const marker = pids + '.interrupt';
			// The command starts a child of its own, and both ignore the polite signals.
			const command = `
			process.on('SIGINT', () => {}); process.on('SIGTERM', () => {});
			const child = require('node:child_process').spawn(process.execPath, ['-e', "process.on('SIGINT',()=>{});process.on('SIGTERM',()=>{});setInterval(()=>{},1000)"]);
			setTimeout(() => require('node:fs').writeFileSync(${JSON.stringify(pids)}, process.pid + ' ' + child.pid), 300);
			setInterval(() => {}, 1000);`;
			const helper = `
			${consoleEvent(marker, signal)}
			import { runThroughDoor } from ${JSON.stringify(new URL('../../scripts/operator-door.mjs', import.meta.url).href)};
			const connect = async () => ({ fetch: async () => new Response(''), dispose: async () => {} });
			process.exit(await runThroughDoor([process.execPath, '-e', ${JSON.stringify(command)}], { connect }));`;
			const running = spawn(process.execPath, ['--input-type=module', '-e', helper], { stdio: 'ignore' });
			const exited = new Promise<number | null>((resolve) => running.once('exit', (code) => resolve(code)));
			const started = await vi.waitFor(() => readFileSync(pids, 'utf8').split(' ').map(Number), { timeout: 15_000, interval: 100 });

			if (windows) writeFileSync(marker, '');
			else running.kill(signal);

			expect(await exited).toBe(signal === 'SIGINT' ? 130 : 143);
			await vi.waitFor(() => expect(started.filter(alive)).toEqual([]), { timeout: 5000 });
		},
		30_000,
	);

	it.each(['SIGINT', 'SIGTERM', 'SIGHUP'] as const)(
		'lets the command finish its own cleanup on %s, then closes the door',
		async (signal) => {
			const dir = scratch();
			const file = (name: string) => JSON.stringify(join(dir, name));
			const marker = join(dir, 'interrupt');
			const command = `
			${consoleEvent(marker, signal)}
			const { writeFileSync } = require('node:fs');
			process.on('${signal}', () => setTimeout(() => { writeFileSync(${file('saved')}, 'yes'); process.exit(0); }, 300));
			writeFileSync(${file('ready')}, 'yes');
			setInterval(() => {}, 1000);`;
			// Like wrangler, this stand-in installs a handler that exits the helper at once.
			const helper = `
			${consoleEvent(marker, signal)}
			import { writeFileSync } from 'node:fs';
			import { runThroughDoor } from ${JSON.stringify(new URL('../../scripts/operator-door.mjs', import.meta.url).href)};
			const connect = async () => {
				process.on('${signal}', () => process.exit(99));
				return { fetch: async () => new Response(''), dispose: async () => writeFileSync(${file('disposed')}, 'yes') };
			};
			process.exit(await runThroughDoor([process.execPath, '-e', ${JSON.stringify(command)}], { connect }));`;
			const running = spawn(process.execPath, ['--input-type=module', '-e', helper], { stdio: 'ignore' });
			const exited = new Promise<number | null>((resolve) => running.once('exit', (code) => resolve(code)));
			await vi.waitFor(() => readFileSync(join(dir, 'ready'), 'utf8'), { timeout: 15_000, interval: 50 });

			if (windows) writeFileSync(marker, '');
			else running.kill(signal);

			expect(await exited).toBe(128 + constants.signals[signal]);
			expect(readFileSync(join(dir, 'saved'), 'utf8')).toBe('yes');
			expect(readFileSync(join(dir, 'disposed'), 'utf8')).toBe('yes');
		},
		30_000,
	);

	it('puts the signal handlers it set aside back when the command ends', async () => {
		const handler = () => {};
		const connect = async () => {
			process.on('SIGHUP', handler);
			return { fetch: echo, dispose: async () => {} };
		};
		try {
			expect(await runThroughDoor([process.execPath, '-e', ''], { connect })).toBe(0);
			expect(process.listeners('SIGHUP')).toEqual([handler]);
		} finally {
			process.removeListener('SIGHUP', handler);
		}
	});
});

describe('operator scripts', () => {
	it('keeps signing credentials and registry publication out of deployment', () => {
		const ship = readFileSync('.claude/skills/bv-mcp-release/scripts/ship.sh', 'utf8');
		expect(ship).not.toMatch(/mcp-publisher|MCP_PUBLISHER_KEY|\.dev\.vars|--private-key/);
		expect(ship).toContain('VERIFY="$WT/.claude/skills/bv-mcp-release/scripts/verify-release.sh"');
		expect(ship).toContain('verify "$VERSION" --before-publish');
		const { scripts } = JSON.parse(readFileSync('package.json', 'utf8'));
		expect(scripts['publish:registry']).toBe('npm run check:release-integrity:publish && bash scripts/dispatch-registry.sh');
	});

	it.each([
		['false', '1.2.3', 1],
		['true', '1.2.2', 1],
		['true', '1.2.3', 0],
	] as const)('gates dispatch on immutable=%s and npm=%s', (immutable, published, status) => {
		const stub = [
			'gh() { if [ "$1" = api ]; then echo "$IMMUTABLE"; else echo "$*"; fi; }',
			'npm() { echo "$PUBLISHED"; }',
			'source scripts/dispatch-registry.sh',
		].join('\n');
		const run = spawnSync(bash, ['-c', stub], {
			env: { ...process.env, npm_package_version: '1.2.3', IMMUTABLE: immutable, PUBLISHED: published },
			encoding: 'utf8',
		});
		expect(run.status).toBe(status);
		if (status) expect(run.stdout).not.toContain('workflow run');
		else expect(run.stdout).toContain('workflow run mcp-registry-publish.yml --ref main -f version=1.2.3');
	});

	it.each([
		[
			'opens',
			0,
			'if (process.argv[3] !== "true") console.log("through the door", ...process.argv.slice(3)); process.exit(0)',
			/^through the door bash/m,
		],
		['is interrupted', 130, 'process.exit(130)', /^$/],
		['cannot open', 0, 'process.exit(1)', /without it[^]*plain check 1\.2\.3 --before-publish/],
	])('the release check, when the door %s, ends with %i', (_name, code, door, expected) => {
		const dir = scratch();
		const verify = /^verify\(\) \{\n[^]*?^\}$/m.exec(readFileSync('.claude/skills/bv-mcp-release/scripts/ship.sh', 'utf8'))?.[0];
		expect(verify).toBeDefined();
		writeFileSync(join(dir, 'door.mjs'), door);
		writeFileSync(join(dir, 'verify.sh'), 'echo "plain check $*"');
		const run = spawnSync(bash, ['-uc', `${verify}\nverify 1.2.3 --before-publish`], {
			env: { ...process.env, DOOR: join(dir, 'door.mjs'), VERIFY: join(dir, 'verify.sh') },
			encoding: 'utf8',
		});
		expect(run.status).toBe(code);
		expect(run.stdout).toMatch(expected);
	});

	it.each(['0', '-1', 'bad', ''])('rejects an invalid release probe count "%s" before polling', (count) => {
		const path = '.claude/skills/bv-mcp-release/scripts/verify-release.sh';
		const run = spawnSync(bash, ['-c', 'curl() { exit 1; }; source "$1" 1.2.3 --before-publish --probes "$2"', 'check', path, count], {
			encoding: 'utf8',
		});
		expect(run.status).toBe(2);
		expect(run.stderr).toContain('positive integer');
	});

	it.each([
		['complete', '1.2.3', 0],
		['empty probe', '', 1],
		['stale probe', '1.2.2', 1],
		['empty catalog', '1.2.3', 1],
		['duplicate name', '1.2.3', 1],
		['substituted name', '1.2.3', 1],
		['stale session', '1.2.3', 1],
		['stale retry', '1.2.3', 1],
	] as const)('checks every release probe and tool session: %s', (scenario, first, code) => {
		const names = TOOLS.filter((tool) => !isInternalOnlyTool(tool.name)).map((tool) => tool.name);
		if (scenario === 'empty catalog') names.length = 0;
		if (scenario === 'duplicate name') names[0] = names[1];
		if (scenario === 'substituted name') names[0] = 'unexpected_tool';
		const catalog = JSON.stringify({ result: { tools: names.map((name) => ({ name, inputSchema: { additionalProperties: false } })) } });
		// The advertised count agrees even for a malformed catalog.
		const script = `
			curl() {
				case "$*" in
					*'?cb='*)
						version=1.2.3
						if [ ! -e "$TMP/seen" ]; then touch "$TMP/seen"; version="$FIRST"; fi
						printf '{"result":{"serverInfo":{"version":"%s"}}}' "$version" ;;
					*init.out*)
						echo "mcp-session-id: synthetic" > "$TMP/hdr"
						version=1.2.3
						if [ "$SCENARIO" = "stale session" ] || [ -e "$TMP/retry" ]; then version=1.2.2; fi
						if [ -e "$TMP/retry" ]; then mv "$TMP/retry" "$TMP/retried"; fi
						printf '{"result":{"serverInfo":{"version":"%s","description":"%s MCP tools"}}}' "$version" "$COUNT" > "$TMP/init.out" ;;
					*tools/list*) echo "$CATALOG" ;;
					*tools/call*)
						if [ "$SCENARIO" = "stale retry" ] && [ ! -e "$TMP/retried" ]; then
							touch "$TMP/retry"
							echo '{"error":{"message":"session expired or terminated"}}'
						else
							echo '{"error":{"message":"unknown argument(s): verify_release_bogus"}}'
						fi ;;
					*) echo '{}' ;;
				esac
			}
			npm() { echo 1.2.3; }
			gh() { return 1; }
			source .claude/skills/bv-mcp-release/scripts/verify-release.sh 1.2.3 --before-publish --probes 2
		`;
		const run = spawnSync(bash, ['-c', script], {
			encoding: 'utf8',
			env: { ...process.env, FIRST: first, SCENARIO: scenario, COUNT: String(names.length), CATALOG: catalog, BV_VERIFY_KEY: '' },
		});
		expect(run.status, run.stdout + run.stderr).toBe(code);
		expect(run.stdout).toContain(code ? 'FAIL  ' : 'ALL PASS');
	}, 30000);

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
