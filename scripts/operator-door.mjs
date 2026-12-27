#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
/**
 * Run an operator script with no API key, through the Worker's `OperatorDoor` entry point.
 *
 *   node scripts/operator-door.mjs [--local] [--] <command> [args...]
 *   node scripts/operator-door.mjs -- python3 scripts/conversation-sim.py
 *
 * It opens a service binding to `OperatorDoor` with the existing `wrangler login`, serves it on
 * 127.0.0.1 on a random port, runs the command against it and stops. A request must carry this
 * run's random token, so other local programs and web pages cannot use the port. The command finds
 * the address in BV_DOOR_URL (and the endpoint variables the scripts already read) and the token in
 * the key variables they already read. BV_DOOR_TARGET says which Worker answers: `production` or
 * `local`. No real key is read or sent.
 *
 * --local binds to a Worker running under `wrangler dev` on this machine instead of production.
 */
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { rmSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { constants, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVICE = 'bv-dns-security-mcp';
const ENTRYPOINT = 'OperatorDoor';
/** Host name the Worker sees. A bound call never touches DNS; this only matches the public URL. */
const DOOR_ORIGIN = 'https://dns-mcp.blackveilsecurity.com';
/** Meaningful for one hop only, or recomputed by the side that sends the body. */
const HOP_HEADERS = new Set(['host', 'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'content-encoding', 'expect']);

/**
 * Serve `fetchDoor(url, init)` on a random loopback port. Every request needs
 * `Authorization: Bearer <token>`; the header stops here.
 */
export async function startDoorServer(fetchDoor, token) {
	const expected = Buffer.from(`Bearer ${token}`);
	const server = createServer(async (req, res) => {
		const given = Buffer.from(req.headers.authorization ?? '');
		if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
			res.writeHead(401, { 'content-type': 'application/json' }).end('{"error":"missing or wrong run token"}');
			return;
		}
		try {
			const chunks = [];
			for await (const chunk of req) chunks.push(chunk);
			const headers = {};
			for (const [name, value] of Object.entries(req.headers)) {
				if (!HOP_HEADERS.has(name) && name !== 'authorization') headers[name] = Array.isArray(value) ? value.join(', ') : value;
			}
			// Appended, not resolved: a path such as `//other.host/x` must stay a path.
			const response = await fetchDoor(DOOR_ORIGIN + req.url, {
				method: req.method,
				headers,
				body: chunks.length ? Buffer.concat(chunks) : undefined,
				redirect: 'manual',
			});
			res.writeHead(
				response.status,
				[...response.headers].filter(([name]) => !HOP_HEADERS.has(name)),
			);
			if (response.body) {
				const reader = response.body.getReader();
				res.on('close', () => reader.cancel().catch(() => {}));
				for (let part = await reader.read(); !part.done; part = await reader.read()) res.write(part.value);
			}
			res.end();
		} catch (error) {
			console.error(`operator door: ${error.message}`);
			if (!res.headersSent) res.writeHead(502, { 'content-type': 'application/json' });
			res.end('{"error":"the door could not be reached"}');
		}
	});
	await new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(0, '127.0.0.1', resolve);
	});
	return {
		url: `http://127.0.0.1:${server.address().port}`,
		close: () =>
			new Promise((resolve) => {
				server.close(resolve);
				server.closeAllConnections();
			}),
	};
}

/** The command's environment: the door's address and the run token, under the names the scripts read. */
export function doorEnvironment(base, url, token, target) {
	const endpoint = `${url}/mcp`;
	return {
		...base,
		BV_DOOR_URL: url,
		BV_DOOR_TARGET: target,
		BV_MCP_ENDPOINT: endpoint,
		BV_MCP_URL: endpoint,
		VERIFY_URL: endpoint,
		BV_API_KEY: token,
		BV_INTERNAL_DEV_KEY: token,
		BV_VERIFY_KEY: token,
		BV_MCP_TOKEN: token,
	};
}

/** The service binding itself, through wrangler's platform proxy. */
async function connectDoor({ local }) {
	const { getPlatformProxy } = await import('wrangler');
	const dir = await mkdtemp(join(tmpdir(), 'bv-operator-door-'));
	// The config is needed only until the proxy is open. An interrupt before that exits the process.
	const removeDir = () => rmSync(dir, { recursive: true, force: true });
	process.once('exit', removeDir);
	const configPath = join(dir, 'wrangler.json');
	try {
		await writeFile(
			configPath,
			JSON.stringify({
				name: 'bv-operator-door-helper',
				compatibility_date: '2026-07-29',
				services: [{ binding: 'DOOR', service: SERVICE, entrypoint: ENTRYPOINT, remote: !local }],
			}),
		);
		const proxy = await getPlatformProxy({ configPath, envFiles: [], persist: false });
		return {
			fetch: (url, init) => proxy.env.DOOR.fetch(url, init),
			dispose: () => proxy.dispose(),
		};
	} finally {
		process.removeListener('exit', removeDir);
		removeDir();
	}
}

/**
 * Run `command` and resolve to its exit code. On interrupt, give the POSIX process group or
 * Windows console command five seconds to finish before forcing the remaining tree to stop. A
 * Ctrl-C typed in a terminal also ends wrangler's proxy, so requests sent after it may fail.
 */
function runCommand([file, ...args], env) {
	return new Promise((resolve) => {
		const windows = process.platform === 'win32';
		// Windows delivers console interrupts to attached processes together. A
		// detached command would miss Ctrl-C and negative process IDs don't work.
		const child = spawn(file, args, { env, stdio: 'inherit', detached: !windows });
		const signalGroup = (signal) => {
			if (!child.pid) return;
			if (windows) {
				if (signal !== 'SIGKILL' || child.exitCode !== null || child.signalCode !== null) return;
				const result = spawnSync(join(process.env.SystemRoot, 'System32/taskkill.exe'), ['/PID', String(child.pid), '/T', '/F'], {
					stdio: 'ignore',
					windowsHide: true,
					timeout: 5000,
				});
				if (result.status !== 0) child.kill('SIGKILL');
				return;
			}
			try {
				process.kill(-child.pid, signal);
			} catch {
				// The group has already ended.
			}
		};
		let interrupted;
		let escalation;
		const onSignal = (signal) => {
			interrupted = signal;
			signalGroup(signal);
			escalation ??= setTimeout(() => signalGroup('SIGKILL'), 5000);
		};
		const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'];
		// Wrangler's own signal handlers exit this process at once, which would cut the command's wait
		// and the cleanup short. They are set aside until the command has ended.
		const setAside = signals.map((signal) => [signal, process.rawListeners(signal)]);
		for (const signal of signals) process.removeAllListeners(signal).on(signal, onSignal);
		const onExit = () => signalGroup('SIGKILL');
		process.once('exit', onExit);
		const finish = (code) => {
			clearTimeout(escalation);
			signalGroup('SIGKILL');
			for (const [signal, listeners] of setAside) {
				process.removeListener(signal, onSignal);
				for (const listener of listeners) process.on(signal, listener);
			}
			process.removeListener('exit', onExit);
			resolve(code);
		};
		child.once('error', (error) => {
			console.error(`operator door: could not run ${file}: ${error.message}`);
			finish(127);
		});
		child.once('exit', (code, signal) => {
			const stoppedBy = interrupted ?? signal;
			finish(stoppedBy ? 128 + constants.signals[stoppedBy] : code);
		});
	});
}

/** Open the door, run the command through it, close the door. `connect` is replaced in tests. */
export async function runThroughDoor(argv, { connect = connectDoor, env = process.env } = {}) {
	const rest = [...argv];
	const local = rest[0] === '--local';
	if (local) rest.shift();
	if (rest[0] === '--') rest.shift();
	if (rest.length === 0) {
		console.error('usage: node scripts/operator-door.mjs [--local] [--] <command> [args...]');
		return 2;
	}
	const door = await connect({ local });
	try {
		const token = randomBytes(32).toString('hex');
		const server = await startDoorServer(door.fetch, token);
		try {
			return await runCommand(rest, doorEnvironment(env, server.url, token, local ? 'local' : 'production'));
		} finally {
			await server.close();
		}
	} finally {
		await door.dispose();
	}
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	runThroughDoor(process.argv.slice(2)).then(
		(code) => process.exit(code),
		(error) => {
			console.error(`operator door: ${error.message}`);
			process.exit(1);
		},
	);
}
