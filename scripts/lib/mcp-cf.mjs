// SPDX-License-Identifier: BUSL-1.1

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
export const cfProjectDir = join(root, 'packages/bv-dns-security-mcp');

function manifest(dir) {
	return JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
}

/**
 * npm can hoist cf when the Workers share a pin. Respect a nearer install even if stale, and
 * never search PATH or directories outside this checkout. Run the JS bin directly on every OS.
 */
export function resolveMcpCfCli() {
	const pin = manifest(cfProjectDir).devDependencies?.cf;
	const dir = [cfProjectDir, root].map((base) => join(base, 'node_modules/cf')).find(existsSync);
	if (!dir) throw new Error('Missing MCP cf install. Run npm ci from the repository root.');
	const installed = manifest(dir);
	if (!pin || installed.name !== 'cf' || installed.version !== pin) {
		throw new Error(`Expected the MCP workspace pin cf@${pin}, found ${installed.name}@${installed.version}. Run npm ci.`);
	}
	const bin = installed.bin?.cf;
	if (typeof bin !== 'string' || !bin) throw new Error('Missing cf bin in package.json. Run npm ci.');
	const cli = realpathSync(resolve(dir, bin));
	if (!cli.startsWith(dir + sep)) throw new Error('Refusing a cf bin outside the installed package. Run npm ci.');
	return cli;
}
