// SPDX-License-Identifier: BUSL-1.1

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../..', import.meta.url).href);

type PackEntry = { files: Array<{ path: string }> };

describe('root package CLI pack smoke', () => {
	it('packs both bins and executes blackveil help', () => {
		// Run JS entrypoints directly so the smoke test also works without POSIX shell shims.
		const tsup = join(root, 'node_modules/tsup');
		const { bin } = JSON.parse(readFileSync(join(tsup, 'package.json'), 'utf8'));
		execFileSync(process.execPath, [join(tsup, bin.tsup)], { cwd: root, stdio: 'pipe' });
		const npm =
			process.env.npm_execpath ??
			(process.platform === 'win32' ? join(dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js') : undefined);
		const args = ['pack', '--dry-run', '--ignore-scripts', '--json'];
		const pack = JSON.parse(execFileSync(npm ? process.execPath : 'npm', npm ? [npm, ...args] : args, { cwd: root, encoding: 'utf8' })) as
			PackEntry[] | Record<string, PackEntry>;
		// npm 12 keys pack metadata by package name. Older npm versions return an array.
		const entries = Array.isArray(pack) ? pack : Object.values(pack);
		expect(entries).toHaveLength(1);
		const files = entries[0].files.map((entry) => entry.path);
		expect(files).toContain('dist/cli.js');
		expect(files).toContain('dist/stdio.js');
		expect(existsSync(`${root}/dist/cli.js`)).toBe(true);
		expect(readFileSync(`${root}/dist/cli.js`, 'utf8')).toContain('#!/usr/bin/env node');
		const help = execFileSync(process.execPath, [`${root}/dist/cli.js`, '--help'], { cwd: root, encoding: 'utf8' });
		expect(help).toContain('BlackVeil hosted DNS security CLI');
	});
});
