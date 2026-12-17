// SPDX-License-Identifier: BUSL-1.1
//
// Contract for scripts/deploy-prod-promote.mjs (SQ-256, Phase 5.3): `npm run deploy:prod:promote` routes production
// traffic to an uploaded Worker version and must FAIL CLOSED without an explicit version id. Node pool: it spawns the
// real script and reads the real cloudflare.config.ts with node:fs / node:child_process.

import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { PRODUCTION_WORKER_NAME, VERSION_ID_ENV, buildPromoteArgv, resolveVersionId } from '../../scripts/deploy-prod-promote.mjs';
import { cfProjectDir, resolveMcpCfCli } from '../../scripts/lib/mcp-cf.mjs';

const root = process.cwd();
const scriptPath = join(root, 'scripts/deploy-prod-promote.mjs');
const VERSION_ID = '023e105f-2a42-4f8b-a1c1-73f6a2a30c0f';

/** Run the script with a scrubbed environment so an ambient BV_PROMOTE_VERSION_ID cannot leak in. */
function runPromote(args: string[], env: Record<string, string> = {}) {
	return spawnSync(process.execPath, [scriptPath, ...args], {
		encoding: 'utf8',
		env: { PATH: process.env.PATH ?? '', ...env },
	});
}

describe('deploy-prod-promote: fail closed without an explicit version id', () => {
	it('exits non-zero, names the missing id, and never starts cf when no id is given', () => {
		const result = runPromote([]);
		expect(result.status, 'no version id must be a refusal, never a guess at "latest"').toBe(1);
		expect(result.stderr).toContain('Refusing to promote: no version id');
		expect(result.stdout).toBe('');
	});

	it('treats an empty argument and an empty env value as absent', () => {
		expect(runPromote(['']).status).toBe(1);
		expect(runPromote([], { [VERSION_ID_ENV]: '' }).status).toBe(1);
	});

	it.each(['latest', '--help', '023e105f', `${VERSION_ID}; echo pwned`, `[{"version_id":"${VERSION_ID}","percentage":100}]`])(
		'rejects %j: anything that is not a version UUID',
		(bad) => {
			const result = runPromote([bad]);
			expect(result.status).toBe(1);
			expect(result.stderr).toContain('not a Worker version id');
		},
	);

	it('rejects a bad id supplied through the environment too', () => {
		const result = runPromote([], { [VERSION_ID_ENV]: 'latest' });
		expect(result.status).toBe(1);
		expect(result.stderr).toContain('not a Worker version id');
	});
});

describe('deploy-prod-promote: the cf argv', () => {
	it('finds the pinned CLI from the real workspace install without starting it', () => {
		expect(cfProjectDir).toBe(realpathSync(join(root, 'packages/bv-dns-security-mcp')));
		const fromProject = createRequire(join(cfProjectDir, 'package.json'));
		const installed = fromProject('cf/package.json');
		expect(installed.version).toBe(fromProject('./package.json').devDependencies.cf);
		expect(resolveMcpCfCli()).toBe(realpathSync(join(dirname(fromProject.resolve('cf/package.json')), installed.bin.cf)));
	});

	it('promotes exactly the named version to 100% with the strategy cf requires live', () => {
		expect(buildPromoteArgv(VERSION_ID)).toEqual([
			'workers',
			'deployments',
			'create',
			'--worker',
			'bv-dns-security-mcp',
			'--strategy',
			'percentage',
			'--versions',
			`[{"version_id":"${VERSION_ID}","percentage":100}]`,
		]);
	});

	it('never carries the bypass flag and lower-cases the id into the JSON payload', () => {
		const argv = buildPromoteArgv(VERSION_ID.toUpperCase());
		expect(argv).not.toContain('--bypass-deployment-checks');
		expect(argv).not.toContain('--force');
		expect(argv.at(-1)).toContain(VERSION_ID);
	});

	it('prefers an argument over the environment, and falls back to the environment', () => {
		const other = '11111111-2222-4333-8444-555555555555';
		expect(resolveVersionId([VERSION_ID], { [VERSION_ID_ENV]: other })).toBe(VERSION_ID);
		expect(resolveVersionId([], { [VERSION_ID_ENV]: other })).toBe(other);
		expect(resolveVersionId([], {})).toBeNull();
	});

	it('targets the production Worker name that cloudflare.config.ts deploys', () => {
		const configSource = readFileSync(join(root, 'packages/bv-dns-security-mcp/cloudflare.config.ts'), 'utf8');
		expect(configSource).toContain(`export const PRODUCTION_WORKER_NAME = '${PRODUCTION_WORKER_NAME}';`);
	});
});

// Only synthetic packages in this tree can record a spawn. No real deployment command is run.
function promoteFixture(hoisted: string | null, nested: string | null, bin = './bin/cf.cjs') {
	const tree = mkdtempSync(join(tmpdir(), 'bv-promote-'));
	try {
		const project = join(tree, 'packages/bv-dns-security-mcp');
		const record = join(tree, 'record.json');
		mkdirSync(join(tree, 'scripts/lib'), { recursive: true });
		mkdirSync(project, { recursive: true });
		copyFileSync(scriptPath, join(tree, 'scripts/deploy-prod-promote.mjs'));
		const helper = 'scripts/lib/mcp-cf.mjs';
		copyFileSync(join(root, helper), join(tree, helper));
		writeFileSync(join(project, 'package.json'), JSON.stringify({ devDependencies: { cf: '1.2.3' } }));
		for (const [where, version] of [[tree, hoisted], [project, nested]] as const) {
			if (version === null) continue;
			const dir = join(where, 'node_modules/cf');
			mkdirSync(join(dir, 'bin'), { recursive: true });
			writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'cf', version, bin: { cf: bin } }));
			writeFileSync(
				join(dir, 'bin/cf.cjs'),
				`require('node:fs').writeFileSync(${JSON.stringify(record)}, JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd(), bin: __filename }));`,
			);
		}
		const result = spawnSync(process.execPath, [join(tree, 'scripts/deploy-prod-promote.mjs'), VERSION_ID], {
			cwd: tree,
			encoding: 'utf8',
			env: { PATH: '' },
		});
		const seen = existsSync(record) ? JSON.parse(readFileSync(record, 'utf8')) : null;
		return { result, seen, project: realpathSync(project) };
	} finally {
		rmSync(tree, { recursive: true, force: true });
	}
}

describe('deploy-prod-promote: end to end through a stand-in cf', () => {
	it.each([
		['hoisted', '1.2.3', null],
		['nested with a different root version', '1.0.0', '1.2.3'],
	] as const)('uses the pinned %s binary with the config package as cwd', (_, hoisted, nested) => {
		const { result, seen, project } = promoteFixture(hoisted, nested);
		expect(result.status, result.stderr).toBe(0);
		expect(seen).toEqual({
			argv: buildPromoteArgv(VERSION_ID),
			cwd: project,
			bin: join(project, nested ? '.' : '../..', 'node_modules/cf/bin/cf.cjs'),
		});
	});

	it.each([
		['no install', null, null],
		['wrong root version', '1.0.0', null],
		['stale nested install shadowing a correct root', '1.2.3', '1.0.0'],
	] as const)('refuses %s before starting any binary', (_, hoisted, nested) => {
		const { result, seen } = promoteFixture(hoisted, nested);
		expect(result.status).toBe(1);
		expect(result.stderr).toContain('npm ci');
		expect(seen).toBeNull();
	});

	it('refuses a bin path that escapes the selected package', () => {
		const { result, seen } = promoteFixture('1.2.3', null, '../../scripts/deploy-prod-promote.mjs');
		expect(result.status).toBe(1);
		expect(result.stderr).toContain('outside the installed package');
		expect(seen).toBeNull();
	});
});
