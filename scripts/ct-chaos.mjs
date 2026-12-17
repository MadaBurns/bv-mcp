// SPDX-License-Identifier: BUSL-1.1

// Run both Worker projects through the same pool and configuration as CI.
// A list of Vitest filters alone can silently skip a missing or excluded file.
import { spawnSync } from 'node:child_process';
import { globSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const index = 'packages/bv-ct-index/src/__tests__';
const patterns = [
	`${index}/**/*.test.ts`,
	`${index}/api-storage.chaos.test.ts`,
	`${index}/indexer-replay.chaos.test.ts`,
	`${index}/tailer/run.test.ts`,
	`${index}/tailer/catchup.test.ts`,
	'test/chaos/ct-index.chaos.test.ts',
	'test/chaos/ct-cross-worker.chaos.test.ts',
	'test/chaos/ct-metadata-sans.chaos.test.ts',
	'test/chaos/san-auth-degradation.chaos.test.ts',
	'test/chaos/registrar-pipeline.chaos.test.ts',
	'test/chaos/varied-domain-all-tools.chaos.test.ts',
	'test/ct-routing.spec.ts',
	'test/worker-runtime-config.spec.ts',
	'test/audits/infra-probe-wrangler.audit.test.ts',
	'test/audits/brand-audit-pipeline-deps-parity.audit.test.ts',
	'test/ct-index-cost-alert.spec.ts',
	'test/ct-index-deploy-ready.spec.ts',
	'test/discover-subdomains*.spec.ts',
	'test/list-certificates-issued.spec.ts',
	'test/correlate-certificates.spec.ts',
	'test/scan-cert-meta-response-safety.spec.ts',
	'test/scan-domain-web-posture.spec.ts',
	'test/scan-post-processing.spec.ts',
	'test/lib/cert-metadata-enrich.spec.ts',
	'test/lib/certstream-headers.spec.ts',
	'test/response-body.spec.ts',
	'test/tenants/discovery/san-correlator.test.ts',
	'test/tenants/discovery/san-provenance*.test.ts',
	'test/tenants/discovery-route.integration.test.ts',
	'test/tenants/scan-persistence.integration.test.ts',
	'test/queue-binding-missing-attribution.spec.ts',
	'test/queue/brand-audit-consumer.integration.test.ts',
	'test/discover-brand-domains-corroboration.test.ts',
	'test/osint-investigate.spec.ts',
	'test/discovery-san-recursive.spec.ts',
	'test/san-provenance-reporting.spec.ts',
	'test/binding-degradation-wiring.spec.ts',
	'test/brand-audit-pipeline.test.ts',
	'test/index-queue-internal-call.spec.ts',
];

const portable = (path) => path.split(sep).join('/');
const files = new Set();
for (const pattern of patterns) {
	const matches = globSync(pattern, { cwd: root });
	if (!matches.length) throw new Error(`Missing CT suite: ${pattern}`);
	for (const path of matches) files.add(portable(path));
}

function verify(report) {
	const remaining = new Set(files);
	let sidecar = 0;
	let callers = 0;
	let faults = 0;
	let inactiveTls = 0;
	for (const suite of report.testResults) {
		const file = portable(relative(root, suite.name));
		if (!remaining.delete(file)) throw new Error(`Unexpected or repeated suite: ${file}`);
		let tests = suite.assertionResults;
		if (file === 'test/binding-degradation-wiring.spec.ts') {
			// This mixed suite has mutually exclusive TLS feature-flag branches. Only
			// the inactive TLS case may be skipped. Require the binding control itself.
			if (!tests.some((test) => test.title.startsWith('certstream:') && test.status === 'passed')) {
				throw new Error('Missing certstream degradation control');
			}
			const active = tests.filter((test) => !(test.status === 'skipped' && test.ancestorTitles[0]?.includes('(tls-probe path ')));
			inactiveTls = tests.length - active.length;
			if (inactiveTls > 1) throw new Error('Both TLS feature-flag controls were skipped');
			tests = active;
		}
		if (suite.status !== 'passed' || !tests.length || tests.some((test) => test.status !== 'passed')) {
			throw new Error(`Empty, skipped or failing CT suite: ${file}`);
		}
		if (file.startsWith(index + '/')) sidecar += tests.length;
		else callers += tests.length;
		if (file.endsWith('.chaos.test.ts')) faults += tests.length;
	}
	if (remaining.size) throw new Error(`Uncollected CT suites: ${[...remaining].join(', ')}`);
	const passed = sidecar + callers;
	if (
		!report.success ||
		!sidecar ||
		!callers ||
		!faults ||
		report.numTotalTests !== passed + inactiveTls ||
		report.numPassedTests !== passed
	) {
		throw new Error('Incomplete CT results');
	}
	console.log(`CT passed in ${files.size} files. Index ${sidecar}, callers ${callers}, total ${passed} (${faults} in chaos files).`);
	if (inactiveTls) console.log('Excluded one inactive TLS feature-flag case. No CT tests skipped.');
}

const dir = mkdtempSync(join(tmpdir(), 'ct-chaos-'));
try {
	const report = join(dir, 'results.json');
	const args = [
		'scripts/vitest-filter-workerd.mjs',
		'run',
		'--maxWorkers=4',
		'--reporter=default',
		'--reporter=json',
		`--outputFile.json=${report}`,
	];
	const run = spawnSync(process.execPath, [...args, ...files], { cwd: root, stdio: 'inherit' });
	if (run.error) throw run.error;
	if (run.status !== 0) process.exitCode = run.status ?? 1;
	else verify(JSON.parse(readFileSync(report, 'utf8')));
} finally {
	rmSync(dir, { recursive: true, force: true });
}
