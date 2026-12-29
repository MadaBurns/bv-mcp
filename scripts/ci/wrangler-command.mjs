// SPDX-License-Identifier: BUSL-1.1
import { createRequire } from 'node:module';

// Run the pinned CLI through Node on every platform. Windows cannot
// execute the npx.cmd shim directly without a shell.
export const WRANGLER_CLI = createRequire(import.meta.url).resolve('wrangler');
export const WRANGLER_TIMEOUT_MS = 30_000;
