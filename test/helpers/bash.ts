// SPDX-License-Identifier: BUSL-1.1
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

// Windows' system bash.exe starts WSL, which cannot use the Windows Node installation.
export const bash =
	process.platform === 'win32'
		? join(execFileSync('git', ['--exec-path'], { encoding: 'utf8' }).trim(), '../../../bin/bash.exe')
		: 'bash';
