// SPDX-License-Identifier: BUSL-1.1

import { expect, it } from 'vitest';
import { sha256Hex } from '../src/lib/sha256-hex';

it('returns full lowercase SHA-256 hex for UTF-8 without normalizing input', async () => {
	expect(await sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
	expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
	expect(await sha256Hex(' café ')).toBe('ed80dbf8cbab137773d1f938d4d84902bf32bcbbeb76554cac34517680a08f43');
});
