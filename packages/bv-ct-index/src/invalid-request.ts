// SPDX-License-Identifier: BUSL-1.1

/** Only validation errors with a caller-safe message may cross the HTTP boundary.
 * Codecs and storage also throw RangeError, sometimes with keys or row data. */
export class InvalidRequestError extends RangeError {}
