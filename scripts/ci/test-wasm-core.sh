#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -eu
# Cargo also succeeds when a disconnected module leaves no policy tests.
results=$(cargo test --locked --manifest-path crates/bv-wasm-core/Cargo.toml --lib -- --format=pretty) || {
    printf '%s\n' "$results" >&2
    exit 1
}
printf '%s\n' "$results"
if ! grep -Eq '^test permissions::tests::.* \.\.\. ok' <<< "$results"; then
    echo 'No Rust permission policy tests ran' >&2
    exit 1
fi
