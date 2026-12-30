#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# The protected workflow rechecks these prerequisites and live production before signing.
set -eu
version="${npm_package_version:?Run npm run publish:registry from the release tag}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2

ready=$(gh api "repos/{owner}/{repo}/releases/tags/v$version" \
    --jq '.immutable == true and .draft == false and .prerelease == false')
if [ "$ready" != true ]; then
    echo "An immutable, published GitHub release v$version is required." >&2
    exit 1
fi
published=$(npm view "blackveil-dns@$version" version --registry=https://registry.npmjs.org --prefer-online)
if [ "$published" != "$version" ]; then
    echo "Publish blackveil-dns@$version to npm first." >&2
    exit 1
fi
gh workflow run mcp-registry-publish.yml --ref main -f version="$version"
echo "Dispatch accepted. Check the workflow result and run verify-release.sh $version after it succeeds."
