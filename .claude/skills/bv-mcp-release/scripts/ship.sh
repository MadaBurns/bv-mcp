#!/usr/bin/env bash
# ship.sh <X.Y.Z> [--skip-deploy] [--dry-run]
# Deploy the tagged Worker and verify live production. Sidecars are separate.
# --dry-run stops after the local version check. --skip-deploy repeats live verification.
# Publication requires a separate operator action after GitHub and npm are ready.

set -u
VERSION="${1:-}"
case "$VERSION" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo "usage: $0 <X.Y.Z> [--skip-deploy] [--dry-run]" >&2; exit 2;; esac
shift
SKIP_DEPLOY=0
DRY_RUN=0
while [ $# -gt 0 ]; do
	case "$1" in
	--skip-deploy) SKIP_DEPLOY=1 ;;
	--dry-run) DRY_RUN=1 ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done

die() { printf '\nSHIP FAILED at: %s\n' "$1" >&2; exit "${2:-1}"; }
step() { printf '\n==> %s\n' "$1"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_DIR="$(git -C "$SCRIPT_DIR" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || die "not inside the bv-mcp repo" 2
MAIN="$(dirname "$COMMON_DIR")"
TAG="v$VERSION"
WT="$MAIN/.worktrees/ship-$TAG"
# Through the pinned release's operator door, so the quota retry needs no key. Only that retry uses
# the door, so a door that cannot open must not stop a release: the check then runs without it.
DOOR="$WT/scripts/operator-door.mjs"
# Resolve the inventory and dependencies from the exact version being shipped.
VERIFY="$WT/.claude/skills/bv-mcp-release/scripts/verify-release.sh"
# An interrupt (exit above 128) is not a closed door: it stops the release.
verify() {
	local rc=0
	node "$DOOR" -- true || rc=$?
	if [ "$rc" -eq 0 ]; then
		node "$DOOR" -- bash "$VERIFY" "$@"
	elif [ "$rc" -gt 128 ]; then
		return "$rc"
	else
		echo "NOTE  the operator door could not open; verifying without it (a spent quota then reports SKIP)"
		bash "$VERIFY" "$@"
	fi
}
for bin in git npm node curl; do command -v "$bin" >/dev/null 2>&1 || die "missing prerequisite: $bin" 2; done
[ -f "$MAIN/.dev/wrangler.deploy.jsonc" ] || die "missing $MAIN/.dev/wrangler.deploy.jsonc (the private-config injector fails closed without it)" 2

step "1. tag $TAG on origin"
git -C "$MAIN" fetch -q origin "refs/tags/$TAG:refs/tags/$TAG" 2>/dev/null || die "tag $TAG not found on origin — merge the bump PR and push the tag first"
TAG_SHA="$(git -C "$MAIN" rev-parse "$TAG^{commit}")" || die "cannot resolve $TAG"
echo "$TAG -> $TAG_SHA"

step "2. worktree pinned to $TAG"
if [ -d "$WT" ]; then
	[ "$(git -C "$WT" rev-parse HEAD)" = "$TAG_SHA" ] || die "$WT exists but is not at $TAG"
	[ -z "$(git -C "$WT" status --porcelain --untracked-files=no)" ] || die "$WT has uncommitted changes to tracked files"
	echo "reusing $WT"
else
	git -C "$MAIN" worktree add -q --detach "$WT" "$TAG" || die "git worktree add"
	echo "created $WT"
fi
mkdir -p "$WT/.dev" && cp "$MAIN/.dev/wrangler.deploy.jsonc" "$WT/.dev/wrangler.deploy.jsonc" || die "copy .dev/wrangler.deploy.jsonc"
chmod 600 "$WT/.dev/wrangler.deploy.jsonc"
cd "$WT" || die "cd $WT"
[ -f "$VERIFY" ] || die "verify-release.sh missing from the tagged worktree" 2

NODE_TARGET="$(cat .nvmrc)" || die "read .nvmrc" 2
step "3. Node $NODE_TARGET + dependencies"
if [ "$(node -v | sed 's/^v//; s/\..*//')" != "$NODE_TARGET" ] && [ -s "${NVM_DIR:-$HOME/.nvm}/nvm.sh" ]; then
	# shellcheck disable=SC1090,SC1091
	. "${NVM_DIR:-$HOME/.nvm}/nvm.sh" >/dev/null 2>&1
	nvm use >/dev/null 2>&1 || die "nvm use" 2
fi
[ "$(node -v | sed 's/^v//; s/\..*//')" = "$NODE_TARGET" ] || die "Node $NODE_TARGET required (found $(node -v))" 2
echo "node $(node -v)"
if [ ! -d node_modules ]; then
	scripts/worktree-setup.sh || die "scripts/worktree-setup.sh"
fi

step "4. version surfaces"
PKG_VERSION="$(node -p "require('./package.json').version")"
[ "$PKG_VERSION" = "$VERSION" ] || die "package.json is $PKG_VERSION, expected $VERSION"
echo "package.json $PKG_VERSION"
if [ "$DRY_RUN" = "1" ]; then
	printf '\nDRY RUN OK for %s: tag, worktree (%s), Node %s and version verified. Nothing deployed or published.\n' "$VERSION" "$WT" "$NODE_TARGET"
	exit 0
fi

if [ "$SKIP_DEPLOY" = "1" ]; then
	step "5. deploy:prod SKIPPED (--skip-deploy)"
else
	step "5. npm run deploy:prod"
	npm run deploy:prod || die "deploy:prod (nothing was published to the registry). If cf said \"last updated via the script API\", see bv-mcp-release SKILL.md \"cf strict conflict\"; deploy that way, then re-run with --skip-deploy"
fi

step "6. verify live prod before publishing"
verify "$VERSION" --before-publish || die "verify-release --before-publish (registry NOT published; prod may still be propagating — re-run with --skip-deploy)"

printf '\nProduction verified for %s. No packages or Registry entries were published.\n' "$VERSION"
printf 'After the immutable GitHub release and approved npm publication, run in %s:\n' "$WT"
printf '  npm run build && npm run publish:registry\n'
printf 'Once the protected workflow succeeds, run bash "%s" %s\n' "$VERIFY" "$VERSION"
