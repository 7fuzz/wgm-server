#!/bin/sh
# Update this server from git: pull, build, back up, install, restart, verify.
# If the new version is not healthy it puts the old binary and database back.
#
#   ./deploy/deploy.sh             deploy origin/main if it has new commits
#   ./deploy/deploy.sh --force     rebuild and reinstall even if nothing changed
#   ./deploy/deploy.sh --dry-run   show what would happen, change nothing
#
# Run it as your normal user (it uses sudo only to stop/start the service,
# copy the database and install the binary).
set -eu

BRANCH=${BRANCH:-main}
SERVICE=${SERVICE:-wg-manager}
BIN=${BIN:-/usr/local/bin/wg-manager}
STATE_DIR=${STATE_DIR:-/var/lib/wg-manager}
CONFIG=${CONFIG:-/etc/wg-manager/config.toml}
KEEP_BACKUPS=${KEEP_BACKUPS:-5}

force=0
dry=0
for arg in "$@"; do
    case "$arg" in
        --force) force=1 ;;
        --dry-run) dry=1 ;;
        *) echo "usage: $0 [--force] [--dry-run]" >&2; exit 2 ;;
    esac
done

cd "$(dirname "$0")/.."

[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

# The commit that is really installed, which can differ from the checkout after a failed deploy.
deployed_file="$(pwd)/.deployed-commit"
deployed=$(cat "$deployed_file" 2>/dev/null || true)

echo "==> Fetching origin/$BRANCH"
git fetch --quiet origin "$BRANCH"
current=$(git rev-parse HEAD)
latest=$(git rev-parse "origin/$BRANCH")

if [ "$deployed" = "$latest" ] && [ "$force" -eq 0 ]; then
    echo "Already deployed at $(git rev-parse --short "$latest"). Use --force to reinstall anyway."
    exit 0
fi

if [ "$current" != "$latest" ]; then
    git merge-base --is-ancestor "$current" "$latest" || {
        echo "Local history has diverged from origin/$BRANCH; refusing to deploy." >&2
        exit 1
    }
fi
if [ -n "$deployed" ] && git cat-file -e "$deployed^{commit}" 2>/dev/null; then
    echo "==> Changes since the deployed $(git rev-parse --short "$deployed"):"
    git log --oneline "$deployed..$latest"
else
    echo "==> Nothing recorded as deployed yet; deploying $(git rev-parse --short "$latest")"
fi

if [ "$dry" -eq 1 ]; then
    echo "(dry run) would update to $(git rev-parse --short "$latest"), build, back up $STATE_DIR, install $BIN and restart $SERVICE."
    exit 0
fi

git merge --quiet --ff-only "origin/$BRANCH"
version=$(git rev-parse --short HEAD)

echo "==> Building $version (the running service is not touched yet)"
cargo build --release --locked
new_binary="$(pwd)/target/release/wg-manager"
[ -x "$new_binary" ] || { echo "build produced no binary" >&2; exit 1; }

listen=$(sed -n 's/^listen *= *"\(.*\)"/\1/p' "$CONFIG" 2>/dev/null | head -n 1 || true)
health_url="http://${listen:-127.0.0.1:8080}/healthz"

stamp=$(date +%Y%m%d-%H%M%S)
backup="$STATE_DIR/backup-$stamp"
stopped=0
finished=0

rollback() {
    status=$?
    [ "$finished" -eq 1 ] && exit "$status"
    echo "==> Deploy failed (status $status)" >&2
    if [ "$stopped" -eq 1 ]; then
        echo "==> Restoring the previous version from $backup" >&2
        sudo systemctl stop "$SERVICE" 2>/dev/null || true
        sudo install -m 755 "$backup/wg-manager.old" "$BIN" || true
        sudo sh -c "rm -f '$STATE_DIR'/wg-manager.db* && cp -p '$backup'/wg-manager.db* '$STATE_DIR'/" || true
        sudo systemctl start "$SERVICE" || true
        echo "Previous version restored; the failed attempt is in $backup" >&2
    fi
    exit "$status"
}
trap rollback EXIT

echo "==> Stopping $SERVICE and backing up to $backup"
sudo systemctl stop "$SERVICE"
stopped=1
sudo install -d -m 700 "$backup"
sudo sh -c "cp -p '$STATE_DIR'/wg-manager.db* '$backup'/ && cp -p '$BIN' '$backup/wg-manager.old'"

echo "==> Installing and starting"
sudo install -m 755 "$new_binary" "$BIN"
sudo systemctl start "$SERVICE"

echo "==> Waiting for $health_url"
healthy=0
for _ in $(seq 1 20); do
    if curl -fsS -o /dev/null --max-time 2 "$health_url" 2>/dev/null; then
        healthy=1
        break
    fi
    sleep 1
done
[ "$healthy" -eq 1 ] || { echo "service did not become healthy" >&2; exit 1; }
systemctl is-active --quiet "$SERVICE" || { echo "service is not active" >&2; exit 1; }

finished=1
git rev-parse HEAD > "$deployed_file"
echo "==> Deployed $version. Backup: $backup"

# Keep only the newest backups.
sudo sh -c "ls -1d '$STATE_DIR'/backup-* 2>/dev/null | sort | head -n -$KEEP_BACKUPS | xargs -r rm -rf" || true
