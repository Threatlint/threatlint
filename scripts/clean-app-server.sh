#!/usr/bin/env bash
# Remove what earlier releases left behind on the app.threatlint.dev gateway VPS.
#
# Usage (as root on the VPS):
#   /opt/threatlint/current/scripts/clean-app-server.sh
#   clean-app-server.sh --after-update <image before the update>    (only for update-app-server.sh)
#
# threatlint-cleanup.timer runs it every other day, and scripts/update-app-server.sh runs it after each update.
#
# What it removes:
#   1. threatlint-profile images, except the one in /etc/threatlint-web/web.env and one version back, so a
#      revert stays possible. When the current image cannot be found, no image is removed. Images still used
#      by a container are skipped.
#   2. The Docker build cache that no build used for a week. Docker does not keep whose cache it is, so this
#      includes that of other software built on this server.
# Containers, volumes (saved profile data), networks and the images of other software are never touched.
# It does nothing while an update or another cleanup runs.
set -Eeuo pipefail

ENV_FILE=/etc/threatlint-web/web.env
LOCK_DIR=/run/threatlint-cleanup

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
env_value() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -n1 | tr -d "\"'"; }

image_id() { awk -v name="$1" '$1 == name { print $2; exit }' <<<"$2"; }

# Both prune functions are called with "|| failed=1", which turns set -e off inside them.
prune_old_images() {
  local current keep listed ref id
  # Both images to keep are looked up in the same list that is removed from: an error of Docker cannot pass for
  # a missing image, and an ID cannot come in another form.
  listed="$(docker images threatlint-profile --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}')" || return 1
  current="$(image_id "$IMAGE" "$listed")"
  [ -n "$current" ] || { echo "Docker does not list $IMAGE, so no image was removed." >&2; return 1; }
  keep="$(image_id "$KEEP" "$listed")"
  if [ -z "$keep" ] || [ "$keep" = "$current" ]; then
    # The build before the current one (Docker lists the newest first), else the newest other one.
    keep="$(awk -v current="$current" '
      $2 == current { seen = 1; next }
      !newest { newest = $2 }
      seen && !before { before = $2 }
      END { print before ? before : newest }' <<<"$listed")"
  fi
  echo "Removing old profile images (keeping $IMAGE and one version back)"
  while read -r ref id; do
    if [ -z "$id" ] || [ "$id" = "$current" ] || [ "$id" = "$keep" ]; then continue; fi
    case "$ref" in *:'<none>') ref="$id" ;; esac
    if docker image rm "$ref" >/dev/null 2>&1; then echo "removed $ref"; else echo "kept $ref (in use or shared)"; fi
  done <<<"$listed"
  # A release that was built twice leaves its first image without a name.
  docker image prune --force --filter label=dev.threatlint.release | tail -n1
}
# Every release's image build leaves its cache behind. This removes only build cache, never an image, container or volume.
prune_build_cache() {
  echo "Removing Docker build cache unused for a week"
  docker builder prune --all --force --filter until=168h | tail -n1
}

case "$#:${1:-}" in
  0:) KEEP="" ;;
  2:--after-update) KEEP="$2" ;;
  *) die "usage: clean-app-server.sh [--after-update <image before the update>]" ;;
esac
[ "$(id -u)" -eq 0 ] || die "run as root (sudo -i)"
[ -r "$ENV_FILE" ] || die "$ENV_FILE not found"
PROFILE_MODE="$(env_value THREATLINT_PROFILE_MODE)"
if [ "${PROFILE_MODE:-docker}" != docker ]; then
  echo "THREATLINT_PROFILE_MODE is '$PROFILE_MODE': this server runs no profile images, so nothing was done."
  exit 0
fi
IMAGE="$(env_value THREATLINT_PROFILE_IMAGE)"
IMAGE="${IMAGE:-threatlint-profile:local}" # what the gateway uses when it is not set

if [ -z "$KEEP" ]; then # an update holds the lock itself
  install -d -m 0700 "$LOCK_DIR"
  exec 9>"$LOCK_DIR/lock"
  flock -n 9 || { echo "An update or another cleanup is running, so nothing was done."; exit 0; }
fi

failed=0
prune_old_images || failed=1
prune_build_cache || failed=1
exit "$failed"
