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
#   3. Not after an update: in the home of each profile whose Workbench does not run, what a killed review left and
#      copies of repositories that nobody used for two days (web/profile-cleanup.cjs). A Workbench that runs does
#      this itself.
# No volume is ever removed, and no container but its own. Networks and the images of other software are never touched.
# It does nothing while an update or another cleanup runs.
set -Eeuo pipefail

ENV_FILE=/etc/threatlint-web/web.env
LOCK_DIR=/run/threatlint-cleanup
OURS=dev.threatlint.cleanup=1 # the label of this script's containers
PROFILE_SECONDS=600
# No profile begins later than this after the start of the script, so the last one ends within the hour of the service.
PROFILES_UNTIL=2700

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
env_value() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -n1 | tr -d "\"'"; }

image_id() { awk -v name="$1" '$1 == name { print $2; exit }' <<<"$2"; }

# These are called with "|| failed=1", which turns set -e off inside them.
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

# Only a container of this script: its name is that of the person's Workbench as soon as they come back.
remove_ours() {
  local id
  id="$(docker ps -aq --filter "name=^/$1\$" --filter "label=$OURS")" || return 1
  [ -z "$id" ] || docker rm -f "$id" >/dev/null 2>&1 || true # the gateway may be removing it too
}
# Cleans one profile's home and says in $outcome how that went. Fails only when Docker does not answer.
# The container has the name that the gateway gives this profile's container: so Docker refuses it while the
# Workbench runs, and the gateway removes it when the person comes back, before their Workbench gets the home.
# It gets the user, the folders and the home of a Workbench from the image, and no more memory, processors or rights.
# No --init: a mark in the home names the process that made it, and there each Workbench was process 1, as this is.
# No --rm: a container that is still there has failed; one that is not was removed by the gateway.
clean_profile() {
  local name="$1" there state code=0
  remove_ours "$name" || return 1 # a run that was killed can leave one
  there="$(docker ps -aq --filter "name=^/$name\$")" || return 1
  if [ -n "$there" ]; then outcome="in use: its own Workbench does it"; return 0; fi
  # What it prints can name repositories, so nobody keeps it.
  timeout --foreground --kill-after=5 "$PROFILE_SECONDS" \
    docker run --name "$name" --label "$OURS" --pull never --log-driver none --network none \
    --read-only --cap-drop=ALL --security-opt no-new-privileges --pids-limit 128 \
    --memory 1g --memory-swap 1g --oom-score-adj 500 --cpus 1 \
    --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 \
    --mount "type=volume,source=$name,target=/home/threatlint" \
    --env THREATLINT_PROFILE_WORKER=1 "$IMAGE" node web/profile-cleanup.cjs </dev/null >/dev/null 2>&1 || code=$?
  [ "$code" -ne 137 ] || sleep 2 # a removal by the gateway may not have ended
  state="$(docker ps -a --filter "name=^/$name\$" --filter "label=$OURS" --format '{{.State}}')" || return 1
  there="$(docker ps -aq --filter "name=^/$name\$")" || return 1
  if [ "$code" -eq 0 ]; then
    outcome="cleaned up"
  elif [ "$state" = running ]; then
    outcome="failed: not done after $((PROFILE_SECONDS / 60)) minutes"
  # On a busy disk the gateway may still be removing it.
  elif [ "$state" = removing ] || { [ -z "$state" ] && { [ -n "$there" ] || [ "$code" -eq 137 ]; }; }; then
    outcome="in use again"
  else
    outcome="failed: exit code $code"
  fi
  remove_ours "$name"
}
clean_profiles() {
  local uuid='[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
  local names name="" outcome outcomes="" code=0
  echo "Cleaning up the profiles whose Workbench does not run"
  [[ "$NAMESPACE" =~ ^[a-z0-9][a-z0-9-]{0,39}$ ]] ||
    { echo "THREATLINT_PROFILE_NAMESPACE in $ENV_FILE is missing or invalid, so no profile was cleaned up." >&2; return 1; }
  names="$(docker volume ls --quiet)" || return 1
  # In another order each time, so that each profile gets its turn when there are more than one run can do.
  names="$(grep -Ex "threatlint-$NAMESPACE-$uuid" <<<"$names" | shuf)" || { echo "There are none."; return 0; }
  docker run --rm --pull never --network none --entrypoint test "$IMAGE" -f web/profile-cleanup.cjs || code=$?
  case "$code" in
    0) ;;
    1) echo "$IMAGE is of a release that cannot do this, so no profile was cleaned up."; return 0 ;;
    *) echo "$IMAGE does not start, so no profile was cleaned up." >&2; return 1 ;;
  esac
  # An update stops this script. The container would run on without it.
  trap 'remove_ours "$name" || true; echo "Stopped before all profiles were cleaned up."; exit "$failed"' HUP INT TERM
  while read -r name; do
    outcome="left for a later run"
    if [ "$SECONDS" -lt "$PROFILES_UNTIL" ]; then
      clean_profile "$name" || { outcomes+="failed: Docker does not answer"$'\n'; break; }
    fi
    outcomes+="$outcome"$'\n'
  done <<<"$names"
  # How many went which way, and never whose.
  printf '%s' "$outcomes" | sort | uniq -c
  ! grep -q '^failed' <<<"$outcomes"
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
NAMESPACE="$(env_value THREATLINT_PROFILE_NAMESPACE)"

if [ -z "$KEEP" ]; then # an update holds the lock itself
  install -d -m 0700 "$LOCK_DIR"
  exec 9>"$LOCK_DIR/lock"
  flock -n 9 || { echo "An update or another cleanup is running, so nothing was done."; exit 0; }
fi

failed=0
prune_old_images || failed=1
prune_build_cache || failed=1
# Last, as it can take long; an update does not wait for it.
[ -n "$KEEP" ] || clean_profiles || failed=1
exit "$failed"
