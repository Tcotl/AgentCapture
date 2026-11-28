#!/usr/bin/env bash
# Sourced by scripts/deploy.sh and scripts/install.sh (Docker paths) — not
# meant to be run on its own.
#
# Uploaded and cloned templates, decoy files and captured files used to be
# stored inside the container itself, so every rebuild dropped them. They now
# live on the data volume. The two functions below move what a container of an
# earlier release still holds into that volume while it is being replaced:
#
#   uploads_carry_out <dir> <container> <docker...>   before `compose up`
#   uploads_carry_in  <dir> <container> <docker...>   after  `compose up`
#
# <dir> is a host directory owned by the caller (created by the caller, removed
# by uploads_carry_in once everything arrived). Both are silent no-ops when
# there is nothing to move: a current release keeps nothing under /app/data.

UPLOAD_CARRY_ITEMS=(
  "/app/data/web_app_templates=web_app_templates"
  "/app/data/decoy_files=decoy_files"
  "/app/data/loot=loot"
  "/app/app/msf_runtime/config/msf_rpc.json=msf/msf_rpc.json"
)

uploads_carry_out() {
  local dest="$1" container="$2"
  shift 2
  local item old rel
  [[ -n "$dest" && -n "$container" && $# -gt 0 ]] || return 0
  "$@" inspect "$container" >/dev/null 2>&1 || return 0
  for item in "${UPLOAD_CARRY_ITEMS[@]}"; do
    old="${item%%=*}"
    rel="${item#*=}"
    # docker cp also reads a stopped container; a current release has nothing
    # under /app/data, so the copy simply fails there.
    mkdir -p "$dest/$rel"
    if "$@" cp "$container:$old/." "$dest/$rel" 2>/dev/null && [[ -n "$(ls -A "$dest/$rel")" ]]; then
      continue
    fi
    rm -rf "$dest/$rel"
    "$@" cp "$container:$old" "$dest/$rel" 2>/dev/null || rm -rf "$dest/$rel"
  done
  # only files count: the previous release always left an empty cloned/ dir
  find "$dest" -mindepth 1 -type d -empty -delete 2>/dev/null || true
}

# Returns non-zero (and keeps <dir>) when something could not be copied in.
uploads_carry_in() {
  local src="$1" container="$2"
  shift 2
  local item rel failed=0 uid gid
  [[ -d "$src" && -n "$container" && $# -gt 0 ]] || return 0
  "$@" inspect "$container" >/dev/null 2>&1 || return 1
  uid="$("$@" exec "$container" id -u 2>/dev/null)" || return 1
  gid="$("$@" exec "$container" id -g 2>/dev/null)" || return 1
  for item in "${UPLOAD_CARRY_ITEMS[@]}"; do
    rel="${item#*=}"
    [[ -e "$src/$rel" ]] || continue
    if [[ -d "$src/$rel" ]]; then
      "$@" exec "$container" mkdir -p "/data/$rel" 2>/dev/null \
        && "$@" cp "$src/$rel/." "$container:/data/$rel" 2>/dev/null \
        && "$@" exec -u 0 "$container" chown -R "$uid:$gid" "/data/$rel" 2>/dev/null \
        || failed=1
    else
      "$@" exec "$container" mkdir -p "/data/$(dirname "$rel")" 2>/dev/null \
        && "$@" cp "$src/$rel" "$container:/data/$rel" 2>/dev/null \
        && "$@" exec -u 0 "$container" sh -c "chown $uid:$gid '/data/$rel' && chmod 600 '/data/$rel'" 2>/dev/null \
        || failed=1
    fi
  done
  if [[ "$failed" -eq 0 ]]; then
    rm -rf "$src"
    return 0
  fi
  return 1
}
