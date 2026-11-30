#!/bin/sh
# DaemonDeck FreeBSD Jail, Network & Artifact Operations Bridge
# Applies materialized DaemonDeck artifacts onto a live FreeBSD host,
# launches exported Stack bundles, and runs host diagnostics.
#
# Usage:
#   sh scripts/freebsd/jail-ops.sh apply-artifacts [--dry-run]
#   sh scripts/freebsd/jail-ops.sh launch-stack <stack-bundle.sh> [--dry-run]
#   sh scripts/freebsd/jail-ops.sh status
#   sh scripts/freebsd/jail-ops.sh doctor

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=scripts/freebsd/common.sh
. "$SCRIPT_DIR/common.sh"

load_daemondeck_env

CMD="${1:-}"
[ -n "$CMD" ] || die "Usage: $0 <apply-artifacts|launch-stack|status|doctor> [args]"
shift

ARG1=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN="1"; shift ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) ARG1="$1"; shift ;;
  esac
done

if [ -d "${DAEMONDECK_DATA_DIR}/freebsd-artifacts" ]; then
  ARTIFACTS_DIR="${DAEMONDECK_DATA_DIR}/freebsd-artifacts"
else
  ARTIFACTS_DIR="${DAEMONDECK_DATA_DIR}/artifacts"
fi

safe_install_file() {
  src="$1"
  dst="$2"
  mode="$3"
  if [ -L "$src" ] || [ ! -f "$src" ]; then
    die "Refusing to install non-regular or symlinked artifact: ${src}"
  fi
  run_cmd install -m "$mode" "$src" "$dst"
}

cmd_apply_artifacts() {
  require_freebsd
  require_root
  acquire_lock

  [ -d "$ARTIFACTS_DIR" ] && [ ! -L "$ARTIFACTS_DIR" ] || die "Artifacts directory not found or invalid: ${ARTIFACTS_DIR}"
  log_info "Applying DaemonDeck materialized FreeBSD artifacts from ${ARTIFACTS_DIR}"

  # 1. Install jail.conf.d definitions (reject symlinks)
  if [ -d "${ARTIFACTS_DIR}/etc/jail.conf.d" ] && [ ! -L "${ARTIFACTS_DIR}/etc/jail.conf.d" ]; then
    run_cmd mkdir -p /etc/jail.conf.d
    for f in "${ARTIFACTS_DIR}"/etc/jail.conf.d/*.conf; do
      [ -e "$f" ] || continue
      safe_install_file "$f" "/etc/jail.conf.d/$(basename -- "$f")" 644
    done
    log_info "Synced /etc/jail.conf.d/*"
  fi

  # 2. Install per-jail fstab.* files (reject symlinks)
  for f in "${ARTIFACTS_DIR}"/etc/fstab.*; do
    [ -e "$f" ] || continue
    safe_install_file "$f" "/etc/$(basename -- "$f")" 644
  done

  # 3. Install host Nginx reverse proxy vhosts (reject symlinks)
  if [ -d "${ARTIFACTS_DIR}/usr/local/etc/nginx/conf.d" ] && [ ! -L "${ARTIFACTS_DIR}/usr/local/etc/nginx/conf.d" ]; then
    run_cmd mkdir -p /usr/local/etc/nginx/conf.d
    for f in "${ARTIFACTS_DIR}"/usr/local/etc/nginx/conf.d/*.conf; do
      [ -e "$f" ] || continue
      safe_install_file "$f" "/usr/local/etc/nginx/conf.d/$(basename -- "$f")" 644
    done
    validate_and_reload_nginx
  fi

  # 4. Install isolated root-only service secret .env files (mode 600, reject symlinks)
  if [ -d "${ARTIFACTS_DIR}/usr/local/etc/daemondeck/env" ] && [ ! -L "${ARTIFACTS_DIR}/usr/local/etc/daemondeck/env" ]; then
    run_cmd mkdir -p /usr/local/etc/daemondeck/env
    run_cmd chmod 700 /usr/local/etc/daemondeck/env
    for f in "${ARTIFACTS_DIR}"/usr/local/etc/daemondeck/env/*.env; do
      [ -e "$f" ] || continue
      safe_install_file "$f" "/usr/local/etc/daemondeck/env/$(basename -- "$f")" 600
    done
    log_info "Synced /usr/local/etc/daemondeck/env/*.env (mode 0600)"
  fi

  # 5. Validate and apply PF firewall ruleset (atomic dry-run check first)
  if [ -e "${ARTIFACTS_DIR}/etc/pf.conf" ]; then
    [ ! -L "${ARTIFACTS_DIR}/etc/pf.conf" ] && [ -f "${ARTIFACTS_DIR}/etc/pf.conf" ] || die "Refusing symlinked pf.conf artifact"
    log_info "Validating candidate PF ruleset before installing /etc/pf.conf"
    run_cmd pfctl -nf "${ARTIFACTS_DIR}/etc/pf.conf"
    safe_install_file "${ARTIFACTS_DIR}/etc/pf.conf" /etc/pf.conf 600
    run_cmd pfctl -f /etc/pf.conf
    log_info "Applied validated /etc/pf.conf"
  fi

  log_info "All DaemonDeck disk artifacts applied cleanly."
}

cmd_launch_stack() {
  require_freebsd
  require_root
  acquire_lock

  [ -n "$ARG1" ] || die "Provide path to exported stack bundle script (.sh)"
  [ -f "$ARG1" ] || die "Stack bundle not found: $ARG1"
  log_info "Validating shell syntax of stack bundle: $ARG1"
  sh -n "$ARG1"
  log_info "Launching FreeBSD stack bundle: $ARG1"
  run_cmd sh "$ARG1"
  log_info "Stack bundle launch complete."
}

cmd_status() {
  log_info "=== FreeBSD Host & Jail Status ==="
  printf "OS:      %s\n" "$(uname -srm 2>/dev/null || echo unknown)"
  if command -v zpool >/dev/null 2>&1; then
    printf "\n--- ZFS Pools ---\n"
    zpool list
  fi
  if command -v jls >/dev/null 2>&1; then
    printf "\n--- Active Jails ---\n"
    jls -v
  fi
  if command -v ifconfig >/dev/null 2>&1; then
    printf "\n--- VNET Bridges ---\n"
    ifconfig -g bridge 2>/dev/null || true
  fi
}

cmd_doctor() {
  log_info "=== DaemonDeck Pre-Flight FreeBSD Doctor ==="
  for bin in zfs zpool pfctl jail jls jexec ifconfig sysrc service bastille nginx pkg; do
    if command -v "$bin" >/dev/null 2>&1; then
      printf "[OK]   %s -> %s\n" "$bin" "$(command -v "$bin")"
    else
      printf "[MISS] %s not found in PATH\n" "$bin"
    fi
  done
  if [ -f /boot/loader.conf ]; then
    grep -E "racct|pf_load|if_bridge|if_epair|zfs_load" /boot/loader.conf || true
  fi
  if check_panel_health; then
    printf "[OK]   DaemonDeck API healthy on port %s\n" "${DAEMONDECK_PORT:-3000}"
  else
    printf "[WARN] DaemonDeck API not responding on port %s\n" "${DAEMONDECK_PORT:-3000}"
  fi
}

case "$CMD" in
  apply-artifacts) cmd_apply_artifacts ;;
  launch-stack) cmd_launch_stack ;;
  status) cmd_status ;;
  doctor) cmd_doctor ;;
  *) die "Unknown command: $CMD" ;;
esac
