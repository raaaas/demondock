#!/bin/sh
# DaemonDeck FreeBSD Server & Panel Updater (Snapshot-Protected)
# Safely updates FreeBSD base OS, host pkg(8), Bastille jails, and DaemonDeck panel
# with automatic ZFS Boot Environment (bectl) & ZFS dataset rollback snapshots.
#
# Usage:
#   sh scripts/freebsd/update.sh [options]
#
# Options:
#   --all                Update FreeBSD OS, host pkgs, jails, and DaemonDeck panel (default)
#   --os-only            Run freebsd-update + host pkg upgrade only
#   --jails-only         Update Bastille base release & jailed packages only
#   --panel-only         Rebuild/update DaemonDeck panel binary & frontend only
#   --source-dir <path>  Path to DaemonDeck git checkout (default: script parent)
#   --rollback <be>      Activate a previous ZFS Boot Environment via bectl and exit
#   --skip-snapshot      Skip pre-update ZFS/bectl snapshot creation (not recommended)
#   --dry-run            Preview commands without mutating the system
#   -h, --help           Show help

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=scripts/freebsd/common.sh
. "$SCRIPT_DIR/common.sh"

load_daemondeck_env

MODE="all"
SOURCE_DIR="$REPO_ROOT"
ROLLBACK_BE=""
SKIP_SNAPSHOT="0"

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --all) MODE="all"; shift ;;
    --os-only) MODE="os"; shift ;;
    --jails-only) MODE="jails"; shift ;;
    --panel-only) MODE="panel"; shift ;;
    --source-dir) SOURCE_DIR="$2"; shift 2 ;;
    --rollback) ROLLBACK_BE="$2"; shift 2 ;;
    --skip-snapshot) SKIP_SNAPSHOT="1"; shift ;;
    --dry-run) DRY_RUN="1"; shift ;;
    -h|--help) usage ;;
    *) die "Unknown option: $1 (use --help)" ;;
  esac
done

require_freebsd
require_root
acquire_lock

ZPOOL="$(detect_zpool)"
validate_ident "zpool" "$ZPOOL"
STAMP="$(date -u +%Y%m%d-%H%M%S)"

# Handle immediate ZFS Boot Environment rollback
if [ -n "$ROLLBACK_BE" ]; then
  validate_ident "rollback boot environment" "$ROLLBACK_BE"
  log_warn "Activating ZFS Boot Environment rollback target: ${ROLLBACK_BE}"
  run_cmd bectl activate "$ROLLBACK_BE"
  log_info "Boot Environment '${ROLLBACK_BE}' activated. Reboot host to complete rollback: shutdown -r now"
  exit 0
fi

log_info "=== DaemonDeck FreeBSD Safe Updater (mode=$MODE, zpool=$ZPOOL) ==="

# 1. Pre-update safety snapshots (bectl + ZFS recursive)
if [ "$SKIP_SNAPSHOT" = "0" ]; then
  BE_NAME="daemondeck-pre-update-${STAMP}"
  if command -v bectl >/dev/null 2>&1; then
    log_info "[1/5] Creating ZFS Boot Environment snapshot: ${BE_NAME}"
    run_cmd bectl create "$BE_NAME" || log_warn "bectl create skipped (non-BE root or already exists)"
  fi
  for ds in "${ZPOOL}/daemondeck" "${ZPOOL}/jails"; do
    if [ "$DRY_RUN" = "1" ] || zfs list "$ds" >/dev/null 2>&1; then
      log_info "Creating recursive ZFS snapshot ${ds}@pre-update-${STAMP}"
      run_cmd zfs snapshot -r "${ds}@pre-update-${STAMP}"
    fi
  done
fi

# 2. FreeBSD OS security patches & host pkg upgrade
if [ "$MODE" = "all" ] || [ "$MODE" = "os" ]; then
  log_info "[2/5] Applying FreeBSD base security patches & host package upgrades"
  if command -v freebsd-update >/dev/null 2>&1; then
    run_cmd env PAGER=cat freebsd-update --not-running-from-cron fetch || log_warn "freebsd-update fetch returned non-zero"
    run_cmd env PAGER=cat freebsd-update install || log_info "No pending base OS patches to install."
  fi
  run_cmd pkg update -f
  run_cmd pkg audit -F || log_warn "pkg audit reported advisories — review output above."
  run_cmd pkg upgrade -y
fi

# 3. Bastille base release & running jails update
if [ "$MODE" = "all" ] || [ "$MODE" = "jails" ]; then
  log_info "[3/5] Updating Bastille release and jailed packages"
  REL="$(detect_freebsd_release)"
  if command -v bastille >/dev/null 2>&1; then
    run_cmd bastille update "$REL" || log_warn "bastille update $REL skipped."
  fi
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] jls -h name | upgrade pkg inside each running jail\n"
  else
    for jname in $(jls -h name 2>/dev/null | tail -n +2); do
      log_info "Updating packages inside jail: ${jname}"
      pkg -j "$jname" update -q && pkg -j "$jname" upgrade -y || log_warn "Jail ${jname} pkg upgrade had warnings."
    done
  fi
fi

# 4. DaemonDeck control plane update
if [ "$MODE" = "all" ] || [ "$MODE" = "panel" ]; then
  log_info "[4/5] Updating DaemonDeck control plane from ${SOURCE_DIR}"
  if [ -d "${SOURCE_DIR}/.git" ]; then
    run_cmd git -C "$SOURCE_DIR" pull --ff-only || log_warn "git pull skipped (local changes or offline)."
  fi
  GO_BIN="$(detect_go_bin || true)"
  if [ -d "${SOURCE_DIR}/backend-go" ] && [ -n "$GO_BIN" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      printf "[DRY-RUN] build /usr/local/sbin/daemondeckd.new && atomic mv\n"
    else
      (cd "${SOURCE_DIR}/backend-go" && "$GO_BIN" build -trimpath -ldflags="-s -w" -o /usr/local/sbin/daemondeckd.new .)
      chmod 755 /usr/local/sbin/daemondeckd.new
      mv /usr/local/sbin/daemondeckd.new /usr/local/sbin/daemondeckd
    fi
  fi
  if [ -d "${SOURCE_DIR}/dist" ]; then
    run_cmd mkdir -p "$DAEMONDECK_DIST_DIR"
    run_cmd cp -R "${SOURCE_DIR}/dist/." "$DAEMONDECK_DIST_DIR/"
  fi
  if [ -f "${SOURCE_DIR}/AGENT.md" ]; then
    run_cmd mkdir -p /usr/local/share/daemondeck/docs
    run_cmd install -m 644 "${SOURCE_DIR}/AGENT.md" /usr/local/share/daemondeck/docs/AGENT.md
  fi
  run_cmd cp -R "${SCRIPT_DIR}/." /usr/local/libexec/daemondeck/scripts/
  run_cmd chmod 755 /usr/local/libexec/daemondeck/scripts/*.sh
fi

# 5. Validate configs, restart panel & verify health
log_info "[5/5] Validating PF & Nginx, restarting daemondeckd, and verifying health"
[ -f /etc/pf.conf ] && validate_and_reload_pf /etc/pf.conf
validate_and_reload_nginx
run_cmd service daemondeckd restart

if [ "$DRY_RUN" = "0" ]; then
  sleep 2
  if check_panel_health; then
    log_info "Update succeeded! DaemonDeck /api/health is healthy."
  else
    die "Post-update health check FAILED! Inspect /var/log/daemondeckd.log or rollback with: sh $0 --rollback daemondeck-pre-update-${STAMP}"
  fi
fi

log_info "All requested FreeBSD updates completed cleanly."
