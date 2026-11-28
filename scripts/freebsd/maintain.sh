#!/bin/sh
# DaemonDeck FreeBSD Server Maintenance, ZFS Hygiene & Self-Healing Script
# Suitable for manual SRE execution or scheduled cron/periodic runs.
#
# Usage:
#   sh scripts/freebsd/maintain.sh [options]
#
# Options:
#   --all                 Run health check, rolling snapshots, pruning, self-heal, and cleanup (default)
#   --health              Run non-destructive ZFS, PF, VNET, Jail, Daemon, and SMART health audit
#   --snapshot            Create rolling ZFS snapshots for jails & volumes
#   --prune-days <N>      Delete rolling snapshots older than N days (default: 14)
#   --scrub               Start a background ZFS pool scrub if none is running
#   --heal                Restart crashed host daemons & clean up orphaned epair interfaces
#   --install-cron        Install daily maintenance & weekly ZFS scrub entries in /etc/cron.d/daemondeck
#   --dry-run             Print actions without making changes
#   -h, --help            Show help

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=scripts/freebsd/common.sh
. "$SCRIPT_DIR/common.sh"

load_daemondeck_env

DO_HEALTH="0"
DO_SNAPSHOT="0"
DO_PRUNE="0"
DO_SCRUB="0"
DO_HEAL="0"
DO_CLEAN="0"
DO_INSTALL_CRON="0"
PRUNE_DAYS="14"
EXPLICIT_FLAG="0"

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --all) DO_HEALTH=1; DO_SNAPSHOT=1; DO_PRUNE=1; DO_HEAL=1; DO_CLEAN=1; EXPLICIT_FLAG=1; shift ;;
    --health) DO_HEALTH=1; EXPLICIT_FLAG=1; shift ;;
    --snapshot) DO_SNAPSHOT=1; EXPLICIT_FLAG=1; shift ;;
    --prune-days) PRUNE_DAYS="$2"; DO_PRUNE=1; EXPLICIT_FLAG=1; shift 2 ;;
    --scrub) DO_SCRUB=1; EXPLICIT_FLAG=1; shift ;;
    --heal) DO_HEAL=1; EXPLICIT_FLAG=1; shift ;;
    --install-cron) DO_INSTALL_CRON=1; EXPLICIT_FLAG=1; shift ;;
    --dry-run) DRY_RUN="1"; shift ;;
    -h|--help) usage ;;
    *) die "Unknown option: $1 (use --help)" ;;
  esac
done

if [ "$EXPLICIT_FLAG" = "0" ]; then
  DO_HEALTH=1; DO_SNAPSHOT=1; DO_PRUNE=1; DO_HEAL=1; DO_CLEAN=1
fi

require_freebsd
require_root
acquire_lock

ZPOOL="$(detect_zpool)"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
WARNINGS=0

install_cron_jobs() {
  cron_file="/etc/cron.d/daemondeck"
  log_info "Installing DaemonDeck maintenance schedule in ${cron_file}"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] write %s\n" "$cron_file"
    return 0
  fi
  mkdir -p /etc/cron.d
  cat <<EOF > "$cron_file"
# DaemonDeck Automated FreeBSD Maintenance Schedule
SHELL=/bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin

# Every 15 minutes: self-heal crashed daemons and verify panel health
*/15 * * * * root /usr/local/libexec/daemondeck/scripts/maintain.sh --heal >/dev/null 2>&1

# Daily 02:30 UTC: rolling ZFS snapshots, 14-day pruning, pkg cleanup, health check
30 2 * * * root /usr/local/libexec/daemondeck/scripts/maintain.sh --all --prune-days 14 >/var/log/daemondeck-maintain.log 2>&1

# Weekly Sunday 03:30 UTC: ZFS pool scrub
30 3 * * 0 root /usr/local/libexec/daemondeck/scripts/maintain.sh --scrub >>/var/log/daemondeck-maintain.log 2>&1
EOF
  chmod 644 "$cron_file"
  log_info "Cron schedule installed at ${cron_file}"
}

run_health_audit() {
  log_info "--- [HEALTH] ZFS Pool & Capacity ---"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] zpool status -x %s && zpool list -H -o name,health,cap %s\n" "$ZPOOL" "$ZPOOL"
  else
    zstatus="$(zpool status -x "$ZPOOL" 2>&1 || true)"
    log_info "zpool status: $zstatus"
    case "$zstatus" in
      *"is healthy"*) ;;
      *) log_warn "ZFS pool ${ZPOOL} is NOT healthy!"; WARNINGS=$((WARNINGS + 1)) ;;
    esac
    cap="$(zpool list -H -o cap "$ZPOOL" 2>/dev/null | tr -d '%' || echo 0)"
    log_info "ZFS pool ${ZPOOL} utilization: ${cap}%"
    if [ "$cap" -ge 90 ]; then
      log_err "CRITICAL: ZFS pool ${ZPOOL} is at ${cap}% capacity!"
      WARNINGS=$((WARNINGS + 1))
    elif [ "$cap" -ge 80 ]; then
      log_warn "ZFS pool ${ZPOOL} is at ${cap}% capacity (keep ZFS below 80% for optimal CoW performance)."
      WARNINGS=$((WARNINGS + 1))
    fi
  fi

  log_info "--- [HEALTH] Kernel Networking & PF Firewall ---"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] sysctl -n net.inet.ip.forwarding && pfctl -nf /etc/pf.conf\n"
  else
    fwd="$(sysctl -n net.inet.ip.forwarding 2>/dev/null || echo 0)"
    if [ "$fwd" != "1" ]; then
      log_warn "net.inet.ip.forwarding is ${fwd} (VNET jails need 1)."
      WARNINGS=$((WARNINGS + 1))
    fi
    if [ -f /etc/pf.conf ]; then
      if ! pfctl -nf /etc/pf.conf >/dev/null 2>&1; then
        log_err "PF syntax check failed on /etc/pf.conf!"
        WARNINGS=$((WARNINGS + 1))
      else
        log_info "PF ruleset /etc/pf.conf syntax OK."
      fi
    fi
  fi

  log_info "--- [HEALTH] Core Daemons & Jails ---"
  for svc in pf jail nginx daemondeckd; do
    if [ "$DRY_RUN" = "1" ]; then
      printf "[DRY-RUN] service %s onestatus\n" "$svc"
    elif service "$svc" onestatus >/dev/null 2>&1; then
      log_info "Daemon ${svc}: ACTIVE"
    else
      log_warn "Daemon ${svc}: INACTIVE"
      WARNINGS=$((WARNINGS + 1))
    fi
  done

  if [ "$DRY_RUN" = "0" ]; then
    jail_count="$(jls -h jid 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')"
    log_info "Running FreeBSD VNET jails: ${jail_count}"
    if check_panel_health; then
      log_info "DaemonDeck API (/api/health): OK"
    else
      log_warn "DaemonDeck API (/api/health): UNREACHABLE"
      WARNINGS=$((WARNINGS + 1))
    fi
  fi

  if command -v smartctl >/dev/null 2>&1 && [ "$DRY_RUN" = "0" ]; then
    log_info "--- [HEALTH] Disk SMART Status ---"
    for dev in /dev/ada[0-9] /dev/da[0-9] /dev/nda[0-9]; do
      [ -e "$dev" ] || continue
      if smartctl -H "$dev" 2>/dev/null | grep -qiE "PASSED|OK"; then
        log_info "SMART ${dev}: PASSED"
      else
        log_warn "SMART ${dev}: CHECK REQUIRED"
        WARNINGS=$((WARNINGS + 1))
      fi
    done
  fi
}

run_rolling_snapshots() {
  log_info "--- [SNAPSHOT] Creating rolling ZFS snapshots (@auto-${STAMP}) ---"
  for ds in "${ZPOOL}/jails" "${ZPOOL}/volumes" "${ZPOOL}/daemondeck"; do
    if [ "$DRY_RUN" = "1" ] || zfs list "$ds" >/dev/null 2>&1; then
      run_cmd zfs snapshot -r "${ds}@auto-${STAMP}"
    fi
  done
}

run_snapshot_pruning() {
  log_info "--- [PRUNE] Pruning @auto-* ZFS snapshots older than ${PRUNE_DAYS} day(s) ---"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] prune %s@auto-* older than %s days\n" "$ZPOOL" "$PRUNE_DAYS"
    return 0
  fi
  cutoff="$(date -u -v-"${PRUNE_DAYS}"d +%s 2>/dev/null || echo 0)"
  if [ "$cutoff" -eq 0 ]; then
    log_warn "Unable to compute retention cutoff timestamp; skipping prune."
    return 0
  fi
  zfs list -H -t snapshot -p -o name,creation -r "$ZPOOL" 2>/dev/null | while IFS="$(printf '\t')" read -r snap created; do
    case "$snap" in
      *@auto-*)
        if [ "$created" -lt "$cutoff" ]; then
          log_info "Destroying expired snapshot: ${snap}"
          zfs destroy "$snap" || log_warn "Failed to destroy ${snap}"
        fi
        ;;
    esac
  done
}

run_zfs_scrub() {
  log_info "--- [SCRUB] Checking ZFS pool scrub status on ${ZPOOL} ---"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] zpool scrub %s\n" "$ZPOOL"
    return 0
  fi
  if zpool status "$ZPOOL" 2>/dev/null | grep -q "scrub in progress"; then
    log_info "Scrub already in progress on ${ZPOOL}."
  else
    zpool scrub "$ZPOOL"
    log_info "Started ZFS scrub on ${ZPOOL}."
  fi
}

run_self_heal() {
  log_info "--- [HEAL] Self-healing daemons, IP forwarding & orphaned epairs ---"
  if [ "$DRY_RUN" = "0" ]; then
    if [ "$(sysctl -n net.inet.ip.forwarding 2>/dev/null || echo 0)" != "1" ]; then
      log_warn "Re-enabling net.inet.ip.forwarding=1"
      sysctl -q net.inet.ip.forwarding=1
    fi
    for svc in pf nginx daemondeckd; do
      enabled="$(sysrc -n "${svc}_enable" 2>/dev/null || echo NO)"
      if [ "$enabled" = "YES" ] && ! service "$svc" onestatus >/dev/null 2>&1; then
        log_warn "Service ${svc} is enabled but stopped; attempting restart..."
        service "$svc" start || log_err "Failed to restart ${svc}"
      fi
    done
    # Remove detached epair*a interfaces that have no peer in any running jail and no bridge member
    for ep in $(ifconfig -l | tr ' ' '\n' | grep '^epair[0-9]*a$' || true); do
      if ! ifconfig -a | grep -q "member: ${ep} "; then
        log_info "Cleaning up detached orphan interface ${ep}"
        ifconfig "$ep" destroy 2>/dev/null || true
      fi
    done
  else
    printf "[DRY-RUN] check/restart pf, nginx, daemondeckd and prune orphan epair*a\n"
  fi
}

run_cleanup() {
  log_info "--- [CLEANUP] Package cache & log hygiene ---"
  run_cmd pkg clean -y || true
  run_cmd newsyslog || true
}

[ "$DO_INSTALL_CRON" = "1" ] && install_cron_jobs
[ "$DO_HEAL" = "1" ] && run_self_heal
[ "$DO_SNAPSHOT" = "1" ] && run_rolling_snapshots
[ "$DO_PRUNE" = "1" ] && run_snapshot_pruning
[ "$DO_SCRUB" = "1" ] && run_zfs_scrub
[ "$DO_CLEAN" = "1" ] && run_cleanup
[ "$DO_HEALTH" = "1" ] && run_health_audit

if [ "$WARNINGS" -gt 0 ]; then
  log_warn "Maintenance completed with ${WARNINGS} warning(s)."
  exit 2
fi
log_info "FreeBSD server maintenance completed cleanly with 0 warnings."
