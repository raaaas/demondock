#!/bin/sh
# DaemonDeck FreeBSD Control Plane Uninstaller
# Safely stops and removes the DaemonDeck panel daemon while preserving FreeBSD Jails & ZFS data by default.
#
# Usage:
#   sh scripts/freebsd/uninstall.sh [--purge-data] [--dry-run]

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=scripts/freebsd/common.sh
. "$SCRIPT_DIR/common.sh"

load_daemondeck_env

PURGE_DATA="0"
while [ $# -gt 0 ]; do
  case "$1" in
    --purge-data) PURGE_DATA="1"; shift ;;
    --dry-run) DRY_RUN="1"; shift ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done

require_freebsd
require_root
acquire_lock

log_info "Stopping and disabling daemondeckd service"
run_cmd service daemondeckd stop || true
run_cmd sysrc -x daemondeckd_enable daemondeckd_port daemondeckd_data_dir daemondeckd_dist_dir daemondeckd_live_exec || true

log_info "Removing DaemonDeck binary, rc.d script, cron schedule, and helper scripts"
run_cmd rm -f /usr/local/sbin/daemondeckd /usr/local/etc/rc.d/daemondeckd /etc/cron.d/daemondeck
run_cmd rm -rf /usr/local/libexec/daemondeck /usr/local/share/daemondeck

if [ "$PURGE_DATA" = "1" ]; then
  log_warn "--purge-data specified: removing ${DAEMONDECK_DATA_DIR} and ${DAEMONDECK_ENV_FILE}"
  run_cmd rm -rf "$DAEMONDECK_DATA_DIR" "$DAEMONDECK_ENV_FILE"
else
  log_info "Preserved state/artifacts in ${DAEMONDECK_DATA_DIR} and all running FreeBSD Jails/ZFS datasets."
fi

log_info "DaemonDeck control plane uninstalled cleanly."
