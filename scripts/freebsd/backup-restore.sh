#!/bin/sh
# DaemonDeck FreeBSD Disaster Recovery — Backup & Restore Script
# Creates atomic ZFS send streams + control-plane config archives (/etc/jail.conf.d,
# /etc/pf.conf, /usr/local/etc/nginx/conf.d, /var/db/daemondeck/state.json).
#
# Usage:
#   sh scripts/freebsd/backup-restore.sh backup [--remote user@host:/path] [--dry-run]
#   sh scripts/freebsd/backup-restore.sh list
#   sh scripts/freebsd/backup-restore.sh verify <backup-dir>
#   sh scripts/freebsd/backup-restore.sh restore <backup-dir> [--dry-run]
#   sh scripts/freebsd/backup-restore.sh prune [--keep 7] [--dry-run]

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
# shellcheck source=scripts/freebsd/common.sh
. "$SCRIPT_DIR/common.sh"

load_daemondeck_env

CMD="${1:-}"
[ -n "$CMD" ] || die "Usage: $0 <backup|list|verify|restore|prune> [options]"
shift

REMOTE_TARGET=""
KEEP_COUNT="7"
TARGET_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --remote) REMOTE_TARGET="$2"; shift 2 ;;
    --keep) KEEP_COUNT="$2"; shift 2 ;;
    --dry-run) DRY_RUN="1"; shift ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) TARGET_DIR="$1"; shift ;;
  esac
done

require_freebsd
require_root
acquire_lock

ZPOOL="$(detect_zpool)"
validate_ident "zpool" "$ZPOOL"
validate_uint "keep count" "$KEEP_COUNT"
BACKUP_ROOT="/${ZPOOL}/backups/daemondeck"
STAMP="$(date -u +%Y%m%d-%H%M%S)"

do_backup() {
  dest="${BACKUP_ROOT}/${STAMP}"
  log_info "Starting DaemonDeck full backup to ${dest}"
  ensure_zfs_dataset "${ZPOOL}/backups" "zstd" "1M"
  run_cmd mkdir -p "$dest"

  # 1. Control-plane & FreeBSD host configuration archive
  log_info "[1/3] Archiving /etc/pf.conf, /etc/jail.conf.d, Nginx vhosts, rc.conf, and DaemonDeck state"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] tar -czf %s/host-configs.tar.gz ...\n" "$dest"
  else
    tar -czf "${dest}/host-configs.tar.gz" \
      --ignore-failed-read \
      /etc/rc.conf \
      /boot/loader.conf \
      /etc/pf.conf \
      /etc/jail.conf.d \
      /usr/local/etc/nginx/conf.d \
      /usr/local/etc/daemondeck.env \
      "${DAEMONDECK_DATA_DIR}/state.json" 2>/dev/null || true
  fi

  # 2. Atomic ZFS recursive snapshots & compressed ZFS send streams
  log_info "[2/3] Exporting ZFS streams for jails, volumes, and daemondeck datasets"
  for sub in daemondeck jails volumes; do
    ds="${ZPOOL}/${sub}"
    snap="${ds}@backup-${STAMP}"
    if [ "$DRY_RUN" = "1" ]; then
      printf "[DRY-RUN] zfs snapshot -r %s && zfs send -R %s | gzip > %s/%s.zfs.gz\n" "$snap" "$snap" "$dest" "$sub"
    elif zfs list "$ds" >/dev/null 2>&1; then
      zfs snapshot -r "$snap"
      zfs send -R "$snap" | gzip -1 > "${dest}/${sub}.zfs.gz"
      zfs destroy -r "$snap" || true
    fi
  done

  # 3. Generate SHA-256 manifest
  log_info "[3/3] Writing SHA-256 checksum manifest"
  if [ "$DRY_RUN" = "0" ]; then
    (cd "$dest" && sha256 * > SHA256SUMS)
  else
    printf "[DRY-RUN] sha256 %s/* > %s/SHA256SUMS\n" "$dest" "$dest"
  fi

  if [ -n "$REMOTE_TARGET" ]; then
    log_info "Syncing backup off-site to ${REMOTE_TARGET}"
    run_cmd scp -r "$dest" "$REMOTE_TARGET"
  fi

  log_info "Backup completed: ${dest}"
}

do_list() {
  if [ ! -d "$BACKUP_ROOT" ]; then
    log_info "No backups found under ${BACKUP_ROOT}"
    return 0
  fi
  ls -la "$BACKUP_ROOT"
}

do_verify() {
  [ -n "$TARGET_DIR" ] || die "Specify a backup directory to verify."
  [ -f "${TARGET_DIR}/SHA256SUMS" ] || die "Missing SHA256SUMS in ${TARGET_DIR}"
  log_info "Verifying checksums in ${TARGET_DIR}"
  (cd "$TARGET_DIR" && sha256 -c SHA256SUMS)
  log_info "Backup integrity verified OK."
}

do_restore() {
  [ -n "$TARGET_DIR" ] || die "Specify a backup directory to restore."
  [ -d "$TARGET_DIR" ] || die "Backup directory not found: ${TARGET_DIR}"
  if [ "$DRY_RUN" = "0" ] && [ -f "${TARGET_DIR}/SHA256SUMS" ]; then
    (cd "$TARGET_DIR" && sha256 -c SHA256SUMS)
  fi

  log_warn "Stopping daemondeckd before restore..."
  run_cmd service daemondeckd stop || true

  if [ -f "${TARGET_DIR}/host-configs.tar.gz" ]; then
    log_info "Restoring host configuration archive..."
    run_cmd tar -xzf "${TARGET_DIR}/host-configs.tar.gz" -C /
  fi

  for sub in daemondeck volumes jails; do
    stream="${TARGET_DIR}/${sub}.zfs.gz"
    if [ -f "$stream" ]; then
      log_info "Restoring ZFS stream ${stream} -> ${ZPOOL}/${sub}"
      if [ "$DRY_RUN" = "1" ]; then
        printf "[DRY-RUN] gzcat %s | zfs receive -F %s/%s\n" "$stream" "$ZPOOL" "$sub"
      else
        gzcat "$stream" | zfs receive -F "${ZPOOL}/${sub}"
      fi
    fi
  done

  [ -f /etc/pf.conf ] && validate_and_reload_pf /etc/pf.conf
  validate_and_reload_nginx
  run_cmd service daemondeckd start
  log_info "Restore completed from ${TARGET_DIR}"
}

do_prune() {
  log_info "Pruning backups in ${BACKUP_ROOT}, keeping newest ${KEEP_COUNT}"
  [ -d "$BACKUP_ROOT" ] || return 0
  # Enumerate only YYYYMMDD-HHMMSS timestamp directories safely without word-splitting
  total=0
  for dir in "${BACKUP_ROOT}"/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]; do
    [ -d "$dir" ] && [ ! -L "$dir" ] || continue
    total=$((total + 1))
  done
  to_delete=$((total - KEEP_COUNT))
  if [ "$to_delete" -le 0 ]; then
    return 0
  fi
  removed=0
  for dir in "${BACKUP_ROOT}"/[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]; do
    [ -d "$dir" ] && [ ! -L "$dir" ] || continue
    if [ "$removed" -lt "$to_delete" ]; then
      log_info "Removing old backup: ${dir}"
      run_cmd rm -rf -- "$dir"
      removed=$((removed + 1))
    fi
  done
}

case "$CMD" in
  backup) do_backup ;;
  list) do_list ;;
  verify) do_verify ;;
  restore) do_restore ;;
  prune) do_prune ;;
  *) die "Unknown command: $CMD (expected backup|list|verify|restore|prune)" ;;
esac
