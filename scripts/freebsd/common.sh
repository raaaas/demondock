#!/bin/sh
# DaemonDeck FreeBSD Operations — Shared POSIX sh Library
# Compatible with FreeBSD 13.x / 14.x /bin/sh (no bash required)
# Sourced by install.sh, update.sh, maintain.sh, backup-restore.sh, jail-ops.sh, uninstall.sh

set -eu

DAEMONDECK_ENV_FILE="${DAEMONDECK_ENV_FILE:-/usr/local/etc/daemondeck.env}"
DAEMONDECK_DATA_DIR="${DAEMONDECK_DATA_DIR:-/var/db/daemondeck}"
DAEMONDECK_DIST_DIR="${DAEMONDECK_DIST_DIR:-/usr/local/share/daemondeck/dist}"
DAEMONDECK_LOG_TAG="${DAEMONDECK_LOG_TAG:-daemondeck-ops}"
DAEMONDECK_LOCK_DIR="${DAEMONDECK_LOCK_DIR:-/var/run/daemondeck-ops.lock.d}"
DRY_RUN="${DRY_RUN:-0}"

# Load optional operator environment overrides (never execute untrusted files)
load_daemondeck_env() {
  if [ -f "$DAEMONDECK_ENV_FILE" ]; then
    # shellcheck disable=SC1090
    . "$DAEMONDECK_ENV_FILE"
  fi
}

log_ts() {
  date -u "+%Y-%m-%dT%H:%M:%SZ"
}

log_info() {
  printf "[%s] [INFO] %s\n" "$(log_ts)" "$*"
  command -v logger >/dev/null 2>&1 && logger -t "$DAEMONDECK_LOG_TAG" -p daemon.info "$*" || true
}

log_warn() {
  printf "[%s] [WARN] %s\n" "$(log_ts)" "$*" >&2
  command -v logger >/dev/null 2>&1 && logger -t "$DAEMONDECK_LOG_TAG" -p daemon.warning "$*" || true
}

log_err() {
  printf "[%s] [ERROR] %s\n" "$(log_ts)" "$*" >&2
  command -v logger >/dev/null 2>&1 && logger -t "$DAEMONDECK_LOG_TAG" -p daemon.err "$*" || true
}

die() {
  log_err "$*"
  exit 1
}

run_cmd() {
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] %s\n" "$*"
    return 0
  fi
  "$@"
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "This script must be run as root (uid 0)."
  fi
}

require_freebsd() {
  os_name="$(uname -s 2>/dev/null || echo unknown)"
  if [ "$os_name" != "FreeBSD" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      log_warn "Non-FreeBSD host detected ($os_name); continuing because --dry-run is active."
      return 0
    fi
    die "DaemonDeck host scripts require FreeBSD (detected: $os_name)."
  fi
}

detect_zpool() {
  if [ -n "${ZPOOL:-}" ]; then
    printf "%s\n" "$ZPOOL"
    return 0
  fi
  if command -v zpool >/dev/null 2>&1; then
    detected="$(zpool list -H -o name 2>/dev/null | head -n 1 || true)"
    if [ -n "$detected" ]; then
      printf "%s\n" "$detected"
      return 0
    fi
  fi
  printf "zroot\n"
}

detect_ext_if() {
  if [ -n "${EXT_IF:-}" ]; then
    printf "%s\n" "$EXT_IF"
    return 0
  fi
  if command -v route >/dev/null 2>&1; then
    iface="$(route -n get default 2>/dev/null | awk '/interface:/ {print $2; exit}' || true)"
    if [ -n "$iface" ]; then
      printf "%s\n" "$iface"
      return 0
    fi
  fi
  printf "igb0\n"
}

detect_freebsd_release() {
  if [ -n "${FREEBSD_RELEASE:-}" ]; then
    printf "%s\n" "$FREEBSD_RELEASE"
    return 0
  fi
  if command -v freebsd-version >/dev/null 2>&1; then
    freebsd-version -u 2>/dev/null | sed 's/-p[0-9]*$//'
    return 0
  fi
  printf "14.1-RELEASE\n"
}

detect_go_bin() {
  if command -v go >/dev/null 2>&1; then
    command -v go
    return 0
  fi
  best_ver=0
  best_bin=""
  for cand in /usr/local/bin/go1*; do
    [ -x "$cand" ] || continue
    ver="${cand##*/go}"
    case "$ver" in
      *[!0-9]*|"") continue ;;
    esac
    if [ "$ver" -gt "$best_ver" ]; then
      best_ver="$ver"
      best_bin="$cand"
    fi
  done
  if [ -n "$best_bin" ]; then
    printf "%s\n" "$best_bin"
    return 0
  fi
  return 1
}

validate_ident() {
  label="$1"
  val="$2"
  case "$val" in
    ""|-*|*[![:alnum:]._:-]*)
      die "Invalid ${label}: '${val}' (allowed: alphanumeric, ., _, :, -)"
      ;;
  esac
}

validate_uint() {
  label="$1"
  val="$2"
  case "$val" in
    ""|*[!0-9]*)
      die "Invalid ${label}: '${val}' (expected positive integer)"
      ;;
  esac
  if [ "$val" -lt 1 ]; then
    die "Invalid ${label}: '${val}' (must be >= 1)"
  fi
}

validate_port() {
  val="$1"
  validate_uint "port" "$val"
  if [ "$val" -gt 65535 ]; then
    die "Invalid port: '${val}' (must be 1..65535)"
  fi
}

acquire_lock() {
  if [ "$DRY_RUN" = "1" ]; then
    return 0
  fi
  # Atomic POSIX lock using mkdir(2) to prevent TOCTOU race conditions
  if ! mkdir "$DAEMONDECK_LOCK_DIR" 2>/dev/null; then
    old_pid="$(cat "${DAEMONDECK_LOCK_DIR}/pid" 2>/dev/null || true)"
    case "$old_pid" in
      *[!0-9]*|"") old_pid="" ;;
    esac
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
      die "Another DaemonDeck ops script is already running (PID $old_pid, lock: $DAEMONDECK_LOCK_DIR)."
    fi
    # Stale lock recovery: reclaim atomically
    rm -rf "$DAEMONDECK_LOCK_DIR"
    mkdir "$DAEMONDECK_LOCK_DIR" 2>/dev/null || die "Failed to acquire atomic lock: $DAEMONDECK_LOCK_DIR"
  fi
  printf "%s\n" "$$" > "${DAEMONDECK_LOCK_DIR}/pid"
  trap 'rm -rf "$DAEMONDECK_LOCK_DIR"' EXIT INT TERM
}

ensure_zfs_dataset() {
  ds="$1"
  comp="${2:-lz4}"
  rec="${3:-128k}"
  extra_opts="${4:-}"

  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] zfs create -p -o compression=%s -o recordsize=%s %s %s\n" "$comp" "$rec" "$extra_opts" "$ds"
    return 0
  fi

  if ! zfs list "$ds" >/dev/null 2>&1; then
    log_info "Creating ZFS dataset $ds (compression=$comp, recordsize=$rec)"
    if [ -n "$extra_opts" ]; then
      # shellcheck disable=SC2086
      zfs create -p -o "compression=$comp" -o "recordsize=$rec" $extra_opts "$ds"
    else
      zfs create -p -o "compression=$comp" -o "recordsize=$rec" "$ds"
    fi
  fi
}

ensure_loader_conf_kv() {
  key="$1"
  val="$2"
  file="/boot/loader.conf"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] ensure %s=\"%s\" in %s\n" "$key" "$val" "$file"
    return 0
  fi
  touch "$file"
  if grep -q "^${key}=" "$file" 2>/dev/null; then
    sed -i '' "s|^${key}=.*|${key}=\"${val}\"|" "$file"
  else
    printf '%s="%s"\n' "$key" "$val" >> "$file"
  fi
}

validate_and_reload_pf() {
  pf_file="${1:-/etc/pf.conf}"
  if [ ! -f "$pf_file" ]; then
    log_warn "PF config $pf_file not found; skipping reload."
    return 1
  fi
  log_info "Validating PF ruleset ($pf_file) with pfctl -nf"
  run_cmd pfctl -nf "$pf_file"
  log_info "Loading PF ruleset ($pf_file)"
  run_cmd pfctl -f "$pf_file"
}

validate_and_reload_nginx() {
  if ! command -v nginx >/dev/null 2>&1; then
    return 0
  fi
  log_info "Validating Nginx configuration (nginx -t)"
  run_cmd nginx -t
  if service nginx onestatus >/dev/null 2>&1; then
    run_cmd service nginx reload
  else
    run_cmd service nginx start
  fi
}

check_panel_health() {
  port="${DAEMONDECK_PORT:-3000}"
  url="http://127.0.0.1:${port}/api/health"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] curl -fsS %s\n" "$url"
    return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 5 "$url" >/dev/null 2>&1
  elif command -v fetch >/dev/null 2>&1; then
    fetch -qo /dev/null -T 5 "$url" >/dev/null 2>&1
  else
    return 1
  fi
}
