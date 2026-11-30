#!/bin/sh
# DaemonDeck FreeBSD Server Full Installer
# Provisions a clean FreeBSD 13.x / 14.x host with ZFS datasets, VNET bridges,
# PF firewall, Bastille, Nginx reverse proxy, optional Linuxulator, and DaemonDeck Panel.
#
# Usage:
#   sh scripts/freebsd/install.sh [options]
#
# Options:
#   --zpool <name>          Target ZFS pool (default: auto-detected or zroot)
#   --ext-if <iface>        External uplink NIC (default: auto-detected from default route)
#   --release <rel>         FreeBSD base release for Bastille (default: host release)
#   --port <port>           DaemonDeck HTTP listen port (default: 3000)
#   --runtime <go|node>     Panel backend runtime (default: go)
#   --with-linuxulator      Enable FreeBSD 64-bit Linux ABI (linux64 + linprocfs)
#   --source-dir <path>     Path to DaemonDeck repo for building panel (default: script parent)
#   --dry-run               Print actions without modifying the host
#   -h, --help              Show this help

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=scripts/freebsd/common.sh
. "$SCRIPT_DIR/common.sh"

ZPOOL=""
EXT_IF=""
FREEBSD_RELEASE=""
DAEMONDECK_PORT="3000"
RUNTIME="go"
WITH_LINUXULATOR="0"
SOURCE_DIR="$REPO_ROOT"

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --zpool) ZPOOL="$2"; shift 2 ;;
    --ext-if) EXT_IF="$2"; shift 2 ;;
    --release) FREEBSD_RELEASE="$2"; shift 2 ;;
    --port) DAEMONDECK_PORT="$2"; shift 2 ;;
    --runtime) RUNTIME="$2"; shift 2 ;;
    --with-linuxulator) WITH_LINUXULATOR="1"; shift ;;
    --source-dir) SOURCE_DIR="$2"; shift 2 ;;
    --dry-run) DRY_RUN="1"; shift ;;
    -h|--help) usage ;;
    *) die "Unknown option: $1 (use --help)" ;;
  esac
done

require_freebsd
require_root
acquire_lock

ZPOOL="$(detect_zpool)"
EXT_IF="$(detect_ext_if)"
FREEBSD_RELEASE="$(detect_freebsd_release)"

validate_ident "zpool" "$ZPOOL"
validate_ident "ext-if" "$EXT_IF"
validate_ident "release" "$FREEBSD_RELEASE"
validate_port "$DAEMONDECK_PORT"
case "$RUNTIME" in
  go|node) ;;
  *) die "Invalid --runtime '${RUNTIME}' (expected 'go' or 'node')" ;;
esac

log_info "=== DaemonDeck FreeBSD Server Installer ==="
log_info "Pool=$ZPOOL | Uplink=$EXT_IF | Release=$FREEBSD_RELEASE | Port=$DAEMONDECK_PORT | Runtime=$RUNTIME | Linuxulator=$WITH_LINUXULATOR"

# 1. Kernel modules & boot-time tunables (/boot/loader.conf)
log_info "[1/8] Configuring /boot/loader.conf kernel modules & rctl accounting"
ensure_loader_conf_kv "zfs_load" "YES"
ensure_loader_conf_kv "pf_load" "YES"
ensure_loader_conf_kv "pflog_load" "YES"
ensure_loader_conf_kv "if_bridge_load" "YES"
ensure_loader_conf_kv "if_epair_load" "YES"
ensure_loader_conf_kv "kern.racct.enable" "1"
if [ "$WITH_LINUXULATOR" = "1" ]; then
  ensure_loader_conf_kv "linux_load" "YES"
  ensure_loader_conf_kv "linux64_load" "YES"
fi

# Load live kernel modules immediately where possible
for mod in pf if_bridge if_epair; do
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] kldload -n %s\n" "$mod"
  else
    kldload -n "$mod" 2>/dev/null || true
  fi
done
if [ "$WITH_LINUXULATOR" = "1" ]; then
  run_cmd sysrc linux_enable="YES"
  run_cmd service linux start || true
fi

# 2. Install base FreeBSD packages
log_info "[2/8] Installing required FreeBSD packages via pkg(8)"
run_cmd env ASSUME_ALWAYS_YES=yes pkg bootstrap -f
BASE_PKGS="bastille nginx ca_root_nss curl jq git smartmontools"
if [ "$RUNTIME" = "node" ]; then
  BASE_PKGS="$BASE_PKGS node20 npm-node20"
fi
# shellcheck disable=SC2086
run_cmd pkg install -y $BASE_PKGS

if [ "$RUNTIME" = "go" ]; then
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] pkg install -y go (or latest go1* package) && ensure /usr/local/bin/go\n"
  else
    if ! pkg install -y go 2>/dev/null; then
      GO_PKG="$(pkg rquery '%n' 2>/dev/null | grep -E '^go1[0-9]+$' | sed 's/^go//' | sort -n | tail -n 1 | sed 's/^/go/' || true)"
      if [ "$GO_PKG" = "go" ] || [ -z "$GO_PKG" ]; then
        GO_PKG=""
        for cand_pkg in go126 go125 go124 go123 go122; do
          if pkg search -Q name -e "$cand_pkg" >/dev/null 2>&1; then
            GO_PKG="$cand_pkg"
            break
          fi
        done
      fi
      [ -n "$GO_PKG" ] || die "Could not find a Go toolchain package via pkg(8). Install Go manually or run with --runtime node."
      log_info "Installing versioned FreeBSD Go package: ${GO_PKG}"
      pkg install -y "$GO_PKG"
    fi
    if ! command -v go >/dev/null 2>&1; then
      GO_BIN="$(detect_go_bin || true)"
      if [ -n "$GO_BIN" ] && [ ! -e /usr/local/bin/go ]; then
        log_info "Creating /usr/local/bin/go symlink -> ${GO_BIN}"
        ln -sf "$GO_BIN" /usr/local/bin/go
      fi
    fi
  fi
fi

# 3. Provision isolated ZFS dataset hierarchy
log_info "[3/8] Creating ZFS datasets under $ZPOOL"
ensure_zfs_dataset "${ZPOOL}/jails" "lz4" "128k" "-o atime=off"
ensure_zfs_dataset "${ZPOOL}/volumes" "lz4" "128k" "-o atime=off"
ensure_zfs_dataset "${ZPOOL}/backups" "zstd" "1M" "-o atime=off"
ensure_zfs_dataset "${ZPOOL}/daemondeck" "lz4" "128k" "-o mountpoint=${DAEMONDECK_DATA_DIR}"

run_cmd mkdir -p /etc/jail.conf.d /usr/local/etc/nginx/conf.d /usr/local/share/daemondeck "$DAEMONDECK_DATA_DIR"

# 4. Configure VNET bridges, IP forwarding & PF baseline firewall
log_info "[4/8] Configuring VNET bridges (bridge0 NAT, bridge1 internal) & PF firewall"
run_cmd sysrc gateway_enable="YES"
run_cmd sysctl -q net.inet.ip.forwarding=1

run_cmd sysrc cloned_interfaces+="bridge0 bridge1"
run_cmd sysrc ifconfig_bridge0="inet 10.240.0.1/24 description default_vnet up"
run_cmd sysrc ifconfig_bridge1="inet 10.240.10.1/24 description isolated_internal up"

if [ "$DRY_RUN" = "0" ]; then
  ifconfig bridge0 >/dev/null 2>&1 || ifconfig bridge0 create inet 10.240.0.1/24 description default_vnet up
  ifconfig bridge1 >/dev/null 2>&1 || ifconfig bridge1 create inet 10.240.10.1/24 description isolated_internal up
fi

if [ ! -f /etc/pf.conf ]; then
  log_info "Writing initial /etc/pf.conf with NAT + zero-trust internal isolation"
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] write initial /etc/pf.conf using ext_if=%s\n" "$EXT_IF"
  else
    cat <<EOF > /etc/pf.conf
# DaemonDeck Initial FreeBSD PF Ruleset
ext_if = "${EXT_IF}"
set skip on lo0
scrub in all

# Translation (NAT & RDR) — must precede filtering rules for pfctl(8)
nat on \$ext_if from 10.240.0.0/24 to any -> (\$ext_if)
rdr-anchor "daemondeck/*"

# Filtering (panel binds 127.0.0.1:${DAEMONDECK_PORT} behind Nginx TLS on 443)
block in log all
pass out all keep state
pass in quick on \$ext_if proto tcp to (\$ext_if) port { 22, 80, 443 } keep state
pass in quick on bridge0 from 10.240.0.0/24 to any keep state
# Isolate bridge1 internal tier from external egress and cross-bridge access
block out quick on bridge1 from 10.240.10.0/24 to ! 10.240.10.0/24
block in quick on bridge0 from 10.240.0.0/24 to 10.240.10.0/24
block in quick on bridge1 from 10.240.10.0/24 to 10.240.0.0/24
pass in quick on bridge1 from 10.240.10.0/24 to 10.240.10.0/24 keep state
anchor "daemondeck/*"
EOF
  fi
fi

run_cmd sysrc pf_enable="YES"
run_cmd sysrc pflog_enable="YES"
validate_and_reload_pf /etc/pf.conf
run_cmd service pf start || true

# 5. Bootstrap Bastille & Jail subsystem
log_info "[5/8] Enabling jail(8) and bootstrapping Bastille release ${FREEBSD_RELEASE}"
run_cmd sysrc jail_enable="YES"
run_cmd sysrc jail_parallel_start="YES"
run_cmd sysrc bastille_enable="YES"
run_cmd sysrc bastille_zfs_enable="YES"
run_cmd sysrc bastille_zfs_zpool="$ZPOOL"
if [ "$DRY_RUN" = "0" ]; then
  bastille setup zfs >/dev/null 2>&1 || true
  if [ ! -d "/usr/local/bastille/releases/${FREEBSD_RELEASE}" ]; then
    bastille bootstrap "${FREEBSD_RELEASE}" update || log_warn "Bastille bootstrap skipped or offline."
  fi
else
  printf "[DRY-RUN] bastille setup zfs && bastille bootstrap %s update\n" "$FREEBSD_RELEASE"
fi

# 6. Enable Nginx reverse proxy
log_info "[6/8] Configuring Nginx reverse proxy"
run_cmd sysrc nginx_enable="YES"
validate_and_reload_nginx

# 7. Install DaemonDeck Control Plane (Go binary or Node.js) + rc.d service
log_info "[7/8] Installing DaemonDeck control plane (runtime=$RUNTIME)"
if [ "$RUNTIME" = "go" ]; then
  if [ -d "${SOURCE_DIR}/backend-go" ]; then
    log_info "Building native Go daemondeckd binary from ${SOURCE_DIR}/backend-go"
    if [ "$DRY_RUN" = "1" ]; then
      printf "[DRY-RUN] (cd %s/backend-go && go build -trimpath -ldflags='-s -w' -o /usr/local/sbin/daemondeckd .)\n" "$SOURCE_DIR"
    else
      GO_BIN="$(detect_go_bin || true)"
      [ -n "$GO_BIN" ] || die "Go compiler binary not found in PATH or /usr/local/bin/go1*"
      (cd "${SOURCE_DIR}/backend-go" && "$GO_BIN" build -trimpath -ldflags="-s -w" -o /usr/local/sbin/daemondeckd .)
      chmod 755 /usr/local/sbin/daemondeckd
    fi
    run_cmd install -m 755 "${SOURCE_DIR}/backend-go/rc.d/daemondeckd" /usr/local/etc/rc.d/daemondeckd
  else
    log_warn "Source directory ${SOURCE_DIR}/backend-go not found; place prebuilt daemondeckd at /usr/local/sbin/daemondeckd"
  fi
else
  log_info "Installing Node.js control plane into /usr/local/share/daemondeck"
  if [ "$DRY_RUN" = "0" ]; then
    cp -R "${SOURCE_DIR}" /usr/local/share/daemondeck/app
    (cd /usr/local/share/daemondeck/app && npm ci && npm run build)
    cat <<'EOF' > /usr/local/etc/rc.d/daemondeckd
#!/bin/sh
# PROVIDE: daemondeckd
# REQUIRE: NETWORKING zfs pf jail
# KEYWORD: shutdown

. /etc/rc.subr
name="daemondeckd"
rcvar="${name}_enable"
load_rc_config $name
: ${daemondeckd_enable:="NO"}
: ${daemondeckd_bind_host:="127.0.0.1"}
: ${daemondeckd_port:="3000"}
: ${daemondeckd_data_dir:="/var/db/daemondeck"}
: ${daemondeckd_env_file:="/usr/local/etc/daemondeck.env"}
: ${daemondeckd_live_exec:="true"}

start_precmd="${name}_prestart"
daemondeckd_prestart() {
  if [ -r "${daemondeckd_env_file}" ]; then
    set -a
    . "${daemondeckd_env_file}"
    set +a
  fi
}

pidfile="/var/run/${name}.pid"
command="/usr/sbin/daemon"
command_args="-f -r -R 3 -P ${pidfile} -o /var/log/${name}.log -- /usr/bin/env NODE_ENV=production BIND_HOST=${daemondeckd_bind_host} PORT=${daemondeckd_port} DATA_DIR=${daemondeckd_data_dir} FREEBSD_LIVE_EXEC=${daemondeckd_live_exec} /usr/local/bin/node /usr/local/share/daemondeck/app/server.ts"
run_rc_command "$1"
EOF
    chmod 755 /usr/local/etc/rc.d/daemondeckd
  else
    printf "[DRY-RUN] install Node app to /usr/local/share/daemondeck/app and write /usr/local/etc/rc.d/daemondeckd\n"
  fi
fi

# Copy built frontend dist if present
if [ -d "${SOURCE_DIR}/dist" ]; then
  run_cmd rm -rf "$DAEMONDECK_DIST_DIR"
  run_cmd mkdir -p "$DAEMONDECK_DIST_DIR"
  run_cmd cp -R "${SOURCE_DIR}/dist/." "$DAEMONDECK_DIST_DIR/"
fi

# Copy operational scripts + AGENT.md onto the FreeBSD host
run_cmd mkdir -p /usr/local/libexec/daemondeck/scripts /usr/local/share/daemondeck/docs
run_cmd cp -R "${SCRIPT_DIR}/." /usr/local/libexec/daemondeck/scripts/
run_cmd chmod 755 /usr/local/libexec/daemondeck/scripts/*.sh
if [ -f "${SOURCE_DIR}/AGENT.md" ]; then
  run_cmd install -m 644 "${SOURCE_DIR}/AGENT.md" /usr/local/share/daemondeck/docs/AGENT.md
fi

# Write secure operator env file (mode 600, cryptographically random per-install secrets)
if [ ! -f "$DAEMONDECK_ENV_FILE" ]; then
  if [ "$DRY_RUN" = "1" ]; then
    printf "[DRY-RUN] generate random admin/API/session/setup secrets into %s (chmod 600)\n" "$DAEMONDECK_ENV_FILE"
  else
    gen_secret() {
      if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "$1"
      else
        LC_ALL=C tr -dc 'A-Fa-f0-9' < /dev/urandom | head -c "$(($1 * 2))"
      fi
    }
    INIT_ADMIN_PASS="$(gen_secret 18)"
    INIT_API_TOKEN="$(gen_secret 32)"
    INIT_SESSION_SECRET="$(gen_secret 32)"
    INIT_SETUP_TOKEN="$(gen_secret 24)"
    (
      umask 077
      cat <<EOF > "$DAEMONDECK_ENV_FILE"
# DaemonDeck FreeBSD Host Environment Configuration (root-only, mode 0600)
ZPOOL="${ZPOOL}"
EXT_IF="${EXT_IF}"
FREEBSD_RELEASE="${FREEBSD_RELEASE}"
BIND_HOST="127.0.0.1"
DAEMONDECK_PORT="${DAEMONDECK_PORT}"
DAEMONDECK_DATA_DIR="${DAEMONDECK_DATA_DIR}"
DAEMONDECK_DIST_DIR="${DAEMONDECK_DIST_DIR}"
FREEBSD_LIVE_EXEC="true"
# Auto-generated per-host credentials (prevents unauthenticated first-run takeover)
DAEMONDECK_ADMIN_USER="admin"
DAEMONDECK_ADMIN_PASSWORD="${INIT_ADMIN_PASS}"
DAEMONDECK_API_TOKEN="${INIT_API_TOKEN}"
DAEMONDECK_SESSION_SECRET="${INIT_SESSION_SECRET}"
DAEMONDECK_SETUP_TOKEN="${INIT_SETUP_TOKEN}"
# Set TRUST_PROXY="loopback" only when Nginx TLS reverse proxy sits on 127.0.0.1
# TRUST_PROXY="loopback"
# Optional: set GEMINI_API_KEY in this root-only file (chmod 600) to enable the AI Assistant
# GEMINI_API_KEY=""
EOF
      chmod 600 "$DAEMONDECK_ENV_FILE"
    )
    log_info "Generated unique host credentials in ${DAEMONDECK_ENV_FILE} (mode 0600, root-only)."
  fi
fi

run_cmd sysrc daemondeckd_enable="YES"
run_cmd sysrc daemondeckd_bind_host="127.0.0.1"
run_cmd sysrc daemondeckd_port="$DAEMONDECK_PORT"
run_cmd sysrc daemondeckd_data_dir="$DAEMONDECK_DATA_DIR"
run_cmd sysrc daemondeckd_dist_dir="$DAEMONDECK_DIST_DIR"
run_cmd sysrc daemondeckd_env_file="$DAEMONDECK_ENV_FILE"
run_cmd sysrc daemondeckd_live_exec="true"

# 8. Start DaemonDeck and verify health
log_info "[8/8] Starting daemondeckd and verifying /api/health"
run_cmd service daemondeckd restart || run_cmd service daemondeckd start

if [ "$DRY_RUN" = "0" ]; then
  sleep 2
  if check_panel_health; then
    log_info "DaemonDeck is ONLINE at http://127.0.0.1:${DAEMONDECK_PORT} (place Nginx TLS in front for remote access)"
    log_info "Retrieve your generated admin password & API token as root: grep DAEMONDECK_ ${DAEMONDECK_ENV_FILE}"
  else
    log_warn "daemondeckd started, but /api/health did not respond yet. Check /var/log/daemondeckd.log"
  fi
fi

log_info "Installation complete! Next recommended step: sh /usr/local/libexec/daemondeck/scripts/maintain.sh --install-cron"
