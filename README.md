# DaemonDeck

**Portainer-parity FreeBSD control plane and OCI-to-FreeBSD Jail transpiler.**

DaemonDeck turns `Dockerfile`, `docker-compose.yml`, and `docker-file.yaml` definitions into native FreeBSD infrastructure—generating isolated VNET `jail.conf.d` configs, `if_bridge(4)`/`epair(4)` networks with peer DNS, `/usr/local/etc/rc.d/*` `daemon(8)` supervisors, workload-tuned ZFS datasets (`fstab.*` nullfs mounts), PF firewall rules (`/etc/pf.conf`), and Nginx reverse-proxy vhosts.

![DaemonDeck System Overview](docs/screenshots/overview.png)

---

## Key Features

- **OCI -> FreeBSD Transpiler (`Dockerfile`, `docker-compose.yml`, `docker-file.yaml`)**
  - Translates multi-stage builds, `ARG`/`ENV` interpolation, `COPY`/`ADD`, `HEALTHCHECK`, `STOPSIGNAL`, port ranges, `extra_hosts`, and `deploy.resources.limits` into native FreeBSD `rctl(8)` bounds.
  - Auto-provisions Docker-like `if_bridge(4)` subnets with IPAM, `epair(4)` pairs, `internal: true` PF no-egress isolation, and peer `/etc/hosts` service discovery.
  - Automatically detects glibc Linux images (Debian/Ubuntu) and enables FreeBSD Linuxulator ABI compatibility.
- **Full Jail, Stack, Network & Storage Control Plane**
  - Manage FreeBSD Jails (`start`, `stop`, `restart`, `pause`, `resume`, `duplicate`, `snapshot`, `rollback`, `jexec` console, and bulk actions).
  - Deploy, edit, export, and tear down multi-service Compose / `docker-file.yaml` stacks.
  - Manage VNET bridges, ZFS datasets (tuned `recordsize` and compression), PF firewall rules, Nginx reverse-proxy domains with optional HTTP Basic Auth, and host `rc.d` daemons.
- **FreeBSD Server Lifecycle Scripts & AI SRE Handbook (`AGENT.md`)**
  - Includes POSIX `/bin/sh` scripts under `scripts/freebsd/` to install, update (with `bectl` & ZFS rollback snapshots), maintain via cron, back up/restore with SHA-256 manifests, apply materialized artifacts, and cleanly uninstall.
  - Built-in FreeBSD SRE AI Assistant grounded in live host state and `AGENT.md`, with one-click loading of generated configs directly into the transpiler.
- **Dual Runtime: TypeScript/Express & Native Go Binary**
  - Run the Node.js/TypeScript full-stack server for rapid development or cross-compile `./backend-go/` into a zero-dependency static FreeBSD `amd64`/`arm64` binary (`daemondeckd`) with its own `rc.d` service script.
- **Hardened Security Posture**
  - Server-enforced administrator authentication with one-time first-run setup (salted `scrypt` hash in mode `0600`) or `DAEMONDECK_ADMIN_PASSWORD` override, brute-force rate limiting, 12-hour in-memory HMAC-SHA256 Bearer sessions, authenticated file downloads, atomic state/artifact writes, strict PF/Nginx/shell validation, symlink-safe file readers, and append-only audit logging (`data/audit.log`).

---

## Screenshots

### OCI to FreeBSD Jail Transpiler (`docker-file.yaml` & Auto-VNET)
![DaemonDeck OCI Transpiler](docs/screenshots/transpiler.png)

### PF Firewall Ruleset & VNET Isolation
![DaemonDeck PF Firewall](docs/screenshots/pf-firewall.png)

### FreeBSD Server Operations Scripts & `AGENT.md`
![DaemonDeck Server Scripts & AGENT.md](docs/screenshots/scripts-docs.png)

---

## Docker to FreeBSD Architecture Mapping

| Docker / OCI Concept | Native FreeBSD Target | Materialized Artifact |
| --- | --- | --- |
| Container | VNET Jail (`jail(8)` / Bastille) | `data/freebsd-artifacts/etc/jail.conf.d/<name>.conf` |
| `CMD` / `ENTRYPOINT` / `restart` | `rc.subr` + `/usr/sbin/daemon` | `data/freebsd-artifacts/usr/local/etc/rc.d/<svc>` |
| Docker Networks (`bridge`, `internal: true`) | `if_bridge(4)` + `epair(4)` + PF isolation | `jail.conf` `exec.prestart` + `etc/pf.conf` |
| Service Discovery DNS | Per-jail `/etc/hosts` peer injection | `jail.conf` `exec.prestart` |
| Docker Volumes / Bind Mounts / `tmpfs` | ZFS datasets (`16k`/`8k`/`128k`) + `nullfs` | `data/freebsd-artifacts/etc/fstab.<name>` |
| Published Ports / Reverse Proxy | PF `rdr pass` + Nginx TLS/Basic-Auth vhosts | `etc/pf.conf` + `usr/local/etc/nginx/conf.d/*.conf` |
| `deploy.resources.limits` | Kernel `rctl(8)` CPU & memory limits | `jail.conf` `rctl` commands |

---

## Quick Start

### 1. Local Development (Node.js / TypeScript)

```bash
# Install dependencies
npm install

# Configure environment variables (optional)
cp .env.example .env

# Start full-stack dev server on http://localhost:3000
npm run dev
```

Open `http://localhost:3000` to complete the **First-Run Admin Setup** (or pre-configure `DAEMONDECK_ADMIN_PASSWORD` in `.env`).

### 2. Production Build

```bash
npm run build
NODE_ENV=production npm start
```

### 3. Native FreeBSD Go Backend (`backend-go/`)

Cross-compile a zero-dependency static binary for FreeBSD:

```bash
cd backend-go
CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o daemondeckd-freebsd-amd64 .
```

Install on FreeBSD:

```sh
install -m 755 daemondeckd-freebsd-amd64 /usr/local/sbin/daemondeckd
install -m 755 rc.d/daemondeckd /usr/local/etc/rc.d/daemondeckd
sysrc daemondeckd_enable="YES"
service daemondeckd start
```

---

## FreeBSD Server Operations Scripts

All host scripts in `scripts/freebsd/` are pure POSIX `/bin/sh` (compatible with FreeBSD 13.x / 14.x), support `--dry-run`, and use atomic `mkdir` locking:

| Script | Purpose | Example |
| --- | --- | --- |
| `scripts/freebsd/install.sh` | Full host bootstrap (ZFS datasets, VNET bridges, PF, Bastille, Nginx, panel) | `sh scripts/freebsd/install.sh --with-linuxulator` |
| `scripts/freebsd/update.sh` | Snapshot-protected OS, pkg, jail & panel updater (`bectl` rollback) | `sh scripts/freebsd/update.sh --all` |
| `scripts/freebsd/maintain.sh` | Automated ZFS scrubs, rolling snapshots, log rotation & cron setup | `sh scripts/freebsd/maintain.sh --install-cron` |
| `scripts/freebsd/backup-restore.sh` | Atomic ZFS send streams + config archive + SHA-256 verification | `sh scripts/freebsd/backup-restore.sh backup` |
| `scripts/freebsd/jail-ops.sh` | Apply materialized artifacts (`pfctl -nf` verified) & host diagnostics | `sh scripts/freebsd/jail-ops.sh apply-artifacts` |
| `scripts/freebsd/uninstall.sh` | Clean service & panel removal (preserves ZFS data by default) | `sh scripts/freebsd/uninstall.sh --dry-run` |

See [`AGENT.md`](AGENT.md) for the complete operational runbook, REST API reference, and AI Assistant guidelines.

---

## Environment Variables

Configure via `.env` (local) or `/usr/local/etc/daemondeck.env` (`chmod 600` on FreeBSD):

| Variable | Description |
| --- | --- |
| `DAEMONDECK_ADMIN_USER` | Administrator username when using env-based auth (default: `admin`) |
| `DAEMONDECK_ADMIN_PASSWORD` | Administrator password override (disables first-run claim when set) |
| `DAEMONDECK_SESSION_SECRET` | Optional HMAC signing secret for Bearer tokens (auto-generated in memory if omitted) |
| `GEMINI_API_KEY` | Optional Gemini API key to enable the built-in FreeBSD SRE AI Assistant |
| `DATA_DIR` | Data and artifact directory (default: `./data`) |
| `DAEMONDECK_API_TOKEN` | Optional Bearer token for the native Go backend (`backend-go/`) |

---

## Testing & Verification

```bash
# TypeScript type-checking
npm run lint

# Production bundle build
npm run build

# Unit & security test suites (transpiler, store, ops scripts, security)
npx tsx --test src/engine/transpiler.test.ts src/server/store.test.ts src/server/opsScripts.test.ts src/server/security.test.ts

# POSIX /bin/sh syntax verification for all FreeBSD scripts
sh -n scripts/freebsd/*.sh
```

---

## Project Layout

```text
.
├── server.ts                  # Express API server, auth middleware & static/Vite host
├── AGENT.md                   # Complete FreeBSD & panel operational handbook for AI SRE
├── src/
│   ├── engine/                # Dockerfile / Compose / docker-file.yaml -> FreeBSD transpiler
│   ├── server/                # Persisted control-plane store, security/auth, AI & script bridge
│   ├── client/                # Zero-framework TypeScript + Tailwind UI
│   └── types/                 # Shared FreeBSD & control-plane TypeScript interfaces
├── backend-go/                # Native zero-dependency Go FreeBSD backend & rc.d script
├── scripts/freebsd/           # POSIX /bin/sh server install, update, maintain & DR scripts
└── docs/screenshots/          # Control-plane screenshots
```
