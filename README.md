<p align="center">
  <img src="docs/cover.png" alt="DaemonDeck — Modern Container Management for FreeBSD" width="100%" />
</p>

<p align="center">
  <a href="#key-features"><strong>Features</strong></a> ·
  <a href="#screenshots"><strong>Screenshots</strong></a> ·
  <a href="#docker-to-freebsd-architecture-mapping"><strong>Architecture Mapping</strong></a> ·
  <a href="#quick-start"><strong>Quick Start</strong></a> ·
  <a href="#freebsd-server-operations-scripts"><strong>FreeBSD Scripts</strong></a> ·
  <a href="#environment-variables"><strong>Environment</strong></a> ·
  <a href="#testing-and-verification"><strong>Testing</strong></a> ·
  <a href="#project-layout"><strong>Project Layout</strong></a> ·
  <a href="#security-architecture"><strong>Security &amp; Hardening</strong></a>
</p>

---

## Navigation Menu

- [Key Features](#key-features)
- [Screenshots](#screenshots)
- [Docker to FreeBSD Architecture Mapping](#docker-to-freebsd-architecture-mapping)
- [Quick Start](#quick-start)
- [FreeBSD Server Operations Scripts](#freebsd-server-operations-scripts)
- [Environment Variables](#environment-variables)
- [Testing and Verification](#testing-and-verification)
- [Project Layout](#project-layout)
- [Security Architecture](#security-architecture)
  - [1. FreeBSD Kernel and Jail Isolation](#1-freebsd-kernel-and-jail-isolation)
  - [2. PF Firewall and Zero-Trust VNET Networking](#2-pf-firewall-and-zero-trust-vnet-networking)
  - [3. Control-Plane Authentication and API Hardening](#3-control-plane-authentication-and-api-hardening)
  - [4. Transpiler, Shell, and Filesystem Defenses](#4-transpiler-shell-and-filesystem-defenses)
  - [5. Host Operations, Audit Logging, and Recovery](#5-host-operations-audit-logging-and-recovery)
  - [Security Summary Matrix](#security-summary-matrix)

---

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
  - Server-enforced administrator authentication with one-time first-run setup (salted `scrypt` hash in mode `0600`) or `DAEMONDECK_ADMIN_PASSWORD` override, brute-force rate limiting, 12-hour in-memory HMAC-SHA256 Bearer sessions, authenticated file downloads, atomic state/artifact writes, strict PF/Nginx/shell validation, symlink-safe file readers, and append-only audit logging (`data/audit.log`). See [Security Architecture](#security-architecture) below for full technical details.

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

## Testing and Verification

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
└── docs/
    ├── cover.png              # Project cover banner
    └── screenshots/           # Control-plane screenshots
```

---

## Security Architecture

FreeBSD administrators expect defense-in-depth by default—not bolted on after deployment. DaemonDeck enforces security across **five independent layers**: the FreeBSD kernel/jail boundary, the PF packet filter and VNET topology, the control-plane authentication and HTTP API layer, the OCI-to-FreeBSD transpiler and filesystem layer, and the host operational scripts.

### 1. FreeBSD Kernel and Jail Isolation

Every transpiled or custom jail generated by DaemonDeck is hardened at the `jail.conf.d` and ZFS level by default:

- **Dedicated VNET Network Stacks (`vnet` + `epair(4)`):** Each jail receives its own isolated virtual network stack, routing table, and `epair` interface pair bridged onto an `if_bridge(4)` segment. Compromised workloads cannot sniff host interfaces, manipulate host routes, or bind directly to host sockets.
- **Restricted Device Tree (`devfs_ruleset = 5`):** Mounted `/dev` inside every jail is restricted to safe virtual device nodes, hiding raw host disks, kernel memory devices, and hardware buses.
- **Filesystem Visibility Isolation (`enforce_statfs = 2`):** Prevents processes inside a jail from enumerating host mount points, other jails, or underlying ZFS topology outside their own root path.
- **Elevated Jail `securelevel = 2`:** Generated `jail.conf` blocks set `securelevel = 2` so processes inside a jail cannot clear immutable file flags (`schg`/`sappend`) or perform privileged low-level kernel/device operations even as jail `root`.
- **Kernel Resource Accounting (`rctl(8)` / `kern.racct.enable="1"`):** Host installation enables `kern.racct.enable="1"` in `/boot/loader.conf`, and `deploy.resources.limits` is mapped directly to `rctl.pcpu` and `rctl.memoryuse` rules to stop fork bombs and noisy-neighbor memory/CPU exhaustion.
- **Read-Only Rootfs and Explicit Mount Permissions:** Supports enforcing ZFS read-only root datasets (`zfs set readonly=on <zpool>/jails/<svc>/root`), bounded `tmpfs` scratch mounts (`size=256m`), and explicit `:ro` vs `:rw` `nullfs` bind mounts in `/etc/fstab.<jail>`.
- **Segmented ZFS Dataset Hierarchy:** Separates `zroot/jails`, `zroot/volumes`, `zroot/backups`, and `zroot/daemondeck` (`atime=off`, workload-tuned `recordsize` and `lz4`/`zstd` compression) so snapshots, quotas, and rollbacks stay strictly scoped.

### 2. PF Firewall and Zero-Trust VNET Networking

DaemonDeck treats FreeBSD's `pf(4)` as the authoritative network boundary:

- **Default-Deny Inbound Baseline with Packet Scrubbing:** The host bootstrap (`scripts/freebsd/install.sh`) initializes `/etc/pf.conf` with `scrub in all`, `block in log all`, and `pflog` enabled, permitting only explicitly declared inbound ports (`22`, `80`, `443`, and the configured control-plane port).
- **True `internal: true` No-Egress Tiers:** Networks flagged `internal: true` (such as database tiers on `bridge1`) receive **no outbound NAT rule** and are locked down with explicit PF rules (`block out quick on <iface> from <subnet> to ! <subnet>`), blocking all internet egress.
- **Symmetric Cross-Bridge Isolation:** Separate VNET bridges are isolated from one another by default (`block in quick on bridgeA from <subnetA> to <subnetB>` and vice versa), preventing lateral movement between unrelated stacks or tiers.
- **Atomic Pre-Flight Validation (`pfctl -nf` and `nginx -t`):** Host scripts never load unverified rulesets. Every PF update is syntax-checked via `pfctl -nf` before installing `/etc/pf.conf` (with mode `0600`) and loading via `pfctl -f`; Nginx vhost changes must pass `nginx -t` before reload.
- **Strict PF and Nginx Directive Validation (`src/server/security.ts`):** Every IPv4 address, CIDR block, port/range/redirect (`80:90`, `443->8443`), interface name, PF action/direction/protocol, and domain name is validated against strict allowlists before state persistence or artifact rendering. Attempts to inject newlines or extra directives (e.g. `igb0\npass in quick all` or `evil.com; include /etc/passwd;`) are rejected outright, and rule comments are collapsed to sanitized single lines.

### 3. Control-Plane Authentication and API Hardening

All control-plane routes—including state reads, jail actions, terminal exec, AI assistant, artifact inspection, and host/stack script downloads—sit behind server-enforced authentication:

- **Zero Unauthenticated Control Routes:** Every `/api/*` endpoint requires a valid Bearer session token. Only `/api/health` and `/api/auth/*` are accessible before sign-in.
- **One-Time First-Run Admin Claim (Salted `scrypt`, Mode `0600`):** On first boot (when `DAEMONDECK_ADMIN_PASSWORD` is unset), the operator claims the administrator account once via `/api/auth/setup`. Credentials are hashed using Node's `crypto.scryptSync` with a fresh 16-byte random salt (64-byte derived key) and written atomically to `data/admin-auth.json` with mode `0600`. Raw plaintext passwords are never stored, and subsequent setup calls are permanently blocked (`HTTP 409`).
- **Environment Variable Override:** Setting `DAEMONDECK_ADMIN_PASSWORD` (and optionally `DAEMONDECK_ADMIN_USER`) disables interactive setup (`HTTP 403`) and verifies credentials using constant-time comparison (`crypto.timingSafeEqual`, including uniform-time length-mismatch handling).
- **Signed Ephemeral Bearer Sessions:** Successful sign-in issues a 12-hour token containing a 24-byte random `jti`, signed with HMAC-SHA256 (`DAEMONDECK_SESSION_SECRET` or a CSPRNG 32-byte in-memory key). Active sessions are tracked server-side so logout immediately revokes the token and expired tokens are pruned automatically.
- **Brute-Force Rate Limiting:** Per-client IP tracking enforces a 15-minute sliding window with a maximum of 8 failed login or setup attempts before returning `HTTP 429` with `Retry-After` guidance.
- **Same-Origin CSRF Defense and HTTP Security Headers:**
  - State-changing `/api/*` requests (`POST`, `PUT`, `PATCH`, `DELETE`) verify that any supplied `Origin` header matches `Host` or `X-Forwarded-Host` (`HTTP 403` on mismatch).
  - Disables `X-Powered-By`, enforces a `2 MB` request body limit, sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, and `Cache-Control: no-store` on all `/api/*` responses.
- **Native Go Backend Security Parity (`backend-go/main.go`):** Enforces matching HTTP security headers, `http.MaxBytesReader` (2 MB cap), and `crypto/subtle.ConstantTimeCompare` Bearer authentication via `DAEMONDECK_API_TOKEN`.
- **Safe Port Basic-Auth Credential Handling:** When HTTP Basic Auth is enabled on an exposed jail port, DaemonDeck stores only a salted `scrypt` confirmation prefix in state (never raw passwords) and writes sanitized `/usr/local/etc/nginx/htpasswd/*.htpasswd` references.

### 4. Transpiler, Shell, and Filesystem Defenses

Because DaemonDeck parses untrusted `Dockerfile`, `docker-compose.yml`, and `docker-file.yaml` manifests into executable FreeBSD artifacts, the transpiler and file layer enforce strict sanitization:

- **POSIX Shell Injection Escaping:** `shellDoubleQuoteEscape` (escaping `\`, `"`, `$`, and `` ` `` while stripping CR/LF/NUL) and `shellSingleQuote` neutralize `$(...)` and backtick command substitution across `ENV`, `CMD`, `ENTRYPOINT`, and generated `/usr/local/etc/rc.d/*` scripts. Invalid environment keys and non-IP `dns` entries are dropped automatically.
- **YAML/JSON Prototype Pollution Protection:** `stripPrototypeKeys` recursively strips `__proto__`, `constructor`, and `prototype` keys using `Object.create(null)` maps on parsed manifests.
- **Path Traversal and Mount Containment:** `WORKDIR` and volume mount definitions normalize out `..` traversal segments before writing `fstab.<jail>` or `jail.conf.d` files.
- **Symlink-Safe Artifact and Source Readers:** `/api/artifacts/file`, `/api/scripts/file`, and `/api/go-backend/file` reject NUL bytes, resolve canonical paths via `fs.realpathSync`, and verify the resolved real path stays strictly within its allowed root directory—blocking both `../` traversal and symlink escapes.
- **Atomic File Writes with Restricted Permissions:** `atomicWriteFileSync` writes to a unique temporary file (`mode 0600`) and swaps via POSIX `rename(2)` for `state.json` and `admin-auth.json`, and stages `freebsd-artifacts/` cleanly so partial writes are never observed.
- **Mass-Assignment and Header Injection Guards:** Settings updates accept only allowlisted, regex-validated fields (`zpool`, `release`, boolean flags), and `sanitizeFilename` strips unsafe characters and CRLF sequences from `Content-Disposition` download headers.

### 5. Host Operations, Audit Logging, and Recovery

Operational security on the FreeBSD host itself is baked into every script in `scripts/freebsd/`:

- **Append-Only Audit Trail and Log-Forging Defense:** Every authentication decision, firewall edit, jail lifecycle change, and policy action is passed through `sanitizeSingleLine`—stripping CR/LF, NUL, C0/C1 control characters, and ANSI terminal escape sequences—before being written to `data/audit.log` (`mode 0600`) and forwarded to FreeBSD `syslog` (`logger -t daemondeck-ops`).
- **Pure POSIX `/bin/sh` with `set -eu` and Atomic `mkdir(2)` Locks:** Host scripts require zero third-party shells (`bash` not needed), validate CLI identifiers/ports before execution, support `--dry-run`, and use atomic `mkdir` lock directories with stale-PID recovery to avoid TOCTOU race conditions.
- **Symlink-Refusing Artifact Deployment (`jail-ops.sh`):** `safe_install_file` checks `[ ! -L "$src" ] && [ -f "$src" ]` before copying any generated `jail.conf`, `fstab.*`, Nginx config, or `/etc/pf.conf` (installed `0600`) onto the live system, and runs `sh -n` syntax validation before launching stack bundles.
- **Root-Only Secrets File (`chmod 600`):** `/usr/local/etc/daemondeck.env` is created with `0600` permissions and zero hardcoded secrets.
- **Vulnerability Auditing and Snapshot Rollbacks:** `update.sh` runs `pkg audit -F` to flag vulnerable packages and automatically creates a ZFS Boot Environment (`bectl create`) plus recursive ZFS snapshots before touching the OS or jails. `backup-restore.sh` generates and verifies `SHA256SUMS` manifests before restoring any ZFS stream or config archive.

### Security Summary Matrix

| Layer | Threat Mitigated | Mechanism Implemented |
| --- | --- | --- |
| **FreeBSD Kernel / Jail** | Container escape, device access, host reconnaissance, DoS | `vnet` + `epair(4)`, `devfs_ruleset = 5`, `enforce_statfs = 2`, `securelevel = 2`, `rctl(8)` CPU/RAM caps, optional RO ZFS rootfs |
| **Network / PF Firewall** | Unauthorized ingress, DB data exfiltration, lateral movement, broken firewall reloads | Default-deny `block in log all`, `scrub in all`, `internal: true` no-NAT egress blocks, cross-bridge blocks, `pfctl -nf` pre-check |
| **Auth & HTTP API** | Unauthenticated control, credential theft, brute force, CSRF, session replay | One-time claim (`scrypt` + 16B salt, `0600`), `timingSafeEqual`, HMAC-SHA256 12h sessions w/ revocation, 8-try/15m rate limit, Origin checks |
| **Transpiler & Storage** | Shell/PF/Nginx injection, prototype pollution, path/symlink escape, partial writes | POSIX escaping, strict allowlist regexes, `stripPrototypeKeys`, `realpathSync` containment, atomic `rename` (`0600`) |
| **Host Ops & Audit** | Log forging, symlink swap attacks, corrupted restores, failed OS upgrades | CRLF/ANSI log stripping, append-only `audit.log`, `mkdir(2)` locks, `safe_install_file`, `SHA256SUMS`, `pkg audit -F`, `bectl` rollback |
