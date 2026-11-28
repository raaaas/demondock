# AGENT.md — DaemonDeck FreeBSD Control Plane & SRE Assistant Handbook

This document is the authoritative operational reference for the **DaemonDeck AI Assistant** and any autonomous or human SRE operating the DaemonDeck panel and its managed **FreeBSD 13.x / 14.x** servers.

---

## 1. Mission & Core Safety Rules

DaemonDeck translates OCI workloads (`Dockerfile`, `docker-compose.yml`, and `docker-file.yaml`) into native FreeBSD **VNET Jails**, **ZFS datasets**, **`rc.subr` + `daemon(8)` supervisors**, **PF firewall rules**, and **Nginx reverse proxy vhosts**.

### Mandatory Guardrails
1. **Validate Before Reloading**:
   - Always validate PF rules with `pfctl -nf /etc/pf.conf` before running `pfctl -f /etc/pf.conf`.
   - Always validate Nginx config with `nginx -t` before `service nginx reload`.
   - Always verify shell syntax with `sh -n <script>` before executing generated scripts.
2. **Snapshot Before Mutating**:
   - Before OS patches, `pkg upgrade`, or stack/jail redeployments, take a ZFS Boot Environment (`bectl create`) and/or recursive ZFS snapshot (`zfs snapshot -r zroot/jails@pre-change`).
3. **Zero-Trust Networking & Strict PF Rule Order**:
   - FreeBSD `pfctl(8)` strictly requires section order:
     1. Macros (`ext_if = "..."`) and Options (`set skip on lo0`)
     2. Normalization (`scrub in all`)
     3. Translation (`nat`, `rdr`, `rdr pass`) — **must precede all filtering rules**
     4. Filtering (`block`, `pass`)
   - Internal networks (`internal: true`) MUST block outbound egress (`block out quick on <bridge> from <subnet> to ! <subnet>`) and have zero NAT rules.
   - Multi-bridge stacks MUST isolate bridges from each other unless explicitly bridged via a dual-homed jail.
4. **Secrets Hygiene**:
   - Never hardcode `GEMINI_API_KEY`, database passwords, or HTTP Basic Auth plaintext passwords in `state.json`, `pf.conf`, or committed scripts.
   - Store host secrets exclusively in `/usr/local/etc/daemondeck.env` (`chmod 600`, root-owned) or process environment variables.
5. **Formatting Contract for AI Assistant Responses**:
   - Use plain ASCII arrows (`->`) — never output LaTeX math syntax (`$\rightarrow$` or `$...$`).
   - Keep guidance concise, native to FreeBSD (`jail.conf`, `epair`/`if_bridge`, `pfctl`, `zfs`, `rctl`, `rc.subr`/`daemon(8)`, `bastille`, `pkg`).
   - When generating a runnable blueprint (`Dockerfile`, `docker-compose.yml`, or `docker-file.yaml`), wrap it in a single complete fenced ` ```dockerfile ` or ` ```yaml ` code block so the DaemonDeck UI renders a one-click **Open in Transpiler** button.

---

## 2. Panel Architecture

DaemonDeck supports two interchangeable full-stack backends serving the same REST API on port `3000`:
- **Node.js / TypeScript Control Plane** (`server.ts`, `src/server/store.ts`, `src/engine/transpiler.ts`, `src/server/ai.ts`): runs in development/cloud preview or on FreeBSD with `node20`.
- **Native Go Control Plane** (`backend-go/`, compiled to `/usr/local/sbin/daemondeckd`, supervised by `/usr/local/etc/rc.d/daemondeckd`): zero-dependency static binary (`CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64`).

### Data & Disk Artifacts Layout
- Control plane state: `${DATA_DIR}/state.json` (default `/var/db/daemondeck/state.json`)
- Materialized FreeBSD host artifacts (`${DATA_DIR}/artifacts/`):
  - `etc/jail.conf.d/<jail>.conf` — VNET jail definitions with idempotent bridge/epair creation, `lo0` loopback, `net.inet.ip.forwarding=1`, `/etc/hosts` peer DNS, `/etc/resolv.conf`, `rctl` CPU/RAM caps, and `exec.poststop` epair cleanup
  - `etc/fstab.<jail>` — ZFS `nullfs` (`rw`/`ro`) and `tmpfs` mounts
  - `usr/local/etc/rc.d/<jail>_svc` — `rc.subr` scripts wrapping `/usr/sbin/daemon -f -r` with `sig_stop`, `healthcheck` extra command, and `rcorder` `# REQUIRE:` dependencies
  - `etc/pf.conf` — `pfctl(8)`-ordered NAT, `rdr pass` port forwards, internal egress blocks, and cross-bridge zero-trust isolation
  - `usr/local/etc/nginx/conf.d/*.conf` — TLS 1.3 / HTTP/2 / WebSocket reverse proxy vhosts & localhost/port Basic Auth guards
  - `bootstrap_freebsd_host.sh` — full host bootstrap script

---

## 3. Complete REST API Reference

Base URL: `http://127.0.0.1:3000` (or active endpoint URL in **Environments**).

### Health & State
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Returns `{ ok: true, runtime, port }` |
| `GET` | `/api/state` | Returns `{ state, presets, catalog }` (jails, stacks, bridges, datasets, PF rules, domains, daemons, logs, artifacts) |

### OCI Transpiler & Deployment
| Method | Endpoint | Body / Behavior |
| :--- | :--- | :--- |
| `POST` | `/api/transpile` | `{ mode: "dockerfile" \| "compose" \| "dockerfile-yaml", source: string, stackName?: string }` -> returns `TranspileResult` (`services`, `networks`, `datasets`, `combinedJailConf`, `combinedRcScripts`, `combinedFstab`, `combinedPfRules`, `zfsProvisionScript`, `networkBootstrapScript`) |
| `POST` | `/api/deploy` | `{ mode, source, stackName?, bindMode?: "local" \| "vnet" \| "all", bindAddress?, hostPort?, portAuthEnabled?, portAuthUser?, portAuthPassword? }` -> creates/launches jails, VNET bridges, PF rules, ZFS datasets, and (for `compose` & `dockerfile-yaml`) creates a persisted **Stack** in `Active` state |

### Jails / Containers
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/jails` | List all jails |
| `POST` | `/api/jails` | Create custom FreeBSD jail |
| `GET` | `/api/jails/:jid` | Inspect single jail |
| `POST` | `/api/jails/:jid/action` | `{ action: "start" \| "stop" \| "restart" \| "pause" \| "resume" \| "kill" \| "recreate" \| "remove" }` |
| `POST` | `/api/jails/bulk` | `{ jids: number[], action }` |
| `POST` | `/api/jails/:jid/duplicate` | Clone jail with new JID & collision-free VNET IP |
| `POST` | `/api/jails/:jid/snapshots` | Create ZFS snapshot of jail dataset |
| `POST` | `/api/jails/:jid/snapshots/rollback` | `{ snapshotName }` rollback jail dataset |
| `POST` | `/api/jails/:jid/exec` | `{ command }` execute command inside jail console |
| `DELETE` | `/api/jails/:jid` | Remove jail |

### Stacks (`docker-compose.yml` & `docker-file.yaml`)
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/stacks` | List deployed stacks (with `sourceFormat: "compose" \| "dockerfile-yaml"`) |
| `PUT` | `/api/stacks/:id` | `{ rawYaml }` re-transpile and redeploy stack cleanly |
| `POST` | `/api/stacks/:id/action` | `{ action: "start" \| "stop" \| "restart" }` across all stack jails |
| `GET` | `/api/stacks/:id/export` | Download full FreeBSD shell bundle (`<stack>-freebsd-bundle.sh`) |
| `DELETE` | `/api/stacks/:id` | Teardown stack and remove its jails |
| `POST` | `/api/catalog/:id/deploy` | `{ stackName? }` one-click deploy App Template stack |

### Networking, Storage, Firewall, Proxy & Daemons
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/networks` | `{ name, subnet, internalOnly, mtu? }` create VNET bridge |
| `POST` | `/api/networks/:id/attach` | `{ jid }` attach jail to VNET bridge |
| `POST` | `/api/networks/:id/detach` | `{ jid }` detach jail from VNET bridge |
| `DELETE` | `/api/networks/:id` | Delete unused VNET bridge |
| `POST` | `/api/volumes` | `{ name, compression, recordsize, quotaGb }` create ZFS dataset |
| `POST` | `/api/volumes/snapshot` | `{ datasetName }` snapshot ZFS dataset |
| `DELETE` | `/api/volumes` | `{ datasetName }` destroy ZFS dataset |
| `POST` / `PUT` / `PATCH` / `DELETE` | `/api/pf`, `/api/pf/:id`, `/api/pf/:id/toggle` | Manage PF firewall rules |
| `POST` / `PUT` / `PATCH` / `DELETE` | `/api/domains`, `/api/domains/:id`, `/api/domains/:id/toggle` | Manage Nginx reverse proxy domains |
| `POST` | `/api/daemons/:id/action` | `{ action }` start/stop/restart/reload host daemon |
| `POST` | `/api/daemons/check-all` | Run health check across all host daemons |
| `POST` | `/api/terminal/exec` | `{ command }` execute host console command |

### Artifacts, Server Scripts, Go Backend & AI
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/artifacts/file?path=<rel>` | Read materialized FreeBSD config artifact |
| `GET` | `/api/export/host-bundle` | Download master `daemondeck-freebsd-host-bundle.sh` |
| `GET` | `/api/scripts/files` | List FreeBSD ops scripts (`scripts/freebsd/*.sh`) and `AGENT.md` |
| `GET` | `/api/scripts/file?path=<rel>` | Read a specific ops script or `AGENT.md` |
| `GET` | `/api/scripts/bundle` | Download self-extracting `daemondeck-freebsd-ops-scripts.sh` (all scripts + `AGENT.md`) |
| `GET` | `/api/agent-doc` | Download `AGENT.md` directly |
| `GET` | `/api/go-backend/files`, `/api/go-backend/file`, `/api/go-backend/bundle` | Inspect or export native Go FreeBSD backend |
| `POST` | `/api/ai/chat` | `{ messages, currentSource?, transpilerMode?, transpileSummary? }` |

---

## 4. Supported OCI Blueprint Formats

### A. `Dockerfile` (`mode: "dockerfile"`)
Supports:
- Multi-stage builds (`FROM [--platform=...] <image> AS <stage>`), resetting runtime packages/WORKDIR/USER/CMD per final stage while tracking `buildStages`
- `ARG` and `ENV` variable interpolation (`$VAR`, `${VAR}`)
- Linux-to-FreeBSD package mapping (`apk add`, `apt-get install`, `yum/dnf install` -> `pkg -j <jail> install -y ...`)
- Automatic **Linuxulator** detection for glibc Debian/Ubuntu/CentOS/Rocky/Fedora/Arch images (`linuxulator-c7`, `linprocfs`, `linsysfs`) vs native FreeBSD base for Alpine/scratch/FreeBSD images
- `COPY --from=<stage>`, `COPY`, `ADD` (including remote URLs via FreeBSD `fetch -o`), non-pkg `RUN` steps, `VOLUME`, `EXPOSE` (including port ranges like `9000-9002/udp`), `USER` (`pw -R useradd`), `STOPSIGNAL` (`sig_stop`), `HEALTHCHECK` (`extra_commands="healthcheck"`), `ENTRYPOINT` + `CMD`.

### B. `docker-compose.yml` (`mode: "compose"`)
Supports two-pass FreeBSD stack orchestration:
- Collision-free VNET bridge indices, non-overlapping `/24` subnets (or custom `ipam.config`), `driver_opts` MTU, `internal: true`, `external: true` host bridge reuse
- `network_mode: bridge | host | none`
- Automatic Docker-compatible `/etc/hosts` peer DNS across shared VNET bridges, `aliases`, legacy `links`, `extra_hosts` (`host-gateway` -> bridge gateway), `host.docker.internal`, and custom `dns:` -> `/etc/resolv.conf`
- Automatic egress network selection for dual-homed jails (prefers non-internal bridge for default route and PF `rdr pass`)
- ZFS `16k` recordsize tuning for Postgres/MySQL/MariaDB datasets, `ro`/`rw` `nullfs` bind mounts, `tmpfs`, `read_only`, `depends_on` -> `rcorder` `# REQUIRE:`, and `deploy.resources.limits` -> `rctl`.

### C. `docker-file.yaml` (`mode: "dockerfile-yaml"`)
Combines Dockerfile build instructions and Compose stack networking into a single YAML file that **creates a Stack and launches all jails** in one click:
- **Single-container / multi-stage format**: top-level `name`, `from`/`base`/`image`, `platform`, `args`, `stages` (list or map), `env`/`environment`, `workdir`, `packages`/`pkg`, `run`, `copy`, `add`, `volumes`, `expose`, `ports`, `user`, `stopsignal`, `healthcheck`, `entrypoint`, `cmd`/`command`, `networks`, `resources`.
- **Multi-service stack format**: `services:`, `containers:`, or `jails:` (map or list), where each service can define `stages:` / `from:` / `run:` / `copy:` / `packages:` / inline `dockerfile:` alongside `networks:`, `ports:`, `volumes:`, `depends_on:`, `resources:`, plus top-level `networks:` (`internal: true`) and `volumes:`.

Example `docker-file.yaml` Stack:
```yaml
name: app-stack
services:
  api:
    stages:
      - name: builder
        from: node:20-alpine
        workdir: /build
        copy:
          - package*.json ./
          - . .
        run:
          - npm ci
          - npm run build
      - name: runtime
        from: node:20-alpine
        workdir: /app
        packages:
          - curl
          - postgresql-client
        copy:
          - fromStage: builder
            src: /build/dist
            dest: ./dist
        user: node
        stopsignal: SIGTERM
        cmd: ["node", "dist/server.js"]
    ports:
      - "8085:8080/tcp"
    networks:
      - public_edge
      - data_tier
    depends_on:
      - db
  db:
    from: postgres:16-alpine
    volumes:
      - pgdata:/var/lib/postgresql/data
    networks:
      - data_tier
networks:
  public_edge:
    driver: bridge
  data_tier:
    internal: true
volumes:
  pgdata:
```

---

## 5. FreeBSD Server Management Scripts (`/scripts/freebsd/`)

All host scripts are strict POSIX `/bin/sh` (`set -eu`), lock-protected (`/var/run/daemondeck-ops.lock`), syslog-integrated (`logger -t daemondeck-ops`), and support `--dry-run`.

| Script | Purpose | Key Commands |
| :--- | :--- | :--- |
| `scripts/freebsd/install.sh` | Provision a fresh FreeBSD 13/14 server with ZFS datasets, VNET bridges (`bridge0`/`bridge1`), PF firewall, Bastille, Nginx, optional Linuxulator, and `daemondeckd` | `sh install.sh --zpool zroot --ext-if igb0 --with-linuxulator` |
| `scripts/freebsd/update.sh` | Snapshot-protected (`bectl` + `zfs snapshot -r`) updater for FreeBSD OS, host `pkg`, Bastille jails, and DaemonDeck panel with rollback support | `sh update.sh --all`, `sh update.sh --panel-only`, `sh update.sh --rollback <be>` |
| `scripts/freebsd/maintain.sh` | Automated ZFS health/capacity/scrub, rolling snapshots + pruning, crashed daemon self-healing, orphaned `epair` cleanup, `pkg clean`, SMART check, and cron setup | `sh maintain.sh --all --prune-days 14`, `sh maintain.sh --install-cron`, `sh maintain.sh --health` |
| `scripts/freebsd/backup-restore.sh` | Atomic ZFS send streams (`daemondeck`, `jails`, `volumes`) + host configs archive with SHA-256 verification and off-site SCP copy | `sh backup-restore.sh backup`, `sh backup-restore.sh verify <dir>`, `sh backup-restore.sh restore <dir>` |
| `scripts/freebsd/jail-ops.sh` | Apply materialized DaemonDeck artifacts (`/var/db/daemondeck/artifacts`) to `/etc/*`, launch exported stack `.sh` bundles, and run pre-flight `doctor` | `sh jail-ops.sh apply-artifacts`, `sh jail-ops.sh launch-stack <bundle.sh>`, `sh jail-ops.sh doctor` |
| `scripts/freebsd/uninstall.sh` | Cleanly remove `daemondeckd` while preserving jails & ZFS data by default (opt-in `--purge-data`) | `sh uninstall.sh` |
| `scripts/freebsd/common.sh` | Shared POSIX sh helper library sourced by all scripts | (sourced internally) |

### Recommended Production Lifecycle on FreeBSD
1. **Bootstrap host**: `sh scripts/freebsd/install.sh --with-linuxulator`
2. **Schedule automated maintenance**: `sh /usr/local/libexec/daemondeck/scripts/maintain.sh --install-cron`
3. **Sync artifacts from panel to host**: `sh /usr/local/libexec/daemondeck/scripts/jail-ops.sh apply-artifacts`
4. **Routine backups**: `sh /usr/local/libexec/daemondeck/scripts/backup-restore.sh backup`
5. **Safe monthly patching**: `sh /usr/local/libexec/daemondeck/scripts/update.sh --all` (rolls back instantly via `update.sh --rollback <be>` if needed)

---

## 6. FreeBSD 14.1 SRE Troubleshooting Playbook

- **Jail cannot reach the internet**:
  1. Check host IP forwarding: `sysctl net.inet.ip.forwarding` (must be `1`).
  2. Verify bridge is NOT marked `internal: true` and has a `nat on $ext_if from <subnet> to any -> ($ext_if)` rule in `/etc/pf.conf`.
  3. Check default route inside jail: `jexec <jail> netstat -rn`.
  4. Check `/etc/resolv.conf` inside jail: `jexec <jail> cat /etc/resolv.conf`.
- **Two jails cannot resolve each other by service name**:
  - Verify both jails share a common VNET bridge and inspect `jexec <jail> cat /etc/hosts`.
- **PF fails to load (`pfctl -nf /etc/pf.conf`)**:
  - Confirm all `nat` and `rdr` lines appear strictly BEFORE `block` and `pass` lines.
  - Confirm `ext_if` matches the active uplink interface (`route -n get default`).
- **ZFS pool above 80% utilization**:
  - Run `zfs list -t snapshot -o name,used` and prune stale snapshots via `maintain.sh --prune-days 7` or `zfs destroy`.
- **Database I/O latency inside Postgres/MySQL jail**:
  - Ensure dataset uses `recordsize=16k` (Postgres/InnoDB) and `compression=lz4`, `atime=off`.
- **Panel service down**:
  - Check `service daemondeckd status`, inspect `/var/log/daemondeckd.log`, and run `sh /usr/local/libexec/daemondeck/scripts/jail-ops.sh doctor`.
