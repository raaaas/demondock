# DaemonDeck on FreeBSD 14.2 - install & smoke test report

## What was done

- Booted `FreeBSD-14.2-RELEASE-amd64.qcow2` under QEMU (TCG, no KVM) using a thin overlay at `/tmp/bsdvm/fbsd.qcow2` plus a 24 GB ZFS disk `/tmp/bsdvm/zfs.qcow2`.
- Enabled sshd, installed the host SSH key, exposed guest ports: `2222 -> 22`, `3000 -> 3000`.
- Created ZFS pool `zroot` on the second disk, copied the repo to `/usr/local/src/daemondeck`, and ran the project's own installer:
  `sh scripts/freebsd/install.sh --zpool zroot --ext-if vtnet0 --port 3000 --runtime go`
  - Patched two installer issues found on FreeBSD 14.2: `go122` -> `go126` (package renamed) and a `go` symlink to `/usr/local/bin/go126`.
  - Bastille bootstrap failed to fetch its release MANIFEST (upstream/network), so no jails were bootstrapped; this does not affect the control plane.
- DaemonDeck Go control plane (`daemondeckd`) is installed and listening on port 3000; API health: `{"ok":true,"runtime":"DaemonDeck-Go-FreeBSD","port":"3000"}`.
- ZFS datasets created: `zroot/jails`, `zroot/volumes`, `zroot/backups`, `zroot/daemondeck`.
- State and generated artifacts live in `/var/db/daemondeck/` on the VM.

## Test inputs

Three "docker" definitions under `/tmp/bsdvm/tests/`:

1. `Dockerfile.alpine` - Alpine nginx, EXPOSE 80, HEALTHCHECK, STOPSIGNAL.
2. `Dockerfile.debian-multistage` - `FROM --platform=... AS builder`, ARG/ENV, port range, glibc image.
3. `docker-compose.yml` - two services, three bridges (one `internal: true`), named volumes, published port, deploy limits, depends_on.

Test driver: `/tmp/bsdvm/tests/test_daemondeck.py` (30 REST assertions).
Full output: `/tmp/bsdvm/test-results.log`.

## Results

24/30 checks passed. Core paths verified: Dockerfile/Compose transpilation, jail.conf generation, rc.d `daemon(8)` supervisors, PF NAT/RDR/internal isolation, ZFS datasets, rctl limits, and persist/deploy state.

6 failures are limitations of the **Go backend** (the default `--runtime go`), not of the TypeScript engine (all of these are covered by `bun x tsx --test src/engine/transpiler.test.ts`, 11/11 passing):

- `HEALTHCHECK` -> `extra_commands="healthcheck"` not emitted.
- `FROM --platform=... AS <stage>` parsed incorrectly (`originImage` becomes `--platform=linux/amd64`), so glibc/Linuxulator detection fails for that form.
- Port ranges (`9000-9002/udp`) not translated.
- `buildStages` not exposed in the Go transpile response.
- `STOPSIGNAL` -> `sig_stop` not emitted.
- Compose peer `/etc/hosts` service-discovery injection not generated.

## Access

- SSH: `ssh -p 2222 root@127.0.0.1` (key `~/.ssh/id_ed25519`; password fallback `daemondock`).
- API from host: `http://127.0.0.1:3000/api/health`, `/api/state`, `/api/transpile`, `/api/deploy`.
- VM QEMU monitor: `/tmp/bsdvm/monitor.sock`; helper: `/tmp/bsdvm/qmon.py`.
- Note: `service daemondeckd status` reports "not running" because the rc.d pidfile stores `daemon(8)`'s PID, while the process itself (`/usr/local/sbin/daemondeckd`) is alive and serving.
