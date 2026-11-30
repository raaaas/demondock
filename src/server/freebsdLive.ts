import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import type {
  BackendState,
  HostDaemon,
  JailRecord,
  ProxyDomain,
  SyslogEntry,
  TerminalSession,
  VnetBridge,
  ZfsDataset,
} from '../types/freebsd';
import { parseCidrMask, sanitizeJailId } from '../engine/transpiler';
import {
  atomicWriteFileSync,
  isValidCidr,
  isValidDomainName,
  isValidIfaceName,
  isValidIpv4,
  isValidZfsDatasetName,
  sanitizeSingleLine,
} from './security';

export interface ExecResult {
  ok: boolean;
  stdout: string;
  stderr: string;
  exitCode: number;
}

const ALLOWED_DAEMONS = new Set([
  'nginx',
  'caddy',
  'apache24',
  'haproxy',
  'traefik',
  'varnishd',
  'h2o',
  'postgresql',
  'mariadb',
  'mysql-server',
  'postfix',
  'dovecot',
  'proftpd',
  'pf',
  'jail',
  'sshd',
]);

const ALLOWED_DAEMON_ACTIONS = new Set([
  'reload',
  'configtest',
  'graceful',
  'restart',
  'start',
  'stop',
  'onestatus',
  'status',
]);

const ALLOWED_ZFS_COMP = new Set(['lz4', 'zstd', 'off']);
const ALLOWED_ZFS_REC = new Set(['4k', '8k', '16k', '32k', '64k', '128k', '256k', '512k', '1M']);

export function runNativeExec(
  binary: string,
  args: string[],
  opts?: { timeoutMs?: number; maxBuffer?: number }
): ExecResult {
  try {
    const stdout = execFileSync(binary, args, {
      encoding: 'utf-8',
      timeout: opts?.timeoutMs ?? 15000,
      maxBuffer: opts?.maxBuffer ?? 512 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, stdout: stdout || '', stderr: '', exitCode: 0 };
  } catch (err: unknown) {
    const e = err as { stdout?: Buffer | string; stderr?: Buffer | string; status?: number; message?: string };
    const stdout = typeof e.stdout === 'string' ? e.stdout : e.stdout ? e.stdout.toString('utf-8') : '';
    const stderr = typeof e.stderr === 'string' ? e.stderr : e.stderr ? e.stderr.toString('utf-8') : e.message || 'exec failed';
    return {
      ok: false,
      stdout,
      stderr: stderr.trim(),
      exitCode: typeof e.status === 'number' ? e.status : 1,
    };
  }
}

function combinedOutput(r: ExecResult): string {
  const parts = [r.stdout.trim(), r.stderr.trim()].filter(Boolean);
  return parts.join('\n') || (r.ok ? 'OK' : `exit ${r.exitCode}`);
}

/**
 * Discovers real FreeBSD host state (jls, rctl/ps, zfs, ifconfig, pfctl, service, who, sysctl)
 * and overlays live host telemetry onto state so nothing is fabricated when running on FreeBSD.
 */
export function syncLiveHostState(state: BackendState): void {
  // 1. Live host hardware & OS version
  const env = state.environments.find((e) => e.id === state.activeEnvironmentId) || state.environments[0];
  if (env) {
    const rel = runNativeExec('freebsd-version', ['-u'], { timeoutMs: 3000 });
    if (rel.ok && rel.stdout.trim()) env.freebsdRelease = rel.stdout.trim();
    const cpuModel = runNativeExec('sysctl', ['-n', 'hw.model'], { timeoutMs: 3000 });
    if (cpuModel.ok && cpuModel.stdout.trim()) env.cpuModel = sanitizeSingleLine(cpuModel.stdout.trim(), 96);
    const ncpu = runNativeExec('sysctl', ['-n', 'hw.ncpu'], { timeoutMs: 3000 });
    if (ncpu.ok && Number(ncpu.stdout.trim()) > 0) env.cores = Number(ncpu.stdout.trim());
    const physmem = runNativeExec('sysctl', ['-n', 'hw.physmem'], { timeoutMs: 3000 });
    if (physmem.ok && Number(physmem.stdout.trim()) > 0) {
      env.ramTotalGb = Math.max(1, Math.round(Number(physmem.stdout.trim()) / (1024 ** 3)));
    }
    const hostName = runNativeExec('hostname', [], { timeoutMs: 3000 });
    if (hostName.ok && hostName.stdout.trim()) {
      env.hostname = sanitizeSingleLine(hostName.stdout.trim(), 120);
    }
  }

  // 2. Discover running jails via `jls --libxo json -n` (captures hand-created jails like JID 1 real-nginx)
  const jlsRes = runNativeExec('jls', ['--libxo', 'json', '-n'], { timeoutMs: 5000 });
  const runningByName = new Map<string, { jid: number; name: string; hostname: string; path: string; ip: string }>();
  if (jlsRes.ok && jlsRes.stdout.trim()) {
    try {
      const parsed = JSON.parse(jlsRes.stdout) as {
        'jail-information'?: { jail?: Array<Record<string, unknown>> };
      };
      const items = parsed?.['jail-information']?.jail || [];
      for (const item of items) {
        const jid = Number(item.jid);
        const name = String(item.name || '').trim();
        if (!name || !Number.isFinite(jid)) continue;
        const hostname = String(item['host.hostname'] || name);
        const jailPath = String(item.path || `/zroot/jails/${name}/root`);
        const ipRaw = item['ip4.addr'];
        const ip = Array.isArray(ipRaw) ? String(ipRaw[0] || '') : String(ipRaw || '');
        runningByName.set(name, { jid, name, hostname, path: jailPath, ip });
      }
    } catch {
      // Fallback to line-based jls
    }
  }

  // Collect real per-jail CPU% and RSS via ps
  const psRes = runNativeExec('ps', ['-axo', 'jid,%cpu,rss'], { timeoutMs: 4000 });
  const statsByJid = new Map<number, { cpu: number; memMb: number }>();
  if (psRes.ok) {
    for (const line of psRes.stdout.split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 3) continue;
      const jid = Number(cols[0]);
      const cpu = Number(cols[1]);
      const rssKb = Number(cols[2]);
      if (!Number.isFinite(jid) || jid <= 0) continue;
      const cur = statsByJid.get(jid) || { cpu: 0, memMb: 0 };
      if (Number.isFinite(cpu)) cur.cpu += cpu;
      if (Number.isFinite(rssKb)) cur.memMb += rssKb / 1024;
      statsByJid.set(jid, cur);
    }
  }

  // Reconcile tracked jails against real kernel jails
  const seenNames = new Set<string>();
  for (const jail of state.jails) {
    const safeName = sanitizeJailId(jail.name);
    const live = runningByName.get(jail.name) || runningByName.get(safeName);
    if (live) {
      seenNames.add(live.name);
      jail.jid = live.jid;
      jail.state = 'Running';
      const st = statsByJid.get(live.jid);
      jail.cpuPct = st ? Number(st.cpu.toFixed(1)) : 0;
      jail.memUsedMb = st ? Math.round(st.memMb) : 0;
      if (live.ip && jail.vnet[0] && isValidIpv4(live.ip)) {
        jail.vnet[0].ip = live.ip;
      }
    } else if (jail.state === 'Running') {
      jail.state = 'Stopped';
      jail.cpuPct = 0;
      jail.memUsedMb = 0;
    }
  }

  // Add any discovered live jails not yet tracked in state.json (e.g. JID 1 real-nginx)
  for (const [name, live] of runningByName.entries()) {
    if (seenNames.has(name)) continue;
    const st = statsByJid.get(live.jid);
    const safeId = sanitizeJailId(name);
    const rcServiceName = `${safeId}_svc`;
    state.jails.unshift({
      jid: live.jid,
      name: live.name,
      hostname: live.hostname,
      state: 'Running',
      originImage: 'freebsd-host-discovered',
      sourceType: 'bastille',
      cpuPct: st ? Number(st.cpu.toFixed(1)) : 0,
      cpuLimitPct: 100,
      memUsedMb: st ? Math.round(st.memMb) : 0,
      memLimitMb: 2048,
      hddUsedGb: 0.5,
      hddLimitGb: 25,
      healthStatus: 'Healthy',
      baseTemplate: state.settings.baseRelease,
      linuxulator: false,
      readOnlyRoot: false,
      restartPolicy: 'always',
      user: 'root',
      workdir: '/',
      cmd: '/bin/sh /etc/rc',
      env: {},
      vnet: [
        {
          networkName: 'host_discovered',
          bridge: 'bridge0',
          epairHost: `epair${live.jid}a`,
          epairJail: `epair${live.jid}b`,
          ip: isValidIpv4(live.ip) ? live.ip : '127.0.0.1',
          subnet: '10.240.0.0/24',
          gateway: '10.240.0.1',
          internalOnly: false,
        },
      ],
      volumes: [],
      ports: [],
      rcServiceName,
      rcScript: `# Discovered live FreeBSD jail "${live.name}" (JID ${live.jid})`,
      jailConf: `# Discovered live FreeBSD jail "${live.name}" at ${live.path}`,
      fstabConf: `# /etc/fstab.${safeId}`,
      pfRules: [],
      zfsDataset: `${state.settings.zpool}/jails/${live.name}`,
      snapshots: [],
      logs: [`[live] Discovered running FreeBSD jail "${live.name}" (JID ${live.jid}, path=${live.path})`],
      createdAt: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      bindMode: 'vnet',
      bindAddress: isValidIpv4(live.ip) ? live.ip : '127.0.0.1',
      portAuthEnabled: false,
    });
  }

  // 3. Real ZFS datasets via `zfs list -Hp`
  const zfsRes = runNativeExec(
    'zfs',
    ['list', '-Hp', '-o', 'name,mountpoint,used,quota,compression,recordsize'],
    { timeoutMs: 5000 }
  );
  if (zfsRes.ok && zfsRes.stdout.trim()) {
    const liveDatasets: ZfsDataset[] = [];
    for (const line of zfsRes.stdout.trim().split('\n')) {
      const [name, mountpoint, usedBytes, quotaBytes, comp, rec] = line.split('\t');
      if (!name) continue;
      const usedGb = Number((Number(usedBytes || 0) / (1024 ** 3)).toFixed(2));
      const quotaNum = Number(quotaBytes || 0);
      const quotaGb = quotaNum > 0 ? Math.max(1, Math.round(quotaNum / (1024 ** 3))) : 0;
      const compression: 'lz4' | 'zstd' | 'off' =
        comp === 'zstd' ? 'zstd' : comp === 'off' ? 'off' : 'lz4';
      const recNum = Number(rec || 131072);
      const recordsize = recNum >= 1048576 ? '1M' : `${Math.max(4, Math.round(recNum / 1024))}k`;
      liveDatasets.push({
        name,
        mountpoint: mountpoint || `/${name}`,
        usedGb,
        quotaGb: quotaGb || 100,
        compression,
        recordsize,
      });
    }
    if (liveDatasets.length > 0) {
      state.datasets = liveDatasets;
    }
  }

  // 4. Real VNET bridges via `ifconfig -g bridge`
  const brListRes = runNativeExec('ifconfig', ['-g', 'bridge'], { timeoutMs: 4000 });
  if (brListRes.ok && brListRes.stdout.trim()) {
    const existingByIface = new Map(state.bridges.map((b) => [b.bridgeIface, b]));
    const discoveredBridges: VnetBridge[] = [];
    for (const iface of brListRes.stdout.trim().split(/\s+/)) {
      if (!isValidIfaceName(iface)) continue;
      const prev = existingByIface.get(iface);
      const info = runNativeExec('ifconfig', [iface], { timeoutMs: 3000 });
      let gateway = prev?.gateway || '10.240.0.1';
      let subnet = prev?.subnet || '10.240.0.0/24';
      let mtu = prev?.mtu || 1500;
      let desc = prev?.name || iface;
      if (info.ok) {
        const mtuMatch = info.stdout.match(/\bmtu\s+(\d+)/);
        if (mtuMatch) mtu = Number(mtuMatch[1]);
        const descMatch = info.stdout.match(/description:\s+([^\n]+)/);
        if (descMatch) desc = sanitizeJailId(descMatch[1].trim());
        const inetMatch = info.stdout.match(/\binet\s+(\d+\.\d+\.\d+\.\d+)/);
        if (inetMatch && isValidIpv4(inetMatch[1])) {
          gateway = inetMatch[1];
          const prefix = gateway.split('.').slice(0, 3).join('.');
          if (!prev) subnet = `${prefix}.0/24`;
        }
      }
      discoveredBridges.push({
        id: prev?.id || `vnet-${iface}`,
        name: desc,
        bridgeIface: iface,
        subnet,
        gateway,
        internalOnly: prev?.internalOnly || false,
        driver: prev?.driver || 'vnet-bridge',
        mtu,
      });
    }
    if (discoveredBridges.length > 0) {
      state.bridges = discoveredBridges;
    }
  }

  // 5. Real PF packet hit counters via `pfctl -sr -v`
  const pfStat = runNativeExec('pfctl', ['-sr', '-v'], { timeoutMs: 4000 });
  if (pfStat.ok && pfStat.stdout.trim()) {
    const packetCounts: number[] = [];
    for (const line of pfStat.stdout.split('\n')) {
      const m = line.match(/Packets:\s+(\d+)/);
      if (m) packetCounts.push(Number(m[1]));
    }
    if (packetCounts.length > 0) {
      let idx = 0;
      for (const r of state.pfRules) {
        if (r.enabled && r.action !== 'nat' && r.action !== 'rdr pass' && idx < packetCounts.length) {
          r.hits = packetCounts[idx++];
        }
      }
    }
  }

  // 6. Real host daemon status via `service <id> onestatus`
  for (const d of state.daemons) {
    if (!ALLOWED_DAEMONS.has(d.id)) continue;
    const st = runNativeExec('service', [d.id, 'onestatus'], { timeoutMs: 3000 });
    d.status = st.ok ? 'active' : 'stopped';
  }

  // 7. Real active terminal sessions via `who -u`
  const whoRes = runNativeExec('who', ['-u'], { timeoutMs: 3000 });
  if (whoRes.ok) {
    const liveSessions: TerminalSession[] = [];
    const lines = whoRes.stdout.trim().split('\n').filter(Boolean);
    lines.forEach((line, idx) => {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 2) return;
      const user = parts[0];
      const tty = parts[1];
      const ipMatch = line.match(/\(([^)]+)\)/);
      liveSessions.push({
        id: `live-tty-${tty.replace(/[^a-zA-Z0-9]/g, '-')}-${idx}`,
        user,
        group: user === 'root' ? 'wheel' : 'staff',
        tty,
        fromIp: ipMatch ? ipMatch[1] : 'local',
        command: 'login shell',
        idle: parts[5] || '0s',
        tone: user === 'root' ? 'emerald' : 'cyan',
      });
    });
    state.sessions = liveSessions;
  }

  // 8. Real syslog lines from /var/log/messages (non-fatal if unreadable)
  try {
    if (fs.existsSync('/var/log/messages')) {
      const raw = fs.readFileSync('/var/log/messages', 'utf-8');
      const tailLines = raw.trim().split('\n').slice(-40).reverse();
      const liveLogs: SyslogEntry[] = tailLines.map((line, i) => ({
        id: `sys-live-${i}`,
        timestamp: line.slice(0, 15).trim() || 'live',
        level: /pf|block/i.test(line) ? 'PF BLOCK' : /zfs/i.test(line) ? 'ZFS SCRUB' : 'INFO',
        category: /pf/i.test(line) ? 'PF LOG' : /jail|bastille/i.test(line) ? 'JAILS' : 'DAEMONS',
        message: sanitizeSingleLine(line, 400),
      }));
      if (liveLogs.length > 0) {
        state.logs = liveLogs;
      }
    }
  } catch {
    // Ignore permission errors if non-root
  }
}

export function applyPfConfLive(masterPfConf: string): ExecResult {
  const tmpPf = `/tmp/daemondeck-pf.${process.pid}.conf`;
  try {
    atomicWriteFileSync(tmpPf, masterPfConf, 0o600);
    const check = runNativeExec('pfctl', ['-nf', tmpPf], { timeoutMs: 8000 });
    if (!check.ok) {
      return { ok: false, stdout: check.stdout, stderr: `pfctl validation failed: ${check.stderr}`, exitCode: check.exitCode };
    }
    atomicWriteFileSync('/etc/pf.conf', masterPfConf, 0o600);
    return runNativeExec('pfctl', ['-f', '/etc/pf.conf'], { timeoutMs: 8000 });
  } finally {
    try {
      if (fs.existsSync(tmpPf)) fs.unlinkSync(tmpPf);
    } catch {
      // ignore
    }
  }
}

export function createBridgeLive(b: VnetBridge): ExecResult {
  if (!isValidIfaceName(b.bridgeIface) || !isValidIpv4(b.gateway) || !isValidCidr(b.subnet)) {
    return { ok: false, stdout: '', stderr: 'Invalid bridge parameters', exitCode: 1 };
  }
  runNativeExec('sysrc', ['gateway_enable=YES'], { timeoutMs: 5000 });
  runNativeExec('sysctl', ['-q', 'net.inet.ip.forwarding=1'], { timeoutMs: 5000 });
  const exists = runNativeExec('ifconfig', [b.bridgeIface], { timeoutMs: 3000 });
  if (exists.ok) return exists;
  const mask = parseCidrMask(b.subnet);
  const mtu = Math.max(576, Math.min(9000, Math.round(Number(b.mtu) || 1500)));
  return runNativeExec(
    'ifconfig',
    [b.bridgeIface, 'create', 'inet', `${b.gateway}/${mask}`, 'mtu', String(mtu), 'description', sanitizeJailId(b.name), 'up'],
    { timeoutMs: 8000 }
  );
}

export function deleteBridgeLive(bridgeIface: string): ExecResult {
  if (!isValidIfaceName(bridgeIface)) {
    return { ok: false, stdout: '', stderr: 'Invalid bridge interface', exitCode: 1 };
  }
  return runNativeExec('ifconfig', [bridgeIface, 'destroy'], { timeoutMs: 8000 });
}

export function createZfsVolumeLive(ds: ZfsDataset): ExecResult {
  if (!isValidZfsDatasetName(ds.name)) {
    return { ok: false, stdout: '', stderr: 'Invalid ZFS dataset name', exitCode: 1 };
  }
  const check = runNativeExec('zfs', ['list', ds.name], { timeoutMs: 4000 });
  if (check.ok) return check;
  const comp = ALLOWED_ZFS_COMP.has(ds.compression) ? ds.compression : 'lz4';
  const rec = ALLOWED_ZFS_REC.has(ds.recordsize) ? ds.recordsize : '128k';
  const quota = Math.max(1, Math.min(100000, Math.round(Number(ds.quotaGb) || 50)));
  return runNativeExec(
    'zfs',
    ['create', '-p', '-o', `compression=${comp}`, '-o', `recordsize=${rec}`, '-o', `quota=${quota}G`, ds.name],
    { timeoutMs: 12000 }
  );
}

export function deleteZfsVolumeLive(datasetName: string): ExecResult {
  if (!isValidZfsDatasetName(datasetName)) {
    return { ok: false, stdout: '', stderr: 'Invalid ZFS dataset name', exitCode: 1 };
  }
  return runNativeExec('zfs', ['destroy', datasetName], { timeoutMs: 12000 });
}

export function snapshotZfsLive(snapName: string): ExecResult {
  const [ds, tag] = snapName.split('@');
  if (!ds || !tag || !isValidZfsDatasetName(ds) || !/^[a-zA-Z0-9._-]+$/.test(tag)) {
    return { ok: false, stdout: '', stderr: 'Invalid ZFS snapshot name', exitCode: 1 };
  }
  return runNativeExec('zfs', ['snapshot', `${ds}@${tag}`], { timeoutMs: 12000 });
}

export function rollbackZfsLive(snapName: string): ExecResult {
  const [ds, tag] = snapName.split('@');
  if (!ds || !tag || !isValidZfsDatasetName(ds) || !/^[a-zA-Z0-9._-]+$/.test(tag)) {
    return { ok: false, stdout: '', stderr: 'Invalid ZFS snapshot name', exitCode: 1 };
  }
  return runNativeExec('zfs', ['rollback', '-r', `${ds}@${tag}`], { timeoutMs: 15000 });
}

export function provisionJailLive(params: {
  jail: JailRecord;
  bridges: VnetBridge[];
  datasets: ZfsDataset[];
  masterPfConf: string;
  envFileContent?: string | null;
}): { ok: boolean; error?: string; details: string[] } {
  const { jail, bridges, datasets, masterPfConf, envFileContent } = params;
  const details: string[] = [];
  const safeName = sanitizeJailId(jail.name);
  const safeRcName = sanitizeJailId(jail.rcServiceName || `${safeName}_svc`);

  // 1. Ensure ZFS dataset(s) exist
  for (const ds of datasets) {
    if (ds.name === jail.zfsDataset || jail.volumes.some((v) => v.zfsDataset === ds.name)) {
      const r = createZfsVolumeLive(ds);
      if (!r.ok) {
        return { ok: false, error: `ZFS create ${ds.name} failed: ${combinedOutput(r)}`, details };
      }
      details.push(`zfs create ${ds.name}: OK`);
    }
  }

  // 2. Ensure jail rootfs directory exists
  const rootPath = `/${jail.zfsDataset}/root`;
  try {
    fs.mkdirSync(path.join(rootPath, 'usr/local/etc/rc.d'), { recursive: true, mode: 0o755 });
    fs.mkdirSync(path.join(rootPath, 'usr/local/etc/daemondeck/env'), { recursive: true, mode: 0o700 });
  } catch (err) {
    return {
      ok: false,
      error: `Failed to prepare jail rootfs ${rootPath}: ${err instanceof Error ? err.message : String(err)}`,
      details,
    };
  }

  // 3. Ensure VNET bridge(s) exist
  for (const v of jail.vnet) {
    const br = bridges.find((b) => b.bridgeIface === v.bridge);
    if (br) {
      const r = createBridgeLive(br);
      if (!r.ok) {
        return { ok: false, error: `Bridge ${br.bridgeIface} setup failed: ${combinedOutput(r)}`, details };
      }
      details.push(`ifconfig ${br.bridgeIface}: OK`);
    }
  }

  // 4. Write /etc/jail.conf.d/<safe>.conf, /etc/fstab.<safe>, rc.d script, and mode-0600 env file
  try {
    fs.mkdirSync('/etc/jail.conf.d', { recursive: true, mode: 0o755 });
    atomicWriteFileSync(`/etc/jail.conf.d/${safeName}.conf`, jail.jailConf + '\n', 0o644);
    atomicWriteFileSync(`/etc/fstab.${safeName}`, jail.fstabConf + '\n', 0o644);
    atomicWriteFileSync(path.join(rootPath, 'usr/local/etc/rc.d', safeRcName), jail.rcScript + '\n', 0o755);
    if (envFileContent) {
      atomicWriteFileSync(
        path.join(rootPath, 'usr/local/etc/daemondeck/env', `${safeRcName}.env`),
        envFileContent + '\n',
        0o600
      );
    }
    details.push(`installed /etc/jail.conf.d/${safeName}.conf, /etc/fstab.${safeName}, rc.d/${safeRcName}`);
  } catch (err) {
    return {
      ok: false,
      error: `Failed to write jail configs: ${err instanceof Error ? err.message : String(err)}`,
      details,
    };
  }

  // 5. Validate & reload PF ruleset
  const pfRes = applyPfConfLive(masterPfConf);
  if (!pfRes.ok) {
    return { ok: false, error: `PF reload failed: ${combinedOutput(pfRes)}`, details };
  }
  details.push('pfctl -nf && pfctl -f /etc/pf.conf: OK');

  // 6. Start jail via jail(8) / service jail onestart
  let startRes = runNativeExec('jail', ['-c', '-f', `/etc/jail.conf.d/${safeName}.conf`, safeName], {
    timeoutMs: 25000,
  });
  if (!startRes.ok) {
    startRes = runNativeExec('service', ['jail', 'onestart', safeName], { timeoutMs: 25000 });
  }
  if (!startRes.ok) {
    return { ok: false, error: `Jail start failed for "${safeName}": ${combinedOutput(startRes)}`, details };
  }
  details.push(`jail started: ${safeName}`);

  // 7. Enable & start rc.d service inside jail + apply rctl limits (best-effort if rctl enabled)
  runNativeExec('sysrc', ['-j', safeName, `${safeRcName}_enable=YES`], { timeoutMs: 8000 });
  const svcRes = runNativeExec('service', ['-j', safeName, safeRcName, 'start'], { timeoutMs: 15000 });
  if (svcRes.ok) {
    details.push(`service -j ${safeName} ${safeRcName} start: OK`);
  }
  runNativeExec('rctl', ['-a', `jail:${safeName}:pcpu:deny=${jail.cpuLimitPct}`], { timeoutMs: 4000 });
  runNativeExec('rctl', ['-a', `jail:${safeName}:memoryuse:deny=${jail.memLimitMb}M`], { timeoutMs: 4000 });

  return { ok: true, details };
}

export function jailActionLive(
  jail: JailRecord,
  action: 'start' | 'stop' | 'restart' | 'pause' | 'resume' | 'kill' | 'recreate' | 'remove'
): ExecResult {
  const safeName = sanitizeJailId(jail.name);
  switch (action) {
    case 'start': {
      const r = runNativeExec('jail', ['-c', '-f', `/etc/jail.conf.d/${safeName}.conf`, safeName], { timeoutMs: 20000 });
      return r.ok ? r : runNativeExec('service', ['jail', 'onestart', safeName], { timeoutMs: 20000 });
    }
    case 'stop': {
      const r = runNativeExec('service', ['jail', 'onestop', safeName], { timeoutMs: 20000 });
      return r.ok ? r : runNativeExec('jail', ['-r', safeName], { timeoutMs: 20000 });
    }
    case 'kill':
      return runNativeExec('jail', ['-r', safeName], { timeoutMs: 15000 });
    case 'restart':
    case 'recreate': {
      const r = runNativeExec('service', ['jail', 'onerestart', safeName], { timeoutMs: 25000 });
      return r.ok ? r : runNativeExec('bastille', ['restart', safeName], { timeoutMs: 25000 });
    }
    case 'pause':
      return runNativeExec('pkill', ['-STOP', '-j', safeName], { timeoutMs: 8000 });
    case 'resume':
      return runNativeExec('pkill', ['-CONT', '-j', safeName], { timeoutMs: 8000 });
    case 'remove': {
      runNativeExec('jail', ['-r', safeName], { timeoutMs: 15000 });
      try {
        const conf = `/etc/jail.conf.d/${safeName}.conf`;
        const fstab = `/etc/fstab.${safeName}`;
        if (fs.existsSync(conf)) fs.unlinkSync(conf);
        if (fs.existsSync(fstab)) fs.unlinkSync(fstab);
      } catch {
        // ignore cleanup error
      }
      if (isValidZfsDatasetName(jail.zfsDataset)) {
        return runNativeExec('zfs', ['destroy', '-r', jail.zfsDataset], { timeoutMs: 20000 });
      }
      return { ok: true, stdout: `removed ${safeName}`, stderr: '', exitCode: 0 };
    }
  }
}

export function execLiveCommand(jailName: string | null, command: string): { output: string; clear?: boolean } {
  const trimmed = (command || '').trim();
  if (!trimmed) return { output: '' };
  if (trimmed === 'clear') return { output: '', clear: true };

  if (jailName) {
    const safeName = sanitizeJailId(jailName);
    const res = runNativeExec('jexec', [safeName, '/bin/sh', '-c', trimmed], {
      timeoutMs: 15000,
      maxBuffer: 256 * 1024,
    });
    return { output: combinedOutput(res) };
  }
  const res = runNativeExec('/bin/sh', ['-c', trimmed], {
    timeoutMs: 15000,
    maxBuffer: 256 * 1024,
  });
  return { output: combinedOutput(res) };
}

export function daemonActionLive(daemonId: string, action: string): { ok: boolean; message: string } {
  if (!ALLOWED_DAEMONS.has(daemonId)) {
    return { ok: false, message: `Daemon "${sanitizeSingleLine(daemonId, 40)}" is not in the FreeBSD service allowlist.` };
  }
  const verb = action === 'test' ? 'configtest' : action;
  if (!ALLOWED_DAEMON_ACTIONS.has(verb)) {
    return { ok: false, message: `Unsupported daemon action "${sanitizeSingleLine(action, 32)}".` };
  }
  const res = runNativeExec('service', [daemonId, verb], { timeoutMs: 15000 });
  const out = sanitizeSingleLine(combinedOutput(res), 320);
  return {
    ok: res.ok,
    message: `service ${daemonId} ${verb} -> ${res.ok ? 'OK' : `FAILED (exit ${res.exitCode})`}: ${out}`,
  };
}

export function checkAllDaemonsLive(daemons: HostDaemon[]): { ok: boolean; message: string } {
  let active = 0;
  let failed = 0;
  for (const d of daemons) {
    if (!ALLOWED_DAEMONS.has(d.id)) continue;
    const res = runNativeExec('service', [d.id, 'onestatus'], { timeoutMs: 4000 });
    d.status = res.ok ? 'active' : 'stopped';
    if (res.ok) active++;
    else failed++;
  }
  return {
    ok: failed === 0,
    message: `rc.subr live check: ${active} active, ${failed} stopped across ${daemons.length} host daemons`,
  };
}

export function applyDomainVhostLive(domain: ProxyDomain, vhostContent: string): ExecResult {
  if (!isValidDomainName(domain.domain)) {
    return { ok: false, stdout: '', stderr: 'Invalid domain name', exitCode: 1 };
  }
  const safeSlug = domain.domain.toLowerCase().replace(/[^a-z0-9.-]/g, '_');
  const confDir = '/usr/local/etc/nginx/conf.d';
  const confPath = path.join(confDir, `${safeSlug}.conf`);
  try {
    fs.mkdirSync(confDir, { recursive: true, mode: 0o755 });
    atomicWriteFileSync(confPath, vhostContent, 0o644);
  } catch (err) {
    return {
      ok: false,
      stdout: '',
      stderr: `Failed writing ${confPath}: ${err instanceof Error ? err.message : String(err)}`,
      exitCode: 1,
    };
  }
  const test = runNativeExec('nginx', ['-t'], { timeoutMs: 8000 });
  if (!test.ok) return test;
  return runNativeExec('service', ['nginx', 'reload'], { timeoutMs: 8000 });
}

export function killSessionLive(tty: string): ExecResult {
  const cleanTty = (tty || '').trim();
  if (!/^[a-zA-Z0-9/_-]+$/.test(cleanTty)) {
    return { ok: false, stdout: '', stderr: 'Invalid tty identifier', exitCode: 1 };
  }
  return runNativeExec('pkill', ['-HUP', '-t', cleanTty], { timeoutMs: 5000 });
}
