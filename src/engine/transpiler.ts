import * as yaml from 'js-yaml';
import type {
  JailNetworkAttachment,
  JailPortBinding,
  JailVolumeMount,
  TranspiledServiceSpec,
  TranspilerMode,
  TranspileResult,
  VnetBridge,
  ZfsDataset,
} from '../types/freebsd';

export interface TranspileOptions {
  defaultJailName?: string;
  stackName?: string;
  zpool?: string;
  baseRelease?: string;
  startIpOctet?: number;
  startBridgeIndex?: number;
  startEpairIndex?: number;
  existingBridges?: VnetBridge[];
  usedIps?: string[];
}

const DEFAULT_ZPOOL = 'zroot';
const DEFAULT_RELEASE = '14.1-RELEASE-base';

const LINUX_TO_FREEBSD_PKG: Record<string, string> = {
  nodejs: 'node20',
  node: 'node20',
  npm: 'npm-node20',
  yarn: 'yarn-node20',
  'postgresql-client': 'postgresql16-client',
  'postgresql-dev': 'postgresql16-client',
  'libpq-dev': 'postgresql16-client',
  postgresql: 'postgresql16-server',
  'redis-server': 'redis',
  redis: 'redis',
  'redis-tools': 'redis',
  python3: 'python311',
  'python3-dev': 'python311',
  'py3-pip': 'py311-pip',
  'python3-pip': 'py311-pip',
  'py3-virtualenv': 'py311-virtualenv',
  nginx: 'nginx',
  caddy: 'caddy',
  haproxy: 'haproxy',
  curl: 'curl',
  wget: 'wget',
  git: 'git-lite',
  bash: 'bash',
  zsh: 'zsh',
  jq: 'jq',
  vim: 'vim',
  nano: 'nano',
  'ca-certificates': 'ca_root_nss',
  tzdata: 'zoneinfo',
  'build-base': 'gmake',
  'build-essential': 'gmake',
  gcc: 'gcc',
  'g++': 'gcc',
  make: 'gmake',
  cmake: 'cmake',
  'pkg-config': 'pkgconf',
  pkgconfig: 'pkgconf',
  openssl: 'openssl',
  'openssl-dev': 'openssl',
  'libssl-dev': 'openssl',
  sqlite: 'sqlite3',
  sqlite3: 'sqlite3',
  'sqlite-dev': 'sqlite3',
  mariadb: 'mariadb1011-server',
  'mariadb-client': 'mariadb1011-client',
  'mysql-client': 'mysql80-client',
  go: 'go',
  golang: 'go',
  rust: 'rust',
  cargo: 'rust',
  ruby: 'ruby',
  php: 'php83',
  ffmpeg: 'ffmpeg',
  imagemagick: 'ImageMagick7',
  memcached: 'memcached',
  rabbitmq: 'rabbitmq',
  supervisor: 'py311-supervisor',
  'openssh-client': 'openssh-portable',
  rsync: 'rsync',
  unzip: 'unzip',
  zip: 'zip',
  tar: 'gtar',
  gzip: 'gzip',
  bzip2: 'bzip2',
  xz: 'xz',
  'su-exec': 'sudo',
  sudo: 'sudo',
  tini: 'dumb-init',
  'dumb-init': 'dumb-init',
  'bind-tools': 'bind-tools',
  dnsutils: 'bind-tools',
  'netcat-openbsd': 'netcat',
  netcat: 'netcat',
  'iputils-ping': 'fping',
  procps: 'htop',
  'libc6-compat': 'linux_base-rl9',
};

export function sanitizeJailId(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^[_-]+|[_-]+$/g, '')
    .replace(/-/g, '_');
  if (!cleaned) return 'app_jail';
  return /^[0-9]/.test(cleaned) ? `j_${cleaned}` : cleaned;
}

export function sanitizeHostname(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned || 'app-jail';
}

export function parseCidrMask(subnet: string): number {
  const parts = subnet.split('/');
  const mask = parts.length === 2 ? parseInt(parts[1], 10) : 24;
  return Number.isFinite(mask) && mask >= 8 && mask <= 30 ? mask : 24;
}

export function deriveGatewayFromSubnet(subnet: string): string {
  const ipPart = subnet.split('/')[0] || '10.240.0.0';
  const octets = ipPart.split('.');
  if (octets.length !== 4) return '10.240.0.1';
  return `${octets[0]}.${octets[1]}.${octets[2]}.1`;
}

export function allocateNextIp(
  subnet: string,
  usedIps: Set<string>,
  startOctet = 10
): string {
  const ipPart = subnet.split('/')[0] || '10.240.0.0';
  const octets = ipPart.split('.');
  const prefix = octets.length === 4 ? `${octets[0]}.${octets[1]}.${octets[2]}` : '10.240.0';
  let candidate = Math.max(2, Math.min(250, startOctet));
  for (let i = 0; i < 248; i++) {
    const ip = `${prefix}.${candidate}`;
    if (!usedIps.has(ip)) {
      usedIps.add(ip);
      return ip;
    }
    candidate = candidate >= 250 ? 2 : candidate + 1;
  }
  const fallback = `${prefix}.${Math.max(2, startOctet % 250)}`;
  usedIps.add(fallback);
  return fallback;
}

function interpolateDockerVars(input: string, vars: Record<string, string>): string {
  if (!input.includes('$')) return input;
  return input.replace(
    /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (full, bracedName: string | undefined, defaultVal: string | undefined, bareName: string | undefined) => {
      const key = bracedName || bareName || '';
      if (key && Object.prototype.hasOwnProperty.call(vars, key) && vars[key] !== '') {
        return vars[key];
      }
      if (defaultVal !== undefined) return defaultVal;
      return full;
    }
  );
}

function detectLinuxulator(image: string): { linuxulator: boolean; baseTemplate: string } {
  const lower = image.toLowerCase();
  if (
    lower.includes('bookworm') ||
    lower.includes('bullseye') ||
    lower.includes('trixie') ||
    lower.includes('buster') ||
    lower.includes('ubuntu') ||
    lower.includes('jammy') ||
    lower.includes('noble') ||
    lower.includes('focal') ||
    lower.includes('debian') ||
    lower.includes('centos') ||
    lower.includes('rockylinux') ||
    lower.includes('rocky') ||
    lower.includes('almalinux') ||
    lower.includes('fedora') ||
    lower.includes('oraclelinux') ||
    lower.endsWith('-slim') ||
    lower.includes('-slim-')
  ) {
    return { linuxulator: true, baseTemplate: 'linuxulator-c7' };
  }
  return { linuxulator: false, baseTemplate: DEFAULT_RELEASE };
}

function inferRecordsize(mountTarget: string, image: string): string {
  const combined = `${mountTarget} ${image}`.toLowerCase();
  if (combined.includes('postgres') || combined.includes('pgdata')) return '16k';
  if (combined.includes('mysql') || combined.includes('mariadb')) return '16k';
  if (combined.includes('redis') || combined.includes('valkey') || combined.includes('etcd')) return '8k';
  if (combined.includes('sqlite')) return '8k';
  if (combined.includes('media') || combined.includes('backup') || combined.includes('minio')) return '1M';
  return '128k';
}

function parseMemoryMb(raw: string | number | undefined, fallback = 2048): number {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return Math.max(128, Math.round(raw));
  }
  if (!raw || typeof raw !== 'string') return fallback;
  const match = raw.trim().match(/^(\d+(?:\.\d+)?)\s*([kmgKMG])?[bB]?$/);
  if (!match) return fallback;
  const value = parseFloat(match[1]);
  const unit = (match[2] || 'm').toLowerCase();
  if (unit === 'g') return Math.max(128, Math.round(value * 1024));
  if (unit === 'k') return Math.max(128, Math.round(value / 1024));
  return Math.max(128, Math.round(value));
}

function parseCpuLimitPct(raw: string | number | undefined, fallback = 200): number {
  if (raw === undefined || raw === null) return fallback;
  const parsed = typeof raw === 'number' ? raw : parseFloat(String(raw));
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.max(25, Math.round(parsed * 100));
}

function mapLinuxPackagesFromRun(cmd: string): string[] {
  const pkgs: string[] = [];
  const patterns = [
    /apk\s+(?:--no-cache\s+)?add\s+(?:--no-cache\s+|--virtual\s+\S+\s+)*([^;&|]+)/gi,
    /apt-get\s+install\s+(?:-y\s+|--yes\s+|--no-install-recommends\s+|-qq\s+)*([^;&|]+)/gi,
    /(?:^|[;&|\s])apt\s+install\s+(?:-y\s+|--yes\s+|--no-install-recommends\s+)*([^;&|]+)/gi,
    /(?:dnf|yum|microdnf)\s+install\s+(?:-y\s+|--assumeyes\s+)*([^;&|]+)/gi,
    /pacman\s+-S(?:yu|y)?\s+(?:--noconfirm\s+)*([^;&|]+)/gi,
    /zypper\s+(?:--non-interactive\s+)?install\s+(?:-y\s+)*([^;&|]+)/gi,
  ];
  for (const regex of patterns) {
    let m: RegExpExecArray | null;
    while ((m = regex.exec(cmd)) !== null) {
      const tokens = m[1]
        .trim()
        .split(/\s+/)
        .filter((t) => t && !t.startsWith('-') && !t.startsWith('$'));
      for (const token of tokens) {
        const clean = token.split('=')[0].replace(/['"]/g, '').trim();
        if (!clean || clean === '&&' || clean === '||') continue;
        const mapped = LINUX_TO_FREEBSD_PKG[clean] || clean;
        if (mapped && !pkgs.includes(mapped)) {
          pkgs.push(mapped);
        }
      }
    }
  }
  return pkgs;
}

function filterNonPkgRunSteps(cmd: string): string[] {
  const segments = cmd
    .split(/\s*&&\s*/)
    .map((s) => s.trim())
    .filter(Boolean);
  const kept: string[] = [];
  for (const seg of segments) {
    if (
      /^(?:apk\s+(?:--no-cache\s+)?(?:add|update|del)|apt-get\s+(?:update|install|clean|autoremove)|apt\s+(?:update|install)|(?:dnf|yum|microdnf)\s+(?:install|clean|makecache)|pacman\s+-S|zypper\s+install|rm\s+-rf?\s+\/var\/lib\/apt\/lists\/\*|rm\s+-rf?\s+\/var\/cache\/apk\/\*)/i.test(
        seg
      )
    ) {
      continue;
    }
    kept.push(seg);
  }
  return kept;
}

function parseCommandValue(raw: string | string[] | undefined): string {
  if (!raw) return '/usr/local/bin/app';
  if (Array.isArray(raw)) {
    return raw.map((part) => (/[\s;'"$]/.test(part) ? `"${part.replace(/"/g, '\\"')}"` : part)).join(' ');
  }
  const trimmed = raw.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed
          .map((part: string) => (/[\s;'"$]/.test(String(part)) ? `"${String(part).replace(/"/g, '\\"')}"` : String(part)))
          .join(' ');
      }
    } catch {
      // Fallback to raw trimmed string
    }
  }
  return trimmed;
}

function parsePortRangeSegment(seg: string): number[] {
  const rangeMatch = seg.match(/^(\d+)-(\d+)$/);
  if (rangeMatch) {
    const start = parseInt(rangeMatch[1], 10);
    const end = parseInt(rangeMatch[2], 10);
    if (Number.isFinite(start) && Number.isFinite(end) && start > 0 && end >= start) {
      const cappedEnd = Math.min(end, start + 31); // guard against huge ranges
      const out: number[] = [];
      for (let p = start; p <= cappedEnd; p++) out.push(p);
      return out;
    }
    return [];
  }
  const single = parseInt(seg, 10);
  return Number.isFinite(single) && single > 0 && single <= 65535 ? [single] : [];
}

function parsePortMappings(raw: string | number | Record<string, unknown>): JailPortBinding[] {
  if (raw && typeof raw === 'object') {
    const obj = raw as {
      target?: number | string;
      published?: number | string;
      host_ip?: string;
      protocol?: string;
    };
    const jailPort = parseInt(String(obj.target ?? ''), 10);
    const hostPort = parseInt(String(obj.published ?? obj.target ?? ''), 10);
    if (!Number.isFinite(jailPort) || !Number.isFinite(hostPort) || jailPort <= 0 || hostPort <= 0) {
      return [];
    }
    const protocol: 'tcp' | 'udp' = String(obj.protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
    return [
      {
        hostIp: obj.host_ip ? String(obj.host_ip) : '0.0.0.0',
        hostPort,
        jailPort,
        protocol,
      },
    ];
  }

  const text = String(raw).trim().replace(/^["']|["']$/g, '');
  if (!text) return [];
  let protocol: 'tcp' | 'udp' = 'tcp';
  let body = text;
  if (body.endsWith('/udp')) {
    protocol = 'udp';
    body = body.slice(0, -4);
  } else if (body.endsWith('/tcp')) {
    protocol = 'tcp';
    body = body.slice(0, -4);
  }
  const parts = body.split(':');
  let hostIp = '0.0.0.0';
  let hostSeg = '';
  let jailSeg = '';
  if (parts.length === 1) {
    hostSeg = parts[0];
    jailSeg = parts[0];
  } else if (parts.length === 2) {
    hostSeg = parts[0];
    jailSeg = parts[1];
  } else if (parts.length === 3) {
    hostIp = parts[0] || '0.0.0.0';
    hostSeg = parts[1];
    jailSeg = parts[2];
  } else {
    return [];
  }

  const hostPorts = parsePortRangeSegment(hostSeg);
  const jailPorts = parsePortRangeSegment(jailSeg);
  if (hostPorts.length === 0 || jailPorts.length === 0) return [];
  const results: JailPortBinding[] = [];
  for (let i = 0; i < hostPorts.length; i++) {
    const jp = jailPorts[Math.min(i, jailPorts.length - 1)];
    results.push({ hostIp, hostPort: hostPorts[i], jailPort: jp, protocol });
  }
  return results;
}

function parseVolumeSpec(
  raw: string | Record<string, unknown>,
  zpool: string,
  stackName: string,
  jailName: string,
  image: string
): JailVolumeMount | null {
  if (raw && typeof raw === 'object') {
    const obj = raw as {
      type?: string;
      source?: string;
      target?: string;
      read_only?: boolean;
    };
    const target = String(obj.target || '').trim();
    if (!target) return null;
    const kindRaw = String(obj.type || 'volume').toLowerCase();
    const mode: 'rw' | 'ro' = obj.read_only ? 'ro' : 'rw';
    if (kindRaw === 'tmpfs') {
      return {
        source: 'tmpfs',
        target,
        zfsDataset: `${zpool}/jails/${sanitizeHostname(jailName)}/tmpfs`,
        mode: 'rw',
        kind: 'tmpfs',
      };
    }
    const src = String(obj.source || '').trim();
    if (kindRaw === 'bind' || src.startsWith('.') || src.startsWith('/') || src.startsWith('~')) {
      const normalizedSrc = src.startsWith('./')
        ? `/${zpool}/stacks/${sanitizeJailId(stackName)}/${src.slice(2)}`
        : src.startsWith('/')
          ? src
          : `/${zpool}/stacks/${sanitizeJailId(stackName)}/${src || 'bind'}`;
      return {
        source: normalizedSrc,
        target,
        zfsDataset: `${zpool}/stacks/${sanitizeJailId(stackName)}`,
        mode,
        kind: 'bind',
        recordsize: inferRecordsize(target, image),
      };
    }
    const volSlug = sanitizeJailId(src ? `${stackName}_${src}` : `${jailName}_${target.replace(/^\//, '')}`);
    const zfsDataset = `${zpool}/volumes/${volSlug}`;
    return {
      source: `/${zfsDataset}`,
      target,
      zfsDataset,
      mode,
      kind: 'volume',
      recordsize: inferRecordsize(target, image),
    };
  }

  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  const parts = trimmed.split(':');
  if (parts.length === 1) {
    // Anonymous volume inside Dockerfile VOLUME directive
    const target = parts[0];
    const slug = sanitizeJailId(target.replace(/^\//, ''));
    const zfsDataset = `${zpool}/volumes/${jailName}_${slug}`;
    return {
      source: `/${zfsDataset}`,
      target,
      zfsDataset,
      mode: 'rw',
      kind: 'volume',
      recordsize: inferRecordsize(target, image),
    };
  }
  const src = parts[0];
  const target = parts[1];
  const opts = (parts[2] || 'rw').toLowerCase();
  const mode: 'rw' | 'ro' = opts.split(',').includes('ro') ? 'ro' : 'rw';
  const isBind = src.startsWith('.') || src.startsWith('/') || src.startsWith('~');

  if (isBind) {
    const normalizedSrc = src.startsWith('./')
      ? `/${zpool}/stacks/${sanitizeJailId(stackName)}/${src.slice(2)}`
      : src.startsWith('/')
        ? src
        : `/${zpool}/stacks/${sanitizeJailId(stackName)}/${src}`;
    return {
      source: normalizedSrc,
      target,
      zfsDataset: `${zpool}/stacks/${sanitizeJailId(stackName)}`,
      mode,
      kind: 'bind',
      recordsize: inferRecordsize(target, image),
    };
  }

  const volSlug = sanitizeJailId(`${stackName}_${src}`);
  const zfsDataset = `${zpool}/volumes/${volSlug}`;
  return {
    source: `/${zfsDataset}`,
    target,
    zfsDataset,
    mode,
    kind: 'volume',
    recordsize: inferRecordsize(target, image),
  };
}

const MAX_OCI_SOURCE_BYTES = 262144; // 256 KB DoS guard

function escapeShellDoubleQuote(val: unknown): string {
  return String(val ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\r\n\x00]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\$/g, '\\$')
    .replace(/`/g, '\\`');
}

function escapeShellSingleQuoteContent(val: unknown): string {
  // Safe inside '...' when also enclosed in jail.conf double-quoted exec.prestart
  return String(val ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\r\n\x00]/g, ' ')
    .replace(/['"`$\\]/g, '');
}

export function shellSingleQuote(val: unknown): string {
  // eslint-disable-next-line no-control-regex
  const clean = String(val ?? '').replace(/[\r\n\x00]/g, ' ');
  return `'${clean.replace(/'/g, `'\\''`)}'`;
}

const SECRET_ENV_KEY_RE = /(?:SECRET|TOKEN|PASS(?:WORD|PHRASE)?|API_?KEY|PRIVATE_?KEY|AUTH|CREDENTIAL|DATABASE_URL|DSN|COOKIE_KEY)/i;

export function isSensitiveEnvKey(key: string): boolean {
  return SECRET_ENV_KEY_RE.test(key);
}

export function buildServiceEnvFile(env: Record<string, string>): string {
  const secretEntries = Object.entries(env || {}).filter(
    ([k]) => /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(k) && isSensitiveEnvKey(k)
  );
  if (secretEntries.length === 0) return '';
  const lines = [
    '# Mode 0600 — Managed by DaemonDeck (isolated from world-readable rc.d scripts)',
  ];
  for (const [k, v] of secretEntries) {
    lines.push(`export ${k}="${escapeShellDoubleQuote(v)}"`);
  }
  return lines.join('\n') + '\n';
}

function sanitizeMountPath(raw: string, fallback = '/data'): string {
  const cleaned = String(raw || '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, '')
    .replace(/[^A-Za-z0-9._/@:+-]/g, '')
    .replace(/\.{2,}/g, '')
    .replace(/\/{2,}/g, '/');
  if (!cleaned || cleaned === '/') return fallback;
  return cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
}

function sanitizeCopyToken(raw: string): string | null {
  const trimmed = String(raw || '').trim();
  // Reject control chars, newlines, NUL, and shell metacharacters
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[\r\n\x00-\x1f\x7f;|&$`'"\\<>()!{}[\]]/.test(trimmed)) {
    return null;
  }
  // Reject parent directory traversal segments
  const normalized = trimmed.replace(/\\/g, '/');
  if (normalized.split('/').some((seg) => seg === '..')) {
    return null;
  }
  // Allow only safe relative/absolute build path tokens (globs like * and ? allowed for COPY patterns)
  if (!/^[A-Za-z0-9._/*?@:+-]+$/.test(normalized)) {
    return null;
  }
  return normalized;
}

function sanitizeCopyUrl(raw: string): string | null {
  const trimmed = String(raw || '').trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[\s\r\n\x00-\x1f\x7f'"`$;&|<>\\]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

function sanitizePkgToken(raw: string): string | null {
  const trimmed = String(raw || '').trim();
  if (!/^[A-Za-z0-9._+-]{1,128}$/.test(trimmed)) return null;
  return trimmed;
}

function sanitizePosixUser(raw?: string): string {
  const trimmed = (raw || '').trim();
  if (/^[a-zA-Z0-9._:-]{1,64}$/.test(trimmed)) return trimmed;
  return 'root';
}

function sanitizeDnsServer(raw: string): string | null {
  const s = raw.trim();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) {
    const ok = s.split('.').every((o) => Number(o) >= 0 && Number(o) <= 255);
    return ok ? s : null;
  }
  if (/^[0-9a-fA-F:]{2,39}$/.test(s) && s.includes(':')) return s;
  return null;
}

function stripDangerousProtoKeys<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => stripDangerousProtoKeys(item)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = Object.create(null);
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      out[k] = stripDangerousProtoKeys(v);
    }
    return out as T;
  }
  return value;
}

function normalizeStopSignal(raw?: string): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().toUpperCase().replace(/^SIG/, '');
  if (!cleaned || !/^[A-Z0-9]{1,12}$/.test(cleaned)) return undefined;
  return cleaned;
}

function parseDockerfileHealthcheck(
  rest: string
): { cmd: string; interval?: string; timeout?: string; retries?: number } | undefined {
  const trimmed = rest.trim();
  if (!trimmed || /^NONE$/i.test(trimmed)) return undefined;
  const intervalMatch = trimmed.match(/--interval=([^\s]+)/i);
  const timeoutMatch = trimmed.match(/--timeout=([^\s]+)/i);
  const retriesMatch = trimmed.match(/--retries=(\d+)/i);
  const cmdIdx = trimmed.search(/\bCMD(?:-SHELL)?\s+/i);
  if (cmdIdx === -1) return undefined;
  const afterCmd = trimmed.slice(cmdIdx).replace(/^CMD(?:-SHELL)?\s+/i, '').trim();
  const cmd = parseCommandValue(afterCmd);
  if (!cmd) return undefined;
  return {
    cmd,
    interval: intervalMatch?.[1],
    timeout: timeoutMatch?.[1],
    retries: retriesMatch ? parseInt(retriesMatch[1], 10) : undefined,
  };
}

function buildRcScript(spec: {
  rcServiceName: string;
  jailName: string;
  cmd: string;
  workdir: string;
  user: string;
  env: Record<string, string>;
  restartPolicy: 'always' | 'unless-stopped' | 'on-failure' | 'no';
  dependsOn: string[];
  stopSignal?: string;
  healthcheck?: {
    cmd: string;
    interval?: string;
    timeout?: string;
    retries?: number;
  };
}): string {
  const {
    rcServiceName,
    jailName,
    cmd,
    workdir,
    user,
    env,
    restartPolicy,
    dependsOn,
    stopSignal,
    healthcheck,
  } = spec;
  const requireLine =
    dependsOn.length > 0
      ? `NETWORKING LOGIN ${dependsOn.map((d) => sanitizeJailId(d)).join(' ')}`
      : 'NETWORKING LOGIN';
  const validEnvEntries = Object.entries(env).filter(([k]) =>
    /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(k)
  );
  const publicEnvExports = validEnvEntries
    .filter(([k]) => !isSensitiveEnvKey(k))
    .map(([k, v]) => `export ${k}="${escapeShellDoubleQuote(v)}"`)
    .join('\n');
  const hasSensitiveEnv = validEnvEntries.some(([k]) => isSensitiveEnvKey(k));
  const envFileBlock =
    validEnvEntries.length > 0
      ? `\n# Load isolated mode-0600 service environment file (keeps secrets out of rc.d)\n[ -f "/usr/local/etc/daemondeck/env/${rcServiceName}.env" ] && . "/usr/local/etc/daemondeck/env/${rcServiceName}.env"\n`
      : '';
  const envBlock = [
    publicEnvExports ? `\n# OCI non-secret ENV defaults\n${publicEnvExports}\n` : '',
    hasSensitiveEnv
      ? `# Sensitive ENV keys (${validEnvEntries.filter(([k]) => isSensitiveEnvKey(k)).map(([k]) => k).join(', ')}) are isolated in /usr/local/etc/daemondeck/env/${rcServiceName}.env (chmod 0600)\n`
      : '',
    envFileBlock,
  ].join('');
  const restartFlag = restartPolicy === 'no' ? '' : ' -r -R 3';
  const safeUser = sanitizePosixUser(user);
  const safeWorkdir = sanitizeMountPath(workdir || '/app', '/app');
  const safeStopSignal = normalizeStopSignal(stopSignal);
  const sigStopLine = safeStopSignal ? `\nsig_stop="${safeStopSignal}"` : '';
  const safeCmd = escapeShellDoubleQuote(cmd);
  const healthcheckBlock = healthcheck
    ? `\n# OCI HEALTHCHECK (interval=${escapeShellSingleQuoteContent(healthcheck.interval || '30s')}, timeout=${escapeShellSingleQuoteContent(healthcheck.timeout || '10s')}, retries=${Number(healthcheck.retries ?? 3) || 3})
extra_commands="healthcheck"
healthcheck_cmd="${rcServiceName}_healthcheck"
${rcServiceName}_healthcheck() {
  /bin/sh -c '${String(healthcheck.cmd).replace(/[\r\n\x00]/g, ' ').replace(/'/g, `'\\''`)}'
}`
    : '';

  return `#!/bin/sh
# PROVIDE: ${rcServiceName}
# REQUIRE: ${requireLine}
# KEYWORD: shutdown
#
# Auto-generated by DaemonDeck (OCI -> FreeBSD rc.subr + daemon(8) supervisor)
# Replaces systemd unit inside isolated VNET Jail: ${jailName}

. /etc/rc.subr

name="${rcServiceName}"
rcvar="${rcServiceName}_enable"
pidfile="/var/run/\${name}.pid"
logfile="/var/log/\${name}.log"
command="/usr/sbin/daemon"
${rcServiceName}_chdir="${safeWorkdir}"
${rcServiceName}_user="${safeUser}"${sigStopLine}
${envBlock}
command_args="-f${restartFlag} -P \${pidfile} -t \${name} -o \${logfile} -- ${safeCmd}"

start_precmd="${rcServiceName}_prestart"
${rcServiceName}_prestart() {
  mkdir -p "${safeWorkdir}" /var/run /var/log
  touch "\${logfile}"
  chown "\${${rcServiceName}_user}" "\${logfile}" 2>/dev/null || true
}${healthcheckBlock}

load_rc_config \$name
: \${${rcServiceName}_enable:="YES"}
run_rc_command "\$1"`;
}

function selectPrimaryEgressNetwork(networks: JailNetworkAttachment[]): JailNetworkAttachment | undefined {
  return networks.find((n) => !n.internalOnly) || networks[0];
}

function buildJailConf(spec: {
  jailName: string;
  serviceName: string;
  hostname: string;
  zpool: string;
  networks: JailNetworkAttachment[];
  networkMode?: 'bridge' | 'host' | 'none';
  dnsServers?: string[];
  hostsEntries?: string[];
  cpuLimitPct: number;
  memLimitMb: number;
  linuxulator: boolean;
  readOnlyRoot: boolean;
}): string {
  const {
    jailName,
    serviceName,
    hostname,
    zpool,
    networks,
    networkMode = 'bridge',
    dnsServers = [],
    hostsEntries = [],
    cpuLimitPct,
    memLimitMb,
    linuxulator,
    readOnlyRoot,
  } = spec;

  const jailRoot = `/${zpool}/jails/${serviceName}/root`;
  const defaultRouteNet = networks.find((n) => !n.internalOnly);

  let netDirectives = '';
  let prestartNetworkCmds = '';
  let startNetworkCmds = '';
  let poststopNetworkCmds = '';

  if (networkMode === 'host') {
    netDirectives = `  # Docker network_mode: host -> inherit host IPv4/IPv6 stack\n  ip4 = "inherit";\n  ip6 = "inherit";`;
  } else if (networkMode === 'none') {
    netDirectives = `  # Docker network_mode: none -> isolated VNET with loopback only\n  vnet = "new";`;
    startNetworkCmds = `  exec.start += "ifconfig lo0 127.0.0.1/8 up";`;
  } else {
    const vnetIfaces = networks.map((n) => `"${n.epairJail}"`).join(', ');
    netDirectives = `  vnet = "new";\n  vnet.interface = ${vnetIfaces};`;

    const prestartLines: string[] = [
      `  # Auto-configure host IP forwarding, VNET bridges, and epair pairs (Docker-like networking)`,
      `  exec.prestart += "sysctl -q net.inet.ip.forwarding=1";`,
    ];
    const startLines: string[] = [`  exec.start += "ifconfig lo0 127.0.0.1/8 up";`];
    const poststopLines: string[] = [];

    for (const n of networks) {
      const mask = parseCidrMask(n.subnet);
      const epairBase = n.epairHost.replace(/a$/, '');
      prestartLines.push(
        `  exec.prestart += "ifconfig ${n.bridge} >/dev/null 2>&1 || ifconfig ${n.bridge} create inet ${n.gateway}/${mask} description '${escapeShellSingleQuoteContent(n.networkName)}' up";`
      );
      prestartLines.push(
        `  exec.prestart += "ifconfig ${epairBase} create && ifconfig ${n.epairHost} up && ifconfig ${n.bridge} addm ${n.epairHost}";`
      );
      startLines.push(`  exec.start += "ifconfig ${n.epairJail} inet ${n.ip}/${mask} up";`);
      if (defaultRouteNet && n === defaultRouteNet) {
        startLines.push(`  exec.start += "route add default ${n.gateway}";`);
      }
      poststopLines.push(`  exec.poststop += "ifconfig ${n.epairHost} destroy 2>/dev/null || true";`);
    }

    prestartNetworkCmds = prestartLines.join('\n');
    startNetworkCmds = startLines.join('\n');
    poststopNetworkCmds = poststopLines.join('\n');
  }

  // Docker-like embedded DNS (/etc/hosts peer discovery & /etc/resolv.conf)
  const dnsPrestartLines: string[] = [];
  if (hostsEntries.length > 0) {
    const escapedHosts = hostsEntries
      .map((h) => escapeShellSingleQuoteContent(h))
      .filter(Boolean)
      .join('\\n');
    if (escapedHosts) {
      dnsPrestartLines.push(
        `  # Auto-configured Docker-compatible service discovery (/etc/hosts)`,
        `  exec.prestart += "printf '${escapedHosts}\\n' > ${jailRoot}/etc/hosts";`
      );
    }
  }
  const validatedDns = dnsServers
    .map((d) => sanitizeDnsServer(d))
    .filter((d): d is string => d !== null);
  const effectiveDns =
    validatedDns.length > 0
      ? validatedDns
      : defaultRouteNet
        ? ['1.1.1.1', '8.8.8.8']
        : [];
  if (effectiveDns.length > 0 && networkMode !== 'none') {
    const resolvBody = effectiveDns.map((d) => `nameserver ${d}`).join('\\n');
    dnsPrestartLines.push(
      `  exec.prestart += "printf '${resolvBody}\\n' > ${jailRoot}/etc/resolv.conf";`
    );
  }

  return `# Bastille / jail.conf mapped automatically
${jailName} {
  host.hostname = "${hostname}";
  path = "${jailRoot}";
${netDirectives}
  mount.fstab = "/etc/fstab.${jailName}";
  mount.devfs;
  devfs_ruleset = 5;
  enforce_statfs = 2;
  securelevel = 2;${readOnlyRoot ? '\n  # Read-only rootfs enforced via ZFS dataset\n  exec.prestart += "zfs set readonly=on ' + zpool + '/jails/' + serviceName + '/root";' : ''}${linuxulator ? '\n  linux = "new";\n  mount += "linprocfs ' + jailRoot + '/compat/linux/proc linprocfs rw 0 0";\n  mount += "linsysfs ' + jailRoot + '/compat/linux/sys linsysfs rw 0 0";' : ''}${prestartNetworkCmds ? '\n' + prestartNetworkCmds : ''}${dnsPrestartLines.length > 0 ? '\n' + dnsPrestartLines.join('\n') : ''}${startNetworkCmds ? '\n' + startNetworkCmds : ''}
  exec.start += "/bin/sh /etc/rc";
  exec.stop = "/bin/sh /etc/rc.shutdown";${poststopNetworkCmds ? '\n' + poststopNetworkCmds : ''}
  rctl.pcpu = "${cpuLimitPct}%";  # ${Math.max(1, Math.round(cpuLimitPct / 100))} dedicated EPYC core(s)
  rctl.memoryuse = "${memLimitMb}M";
}`;
}

function buildFstabConf(spec: {
  jailName: string;
  hostname: string;
  zpool: string;
  volumes: JailVolumeMount[];
}): string {
  const { jailName, hostname, zpool, volumes } = spec;
  const header = `# /etc/fstab.${jailName} — ZFS + nullfs Storage Separation\n`;
  if (volumes.length === 0) {
    return `${header}# Isolated ZFS root dataset only (/${zpool}/jails/${hostname}/root)\n# No external host mounts attached`;
  }
  const lines = volumes.map((v) => {
    const safeTarget = sanitizeMountPath(v.target);
    const dest = `/${zpool}/jails/${hostname}/root${safeTarget}`;
    if (v.kind === 'tmpfs') {
      return `tmpfs\t${dest}\ttmpfs\trw,size=256m\t0\t0`;
    }
    const safeSource = sanitizeMountPath(v.source);
    const safeMode = v.mode === 'ro' ? 'ro' : 'rw';
    return `${safeSource}\t${dest}\tnullfs\t${safeMode}\t0\t0`;
  });
  return header + lines.join('\n');
}

function buildPfRulesForService(spec: {
  jailName: string;
  networks: JailNetworkAttachment[];
  ports: JailPortBinding[];
}): string[] {
  const rules: string[] = [];
  const targetNet = selectPrimaryEgressNetwork(spec.networks);
  for (const net of spec.networks) {
    if (net.internalOnly) {
      rules.push(
        `block out quick on ${net.epairHost} from ${net.ip} to ! ${net.subnet} # Isolate internal network "${net.networkName}"`
      );
    } else {
      rules.push(
        `nat on $ext_if from ${net.ip}/32 to any -> ($ext_if) # Outbound NAT for ${spec.jailName}`
      );
    }
  }
  for (const port of spec.ports) {
    if (!targetNet) continue;
    const bindTarget = port.hostIp === '127.0.0.1' ? 'lo0' : '$ext_if';
    rules.push(
      `rdr pass on ${bindTarget} proto ${port.protocol} to (${bindTarget}) port ${port.hostPort} -> ${targetNet.ip} port ${port.jailPort} # ${spec.jailName}`
    );
  }
  return rules;
}

function buildNetworkBootstrapScript(bridges: VnetBridge[]): string {
  const lines: string[] = [
    '# Auto-configured FreeBSD if_bridge(4) & IP forwarding (Docker network parity)',
    'sysrc gateway_enable="YES"',
    'sysctl -q net.inet.ip.forwarding=1',
  ];
  for (const b of bridges) {
    const mask = parseCidrMask(b.subnet);
    lines.push(
      `ifconfig ${b.bridgeIface} >/dev/null 2>&1 || ifconfig ${b.bridgeIface} create inet ${b.gateway}/${mask} mtu ${b.mtu} description "${b.name}" up`
    );
  }
  return lines.join('\n');
}

export function transpileDockerfile(
  rawSource: string,
  options: TranspileOptions = {}
): TranspileResult {
  const zpool = options.zpool || DEFAULT_ZPOOL;
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!rawSource || !rawSource.trim()) {
    return {
      ok: false,
      mode: 'dockerfile',
      stackName: options.stackName || 'single-jail',
      errors: ['Dockerfile input is empty. Provide at least a FROM directive.'],
      warnings: [],
      services: [],
      networks: [],
      datasets: [],
      combinedJailConf: '',
      combinedRcScripts: '',
      combinedFstab: '',
      combinedPfRules: '',
      zfsProvisionScript: '',
      networkBootstrapScript: '',
    };
  }
  if (rawSource.length > MAX_OCI_SOURCE_BYTES) {
    return makeEmptyTranspileResult('dockerfile', options.stackName || 'single-jail', [
      'Dockerfile input exceeds maximum allowed size (256 KB).',
    ]);
  }

  // Merge line continuations (\) and ignore parser directives/comments
  const rawLines = rawSource.replace(/\r\n/g, '\n').split('\n');
  const logicalLines: { lineNum: number; text: string }[] = [];
  let buffer = '';
  let startLine = 1;

  for (let i = 0; i < rawLines.length; i++) {
    const trimmed = rawLines[i].trim();
    if (!buffer && (!trimmed || trimmed.startsWith('#'))) continue;
    // Skip comment lines inside line continuations
    if (buffer && trimmed.startsWith('#')) continue;
    if (!buffer) startLine = i + 1;
    if (trimmed.endsWith('\\')) {
      buffer += trimmed.slice(0, -1) + ' ';
    } else {
      buffer += trimmed;
      logicalLines.push({ lineNum: startLine, text: buffer.trim() });
      buffer = '';
    }
  }
  if (buffer.trim()) {
    logicalLines.push({ lineNum: startLine, text: buffer.trim() });
  }

  const globalArgs: Record<string, string> = {};
  let stageArgs: Record<string, string> = {};
  const buildStages: string[] = [];
  let stageCount = 0;

  let originImage = '';
  let workdir = '/app';
  let user = 'root';
  let entrypoint = '';
  let cmd = '';
  let stopSignal: string | undefined;
  let healthcheck: { cmd: string; interval?: string; timeout?: string; retries?: number } | undefined;
  let env: Record<string, string> = {};
  let pkgInstalls: string[] = [];
  let runCommands: string[] = [];
  let copyDirectives: { src: string; dest: string; fromStage?: string }[] = [];
  let ports: JailPortBinding[] = [];
  let rawVolumes: string[] = [];
  const labels: Record<string, string> = {};

  const currentVars = (): Record<string, string> => ({ ...globalArgs, ...stageArgs, ...env });

  for (const { lineNum, text } of logicalLines) {
    const spaceIdx = text.search(/\s/);
    const instruction = (spaceIdx === -1 ? text : text.slice(0, spaceIdx)).toUpperCase();
    const rest = spaceIdx === -1 ? '' : text.slice(spaceIdx).trim();

    switch (instruction) {
      case 'FROM': {
        // Parse optional flags like --platform=linux/amd64 and optional AS <stage>
        const tokens = rest.split(/\s+/).filter(Boolean);
        let idx = 0;
        while (idx < tokens.length && tokens[idx].startsWith('--')) {
          idx++;
        }
        const rawImageToken = tokens[idx] || '';
        const imageToken = interpolateDockerVars(rawImageToken, globalArgs);
        if (!imageToken) {
          errors.push(`Line ${lineNum}: FROM directive requires a base image.`);
        } else {
          stageCount++;
          let stageLabel = imageToken;
          if (tokens[idx + 1] && tokens[idx + 1].toUpperCase() === 'AS' && tokens[idx + 2]) {
            stageLabel = `${tokens[idx + 2]} (${imageToken})`;
          }
          buildStages.push(stageLabel);
          // Multi-stage build: reset final runtime stage directives when moving to next FROM
          if (stageCount > 1) {
            stageArgs = {};
            workdir = '/app';
            user = 'root';
            entrypoint = '';
            cmd = '';
            stopSignal = undefined;
            healthcheck = undefined;
            env = {};
            pkgInstalls = [];
            runCommands = [];
            copyDirectives = [];
            ports = [];
            rawVolumes = [];
          }
          originImage = imageToken;
        }
        break;
      }
      case 'LABEL': {
        const interpolated = interpolateDockerVars(rest, currentVars());
        const matches = interpolated.matchAll(/([a-zA-Z0-9._-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S+))/g);
        for (const m of matches) {
          labels[m[1]] = m[2] ?? m[3] ?? m[4] ?? '';
        }
        break;
      }
      case 'ENV': {
        const vars = currentVars();
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(rest)) {
          const matches = rest.matchAll(/([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S+))/g);
          for (const m of matches) {
            const rawVal = m[2] ?? m[3] ?? m[4] ?? '';
            env[m[1]] = interpolateDockerVars(rawVal, vars);
          }
        } else {
          const eqSpace = rest.search(/\s/);
          if (eqSpace > 0) {
            const k = rest.slice(0, eqSpace).trim();
            const rawVal = rest.slice(eqSpace).trim().replace(/^["']|["']$/g, '');
            env[k] = interpolateDockerVars(rawVal, vars);
          }
        }
        break;
      }
      case 'ARG': {
        const eqIdx = rest.indexOf('=');
        const k = (eqIdx >= 0 ? rest.slice(0, eqIdx) : rest).trim();
        const v = eqIdx >= 0 ? rest.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '') : '';
        if (k) {
          if (stageCount === 0) {
            globalArgs[k] = v;
          } else {
            stageArgs[k] = v || globalArgs[k] || '';
          }
        }
        break;
      }
      case 'WORKDIR': {
        workdir = sanitizeMountPath(interpolateDockerVars(rest || '/app', currentVars()), '/app');
        break;
      }
      case 'USER': {
        const rawUser = interpolateDockerVars(rest, currentVars());
        user = sanitizePosixUser(rawUser.split(':')[0].trim() || 'root');
        break;
      }
      case 'RUN': {
        // Strip BuildKit --mount=... / --network=... flags cleanly
        const cleanedRun = rest.replace(/^(?:--[a-z0-9-]+=[^\s]+\s+)+/i, '').trim();
        if (cleanedRun) {
          const interpolated = interpolateDockerVars(cleanedRun, currentVars());
          runCommands.push(interpolated);
          for (const pkg of mapLinuxPackagesFromRun(interpolated)) {
            if (!pkgInstalls.includes(pkg)) pkgInstalls.push(pkg);
          }
        }
        break;
      }
      case 'COPY':
      case 'ADD': {
        const rawTokens = rest.split(/\s+/).filter(Boolean);
        let fromStage: string | undefined;
        const pathTokens: string[] = [];
        for (const t of rawTokens) {
          if (t.startsWith('--from=')) {
            fromStage = t.slice('--from='.length);
          } else if (t.startsWith('--')) {
            continue;
          } else {
            pathTokens.push(interpolateDockerVars(t, currentVars()));
          }
        }
        if (pathTokens.length >= 2) {
          copyDirectives.push({
            src: pathTokens.slice(0, -1).join(' '),
            dest: pathTokens[pathTokens.length - 1],
            ...(fromStage ? { fromStage } : {}),
          });
        }
        break;
      }
      case 'EXPOSE': {
        const interpolated = interpolateDockerVars(rest, currentVars());
        for (const token of interpolated.split(/\s+/)) {
          const parsedList = parsePortMappings(token);
          for (const parsed of parsedList) {
            if (!ports.some((p) => p.hostPort === parsed.hostPort && p.protocol === parsed.protocol)) {
              ports.push(parsed);
            }
          }
        }
        break;
      }
      case 'VOLUME': {
        const interpolated = interpolateDockerVars(rest, currentVars());
        if (interpolated.startsWith('[')) {
          try {
            const arr = JSON.parse(interpolated);
            if (Array.isArray(arr)) rawVolumes.push(...arr.map(String));
          } catch {
            warnings.push(`Line ${lineNum}: Could not parse JSON array in VOLUME.`);
          }
        } else {
          rawVolumes.push(...interpolated.split(/\s+/).filter(Boolean));
        }
        break;
      }
      case 'ENTRYPOINT': {
        entrypoint = parseCommandValue(rest);
        break;
      }
      case 'CMD': {
        cmd = parseCommandValue(rest);
        break;
      }
      case 'HEALTHCHECK': {
        healthcheck = parseDockerfileHealthcheck(rest);
        break;
      }
      case 'STOPSIGNAL': {
        stopSignal = normalizeStopSignal(rest);
        break;
      }
      case 'SHELL':
      case 'ONBUILD':
        break;
      default:
        warnings.push(`Line ${lineNum}: Unrecognized Dockerfile instruction "${instruction}" ignored.`);
    }
  }

  if (!originImage) {
    errors.push('Missing mandatory FROM instruction in Dockerfile.');
  }

  if (errors.length > 0) {
    return {
      ok: false,
      mode: 'dockerfile',
      stackName: options.stackName || 'single-jail',
      errors,
      warnings,
      services: [],
      networks: [],
      datasets: [],
      combinedJailConf: '',
      combinedRcScripts: '',
      combinedFstab: '',
      combinedPfRules: '',
      zfsProvisionScript: '',
      networkBootstrapScript: '',
    };
  }

  // Merge base image packages if not explicitly installed via RUN
  for (const inferredPkg of inferPackagesForImage(originImage)) {
    if (!pkgInstalls.includes(inferredPkg)) {
      pkgInstalls.push(inferredPkg);
    }
  }

  const inferredName =
    options.defaultJailName ||
    labels['com.daemondeck.jail'] ||
    (originImage.includes('alpine') && pkgInstalls.includes('node20')
      ? 'web-api-node'
      : sanitizeHostname(originImage.split(':')[0].split('/').pop() || 'app-jail'));

  const serviceSlug = sanitizeHostname(inferredName);
  const jailName = sanitizeJailId(inferredName);
  const hostname = `${serviceSlug}.datacenter.internal`;
  const { linuxulator, baseTemplate } = detectLinuxulator(originImage);

  // Automatic collision-free VNET bridge & IP allocation (just like Docker default bridge)
  const existingDefault = options.existingBridges?.find(
    (b) => b.name === 'default_vnet' || b.bridgeIface === `bridge${options.startBridgeIndex ?? 0}`
  );
  const bridgeIdx = options.startBridgeIndex ?? 0;
  const bridgeName = existingDefault?.bridgeIface || `bridge${bridgeIdx}`;
  const subnet = existingDefault?.subnet || `10.240.${bridgeIdx}.0/24`;
  const gateway = existingDefault?.gateway || deriveGatewayFromSubnet(subnet);

  const usedIps = new Set<string>(options.usedIps || []);
  usedIps.add(gateway);
  const assignedIp = allocateNextIp(subnet, usedIps, options.startIpOctet ?? 42);
  const epairIdx = options.startEpairIndex ?? (options.startIpOctet ?? 42);

  const network: JailNetworkAttachment = {
    networkName: existingDefault?.name || 'default_vnet',
    bridge: bridgeName,
    epairHost: `epair${epairIdx}a`,
    epairJail: `epair${epairIdx}b`,
    ip: assignedIp,
    subnet,
    gateway,
    internalOnly: Boolean(existingDefault?.internalOnly),
  };

  const hostsEntries = [
    `127.0.0.1 localhost ${hostname} ${serviceSlug}`,
    `${gateway} host.docker.internal host.bsd.internal`,
    `${assignedIp} ${serviceSlug} ${hostname}`,
  ];

  const volumes: JailVolumeMount[] = rawVolumes
    .map((v) => parseVolumeSpec(v, zpool, jailName, jailName, originImage))
    .filter((v): v is JailVolumeMount => v !== null);

  const fullCmd =
    [entrypoint, cmd].filter(Boolean).join(' ').trim() ||
    inferDefaultServiceCommand(originImage, serviceSlug);
  const rcServiceName = `${jailName}_svc`;
  const cpuLimitPct = 200;
  const memLimitMb = 4096;

  const rcScript = buildRcScript({
    rcServiceName,
    jailName,
    cmd: fullCmd,
    workdir,
    user,
    env,
    restartPolicy: 'unless-stopped',
    dependsOn: [],
    stopSignal,
    healthcheck,
  });

  const jailConf = buildJailConf({
    jailName,
    serviceName: serviceSlug,
    hostname,
    zpool,
    networks: [network],
    networkMode: 'bridge',
    hostsEntries,
    cpuLimitPct,
    memLimitMb,
    linuxulator,
    readOnlyRoot: false,
  });

  const fstabConf = buildFstabConf({
    jailName,
    hostname: serviceSlug,
    zpool,
    volumes,
  });

  const pfRules = buildPfRulesForService({
    jailName,
    networks: [network],
    ports,
  });

  const zfsDataset = `${zpool}/jails/${serviceSlug}`;
  const datasets: ZfsDataset[] = [
    {
      name: zfsDataset,
      mountpoint: `/${zfsDataset}`,
      usedGb: 0.42,
      quotaGb: 20,
      compression: 'lz4',
      recordsize: '128k',
      ownerJail: serviceSlug,
      snapshots: [],
    },
    ...volumes
      .filter((v) => v.kind === 'volume')
      .map((v) => ({
        name: v.zfsDataset,
        mountpoint: v.source,
        usedGb: 0.1,
        quotaGb: 50,
        compression: 'lz4' as const,
        recordsize: v.recordsize || '128k',
        ownerJail: serviceSlug,
        snapshots: [],
      })),
  ];

  const bridge: VnetBridge = existingDefault || {
    id: `vnet-${bridgeName}`,
    name: 'default_vnet',
    bridgeIface: bridgeName,
    subnet: network.subnet,
    gateway: network.gateway,
    internalOnly: false,
    driver: 'vnet-bridge',
    mtu: 1500,
  };

  const serviceSpec: TranspiledServiceSpec = {
    serviceName: serviceSlug,
    jailName,
    hostname,
    originImage,
    baseTemplate: options.baseRelease || baseTemplate,
    linuxulator,
    readOnlyRoot: false,
    restartPolicy: 'unless-stopped',
    user,
    workdir,
    cmd: fullCmd,
    env,
    pkgInstalls,
    runCommands,
    copyDirectives,
    buildStages: buildStages.length > 1 ? buildStages : undefined,
    stopSignal,
    healthcheck,
    networkMode: 'bridge',
    hostsEntries,
    cpuLimitPct,
    memLimitMb,
    dependsOn: [],
    networks: [network],
    volumes,
    ports,
    zfsDataset,
    rcServiceName,
    rcScript,
    jailConf,
    fstabConf,
    pfRules,
  };

  const networkBootstrapScript = buildNetworkBootstrapScript([bridge]);
  const zfsProvisionScript = buildZfsProvisionScript(datasets, [serviceSpec], zpool, [bridge]);

  return {
    ok: true,
    mode: 'dockerfile',
    stackName: serviceSlug,
    errors,
    warnings,
    services: [serviceSpec],
    networks: [bridge],
    datasets,
    combinedJailConf: jailConf,
    combinedRcScripts: rcScript,
    combinedFstab: fstabConf,
    combinedPfRules: buildCombinedPfRules([bridge], [serviceSpec]),
    zfsProvisionScript,
    networkBootstrapScript,
  };
}

type RawCopyDirectiveSpec =
  | string
  | {
      src?: string;
      from?: string;
      source?: string;
      dest?: string;
      to?: string;
      target?: string;
      stage?: string;
      fromStage?: string;
      from_stage?: string;
    };

type RawHealthcheckSpec =
  | string
  | {
      test?: string | string[];
      cmd?: string | string[];
      interval?: string;
      timeout?: string;
      retries?: number;
      disable?: boolean;
    };

interface RawDockerfileYamlStage {
  name?: string;
  as?: string;
  from?: string;
  base?: string;
  image?: string;
  platform?: string;
  args?: Record<string, string | number | boolean | null> | string[];
  env?: Record<string, string | number | boolean | null> | string[];
  environment?: Record<string, string | number | boolean | null> | string[];
  workdir?: string;
  working_dir?: string;
  packages?: string[] | string;
  pkg?: string[] | string;
  run?: string | string[];
  copy?: RawCopyDirectiveSpec | RawCopyDirectiveSpec[];
  add?: RawCopyDirectiveSpec | RawCopyDirectiveSpec[];
  volumes?: (string | Record<string, unknown>)[];
  expose?: (string | number)[];
  user?: string;
  stopsignal?: string;
  stop_signal?: string;
  healthcheck?: RawHealthcheckSpec;
  entrypoint?: string | string[];
  cmd?: string | string[];
  command?: string | string[];
  labels?: Record<string, string | number | boolean> | string[];
}

interface RawComposeService extends RawDockerfileYamlStage {
  build?:
    | string
    | {
        context?: string;
        dockerfile?: string;
        dockerfile_inline?: string;
        args?: Record<string, string | number | boolean | null> | string[];
      };
  dockerfile?: string;
  stages?: RawDockerfileYamlStage[] | Record<string, RawDockerfileYamlStage>;
  container_name?: string;
  hostname?: string;
  restart?: string;
  read_only?: boolean;
  readOnly?: boolean;
  network_mode?: string;
  dns?: string | string[];
  extra_hosts?: string[] | Record<string, string>;
  links?: string[];
  env_file?: string | string[];
  ports?: (string | number | Record<string, unknown>)[];
  tmpfs?: string | string[];
  networks?: string[] | Record<string, { ipv4_address?: string; aliases?: string[] } | null>;
  depends_on?: string[] | Record<string, unknown>;
  deploy?: {
    resources?: {
      limits?: {
        cpus?: string | number;
        memory?: string | number;
      };
    };
  };
  resources?: {
    limits?: {
      cpus?: string | number;
      memory?: string | number;
    };
    cpus?: string | number;
    memory?: string | number;
  };
  mem_limit?: string | number;
  cpus?: string | number;
}

interface RawComposeNetwork {
  name?: string;
  internal?: boolean;
  external?: boolean | { name?: string };
  driver?: string;
  driver_opts?: Record<string, string | number>;
  ipam?: {
    config?: { subnet?: string; gateway?: string }[];
  };
}

interface RawComposeFile extends Omit<RawComposeService, 'networks' | 'volumes'> {
  version?: string;
  services?: Record<string, RawComposeService> | RawComposeService[];
  containers?: Record<string, RawComposeService> | RawComposeService[];
  jails?: Record<string, RawComposeService> | RawComposeService[];
  networks?:
    | string[]
    | Record<
        string,
        (RawComposeNetwork & { ipv4_address?: string; aliases?: string[] }) | null
      >;
  volumes?: (string | Record<string, unknown>)[] | Record<string, unknown>;
}

function buildCombinedPfRules(bridges: VnetBridge[], services: TranspiledServiceSpec[]): string {
  // Strict FreeBSD pfctl(8) rule order:
  // 1. Macros & Options -> 2. Normalization (scrub) -> 3. Translation (nat, rdr) -> 4. Filtering (block, pass)
  const lines: string[] = [
    '# /etc/pf.conf — DaemonDeck Automated VNET Network Isolation & Port Forwarding',
    '# Ordered strictly for FreeBSD pfctl -nf validation: options -> scrub -> nat/rdr -> filter',
    'ext_if = "lagg0"',
    'set skip on lo0',
    'scrub in all',
    '',
    '# === 1. Host VNET Bridge Auto-Config (executed before pfctl -f) ===',
    ...buildNetworkBootstrapScript(bridges)
      .split('\n')
      .map((l) => (l.startsWith('#') ? l : `#   ${l}`)),
    '',
    '# === 2. Translation Rules (NAT & Docker Port Redirects) ===',
  ];

  // 2a. Outbound NAT for non-internal bridges
  let natCount = 0;
  for (const b of bridges) {
    if (!b.internalOnly) {
      lines.push(`nat on $ext_if from ${b.subnet} to any -> ($ext_if) # ${b.name} (${b.bridgeIface})`);
      natCount++;
    } else {
      lines.push(`# Network "${b.name}" (${b.bridgeIface}) marked internal: true -> NO outbound NAT`);
    }
  }
  if (natCount === 0 && bridges.length === 0) {
    lines.push('# No VNET NAT bridges required (host/none network mode only)');
  }

  // 2b. Service Port Redirects (MUST appear before filter rules in PF!)
  for (const svc of services) {
    const rdrOnly = svc.pfRules.filter((r) => r.startsWith('rdr '));
    if (rdrOnly.length > 0) {
      lines.push(...rdrOnly);
    } else if (svc.exposedInternalPorts && svc.exposedInternalPorts.length > 0) {
      lines.push(
        `# ${svc.jailName}: internal VNET expose only (${svc.exposedInternalPorts.map((p) => `${p.jailPort}/${p.protocol}`).join(', ')})`
      );
    } else {
      lines.push(`# ${svc.jailName}: internal service only (no host ports exposed)`);
    }
  }

  // 3. Filter Rules (Internal-only blocks + Cross-Bridge Zero-Trust Segmentation)
  lines.push('', '# === 3. Filter Rules (Internal Isolation & Cross-Bridge Segmentation) ===');
  for (const b of bridges) {
    if (b.internalOnly) {
      lines.push(
        `block out quick on ${b.bridgeIface} from ${b.subnet} to ! ${b.subnet} # Internal-only network "${b.name}"`
      );
    }
  }

  if (bridges.length > 1) {
    for (let i = 0; i < bridges.length; i++) {
      for (let j = 0; j < bridges.length; j++) {
        if (i !== j) {
          lines.push(
            `block in quick on ${bridges[i].bridgeIface} from ${bridges[i].subnet} to ${bridges[j].subnet} # Isolate ${bridges[i].name} <-> ${bridges[j].name}`
          );
        }
      }
    }
  }

  // Document automatic Docker-like Service DNS (/etc/hosts) mappings
  const dnsSummaries = services.filter((s) => (s.hostsEntries?.length || 0) > 1);
  if (dnsSummaries.length > 0) {
    lines.push('', '# === 4. Auto-Configured Service Discovery (/etc/hosts per Jail) ===');
    for (const svc of dnsSummaries) {
      lines.push(`# [${svc.jailName}]`);
      for (const entry of svc.hostsEntries || []) {
        if (!entry.startsWith('127.0.0.1')) {
          lines.push(`#   ${entry}`);
        }
      }
    }
  }

  return lines.join('\n');
}

function buildZfsProvisionScript(
  datasets: ZfsDataset[],
  services: TranspiledServiceSpec[],
  zpool = DEFAULT_ZPOOL,
  bridges: VnetBridge[] = []
): string {
  const lines = [
    '#!/bin/sh',
    '# DaemonDeck ZFS Storage Isolation, Auto-Network & Bastille Bootstrap Script',
    'set -eu',
    '',
    '# 1. Create isolated ZFS datasets with lz4 compression and workload-tuned recordsize',
  ];
  for (const ds of datasets) {
    lines.push(
      `zfs list ${ds.name} >/dev/null 2>&1 || zfs create -p -o compression=${ds.compression} -o recordsize=${ds.recordsize} -o quota=${ds.quotaGb}G ${ds.name}`
    );
  }

  if (bridges.length > 0) {
    lines.push('', '# 2. Auto-configure VNET bridges & host IP forwarding');
    lines.push(buildNetworkBootstrapScript(bridges));
  }

  lines.push('', '# 3. Provision packages, COPY assets, RUN build steps, and jailed rc.d services');
  for (const svc of services) {
    const jailRoot = `/${zpool}/jails/${svc.serviceName}/root`;
    const safeWorkdir = sanitizeMountPath(svc.workdir || '/app', '/app');
    if (svc.buildStages && svc.buildStages.length > 1) {
      const safeStages = svc.buildStages.map((st) => escapeShellSingleQuoteContent(st)).join(' -> ');
      lines.push(`# Multi-stage Dockerfile stages: ${safeStages}`);
    }
    const safePkgs = svc.pkgInstalls
      .map((p) => sanitizePkgToken(p))
      .filter((p): p is string => Boolean(p));
    if (safePkgs.length > 0) {
      lines.push(`pkg -j ${svc.jailName} install -y ${safePkgs.join(' ')}`);
    }
    const safeUser = sanitizePosixUser(svc.user);
    if (safeUser && safeUser !== 'root' && /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/.test(safeUser)) {
      lines.push(
        `pw -R ${jailRoot} usershow ${safeUser} >/dev/null 2>&1 || pw -R ${jailRoot} useradd ${safeUser} -m -s /bin/sh`
      );
    }
    for (const cp of svc.copyDirectives) {
      const workBase = safeWorkdir.replace(/\/+$/, '') || '/app';
      const rawDest = String(cp.dest || '').trim();
      const isTrailingDir = rawDest === '.' || rawDest === './' || rawDest.endsWith('/');
      const safeDestRel = rawDest.startsWith('/')
        ? sanitizeMountPath(rawDest, workBase)
        : rawDest === '.' || rawDest === './'
          ? ''
          : sanitizeMountPath(rawDest.replace(/^\.\/+/, ''), '').replace(/^\/+/, '');
      const destPath = rawDest.startsWith('/')
        ? `${jailRoot}${safeDestRel}`
        : safeDestRel
          ? `${jailRoot}${workBase}/${safeDestRel}${isTrailingDir ? '/' : ''}`
          : `${jailRoot}${workBase}/`;
      const destDir = destPath.endsWith('/') ? destPath : destPath.slice(0, destPath.lastIndexOf('/')) || jailRoot;
      if (cp.fromStage) {
        const safeFrom = sanitizeHostname(cp.fromStage);
        lines.push(`# COPY --from=${safeFrom} ${escapeShellSingleQuoteContent(cp.src)} -> ${escapeShellSingleQuoteContent(cp.dest)}`);
      }
      if (/^https?:\/\//i.test(cp.src)) {
        const safeUrl = sanitizeCopyUrl(cp.src);
        if (!safeUrl) {
          lines.push(`# [BLOCKED] Rejected unsafe ADD URL containing shell metacharacters`);
          continue;
        }
        lines.push(
          `mkdir -p -- ${shellSingleQuote(destDir)} && fetch -o ${shellSingleQuote(destPath)} -- ${shellSingleQuote(safeUrl)}`
        );
      } else {
        const srcTokens = String(cp.src || '')
          .split(/\s+/)
          .filter(Boolean)
          .map((tok) => sanitizeCopyToken(tok));
        if (srcTokens.length === 0 || srcTokens.some((t) => t === null)) {
          lines.push(`# [BLOCKED] Rejected unsafe COPY/ADD source path containing traversal or shell metacharacters`);
          continue;
        }
        const quotedSrcs = (srcTokens as string[]).map((t) => shellSingleQuote(t)).join(' ');
        lines.push(
          `mkdir -p -- ${shellSingleQuote(destDir)} && cp -R -- ${quotedSrcs} ${shellSingleQuote(destPath)}`
        );
      }
    }
    for (const rawRun of svc.runCommands) {
      const steps = filterNonPkgRunSteps(rawRun);
      for (const step of steps) {
        const innerScript = `cd ${safeWorkdir} && ${step}`;
        lines.push(`jexec ${svc.jailName} /bin/sh -c ${shellSingleQuote(innerScript)}`);
      }
    }
    lines.push(`sysrc -j ${svc.jailName} ${svc.rcServiceName}_enable="YES"`);
    lines.push(`service -j ${svc.jailName} ${svc.rcServiceName} start`);
  }
  return lines.join('\n');
}

function normalizeKeyValueEntries(
  raw?: Record<string, string | number | boolean | null> | string[]
): [string, string | undefined][] {
  const out: [string, string | undefined][] = [];
  if (!raw) return out;
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const s = String(item).trim();
      if (!s) continue;
      const idx = s.indexOf('=');
      if (idx > 0) {
        out.push([s.slice(0, idx).trim(), s.slice(idx + 1)]);
      } else {
        out.push([s, undefined]);
      }
    }
  } else if (typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      if (!k.trim()) continue;
      out.push([k.trim(), v === null || v === undefined ? undefined : String(v)]);
    }
  }
  return out;
}

function normalizeStringList(raw?: string | string[]): string[] {
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.map((v) => String(v).trim()).filter(Boolean);
  return String(raw)
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function extractExplicitPackagesFromSpec(spec: RawComposeService): string[] {
  const pkgs = new Set<string>();
  const addFrom = (raw?: string | string[]) => {
    for (const rawPkg of normalizeStringList(raw)) {
      if (!rawPkg || rawPkg.startsWith('-')) continue;
      const clean = rawPkg.replace(/[=<>].*$/, '').trim();
      if (!clean) continue;
      const mapped = LINUX_TO_FREEBSD_PKG[clean.toLowerCase()];
      if (mapped === '') continue;
      if (mapped) {
        for (const m of mapped.split(/\s+/)) {
          if (m) pkgs.add(m);
        }
      } else {
        pkgs.add(clean);
      }
    }
  };
  addFrom(spec.packages);
  addFrom(spec.pkg);
  if (spec.stages) {
    const stageList = Array.isArray(spec.stages) ? spec.stages : Object.values(spec.stages);
    const lastStage = stageList[stageList.length - 1];
    if (lastStage && typeof lastStage === 'object') {
      addFrom(lastStage.packages);
      addFrom(lastStage.pkg);
    }
  }
  return Array.from(pkgs);
}

function formatCopyOrAddLine(keyword: 'COPY' | 'ADD', raw: RawCopyDirectiveSpec): string | null {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (/^(COPY|ADD)\s+/i.test(trimmed)) return trimmed;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2) return `${keyword} ${trimmed}`;
    return `${keyword} ${trimmed} ./`;
  }
  if (raw && typeof raw === 'object') {
    const src = raw.src || raw.from || raw.source || '';
    const dest = raw.dest || raw.to || raw.target || './';
    const stage = raw.fromStage || raw.from_stage || raw.stage;
    if (!src) return null;
    const fromFlag = keyword === 'COPY' && stage ? `--from=${stage} ` : '';
    return `${keyword} ${fromFlag}${src} ${dest}`;
  }
  return null;
}

function appendStageDirectives(lines: string[], stage: RawDockerfileYamlStage, stageAlias?: string): void {
  const baseImage = stage.from || stage.base || stage.image || 'freebsd:14.1-base';
  const platformFlag = stage.platform ? `--platform=${stage.platform} ` : '';
  const asClause = stageAlias || stage.as || stage.name ? ` AS ${stageAlias || stage.as || stage.name}` : '';
  lines.push(`FROM ${platformFlag}${baseImage}${asClause}`);

  for (const [k, v] of normalizeKeyValueEntries(stage.args)) {
    lines.push(v !== undefined ? `ARG ${k}=${v}` : `ARG ${k}`);
  }

  for (const [k, v] of normalizeKeyValueEntries(stage.labels)) {
    lines.push(`LABEL ${k}="${(v ?? '').replace(/"/g, '\\"')}"`);
  }

  for (const [k, v] of normalizeKeyValueEntries(stage.env)) {
    lines.push(`ENV ${k}=${v ?? ''}`);
  }
  for (const [k, v] of normalizeKeyValueEntries(stage.environment)) {
    lines.push(`ENV ${k}=${v ?? ''}`);
  }

  const wd = stage.workdir || stage.working_dir;
  if (wd) lines.push(`WORKDIR ${wd}`);

  const copyItems = stage.copy ? (Array.isArray(stage.copy) ? stage.copy : [stage.copy]) : [];
  for (const item of copyItems) {
    const line = formatCopyOrAddLine('COPY', item);
    if (line) lines.push(line);
  }

  const addItems = stage.add ? (Array.isArray(stage.add) ? stage.add : [stage.add]) : [];
  for (const item of addItems) {
    const line = formatCopyOrAddLine('ADD', item);
    if (line) lines.push(line);
  }

  const runItems = stage.run ? (Array.isArray(stage.run) ? stage.run : [stage.run]) : [];
  for (const r of runItems) {
    const clean = String(r).trim();
    if (clean) lines.push(`RUN ${clean}`);
  }

  if (Array.isArray(stage.volumes)) {
    for (const v of stage.volumes) {
      if (typeof v === 'string' && v.trim() && !v.includes(':')) {
        lines.push(`VOLUME ${v.trim()}`);
      }
    }
  }

  if (Array.isArray(stage.expose)) {
    for (const ex of stage.expose) {
      const s = String(ex).trim();
      if (s) lines.push(`EXPOSE ${s}`);
    }
  }

  if (stage.user) lines.push(`USER ${stage.user}`);

  const sig = stage.stopsignal || stage.stop_signal;
  if (sig) lines.push(`STOPSIGNAL ${sig}`);

  if (stage.healthcheck) {
    if (typeof stage.healthcheck === 'string' && stage.healthcheck.trim()) {
      lines.push(`HEALTHCHECK CMD ${stage.healthcheck.trim()}`);
    } else if (typeof stage.healthcheck === 'object' && !stage.healthcheck.disable) {
      const rawTest = stage.healthcheck.test ?? stage.healthcheck.cmd;
      let hcCmd = '';
      if (Array.isArray(rawTest)) {
        const first = String(rawTest[0] || '').toUpperCase();
        hcCmd =
          first === 'CMD' || first === 'CMD-SHELL'
            ? parseCommandValue(rawTest.slice(1).map(String))
            : first === 'NONE'
              ? ''
              : parseCommandValue(rawTest.map(String));
      } else if (typeof rawTest === 'string') {
        hcCmd = rawTest.trim();
      }
      if (hcCmd) {
        const flags: string[] = [];
        if (stage.healthcheck.interval) flags.push(`--interval=${stage.healthcheck.interval}`);
        if (stage.healthcheck.timeout) flags.push(`--timeout=${stage.healthcheck.timeout}`);
        if (stage.healthcheck.retries !== undefined) flags.push(`--retries=${stage.healthcheck.retries}`);
        lines.push(`HEALTHCHECK ${flags.length ? flags.join(' ') + ' ' : ''}CMD ${hcCmd}`);
      }
    }
  }

  if (stage.entrypoint) {
    if (Array.isArray(stage.entrypoint)) {
      lines.push(`ENTRYPOINT ${JSON.stringify(stage.entrypoint.map(String))}`);
    } else if (String(stage.entrypoint).trim()) {
      lines.push(`ENTRYPOINT ${String(stage.entrypoint).trim()}`);
    }
  }

  const rawCmd = stage.cmd ?? stage.command;
  if (rawCmd) {
    if (Array.isArray(rawCmd)) {
      lines.push(`CMD ${JSON.stringify(rawCmd.map(String))}`);
    } else if (String(rawCmd).trim()) {
      lines.push(`CMD ${String(rawCmd).trim()}`);
    }
  }
}

function hasDockerfileYamlDirectives(spec: RawComposeService): boolean {
  if (typeof spec.dockerfile === 'string' && spec.dockerfile.trim()) return true;
  if (spec.build && typeof spec.build === 'object' && typeof spec.build.dockerfile_inline === 'string' && spec.build.dockerfile_inline.trim()) {
    return true;
  }
  return Boolean(
    spec.from ||
      spec.base ||
      spec.stages ||
      spec.run ||
      spec.copy ||
      spec.add ||
      spec.packages ||
      spec.pkg ||
      spec.args ||
      spec.platform ||
      spec.cmd ||
      spec.stopsignal ||
      spec.workdir ||
      spec.env
  );
}

function synthesizeDockerfileFromYamlSpec(spec: RawComposeService): string | null {
  if (typeof spec.dockerfile === 'string' && spec.dockerfile.trim()) {
    return spec.dockerfile.trim();
  }
  if (
    spec.build &&
    typeof spec.build === 'object' &&
    typeof spec.build.dockerfile_inline === 'string' &&
    spec.build.dockerfile_inline.trim()
  ) {
    return spec.build.dockerfile_inline.trim();
  }

  if (!hasDockerfileYamlDirectives(spec)) {
    return null;
  }

  const lines: string[] = [];
  // Global ARGs before first FROM (plus build.args if provided)
  if (spec.build && typeof spec.build === 'object' && spec.build.args) {
    for (const [k, v] of normalizeKeyValueEntries(spec.build.args)) {
      lines.push(v !== undefined ? `ARG ${k}=${v}` : `ARG ${k}`);
    }
  }

  if (spec.stages) {
    for (const [k, v] of normalizeKeyValueEntries(spec.args)) {
      lines.push(v !== undefined ? `ARG ${k}=${v}` : `ARG ${k}`);
    }
    if (Array.isArray(spec.stages)) {
      for (let i = 0; i < spec.stages.length; i++) {
        const st = spec.stages[i];
        if (!st || typeof st !== 'object') continue;
        appendStageDirectives(lines, st, st.as || st.name || `stage_${i}`);
      }
    } else if (typeof spec.stages === 'object') {
      for (const [stageKey, st] of Object.entries(spec.stages)) {
        if (!st || typeof st !== 'object') continue;
        appendStageDirectives(lines, st, st.as || st.name || stageKey);
      }
    }
    // If service also defines a final runtime stage via top-level from/base/image
    if (spec.from || spec.base || spec.image) {
      appendStageDirectives(lines, spec);
    }
  } else {
    appendStageDirectives(lines, spec);
  }

  return lines.join('\n');
}

function parseRawHealthcheck(
  raw?: RawHealthcheckSpec
): { cmd: string; interval?: string; timeout?: string; retries?: number } | undefined {
  if (!raw) return undefined;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    return trimmed ? { cmd: trimmed } : undefined;
  }
  if (typeof raw === 'object' && !raw.disable) {
    const test = raw.test ?? raw.cmd;
    let hcCmd = '';
    if (Array.isArray(test)) {
      const first = String(test[0] || '').toUpperCase();
      if (first === 'CMD' || first === 'CMD-SHELL') {
        hcCmd = parseCommandValue(test.slice(1).map(String));
      } else if (first !== 'NONE') {
        hcCmd = parseCommandValue(test.map(String));
      }
    } else if (typeof test === 'string') {
      hcCmd = test.trim();
    }
    if (hcCmd) {
      return {
        cmd: hcCmd,
        interval: raw.interval,
        timeout: raw.timeout,
        retries: raw.retries,
      };
    }
  }
  return undefined;
}

function makeEmptyTranspileResult(
  mode: TranspilerMode,
  stackName: string,
  errors: string[]
): TranspileResult {
  return {
    ok: false,
    mode,
    stackName,
    errors,
    warnings: [],
    services: [],
    networks: [],
    datasets: [],
    combinedJailConf: '',
    combinedRcScripts: '',
    combinedFstab: '',
    combinedPfRules: '',
    zfsProvisionScript: '',
    networkBootstrapScript: '',
  };
}

function transpileYamlStackDocument(
  rawYaml: string,
  options: TranspileOptions,
  mode: 'compose' | 'dockerfile-yaml'
): TranspileResult {
  const zpool = options.zpool || DEFAULT_ZPOOL;
  const errors: string[] = [];
  const warnings: string[] = [];
  const defaultStack = options.stackName || (mode === 'dockerfile-yaml' ? 'dockerfile-stack' : 'compose-stack');

  if (!rawYaml || !rawYaml.trim()) {
    return makeEmptyTranspileResult(mode, defaultStack, [
      mode === 'dockerfile-yaml'
        ? 'docker-file.yaml input is empty. Provide a "from:"/"stages:" service or a "services:" stack.'
        : 'docker-compose.yml input is empty. Provide a valid services: block.',
    ]);
  }

  if (rawYaml.length > MAX_OCI_SOURCE_BYTES) {
    return makeEmptyTranspileResult(mode, defaultStack, [
      'YAML input exceeds maximum allowed size (256 KB).',
    ]);
  }

  let doc: RawComposeFile;
  try {
    doc = stripDangerousProtoKeys(yaml.load(rawYaml)) as RawComposeFile;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid YAML syntax';
    return makeEmptyTranspileResult(mode, defaultStack, [`YAML Parse Error: ${msg}`]);
  }

  if (!doc || typeof doc !== 'object') {
    return makeEmptyTranspileResult(mode, defaultStack, [
      mode === 'dockerfile-yaml'
        ? 'docker-file.yaml must be a valid YAML mapping.'
        : 'Compose YAML must define a top-level "services:" mapping.',
    ]);
  }

  const rawServicesCollection = doc.services ?? doc.containers ?? doc.jails;
  let serviceEntries: [string, RawComposeService][] = [];
  let isSingleServiceYaml = false;
  let rootNetworkDefs: Record<string, RawComposeNetwork | null> = {};

  if (Array.isArray(rawServicesCollection)) {
    serviceEntries = rawServicesCollection
      .filter((s): s is RawComposeService => Boolean(s && typeof s === 'object'))
      .map((s, idx) => [s.name || s.container_name || `service-${idx + 1}`, s]);
    if (doc.networks && typeof doc.networks === 'object' && !Array.isArray(doc.networks)) {
      rootNetworkDefs = doc.networks as Record<string, RawComposeNetwork | null>;
    }
  } else if (rawServicesCollection && typeof rawServicesCollection === 'object') {
    serviceEntries = Object.entries(rawServicesCollection);
    if (doc.networks && typeof doc.networks === 'object' && !Array.isArray(doc.networks)) {
      rootNetworkDefs = doc.networks as Record<string, RawComposeNetwork | null>;
    }
  } else if (
    mode === 'dockerfile-yaml' &&
    (doc.from || doc.base || doc.image || doc.stages || doc.dockerfile || doc.run || doc.copy || doc.cmd || doc.command || doc.entrypoint)
  ) {
    isSingleServiceYaml = true;
    const singleName = sanitizeHostname(options.stackName || doc.name || doc.container_name || 'app');
    let singleServiceNetworks: RawComposeService['networks'];

    if (Array.isArray(doc.networks)) {
      singleServiceNetworks = doc.networks.map(String);
    } else if (doc.networks && typeof doc.networks === 'object') {
      // Distinguish between network definitions (has driver/internal/ipam/external) and per-service attachment
      const defs: Record<string, RawComposeNetwork | null> = {};
      const attach: Record<string, { ipv4_address?: string; aliases?: string[] } | null> = {};
      for (const [netKey, netVal] of Object.entries(doc.networks)) {
        defs[netKey] = netVal as RawComposeNetwork | null;
        const asAttach = netVal as { ipv4_address?: string; aliases?: string[] } | null;
        attach[netKey] = asAttach && (asAttach.ipv4_address || asAttach.aliases) ? asAttach : null;
      }
      rootNetworkDefs = defs;
      singleServiceNetworks = attach;
    }

    const singleServiceVolumes = Array.isArray(doc.volumes) ? doc.volumes : undefined;
    const singleService: RawComposeService = {
      ...doc,
      networks: singleServiceNetworks,
      volumes: singleServiceVolumes,
    };
    serviceEntries = [[singleName, singleService]];
  } else {
    return makeEmptyTranspileResult(mode, defaultStack, [
      mode === 'dockerfile-yaml'
        ? 'docker-file.yaml must define either top-level "from:"/"stages:" or a "services:"/"containers:"/"jails:" stack.'
        : 'Compose YAML must define a top-level "services:" mapping.',
    ]);
  }

  const stackName = sanitizeHostname(
    options.stackName || doc.name || (isSingleServiceYaml ? serviceEntries[0]?.[0] : undefined) || 'bsd-stack'
  );
  if (serviceEntries.length === 0) {
    return makeEmptyTranspileResult(mode, stackName, [
      'The service definition list is empty. Define at least one service.',
    ]);
  }

  // 1. Build VNET bridges with collision-free bridge indices, subnets, and external network reuse
  const bridgesByName = new Map<string, VnetBridge>();
  const externalFlagByName = new Map<string, boolean>();
  const usedBridgeIfaces = new Set<string>((options.existingBridges || []).map((b) => b.bridgeIface));
  const usedSubnets = new Set<string>((options.existingBridges || []).map((b) => b.subnet));
  const usedIps = new Set<string>(options.usedIps || []);
  for (const b of options.existingBridges || []) {
    usedIps.add(b.gateway);
  }
  let nextBridgeIdx = options.startBridgeIndex ?? 10;

  const ensureBridge = (
    netName: string,
    optsNet?: {
      internal?: boolean;
      external?: boolean;
      externalName?: string;
      customSubnet?: string;
      customGateway?: string;
      mtu?: number;
    }
  ): VnetBridge => {
    const existingLocal = bridgesByName.get(netName);
    if (existingLocal) return existingLocal;

    const targetExternalName = optsNet?.externalName || netName;
    if (optsNet?.external) {
      const hostMatch = options.existingBridges?.find(
        (b) => b.name === targetExternalName || b.bridgeIface === targetExternalName
      );
      if (hostMatch) {
        bridgesByName.set(netName, hostMatch);
        externalFlagByName.set(netName, true);
        usedIps.add(hostMatch.gateway);
        return hostMatch;
      }
      warnings.push(
        `External network "${targetExternalName}" not found on host; auto-provisioning a VNET bridge for it.`
      );
    }

    // Pick next unused bridge index and non-overlapping subnet
    while (usedBridgeIfaces.has(`bridge${nextBridgeIdx}`)) {
      nextBridgeIdx++;
    }
    const idx = nextBridgeIdx++;
    let subnet = optsNet?.customSubnet;
    if (!subnet) {
      let octet = idx % 240;
      if (octet < 1) octet = 10;
      while (usedSubnets.has(`10.240.${octet}.0/24`)) {
        octet = (octet + 1) % 240 || 10;
      }
      subnet = `10.240.${octet}.0/24`;
    }
    const gateway = optsNet?.customGateway || deriveGatewayFromSubnet(subnet);
    const internal = Boolean(optsNet?.internal);
    const mtu = optsNet?.mtu && Number.isFinite(optsNet.mtu) ? optsNet.mtu : 1500;

    const bridge: VnetBridge = {
      id: `vnet-${stackName}-${sanitizeJailId(netName)}`,
      name: optsNet?.externalName || netName,
      bridgeIface: `bridge${idx}`,
      subnet,
      gateway,
      internalOnly: internal,
      driver: internal ? 'vnet-internal' : 'vnet-bridge',
      mtu,
    };
    usedBridgeIfaces.add(bridge.bridgeIface);
    usedSubnets.add(bridge.subnet);
    usedIps.add(bridge.gateway);
    bridgesByName.set(netName, bridge);
    externalFlagByName.set(netName, Boolean(optsNet?.external));
    return bridge;
  };

  for (const [netName, netDef] of Object.entries(rootNetworkDefs)) {
    const internal = Boolean(netDef && netDef.internal);
    const isExternal = Boolean(netDef && netDef.external);
    const externalName =
      (netDef?.external && typeof netDef.external === 'object' && netDef.external.name) ||
      netDef?.name ||
      undefined;
    const customSubnet = netDef?.ipam?.config?.[0]?.subnet;
    const customGateway = netDef?.ipam?.config?.[0]?.gateway;
    const rawMtu = netDef?.driver_opts?.['com.docker.network.driver.mtu'] ?? netDef?.driver_opts?.mtu;
    const mtu = rawMtu !== undefined ? parseInt(String(rawMtu), 10) : 1500;
    ensureBridge(netName, {
      internal,
      external: isExternal,
      externalName,
      customSubnet,
      customGateway,
      mtu,
    });
  }

  // 2. Pass 1 — Parse services (supporting Dockerfile-in-YAML + Compose fields) & allocate VNET IPs
  interface ParsedServiceDraft {
    svcKey: string;
    serviceSlug: string;
    jailName: string;
    hostname: string;
    originImage: string;
    linuxulator: boolean;
    baseTemplate: string;
    env: Record<string, string>;
    pkgInstalls: string[];
    runCommands: string[];
    copyDirectives: { src: string; dest: string; fromStage?: string }[];
    buildStages?: string[];
    networkMode: 'bridge' | 'host' | 'none';
    networks: JailNetworkAttachment[];
    dnsServers: string[];
    extraHosts: string[];
    linkAliases: { targetKey: string; alias: string }[];
    volumes: JailVolumeMount[];
    ports: JailPortBinding[];
    exposedInternalPorts: JailPortBinding[];
    dependsOn: string[];
    restartPolicy: 'always' | 'unless-stopped' | 'on-failure' | 'no';
    cpuLimitPct: number;
    memLimitMb: number;
    workdir: string;
    user: string;
    fullCmd: string;
    rcServiceName: string;
    readOnlyRoot: boolean;
    stopSignal?: string;
    healthcheck?: { cmd: string; interval?: string; timeout?: string; retries?: number };
  }

  const drafts: ParsedServiceDraft[] = [];
  let epairSeq = options.startEpairIndex ?? 200;

  for (const [svcKey, svcDef] of serviceEntries) {
    if (!svcDef || typeof svcDef !== 'object') {
      warnings.push(`Service "${svcKey}" is empty; skipped.`);
      continue;
    }

    const serviceSlug = sanitizeHostname(svcDef.container_name || svcDef.name || svcKey);
    const jailName = sanitizeJailId(serviceSlug);
    const hostname = `${sanitizeHostname(svcDef.hostname || serviceSlug)}.${stackName}.internal`;

    // If service contains Dockerfile-in-YAML directives (from/base/stages/run/copy/packages/dockerfile),
    // synthesize and transpile through the full multi-stage Dockerfile engine first!
    const synthesizedDockerfile = synthesizeDockerfileFromYamlSpec(svcDef);
    let dfSvc: TranspiledServiceSpec | undefined;
    if (synthesizedDockerfile) {
      const dfRes = transpileDockerfile(synthesizedDockerfile, {
        defaultJailName: serviceSlug,
        zpool,
        baseRelease: options.baseRelease,
      });
      if (dfRes.ok && dfRes.services[0]) {
        dfSvc = dfRes.services[0];
        for (const w of dfRes.warnings) {
          warnings.push(serviceEntries.length > 1 ? `[${svcKey}] ${w}` : w);
        }
      } else if (!dfRes.ok) {
        errors.push(...dfRes.errors.map((e) => (serviceEntries.length > 1 ? `[${svcKey}] ${e}` : e)));
      }
    }

    const originImage =
      dfSvc?.originImage ||
      svcDef.from ||
      svcDef.base ||
      svcDef.image ||
      (typeof svcDef.build === 'string'
        ? `build:${svcDef.build}`
        : svcDef.build?.context
          ? `build:${svcDef.build.context}`
          : 'freebsd:14.1-base');

    const detected = detectLinuxulator(originImage);
    const linuxulator = dfSvc ? dfSvc.linuxulator : detected.linuxulator;
    const baseTemplate = dfSvc ? dfSvc.baseTemplate : detected.baseTemplate;

    // Environment parsing (Dockerfile ENV base + YAML env/environment overrides)
    const env: Record<string, string> = { ...(dfSvc?.env || {}) };
    for (const [k, v] of normalizeKeyValueEntries(svcDef.env)) {
      env[k] = v === undefined ? `\${${k}}` : v;
    }
    for (const [k, v] of normalizeKeyValueEntries(svcDef.environment)) {
      env[k] = v === undefined ? `\${${k}}` : v;
    }
    if (svcDef.env_file) {
      warnings.push(`Service "${svcKey}" references env_file; ensure secrets are synced into rc.d env.`);
    }

    // Packages, RUN steps, COPY directives, and multi-stage metadata
    const pkgSet = new Set<string>([
      ...(dfSvc?.pkgInstalls || []),
      ...extractExplicitPackagesFromSpec(svcDef),
      ...inferPackagesForImage(originImage),
    ]);
    const pkgInstalls = Array.from(pkgSet);
    const runCommands = dfSvc?.runCommands || [];
    const copyDirectives = dfSvc?.copyDirectives || [];
    const buildStages = dfSvc?.buildStages;

    // Network mode & attachment
    const rawNetMode = (svcDef.network_mode || 'bridge').toLowerCase().trim();
    const networkMode: 'bridge' | 'host' | 'none' =
      rawNetMode === 'host' ? 'host' : rawNetMode === 'none' ? 'none' : 'bridge';

    let networks: JailNetworkAttachment[] = [];
    if (networkMode === 'bridge') {
      let attachedNetNames: string[] = [];
      const staticIps: Record<string, string> = {};
      const aliasesByNet: Record<string, string[]> = {};
      if (Array.isArray(svcDef.networks)) {
        attachedNetNames = svcDef.networks.map(String);
      } else if (svcDef.networks && typeof svcDef.networks === 'object') {
        for (const [nName, nCfg] of Object.entries(svcDef.networks)) {
          attachedNetNames.push(nName);
          if (nCfg && nCfg.ipv4_address) {
            staticIps[nName] = nCfg.ipv4_address;
          }
          if (nCfg && Array.isArray(nCfg.aliases)) {
            aliasesByNet[nName] = nCfg.aliases.map(String);
          }
        }
      }
      if (attachedNetNames.length === 0) {
        attachedNetNames = [`${stackName}_default`];
      }

      networks = attachedNetNames.map((nName) => {
        const bridge = ensureBridge(nName);
        let ip: string;
        if (staticIps[nName]) {
          ip = staticIps[nName];
          usedIps.add(ip);
        } else {
          ip = allocateNextIp(bridge.subnet, usedIps, 10);
        }
        const epairNum = epairSeq++;
        return {
          networkName: bridge.name,
          bridge: bridge.bridgeIface,
          epairHost: `epair${epairNum}a`,
          epairJail: `epair${epairNum}b`,
          ip,
          subnet: bridge.subnet,
          gateway: bridge.gateway,
          internalOnly: bridge.internalOnly,
          ...(aliasesByNet[nName]?.length ? { aliases: aliasesByNet[nName] } : {}),
          ...(externalFlagByName.get(nName) ? { external: true } : {}),
        };
      });
    }

    // DNS servers
    const dnsServers: string[] = Array.isArray(svcDef.dns)
      ? svcDef.dns.map(String)
      : typeof svcDef.dns === 'string' && svcDef.dns.trim()
        ? [svcDef.dns.trim()]
        : [];

    // Extra hosts
    const extraHosts: string[] = [];
    if (Array.isArray(svcDef.extra_hosts)) {
      extraHosts.push(...svcDef.extra_hosts.map(String));
    } else if (svcDef.extra_hosts && typeof svcDef.extra_hosts === 'object') {
      for (const [h, ip] of Object.entries(svcDef.extra_hosts)) {
        extraHosts.push(`${h}:${ip}`);
      }
    }

    // Legacy Docker links -> aliases + depends_on
    const linkAliases: { targetKey: string; alias: string }[] = [];
    if (Array.isArray(svcDef.links)) {
      for (const link of svcDef.links) {
        const [targetKey, alias] = String(link).split(':');
        if (targetKey) {
          linkAliases.push({ targetKey: targetKey.trim(), alias: (alias || targetKey).trim() });
        }
      }
    }

    // Volumes + tmpfs (merging explicit volumes with Dockerfile VOLUME declarations)
    const volumes: JailVolumeMount[] = [];
    const seenVolTargets = new Set<string>();
    if (Array.isArray(svcDef.volumes)) {
      for (const rawVol of svcDef.volumes) {
        const parsed = parseVolumeSpec(rawVol, zpool, stackName, jailName, originImage);
        if (parsed && !seenVolTargets.has(parsed.target)) {
          seenVolTargets.add(parsed.target);
          volumes.push(parsed);
        }
      }
    }
    if (dfSvc) {
      for (const v of dfSvc.volumes) {
        if (!seenVolTargets.has(v.target)) {
          seenVolTargets.add(v.target);
          volumes.push(v);
        }
      }
    }
    if (svcDef.tmpfs) {
      const tmpfsList = Array.isArray(svcDef.tmpfs) ? svcDef.tmpfs : [svcDef.tmpfs];
      for (const target of tmpfsList) {
        volumes.push({
          source: 'tmpfs',
          target: String(target),
          zfsDataset: `${zpool}/jails/${serviceSlug}/tmpfs`,
          mode: 'rw',
          kind: 'tmpfs',
        });
      }
    }

    // Published Ports (short, range, and long syntax)
    const ports: JailPortBinding[] = [];
    if (Array.isArray(svcDef.ports)) {
      for (const rawPort of svcDef.ports) {
        ports.push(...parsePortMappings(rawPort));
      }
    }

    // Internal-only EXPOSE ports (merging YAML expose + synthesized Dockerfile EXPOSE)
    const exposedInternalPorts: JailPortBinding[] = [];
    const seenExpKey = new Set<string>();
    const addExposed = (p: JailPortBinding) => {
      const key = `${p.jailPort}/${p.protocol}`;
      if (!seenExpKey.has(key)) {
        seenExpKey.add(key);
        exposedInternalPorts.push(p);
      }
    };
    if (Array.isArray(svcDef.expose)) {
      for (const rawExp of svcDef.expose) {
        for (const p of parsePortMappings(rawExp)) addExposed(p);
      }
    }
    if (dfSvc) {
      for (const p of dfSvc.ports) addExposed(p);
    }

    // For a single-container docker-file.yaml with no explicit ports:, publish EXPOSE ports automatically
    if (isSingleServiceYaml && ports.length === 0 && exposedInternalPorts.length > 0) {
      ports.push(...exposedInternalPorts.map((p) => ({ ...p })));
    }

    // Depends on (+ links)
    const dependsOnSet = new Set<string>(
      Array.isArray(svcDef.depends_on)
        ? svcDef.depends_on.map(String)
        : svcDef.depends_on && typeof svcDef.depends_on === 'object'
          ? Object.keys(svcDef.depends_on)
          : []
    );
    for (const l of linkAliases) {
      dependsOnSet.add(l.targetKey);
    }
    const dependsOn = Array.from(dependsOnSet);

    // Restart policy
    const rawRestart = (svcDef.restart || 'unless-stopped').toLowerCase();
    const restartPolicy: 'always' | 'unless-stopped' | 'on-failure' | 'no' =
      rawRestart === 'always' || rawRestart === 'on-failure' || rawRestart === 'no'
        ? rawRestart
        : 'unless-stopped';

    const healthcheck = parseRawHealthcheck(svcDef.healthcheck) || dfSvc?.healthcheck;

    const cpuLimitPct = parseCpuLimitPct(
      svcDef.deploy?.resources?.limits?.cpus ??
        svcDef.resources?.limits?.cpus ??
        svcDef.resources?.cpus ??
        svcDef.cpus,
      200
    );
    const memLimitMb = parseMemoryMb(
      svcDef.deploy?.resources?.limits?.memory ??
        svcDef.resources?.limits?.memory ??
        svcDef.resources?.memory ??
        svcDef.mem_limit,
      2048
    );

    const workdir = sanitizeMountPath(
      svcDef.working_dir || svcDef.workdir || dfSvc?.workdir || '/app',
      '/app'
    );
    const user = sanitizePosixUser(
      svcDef.user ? String(svcDef.user).split(':')[0] : dfSvc?.user || 'root'
    );
    const entrypoint = svcDef.entrypoint ? parseCommandValue(svcDef.entrypoint) : '';
    const cmdText = svcDef.command
      ? parseCommandValue(svcDef.command)
      : svcDef.cmd
        ? parseCommandValue(svcDef.cmd)
        : '';
    const fullCmd =
      [entrypoint, cmdText].filter(Boolean).join(' ').trim() ||
      dfSvc?.cmd ||
      inferDefaultServiceCommand(originImage, svcKey);

    drafts.push({
      svcKey,
      serviceSlug,
      jailName,
      hostname,
      originImage,
      linuxulator,
      baseTemplate,
      env,
      pkgInstalls,
      runCommands,
      copyDirectives,
      buildStages,
      networkMode,
      networks,
      dnsServers,
      extraHosts,
      linkAliases,
      volumes,
      ports,
      exposedInternalPorts,
      dependsOn,
      restartPolicy,
      cpuLimitPct,
      memLimitMb,
      workdir,
      user,
      fullCmd,
      rcServiceName: `${jailName}_svc`,
      readOnlyRoot: Boolean(svcDef.read_only ?? svcDef.readOnly),
      stopSignal: normalizeStopSignal(svcDef.stop_signal || svcDef.stopsignal) || dfSvc?.stopSignal,
      healthcheck,
    });
  }

  if (errors.length > 0 && drafts.length === 0) {
    return makeEmptyTranspileResult(mode, stackName, errors);
  }

  // 3. Pass 2 — Compute Docker-compatible embedded DNS (/etc/hosts) across shared VNET bridges & generate BSD configs
  const services: TranspiledServiceSpec[] = [];
  const datasetMap = new Map<string, ZfsDataset>();

  for (const draft of drafts) {
    const hostsLines: string[] = [`127.0.0.1 localhost ${draft.hostname} ${draft.serviceSlug}`];
    const primaryEgress = selectPrimaryEgressNetwork(draft.networks);
    if (primaryEgress) {
      hostsLines.push(`${primaryEgress.gateway} host.docker.internal host.bsd.internal`);
    }

    // Add every peer service (and self) sharing any VNET bridge
    const seenHostIps = new Set<string>();
    const myBridges = new Set(draft.networks.map((n) => n.bridge));
    for (const peer of drafts) {
      for (const peerNet of peer.networks) {
        if (!myBridges.has(peerNet.bridge)) continue;
        const names = new Set<string>([peer.svcKey, peer.serviceSlug, peer.hostname]);
        for (const alias of peerNet.aliases || []) {
          names.add(alias);
        }
        for (const link of draft.linkAliases) {
          if (link.targetKey === peer.svcKey || link.targetKey === peer.serviceSlug) {
            names.add(link.alias);
          }
        }
        const line = `${peerNet.ip} ${Array.from(names).join(' ')}`;
        if (!seenHostIps.has(line)) {
          seenHostIps.add(line);
          hostsLines.push(line);
        }
      }
    }

    // Resolve extra_hosts (expanding host-gateway -> VNET gateway IP)
    for (const eh of draft.extraHosts) {
      const sep = eh.indexOf(':');
      if (sep <= 0) continue;
      const hostName = eh.slice(0, sep).trim();
      let ipVal = eh.slice(sep + 1).trim();
      if (ipVal === 'host-gateway') {
        ipVal = primaryEgress?.gateway || '10.240.0.1';
      }
      if (hostName && ipVal) {
        const alreadyPresent = hostsLines.some((line) => {
          const parts = line.split(/\s+/);
          return parts[0] === ipVal && parts.slice(1).includes(hostName);
        });
        if (!alreadyPresent) {
          hostsLines.push(`${ipVal} ${hostName}`);
        }
      }
    }

    const rcScript = buildRcScript({
      rcServiceName: draft.rcServiceName,
      jailName: draft.jailName,
      cmd: draft.fullCmd,
      workdir: draft.workdir,
      user: draft.user,
      env: draft.env,
      restartPolicy: draft.restartPolicy,
      dependsOn: draft.dependsOn,
      stopSignal: draft.stopSignal,
      healthcheck: draft.healthcheck,
    });

    const jailConf = buildJailConf({
      jailName: draft.jailName,
      serviceName: draft.serviceSlug,
      hostname: draft.hostname,
      zpool,
      networks: draft.networks,
      networkMode: draft.networkMode,
      dnsServers: draft.dnsServers,
      hostsEntries: hostsLines,
      cpuLimitPct: draft.cpuLimitPct,
      memLimitMb: draft.memLimitMb,
      linuxulator: draft.linuxulator,
      readOnlyRoot: draft.readOnlyRoot,
    });

    const fstabConf = buildFstabConf({
      jailName: draft.jailName,
      hostname: draft.serviceSlug,
      zpool,
      volumes: draft.volumes,
    });

    const pfRules =
      draft.networkMode === 'bridge'
        ? buildPfRulesForService({
            jailName: draft.jailName,
            networks: draft.networks,
            ports: draft.ports,
          })
        : [];

    const zfsDataset = `${zpool}/jails/${draft.serviceSlug}`;
    datasetMap.set(zfsDataset, {
      name: zfsDataset,
      mountpoint: `/${zfsDataset}`,
      usedGb: 0.35,
      quotaGb: 20,
      compression: 'lz4',
      recordsize: '128k',
      ownerJail: draft.serviceSlug,
      readOnly: draft.readOnlyRoot,
      snapshots: [],
    });

    for (const v of draft.volumes) {
      if (v.kind === 'volume' && !datasetMap.has(v.zfsDataset)) {
        datasetMap.set(v.zfsDataset, {
          name: v.zfsDataset,
          mountpoint: v.source,
          usedGb: 0.15,
          quotaGb: 50,
          compression: 'lz4',
          recordsize: v.recordsize || '128k',
          ownerJail: draft.serviceSlug,
          snapshots: [],
        });
      }
    }

    services.push({
      serviceName: draft.serviceSlug,
      jailName: draft.jailName,
      hostname: draft.hostname,
      originImage: draft.originImage,
      baseTemplate: options.baseRelease || draft.baseTemplate,
      linuxulator: draft.linuxulator,
      readOnlyRoot: draft.readOnlyRoot,
      restartPolicy: draft.restartPolicy,
      user: draft.user,
      workdir: draft.workdir,
      cmd: draft.fullCmd,
      env: draft.env,
      pkgInstalls: draft.pkgInstalls,
      runCommands: draft.runCommands,
      copyDirectives: draft.copyDirectives,
      buildStages: draft.buildStages,
      stopSignal: draft.stopSignal,
      healthcheck: draft.healthcheck,
      networkMode: draft.networkMode,
      dnsServers: draft.dnsServers.length ? draft.dnsServers : undefined,
      extraHosts: draft.extraHosts.length ? draft.extraHosts : undefined,
      hostsEntries: hostsLines,
      exposedInternalPorts: draft.exposedInternalPorts.length ? draft.exposedInternalPorts : undefined,
      cpuLimitPct: draft.cpuLimitPct,
      memLimitMb: draft.memLimitMb,
      dependsOn: draft.dependsOn,
      networks: draft.networks,
      volumes: draft.volumes,
      ports: draft.ports,
      zfsDataset,
      rcServiceName: draft.rcServiceName,
      rcScript,
      jailConf,
      fstabConf,
      pfRules,
    });
  }

  const bridges = Array.from(bridgesByName.values());
  const datasets = Array.from(datasetMap.values());
  const networkBootstrapScript = buildNetworkBootstrapScript(bridges);

  return {
    ok: errors.length === 0,
    mode,
    stackName,
    errors,
    warnings,
    services,
    networks: bridges,
    datasets,
    combinedJailConf: services.map((s) => s.jailConf).join('\n\n'),
    combinedRcScripts: services
      .map((s) => `# === /${zpool}/jails/${s.serviceName}/root/usr/local/etc/rc.d/${s.rcServiceName} ===\n${s.rcScript}`)
      .join('\n\n'),
    combinedFstab: services.map((s) => s.fstabConf).join('\n\n'),
    combinedPfRules: buildCombinedPfRules(bridges, services),
    zfsProvisionScript: buildZfsProvisionScript(datasets, services, zpool, bridges),
    networkBootstrapScript,
  };
}

export function transpileComposeYaml(
  rawYaml: string,
  options: TranspileOptions = {}
): TranspileResult {
  return transpileYamlStackDocument(rawYaml, options, 'compose');
}

export function transpileDockerfileYaml(
  rawYaml: string,
  options: TranspileOptions = {}
): TranspileResult {
  return transpileYamlStackDocument(rawYaml, options, 'dockerfile-yaml');
}

function inferDefaultServiceCommand(image: string, svcKey: string): string {
  const lower = `${image} ${svcKey}`.toLowerCase();
  if (lower.includes('postgres')) return '/usr/local/bin/postgres -D /var/db/postgres/data16';
  if (lower.includes('redis') || lower.includes('valkey')) return '/usr/local/bin/redis-server /usr/local/etc/redis.conf';
  if (lower.includes('nginx')) return '/usr/local/sbin/nginx -g "daemon off;"';
  if (lower.includes('caddy')) return '/usr/local/bin/caddy run --config /usr/local/etc/caddy/Caddyfile';
  if (lower.includes('mariadb') || lower.includes('mysql')) return '/usr/local/libexec/mariadbd';
  if (lower.includes('node')) return '/usr/local/bin/npm run start:prod';
  if (lower.includes('python')) return '/usr/local/bin/python3 -m http.server 8000';
  if (lower.includes('grafana')) return '/usr/local/sbin/grafana server --homepath=/usr/local/share/grafana';
  if (lower.includes('prometheus')) return '/usr/local/bin/prometheus --config.file=/usr/local/etc/prometheus.yml';
  if (lower.includes('minio')) return '/usr/local/bin/minio server /data --console-address :9001';
  return `/usr/local/bin/${sanitizeHostname(svcKey)}`;
}

function inferPackagesForImage(image: string): string[] {
  const lower = image.toLowerCase();
  if (lower.includes('postgres')) return ['postgresql16-server', 'postgresql16-contrib'];
  if (lower.includes('redis') || lower.includes('valkey')) return ['redis'];
  if (lower.includes('nginx')) return ['nginx'];
  if (lower.includes('caddy')) return ['caddy'];
  if (lower.includes('mariadb')) return ['mariadb1011-server'];
  if (lower.includes('mysql')) return ['mysql80-server'];
  if (lower.includes('node')) return ['node20', 'npm-node20'];
  if (lower.includes('python')) return ['python311', 'py311-pip'];
  if (lower.includes('golang') || lower.startsWith('go:')) return ['go'];
  if (lower.includes('grafana')) return ['grafana'];
  if (lower.includes('prometheus')) return ['prometheus'];
  if (lower.includes('minio')) return ['minio'];
  return [];
}

export function detectSourceMode(raw: string, filename?: string): TranspilerMode {
  if (filename && /docker[-_]?file\.ya?ml$/i.test(filename.trim())) {
    return 'dockerfile-yaml';
  }
  const trimmed = (raw || '').trim();
  if (/^\s*(containers|jails)\s*:/m.test(trimmed)) return 'dockerfile-yaml';
  if (/^\s*services\s*:/m.test(trimmed)) {
    if (/^\s+(from|base|stages|run|copy|add|packages|pkg|dockerfile)\s*:/m.test(trimmed)) {
      return 'dockerfile-yaml';
    }
    return 'compose';
  }
  if (!/^\s*FROM\s+/im.test(trimmed) && /^\s*(from|base|stages|dockerfile)\s*:/m.test(trimmed)) {
    return 'dockerfile-yaml';
  }
  if (/^\s*FROM\s+/im.test(trimmed)) return 'dockerfile';
  return 'dockerfile';
}
