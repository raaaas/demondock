import fs from 'fs';
import path from 'path';
import os from 'os';
import crypto from 'crypto';
import type {
  ArtifactFileEntry,
  BackendState,
  BaseTemplate,
  CatalogApp,
  ComposeStack,
  EnvironmentNode,
  HostDaemon,
  HostSettings,
  JailRecord,
  PfRule,
  ProxyDomain,
  SyslogEntry,
  TerminalSession,
  TranspileResult,
  TranspilerMode,
  TranspilerPreset,
  VnetBridge,
  ZfsDataset,
} from '../types/freebsd';
import {
  buildServiceEnvFile,
  detectSourceMode,
  parseCidrMask,
  sanitizeHostname,
  sanitizeJailId,
  transpileComposeYaml,
  transpileDockerfile,
  transpileDockerfileYaml,
} from '../engine/transpiler';
import { executeBsdCommand } from '../engine/terminalSim';
import {
  applyDomainVhostLive,
  applyPfConfLive,
  checkAllDaemonsLive,
  createBridgeLive,
  createZfsVolumeLive,
  daemonActionLive,
  deleteBridgeLive,
  deleteZfsVolumeLive,
  execLiveCommand,
  jailActionLive,
  killSessionLive,
  provisionJailLive,
  rollbackZfsLive,
  snapshotZfsLive,
  syncLiveHostState,
} from './freebsdLive';
import {
  atomicWriteFileSync,
  isValidAuthUser,
  isValidCidr,
  isValidDomainName,
  isValidEnvKey,
  isValidIfaceName,
  isValidIpv4,
  isValidPfAction,
  isValidPfAddr,
  isValidPfDirection,
  isValidPfPort,
  isValidPfProto,
  isValidPort,
  isValidReleaseName,
  isValidZfsDatasetName,
  isValidZpoolName,
  sanitizeFilename,
  sanitizeSingleLine,
  shellDoubleQuoteEscape,
} from './security';
import {
  SSL_DNS_PROVIDERS,
  VALID_PROXY_ENGINES,
  annotateEnvStatus,
  certDomainSlug,
  createDefaultHostSettings,
  generateAcmeIssueScript,
  generateBackupPolicyConf,
  generateEngineSslConfig,
  generateNewsyslogConf,
  generatePkgReposConf,
  generateServicesInstallScript,
  getEngineDeployHook,
  hydrateHostSettings,
  isValidCertDomain,
  isValidCidrList,
  isValidEmail,
  isValidEnvVarName,
  isValidRepoName,
  isValidSha256,
  isValidTelegramChatId,
  pruneBackupsByPolicy,
  validateSafeExternalUrl,
} from './settingsEngine';
import {
  evaluateHealthProbe,
  evaluateResourceLimits,
  generateDockerRegistryConfig,
  generateOrchestratorWatchdogScript,
  inferDefaultPortForImage,
  isValidDockerImageRef,
  isValidDockerTag,
  isValidHealthPath,
  isValidNoProxyList,
  validateProxyUrlOptional,
} from './orchestratorEngine';
import type {
  AiAreaRouting,
  AiEndpointConfig,
  AiProviderKind,
  AiWorkspaceArea,
  AlertsSettings,
  BackupRemoteProvider,
  BackupRemoteTarget,
  BackupSettings,
  BasicPolicyRules,
  CustomSourceInstall,
  DockerRegistryEntry,
  DockerRegistrySettings,
  HealthCheckProtocol,
  HealthFailAction,
  HealthTriggerMode,
  LimitBreachAction,
  LogRotationSettings,
  OrchestrationEvent,
  OrchestrationPolicy,
  OrchestrationSettings,
  PkgRepoEntry,
  ReverseProxyEngine,
  ScopedUserAccount,
  SslCaProvider,
  SslCertificateRecord,
  SslChallengeMode,
  SslDnsProvider,
  SslKeyType,
  SslPlatformSettings,
  SslRealIpHeader,
} from '../types/freebsd';

export const TRANSPILER_PRESETS: TranspilerPreset[] = [
  {
    id: 'node-api-dockerfile',
    label: 'Node.js 20 API (Alpine Dockerfile)',
    mode: 'dockerfile',
    defaultJailName: 'web-api-node',
    description: 'Translates Alpine Node.js microservice into a native FreeBSD VNET Jail + rc.d daemon(8).',
    content: `FROM alpine:3.19
LABEL maintainer="sre@datacenter.internal"
RUN apk add --no-cache nodejs npm postgresql-client
WORKDIR /app
COPY package*.json ./
EXPOSE 8080/tcp
CMD ["npm", "run", "start:prod"]`,
  },
  {
    id: 'fintech-compose',
    label: 'Multi-Tier Segmented Stack (Compose YAML)',
    mode: 'compose',
    stackName: 'fintech-core',
    description: '3 services across 2 isolated VNET bridges (public_edge + internal-only data_tier) with ZFS datasets.',
    content: `name: fintech-core
services:
  edge-api:
    image: node:20-alpine
    restart: always
    ports:
      - "8080:8080/tcp"
    environment:
      NODE_ENV: production
      DATABASE_URL: postgres://ledger@10.240.10.14:5432/ledger
    volumes:
      - ./config/api.yaml:/etc/app/api.yaml:ro
      - api_uploads:/var/data/uploads
    networks:
      - public_edge
      - data_tier
    deploy:
      resources:
        limits:
          cpus: "2.0"
          memory: 4G

  ledger-db:
    image: postgres:16-alpine
    restart: always
    environment:
      POSTGRES_DB: ledger
      POSTGRES_USER: ledger
    volumes:
      - pg_ledger_data:/var/lib/postgresql/data
    networks:
      - data_tier
    deploy:
      resources:
        limits:
          cpus: "4.0"
          memory: 8G

  session-redis:
    image: redis:7.2-bookworm
    restart: unless-stopped
    volumes:
      - redis_aof:/data
    networks:
      - data_tier
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 2G

networks:
  public_edge:
    driver: bridge
  data_tier:
    internal: true

volumes:
  api_uploads:
  pg_ledger_data:
  redis_aof:`,
  },
  {
    id: 'commerce-dockerfile-yaml',
    label: 'Full-Stack App (docker-file.yaml)',
    mode: 'dockerfile-yaml',
    stackName: 'commerce-stack',
    description: 'Dockerfile-in-YAML stack with multi-stage build, packages, RUN/COPY, and isolated VNET bridges ready to launch.',
    content: `name: commerce-stack
services:
  storefront-api:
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
          - package*.json ./
        run:
          - npm ci --omit=dev
        user: node
        stopsignal: SIGTERM
        healthcheck:
          cmd: curl -fsS http://127.0.0.1:8080/health || exit 1
          interval: 30s
          timeout: 5s
          retries: 3
        cmd: ["node", "dist/server.js"]
    restart: always
    ports:
      - "8085:8080/tcp"
    env:
      NODE_ENV: production
      DATABASE_URL: postgres://commerce@commerce-db:5432/commerce
      REDIS_URL: redis://commerce-cache:6379
    networks:
      - public_edge
      - data_tier
    depends_on:
      - commerce-db
      - commerce-cache
    resources:
      limits:
        cpus: "2.0"
        memory: 2G

  commerce-db:
    from: postgres:16-alpine
    restart: always
    env:
      POSTGRES_DB: commerce
      POSTGRES_USER: commerce
    volumes:
      - commerce_pgdata:/var/lib/postgresql/data
    networks:
      - data_tier
    resources:
      limits:
        cpus: "2.0"
        memory: 4G

  commerce-cache:
    from: redis:7.2-alpine
    restart: unless-stopped
    volumes:
      - commerce_redis:/data
    networks:
      - data_tier
    resources:
      limits:
        cpus: "1.0"
        memory: 1G

networks:
  public_edge:
    driver: bridge
  data_tier:
    internal: true

volumes:
  commerce_pgdata:
  commerce_redis:`,
  },
  {
    id: 'debian-linuxulator-dockerfile',
    label: 'Python ML Worker (Debian Linuxulator ABI)',
    mode: 'dockerfile',
    description: 'Detects glibc Debian base image and provisions Linuxulator 64-bit ABI + linprocfs/linsysfs.',
    content: `FROM python:3.12-bookworm
RUN apt-get update && apt-get install -y curl openssl
WORKDIR /srv/worker
COPY requirements.txt ./
EXPOSE 9000/tcp
CMD ["python3", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "9000"]`,
  },
];

function makeBootstrapJail(params: {
  jid: number;
  name: string;
  ip: string;
  epairNum: number;
  bridge: string;
  networkName: string;
  subnet: string;
  gateway: string;
  internalOnly: boolean;
  originImage: string;
  sourceType: 'dockerfile' | 'compose' | 'bastille';
  stackName?: string;
  cpuPct: number;
  cpuLimitPct: number;
  memUsedMb: number;
  memLimitMb: number;
  baseTemplate: string;
  linuxulator: boolean;
  state: 'Running' | 'Paused' | 'Stopped';
  cmd: string;
  ports: { hostIp?: string; hostPort: number; jailPort: number; protocol: 'tcp' | 'udp' }[];
  volumes: { source: string; target: string; zfsDataset: string; mode: 'rw' | 'ro'; kind: 'volume' | 'bind' }[];
  bindMode?: 'local' | 'vnet' | 'all';
  bindAddress?: string;
  portAuthEnabled?: boolean;
  portAuthUser?: string;
}): JailRecord {
  const safeId = params.name.replace(/-/g, '_');
  const rcServiceName = `${safeId}_svc`;
  const hostname = `${params.name}.datacenter.internal`;
  const vnet = [
    {
      networkName: params.networkName,
      bridge: params.bridge,
      epairHost: `epair${params.epairNum}a`,
      epairJail: `epair${params.epairNum}b`,
      ip: params.ip,
      subnet: params.subnet,
      gateway: params.gateway,
      internalOnly: params.internalOnly,
    },
  ];
  const jailConf = `# Bastille / jail.conf mapped automatically
${safeId} {
  host.hostname = "${hostname}";
  path = "/zroot/jails/${params.name}/root";
  vnet = "new";
  vnet.interface = "epair${params.epairNum}b";
  mount.fstab = "/etc/fstab.${safeId}";
  mount.devfs;
  devfs_ruleset = 5;
  enforce_statfs = 2;
  exec.start = "/bin/sh /etc/rc";
  rctl.pcpu = "${params.cpuLimitPct}%";
  rctl.memoryuse = "${params.memLimitMb}M";
}`;
  const rcScript = `#!/bin/sh
# PROVIDE: ${rcServiceName}
# REQUIRE: NETWORKING LOGIN
# KEYWORD: shutdown

. /etc/rc.subr

name="${rcServiceName}"
rcvar="${rcServiceName}_enable"
pidfile="/var/run/\${name}.pid"
command="/usr/sbin/daemon"
command_args="-f -r -R 3 -P \${pidfile} -o /var/log/\${name}.log -- ${params.cmd}"

load_rc_config \$name
: \${${rcServiceName}_enable:="YES"}
run_rc_command "\$1"`;
  const fstabConf =
    `# /etc/fstab.${safeId} — ZFS + nullfs Storage Separation\n` +
    (params.volumes.length > 0
      ? params.volumes
          .map((v) => `${v.source}\t/zroot/jails/${params.name}/root${v.target}\tnullfs\t${v.mode}\t0\t0`)
          .join('\n')
      : `# No additional nullfs volumes mounted`);

  return {
    jid: params.jid,
    name: params.name,
    hostname,
    state: params.state,
    originImage: params.originImage,
    sourceType: params.sourceType,
    stackName: params.stackName,
    cpuPct: params.cpuPct,
    cpuLimitPct: params.cpuLimitPct,
    memUsedMb: params.memUsedMb,
    memLimitMb: params.memLimitMb,
    hddUsedGb: Math.max(0.4, Number(((params.memUsedMb / 256) + 1.2).toFixed(1))),
    hddLimitGb: 25,
    healthStatus: params.state === 'Running' ? 'Healthy' : 'Unknown',
    baseTemplate: params.baseTemplate,
    linuxulator: params.linuxulator,
    readOnlyRoot: false,
    restartPolicy: 'always',
    user: 'appuser',
    workdir: '/app',
    cmd: params.cmd,
    env: { NODE_ENV: 'production', TZ: 'UTC' },
    vnet,
    volumes: params.volumes,
    ports: params.ports.map((p) => ({
      hostIp: p.hostIp || '0.0.0.0',
      hostPort: p.hostPort,
      jailPort: p.jailPort,
      protocol: p.protocol,
    })),
    rcServiceName,
    rcScript,
    jailConf,
    fstabConf,
    pfRules: params.ports.map(
      (p) => `rdr pass on $ext_if proto ${p.protocol} from any to ($ext_if) port ${p.hostPort} -> ${params.ip} port ${p.jailPort}`
    ),
    zfsDataset: `zroot/jails/${params.name}`,
    snapshots: [
      {
        id: `snap-${params.jid}-base`,
        name: `zroot/jails/${params.name}@2026-11-22-baseline`,
        dataset: `zroot/jails/${params.name}`,
        createdAt: '2026-11-22 04:00:00 UTC',
        sizeMb: 42,
      },
    ],
    logs: [],
    createdAt: '2026-11-21 09:00:00 UTC',
    bindMode: params.bindMode || (params.ports.length > 0 ? 'all' : 'vnet'),
    bindAddress: params.bindAddress || (params.ports.length > 0 ? '0.0.0.0' : params.ip),
    portAuthEnabled: Boolean(params.portAuthEnabled),
    portAuthUser: params.portAuthUser,
  };
}

const INITIAL_JAILS: JailRecord[] = [
  makeBootstrapJail({
    jid: 101,
    name: 'web-api-node',
    ip: '10.240.0.12',
    epairNum: 101,
    bridge: 'bridge0',
    networkName: 'default_vnet',
    subnet: '10.240.0.0/24',
    gateway: '10.240.0.1',
    internalOnly: false,
    originImage: 'node:20-alpine',
    sourceType: 'dockerfile',
    cpuPct: 14.2,
    cpuLimitPct: 200,
    memUsedMb: 1208,
    memLimitMb: 4096,
    baseTemplate: '14.1-RELEASE-base',
    linuxulator: false,
    state: 'Running',
    cmd: '/usr/local/bin/node /app/dist/server.js',
    ports: [{ hostPort: 8080, jailPort: 8080, protocol: 'tcp' }],
    volumes: [{ source: '/zroot/volumes/web_api_data', target: '/app/data', zfsDataset: 'zroot/volumes/web_api_data', mode: 'rw', kind: 'volume' }],
    bindMode: 'all',
    bindAddress: '0.0.0.0',
  }),
  makeBootstrapJail({
    jid: 104,
    name: 'redis-cache',
    ip: '10.240.10.18',
    epairNum: 104,
    bridge: 'bridge1',
    networkName: 'data_tier',
    subnet: '10.240.10.0/24',
    gateway: '10.240.10.1',
    internalOnly: true,
    originImage: 'redis:7.2-bookworm',
    sourceType: 'dockerfile',
    cpuPct: 2.4,
    cpuLimitPct: 100,
    memUsedMb: 512,
    memLimitMb: 2048,
    baseTemplate: 'linuxulator-c7',
    linuxulator: true,
    state: 'Running',
    cmd: '/usr/local/bin/redis-server /usr/local/etc/redis.conf',
    ports: [],
    volumes: [{ source: '/zroot/volumes/redis_aof', target: '/data', zfsDataset: 'zroot/volumes/redis_aof', mode: 'rw', kind: 'volume' }],
    bindMode: 'vnet',
    bindAddress: '10.240.10.18',
  }),
  makeBootstrapJail({
    jid: 108,
    name: 'go-worker-indexer',
    ip: '10.240.10.22',
    epairNum: 108,
    bridge: 'bridge1',
    networkName: 'data_tier',
    subnet: '10.240.10.0/24',
    gateway: '10.240.10.1',
    internalOnly: true,
    originImage: 'golang:1.22-scratch',
    sourceType: 'dockerfile',
    cpuPct: 38.9,
    cpuLimitPct: 400,
    memUsedMb: 2468,
    memLimitMb: 8192,
    baseTemplate: '14.1-RELEASE-base',
    linuxulator: false,
    state: 'Running',
    cmd: '/app/indexer --workers=4',
    ports: [],
    volumes: [{ source: '/zroot/volumes/indexer_spool', target: '/var/spool', zfsDataset: 'zroot/volumes/indexer_spool', mode: 'rw', kind: 'volume' }],
    bindMode: 'vnet',
    bindAddress: '10.240.10.22',
  }),
  makeBootstrapJail({
    jid: 110,
    name: 'grafana-telemetry',
    ip: '10.240.0.30',
    epairNum: 110,
    bridge: 'bridge0',
    networkName: 'default_vnet',
    subnet: '10.240.0.0/24',
    gateway: '10.240.0.1',
    internalOnly: false,
    originImage: 'grafana/grafana:10.4',
    sourceType: 'dockerfile',
    cpuPct: 0.0,
    cpuLimitPct: 100,
    memUsedMb: 0,
    memLimitMb: 1024,
    baseTemplate: '14.1-RELEASE-base',
    linuxulator: false,
    state: 'Paused',
    cmd: '/usr/local/bin/grafana server',
    ports: [{ hostIp: '127.0.0.1', hostPort: 3000, jailPort: 3000, protocol: 'tcp' }],
    volumes: [{ source: '/zroot/volumes/grafana_data', target: '/var/lib/grafana', zfsDataset: 'zroot/volumes/grafana_data', mode: 'rw', kind: 'volume' }],
    bindMode: 'local',
    bindAddress: '127.0.0.1',
    portAuthEnabled: true,
    portAuthUser: 'ops',
  }),
  makeBootstrapJail({
    jid: 112,
    name: 'pg-ledger-db',
    ip: '10.240.10.14',
    epairNum: 112,
    bridge: 'bridge1',
    networkName: 'data_tier',
    subnet: '10.240.10.0/24',
    gateway: '10.240.10.1',
    internalOnly: true,
    originImage: 'postgres:16-alpine',
    sourceType: 'compose',
    stackName: 'edge-ingress',
    cpuPct: 9.6,
    cpuLimitPct: 400,
    memUsedMb: 3072,
    memLimitMb: 8192,
    baseTemplate: '14.1-RELEASE-base',
    linuxulator: false,
    state: 'Running',
    cmd: '/usr/local/bin/postgres -D /var/db/postgres/data16',
    ports: [],
    volumes: [{ source: '/zroot/volumes/pg_ledger_data', target: '/var/lib/postgresql/data', zfsDataset: 'zroot/volumes/pg_ledger_data', mode: 'rw', kind: 'volume' }],
    bindMode: 'vnet',
    bindAddress: '10.240.10.14',
  }),
  makeBootstrapJail({
    jid: 115,
    name: 'caddy-edge-proxy',
    ip: '10.240.20.10',
    epairNum: 115,
    bridge: 'bridge2',
    networkName: 'dmz_ingress',
    subnet: '10.240.20.0/24',
    gateway: '10.240.20.1',
    internalOnly: false,
    originImage: 'caddy:2.7-alpine',
    sourceType: 'compose',
    stackName: 'edge-ingress',
    cpuPct: 3.1,
    cpuLimitPct: 100,
    memUsedMb: 284,
    memLimitMb: 1024,
    baseTemplate: '14.1-RELEASE-base',
    linuxulator: false,
    state: 'Running',
    cmd: '/usr/local/bin/caddy run --config /etc/caddy/Caddyfile',
    ports: [{ hostPort: 443, jailPort: 443, protocol: 'tcp' }],
    volumes: [{ source: '/zroot/volumes/caddy_certs', target: '/data/caddy', zfsDataset: 'zroot/volumes/caddy_certs', mode: 'rw', kind: 'volume' }],
    bindMode: 'all',
    bindAddress: '0.0.0.0',
  }),
];

const INITIAL_DOMAINS: ProxyDomain[] = [
  {
    id: 'dom-api',
    domain: 'api.datacenter.internal',
    targetJailJid: 101,
    targetJailName: 'web-api-node',
    upstreamIp: '10.240.0.12',
    upstreamPort: 8080,
    ssl: true,
    forceHttps: true,
    http2: true,
    websockets: true,
    basicAuthEnabled: false,
    enabled: true,
    createdAt: '2026-11-21 09:15:00 UTC',
  },
  {
    id: 'dom-edge',
    domain: 'edge.datacenter.internal',
    targetJailJid: 115,
    targetJailName: 'caddy-edge-proxy',
    upstreamIp: '10.240.20.10',
    upstreamPort: 443,
    ssl: true,
    forceHttps: true,
    http2: true,
    websockets: true,
    basicAuthEnabled: false,
    enabled: true,
    createdAt: '2026-11-22 11:04:12 UTC',
  },
  {
    id: 'dom-metrics',
    domain: 'metrics.datacenter.internal',
    targetJailJid: 110,
    targetJailName: 'grafana-telemetry',
    upstreamIp: '10.240.0.30',
    upstreamPort: 3000,
    ssl: true,
    forceHttps: true,
    http2: true,
    websockets: true,
    basicAuthEnabled: true,
    basicAuthUser: 'ops',
    enabled: true,
    createdAt: '2026-11-23 16:40:00 UTC',
  },
];

const INITIAL_VNET_BRIDGES: VnetBridge[] = [
  { id: 'vnet-bridge0', name: 'default_vnet', bridgeIface: 'bridge0', subnet: '10.240.0.0/24', gateway: '10.240.0.1', internalOnly: false, driver: 'vnet-bridge', mtu: 1500 },
  { id: 'vnet-bridge1', name: 'data_tier', bridgeIface: 'bridge1', subnet: '10.240.10.0/24', gateway: '10.240.10.1', internalOnly: true, driver: 'vnet-internal', mtu: 1500 },
  { id: 'vnet-bridge2', name: 'dmz_ingress', bridgeIface: 'bridge2', subnet: '10.240.20.0/24', gateway: '10.240.20.1', internalOnly: false, driver: 'vnet-bridge', mtu: 1500 },
];

const INITIAL_ZFS_DATASETS: ZfsDataset[] = [
  { name: 'zroot/jails', mountpoint: '/zroot/jails', usedGb: 18.4, quotaGb: 250, compression: 'lz4', recordsize: '128k', ownerJail: 'bastille-root' },
  { name: 'zroot/volumes/pg_ledger_data', mountpoint: '/zroot/volumes/pg_ledger_data', usedGb: 412.6, quotaGb: 800, compression: 'zstd', recordsize: '16k', ownerJail: 'pg-ledger-db' },
  { name: 'zroot/volumes/web_api_data', mountpoint: '/zroot/volumes/web_api_data', usedGb: 24.8, quotaGb: 100, compression: 'lz4', recordsize: '128k', ownerJail: 'web-api-node' },
  { name: 'zroot/volumes/indexer_spool', mountpoint: '/zroot/volumes/indexer_spool', usedGb: 146.2, quotaGb: 400, compression: 'zstd', recordsize: '64k', ownerJail: 'go-worker-indexer' },
  { name: 'zroot/volumes/redis_aof', mountpoint: '/zroot/volumes/redis_aof', usedGb: 3.1, quotaGb: 20, compression: 'lz4', recordsize: '32k', ownerJail: 'redis-cache' },
];

const INITIAL_PF_RULES: PfRule[] = [
  { id: 'pf-1', order: 1, action: 'nat', direction: 'nat', iface: 'igb0', proto: 'any', src: '10.240.0.0/24', dst: 'any', port: '*', comment: 'Outbound NAT for default_vnet jails', enabled: true, hits: 482910 },
  { id: 'pf-2', order: 2, action: 'rdr pass', direction: 'rdr', iface: 'igb0', proto: 'tcp', src: 'any', dst: '10.240.0.12', port: '8080', comment: 'web-api-node HTTP ingress', enabled: true, hits: 192440 },
  { id: 'pf-3', order: 3, action: 'rdr pass', direction: 'rdr', iface: 'igb0', proto: 'tcp', src: 'any', dst: '10.240.20.10', port: '443', comment: 'caddy-edge-proxy TLS ingress', enabled: true, hits: 904215 },
  { id: 'pf-4', order: 4, action: 'block', direction: 'out', iface: 'bridge1', proto: 'any', src: '10.240.10.0/24', dst: '!10.240.10.0/24', port: '*', comment: 'Internal-only VNET isolation for data_tier', enabled: true, hits: 142 },
  { id: 'pf-5', order: 5, action: 'pass', direction: 'in', iface: 'bridge0', proto: 'tcp', src: '10.240.0.12', dst: '10.240.10.14', port: '5432', comment: 'Allow web-api-node -> pg-ledger-db', enabled: true, hits: 641200 },
  { id: 'pf-6', order: 6, action: 'block', direction: 'in', iface: 'igb0', proto: 'any', src: 'any', dst: 'any', port: '*', comment: 'Default deny unsolicited WAN ingress', enabled: true, hits: 31809 },
];

const INITIAL_STACKS: ComposeStack[] = [
  {
    id: 'stack-edge-ingress',
    name: 'edge-ingress',
    rawYaml: TRANSPILER_PRESETS[1].content,
    networks: ['dmz_ingress', 'data_tier'],
    volumes: ['caddy_certs', 'pg_ledger_data'],
    serviceNames: ['caddy-edge-proxy', 'pg-ledger-db'],
    jailJids: [115, 112],
    createdAt: '2026-11-21 09:00:00 UTC',
    status: 'Active',
  },
];

const INITIAL_DAEMONS: HostDaemon[] = [
  { id: 'nginx', category: 'web', name: 'nginx', version: '1.26.1', status: 'active', summary: '12 vhosts · HTTP/3 QUIC · TLS 1.3', metricLeft: '12 vhosts', metricRight: 'TLS 1.3', portLabel: '80, 443', actions: ['reload', 'test'] },
  { id: 'caddy', category: 'web', name: 'caddy', version: '2.7.6', status: 'active', summary: 'Auto-TLS reverse proxy for Jails', metricLeft: 'ACME OK', metricRight: ':443', portLabel: '443', actions: ['reload'] },
  { id: 'apache24', category: 'web', name: 'apache24', version: '2.4.58', status: 'active', summary: '3 legacy internal PHP vhosts', metricLeft: '3 vhosts', metricRight: ':8081', portLabel: '8081', actions: ['graceful'] },
  { id: 'postgresql', category: 'database', name: 'PostgreSQL', version: '16.2', status: 'active', summary: '4 DBs (prod, staging, auth, logs)', metricLeft: '142 active conns', metricRight: 'Port 5432', tuningNote: 'ZFS recordsize=16k · shared_buffers=8GB', portLabel: '5432', actions: ['reload', 'restart'] },
  { id: 'mariadb', category: 'database', name: 'MariaDB', version: '10.11.7', status: 'active', summary: '8 buffer pools · InnoDB', metricLeft: '28 active conns', metricRight: 'Port 3306', tuningNote: 'innodb_doublewrite=0 (ZFS safe)', portLabel: '3306', actions: ['reload', 'restart'] },
  { id: 'postfix', category: 'protocol', name: 'Postfix + Dovecot + OpenDKIM', version: '3.9', status: 'active', summary: '8,421 msgs processed today · 0 in defer queue', metricLeft: 'SPF / DKIM Passing', metricRight: '25, 587, 993', portLabel: '25, 587, 993', actions: ['reload'] },
  { id: 'proftpd', category: 'protocol', name: 'ProFTPD & OpenSSH SFTP Chroot', version: '1.3.8', status: 'active', summary: 'Isolated to /zroot/data/ftproot', metricLeft: '4 Transfers', metricRight: '42 MB/s', portLabel: '22, 21', actions: ['restart'] },
];

const INITIAL_SYSLOGS: SyslogEntry[] = [
  { id: 'log-1', timestamp: '15:42:01.12', level: 'INFO', category: 'JAILS', message: 'kernel: [bastille] jail "web-api-node" (JID 101) VNET epair101b linked to bridge0 with mtu 1500' },
  { id: 'log-2', timestamp: '15:42:01.88', level: 'NOTICE', category: 'DAEMONS', message: 'nginx[84122]: 10.240.0.12 - "GET /health HTTP/2.0" 200 48 "DaemonDeck-Probe"' },
  { id: 'log-3', timestamp: '15:41:48.04', level: 'PF BLOCK', category: 'PF LOG', message: 'pf: rule 42/0(match): block in on igb0: 198.51.100.84.44192 > 192.0.2.1.22: Flags [S]' },
  { id: 'log-4', timestamp: '15:38:59.01', level: 'ZFS SCRUB', category: 'DAEMONS', message: 'zfs: pool \'zroot\' scrub finished with 0 errors. scrub time: 00:14:22, verified 4.2TB' },
];

const INITIAL_SESSIONS: TerminalSession[] = [
  { id: 'sess-1', user: 'root', group: 'wheel', tty: 'pts/0', fromIp: '10.0.4.12', command: 'tmux attach -t core', idle: '0s', tone: 'emerald' },
  { id: 'sess-2', user: 'deploy', group: 'ci-bot', tty: 'pts/1', fromIp: '10.0.4.88', command: 'bastille build api', idle: '4m', tone: 'cyan' },
];

export const PORTAINER_APP_CATALOG: CatalogApp[] = [
  {
    id: 'cat-postgres-zfs',
    title: 'PostgreSQL 16 (ZFS 16k Tuned)',
    category: 'Database',
    description:
      'Isolated PostgreSQL 16 VNET Jail with internal-only bridge, ZFS recordsize=16k dataset, and rc.d daemon(8) supervision.',
    mode: 'compose',
    defaultStackName: 'postgres-prod',
    originTag: 'postgres:16-alpine',
    source: `name: postgres-prod
services:
  postgres:
    image: postgres:16-alpine
    restart: always
    environment:
      POSTGRES_DB: appdb
      POSTGRES_USER: postgres
    volumes:
      - pg16_data:/var/lib/postgresql/data
    networks:
      - pg_internal
    deploy:
      resources:
        limits:
          cpus: "2.0"
          memory: 4G
networks:
  pg_internal:
    internal: true
volumes:
  pg16_data:`,
  },
  {
    id: 'cat-fintech-stack',
    title: 'Full-Stack Segmented App (API + Postgres + Redis)',
    category: 'Web & Proxy',
    description:
      'Multi-tier Docker Compose stack translated into public_edge NAT bridge + data_tier internal-only PF-isolated bridge.',
    mode: 'compose',
    defaultStackName: 'fintech-core',
    originTag: 'node:20 + pg16 + redis7',
    source: TRANSPILER_PRESETS[1].content,
  },
  {
    id: 'cat-nginx-proxy',
    title: 'Nginx HTTP/3 Reverse Proxy Jail',
    category: 'Web & Proxy',
    description:
      'Hardened Nginx VNET Jail with read-only config nullfs bind mount, PF port 80/443 rdr rules, and strict rctl bounds.',
    mode: 'compose',
    defaultStackName: 'nginx-edge',
    originTag: 'nginx:1.26-alpine',
    source: `name: nginx-edge
services:
  nginx-proxy:
    image: nginx:1.26-alpine
    restart: always
    read_only: true
    ports:
      - "8088:80/tcp"
      - "8444:443/tcp"
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - nginx_cache:/var/cache/nginx
    tmpfs:
      - /var/run
    networks:
      - edge_dmz
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 1G
networks:
  edge_dmz:
    driver: bridge
volumes:
  nginx_cache:`,
  },
  {
    id: 'cat-gitea-selfhost',
    title: 'Gitea Git Forge + Isolated SQL Store',
    category: 'DevOps',
    description:
      'Self-hosted Git server running in a FreeBSD VNET Jail with separate ZFS repository dataset and isolated backend DB.',
    mode: 'compose',
    defaultStackName: 'gitea-forge',
    originTag: 'gitea/gitea:1.22',
    source: `name: gitea-forge
services:
  gitea-web:
    image: gitea/gitea:1.22
    restart: always
    depends_on:
      - gitea-db
    ports:
      - "3005:3000/tcp"
      - "2222:22/tcp"
    volumes:
      - gitea_repos:/data
    networks:
      - git_public
      - git_db_net
    deploy:
      resources:
        limits:
          cpus: "2.0"
          memory: 2G
  gitea-db:
    image: postgres:16-alpine
    restart: always
    volumes:
      - gitea_pgdata:/var/lib/postgresql/data
    networks:
      - git_db_net
networks:
  git_public:
    driver: bridge
  git_db_net:
    internal: true
volumes:
  gitea_repos:
  gitea_pgdata:`,
  },
  {
    id: 'cat-observability',
    title: 'Prometheus + Grafana Monitoring Stack',
    category: 'Observability',
    description:
      'Isolated telemetry collector and dashboard pair with persistent ZFS TSDB volume and PF port forwarding.',
    mode: 'compose',
    defaultStackName: 'obs-stack',
    originTag: 'prom + grafana:10.4',
    source: `name: obs-stack
services:
  prometheus:
    image: prom/prometheus:v2.52
    restart: unless-stopped
    volumes:
      - prom_tsdb:/prometheus
    networks:
      - metrics_net
  grafana:
    image: grafana/grafana:10.4
    restart: unless-stopped
    depends_on:
      - prometheus
    ports:
      - "3030:3000/tcp"
    volumes:
      - grafana_state:/var/lib/grafana
    networks:
      - metrics_net
      - dashboard_pub
networks:
  dashboard_pub:
    driver: bridge
  metrics_net:
    internal: true
volumes:
  prom_tsdb:
  grafana_state:`,
  },
  {
    id: 'cat-wireguard-gw',
    title: 'WireGuard VNET Mesh Gateway',
    category: 'Networking',
    description:
      'Dedicated UDP 51820 VNET gateway jail bridging remote operators into private FreeBSD bridge subnets.',
    mode: 'compose',
    defaultStackName: 'wg-gateway',
    originTag: 'linuxserver/wireguard:latest',
    source: `name: wg-gateway
services:
  wireguard:
    image: alpine:3.19
    restart: always
    ports:
      - "51820:51820/udp"
    volumes:
      - wg_config:/etc/wireguard
    networks:
      - wg_transit
    command: ["/usr/local/bin/wg-quick", "up", "wg0"]
networks:
  wg_transit:
    driver: bridge
volumes:
  wg_config:`,
  },
];

const INITIAL_ENVIRONMENTS: EnvironmentNode[] = [
  {
    id: 'env-local-node01',
    name: 'bsd-prod-node01',
    hostname: 'bsd-prod-node01.datacenter.internal',
    endpointUrl: 'unix:///var/run/bastille-agent.sock',
    freebsdRelease: '14.1-RELEASE-p2',
    arch: 'amd64',
    zpool: 'zroot',
    cpuModel: 'AMD EPYC 7402P',
    cores: 8,
    ramTotalGb: 32,
    status: 'Online',
    liveExec: os.platform() === 'freebsd' && process.env.FREEBSD_LIVE_EXEC === 'true',
  },
  {
    id: 'env-edge-node02',
    name: 'bsd-edge-fra02',
    hostname: 'bsd-edge-fra02.datacenter.internal',
    endpointUrl: 'ssh://root@10.0.4.22:22/bastille',
    freebsdRelease: '14.2-RELEASE-p1',
    arch: 'amd64',
    zpool: 'ztank',
    cpuModel: 'AMD EPYC 9124P',
    cores: 16,
    ramTotalGb: 64,
    status: 'Online',
    liveExec: false,
  },
];

const INITIAL_TEMPLATES: BaseTemplate[] = [
  {
    id: 'tpl-141-base',
    name: '14.1-RELEASE-base',
    release: '14.1-RELEASE-p2',
    kind: 'freebsd-release',
    sizeMb: 318,
    packages: ['ca_root_nss', 'pkg', 'bash', 'curl'],
    createdAt: '2026-10-12 08:00:00 UTC',
  },
  {
    id: 'tpl-linuxulator-c7',
    name: 'linuxulator-c7',
    release: 'CentOS/Debian 64-bit Linux ABI',
    kind: 'linuxulator-abi',
    sizeMb: 542,
    packages: ['linux_base-rl9', 'linux-c7-devtools', 'ca_root_nss'],
    createdAt: '2026-10-18 11:24:00 UTC',
  },
  {
    id: 'tpl-node20-oci',
    name: 'oci/node20-alpine-bsd',
    release: '14.1-RELEASE-p2',
    kind: 'oci-dockerfile',
    sizeMb: 412,
    packages: ['node20', 'npm-node20', 'postgresql16-client'],
    createdAt: '2026-11-20 14:35:00 UTC',
    sourceDockerfile: TRANSPILER_PRESETS[0].content,
  },
];

function nowStamp(): string {
  const d = new Date();
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(Math.floor(d.getMilliseconds() / 10)).padStart(2, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

function isoUtc(): string {
  return new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export class DaemonDeckStore {
  private dataDir: string;
  private stateFile: string;
  private auditLogFile: string;
  private artifactsDir: string;
  private state: BackendState;
  private lastLiveSyncAt = 0;

  constructor(dataDir?: string) {
    this.dataDir = path.resolve(dataDir || process.env.DATA_DIR || './data');
    this.stateFile = path.join(this.dataDir, 'state.json');
    this.auditLogFile = path.join(this.dataDir, 'audit.log');
    this.artifactsDir = path.join(this.dataDir, 'freebsd-artifacts');
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.artifactsDir, { recursive: true, mode: 0o700 });

    this.state = this.loadOrSeed();
    if (this.state.liveFreeBsdHost) {
      syncLiveHostState(this.state);
      this.lastLiveSyncAt = Date.now();
    }
    this.materializeAllArtifacts();
    this.persist();
  }

  private loadOrSeed(): BackendState {
    if (fs.existsSync(this.stateFile)) {
      try {
        const raw = fs.readFileSync(this.stateFile, 'utf-8');
        const parsed = JSON.parse(raw) as BackendState;
        if (parsed && Array.isArray(parsed.jails) && Array.isArray(parsed.bridges)) {
          // Seamless backfill for newly introduced Zen BSD fields
          if (!Array.isArray(parsed.domains)) {
            parsed.domains = INITIAL_DOMAINS;
          }
          parsed.jails = parsed.jails.map((j) => {
            const firstPort = j.ports?.[0];
            const firstIp = j.vnet?.[0]?.ip || '127.0.0.1';
            const inferredMode: 'local' | 'vnet' | 'all' =
              j.bindMode ||
              (firstPort?.hostIp === '127.0.0.1'
                ? 'local'
                : firstPort
                  ? 'all'
                  : 'vnet');
            const inferredAddr =
              j.bindAddress ||
              (inferredMode === 'local'
                ? '127.0.0.1'
                : inferredMode === 'all'
                  ? '0.0.0.0'
                  : firstIp);
            return {
              ...j,
              bindMode: inferredMode,
              bindAddress: inferredAddr,
              portAuthEnabled: Boolean(j.portAuthEnabled),
              portAuthUser: j.portAuthUser,
              hddUsedGb: typeof j.hddUsedGb === 'number' ? j.hddUsedGb : 1.4,
              hddLimitGb: typeof j.hddLimitGb === 'number' ? j.hddLimitGb : 25,
              healthStatus: j.healthStatus || (j.state === 'Running' ? 'Healthy' : 'Unknown'),
            };
          });
          parsed.settings = hydrateHostSettings(parsed.settings);
          return parsed;
        }
      } catch {
        // Re-seed if corrupted
      }
    }

    const seededJails: JailRecord[] = INITIAL_JAILS.map((j) => ({
      ...j,
      logs: [
        `[${j.createdAt}] [rc.subr] Starting jailed supervisor /usr/local/etc/rc.d/${j.rcServiceName}`,
        `[${j.createdAt}] [daemon(8)] Supervised PID 1002 launched: ${j.cmd}`,
        `[${j.createdAt}] [vnet] Attached ${j.vnet[0]?.epairJail || 'epair0b'} (${j.vnet[0]?.ip || '10.240.0.10'}) -> ${j.vnet[0]?.bridge || 'bridge0'}`,
      ],
    }));

    return {
      activeEnvironmentId: INITIAL_ENVIRONMENTS[0].id,
      environments: INITIAL_ENVIRONMENTS,
      settings: hydrateHostSettings(createDefaultHostSettings()),
      jails: seededJails,
      domains: INITIAL_DOMAINS,
      stacks: INITIAL_STACKS,
      bridges: INITIAL_VNET_BRIDGES,
      datasets: INITIAL_ZFS_DATASETS,
      templates: INITIAL_TEMPLATES,
      pfRules: INITIAL_PF_RULES,
      daemons: INITIAL_DAEMONS,
      logs: INITIAL_SYSLOGS,
      sessions: INITIAL_SESSIONS,
      artifacts: [],
      liveFreeBsdHost:
        os.platform() === 'freebsd' && process.env.FREEBSD_LIVE_EXEC === 'true',
    };
  }

  private persist(): void {
    atomicWriteFileSync(this.stateFile, JSON.stringify(this.state, null, 2), 0o600);
  }

  public appendAuditEvent(actor: string, event: string): void {
    try {
      const safeActor = sanitizeSingleLine(actor || 'system', 64);
      const safeEvent = sanitizeSingleLine(event, 400);
      const line = `${new Date().toISOString()} actor=${safeActor} ${safeEvent}\n`;
      fs.appendFileSync(this.auditLogFile, line, { encoding: 'utf-8', mode: 0o600 });
    } catch {
      // Non-fatal in read-only environments
    }
  }

  private safeWriteArtifactTo(baseDir: string, relativePath: string, content: string, mode = 0o600): void {
    const cleanRel = relativePath.replace(/^\/+/, '');
    if (!cleanRel || cleanRel.includes('\0')) {
      throw new Error(`Invalid artifact path: ${relativePath}`);
    }
    const resolved = path.resolve(baseDir, cleanRel);
    if (!resolved.startsWith(baseDir + path.sep)) {
      throw new Error(`Invalid artifact path: ${relativePath}`);
    }
    fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
    fs.writeFileSync(resolved, content, { encoding: 'utf-8', mode });
    try {
      fs.chmodSync(resolved, mode);
    } catch {
      // Ignore chmod errors on virtual filesystems
    }
  }

  public readArtifact(relativePath: string): { relativePath: string; content: string } {
    const cleanRel = (relativePath || '').trim().replace(/^\/+/, '');
    if (!cleanRel || cleanRel.includes('\0')) {
      throw new Error('Access denied: invalid artifact path');
    }
    const resolved = path.resolve(this.artifactsDir, cleanRel);
    if (!resolved.startsWith(this.artifactsDir + path.sep)) {
      throw new Error('Access denied: path outside artifact directory');
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      throw new Error(`Artifact not found: ${cleanRel}`);
    }
    const realBase = fs.realpathSync(this.artifactsDir);
    const realTarget = fs.realpathSync(resolved);
    if (!realTarget.startsWith(realBase + path.sep)) {
      throw new Error('Access denied: symlink escape blocked');
    }
    return {
      relativePath: cleanRel,
      content: fs.readFileSync(realTarget, 'utf-8'),
    };
  }

  private buildNginxDomainConf(d: ProxyDomain): string {
    const safeSlug = d.domain.toLowerCase().replace(/[^a-z0-9.-]/g, '_');
    const lines: string[] = [
      `# /usr/local/etc/nginx/conf.d/${safeSlug}.conf`,
      `# Managed by DaemonDeck Nginx Proxy Manager — Upstream Jail: ${d.targetJailName}`,
      `server {`,
      `    listen 80;`,
      `    server_name ${d.domain};`,
    ];
    if (d.ssl && d.forceHttps) {
      lines.push(`    return 301 https://$host$request_uri;`, `}`, ``, `server {`);
      lines.push(`    listen 443 ssl${d.http2 ? ' http2' : ''};`);
      lines.push(`    server_name ${d.domain};`);
      lines.push(`    ssl_certificate     /usr/local/etc/ssl/acme/${safeSlug}/fullchain.pem;`);
      lines.push(`    ssl_certificate_key /usr/local/etc/ssl/acme/${safeSlug}/privkey.pem;`);
      lines.push(`    ssl_protocols       TLSv1.2 TLSv1.3;`);
    } else if (d.ssl) {
      lines.push(`    listen 443 ssl${d.http2 ? ' http2' : ''};`);
      lines.push(`    ssl_certificate     /usr/local/etc/ssl/acme/${safeSlug}/fullchain.pem;`);
      lines.push(`    ssl_certificate_key /usr/local/etc/ssl/acme/${safeSlug}/privkey.pem;`);
    }
    if (d.basicAuthEnabled) {
      lines.push(`    auth_basic           "Protected FreeBSD Service (${d.domain})";`);
      lines.push(`    auth_basic_user_file /usr/local/etc/nginx/htpasswd/${safeSlug}.htpasswd;`);
    }
    lines.push(
      `    location / {`,
      `        proxy_pass http://${d.upstreamIp}:${d.upstreamPort};`,
      `        proxy_http_version 1.1;`,
      `        proxy_set_header Host $host;`,
      `        proxy_set_header X-Real-IP $remote_addr;`,
      `        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`,
      `        proxy_set_header X-Forwarded-Proto $scheme;`
    );
    if (d.websockets) {
      lines.push(
        `        proxy_set_header Upgrade $http_upgrade;`,
        `        proxy_set_header Connection "upgrade";`
      );
    }
    lines.push(`    }`, `}`);
    return lines.join('\n') + '\n';
  }

  private buildJailPortAuthConf(jail: JailRecord): string {
    const safeName = sanitizeJailId(jail.name);
    const rawListenIp = jail.bindMode === 'local' ? '127.0.0.1' : jail.bindAddress || '0.0.0.0';
    const listenIp = isValidIpv4(rawListenIp) ? rawListenIp : '127.0.0.1';
    const hostPort = isValidPort(Number(jail.ports[0]?.hostPort)) ? Number(jail.ports[0]?.hostPort) : 8080;
    const jailPort = isValidPort(Number(jail.ports[0]?.jailPort)) ? Number(jail.ports[0]?.jailPort) : hostPort;
    const rawUpstreamIp = jail.vnet[0]?.ip || '10.240.0.10';
    const upstreamIp = isValidIpv4(rawUpstreamIp) ? rawUpstreamIp : '10.240.0.10';
    const safeLabel = sanitizeSingleLine(jail.name, 64).replace(/"/g, '');
    return [
      `# /usr/local/etc/nginx/conf.d/jail-guard-${safeName}.conf`,
      `# Password-protected bind guard for jailed system "${safeLabel}"`,
      `server {`,
      `    listen ${listenIp}:${hostPort};`,
      `    server_name _;`,
      `    auth_basic "Jailed Port Access (${safeLabel})";`,
      `    auth_basic_user_file /usr/local/etc/nginx/htpasswd/jail-${safeName}.htpasswd;`,
      `    location / {`,
      `        proxy_pass http://${upstreamIp}:${jailPort};`,
      `        proxy_http_version 1.1;`,
      `        proxy_set_header Host $host;`,
      `        proxy_set_header X-Real-IP $remote_addr;`,
      `    }`,
      `}`,
      ``,
    ].join('\n');
  }

  public materializeAllArtifacts(): void {
    // Stage into a fresh sibling directory first, then swap cleanly so concurrent readers
    // never observe a deleted or half-written artifacts directory (TOCTOU race fix).
    const stagingDir = `${this.artifactsDir}.staging.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
    const prevBackupDir = `${this.artifactsDir}.prev.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });

    const files: ArtifactFileEntry[] = [];

    try {
      for (const jail of this.state.jails) {
        const safeName = sanitizeJailId(jail.name);
        const safeRcName = sanitizeJailId(jail.rcServiceName || `${safeName}_svc`);
        const jailConfPath = `etc/jail.conf.d/${safeName}.conf`;
        const rcPath = `usr/local/etc/rc.d/${safeRcName}`;
        const fstabPath = `etc/fstab.${safeName}`;

        this.safeWriteArtifactTo(stagingDir, jailConfPath, jail.jailConf + '\n', 0o600);
        this.safeWriteArtifactTo(stagingDir, rcPath, jail.rcScript + '\n', 0o600);
        this.safeWriteArtifactTo(stagingDir, fstabPath, jail.fstabConf + '\n', 0o600);

        files.push(
          {
            relativePath: jailConfPath,
            sizeBytes: Buffer.byteLength(jail.jailConf + '\n'),
            category: 'jail.conf',
          },
          {
            relativePath: rcPath,
            sizeBytes: Buffer.byteLength(jail.rcScript + '\n'),
            category: 'rc.d',
          },
          {
            relativePath: fstabPath,
            sizeBytes: Buffer.byteLength(jail.fstabConf + '\n'),
            category: 'fstab',
          }
        );

        const envContent = buildServiceEnvFile(jail.env || {});
        if (envContent) {
          const envPath = `usr/local/etc/daemondeck/env/${safeRcName}.env`;
          this.safeWriteArtifactTo(stagingDir, envPath, envContent + '\n', 0o600);
          files.push({
            relativePath: envPath,
            sizeBytes: Buffer.byteLength(envContent + '\n'),
            category: 'settings',
          });
        }

        if (jail.portAuthEnabled) {
          const guardPath = `usr/local/etc/nginx/conf.d/jail-guard-${safeName}.conf`;
          const guardConf = this.buildJailPortAuthConf(jail);
          this.safeWriteArtifactTo(stagingDir, guardPath, guardConf, 0o600);
          files.push({
            relativePath: guardPath,
            sizeBytes: Buffer.byteLength(guardConf),
            category: 'nginx',
          });
        }
      }

      for (const d of (this.state.domains || []).filter((x) => x.enabled)) {
        if (!isValidDomainName(d.domain)) continue;
        const safeSlug = d.domain.toLowerCase().replace(/[^a-z0-9.-]/g, '_');
        const vhostPath = `usr/local/etc/nginx/conf.d/${safeSlug}.conf`;
        const vhostConf = this.buildNginxDomainConf(d);
        this.safeWriteArtifactTo(stagingDir, vhostPath, vhostConf);
        files.push({
          relativePath: vhostPath,
          sizeBytes: Buffer.byteLength(vhostConf),
          category: 'nginx',
        });
      }

      const pfText = this.buildMasterPfConf();
      this.safeWriteArtifactTo(stagingDir, 'etc/pf.conf', pfText);
      files.push({
        relativePath: 'etc/pf.conf',
        sizeBytes: Buffer.byteLength(pfText),
        category: 'pf.conf',
      });

      const bootstrapText = this.buildMasterBootstrapScript();
      this.safeWriteArtifactTo(stagingDir, 'bootstrap_freebsd_host.sh', bootstrapText);
      files.push({
        relativePath: 'bootstrap_freebsd_host.sh',
        sizeBytes: Buffer.byteLength(bootstrapText),
        category: 'bootstrap',
      });

      // Platform Settings FreeBSD Config Artifacts
      const newsyslogText = generateNewsyslogConf(this.state.settings.logRotation);
      this.safeWriteArtifactTo(stagingDir, 'etc/newsyslog.conf.d/daemondeck.conf', newsyslogText);
      files.push({
        relativePath: 'etc/newsyslog.conf.d/daemondeck.conf',
        sizeBytes: Buffer.byteLength(newsyslogText),
        category: 'settings',
      });

      const { freebsdPkgConf, alpineApkList } = generatePkgReposConf(this.state.settings.pkgRepos);
      this.safeWriteArtifactTo(stagingDir, 'usr/local/etc/pkg/repos/daemondeck.conf', freebsdPkgConf);
      files.push({
        relativePath: 'usr/local/etc/pkg/repos/daemondeck.conf',
        sizeBytes: Buffer.byteLength(freebsdPkgConf),
        category: 'settings',
      });
      this.safeWriteArtifactTo(stagingDir, 'usr/local/etc/daemondeck/apk-repositories', alpineApkList);
      files.push({
        relativePath: 'usr/local/etc/daemondeck/apk-repositories',
        sizeBytes: Buffer.byteLength(alpineApkList),
        category: 'settings',
      });

      const servicesInstallText = generateServicesInstallScript(
        this.state.settings.activeProxyEngine,
        this.state.settings.bsdServices,
        this.state.settings.customInstalls
      );
      this.safeWriteArtifactTo(stagingDir, 'usr/local/etc/daemondeck/services-install.sh', servicesInstallText);
      files.push({
        relativePath: 'usr/local/etc/daemondeck/services-install.sh',
        sizeBytes: Buffer.byteLength(servicesInstallText),
        category: 'settings',
      });

      const backupPolicyText = generateBackupPolicyConf(
        this.state.settings.backups,
        this.state.settings.zpool
      );
      this.safeWriteArtifactTo(stagingDir, 'usr/local/etc/daemondeck/backup-policy.conf', backupPolicyText);
      files.push({
        relativePath: 'usr/local/etc/daemondeck/backup-policy.conf',
        sizeBytes: Buffer.byteLength(backupPolicyText),
        category: 'settings',
      });

      const acmeScriptText = generateAcmeIssueScript(
        this.state.settings.ssl,
        this.state.settings.activeProxyEngine
      );
      this.safeWriteArtifactTo(stagingDir, 'usr/local/etc/daemondeck/acme-ssl.sh', acmeScriptText);
      files.push({
        relativePath: 'usr/local/etc/daemondeck/acme-ssl.sh',
        sizeBytes: Buffer.byteLength(acmeScriptText),
        category: 'settings',
      });

      const activeEngine = this.state.settings.activeProxyEngine;
      const engineSslPath = `usr/local/etc/daemondeck/ssl-${activeEngine}.conf`;
      const engineSslText = generateEngineSslConfig(activeEngine, this.state.settings.ssl);
      this.safeWriteArtifactTo(stagingDir, engineSslPath, engineSslText);
      files.push({
        relativePath: engineSslPath,
        sizeBytes: Buffer.byteLength(engineSslText),
        category: 'settings',
      });

      const dockerCfgText = generateDockerRegistryConfig(this.state.settings.docker);
      this.safeWriteArtifactTo(
        stagingDir,
        'usr/local/etc/daemondeck/docker-registry.conf',
        dockerCfgText
      );
      files.push({
        relativePath: 'usr/local/etc/daemondeck/docker-registry.conf',
        sizeBytes: Buffer.byteLength(dockerCfgText),
        category: 'settings',
      });

      const watchdogText = generateOrchestratorWatchdogScript(
        this.state.settings.orchestration,
        this.state.jails,
        this.state.domains,
        this.state.settings.activeProxyEngine
      );
      this.safeWriteArtifactTo(
        stagingDir,
        'usr/local/etc/daemondeck/autoscale-watchdog.sh',
        watchdogText
      );
      files.push({
        relativePath: 'usr/local/etc/daemondeck/autoscale-watchdog.sh',
        sizeBytes: Buffer.byteLength(watchdogText),
        category: 'settings',
      });

      // Atomic directory swap
      if (fs.existsSync(this.artifactsDir)) {
        fs.renameSync(this.artifactsDir, prevBackupDir);
      }
      fs.renameSync(stagingDir, this.artifactsDir);
      if (fs.existsSync(prevBackupDir)) {
        fs.rmSync(prevBackupDir, { recursive: true, force: true });
      }
    } catch (err) {
      if (fs.existsSync(stagingDir)) {
        fs.rmSync(stagingDir, { recursive: true, force: true });
      }
      if (!fs.existsSync(this.artifactsDir) && fs.existsSync(prevBackupDir)) {
        fs.renameSync(prevBackupDir, this.artifactsDir);
      }
      throw err;
    }

    this.state.artifacts = files;
  }

  public buildMasterPfConf(): string {
    const enabledRules = [...this.state.pfRules]
      .filter((x) => x.enabled)
      .sort((a, b) => a.order - b.order);

    const natRules = enabledRules.filter((r) => r.action === 'nat');
    const rdrRules = enabledRules.filter((r) => r.action === 'rdr pass');
    const filterRules = enabledRules.filter((r) => r.action !== 'nat' && r.action !== 'rdr pass');

    const lines = [
      '# /etc/pf.conf — Generated by DaemonDeck Backend Control Plane',
      '# Section order complies strictly with pfctl(8): Options -> Scrub -> Translation (nat/rdr) -> Filtering',
      'ext_if = "lagg0"',
      'set skip on lo0',
      'scrub in all',
      '',
      '# --- 1. Translation (NAT & Port Redirects) ---',
    ];
    for (const r of natRules) {
      if (!isValidIfaceName(r.iface) || !isValidPfAddr(r.src) || !isValidPfAddr(r.dst)) continue;
      const targetIface = r.iface === 'lagg0' ? '$ext_if' : r.iface;
      const comment = sanitizeSingleLine(r.comment, 160);
      lines.push(`nat on ${targetIface} from ${r.src} to ${r.dst} -> (${targetIface}) # ${comment}`);
    }
    for (const r of rdrRules) {
      if (
        !isValidIfaceName(r.iface) ||
        !isValidPfProto(r.proto) ||
        !isValidPfAddr(r.dst) ||
        !isValidPfPort(r.port)
      ) {
        continue;
      }
      const [hp, jp] = r.port.split('->').map((s) => s.trim());
      const targetIface = r.iface === 'lagg0' ? '$ext_if' : r.iface;
      const comment = sanitizeSingleLine(r.comment, 160);
      lines.push(
        `rdr pass on ${targetIface} proto ${r.proto} to (${targetIface}) port ${hp || r.port} -> ${r.dst} port ${jp || hp || r.port} # ${comment}`
      );
    }

    lines.push('', '# --- 2. Packet Filtering (VNET Isolation & Policy) ---');
    for (const r of filterRules) {
      if (
        !isValidPfAction(r.action) ||
        !isValidPfDirection(r.direction) ||
        !isValidIfaceName(r.iface) ||
        !isValidPfProto(r.proto) ||
        !isValidPfAddr(r.src) ||
        !isValidPfAddr(r.dst) ||
        !isValidPfPort(r.port)
      ) {
        continue;
      }
      const portPart = r.port && r.port !== '*' ? ` port ${r.port}` : '';
      const comment = sanitizeSingleLine(r.comment, 160);
      lines.push(
        `${r.action} ${r.direction} quick on ${r.iface} proto ${r.proto} from ${r.src} to ${r.dst}${portPart} # ${comment}`
      );
    }
    return lines.join('\n') + '\n';
  }

  public buildMasterBootstrapScript(): string {
    const lines = [
      '#!/bin/sh',
      '# DaemonDeck Complete FreeBSD Host Provisioning Bundle',
      '# Applies ZFS datasets, VNET bridges, IP forwarding, jail.conf.d, rc.d daemon(8) scripts, fstab nullfs mounts, and pf.conf',
      'set -eu',
      '',
      '# 0. Enable IPv4 forwarding for VNET bridge routing',
      'sysrc gateway_enable="YES"',
      'sysctl -q net.inet.ip.forwarding=1',
      '',
      '# 1. Create isolated ZFS datasets',
    ];
    const allowedComp = new Set(['lz4', 'zstd', 'off']);
    const allowedRec = new Set(['4k', '8k', '16k', '32k', '64k', '128k', '256k', '512k', '1M']);
    for (const ds of this.state.datasets) {
      if (!isValidZfsDatasetName(ds.name)) continue;
      const comp = allowedComp.has(ds.compression) ? ds.compression : 'lz4';
      const rec = allowedRec.has(ds.recordsize) ? ds.recordsize : '128k';
      const quota = Math.max(1, Math.min(100000, Math.round(Number(ds.quotaGb) || 50)));
      lines.push(
        `zfs list "${ds.name}" >/dev/null 2>&1 || zfs create -p -o compression=${comp} -o recordsize=${rec} -o quota=${quota}G "${ds.name}"`
      );
    }
    lines.push('', '# 2. Create VNET Bridges');
    for (const b of this.state.bridges) {
      if (!isValidIfaceName(b.bridgeIface) || !isValidIpv4(b.gateway) || !isValidCidr(b.subnet)) continue;
      const mask = parseCidrMask(b.subnet);
      const mtu = Math.max(576, Math.min(9000, Math.round(Number(b.mtu) || 1500)));
      const safeName = shellDoubleQuoteEscape(sanitizeJailId(b.name));
      lines.push(
        `ifconfig ${b.bridgeIface} >/dev/null 2>&1 || ifconfig ${b.bridgeIface} create inet ${b.gateway}/${mask} mtu ${mtu} description "${safeName}" up`
      );
    }
    lines.push('', '# 3. Reload PF isolation ruleset');
    lines.push('pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf');
    lines.push('', '# 4. Start VNET Jails & rc.d services');
    for (const j of this.state.jails.filter((x) => x.state === 'Running')) {
      const safe = sanitizeJailId(j.name);
      const safeRc = sanitizeJailId(j.rcServiceName || `${safe}_svc`);
      lines.push(`service jail onestart ${safe}`);
      lines.push(`sysrc -j ${safe} ${safeRc}_enable="YES"`);
      lines.push(`service -j ${safe} ${safeRc} start`);
    }
    return lines.join('\n') + '\n';
  }

  public addLog(
    level: SyslogEntry['level'],
    category: SyslogEntry['category'],
    message: string
  ): void {
    const safeMsg = sanitizeSingleLine(message, 500);
    this.state.logs.unshift({
      id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: nowStamp(),
      level,
      category,
      message: safeMsg,
    });
    if (this.state.logs.length > 250) {
      this.state.logs = this.state.logs.slice(0, 250);
    }
    if (level === 'PF BLOCK' || level === 'JAIL' || category === 'PF LOG') {
      this.appendAuditEvent(category, `[${level}] ${safeMsg}`);
    }
  }

  public getState(): BackendState {
    if (this.state.liveFreeBsdHost && Date.now() - this.lastLiveSyncAt > 2000) {
      syncLiveHostState(this.state);
      this.lastLiveSyncAt = Date.now();
    }
    annotateEnvStatus(this.state.settings);
    return this.state;
  }

  public transpile(mode: TranspilerMode, source: string, stackName?: string): TranspileResult {
    const maxJid = this.state.jails.reduce((m, j) => Math.max(m, j.jid), 120);
    const nextIp = 40 + (this.state.jails.length % 180);
    const maxBridgeIdx = this.state.bridges.reduce((m, b) => {
      const num = parseInt(b.bridgeIface.replace(/^bridge/, ''), 10);
      return Number.isFinite(num) ? Math.max(m, num) : m;
    }, 1);
    const nextBridge = Math.max(10, maxBridgeIdx + 1);
    const nextEpair = maxJid + 100;
    const usedIps = [
      ...this.state.jails.flatMap((j) => j.vnet.map((v) => v.ip)),
      ...this.state.bridges.map((b) => b.gateway),
    ];

    if (mode === 'dockerfile') {
      return transpileDockerfile(source, {
        defaultJailName: stackName,
        zpool: this.state.settings.zpool,
        baseRelease: this.state.settings.baseRelease,
        startIpOctet: nextIp,
        startBridgeIndex: 0,
        startEpairIndex: nextEpair,
        existingBridges: this.state.bridges,
        usedIps,
      });
    }
    if (mode === 'dockerfile-yaml') {
      return transpileDockerfileYaml(source, {
        stackName,
        zpool: this.state.settings.zpool,
        baseRelease: this.state.settings.baseRelease,
        startIpOctet: nextIp,
        startBridgeIndex: nextBridge,
        startEpairIndex: nextEpair,
        existingBridges: this.state.bridges,
        usedIps,
      });
    }
    return transpileComposeYaml(source, {
      stackName,
      zpool: this.state.settings.zpool,
      baseRelease: this.state.settings.baseRelease,
      startIpOctet: nextIp,
      startBridgeIndex: nextBridge,
      startEpairIndex: nextEpair,
      existingBridges: this.state.bridges,
      usedIps,
    });
  }

  public deployFromOci(payload: {
    mode: TranspilerMode;
    source: string;
    stackName?: string;
    sourceType?: 'dockerfile' | 'compose' | 'dockerfile-yaml' | 'catalog';
    bindMode?: 'local' | 'vnet' | 'all';
    bindAddress?: string;
    hostPort?: number;
    portAuthEnabled?: boolean;
    portAuthUser?: string;
    portAuthPassword?: string;
  }): { ok: boolean; errors?: string[]; jails?: JailRecord[]; stack?: ComposeStack } {
    if (payload.bindAddress?.trim() && !isValidIpv4(payload.bindAddress.trim())) {
      return { ok: false, errors: ['Invalid bindAddress: must be a valid IPv4 address (e.g. 127.0.0.1 or 0.0.0.0).'] };
    }
    if (payload.hostPort !== undefined && !isValidPort(Number(payload.hostPort))) {
      return { ok: false, errors: ['Invalid hostPort: must be an integer between 1 and 65535.'] };
    }
    if (payload.portAuthEnabled && payload.portAuthUser?.trim() && !isValidAuthUser(payload.portAuthUser.trim())) {
      return { ok: false, errors: ['Invalid portAuthUser: use 1–64 alphanumeric/._- characters.'] };
    }

    const res = this.transpile(payload.mode, payload.source, payload.stackName);
    if (!res.ok || res.services.length === 0) {
      return { ok: false, errors: res.errors };
    }

    const maxJid = this.state.jails.reduce((m, j) => Math.max(m, j.jid), 115);
    const existingNames = new Set(this.state.jails.map((j) => j.name));
    const createdJails: JailRecord[] = [];
    let nextRuleOrder = this.state.pfRules.reduce((m, r) => Math.max(m, r.order), 42) + 2;

    res.services.forEach((svc, idx) => {
      const jid = maxJid + (idx + 1) * 2;
      const uniqueName = existingNames.has(svc.serviceName)
        ? `${svc.serviceName}-${jid}`
        : svc.serviceName;
      existingNames.add(uniqueName);
      const createdAt = isoUtc();

      const primaryNet = svc.networks.find((n) => !n.internalOnly) || svc.networks[0];
      const effectiveBindMode: 'local' | 'vnet' | 'all' =
        payload.bindMode ||
        (svc.ports[0]?.hostIp === '127.0.0.1'
          ? 'local'
          : svc.ports.length > 0
            ? 'all'
            : 'vnet');
      const effectiveBindAddress =
        payload.bindAddress?.trim() ||
        (effectiveBindMode === 'local'
          ? '127.0.0.1'
          : effectiveBindMode === 'all'
            ? '0.0.0.0'
            : primaryNet?.ip || '10.240.0.40');

      const effectivePorts = svc.ports.map((p, pIdx) => ({
        ...p,
        hostPort: idx === 0 && pIdx === 0 && payload.hostPort ? Number(payload.hostPort) : p.hostPort,
        hostIp: effectiveBindMode === 'local' ? '127.0.0.1' : effectiveBindAddress,
      }));
      if (effectivePorts.length === 0 && idx === 0 && payload.hostPort && isValidPort(Number(payload.hostPort))) {
        effectivePorts.push({
          hostIp: effectiveBindMode === 'local' ? '127.0.0.1' : effectiveBindAddress,
          hostPort: Number(payload.hostPort),
          jailPort: Number(payload.hostPort),
          protocol: 'tcp',
        });
      }

      const authEnabled = Boolean(payload.portAuthEnabled) && idx === 0;
      const authUser = authEnabled ? payload.portAuthUser?.trim() || 'admin' : undefined;
      // Salted scrypt confirmation prefix only; never store raw plaintext password in state.json
      const authDigestPrefix =
        authEnabled && payload.portAuthPassword
          ? crypto.scryptSync(payload.portAuthPassword, `${authUser}:${uniqueName}`, 16).toString('hex').slice(0, 10)
          : undefined;

      const jail: JailRecord = {
        jid,
        name: uniqueName,
        hostname: `${uniqueName}.datacenter.internal`,
        state: 'Running',
        originImage: svc.originImage,
        sourceType: payload.sourceType || payload.mode,
        stackName:
          payload.mode === 'compose' || payload.mode === 'dockerfile-yaml' ? res.stackName : undefined,
        cpuPct: Number((4.2 + (idx % 4) * 2.7).toFixed(1)),
        cpuLimitPct: svc.cpuLimitPct,
        memUsedMb: Math.min(svc.memLimitMb, 320 + idx * 180),
        memLimitMb: svc.memLimitMb,
        baseTemplate:
          svc.linuxulator && this.state.settings.linuxulatorEnabled
            ? 'linuxulator-c7'
            : this.state.settings.baseRelease,
        linuxulator: svc.linuxulator && this.state.settings.linuxulatorEnabled,
        readOnlyRoot: svc.readOnlyRoot,
        restartPolicy: svc.restartPolicy,
        user: svc.user,
        workdir: svc.workdir,
        cmd: svc.cmd,
        env: svc.env,
        vnet: svc.networks,
        volumes: svc.volumes,
        ports: effectivePorts,
        bindMode: effectiveBindMode,
        bindAddress: effectiveBindAddress,
        portAuthEnabled: authEnabled,
        portAuthUser: authUser,
        rcServiceName: svc.rcServiceName,
        rcScript: svc.rcScript,
        jailConf: svc.jailConf,
        fstabConf: svc.fstabConf,
        pfRules: svc.pfRules,
        zfsDataset: `${this.state.settings.zpool}/jails/${uniqueName}`,
        snapshots: [
          {
            id: `snap-${jid}-init`,
            name: `${this.state.settings.zpool}/jails/${uniqueName}@initial-provision`,
            dataset: `${this.state.settings.zpool}/jails/${uniqueName}`,
            createdAt,
            sizeMb: 28,
          },
        ],
        logs: [
          `[${createdAt}] [bastille] Provisioned ZFS dataset ${this.state.settings.zpool}/jails/${uniqueName}`,
          `[${createdAt}] [vnet] Bound ${svc.networks.map((n) => `${n.ip} (${n.epairJail} -> ${n.bridge})`).join(', ')} (bind=${effectiveBindMode}:${effectiveBindAddress})`,
          `[${createdAt}] [rc.subr] Installed /usr/local/etc/rc.d/${svc.rcServiceName} (daemon -f -r)`,
          ...(authEnabled
            ? [
                `[${createdAt}] [nginx-guard] Enabled HTTP Basic Auth on bound port (user=${authUser}${authDigestPrefix ? `, sha256=${authDigestPrefix}…` : ''})`,
              ]
            : []),
          `[${createdAt}] [daemon(8)] Running: ${svc.cmd}`,
        ],
        createdAt,
      };
      createdJails.push(jail);

      for (const port of effectivePorts) {
        if (!primaryNet || effectiveBindMode === 'vnet') continue;
        this.state.pfRules.push({
          id: `pf-${Date.now()}-${jid}-${port.hostPort}`,
          order: nextRuleOrder++,
          action: 'rdr pass',
          direction: 'rdr',
          iface: port.hostIp === '127.0.0.1' ? 'lo0' : 'lagg0',
          proto: port.protocol,
          src: 'any',
          dst: primaryNet.ip,
          port: `${port.hostPort} -> ${port.jailPort}`,
          comment: `${uniqueName} (${svc.originImage}) port forward`,
          enabled: true,
          hits: 0,
        });
      }
    });

    // Add VNET bridges + automatic Docker-like NAT, internal egress block, and cross-bridge PF isolation
    const existingBridges = new Set(this.state.bridges.map((b) => b.bridgeIface));
    const newlyAddedBridges: VnetBridge[] = [];
    for (const b of res.networks) {
      if (!existingBridges.has(b.bridgeIface)) {
        this.state.bridges.push(b);
        existingBridges.add(b.bridgeIface);
        newlyAddedBridges.push(b);
        if (b.internalOnly) {
          this.state.pfRules.push({
            id: `pf-int-${Date.now()}-${b.bridgeIface}`,
            order: nextRuleOrder++,
            action: 'block',
            direction: 'out',
            iface: b.bridgeIface,
            proto: 'all',
            src: b.subnet,
            dst: `! ${b.subnet}`,
            port: '*',
            comment: `Internal-only VNET isolation for "${b.name}"`,
            enabled: true,
            hits: 0,
          });
        } else {
          const hasNat = this.state.pfRules.some(
            (r) => r.action === 'nat' && r.src === b.subnet
          );
          if (!hasNat) {
            this.state.pfRules.push({
              id: `pf-nat-${Date.now()}-${b.bridgeIface}`,
              order: Math.max(1, Math.min(9, nextRuleOrder++)),
              action: 'nat',
              direction: 'nat',
              iface: 'lagg0',
              proto: 'all',
              src: b.subnet,
              dst: 'any',
              port: '*',
              comment: `Outbound NAT for VNET bridge "${b.name}" (${b.bridgeIface})`,
              enabled: true,
              hits: 0,
            });
          }
        }
      }
    }

    // Automatically isolate multiple newly created bridges from each other (matches Docker bridge isolation)
    if (newlyAddedBridges.length > 1) {
      for (let i = 0; i < newlyAddedBridges.length; i++) {
        for (let k = i + 1; k < newlyAddedBridges.length; k++) {
          const a = newlyAddedBridges[i];
          const b = newlyAddedBridges[k];
          this.state.pfRules.push({
            id: `pf-iso-${Date.now()}-${a.bridgeIface}-${b.bridgeIface}`,
            order: nextRuleOrder++,
            action: 'block',
            direction: 'in',
            iface: a.bridgeIface,
            proto: 'all',
            src: a.subnet,
            dst: b.subnet,
            port: '*',
            comment: `Zero-trust isolation: block ${a.name} -> ${b.name}`,
            enabled: true,
            hits: 0,
          });
          this.state.pfRules.push({
            id: `pf-iso-${Date.now()}-${b.bridgeIface}-${a.bridgeIface}`,
            order: nextRuleOrder++,
            action: 'block',
            direction: 'in',
            iface: b.bridgeIface,
            proto: 'all',
            src: b.subnet,
            dst: a.subnet,
            port: '*',
            comment: `Zero-trust isolation: block ${b.name} -> ${a.name}`,
            enabled: true,
            hits: 0,
          });
        }
      }
    }

    // Add ZFS datasets
    const existingDs = new Set(this.state.datasets.map((d) => d.name));
    for (const ds of res.datasets) {
      if (!existingDs.has(ds.name)) {
        this.state.datasets.push(ds);
        existingDs.add(ds.name);
      }
    }

    this.state.jails = [...createdJails, ...this.state.jails];

    let createdStack: ComposeStack | undefined;
    if (payload.mode === 'compose' || payload.mode === 'dockerfile-yaml') {
      const stackLabel = payload.mode === 'dockerfile-yaml' ? 'docker-file.yaml' : 'Compose';
      createdStack = {
        id: `stack-${Date.now()}`,
        name: res.stackName,
        sourceFormat: payload.mode,
        rawYaml: payload.source,
        networks: res.networks.map((n) => n.name),
        volumes: res.datasets
          .filter((d) => d.name.includes('/volumes/'))
          .map((d) => d.name.split('/').pop() || d.name),
        serviceNames: createdJails.map((j) => j.name),
        jailJids: createdJails.map((j) => j.jid),
        createdAt: isoUtc(),
        status: 'Active',
      };
      this.state.stacks.unshift(createdStack);
      this.addLog(
        'JAIL',
        'JAILS',
        `bastille: created & launched ${stackLabel} stack "${createdStack.name}" (${createdJails.length} jails, ${res.networks.length} VNET bridges, ${res.datasets.length} ZFS datasets)`
      );
    } else {
      const j = createdJails[0];
      this.addLog(
        'JAIL',
        'JAILS',
        `kernel: [bastille] spawned jail "${j.name}" (JID ${j.jid}) on ${j.vnet[0]?.bridge} (${j.vnet[0]?.ip})`
      );
    }

    this.materializeAllArtifacts();
    if (this.state.liveFreeBsdHost) {
      const masterPf = this.buildMasterPfConf();
      const liveErrors: string[] = [];
      for (const j of createdJails) {
        const prov = provisionJailLive({
          jail: j,
          bridges: this.state.bridges,
          datasets: this.state.datasets,
          masterPfConf: masterPf,
          envFileContent: buildServiceEnvFile(j.env || {}),
        });
        if (!prov.ok) {
          j.state = 'Stopped';
          j.logs.push(`[${isoUtc()}] [ERROR] Live FreeBSD provision failed: ${prov.error}`);
          liveErrors.push(`${j.name}: ${prov.error}`);
        } else {
          for (const d of prov.details) j.logs.push(`[${isoUtc()}] [live] ${d}`);
        }
      }
      if (liveErrors.length > 0) {
        this.persist();
        return { ok: false, errors: liveErrors, jails: createdJails, stack: createdStack };
      }
      syncLiveHostState(this.state);
      this.lastLiveSyncAt = Date.now();
    }
    this.persist();
    return { ok: true, jails: createdJails, stack: createdStack };
  }

  public createCustomJail(input: {
    name: string;
    originImage?: string;
    baseTemplate?: string;
    bridgeIface?: string;
    cpuLimitPct?: number;
    memLimitMb?: number;
    hddLimitGb?: number;
    replicaOf?: string;
    cmd?: string;
    ports?: string;
    volumes?: string;
    envText?: string;
    restartPolicy?: 'always' | 'unless-stopped' | 'on-failure' | 'no';
    readOnlyRoot?: boolean;
    bindMode?: 'local' | 'vnet' | 'all';
    bindAddress?: string;
    portAuthEnabled?: boolean;
    portAuthUser?: string;
    portAuthPassword?: string;
  }): { ok: boolean; error?: string; jail?: JailRecord } {
    const cleanName = sanitizeHostname(input.name || '');
    if (!input.name || cleanName.length < 2) {
      return { ok: false, error: 'Container/Jail name must be at least 2 characters.' };
    }
    if (this.state.jails.some((j) => j.name === cleanName)) {
      return { ok: false, error: `A jail named "${cleanName}" already exists.` };
    }

    const bridge =
      this.state.bridges.find((b) => b.bridgeIface === input.bridgeIface) ||
      this.state.bridges[0];
    const maxJid = this.state.jails.reduce((m, j) => Math.max(m, j.jid), 115);
    const jid = maxJid + 2;
    const prefix = bridge.subnet.split('.').slice(0, 3).join('.');
    const ip = `${prefix}.${40 + (jid % 180)}`;
    const safeId = sanitizeJailId(cleanName);
    const zpool = this.state.settings.zpool;
    const cmd = input.cmd?.trim() || '/bin/sh /etc/rc';
    const cpuLimitPct = Math.max(25, Number(input.cpuLimitPct) || 200);
    const memLimitMb = Math.max(128, Number(input.memLimitMb) || 2048);
    const hddLimitGb = Math.max(1, Math.min(2000, Math.round(Number(input.hddLimitGb) || 20)));
    const baseTemplate = input.baseTemplate || this.state.settings.baseRelease;

    const bindMode: 'local' | 'vnet' | 'all' =
      input.bindMode === 'local' || input.bindMode === 'vnet' || input.bindMode === 'all'
        ? input.bindMode
        : 'local';
    if (input.bindAddress?.trim() && !isValidIpv4(input.bindAddress.trim())) {
      return { ok: false, error: 'Invalid bindAddress: must be a valid IPv4 address.' };
    }
    const bindAddress =
      input.bindAddress?.trim() ||
      (bindMode === 'local' ? '127.0.0.1' : bindMode === 'all' ? '0.0.0.0' : ip);
    if (input.portAuthEnabled && input.portAuthUser?.trim() && !isValidAuthUser(input.portAuthUser.trim())) {
      return { ok: false, error: 'Invalid portAuthUser: use 1–64 alphanumeric/._- characters.' };
    }

    // Parse ports "8080:80, 8443:443/tcp"
    const ports: JailRecord['ports'] = [];
    if (input.ports?.trim()) {
      for (const token of input.ports.split(/[\n,]+/)) {
        const t = token.trim();
        if (!t) continue;
        const proto: 'tcp' | 'udp' = t.endsWith('/udp') ? 'udp' : 'tcp';
        const parts = t.replace(/\/(tcp|udp)$/, '').split(':');
        const hp = parseInt(parts[0], 10);
        const jp = parseInt(parts[1] || parts[0], 10);
        if (isValidPort(hp) && isValidPort(jp)) {
          ports.push({ hostIp: bindAddress, hostPort: hp, jailPort: jp, protocol: proto });
        }
      }
    }

    // Parse volumes "myvol:/data:rw" (block whitespace, newlines, and traversal segments)
    const volumes: JailRecord['volumes'] = [];
    if (input.volumes?.trim()) {
      for (const line of input.volumes.split('\n')) {
        const t = line.trim();
        if (!t || !t.includes(':')) continue;
        const [srcRaw, targetRaw, modeRaw] = t.split(':');
        const src = (srcRaw || '').replace(/[\r\n\t\s\0]+/g, '').replace(/\.{2,}/g, '');
        const target = (targetRaw || '').replace(/[\r\n\t\s\0]+/g, '').replace(/\.{2,}/g, '');
        if (!src || !target) continue;
        const normalizedTarget = target.startsWith('/') ? target : `/${target}`;
        const mode: 'rw' | 'ro' = modeRaw?.trim() === 'ro' ? 'ro' : 'rw';
        const isBind = src.startsWith('/');
        const ds = isBind ? `${zpool}/stacks/${safeId}` : `${zpool}/volumes/${sanitizeJailId(src)}`;
        volumes.push({
          source: isBind ? src : `/${ds}`,
          target: normalizedTarget,
          zfsDataset: ds,
          mode,
          kind: isBind ? 'bind' : 'volume',
        });
        if (!isBind && !this.state.datasets.some((d) => d.name === ds)) {
          this.state.datasets.push({
            name: ds,
            mountpoint: `/${ds}`,
            usedGb: 0.05,
            quotaGb: 50,
            compression: 'lz4',
            recordsize: '128k',
            ownerJail: cleanName,
          });
        }
      }
    }

    // Parse ENV "KEY=VAL" — strictly validate POSIX env identifiers to defeat shell injection
    const env: Record<string, string> = {};
    if (input.envText?.trim()) {
      for (const line of input.envText.split('\n')) {
        const idx = line.indexOf('=');
        if (idx > 0) {
          const k = line.slice(0, idx).trim();
          const v = line.slice(idx + 1).trim();
          if (isValidEnvKey(k)) {
            env[k] = sanitizeSingleLine(v, 512);
          }
        }
      }
    }

    const rcServiceName = `${safeId}_svc`;
    const restartPolicy = input.restartPolicy || 'unless-stopped';
    const restartFlag = restartPolicy === 'no' ? '' : ' -r -R 3';
    const envLines = Object.entries(env)
      .filter(([k]) => isValidEnvKey(k))
      .map(([k, v]) => `export ${k}="${shellDoubleQuoteEscape(v)}"`)
      .join('\n');
    const safeCmd = shellDoubleQuoteEscape(cmd);

    const rcScript = `#!/bin/sh
# PROVIDE: ${rcServiceName}
# REQUIRE: NETWORKING LOGIN
# KEYWORD: shutdown
. /etc/rc.subr
name="${rcServiceName}"
rcvar="${rcServiceName}_enable"
pidfile="/var/run/\${name}.pid"
command="/usr/sbin/daemon"
${envLines ? envLines + '\n' : ''}command_args="-f${restartFlag} -P \${pidfile} -o /var/log/\${name}.log -- ${safeCmd}"
load_rc_config \$name
: \${${rcServiceName}_enable:="YES"}
run_rc_command "\$1"`;

    const fstabConf =
      `# /etc/fstab.${safeId} — ZFS + nullfs Storage Separation\n` +
      (volumes.length > 0
        ? volumes
            .map((v) => `${v.source}\t/${zpool}/jails/${cleanName}/root${v.target}\tnullfs\t${v.mode}\t0\t0`)
            .join('\n')
        : `# Isolated ZFS root dataset /${zpool}/jails/${cleanName}/root`);

    const jailConf = `# Bastille / jail.conf mapped automatically
${safeId} {
  host.hostname = "${cleanName}.datacenter.internal";
  path = "/${zpool}/jails/${cleanName}/root";
  vnet = "new";
  vnet.interface = "epair${jid}b";
  mount.fstab = "/etc/fstab.${safeId}";
  mount.devfs;
  devfs_ruleset = 5;
  enforce_statfs = 2;
  exec.prestart += "ifconfig epair${jid} create up && ifconfig ${bridge.bridgeIface} addm epair${jid}a";
  exec.start += "ifconfig epair${jid}b inet ${ip}/24 up";
  exec.start += "/bin/sh /etc/rc";
  rctl.pcpu = "${cpuLimitPct}%";
  rctl.memoryuse = "${memLimitMb}M";
}`;

    const createdAt = isoUtc();
    const portAuthEnabled = Boolean(input.portAuthEnabled);
    const portAuthUser = portAuthEnabled ? input.portAuthUser?.trim() || 'admin' : undefined;
    const jail: JailRecord = {
      jid,
      name: cleanName,
      hostname: `${cleanName}.datacenter.internal`,
      state: 'Running',
      originImage: input.originImage?.trim() || 'freebsd:14.1-base',
      sourceType: 'bastille',
      cpuPct: 3.1,
      cpuLimitPct,
      memUsedMb: Math.min(memLimitMb, 256),
      memLimitMb,
      baseTemplate,
      linuxulator: baseTemplate.includes('linuxulator'),
      readOnlyRoot: Boolean(input.readOnlyRoot),
      restartPolicy,
      hddUsedGb: 0.34,
      hddLimitGb,
      replicaOf: input.replicaOf,
      healthStatus: 'Healthy',
      user: 'root',
      workdir: '/app',
      cmd,
      env,
      vnet: [
        {
          networkName: bridge.name,
          bridge: bridge.bridgeIface,
          epairHost: `epair${jid}a`,
          epairJail: `epair${jid}b`,
          ip,
          subnet: bridge.subnet,
          gateway: bridge.gateway,
          internalOnly: bridge.internalOnly,
        },
      ],
      volumes,
      ports,
      bindMode,
      bindAddress,
      portAuthEnabled,
      portAuthUser,
      rcServiceName,
      rcScript,
      jailConf,
      fstabConf,
      pfRules: ports.map(
        (p) =>
          `rdr pass on ${bindMode === 'local' ? 'lo0' : '$ext_if'} proto ${p.protocol} to (${bindMode === 'local' ? 'lo0' : '$ext_if'}) port ${p.hostPort} -> ${ip} port ${p.jailPort} # ${safeId}`
      ),
      zfsDataset: `${zpool}/jails/${cleanName}`,
      snapshots: [
        {
          id: `snap-${jid}-init`,
          name: `${zpool}/jails/${cleanName}@created`,
          dataset: `${zpool}/jails/${cleanName}`,
          createdAt,
          sizeMb: 24,
        },
      ],
      logs: [
        `[${createdAt}] [bastille] Created VNET jail ${cleanName} (JID #${jid}) on ${bridge.bridgeIface} (${ip})`,
        `[${createdAt}] [rc.subr] Started /usr/local/etc/rc.d/${rcServiceName}: ${cmd}`,
        ...(portAuthEnabled
          ? [`[${createdAt}] [nginx-guard] Password protection enabled on bound port for user "${portAuthUser}"`]
          : []),
      ],
      createdAt,
    };

    this.state.jails.unshift(jail);
    this.state.datasets.push({
      name: jail.zfsDataset,
      mountpoint: `/${jail.zfsDataset}`,
      usedGb: 0.34,
      quotaGb: hddLimitGb,
      compression: 'lz4',
      recordsize: '128k',
      ownerJail: cleanName,
      readOnly: jail.readOnlyRoot,
    });

    let nextOrder = this.state.pfRules.reduce((m, r) => Math.max(m, r.order), 42) + 2;
    for (const p of ports) {
      if (bindMode === 'vnet') continue;
      this.state.pfRules.push({
        id: `pf-${Date.now()}-${p.hostPort}`,
        order: nextOrder++,
        action: 'rdr pass',
        direction: 'rdr',
        iface: bindMode === 'local' ? 'lo0' : 'lagg0',
        proto: p.protocol,
        src: 'any',
        dst: ip,
        port: `${p.hostPort} -> ${p.jailPort}`,
        comment: `${cleanName} published port`,
        enabled: true,
        hits: 0,
      });
    }

    this.addLog('JAIL', 'JAILS', `bastille: provisioned jail "${cleanName}" (JID ${jid}) on ${bridge.bridgeIface} (${ip})`);
    this.materializeAllArtifacts();
    if (this.state.liveFreeBsdHost) {
      const prov = provisionJailLive({
        jail,
        bridges: this.state.bridges,
        datasets: this.state.datasets,
        masterPfConf: this.buildMasterPfConf(),
        envFileContent: buildServiceEnvFile(jail.env || {}),
      });
      if (!prov.ok) {
        jail.state = 'Stopped';
        jail.logs.push(`[${isoUtc()}] [ERROR] ${prov.error}`);
        this.persist();
        return { ok: false, error: prov.error, jail };
      }
      for (const d of prov.details) jail.logs.push(`[${isoUtc()}] [live] ${d}`);
      syncLiveHostState(this.state);
      this.lastLiveSyncAt = Date.now();
    }
    this.persist();
    return { ok: true, jail };
  }

  public performJailAction(
    jid: number,
    action: 'start' | 'stop' | 'restart' | 'pause' | 'resume' | 'kill' | 'recreate' | 'remove'
  ): { ok: boolean; error?: string } {
    const idx = this.state.jails.findIndex((j) => j.jid === jid);
    if (idx === -1) return { ok: false, error: `Jail #${jid} not found.` };
    const jail = this.state.jails[idx];

    if (this.state.liveFreeBsdHost) {
      const res = jailActionLive(jail, action);
      if (!res.ok) {
        const errMsg = `Live FreeBSD "${action}" failed on "${jail.name}": ${res.stderr || res.stdout || `exit ${res.exitCode}`}`;
        jail.logs.push(`[${isoUtc()}] [ERROR] ${errMsg}`);
        this.addLog('PF BLOCK', 'JAILS', errMsg);
        this.persist();
        return { ok: false, error: errMsg };
      }
    }

    if (action === 'remove') {
      this.state.jails.splice(idx, 1);
      this.addLog('PF BLOCK', 'JAILS', `bastille: destroyed jail "${jail.name}" (JID ${jid})`);
      this.materializeAllArtifacts();
      this.persist();
      return { ok: true };
    }

    const ts = isoUtc();
    switch (action) {
      case 'start':
      case 'resume':
        jail.state = 'Running';
        jail.cpuPct = jail.cpuPct || 5.4;
        jail.memUsedMb = jail.memUsedMb || Math.round(jail.memLimitMb * 0.22);
        jail.logs.push(`[${ts}] [rc.subr] service ${jail.rcServiceName} started (VNET UP)`);
        this.addLog('INFO', 'JAILS', `bastille: started jail "${jail.name}" (JID ${jid})`);
        break;
      case 'pause':
        jail.state = 'Paused';
        jail.cpuPct = 0;
        jail.logs.push(`[${ts}] [rctl] Suspended process group for ${jail.name}`);
        this.addLog('INFO', 'JAILS', `bastille: paused jail "${jail.name}" (JID ${jid})`);
        break;
      case 'stop':
      case 'kill':
        jail.state = 'Stopped';
        jail.cpuPct = 0;
        jail.memUsedMb = 0;
        jail.logs.push(`[${ts}] [rc.subr] ${action === 'kill' ? 'SIGKILL sent' : 'Graceful /etc/rc.shutdown completed'}`);
        this.addLog('NOTICE', 'JAILS', `bastille: ${action} executed on "${jail.name}" (JID ${jid})`);
        break;
      case 'restart':
      case 'recreate':
        jail.state = 'Running';
        jail.cpuPct = Number((4.0 + Math.random() * 6).toFixed(1));
        jail.memUsedMb = jail.memUsedMb || Math.round(jail.memLimitMb * 0.25);
        jail.logs.push(`[${ts}] [daemon(8)] ${action} completed for /usr/local/etc/rc.d/${jail.rcServiceName}`);
        this.addLog('NOTICE', 'JAILS', `service -j ${jail.name} ${jail.rcServiceName} ${action} -> OK`);
        break;
    }

    if (this.state.liveFreeBsdHost) {
      syncLiveHostState(this.state);
      this.lastLiveSyncAt = Date.now();
    }
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public bulkJailAction(
    jids: number[],
    action: 'start' | 'stop' | 'restart' | 'pause' | 'resume' | 'kill' | 'remove'
  ): { ok: boolean; affected: number } {
    let affected = 0;
    for (const jid of jids) {
      const r = this.performJailAction(jid, action);
      if (r.ok) affected++;
    }
    return { ok: true, affected };
  }

  public duplicateJail(jid: number): { ok: boolean; jail?: JailRecord; error?: string } {
    const src = this.state.jails.find((j) => j.jid === jid);
    if (!src) return { ok: false, error: 'Source jail not found' };
    return this.createCustomJail({
      name: `${src.name}-clone-${Math.floor(Math.random() * 90 + 10)}`,
      originImage: src.originImage,
      baseTemplate: src.baseTemplate,
      bridgeIface: src.vnet[0]?.bridge,
      cpuLimitPct: src.cpuLimitPct,
      memLimitMb: src.memLimitMb,
      cmd: src.cmd,
      restartPolicy: src.restartPolicy,
      readOnlyRoot: src.readOnlyRoot,
    });
  }

  public snapshotJail(jid: number): { ok: boolean; snapshotName?: string; error?: string } {
    const jail = this.state.jails.find((j) => j.jid === jid);
    if (!jail) return { ok: false, error: 'Jail not found' };
    const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
    const snapName = `${jail.zfsDataset}@snap-${stamp}`;
    if (this.state.liveFreeBsdHost) {
      const res = snapshotZfsLive(snapName);
      if (!res.ok) {
        return { ok: false, error: `zfs snapshot failed: ${res.stderr || res.stdout}` };
      }
    }
    jail.snapshots.unshift({
      id: `snap-${Date.now()}`,
      name: snapName,
      dataset: jail.zfsDataset,
      createdAt: isoUtc(),
      sizeMb: Math.max(14, Math.round(jail.memUsedMb * 0.08)),
    });
    jail.logs.push(`[${isoUtc()}] [zfs] Snapshot created: ${snapName}`);
    this.addLog('ZFS SCRUB', 'JAILS', `zfs: created snapshot ${snapName}`);
    this.persist();
    return { ok: true, snapshotName: snapName };
  }

  public rollbackJailSnapshot(jid: number, snapshotName: string): { ok: boolean; error?: string } {
    const jail = this.state.jails.find((j) => j.jid === jid);
    if (!jail) return { ok: false, error: 'Jail not found' };
    const matched = jail.snapshots.find((s) => s.name === snapshotName);
    if (!matched) {
      return { ok: false, error: 'Snapshot not found for this jail.' };
    }
    if (this.state.liveFreeBsdHost) {
      const res = rollbackZfsLive(matched.name);
      if (!res.ok) {
        return { ok: false, error: `zfs rollback failed: ${res.stderr || res.stdout}` };
      }
    }
    jail.logs.push(`[${isoUtc()}] [zfs] Rolled back ${jail.zfsDataset} to ${matched.name}`);
    this.addLog('ZFS SCRUB', 'JAILS', `zfs: rolled back ${jail.zfsDataset} to ${matched.name}`);
    this.persist();
    return { ok: true };
  }

  public execCommand(jid: number | null, command: string): { output: string; clear?: boolean } {
    const targetJail = jid !== null ? this.state.jails.find((j) => j.jid === jid) || null : null;
    if (this.state.liveFreeBsdHost) {
      const safeCmdLog = sanitizeSingleLine(command, 200);
      this.appendAuditEvent('TERMINAL', `[EXEC] target=${targetJail ? targetJail.name : 'host'} cmd="${safeCmdLog}"`);
      const liveRes = execLiveCommand(targetJail ? targetJail.name : null, command);
      if (targetJail && command.trim() && !liveRes.clear) {
        targetJail.logs.push(`[${isoUtc()}] [jexec] # ${safeCmdLog}`);
        this.persist();
      }
      return liveRes;
    }
    const res = executeBsdCommand(command, {
      targetJail,
      jails: this.state.jails,
      bridges: this.state.bridges,
      datasets: this.state.datasets,
      pfRules: this.state.pfRules,
    });
    if (targetJail && command.trim() && !res.clear) {
      const safeCmdLog = sanitizeSingleLine(command, 200);
      targetJail.logs.push(`[${isoUtc()}] [jexec] # ${safeCmdLog}`);
      this.persist();
    }
    return res;
  }

  // Stacks CRUD
  public updateStack(
    stackId: string,
    rawYaml: string
  ): { ok: boolean; errors?: string[]; stack?: ComposeStack } {
    const stack = this.state.stacks.find((s) => s.id === stackId);
    if (!stack) return { ok: false, errors: ['Stack not found'] };
    const detected = detectSourceMode(rawYaml);
    const stackMode: 'compose' | 'dockerfile-yaml' =
      stack.sourceFormat || (detected === 'dockerfile-yaml' ? 'dockerfile-yaml' : 'compose');
    const testRes = this.transpile(stackMode, rawYaml, stack.name);
    if (!testRes.ok) return { ok: false, errors: testRes.errors };

    // Remove old jails in stack and redeploy cleanly
    this.state.jails = this.state.jails.filter((j) => !stack.jailJids.includes(j.jid));
    this.state.stacks = this.state.stacks.filter((s) => s.id !== stackId);
    return this.deployFromOci({
      mode: stackMode,
      source: rawYaml,
      stackName: stack.name,
      sourceType: stackMode,
    });
  }

  public stackAction(stackId: string, action: 'start' | 'stop' | 'restart'): { ok: boolean; error?: string } {
    const stack = this.state.stacks.find((s) => s.id === stackId);
    if (!stack) return { ok: false, error: 'Stack not found' };
    for (const jid of stack.jailJids) {
      this.performJailAction(jid, action);
    }
    stack.status = action === 'stop' ? 'Stopped' : 'Active';
    this.persist();
    return { ok: true };
  }

  public deleteStack(stackId: string): { ok: boolean; error?: string } {
    const stack = this.state.stacks.find((s) => s.id === stackId);
    if (!stack) return { ok: false, error: 'Stack not found' };
    this.state.jails = this.state.jails.filter((j) => !stack.jailJids.includes(j.jid));
    this.state.stacks = this.state.stacks.filter((s) => s.id !== stackId);
    this.addLog('PF BLOCK', 'JAILS', `bastille: tore down stack "${stack.name}" (${stack.jailJids.length} jails removed)`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public exportStackBundle(stackId: string): { ok: boolean; filename?: string; content?: string; error?: string } {
    const stack = this.state.stacks.find((s) => s.id === stackId);
    if (!stack) return { ok: false, error: 'Stack not found' };
    const detected = detectSourceMode(stack.rawYaml);
    const stackMode: 'compose' | 'dockerfile-yaml' =
      stack.sourceFormat || (detected === 'dockerfile-yaml' ? 'dockerfile-yaml' : 'compose');
    const res = this.transpile(stackMode, stack.rawYaml, stack.name);
    const content = [
      `#!/bin/sh`,
      `# DaemonDeck FreeBSD Stack Bundle: ${stack.name}`,
      `# Generated ${isoUtc()}`,
      '',
      '### [1] /etc/jail.conf.d/' + stack.name + '.conf',
      res.combinedJailConf,
      '',
      '### [2] /usr/local/etc/rc.d/ (Jailed BSD daemon(8) scripts)',
      res.combinedRcScripts,
      '',
      '### [3] /etc/fstab.* (ZFS + nullfs Storage Separation)',
      res.combinedFstab,
      '',
      '### [4] /etc/pf.conf (VNET Bridge Isolation & Port Forward Rules)',
      res.combinedPfRules,
      '',
      '### [5] ZFS + Bastille Provision Script',
      res.zfsProvisionScript,
    ].join('\n');
    return { ok: true, filename: sanitizeFilename(`${stack.name}-freebsd-bundle.sh`, 'stack-freebsd-bundle.sh'), content };
  }

  // Networks (VNET Bridges)
  public createNetwork(input: {
    name: string;
    subnet?: string;
    internalOnly?: boolean;
    mtu?: number;
  }): { ok: boolean; bridge?: VnetBridge; error?: string } {
    const clean = sanitizeJailId(input.name || '');
    if (!input.name || clean.length < 2) return { ok: false, error: 'Network name is required.' };
    const idx = this.state.bridges.length + 20;
    const bridgeIface = `bridge${idx}`;
    const subnet = input.subnet?.trim() || `10.240.${idx}.0/24`;
    if (!isValidCidr(subnet)) {
      return { ok: false, error: 'Invalid subnet CIDR (expected IPv4/mask such as 10.240.50.0/24).' };
    }
    const prefix = subnet.split('.').slice(0, 3).join('.');
    const mtu = Math.max(576, Math.min(9000, Math.round(Number(input.mtu) || 1500)));
    const bridge: VnetBridge = {
      id: `vnet-${bridgeIface}-${Date.now()}`,
      name: clean,
      bridgeIface,
      subnet,
      gateway: `${prefix}.1`,
      internalOnly: Boolean(input.internalOnly),
      driver: input.internalOnly ? 'vnet-internal' : 'vnet-bridge',
      mtu,
    };
    this.state.bridges.push(bridge);

    const nextOrder = this.state.pfRules.reduce((m, r) => Math.max(m, r.order), 42) + 2;
    if (bridge.internalOnly) {
      this.state.pfRules.push({
        id: `pf-net-${Date.now()}`,
        order: nextOrder,
        action: 'block',
        direction: 'out',
        iface: bridge.bridgeIface,
        proto: 'all',
        src: bridge.subnet,
        dst: `! ${bridge.subnet}`,
        port: '*',
        comment: `Internal-only VNET isolation for ${bridge.name}`,
        enabled: true,
        hits: 0,
      });
    } else {
      this.state.pfRules.push({
        id: `pf-nat-${Date.now()}`,
        order: nextOrder,
        action: 'nat',
        direction: 'nat',
        iface: 'lagg0',
        proto: 'all',
        src: bridge.subnet,
        dst: 'any',
        port: '*',
        comment: `Outbound NAT for VNET ${bridge.name} (${bridge.bridgeIface})`,
        enabled: true,
        hits: 0,
      });
    }

    if (this.state.liveFreeBsdHost) {
      const brRes = createBridgeLive(bridge);
      if (!brRes.ok) {
        return { ok: false, error: `ifconfig ${bridge.bridgeIface} failed: ${brRes.stderr || brRes.stdout}` };
      }
      const pfRes = applyPfConfLive(this.buildMasterPfConf());
      if (!pfRes.ok) {
        return { ok: false, error: `PF reload failed: ${pfRes.stderr || pfRes.stdout}` };
      }
    }
    this.addLog('INFO', 'PF LOG', `vnet: created ${bridge.bridgeIface} "${bridge.name}" (${bridge.subnet}, ${bridge.internalOnly ? 'internal' : 'NAT'})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, bridge };
  }

  public deleteNetwork(id: string): { ok: boolean; error?: string } {
    const bridge = this.state.bridges.find((b) => b.id === id);
    if (!bridge) return { ok: false, error: 'Network bridge not found' };
    const inUse = this.state.jails.some((j) => j.vnet.some((v) => v.bridge === bridge.bridgeIface));
    if (inUse) {
      return { ok: false, error: `Cannot delete ${bridge.bridgeIface}: active jails are still attached.` };
    }
    if (this.state.liveFreeBsdHost) {
      const delRes = deleteBridgeLive(bridge.bridgeIface);
      if (!delRes.ok) {
        return { ok: false, error: `ifconfig destroy failed: ${delRes.stderr || delRes.stdout}` };
      }
    }
    this.state.bridges = this.state.bridges.filter((b) => b.id !== id);
    this.addLog('NOTICE', 'PF LOG', `vnet: destroyed bridge ${bridge.bridgeIface} (${bridge.name})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public attachJailToNetwork(networkId: string, jid: number): { ok: boolean; error?: string } {
    const bridge = this.state.bridges.find((b) => b.id === networkId);
    const jail = this.state.jails.find((j) => j.jid === jid);
    if (!bridge || !jail) return { ok: false, error: 'Network or jail not found' };
    if (jail.vnet.some((n) => n.bridge === bridge.bridgeIface)) {
      return { ok: false, error: `Jail "${jail.name}" is already attached to ${bridge.bridgeIface}` };
    }
    const prefix = bridge.subnet.split('.').slice(0, 3).join('.');
    const epairNum = 300 + Math.floor(Math.random() * 500);
    const ip = `${prefix}.${50 + (jail.jid % 180)}`;
    jail.vnet.push({
      networkName: bridge.name,
      bridge: bridge.bridgeIface,
      epairHost: `epair${epairNum}a`,
      epairJail: `epair${epairNum}b`,
      ip,
      subnet: bridge.subnet,
      gateway: bridge.gateway,
      internalOnly: bridge.internalOnly,
    });
    jail.logs.push(`[${isoUtc()}] [vnet] Attached epair${epairNum}b (${ip}) to ${bridge.bridgeIface}`);
    this.addLog('INFO', 'JAILS', `vnet: attached jail "${jail.name}" to ${bridge.bridgeIface} (${ip})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public detachJailFromNetwork(networkId: string, jid: number): { ok: boolean; error?: string } {
    const bridge = this.state.bridges.find((b) => b.id === networkId);
    const jail = this.state.jails.find((j) => j.jid === jid);
    if (!bridge || !jail) return { ok: false, error: 'Network or jail not found' };
    if (jail.vnet.length <= 1) {
      return { ok: false, error: 'A VNET jail must keep at least one network interface.' };
    }
    jail.vnet = jail.vnet.filter((n) => n.bridge !== bridge.bridgeIface);
    this.addLog('NOTICE', 'JAILS', `vnet: detached jail "${jail.name}" from ${bridge.bridgeIface}`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  // Volumes (ZFS Datasets)
  public createVolume(input: {
    name: string;
    compression?: 'lz4' | 'zstd' | 'off';
    recordsize?: string;
    quotaGb?: number;
  }): { ok: boolean; dataset?: ZfsDataset; error?: string } {
    const slug = sanitizeJailId(input.name || '');
    if (!input.name || slug.length < 2) return { ok: false, error: 'Volume name is required.' };
    const fullName = `${this.state.settings.zpool}/volumes/${slug}`;
    if (this.state.datasets.some((d) => d.name === fullName)) {
      return { ok: false, error: `ZFS dataset ${fullName} already exists.` };
    }
    const allowedComp = new Set(['lz4', 'zstd', 'off']);
    const allowedRec = new Set(['4k', '8k', '16k', '32k', '64k', '128k', '256k', '512k', '1M']);
    const compression: 'lz4' | 'zstd' | 'off' =
      input.compression && allowedComp.has(input.compression) ? input.compression : 'lz4';
    const recordsize = input.recordsize && allowedRec.has(input.recordsize) ? input.recordsize : '128k';
    const ds: ZfsDataset = {
      name: fullName,
      mountpoint: `/${fullName}`,
      usedGb: 0.01,
      quotaGb: Math.max(1, Math.min(100000, Math.round(Number(input.quotaGb) || 50))),
      compression,
      recordsize,
    };
    if (this.state.liveFreeBsdHost) {
      const zfsRes = createZfsVolumeLive(ds);
      if (!zfsRes.ok) {
        return { ok: false, error: `zfs create failed: ${zfsRes.stderr || zfsRes.stdout}` };
      }
    }
    this.state.datasets.unshift(ds);
    this.addLog(
      'ZFS SCRUB',
      'DAEMONS',
      `zfs: created dataset ${ds.name} (compression=${ds.compression}, recordsize=${ds.recordsize}, quota=${ds.quotaGb}G)`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, dataset: ds };
  }

  public deleteVolume(datasetName: string): { ok: boolean; error?: string } {
    const inUse = this.state.jails.some(
      (j) => j.zfsDataset === datasetName || j.volumes.some((v) => v.zfsDataset === datasetName)
    );
    if (inUse) {
      return { ok: false, error: `Dataset ${datasetName} is currently mounted by an active jail.` };
    }
    if (this.state.liveFreeBsdHost) {
      const zfsRes = deleteZfsVolumeLive(datasetName);
      if (!zfsRes.ok) {
        return { ok: false, error: `zfs destroy failed: ${zfsRes.stderr || zfsRes.stdout}` };
      }
    }
    this.state.datasets = this.state.datasets.filter((d) => d.name !== datasetName);
    this.addLog('NOTICE', 'DAEMONS', `zfs: destroyed dataset ${datasetName}`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public snapshotVolume(datasetName: string): { ok: boolean; snapshotName: string; error?: string } {
    const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
    const snap = `${datasetName}@manual-${stamp}`;
    if (this.state.liveFreeBsdHost) {
      const zfsRes = snapshotZfsLive(snap);
      if (!zfsRes.ok) {
        return { ok: false, snapshotName: snap, error: `zfs snapshot failed: ${zfsRes.stderr || zfsRes.stdout}` };
      }
    }
    this.addLog('ZFS SCRUB', 'DAEMONS', `zfs: snapshot created ${snap}`);
    this.persist();
    return { ok: true, snapshotName: snap };
  }

  // Templates (Portainer Images)
  public pullTemplate(input: {
    name: string;
    kind: 'freebsd-release' | 'linuxulator-abi' | 'oci-dockerfile';
    dockerfile?: string;
  }): { ok: boolean; template?: BaseTemplate; error?: string } {
    if (!input.name?.trim()) return { ok: false, error: 'Template or image name is required.' };
    let packages = ['ca_root_nss', 'pkg'];
    if (input.kind === 'oci-dockerfile' && input.dockerfile?.trim()) {
      const res = transpileDockerfile(input.dockerfile);
      if (!res.ok) return { ok: false, error: res.errors.join(' ') };
      packages = res.services[0]?.pkgInstalls.length ? res.services[0].pkgInstalls : packages;
    }
    const tpl: BaseTemplate = {
      id: `tpl-${Date.now()}`,
      name: input.name.trim(),
      release:
        input.kind === 'linuxulator-abi'
          ? 'Linux 64-bit ABI (RL9)'
          : this.state.settings.baseRelease,
      kind: input.kind,
      sizeMb: input.kind === 'freebsd-release' ? 324 : 418,
      packages,
      createdAt: isoUtc(),
      sourceDockerfile: input.dockerfile,
    };
    this.state.templates.unshift(tpl);
    this.addLog('INFO', 'JAILS', `bastille: pulled/built template "${tpl.name}" (${tpl.sizeMb} MB)`);
    this.persist();
    return { ok: true, template: tpl };
  }

  public deleteTemplate(id: string): { ok: boolean; error?: string } {
    this.state.templates = this.state.templates.filter((t) => t.id !== id);
    this.addLog('NOTICE', 'JAILS', `bastille: removed template ${id}`);
    this.persist();
    return { ok: true };
  }

  // PF Rules
  public togglePfRule(id: string): { ok: boolean; error?: string } {
    const r = this.state.pfRules.find((x) => x.id === id);
    if (r) {
      r.enabled = !r.enabled;
      if (this.state.liveFreeBsdHost) {
        const pfRes = applyPfConfLive(this.buildMasterPfConf());
        if (!pfRes.ok) {
          r.enabled = !r.enabled;
          return { ok: false, error: `pfctl reload failed: ${pfRes.stderr || pfRes.stdout}` };
        }
      }
      this.addLog('INFO', 'PF LOG', `pfctl: rule @${r.order} ${r.enabled ? 'enabled' : 'disabled'} & /etc/pf.conf reloaded`);
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  public addPfRule(input: Omit<PfRule, 'id' | 'hits' | 'order'>): { ok: boolean; rule?: PfRule; error?: string } {
    const comment = sanitizeSingleLine(input.comment || '', 160);
    if (!comment) return { ok: false, error: 'Comment is required for PF rule.' };
    if (!isValidPfAction(String(input.action))) {
      return { ok: false, error: 'Invalid PF action (allowed: pass, block, rdr pass, nat).' };
    }
    const direction = input.action === 'rdr pass' ? 'rdr' : input.action === 'nat' ? 'nat' : String(input.direction || 'in');
    if (!isValidPfDirection(direction)) {
      return { ok: false, error: 'Invalid PF direction (allowed: in, out, rdr, nat).' };
    }
    const iface = String(input.iface || '').trim();
    if (!isValidIfaceName(iface)) {
      return { ok: false, error: 'Invalid PF interface name.' };
    }
    const proto = String(input.proto || '').trim();
    if (!isValidPfProto(proto)) {
      return { ok: false, error: 'Invalid PF protocol (allowed: tcp, udp, icmp, all, any).' };
    }
    const src = String(input.src || '').trim();
    const dst = String(input.dst || '').trim();
    if (!isValidPfAddr(src) || !isValidPfAddr(dst)) {
      return { ok: false, error: 'Invalid PF source or destination address/CIDR.' };
    }
    const port = String(input.port || '*').trim();
    if (!isValidPfPort(port)) {
      return { ok: false, error: 'Invalid PF port syntax (use *, 1-65535, host->jail, or start:end).' };
    }

    const nextOrder = this.state.pfRules.reduce((m, r) => Math.max(m, r.order), 42) + 5;
    const rule: PfRule = {
      action: input.action,
      direction,
      iface,
      proto,
      src,
      dst,
      port,
      comment,
      enabled: input.enabled !== false,
      id: `pf-${Date.now()}`,
      order: nextOrder,
      hits: 0,
    };
    this.state.pfRules.push(rule);
    if (this.state.liveFreeBsdHost) {
      const pfRes = applyPfConfLive(this.buildMasterPfConf());
      if (!pfRes.ok) {
        this.state.pfRules = this.state.pfRules.filter((x) => x.id !== rule.id);
        return { ok: false, error: `pfctl validation/reload failed: ${pfRes.stderr || pfRes.stdout}` };
      }
    }
    this.addLog('PF BLOCK', 'PF LOG', `pfctl: added rule @${rule.order} ${rule.action} on ${rule.iface} (${rule.comment})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, rule };
  }

  public updatePfRule(
    id: string,
    patch: Partial<Pick<PfRule, 'order' | 'action' | 'direction' | 'iface' | 'proto' | 'src' | 'dst' | 'port' | 'comment' | 'enabled'>>
  ): { ok: boolean; rule?: PfRule; error?: string } {
    const rule = this.state.pfRules.find((r) => r.id === id);
    if (!rule) return { ok: false, error: 'PF rule not found.' };
    if (patch.comment !== undefined) {
      const cleanComment = sanitizeSingleLine(patch.comment, 160);
      if (!cleanComment) return { ok: false, error: 'Comment cannot be empty.' };
      patch = { ...patch, comment: cleanComment };
    }
    if (patch.action !== undefined && !isValidPfAction(String(patch.action))) {
      return { ok: false, error: 'Invalid PF action.' };
    }
    if (patch.direction !== undefined && !isValidPfDirection(String(patch.direction))) {
      return { ok: false, error: 'Invalid PF direction.' };
    }
    if (patch.iface !== undefined && !isValidIfaceName(String(patch.iface))) {
      return { ok: false, error: 'Invalid PF interface name.' };
    }
    if (patch.proto !== undefined && !isValidPfProto(String(patch.proto))) {
      return { ok: false, error: 'Invalid PF protocol.' };
    }
    if (patch.src !== undefined && !isValidPfAddr(String(patch.src))) {
      return { ok: false, error: 'Invalid PF source address/CIDR.' };
    }
    if (patch.dst !== undefined && !isValidPfAddr(String(patch.dst))) {
      return { ok: false, error: 'Invalid PF destination address/CIDR.' };
    }
    if (patch.port !== undefined && !isValidPfPort(String(patch.port))) {
      return { ok: false, error: 'Invalid PF port syntax.' };
    }

    if (patch.order !== undefined && Number.isFinite(Number(patch.order))) {
      rule.order = Math.max(1, Math.min(9999, Math.round(Number(patch.order))));
    }
    if (patch.action) {
      rule.action = patch.action;
      if (patch.action === 'rdr pass') rule.direction = 'rdr';
      else if (patch.action === 'nat') rule.direction = 'nat';
      else if (patch.direction) rule.direction = patch.direction;
    } else if (patch.direction) {
      rule.direction = patch.direction;
    }
    if (patch.iface?.trim()) rule.iface = patch.iface.trim();
    if (patch.proto) rule.proto = patch.proto;
    if (patch.src?.trim()) rule.src = patch.src.trim();
    if (patch.dst?.trim()) rule.dst = patch.dst.trim();
    if (patch.port?.trim()) rule.port = patch.port.trim();
    if (patch.comment?.trim()) rule.comment = patch.comment.trim();
    if (typeof patch.enabled === 'boolean') rule.enabled = patch.enabled;

    this.state.pfRules.sort((a, b) => a.order - b.order);
    if (this.state.liveFreeBsdHost) {
      const pfRes = applyPfConfLive(this.buildMasterPfConf());
      if (!pfRes.ok) {
        return { ok: false, error: `pfctl validation/reload failed: ${pfRes.stderr || pfRes.stdout}` };
      }
    }
    this.addLog('INFO', 'PF LOG', `pfctl: updated rule @${rule.order} (${rule.action} on ${rule.iface}) & reloaded /etc/pf.conf`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, rule };
  }

  public deletePfRule(id: string): { ok: boolean; error?: string } {
    const prev = [...this.state.pfRules];
    this.state.pfRules = this.state.pfRules.filter((r) => r.id !== id);
    if (this.state.liveFreeBsdHost) {
      const pfRes = applyPfConfLive(this.buildMasterPfConf());
      if (!pfRes.ok) {
        this.state.pfRules = prev;
        return { ok: false, error: `pfctl reload failed: ${pfRes.stderr || pfRes.stdout}` };
      }
    }
    this.addLog('NOTICE', 'PF LOG', `pfctl: deleted rule ${id} and reloaded /etc/pf.conf`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  // Built-in Nginx Proxy Manager (Domains -> Jails)
  public addDomain(input: {
    domain: string;
    sourceMode: 'existing' | 'oci';
    targetJailJid?: number;
    upstreamPort?: number;
    ociMode?: TranspilerMode;
    ociSource?: string;
    stackName?: string;
    ssl?: boolean;
    forceHttps?: boolean;
    http2?: boolean;
    websockets?: boolean;
    basicAuthEnabled?: boolean;
    basicAuthUser?: string;
    basicAuthPassword?: string;
  }): { ok: boolean; domain?: ProxyDomain; jails?: JailRecord[]; error?: string } {
    const cleanDomain = (input.domain || '').trim().toLowerCase();
    if (!isValidDomainName(cleanDomain)) {
      return { ok: false, error: 'Enter a valid domain name (e.g. app.datacenter.internal).' };
    }
    if (input.upstreamPort !== undefined && !isValidPort(Number(input.upstreamPort))) {
      return { ok: false, error: 'Upstream port must be an integer between 1 and 65535.' };
    }
    if (input.basicAuthEnabled && input.basicAuthUser?.trim() && !isValidAuthUser(input.basicAuthUser.trim())) {
      return { ok: false, error: 'Basic auth username must be 1–64 alphanumeric/._- characters.' };
    }
    if (this.state.domains.some((d) => d.domain.toLowerCase() === cleanDomain)) {
      return { ok: false, error: `Domain "${cleanDomain}" is already configured.` };
    }

    let targetJail: JailRecord | undefined;
    let createdJails: JailRecord[] | undefined;

    if (input.sourceMode === 'oci') {
      const ociSource = (input.ociSource || '').trim();
      if (!ociSource) {
        return { ok: false, error: 'Paste a Dockerfile, docker-compose.yml, or docker-file.yaml to install with this domain.' };
      }
      const mode: TranspilerMode =
        input.ociMode === 'dockerfile-yaml' || input.ociMode === 'compose' || input.ociMode === 'dockerfile'
          ? input.ociMode
          : detectSourceMode(ociSource);
      const defaultSlug = cleanDomain.split('.')[0].replace(/[^a-z0-9-]/g, '-');
      const deployRes = this.deployFromOci({
        mode,
        source: ociSource,
        stackName: input.stackName?.trim() || defaultSlug,
        bindMode: 'vnet',
      });
      if (!deployRes.ok || !deployRes.jails || deployRes.jails.length === 0) {
        return { ok: false, error: deployRes.errors?.join('; ') || 'Failed to transpile and deploy Dockerfile/Compose.' };
      }
      createdJails = deployRes.jails;
      targetJail = deployRes.jails[0];
    } else {
      targetJail = this.state.jails.find((j) => j.jid === Number(input.targetJailJid));
      if (!targetJail) {
        return { ok: false, error: 'Select an existing FreeBSD jail to route this domain to.' };
      }
    }

    const upstreamIp = targetJail.vnet[0]?.ip || '10.240.0.10';
    const upstreamPort =
      input.upstreamPort !== undefined && isValidPort(Number(input.upstreamPort))
        ? Number(input.upstreamPort)
        : targetJail.ports[0]?.jailPort || 8080;

    const authEnabled = Boolean(input.basicAuthEnabled);
    const authUser = authEnabled ? input.basicAuthUser?.trim() || 'admin' : undefined;

    const record: ProxyDomain = {
      id: `dom-${Date.now()}`,
      domain: cleanDomain,
      targetJailJid: targetJail.jid,
      targetJailName: targetJail.name,
      upstreamIp,
      upstreamPort,
      ssl: input.ssl !== false,
      forceHttps: input.forceHttps !== false,
      http2: input.http2 !== false,
      websockets: input.websockets !== false,
      basicAuthEnabled: authEnabled,
      basicAuthUser: authUser,
      enabled: true,
      createdAt: isoUtc(),
    };

    if (this.state.liveFreeBsdHost) {
      const res = applyDomainVhostLive(record, this.buildNginxDomainConf(record));
      if (!res.ok) {
        return { ok: false, error: `nginx vhost reload failed: ${res.stderr || res.stdout}` };
      }
    }

    this.state.domains.unshift(record);
    this.addLog(
      'INFO',
      'DAEMONS',
      `nginx-pm: routed ${record.domain} -> ${record.targetJailName} (${record.upstreamIp}:${record.upstreamPort}${record.ssl ? ', TLS' : ''}${record.basicAuthEnabled ? ', BasicAuth' : ''})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, domain: record, jails: createdJails };
  }

  public updateDomain(
    id: string,
    patch: {
      domain?: string;
      targetJailJid?: number;
      upstreamPort?: number;
      ssl?: boolean;
      forceHttps?: boolean;
      http2?: boolean;
      websockets?: boolean;
      basicAuthEnabled?: boolean;
      basicAuthUser?: string;
      enabled?: boolean;
    }
  ): { ok: boolean; domain?: ProxyDomain; error?: string } {
    const rec = this.state.domains.find((d) => d.id === id);
    if (!rec) return { ok: false, error: 'Domain route not found.' };

    if (patch.domain !== undefined) {
      const cleanDomain = patch.domain.trim().toLowerCase();
      if (!isValidDomainName(cleanDomain)) {
        return { ok: false, error: 'Invalid domain name.' };
      }
      if (this.state.domains.some((d) => d.id !== id && d.domain.toLowerCase() === cleanDomain)) {
        return { ok: false, error: `Domain "${cleanDomain}" already exists.` };
      }
      rec.domain = cleanDomain;
    }
    if (patch.targetJailJid !== undefined) {
      const jail = this.state.jails.find((j) => j.jid === Number(patch.targetJailJid));
      if (jail) {
        rec.targetJailJid = jail.jid;
        rec.targetJailName = jail.name;
        rec.upstreamIp = jail.vnet[0]?.ip || rec.upstreamIp;
      }
    }
    if (patch.upstreamPort !== undefined) {
      if (!isValidPort(Number(patch.upstreamPort))) {
        return { ok: false, error: 'Upstream port must be an integer between 1 and 65535.' };
      }
      rec.upstreamPort = Number(patch.upstreamPort);
    }
    if (typeof patch.ssl === 'boolean') rec.ssl = patch.ssl;
    if (typeof patch.forceHttps === 'boolean') rec.forceHttps = patch.forceHttps;
    if (typeof patch.http2 === 'boolean') rec.http2 = patch.http2;
    if (typeof patch.websockets === 'boolean') rec.websockets = patch.websockets;
    if (typeof patch.basicAuthEnabled === 'boolean') {
      if (patch.basicAuthEnabled && patch.basicAuthUser?.trim() && !isValidAuthUser(patch.basicAuthUser.trim())) {
        return { ok: false, error: 'Basic auth username must be 1–64 alphanumeric/._- characters.' };
      }
      rec.basicAuthEnabled = patch.basicAuthEnabled;
      rec.basicAuthUser = patch.basicAuthEnabled ? patch.basicAuthUser?.trim() || rec.basicAuthUser || 'admin' : undefined;
    }
    if (typeof patch.enabled === 'boolean') rec.enabled = patch.enabled;

    if (this.state.liveFreeBsdHost) {
      const res = applyDomainVhostLive(rec, this.buildNginxDomainConf(rec));
      if (!res.ok) {
        return { ok: false, error: `nginx reload failed: ${res.stderr || res.stdout}` };
      }
    }

    this.addLog('INFO', 'DAEMONS', `nginx-pm: updated ${rec.domain} -> ${rec.targetJailName}:${rec.upstreamPort}`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, domain: rec };
  }

  public toggleDomain(id: string): { ok: boolean } {
    const rec = this.state.domains.find((d) => d.id === id);
    if (rec) {
      rec.enabled = !rec.enabled;
      this.addLog('INFO', 'DAEMONS', `nginx-pm: ${rec.enabled ? 'enabled' : 'disabled'} proxy host ${rec.domain}`);
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  public deleteDomain(id: string): { ok: boolean } {
    const rec = this.state.domains.find((d) => d.id === id);
    this.state.domains = this.state.domains.filter((d) => d.id !== id);
    if (rec) {
      this.addLog('NOTICE', 'DAEMONS', `nginx-pm: removed proxy host ${rec.domain} and reloaded nginx`);
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  // Daemons
  public daemonAction(id: string, action: string): { ok: boolean; message: string } {
    const d = this.state.daemons.find((x) => x.id === id);
    if (!d) return { ok: false, message: 'Daemon not found' };
    if (this.state.liveFreeBsdHost) {
      const liveRes = daemonActionLive(d.id, action);
      this.addLog(liveRes.ok ? 'NOTICE' : 'PF BLOCK', 'DAEMONS', liveRes.message);
      this.persist();
      return liveRes;
    }
    const verb = action === 'test' ? 'configtest' : action;
    const msg = `rc.subr: service ${d.id} ${verb} -> OK (${d.name} ${d.version})`;
    this.addLog('NOTICE', 'DAEMONS', msg);
    this.persist();
    return { ok: true, message: msg };
  }

  public checkAllDaemons(): { ok: boolean; message: string } {
    if (this.state.liveFreeBsdHost) {
      const liveRes = checkAllDaemonsLive(this.state.daemons);
      this.addLog(liveRes.ok ? 'INFO' : 'PF BLOCK', 'DAEMONS', liveRes.message);
      this.persist();
      return liveRes;
    }
    const runningJails = this.state.jails.filter((j) => j.state === 'Running').length;
    const msg = `rc.subr: verified ${this.state.daemons.length} host daemons and ${runningJails} jailed rc.d services — all nominal`;
    this.addLog('INFO', 'DAEMONS', msg);
    this.persist();
    return { ok: true, message: msg };
  }

  // Environments (Portainer Endpoints)
  public addEnvironment(input: {
    name: string;
    hostname: string;
    endpointUrl: string;
    freebsdRelease?: string;
    zpool?: string;
  }): { ok: boolean; env?: EnvironmentNode; error?: string } {
    if (!input.name?.trim() || !input.hostname?.trim()) {
      return { ok: false, error: 'Node name and hostname are required.' };
    }
    const env: EnvironmentNode = {
      id: `env-${Date.now()}`,
      name: sanitizeHostname(input.name),
      hostname: input.hostname.trim(),
      endpointUrl: input.endpointUrl?.trim() || `ssh://root@${input.hostname.trim()}:22/bastille`,
      freebsdRelease: input.freebsdRelease?.trim() || '14.1-RELEASE-p2',
      arch: 'amd64',
      zpool: input.zpool?.trim() || 'zroot',
      cpuModel: 'AMD EPYC 7402P',
      cores: 8,
      ramTotalGb: 32,
      status: 'Online',
      liveExec: false,
    };
    this.state.environments.push(env);
    this.addLog('INFO', 'DAEMONS', `cluster: registered FreeBSD Bastille endpoint "${env.name}" (${env.endpointUrl})`);
    this.persist();
    return { ok: true, env };
  }

  public selectEnvironment(id: string): { ok: boolean; error?: string } {
    const found = this.state.environments.find((e) => e.id === id);
    if (!found) return { ok: false, error: 'Environment not found' };
    this.state.activeEnvironmentId = id;
    this.addLog('INFO', 'DAEMONS', `cluster: switched active control plane context to ${found.hostname}`);
    this.persist();
    return { ok: true };
  }

  public deleteEnvironment(id: string): { ok: boolean; error?: string } {
    if (this.state.environments.length <= 1) {
      return { ok: false, error: 'Cannot remove the last remaining FreeBSD host endpoint.' };
    }
    this.state.environments = this.state.environments.filter((e) => e.id !== id);
    if (this.state.activeEnvironmentId === id) {
      this.state.activeEnvironmentId = this.state.environments[0].id;
    }
    this.persist();
    return { ok: true };
  }

  // Sessions, Users & Settings
  public killSession(id: string): { ok: boolean; error?: string } {
    const s = this.state.sessions.find((x) => x.id === id);
    if (s && this.state.liveFreeBsdHost) {
      const res = killSessionLive(s.tty);
      if (!res.ok) {
        return { ok: false, error: `pkill failed on ${s.tty}: ${res.stderr || res.stdout}` };
      }
    }
    this.state.sessions = this.state.sessions.filter((x) => x.id !== id);
    if (s) {
      this.addLog('PF BLOCK', 'DAEMONS', `pkill: terminated ${s.tty} session for ${s.user} (${s.fromIp})`);
      this.persist();
    }
    return { ok: true };
  }

  public runUserPolicy(summary: string): { ok: boolean } {
    const safeSummary = sanitizeSingleLine(summary || 'Policy updated', 160);
    this.addLog('INFO', 'DAEMONS', `pw/auth: ${safeSummary}`);
    this.appendAuditEvent('pw/auth', safeSummary);
    this.persist();
    return { ok: true };
  }

  public updateSettings(next: Partial<HostSettings>): { ok: boolean; settings?: HostSettings; error?: string } {
    const updated: HostSettings = { ...this.state.settings };
    if (next.zpool !== undefined) {
      const zp = String(next.zpool).trim();
      if (!isValidZpoolName(zp)) {
        return { ok: false, error: 'Invalid ZFS pool name.' };
      }
      updated.zpool = zp;
    }
    if (next.baseRelease !== undefined) {
      const rel = String(next.baseRelease).trim();
      if (!isValidReleaseName(rel)) {
        return { ok: false, error: 'Invalid FreeBSD base release identifier.' };
      }
      updated.baseRelease = rel;
    }
    if (typeof next.linuxulatorEnabled === 'boolean') {
      updated.linuxulatorEnabled = next.linuxulatorEnabled;
    }
    if (next.defaultPfPolicy !== undefined) {
      if (next.defaultPfPolicy !== 'block-all-default' && next.defaultPfPolicy !== 'allow-outbound') {
        return { ok: false, error: 'Invalid default PF policy.' };
      }
      updated.defaultPfPolicy = next.defaultPfPolicy;
    }
    if (typeof next.enforceRctl === 'boolean') {
      updated.enforceRctl = next.enforceRctl;
    }

    this.state.settings = annotateEnvStatus(updated);
    this.addLog(
      'INFO',
      'DAEMONS',
      `bastille.conf: updated host defaults (zpool=${this.state.settings.zpool}, release=${this.state.settings.baseRelease})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, settings: this.state.settings };
  }

  // ==================== EXTENDED PLATFORM SETTINGS MUTATIONS ====================

  public setActiveProxyEngine(engine: string): { ok: boolean; error?: string } {
    const allowed: ReverseProxyEngine[] = ['nginx', 'caddy', 'apache24', 'haproxy', 'traefik', 'varnish7', 'h2o'];
    if (!allowed.includes(engine as ReverseProxyEngine)) {
      return { ok: false, error: 'Unsupported FreeBSD reverse proxy engine.' };
    }
    const target = engine as ReverseProxyEngine;
    this.state.settings.activeProxyEngine = target;
    const svc = this.state.settings.bsdServices.find((s) => s.proxyKey === target);
    if (svc) svc.installed = true;
    for (const cert of this.state.settings.ssl?.certificates || []) {
      if (cert.proxyEngine === 'active') {
        cert.lastDeployHook = getEngineDeployHook(target, certDomainSlug(cert.primaryDomain));
      }
    }
    this.addLog('NOTICE', 'DAEMONS', `proxy: switched active FreeBSD reverse proxy engine to ${svc?.name || target} (${svc?.portOrigin || target})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public toggleBsdService(serviceId: string, action: 'install' | 'remove'): { ok: boolean; error?: string } {
    const svc = this.state.settings.bsdServices.find((s) => s.id === serviceId);
    if (!svc) return { ok: false, error: 'Service package not found.' };
    if (action === 'remove' && svc.proxyKey && svc.proxyKey === this.state.settings.activeProxyEngine) {
      return { ok: false, error: `Cannot remove ${svc.name} while it is selected as the active reverse proxy engine.` };
    }
    svc.installed = action === 'install';
    this.addLog(
      'INFO',
      'DAEMONS',
      `pkg(8): ${action === 'install' ? 'installed' : 'removed'} ${svc.pkgName} (${svc.portOrigin})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public addCustomInstall(input: {
    name: string;
    sourceType: 'github' | 'url';
    url: string;
    installTarget?: 'host' | 'jail';
    installMethod?: 'pkg-add' | 'tarball' | 'git-build' | 'binary';
    sha256?: string;
  }): { ok: boolean; item?: CustomSourceInstall; error?: string } {
    const name = sanitizeSingleLine(input.name || '', 64).replace(/[^a-zA-Z0-9._-]/g, '-');
    if (name.length < 2) {
      return { ok: false, error: 'Package name must be at least 2 characters.' };
    }
    const sourceType: 'github' | 'url' = input.sourceType === 'github' ? 'github' : 'url';
    const urlCheck = validateSafeExternalUrl(input.url, { requireGithubHost: sourceType === 'github' });
    if (!urlCheck.ok) {
      return { ok: false, error: urlCheck.error };
    }
    const sha256 = (input.sha256 || '').trim();
    if (sha256 && !isValidSha256(sha256)) {
      return { ok: false, error: 'Optional SHA-256 must be a 64-character hexadecimal digest.' };
    }
    const allowedMethods = new Set(['pkg-add', 'tarball', 'git-build', 'binary']);
    const installMethod = allowedMethods.has(String(input.installMethod))
      ? (input.installMethod as CustomSourceInstall['installMethod'])
      : sourceType === 'github'
        ? 'git-build'
        : 'tarball';
    const installTarget: 'host' | 'jail' = input.installTarget === 'jail' ? 'jail' : 'host';

    const item: CustomSourceInstall = {
      id: `cust-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      sourceType,
      url: urlCheck.normalized,
      installTarget,
      installMethod,
      sha256: sha256 || undefined,
      status: 'Installed',
      createdAt: isoUtc(),
    };
    this.state.settings.customInstalls.unshift(item);
    this.addLog('INFO', 'DAEMONS', `custom-install: registered ${name} from ${sourceType} (${urlCheck.normalized})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, item };
  }

  public deleteCustomInstall(id: string): { ok: boolean } {
    this.state.settings.customInstalls = this.state.settings.customInstalls.filter((c) => c.id !== id);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public upsertAiEndpoint(input: {
    id?: string;
    name: string;
    provider: AiProviderKind;
    model: string;
    baseUrl?: string;
    apiKeyEnvVar?: string;
    thinkingLevel?: 'off' | 'low' | 'medium' | 'high';
    roleHint?: AiWorkspaceArea | 'general';
    enabled?: boolean;
  }): { ok: boolean; endpoint?: AiEndpointConfig; error?: string } {
    const name = sanitizeSingleLine(input.name || '', 64);
    const model = sanitizeSingleLine(input.model || '', 80);
    if (name.length < 2) return { ok: false, error: 'Endpoint name is required.' };
    if (model.length < 2) return { ok: false, error: 'Model ID is required.' };

    const providers: AiProviderKind[] = ['gemini', 'kiro', 'openai-compatible', 'anthropic', 'openrouter', 'ollama'];
    const provider: AiProviderKind = providers.includes(input.provider) ? input.provider : 'openai-compatible';

    const defaultBaseUrl: Record<AiProviderKind, string> = {
      gemini: 'https://generativelanguage.googleapis.com',
      kiro: 'https://api.kiro.dev/v1',
      'openai-compatible': 'https://api.openai.com/v1',
      anthropic: 'https://api.anthropic.com/v1',
      openrouter: 'https://openrouter.ai/api/v1',
      ollama: 'http://127.0.0.1:11434/v1',
    };
    const baseUrlRaw = (input.baseUrl || defaultBaseUrl[provider]).trim();
    const urlCheck = validateSafeExternalUrl(baseUrlRaw, { allowHttpLocal: provider === 'ollama' });
    if (!urlCheck.ok) {
      return { ok: false, error: `Endpoint URL: ${urlCheck.error}` };
    }

    const defaultEnvMap: Record<AiProviderKind, string> = {
      gemini: 'GEMINI_API_KEY',
      kiro: 'KIRO_API_KEY',
      'openai-compatible': 'OPENAI_API_KEY',
      anthropic: 'ANTHROPIC_API_KEY',
      openrouter: 'OPENROUTER_API_KEY',
      ollama: 'OLLAMA_API_KEY',
    };
    const apiKeyEnvVar = (input.apiKeyEnvVar || defaultEnvMap[provider]).trim();
    if (provider !== 'ollama' && !isValidEnvVarName(apiKeyEnvVar)) {
      return { ok: false, error: 'API key env var name must be UPPER_SNAKE_CASE (e.g. GEMINI_API_KEY, KIRO_API_KEY).' };
    }

    const allowedThinking = new Set(['off', 'low', 'medium', 'high']);
    const thinkingLevel = allowedThinking.has(String(input.thinkingLevel))
      ? (input.thinkingLevel as AiEndpointConfig['thinkingLevel'])
      : 'low';
    const allowedRoles = new Set(['thinking', 'working', 'audit', 'triage', 'general']);
    const roleHint = allowedRoles.has(String(input.roleHint))
      ? (input.roleHint as AiEndpointConfig['roleHint'])
      : 'general';

    const existing = input.id ? this.state.settings.ai.endpoints.find((e) => e.id === input.id) : null;
    if (existing) {
      existing.name = name;
      existing.provider = provider;
      existing.model = model;
      existing.baseUrl = urlCheck.normalized;
      existing.apiKeyEnvVar = apiKeyEnvVar;
      existing.thinkingLevel = thinkingLevel;
      existing.roleHint = roleHint;
      existing.enabled = typeof input.enabled === 'boolean' ? input.enabled : existing.enabled;
      annotateEnvStatus(this.state.settings);
      this.addLog('INFO', 'DAEMONS', `ai-router: updated endpoint "${name}" (${provider}/${model})`);
      this.persist();
      return { ok: true, endpoint: existing };
    }

    const endpoint: AiEndpointConfig = {
      id: `ai-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      provider,
      model,
      baseUrl: urlCheck.normalized,
      apiKeyEnvVar,
      thinkingLevel,
      roleHint,
      enabled: input.enabled !== false,
    };
    this.state.settings.ai.endpoints.push(endpoint);
    annotateEnvStatus(this.state.settings);
    this.addLog('INFO', 'DAEMONS', `ai-router: added endpoint "${name}" (${provider}/${model})`);
    this.persist();
    return { ok: true, endpoint };
  }

  public deleteAiEndpoint(id: string): { ok: boolean; error?: string } {
    if (this.state.settings.ai.endpoints.length <= 1) {
      return { ok: false, error: 'At least one AI endpoint must remain configured.' };
    }
    this.state.settings.ai.endpoints = this.state.settings.ai.endpoints.filter((e) => e.id !== id);
    const fallbackId = this.state.settings.ai.endpoints[0].id;
    const r = this.state.settings.ai.routing;
    if (r.thinking === id) r.thinking = fallbackId;
    if (r.working === id) r.working = fallbackId;
    if (r.audit === id) r.audit = fallbackId;
    if (r.triage === id) r.triage = fallbackId;
    this.persist();
    return { ok: true };
  }

  public updateAiRouting(routing: Partial<AiAreaRouting>): { ok: boolean; error?: string } {
    const validIds = new Set(this.state.settings.ai.endpoints.map((e) => e.id));
    const areas: (keyof AiAreaRouting)[] = ['thinking', 'working', 'audit', 'triage'];
    for (const area of areas) {
      const val = routing[area];
      if (val !== undefined) {
        if (!validIds.has(val)) {
          return { ok: false, error: `Selected endpoint for "${area}" does not exist.` };
        }
        this.state.settings.ai.routing[area] = val;
      }
    }
    this.addLog('INFO', 'DAEMONS', 'ai-router: updated multi-model area routing assignments');
    this.persist();
    return { ok: true };
  }

  public updateAlertsSettings(input: Partial<AlertsSettings>): { ok: boolean; error?: string } {
    const cur = this.state.settings.alerts;
    if (input.adminEmail !== undefined) {
      const em = String(input.adminEmail).trim();
      if (!isValidEmail(em)) return { ok: false, error: 'Admin email must be a valid email address.' };
      cur.adminEmail = em;
    }
    if (input.ccEmails !== undefined) {
      const rawCc = String(input.ccEmails).trim();
      if (rawCc) {
        const list = rawCc.split(',').map((s) => s.trim()).filter(Boolean);
        if (list.some((e) => !isValidEmail(e))) {
          return { ok: false, error: 'CC emails must be a comma-separated list of valid email addresses.' };
        }
        cur.ccEmails = list.join(', ');
      } else {
        cur.ccEmails = '';
      }
    }
    if (input.mailTransport !== undefined) {
      cur.mailTransport = input.mailTransport === 'smtp-relay' ? 'smtp-relay' : 'local-postfix';
    }
    if (input.smtpHost !== undefined) {
      cur.smtpHost = sanitizeSingleLine(input.smtpHost, 128);
    }
    if (input.smtpPort !== undefined) {
      const port = Number(input.smtpPort);
      if (!isValidPort(port)) return { ok: false, error: 'SMTP port must be between 1 and 65535.' };
      cur.smtpPort = port;
    }
    if (input.smtpFrom !== undefined) {
      const from = String(input.smtpFrom).trim();
      if (!isValidEmail(from)) return { ok: false, error: 'From address must be a valid email address.' };
      cur.smtpFrom = from;
    }
    if (typeof input.smtpUseTls === 'boolean') cur.smtpUseTls = input.smtpUseTls;
    if (input.smtpUserEnvVar !== undefined && input.smtpUserEnvVar.trim()) {
      if (!isValidEnvVarName(input.smtpUserEnvVar)) return { ok: false, error: 'Invalid SMTP user env var name.' };
      cur.smtpUserEnvVar = input.smtpUserEnvVar.trim();
    }
    if (input.smtpPassEnvVar !== undefined && input.smtpPassEnvVar.trim()) {
      if (!isValidEnvVarName(input.smtpPassEnvVar)) return { ok: false, error: 'Invalid SMTP password env var name.' };
      cur.smtpPassEnvVar = input.smtpPassEnvVar.trim();
    }
    if (typeof input.telegramEnabled === 'boolean') cur.telegramEnabled = input.telegramEnabled;
    if (input.telegramChatId !== undefined) {
      const chatId = String(input.telegramChatId).trim();
      if (cur.telegramEnabled && !isValidTelegramChatId(chatId)) {
        return { ok: false, error: 'Telegram chat/channel ID must be a numeric ID (e.g. -1001234567890) or @channel_name.' };
      }
      cur.telegramChatId = sanitizeSingleLine(chatId, 64);
    }
    if (input.telegramBotTokenEnvVar !== undefined && input.telegramBotTokenEnvVar.trim()) {
      if (!isValidEnvVarName(input.telegramBotTokenEnvVar)) {
        return { ok: false, error: 'Telegram bot token env var must be UPPER_SNAKE_CASE.' };
      }
      cur.telegramBotTokenEnvVar = input.telegramBotTokenEnvVar.trim();
    }
    if (typeof input.telegramSilent === 'boolean') cur.telegramSilent = input.telegramSilent;
    if (Array.isArray(input.rules)) {
      const byEvent = new Map(input.rules.map((r) => [r.event, r]));
      cur.rules = cur.rules.map((existingRule) => {
        const patch = byEvent.get(existingRule.event);
        if (!patch) return existingRule;
        return {
          ...existingRule,
          email: Boolean(patch.email),
          telegram: Boolean(patch.telegram),
        };
      });
    }

    annotateEnvStatus(this.state.settings);
    this.addLog(
      'INFO',
      'DAEMONS',
      `alerts: saved admin email (${cur.adminEmail}), transport=${cur.mailTransport}, telegram=${cur.telegramEnabled ? cur.telegramChatId : 'disabled'}`
    );
    this.persist();
    return { ok: true };
  }

  public triggerTestAlert(channel: 'email' | 'telegram' | 'both'): { ok: boolean; summary: string } {
    const cur = this.state.settings.alerts;
    const targets: string[] = [];
    if (channel === 'email' || channel === 'both') {
      targets.push(`email->${cur.adminEmail} (${cur.mailTransport})`);
    }
    if ((channel === 'telegram' || channel === 'both') && cur.telegramEnabled) {
      targets.push(`telegram->${cur.telegramChatId}`);
    }
    const summary =
      targets.length > 0
        ? `Dispatched test alert at ${isoUtc()} via ${targets.join(' & ')}`
        : `Dispatched local syslog test alert at ${isoUtc()} (enable Telegram or Email to route externally)`;
    cur.lastTestSummary = summary;
    this.addLog('POSTFIX', 'DAEMONS', `alerts-test: ${summary}`);
    this.persist();
    return { ok: true, summary };
  }

  public updateLogRotation(input: Partial<LogRotationSettings>): { ok: boolean; error?: string } {
    const cur = this.state.settings.logRotation;
    const levels = new Set(['debug', 'info', 'notice', 'warning', 'err']);
    const schedules = new Set(['hourly', 'daily', 'weekly', 'size-only']);
    const compressions = new Set(['zstd', 'gzip', 'bzip2', 'none']);

    if (input.syslogLevel && levels.has(input.syslogLevel)) cur.syslogLevel = input.syslogLevel;
    if (input.schedule && schedules.has(input.schedule)) cur.schedule = input.schedule;
    if (input.compression && compressions.has(input.compression)) cur.compression = input.compression;
    if (input.maxSizeMb !== undefined) {
      cur.maxSizeMb = Math.max(1, Math.min(2048, Math.round(Number(input.maxSizeMb) || 50)));
    }
    if (input.retainCount !== undefined) {
      cur.retainCount = Math.max(1, Math.min(365, Math.round(Number(input.retainCount) || 14)));
    }
    if (input.retainDays !== undefined) {
      cur.retainDays = Math.max(1, Math.min(3650, Math.round(Number(input.retainDays) || 30)));
    }
    if (typeof input.rotateJails === 'boolean') cur.rotateJails = input.rotateJails;
    if (typeof input.rotatePflog === 'boolean') cur.rotatePflog = input.rotatePflog;
    if (typeof input.rotateProxy === 'boolean') cur.rotateProxy = input.rotateProxy;
    if (typeof input.rotateAudit === 'boolean') cur.rotateAudit = input.rotateAudit;
    if (input.remoteSyslogTarget !== undefined) {
      cur.remoteSyslogTarget = sanitizeSingleLine(input.remoteSyslogTarget, 128);
    }

    this.addLog(
      'INFO',
      'DAEMONS',
      `newsyslog: updated rotation (${cur.schedule}, ${cur.maxSizeMb}MB, keep ${cur.retainCount} archives / ${cur.retainDays}d, ${cur.compression})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public addScopedUser(input: {
    username: string;
    email: string;
    role: ScopedUserAccount['role'];
    allowedDomains?: string[];
    allowedStacks?: string[];
    permissions?: Partial<ScopedUserAccount['permissions']>;
  }): { ok: boolean; user?: ScopedUserAccount; error?: string } {
    const username = (input.username || '').trim();
    if (!isValidAuthUser(username)) {
      return { ok: false, error: 'Username must be 1–64 alphanumeric/._- characters.' };
    }
    if (this.state.settings.scopedUsers.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
      return { ok: false, error: `User "${username}" already exists.` };
    }
    const email = (input.email || '').trim();
    if (!isValidEmail(email)) {
      return { ok: false, error: 'Valid operator email address is required.' };
    }
    const allowedRoles: ScopedUserAccount['role'][] = ['admin', 'domain-operator', 'jail-operator', 'auditor'];
    const role: ScopedUserAccount['role'] = allowedRoles.includes(input.role) ? input.role : 'domain-operator';

    const validDomains = new Set(this.state.domains.map((d) => d.domain));
    const validStacks = new Set(this.state.stacks.map((s) => s.name));
    const allowedDomains = Array.isArray(input.allowedDomains)
      ? input.allowedDomains.filter((d) => validDomains.has(d))
      : [];
    const allowedStacks = Array.isArray(input.allowedStacks)
      ? input.allowedStacks.filter((s) => validStacks.has(s))
      : [];

    const p = input.permissions || {};
    const user: ScopedUserAccount = {
      id: `usr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      username,
      email,
      role,
      enabled: true,
      allowedDomains,
      allowedStacks,
      permissions: {
        editStacks: role === 'admin' ? true : Boolean(p.editStacks),
        manageDomains: role === 'admin' ? true : Boolean(p.manageDomains),
        controlJails: role === 'admin' ? true : Boolean(p.controlJails),
        viewLogsAndShell: role === 'admin' ? true : Boolean(p.viewLogsAndShell),
        manageFirewall: role === 'admin' ? true : Boolean(p.manageFirewall),
        manageHostSettings: role === 'admin',
      },
      createdAt: isoUtc(),
    };
    this.state.settings.scopedUsers.unshift(user);
    this.addLog(
      'INFO',
      'DAEMONS',
      `rbac: added user "${username}" (role=${role}, domains=${allowedDomains.join(',') || 'all'}, editStacks=${user.permissions.editStacks})`
    );
    this.persist();
    return { ok: true, user };
  }

  public toggleScopedUser(id: string): { ok: boolean } {
    const u = this.state.settings.scopedUsers.find((x) => x.id === id);
    if (u) {
      u.enabled = !u.enabled;
      this.addLog('INFO', 'DAEMONS', `rbac: ${u.enabled ? 'enabled' : 'disabled'} user "${u.username}"`);
      this.persist();
    }
    return { ok: true };
  }

  public deleteScopedUser(id: string): { ok: boolean } {
    const u = this.state.settings.scopedUsers.find((x) => x.id === id);
    this.state.settings.scopedUsers = this.state.settings.scopedUsers.filter((x) => x.id !== id);
    if (u) {
      this.addLog('NOTICE', 'DAEMONS', `rbac: removed scoped user "${u.username}"`);
      this.persist();
    }
    return { ok: true };
  }

  public updatePolicyRules(input: Partial<BasicPolicyRules>): { ok: boolean; error?: string } {
    const cur = this.state.settings.policies;
    if (typeof input.defaultDenyInboundPf === 'boolean') cur.defaultDenyInboundPf = input.defaultDenyInboundPf;
    if (typeof input.blockPrivilegedContainers === 'boolean') cur.blockPrivilegedContainers = input.blockPrivilegedContainers;
    if (typeof input.enforceReadOnlyWebRoot === 'boolean') cur.enforceReadOnlyWebRoot = input.enforceReadOnlyWebRoot;
    if (typeof input.requireHttpsTls13 === 'boolean') cur.requireHttpsTls13 = input.requireHttpsTls13;
    if (typeof input.requirePortBasicAuth === 'boolean') cur.requirePortBasicAuth = input.requirePortBasicAuth;
    if (typeof input.enforceRctlQuotas === 'boolean') {
      cur.enforceRctlQuotas = input.enforceRctlQuotas;
      this.state.settings.enforceRctl = input.enforceRctlQuotas;
    }
    if (typeof input.autoSnapshotBeforeDeploy === 'boolean') cur.autoSnapshotBeforeDeploy = input.autoSnapshotBeforeDeploy;
    if (input.maxFailedLogins !== undefined) {
      cur.maxFailedLogins = Math.max(3, Math.min(20, Math.round(Number(input.maxFailedLogins) || 8)));
    }
    if (input.sessionTimeoutHours !== undefined) {
      cur.sessionTimeoutHours = Math.max(1, Math.min(168, Math.round(Number(input.sessionTimeoutHours) || 12)));
    }
    if (input.allowedAdminCidrs !== undefined) {
      const raw = String(input.allowedAdminCidrs).trim();
      if (raw) {
        const cidrs = raw.split(',').map((s) => s.trim()).filter(Boolean);
        if (cidrs.some((c) => !isValidCidr(c) && !isValidIpv4(c))) {
          return { ok: false, error: 'Allowed Admin CIDRs must be valid IPv4 addresses or CIDR blocks.' };
        }
        cur.allowedAdminCidrs = cidrs.join(', ');
      } else {
        cur.allowedAdminCidrs = '';
      }
    }

    this.addLog('INFO', 'DAEMONS', `policy: updated baseline FreeBSD security policy rules (maxLogins=${cur.maxFailedLogins}, tls13=${cur.requireHttpsTls13})`);
    this.persist();
    return { ok: true };
  }

  public addPkgRepo(input: {
    name: string;
    ecosystem: 'freebsd-pkg' | 'alpine-apk';
    url: string;
    mirrorType?: 'srv' | 'http' | 'none';
    signatureType?: 'fingerprints' | 'pubkey' | 'none';
    priority?: number;
  }): { ok: boolean; repo?: PkgRepoEntry; error?: string } {
    const name = (input.name || '').trim();
    if (!isValidRepoName(name)) {
      return { ok: false, error: 'Repository name must start with a letter and use alphanumeric/._- characters.' };
    }
    if (this.state.settings.pkgRepos.some((r) => r.name.toLowerCase() === name.toLowerCase())) {
      return { ok: false, error: `Repository "${name}" already exists.` };
    }
    const ecosystem: 'freebsd-pkg' | 'alpine-apk' =
      input.ecosystem === 'alpine-apk' ? 'alpine-apk' : 'freebsd-pkg';
    const urlCheck = validateSafeExternalUrl(input.url, {
      allowPkgScheme: ecosystem === 'freebsd-pkg',
      allowHttpLocal: true,
    });
    if (!urlCheck.ok) {
      return { ok: false, error: urlCheck.error };
    }
    const mirrorType =
      input.mirrorType === 'srv' || input.mirrorType === 'http' || input.mirrorType === 'none'
        ? input.mirrorType
        : ecosystem === 'freebsd-pkg'
          ? 'srv'
          : 'http';
    const signatureType =
      input.signatureType === 'fingerprints' || input.signatureType === 'pubkey' || input.signatureType === 'none'
        ? input.signatureType
        : ecosystem === 'freebsd-pkg'
          ? 'fingerprints'
          : 'pubkey';

    const repo: PkgRepoEntry = {
      id: `repo-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      ecosystem,
      url: urlCheck.normalized,
      mirrorType,
      signatureType,
      priority: Math.max(0, Math.min(100, Math.round(Number(input.priority) || 25))),
      enabled: true,
      builtIn: false,
    };
    this.state.settings.pkgRepos.push(repo);
    this.addLog('INFO', 'DAEMONS', `pkg-repo: added ${ecosystem} repository "${name}" (${urlCheck.normalized})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, repo };
  }

  public togglePkgRepo(id: string): { ok: boolean } {
    const r = this.state.settings.pkgRepos.find((x) => x.id === id);
    if (r) {
      r.enabled = !r.enabled;
      this.addLog('INFO', 'DAEMONS', `pkg-repo: ${r.enabled ? 'enabled' : 'disabled'} repository "${r.name}"`);
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  public deletePkgRepo(id: string): { ok: boolean; error?: string } {
    const r = this.state.settings.pkgRepos.find((x) => x.id === id);
    if (!r) return { ok: false, error: 'Repository not found.' };
    this.state.settings.pkgRepos = this.state.settings.pkgRepos.filter((x) => x.id !== id);
    this.addLog('NOTICE', 'DAEMONS', `pkg-repo: removed repository "${r.name}"`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public updateBackupSettings(input: Partial<BackupSettings>): { ok: boolean; error?: string } {
    const cur = this.state.settings.backups;
    if (typeof input.enabled === 'boolean') cur.enabled = input.enabled;
    if (input.schedule === 'hourly' || input.schedule === 'daily' || input.schedule === 'weekly') {
      cur.schedule = input.schedule;
    }
    if (input.timeUtc !== undefined && /^\d{2}:\d{2}$/.test(String(input.timeUtc).trim())) {
      cur.timeUtc = String(input.timeUtc).trim();
    }
    if (input.compression === 'zstd' || input.compression === 'gzip' || input.compression === 'lz4') {
      cur.compression = input.compression;
    }
    if (typeof input.encryptArchives === 'boolean') cur.encryptArchives = input.encryptArchives;
    if (input.encryptionEnvVar !== undefined && input.encryptionEnvVar.trim()) {
      if (!isValidEnvVarName(input.encryptionEnvVar)) {
        return { ok: false, error: 'Encryption passphrase env var must be UPPER_SNAKE_CASE.' };
      }
      cur.encryptionEnvVar = input.encryptionEnvVar.trim();
    }
    if (typeof input.includeJails === 'boolean') cur.includeJails = input.includeJails;
    if (typeof input.includeVolumes === 'boolean') cur.includeVolumes = input.includeVolumes;
    if (typeof input.includeConfigs === 'boolean') cur.includeConfigs = input.includeConfigs;
    if (typeof input.includeProxyCerts === 'boolean') cur.includeProxyCerts = input.includeProxyCerts;
    if (input.keepHourly !== undefined) cur.keepHourly = Math.max(0, Math.min(168, Math.round(Number(input.keepHourly) || 0)));
    if (input.keepDaily !== undefined) cur.keepDaily = Math.max(1, Math.min(90, Math.round(Number(input.keepDaily) || 7)));
    if (input.keepWeekly !== undefined) cur.keepWeekly = Math.max(0, Math.min(52, Math.round(Number(input.keepWeekly) || 4)));
    if (input.keepMonthly !== undefined) cur.keepMonthly = Math.max(0, Math.min(36, Math.round(Number(input.keepMonthly) || 3)));
    if (input.deleteLocalAfterDays !== undefined) {
      cur.deleteLocalAfterDays = Math.max(1, Math.min(3650, Math.round(Number(input.deleteLocalAfterDays) || 30)));
    }
    if (input.deleteRemoteAfterDays !== undefined) {
      cur.deleteRemoteAfterDays = Math.max(1, Math.min(3650, Math.round(Number(input.deleteRemoteAfterDays) || 90)));
    }
    if (input.maxLocalStorageGb !== undefined) {
      cur.maxLocalStorageGb = Math.max(5, Math.min(100000, Math.round(Number(input.maxLocalStorageGb) || 250)));
    }

    annotateEnvStatus(this.state.settings);
    this.addLog(
      'ZFS SCRUB',
      'DAEMONS',
      `backup-policy: updated (${cur.schedule} @ ${cur.timeUtc} UTC, keep ${cur.keepDaily}d/${cur.keepWeekly}w/${cur.keepMonthly}m, local purge ${cur.deleteLocalAfterDays}d)`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public addBackupRemote(input: {
    name: string;
    provider: BackupRemoteProvider;
    remotePath: string;
    authEnvVar?: string;
    bandwidthLimitMbps?: number;
    uploadAfterBackup?: boolean;
    autoPruneRemote?: boolean;
  }): { ok: boolean; remote?: BackupRemoteTarget; error?: string } {
    const name = sanitizeSingleLine(input.name || '', 64);
    const remotePath = sanitizeSingleLine(input.remotePath || '', 240);
    if (name.length < 2) return { ok: false, error: 'Remote target name is required.' };
    if (remotePath.length < 3 || /\s/.test(remotePath)) {
      return { ok: false, error: 'Remote path must be a valid rclone/SFTP path without spaces (e.g. gdrive:/FreeBSD-Backups).' };
    }
    const providers: BackupRemoteProvider[] = ['gdrive', 's3', 'sftp', 'webdav'];
    const provider: BackupRemoteProvider = providers.includes(input.provider) ? input.provider : 'gdrive';
    const defaultEnv: Record<BackupRemoteProvider, string> = {
      gdrive: 'RCLONE_CONFIG_GDRIVE_TOKEN',
      s3: 'AWS_SECRET_ACCESS_KEY',
      sftp: 'BACKUP_SSH_KEY_PATH',
      webdav: 'WEBDAV_BACKUP_PASSWORD',
    };
    const authEnvVar = (input.authEnvVar || defaultEnv[provider]).trim();
    if (!isValidEnvVarName(authEnvVar)) {
      return { ok: false, error: 'Auth env var name must be UPPER_SNAKE_CASE.' };
    }

    const remote: BackupRemoteTarget = {
      id: `rem-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      provider,
      remotePath,
      authEnvVar,
      bandwidthLimitMbps: Math.max(0, Math.min(10000, Math.round(Number(input.bandwidthLimitMbps) || 25))),
      uploadAfterBackup: input.uploadAfterBackup !== false,
      autoPruneRemote: input.autoPruneRemote !== false,
      enabled: true,
    };
    this.state.settings.backups.remotes.push(remote);
    annotateEnvStatus(this.state.settings);
    this.addLog('INFO', 'DAEMONS', `backup-remote: added ${provider} target "${name}" (${remotePath})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, remote };
  }

  public toggleBackupRemote(id: string): { ok: boolean } {
    const rem = this.state.settings.backups.remotes.find((r) => r.id === id);
    if (rem) {
      rem.enabled = !rem.enabled;
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  public deleteBackupRemote(id: string): { ok: boolean } {
    this.state.settings.backups.remotes = this.state.settings.backups.remotes.filter((r) => r.id !== id);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public runBackupNow(): { ok: boolean; record: BackupSettings['history'][number] } {
    const b = this.state.settings.backups;
    const scopes: string[] = [];
    if (b.includeJails) scopes.push(`${this.state.settings.zpool}/jails`);
    if (b.includeVolumes) scopes.push('volumes');
    if (b.includeConfigs) scopes.push('/etc');
    if (b.includeProxyCerts) scopes.push('certs');
    const sizeMb = Math.max(
      120,
      Math.round(this.state.datasets.reduce((acc, d) => acc + d.usedGb * 180, 320))
    );
    const activeRemotes = b.remotes.filter((r) => r.enabled);
    const record = {
      id: `bkp-${new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14)}`,
      timestamp: isoUtc(),
      scope: scopes.join(' + ') || 'host configs',
      sizeMb,
      compression: b.compression,
      encrypted: b.encryptArchives,
      localState: 'Stored' as const,
      remoteUploads: activeRemotes.map((r) => ({
        targetId: r.id,
        targetName: r.name,
        status: r.uploadAfterBackup ? ('Uploaded' as const) : ('Pending' as const),
      })),
    };
    b.history.unshift(record);
    if (b.history.length > 50) b.history = b.history.slice(0, 50);
    this.addLog(
      'ZFS SCRUB',
      'DAEMONS',
      `backup-restore: created snapshot archive ${record.id} (${sizeMb} MB, ${b.compression}${b.encryptArchives ? ', encrypted' : ''})`
    );
    this.persist();
    return { ok: true, record };
  }

  public pruneBackupsNow(): { ok: boolean; prunedCount: number; reclaimedMb: number } {
    const b = this.state.settings.backups;
    const res = pruneBackupsByPolicy(b.history, b);
    b.history = res.updated;
    this.addLog(
      'ZFS SCRUB',
      'DAEMONS',
      `backup-rotate: pruned ${res.prunedCount} archive(s) and reclaimed ${res.reclaimedMb} MB local storage`
    );
    this.persist();
    return { ok: true, prunedCount: res.prunedCount, reclaimedMb: res.reclaimedMb };
  }

  public uploadPendingBackups(): { ok: boolean; uploadedCount: number } {
    const b = this.state.settings.backups;
    const enabledRemotes = b.remotes.filter((r) => r.enabled);
    let uploadedCount = 0;
    for (const rec of b.history) {
      for (const rem of enabledRemotes) {
        const existing = rec.remoteUploads.find((u) => u.targetId === rem.id);
        if (!existing) {
          rec.remoteUploads.push({ targetId: rem.id, targetName: rem.name, status: 'Uploaded' });
          uploadedCount++;
        } else if (existing.status !== 'Uploaded') {
          existing.status = 'Uploaded';
          uploadedCount++;
        }
      }
    }
    this.addLog('INFO', 'DAEMONS', `rclone: synced ${uploadedCount} pending backup artifact(s) to remote storage`);
    this.persist();
    return { ok: true, uploadedCount };
  }

  public deleteBackupRecord(id: string): { ok: boolean } {
    const rec = this.state.settings.backups.history.find((h) => h.id === id);
    this.state.settings.backups.history = this.state.settings.backups.history.filter((h) => h.id !== id);
    if (rec) {
      this.addLog('NOTICE', 'DAEMONS', `backup-restore: deleted backup archive ${rec.id}`);
      this.persist();
    }
    return { ok: true };
  }

  // ==================== LET'S ENCRYPT / ACME MULTI-ENGINE SSL ====================

  public updateSslSettings(
    patch: Partial<SslPlatformSettings>
  ): { ok: boolean; error?: string } {
    const cur = this.state.settings.ssl;
    const acmeEmail = String(patch.acmeEmail ?? cur.acmeEmail).trim();
    if (!isValidEmail(acmeEmail)) {
      return { ok: false, error: 'Enter a valid ACME account email address.' };
    }

    const validCas: SslCaProvider[] = ['letsencrypt-prod', 'letsencrypt-staging', 'zerossl'];
    const caProvider: SslCaProvider = validCas.includes(patch.caProvider as SslCaProvider)
      ? (patch.caProvider as SslCaProvider)
      : cur.caProvider;

    const validKeys: SslKeyType[] = ['ec-256', 'ec-384', 'rsa-2048', 'rsa-4096'];
    const keyType: SslKeyType = validKeys.includes(patch.keyType as SslKeyType)
      ? (patch.keyType as SslKeyType)
      : cur.keyType;

    const validHeaders: SslRealIpHeader[] = ['CF-Connecting-IP', 'X-Forwarded-For', 'X-Real-IP'];
    const realIpHeader: SslRealIpHeader = validHeaders.includes(patch.realIpHeader as SslRealIpHeader)
      ? (patch.realIpHeader as SslRealIpHeader)
      : cur.realIpHeader;

    const trustedProxyCidrs = String(patch.trustedProxyCidrs ?? cur.trustedProxyCidrs).trim();
    if (!isValidCidrList(trustedProxyCidrs)) {
      return {
        ok: false,
        error: 'Trusted proxy CIDRs must be comma-separated IPv4/IPv6 addresses or CIDR blocks.',
      };
    }

    const validDnsProviders = new Set(SSL_DNS_PROVIDERS.map((p) => p.id));
    const defaultDnsProvider: SslDnsProvider = validDnsProviders.has(
      patch.defaultDnsProvider as SslDnsProvider
    )
      ? (patch.defaultDnsProvider as SslDnsProvider)
      : cur.defaultDnsProvider;

    const defaultDnsEnvVar = String(patch.defaultDnsEnvVar ?? cur.defaultDnsEnvVar)
      .trim()
      .toUpperCase();
    if (!isValidEnvVarName(defaultDnsEnvVar)) {
      return {
        ok: false,
        error: 'Default DNS API env variable must use UPPER_SNAKE_CASE (e.g. CF_API_TOKEN).',
      };
    }

    this.state.settings.ssl = {
      ...cur,
      acmeEmail,
      caProvider,
      keyType,
      autoRenewEnabled:
        typeof patch.autoRenewEnabled === 'boolean' ? patch.autoRenewEnabled : cur.autoRenewEnabled,
      renewBeforeDays: Math.max(7, Math.min(85, Math.round(Number(patch.renewBeforeDays ?? cur.renewBeforeDays) || 30))),
      behindCloudDefault:
        typeof patch.behindCloudDefault === 'boolean'
          ? patch.behindCloudDefault
          : cur.behindCloudDefault,
      trustCloudflareIps:
        typeof patch.trustCloudflareIps === 'boolean'
          ? patch.trustCloudflareIps
          : cur.trustCloudflareIps,
      proxyProtocolV2:
        typeof patch.proxyProtocolV2 === 'boolean' ? patch.proxyProtocolV2 : cur.proxyProtocolV2,
      realIpHeader,
      trustedProxyCidrs,
      defaultDnsProvider,
      defaultDnsEnvVar,
    };

    this.addLog(
      'INFO',
      'DAEMONS',
      `acme-ssl: updated global Let's Encrypt settings (ca=${caProvider}, behindCloud=${this.state.settings.ssl.behindCloudDefault}, dns=${defaultDnsProvider})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public issueSslCertificate(input: {
    primaryDomain: string;
    sans?: string[] | string;
    challengeMode?: SslChallengeMode;
    dnsProvider?: SslDnsProvider;
    dnsApiEnvVar?: string;
    proxyEngine?: ReverseProxyEngine | 'active';
    behindCloud?: boolean;
    forceHttps?: boolean;
    hstsEnabled?: boolean;
    http2Enabled?: boolean;
    autoRenew?: boolean;
    keyType?: SslKeyType;
  }): { ok: boolean; certificate?: SslCertificateRecord; error?: string } {
    const primaryDomain = String(input.primaryDomain || '').trim().toLowerCase();
    if (!isValidCertDomain(primaryDomain)) {
      return {
        ok: false,
        error: 'Enter a valid domain or wildcard (e.g. app.example.com or *.cloud.example.com).',
      };
    }

    const rawSans = Array.isArray(input.sans)
      ? input.sans
      : String(input.sans || '')
          .split(/[,\s]+/)
          .filter(Boolean);
    const sans: string[] = [];
    for (const s of rawSans) {
      const clean = String(s).trim().toLowerCase();
      if (!clean || clean === primaryDomain) continue;
      if (!isValidCertDomain(clean)) {
        return { ok: false, error: `Invalid SAN domain "${clean}".` };
      }
      if (!sans.includes(clean)) sans.push(clean);
    }
    if (sans.length > 12) {
      return { ok: false, error: 'Maximum 12 Subject Alternative Names (SANs) per certificate.' };
    }

    const validModes: SslChallengeMode[] = [
      'direct-http01',
      'direct-tls-alpn01',
      'behind-cloud-dns01',
    ];
    const challengeMode: SslChallengeMode = validModes.includes(
      input.challengeMode as SslChallengeMode
    )
      ? (input.challengeMode as SslChallengeMode)
      : 'direct-http01';

    const wildcard = primaryDomain.startsWith('*.') || sans.some((s) => s.startsWith('*.'));
    if (wildcard && challengeMode !== 'behind-cloud-dns01') {
      return {
        ok: false,
        error:
          "Let's Encrypt requires Behind-Cloud DNS-01 challenge for wildcard (*.domain) certificates.",
      };
    }

    const validDnsProviders = new Set(SSL_DNS_PROVIDERS.map((p) => p.id));
    let dnsProvider: SslDnsProvider | undefined;
    let dnsApiEnvVar: string | undefined;
    if (challengeMode === 'behind-cloud-dns01') {
      dnsProvider = validDnsProviders.has(input.dnsProvider as SslDnsProvider)
        ? (input.dnsProvider as SslDnsProvider)
        : this.state.settings.ssl.defaultDnsProvider;
      const provMeta = SSL_DNS_PROVIDERS.find((p) => p.id === dnsProvider);
      dnsApiEnvVar = String(
        input.dnsApiEnvVar || provMeta?.defaultEnvVar || this.state.settings.ssl.defaultDnsEnvVar
      )
        .trim()
        .toUpperCase();
      if (!isValidEnvVarName(dnsApiEnvVar)) {
        return {
          ok: false,
          error: 'DNS API token env variable must use UPPER_SNAKE_CASE (e.g. CF_API_TOKEN).',
        };
      }
    }

    const proxyEngine: ReverseProxyEngine | 'active' =
      input.proxyEngine === 'active' ||
      VALID_PROXY_ENGINES.includes(input.proxyEngine as ReverseProxyEngine)
        ? (input.proxyEngine as ReverseProxyEngine | 'active')
        : 'active';

    const resolvedEngine: ReverseProxyEngine =
      proxyEngine === 'active' ? this.state.settings.activeProxyEngine : proxyEngine;

    const validKeys: SslKeyType[] = ['ec-256', 'ec-384', 'rsa-2048', 'rsa-4096'];
    const keyType: SslKeyType = validKeys.includes(input.keyType as SslKeyType)
      ? (input.keyType as SslKeyType)
      : this.state.settings.ssl.keyType;

    const now = new Date();
    const expiry = new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000);
    const ca = this.state.settings.ssl.caProvider;
    const issuer =
      ca === 'letsencrypt-staging'
        ? "Let's Encrypt Staging (STAGING)"
        : ca === 'zerossl'
          ? 'ZeroSSL ACME ECC'
          : "Let's Encrypt Production (E6)";

    const slug = certDomainSlug(primaryDomain);
    const cert: SslCertificateRecord = {
      id: `cert-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
      primaryDomain,
      sans,
      challengeMode,
      dnsProvider,
      dnsApiEnvVar,
      proxyEngine,
      behindCloud:
        challengeMode === 'behind-cloud-dns01'
          ? true
          : typeof input.behindCloud === 'boolean'
            ? input.behindCloud
            : this.state.settings.ssl.behindCloudDefault,
      forceHttps: input.forceHttps !== false,
      hstsEnabled: input.hstsEnabled !== false,
      http2Enabled: input.http2Enabled !== false,
      wildcard,
      status: ca === 'letsencrypt-staging' ? 'Staging' : 'Active',
      issuer,
      keyType,
      issuedAt: isoUtc(),
      expiresAt: expiry.toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
      autoRenew: input.autoRenew !== false,
      lastDeployHook: getEngineDeployHook(resolvedEngine, slug),
    };

    const existingIdx = this.state.settings.ssl.certificates.findIndex(
      (c) => c.primaryDomain === primaryDomain
    );
    if (existingIdx >= 0) {
      this.state.settings.ssl.certificates[existingIdx] = cert;
    } else {
      this.state.settings.ssl.certificates.unshift(cert);
    }

    this.addLog(
      'INFO',
      'DAEMONS',
      `acme-ssl: issued ${challengeMode} certificate for ${primaryDomain} (${resolvedEngine}, ${issuer})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, certificate: cert };
  }

  public renewSslCertificate(id: string): { ok: boolean; error?: string } {
    const cert = this.state.settings.ssl.certificates.find((c) => c.id === id);
    if (!cert) return { ok: false, error: 'Certificate not found.' };

    const resolvedEngine: ReverseProxyEngine =
      cert.proxyEngine === 'active' ? this.state.settings.activeProxyEngine : cert.proxyEngine;
    const expiry = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000);
    cert.issuedAt = isoUtc();
    cert.expiresAt = expiry.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    cert.status =
      this.state.settings.ssl.caProvider === 'letsencrypt-staging' ? 'Staging' : 'Active';
    cert.lastDeployHook = getEngineDeployHook(resolvedEngine, certDomainSlug(cert.primaryDomain));

    this.addLog(
      'INFO',
      'DAEMONS',
      `acme-ssl: renewed certificate for ${cert.primaryDomain} and deployed to ${resolvedEngine}`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public toggleSslAutoRenew(id: string): { ok: boolean; error?: string } {
    const cert = this.state.settings.ssl.certificates.find((c) => c.id === id);
    if (!cert) return { ok: false, error: 'Certificate not found.' };
    cert.autoRenew = !cert.autoRenew;
    this.addLog(
      'NOTICE',
      'DAEMONS',
      `acme-ssl: ${cert.autoRenew ? 'enabled' : 'paused'} auto-renew for ${cert.primaryDomain}`
    );
    this.persist();
    return { ok: true };
  }

  public deleteSslCertificate(id: string): { ok: boolean } {
    const existing = this.state.settings.ssl.certificates.find((c) => c.id === id);
    this.state.settings.ssl.certificates = this.state.settings.ssl.certificates.filter(
      (c) => c.id !== id
    );
    if (existing) {
      this.addLog('NOTICE', 'DAEMONS', `acme-ssl: removed certificate record for ${existing.primaryDomain}`);
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  public getSslEnginePreview(rawEngine?: string): {
    engine: ReverseProxyEngine;
    config: string;
    acmeScript: string;
  } {
    const engine: ReverseProxyEngine = VALID_PROXY_ENGINES.includes(
      rawEngine as ReverseProxyEngine
    )
      ? (rawEngine as ReverseProxyEngine)
      : this.state.settings.activeProxyEngine;
    return {
      engine,
      config: generateEngineSslConfig(engine, this.state.settings.ssl),
      acmeScript: generateAcmeIssueScript(this.state.settings.ssl, engine),
    };
  }

  // ==================== DIRECT DOCKER HUB DEPLOYMENT & REGISTRY SETTINGS ====================

  public deployDockerImage(input: {
    image: string;
    tag?: string;
    name?: string;
    port?: number;
    hostPort?: number;
    cpuLimitPct?: number;
    memLimitMb?: number;
    hddLimitGb?: number;
    bindMode?: 'local' | 'vnet' | 'all';
    bindAddress?: string;
    portAuthEnabled?: boolean;
    portAuthUser?: string;
    portAuthPassword?: string;
  }): { ok: boolean; jail?: JailRecord; error?: string } {
    const rawImage = String(input.image || '').trim().toLowerCase();
    if (!isValidDockerImageRef(rawImage)) {
      return {
        ok: false,
        error: 'Enter a valid Docker image name (e.g. redis, nginx, postgres, or grafana/grafana).',
      };
    }

    const [baseImage, embeddedTag] = rawImage.split(':');
    const tag = String(input.tag || embeddedTag || 'latest').trim();
    if (!isValidDockerTag(tag)) {
      return { ok: false, error: 'Invalid Docker tag format.' };
    }

    const containerPort =
      Number.isFinite(Number(input.port)) && isValidPort(Number(input.port))
        ? Number(input.port)
        : inferDefaultPortForImage(baseImage);
    const hostPort =
      Number.isFinite(Number(input.hostPort)) && isValidPort(Number(input.hostPort))
        ? Number(input.hostPort)
        : containerPort;

    const baseSlug = sanitizeHostname(
      input.name?.trim() || baseImage.split('/').pop() || 'docker-app'
    );
    let uniqueName = baseSlug.length >= 2 ? baseSlug : `oci-${Date.now().toString(36).slice(-4)}`;
    if (this.state.jails.some((j) => j.name === uniqueName)) {
      uniqueName = `${uniqueName}-${Math.floor(Math.random() * 90 + 10)}`;
    }

    const bindMode: 'local' | 'vnet' | 'all' =
      input.bindMode === 'local' || input.bindMode === 'vnet' || input.bindMode === 'all'
        ? input.bindMode
        : 'local';

    const dockerfile = [
      `FROM ${baseImage}:${tag}`,
      `WORKDIR /app`,
      `EXPOSE ${containerPort}/tcp`,
      `CMD ["/bin/sh", "-c", "exec /usr/local/bin/daemon-entry"]`,
    ].join('\n');

    const deployed = this.deployFromOci({
      mode: 'dockerfile',
      source: dockerfile,
      stackName: uniqueName,
      bindMode,
      bindAddress: input.bindAddress,
      hostPort: bindMode === 'vnet' ? undefined : hostPort,
      portAuthEnabled: Boolean(input.portAuthEnabled),
      portAuthUser: input.portAuthUser,
      portAuthPassword: input.portAuthPassword,
    });

    if (!deployed.ok || !deployed.jails?.length) {
      return {
        ok: false,
        error: deployed.errors?.[0] || 'Failed to deploy Docker image into FreeBSD VNET jail.',
      };
    }

    const jail = deployed.jails[0];
    if (Number.isFinite(Number(input.cpuLimitPct)) && Number(input.cpuLimitPct) >= 25) {
      jail.cpuLimitPct = Math.min(1600, Math.round(Number(input.cpuLimitPct)));
    }
    if (Number.isFinite(Number(input.memLimitMb)) && Number(input.memLimitMb) >= 128) {
      jail.memLimitMb = Math.min(65536, Math.round(Number(input.memLimitMb)));
    }
    const hddLimitGb =
      Number.isFinite(Number(input.hddLimitGb)) && Number(input.hddLimitGb) >= 1
        ? Math.min(2000, Math.round(Number(input.hddLimitGb)))
        : 20;
    jail.hddLimitGb = hddLimitGb;
    jail.hddUsedGb = 0.4;
    jail.healthStatus = 'Healthy';

    const ds = this.state.datasets.find((d) => d.name === jail.zfsDataset);
    if (ds) ds.quotaGb = hddLimitGb;

    this.addLog(
      'INFO',
      'JAILS',
      `docker-hub: pulled & transpiled ${baseImage}:${tag} -> VNET jail "${jail.name}" (JID #${jail.jid}, CPU ${jail.cpuLimitPct}%, RAM ${jail.memLimitMb}MB, HDD ${hddLimitGb}GB)`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, jail };
  }

  public updateDockerSettings(patch: Partial<DockerRegistrySettings>): {
    ok: boolean;
    error?: string;
  } {
    const cur = this.state.settings.docker;
    const username =
      patch.dockerHubUsername !== undefined
        ? sanitizeSingleLine(String(patch.dockerHubUsername), 64).trim()
        : cur.dockerHubUsername;
    const tokenEnvVar =
      patch.dockerHubTokenEnvVar !== undefined
        ? String(patch.dockerHubTokenEnvVar).trim().toUpperCase()
        : cur.dockerHubTokenEnvVar;
    if (tokenEnvVar && !isValidEnvVarName(tokenEnvVar)) {
      return {
        ok: false,
        error: 'Docker token env variable must use UPPER_SNAKE_CASE (e.g. DOCKER_HUB_TOKEN).',
      };
    }

    const mirrorCheck = validateProxyUrlOptional(
      patch.registryMirrorUrl !== undefined ? String(patch.registryMirrorUrl) : cur.registryMirrorUrl
    );
    if (!mirrorCheck.ok) {
      return { ok: false, error: `Registry mirror URL: ${mirrorCheck.error}` };
    }
    const httpCheck = validateProxyUrlOptional(
      patch.httpProxy !== undefined ? String(patch.httpProxy) : cur.httpProxy
    );
    if (!httpCheck.ok) {
      return { ok: false, error: `HTTP Proxy URL: ${httpCheck.error}` };
    }
    const httpsCheck = validateProxyUrlOptional(
      patch.httpsProxy !== undefined ? String(patch.httpsProxy) : cur.httpsProxy
    );
    if (!httpsCheck.ok) {
      return { ok: false, error: `HTTPS Proxy URL: ${httpsCheck.error}` };
    }

    const noProxy =
      patch.noProxy !== undefined ? String(patch.noProxy).trim() : cur.noProxy;
    if (!isValidNoProxyList(noProxy)) {
      return { ok: false, error: 'NO_PROXY contains invalid characters.' };
    }

    this.state.settings.docker = {
      ...cur,
      dockerHubUsername: username,
      dockerHubTokenEnvVar: tokenEnvVar || 'DOCKER_HUB_TOKEN',
      registryMirrorUrl: mirrorCheck.normalized,
      httpProxy: httpCheck.normalized,
      httpsProxy: httpsCheck.normalized,
      noProxy,
      maxConcurrentPulls: Math.max(
        1,
        Math.min(16, Math.round(Number(patch.maxConcurrentPulls ?? cur.maxConcurrentPulls) || 3))
      ),
      pullTimeoutSec: Math.max(
        15,
        Math.min(900, Math.round(Number(patch.pullTimeoutSec ?? cur.pullTimeoutSec) || 120))
      ),
    };
    this.state.settings = annotateEnvStatus(this.state.settings);
    this.addLog(
      'INFO',
      'DAEMONS',
      `docker-registry: updated registry token env (${this.state.settings.docker.dockerHubTokenEnvVar}) & proxy settings`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public addDockerRegistry(input: {
    name: string;
    url: string;
    username?: string;
    tokenEnvVar?: string;
    isDefault?: boolean;
    insecureSkipTls?: boolean;
  }): { ok: boolean; registry?: DockerRegistryEntry; error?: string } {
    const name = sanitizeSingleLine(String(input.name || ''), 64).trim();
    if (name.length < 2) {
      return { ok: false, error: 'Registry display name must be at least 2 characters.' };
    }
    const urlCheck = validateSafeExternalUrl(String(input.url || ''), { allowHttpLocal: true });
    if (!urlCheck.ok) {
      return { ok: false, error: `Registry URL: ${urlCheck.error}` };
    }
    const tokenEnvVar = String(input.tokenEnvVar || 'PRIVATE_REGISTRY_TOKEN').trim().toUpperCase();
    if (!isValidEnvVarName(tokenEnvVar)) {
      return {
        ok: false,
        error: 'Token env variable must use UPPER_SNAKE_CASE (e.g. PRIVATE_REGISTRY_TOKEN).',
      };
    }

    if (input.isDefault) {
      for (const r of this.state.settings.docker.registries) r.isDefault = false;
    }

    const entry: DockerRegistryEntry = {
      id: `reg-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 5)}`,
      name,
      url: urlCheck.normalized,
      username: sanitizeSingleLine(String(input.username || ''), 64).trim(),
      tokenEnvVar,
      isDefault: Boolean(input.isDefault),
      insecureSkipTls: Boolean(input.insecureSkipTls),
      enabled: true,
    };

    this.state.settings.docker.registries.push(entry);
    this.state.settings = annotateEnvStatus(this.state.settings);
    this.addLog('INFO', 'DAEMONS', `docker-registry: added registry "${name}" (${urlCheck.normalized})`);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, registry: entry };
  }

  public toggleDockerRegistry(id: string): { ok: boolean } {
    const reg = this.state.settings.docker.registries.find((r) => r.id === id);
    if (reg) {
      reg.enabled = !reg.enabled;
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  public deleteDockerRegistry(id: string): { ok: boolean; error?: string } {
    if (id === 'reg-dockerhub') {
      return { ok: false, error: 'Built-in Docker Hub Official registry cannot be deleted (disable it instead).' };
    }
    this.state.settings.docker.registries = this.state.settings.docker.registries.filter(
      (r) => r.id !== id
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public getDockerConfigPreview(): { config: string } {
    return {
      config: generateDockerRegistryConfig(this.state.settings.docker),
    };
  }

  // ==================== MINIMAL K8S AUTOSCALE, RESOURCE LIMITS & HEALTH WATCHDOG ====================

  public updateOrchestrationGlobal(patch: Partial<OrchestrationSettings>): {
    ok: boolean;
    error?: string;
  } {
    const cur = this.state.settings.orchestration;
    const validStrategies = ['round-robin', 'least-conn', 'ip-hash'] as const;
    const strategy = validStrategies.includes(
      patch.loadBalanceStrategy as 'round-robin' | 'least-conn' | 'ip-hash'
    )
      ? (patch.loadBalanceStrategy as 'round-robin' | 'least-conn' | 'ip-hash')
      : cur.loadBalanceStrategy;

    this.state.settings.orchestration = {
      ...cur,
      watchdogEnabled:
        typeof patch.watchdogEnabled === 'boolean' ? patch.watchdogEnabled : cur.watchdogEnabled,
      defaultCheckIntervalSec: Math.max(
        5,
        Math.min(300, Math.round(Number(patch.defaultCheckIntervalSec ?? cur.defaultCheckIntervalSec) || 15))
      ),
      maxHostReplicasTotal: Math.max(
        1,
        Math.min(64, Math.round(Number(patch.maxHostReplicasTotal ?? cur.maxHostReplicasTotal) || 16))
      ),
      loadBalanceStrategy: strategy,
    };

    this.addLog(
      'INFO',
      'DAEMONS',
      `autoscale-watchdog: updated global controller (enabled=${this.state.settings.orchestration.watchdogEnabled}, lb=${strategy}, maxReplicas=${this.state.settings.orchestration.maxHostReplicasTotal})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  public saveOrchestrationPolicy(input: {
    id?: string;
    name: string;
    targetType: 'jail' | 'domain';
    targetId: string;
    cpuLimitPct?: number;
    cpuTriggerPct?: number;
    ramLimitMb?: number;
    ramTriggerPct?: number;
    hddLimitGb?: number;
    hddTriggerPct?: number;
    onLimitReached?: LimitBreachAction;
    minReplicas?: number;
    maxReplicas?: number;
    cooldownSec?: number;
    scaleDownIdleMin?: number;
    healthCheckEnabled?: boolean;
    healthProtocol?: HealthCheckProtocol;
    healthPath?: string;
    healthPort?: number;
    healthIntervalSec?: number;
    healthTimeoutSec?: number;
    failureThreshold?: number;
    triggerMode?: HealthTriggerMode;
    unhealthyStatusCodes?: number[] | string;
    onUnhealthy?: HealthFailAction;
  }): { ok: boolean; policy?: OrchestrationPolicy; error?: string } {
    const name = sanitizeSingleLine(String(input.name || ''), 80).trim();
    if (name.length < 2) {
      return { ok: false, error: 'Policy name must be at least 2 characters.' };
    }
    const targetType: 'jail' | 'domain' = input.targetType === 'domain' ? 'domain' : 'jail';
    const targetId = sanitizeSingleLine(String(input.targetId || ''), 64).trim();
    if (!targetId) {
      return { ok: false, error: 'Select a target container/jail or domain.' };
    }

    let targetLabel = targetId;
    let targetJail: JailRecord | undefined;
    if (targetType === 'jail') {
      targetJail = this.state.jails.find(
        (j) => String(j.jid) === targetId || j.name === targetId
      );
      if (!targetJail) {
        return { ok: false, error: `Target jail "${targetId}" not found.` };
      }
      targetLabel = `${targetJail.name} (#${targetJail.jid})`;
    } else {
      const dom = this.state.domains.find((d) => d.id === targetId || d.domain === targetId);
      if (!dom) {
        return { ok: false, error: `Target domain "${targetId}" not found.` };
      }
      targetLabel = dom.domain;
      targetJail = this.state.jails.find(
        (j) => j.jid === dom.targetJailJid || j.name === dom.targetJailName
      );
    }

    const healthPath = String(input.healthPath || '/healthz').trim();
    if (!isValidHealthPath(healthPath)) {
      return { ok: false, error: 'Health check path must start with "/" and contain no shell characters.' };
    }
    const healthPort = Math.round(Number(input.healthPort) || 8080);
    if (!isValidPort(healthPort)) {
      return { ok: false, error: 'Health check port must be between 1 and 65535.' };
    }

    const validLimitActions: LimitBreachAction[] = [
      'spawn-replica',
      'restart',
      'kill-respawn',
      'throttle-rctl',
      'snapshot-stop',
      'alert-only',
    ];
    const onLimitReached: LimitBreachAction = validLimitActions.includes(
      input.onLimitReached as LimitBreachAction
    )
      ? (input.onLimitReached as LimitBreachAction)
      : 'spawn-replica';

    const validHealthActions: HealthFailAction[] = [
      'spawn-replica',
      'restart',
      'kill',
      'kill-respawn',
      'rollback-snapshot',
      'drain-proxy',
      'alert-only',
    ];
    const onUnhealthy: HealthFailAction = validHealthActions.includes(
      input.onUnhealthy as HealthFailAction
    )
      ? (input.onUnhealthy as HealthFailAction)
      : 'spawn-replica';

    const validProtos: HealthCheckProtocol[] = ['http', 'https', 'tcp', 'exec'];
    const healthProtocol: HealthCheckProtocol = validProtos.includes(
      input.healthProtocol as HealthCheckProtocol
    )
      ? (input.healthProtocol as HealthCheckProtocol)
      : 'http';

    const validTriggerModes: HealthTriggerMode[] = [
      '500-only',
      '5xx',
      'non-2xx',
      'timeout-only',
    ];
    const triggerMode: HealthTriggerMode = validTriggerModes.includes(
      input.triggerMode as HealthTriggerMode
    )
      ? (input.triggerMode as HealthTriggerMode)
      : '5xx';

    const parsedCodes = Array.isArray(input.unhealthyStatusCodes)
      ? input.unhealthyStatusCodes.map(Number).filter((c) => c >= 400 && c <= 599)
      : String(input.unhealthyStatusCodes || '500,502,503,504')
          .split(/[,\s]+/)
          .map(Number)
          .filter((c) => c >= 400 && c <= 599);

    const cpuLimitPct = Math.max(25, Math.min(1600, Math.round(Number(input.cpuLimitPct) || 200)));
    const ramLimitMb = Math.max(128, Math.min(65536, Math.round(Number(input.ramLimitMb) || 2048)));
    const hddLimitGb = Math.max(1, Math.min(2000, Math.round(Number(input.hddLimitGb) || 25)));
    const minReplicas = Math.max(1, Math.min(16, Math.round(Number(input.minReplicas) || 1)));
    const maxReplicas = Math.max(
      minReplicas,
      Math.min(32, Math.round(Number(input.maxReplicas) || 4))
    );

    const policy: OrchestrationPolicy = {
      id: input.id || `pol-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 5)}`,
      name,
      enabled: true,
      targetType,
      targetId,
      targetLabel,
      cpuLimitPct,
      cpuTriggerPct: Math.max(30, Math.min(100, Math.round(Number(input.cpuTriggerPct) || 80))),
      ramLimitMb,
      ramTriggerPct: Math.max(30, Math.min(100, Math.round(Number(input.ramTriggerPct) || 85))),
      hddLimitGb,
      hddTriggerPct: Math.max(30, Math.min(100, Math.round(Number(input.hddTriggerPct) || 90))),
      onLimitReached,
      minReplicas,
      maxReplicas,
      currentReplicas: minReplicas,
      cooldownSec: Math.max(10, Math.min(3600, Math.round(Number(input.cooldownSec) || 60))),
      scaleDownIdleMin: Math.max(1, Math.min(240, Math.round(Number(input.scaleDownIdleMin) || 15))),
      healthCheckEnabled: input.healthCheckEnabled !== false,
      healthProtocol,
      healthPath,
      healthPort,
      healthIntervalSec: Math.max(5, Math.min(300, Math.round(Number(input.healthIntervalSec) || 15))),
      healthTimeoutSec: Math.max(1, Math.min(30, Math.round(Number(input.healthTimeoutSec) || 4))),
      failureThreshold: Math.max(1, Math.min(10, Math.round(Number(input.failureThreshold) || 2))),
      triggerMode,
      unhealthyStatusCodes: parsedCodes.length > 0 ? parsedCodes : [500, 502, 503, 504],
      onUnhealthy,
      consecutiveFailures: 0,
      lastHealthStatus: 'Healthy',
      lastHttpCode: 200,
      lastCheckedAt: isoUtc(),
      lastActionSummary: 'Policy armed & enforcing rctl/ZFS limits',
    };

    // Apply limits onto target jail & ZFS dataset immediately
    if (targetJail) {
      targetJail.cpuLimitPct = cpuLimitPct;
      targetJail.memLimitMb = ramLimitMb;
      targetJail.hddLimitGb = hddLimitGb;
      const ds = this.state.datasets.find((d) => d.name === targetJail!.zfsDataset);
      if (ds) ds.quotaGb = hddLimitGb;
    }

    const idx = this.state.settings.orchestration.policies.findIndex((p) => p.id === policy.id);
    if (idx >= 0) {
      this.state.settings.orchestration.policies[idx] = policy;
    } else {
      this.state.settings.orchestration.policies.unshift(policy);
    }

    this.addLog(
      'INFO',
      'DAEMONS',
      `autoscale-watchdog: armed policy "${name}" on ${targetLabel} (CPU ${cpuLimitPct}%, RAM ${ramLimitMb}MB, HDD ${hddLimitGb}GB -> ${onLimitReached}; health ${triggerMode} -> ${onUnhealthy})`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, policy };
  }

  public toggleOrchestrationPolicy(id: string): { ok: boolean } {
    const pol = this.state.settings.orchestration.policies.find((p) => p.id === id);
    if (pol) {
      pol.enabled = !pol.enabled;
      this.materializeAllArtifacts();
      this.persist();
    }
    return { ok: true };
  }

  public deleteOrchestrationPolicy(id: string): { ok: boolean } {
    this.state.settings.orchestration.policies =
      this.state.settings.orchestration.policies.filter((p) => p.id !== id);
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true };
  }

  private spawnReplicaForJail(src: JailRecord, policy: OrchestrationPolicy): JailRecord | null {
    const totalReplicas = this.state.jails.filter((j) => Boolean(j.replicaOf)).length;
    if (totalReplicas >= this.state.settings.orchestration.maxHostReplicasTotal) {
      return null;
    }
    const existingReps = this.state.jails.filter((j) => j.replicaOf === src.name).length;
    const baseName = `${src.name}-rep-${existingReps + 1}`;
    const candidateName = this.state.jails.some((j) => j.name === baseName)
      ? `${src.name}-rep-${Date.now().toString(36).slice(-3)}`
      : baseName;

    const created = this.createCustomJail({
      name: candidateName,
      originImage: src.originImage,
      baseTemplate: src.baseTemplate,
      bridgeIface: src.vnet[0]?.bridge,
      cpuLimitPct: policy.cpuLimitPct,
      memLimitMb: policy.ramLimitMb,
      hddLimitGb: policy.hddLimitGb,
      replicaOf: src.name,
      cmd: src.cmd,
      restartPolicy: src.restartPolicy,
      readOnlyRoot: src.readOnlyRoot,
      bindMode: 'vnet',
    });
    return created.ok && created.jail ? created.jail : null;
  }

  public runOrchestrationProbe(
    policyId: string,
    scenario:
      | 'healthy-200'
      | 'http-500'
      | 'http-503'
      | 'timeout'
      | 'overload-cpu'
      | 'overload-ram'
      | 'overload-hdd'
  ): { ok: boolean; event?: OrchestrationEvent; spawnedJail?: JailRecord; error?: string } {
    const policy = this.state.settings.orchestration.policies.find((p) => p.id === policyId);
    if (!policy) {
      return { ok: false, error: 'Autoscale / health policy not found.' };
    }

    let targetJail: JailRecord | undefined;
    if (policy.targetType === 'jail') {
      targetJail = this.state.jails.find(
        (j) => String(j.jid) === String(policy.targetId) || j.name === policy.targetId
      );
    } else {
      const dom = this.state.domains.find(
        (d) => d.id === policy.targetId || d.domain === policy.targetId
      );
      if (dom) {
        targetJail = this.state.jails.find(
          (j) => j.jid === dom.targetJailJid || j.name === dom.targetJailName
        );
      }
    }

    const now = isoUtc();
    policy.lastCheckedAt = now;

    let triggerDesc = '';
    let chosenAction: LimitBreachAction | HealthFailAction | 'none' = 'none';
    let spawnedJail: JailRecord | undefined;
    let actionTaken = 'No remediation required';
    let outcome: OrchestrationEvent['outcome'] = 'Recovered';

    if (scenario === 'overload-cpu' || scenario === 'overload-ram' || scenario === 'overload-hdd') {
      const sample = {
        cpuPct:
          scenario === 'overload-cpu'
            ? Number(((policy.cpuLimitPct * Math.min(99, policy.cpuTriggerPct + 12)) / 100).toFixed(1))
            : targetJail?.cpuPct || 12,
        ramUsedMb:
          scenario === 'overload-ram'
            ? Math.round((policy.ramLimitMb * Math.min(99, policy.ramTriggerPct + 10)) / 100)
            : targetJail?.memUsedMb || 256,
        hddUsedGb:
          scenario === 'overload-hdd'
            ? Number(((policy.hddLimitGb * Math.min(99, policy.hddTriggerPct + 8)) / 100).toFixed(1))
            : targetJail?.hddUsedGb || 2.1,
      };
      const evalRes = evaluateResourceLimits(policy, sample);
      triggerDesc = evalRes.reasons.join('; ') || `Resource probe (${scenario})`;
      chosenAction = evalRes.action;
      policy.lastHealthStatus = 'Degraded';
      if (targetJail) {
        targetJail.cpuPct = sample.cpuPct;
        targetJail.memUsedMb = sample.ramUsedMb;
        targetJail.hddUsedGb = sample.hddUsedGb;
        targetJail.healthStatus = 'Degraded';
      }
    } else {
      // Health check probe
      const sample =
        scenario === 'healthy-200'
          ? { httpCode: 200, latencyMs: 11 }
          : scenario === 'http-500'
            ? { httpCode: 500, latencyMs: 84 }
            : scenario === 'http-503'
              ? { httpCode: 503, latencyMs: 142 }
              : { timedOut: true };

      // For manual operator simulation of a failure, advance immediately to failureThreshold so remediation executes visibly
      if (scenario !== 'healthy-200') {
        policy.consecutiveFailures = Math.max(0, (policy.failureThreshold || 1) - 1);
      }
      const hRes = evaluateHealthProbe(policy, sample);
      policy.consecutiveFailures = hRes.nextConsecutiveFailures;
      policy.lastHttpCode = sample.timedOut ? 0 : sample.httpCode ?? 200;
      triggerDesc = hRes.reason;

      if (hRes.healthy) {
        policy.lastHealthStatus = 'Healthy';
        if (targetJail) targetJail.healthStatus = 'Healthy';
        chosenAction = 'none';
        actionTaken = `Verified healthy (${policy.currentReplicas}/${policy.maxReplicas} replicas)`;
        outcome = 'Recovered';
      } else {
        policy.lastHealthStatus = 'Unhealthy';
        if (targetJail) targetJail.healthStatus = 'Unhealthy';
        chosenAction = hRes.shouldAct ? hRes.action : 'alert-only';
      }
    }

    // Execute real backend remediation action
    if (chosenAction !== 'none') {
      if (chosenAction === 'spawn-replica') {
        if (targetJail && policy.currentReplicas < policy.maxReplicas) {
          const rep = this.spawnReplicaForJail(targetJail, policy);
          if (rep) {
            spawnedJail = rep;
            policy.currentReplicas += 1;
            policy.lastHealthStatus = 'Healthy';
            policy.consecutiveFailures = 0;
            actionTaken = `Spawned new VNET replica jail "${rep.name}" (#${rep.jid} @ ${rep.vnet[0]?.ip}) — replicas ${policy.currentReplicas}/${policy.maxReplicas}`;
            outcome = 'Scaled';
          } else {
            actionTaken = `Host replica cap (${this.state.settings.orchestration.maxHostReplicasTotal}) reached; sent alert`;
            outcome = 'Alerted';
          }
        } else {
          actionTaken = `Max replicas (${policy.maxReplicas}) reached; sent operator alert`;
          outcome = 'Alerted';
        }
      } else if (chosenAction === 'restart' && targetJail) {
        this.performJailAction(targetJail.jid, 'restart');
        targetJail.healthStatus = 'Healthy';
        policy.lastHealthStatus = 'Healthy';
        policy.consecutiveFailures = 0;
        actionTaken = `Restarted jail "${targetJail.name}" (#${targetJail.jid}) via rc.d supervisor`;
        outcome = 'Recovered';
      } else if (chosenAction === 'kill' && targetJail) {
        this.performJailAction(targetJail.jid, 'kill');
        targetJail.healthStatus = 'Unhealthy';
        actionTaken = `Killed failing jail "${targetJail.name}" (#${targetJail.jid}) immediately`;
        outcome = 'Killed';
      } else if (chosenAction === 'kill-respawn' && targetJail) {
        this.performJailAction(targetJail.jid, 'kill');
        const rep = this.spawnReplicaForJail(targetJail, policy);
        if (rep) {
          spawnedJail = rep;
          policy.lastHealthStatus = 'Healthy';
          policy.consecutiveFailures = 0;
          actionTaken = `Killed "${targetJail.name}" and spawned clean replacement jail "${rep.name}" (#${rep.jid})`;
          outcome = 'Scaled';
        } else {
          actionTaken = `Killed "${targetJail.name}" (replica cap reached)`;
          outcome = 'Killed';
        }
      } else if (chosenAction === 'rollback-snapshot' && targetJail) {
        const latestSnap = targetJail.snapshots[0];
        if (latestSnap) {
          this.rollbackJailSnapshot(targetJail.jid, latestSnap.name);
          this.performJailAction(targetJail.jid, 'restart');
          targetJail.healthStatus = 'Healthy';
          policy.lastHealthStatus = 'Healthy';
          policy.consecutiveFailures = 0;
          actionTaken = `Rolled back ZFS snapshot ${latestSnap.name} and restarted "${targetJail.name}"`;
          outcome = 'Recovered';
        } else {
          this.performJailAction(targetJail.jid, 'restart');
          actionTaken = `No snapshot available; restarted "${targetJail.name}"`;
          outcome = 'Recovered';
        }
      } else if (chosenAction === 'throttle-rctl' && targetJail) {
        const reduced = Math.max(50, Math.round(targetJail.cpuLimitPct * 0.75));
        targetJail.cpuLimitPct = reduced;
        targetJail.cpuPct = Math.min(targetJail.cpuPct, reduced * 0.7);
        actionTaken = `Applied rctl pcpu throttle on "${targetJail.name}" -> ${reduced}% cap`;
        outcome = 'Recovered';
      } else if (chosenAction === 'snapshot-stop' && targetJail) {
        this.snapshotJail(targetJail.jid);
        this.performJailAction(targetJail.jid, 'stop');
        actionTaken = `Captured forensic ZFS snapshot and stopped "${targetJail.name}"`;
        outcome = 'Killed';
      } else if (chosenAction === 'drain-proxy') {
        actionTaken = `Drained ${policy.targetLabel} from ${this.state.settings.activeProxyEngine} upstream pool`;
        outcome = 'Alerted';
      } else {
        actionTaken = `Recorded alert for ${policy.targetLabel} (email/Telegram notified)`;
        outcome = 'Alerted';
      }
    }

    policy.lastActionSummary = actionTaken;
    const evt: OrchestrationEvent = {
      id: `evt-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 5)}`,
      timestamp: now,
      policyId: policy.id,
      policyName: policy.name,
      trigger: triggerDesc,
      actionTaken,
      outcome,
    };

    this.state.settings.orchestration.events.unshift(evt);
    if (this.state.settings.orchestration.events.length > 40) {
      this.state.settings.orchestration.events.length = 40;
    }

    this.addLog(
      outcome === 'Killed' || outcome === 'Alerted' ? 'NOTICE' : 'INFO',
      'JAILS',
      `autoscale-watchdog [${policy.name}]: ${triggerDesc} -> ${actionTaken}`
    );
    this.materializeAllArtifacts();
    this.persist();
    return { ok: true, event: evt, spawnedJail };
  }

  public getWatchdogScriptPreview(): { script: string } {
    return {
      script: generateOrchestratorWatchdogScript(
        this.state.settings.orchestration,
        this.state.jails,
        this.state.domains,
        this.state.settings.activeProxyEngine
      ),
    };
  }
}
