export type NavSection =
  | 'overview'
  | 'transpiler'
  | 'jails'
  | 'stacks'
  | 'catalog'
  | 'templates'
  | 'networks'
  | 'volumes'
  | 'pf'
  | 'daemons'
  | 'artifacts'
  | 'scripts'
  | 'gobackend'
  | 'events'
  | 'environments'
  | 'settings';

export type JailState = 'Running' | 'Paused' | 'Stopped';
export type TranspilerMode = 'dockerfile' | 'compose' | 'dockerfile-yaml';

export interface EnvironmentNode {
  id: string;
  name: string;
  hostname: string;
  endpointUrl: string;
  freebsdRelease: string;
  arch: string;
  zpool: string;
  cpuModel: string;
  cores: number;
  ramTotalGb: number;
  status: 'Online' | 'Degraded' | 'Offline';
  liveExec: boolean;
}

export interface JailVolumeMount {
  source: string;
  target: string;
  zfsDataset: string;
  mode: 'rw' | 'ro';
  kind: 'volume' | 'bind' | 'tmpfs';
  recordsize?: string;
}

export interface JailPortBinding {
  hostIp: string;
  hostPort: number;
  jailPort: number;
  protocol: 'tcp' | 'udp';
}

export interface JailNetworkAttachment {
  networkName: string;
  bridge: string;
  epairHost: string;
  epairJail: string;
  ip: string;
  subnet: string;
  gateway: string;
  internalOnly: boolean;
  aliases?: string[];
  external?: boolean;
}

export interface ZfsSnapshot {
  id: string;
  name: string;
  dataset: string;
  createdAt: string;
  sizeMb: number;
}

export interface JailRecord {
  jid: number;
  name: string;
  hostname: string;
  state: JailState;
  originImage: string;
  sourceType: 'dockerfile' | 'compose' | 'dockerfile-yaml' | 'bastille' | 'catalog';
  stackName?: string;
  cpuPct: number;
  cpuLimitPct: number;
  memUsedMb: number;
  memLimitMb: number;
  baseTemplate: string;
  linuxulator: boolean;
  readOnlyRoot: boolean;
  restartPolicy: 'always' | 'unless-stopped' | 'on-failure' | 'no';
  user: string;
  workdir: string;
  cmd: string;
  env: Record<string, string>;
  vnet: JailNetworkAttachment[];
  volumes: JailVolumeMount[];
  ports: JailPortBinding[];
  rcServiceName: string;
  rcScript: string;
  jailConf: string;
  fstabConf: string;
  pfRules: string[];
  zfsDataset: string;
  snapshots: ZfsSnapshot[];
  logs: string[];
  createdAt: string;
  bindMode?: 'local' | 'vnet' | 'all';
  bindAddress?: string;
  portAuthEnabled?: boolean;
  portAuthUser?: string;
}

export interface ProxyDomain {
  id: string;
  domain: string;
  targetJailJid?: number;
  targetJailName: string;
  upstreamIp: string;
  upstreamPort: number;
  ssl: boolean;
  forceHttps: boolean;
  http2: boolean;
  websockets: boolean;
  basicAuthEnabled: boolean;
  basicAuthUser?: string;
  enabled: boolean;
  createdAt: string;
}

export interface VnetBridge {
  id: string;
  name: string;
  bridgeIface: string;
  subnet: string;
  gateway: string;
  internalOnly: boolean;
  driver: 'vnet-bridge' | 'vnet-internal';
  mtu: number;
}

export interface ZfsDataset {
  name: string;
  mountpoint: string;
  usedGb: number;
  quotaGb: number;
  compression: 'lz4' | 'zstd' | 'off';
  recordsize: string;
  ownerJail?: string;
  readOnly?: boolean;
  snapshots?: ZfsSnapshot[];
}

export interface BaseTemplate {
  id: string;
  name: string;
  release: string;
  kind: 'freebsd-release' | 'linuxulator-abi' | 'oci-dockerfile';
  sizeMb: number;
  packages: string[];
  createdAt: string;
  sourceDockerfile?: string;
}

export interface CatalogApp {
  id: string;
  title: string;
  category: 'Web & Proxy' | 'Database' | 'Observability' | 'DevOps' | 'Networking';
  description: string;
  mode: TranspilerMode;
  defaultStackName: string;
  originTag: string;
  source: string;
}

export interface PfRule {
  id: string;
  order: number;
  action: 'pass' | 'block' | 'rdr pass' | 'nat';
  direction: 'in' | 'out' | 'rdr' | 'nat';
  iface: string;
  proto: string;
  src: string;
  dst: string;
  port: string;
  comment: string;
  enabled: boolean;
  hits: number;
}

export interface ComposeStack {
  id: string;
  name: string;
  sourceFormat?: 'compose' | 'dockerfile-yaml';
  rawYaml: string;
  networks: string[];
  volumes: string[];
  serviceNames: string[];
  jailJids: number[];
  createdAt: string;
  status: 'Active' | 'Degraded' | 'Stopped';
}

export interface HostDaemon {
  id: string;
  category: 'web' | 'database' | 'protocol';
  name: string;
  version: string;
  status: 'active' | 'reloading' | 'stopped';
  summary: string;
  metricLeft: string;
  metricRight: string;
  tuningNote?: string;
  portLabel?: string;
  actions: ('reload' | 'test' | 'graceful' | 'restart')[];
}

export interface SyslogEntry {
  id: string;
  timestamp: string;
  level: 'INFO' | 'NOTICE' | 'PF BLOCK' | 'ZFS SCRUB' | 'POSTFIX' | 'CRON' | 'JAIL';
  category: 'JAILS' | 'PF LOG' | 'DAEMONS';
  message: string;
}

export interface TerminalSession {
  id: string;
  user: string;
  group: string;
  tty: string;
  fromIp: string;
  command: string;
  idle: string;
  tone: 'emerald' | 'cyan';
}

export interface ArtifactFileEntry {
  relativePath: string;
  sizeBytes: number;
  category: 'jail.conf' | 'rc.d' | 'fstab' | 'pf.conf' | 'nginx' | 'bootstrap';
}

export interface HostSettings {
  zpool: string;
  baseRelease: string;
  linuxulatorEnabled: boolean;
  defaultPfPolicy: 'block-all-default' | 'allow-outbound';
  enforceRctl: boolean;
}

export interface BackendState {
  activeEnvironmentId: string;
  environments: EnvironmentNode[];
  settings: HostSettings;
  jails: JailRecord[];
  domains: ProxyDomain[];
  stacks: ComposeStack[];
  bridges: VnetBridge[];
  datasets: ZfsDataset[];
  templates: BaseTemplate[];
  pfRules: PfRule[];
  daemons: HostDaemon[];
  logs: SyslogEntry[];
  sessions: TerminalSession[];
  artifacts: ArtifactFileEntry[];
  liveFreeBsdHost: boolean;
}

export interface TranspilerPreset {
  id: string;
  label: string;
  mode: TranspilerMode;
  description: string;
  stackName?: string;
  defaultJailName?: string;
  content: string;
}

export interface TranspiledServiceSpec {
  serviceName: string;
  jailName: string;
  hostname: string;
  originImage: string;
  baseTemplate: string;
  linuxulator: boolean;
  readOnlyRoot: boolean;
  restartPolicy: 'always' | 'unless-stopped' | 'on-failure' | 'no';
  user: string;
  workdir: string;
  cmd: string;
  env: Record<string, string>;
  pkgInstalls: string[];
  runCommands: string[];
  copyDirectives: { src: string; dest: string; fromStage?: string }[];
  buildStages?: string[];
  stopSignal?: string;
  healthcheck?: {
    cmd: string;
    interval?: string;
    timeout?: string;
    retries?: number;
  };
  networkMode?: 'bridge' | 'host' | 'none';
  dnsServers?: string[];
  extraHosts?: string[];
  hostsEntries?: string[];
  exposedInternalPorts?: JailPortBinding[];
  cpuLimitPct: number;
  memLimitMb: number;
  dependsOn: string[];
  networks: JailNetworkAttachment[];
  volumes: JailVolumeMount[];
  ports: JailPortBinding[];
  zfsDataset: string;
  rcServiceName: string;
  rcScript: string;
  jailConf: string;
  fstabConf: string;
  pfRules: string[];
}

export interface TranspileResult {
  ok: boolean;
  mode: TranspilerMode;
  stackName: string;
  errors: string[];
  warnings: string[];
  services: TranspiledServiceSpec[];
  networks: VnetBridge[];
  datasets: ZfsDataset[];
  combinedJailConf: string;
  combinedRcScripts: string;
  combinedFstab: string;
  combinedPfRules: string;
  zfsProvisionScript: string;
  networkBootstrapScript?: string;
}
