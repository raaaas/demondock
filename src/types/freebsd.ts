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
  hddUsedGb?: number;
  hddLimitGb?: number;
  replicaOf?: string;
  healthStatus?: 'Healthy' | 'Degraded' | 'Unhealthy' | 'Unknown';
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
  category: 'jail.conf' | 'rc.d' | 'fstab' | 'pf.conf' | 'nginx' | 'bootstrap' | 'settings';
}

export type SettingsTabId =
  | 'general'
  | 'services'
  | 'ssl'
  | 'docker'
  | 'autoscale'
  | 'ai'
  | 'alerts'
  | 'logs'
  | 'access'
  | 'repos'
  | 'backups';

export type ReverseProxyEngine =
  | 'nginx'
  | 'caddy'
  | 'apache24'
  | 'haproxy'
  | 'traefik'
  | 'varnish7'
  | 'h2o';

export interface BsdServicePackage {
  id: string;
  name: string;
  pkgName: string;
  portOrigin: string;
  category: 'reverse-proxy' | 'apache-ecosystem' | 'web-runtime';
  summary: string;
  defaultPort: number;
  freebsdSupported: boolean;
  installed: boolean;
  isProxyEngine?: boolean;
  proxyKey?: ReverseProxyEngine;
}

export interface CustomSourceInstall {
  id: string;
  name: string;
  sourceType: 'github' | 'url';
  url: string;
  installTarget: 'host' | 'jail';
  installMethod: 'pkg-add' | 'tarball' | 'git-build' | 'binary';
  sha256?: string;
  status: 'Queued' | 'Installed';
  createdAt: string;
}

export type AiProviderKind =
  | 'gemini'
  | 'kiro'
  | 'openai-compatible'
  | 'anthropic'
  | 'openrouter'
  | 'ollama';

export type AiWorkspaceArea = 'thinking' | 'working' | 'audit' | 'triage';

export interface AiEndpointConfig {
  id: string;
  name: string;
  provider: AiProviderKind;
  model: string;
  baseUrl: string;
  apiKeyEnvVar: string;
  thinkingLevel: 'off' | 'low' | 'medium' | 'high';
  roleHint: AiWorkspaceArea | 'general';
  enabled: boolean;
  envConfigured?: boolean;
}

export interface AiAreaRouting {
  thinking: string;
  working: string;
  audit: string;
  triage: string;
}

export interface AiPlatformSettings {
  endpoints: AiEndpointConfig[];
  routing: AiAreaRouting;
}

export type AlertEventKey =
  | 'jail_crash'
  | 'pf_block_spike'
  | 'zfs_degraded_quota'
  | 'backup_status'
  | 'ssl_expiry'
  | 'auth_lockout'
  | 'daemon_down'
  | 'pkg_security_update';

export interface AlertRuleConfig {
  event: AlertEventKey;
  label: string;
  description: string;
  email: boolean;
  telegram: boolean;
}

export interface AlertsSettings {
  adminEmail: string;
  ccEmails: string;
  mailTransport: 'local-postfix' | 'smtp-relay';
  smtpHost: string;
  smtpPort: number;
  smtpFrom: string;
  smtpUseTls: boolean;
  smtpUserEnvVar: string;
  smtpPassEnvVar: string;
  smtpSecretConfigured?: boolean;
  telegramEnabled: boolean;
  telegramChatId: string;
  telegramBotTokenEnvVar: string;
  telegramSilent: boolean;
  telegramSecretConfigured?: boolean;
  rules: AlertRuleConfig[];
  lastTestSummary?: string;
}

export interface LogRotationSettings {
  syslogLevel: 'debug' | 'info' | 'notice' | 'warning' | 'err';
  schedule: 'hourly' | 'daily' | 'weekly' | 'size-only';
  maxSizeMb: number;
  retainCount: number;
  retainDays: number;
  compression: 'zstd' | 'gzip' | 'bzip2' | 'none';
  rotateJails: boolean;
  rotatePflog: boolean;
  rotateProxy: boolean;
  rotateAudit: boolean;
  remoteSyslogTarget: string;
}

export interface ScopedUserPermissions {
  editStacks: boolean;
  manageDomains: boolean;
  controlJails: boolean;
  viewLogsAndShell: boolean;
  manageFirewall: boolean;
  manageHostSettings: boolean;
}

export interface ScopedUserAccount {
  id: string;
  username: string;
  email: string;
  role: 'admin' | 'domain-operator' | 'jail-operator' | 'auditor';
  enabled: boolean;
  allowedDomains: string[];
  allowedStacks: string[];
  permissions: ScopedUserPermissions;
  createdAt: string;
}

export interface BasicPolicyRules {
  defaultDenyInboundPf: boolean;
  blockPrivilegedContainers: boolean;
  enforceReadOnlyWebRoot: boolean;
  requireHttpsTls13: boolean;
  requirePortBasicAuth: boolean;
  enforceRctlQuotas: boolean;
  autoSnapshotBeforeDeploy: boolean;
  maxFailedLogins: number;
  sessionTimeoutHours: number;
  allowedAdminCidrs: string;
}

export interface PkgRepoEntry {
  id: string;
  name: string;
  ecosystem: 'freebsd-pkg' | 'alpine-apk';
  url: string;
  mirrorType: 'srv' | 'http' | 'none';
  signatureType: 'fingerprints' | 'pubkey' | 'none';
  priority: number;
  enabled: boolean;
  builtIn?: boolean;
}

export type BackupRemoteProvider = 'gdrive' | 's3' | 'sftp' | 'webdav';

export interface BackupRemoteTarget {
  id: string;
  name: string;
  provider: BackupRemoteProvider;
  remotePath: string;
  authEnvVar: string;
  bandwidthLimitMbps: number;
  uploadAfterBackup: boolean;
  autoPruneRemote: boolean;
  enabled: boolean;
  envConfigured?: boolean;
}

export interface BackupRecord {
  id: string;
  timestamp: string;
  scope: string;
  sizeMb: number;
  compression: 'zstd' | 'gzip' | 'lz4';
  encrypted: boolean;
  localState: 'Stored' | 'Pruned';
  remoteUploads: {
    targetId: string;
    targetName: string;
    status: 'Uploaded' | 'Pending' | 'Failed';
  }[];
}

export interface BackupSettings {
  enabled: boolean;
  schedule: 'hourly' | 'daily' | 'weekly';
  timeUtc: string;
  compression: 'zstd' | 'gzip' | 'lz4';
  encryptArchives: boolean;
  encryptionEnvVar: string;
  encryptionSecretConfigured?: boolean;
  includeJails: boolean;
  includeVolumes: boolean;
  includeConfigs: boolean;
  includeProxyCerts: boolean;
  keepHourly: number;
  keepDaily: number;
  keepWeekly: number;
  keepMonthly: number;
  deleteLocalAfterDays: number;
  deleteRemoteAfterDays: number;
  maxLocalStorageGb: number;
  remotes: BackupRemoteTarget[];
  history: BackupRecord[];
}

export type SslChallengeMode =
  | 'direct-http01'
  | 'direct-tls-alpn01'
  | 'behind-cloud-dns01';

export type SslDnsProvider =
  | 'cloudflare'
  | 'route53'
  | 'digitalocean'
  | 'hetzner'
  | 'gandi'
  | 'porkbun'
  | 'duckdns'
  | 'custom-acme-dns';

export type SslCaProvider =
  | 'letsencrypt-prod'
  | 'letsencrypt-staging'
  | 'zerossl';

export type SslKeyType = 'ec-256' | 'ec-384' | 'rsa-2048' | 'rsa-4096';

export type SslRealIpHeader = 'CF-Connecting-IP' | 'X-Forwarded-For' | 'X-Real-IP';

export interface SslCertificateRecord {
  id: string;
  primaryDomain: string;
  sans: string[];
  challengeMode: SslChallengeMode;
  dnsProvider?: SslDnsProvider;
  dnsApiEnvVar?: string;
  dnsEnvConfigured?: boolean;
  proxyEngine: ReverseProxyEngine | 'active';
  behindCloud: boolean;
  forceHttps: boolean;
  hstsEnabled: boolean;
  http2Enabled: boolean;
  wildcard: boolean;
  status: 'Active' | 'Pending DNS' | 'Renewing' | 'Staging';
  issuer: string;
  keyType: SslKeyType;
  issuedAt: string;
  expiresAt: string;
  autoRenew: boolean;
  lastDeployHook: string;
}

export interface SslPlatformSettings {
  acmeEmail: string;
  caProvider: SslCaProvider;
  keyType: SslKeyType;
  autoRenewEnabled: boolean;
  renewBeforeDays: number;
  behindCloudDefault: boolean;
  trustCloudflareIps: boolean;
  proxyProtocolV2: boolean;
  realIpHeader: SslRealIpHeader;
  trustedProxyCidrs: string;
  defaultDnsProvider: SslDnsProvider;
  defaultDnsEnvVar: string;
  defaultDnsEnvConfigured?: boolean;
  certificates: SslCertificateRecord[];
}

export interface DockerSearchResultItem {
  name: string;
  description: string;
  starCount: number;
  pullCount?: number;
  isOfficial: boolean;
  isAutomated?: boolean;
  defaultTag: string;
  defaultPort: number;
  registry: string;
}

export interface DockerRegistryEntry {
  id: string;
  name: string;
  url: string;
  username: string;
  tokenEnvVar: string;
  tokenEnvConfigured?: boolean;
  isDefault: boolean;
  insecureSkipTls: boolean;
  enabled: boolean;
}

export interface DockerRegistrySettings {
  dockerHubUsername: string;
  dockerHubTokenEnvVar: string;
  dockerHubTokenConfigured?: boolean;
  registryMirrorUrl: string;
  httpProxy: string;
  httpsProxy: string;
  noProxy: string;
  maxConcurrentPulls: number;
  pullTimeoutSec: number;
  registries: DockerRegistryEntry[];
}

export type LimitBreachAction =
  | 'spawn-replica'
  | 'restart'
  | 'kill-respawn'
  | 'throttle-rctl'
  | 'snapshot-stop'
  | 'alert-only';

export type HealthFailAction =
  | 'spawn-replica'
  | 'restart'
  | 'kill'
  | 'kill-respawn'
  | 'rollback-snapshot'
  | 'drain-proxy'
  | 'alert-only';

export type HealthCheckProtocol = 'http' | 'https' | 'tcp' | 'exec';

export type HealthTriggerMode = '500-only' | '5xx' | 'non-2xx' | 'timeout-only';

export interface OrchestrationPolicy {
  id: string;
  name: string;
  enabled: boolean;
  targetType: 'jail' | 'domain';
  targetId: string;
  targetLabel: string;
  // Resource Limits (FreeBSD rctl + ZFS quota)
  cpuLimitPct: number;
  cpuTriggerPct: number;
  ramLimitMb: number;
  ramTriggerPct: number;
  hddLimitGb: number;
  hddTriggerPct: number;
  onLimitReached: LimitBreachAction;
  // Minimal K8s Replica Pool
  minReplicas: number;
  maxReplicas: number;
  currentReplicas: number;
  cooldownSec: number;
  scaleDownIdleMin: number;
  // Health Check Watchdog
  healthCheckEnabled: boolean;
  healthProtocol: HealthCheckProtocol;
  healthPath: string;
  healthPort: number;
  healthIntervalSec: number;
  healthTimeoutSec: number;
  failureThreshold: number;
  triggerMode: HealthTriggerMode;
  unhealthyStatusCodes: number[];
  onUnhealthy: HealthFailAction;
  // Runtime Status
  consecutiveFailures: number;
  lastHealthStatus: 'Healthy' | 'Degraded' | 'Unhealthy' | 'Pending';
  lastHttpCode?: number;
  lastCheckedAt?: string;
  lastActionSummary?: string;
}

export interface OrchestrationEvent {
  id: string;
  timestamp: string;
  policyId: string;
  policyName: string;
  trigger: string;
  actionTaken: string;
  outcome: 'Recovered' | 'Scaled' | 'Killed' | 'Alerted';
}

export interface OrchestrationSettings {
  watchdogEnabled: boolean;
  defaultCheckIntervalSec: number;
  maxHostReplicasTotal: number;
  loadBalanceStrategy: 'round-robin' | 'least-conn' | 'ip-hash';
  policies: OrchestrationPolicy[];
  events: OrchestrationEvent[];
}

export interface HostSettings {
  zpool: string;
  baseRelease: string;
  linuxulatorEnabled: boolean;
  defaultPfPolicy: 'block-all-default' | 'allow-outbound';
  enforceRctl: boolean;
  activeProxyEngine: ReverseProxyEngine;
  bsdServices: BsdServicePackage[];
  customInstalls: CustomSourceInstall[];
  ssl: SslPlatformSettings;
  docker: DockerRegistrySettings;
  orchestration: OrchestrationSettings;
  ai: AiPlatformSettings;
  alerts: AlertsSettings;
  logRotation: LogRotationSettings;
  scopedUsers: ScopedUserAccount[];
  policies: BasicPolicyRules;
  pkgRepos: PkgRepoEntry[];
  backups: BackupSettings;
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
