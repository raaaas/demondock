import type {
  DockerRegistrySettings,
  DockerSearchResultItem,
  HealthFailAction,
  HealthTriggerMode,
  JailRecord,
  LimitBreachAction,
  OrchestrationPolicy,
  OrchestrationSettings,
  ProxyDomain,
  ReverseProxyEngine,
} from '../types/freebsd';
import { sanitizeSingleLine, shellSingleQuote } from './security';
import { isValidEnvVarName, validateSafeExternalUrl } from './settingsEngine';

// ==================== VALIDATORS ====================

export function isValidDockerImageRef(raw: string): boolean {
  const s = (raw || '').trim().toLowerCase();
  if (!s || s.length > 180 || /[\s;'"`$\r\n\\]/.test(s)) return false;
  return /^[a-z0-9][a-z0-9._/-]{0,127}(?::[a-z0-9._-]{1,48})?$/.test(s);
}

export function isValidDockerTag(raw: string): boolean {
  const s = (raw || '').trim();
  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(s);
}

export function isValidHealthPath(raw: string): boolean {
  const s = (raw || '').trim();
  if (!s || s.length > 180 || /[\s;'"`$\r\n\\]/.test(s)) return false;
  return /^\/[a-zA-Z0-9._~:/?#@!$&()*+,;=%-]*$/.test(s);
}

export function isValidNoProxyList(raw: string): boolean {
  const s = (raw || '').trim();
  if (!s) return true;
  if (s.length > 300 || /[\r\n;'"`$|&<>\\]/.test(s)) return false;
  return /^[a-zA-Z0-9.,:*_/-]+$/.test(s);
}

export function validateProxyUrlOptional(
  raw: string
): { ok: true; normalized: string } | { ok: false; error: string } {
  const s = (raw || '').trim();
  if (!s) return { ok: true, normalized: '' };
  return validateSafeExternalUrl(s, { allowHttpLocal: true });
}

// ==================== DEFAULTS ====================

export function createDefaultDockerSettings(): DockerRegistrySettings {
  return {
    dockerHubUsername: '',
    dockerHubTokenEnvVar: 'DOCKER_HUB_TOKEN',
    registryMirrorUrl: '',
    httpProxy: '',
    httpsProxy: '',
    noProxy: 'localhost,127.0.0.1,10.240.0.0/16,.datacenter.internal',
    maxConcurrentPulls: 3,
    pullTimeoutSec: 120,
    registries: [
      {
        id: 'reg-dockerhub',
        name: 'Docker Hub Official',
        url: 'https://registry-1.docker.io',
        username: '',
        tokenEnvVar: 'DOCKER_HUB_TOKEN',
        isDefault: true,
        insecureSkipTls: false,
        enabled: true,
      },
      {
        id: 'reg-ghcr',
        name: 'GitHub Container Registry (GHCR)',
        url: 'https://ghcr.io',
        username: '',
        tokenEnvVar: 'GHCR_TOKEN',
        isDefault: false,
        insecureSkipTls: false,
        enabled: true,
      },
    ],
  };
}

export function createDefaultOrchestrationSettings(): OrchestrationSettings {
  return {
    watchdogEnabled: true,
    defaultCheckIntervalSec: 15,
    maxHostReplicasTotal: 16,
    loadBalanceStrategy: 'least-conn',
    policies: [
      {
        id: 'pol-web-api',
        name: 'Web API Auto-Scaler & 500 Guard',
        enabled: true,
        targetType: 'jail',
        targetId: '101',
        targetLabel: 'web-api-node (#101)',
        cpuLimitPct: 200,
        cpuTriggerPct: 80,
        ramLimitMb: 2048,
        ramTriggerPct: 85,
        hddLimitGb: 25,
        hddTriggerPct: 90,
        onLimitReached: 'spawn-replica',
        minReplicas: 1,
        maxReplicas: 4,
        currentReplicas: 1,
        cooldownSec: 60,
        scaleDownIdleMin: 15,
        healthCheckEnabled: true,
        healthProtocol: 'http',
        healthPath: '/healthz',
        healthPort: 8080,
        healthIntervalSec: 15,
        healthTimeoutSec: 4,
        failureThreshold: 2,
        triggerMode: '5xx',
        unhealthyStatusCodes: [500, 502, 503, 504],
        onUnhealthy: 'spawn-replica',
        consecutiveFailures: 0,
        lastHealthStatus: 'Healthy',
        lastHttpCode: 200,
        lastCheckedAt: '2026-11-29 12:00:00 UTC',
        lastActionSummary: 'Healthy (HTTP 200 · 14ms)',
      },
      {
        id: 'pol-edge-domain',
        name: 'Edge Domain Overload & Crash Recovery',
        enabled: true,
        targetType: 'domain',
        targetId: 'dom-api',
        targetLabel: 'api.datacenter.internal',
        cpuLimitPct: 150,
        cpuTriggerPct: 85,
        ramLimitMb: 1024,
        ramTriggerPct: 85,
        hddLimitGb: 15,
        hddTriggerPct: 90,
        onLimitReached: 'spawn-replica',
        minReplicas: 1,
        maxReplicas: 3,
        currentReplicas: 1,
        cooldownSec: 90,
        scaleDownIdleMin: 20,
        healthCheckEnabled: true,
        healthProtocol: 'http',
        healthPath: '/api/health',
        healthPort: 8080,
        healthIntervalSec: 20,
        healthTimeoutSec: 5,
        failureThreshold: 1,
        triggerMode: '500-only',
        unhealthyStatusCodes: [500],
        onUnhealthy: 'restart',
        consecutiveFailures: 0,
        lastHealthStatus: 'Healthy',
        lastHttpCode: 200,
        lastCheckedAt: '2026-11-29 12:00:00 UTC',
        lastActionSummary: 'Healthy (HTTP 200 · 9ms)',
      },
    ],
    events: [
      {
        id: 'evt-init-1',
        timestamp: '2026-11-29 11:42:00 UTC',
        policyId: 'pol-fintech-api',
        policyName: 'Fintech API Auto-Scaler & 500 Guard',
        trigger: 'Health probe HTTP 200 /healthz',
        actionTaken: 'Verified 1/4 healthy replicas',
        outcome: 'Recovered',
      },
    ],
  };
}

// ==================== DOCKER HUB LIVE SEARCH + FALLBACK CATALOG ====================

const CURATED_DOCKER_FALLBACK: DockerSearchResultItem[] = [
  { name: 'nginx', description: 'Official build of Nginx reverse proxy and static web server.', starCount: 20500, pullCount: 1000000000, isOfficial: true, defaultTag: 'alpine', defaultPort: 80, registry: 'docker.io' },
  { name: 'redis', description: 'Redis is an open source key-value store that functions as a data structure server.', starCount: 13200, pullCount: 1000000000, isOfficial: true, defaultTag: '7-alpine', defaultPort: 6379, registry: 'docker.io' },
  { name: 'postgres', description: 'The PostgreSQL object-relational database system.', starCount: 13500, pullCount: 1000000000, isOfficial: true, defaultTag: '16-alpine', defaultPort: 5432, registry: 'docker.io' },
  { name: 'node', description: 'Node.js JavaScript runtime built on Chrome V8 engine.', starCount: 13800, pullCount: 1000000000, isOfficial: true, defaultTag: '22-alpine', defaultPort: 3000, registry: 'docker.io' },
  { name: 'python', description: 'Python is an interpreted, interactive, object-oriented programming language.', starCount: 10100, pullCount: 1000000000, isOfficial: true, defaultTag: '3.12-alpine', defaultPort: 8000, registry: 'docker.io' },
  { name: 'alpine', description: 'Minimal Docker image based on Alpine Linux with musl libc.', starCount: 11200, pullCount: 1000000000, isOfficial: true, defaultTag: '3.20', defaultPort: 8080, registry: 'docker.io' },
  { name: 'caddy', description: 'Caddy 2 — powerful, enterprise-ready web server with automatic HTTPS.', starCount: 2900, pullCount: 500000000, isOfficial: true, defaultTag: '2-alpine', defaultPort: 80, registry: 'docker.io' },
  { name: 'traefik', description: 'Traefik, The Cloud Native Application Proxy.', starCount: 2700, pullCount: 1000000000, isOfficial: true, defaultTag: 'v3.1', defaultPort: 80, registry: 'docker.io' },
  { name: 'haproxy', description: 'HAProxy — The Reliable, High Performance TCP/HTTP Load Balancer.', starCount: 2100, pullCount: 1000000000, isOfficial: true, defaultTag: '3.0-alpine', defaultPort: 80, registry: 'docker.io' },
  { name: 'httpd', description: 'The Apache HTTP Server Project.', starCount: 4800, pullCount: 1000000000, isOfficial: true, defaultTag: '2.4-alpine', defaultPort: 80, registry: 'docker.io' },
  { name: 'mariadb', description: 'MariaDB Server is a high performing open source relational database.', starCount: 6000, pullCount: 1000000000, isOfficial: true, defaultTag: '11', defaultPort: 3306, registry: 'docker.io' },
  { name: 'mongo', description: 'MongoDB document database.', starCount: 10600, pullCount: 1000000000, isOfficial: true, defaultTag: '7', defaultPort: 27017, registry: 'docker.io' },
  { name: 'grafana/grafana', description: 'The official Grafana observability & dashboarding platform.', starCount: 3400, pullCount: 1000000000, isOfficial: false, defaultTag: 'latest', defaultPort: 3000, registry: 'docker.io' },
  { name: 'prom/prometheus', description: 'Prometheus monitoring system and time series database.', starCount: 2300, pullCount: 1000000000, isOfficial: false, defaultTag: 'latest', defaultPort: 9090, registry: 'docker.io' },
  { name: 'gitea/gitea', description: 'Painless self-hosted all-in-one Git service.', starCount: 2800, pullCount: 500000000, isOfficial: false, defaultTag: '1.22', defaultPort: 3000, registry: 'docker.io' },
  { name: 'minio/minio', description: 'High-performance S3-compatible object storage.', starCount: 2100, pullCount: 1000000000, isOfficial: false, defaultTag: 'latest', defaultPort: 9000, registry: 'docker.io' },
  { name: 'apache/spark', description: 'Apache Spark unified analytics engine for large-scale data processing.', starCount: 1400, pullCount: 100000000, isOfficial: false, defaultTag: '3.5.3', defaultPort: 8080, registry: 'docker.io' },
  { name: 'apache/kafka', description: 'Official Apache Kafka distributed event streaming platform.', starCount: 1200, pullCount: 50000000, isOfficial: false, defaultTag: '3.8.0', defaultPort: 9092, registry: 'docker.io' },
  { name: 'wordpress', description: 'The WordPress rich content management system.', starCount: 5500, pullCount: 1000000000, isOfficial: true, defaultTag: 'php8.3-fpm-alpine', defaultPort: 80, registry: 'docker.io' },
  { name: 'ghost', description: 'Ghost independent publishing & newsletter platform.', starCount: 1850, pullCount: 100000000, isOfficial: true, defaultTag: '5-alpine', defaultPort: 2368, registry: 'docker.io' },
  { name: 'golang', description: 'Go programming language official image.', starCount: 5200, pullCount: 1000000000, isOfficial: true, defaultTag: '1.23-alpine', defaultPort: 8080, registry: 'docker.io' },
  { name: 'memcached', description: 'Free & open source, high-performance distributed memory caching system.', starCount: 2300, pullCount: 1000000000, isOfficial: true, defaultTag: '1.6-alpine', defaultPort: 11211, registry: 'docker.io' },
];

export function inferDefaultPortForImage(imageName: string): number {
  const lower = imageName.toLowerCase();
  if (lower.includes('redis') || lower.includes('valkey')) return 6379;
  if (lower.includes('postgres')) return 5432;
  if (lower.includes('mysql') || lower.includes('mariadb')) return 3306;
  if (lower.includes('mongo')) return 27017;
  if (lower.includes('nginx') || lower.includes('httpd') || lower.includes('caddy') || lower.includes('haproxy')) return 80;
  if (lower.includes('grafana') || lower.includes('gitea') || lower.includes('node')) return 3000;
  if (lower.includes('prometheus')) return 9090;
  if (lower.includes('minio')) return 9000;
  if (lower.includes('kafka')) return 9092;
  if (lower.includes('memcached')) return 11211;
  return 8080;
}

export async function searchDockerHubImages(
  rawQuery: string,
  dockerCfg: DockerRegistrySettings
): Promise<{ source: 'docker-hub-live' | 'cached-catalog'; results: DockerSearchResultItem[] }> {
  const q = sanitizeSingleLine(rawQuery || '', 80).trim();
  if (!q) {
    return { source: 'cached-catalog', results: CURATED_DOCKER_FALLBACK.slice(0, 12) };
  }

  // Strictly fixed upstream Docker Hub API host (prevents SSRF)
  const url = `https://hub.docker.com/v2/search/repositories/?query=${encodeURIComponent(q)}&page_size=12`;
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'DaemonDeck-FreeBSD-ControlPlane/1.0',
  };

  // Use server-side Docker Hub token if configured in environment (never exposed to browser)
  const tokenEnv = dockerCfg.dockerHubTokenEnvVar?.trim();
  if (tokenEnv && isValidEnvVarName(tokenEnv) && process.env[tokenEnv]) {
    headers['Authorization'] = `Bearer ${process.env[tokenEnv]}`;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    const res = await fetch(url, { headers, signal: controller.signal });
    clearTimeout(timer);

    if (res.ok) {
      const json = (await res.json()) as {
        results?: Array<{
          repo_name?: string;
          short_description?: string;
          star_count?: number;
          pull_count?: number;
          is_official?: boolean;
          is_automated?: boolean;
        }>;
      };
      if (Array.isArray(json.results) && json.results.length > 0) {
        const mapped: DockerSearchResultItem[] = json.results
          .filter((r) => typeof r.repo_name === 'string' && isValidDockerImageRef(r.repo_name))
          .slice(0, 12)
          .map((r) => ({
            name: r.repo_name!,
            description: sanitizeSingleLine(r.short_description || 'OCI container image from Docker Hub.', 180),
            starCount: Number(r.star_count) || 0,
            pullCount: typeof r.pull_count === 'number' ? r.pull_count : undefined,
            isOfficial: Boolean(r.is_official),
            isAutomated: Boolean(r.is_automated),
            defaultTag: 'latest',
            defaultPort: inferDefaultPortForImage(r.repo_name!),
            registry: 'docker.io',
          }));
        if (mapped.length > 0) {
          return { source: 'docker-hub-live', results: mapped };
        }
      }
    }
  } catch {
    // Offline/rate-limited fallback below
  }

  const lower = q.toLowerCase();
  const matched = CURATED_DOCKER_FALLBACK.filter(
    (item) =>
      item.name.toLowerCase().includes(lower) ||
      item.description.toLowerCase().includes(lower)
  );
  if (matched.length > 0) {
    return { source: 'cached-catalog', results: matched.slice(0, 12) };
  }

  // If user searched a custom image reference like "myorg/myapp", synthesize a deployable card
  if (isValidDockerImageRef(lower)) {
    return {
      source: 'cached-catalog',
      results: [
        {
          name: lower.split(':')[0],
          description: 'Direct OCI image reference ready to transpile & deploy into a FreeBSD VNET jail.',
          starCount: 0,
          isOfficial: false,
          defaultTag: lower.includes(':') ? lower.split(':')[1] : 'latest',
          defaultPort: inferDefaultPortForImage(lower),
          registry: 'docker.io',
        },
      ],
    };
  }

  return { source: 'cached-catalog', results: [] };
}

// ==================== PURE RESOURCE LIMIT & HEALTH CHECK EVALUATOR ====================

export interface ResourceMetricsSample {
  cpuPct: number;
  ramUsedMb: number;
  hddUsedGb: number;
}

export interface ResourceEvalResult {
  breached: boolean;
  reasons: string[];
  action: LimitBreachAction | 'none';
  canScaleOut: boolean;
}

export function evaluateResourceLimits(
  policy: OrchestrationPolicy,
  metrics: ResourceMetricsSample
): ResourceEvalResult {
  const reasons: string[] = [];
  const cpuThresholdAbs = (policy.cpuLimitPct * policy.cpuTriggerPct) / 100;
  const ramThresholdMb = (policy.ramLimitMb * policy.ramTriggerPct) / 100;
  const hddThresholdGb = (policy.hddLimitGb * policy.hddTriggerPct) / 100;

  if (metrics.cpuPct >= cpuThresholdAbs) {
    reasons.push(
      `CPU ${metrics.cpuPct.toFixed(1)}% >= ${policy.cpuTriggerPct}% of ${policy.cpuLimitPct}% limit`
    );
  }
  if (metrics.ramUsedMb >= ramThresholdMb) {
    reasons.push(
      `RAM ${Math.round(metrics.ramUsedMb)}MB >= ${policy.ramTriggerPct}% of ${policy.ramLimitMb}MB limit`
    );
  }
  if (metrics.hddUsedGb >= hddThresholdGb) {
    reasons.push(
      `HDD ${metrics.hddUsedGb.toFixed(1)}GB >= ${policy.hddTriggerPct}% of ${policy.hddLimitGb}GB ZFS quota`
    );
  }

  if (reasons.length === 0) {
    return { breached: false, reasons: [], action: 'none', canScaleOut: false };
  }

  const canScaleOut = policy.currentReplicas < policy.maxReplicas;
  return {
    breached: true,
    reasons,
    action: policy.onLimitReached,
    canScaleOut,
  };
}

export interface HealthProbeSample {
  httpCode?: number;
  timedOut?: boolean;
  connectionRefused?: boolean;
  latencyMs?: number;
}

export interface HealthEvalResult {
  healthy: boolean;
  nextConsecutiveFailures: number;
  shouldAct: boolean;
  action: HealthFailAction | 'none';
  reason: string;
}

export function isHealthProbeUnhealthy(
  triggerMode: HealthTriggerMode,
  unhealthyCodes: number[],
  sample: HealthProbeSample
): { unhealthy: boolean; reason: string } {
  if (sample.timedOut) {
    return { unhealthy: true, reason: 'Health probe timed out' };
  }
  if (sample.connectionRefused) {
    return { unhealthy: true, reason: 'TCP connection refused by jail upstream' };
  }
  const code = Number(sample.httpCode ?? 200);
  if (triggerMode === 'timeout-only') {
    return { unhealthy: false, reason: `HTTP ${code} received` };
  }
  if (triggerMode === '500-only') {
    return code === 500
      ? { unhealthy: true, reason: 'Upstream returned HTTP 500 Internal Server Error' }
      : { unhealthy: false, reason: `HTTP ${code} OK` };
  }
  if (triggerMode === '5xx') {
    const is5xx = (code >= 500 && code <= 599) || unhealthyCodes.includes(code);
    return is5xx
      ? { unhealthy: true, reason: `Upstream returned HTTP ${code} server error` }
      : { unhealthy: false, reason: `HTTP ${code} OK` };
  }
  // non-2xx
  const isBad = code < 200 || code >= 400 || unhealthyCodes.includes(code);
  return isBad
    ? { unhealthy: true, reason: `Upstream returned non-healthy HTTP ${code}` }
    : { unhealthy: false, reason: `HTTP ${code} OK` };
}

export function evaluateHealthProbe(
  policy: OrchestrationPolicy,
  sample: HealthProbeSample
): HealthEvalResult {
  const check = isHealthProbeUnhealthy(
    policy.triggerMode,
    policy.unhealthyStatusCodes || [500, 502, 503, 504],
    sample
  );

  if (!check.unhealthy) {
    return {
      healthy: true,
      nextConsecutiveFailures: 0,
      shouldAct: false,
      action: 'none',
      reason: `${check.reason}${sample.latencyMs ? ` (${sample.latencyMs}ms)` : ''}`,
    };
  }

  const nextFailures = (policy.consecutiveFailures || 0) + 1;
  const threshold = Math.max(1, Math.round(policy.failureThreshold || 1));
  const shouldAct = nextFailures >= threshold;
  return {
    healthy: false,
    nextConsecutiveFailures: nextFailures,
    shouldAct,
    action: shouldAct ? policy.onUnhealthy : 'none',
    reason: `${check.reason} (failure ${nextFailures}/${threshold})`,
  };
}

// ==================== FREEBSD ARTIFACT GENERATORS ====================

export function generateDockerRegistryConfig(cfg: DockerRegistrySettings): string {
  const lines: string[] = [
    '#!/bin/sh',
    '# /usr/local/etc/daemondeck/docker-registry.conf — FreeBSD OCI / Docker Registry & Proxy Config',
    '# Secrets stay in host environment variables; never stored in plaintext here.',
    'set -eu',
    '',
  ];

  if (cfg.httpProxy.trim()) {
    lines.push(`export HTTP_PROXY=${shellSingleQuote(cfg.httpProxy.trim())}`);
  }
  if (cfg.httpsProxy.trim()) {
    lines.push(`export HTTPS_PROXY=${shellSingleQuote(cfg.httpsProxy.trim())}`);
  }
  if (cfg.noProxy.trim()) {
    lines.push(`export NO_PROXY=${shellSingleQuote(cfg.noProxy.trim())}`);
  }
  if (cfg.registryMirrorUrl.trim()) {
    lines.push(`export DAEMONDECK_REGISTRY_MIRROR=${shellSingleQuote(cfg.registryMirrorUrl.trim())}`);
  }
  lines.push(
    `export DAEMONDECK_MAX_CONCURRENT_PULLS=${Math.max(1, Math.min(16, Math.round(cfg.maxConcurrentPulls || 3)))}`,
    `export DAEMONDECK_PULL_TIMEOUT_SEC=${Math.max(15, Math.min(900, Math.round(cfg.pullTimeoutSec || 120)))}`,
    '',
    '# Authenticate configured registries via server environment tokens (podman / skopeo / oci-fetch):'
  );

  for (const reg of (cfg.registries || []).filter((r) => r.enabled)) {
    const envVar = isValidEnvVarName(reg.tokenEnvVar) ? reg.tokenEnvVar.trim() : 'DOCKER_HUB_TOKEN';
    const user = sanitizeSingleLine(reg.username || cfg.dockerHubUsername || 'token', 64);
    const safeUrl = sanitizeSingleLine(reg.url, 256);
    lines.push(
      `# Registry: ${sanitizeSingleLine(reg.name, 64)} (${safeUrl})${reg.isDefault ? ' [DEFAULT]' : ''}`,
      `if [ -n "\${${envVar}:-}" ]; then`,
      `  printf '%s' "\${${envVar}}" | skopeo login --username ${shellSingleQuote(user)} --password-stdin ${reg.insecureSkipTls ? '--tls-verify=false ' : ''}${shellSingleQuote(safeUrl)}`,
      `fi`,
      ''
    );
  }

  return lines.join('\n');
}

export function generateOrchestratorWatchdogScript(
  orch: OrchestrationSettings,
  jails: JailRecord[],
  domains: ProxyDomain[],
  activeProxy: ReverseProxyEngine
): string {
  const lines: string[] = [
    '#!/bin/sh',
    '# /usr/local/etc/daemondeck/autoscale-watchdog.sh — Minimal K8s-Style FreeBSD Jail Autoscale & Health Watchdog',
    '# Monitors rctl(8) CPU/RAM, ZFS quota HDD, and HTTP health endpoints; spawns replicas or self-heals automatically.',
    'set -eu',
    '',
    `WATCHDOG_ENABLED="${orch.watchdogEnabled ? 'YES' : 'NO'}"`,
    `ACTIVE_PROXY="${activeProxy}"`,
    `LOAD_BALANCE_STRATEGY="${orch.loadBalanceStrategy}"`,
    `MAX_HOST_REPLICAS=${Math.max(1, Math.min(64, Math.round(orch.maxHostReplicasTotal || 16)))}`,
    '',
    'if [ "$WATCHDOG_ENABLED" != "YES" ]; then',
    '  echo "[daemondeck-watchdog] Watchdog disabled in settings."',
    '  exit 0',
    'fi',
    '',
    'spawn_jail_replica() {',
    '  SRC_JAIL="$1"',
    '  REPLICA_NAME="${SRC_JAIL}-rep-$(date +%H%M%S)"',
    '  echo "[daemondeck-watchdog] Scaling out: cloning $SRC_JAIL -> $REPLICA_NAME"',
    '  bastille clone "$SRC_JAIL" "$REPLICA_NAME" auto || true',
    '  bastille start "$REPLICA_NAME" || true',
    `  service ${activeProxy === 'varnish7' ? 'hitch' : activeProxy} reload || true`,
    '}',
    '',
  ];

  for (const pol of (orch.policies || []).filter((p) => p.enabled)) {
    let jail: JailRecord | undefined;
    if (pol.targetType === 'jail') {
      jail = jails.find((j) => String(j.jid) === String(pol.targetId) || j.name === pol.targetId);
    } else {
      const dom = domains.find((d) => d.id === pol.targetId || d.domain === pol.targetId);
      if (dom) {
        jail = jails.find((j) => j.jid === dom.targetJailJid || j.name === dom.targetJailName);
      }
    }
    const targetName = jail?.name || sanitizeSingleLine(pol.targetLabel, 64).replace(/[^a-zA-Z0-9._-]/g, '_');
    const targetIp = jail?.vnet[0]?.ip || '127.0.0.1';
    const healthUrl = `${pol.healthProtocol === 'https' ? 'https' : 'http'}://${targetIp}:${pol.healthPort}${isValidHealthPath(pol.healthPath) ? pol.healthPath : '/healthz'}`;

    lines.push(
      `# ---- Policy: ${sanitizeSingleLine(pol.name, 80)} (${pol.targetType}: ${targetName}) ----`,
      `# Limits: CPU<=${pol.cpuLimitPct}% (trigger ${pol.cpuTriggerPct}%), RAM<=${pol.ramLimitMb}MB (trigger ${pol.ramTriggerPct}%), HDD<=${pol.hddLimitGb}GB (trigger ${pol.hddTriggerPct}%) -> ${pol.onLimitReached}`,
      `# Replicas: min=${pol.minReplicas}, max=${pol.maxReplicas} | Health (${pol.triggerMode}): ${healthUrl} -> ${pol.onUnhealthy}`,
      `rctl -a jail:${targetName}:pcpu:deny=${Math.max(25, Math.round(pol.cpuLimitPct))} || true`,
      `rctl -a jail:${targetName}:memoryuse:deny=${Math.max(128, Math.round(pol.ramLimitMb))}M || true`,
      `zfs set quota=${Math.max(1, Math.round(pol.hddLimitGb))}G zroot/jails/${targetName} || true`
    );

    if (pol.healthCheckEnabled && (pol.healthProtocol === 'http' || pol.healthProtocol === 'https')) {
      lines.push(
        `HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time ${Math.max(1, Math.round(pol.healthTimeoutSec || 4))} ${shellSingleQuote(healthUrl)} || echo 000)"`,
        `if [ "$HTTP_CODE" = "000" ] || [ "$HTTP_CODE" -ge 500 ]; then`,
        `  echo "[daemondeck-watchdog] UNHEALTHY ${targetName} (HTTP $HTTP_CODE) -> action=${pol.onUnhealthy}"`,
        pol.onUnhealthy === 'spawn-replica'
          ? `  spawn_jail_replica ${shellSingleQuote(targetName)}`
          : pol.onUnhealthy === 'kill'
            ? `  bastille stop -f ${shellSingleQuote(targetName)} || true`
            : pol.onUnhealthy === 'kill-respawn'
              ? `  bastille stop -f ${shellSingleQuote(targetName)} || true && spawn_jail_replica ${shellSingleQuote(targetName)}`
              : pol.onUnhealthy === 'rollback-snapshot'
                ? `  zfs rollback -r "zroot/jails/${targetName}@initial-provision" && bastille restart ${shellSingleQuote(targetName)} || true`
                : `  bastille restart ${shellSingleQuote(targetName)} || true`,
        `fi`,
        ''
      );
    } else {
      lines.push('');
    }
  }

  lines.push('echo "[daemondeck-watchdog] Cycle complete."');
  return lines.join('\n') + '\n';
}
