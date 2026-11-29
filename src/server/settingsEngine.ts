import type {
  AiEndpointConfig,
  AlertRuleConfig,
  BackupRecord,
  BackupSettings,
  BasicPolicyRules,
  BsdServicePackage,
  CustomSourceInstall,
  HostSettings,
  LogRotationSettings,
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
import { sanitizeSingleLine, shellSingleQuote } from './security';
import {
  createDefaultDockerSettings,
  createDefaultOrchestrationSettings,
} from './orchestratorEngine';

// ==================== VALIDATORS ====================

export function isValidEnvVarName(name: string): boolean {
  return /^[A-Z][A-Z0-9_]{1,63}$/.test(name.trim());
}

export function isValidEmail(email: string): boolean {
  const e = email.trim();
  if (e.length < 5 || e.length > 254) return false;
  return /^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]{2,}$/.test(e);
}

export function isValidTelegramChatId(chatId: string): boolean {
  const s = chatId.trim();
  return /^-?\d{5,20}$/.test(s) || /^@[a-zA-Z][a-zA-Z0-9_]{4,31}$/.test(s);
}

export function isValidSha256(hash: string): boolean {
  return /^[a-fA-F0-9]{64}$/.test(hash.trim());
}

export function isValidRepoName(name: string): boolean {
  return /^[a-zA-Z][a-zA-Z0-9._-]{1,48}$/.test(name.trim());
}

export const VALID_PROXY_ENGINES: ReverseProxyEngine[] = [
  'nginx',
  'caddy',
  'apache24',
  'haproxy',
  'traefik',
  'varnish7',
  'h2o',
];

export interface SslDnsProviderMeta {
  id: SslDnsProvider;
  label: string;
  acmeShFlag: string;
  caddyModule: string;
  traefikProvider: string;
  defaultEnvVar: string;
  notes: string;
}

export const SSL_DNS_PROVIDERS: SslDnsProviderMeta[] = [
  {
    id: 'cloudflare',
    label: 'Cloudflare (Proxy / Tunnel / DNS)',
    acmeShFlag: 'dns_cf',
    caddyModule: 'cloudflare',
    traefikProvider: 'cloudflare',
    defaultEnvVar: 'CF_API_TOKEN',
    notes: 'Ideal for hosts behind Cloudflare Orange Cloud or Cloudflare Tunnel; supports wildcard certs.',
  },
  {
    id: 'route53',
    label: 'AWS Route53',
    acmeShFlag: 'dns_aws',
    caddyModule: 'route53',
    traefikProvider: 'route53',
    defaultEnvVar: 'AWS_ACCESS_KEY_ID',
    notes: 'Uses AWS IAM scoped Route53 credentials (AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY).',
  },
  {
    id: 'digitalocean',
    label: 'DigitalOcean DNS',
    acmeShFlag: 'dns_dgon',
    caddyModule: 'digitalocean',
    traefikProvider: 'digitalocean',
    defaultEnvVar: 'DO_API_KEY',
    notes: 'Automates TXT challenges via DigitalOcean API token.',
  },
  {
    id: 'hetzner',
    label: 'Hetzner DNS',
    acmeShFlag: 'dns_hetzner',
    caddyModule: 'hetzner',
    traefikProvider: 'hetzner',
    defaultEnvVar: 'HETZNER_DNS_TOKEN',
    notes: 'Automates TXT challenges via Hetzner DNS API.',
  },
  {
    id: 'gandi',
    label: 'Gandi LiveDNS',
    acmeShFlag: 'dns_gandi_livedns',
    caddyModule: 'gandi',
    traefikProvider: 'gandiv5',
    defaultEnvVar: 'GANDI_LIVEDNS_KEY',
    notes: 'Uses Gandi LiveDNS personal access token.',
  },
  {
    id: 'porkbun',
    label: 'Porkbun DNS',
    acmeShFlag: 'dns_porkbun',
    caddyModule: 'porkbun',
    traefikProvider: 'porkbun',
    defaultEnvVar: 'PORKBUN_API_KEY',
    notes: 'Requires PORKBUN_API_KEY and PORKBUN_SECRET_API_KEY on server.',
  },
  {
    id: 'duckdns',
    label: 'DuckDNS',
    acmeShFlag: 'dns_duckdns',
    caddyModule: 'duckdns',
    traefikProvider: 'duckdns',
    defaultEnvVar: 'DUCKDNS_TOKEN',
    notes: 'Zero-cost dynamic DNS + wildcard certs for home lab / behind-NAT FreeBSD nodes.',
  },
  {
    id: 'custom-acme-dns',
    label: 'Custom acme.sh DNS Hook (dns_myapi)',
    acmeShFlag: 'dns_myapi',
    caddyModule: 'acmedns',
    traefikProvider: 'acme-dns',
    defaultEnvVar: 'ACME_DNS_API_TOKEN',
    notes: 'Use any of acme.sh 150+ DNS hooks or self-hosted acme-dns.',
  },
];

export function isValidCertDomain(raw: string): boolean {
  const d = (raw || '').trim().toLowerCase();
  if (!d || d.length > 253 || /[\s;'"`$\r\n\\/]/.test(d)) return false;
  const isWildcard = d.startsWith('*.');
  const bare = isWildcard ? d.slice(2) : d;
  if (bare.includes('*') || bare.includes('..')) return false;
  const labels = bare.split('.');
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,24}$/.test(tld)) return false;
  return labels.every((lbl) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(lbl));
}

export function certDomainSlug(domain: string): string {
  const clean = (domain || '').trim().toLowerCase();
  const prefixed = clean.startsWith('*.') ? `wildcard-${clean.slice(2)}` : clean;
  return prefixed.replace(/[^a-z0-9.-]/g, '_');
}

export function isValidCidrList(raw: string): boolean {
  const s = (raw || '').trim();
  if (!s) return true;
  if (/[\r\n;'"`$|&<>\\]/.test(s)) return false;
  const parts = s.split(/[,\s]+/).filter(Boolean);
  if (parts.length > 40) return false;
  return parts.every(
    (p) =>
      /^(?:\d{1,3}\.){3}\d{1,3}(?:\/(?:[0-9]|[12]\d|3[0-2]))?$/.test(p) ||
      /^[0-9a-fA-F:]+(?:\/(?:\d{1,2}|1[01]\d|12[0-8]))?$/.test(p)
  );
}

export function getEngineDeployHook(engine: ReverseProxyEngine, slug: string): string {
  const safeSlug = certDomainSlug(slug);
  const certDir = `/usr/local/etc/ssl/acme/${safeSlug}`;
  switch (engine) {
    case 'nginx':
      return 'service nginx configtest && service nginx reload';
    case 'caddy':
      return 'service caddy reload';
    case 'apache24':
      return 'service apache24 configtest && service apache24 graceful';
    case 'haproxy':
      return `cat ${certDir}/fullchain.pem ${certDir}/privkey.pem > ${certDir}/combined.pem && chmod 600 ${certDir}/combined.pem && service haproxy configtest && service haproxy reload`;
    case 'traefik':
      return 'service traefik reload';
    case 'varnish7':
      return `cat ${certDir}/fullchain.pem ${certDir}/privkey.pem > ${certDir}/combined.pem && chmod 600 ${certDir}/combined.pem && service hitch reload`;
    case 'h2o':
      return 'service h2o reload';
  }
}

function isPrivateOrMetadataHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h === '::1' ||
    h === '0.0.0.0' ||
    h === 'metadata.google.internal' ||
    h === 'metadata' ||
    h.endsWith('.local')
  ) {
    return true;
  }
  const parts = h.split('.').map((p) => Number(p));
  if (parts.length === 4 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    const [a, b] = parts;
    if (a === 127) return true; // loopback
    if (a === 10) return true; // RFC1918
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 0) return true;
  }
  if (h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80:')) {
    return true;
  }
  return false;
}

export function validateSafeExternalUrl(
  rawUrl: string,
  opts: { allowHttpLocal?: boolean; allowPkgScheme?: boolean; requireGithubHost?: boolean } = {}
): { ok: true; normalized: string } | { ok: false; error: string } {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed || trimmed.length > 512 || /[\r\n\t\s\0]/.test(trimmed)) {
    return { ok: false, error: 'URL must be a single valid line without whitespace.' };
  }

  // FreeBSD pkg(8) supports pkg+https://... and pkg+http://...
  let parseTarget = trimmed;
  let hadPkgPrefix = false;
  if (opts.allowPkgScheme && /^pkg\+https?:\/\//i.test(trimmed)) {
    hadPkgPrefix = true;
    parseTarget = trimmed.replace(/^pkg\+/i, '');
  }
  // FreeBSD pkg(8) URLs may contain ${ABI} variable
  const parseClean = parseTarget.replace(/\$\{ABI\}/g, 'FreeBSD-14-amd64');

  let parsed: URL;
  try {
    parsed = new URL(parseClean);
  } catch {
    return { ok: false, error: 'Invalid URL format.' };
  }

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'https:' && !(opts.allowHttpLocal && proto === 'http:')) {
    return {
      ok: false,
      error: opts.allowHttpLocal
        ? 'Only https:// or local http:// URLs are allowed.'
        : 'Only https:// URLs are allowed.',
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (host === '169.254.169.254' || host === 'metadata.google.internal' || host === 'metadata') {
    return { ok: false, error: 'Cloud metadata addresses are blocked.' };
  }

  if (opts.requireGithubHost) {
    const allowedGitHosts = new Set(['github.com', 'raw.githubusercontent.com', 'codeload.github.com', 'gitlab.com', 'codeberg.org']);
    if (!allowedGitHosts.has(host)) {
      return {
        ok: false,
        error: 'Git repository URLs must use github.com, gitlab.com, or codeberg.org (use Direct URL mode for other HTTPS hosts).',
      };
    }
  } else if (!opts.allowHttpLocal && isPrivateOrMetadataHost(host)) {
    return { ok: false, error: 'Loopback, link-local, and private network hosts are not allowed.' };
  }

  if (proto === 'http:' && opts.allowHttpLocal && !isPrivateOrMetadataHost(host)) {
    return { ok: false, error: 'Plain http:// is only permitted for local/LAN endpoints; use https:// for remote hosts.' };
  }

  return {
    ok: true,
    normalized: hadPkgPrefix ? trimmed : trimmed,
  };
}

// ==================== DEFAULT FREEBSD PLATFORM SETTINGS ====================

export const DEFAULT_BSD_SERVICES: BsdServicePackage[] = [
  // Reverse Proxy & Web Server Engines (FreeBSD native pkg/ports)
  {
    id: 'svc-nginx',
    name: 'Nginx',
    pkgName: 'nginx',
    portOrigin: 'www/nginx',
    category: 'reverse-proxy',
    summary: 'High-concurrency HTTP/3 reverse proxy, ACME TLS termination, and per-jail upstream routing.',
    defaultPort: 443,
    freebsdSupported: true,
    installed: true,
    isProxyEngine: true,
    proxyKey: 'nginx',
  },
  {
    id: 'svc-caddy',
    name: 'Caddy',
    pkgName: 'caddy',
    portOrigin: 'www/caddy',
    category: 'reverse-proxy',
    summary: 'Automatic HTTPS/ACME web server and reverse proxy compiled natively for FreeBSD.',
    defaultPort: 443,
    freebsdSupported: true,
    installed: false,
    isProxyEngine: true,
    proxyKey: 'caddy',
  },
  {
    id: 'svc-apache24',
    name: 'Apache HTTP Server 2.4',
    pkgName: 'apache24',
    portOrigin: 'www/apache24',
    category: 'reverse-proxy',
    summary: 'Classic Apache httpd with mpm_event, mod_proxy_http2, and .htaccess compatibility.',
    defaultPort: 443,
    freebsdSupported: true,
    installed: false,
    isProxyEngine: true,
    proxyKey: 'apache24',
  },
  {
    id: 'svc-haproxy',
    name: 'HAProxy 2.9',
    pkgName: 'haproxy29',
    portOrigin: 'net/haproxy',
    category: 'reverse-proxy',
    summary: 'Enterprise L4 TCP & L7 HTTP load balancer with health checks and sticky sessions.',
    defaultPort: 443,
    freebsdSupported: true,
    installed: true,
    isProxyEngine: true,
    proxyKey: 'haproxy',
  },
  {
    id: 'svc-traefik',
    name: 'Traefik Proxy',
    pkgName: 'traefik',
    portOrigin: 'net/traefik',
    category: 'reverse-proxy',
    summary: 'Dynamic cloud-native edge router with automatic TLS and label/file providers.',
    defaultPort: 443,
    freebsdSupported: true,
    installed: false,
    isProxyEngine: true,
    proxyKey: 'traefik',
  },
  {
    id: 'svc-varnish7',
    name: 'Varnish Cache 7',
    pkgName: 'varnish7',
    portOrigin: 'www/varnish7',
    category: 'reverse-proxy',
    summary: 'High-speed VCL HTTP reverse-proxy accelerator for content-heavy FreeBSD web stacks.',
    defaultPort: 6081,
    freebsdSupported: true,
    installed: false,
    isProxyEngine: true,
    proxyKey: 'varnish7',
  },
  {
    id: 'svc-h2o',
    name: 'H2O HTTP/3 Server',
    pkgName: 'h2o',
    portOrigin: 'www/h2o',
    category: 'reverse-proxy',
    summary: 'Low-latency HTTP/2 & QUIC/HTTP3 server with mruby scripting on FreeBSD kqueue.',
    defaultPort: 443,
    freebsdSupported: true,
    installed: false,
    isProxyEngine: true,
    proxyKey: 'h2o',
  },
  // Apache Ecosystem (verified FreeBSD ports / OpenJDK17 packages)
  {
    id: 'svc-apache-spark',
    name: 'Apache Spark',
    pkgName: 'apache-spark',
    portOrigin: 'devel/spark',
    category: 'apache-ecosystem',
    summary: 'Unified analytics & distributed compute engine running on FreeBSD OpenJDK 17.',
    defaultPort: 7077,
    freebsdSupported: true,
    installed: false,
  },
  {
    id: 'svc-apache-kafka',
    name: 'Apache Kafka',
    pkgName: 'kafka',
    portOrigin: 'net/kafka',
    category: 'apache-ecosystem',
    summary: 'Distributed event streaming platform with ZFS-backed commit logs and KRaft mode.',
    defaultPort: 9092,
    freebsdSupported: true,
    installed: false,
  },
  {
    id: 'svc-apache-tomcat',
    name: 'Apache Tomcat 10.1',
    pkgName: 'tomcat101',
    portOrigin: 'www/tomcat101',
    category: 'apache-ecosystem',
    summary: 'Jakarta EE servlet container & JSP runtime with native FreeBSD rc.d supervisor.',
    defaultPort: 8080,
    freebsdSupported: true,
    installed: false,
  },
  {
    id: 'svc-apache-trafficserver',
    name: 'Apache Traffic Server',
    pkgName: 'trafficserver',
    portOrigin: 'www/trafficserver',
    category: 'apache-ecosystem',
    summary: 'Scalable Apache edge caching & forward/reverse proxy built for FreeBSD kqueue.',
    defaultPort: 8080,
    freebsdSupported: true,
    installed: false,
  },
  {
    id: 'svc-apache-solr',
    name: 'Apache Solr',
    pkgName: 'apache-solr',
    portOrigin: 'textproc/apache-solr',
    category: 'apache-ecosystem',
    summary: 'Full-text Lucene enterprise search engine backed by ZFS LZ4 datasets.',
    defaultPort: 8983,
    freebsdSupported: true,
    installed: false,
  },
  {
    id: 'svc-apache-cassandra',
    name: 'Apache Cassandra 4',
    pkgName: 'cassandra4',
    portOrigin: 'databases/cassandra4',
    category: 'apache-ecosystem',
    summary: 'Multi-node wide-column NoSQL datastore with native FreeBSD port and rc.d service.',
    defaultPort: 9042,
    freebsdSupported: true,
    installed: false,
  },
  {
    id: 'svc-apache-zookeeper',
    name: 'Apache ZooKeeper',
    pkgName: 'zookeeper',
    portOrigin: 'devel/zookeeper',
    category: 'apache-ecosystem',
    summary: 'Distributed configuration, leader election, and coordination service for clusters.',
    defaultPort: 2181,
    freebsdSupported: true,
    installed: false,
  },
  {
    id: 'svc-apache-guacamole',
    name: 'Apache Guacamole',
    pkgName: 'guacamole-server',
    portOrigin: 'net/guacamole-server',
    category: 'apache-ecosystem',
    summary: 'Clientless HTML5 SSH/RDP/VNC gateway for browser access to isolated VNET jails.',
    defaultPort: 4822,
    freebsdSupported: true,
    installed: false,
  },
];

export const DEFAULT_ALERT_RULES: AlertRuleConfig[] = [
  {
    event: 'jail_crash',
    label: 'Jail Crash / Unexpected Stop',
    description: 'Fires when a supervised daemon(8) process exits repeatedly or a VNET jail halts.',
    email: true,
    telegram: true,
  },
  {
    event: 'pf_block_spike',
    label: 'PF Firewall Block Spike',
    description: 'Fires when pflog detects sustained port scans or blocked cross-bridge intrusion traffic.',
    email: true,
    telegram: true,
  },
  {
    event: 'zfs_degraded_quota',
    label: 'ZFS Pool Degraded / Quota > 85%',
    description: 'Fires on scrub checksum errors, pool degradation, or dataset quota pressure.',
    email: true,
    telegram: true,
  },
  {
    event: 'backup_status',
    label: 'Backup Rotation & Remote Upload Status',
    description: 'Fires on backup failures and daily Google Drive / S3 remote upload summaries.',
    email: true,
    telegram: false,
  },
  {
    event: 'ssl_expiry',
    label: 'ACME / TLS Certificate Expiring (<14d)',
    description: 'Fires when a proxy domain certificate fails renewal or approaches expiration.',
    email: true,
    telegram: true,
  },
  {
    event: 'auth_lockout',
    label: 'Admin Login Failure & Rate-Limit Lockout',
    description: 'Fires when repeated failed sign-in attempts trigger IP rate limiting.',
    email: true,
    telegram: true,
  },
  {
    event: 'daemon_down',
    label: 'Host Daemon Unhealthy',
    description: 'Fires when reverse proxy, PostgreSQL, or Bastille host rc.d services stop responding.',
    email: true,
    telegram: true,
  },
  {
    event: 'pkg_security_update',
    label: 'FreeBSD pkg audit / Security Advisory',
    description: 'Fires when pkg audit -F detects vulnerable host or jail packages.',
    email: true,
    telegram: false,
  },
];

export function createDefaultHostSettings(): HostSettings {
  return {
    zpool: 'zroot',
    baseRelease: '14.1-RELEASE-base',
    linuxulatorEnabled: true,
    defaultPfPolicy: 'block-all-default',
    enforceRctl: true,
    activeProxyEngine: 'nginx',
    bsdServices: DEFAULT_BSD_SERVICES.map((s) => ({ ...s })),
    customInstalls: [
      {
        id: 'cust-bastille-template',
        name: 'bastille-bsd-templates',
        sourceType: 'github',
        url: 'https://github.com/BastilleBSD/templates',
        installTarget: 'host',
        installMethod: 'git-build',
        status: 'Installed',
        createdAt: '2026-11-20 10:15:00 UTC',
      },
    ],
    ssl: {
      acmeEmail: 'ssl-admin@datacenter.internal',
      caProvider: 'letsencrypt-prod',
      keyType: 'ec-256',
      autoRenewEnabled: true,
      renewBeforeDays: 30,
      behindCloudDefault: true,
      trustCloudflareIps: true,
      proxyProtocolV2: false,
      realIpHeader: 'CF-Connecting-IP',
      trustedProxyCidrs: '173.245.48.0/20, 103.21.244.0/22, 104.16.0.0/13, 172.64.0.0/13',
      defaultDnsProvider: 'cloudflare',
      defaultDnsEnvVar: 'CF_API_TOKEN',
      certificates: [
        {
          id: 'cert-api-direct',
          primaryDomain: 'api.bsd-edge.example.com',
          sans: ['www.bsd-edge.example.com'],
          challengeMode: 'direct-http01',
          proxyEngine: 'active',
          behindCloud: false,
          forceHttps: true,
          hstsEnabled: true,
          http2Enabled: true,
          wildcard: false,
          status: 'Active',
          issuer: "Let's Encrypt Production (E6)",
          keyType: 'ec-256',
          issuedAt: '2026-11-10 04:00:00 UTC',
          expiresAt: '2027-02-08 04:00:00 UTC',
          autoRenew: true,
          lastDeployHook: 'service nginx configtest && service nginx reload',
        },
        {
          id: 'cert-cloud-wildcard',
          primaryDomain: '*.cloud.example.com',
          sans: ['cloud.example.com'],
          challengeMode: 'behind-cloud-dns01',
          dnsProvider: 'cloudflare',
          dnsApiEnvVar: 'CF_API_TOKEN',
          proxyEngine: 'active',
          behindCloud: true,
          forceHttps: true,
          hstsEnabled: true,
          http2Enabled: true,
          wildcard: true,
          status: 'Active',
          issuer: "Let's Encrypt Production (E6)",
          keyType: 'ec-256',
          issuedAt: '2026-11-18 02:30:00 UTC',
          expiresAt: '2027-02-16 02:30:00 UTC',
          autoRenew: true,
          lastDeployHook: 'service nginx configtest && service nginx reload',
        },
      ],
    },
    ai: {
      endpoints: [
        {
          id: 'ai-gemini-thinking',
          name: 'Gemini Deep Thinking',
          provider: 'gemini',
          model: 'gemini-4-hydrogen',
          baseUrl: 'https://generativelanguage.googleapis.com',
          apiKeyEnvVar: 'GEMINI_API_KEY',
          thinkingLevel: 'high',
          roleHint: 'thinking',
          enabled: true,
        },
        {
          id: 'ai-kiro-working',
          name: 'Kiro Code & Stack Worker',
          provider: 'kiro',
          model: 'kiro-agent-v1',
          baseUrl: 'https://api.kiro.dev/v1',
          apiKeyEnvVar: 'KIRO_API_KEY',
          thinkingLevel: 'low',
          roleHint: 'working',
          enabled: true,
        },
        {
          id: 'ai-gemini-audit',
          name: 'Gemini Fast Security Audit',
          provider: 'gemini',
          model: 'gemini-4-hydrogen',
          baseUrl: 'https://generativelanguage.googleapis.com',
          apiKeyEnvVar: 'GEMINI_API_KEY',
          thinkingLevel: 'low',
          roleHint: 'audit',
          enabled: true,
        },
      ],
      routing: {
        thinking: 'ai-gemini-thinking',
        working: 'ai-kiro-working',
        audit: 'ai-gemini-audit',
        triage: 'ai-gemini-audit',
      },
    },
    alerts: {
      adminEmail: 'ops-admin@datacenter.internal',
      ccEmails: 'sre-oncall@datacenter.internal',
      mailTransport: 'local-postfix',
      smtpHost: 'smtp.datacenter.internal',
      smtpPort: 587,
      smtpFrom: 'daemondeck@bsd-prod-node01.datacenter.internal',
      smtpUseTls: true,
      smtpUserEnvVar: 'SMTP_USER',
      smtpPassEnvVar: 'SMTP_PASS',
      telegramEnabled: false,
      telegramChatId: '-1002145689012',
      telegramBotTokenEnvVar: 'TELEGRAM_BOT_TOKEN',
      telegramSilent: false,
      rules: DEFAULT_ALERT_RULES.map((r) => ({ ...r })),
    },
    logRotation: {
      syslogLevel: 'notice',
      schedule: 'daily',
      maxSizeMb: 50,
      retainCount: 14,
      retainDays: 30,
      compression: 'zstd',
      rotateJails: true,
      rotatePflog: true,
      rotateProxy: true,
      rotateAudit: true,
      remoteSyslogTarget: '',
    },
    scopedUsers: [
      {
        id: 'usr-api-deployer',
        username: 'api-deployer',
        email: 'api-team@datacenter.internal',
        role: 'domain-operator',
        enabled: true,
        allowedDomains: ['api.datacenter.internal'],
        allowedStacks: ['fintech-core'],
        permissions: {
          editStacks: true,
          manageDomains: true,
          controlJails: true,
          viewLogsAndShell: true,
          manageFirewall: false,
          manageHostSettings: false,
        },
        createdAt: '2026-11-21 11:00:00 UTC',
      },
      {
        id: 'usr-sec-auditor',
        username: 'sec-auditor',
        email: 'security@datacenter.internal',
        role: 'auditor',
        enabled: true,
        allowedDomains: [],
        allowedStacks: [],
        permissions: {
          editStacks: false,
          manageDomains: false,
          controlJails: false,
          viewLogsAndShell: true,
          manageFirewall: false,
          manageHostSettings: false,
        },
        createdAt: '2026-11-22 08:30:00 UTC',
      },
    ],
    policies: {
      defaultDenyInboundPf: true,
      blockPrivilegedContainers: true,
      enforceReadOnlyWebRoot: false,
      requireHttpsTls13: true,
      requirePortBasicAuth: true,
      enforceRctlQuotas: true,
      autoSnapshotBeforeDeploy: true,
      maxFailedLogins: 8,
      sessionTimeoutHours: 12,
      allowedAdminCidrs: '10.0.0.0/8, 192.168.0.0/16',
    },
    pkgRepos: [
      {
        id: 'repo-freebsd-quarterly',
        name: 'FreeBSD',
        ecosystem: 'freebsd-pkg',
        url: 'pkg+https://pkg.FreeBSD.org/${ABI}/quarterly',
        mirrorType: 'srv',
        signatureType: 'fingerprints',
        priority: 10,
        enabled: true,
        builtIn: true,
      },
      {
        id: 'repo-freebsd-kmods',
        name: 'FreeBSD-kmods',
        ecosystem: 'freebsd-pkg',
        url: 'pkg+https://pkg.FreeBSD.org/${ABI}/kmods_quarterly',
        mirrorType: 'srv',
        signatureType: 'fingerprints',
        priority: 20,
        enabled: true,
        builtIn: true,
      },
      {
        id: 'repo-alpine-main',
        name: 'alpine-3.20-main',
        ecosystem: 'alpine-apk',
        url: 'https://dl-cdn.alpinelinux.org/alpine/v3.20/main',
        mirrorType: 'http',
        signatureType: 'pubkey',
        priority: 10,
        enabled: true,
        builtIn: true,
      },
      {
        id: 'repo-alpine-community',
        name: 'alpine-3.20-community',
        ecosystem: 'alpine-apk',
        url: 'https://dl-cdn.alpinelinux.org/alpine/v3.20/community',
        mirrorType: 'http',
        signatureType: 'pubkey',
        priority: 15,
        enabled: true,
        builtIn: true,
      },
    ],
    backups: {
      enabled: true,
      schedule: 'daily',
      timeUtc: '03:15',
      compression: 'zstd',
      encryptArchives: true,
      encryptionEnvVar: 'BACKUP_ENCRYPTION_PASSPHRASE',
      includeJails: true,
      includeVolumes: true,
      includeConfigs: true,
      includeProxyCerts: true,
      keepHourly: 0,
      keepDaily: 7,
      keepWeekly: 4,
      keepMonthly: 3,
      deleteLocalAfterDays: 30,
      deleteRemoteAfterDays: 90,
      maxLocalStorageGb: 250,
      remotes: [
        {
          id: 'rem-gdrive-primary',
          name: 'Google Drive Offsite Vault',
          provider: 'gdrive',
          remotePath: 'gdrive:/FreeBSD-Backups/bsd-prod-node01',
          authEnvVar: 'RCLONE_CONFIG_GDRIVE_TOKEN',
          bandwidthLimitMbps: 25,
          uploadAfterBackup: true,
          autoPruneRemote: true,
          enabled: true,
        },
        {
          id: 'rem-s3-archive',
          name: 'S3 / R2 Cold Archive',
          provider: 's3',
          remotePath: 's3:bsd-prod-backups/zroot-snapshots',
          authEnvVar: 'AWS_SECRET_ACCESS_KEY',
          bandwidthLimitMbps: 50,
          uploadAfterBackup: false,
          autoPruneRemote: true,
          enabled: false,
        },
      ],
      history: [
        {
          id: 'bkp-20261129-0315',
          timestamp: '2026-11-29 03:15:00 UTC',
          scope: 'zroot/jails + volumes + /etc + certs',
          sizeMb: 1840,
          compression: 'zstd',
          encrypted: true,
          localState: 'Stored',
          remoteUploads: [
            { targetId: 'rem-gdrive-primary', targetName: 'Google Drive Offsite Vault', status: 'Uploaded' },
          ],
        },
        {
          id: 'bkp-20261128-0315',
          timestamp: '2026-11-28 03:15:00 UTC',
          scope: 'zroot/jails + volumes + /etc + certs',
          sizeMb: 1812,
          compression: 'zstd',
          encrypted: true,
          localState: 'Stored',
          remoteUploads: [
            { targetId: 'rem-gdrive-primary', targetName: 'Google Drive Offsite Vault', status: 'Uploaded' },
          ],
        },
      ],
    },
    docker: createDefaultDockerSettings(),
    orchestration: createDefaultOrchestrationSettings(),
  };
}

export function hydrateHostSettings(raw?: Partial<HostSettings> | null): HostSettings {
  const defaults = createDefaultHostSettings();
  if (!raw || typeof raw !== 'object') {
    return annotateEnvStatus(defaults);
  }

  const merged: HostSettings = {
    zpool: raw.zpool || defaults.zpool,
    baseRelease: raw.baseRelease || defaults.baseRelease,
    linuxulatorEnabled:
      typeof raw.linuxulatorEnabled === 'boolean' ? raw.linuxulatorEnabled : defaults.linuxulatorEnabled,
    defaultPfPolicy:
      raw.defaultPfPolicy === 'allow-outbound' ? 'allow-outbound' : 'block-all-default',
    enforceRctl: typeof raw.enforceRctl === 'boolean' ? raw.enforceRctl : defaults.enforceRctl,
    activeProxyEngine: raw.activeProxyEngine || defaults.activeProxyEngine,
    bsdServices:
      Array.isArray(raw.bsdServices) && raw.bsdServices.length > 0
        ? raw.bsdServices
        : defaults.bsdServices,
    customInstalls: Array.isArray(raw.customInstalls) ? raw.customInstalls : defaults.customInstalls,
    ssl: {
      ...defaults.ssl,
      ...(raw.ssl || {}),
      certificates: Array.isArray(raw.ssl?.certificates)
        ? raw.ssl.certificates
        : defaults.ssl.certificates,
    },
    ai: {
      endpoints:
        Array.isArray(raw.ai?.endpoints) && raw.ai.endpoints.length > 0
          ? raw.ai.endpoints
          : defaults.ai.endpoints,
      routing: {
        ...defaults.ai.routing,
        ...(raw.ai?.routing || {}),
      },
    },
    alerts: {
      ...defaults.alerts,
      ...(raw.alerts || {}),
      rules:
        Array.isArray(raw.alerts?.rules) && raw.alerts.rules.length > 0
          ? raw.alerts.rules
          : defaults.alerts.rules,
    },
    logRotation: {
      ...defaults.logRotation,
      ...(raw.logRotation || {}),
    },
    scopedUsers: Array.isArray(raw.scopedUsers) ? raw.scopedUsers : defaults.scopedUsers,
    policies: {
      ...defaults.policies,
      ...(raw.policies || {}),
    },
    pkgRepos:
      Array.isArray(raw.pkgRepos) && raw.pkgRepos.length > 0 ? raw.pkgRepos : defaults.pkgRepos,
    backups: {
      ...defaults.backups,
      ...(raw.backups || {}),
      remotes: Array.isArray(raw.backups?.remotes) ? raw.backups.remotes : defaults.backups.remotes,
      history: Array.isArray(raw.backups?.history) ? raw.backups.history : defaults.backups.history,
    },
    docker: {
      ...defaults.docker,
      ...(raw.docker || {}),
      registries:
        Array.isArray(raw.docker?.registries) && raw.docker.registries.length > 0
          ? raw.docker.registries
          : defaults.docker.registries,
    },
    orchestration: {
      ...defaults.orchestration,
      ...(raw.orchestration || {}),
      policies: Array.isArray(raw.orchestration?.policies)
        ? raw.orchestration.policies
        : defaults.orchestration.policies,
      events: Array.isArray(raw.orchestration?.events)
        ? raw.orchestration.events
        : defaults.orchestration.events,
    },
  };

  return annotateEnvStatus(merged);
}

function isEnvSet(varName?: string): boolean {
  const clean = (varName || '').trim();
  if (!clean || !isValidEnvVarName(clean)) return false;
  return Boolean((process.env[clean] || '').trim());
}

/**
 * Computes live boolean presence of referenced server-side environment variables
 * without ever exposing any secret value to state.json or API responses.
 */
export function annotateEnvStatus(settings: HostSettings): HostSettings {
  settings.ai.endpoints = settings.ai.endpoints.map((ep) => ({
    ...ep,
    envConfigured: ep.provider === 'ollama' ? true : isEnvSet(ep.apiKeyEnvVar),
  }));
  settings.alerts.smtpSecretConfigured =
    settings.alerts.mailTransport === 'local-postfix' || isEnvSet(settings.alerts.smtpPassEnvVar);
  settings.alerts.telegramSecretConfigured = isEnvSet(settings.alerts.telegramBotTokenEnvVar);
  settings.backups.encryptionSecretConfigured = isEnvSet(settings.backups.encryptionEnvVar);
  settings.backups.remotes = settings.backups.remotes.map((r) => ({
    ...r,
    envConfigured: isEnvSet(r.authEnvVar),
  }));
  if (settings.ssl) {
    settings.ssl.defaultDnsEnvConfigured = isEnvSet(settings.ssl.defaultDnsEnvVar);
    settings.ssl.certificates = (settings.ssl.certificates || []).map((cert) => ({
      ...cert,
      lastDeployHook:
        cert.proxyEngine === 'active'
          ? getEngineDeployHook(settings.activeProxyEngine, certDomainSlug(cert.primaryDomain))
          : cert.lastDeployHook,
      dnsEnvConfigured:
        cert.challengeMode === 'behind-cloud-dns01'
          ? isEnvSet(cert.dnsApiEnvVar || settings.ssl.defaultDnsEnvVar)
          : true,
    }));
  }
  if (settings.docker) {
    settings.docker.dockerHubTokenConfigured = isEnvSet(settings.docker.dockerHubTokenEnvVar);
    settings.docker.registries = (settings.docker.registries || []).map((reg) => ({
      ...reg,
      tokenEnvConfigured: isEnvSet(reg.tokenEnvVar),
    }));
  }
  return settings;
}

// ==================== PURE BACKUP ROTATION / PRUNING ====================

export function pruneBackupsByPolicy(
  history: BackupRecord[],
  policy: Pick<BackupSettings, 'keepDaily' | 'keepWeekly' | 'keepMonthly' | 'deleteLocalAfterDays' | 'maxLocalStorageGb'>,
  nowMs = Date.now()
): { updated: BackupRecord[]; prunedCount: number; reclaimedMb: number } {
  const maxKeep = Math.max(
    1,
    (Number(policy.keepDaily) || 0) + (Number(policy.keepWeekly) || 0) + (Number(policy.keepMonthly) || 0)
  );
  const maxAgeMs = Math.max(1, Number(policy.deleteLocalAfterDays) || 30) * 24 * 60 * 60 * 1000;
  const maxMb = Math.max(1, Number(policy.maxLocalStorageGb) || 250) * 1024;

  let keptCount = 0;
  let runningMb = 0;
  let prunedCount = 0;
  let reclaimedMb = 0;

  const updated = history.map((rec) => {
    if (rec.localState === 'Pruned') return rec;
    const parsedTime = Date.parse(rec.timestamp.replace(' UTC', 'Z').replace(' ', 'T'));
    const ageExceeded = Number.isFinite(parsedTime) && nowMs - parsedTime > maxAgeMs;
    const countExceeded = keptCount >= maxKeep;
    const storageExceeded = keptCount > 0 && runningMb + rec.sizeMb > maxMb;

    if (ageExceeded || countExceeded || storageExceeded) {
      prunedCount += 1;
      reclaimedMb += rec.sizeMb;
      return { ...rec, localState: 'Pruned' as const };
    }

    keptCount += 1;
    runningMb += rec.sizeMb;
    return rec;
  });

  return { updated, prunedCount, reclaimedMb };
}

// ==================== PURE SCOPED RBAC EVALUATOR ====================

export function evaluateScopedAccess(
  user: ScopedUserAccount,
  action: 'edit-stack' | 'manage-domain' | 'control-jail' | 'manage-firewall' | 'manage-settings',
  resourceName?: string
): { allowed: boolean; reason?: string } {
  if (!user.enabled) {
    return { allowed: false, reason: 'User account is disabled.' };
  }
  if (user.role === 'admin') {
    return { allowed: true };
  }
  switch (action) {
    case 'manage-firewall':
      return user.permissions.manageFirewall
        ? { allowed: true }
        : { allowed: false, reason: 'User lacks PF firewall permission.' };
    case 'manage-settings':
      return user.permissions.manageHostSettings
        ? { allowed: true }
        : { allowed: false, reason: 'User lacks host settings permission.' };
    case 'manage-domain':
      if (!user.permissions.manageDomains) {
        return { allowed: false, reason: 'User lacks domain management permission.' };
      }
      if (resourceName && user.allowedDomains.length > 0 && !user.allowedDomains.includes(resourceName)) {
        return { allowed: false, reason: `Domain "${resourceName}" is outside this user's allowed scope.` };
      }
      return { allowed: true };
    case 'edit-stack':
      if (!user.permissions.editStacks) {
        return { allowed: false, reason: 'User lacks Docker/Compose stack edit permission.' };
      }
      if (resourceName && user.allowedStacks.length > 0 && !user.allowedStacks.includes(resourceName)) {
        return { allowed: false, reason: `Stack "${resourceName}" is outside this user's allowed scope.` };
      }
      return { allowed: true };
    case 'control-jail':
      return user.permissions.controlJails
        ? { allowed: true }
        : { allowed: false, reason: 'User lacks jail lifecycle control permission.' };
  }
}

// ==================== FREEBSD CONFIG ARTIFACT GENERATORS ====================

export function generateNewsyslogConf(cfg: LogRotationSettings): string {
  const compFlag =
    cfg.compression === 'zstd'
      ? 'Y'
      : cfg.compression === 'gzip'
        ? 'Z'
        : cfg.compression === 'bzip2'
          ? 'J'
          : '-';
  const whenField =
    cfg.schedule === 'hourly'
      ? '$D0'
      : cfg.schedule === 'weekly'
        ? '$W0D0'
        : cfg.schedule === 'size-only'
          ? '*'
          : '@T00';
  const sizeKb = Math.max(1024, Math.min(1024 * 1024, Math.round((Number(cfg.maxSizeMb) || 50) * 1024)));
  const count = Math.max(1, Math.min(365, Math.round(Number(cfg.retainCount) || 14)));

  const lines = [
    '# /etc/newsyslog.conf.d/daemondeck.conf — Generated by DaemonDeck Control Plane',
    `# Syslog level: ${cfg.syslogLevel} | Retention: ${count} archives / ${cfg.retainDays} days | Compression: ${cfg.compression}`,
    '# logfilename                              [owner:group] mode count size(KB) when   flags',
  ];

  if (cfg.rotateAudit) {
    lines.push(`/var/log/daemondeck/audit.log              root:wheel    600  ${count}    ${sizeKb}   ${whenField}  ${compFlag}C`);
  }
  if (cfg.rotateJails) {
    lines.push(`/var/log/jails/*.log                       root:wheel    640  ${count}    ${sizeKb}   ${whenField}  ${compFlag}GN`);
  }
  if (cfg.rotateProxy) {
    lines.push(`/var/log/nginx/*.log                       www:wheel     640  ${count}    ${sizeKb}   ${whenField}  ${compFlag}G   /var/run/nginx.pid 30`);
  }
  if (cfg.rotatePflog) {
    lines.push(`/var/log/pflog                             root:wheel    600  ${count}    ${sizeKb}   ${whenField}  ${compFlag}B   /var/run/pflogd.pid`);
  }
  if (cfg.remoteSyslogTarget?.trim()) {
    lines.push(`# Remote syslog forwarder (/etc/syslog.d/daemondeck-remote.conf): *.* @${sanitizeSingleLine(cfg.remoteSyslogTarget, 128)}`);
  }
  return lines.join('\n') + '\n';
}

export function generatePkgReposConf(repos: PkgRepoEntry[]): {
  freebsdPkgConf: string;
  alpineApkList: string;
} {
  const pkgLines = [
    '# /usr/local/etc/pkg/repos/daemondeck.conf — Managed by DaemonDeck',
    '# FreeBSD pkg(8) repository catalog',
  ];

  for (const r of repos.filter((x) => x.ecosystem === 'freebsd-pkg')) {
    const safeName = r.name.replace(/[^a-zA-Z0-9._-]/g, '_');
    pkgLines.push(
      `${safeName}: {`,
      `  url: "${sanitizeSingleLine(r.url, 300).replace(/"/g, '')}",`,
      `  mirror_type: "${r.mirrorType}",`,
      `  signature_type: "${r.signatureType}",`,
      `  priority: ${Math.max(0, Math.min(100, Math.round(Number(r.priority) || 10)))},`,
      `  enabled: ${r.enabled ? 'yes' : 'no'}`,
      `}`,
      ''
    );
  }

  const apkLines = [
    '# /usr/local/etc/daemondeck/apk-repositories — Alpine OCI / Linuxulator Mirror List',
  ];
  for (const r of repos.filter((x) => x.ecosystem === 'alpine-apk' && x.enabled)) {
    apkLines.push(`# ${sanitizeSingleLine(r.name, 64)}`);
    apkLines.push(sanitizeSingleLine(r.url, 300));
  }

  return {
    freebsdPkgConf: pkgLines.join('\n'),
    alpineApkList: apkLines.join('\n') + '\n',
  };
}

export function generateServicesInstallScript(
  activeProxy: ReverseProxyEngine,
  services: BsdServicePackage[],
  customInstalls: CustomSourceInstall[]
): string {
  const installedPkgs = services.filter((s) => s.installed).map((s) => s.pkgName);
  const proxyPkg = services.find((s) => s.proxyKey === activeProxy)?.pkgName || activeProxy;

  const lines = [
    '#!/bin/sh',
    '# /usr/local/etc/daemondeck/services-install.sh — FreeBSD Host Services & Custom Sources',
    'set -eu',
    '',
    `# Active Reverse Proxy Engine: ${activeProxy} (${proxyPkg})`,
    `pkg update -q`,
  ];

  if (installedPkgs.length > 0) {
    const safePkgs = installedPkgs
      .map((p) => p.replace(/[^a-zA-Z0-9._+-]/g, ''))
      .filter(Boolean);
    if (safePkgs.length > 0) {
      lines.push(`pkg install -y ${safePkgs.join(' ')}`);
    }
  }

  const rcNameMap: Record<ReverseProxyEngine, string> = {
    nginx: 'nginx',
    caddy: 'caddy',
    apache24: 'apache24',
    haproxy: 'haproxy',
    traefik: 'traefik',
    varnish7: 'varnishd',
    h2o: 'h2o',
  };
  const rcName = rcNameMap[activeProxy] || 'nginx';
  lines.push(`sysrc ${rcName}_enable="YES"`, `service ${rcName} onestart || service ${rcName} reload`);

  if (customInstalls.length > 0) {
    lines.push('', '# Custom GitHub / Direct HTTPS Package Installations');
    for (const item of customInstalls) {
      const safeName = sanitizeSingleLine(item.name, 64).replace(/[^a-zA-Z0-9._-]/g, '_');
      const quotedUrl = shellSingleQuote(item.url);
      lines.push(`# [${item.installTarget}] ${safeName} (${item.sourceType} / ${item.installMethod})`);
      if (item.sourceType === 'github' || item.installMethod === 'git-build') {
        lines.push(
          `mkdir -p /usr/local/src/daemondeck && git clone --depth 1 ${quotedUrl} /usr/local/src/daemondeck/${safeName}`
        );
      } else if (item.installMethod === 'pkg-add') {
        lines.push(`fetch -o /tmp/${safeName}.pkg ${quotedUrl} && pkg add /tmp/${safeName}.pkg`);
      } else if (item.installMethod === 'tarball') {
        lines.push(
          `fetch -o /tmp/${safeName}.tar.gz ${quotedUrl} && mkdir -p /usr/local/opt/${safeName} && tar -xzf /tmp/${safeName}.tar.gz -C /usr/local/opt/${safeName}`
        );
      } else {
        lines.push(
          `fetch -o /usr/local/bin/${safeName} ${quotedUrl} && chmod 755 /usr/local/bin/${safeName}`
        );
      }
      if (item.sha256 && isValidSha256(item.sha256)) {
        lines.push(`# Expected SHA-256: ${item.sha256}`);
      }
    }
  }

  return lines.join('\n') + '\n';
}

export function generateBackupPolicyConf(backups: BackupSettings, zpool: string): string {
  const safePool = sanitizeSingleLine(zpool, 64).replace(/[^a-zA-Z0-9_.-]/g, '');
  const lines = [
    '# /usr/local/etc/daemondeck/backup-policy.conf — FreeBSD ZFS Backup & Remote Upload Policy',
    `BACKUP_ENABLED="${backups.enabled ? 'YES' : 'NO'}"`,
    `BACKUP_SCHEDULE="${backups.schedule}"`,
    `BACKUP_TIME_UTC="${sanitizeSingleLine(backups.timeUtc, 16)}"`,
    `ZPOOL="${safePool || 'zroot'}"`,
    `COMPRESSION="${backups.compression}"`,
    `ENCRYPT_ARCHIVES="${backups.encryptArchives ? 'YES' : 'NO'}"`,
    `ENCRYPTION_ENV_VAR="${sanitizeSingleLine(backups.encryptionEnvVar, 64)}"`,
    `KEEP_HOURLY=${Math.max(0, Math.round(backups.keepHourly))}`,
    `KEEP_DAILY=${Math.max(0, Math.round(backups.keepDaily))}`,
    `KEEP_WEEKLY=${Math.max(0, Math.round(backups.keepWeekly))}`,
    `KEEP_MONTHLY=${Math.max(0, Math.round(backups.keepMonthly))}`,
    `DELETE_LOCAL_AFTER_DAYS=${Math.max(1, Math.round(backups.deleteLocalAfterDays))}`,
    `DELETE_REMOTE_AFTER_DAYS=${Math.max(1, Math.round(backups.deleteRemoteAfterDays))}`,
    `MAX_LOCAL_STORAGE_GB=${Math.max(1, Math.round(backups.maxLocalStorageGb))}`,
    '',
    '# Configured Remote Upload Targets (rclone / sftp)',
  ];

  for (const r of backups.remotes.filter((x) => x.enabled)) {
    const safeRemote = shellSingleQuote(r.remotePath);
    const bw = Math.max(0, Math.round(r.bandwidthLimitMbps || 0));
    lines.push(
      `# Target: ${sanitizeSingleLine(r.name, 64)} (${r.provider}) | Auth env: ${sanitizeSingleLine(r.authEnvVar, 64)}`,
      `# Upload: rclone copy /var/backups/daemondeck/ ${safeRemote}${bw > 0 ? ` --bwlimit ${bw}M` : ''}`,
      ...(r.autoPruneRemote
        ? [`# Prune:  rclone delete --min-age ${Math.max(1, Math.round(backups.deleteRemoteAfterDays))}d ${safeRemote}`]
        : [])
    );
  }

  return lines.join('\n') + '\n';
}

export function resolveAiEndpointForArea(
  settings: HostSettings,
  area?: 'thinking' | 'working' | 'audit' | 'triage',
  explicitEndpointId?: string
): { endpoint: AiEndpointConfig; area: 'thinking' | 'working' | 'audit' | 'triage' } {
  const resolvedArea = area || 'thinking';
  const endpoints = settings.ai?.endpoints || [];
  if (explicitEndpointId) {
    const found = endpoints.find((e) => e.id === explicitEndpointId && e.enabled);
    if (found) return { endpoint: found, area: resolvedArea };
  }
  const routedId = settings.ai?.routing?.[resolvedArea];
  const routed = endpoints.find((e) => e.id === routedId && e.enabled);
  if (routed) return { endpoint: routed, area: resolvedArea };

  const firstEnabled = endpoints.find((e) => e.enabled);
  if (firstEnabled) return { endpoint: firstEnabled, area: resolvedArea };

  return {
    area: resolvedArea,
    endpoint: createDefaultHostSettings().ai.endpoints[0],
  };
}

// ==================== LET'S ENCRYPT / ACME & MULTI-ENGINE TLS GENERATORS ====================

const CLOUDFLARE_IPV4_DEFAULTS = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
];

function parseTrustedCidrs(ssl: SslPlatformSettings): string[] {
  const custom = (ssl.trustedProxyCidrs || '')
    .split(/[,\s]+/)
    .map((x) => x.trim())
    .filter((x) => x && !/[\r\n;'"`$|&<>\\]/.test(x));
  const combined = ssl.trustCloudflareIps
    ? [...new Set([...CLOUDFLARE_IPV4_DEFAULTS, ...custom])]
    : custom;
  return combined.length > 0 ? combined : ['127.0.0.1/32'];
}

function getDnsProviderMeta(provider?: SslDnsProvider): SslDnsProviderMeta {
  return (
    SSL_DNS_PROVIDERS.find((p) => p.id === provider) ||
    SSL_DNS_PROVIDERS[0]
  );
}

function keyLengthFlag(keyType: SslKeyType): string {
  switch (keyType) {
    case 'ec-384':
      return 'ec-384';
    case 'rsa-2048':
      return '2048';
    case 'rsa-4096':
      return '4096';
    case 'ec-256':
    default:
      return 'ec-256';
  }
}

export function generateAcmeIssueScript(
  ssl: SslPlatformSettings,
  activeProxy: ReverseProxyEngine
): string {
  const safeEmail = isValidEmail(ssl.acmeEmail) ? ssl.acmeEmail.trim() : 'ssl-admin@datacenter.internal';
  const serverArg =
    ssl.caProvider === 'letsencrypt-staging'
      ? '--server letsencrypt_test'
      : ssl.caProvider === 'zerossl'
        ? '--server zerossl'
        : '--server letsencrypt';
  const renewDays = Math.max(7, Math.min(85, Math.round(Number(ssl.renewBeforeDays) || 30)));

  const lines: string[] = [
    '#!/bin/sh',
    '# /usr/local/etc/daemondeck/acme-ssl.sh — FreeBSD Multi-Engine Let\'s Encrypt Manager',
    '# Supports Direct (HTTP-01 / TLS-ALPN-01) and Behind-the-Cloud (DNS-01 / Cloudflare / Wildcard)',
    '# Usage: sh /usr/local/etc/daemondeck/acme-ssl.sh [issue|renew]',
    'set -eu',
    '',
    'ACTION="${1:-issue}"',
    'ACME_BIN="${ACME_BIN:-/usr/local/sbin/acme.sh}"',
    'ACME_WEBROOT="/usr/local/www/acme-challenge"',
    'SSL_BASE="/usr/local/etc/ssl/acme"',
    `ACME_EMAIL=${shellSingleQuote(safeEmail)}`,
    `RENEW_DAYS=${renewDays}`,
    '',
    'if [ ! -x "$ACME_BIN" ]; then',
    '  echo "[daemondeck-ssl] Installing FreeBSD security/acme.sh..."',
    '  pkg install -y security/acme.sh curl ca_root_nss',
    'fi',
    '',
    'mkdir -p "$SSL_BASE" "$ACME_WEBROOT"',
    'chmod 750 "$SSL_BASE"',
    '',
    'if [ "$ACTION" = "renew" ]; then',
    '  "$ACME_BIN" --cron --home /var/db/acme --days "$RENEW_DAYS"',
    '  exit 0',
    'fi',
    '',
    `"$ACME_BIN" --register-account -m "$ACME_EMAIL" ${serverArg} || true`,
    '',
  ];

  const certs = ssl.certificates || [];
  if (certs.length === 0) {
    lines.push('echo "[daemondeck-ssl] No certificates configured yet."');
  }

  for (const cert of certs) {
    const targetEngine: ReverseProxyEngine =
      cert.proxyEngine === 'active' ? activeProxy : cert.proxyEngine;
    const slug = certDomainSlug(cert.primaryDomain);
    const certDir = `/usr/local/etc/ssl/acme/${slug}`;
    const domains = [cert.primaryDomain, ...(cert.sans || [])].filter((d) => isValidCertDomain(d));
    if (domains.length === 0) continue;

    const domainArgs = domains.map((d) => `-d ${shellSingleQuote(d)}`).join(' ');
    const keyArg = keyLengthFlag(cert.keyType || ssl.keyType);
    const reloadCmd = getEngineDeployHook(targetEngine, slug);

    lines.push(
      `# ---- ${cert.primaryDomain} (${cert.challengeMode} -> ${targetEngine}) ----`,
      `mkdir -p ${shellSingleQuote(certDir)}`
    );

    if (cert.challengeMode === 'behind-cloud-dns01') {
      const prov = getDnsProviderMeta(cert.dnsProvider || ssl.defaultDnsProvider);
      const envVar = isValidEnvVarName(cert.dnsApiEnvVar || '')
        ? cert.dnsApiEnvVar!.trim()
        : prov.defaultEnvVar;
      lines.push(
        `if [ -z "\${${envVar}:-}" ]; then`,
        `  echo "[daemondeck-ssl] WARNING: ${envVar} not set in environment for ${cert.primaryDomain}; skipping DNS-01." >&2`,
        `else`,
        `  "$ACME_BIN" --issue ${serverArg} --dns ${prov.acmeShFlag} --keylength ${keyArg} ${domainArgs}`,
        `  "$ACME_BIN" --install-cert -d ${shellSingleQuote(cert.primaryDomain)} --ecc \\`,
        `    --key-file ${shellSingleQuote(`${certDir}/privkey.pem`)} \\`,
        `    --fullchain-file ${shellSingleQuote(`${certDir}/fullchain.pem`)} \\`,
        `    --reloadcmd ${shellSingleQuote(reloadCmd)}`,
        `fi`,
        ''
      );
    } else if (cert.challengeMode === 'direct-tls-alpn01') {
      lines.push(
        `"$ACME_BIN" --issue ${serverArg} --alpn --keylength ${keyArg} ${domainArgs}`,
        `"$ACME_BIN" --install-cert -d ${shellSingleQuote(cert.primaryDomain)} --ecc \\`,
        `  --key-file ${shellSingleQuote(`${certDir}/privkey.pem`)} \\`,
        `  --fullchain-file ${shellSingleQuote(`${certDir}/fullchain.pem`)} \\`,
        `  --reloadcmd ${shellSingleQuote(reloadCmd)}`,
        ''
      );
    } else {
      lines.push(
        `"$ACME_BIN" --issue ${serverArg} --webroot "$ACME_WEBROOT" --keylength ${keyArg} ${domainArgs}`,
        `"$ACME_BIN" --install-cert -d ${shellSingleQuote(cert.primaryDomain)} --ecc \\`,
        `  --key-file ${shellSingleQuote(`${certDir}/privkey.pem`)} \\`,
        `  --fullchain-file ${shellSingleQuote(`${certDir}/fullchain.pem`)} \\`,
        `  --reloadcmd ${shellSingleQuote(reloadCmd)}`,
        ''
      );
    }
  }

  lines.push('echo "[daemondeck-ssl] ACME certificate sync complete."');
  return lines.join('\n') + '\n';
}

export function generateEngineSslConfig(
  engine: ReverseProxyEngine,
  ssl: SslPlatformSettings
): string {
  const certs = (ssl.certificates || []).filter((c) => isValidCertDomain(c.primaryDomain));
  const trustedCidrs = parseTrustedCidrs(ssl);
  const hasBehindCloud = ssl.behindCloudDefault || certs.some((c) => c.behindCloud);
  const realIpHeader: SslRealIpHeader = ssl.realIpHeader || 'CF-Connecting-IP';
  const safeEmail = isValidEmail(ssl.acmeEmail) ? ssl.acmeEmail.trim() : 'ssl-admin@datacenter.internal';

  switch (engine) {
    case 'nginx': {
      const lines = [
        '# /usr/local/etc/nginx/conf.d/daemondeck-ssl.conf — FreeBSD Nginx TLS & Behind-Cloud Config',
        '# Reload: service nginx configtest && service nginx reload',
        '',
      ];
      if (hasBehindCloud) {
        lines.push('# Restore real client IP behind Cloudflare / CDN / Upstream Proxy');
        for (const cidr of trustedCidrs) {
          lines.push(`set_real_ip_from ${cidr};`);
        }
        lines.push(`real_ip_header ${ssl.proxyProtocolV2 ? 'proxy_protocol' : realIpHeader};`);
        lines.push('real_ip_recursive on;', '');
      }
      for (const c of certs) {
        const slug = certDomainSlug(c.primaryDomain);
        const hosts = [c.primaryDomain, ...(c.sans || [])].filter(isValidCertDomain).join(' ');
        const proxyProto = ssl.proxyProtocolV2 ? ' proxy_protocol' : '';
        lines.push(
          `server {`,
          `    listen 80${proxyProto};`,
          `    listen [::]:80${proxyProto};`,
          `    server_name ${hosts};`,
          `    location ^~ /.well-known/acme-challenge/ { root /usr/local/www/acme-challenge; }`,
          c.forceHttps ? `    location / { return 301 https://$host$request_uri; }` : `    location / { proxy_pass http://127.0.0.1:8080; }`,
          `}`,
          `server {`,
          `    listen 443 ssl${proxyProto};`,
          `    listen [::]:443 ssl${proxyProto};`,
          c.http2Enabled ? `    http2 on;` : `    http2 off;`,
          `    server_name ${hosts};`,
          `    ssl_certificate     /usr/local/etc/ssl/acme/${slug}/fullchain.pem;`,
          `    ssl_certificate_key /usr/local/etc/ssl/acme/${slug}/privkey.pem;`,
          `    ssl_protocols TLSv1.2 TLSv1.3;`,
          `    ssl_session_cache shared:SSL:20m;`,
          ...(c.hstsEnabled ? [`    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`] : []),
          `    location / {`,
          `        proxy_set_header Host $host;`,
          `        proxy_set_header X-Real-IP $remote_addr;`,
          `        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`,
          `        proxy_set_header X-Forwarded-Proto $scheme;`,
          `        proxy_pass http://127.0.0.1:8080;`,
          `    }`,
          `}`,
          ''
        );
      }
      return lines.join('\n');
    }

    case 'caddy': {
      const lines = [
        '# /usr/local/etc/caddy/Caddyfile.ssl — FreeBSD Caddy TLS (Direct HTTP-01 & Behind-Cloud DNS-01)',
        '# Reload: service caddy reload',
        '{',
        `    email ${safeEmail}`,
        ...(ssl.caProvider === 'letsencrypt-staging'
          ? ['    acme_ca https://acme-staging-v02.api.letsencrypt.org/directory']
          : []),
      ];
      if (hasBehindCloud) {
        lines.push(
          '    servers {',
          `        trusted_proxies static ${trustedCidrs.join(' ')}`,
          `        client_ip_headers ${realIpHeader} X-Forwarded-For`,
          '    }'
        );
      }
      lines.push('}', '');

      for (const c of certs) {
        const hosts = [c.primaryDomain, ...(c.sans || [])].filter(isValidCertDomain).join(', ');
        const prov = getDnsProviderMeta(c.dnsProvider || ssl.defaultDnsProvider);
        const envVar = isValidEnvVarName(c.dnsApiEnvVar || '')
          ? c.dnsApiEnvVar!.trim()
          : prov.defaultEnvVar;
        lines.push(`${hosts} {`);
        if (c.challengeMode === 'behind-cloud-dns01') {
          lines.push(
            '    tls {',
            `        dns ${prov.caddyModule} {env.${envVar}}`,
            '        resolvers 1.1.1.1 8.8.8.8',
            '    }'
          );
        } else {
          const slug = certDomainSlug(c.primaryDomain);
          lines.push(`    # Native Caddy ACME or acme.sh managed cert:`);
          lines.push(`    tls /usr/local/etc/ssl/acme/${slug}/fullchain.pem /usr/local/etc/ssl/acme/${slug}/privkey.pem`);
        }
        if (c.hstsEnabled) {
          lines.push('    header Strict-Transport-Security "max-age=31536000; includeSubDomains"');
        }
        lines.push('    reverse_proxy 127.0.0.1:8080', '}', '');
      }
      return lines.join('\n');
    }

    case 'apache24': {
      const lines = [
        '# /usr/local/etc/apache24/Includes/daemondeck-ssl.conf — FreeBSD Apache 2.4 mod_ssl & mod_remoteip',
        '# Reload: service apache24 configtest && service apache24 graceful',
        '',
        'SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1',
        'SSLHonorCipherOrder off',
      ];
      if (hasBehindCloud) {
        lines.push(
          '',
          '# Behind-Cloud Real IP restoration (requires mod_remoteip)',
          `RemoteIPHeader ${realIpHeader}`,
          ...trustedCidrs.map((cidr) => `RemoteIPTrustedProxy ${cidr}`),
          ''
        );
      }
      for (const c of certs) {
        const slug = certDomainSlug(c.primaryDomain);
        const aliases = (c.sans || []).filter(isValidCertDomain);
        lines.push(
          '<VirtualHost *:80>',
          `    ServerName ${c.primaryDomain}`,
          ...(aliases.length > 0 ? [`    ServerAlias ${aliases.join(' ')}`] : []),
          '    Alias /.well-known/acme-challenge/ /usr/local/www/acme-challenge/.well-known/acme-challenge/',
          ...(c.forceHttps
            ? ['    RewriteEngine On', '    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/', '    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]']
            : []),
          '</VirtualHost>',
          '<VirtualHost *:443>',
          `    ServerName ${c.primaryDomain}`,
          ...(aliases.length > 0 ? [`    ServerAlias ${aliases.join(' ')}`] : []),
          '    SSLEngine on',
          ...(c.http2Enabled ? ['    Protocols h2 http/1.1'] : []),
          `    SSLCertificateFile      /usr/local/etc/ssl/acme/${slug}/fullchain.pem`,
          `    SSLCertificateKeyFile   /usr/local/etc/ssl/acme/${slug}/privkey.pem`,
          ...(c.hstsEnabled ? ['    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"'] : []),
          '    ProxyPreserveHost On',
          '    ProxyPass / http://127.0.0.1:8080/',
          '    ProxyPassReverse / http://127.0.0.1:8080/',
          '</VirtualHost>',
          ''
        );
      }
      return lines.join('\n');
    }

    case 'haproxy': {
      const proxyFlag = ssl.proxyProtocolV2 ? ' accept-proxy' : '';
      const crtListLines = certs.map(
        (c) => `    # combined.pem = fullchain.pem + privkey.pem for ${c.primaryDomain}`
      );
      const crtArgs = certs
        .map((c) => `crt /usr/local/etc/ssl/acme/${certDomainSlug(c.primaryDomain)}/combined.pem`)
        .join(' ');
      const lines = [
        '# /usr/local/etc/haproxy.ssl.cfg — FreeBSD HAProxy TLS Termination & Behind-Cloud Frontend',
        '# Reload: service haproxy configtest && service haproxy reload',
        '',
        'global',
        '    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets',
        '    tune.ssl.default-dh-param 2048',
        '',
        'frontend https_ingress',
        `    bind *:80${proxyFlag}`,
        `    bind *:443${proxyFlag} ssl ${crtArgs || 'crt /usr/local/etc/ssl/acme/'} alpn h2,http/1.1`,
        ...crtListLines,
        '    mode http',
        '    option forwardfor',
        ...(hasBehindCloud
          ? [
              `    # Trust upstream CDN / Cloudflare header: ${realIpHeader}`,
              `    http-request set-header X-Real-IP %[req.hdr(${realIpHeader})] if { req.hdr(${realIpHeader}) -m found }`,
            ]
          : []),
        '    acl is_acme path_beg /.well-known/acme-challenge/',
        '    http-request redirect scheme https code 301 unless { ssl_fc } || is_acme',
        '    http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains" if { ssl_fc }',
        '    use_backend acme_webroot if is_acme',
        '    default_backend vnet_jail_upstreams',
        '',
        'backend acme_webroot',
        '    server local_acme 127.0.0.1:8888',
        '',
        'backend vnet_jail_upstreams',
        '    server jail_app 127.0.0.1:8080 check',
        '',
      ];
      return lines.join('\n');
    }

    case 'traefik': {
      const dnsProv = getDnsProviderMeta(ssl.defaultDnsProvider);
      const lines = [
        '# /usr/local/etc/traefik/traefik-ssl.yml — FreeBSD Traefik Static + Dynamic TLS Config',
        '# Reload: service traefik reload',
        '',
        'entryPoints:',
        '  web:',
        '    address: ":80"',
        '    http:',
        '      redirections:',
        '        entryPoint:',
        '          to: websecure',
        '          scheme: https',
        '  websecure:',
        '    address: ":443"',
        ...(hasBehindCloud
          ? [
              '    forwardedHeaders:',
              '      trustedIPs:',
              ...trustedCidrs.map((cidr) => `        - "${cidr}"`),
              ...(ssl.proxyProtocolV2
                ? ['    proxyProtocol:', '      trustedIPs:', ...trustedCidrs.map((cidr) => `        - "${cidr}"`)]
                : []),
            ]
          : []),
        '',
        'certificatesResolvers:',
        '  letsencrypt:',
        '    acme:',
        `      email: "${safeEmail}"`,
        '      storage: "/var/db/traefik/acme.json"',
        ...(ssl.caProvider === 'letsencrypt-staging'
          ? ['      caServer: "https://acme-staging-v02.api.letsencrypt.org/directory"']
          : []),
        '      dnsChallenge:',
        `        provider: "${dnsProv.traefikProvider}"`,
        '        resolvers:',
        '          - "1.1.1.1:53"',
        '          - "8.8.8.8:53"',
        '',
        '# Dynamic file provider certificates (from acme.sh deploy hooks):',
        'tls:',
        '  certificates:',
        ...certs.flatMap((c) => {
          const slug = certDomainSlug(c.primaryDomain);
          return [
            `    - certFile: "/usr/local/etc/ssl/acme/${slug}/fullchain.pem"`,
            `      keyFile: "/usr/local/etc/ssl/acme/${slug}/privkey.pem"`,
          ];
        }),
        '',
      ];
      return lines.join('\n');
    }

    case 'varnish7': {
      const lines = [
        '# /usr/local/etc/hitch/hitch.conf — FreeBSD Varnish 7 + Hitch TLS Terminator',
        '# Varnish 7 does not terminate TLS natively; Hitch terminates TLS on :443 and speaks PROXY v2 to Varnish :6086.',
        '# Install: pkg install -y www/varnish7 security/hitch',
        '# Reload:  service hitch reload',
        '',
        'frontend = "[*]:443"',
        'backend = "[127.0.0.1]:6086"',
        'write-proxy-v2 = on',
        ...(ssl.proxyProtocolV2 ? ['proxy-proxy = on'] : []),
        'alpn-protos = "h2, http/1.1"',
        'tls-protos = TLSv1.2 TLSv1.3',
        'user = "_hitch"',
        'group = "_hitch"',
        '',
        '# Combined PEM bundles (fullchain.pem + privkey.pem) deployed by acme.sh:',
        ...certs.map((c) => `pem-file = "/usr/local/etc/ssl/acme/${certDomainSlug(c.primaryDomain)}/combined.pem"`),
        '',
        '# In /etc/rc.conf for Varnish 7:',
        '# varnishd_listen="127.0.0.1:6086,PROXY :80"',
        ...(hasBehindCloud
          ? [
              `# In /usr/local/etc/varnish/default.vcl (sub vcl_recv):`,
              `# if (req.http.${realIpHeader}) { set req.http.X-Real-IP = req.http.${realIpHeader}; }`,
            ]
          : []),
        '',
      ];
      return lines.join('\n');
    }

    case 'h2o': {
      const lines = [
        '# /usr/local/etc/h2o/h2o-ssl.conf — FreeBSD H2O HTTP/2 & HTTP/3 TLS Config',
        '# Reload: service h2o reload',
        '',
        'hosts:',
      ];
      for (const c of certs) {
        const slug = certDomainSlug(c.primaryDomain);
        lines.push(
          `  "${c.primaryDomain}:443":`,
          '    listen:',
          '      port: 443',
          '      ssl:',
          `        certificate-file: /usr/local/etc/ssl/acme/${slug}/fullchain.pem`,
          `        key-file: /usr/local/etc/ssl/acme/${slug}/privkey.pem`,
          '        minimum-version: TLSv1.2',
          ...(c.hstsEnabled
            ? ['    header.add: "Strict-Transport-Security: max-age=31536000; includeSubDomains"']
            : []),
          '    paths:',
          '      "/":',
          '        proxy.reverse.url: http://127.0.0.1:8080/',
          '        proxy.preserve-host: ON',
          ...(hasBehindCloud
            ? [`        # Behind-Cloud client header preserved: ${realIpHeader}`]
            : []),
          `  "${c.primaryDomain}:80":`,
          '    listen:',
          '      port: 80',
          '    paths:',
          '      "/.well-known/acme-challenge":',
          '        file.dir: /usr/local/www/acme-challenge/.well-known/acme-challenge',
          '      "/":',
          c.forceHttps
            ? `        redirect: https://${c.primaryDomain}/`
            : '        proxy.reverse.url: http://127.0.0.1:8080/',
          ''
        );
      }
      return lines.join('\n');
    }
  }
}
