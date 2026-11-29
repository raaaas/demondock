import { execFileSync } from 'node:child_process';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VALID_PROXY_ENGINES,
  createDefaultHostSettings,
  evaluateScopedAccess,
  generateAcmeIssueScript,
  generateBackupPolicyConf,
  generateEngineSslConfig,
  generateNewsyslogConf,
  generatePkgReposConf,
  generateServicesInstallScript,
  isValidCertDomain,
  isValidCidrList,
  isValidEmail,
  isValidEnvVarName,
  isValidTelegramChatId,
  pruneBackupsByPolicy,
  resolveAiEndpointForArea,
  validateSafeExternalUrl,
} from './settingsEngine';
import type { BackupRecord, ScopedUserAccount } from '../types/freebsd';

test('URL validator blocks SSRF, metadata IPs, and non-HTTPS schemes while permitting valid GitHub and FreeBSD pkg URLs', () => {
  assert.equal(validateSafeExternalUrl('https://github.com/caddyserver/caddy', { requireGithubHost: true }).ok, true);
  assert.equal(validateSafeExternalUrl('https://evil.example.com/repo', { requireGithubHost: true }).ok, false);
  assert.equal(validateSafeExternalUrl('http://169.254.169.254/latest/meta-data/').ok, false);
  assert.equal(validateSafeExternalUrl('https://127.0.0.1:8080/api').ok, false);
  assert.equal(validateSafeExternalUrl('javascript:alert(1)').ok, false);
  assert.equal(validateSafeExternalUrl('https://10.0.0.5/pkg').ok, false);
  assert.equal(
    validateSafeExternalUrl('http://127.0.0.1:11434/v1', { allowHttpLocal: true }).ok,
    true,
    'Local Ollama HTTP endpoint should be permitted when allowHttpLocal is true'
  );
  assert.equal(
    validateSafeExternalUrl('http://169.254.169.254/v1', { allowHttpLocal: true }).ok,
    false,
    'Metadata IP must stay blocked even with allowHttpLocal'
  );
  assert.equal(
    validateSafeExternalUrl('pkg+https://pkg.FreeBSD.org/${ABI}/latest', { allowPkgScheme: true }).ok,
    true
  );
});

test('Email, env var, and Telegram chat ID validators reject malformed inputs', () => {
  assert.equal(isValidEmail('ops@datacenter.internal'), true);
  assert.equal(isValidEmail('bad email@x'), false);
  assert.equal(isValidEnvVarName('GEMINI_API_KEY'), true);
  assert.equal(isValidEnvVarName('bad-key;id'), false);
  assert.equal(isValidTelegramChatId('-1002145689012'), true);
  assert.equal(isValidTelegramChatId('@freebsd_ops'), true);
  assert.equal(isValidTelegramChatId('12'), false);
});

test('FreeBSD config generators produce clean newsyslog, pkg repos, services install, and backup policy configs without shell injection', () => {
  const defaults = createDefaultHostSettings();

  const newsyslog = generateNewsyslogConf({
    ...defaults.logRotation,
    compression: 'zstd',
    retainCount: 21,
    remoteSyslogTarget: '10.0.0.5:514\n*.* /tmp/pwn',
  });
  assert.match(newsyslog, /\/var\/log\/jails\/\*\.log/);
  assert.match(newsyslog, /\b21\b/);
  assert.ok(!newsyslog.includes('\n*.* /tmp/pwn'), 'Newlines must be stripped from remote syslog target');

  const { freebsdPkgConf, alpineApkList } = generatePkgReposConf(defaults.pkgRepos);
  assert.match(freebsdPkgConf, /pkg\+https:\/\/pkg\.FreeBSD\.org\/\$\{ABI\}\/quarterly/);
  assert.match(alpineApkList, /dl-cdn\.alpinelinux\.org\/alpine\/v3\.20\/main/);

  const svcScript = generateServicesInstallScript('caddy', defaults.bsdServices, [
    {
      id: 'c1',
      name: 'my-tool',
      sourceType: 'url',
      url: "https://releases.example.com/tool'$(id).tar.gz",
      installTarget: 'host',
      installMethod: 'tarball',
      status: 'Queued',
      createdAt: '2026-11-29 12:00:00 UTC',
    },
  ]);
  assert.match(svcScript, /sysrc caddy_enable="YES"/);
  assert.ok(svcScript.includes("'\\''"), 'Single quotes in custom download URL must be shell-escaped');

  const bkpConf = generateBackupPolicyConf(defaults.backups, 'zroot');
  assert.match(bkpConf, /gdrive:\/FreeBSD-Backups\/bsd-prod-node01/);
  assert.match(bkpConf, /KEEP_DAILY=7/);
  assert.match(bkpConf, /DELETE_REMOTE_AFTER_DAYS=90/);
});

test('Backup GFS rotation and retention pruning marks old and excess archives as Pruned', () => {
  const now = Date.parse('2026-11-29T12:00:00Z');
  const history: BackupRecord[] = [
    {
      id: 'b1',
      timestamp: '2026-11-29 03:00:00 UTC',
      scope: 'all',
      sizeMb: 1000,
      compression: 'zstd',
      encrypted: true,
      localState: 'Stored',
      remoteUploads: [],
    },
    {
      id: 'b2',
      timestamp: '2026-11-28 03:00:00 UTC',
      scope: 'all',
      sizeMb: 1000,
      compression: 'zstd',
      encrypted: true,
      localState: 'Stored',
      remoteUploads: [],
    },
    {
      id: 'b3',
      timestamp: '2026-09-01 03:00:00 UTC',
      scope: 'all',
      sizeMb: 1200,
      compression: 'zstd',
      encrypted: true,
      localState: 'Stored',
      remoteUploads: [],
    },
  ];

  const { updated, prunedCount, reclaimedMb } = pruneBackupsByPolicy(
    history,
    { keepDaily: 1, keepWeekly: 1, keepMonthly: 0, deleteLocalAfterDays: 30, maxLocalStorageGb: 100 },
    now
  );
  assert.equal(prunedCount, 1);
  assert.equal(reclaimedMb, 1200);
  assert.equal(updated[0].localState, 'Stored');
  assert.equal(updated[1].localState, 'Stored');
  assert.equal(updated[2].localState, 'Pruned');
});

test('Domain-scoped RBAC permits assigned domain & stack while blocking unassigned domains and host settings', () => {
  const scopedOp: ScopedUserAccount = {
    id: 'u1',
    username: 'shop-ops',
    email: 'shop@example.com',
    role: 'domain-operator',
    enabled: true,
    allowedDomains: ['shop.example.com'],
    allowedStacks: ['commerce-stack'],
    permissions: {
      editStacks: true,
      manageDomains: true,
      controlJails: true,
      viewLogsAndShell: true,
      manageFirewall: false,
      manageHostSettings: false,
    },
    createdAt: '2026-11-29 00:00:00 UTC',
  };

  assert.equal(evaluateScopedAccess(scopedOp, 'manage-domain', 'shop.example.com').allowed, true);
  assert.equal(evaluateScopedAccess(scopedOp, 'manage-domain', 'billing.example.com').allowed, false);
  assert.equal(evaluateScopedAccess(scopedOp, 'edit-stack', 'commerce-stack').allowed, true);
  assert.equal(evaluateScopedAccess(scopedOp, 'edit-stack', 'fintech-core').allowed, false);
  assert.equal(evaluateScopedAccess(scopedOp, 'manage-firewall').allowed, false);
  assert.equal(evaluateScopedAccess(scopedOp, 'manage-settings').allowed, false);

  const disabledOp = { ...scopedOp, enabled: false };
  assert.equal(evaluateScopedAccess(disabledOp, 'manage-domain', 'shop.example.com').allowed, false);
});

test('AI multi-model area routing resolves Thinking to Gemini and Working to Kiro by default', () => {
  const defaults = createDefaultHostSettings();
  const thinking = resolveAiEndpointForArea(defaults, 'thinking');
  const working = resolveAiEndpointForArea(defaults, 'working');
  assert.equal(thinking.endpoint.provider, 'gemini');
  assert.equal(working.endpoint.provider, 'kiro');
});

test('SSL certificate domain & CIDR validators permit wildcards and reject shell/config injection', () => {
  assert.equal(isValidCertDomain('app.example.com'), true);
  assert.equal(isValidCertDomain('*.cloud.example.com'), true);
  assert.equal(isValidCertDomain('bad.*.example.com'), false);
  assert.equal(isValidCertDomain('app.example.com; id'), false);
  assert.equal(isValidCertDomain('app.example.com\nssl_certificate /etc/passwd'), false);
  assert.equal(isValidCidrList('173.245.48.0/20, 104.16.0.0/13'), true);
  assert.equal(isValidCidrList('10.0.0.1; rm -rf /'), false);
});

test('Let\'s Encrypt acme.sh script supports direct HTTP-01 and behind-cloud DNS-01 and passes POSIX sh -n', () => {
  const defaults = createDefaultHostSettings();
  const script = generateAcmeIssueScript(defaults.ssl, 'haproxy');
  assert.ok(script.startsWith('#!/bin/sh\n'));
  assert.match(script, /--webroot "\$ACME_WEBROOT"/);
  assert.match(script, /--dns dns_cf/);
  assert.match(script, /CF_API_TOKEN/);
  assert.match(script, /combined\.pem.*service haproxy reload/);

  // Validate syntax using POSIX sh -n
  execFileSync('sh', ['-n'], { input: script, stdio: ['pipe', 'pipe', 'pipe'] });
});

test('generateEngineSslConfig produces valid TLS & behind-cloud real-IP configs for all 7 FreeBSD engines', () => {
  const defaults = createDefaultHostSettings();
  for (const eng of VALID_PROXY_ENGINES) {
    const cfg = generateEngineSslConfig(eng, defaults.ssl);
    assert.ok(cfg.length > 150, `Expected non-empty TLS config for ${eng}`);
    assert.match(cfg, /api\.bsd-edge\.example\.com|wildcard-cloud\.example\.com/);
  }
  assert.match(generateEngineSslConfig('nginx', defaults.ssl), /set_real_ip_from 173\.245\.48\.0\/20/);
  assert.match(generateEngineSslConfig('caddy', defaults.ssl), /dns cloudflare \{env\.CF_API_TOKEN\}/);
  assert.match(generateEngineSslConfig('apache24', defaults.ssl), /RemoteIPHeader CF-Connecting-IP/);
  assert.match(generateEngineSslConfig('haproxy', defaults.ssl), /combined\.pem/);
  assert.match(generateEngineSslConfig('traefik', defaults.ssl), /dnsChallenge:/);
  assert.match(generateEngineSslConfig('varnish7', defaults.ssl), /write-proxy-v2 = on/);
  assert.match(generateEngineSslConfig('h2o', defaults.ssl), /minimum-version: TLSv1\.2/);
});
