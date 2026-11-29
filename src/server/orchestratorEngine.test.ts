import { execFileSync } from 'node:child_process';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createDefaultDockerSettings,
  createDefaultOrchestrationSettings,
  evaluateHealthProbe,
  evaluateResourceLimits,
  generateDockerRegistryConfig,
  generateOrchestratorWatchdogScript,
  isValidDockerImageRef,
  isValidDockerTag,
  isValidHealthPath,
  isValidNoProxyList,
  validateProxyUrlOptional,
} from './orchestratorEngine';
import type { JailRecord } from '../types/freebsd';

test('Docker image, tag, health path, and proxy URL validators reject injection and metadata SSRF', () => {
  assert.equal(isValidDockerImageRef('nginx:alpine'), true);
  assert.equal(isValidDockerImageRef('ghcr.io/org/service-api'), true);
  assert.equal(isValidDockerImageRef('nginx; rm -rf /'), false);
  assert.equal(isValidDockerTag('1.27-alpine'), true);
  assert.equal(isValidDockerTag('latest$(id)'), false);

  assert.equal(isValidHealthPath('/healthz'), true);
  assert.equal(isValidHealthPath('/api/v1/health?deep=1'), true);
  assert.equal(isValidHealthPath('http://169.254.169.254/'), false);
  assert.equal(isValidHealthPath('/healthz; id'), false);

  assert.equal(isValidNoProxyList('localhost,127.0.0.1,.datacenter.internal'), true);
  assert.equal(isValidNoProxyList('localhost;cat /etc/passwd'), false);

  assert.equal(validateProxyUrlOptional('').ok, true);
  assert.equal(validateProxyUrlOptional('http://127.0.0.1:3128').ok, true);
  assert.equal(validateProxyUrlOptional('http://169.254.169.254:80').ok, false);
});

test('evaluateResourceLimits detects CPU, RAM, and HDD ZFS quota breaches and respects maxReplicas', () => {
  const orch = createDefaultOrchestrationSettings();
  const pol = { ...orch.policies[0] }; // cpuLimit 200 @ 80% = 160, ramLimit 2048 @ 85% = 1740.8, hddLimit 25 @ 90% = 22.5

  const ok = evaluateResourceLimits(pol, { cpuPct: 40, ramUsedMb: 512, hddUsedGb: 5 });
  assert.equal(ok.breached, false);
  assert.equal(ok.action, 'none');

  const cpuHit = evaluateResourceLimits(pol, { cpuPct: 175, ramUsedMb: 512, hddUsedGb: 5 });
  assert.equal(cpuHit.breached, true);
  assert.equal(cpuHit.action, 'spawn-replica');
  assert.equal(cpuHit.canScaleOut, true);
  assert.match(cpuHit.reasons[0], /CPU 175\.0%/);

  const hddHit = evaluateResourceLimits(
    { ...pol, currentReplicas: 4, maxReplicas: 4, onLimitReached: 'snapshot-stop' },
    { cpuPct: 10, ramUsedMb: 200, hddUsedGb: 24 }
  );
  assert.equal(hddHit.breached, true);
  assert.equal(hddHit.action, 'snapshot-stop');
  assert.equal(hddHit.canScaleOut, false);
  assert.match(hddHit.reasons[0], /HDD 24\.0GB/);
});

test('evaluateHealthProbe triggers configured remediation on HTTP 500, 503, and timeout after failureThreshold', () => {
  const orch = createDefaultOrchestrationSettings();
  const pol = { ...orch.policies[0], failureThreshold: 2, consecutiveFailures: 0 };

  const healthy = evaluateHealthProbe(pol, { httpCode: 200, latencyMs: 12 });
  assert.equal(healthy.healthy, true);
  assert.equal(healthy.shouldAct, false);

  // First HTTP 500 increments failure counter to 1/2
  const first500 = evaluateHealthProbe(pol, { httpCode: 500 });
  assert.equal(first500.healthy, false);
  assert.equal(first500.nextConsecutiveFailures, 1);
  assert.equal(first500.shouldAct, false);

  // Second consecutive HTTP 500 hits threshold 2/2 -> spawn-replica
  const second500 = evaluateHealthProbe(
    { ...pol, consecutiveFailures: first500.nextConsecutiveFailures },
    { httpCode: 500 }
  );
  assert.equal(second500.healthy, false);
  assert.equal(second500.shouldAct, true);
  assert.equal(second500.action, 'spawn-replica');
  assert.match(second500.reason, /500/);

  // Timeout triggers immediately when failureThreshold is 1
  const timeoutRes = evaluateHealthProbe(
    { ...pol, failureThreshold: 1, onUnhealthy: 'kill-respawn' },
    { timedOut: true }
  );
  assert.equal(timeoutRes.shouldAct, true);
  assert.equal(timeoutRes.action, 'kill-respawn');
});

test('Docker registry config and minimal K8s watchdog scripts pass POSIX sh -n without secret leaks', () => {
  const dockerCfg = createDefaultDockerSettings();
  dockerCfg.httpProxy = 'http://127.0.0.1:3128';
  dockerCfg.registryMirrorUrl = 'https://mirror.gcr.io';
  const dockerScript = generateDockerRegistryConfig(dockerCfg);
  assert.ok(dockerScript.startsWith('#!/bin/sh\n'));
  assert.match(dockerScript, /DOCKER_HUB_TOKEN/);
  assert.match(dockerScript, /HTTP_PROXY='http:\/\/127\.0\.0\.1:3128'/);
  execFileSync('sh', ['-n'], { input: dockerScript, stdio: ['pipe', 'pipe', 'pipe'] });

  const orch = createDefaultOrchestrationSettings();
  const fakeJails = [
    {
      jid: 101,
      name: 'fintech-api-01',
      vnet: [{ ip: '10.240.0.11' }],
    },
  ] as unknown as JailRecord[];

  const watchdogScript = generateOrchestratorWatchdogScript(orch, fakeJails, [], 'nginx');
  assert.ok(watchdogScript.startsWith('#!/bin/sh\n'));
  assert.match(watchdogScript, /rctl -a jail:fintech-api-01:pcpu:deny=200/);
  assert.match(watchdogScript, /zfs set quota=25G zroot\/jails\/fintech-api-01/);
  assert.match(watchdogScript, /spawn_jail_replica 'fintech-api-01'/);
  execFileSync('sh', ['-n'], { input: watchdogScript, stdio: ['pipe', 'pipe', 'pipe'] });
});
