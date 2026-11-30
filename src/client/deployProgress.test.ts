import test from 'node:test';
import assert from 'node:assert/strict';
import {
  advanceDeployStep,
  completeDeployProgress,
  createDeployProgress,
  extractCreatedJails,
  failDeployProgress,
} from './deployProgress';
import type { JailRecord } from '../types/freebsd';

test('createDeployProgress builds 5 mode-specific steps starting at step 0 active', () => {
  for (const mode of ['oci', 'docker-hub', 'custom'] as const) {
    const p = createDeployProgress(mode, 'billing-api', 'nginx:alpine');
    assert.equal(p.status, 'running');
    assert.equal(p.steps.length, 5);
    assert.equal(p.steps[0].status, 'active');
    assert.equal(p.steps[1].status, 'pending');
    assert.ok(p.percent > 0 && p.percent < 100);
    assert.ok(p.logs.length >= 2);
  }
});

test('advanceDeployStep marks prior steps done and advances percentage', () => {
  const s0 = createDeployProgress('oci', 'billing-api', 'Dockerfile');
  const s2 = advanceDeployStep(s0, 2, '[ok] Generated jail.conf');
  assert.equal(s2.steps[0].status, 'done');
  assert.equal(s2.steps[1].status, 'done');
  assert.equal(s2.steps[2].status, 'active');
  assert.equal(s2.steps[3].status, 'pending');
  assert.ok(s2.percent > s0.percent && s2.percent < 100);
  assert.ok(s2.logs.includes('[ok] Generated jail.conf'));
});

test('completeDeployProgress sets 100%, marks all steps done, and records created jail', () => {
  const s0 = createDeployProgress('docker-hub', 'redis', 'redis:7-alpine');
  const done = completeDeployProgress(
    s0,
    { jid: 121, name: 'redis', ip: '10.240.10.60', bridge: 'bridge1', zfsDataset: 'zroot/jails/redis' },
    1
  );
  assert.equal(done.status, 'completed');
  assert.equal(done.percent, 100);
  assert.equal(done.createdJailJid, 121);
  assert.equal(done.createdJailName, 'redis');
  assert.ok(done.steps.every((st) => st.status === 'done'));
  assert.ok(done.logs.some((l) => l.includes('/jails/121')));
});

test('failDeployProgress marks active step as error and records message', () => {
  const s0 = createDeployProgress('custom', 'dup-jail', '14.1-RELEASE-base');
  const s1 = advanceDeployStep(s0, 1);
  const failed = failDeployProgress(s1, 'A jail named "dup-jail" already exists.');
  assert.equal(failed.status, 'failed');
  assert.equal(failed.steps[0].status, 'done');
  assert.equal(failed.steps[1].status, 'error');
  assert.equal(failed.error, 'A jail named "dup-jail" already exists.');
  assert.ok(failed.logs.some((l) => l.includes('already exists')));
});

test('extractCreatedJails handles jail, jails[], and state diff fallback', () => {
  const fakeJail = { jid: 125, name: 'api-svc' } as JailRecord;
  const oldJail = { jid: 101, name: 'existing' } as JailRecord;

  assert.deepEqual(extractCreatedJails({ jail: fakeJail }, new Set([101])), [fakeJail]);
  assert.deepEqual(extractCreatedJails({ jails: [fakeJail] }, new Set([101])), [fakeJail]);
  assert.deepEqual(
    extractCreatedJails({ state: { jails: [fakeJail, oldJail] } }, new Set([101])),
    [fakeJail]
  );
});
