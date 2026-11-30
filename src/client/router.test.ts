import test from 'node:test';
import assert from 'node:assert/strict';
import { buildDocumentTitle, buildRoutePath, parseRoute } from './router';

test('parseRoute resolves root and overview paths', () => {
  assert.deepEqual(parseRoute('/'), {
    nav: 'overview',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: null,
  });
  assert.deepEqual(parseRoute('/overview/'), {
    nav: 'overview',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: null,
  });
});

test('parseRoute resolves jail detail routes with optional tabs', () => {
  assert.deepEqual(parseRoute('/jails/119'), {
    nav: 'jails',
    jailJid: 119,
    jailTab: 'overview',
    settingsTab: null,
  });
  assert.deepEqual(parseRoute('/jails/119/logs'), {
    nav: 'jails',
    jailJid: 119,
    jailTab: 'logs',
    settingsTab: null,
  });
  assert.deepEqual(parseRoute('/jails/119/jailconf/'), {
    nav: 'jails',
    jailJid: 119,
    jailTab: 'jailconf',
    settingsTab: null,
  });
  assert.deepEqual(parseRoute('/jails/119/unknown-tab'), {
    nav: 'jails',
    jailJid: 119,
    jailTab: 'overview',
    settingsTab: null,
  });
  assert.deepEqual(parseRoute('/jails/not-a-number'), {
    nav: 'jails',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: null,
  });
});

test('parseRoute resolves settings tabs and regular nav sections', () => {
  assert.deepEqual(parseRoute('/settings'), {
    nav: 'settings',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: 'general',
  });
  assert.deepEqual(parseRoute('/settings/docker'), {
    nav: 'settings',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: 'docker',
  });
  assert.deepEqual(parseRoute('/settings/invalid'), {
    nav: 'settings',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: 'general',
  });
  assert.deepEqual(parseRoute('/transpiler'), {
    nav: 'transpiler',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: null,
  });
  assert.deepEqual(parseRoute('/nonexistent/route'), {
    nav: 'overview',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: null,
  });
});

test('buildRoutePath constructs canonical paths for all route shapes', () => {
  assert.equal(buildRoutePath({ nav: 'overview' }), '/');
  assert.equal(buildRoutePath({ nav: 'jails' }), '/jails');
  assert.equal(buildRoutePath({ nav: 'jails', jailJid: 121 }), '/jails/121');
  assert.equal(buildRoutePath({ nav: 'jails', jailJid: 121, jailTab: 'overview' }), '/jails/121');
  assert.equal(buildRoutePath({ nav: 'jails', jailJid: 121, jailTab: 'logs' }), '/jails/121/logs');
  assert.equal(buildRoutePath({ nav: 'settings', settingsTab: 'general' }), '/settings');
  assert.equal(buildRoutePath({ nav: 'settings', settingsTab: 'autoscale' }), '/settings/autoscale');
  assert.equal(buildRoutePath({ nav: 'pf' }), '/pf');
});

test('buildDocumentTitle formats titles for sections and jails', () => {
  assert.equal(buildDocumentTitle({ nav: 'overview' }), 'System Overview · DaemonDeck');
  assert.equal(
    buildDocumentTitle({ nav: 'jails', jailJid: 121, jailName: 'billing-api' }),
    'billing-api (#121) · DaemonDeck'
  );
  assert.equal(buildDocumentTitle({ nav: 'jails', jailJid: 121 }), 'Jail #121 · DaemonDeck');
});
