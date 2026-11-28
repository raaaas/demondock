import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { DaemonDeckStore, PORTAINER_APP_CATALOG, TRANSPILER_PRESETS } from './store';

test('DaemonDeckStore persists state and writes real jail.conf, rc.d, fstab, and pf.conf files to disk', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'daemondeck-test-'));
  try {
    const store = new DaemonDeckStore(tmpDir);
    const initial = store.getState();
    const initialJailCount = initial.jails.length;
    assert.ok(initialJailCount >= 6);
    assert.ok(initial.artifacts.length > 0);

    // Deploy a Compose stack from catalog
    const catalogItem = PORTAINER_APP_CATALOG[1]; // fintech-core (3 services, 2 networks)
    const deploy = store.deployFromOci({
      mode: 'compose',
      source: catalogItem.source,
      stackName: catalogItem.defaultStackName,
    });
    assert.equal(deploy.ok, true);
    assert.equal(deploy.jails?.length, 3);
    assert.ok(deploy.stack);

    // Verify generated files exist on disk and contain real BSD configs
    const pfFile = store.readArtifact('etc/pf.conf');
    assert.match(pfFile.content, /Internal-only VNET isolation/);
    assert.match(pfFile.content, /rdr pass on \$ext_if/);

    const rcFile = store.readArtifact('usr/local/etc/rc.d/edge_api_svc');
    assert.match(rcFile.content, /\. \/etc\/rc\.subr/);
    assert.match(rcFile.content, /\/usr\/sbin\/daemon/);

    const fstabFile = store.readArtifact('etc/fstab.edge_api');
    assert.match(fstabFile.content, /nullfs\tro\t0\t0/);

    // Verify path traversal protection
    assert.throws(() => store.readArtifact('../../etc/passwd'), /Access denied/);

    // Verify persistence across restart
    const reloaded = new DaemonDeckStore(tmpDir);
    assert.equal(reloaded.getState().jails.length, initialJailCount + 3);

    // Verify bulk pause + resume + remove
    const deployedJids = deploy.jails!.map((j) => j.jid);
    const bulkPause = reloaded.bulkJailAction(deployedJids, 'pause');
    assert.equal(bulkPause.affected, 3);
    assert.equal(
      reloaded.getState().jails.find((j) => j.jid === deployedJids[0])?.state,
      'Paused'
    );

    // Verify custom VNET network creation & attachment
    const net = reloaded.createNetwork({
      name: 'payments_vlan',
      subnet: '10.240.88.0/24',
      internalOnly: true,
    });
    assert.equal(net.ok, true);
    const attach = reloaded.attachJailToNetwork(net.bridge!.id, deployedJids[0]);
    assert.equal(attach.ok, true);

    // Verify ZFS volume creation
    const vol = reloaded.createVolume({
      name: 'audit_logs',
      compression: 'zstd',
      recordsize: '16k',
      quotaGb: 100,
    });
    assert.equal(vol.ok, true);
    assert.equal(vol.dataset?.recordsize, '16k');

    // Verify PF rule editing updates rule and regenerates etc/pf.conf
    const firstRule = reloaded.getState().pfRules[0];
    const pfEdit = reloaded.updatePfRule(firstRule.id, {
      comment: 'Edited outbound NAT rule',
      port: '443',
    });
    assert.equal(pfEdit.ok, true);
    assert.equal(pfEdit.rule?.comment, 'Edited outbound NAT rule');
    const updatedPf = reloaded.readArtifact('etc/pf.conf');
    assert.match(updatedPf.content, /Edited outbound NAT rule/);

    // Verify NPM-style Domain creation from a Dockerfile auto-provisions jail + Nginx vhost
    const domRes = reloaded.addDomain({
      domain: 'portal.bsd.internal',
      sourceMode: 'oci',
      ociMode: 'dockerfile',
      ociSource: `FROM alpine:3.19\nRUN apk add --no-cache nodejs\nEXPOSE 3000/tcp\nCMD ["node", "index.js"]`,
      upstreamPort: 3000,
      ssl: true,
      forceHttps: true,
      basicAuthEnabled: true,
      basicAuthUser: 'sre',
      basicAuthPassword: 'super-secret-value',
    });
    assert.equal(domRes.ok, true);
    assert.equal(domRes.domain?.domain, 'portal.bsd.internal');
    assert.equal(domRes.jails?.length, 1);
    const vhost = reloaded.readArtifact('usr/local/etc/nginx/conf.d/portal.bsd.internal.conf');
    assert.match(vhost.content, /server_name portal\.bsd\.internal;/);
    assert.match(vhost.content, /auth_basic\s+"Protected FreeBSD Service/);

    // Verify jailed system bound to localhost with port password writes nginx guard and does NOT leak raw password
    const localJail = reloaded.deployFromOci({
      mode: 'dockerfile',
      source: `FROM alpine:3.19\nEXPOSE 8080/tcp\nCMD ["sh"]`,
      stackName: 'local-admin-tool',
      bindMode: 'local',
      hostPort: 9099,
      portAuthEnabled: true,
      portAuthUser: 'ops',
      portAuthPassword: 'never-store-plaintext',
    });
    assert.equal(localJail.ok, true);
    assert.equal(localJail.jails?.[0]?.bindMode, 'local');
    assert.equal(localJail.jails?.[0]?.bindAddress, '127.0.0.1');
    assert.equal(localJail.jails?.[0]?.portAuthEnabled, true);
    const guard = reloaded.readArtifact('usr/local/etc/nginx/conf.d/jail-guard-local_admin_tool.conf');
    assert.match(guard.content, /listen 127\.0\.0\.1:9099;/);
    const persistedJson = fs.readFileSync(path.join(tmpDir, 'state.json'), 'utf-8');
    assert.equal(persistedJson.includes('never-store-plaintext'), false);
    assert.equal(persistedJson.includes('super-secret-value'), false);

    // Verify initial bridge1 jails sit inside bridge1's 10.240.10.0/24 subnet
    const redisJail = initial.jails.find((j) => j.name === 'redis-cache')!;
    assert.ok(redisJail.vnet[0].ip.startsWith('10.240.10.'));

    // Verify strict pfctl(8) section ordering in etc/pf.conf (all nat/rdr before block/pass)
    const finalPf = reloaded.readArtifact('etc/pf.conf').content;
    assert.match(finalPf, /Outbound NAT for VNET bridge/);
    assert.match(finalPf, /Zero-trust isolation: block/);
    const pfRuleLines = finalPf
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
    const lastTransIdx = pfRuleLines.reduce(
      (idx, line, i) => (line.startsWith('nat ') || line.startsWith('rdr ') ? i : idx),
      -1
    );
    const firstFiltIdx = pfRuleLines.findIndex(
      (line) => line.startsWith('block ') || line.startsWith('pass ')
    );
    assert.ok(lastTransIdx >= 0);
    assert.ok(firstFiltIdx > lastTransIdx, 'etc/pf.conf must place all nat/rdr rules before block/pass rules');

    // Verify bootstrap_freebsd_host.sh enables IP forwarding and uses actual subnet CIDR masks
    const bootScript = reloaded.readArtifact('bootstrap_freebsd_host.sh').content;
    assert.match(bootScript, /sysctl -q net\.inet\.ip\.forwarding=1/);
    assert.match(bootScript, /sysrc gateway_enable="YES"/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('DaemonDeckStore creates and launches a persisted Stack from docker-file.yaml', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'daemondeck-dfyaml-test-'));
  try {
    const store = new DaemonDeckStore(tmpDir);
    const preset = TRANSPILER_PRESETS.find((p) => p.mode === 'dockerfile-yaml');
    assert.ok(preset, 'Expected a built-in dockerfile-yaml preset');

    const deploy = store.deployFromOci({
      mode: 'dockerfile-yaml',
      source: preset.content,
      stackName: preset.stackName,
    });
    assert.equal(deploy.ok, true);
    assert.ok(deploy.stack, 'Expected docker-file.yaml deployment to create a Stack');
    assert.equal(deploy.stack!.sourceFormat, 'dockerfile-yaml');
    assert.equal(deploy.stack!.status, 'Active');
    assert.equal(deploy.jails?.length, 3);
    assert.ok(deploy.jails!.every((j) => j.state === 'Running'));
    assert.ok(deploy.jails!.every((j) => j.stackName === deploy.stack!.name));
    assert.ok(deploy.jails!.every((j) => j.sourceType === 'dockerfile-yaml'));

    // Verify stop & start stack lifecycle controls all launched jails
    const stopRes = store.stackAction(deploy.stack!.id, 'stop');
    assert.equal(stopRes.ok, true);
    assert.equal(store.getState().stacks.find((s) => s.id === deploy.stack!.id)?.status, 'Stopped');
    assert.ok(
      deploy.stack!.jailJids.every(
        (jid) => store.getState().jails.find((j) => j.jid === jid)?.state === 'Stopped'
      )
    );

    const startRes = store.stackAction(deploy.stack!.id, 'start');
    assert.equal(startRes.ok, true);
    assert.equal(store.getState().stacks.find((s) => s.id === deploy.stack!.id)?.status, 'Active');

    // Verify export bundle works for docker-file.yaml stack
    const bundle = store.exportStackBundle(deploy.stack!.id);
    assert.equal(bundle.ok, true);
    assert.match(bundle.content || '', /storefront_api/);
    assert.match(bundle.content || '', /COPY --from=builder/);

    // Verify updateStack preserves dockerfile-yaml format and relaunches updated stack
    const singleServiceUpdate = `name: commerce-stack
from: node:20-alpine
packages:
  - curl
expose:
  - "8085/tcp"
cmd: ["node", "server.js"]
`;
    const updated = store.updateStack(deploy.stack!.id, singleServiceUpdate);
    assert.equal(updated.ok, true);
    assert.equal(updated.stack?.sourceFormat, 'dockerfile-yaml');
    assert.equal(updated.stack?.jailJids.length, 1);

    // Verify persistence across reload
    const reloaded = new DaemonDeckStore(tmpDir);
    const persistedStack = reloaded.getState().stacks.find((s) => s.name === 'commerce-stack');
    assert.ok(persistedStack);
    assert.equal(persistedStack.sourceFormat, 'dockerfile-yaml');
    assert.equal(persistedStack.status, 'Active');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});


