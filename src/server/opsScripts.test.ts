import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  listOpsScriptFiles,
  resolveOpsScriptPath,
  readOpsScriptFile,
  buildOpsScriptsBundle,
  loadAgentHandbook,
} from './opsScripts';
import { getAgentHandbookText } from './ai';

const PROJECT_ROOT = path.resolve(import.meta.dirname, '..', '..');

describe('FreeBSD server ops scripts & AGENT.md integration', () => {
  it('lists AGENT.md and all 7 FreeBSD management scripts', () => {
    const files = listOpsScriptFiles(PROJECT_ROOT);
    const paths = files.map((f) => f.relativePath);
    assert.ok(paths.includes('AGENT.md'), 'AGENT.md must be listed');
    const expectedScripts = [
      'scripts/freebsd/install.sh',
      'scripts/freebsd/update.sh',
      'scripts/freebsd/maintain.sh',
      'scripts/freebsd/backup-restore.sh',
      'scripts/freebsd/jail-ops.sh',
      'scripts/freebsd/uninstall.sh',
      'scripts/freebsd/common.sh',
    ];
    for (const s of expectedScripts) {
      assert.ok(paths.includes(s), `Expected script ${s} to be listed`);
    }
    assert.equal(paths[0], 'AGENT.md', 'AGENT.md should be first in ordered listing');
    assert.ok(paths.includes('docs/SSL_PROXY_GUIDE.md'), 'docs/SSL_PROXY_GUIDE.md must be listed');
  });

  it('reads AGENT.md, docs/SSL_PROXY_GUIDE.md, and install.sh cleanly', () => {
    const doc = readOpsScriptFile(PROJECT_ROOT, 'AGENT.md');
    assert.equal(doc.relativePath, 'AGENT.md');
    assert.ok(doc.content.includes('docker-file.yaml'), 'AGENT.md must document docker-file.yaml');
    assert.ok(doc.content.includes('/api/transpile'), 'AGENT.md must document transpile endpoint');
    assert.ok(doc.content.includes('/api/deploy'), 'AGENT.md must document deploy endpoint');
    assert.ok(doc.content.includes('scripts/freebsd/install.sh'), 'AGENT.md must document install.sh');
    assert.ok(doc.content.includes('scripts/freebsd/update.sh'), 'AGENT.md must document update.sh');
    assert.ok(doc.content.includes('scripts/freebsd/maintain.sh'), 'AGENT.md must document maintain.sh');
    assert.ok(doc.content.includes('scripts/freebsd/backup-restore.sh'), 'AGENT.md must document backup-restore.sh');

    const sslGuide = readOpsScriptFile(PROJECT_ROOT, 'docs/SSL_PROXY_GUIDE.md');
    assert.equal(sslGuide.relativePath, 'docs/SSL_PROXY_GUIDE.md');
    assert.ok(sslGuide.content.includes('DNS-01'), 'SSL guide must cover behind-the-cloud DNS-01');
    assert.ok(sslGuide.content.includes('HTTP-01'), 'SSL guide must cover direct HTTP-01');
    assert.ok(sslGuide.content.includes('Adding a New Reverse Proxy Engine'), 'SSL guide must explain adding a new engine');
    for (const eng of ['Nginx', 'Caddy', 'Apache 2.4', 'HAProxy', 'Traefik', 'Varnish 7', 'H2O']) {
      assert.ok(sslGuide.content.includes(eng), `SSL guide must document ${eng}`);
    }

    const inst = readOpsScriptFile(PROJECT_ROOT, 'scripts/freebsd/install.sh');
    assert.equal(inst.relativePath, 'scripts/freebsd/install.sh');
    assert.ok(inst.content.startsWith('#!/bin/sh'), 'install.sh must use POSIX /bin/sh');
  });

  it('strictly blocks path traversal, absolute escapes, non-.sh files, and null bytes', () => {
    const badPaths = [
      '',
      '../package.json',
      'package.json',
      '.env',
      'docs/../package.json',
      'docs/cover.png',
      'scripts/freebsd/../../package.json',
      'scripts/freebsd/install.sh\0.txt',
      '/etc/passwd',
      'scripts/freebsd/nonexistent.sh',
      'server.ts',
    ];
    for (const bad of badPaths) {
      assert.throws(
        () => resolveOpsScriptPath(PROJECT_ROOT, bad),
        `Expected resolveOpsScriptPath to reject "${bad}"`
      );
    }
  });

  it('produces a valid POSIX /bin/sh self-extracting bundle that passes sh -n', () => {
    const bundle = buildOpsScriptsBundle(PROJECT_ROOT);
    assert.ok(bundle.startsWith('#!/bin/sh\n'));
    assert.ok(bundle.includes('cat <<\'EOF_DAEMONDECK_OPS_AGENT_MD\' > "AGENT.md"'));
    assert.ok(bundle.includes('chmod 755 "scripts/freebsd/install.sh"'));
    assert.ok(bundle.includes('chmod 755 "scripts/freebsd/maintain.sh"'));

    // Validate generated bundle script syntax with POSIX sh -n
    execFileSync('sh', ['-n'], { input: bundle, stdio: ['pipe', 'pipe', 'pipe'] });
  });

  it('validates every FreeBSD management script with POSIX sh -n', () => {
    const files = listOpsScriptFiles(PROJECT_ROOT).filter((f) => f.relativePath.endsWith('.sh'));
    assert.equal(files.length, 7);
    for (const f of files) {
      const fullPath = resolveOpsScriptPath(PROJECT_ROOT, f.relativePath);
      execFileSync('sh', ['-n', fullPath], { stdio: ['ignore', 'pipe', 'pipe'] });
    }
  });

  it('loads AGENT.md into the AI Assistant handbook loader', () => {
    const loaded = loadAgentHandbook(PROJECT_ROOT);
    const cached = getAgentHandbookText();
    assert.ok(loaded.length > 5000, 'AGENT.md should be comprehensive');
    assert.equal(cached, loaded, 'AI Assistant handbook cache must match AGENT.md');
  });

  it('install.sh avoids hardcoded go122 and resolves versioned FreeBSD Go binaries cleanly', () => {
    const inst = readOpsScriptFile(PROJECT_ROOT, 'scripts/freebsd/install.sh');
    const common = readOpsScriptFile(PROJECT_ROOT, 'scripts/freebsd/common.sh');
    assert.ok(common.content.includes('detect_go_bin()'), 'common.sh must provide detect_go_bin helper');
    assert.ok(inst.content.includes('pkg install -y go'), 'install.sh should install FreeBSD go meta-package first');
    assert.ok(inst.content.includes('ln -sf "$GO_BIN" /usr/local/bin/go'), 'install.sh should link versioned go1* binary to /usr/local/bin/go');
    assert.ok(!inst.content.includes('BASE_PKGS="$BASE_PKGS go122"'), 'install.sh must not hardcode removed go122 package');
  });

  it('backend-go/rc.d/daemondeckd passes POSIX sh -n and aligns pidfile with daemon(8) supervisor', () => {
    const rcPath = path.resolve(PROJECT_ROOT, 'backend-go', 'rc.d', 'daemondeckd');
    execFileSync('sh', ['-n', rcPath], { stdio: ['ignore', 'pipe', 'pipe'] });
    const rcContent = fs.readFileSync(rcPath, 'utf-8');
    assert.ok(rcContent.includes('command="/usr/sbin/daemon"'), 'rc.d must supervise with /usr/sbin/daemon');
    assert.ok(rcContent.includes('-P ${pidfile}'), 'daemon(8) must write supervisor pidfile');
    assert.ok(!rcContent.includes('procname="/usr/local/sbin/'), 'rc.d must not override procname to child binary when using -P supervisor pidfile');
  });
});
