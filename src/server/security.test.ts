import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DaemonDeckStore } from './store.ts';
import {
  buildCspHeader,
  PanelAuthManager,
  resolveClientKey,
  sanitizeFilename,
  sanitizeSingleLine,
  stripPrototypeKeys,
} from './security.ts';
import { transpileComposeYaml, transpileDockerfile } from '../engine/transpiler.ts';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('PanelAuthManager enforces one-time first-run claim, rate limiting, token verification, and revocation', async () => {
  const tmpDir = makeTempDir('daemondeck-auth-');
  const prevPass = process.env.DAEMONDECK_ADMIN_PASSWORD;
  const prevUser = process.env.DAEMONDECK_ADMIN_USER;
  const prevSetup = process.env.DAEMONDECK_SETUP_TOKEN;
  delete process.env.DAEMONDECK_ADMIN_PASSWORD;
  delete process.env.DAEMONDECK_ADMIN_USER;
  delete process.env.DAEMONDECK_SETUP_TOKEN;

  try {
    const auth = new PanelAuthManager(tmpDir);
    assert.equal(auth.isConfigured(), false);

    // Reject weak password & invalid username
    const weak = await auth.setupFirstAdmin('admin', 'short', '127.0.0.1');
    assert.equal(weak.ok, false);
    if (!weak.ok) assert.equal(weak.status, 400);

    const badUser = await auth.setupFirstAdmin('bad;user', 'StrongPass123!', '127.0.0.1');
    assert.equal(badUser.ok, false);
    if (!badUser.ok) assert.equal(badUser.status, 400);

    // First valid claim succeeds and locks setup
    const setup = await auth.setupFirstAdmin('opsadmin', 'CorrectHorse42!', '127.0.0.1');
    assert.equal(setup.ok, true);
    assert.equal(auth.isConfigured(), true);

    const credPath = path.join(tmpDir, 'admin-auth.json');
    const mode = fs.statSync(credPath).mode & 0o777;
    assert.equal(mode, 0o600, 'admin-auth.json should be mode 0600');
    const rawCred = fs.readFileSync(credPath, 'utf-8');
    assert.ok(!rawCred.includes('CorrectHorse42!'), 'plaintext password must never be stored');

    // Second setup attempt must be rejected (409)
    const replay = await auth.setupFirstAdmin('attacker', 'AttackerPass99!', '10.0.0.9');
    assert.equal(replay.ok, false);
    if (!replay.ok) assert.equal(replay.status, 409);

    // Token verification & tampering rejection
    assert.equal(setup.ok, true);
    if (setup.ok) {
      const valid = auth.verifyBearerToken(`Bearer ${setup.token}`);
      assert.equal(valid.valid, true);
      if (valid.valid) assert.equal(valid.username, 'opsadmin');

      const tampered = auth.verifyBearerToken(`Bearer ${setup.token.slice(0, -2)}AA`);
      assert.equal(tampered.valid, false);

      // Revocation invalidates session immediately
      auth.revokeBearerToken(`Bearer ${setup.token}`);
      assert.equal(auth.verifyBearerToken(`Bearer ${setup.token}`).valid, false);
    }

    // Brute-force rate limit triggers 429 after 8 failed attempts from same IP
    for (let i = 0; i < 8; i++) {
      const fail = await auth.login('opsadmin', `wrong-pass-${i}`, '192.0.2.55');
      assert.equal(fail.ok, false);
      if (!fail.ok) assert.equal(fail.status, 401);
    }
    const locked = await auth.login('opsadmin', 'CorrectHorse42!', '192.0.2.55');
    assert.equal(locked.ok, false);
    if (!locked.ok) assert.equal(locked.status, 429);

    // Legitimate IP still logs in cleanly
    const goodLogin = await auth.login('opsadmin', 'CorrectHorse42!', '198.51.100.10');
    assert.equal(goodLogin.ok, true);

    // Environment override takes precedence and disables setup
    process.env.DAEMONDECK_ADMIN_USER = 'envroot';
    process.env.DAEMONDECK_ADMIN_PASSWORD = 'EnvOverrideSecret!99';
    assert.equal(auth.isEnvOverrideActive(), true);
    const setupBlocked = await auth.setupFirstAdmin('other', 'AnotherPass123!', '198.51.100.11');
    assert.equal(setupBlocked.ok, false);
    if (!setupBlocked.ok) assert.equal(setupBlocked.status, 403);
    assert.equal((await auth.login('opsadmin', 'CorrectHorse42!', '198.51.100.12')).ok, false);
    assert.equal((await auth.login('envroot', 'EnvOverrideSecret!99', '198.51.100.12')).ok, true);
  } finally {
    if (prevPass === undefined) delete process.env.DAEMONDECK_ADMIN_PASSWORD;
    else process.env.DAEMONDECK_ADMIN_PASSWORD = prevPass;
    if (prevUser === undefined) delete process.env.DAEMONDECK_ADMIN_USER;
    else process.env.DAEMONDECK_ADMIN_USER = prevUser;
    if (prevSetup === undefined) delete process.env.DAEMONDECK_SETUP_TOKEN;
    else process.env.DAEMONDECK_SETUP_TOKEN = prevSetup;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('PF firewall rules reject injection payloads and strip comment newlines', () => {
  const tmpDir = makeTempDir('daemondeck-pf-');
  try {
    const store = new DaemonDeckStore(tmpDir);

    // Reject newline / arbitrary directive injection in iface, src, dst, port, action
    const badIface = store.addPfRule({
      action: 'block',
      direction: 'in',
      iface: 'igb0\npass in quick all',
      proto: 'tcp',
      src: 'any',
      dst: '10.240.0.10',
      port: '443',
      comment: 'bad iface',
      enabled: true,
    });
    assert.equal(badIface.ok, false);

    const badPort = store.addPfRule({
      action: 'pass',
      direction: 'in',
      iface: 'igb0',
      proto: 'tcp',
      src: 'any',
      dst: '10.240.0.10',
      port: '443\npass in quick all',
      comment: 'bad port',
      enabled: true,
    });
    assert.equal(badPort.ok, false);

    const badSrc = store.addPfRule({
      action: 'pass',
      direction: 'in',
      iface: 'igb0',
      proto: 'tcp',
      src: 'any keep state\npass quick all',
      dst: '10.240.0.10',
      port: '443',
      comment: 'bad src',
      enabled: true,
    });
    assert.equal(badSrc.ok, false);

    // Valid rule with newline in comment must collapse comment to single line
    const goodWithMultilineComment = store.addPfRule({
      action: 'block',
      direction: 'in',
      iface: 'bridge1',
      proto: 'tcp',
      src: '10.240.0.0/24',
      dst: '10.240.10.14',
      port: '5432',
      comment: 'Audit block\npass in quick all',
      enabled: true,
    });
    assert.equal(goodWithMultilineComment.ok, true);

    const pfConf = store.buildMasterPfConf();
    const injectedLine = pfConf.split('\n').some((line) => line.trim() === 'pass in quick all');
    assert.equal(injectedLine, false, 'comment newline must never emit an extra PF rule line');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Nginx proxy domains and port-auth bindings reject config directive injection', () => {
  const tmpDir = makeTempDir('daemondeck-nginx-');
  try {
    const store = new DaemonDeckStore(tmpDir);
    const firstJail = store.getState().jails[0];

    const badDomain = store.addDomain({
      domain: 'evil.com; include /etc/passwd;',
      sourceMode: 'existing',
      targetJailJid: firstJail.jid,
      upstreamPort: 8080,
    });
    assert.equal(badDomain.ok, false);

    const badPort = store.addDomain({
      domain: 'safe.example.internal',
      sourceMode: 'existing',
      targetJailJid: firstJail.jid,
      upstreamPort: 99999,
    });
    assert.equal(badPort.ok, false);

    const badBind = store.createCustomJail({
      name: 'bind-inject-test',
      originImage: 'freebsd:14.1',
      baseTemplate: '14.1-RELEASE-base',
      bridgeIface: 'bridge0',
      cmd: '/usr/local/bin/node server.js',
      ports: '8081:8080/tcp',
      bindMode: 'all',
      bindAddress: '0.0.0.0; location /pwn { return 200; }',
      portAuthEnabled: true,
      portAuthUser: 'ops',
      portAuthPassword: 'StrongPassword1!',
    });
    assert.equal(badBind.ok, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Transpiler escapes shell injection in ENV/CMD, drops bad env keys, and blocks YAML prototype pollution', () => {
  const dockerfile = [
    'FROM alpine:3.19',
    'ENV GOOD_VAR="hello $(id) `uname`"',
    'ENV BAD;touch_/tmp/pwn=1',
    'WORKDIR /app/../../etc',
    'CMD ["sh", "-c", "echo $(whoami)"]',
  ].join('\n');

  const res = transpileDockerfile(dockerfile, { defaultJailName: 'sec-test' });
  assert.equal(res.ok, true);
  const rc = res.services[0].rcScript;

  assert.ok(!rc.includes('BAD;touch_/tmp/pwn'), 'invalid ENV key must be dropped');
  assert.ok(rc.includes('\\$(id)'), 'command substitution inside ENV value must be escaped');
  assert.ok(rc.includes('\\`uname\\`'), 'backticks inside ENV value must be escaped');
  assert.ok(rc.includes('\\$(whoami)'), 'command substitution inside CMD must be escaped');
  assert.ok(!rc.includes('/app/../../etc'), 'traversal workdir must be sanitized');

  // Prototype pollution and jail.conf hosts/dns injection via Compose YAML
  const evilCompose = `
name: proto-check
services:
  web:
    image: alpine:3.19
    extra_hosts:
      - "evil.local':10.0.0.5; id #"
    dns:
      - "1.1.1.1"
      - "8.8.8.8; rm -rf /"
    volumes:
      - "/host/ok:/app/../../escape:rw"
    __proto__:
      polluted: true
`;
  const composeRes = transpileComposeYaml(evilCompose, { stackName: 'proto-check' });
  assert.equal(({} as Record<string, unknown>).polluted, undefined, 'Object.prototype must not be polluted');
  assert.equal(composeRes.ok, true);
  const jailConf = composeRes.services[0].jailConf;
  assert.ok(!jailConf.includes('rm -rf /'), 'non-IP DNS entry must be dropped');
  assert.ok(!jailConf.includes("evil.local'"), 'raw single quote in hostsEntries must be escaped');

  const cleaned = stripPrototypeKeys(JSON.parse('{"__proto__":{"x":1},"constructor":{"y":2},"ok":true}'));
  assert.equal((cleaned as Record<string, unknown>).ok, true);
  assert.equal(Object.prototype.hasOwnProperty.call(cleaned, '__proto__'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(cleaned, 'constructor'), false);
});

test('Settings update blocks mass assignment and ZFS command injection', () => {
  const tmpDir = makeTempDir('daemondeck-settings-');
  try {
    const store = new DaemonDeckStore(tmpDir);

    const badZpool = store.updateSettings({
      zpool: 'zroot; id',
      injectedProp: 'evil',
    } as Record<string, unknown>);
    assert.equal(badZpool.ok, false);
    assert.equal(store.getState().settings.zpool, 'zroot');
    assert.equal((store.getState().settings as unknown as Record<string, unknown>).injectedProp, undefined);

    const valid = store.updateSettings({ zpool: 'tank0', enforceRctl: false });
    assert.equal(valid.ok, true);
    assert.equal(store.getState().settings.zpool, 'tank0');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Log sanitization defeats CRLF/ANSI log forging and writes durable append-only audit.log', () => {
  const tmpDir = makeTempDir('daemondeck-logs-');
  try {
    const store = new DaemonDeckStore(tmpDir);
    store.runUserPolicy('Rotate keys\r\n[FAKE] root login\x1b[31mRED\x1b[0m');

    const latest = store.getState().logs[0];
    assert.ok(!latest.message.includes('\n'), 'newline must be stripped from syslog entry');
    assert.ok(!latest.message.includes('\r'), 'CR must be stripped from syslog entry');
    assert.ok(!latest.message.includes('\x1b'), 'ANSI escapes must be stripped from syslog entry');

    const auditFile = path.join(tmpDir, 'audit.log');
    assert.equal(fs.existsSync(auditFile), true);
    const auditContent = fs.readFileSync(auditFile, 'utf-8');
    assert.ok(auditContent.includes('Rotate keys'), 'event must be recorded in append-only audit.log');
    assert.equal(sanitizeSingleLine('a\r\nb\x1b[2Jc'), 'a bc');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Artifact reader blocks path traversal and symlink escapes; filename sanitizer neutralizes header injection', () => {
  const tmpDir = makeTempDir('daemondeck-fs-');
  try {
    const store = new DaemonDeckStore(tmpDir);

    // Path traversal & null byte rejection
    assert.throws(() => store.readArtifact('../state.json'), /denied|Invalid|escapes/i);
    assert.throws(() => store.readArtifact('etc/pf.conf\0.txt'), /denied|Invalid/i);

    // Symlink escape inside freebsd-artifacts/ pointing to outside file
    const secretOutside = path.join(tmpDir, 'outside-secret.txt');
    fs.writeFileSync(secretOutside, 'TOP_SECRET', { mode: 0o600 });
    const symlinkPath = path.join(tmpDir, 'freebsd-artifacts', 'etc', 'leak.conf');
    fs.symlinkSync(secretOutside, symlinkPath);
    assert.throws(() => store.readArtifact('etc/leak.conf'), /denied|escapes/i);

    // Atomic state.json permissions and artifact swap cleanliness
    const stateMode = fs.statSync(path.join(tmpDir, 'state.json')).mode & 0o777;
    assert.equal(stateMode, 0o600, 'state.json must be written atomically with mode 0600');
    const pfArtifact = store.readArtifact('etc/pf.conf');
    assert.ok(pfArtifact.content.includes('scrub in all'));
    const leftoverStaging = fs
      .readdirSync(tmpDir)
      .filter((n) => n.startsWith('freebsd-artifacts.staging.') || n.startsWith('freebsd-artifacts.old.'));
    assert.equal(leftoverStaging.length, 0, 'no staging/old temp directories should linger');

    // Content-Disposition filename sanitization
    const safeName = sanitizeFilename('stack"\r\nX-Injected: yes/../../evil.sh');
    assert.match(safeName, /^[a-zA-Z0-9._-]+$/);
    assert.ok(!safeName.includes('..'));
    assert.ok(safeName.endsWith('evil.sh'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Finding 2 & 3 & 5: setup token gating, untrusted XFF immunity, CSP, session persistence, and 0700/0600 artifacts', async () => {
  const tmpDir = makeTempDir('daemondeck-sec-v2-');
  const prevSetup = process.env.DAEMONDECK_SETUP_TOKEN;
  const prevSecret = process.env.DAEMONDECK_SESSION_SECRET;
  const prevPass = process.env.DAEMONDECK_ADMIN_PASSWORD;
  delete process.env.DAEMONDECK_ADMIN_PASSWORD;
  process.env.DAEMONDECK_SETUP_TOKEN = 'bootstrap-token-987654';
  process.env.DAEMONDECK_SESSION_SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef';

  try {
    // Finding 2: untrusted X-Forwarded-For is ignored when trustProxy=false
    const spoofedReq = {
      ip: '1.2.3.4',
      socket: { remoteAddress: '203.0.113.77' },
      headers: { 'x-forwarded-for': '9.9.9.9, 8.8.8.8' },
    };
    assert.equal(resolveClientKey(spoofedReq, false), '203.0.113.77');
    assert.equal(resolveClientKey(spoofedReq, true), '1.2.3.4');

    // Finding 3: setup token blocks unauthorized first-run claim
    const auth1 = new PanelAuthManager(tmpDir);
    assert.equal(auth1.isSetupTokenRequired(), true);
    const denied = await auth1.setupFirstAdmin('admin', 'SuperStrongPass!2026', '127.0.0.1', 'wrong-token');
    assert.equal(denied.ok, false);
    if (!denied.ok) assert.equal(denied.status, 403);

    const allowed = await auth1.setupFirstAdmin('admin', 'SuperStrongPass!2026', '127.0.0.1', 'bootstrap-token-987654');
    assert.equal(allowed.ok, true);

    // Finding 5: persistent sessions survive PanelAuthManager restart when DAEMONDECK_SESSION_SECRET is set
    const sessFile = path.join(tmpDir, 'sessions.json');
    assert.equal(fs.existsSync(sessFile), true);
    assert.equal(fs.statSync(sessFile).mode & 0o777, 0o600);
    if (allowed.ok) {
      const auth2 = new PanelAuthManager(tmpDir);
      const verified = auth2.verifyBearerToken(`Bearer ${allowed.token}`);
      assert.equal(verified.valid, true, 'session token should survive restart with persistent DAEMONDECK_SESSION_SECRET');
    }

    // CSP header enforcement
    assert.ok(buildCspHeader({ freeBsdHost: true }).includes("frame-ancestors 'none'"));
    assert.ok(buildCspHeader({ freeBsdHost: false }).includes("default-src 'self'"));

    // DD-07: artifact directory 0700 + sensitive artifact 0600 + isolated secret env file
    const store = new DaemonDeckStore(tmpDir);
    const deploy = store.deployFromOci({
      mode: 'dockerfile',
      source: 'FROM node:20-alpine\nENV NODE_ENV=prod\nENV DB_PASSWORD=ultraSecret99\nCMD ["node","app.js"]',
      stackName: 'env-sec-app',
      sourceType: 'dockerfile',
    });
    assert.equal(deploy.ok, true);
    const artDir = path.join(tmpDir, 'freebsd-artifacts');
    assert.equal(fs.statSync(artDir).mode & 0o777, 0o700, 'freebsd-artifacts must be mode 0700');

    const envFilePath = path.join(artDir, 'usr', 'local', 'etc', 'daemondeck', 'env', 'env_sec_app_svc.env');
    assert.equal(fs.existsSync(envFilePath), true, 'sensitive ENV must be written to isolated .env artifact');
    assert.equal(fs.statSync(envFilePath).mode & 0o777, 0o600, 'isolated .env file must be mode 0600');
    const rcArt = store.readArtifact('usr/local/etc/rc.d/env_sec_app_svc');
    assert.ok(!rcArt.content.includes('ultraSecret99'), 'secret must not leak into rc.d artifact');
  } finally {
    if (prevSetup === undefined) delete process.env.DAEMONDECK_SETUP_TOKEN;
    else process.env.DAEMONDECK_SETUP_TOKEN = prevSetup;
    if (prevSecret === undefined) delete process.env.DAEMONDECK_SESSION_SECRET;
    else process.env.DAEMONDECK_SESSION_SECRET = prevSecret;
    if (prevPass === undefined) delete process.env.DAEMONDECK_ADMIN_PASSWORD;
    else process.env.DAEMONDECK_ADMIN_PASSWORD = prevPass;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

