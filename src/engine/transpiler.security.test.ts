import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildServiceEnvFile,
  shellSingleQuote,
  transpileComposeYaml,
  transpileDockerfile,
  transpileDockerfileYaml,
} from './transpiler.ts';

test('Finding 1 PoC: malicious WORKDIR cannot break out of jexec single quotes onto host shell', () => {
  const maliciousDockerfile = [
    'FROM node:20-alpine',
    "WORKDIR /app'; touch /tmp/PWNED; echo '",
    'RUN npm ci',
    'CMD ["node", "server.js"]',
  ].join('\n');

  const res = transpileDockerfile(maliciousDockerfile, { defaultJailName: 'poc-workdir' });
  assert.equal(res.ok, true);
  const script = res.zfsProvisionScript;
  const rc = res.services[0].rcScript;

  assert.ok(!script.includes('touch /tmp/PWNED'), 'shell command must not survive into zfsProvisionScript');
  assert.ok(!script.includes('; touch'), 'semicolon breakout must be stripped from WORKDIR');
  assert.ok(!rc.includes('touch /tmp/PWNED'), 'shell command must not survive into rc.d script');
  assert.match(script, /jexec poc_workdir \/bin\/sh -c '/);
});

test('COPY and ADD directives neutralize shell metacharacters, flag injection, and path traversal', () => {
  const maliciousDockerfile = [
    'FROM alpine:3.19',
    'WORKDIR /app',
    'COPY ./dist;touch_/tmp/pwn ./out$(id)',
    'ADD https://example.com/app.tgz;touch_/tmp/pwn /srv/app`whoami`',
    'COPY --from=builder;id /build/bin ./bin',
    'CMD ["sh"]',
  ].join('\n');

  const res = transpileDockerfile(maliciousDockerfile, { defaultJailName: 'poc-copy' });
  assert.equal(res.ok, true);
  const script = res.zfsProvisionScript;

  assert.ok(!script.includes(';touch'), 'semicolon payload must be stripped from COPY/ADD');
  assert.ok(!script.includes('$(id)'), 'command substitution must be stripped from COPY destination');
  assert.ok(!script.includes('`whoami`'), 'backticks must be stripped from ADD destination');
  assert.ok(!script.includes(';id'), 'stage name injection must be sanitized');
  assert.match(script, /cp -R -- '/, 'cp must use -- end-of-options guard and single quotes');
});

test('Sensitive ENV variables are isolated out of rc.d into mode-0600 env file', () => {
  const df = [
    'FROM node:20-alpine',
    'ENV NODE_ENV=production',
    'ENV PORT=8080',
    'ENV DATABASE_URL=postgres://admin:SuperSecretPass!@10.240.10.5:5432/prod',
    'ENV STRIPE_API_KEY=sk_live_abc123456',
    'ENV JWT_SECRET=my_jwt_signing_secret',
    'CMD ["node", "index.js"]',
  ].join('\n');

  const res = transpileDockerfile(df, { defaultJailName: 'secret-svc' });
  assert.equal(res.ok, true);
  const svc = res.services[0];

  assert.ok(svc.rcScript.includes('export NODE_ENV="production"'), 'non-secret env stays in rc.d');
  assert.ok(!svc.rcScript.includes('SuperSecretPass!'), 'DATABASE_URL secret must not appear in rc.d');
  assert.ok(!svc.rcScript.includes('sk_live_abc123456'), 'API key must not appear in rc.d');
  assert.ok(!svc.rcScript.includes('my_jwt_signing_secret'), 'JWT secret must not appear in rc.d');
  assert.ok(
    svc.rcScript.includes('/usr/local/etc/daemondeck/env/secret_svc_svc.env'),
    'rc.d script must source the 0600 env file'
  );

  const envFile = buildServiceEnvFile(svc.env);
  assert.ok(envFile.includes('export DATABASE_URL='), 'isolated env file contains DATABASE_URL');
  assert.ok(envFile.includes('export STRIPE_API_KEY='), 'isolated env file contains STRIPE_API_KEY');
  assert.ok(envFile.includes('export JWT_SECRET='), 'isolated env file contains JWT_SECRET');
  assert.ok(!envFile.includes('NODE_ENV'), 'non-secret env should not be duplicated in secret env file');
});

test('docker-file.yaml and Compose neutralize malicious WORKDIR, USER, and network names', () => {
  const evilYaml = `name: evil-yaml
from: node:20-alpine
workdir: "/app'; id > /tmp/pwn; echo '"
user: "root; id"
packages:
  - "curl; touch /tmp/pwn"
  - jq
run:
  - echo ok
cmd: node server.js`;

  const yamlRes = transpileDockerfileYaml(evilYaml);
  assert.equal(yamlRes.ok, true);
  assert.ok(!yamlRes.zfsProvisionScript.includes('id > /tmp/pwn'));
  assert.ok(!yamlRes.zfsProvisionScript.includes('touch /tmp/pwn'));
  assert.equal(yamlRes.services[0].user, 'root');

  const evilCompose = `name: evil-net
services:
  api:
    image: alpine:3.19
    networks:
      - "net'; touch /tmp/netpwn; '"
networks:
  "net'; touch /tmp/netpwn; '":
    driver: bridge`;

  const compRes = transpileComposeYaml(evilCompose);
  assert.equal(compRes.ok, true);
  assert.ok(
    !compRes.combinedJailConf.includes("description 'net';"),
    'network description single-quote injection must be escaped in jail.conf'
  );
  assert.equal(shellSingleQuote("a'b\nc"), "'a'\\''b c'");
});
