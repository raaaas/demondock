import test from 'node:test';
import assert from 'node:assert/strict';
import {
  transpileDockerfile,
  transpileComposeYaml,
  transpileDockerfileYaml,
  detectSourceMode,
  sanitizeJailId,
} from './transpiler';

test('transpileDockerfile maps Alpine Node Dockerfile to VNET Jail + rc.d + PF + ZFS', () => {
  const dockerfile = `
FROM alpine:3.19
LABEL maintainer="sre@datacenter.internal"
RUN apk add --no-cache nodejs npm postgresql-client
WORKDIR /app
COPY package*.json ./
VOLUME /var/lib/app-data
EXPOSE 8080/tcp
CMD ["npm", "run", "start:prod"]
`;

  const result = transpileDockerfile(dockerfile, { defaultJailName: 'web-api-node' });
  assert.equal(result.ok, true);
  assert.equal(result.errors.length, 0);
  assert.equal(result.services.length, 1);

  const svc = result.services[0];
  assert.equal(svc.jailName, 'web_api_node');
  assert.equal(svc.linuxulator, false);
  assert.equal(svc.baseTemplate, '14.1-RELEASE-base');
  assert.deepEqual(svc.pkgInstalls, ['node20', 'npm-node20', 'postgresql16-client']);
  assert.equal(svc.ports.length, 1);
  assert.equal(svc.ports[0].hostPort, 8080);
  assert.equal(svc.volumes.length, 1);
  assert.match(svc.fstabConf, /nullfs\trw\t0\t0/);
  assert.match(svc.jailConf, /path = "\/zroot\/jails\/web-api-node\/root"/);
  assert.match(svc.jailConf, /vnet = "new"/);
  assert.match(svc.jailConf, /rctl\.pcpu = "200%"/);
  assert.match(svc.rcScript, /\. \/etc\/rc\.subr/);
  assert.match(svc.rcScript, /\/usr\/sbin\/daemon/);
  assert.match(svc.rcScript, /npm run start:prod/);
  assert.match(result.combinedPfRules, /rdr pass on \$ext_if proto tcp to \(\$ext_if\) port 8080 ->/);
});

test('transpileDockerfile detects Linuxulator ABI for Debian bookworm images', () => {
  const dockerfile = `
FROM python:3.12-bookworm
RUN apt-get update && apt-get install -y curl openssl
WORKDIR /srv/api
USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0"]
`;
  const result = transpileDockerfile(dockerfile);
  assert.equal(result.ok, true);
  assert.equal(result.services[0].linuxulator, true);
  assert.equal(result.services[0].baseTemplate, 'linuxulator-c7');
  assert.match(result.services[0].jailConf, /linprocfs/);
  assert.match(result.services[0].rcScript, /_user="appuser"/);
});

test('transpileDockerfile fails cleanly when FROM is missing or input is empty', () => {
  const empty = transpileDockerfile('   ');
  assert.equal(empty.ok, false);
  assert.ok(empty.errors.length > 0);

  const noFrom = transpileDockerfile('RUN echo hello\nEXPOSE 80');
  assert.equal(noFrom.ok, false);
  assert.match(noFrom.errors[0], /Missing mandatory FROM/);
});

test('transpileComposeYaml preserves multi-network VNET isolation, internal networks, ZFS recordsize, and ro/rw mounts', () => {
  const compose = `
name: fintech-core
services:
  edge-api:
    image: node:20-alpine
    restart: always
    read_only: true
    depends_on:
      - postgres-db
      - redis-bus
    ports:
      - "8443:8080/tcp"
    environment:
      NODE_ENV: production
      DB_HOST: postgres-db
    volumes:
      - ./config/api.json:/app/config.json:ro
    tmpfs:
      - /tmp
    networks:
      - public_edge
      - data_tier
    deploy:
      resources:
        limits:
          cpus: "2.0"
          memory: 4G

  postgres-db:
    image: postgres:16-alpine
    restart: unless-stopped
    volumes:
      - pgdata:/var/lib/postgresql/data
    networks:
      - data_tier
    deploy:
      resources:
        limits:
          cpus: "4.0"
          memory: 8192M

  redis-bus:
    image: redis:7.2-bookworm
    networks:
      - data_tier

networks:
  public_edge:
    driver: bridge
  data_tier:
    internal: true

volumes:
  pgdata:
`;

  const result = transpileComposeYaml(compose);
  assert.equal(result.ok, true);
  assert.equal(result.services.length, 3);
  assert.equal(result.networks.length, 2);

  const publicBridge = result.networks.find((n) => n.name === 'public_edge');
  const dataBridge = result.networks.find((n) => n.name === 'data_tier');
  assert.ok(publicBridge && dataBridge);
  assert.equal(publicBridge.internalOnly, false);
  assert.equal(dataBridge.internalOnly, true);
  assert.notEqual(publicBridge.bridgeIface, dataBridge.bridgeIface);
  assert.notEqual(publicBridge.subnet, dataBridge.subnet);

  // Verify PF cross-bridge isolation & internal-only block
  assert.match(result.combinedPfRules, /block out quick on bridge\d+ from .* to ! /);
  assert.match(result.combinedPfRules, /block in quick on bridge\d+ from .* to /);
  assert.match(result.combinedPfRules, /rdr pass on \$ext_if proto tcp to \(\$ext_if\) port 8443 -> .* port 8080/);

  // Verify edge-api has both bridges, ro bind mount, tmpfs, read_only rootfs, and rcorder REQUIRE
  const api = result.services.find((s) => s.serviceName === 'edge-api')!;
  assert.equal(api.networks.length, 2);
  assert.equal(api.readOnlyRoot, true);
  assert.equal(api.cpuLimitPct, 200);
  assert.equal(api.memLimitMb, 4096);
  assert.match(api.fstabConf, /nullfs\tro\t0\t0/);
  assert.match(api.fstabConf, /tmpfs\trw,size=256m/);
  assert.match(api.rcScript, /# REQUIRE: NETWORKING LOGIN postgres_db redis_bus/);

  // Verify Postgres volume ZFS dataset gets 16k recordsize
  const pgDataset = result.datasets.find((d) => d.name.includes('pgdata'));
  assert.ok(pgDataset);
  assert.equal(pgDataset.recordsize, '16k');
});

test('transpileComposeYaml reports syntax errors on malformed YAML', () => {
  const broken = `
services:
  api:
    image: [unclosed
`;
  const result = transpileComposeYaml(broken);
  assert.equal(result.ok, false);
  assert.match(result.errors[0], /YAML Parse Error/);
});

test('detectSourceMode and sanitizeJailId handle edge cases', () => {
  assert.equal(detectSourceMode('services:\n  web:\n    image: nginx'), 'compose');
  assert.equal(detectSourceMode('FROM alpine:3.19\nCMD ["sh"]'), 'dockerfile');
  assert.equal(sanitizeJailId('Web-API.Node!'), 'web_api_node');
});

test('transpileDockerfile handles multi-stage builds, FROM --platform, ARG/ENV interpolation, COPY/ADD, HEALTHCHECK, STOPSIGNAL, and port ranges', () => {
  const dockerfile = `
ARG NODE_VERSION=20
FROM --platform=linux/amd64 node:\${NODE_VERSION}-alpine AS builder
WORKDIR /build
RUN apk add --no-cache python3 make g++
COPY package*.json ./
RUN npm ci && npm run build

FROM --platform=linux/amd64 node:\${NODE_VERSION}-slim AS runtime
ARG APP_PORT=8080
ENV DATABASE_URL postgres://db:5432/app?sslmode=disable
ENV PORT=\${APP_PORT}
RUN apt-get update && apt-get install -y ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /app/logs
WORKDIR /app
COPY --from=builder /build/dist ./dist
ADD https://example.com/config.json /app/config.json
VOLUME ["/app/data", "/app/uploads"]
USER node
EXPOSE \${APP_PORT}/tcp 9000-9001/udp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -fsS http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["node"]
CMD ["dist/server.js"]
`;

  const result = transpileDockerfile(dockerfile, { defaultJailName: 'orders-api' });
  assert.equal(result.ok, true);
  assert.equal(result.errors.length, 0);
  const svc = result.services[0];

  // Runtime stage should cleanly replace builder stage
  assert.equal(svc.originImage, 'node:20-slim');
  assert.deepEqual(svc.buildStages, ['builder (node:20-alpine)', 'runtime (node:20-slim)']);
  assert.equal(svc.linuxulator, true); // -slim Debian image uses Linuxulator
  assert.equal(svc.workdir, '/app');
  assert.equal(svc.user, 'node');
  assert.equal(svc.cmd, 'node dist/server.js');
  assert.equal(svc.stopSignal, 'TERM');
  assert.ok(svc.healthcheck?.cmd.includes('curl -fsS'));

  // ENV parsing preserves "=" in value and interpolates ARG
  assert.equal(svc.env.DATABASE_URL, 'postgres://db:5432/app?sslmode=disable');
  assert.equal(svc.env.PORT, '8080');
  assert.equal(svc.env.NODE_VERSION, undefined); // build-only ARG does not leak into runtime ENV

  // Builder packages (python3, gmake, gcc) did not leak into runtime stage
  assert.ok(svc.pkgInstalls.includes('ca_root_nss'));
  assert.ok(svc.pkgInstalls.includes('curl'));
  assert.equal(svc.pkgInstalls.includes('gmake'), false);

  // EXPOSE interpolated port + UDP range
  assert.equal(svc.ports.length, 3);
  assert.deepEqual(
    svc.ports.map((p) => `${p.hostPort}/${p.protocol}`),
    ['8080/tcp', '9000/udp', '9001/udp']
  );

  // rc.d has sig_stop and healthcheck command
  assert.match(svc.rcScript, /sig_stop="TERM"/);
  assert.match(svc.rcScript, /extra_commands="healthcheck"/);

  // jail.conf brings up lo0, creates bridge idempotently, enables IP forwarding, and cleans up epair on poststop
  assert.match(svc.jailConf, /ifconfig lo0 127\.0\.0\.1\/8 up/);
  assert.match(svc.jailConf, /sysctl -q net\.inet\.ip\.forwarding=1/);
  assert.match(svc.jailConf, /exec\.poststop \+= "ifconfig epair\d+a destroy/);
  assert.match(svc.jailConf, /host\.docker\.internal/);

  // ZFS provision script preserves COPY --from, ADD URL, pw -R useradd, and non-pkg RUN step
  assert.match(result.zfsProvisionScript, /pw -R \/zroot\/jails\/orders-api\/root useradd node/);
  assert.match(result.zfsProvisionScript, /\/zroot\/jails\/orders-api\/root\/app\/dist/);
  assert.match(result.zfsProvisionScript, /fetch -o/);
  assert.match(result.zfsProvisionScript, /mkdir -p \/app\/logs/);
  assert.match(result.zfsProvisionScript, /COPY --from=builder/);
});

test('transpileComposeYaml auto-configures Docker-like VNET IPAM, DNS /etc/hosts, external reuse, network_mode, and strict pfctl ordering', () => {
  const compose = `
name: shop-platform
services:
  gateway:
    image: nginx:1.25-alpine
    ports:
      - target: 80
        published: 8080
        protocol: tcp
      - "443:443/tcp"
    networks:
      backend_internal:
        aliases:
          - edge-proxy
      public_dmz:
        ipv4_address: 172.28.0.25
    extra_hosts:
      - "host.docker.internal:host-gateway"
      - "legacy.local:192.168.50.10"
    dns:
      - 1.1.1.1
      - 8.8.8.8
    links:
      - api:upstream-api

  api:
    image: node:20-alpine
    expose:
      - "3000"
    volumes:
      - type: volume
        source: api_uploads
        target: /var/uploads
      - type: tmpfs
        target: /tmp/cache
    networks:
      backend_internal:
        aliases:
          - orders-svc
      shared_ops:

  metrics-agent:
    image: prom/node-exporter:latest
    network_mode: host

  airgap-signer:
    image: alpine:3.19
    network_mode: none
    command: ["sleep", "infinity"]

networks:
  public_dmz:
    driver: bridge
    driver_opts:
      com.docker.network.driver.mtu: 1450
    ipam:
      config:
        - subnet: 172.28.0.0/16
          gateway: 172.28.0.1
  backend_internal:
    internal: true
  shared_ops:
    external: true
    name: default_vnet

volumes:
  api_uploads:
`;

  const result = transpileComposeYaml(compose, {
    existingBridges: [
      {
        id: 'br-0',
        name: 'default_vnet',
        bridgeIface: 'bridge0',
        subnet: '10.240.0.0/24',
        gateway: '10.240.0.1',
        internalOnly: false,
        mtu: 1500,
        driver: 'vnet-bridge',
      },
    ],
    usedIps: ['10.240.0.12', '10.240.0.1'],
  });

  assert.equal(result.ok, true);
  assert.equal(result.services.length, 4);

  const dmz = result.networks.find((n) => n.name === 'public_dmz')!;
  const backend = result.networks.find((n) => n.name === 'backend_internal')!;
  const shared = result.networks.find((n) => n.name === 'default_vnet')!;
  assert.ok(dmz && backend && shared);
  assert.equal(dmz.subnet, '172.28.0.0/16');
  assert.equal(dmz.gateway, '172.28.0.1');
  assert.equal(dmz.mtu, 1450);
  assert.equal(backend.internalOnly, true);
  assert.equal(shared.bridgeIface, 'bridge0'); // Reused external bridge

  // Multi-homed gateway listed backend_internal FIRST and public_dmz SECOND:
  // default route & PF rdr must automatically select public_dmz (172.28.0.25/16)
  const gw = result.services.find((s) => s.serviceName === 'gateway')!;
  assert.match(gw.jailConf, /ifconfig epair\d+b inet 172\.28\.0\.25\/16 up/);
  assert.match(gw.jailConf, /route add default 172\.28\.0\.1/);
  assert.match(
    result.combinedPfRules,
    /rdr pass on \$ext_if proto tcp to \(\$ext_if\) port 8080 -> 172\.28\.0\.25 port 80/
  );

  // Docker-compatible embedded DNS /etc/hosts peer discovery + aliases + links + extra_hosts + resolv.conf
  assert.match(gw.jailConf, /nameserver 1\.1\.1\.1/);
  assert.match(gw.jailConf, /nameserver 8\.8\.8\.8/);
  assert.match(gw.jailConf, /192\.168\.50\.10 legacy\.local/);
  assert.match(gw.jailConf, /172\.28\.0\.1 host\.docker\.internal/);
  assert.match(gw.jailConf, /api api\.shop-platform\.internal orders-svc upstream-api/);

  const api = result.services.find((s) => s.serviceName === 'api')!;
  assert.match(api.jailConf, /gateway gateway\.shop-platform\.internal edge-proxy/);
  assert.equal(api.exposedInternalPorts?.length, 1);
  assert.equal(api.exposedInternalPorts?.[0].jailPort, 3000);
  assert.equal(api.exposedInternalPorts?.[0].protocol, 'tcp');
  assert.match(api.fstabConf, /\/var\/uploads\tnullfs\trw/);
  assert.match(api.fstabConf, /\/tmp\/cache\ttmpfs/);

  // network_mode: host and none
  const metrics = result.services.find((s) => s.serviceName === 'metrics-agent')!;
  assert.equal(metrics.networkMode, 'host');
  assert.match(metrics.jailConf, /ip4 = "inherit"/);
  assert.doesNotMatch(metrics.jailConf, /vnet = "new"/);

  const signer = result.services.find((s) => s.serviceName === 'airgap-signer')!;
  assert.equal(signer.networkMode, 'none');
  assert.match(signer.jailConf, /vnet = "new"/);
  assert.match(signer.jailConf, /ifconfig lo0 127\.0\.0\.1\/8 up/);
  assert.doesNotMatch(signer.jailConf, /route add default/);

  // Strict pfctl(8) section ordering: every nat and rdr rule must precede every block/pass filter rule
  const pfLines = result.combinedPfRules
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  const lastTranslationIdx = pfLines.reduce(
    (idx, line, i) => (line.startsWith('nat ') || line.startsWith('rdr ') ? i : idx),
    -1
  );
  const firstFilterIdx = pfLines.findIndex(
    (line) => line.startsWith('block ') || line.startsWith('pass ')
  );
  assert.ok(lastTranslationIdx >= 0, 'Expected NAT/RDR translation rules');
  assert.ok(firstFilterIdx > lastTranslationIdx, 'PF filter rules must appear strictly after NAT/RDR rules');
});

test('transpileDockerfileYaml supports single-container multi-stage docker-file.yaml with auto-exposed ports and VNET', () => {
  const dfYaml = `
name: billing-worker
args:
  NODE_VERSION: "20"
stages:
  - name: builder
    from: node:\${NODE_VERSION}-alpine
    workdir: /build
    copy:
      - package*.json ./
      - . .
    run:
      - npm ci
      - npm run build
  - name: runtime
    from: node:\${NODE_VERSION}-alpine
    workdir: /app
    packages:
      - curl
      - postgresql-client
    copy:
      - fromStage: builder
        src: /build/dist
        dest: ./dist
    run:
      - mkdir -p /app/logs
    env:
      NODE_ENV: production
    user: node
    stopsignal: SIGTERM
    healthcheck:
      cmd: curl -fsS http://127.0.0.1:8080/health || exit 1
      interval: 20s
      retries: 3
    expose:
      - "8080/tcp"
    cmd: ["node", "dist/worker.js"]
networks:
  edge_net:
    driver: bridge
`;

  const res = transpileDockerfileYaml(dfYaml);
  assert.equal(res.ok, true);
  assert.equal(res.mode, 'dockerfile-yaml');
  assert.equal(res.stackName, 'billing-worker');
  assert.equal(res.services.length, 1);
  assert.equal(res.networks.length, 1);
  assert.equal(res.networks[0].name, 'edge_net');

  const svc = res.services[0];
  assert.equal(svc.originImage, 'node:20-alpine');
  assert.deepEqual(svc.buildStages, ['builder (node:20-alpine)', 'runtime (node:20-alpine)']);
  assert.ok(svc.pkgInstalls.includes('curl'));
  assert.ok(svc.pkgInstalls.includes('postgresql16-client'));
  assert.equal(svc.user, 'node');
  assert.equal(svc.stopSignal, 'TERM');
  assert.equal(svc.ports.length, 1);
  assert.equal(svc.ports[0].hostPort, 8080);
  assert.match(svc.rcScript, /sig_stop="TERM"/);
  assert.match(svc.rcScript, /extra_commands="healthcheck"/);
  assert.match(res.zfsProvisionScript, /COPY --from=builder/);
  assert.match(res.zfsProvisionScript, /mkdir -p \/app\/logs/);
  assert.match(res.combinedPfRules, /rdr pass on \$ext_if proto tcp to \(\$ext_if\) port 8080 ->/);
});

test('transpileDockerfileYaml supports multi-service stack with Dockerfile-in-YAML + isolated VNET bridges & peer DNS', () => {
  const stackYaml = `
name: commerce-stack
services:
  storefront-api:
    from: node:20-alpine
    workdir: /app
    packages:
      - curl
    copy:
      - src: ./dist
        dest: /app/dist
    run:
      - npm ci --omit=dev
    cmd: ["node", "dist/server.js"]
    ports:
      - "8085:8080/tcp"
    env:
      DATABASE_URL: postgres://commerce@commerce-db:5432/commerce
    networks:
      - public_edge
      - data_tier
    depends_on:
      - commerce-db

  commerce-db:
    from: postgres:16-alpine
    volumes:
      - pgdata:/var/lib/postgresql/data
    networks:
      - data_tier

networks:
  public_edge:
    driver: bridge
  data_tier:
    internal: true

volumes:
  pgdata:
`;

  const res = transpileDockerfileYaml(stackYaml);
  assert.equal(res.ok, true);
  assert.equal(res.mode, 'dockerfile-yaml');
  assert.equal(res.stackName, 'commerce-stack');
  assert.equal(res.services.length, 2);
  assert.equal(res.networks.length, 2);

  const api = res.services.find((s) => s.serviceName === 'storefront-api')!;
  const db = res.services.find((s) => s.serviceName === 'commerce-db')!;
  assert.ok(api && db);
  assert.equal(api.networks.length, 2);
  assert.ok(api.pkgInstalls.includes('curl'));
  assert.ok(api.pkgInstalls.includes('node20'));
  assert.match(api.jailConf, /commerce-db commerce-db\.commerce-stack\.internal/);
  assert.match(api.rcScript, /# REQUIRE: NETWORKING LOGIN commerce_db/);
  assert.match(res.zfsProvisionScript, /cp -R -- '\.\/dist'/);
  assert.match(res.zfsProvisionScript, /npm ci --omit=dev/);
  assert.match(res.combinedPfRules, /block out quick on bridge\d+ from .* to ! /);
  assert.match(res.combinedPfRules, /rdr pass on \$ext_if proto tcp to \(\$ext_if\) port 8085 -> .* port 8080/);
});

test('detectSourceMode identifies docker-file.yaml by filename and YAML structure', () => {
  assert.equal(detectSourceMode('services:\n  web:\n    image: nginx', 'docker-file.yaml'), 'dockerfile-yaml');
  assert.equal(detectSourceMode('name: app\nfrom: node:20-alpine\nrun:\n  - npm ci'), 'dockerfile-yaml');
  assert.equal(
    detectSourceMode('services:\n  api:\n    from: node:20-alpine\n    run:\n      - npm ci'),
    'dockerfile-yaml'
  );
  assert.equal(detectSourceMode('services:\n  web:\n    image: nginx'), 'compose');
  assert.equal(detectSourceMode('FROM alpine:3.19\nCMD ["sh"]'), 'dockerfile');
});


