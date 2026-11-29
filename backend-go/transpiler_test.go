package main

import (
	"os"
	"strings"
	"testing"
)

func TestTranspileDockerfileAlpineHealthcheckAndStopSignal(t *testing.T) {
	df := `FROM nginx:1.25-alpine
WORKDIR /usr/share/nginx/html
EXPOSE 80
STOPSIGNAL SIGQUIT
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD wget -qO- http://127.0.0.1/ || exit 1
CMD ["nginx", "-g", "daemon off;"]`

	res := TranspileDockerfile(df, TranspileOptions{
		DefaultJailName: "edge-nginx",
		Zpool:           "zroot",
		StartIPOctet:    50,
		StartEpairIndex: 201,
	})
	if !res.OK {
		t.Fatalf("expected OK transpile, got errors: %v", res.Errors)
	}
	if len(res.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(res.Services))
	}
	svc := res.Services[0]
	if svc.Linuxulator {
		t.Fatalf("expected alpine image to run native FreeBSD, not Linuxulator")
	}
	if svc.StopSignal != "QUIT" {
		t.Fatalf("expected StopSignal QUIT, got %q", svc.StopSignal)
	}
	if svc.Healthcheck == nil || !strings.Contains(svc.Healthcheck.Cmd, "wget -qO-") {
		t.Fatalf("expected parsed healthcheck, got %+v", svc.Healthcheck)
	}
	if !strings.Contains(svc.RcScript, "/usr/sbin/daemon") {
		t.Fatalf("expected rc.d daemon(8) supervisor script")
	}
	if !strings.Contains(svc.RcScript, `sig_stop="QUIT"`) {
		t.Fatalf("expected sig_stop in rc.d script, got:\n%s", svc.RcScript)
	}
	if !strings.Contains(svc.RcScript, `extra_commands="healthcheck"`) {
		t.Fatalf("expected extra_commands=\"healthcheck\" in rc.d script, got:\n%s", svc.RcScript)
	}
	if !strings.Contains(svc.JailConf, `vnet = "new"`) {
		t.Fatalf("expected VNET jail.conf")
	}
	if !strings.Contains(res.CombinedPfRules, "port 80 -> 10.240.0.50 port 80") {
		t.Fatalf("expected PF rdr rule, got:\n%s", res.CombinedPfRules)
	}
}

func TestTranspileDockerfileDebianMultistagePlatformAndPortRanges(t *testing.T) {
	df := `ARG NODE_VERSION=20
FROM --platform=linux/amd64 node:${NODE_VERSION}-alpine AS builder
WORKDIR /build
RUN apk add --no-cache python3 make g++
COPY package*.json ./
RUN npm ci && npm run build

FROM --platform=linux/amd64 node:${NODE_VERSION}-slim AS runtime
ARG APP_PORT=8080
ENV DATABASE_URL=postgres://db:5432/app?sslmode=disable
ENV PORT=${APP_PORT}
WORKDIR /app
COPY --from=builder /build/dist ./dist
USER node
EXPOSE ${APP_PORT}/tcp 9000-9002/udp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=20s --timeout=5s --retries=3 CMD curl -fsS http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["node"]
CMD ["dist/server.js"]`

	res := TranspileDockerfile(df, TranspileOptions{
		DefaultJailName: "orders-api",
		Zpool:           "zroot",
		StartIPOctet:    60,
		StartEpairIndex: 210,
	})
	if !res.OK {
		t.Fatalf("expected OK transpile, got errors: %v", res.Errors)
	}
	svc := res.Services[0]
	if svc.OriginImage != "node:20-slim" {
		t.Fatalf("expected originImage node:20-slim, got %q", svc.OriginImage)
	}
	if !svc.Linuxulator || svc.BaseTemplate != "linuxulator-c7" {
		t.Fatalf("expected Linuxulator enabled for -slim Debian runtime, got linuxulator=%v tpl=%q", svc.Linuxulator, svc.BaseTemplate)
	}
	if len(svc.BuildStages) != 2 || svc.BuildStages[0] != "builder (node:20-alpine)" || svc.BuildStages[1] != "runtime (node:20-slim)" {
		t.Fatalf("unexpected buildStages: %#v", svc.BuildStages)
	}
	if svc.Env["PORT"] != "8080" || svc.Env["DATABASE_URL"] != "postgres://db:5432/app?sslmode=disable" {
		t.Fatalf("unexpected env map: %#v", svc.Env)
	}
	if _, leaked := svc.Env["NODE_VERSION"]; leaked {
		t.Fatalf("build ARG NODE_VERSION must not leak into runtime Env")
	}
	if len(svc.Ports) != 4 {
		t.Fatalf("expected 4 ports (8080/tcp + 9000-9002/udp), got %d: %+v", len(svc.Ports), svc.Ports)
	}
	for _, wantRule := range []string{
		"proto tcp to ($ext_if) port 8080 -> 10.240.0.60 port 8080",
		"proto udp to ($ext_if) port 9000 -> 10.240.0.60 port 9000",
		"proto udp to ($ext_if) port 9001 -> 10.240.0.60 port 9001",
		"proto udp to ($ext_if) port 9002 -> 10.240.0.60 port 9002",
	} {
		if !strings.Contains(res.CombinedPfRules, wantRule) {
			t.Fatalf("expected PF rule %q in CombinedPfRules:\n%s", wantRule, res.CombinedPfRules)
		}
	}
	if svc.Cmd != "node dist/server.js" {
		t.Fatalf("expected combined ENTRYPOINT + CMD 'node dist/server.js', got %q", svc.Cmd)
	}
	if !strings.Contains(svc.JailConf, "linprocfs") || !strings.Contains(svc.JailConf, `linux = "new"`) {
		t.Fatalf("expected Linuxulator directives in jail.conf:\n%s", svc.JailConf)
	}
	if !strings.Contains(svc.RcScript, `sig_stop="TERM"`) || !strings.Contains(svc.RcScript, `extra_commands="healthcheck"`) {
		t.Fatalf("expected sig_stop and healthcheck in rc.d script:\n%s", svc.RcScript)
	}
}

func TestTranspileComposeIsolationPeerHostsAndStorePersistence(t *testing.T) {
	compose := `name: fintech-core
services:
  edge-api:
    image: node:20-alpine
    restart: always
    depends_on:
      - postgres-db
    ports:
      - "8443:8080/tcp"
    volumes:
      - ./api.json:/app/config.json:ro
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
    volumes:
      - pgdata:/var/lib/postgresql/data
    networks:
      - data_tier
      - backup_tier
networks:
  public_edge:
    driver: bridge
  data_tier:
    internal: true
  backup_tier:
    driver: bridge
volumes:
  pgdata:`

	res := TranspileComposeYAML(compose, TranspileOptions{Zpool: "zroot"})
	if !res.OK {
		t.Fatalf("expected OK compose transpile, got errors: %v", res.Errors)
	}
	if len(res.Services) != 2 || len(res.Networks) != 3 {
		t.Fatalf("expected 2 services and 3 bridges, got %d services, %d networks", len(res.Services), len(res.Networks))
	}

	edge := res.Services[0]
	pg := res.Services[1]
	if !strings.Contains(edge.JailConf, "/etc/hosts") {
		t.Fatalf("expected /etc/hosts service discovery injection in edge-api jail.conf:\n%s", edge.JailConf)
	}
	if !strings.Contains(edge.JailConf, "postgres-db postgres-db.fintech-core.internal") {
		t.Fatalf("expected postgres-db peer discovery entry in edge-api jail.conf:\n%s", edge.JailConf)
	}
	if !strings.Contains(pg.JailConf, "edge-api edge-api.fintech-core.internal") {
		t.Fatalf("expected edge-api peer discovery entry in postgres-db jail.conf:\n%s", pg.JailConf)
	}
	if !strings.Contains(edge.RcScript, "# REQUIRE: NETWORKING LOGIN postgres_db") {
		t.Fatalf("expected rcorder REQUIRE dependency in edge-api rc.d script:\n%s", edge.RcScript)
	}

	// Verify strict pfctl(8) ordering: all nat/rdr lines precede all block/pass lines
	lastTranslation := -1
	firstFilter := -1
	for idx, rawLine := range strings.Split(res.CombinedPfRules, "\n") {
		l := strings.TrimSpace(rawLine)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "nat ") || strings.HasPrefix(l, "rdr ") {
			lastTranslation = idx
		}
		if (strings.HasPrefix(l, "block ") || strings.HasPrefix(l, "pass ")) && firstFilter == -1 {
			firstFilter = idx
		}
	}
	if lastTranslation == -1 || firstFilter == -1 || firstFilter <= lastTranslation {
		t.Fatalf("PF rules must place all nat/rdr before block/pass (lastTranslation=%d, firstFilter=%d):\n%s", lastTranslation, firstFilter, res.CombinedPfRules)
	}

	tmpDir, err := os.MkdirTemp("", "daemondeck-go-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	store, err := NewStore(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	jails, stack, errs := store.DeployFromOCI("compose", compose, "fintech-core", "compose")
	if len(errs) > 0 {
		t.Fatalf("deploy failed: %v", errs)
	}
	if len(jails) != 2 || stack == nil {
		t.Fatalf("expected 2 jails and stack, got %d", len(jails))
	}

	if _, err := store.ReadArtifact("../../etc/passwd"); err == nil {
		t.Fatalf("expected path traversal rejection")
	}
	pf, err := store.ReadArtifact("etc/pf.conf")
	if err != nil || !strings.Contains(pf, "Internal-only VNET isolation") {
		t.Fatalf("expected generated pf.conf on disk with internal-only rule, err=%v", err)
	}
}
