package main

import (
	"os"
	"strings"
	"testing"
)

func TestTranspileDockerfile(t *testing.T) {
	df := `FROM alpine:3.19
WORKDIR /app
EXPOSE 8080/tcp
VOLUME /var/lib/data
CMD ["npm", "run", "start:prod"]`

	res := TranspileDockerfile(df, TranspileOptions{
		DefaultJailName: "api-node",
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
	if !strings.Contains(svc.RcScript, "/usr/sbin/daemon") {
		t.Fatalf("expected rc.d daemon(8) supervisor script")
	}
	if !strings.Contains(svc.JailConf, `vnet = "new"`) {
		t.Fatalf("expected VNET jail.conf")
	}
	if !strings.Contains(res.CombinedPfRules, "port 8080 -> 10.240.0.50 port 8080") {
		t.Fatalf("expected PF rdr rule, got:\n%s", res.CombinedPfRules)
	}
}

func TestTranspileComposeIsolationAndStorePersistence(t *testing.T) {
	compose := `name: fintech-core
services:
  edge-api:
    image: node:20-alpine
    restart: always
    ports:
      - "8443:8080/tcp"
    volumes:
      - ./api.json:/app/config.json:ro
    networks:
      - public_edge
      - data_tier
  postgres-db:
    image: postgres:16-alpine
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
  pgdata:`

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
