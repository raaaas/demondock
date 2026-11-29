package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reGoIface  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.:-]{0,31}$`)
	reGoDomain = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	reGoPort   = regexp.MustCompile(`^(\d{1,5})(?:\s*->\s*(\d{1,5})|:(\d{1,5}))?$`)
)

func sanitizeSingleLineGo(input string, maxLen int) string {
	var b strings.Builder
	for _, r := range input {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxLen {
		return out[:maxLen]
	}
	return out
}

func isValidGoPfAddr(addr string) bool {
	s := strings.TrimSpace(addr)
	if s == "" {
		return false
	}
	if s == "any" || s == "$ext_if" || s == "($ext_if)" {
		return true
	}
	if strings.HasPrefix(s, "!") {
		s = strings.TrimSpace(s[1:])
	}
	if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
		return true
	}
	if ip, _, err := net.ParseCIDR(s); err == nil && ip.To4() != nil {
		return true
	}
	return false
}

func isValidGoPfPort(port string) bool {
	s := strings.TrimSpace(port)
	if s == "*" {
		return true
	}
	m := reGoPort.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	p1, err := strconv.Atoi(m[1])
	if err != nil || p1 < 1 || p1 > 65535 {
		return false
	}
	if m[2] != "" {
		p2, err := strconv.Atoi(m[2])
		return err == nil && p2 >= 1 && p2 <= 65535
	}
	if m[3] != "" {
		p2, err := strconv.Atoi(m[3])
		return err == nil && p2 >= p1 && p2 <= 65535
	}
	return true
}

type Store struct {
	mu           sync.RWMutex
	dataDir      string
	stateFile    string
	artifactsDir string
	state        BackendState
}

var DefaultPresets = []TranspilerPreset{
	{
		ID:              "node-alpine-dockerfile",
		Label:           "Dockerfile — Node.js API (Alpine)",
		Mode:            "dockerfile",
		SourcePath:      "repository/api/Dockerfile",
		DefaultJailName: "web-api-node",
		Content: `FROM alpine:3.19
LABEL maintainer="sre@datacenter.internal"
RUN apk add --no-cache nodejs npm postgresql-client
WORKDIR /app
COPY package*.json ./
EXPOSE 8080/tcp
CMD ["npm", "run", "start:prod"]`,
	},
	{
		ID:         "fullstack-compose-yaml",
		Label:      "docker-compose.yml — Segmented API + Postgres + Redis",
		Mode:       "compose",
		SourcePath: "stacks/fintech-core/docker-compose.yml",
		StackName:  "fintech-core",
		Content: `name: fintech-core
services:
  edge-api:
    image: node:20-alpine
    restart: always
    read_only: true
    ports:
      - "8443:8080/tcp"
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
    restart: unless-stopped
    volumes:
      - redis_aof:/data
    networks:
      - data_tier
networks:
  public_edge:
    driver: bridge
  data_tier:
    internal: true
volumes:
  pgdata:
  redis_aof:`,
	},
}

var DefaultCatalog = []CatalogApp{
	{
		ID:               "cat-postgres-zfs",
		Title:            "PostgreSQL 16 (ZFS 16k Tuned)",
		Category:         "Database",
		Description:      "Isolated PostgreSQL 16 VNET Jail with internal-only bridge, ZFS recordsize=16k dataset, and rc.d daemon(8) supervision.",
		Mode:             "compose",
		DefaultStackName: "postgres-prod",
		OriginTag:        "postgres:16-alpine",
		Source: `name: postgres-prod
services:
  postgres:
    image: postgres:16-alpine
    restart: always
    volumes:
      - pg16_data:/var/lib/postgresql/data
    networks:
      - pg_internal
networks:
  pg_internal:
    internal: true
volumes:
  pg16_data:`,
	},
	{
		ID:               "cat-fintech-stack",
		Title:            "Full-Stack Segmented App (API + Postgres + Redis)",
		Category:         "Web & Proxy",
		Description:      "Multi-tier Docker Compose stack translated into public_edge NAT bridge + data_tier internal-only PF-isolated bridge.",
		Mode:             "compose",
		DefaultStackName: "fintech-core",
		OriginTag:        "node:20 + pg16 + redis7",
		Source:           DefaultPresets[1].Content,
	},
}

func isoUTC() string {
	return time.Now().UTC().Format("2006-01-02 15:04:05") + " UTC"
}

func shortStamp() string {
	return time.Now().UTC().Format("15:04:05.00")
}

func NewStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		dataDir = os.Getenv("DATA_DIR")
	}
	if dataDir == "" {
		dataDir = "./data"
	}
	absDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	artDir := filepath.Join(absDir, "freebsd-artifacts")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		dataDir:      absDir,
		stateFile:    filepath.Join(absDir, "state.json"),
		artifactsDir: artDir,
	}
	s.loadOrSeed()
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return s, nil
}

func (s *Store) loadOrSeed() {
	if raw, err := os.ReadFile(s.stateFile); err == nil {
		var parsed BackendState
		if err := json.Unmarshal(raw, &parsed); err == nil && len(parsed.Bridges) > 0 {
			s.state = parsed
			return
		}
	}
	live := runtime.GOOS == "freebsd" && os.Getenv("FREEBSD_LIVE_EXEC") == "true"
	s.state = BackendState{
		ActiveEnvironmentID: "env-local-node01",
		Environments: []EnvironmentNode{
			{
				ID:             "env-local-node01",
				Name:           "bsd-prod-node01",
				Hostname:       "bsd-prod-node01.datacenter.internal",
				EndpointURL:    "unix:///var/run/bastille-agent.sock",
				FreeBSDRelease: "14.1-RELEASE-p2",
				Arch:           runtime.GOARCH,
				Zpool:          "zroot",
				CPUModel:       "AMD EPYC 7402P",
				Cores:          8,
				RAMTotalGB:     32,
				Status:         "Online",
				LiveExec:       live,
			},
		},
		Settings: HostSettings{
			Zpool:              "zroot",
			BaseRelease:        "14.1-RELEASE-base",
			LinuxulatorEnabled: true,
			DefaultPfPolicy:    "block-all-default",
			EnforceRctl:        true,
		},
		Bridges: []VnetBridge{
			{ID: "vnet-bridge0", Name: "default_vnet", BridgeIface: "bridge0", Subnet: "10.240.0.0/24", Gateway: "10.240.0.1", InternalOnly: false, Driver: "vnet-bridge", MTU: 1500},
			{ID: "vnet-bridge1", Name: "backend_isolated", BridgeIface: "bridge1", Subnet: "10.240.10.0/24", Gateway: "10.240.10.1", InternalOnly: true, Driver: "vnet-internal", MTU: 1500},
		},
		Datasets: []ZfsDataset{
			{Name: "zroot/jails/web-api-node", Mountpoint: "/zroot/jails/web-api-node", UsedGB: 1.42, QuotaGB: 20, Compression: "lz4", Recordsize: "128k", OwnerJail: "web-api-node"},
			{Name: "zroot/volumes/pgdata", Mountpoint: "/zroot/volumes/pgdata", UsedGB: 186.4, QuotaGB: 500, Compression: "lz4", Recordsize: "16k", OwnerJail: "pg-ledger-db"},
		},
		Templates: []BaseTemplate{
			{ID: "tpl-141-base", Name: "14.1-RELEASE-base", Release: "14.1-RELEASE-p2", Kind: "freebsd-release", SizeMB: 318, Packages: []string{"ca_root_nss", "pkg", "bash", "curl"}, CreatedAt: isoUTC()},
			{ID: "tpl-linuxulator-c7", Name: "linuxulator-c7", Release: "Linux 64-bit ABI", Kind: "linuxulator-abi", SizeMB: 542, Packages: []string{"linux_base-rl9"}, CreatedAt: isoUTC()},
		},
		PfRules: []PfRule{
			{ID: "pf-1", Order: 10, Action: "nat", Direction: "nat", Iface: "lagg0", Proto: "all", Src: "10.240.0.0/24", Dst: "any", Port: "*", Comment: "Outbound NAT for default_vnet", Enabled: true, Hits: 148291},
			{ID: "pf-2", Order: 15, Action: "block", Direction: "out", Iface: "bridge1", Proto: "all", Src: "10.240.10.0/24", Dst: "! 10.240.10.0/24", Port: "*", Comment: "Internal-only VNET isolation for backend_isolated", Enabled: true, Hits: 214},
		},
		Daemons: []HostDaemon{
			{ID: "nginx", Category: "web", Name: "nginx", Version: "1.26.1", Status: "active", Summary: "12 vhosts | HTTP/3", MetricLeft: "12 vhosts", MetricRight: "TLS 1.3", Actions: []string{"reload", "test"}},
			{ID: "postgresql", Category: "database", Name: "PostgreSQL", Version: "16.2", Status: "active", Summary: "ZFS 16k tuned", MetricLeft: "4 DBs", MetricRight: "142 conns", TuningNote: "ZFS recordsize=16k", Actions: []string{"reload"}},
		},
		Logs: []SyslogEntry{
			{ID: "log-init", Timestamp: shortStamp(), Level: "INFO", Category: "JAILS", Message: "daemondeckd (Go): FreeBSD VNET control plane initialized"},
		},
		Sessions: []TerminalSession{
			{ID: "sess-1", User: "root", Group: "wheel", TTY: "pts/0", FromIP: "10.0.4.12", Command: "daemondeckd -port 3000", Idle: "0s", Tone: "emerald"},
		},
		Jails:           []JailRecord{},
		Domains:         []ProxyDomain{},
		Stacks:          []ComposeStack{},
		Artifacts:       []ArtifactFileEntry{},
		LiveFreeBSDHost: live,
	}

	// Seed one initial Dockerfile jail so the dashboard starts populated
	s.DeployFromOCI("dockerfile", DefaultPresets[0].Content, "web-api-node", "dockerfile")
}

func (s *Store) persistLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dataDir, "state.json.tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, s.stateFile)
}

func (s *Store) safeResolveArtifact(rel string) (string, error) {
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("access denied: invalid artifact path")
	}
	cleaned := strings.TrimLeft(rel, "/")
	target := filepath.Clean(filepath.Join(s.artifactsDir, cleaned))
	prefix := s.artifactsDir + string(os.PathSeparator)
	if !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("access denied: path outside artifact directory")
	}
	if _, err := os.Lstat(target); err == nil {
		realRoot, err1 := filepath.EvalSymlinks(s.artifactsDir)
		realTarget, err2 := filepath.EvalSymlinks(target)
		if err1 != nil || err2 != nil || !strings.HasPrefix(realTarget, realRoot+string(os.PathSeparator)) {
			return "", fmt.Errorf("access denied: symlink escapes artifact directory")
		}
	}
	return target, nil
}

func (s *Store) safeWriteArtifactLocked(rel, content string) error {
	target, err := s.safeResolveArtifact(rel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, []byte(content), 0o644)
}

func (s *Store) ReadArtifact(rel string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	target, err := s.safeResolveArtifact(rel)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(target)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *Store) BuildMasterPfConfLocked() string {
	lines := []string{
		"# /etc/pf.conf — Generated by DaemonDeck Go Control Plane",
		`ext_if = "lagg0"`,
		"set skip on lo0",
		"scrub in all",
		"",
	}
	var translationLines []string
	var filterLines []string
	for _, r := range s.state.PfRules {
		if !r.Enabled {
			continue
		}
		switch r.Action {
		case "nat":
			translationLines = append(translationLines, fmt.Sprintf("nat on $ext_if from %s to %s -> ($ext_if) # %s", r.Src, r.Dst, r.Comment))
		case "rdr pass":
			parts := strings.Split(r.Port, "->")
			hp := strings.TrimSpace(parts[0])
			jp := hp
			if len(parts) > 1 {
				jp = strings.TrimSpace(parts[1])
			}
			iface := r.Iface
			if iface == "lagg0" {
				iface = "$ext_if"
			}
			translationLines = append(translationLines, fmt.Sprintf("rdr pass on %s proto %s to (%s) port %s -> %s port %s # %s", iface, r.Proto, iface, hp, r.Dst, jp, r.Comment))
		default:
			portPart := ""
			if r.Port != "" && r.Port != "*" {
				portPart = " port " + r.Port
			}
			filterLines = append(filterLines, fmt.Sprintf("%s %s quick on %s proto %s from %s to %s%s # %s", r.Action, r.Direction, r.Iface, r.Proto, r.Src, r.Dst, portPart, r.Comment))
		}
	}
	lines = append(lines, translationLines...)
	lines = append(lines, filterLines...)
	return strings.Join(lines, "\n") + "\n"
}

func (s *Store) BuildMasterBootstrapScriptLocked() string {
	lines := []string{
		"#!/bin/sh",
		"# DaemonDeck Go Backend — Complete FreeBSD Host Provisioning Bundle",
		"set -eu",
		"",
		"# 1. ZFS Datasets",
	}
	for _, d := range s.state.Datasets {
		lines = append(lines, fmt.Sprintf("zfs list %s >/dev/null 2>&1 || zfs create -p -o compression=%s -o recordsize=%s -o quota=%dG %s", d.Name, d.Compression, d.Recordsize, d.QuotaGB, d.Name))
	}
	lines = append(lines, "", "# 2. VNET Bridges")
	for _, b := range s.state.Bridges {
		lines = append(lines, fmt.Sprintf(`ifconfig %s >/dev/null 2>&1 || ifconfig %s create inet %s/24 mtu %d description "%s" up`, b.BridgeIface, b.BridgeIface, b.Gateway, b.MTU, b.Name))
	}
	lines = append(lines, "", "# 3. PF Firewall", "pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf", "", "# 4. Start VNET Jails & rc.d services")
	for _, j := range s.state.Jails {
		if j.State != "Running" {
			continue
		}
		safe := SanitizeJailID(j.Name)
		lines = append(lines, fmt.Sprintf("service jail onestart %s", safe))
		lines = append(lines, fmt.Sprintf(`sysrc -j %s %s_enable="YES"`, safe, j.RcServiceName))
		lines = append(lines, fmt.Sprintf("service -j %s %s start", safe, j.RcServiceName))
	}
	return strings.Join(lines, "\n") + "\n"
}

func (s *Store) materializeArtifactsLocked() {
	_ = os.RemoveAll(s.artifactsDir)
	_ = os.MkdirAll(s.artifactsDir, 0o755)
	files := []ArtifactFileEntry{}
	for _, j := range s.state.Jails {
		safe := SanitizeJailID(j.Name)
		jcPath := filepath.ToSlash(filepath.Join("etc/jail.conf.d", safe+".conf"))
		rcPath := filepath.ToSlash(filepath.Join("usr/local/etc/rc.d", j.RcServiceName))
		fsPath := filepath.ToSlash(filepath.Join("etc", "fstab."+safe))
		_ = s.safeWriteArtifactLocked(jcPath, j.JailConf+"\n")
		_ = s.safeWriteArtifactLocked(rcPath, j.RcScript+"\n")
		_ = s.safeWriteArtifactLocked(fsPath, j.FstabConf+"\n")
		files = append(files,
			ArtifactFileEntry{RelativePath: jcPath, SizeBytes: len(j.JailConf) + 1, Category: "jail.conf"},
			ArtifactFileEntry{RelativePath: rcPath, SizeBytes: len(j.RcScript) + 1, Category: "rc.d"},
			ArtifactFileEntry{RelativePath: fsPath, SizeBytes: len(j.FstabConf) + 1, Category: "fstab"},
		)
	}
	pf := s.BuildMasterPfConfLocked()
	_ = s.safeWriteArtifactLocked("etc/pf.conf", pf)
	files = append(files, ArtifactFileEntry{RelativePath: "etc/pf.conf", SizeBytes: len(pf), Category: "pf.conf"})

	boot := s.BuildMasterBootstrapScriptLocked()
	_ = s.safeWriteArtifactLocked("bootstrap_freebsd_host.sh", boot)
	files = append(files, ArtifactFileEntry{RelativePath: "bootstrap_freebsd_host.sh", SizeBytes: len(boot), Category: "bootstrap"})
	s.state.Artifacts = files
}

func (s *Store) tryNativeExec(binary string, args ...string) {
	if !s.state.LiveFreeBSDHost {
		return
	}
	cmd := exec.Command(binary, args...)
	_ = cmd.Run()
}

func (s *Store) addLogLocked(level, category, msg string) {
	entry := SyslogEntry{
		ID:        fmt.Sprintf("log-%d", time.Now().UnixNano()),
		Timestamp: shortStamp(),
		Level:     sanitizeSingleLineGo(level, 32),
		Category:  sanitizeSingleLineGo(category, 32),
		Message:   sanitizeSingleLineGo(msg, 500),
	}
	s.state.Logs = append([]SyslogEntry{entry}, s.state.Logs...)
	if len(s.state.Logs) > 250 {
		s.state.Logs = s.state.Logs[:250]
	}
}

func (s *Store) GetState() BackendState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state
}

func (s *Store) Transpile(mode, source, stackName string) TranspileResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	maxJID := 120
	for _, j := range s.state.Jails {
		if j.JID > maxJID {
			maxJID = j.JID
		}
	}
	opts := TranspileOptions{
		DefaultJailName:  stackName,
		StackName:        stackName,
		Zpool:            s.state.Settings.Zpool,
		BaseRelease:      s.state.Settings.BaseRelease,
		StartIPOctet:     40 + (len(s.state.Jails) % 180),
		StartBridgeIndex: len(s.state.Bridges) + 10,
		StartEpairIndex:  maxJID + 100,
	}
	if mode == "compose" {
		return TranspileComposeYAML(source, opts)
	}
	return TranspileDockerfile(source, opts)
}

func (s *Store) DeployFromOCI(mode, source, stackName, sourceType string) ([]JailRecord, *ComposeStack, []string) {
	res := s.Transpile(mode, source, stackName)
	if !res.OK || len(res.Services) == 0 {
		return nil, nil, res.Errors
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	maxJID := 115
	existing := map[string]bool{}
	for _, j := range s.state.Jails {
		if j.JID > maxJID {
			maxJID = j.JID
		}
		existing[j.Name] = true
	}
	nextOrder := 44
	for _, r := range s.state.PfRules {
		if r.Order >= nextOrder {
			nextOrder = r.Order + 2
		}
	}

	created := []JailRecord{}
	for idx, svc := range res.Services {
		jid := maxJID + (idx+1)*2
		name := svc.ServiceName
		if existing[name] {
			name = fmt.Sprintf("%s-%d", name, jid)
		}
		existing[name] = true
		ts := isoUTC()
		j := JailRecord{
			JID:           jid,
			Name:          name,
			Hostname:      name + ".datacenter.internal",
			State:         "Running",
			OriginImage:   svc.OriginImage,
			SourceType:    sourceType,
			CPUPct:        4.2 + float64(idx%4)*2.5,
			CPULimitPct:   svc.CPULimitPct,
			MemUsedMB:     min(svc.MemLimitMB, 320+idx*160),
			MemLimitMB:    svc.MemLimitMB,
			BaseTemplate:  svc.BaseTemplate,
			Linuxulator:   svc.Linuxulator && s.state.Settings.LinuxulatorEnabled,
			ReadOnlyRoot:  svc.ReadOnlyRoot,
			RestartPolicy: svc.RestartPolicy,
			User:          svc.User,
			Workdir:       svc.Workdir,
			Cmd:           svc.Cmd,
			Env:           svc.Env,
			Vnet:          svc.Networks,
			Volumes:       svc.Volumes,
			Ports:         svc.Ports,
			RcServiceName: svc.RcServiceName,
			RcScript:      svc.RcScript,
			JailConf:      svc.JailConf,
			FstabConf:     svc.FstabConf,
			PfRules:       svc.PfRules,
			ZfsDataset:    fmt.Sprintf("%s/jails/%s", s.state.Settings.Zpool, name),
			Snapshots: []ZfsSnapshot{
				{ID: fmt.Sprintf("snap-%d-init", jid), Name: fmt.Sprintf("%s/jails/%s@initial", s.state.Settings.Zpool, name), Dataset: fmt.Sprintf("%s/jails/%s", s.state.Settings.Zpool, name), CreatedAt: ts, SizeMB: 28},
			},
			Logs: []string{
				fmt.Sprintf("[%s] [daemondeckd-go] Provisioned VNET jail %s (JID #%d)", ts, name, jid),
				fmt.Sprintf("[%s] [rc.subr] Started /usr/local/etc/rc.d/%s", ts, svc.RcServiceName),
			},
			CreatedAt: ts,
		}
		if mode == "compose" {
			j.StackName = res.StackName
		}
		created = append(created, j)

		targetNet := selectPrimaryEgressNetwork(svc.Networks)
		for _, p := range svc.Ports {
			if targetNet == nil {
				continue
			}
			s.state.PfRules = append(s.state.PfRules, PfRule{
				ID:        fmt.Sprintf("pf-%d-%d-%s", jid, p.HostPort, p.Protocol),
				Order:     nextOrder,
				Action:    "rdr pass",
				Direction: "rdr",
				Iface:     "lagg0",
				Proto:     p.Protocol,
				Src:       "any",
				Dst:       targetNet.IP,
				Port:      fmt.Sprintf("%d -> %d", p.HostPort, p.JailPort),
				Comment:   fmt.Sprintf("%s (%s) port forward", name, svc.OriginImage),
				Enabled:   true,
			})
			nextOrder += 2
		}
	}

	bridgeSet := map[string]bool{}
	for _, b := range s.state.Bridges {
		bridgeSet[b.BridgeIface] = true
	}
	for _, b := range res.Networks {
		if !bridgeSet[b.BridgeIface] {
			s.state.Bridges = append(s.state.Bridges, b)
			bridgeSet[b.BridgeIface] = true
			if b.InternalOnly {
				s.state.PfRules = append(s.state.PfRules, PfRule{
					ID:        fmt.Sprintf("pf-int-%s", b.BridgeIface),
					Order:     nextOrder,
					Action:    "block",
					Direction: "out",
					Iface:     b.BridgeIface,
					Proto:     "all",
					Src:       b.Subnet,
					Dst:       "! " + b.Subnet,
					Port:      "*",
					Comment:   fmt.Sprintf("Internal-only VNET isolation for %s", b.Name),
					Enabled:   true,
				})
				nextOrder += 2
			}
		}
	}

	dsSet := map[string]bool{}
	for _, d := range s.state.Datasets {
		dsSet[d.Name] = true
	}
	for _, d := range res.Datasets {
		if !dsSet[d.Name] {
			s.state.Datasets = append(s.state.Datasets, d)
			dsSet[d.Name] = true
		}
	}

	s.state.Jails = append(created, s.state.Jails...)

	var createdStack *ComposeStack
	if mode == "compose" {
		netNames := []string{}
		for _, n := range res.Networks {
			netNames = append(netNames, n.Name)
		}
		jids := []int{}
		sNames := []string{}
		for _, j := range created {
			jids = append(jids, j.JID)
			sNames = append(sNames, j.Name)
		}
		st := ComposeStack{
			ID:           fmt.Sprintf("stack-%d", time.Now().UnixNano()),
			Name:         res.StackName,
			RawYaml:      source,
			Networks:     netNames,
			Volumes:      []string{},
			ServiceNames: sNames,
			JailJids:     jids,
			CreatedAt:    isoUTC(),
			Status:       "Active",
		}
		s.state.Stacks = append([]ComposeStack{st}, s.state.Stacks...)
		createdStack = &st
		s.addLogLocked("JAIL", "JAILS", fmt.Sprintf(`daemondeckd: deployed stack "%s" (%d jails)`, st.Name, len(created)))
	} else {
		s.addLogLocked("JAIL", "JAILS", fmt.Sprintf(`daemondeckd: spawned jail "%s" (JID %d)`, created[0].Name, created[0].JID))
	}

	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return created, createdStack, nil
}

func (s *Store) JailAction(jid int, action string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Jails {
		if s.state.Jails[i].JID != jid {
			continue
		}
		j := &s.state.Jails[i]
		switch action {
		case "remove":
			s.tryNativeExec("bastille", "destroy", "-f", j.Name)
			s.state.Jails = append(s.state.Jails[:i], s.state.Jails[i+1:]...)
			s.addLogLocked("PF BLOCK", "JAILS", fmt.Sprintf(`destroyed jail "%s" (JID %d)`, j.Name, jid))
		case "start", "resume":
			s.tryNativeExec("bastille", "start", j.Name)
			j.State = "Running"
			j.Logs = append(j.Logs, fmt.Sprintf("[%s] [rc.subr] started %s", isoUTC(), j.RcServiceName))
		case "stop", "kill":
			s.tryNativeExec("bastille", "stop", j.Name)
			j.State = "Stopped"
			j.CPUPct = 0
			j.MemUsedMB = 0
		case "pause":
			j.State = "Paused"
			j.CPUPct = 0
		case "restart", "recreate":
			s.tryNativeExec("bastille", "restart", j.Name)
			j.State = "Running"
			j.Logs = append(j.Logs, fmt.Sprintf("[%s] [rc.subr] restarted %s", isoUTC(), j.RcServiceName))
		default:
			return fmt.Errorf("unsupported action: %s", action)
		}
		s.materializeArtifactsLocked()
		_ = s.persistLocked()
		return nil
	}
	return fmt.Errorf("jail #%d not found", jid)
}

func (s *Store) BulkJailAction(jids []int, action string) int {
	affected := 0
	for _, jid := range jids {
		if err := s.JailAction(jid, action); err == nil {
			affected++
		}
	}
	return affected
}

func (s *Store) SnapshotJail(jid int) (*ZfsSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Jails {
		if s.state.Jails[i].JID == jid {
			j := &s.state.Jails[i]
			tag := time.Now().UTC().Format("20060102-150405")
			snap := ZfsSnapshot{
				ID:        fmt.Sprintf("snap-%d-%d", jid, time.Now().UnixNano()),
				Name:      fmt.Sprintf("%s@snap-%s", j.ZfsDataset, tag),
				Dataset:   j.ZfsDataset,
				CreatedAt: isoUTC(),
				SizeMB:    36,
			}
			s.tryNativeExec("zfs", "snapshot", snap.Name)
			j.Snapshots = append([]ZfsSnapshot{snap}, j.Snapshots...)
			s.addLogLocked("ZFS SCRUB", "DAEMONS", "zfs snapshot "+snap.Name)
			_ = s.persistLocked()
			return &snap, nil
		}
	}
	return nil, fmt.Errorf("jail #%d not found", jid)
}

func (s *Store) ExecCommand(jid *int, command string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cmd := strings.TrimSpace(command)
	if cmd == "clear" {
		return "", true
	}
	switch cmd {
	case "jls":
		var out []string
		out = append(out, "JID  IP Address      Hostname                           State")
		for _, j := range s.state.Jails {
			ip := "-"
			if len(j.Vnet) > 0 {
				ip = j.Vnet[0].IP
			}
			out = append(out, fmt.Sprintf("%-4d %-15s %-34s %s", j.JID, ip, j.Hostname, j.State))
		}
		return strings.Join(out, "\n"), false
	case "ifconfig":
		if jid != nil {
			for _, j := range s.state.Jails {
				if j.JID == *jid {
					var out []string
					for _, n := range j.Vnet {
						out = append(out, fmt.Sprintf("%s: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet %s netmask 0xffffff00 (%s)", n.EpairJail, n.IP, n.Bridge))
					}
					return strings.Join(out, "\n"), false
				}
			}
		}
		var out []string
		for _, b := range s.state.Bridges {
			out = append(out, fmt.Sprintf("%s: flags=8843<UP> mtu %d\n\tdescription: %s (internal=%v)\n\tinet %s/24", b.BridgeIface, b.MTU, b.Name, b.InternalOnly, b.Gateway))
		}
		return strings.Join(out, "\n"), false
	case "zfs list":
		var out []string
		out = append(out, "NAME                               USED   QUOTA  RECORDSIZE  MOUNTPOINT")
		for _, d := range s.state.Datasets {
			out = append(out, fmt.Sprintf("%-34s %-6.2fG %-6dG %-11s %s", d.Name, d.UsedGB, d.QuotaGB, d.Recordsize, d.Mountpoint))
		}
		return strings.Join(out, "\n"), false
	case "pfctl -sr":
		return s.BuildMasterPfConfLocked(), false
	case "uname -a":
		return fmt.Sprintf("FreeBSD bsd-prod-node01 14.1-RELEASE-p2 FreeBSD 14.1-RELEASE-p2 GENERIC %s (daemondeckd-go)", runtime.GOARCH), false
	default:
		return fmt.Sprintf("[daemondeckd-go] executed: %s (try: jls, ifconfig, zfs list, pfctl -sr, uname -a, clear)", cmd), false
	}
}

func (s *Store) UpdatePfRule(id string, patch PfRule) (*PfRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PfRules {
		if s.state.PfRules[i].ID == id {
			next := s.state.PfRules[i]
			if patch.Order > 0 {
				if patch.Order > 9999 {
					return nil, fmt.Errorf("pf rule order out of range")
				}
				next.Order = patch.Order
			}
			if patch.Action != "" {
				switch patch.Action {
				case "pass", "block", "rdr pass", "nat":
					next.Action = patch.Action
				default:
					return nil, fmt.Errorf("invalid PF action")
				}
			}
			if patch.Direction != "" {
				switch patch.Direction {
				case "in", "out", "rdr", "nat":
					next.Direction = patch.Direction
				default:
					return nil, fmt.Errorf("invalid PF direction")
				}
			}
			if patch.Iface != "" {
				if patch.Iface != "$ext_if" && !reGoIface.MatchString(patch.Iface) {
					return nil, fmt.Errorf("invalid PF interface")
				}
				next.Iface = patch.Iface
			}
			if patch.Proto != "" {
				switch patch.Proto {
				case "tcp", "udp", "icmp", "all", "any":
					next.Proto = patch.Proto
				default:
					return nil, fmt.Errorf("invalid PF protocol")
				}
			}
			if patch.Src != "" {
				if !isValidGoPfAddr(patch.Src) {
					return nil, fmt.Errorf("invalid PF source address")
				}
				next.Src = strings.TrimSpace(patch.Src)
			}
			if patch.Dst != "" {
				if !isValidGoPfAddr(patch.Dst) {
					return nil, fmt.Errorf("invalid PF destination address")
				}
				next.Dst = strings.TrimSpace(patch.Dst)
			}
			if patch.Port != "" {
				if !isValidGoPfPort(patch.Port) {
					return nil, fmt.Errorf("invalid PF port")
				}
				next.Port = strings.TrimSpace(patch.Port)
			}
			if strings.TrimSpace(patch.Comment) != "" {
				next.Comment = sanitizeSingleLineGo(patch.Comment, 160)
			}
			s.state.PfRules[i] = next
			s.addLogLocked("INFO", "PF LOG", fmt.Sprintf("pfctl: updated rule @%d (%s)", next.Order, next.Comment))
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			return &s.state.PfRules[i], nil
		}
	}
	return nil, fmt.Errorf("pf rule not found")
}

func (s *Store) AddDomain(dom ProxyDomain) (*ProxyDomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dom.Domain = strings.ToLower(strings.TrimSpace(dom.Domain))
	if !reGoDomain.MatchString(dom.Domain) || len(dom.Domain) > 253 || strings.Contains(dom.Domain, "..") {
		return nil, fmt.Errorf("valid domain name is required")
	}
	if dom.UpstreamPort < 1 || dom.UpstreamPort > 65535 {
		return nil, fmt.Errorf("upstreamPort must be 1..65535")
	}
	if ip := net.ParseIP(strings.TrimSpace(dom.UpstreamIP)); ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("valid IPv4 upstreamIp is required")
	}
	dom.ID = fmt.Sprintf("dom-%d", time.Now().UnixNano())
	dom.Enabled = true
	dom.CreatedAt = isoUTC()
	s.state.Domains = append([]ProxyDomain{dom}, s.state.Domains...)
	s.addLogLocked("INFO", "DAEMONS", fmt.Sprintf("nginx-pm: routed %s -> %s:%d", dom.Domain, dom.UpstreamIP, dom.UpstreamPort))
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &dom, nil
}

func (s *Store) DeleteDomain(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ProxyDomain, 0, len(s.state.Domains))
	for _, d := range s.state.Domains {
		if d.ID != id {
			out = append(out, d)
		}
	}
	s.state.Domains = out
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

