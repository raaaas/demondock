package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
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

func isValidIPv4Go(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	return ip != nil && ip.To4() != nil
}

func isValidCIDRGo(raw string) bool {
	ip, _, err := net.ParseCIDR(strings.TrimSpace(raw))
	return err == nil && ip.To4() != nil
}

type DeployOptionsGo struct {
	BindMode         string
	BindAddress      string
	HostPort         int
	PortAuthEnabled  bool
	PortAuthUser     string
	PortAuthPassword string
}

type CreateJailRequestGo struct {
	Name          string `json:"name"`
	OriginImage   string `json:"originImage"`
	BaseTemplate  string `json:"baseTemplate"`
	Linuxulator   bool   `json:"linuxulator"`
	ReadOnlyRoot  bool   `json:"readOnlyRoot"`
	BridgeID      string `json:"bridgeId"`
	IP            string `json:"ip"`
	CPULimitPct   int    `json:"cpuLimitPct"`
	MemLimitMB    int    `json:"memLimitMb"`
	RestartPolicy string `json:"restartPolicy"`
	Cmd           string `json:"cmd"`
	Ports         string `json:"ports"`
	Volumes       string `json:"volumes"`
	EnvRaw        string `json:"envRaw"`
}

type Store struct {
	mu           sync.RWMutex
	dataDir      string
	stateFile    string
	auditFile    string
	artifactsDir string
	lastSync     time.Time
	state        BackendState
}

var DefaultPresets = []TranspilerPreset{
	{
		ID:              "node-alpine-dockerfile",
		Label:           "Dockerfile — Node.js API (Alpine)",
		Mode:            "dockerfile",
		Description:     "Single-service Node.js Dockerfile compiled to native FreeBSD VNET Jail, ZFS dataset, PF rdr, and rc.d daemon(8).",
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
		ID:          "fullstack-compose-yaml",
		Label:       "docker-compose.yml — Segmented API + Postgres + Redis",
		Mode:        "compose",
		Description: "Multi-tier Compose stack with public_edge NAT bridge and data_tier internal-only PF-isolated bridge.",
		SourcePath:  "stacks/fintech-core/docker-compose.yml",
		StackName:   "fintech-core",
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
	{
		ID:              "dockerfile-yaml-api",
		Label:           "docker-file.yaml — Declarative API Build",
		Mode:            "dockerfile-yaml",
		Description:     "Declarative YAML Dockerfile syntax compiled directly to FreeBSD Jail + ZFS + rc.d.",
		SourcePath:      "stacks/edge-yaml/docker-file.yaml",
		DefaultJailName: "edge-yaml-api",
		Content: `name: edge-yaml-api
from: node:20-alpine
workdir: /app
user: node
packages:
  - curl
  - ca-certificates
env:
  NODE_ENV: production
  PORT: "8080"
ports:
  - "8080:8080/tcp"
cmd: node dist/server.js`,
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
	{
		ID:               "cat-nginx-edge",
		Title:            "NGINX Edge Reverse Proxy",
		Category:         "Web & Proxy",
		Description:      "Hardened NGINX VNET jail with read-only rootfs and HTTP/HTTPS PF redirects.",
		Mode:             "dockerfile",
		DefaultStackName: "nginx-edge",
		OriginTag:        "nginx:1.26-alpine",
		Source: `FROM nginx:1.26-alpine
WORKDIR /usr/share/nginx/html
EXPOSE 80/tcp 443/tcp
CMD ["nginx", "-g", "daemon off;"]`,
	},
	{
		ID:               "cat-redis-cache",
		Title:            "Redis 7 Cache (ZFS 8k)",
		Category:         "Database",
		Description:      "High-throughput Redis 7 VNET Jail tuned for ZFS recordsize=8k.",
		Mode:             "compose",
		DefaultStackName: "redis-cache",
		OriginTag:        "redis:7-alpine",
		Source: `name: redis-cache
services:
  redis:
    image: redis:7-alpine
    restart: always
    volumes:
      - redis_data:/data
    networks:
      - cache_net
networks:
  cache_net:
    internal: true
volumes:
  redis_data:`,
	},
}

func isoUTC() string {
	return time.Now().UTC().Format("2006-01-02 15:04:05") + " UTC"
}

func shortStamp() string {
	return time.Now().UTC().Format("15:04:05.00")
}

func isFreeBsdLiveEnabled() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("FREEBSD_LIVE_EXEC")), "false") {
		return false
	}
	return runtime.GOOS == "freebsd" || strings.EqualFold(strings.TrimSpace(os.Getenv("FREEBSD_LIVE_EXEC")), "true")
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
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(absDir, 0o700)
	artDir := filepath.Join(absDir, "freebsd-artifacts")
	if err := os.MkdirAll(artDir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(artDir, 0o700)

	s := &Store{
		dataDir:      absDir,
		stateFile:    filepath.Join(absDir, "state.json"),
		auditFile:    filepath.Join(absDir, "audit.log"),
		artifactsDir: artDir,
	}
	s.loadOrSeed()
	s.state.LiveFreeBSDHost = isFreeBsdLiveEnabled()
	s.state.Settings = HydrateHostSettingsGo(s.state.Settings)
	if s.state.LiveFreeBSDHost {
		SyncLiveHostState(&s.state)
		s.lastSync = time.Now()
	}
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return s, nil
}

func (s *Store) IsLiveFreeBSDHost() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.LiveFreeBSDHost
}

func (s *Store) appendAuditLocked(action, details string) {
	line := fmt.Sprintf("[%s] %s | %s\n", isoUTC(), sanitizeSingleLineGo(action, 80), sanitizeSingleLineGo(details, 400))
	f, err := os.OpenFile(s.auditFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = f.WriteString(line)
		_ = f.Close()
		_ = os.Chmod(s.auditFile, 0o600)
	}
}

func (s *Store) loadOrSeed() {
	if raw, err := os.ReadFile(s.stateFile); err == nil {
		var parsed BackendState
		if err := json.Unmarshal(raw, &parsed); err == nil && (len(parsed.Bridges) > 0 || len(parsed.Environments) > 0) {
			s.state = parsed
			return
		}
	}
	live := isFreeBsdLiveEnabled()
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "bsd-prod-node01"
	}
	s.state = BackendState{
		ActiveEnvironmentID: "env-local-node01",
		Environments: []EnvironmentNode{
			{
				ID:             "env-local-node01",
				Name:           hostname,
				Hostname:       hostname,
				EndpointURL:    "unix:///var/run/daemondeck.sock",
				FreeBSDRelease: "14.1-RELEASE",
				Arch:           runtime.GOARCH,
				Zpool:          "zroot",
				CPUModel:       "FreeBSD Host CPU",
				Cores:          runtime.NumCPU(),
				RAMTotalGB:     16,
				Status:         "Online",
				LiveExec:       live,
			},
		},
		Settings: CreateDefaultHostSettingsGo(),
		Bridges: []VnetBridge{
			{ID: "vnet-bridge0", Name: "default_vnet", BridgeIface: "bridge0", Subnet: "10.240.0.0/24", Gateway: "10.240.0.1", InternalOnly: false, Driver: "vnet-bridge", MTU: 1500},
			{ID: "vnet-bridge1", Name: "backend_isolated", BridgeIface: "bridge1", Subnet: "10.240.10.0/24", Gateway: "10.240.10.1", InternalOnly: true, Driver: "vnet-internal", MTU: 1500},
		},
		Datasets: []ZfsDataset{},
		Templates: []BaseTemplate{
			{ID: "tpl-141-base", Name: "14.1-RELEASE-base", Release: "14.1-RELEASE", Kind: "freebsd-release", SizeMB: 318, Packages: []string{"ca_root_nss", "pkg", "bash", "curl"}, CreatedAt: isoUTC()},
			{ID: "tpl-linuxulator-c7", Name: "linuxulator-c7", Release: "Linux 64-bit ABI", Kind: "linuxulator-abi", SizeMB: 542, Packages: []string{"linux_base-rl9"}, CreatedAt: isoUTC()},
		},
		PfRules: []PfRule{
			{ID: "pf-1", Order: 10, Action: "nat", Direction: "nat", Iface: "lagg0", Proto: "all", Src: "10.240.0.0/24", Dst: "any", Port: "*", Comment: "Outbound NAT for default_vnet", Enabled: true, Hits: 0},
			{ID: "pf-2", Order: 15, Action: "block", Direction: "out", Iface: "bridge1", Proto: "all", Src: "10.240.10.0/24", Dst: "! 10.240.10.0/24", Port: "*", Comment: "Internal-only VNET isolation for backend_isolated", Enabled: true, Hits: 0},
		},
		Daemons: []HostDaemon{
			{ID: "nginx", Category: "web", Name: "nginx", Version: "1.26", Status: "inactive", Summary: "Reverse proxy / TLS edge", MetricLeft: "vhost proxy", MetricRight: "TLS 1.3", Actions: []string{"start", "reload", "restart", "test"}},
			{ID: "pf", Category: "security", Name: "PF Firewall", Version: "FreeBSD", Status: "active", Summary: "Packet Filter NAT & VNET isolation", MetricLeft: "pfctl", MetricRight: "NAT/RDR", Actions: []string{"reload", "test"}},
			{ID: "sshd", Category: "security", Name: "OpenSSH", Version: "OpenSSH", Status: "active", Summary: "SSH remote administration", MetricLeft: "port 22", MetricRight: "PubKey", Actions: []string{"reload", "restart"}},
			{ID: "postgresql", Category: "database", Name: "PostgreSQL", Version: "16", Status: "inactive", Summary: "ZFS 16k tuned RDBMS", MetricLeft: "5432/tcp", MetricRight: "ZFS 16k", TuningNote: "ZFS recordsize=16k", Actions: []string{"start", "reload", "restart"}},
			{ID: "redis", Category: "database", Name: "Redis", Version: "7", Status: "inactive", Summary: "In-memory cache & broker", MetricLeft: "6379/tcp", MetricRight: "ZFS 8k", Actions: []string{"start", "restart"}},
		},
		Logs: []SyslogEntry{
			{ID: "log-init", Timestamp: shortStamp(), Level: "INFO", Category: "JAILS", Message: "daemondeckd (Go): FreeBSD VNET control plane initialized"},
		},
		Sessions:        []TerminalSession{},
		Jails:           []JailRecord{},
		Domains:         []ProxyDomain{},
		Stacks:          []ComposeStack{},
		Artifacts:       []ArtifactFileEntry{},
		LiveFreeBSDHost: live,
	}

	// Only seed a sample jail when NOT running live on FreeBSD (on FreeBSD, SyncLiveHostState discovers real jails!)
	if !live {
		s.DeployFromOCI("dockerfile", DefaultPresets[0].Content, "web-api-node", "dockerfile", DeployOptionsGo{})
	}
}

func (s *Store) persistLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFileGo(s.stateFile, raw, 0o600)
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

func (s *Store) safeWriteArtifactToLocked(rootDir, rel, content string, mode os.FileMode) error {
	if strings.ContainsRune(rel, 0) {
		return fmt.Errorf("invalid artifact path")
	}
	cleaned := strings.TrimLeft(rel, "/")
	target := filepath.Clean(filepath.Join(rootDir, cleaned))
	if !strings.HasPrefix(target, rootDir+string(os.PathSeparator)) {
		return fmt.Errorf("artifact path escape rejected")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(target, []byte(content), mode); err != nil {
		return err
	}
	return os.Chmod(target, mode)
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
	sortedRules := append([]PfRule(nil), s.state.PfRules...)
	sort.SliceStable(sortedRules, func(i, j int) bool { return sortedRules[i].Order < sortedRules[j].Order })
	for _, r := range sortedRules {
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

func (s *Store) BuildDomainVhostLocked(d ProxyDomain) string {
	wsBlock := ""
	if d.Websockets {
		wsBlock = "\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";"
	}
	authBlock := ""
	if d.BasicAuthEnabled {
		authBlock = fmt.Sprintf("\n        auth_basic \"Restricted (%s)\";\n        auth_basic_user_file /usr/local/etc/nginx/.htpasswd-%s;", sanitizeSingleLineGo(d.Domain, 64), SanitizeJailID(d.Domain))
	}
	listenLine := "    listen 80;"
	if d.SSL {
		http2 := ""
		if d.HTTP2 {
			http2 = " http2"
		}
		listenLine = fmt.Sprintf(`    listen 443 ssl%s;
    ssl_certificate /usr/local/etc/ssl/acme/%s/fullchain.pem;
    ssl_certificate_key /usr/local/etc/ssl/acme/%s/key.pem;`, http2, d.Domain, d.Domain)
	}
	return fmt.Sprintf(`# DaemonDeck Proxy Vhost for %s -> %s:%d
server {
%s
    server_name %s;
    location / {%s%s
        proxy_pass http://%s:%d;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
`, d.Domain, d.UpstreamIP, d.UpstreamPort, listenLine, d.Domain, wsBlock, authBlock, d.UpstreamIP, d.UpstreamPort)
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
		lines = append(lines, fmt.Sprintf("zfs list %s >/dev/null 2>&1 || zfs create -p -o compression=%s -o recordsize=%s -o quota=%dG %s", shellSingleQuoteGo(d.Name), shellSingleQuoteGo(d.Compression), shellSingleQuoteGo(d.Recordsize), d.QuotaGB, shellSingleQuoteGo(d.Name)))
	}
	lines = append(lines, "", "# 2. VNET Bridges")
	for _, b := range s.state.Bridges {
		lines = append(lines, fmt.Sprintf(`ifconfig %s >/dev/null 2>&1 || ifconfig %s create inet %s/24 mtu %d description "%s" up`, b.BridgeIface, b.BridgeIface, b.Gateway, b.MTU, escapeShellDoubleQuote(b.Name)))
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
	stagingDir := fmt.Sprintf("%s.staging.%d", s.artifactsDir, time.Now().UnixNano())
	_ = os.MkdirAll(stagingDir, 0o700)
	_ = os.Chmod(stagingDir, 0o700)

	files := []ArtifactFileEntry{}
	addArt := func(rel, content, category string, mode os.FileMode) {
		if err := s.safeWriteArtifactToLocked(stagingDir, rel, content, mode); err == nil {
			files = append(files, ArtifactFileEntry{
				RelativePath: filepath.ToSlash(rel),
				SizeBytes:    len(content),
				Category:     category,
			})
		}
	}

	for _, j := range s.state.Jails {
		safe := SanitizeJailID(j.Name)
		if strings.TrimSpace(j.JailConf) != "" {
			addArt("etc/jail.conf.d/"+safe+".conf", j.JailConf+"\n", "jail.conf", 0o600)
		}
		if strings.TrimSpace(j.RcScript) != "" {
			addArt("usr/local/etc/rc.d/"+j.RcServiceName, j.RcScript+"\n", "rc.d", 0o700)
		}
		if envSecret := buildServiceEnvFileGo(j.Env); envSecret != "" {
			addArt("usr/local/etc/daemondeck/env/"+j.RcServiceName+".env", envSecret, "env", 0o600)
		}
		if strings.TrimSpace(j.FstabConf) != "" {
			addArt("etc/fstab."+safe, j.FstabConf+"\n", "fstab", 0o600)
		}
	}

	for _, d := range s.state.Domains {
		if !d.Enabled {
			continue
		}
		addArt("usr/local/etc/nginx/conf.d/"+SanitizeJailID(d.Domain)+".conf", s.BuildDomainVhostLocked(d), "proxy", 0o600)
	}

	addArt("etc/pf.conf", s.BuildMasterPfConfLocked(), "pf.conf", 0o600)
	addArt("bootstrap_freebsd_host.sh", s.BuildMasterBootstrapScriptLocked(), "bootstrap", 0o700)

	// Settings artifacts
	addArt("etc/newsyslog.conf.d/daemondeck.conf", GenerateNewsyslogConfGo(s.state.Settings.LogRotation), "settings", 0o600)
	pkgConf, apkConf := GeneratePkgReposConfGo(s.state.Settings.PkgRepos)
	addArt("usr/local/etc/pkg/repos/daemondeck.conf", pkgConf, "settings", 0o600)
	if strings.TrimSpace(apkConf) != "" {
		addArt("etc/apk/repositories.daemondeck", apkConf, "settings", 0o600)
	}
	addArt("usr/local/sbin/daemondeck-services-install.sh", GenerateServicesInstallScriptGo(s.state.Settings.ActiveProxyEngine, s.state.Settings.BsdServices), "settings", 0o700)
	addArt("usr/local/etc/daemondeck/backup-policy.conf", GenerateBackupPolicyConfGo(s.state.Settings.Backups, s.state.Settings.Zpool), "settings", 0o600)
	addArt("usr/local/sbin/daemondeck-acme-ssl.sh", GenerateAcmeScriptGo(s.state.Settings.SSL, s.state.Settings.ActiveProxyEngine), "ssl", 0o700)
	addArt("usr/local/etc/daemondeck/ssl-"+s.state.Settings.ActiveProxyEngine+".conf", GenerateEngineSslConfigGo(s.state.Settings.ActiveProxyEngine, s.state.Settings.SSL), "ssl", 0o600)
	addArt("usr/local/etc/daemondeck/docker-registry.conf", GenerateDockerConfigGo(s.state.Settings.Docker), "docker", 0o600)
	addArt("usr/local/sbin/daemondeck-autoscale-watchdog.sh", GenerateWatchdogScriptGo(s.state.Settings.Orchestration), "orchestration", 0o700)

	backupDir := fmt.Sprintf("%s.old.%d", s.artifactsDir, time.Now().UnixNano())
	_ = os.Rename(s.artifactsDir, backupDir)
	if err := os.Rename(stagingDir, s.artifactsDir); err != nil {
		_ = os.Rename(backupDir, s.artifactsDir)
		_ = os.RemoveAll(stagingDir)
	} else {
		_ = os.RemoveAll(backupDir)
		_ = os.Chmod(s.artifactsDir, 0o700)
	}
	s.state.Artifacts = files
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.LiveFreeBSDHost && time.Since(s.lastSync) >= 2*time.Second {
		SyncLiveHostState(&s.state)
		s.lastSync = time.Now()
	}
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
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
	switch mode {
	case "compose":
		return TranspileComposeYAML(source, opts)
	case "dockerfile-yaml":
		return TranspileDockerfileYAML(source, opts)
	default:
		return TranspileDockerfile(source, opts)
	}
}

func (s *Store) DeployFromOCI(mode, source, stackName, sourceType string, deployOpts DeployOptionsGo) ([]JailRecord, *ComposeStack, []string) {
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

	bindMode := deployOpts.BindMode
	if bindMode != "local" && bindMode != "vnet" && bindMode != "all" {
		bindMode = "all"
	}
	bindAddr := strings.TrimSpace(deployOpts.BindAddress)
	if bindMode == "local" && bindAddr == "" {
		bindAddr = "127.0.0.1"
	}

	created := []JailRecord{}
	for idx, svc := range res.Services {
		jid := maxJID + (idx+1)*2
		name := svc.ServiceName
		if existing[name] {
			name = fmt.Sprintf("%s-%d", name, jid)
		}
		existing[name] = true

		ports := append([]JailPortBinding(nil), svc.Ports...)
		if deployOpts.HostPort > 0 && deployOpts.HostPort <= 65535 && len(ports) > 0 && idx == 0 {
			ports[0].HostPort = deployOpts.HostPort
		}
		if bindMode == "local" {
			for pi := range ports {
				ports[pi].HostIP = "127.0.0.1"
			}
		} else if bindMode == "vnet" && isValidIPv4Go(bindAddr) {
			for pi := range ports {
				ports[pi].HostIP = bindAddr
			}
		}

		ts := isoUTC()
		j := JailRecord{
			JID:             jid,
			Name:            name,
			Hostname:        name + ".datacenter.internal",
			State:           "Running",
			OriginImage:     svc.OriginImage,
			SourceType:      sourceType,
			CPUPct:          0,
			CPULimitPct:     svc.CPULimitPct,
			MemUsedMB:       0,
			MemLimitMB:      svc.MemLimitMB,
			HddLimitGB:      20,
			HealthStatus:    "unknown",
			BaseTemplate:    svc.BaseTemplate,
			Linuxulator:     svc.Linuxulator && s.state.Settings.LinuxulatorEnabled,
			ReadOnlyRoot:    svc.ReadOnlyRoot,
			RestartPolicy:   svc.RestartPolicy,
			User:            svc.User,
			Workdir:         svc.Workdir,
			Cmd:             svc.Cmd,
			Env:             svc.Env,
			Vnet:            svc.Networks,
			Volumes:         svc.Volumes,
			Ports:           ports,
			BindMode:        bindMode,
			BindAddress:     bindAddr,
			PortAuthEnabled: deployOpts.PortAuthEnabled,
			PortAuthUser:    sanitizeSingleLineGo(deployOpts.PortAuthUser, 64),
			RcServiceName:   svc.RcServiceName,
			RcScript:        svc.RcScript,
			JailConf:        svc.JailConf,
			FstabConf:       svc.FstabConf,
			PfRules:         svc.PfRules,
			ZfsDataset:      fmt.Sprintf("%s/jails/%s", s.state.Settings.Zpool, name),
			Snapshots:       []ZfsSnapshot{},
			Logs: []string{
				fmt.Sprintf("[%s] [daemondeckd-go] Provisioned VNET jail %s (JID #%d)", ts, name, jid),
			},
			CreatedAt: ts,
		}
		if !s.state.LiveFreeBSDHost {
			j.CPUPct = 2.4 + float64(idx%4)*1.5
			j.MemUsedMB = min(svc.MemLimitMB, 192+idx*64)
			j.HealthStatus = "healthy"
			j.Snapshots = []ZfsSnapshot{
				{ID: fmt.Sprintf("snap-%d-init", jid), Name: fmt.Sprintf("%s/jails/%s@initial", s.state.Settings.Zpool, name), Dataset: j.ZfsDataset, CreatedAt: ts, SizeMB: 28},
			}
		}
		if mode == "compose" || (mode == "dockerfile-yaml" && len(res.Services) > 1) {
			j.StackName = res.StackName
		}

		targetNet := selectPrimaryEgressNetwork(svc.Networks)
		for _, p := range ports {
			if targetNet == nil {
				continue
			}
			iface := "lagg0"
			if p.HostIP == "127.0.0.1" {
				iface = "lo0"
			}
			s.state.PfRules = append(s.state.PfRules, PfRule{
				ID:        fmt.Sprintf("pf-%d-%d-%s", jid, p.HostPort, p.Protocol),
				Order:     nextOrder,
				Action:    "rdr pass",
				Direction: "rdr",
				Iface:     iface,
				Proto:     p.Protocol,
				Src:       "any",
				Dst:       targetNet.IP,
				Port:      fmt.Sprintf("%d -> %d", p.HostPort, p.JailPort),
				Comment:   fmt.Sprintf("%s (%s) port forward", name, svc.OriginImage),
				Enabled:   true,
			})
			nextOrder += 2
		}

		created = append(created, j)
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

	// On real FreeBSD host: actually provision ZFS datasets, VNET bridges, /etc/jail.conf.d, /etc/fstab, rc.d, 0600 env, PF, and start jail(8)!
	if s.state.LiveFreeBSDHost {
		masterPf := s.BuildMasterPfConfLocked()
		for i := range created {
			logs, err := ProvisionJailLiveGo(created[i], res.Networks, res.Datasets, masterPf)
			created[i].Logs = append(created[i].Logs, logs...)
			if err != nil {
				created[i].State = "Stopped"
				created[i].HealthStatus = "unhealthy"
				s.addLogLocked("WARN", "JAILS", fmt.Sprintf("live provision %s failed: %v", created[i].Name, err))
			} else {
				created[i].HealthStatus = "healthy"
			}
		}
	}

	s.state.Jails = append(created, s.state.Jails...)

	var createdStack *ComposeStack
	if mode == "compose" || (mode == "dockerfile-yaml" && len(res.Services) > 1) {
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
			SourceFormat: mode,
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

	if s.state.LiveFreeBSDHost {
		SyncLiveHostState(&s.state)
		s.lastSync = time.Now()
	}
	s.appendAuditLocked("DEPLOY_OCI", fmt.Sprintf("mode=%s stack=%s jails=%d", mode, res.StackName, len(created)))
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return created, createdStack, nil
}

func (s *Store) CreateCustomJail(req CreateJailRequestGo) (*JailRecord, error) {
	name := SanitizeHostname(req.Name)
	if name == "" {
		return nil, fmt.Errorf("jail name is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	maxJID := 115
	for _, j := range s.state.Jails {
		if j.JID > maxJID {
			maxJID = j.JID
		}
		if j.Name == name {
			return nil, fmt.Errorf("jail %q already exists", name)
		}
	}
	jid := maxJID + 2

	var bridge *VnetBridge
	for i := range s.state.Bridges {
		if s.state.Bridges[i].ID == req.BridgeID || s.state.Bridges[i].BridgeIface == req.BridgeID || s.state.Bridges[i].Name == req.BridgeID {
			bridge = &s.state.Bridges[i]
			break
		}
	}
	if bridge == nil && len(s.state.Bridges) > 0 {
		bridge = &s.state.Bridges[0]
	}
	if bridge == nil {
		return nil, fmt.Errorf("no VNET bridge available")
	}

	ip := strings.TrimSpace(req.IP)
	if !isValidIPv4Go(ip) {
		prefix := strings.Join(strings.Split(bridge.Subnet, ".")[:3], ".")
		ip = fmt.Sprintf("%s.%d", prefix, 20+(len(s.state.Jails)%200))
	}
	cpuLimit := req.CPULimitPct
	if cpuLimit < 10 {
		cpuLimit = 100
	}
	memLimit := req.MemLimitMB
	if memLimit < 128 {
		memLimit = 1024
	}
	origin := strings.TrimSpace(req.OriginImage)
	if origin == "" {
		origin = "freebsd:14.1"
	}
	baseTpl := strings.TrimSpace(req.BaseTemplate)
	if baseTpl == "" {
		baseTpl = s.state.Settings.BaseRelease
	}
	restart := strings.TrimSpace(req.RestartPolicy)
	if restart == "" {
		restart = "unless-stopped"
	}
	cmdStr := strings.TrimSpace(req.Cmd)
	if cmdStr == "" {
		cmdStr = "/bin/sh /etc/rc"
	}

	jailID := SanitizeJailID(name)
	epIdx := jid + 120
	netAtt := JailNetworkAttachment{
		NetworkName:  bridge.Name,
		Bridge:       bridge.BridgeIface,
		EpairHost:    fmt.Sprintf("epair%da", epIdx),
		EpairJail:    fmt.Sprintf("epair%db", epIdx),
		IP:           ip,
		Subnet:       bridge.Subnet,
		Gateway:      bridge.Gateway,
		InternalOnly: bridge.InternalOnly,
	}

	ports := []JailPortBinding{}
	for _, tok := range strings.FieldsFunc(req.Ports, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
		ports = append(ports, parsePortSpecs(tok)...)
	}
	vols := []JailVolumeMount{}
	for _, tok := range strings.Split(req.Volumes, "\n") {
		if v := parseVolumeSpec(tok, s.state.Settings.Zpool, jailID, origin); v != nil {
			vols = append(vols, *v)
		}
	}
	envMap := map[string]string{}
	for _, line := range strings.Split(req.EnvRaw, "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.Index(line, "="); idx > 0 {
			k := strings.TrimSpace(line[:idx])
			if reEnvKey.MatchString(k) {
				envMap[k] = strings.TrimSpace(line[idx+1:])
			}
		}
	}

	spec := TranspiledServiceSpec{
		ServiceName:   name,
		JailName:      jailID,
		Hostname:      name + ".datacenter.internal",
		OriginImage:   origin,
		BaseTemplate:  baseTpl,
		Linuxulator:   req.Linuxulator,
		ReadOnlyRoot:  req.ReadOnlyRoot,
		RestartPolicy: restart,
		User:          "root",
		Workdir:       "/app",
		Cmd:           cmdStr,
		Env:           envMap,
		CPULimitPct:   cpuLimit,
		MemLimitMB:    memLimit,
		Networks:      []JailNetworkAttachment{netAtt},
		Volumes:       vols,
		Ports:         ports,
		ZfsDataset:    fmt.Sprintf("%s/jails/%s", s.state.Settings.Zpool, name),
		RcServiceName: jailID + "_svc",
	}
	spec.RcScript = buildRcScript(spec)
	spec.JailConf = buildJailConf(spec, s.state.Settings.Zpool)
	spec.FstabConf = buildFstabConf(spec, s.state.Settings.Zpool)

	ts := isoUTC()
	j := JailRecord{
		JID:           jid,
		Name:          name,
		Hostname:      spec.Hostname,
		State:         "Running",
		OriginImage:   origin,
		SourceType:    "manual",
		CPUPct:        0,
		CPULimitPct:   cpuLimit,
		MemUsedMB:     0,
		MemLimitMB:    memLimit,
		HddLimitGB:    20,
		HealthStatus:  "healthy",
		BaseTemplate:  baseTpl,
		Linuxulator:   req.Linuxulator,
		ReadOnlyRoot:  req.ReadOnlyRoot,
		RestartPolicy: restart,
		User:          "root",
		Workdir:       "/app",
		Cmd:           cmdStr,
		Env:           envMap,
		Vnet:          []JailNetworkAttachment{netAtt},
		Volumes:       vols,
		Ports:         ports,
		RcServiceName: spec.RcServiceName,
		RcScript:      spec.RcScript,
		JailConf:      spec.JailConf,
		FstabConf:     spec.FstabConf,
		PfRules:       []string{},
		ZfsDataset:    spec.ZfsDataset,
		Snapshots:     []ZfsSnapshot{},
		Logs:          []string{fmt.Sprintf("[%s] [daemondeckd-go] Created custom jail %s", ts, name)},
		CreatedAt:     ts,
	}

	ds := ZfsDataset{
		Name:        spec.ZfsDataset,
		Mountpoint:  "/" + spec.ZfsDataset,
		UsedGB:      0.1,
		QuotaGB:     20,
		Compression: "lz4",
		Recordsize:  "128k",
		OwnerJail:   name,
	}
	s.state.Datasets = append(s.state.Datasets, ds)

	if s.state.LiveFreeBSDHost {
		logs, err := ProvisionJailLiveGo(j, []VnetBridge{*bridge}, []ZfsDataset{ds}, s.BuildMasterPfConfLocked())
		j.Logs = append(j.Logs, logs...)
		if err != nil {
			j.State = "Stopped"
			j.HealthStatus = "unhealthy"
		}
	}

	s.state.Jails = append([]JailRecord{j}, s.state.Jails...)
	s.addLogLocked("JAIL", "JAILS", fmt.Sprintf("created custom jail %s (JID %d, IP %s)", j.Name, j.JID, ip))
	s.appendAuditLocked("CREATE_JAIL", j.Name)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &j, nil
}

func (s *Store) DuplicateJail(jid int) (*JailRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var orig *JailRecord
	maxJID := 115
	for i := range s.state.Jails {
		if s.state.Jails[i].JID > maxJID {
			maxJID = s.state.Jails[i].JID
		}
		if s.state.Jails[i].JID == jid {
			orig = &s.state.Jails[i]
		}
	}
	if orig == nil {
		return nil, fmt.Errorf("jail #%d not found", jid)
	}
	newJID := maxJID + 2
	dupName := fmt.Sprintf("%s-replica-%d", orig.Name, newJID)
	dup := *orig
	dup.JID = newJID
	dup.Name = dupName
	dup.Hostname = dupName + ".datacenter.internal"
	dup.ReplicaOf = orig.Name
	dup.ZfsDataset = fmt.Sprintf("%s/jails/%s", s.state.Settings.Zpool, dupName)
	dup.RcServiceName = SanitizeJailID(dupName) + "_svc"
	dup.CreatedAt = isoUTC()
	dup.Logs = []string{fmt.Sprintf("[%s] Cloned from jail %s (JID #%d)", dup.CreatedAt, orig.Name, orig.JID)}
	if len(orig.Vnet) > 0 {
		vnetCopy := make([]JailNetworkAttachment, len(orig.Vnet))
		for i, n := range orig.Vnet {
			n.EpairHost = fmt.Sprintf("epair%da", newJID+100+i)
			n.EpairJail = fmt.Sprintf("epair%db", newJID+100+i)
			prefix := strings.Join(strings.Split(n.Subnet, ".")[:3], ".")
			n.IP = fmt.Sprintf("%s.%d", prefix, 40+(newJID%190))
			vnetCopy[i] = n
		}
		dup.Vnet = vnetCopy
	}
	s.state.Jails = append([]JailRecord{dup}, s.state.Jails...)
	s.addLogLocked("JAIL", "JAILS", fmt.Sprintf("duplicated jail %s -> %s (JID %d)", orig.Name, dup.Name, dup.JID))
	s.appendAuditLocked("DUPLICATE_JAIL", dup.Name)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &dup, nil
}

func (s *Store) JailAction(jid int, action string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Jails {
		if s.state.Jails[i].JID != jid {
			continue
		}
		j := &s.state.Jails[i]
		if s.state.LiveFreeBSDHost {
			res := JailActionLiveGo(*j, action)
			out := combinedLiveOut(res)
			if out != "" {
				j.Logs = append(j.Logs, fmt.Sprintf("[%s] [live %s] %s", isoUTC(), action, sanitizeSingleLineGo(out, 240)))
			}
			if !res.OK {
				s.addLogLocked("WARN", "JAILS", fmt.Sprintf("jail %s action %s failed: %s", j.Name, action, sanitizeSingleLineGo(out, 180)))
				_ = s.persistLocked()
				return fmt.Errorf("live jail %s failed: %s", action, sanitizeSingleLineGo(out, 220))
			}
		}

		switch action {
		case "remove":
			s.state.Jails = append(s.state.Jails[:i], s.state.Jails[i+1:]...)
			s.addLogLocked("PF BLOCK", "JAILS", fmt.Sprintf(`destroyed jail "%s" (JID %d)`, j.Name, jid))
		case "start", "resume":
			j.State = "Running"
			j.HealthStatus = "healthy"
			j.Logs = append(j.Logs, fmt.Sprintf("[%s] [rc.subr] started %s", isoUTC(), j.RcServiceName))
		case "stop", "kill":
			j.State = "Stopped"
			j.CPUPct = 0
			j.MemUsedMB = 0
		case "pause":
			j.State = "Paused"
			j.CPUPct = 0
		case "restart", "recreate":
			j.State = "Running"
			j.HealthStatus = "healthy"
			j.Logs = append(j.Logs, fmt.Sprintf("[%s] [rc.subr] restarted %s", isoUTC(), j.RcServiceName))
		default:
			return fmt.Errorf("unsupported action: %s", action)
		}
		if s.state.LiveFreeBSDHost {
			SyncLiveHostState(&s.state)
			s.lastSync = time.Now()
		}
		s.appendAuditLocked("JAIL_ACTION", fmt.Sprintf("jid=%d action=%s", jid, action))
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
			snapName := fmt.Sprintf("%s@snap-%s", j.ZfsDataset, tag)
			if s.state.LiveFreeBSDHost {
				res := SnapshotZfsLiveGo(snapName)
				if !res.OK {
					return nil, fmt.Errorf("zfs snapshot failed: %s", combinedLiveOut(res))
				}
			}
			snap := ZfsSnapshot{
				ID:        fmt.Sprintf("snap-%d-%d", jid, time.Now().UnixNano()),
				Name:      snapName,
				Dataset:   j.ZfsDataset,
				CreatedAt: isoUTC(),
				SizeMB:    0,
			}
			j.Snapshots = append([]ZfsSnapshot{snap}, j.Snapshots...)
			s.addLogLocked("ZFS SCRUB", "DAEMONS", "zfs snapshot "+snap.Name)
			s.appendAuditLocked("ZFS_SNAPSHOT", snap.Name)
			_ = s.persistLocked()
			return &snap, nil
		}
	}
	return nil, fmt.Errorf("jail #%d not found", jid)
}

func (s *Store) RollbackJailSnapshot(jid int, snapshotName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Jails {
		if s.state.Jails[i].JID != jid {
			continue
		}
		j := &s.state.Jails[i]
		found := false
		for _, sn := range j.Snapshots {
			if sn.Name == snapshotName {
				found = true
				break
			}
		}
		if !found && !strings.HasPrefix(snapshotName, j.ZfsDataset+"@") {
			return fmt.Errorf("snapshot %q not found for jail %s", snapshotName, j.Name)
		}
		if s.state.LiveFreeBSDHost {
			res := RollbackZfsLiveGo(snapshotName)
			if !res.OK {
				return fmt.Errorf("zfs rollback failed: %s", combinedLiveOut(res))
			}
		}
		j.Logs = append(j.Logs, fmt.Sprintf("[%s] [zfs] rolled back to %s", isoUTC(), snapshotName))
		s.addLogLocked("ZFS SCRUB", "JAILS", "zfs rollback -r "+snapshotName)
		s.appendAuditLocked("ZFS_ROLLBACK", snapshotName)
		_ = s.persistLocked()
		return nil
	}
	return fmt.Errorf("jail #%d not found", jid)
}

func (s *Store) ExecCommand(jid *int, command string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := strings.TrimSpace(command)
	if cmd == "clear" {
		return "", true
	}
	jailName := ""
	if jid != nil {
		for _, j := range s.state.Jails {
			if j.JID == *jid {
				jailName = j.Name
				break
			}
		}
		if jailName == "" {
			return fmt.Sprintf("error: jail #%d not found", *jid), false
		}
	}
	s.appendAuditLocked("EXEC_SHELL", fmt.Sprintf("jail=%s cmd=%s", jailName, sanitizeSingleLineGo(cmd, 200)))

	if s.state.LiveFreeBSDHost {
		out, clr := ExecLiveCommandGo(jailName, cmd)
		return out, clr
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
		return fmt.Sprintf("FreeBSD %s 14.1-RELEASE GENERIC %s (daemondeckd-go; non-FreeBSD preview mode)", s.state.Environments[0].Hostname, runtime.GOARCH), false
	default:
		return fmt.Sprintf("[preview mode — set FREEBSD_LIVE_EXEC=true on FreeBSD for real jexec/sh] command: %s", cmd), false
	}
}

// ==================== STACKS & CATALOG ====================

func (s *Store) UpdateStack(id, rawYaml string) (*ComposeStack, error) {
	s.mu.Lock()
	var target *ComposeStack
	for i := range s.state.Stacks {
		if s.state.Stacks[i].ID == id {
			target = &s.state.Stacks[i]
			break
		}
	}
	if target == nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("stack %q not found", id)
	}
	mode := target.SourceFormat
	if mode == "" {
		mode = DetectSourceModeGo(rawYaml)
	}
	stackName := target.Name
	s.mu.Unlock()

	res := s.Transpile(mode, rawYaml, stackName)
	if !res.OK {
		return nil, fmt.Errorf("%s", strings.Join(res.Errors, "; "))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Stacks {
		if s.state.Stacks[i].ID == id {
			s.state.Stacks[i].RawYaml = rawYaml
			s.state.Stacks[i].SourceFormat = mode
			s.addLogLocked("INFO", "JAILS", fmt.Sprintf("updated stack %s YAML", s.state.Stacks[i].Name))
			s.appendAuditLocked("UPDATE_STACK", s.state.Stacks[i].Name)
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			cp := s.state.Stacks[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("stack %q not found", id)
}

func (s *Store) StackAction(id, action string) error {
	s.mu.Lock()
	var jids []int
	stackIdx := -1
	for i := range s.state.Stacks {
		if s.state.Stacks[i].ID == id {
			stackIdx = i
			jids = append([]int(nil), s.state.Stacks[i].JailJids...)
			break
		}
	}
	if stackIdx == -1 {
		s.mu.Unlock()
		return fmt.Errorf("stack %q not found", id)
	}
	s.mu.Unlock()

	for _, jid := range jids {
		_ = s.JailAction(jid, action)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Stacks {
		if s.state.Stacks[i].ID == id {
			if action == "stop" {
				s.state.Stacks[i].Status = "Stopped"
			} else {
				s.state.Stacks[i].Status = "Active"
			}
			_ = s.persistLocked()
			break
		}
	}
	return nil
}

func (s *Store) DeleteStack(id string) error {
	s.mu.Lock()
	var jids []int
	found := false
	for i := range s.state.Stacks {
		if s.state.Stacks[i].ID == id {
			jids = append([]int(nil), s.state.Stacks[i].JailJids...)
			s.state.Stacks = append(s.state.Stacks[:i], s.state.Stacks[i+1:]...)
			found = true
			break
		}
	}
	s.mu.Unlock()
	if !found {
		return fmt.Errorf("stack %q not found", id)
	}
	for _, jid := range jids {
		_ = s.JailAction(jid, "remove")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return nil
}

func (s *Store) DeployCatalog(id, stackName string) ([]JailRecord, *ComposeStack, []string) {
	for _, item := range DefaultCatalog {
		if item.ID == id {
			name := strings.TrimSpace(stackName)
			if name == "" {
				name = item.DefaultStackName
			}
			return s.DeployFromOCI(item.Mode, item.Source, name, "catalog", DeployOptionsGo{})
		}
	}
	return nil, nil, []string{fmt.Sprintf("catalog item %q not found", id)}
}

// ==================== NETWORKS, VOLUMES, TEMPLATES ====================

func (s *Store) CreateNetwork(name, subnet string, internalOnly bool, mtu int) (*VnetBridge, error) {
	cleanName := SanitizeHostname(name)
	if cleanName == "" || !isValidCIDRGo(subnet) {
		return nil, fmt.Errorf("valid network name and IPv4 CIDR subnet are required")
	}
	if mtu < 576 || mtu > 9000 {
		mtu = 1500
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nextIdx := len(s.state.Bridges)
	for {
		iface := fmt.Sprintf("bridge%d", nextIdx)
		used := false
		for _, b := range s.state.Bridges {
			if b.BridgeIface == iface {
				used = true
				break
			}
		}
		if !used {
			break
		}
		nextIdx++
	}
	ip, _, _ := net.ParseCIDR(strings.TrimSpace(subnet))
	ip4 := ip.To4()
	gw := fmt.Sprintf("%d.%d.%d.1", ip4[0], ip4[1], ip4[2])
	driver := "vnet-bridge"
	if internalOnly {
		driver = "vnet-internal"
	}
	br := VnetBridge{
		ID:           fmt.Sprintf("vnet-bridge%d", nextIdx),
		Name:         cleanName,
		BridgeIface:  fmt.Sprintf("bridge%d", nextIdx),
		Subnet:       strings.TrimSpace(subnet),
		Gateway:      gw,
		InternalOnly: internalOnly,
		Driver:       driver,
		MTU:          mtu,
	}
	if s.state.LiveFreeBSDHost {
		res := CreateBridgeLiveGo(br)
		if !res.OK {
			return nil, fmt.Errorf("live bridge creation failed: %s", combinedLiveOut(res))
		}
	}
	s.state.Bridges = append(s.state.Bridges, br)
	if internalOnly {
		s.state.PfRules = append(s.state.PfRules, PfRule{
			ID:        fmt.Sprintf("pf-int-%s", br.BridgeIface),
			Order:     50 + len(s.state.PfRules)*2,
			Action:    "block",
			Direction: "out",
			Iface:     br.BridgeIface,
			Proto:     "all",
			Src:       br.Subnet,
			Dst:       "! " + br.Subnet,
			Port:      "*",
			Comment:   fmt.Sprintf("Internal-only VNET isolation for %s", br.Name),
			Enabled:   true,
		})
		if s.state.LiveFreeBSDHost {
			_ = ApplyPfConfLiveGo(s.BuildMasterPfConfLocked())
		}
	}
	s.addLogLocked("INFO", "NETWORK", fmt.Sprintf("created bridge %s (%s, %s)", br.BridgeIface, br.Name, br.Subnet))
	s.appendAuditLocked("CREATE_NETWORK", br.BridgeIface)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &br, nil
}

func (s *Store) DeleteNetwork(bridgeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.state.Bridges {
		if b.ID == bridgeID || b.BridgeIface == bridgeID {
			if s.state.LiveFreeBSDHost {
				res := DeleteBridgeLiveGo(b.BridgeIface)
				if !res.OK {
					return fmt.Errorf("ifconfig destroy failed: %s", combinedLiveOut(res))
				}
			}
			s.state.Bridges = append(s.state.Bridges[:i], s.state.Bridges[i+1:]...)
			s.addLogLocked("INFO", "NETWORK", "destroyed bridge "+b.BridgeIface)
			s.appendAuditLocked("DELETE_NETWORK", b.BridgeIface)
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("bridge %q not found", bridgeID)
}

func (s *Store) AttachJailToNetwork(bridgeID string, jid int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var br *VnetBridge
	for i := range s.state.Bridges {
		if s.state.Bridges[i].ID == bridgeID || s.state.Bridges[i].BridgeIface == bridgeID {
			br = &s.state.Bridges[i]
			break
		}
	}
	if br == nil {
		return fmt.Errorf("bridge %q not found", bridgeID)
	}
	for i := range s.state.Jails {
		if s.state.Jails[i].JID != jid {
			continue
		}
		j := &s.state.Jails[i]
		for _, att := range j.Vnet {
			if att.Bridge == br.BridgeIface {
				return nil
			}
		}
		prefix := strings.Join(strings.Split(br.Subnet, ".")[:3], ".")
		epIdx := j.JID + 150 + len(j.Vnet)
		j.Vnet = append(j.Vnet, JailNetworkAttachment{
			NetworkName:  br.Name,
			Bridge:       br.BridgeIface,
			EpairHost:    fmt.Sprintf("epair%da", epIdx),
			EpairJail:    fmt.Sprintf("epair%db", epIdx),
			IP:           fmt.Sprintf("%s.%d", prefix, 50+(j.JID%180)),
			Subnet:       br.Subnet,
			Gateway:      br.Gateway,
			InternalOnly: br.InternalOnly,
		})
		s.addLogLocked("INFO", "NETWORK", fmt.Sprintf("attached jail %s to %s", j.Name, br.BridgeIface))
		s.materializeArtifactsLocked()
		_ = s.persistLocked()
		return nil
	}
	return fmt.Errorf("jail #%d not found", jid)
}

func (s *Store) DetachJailFromNetwork(bridgeID string, jid int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	iface := bridgeID
	for _, b := range s.state.Bridges {
		if b.ID == bridgeID {
			iface = b.BridgeIface
			break
		}
	}
	for i := range s.state.Jails {
		if s.state.Jails[i].JID != jid {
			continue
		}
		out := []JailNetworkAttachment{}
		for _, att := range s.state.Jails[i].Vnet {
			if att.Bridge != iface && att.NetworkName != bridgeID {
				out = append(out, att)
			}
		}
		s.state.Jails[i].Vnet = out
		s.materializeArtifactsLocked()
		_ = s.persistLocked()
		return nil
	}
	return fmt.Errorf("jail #%d not found", jid)
}

func (s *Store) CreateVolume(name, compression, recordsize string, quotaGB int) (*ZfsDataset, error) {
	clean := SanitizeJailID(name)
	if clean == "" {
		return nil, fmt.Errorf("volume name is required")
	}
	switch compression {
	case "lz4", "zstd", "off":
	default:
		compression = "lz4"
	}
	if recordsize == "" {
		recordsize = "128k"
	}
	if quotaGB < 1 {
		quotaGB = 20
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dsName := fmt.Sprintf("%s/volumes/%s", s.state.Settings.Zpool, clean)
	ds := ZfsDataset{
		Name:        dsName,
		Mountpoint:  "/" + dsName,
		UsedGB:      0,
		QuotaGB:     quotaGB,
		Compression: compression,
		Recordsize:  recordsize,
	}
	if s.state.LiveFreeBSDHost {
		res := CreateZfsVolumeLiveGo(ds)
		if !res.OK {
			return nil, fmt.Errorf("zfs create failed: %s", combinedLiveOut(res))
		}
	}
	s.state.Datasets = append(s.state.Datasets, ds)
	s.addLogLocked("ZFS SCRUB", "STORAGE", "zfs create "+ds.Name)
	s.appendAuditLocked("CREATE_VOLUME", ds.Name)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &ds, nil
}

func (s *Store) SnapshotVolume(datasetName string) (*ZfsSnapshot, error) {
	if !isValidGoZfsDataset(datasetName) {
		return nil, fmt.Errorf("invalid dataset name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snapName := fmt.Sprintf("%s@snap-%s", datasetName, time.Now().UTC().Format("20060102-150405"))
	if s.state.LiveFreeBSDHost {
		res := SnapshotZfsLiveGo(snapName)
		if !res.OK {
			return nil, fmt.Errorf("zfs snapshot failed: %s", combinedLiveOut(res))
		}
	}
	snap := ZfsSnapshot{
		ID:        fmt.Sprintf("snap-vol-%d", time.Now().UnixNano()),
		Name:      snapName,
		Dataset:   datasetName,
		CreatedAt: isoUTC(),
		SizeMB:    0,
	}
	for i := range s.state.Datasets {
		if s.state.Datasets[i].Name == datasetName {
			s.state.Datasets[i].Snapshots = append([]ZfsSnapshot{snap}, s.state.Datasets[i].Snapshots...)
			break
		}
	}
	s.addLogLocked("ZFS SCRUB", "STORAGE", "zfs snapshot "+snapName)
	_ = s.persistLocked()
	return &snap, nil
}

func (s *Store) DeleteVolume(datasetName string) error {
	if !isValidGoZfsDataset(datasetName) {
		return fmt.Errorf("invalid dataset name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.LiveFreeBSDHost {
		res := DeleteZfsVolumeLiveGo(datasetName)
		if !res.OK {
			return fmt.Errorf("zfs destroy failed: %s", combinedLiveOut(res))
		}
	}
	out := make([]ZfsDataset, 0, len(s.state.Datasets))
	for _, d := range s.state.Datasets {
		if d.Name != datasetName {
			out = append(out, d)
		}
	}
	s.state.Datasets = out
	s.addLogLocked("ZFS SCRUB", "STORAGE", "zfs destroy "+datasetName)
	s.appendAuditLocked("DELETE_VOLUME", datasetName)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return nil
}

func (s *Store) PullTemplate(name, release, kind, sourceDockerfile string) (*BaseTemplate, error) {
	clean := SanitizeHostname(name)
	if clean == "" {
		return nil, fmt.Errorf("template name is required")
	}
	if release == "" {
		release = "14.1-RELEASE"
	}
	if kind == "" {
		kind = "freebsd-release"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tpl := BaseTemplate{
		ID:               fmt.Sprintf("tpl-%d", time.Now().UnixNano()),
		Name:             clean,
		Release:          sanitizeSingleLineGo(release, 64),
		Kind:             kind,
		SizeMB:           320,
		Packages:         []string{"ca_root_nss", "pkg"},
		CreatedAt:        isoUTC(),
		SourceDockerfile: sourceDockerfile,
	}
	s.state.Templates = append([]BaseTemplate{tpl}, s.state.Templates...)
	s.addLogLocked("INFO", "STORAGE", "added base template "+tpl.Name)
	_ = s.persistLocked()
	return &tpl, nil
}

func (s *Store) DeleteTemplate(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BaseTemplate, 0, len(s.state.Templates))
	for _, t := range s.state.Templates {
		if t.ID != id {
			out = append(out, t)
		}
	}
	s.state.Templates = out
	_ = s.persistLocked()
}

// ==================== PF FIREWALL, DOMAINS, DAEMONS, ENVS, SESSIONS ====================

func (s *Store) AddPfRule(rule PfRule) (*PfRule, error) {
	switch rule.Action {
	case "pass", "block", "rdr pass", "nat":
	default:
		return nil, fmt.Errorf("invalid PF action")
	}
	switch rule.Direction {
	case "in", "out", "rdr", "nat":
	default:
		return nil, fmt.Errorf("invalid PF direction")
	}
	if rule.Iface != "$ext_if" && !reGoIface.MatchString(rule.Iface) {
		return nil, fmt.Errorf("invalid PF interface")
	}
	switch rule.Proto {
	case "tcp", "udp", "icmp", "all", "any":
	default:
		return nil, fmt.Errorf("invalid PF protocol")
	}
	if !isValidGoPfAddr(rule.Src) || !isValidGoPfAddr(rule.Dst) {
		return nil, fmt.Errorf("invalid PF source or destination address")
	}
	if rule.Port == "" {
		rule.Port = "*"
	}
	if !isValidGoPfPort(rule.Port) {
		return nil, fmt.Errorf("invalid PF port")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rule.Order <= 0 {
		rule.Order = 50 + len(s.state.PfRules)*2
	}
	rule.ID = fmt.Sprintf("pf-%d", time.Now().UnixNano())
	rule.Comment = sanitizeSingleLineGo(rule.Comment, 160)
	rule.Enabled = true
	s.state.PfRules = append(s.state.PfRules, rule)
	if s.state.LiveFreeBSDHost {
		res := ApplyPfConfLiveGo(s.BuildMasterPfConfLocked())
		if !res.OK {
			s.state.PfRules = s.state.PfRules[:len(s.state.PfRules)-1]
			return nil, fmt.Errorf("pfctl validation/reload failed: %s", combinedLiveOut(res))
		}
	}
	s.addLogLocked("INFO", "PF LOG", fmt.Sprintf("pfctl: added rule @%d (%s)", rule.Order, rule.Comment))
	s.appendAuditLocked("ADD_PF_RULE", rule.Comment)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &rule, nil
}

func (s *Store) UpdatePfRule(id string, patch PfRule) (*PfRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PfRules {
		if s.state.PfRules[i].ID == id {
			prev := s.state.PfRules[i]
			next := prev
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
			if s.state.LiveFreeBSDHost {
				res := ApplyPfConfLiveGo(s.BuildMasterPfConfLocked())
				if !res.OK {
					s.state.PfRules[i] = prev
					return nil, fmt.Errorf("pfctl validation/reload failed: %s", combinedLiveOut(res))
				}
			}
			s.addLogLocked("INFO", "PF LOG", fmt.Sprintf("pfctl: updated rule @%d (%s)", next.Order, next.Comment))
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			return &s.state.PfRules[i], nil
		}
	}
	return nil, fmt.Errorf("pf rule not found")
}

func (s *Store) TogglePfRule(id string) (*PfRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PfRules {
		if s.state.PfRules[i].ID == id {
			s.state.PfRules[i].Enabled = !s.state.PfRules[i].Enabled
			if s.state.LiveFreeBSDHost {
				res := ApplyPfConfLiveGo(s.BuildMasterPfConfLocked())
				if !res.OK {
					s.state.PfRules[i].Enabled = !s.state.PfRules[i].Enabled
					return nil, fmt.Errorf("pfctl reload failed: %s", combinedLiveOut(res))
				}
			}
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			cp := s.state.PfRules[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("pf rule not found")
}

func (s *Store) DeletePfRule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := append([]PfRule(nil), s.state.PfRules...)
	out := make([]PfRule, 0, len(s.state.PfRules))
	for _, r := range s.state.PfRules {
		if r.ID != id {
			out = append(out, r)
		}
	}
	s.state.PfRules = out
	if s.state.LiveFreeBSDHost {
		res := ApplyPfConfLiveGo(s.BuildMasterPfConfLocked())
		if !res.OK {
			s.state.PfRules = prev
			return fmt.Errorf("pfctl reload failed: %s", combinedLiveOut(res))
		}
	}
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return nil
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
	if !isValidIPv4Go(dom.UpstreamIP) {
		return nil, fmt.Errorf("valid IPv4 upstreamIp is required")
	}
	dom.ID = fmt.Sprintf("dom-%d", time.Now().UnixNano())
	dom.Enabled = true
	dom.CreatedAt = isoUTC()
	if s.state.LiveFreeBSDHost {
		res := ApplyDomainVhostLiveGo(dom, s.BuildDomainVhostLocked(dom))
		if !res.OK {
			return nil, fmt.Errorf("live proxy reload failed: %s", combinedLiveOut(res))
		}
	}
	s.state.Domains = append([]ProxyDomain{dom}, s.state.Domains...)
	s.addLogLocked("INFO", "DAEMONS", fmt.Sprintf("proxy: routed %s -> %s:%d", dom.Domain, dom.UpstreamIP, dom.UpstreamPort))
	s.appendAuditLocked("ADD_DOMAIN", dom.Domain)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &dom, nil
}

func (s *Store) UpdateDomain(id string, patch ProxyDomain) (*ProxyDomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Domains {
		if s.state.Domains[i].ID != id {
			continue
		}
		cur := s.state.Domains[i]
		if patch.Domain != "" {
			d := strings.ToLower(strings.TrimSpace(patch.Domain))
			if !reGoDomain.MatchString(d) {
				return nil, fmt.Errorf("invalid domain name")
			}
			cur.Domain = d
		}
		if patch.UpstreamIP != "" {
			if !isValidIPv4Go(patch.UpstreamIP) {
				return nil, fmt.Errorf("invalid IPv4 upstreamIp")
			}
			cur.UpstreamIP = strings.TrimSpace(patch.UpstreamIP)
		}
		if patch.UpstreamPort > 0 && patch.UpstreamPort <= 65535 {
			cur.UpstreamPort = patch.UpstreamPort
		}
		cur.SSL = patch.SSL
		cur.ForceHTTPS = patch.ForceHTTPS
		cur.HTTP2 = patch.HTTP2
		cur.Websockets = patch.Websockets
		cur.BasicAuthEnabled = patch.BasicAuthEnabled
		if patch.BasicAuthUser != "" {
			cur.BasicAuthUser = sanitizeSingleLineGo(patch.BasicAuthUser, 64)
		}
		if s.state.LiveFreeBSDHost {
			res := ApplyDomainVhostLiveGo(cur, s.BuildDomainVhostLocked(cur))
			if !res.OK {
				return nil, fmt.Errorf("live proxy reload failed: %s", combinedLiveOut(res))
			}
		}
		s.state.Domains[i] = cur
		s.materializeArtifactsLocked()
		_ = s.persistLocked()
		return &s.state.Domains[i], nil
	}
	return nil, fmt.Errorf("domain not found")
}

func (s *Store) ToggleDomain(id string) (*ProxyDomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Domains {
		if s.state.Domains[i].ID == id {
			s.state.Domains[i].Enabled = !s.state.Domains[i].Enabled
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			cp := s.state.Domains[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("domain not found")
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

func (s *Store) DaemonAction(id, action string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Daemons {
		if s.state.Daemons[i].ID != id {
			continue
		}
		if s.state.LiveFreeBSDHost {
			ok, msg := DaemonActionLiveGo(id, action)
			if !ok {
				s.addLogLocked("WARN", "DAEMONS", fmt.Sprintf("daemon %s %s failed: %s", id, action, sanitizeSingleLineGo(msg, 200)))
				_ = s.persistLocked()
				return msg, fmt.Errorf("%s", msg)
			}
			if action == "stop" {
				s.state.Daemons[i].Status = "inactive"
			} else if action == "start" || action == "restart" || action == "reload" {
				s.state.Daemons[i].Status = "active"
			}
			s.addLogLocked("INFO", "DAEMONS", fmt.Sprintf("service %s %s -> %s", id, action, sanitizeSingleLineGo(msg, 180)))
			s.appendAuditLocked("DAEMON_ACTION", fmt.Sprintf("%s %s", id, action))
			_ = s.persistLocked()
			return msg, nil
		}
		if action == "stop" {
			s.state.Daemons[i].Status = "inactive"
		} else {
			s.state.Daemons[i].Status = "active"
		}
		msg := fmt.Sprintf("preview mode: service %s %s (enable FREEBSD_LIVE_EXEC=true on FreeBSD)", id, action)
		s.addLogLocked("INFO", "DAEMONS", msg)
		_ = s.persistLocked()
		return msg, nil
	}
	return "", fmt.Errorf("daemon %q not found", id)
}

func (s *Store) CheckAllDaemons() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.LiveFreeBSDHost {
		_, summary := CheckAllDaemonsLiveGo(s.state.Daemons)
		s.addLogLocked("INFO", "DAEMONS", "health check: "+sanitizeSingleLineGo(summary, 300))
		_ = s.persistLocked()
		return summary
	}
	msg := fmt.Sprintf("checked %d daemons (preview mode)", len(s.state.Daemons))
	s.addLogLocked("INFO", "DAEMONS", msg)
	_ = s.persistLocked()
	return msg
}

func (s *Store) AddEnvironment(node EnvironmentNode) (*EnvironmentNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	node.Name = sanitizeSingleLineGo(node.Name, 64)
	node.Hostname = sanitizeSingleLineGo(node.Hostname, 128)
	if node.Name == "" || node.Hostname == "" {
		return nil, fmt.Errorf("environment name and hostname are required")
	}
	node.ID = fmt.Sprintf("env-%d", time.Now().UnixNano())
	if node.Zpool == "" {
		node.Zpool = "zroot"
	}
	if node.FreeBSDRelease == "" {
		node.FreeBSDRelease = "14.1-RELEASE"
	}
	if node.Arch == "" {
		node.Arch = "amd64"
	}
	if node.Cores <= 0 {
		node.Cores = 8
	}
	if node.RAMTotalGB <= 0 {
		node.RAMTotalGB = 32
	}
	node.Status = "Online"
	s.state.Environments = append(s.state.Environments, node)
	s.addLogLocked("INFO", "JAILS", "registered host environment "+node.Name)
	_ = s.persistLocked()
	return &node, nil
}

func (s *Store) SelectEnvironment(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.state.Environments {
		if e.ID == id {
			s.state.ActiveEnvironmentID = id
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("environment %q not found", id)
}

func (s *Store) DeleteEnvironment(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.Environments) <= 1 {
		return fmt.Errorf("cannot delete the only environment")
	}
	out := make([]EnvironmentNode, 0, len(s.state.Environments))
	for _, e := range s.state.Environments {
		if e.ID != id {
			out = append(out, e)
		}
	}
	s.state.Environments = out
	if s.state.ActiveEnvironmentID == id && len(out) > 0 {
		s.state.ActiveEnvironmentID = out[0].ID
	}
	_ = s.persistLocked()
	return nil
}

func (s *Store) KillSession(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sess := range s.state.Sessions {
		if sess.ID == id {
			if s.state.LiveFreeBSDHost {
				res := KillSessionLiveGo(sess.TTY)
				if !res.OK {
					return fmt.Errorf("failed to terminate TTY %s: %s", sess.TTY, combinedLiveOut(res))
				}
			}
			s.state.Sessions = append(s.state.Sessions[:i], s.state.Sessions[i+1:]...)
			s.addLogLocked("WARN", "AUTH", fmt.Sprintf("terminated session %s (%s on %s)", sess.ID, sess.User, sess.TTY))
			s.appendAuditLocked("KILL_SESSION", sess.TTY)
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("session %q not found", id)
}

func (s *Store) RunUserPolicy(summary string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := sanitizeSingleLineGo(summary, 240)
	if clean == "" {
		clean = "Applied FreeBSD host RBAC & audit policy"
	}
	s.addLogLocked("INFO", "AUTH", clean)
	s.appendAuditLocked("USER_POLICY", clean)
	_ = s.persistLocked()
}
