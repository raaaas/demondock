package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	reGoEnvVarName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	reGoEmail      = regexp.MustCompile(`^[^\s@<>;"']+@[^\s@<>;"']+\.[^\s@<>;"']+$`)
	reGoDockerRef  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,127}$`)
	reGoDockerTag  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reGoCertDom    = regexp.MustCompile(`^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	validEnginesGo = map[string]bool{
		"nginx": true, "caddy": true, "apache24": true, "haproxy": true,
		"traefik": true, "varnish7": true, "h2o": true,
	}
)

func CreateDefaultHostSettingsGo() HostSettings {
	return HostSettings{
		Zpool:              "zroot",
		BaseRelease:        "14.1-RELEASE-p2",
		LinuxulatorEnabled: true,
		DefaultPfPolicy:    "block-all-default",
		EnforceRctl:        true,
		ActiveProxyEngine:  "nginx",
		BsdServices: []BsdServicePackage{
			{ID: "nginx", Name: "Nginx HTTP/3", PkgName: "nginx", PortOrigin: "www/nginx", Category: "reverse-proxy", Summary: "High-performance event-driven reverse proxy & TLS 1.3 terminator", DefaultPort: 443, FreeBSDSupported: true, Installed: true, IsProxyEngine: true, ProxyKey: "nginx"},
			{ID: "caddy", Name: "Caddy 2 Auto-TLS", PkgName: "caddy", PortOrigin: "www/caddy", Category: "reverse-proxy", Summary: "Zero-config ACME TLS reverse proxy for VNET Jails", DefaultPort: 443, FreeBSDSupported: true, Installed: true, IsProxyEngine: true, ProxyKey: "caddy"},
			{ID: "apache24", Name: "Apache HTTP Server 2.4", PkgName: "apache24", PortOrigin: "www/apache24", Category: "apache-ecosystem", Summary: "Full-featured modular HTTP/2 & mod_proxy server", DefaultPort: 8081, FreeBSDSupported: true, Installed: true, IsProxyEngine: true, ProxyKey: "apache24"},
			{ID: "haproxy", Name: "HAProxy 2.9", PkgName: "haproxy", PortOrigin: "net/haproxy", Category: "reverse-proxy", Summary: "L4/L7 TCP/HTTP load balancer & health-checked ingress", DefaultPort: 443, FreeBSDSupported: true, Installed: false, IsProxyEngine: true, ProxyKey: "haproxy"},
			{ID: "traefik", Name: "Traefik Proxy", PkgName: "traefik", PortOrigin: "net/traefik", Category: "reverse-proxy", Summary: "Dynamic edge router with Let's Encrypt DNS-01", DefaultPort: 443, FreeBSDSupported: true, Installed: false, IsProxyEngine: true, ProxyKey: "traefik"},
			{ID: "varnish7", Name: "Varnish Cache 7", PkgName: "varnish7", PortOrigin: "www/varnish7", Category: "reverse-proxy", Summary: "In-memory HTTP reverse caching accelerator", DefaultPort: 80, FreeBSDSupported: true, Installed: false, IsProxyEngine: true, ProxyKey: "varnish7"},
			{ID: "h2o", Name: "H2O HTTP/2+3", PkgName: "h2o", PortOrigin: "www/h2o", Category: "reverse-proxy", Summary: "Ultra-fast C HTTP/2 & QUIC edge server", DefaultPort: 443, FreeBSDSupported: true, Installed: false, IsProxyEngine: true, ProxyKey: "h2o"},
		},
		CustomInstalls: []CustomSourceInstall{},
		SSL: SslPlatformSettings{
			AcmeEmail:          "sre@datacenter.internal",
			CaProvider:         "letsencrypt-prod",
			KeyType:            "ec-256",
			AutoRenewEnabled:   true,
			RenewBeforeDays:    30,
			BehindCloudDefault: true,
			TrustCloudflareIPs: true,
			ProxyProtocolV2:    false,
			RealIPHeader:       "CF-Connecting-IP",
			TrustedProxyCidrs:  "173.245.48.0/20, 103.21.244.0/22, 104.16.0.0/13",
			DefaultDnsProvider: "cloudflare",
			DefaultDnsEnvVar:   "CF_API_TOKEN",
			Certificates: []SslCertificateRecord{
				{
					ID:             "cert-api-wildcard",
					PrimaryDomain:  "*.datacenter.internal",
					SANs:           []string{"datacenter.internal"},
					ChallengeMode:  "behind-cloud-dns01",
					DnsProvider:    "cloudflare",
					DnsAPIEnvVar:   "CF_API_TOKEN",
					ProxyEngine:    "nginx",
					BehindCloud:    true,
					ForceHTTPS:     true,
					HstsEnabled:    true,
					Http2Enabled:   true,
					Wildcard:       true,
					Status:         "Active",
					Issuer:         "Let's Encrypt E5",
					KeyType:        "ec-256",
					IssuedAt:       "2026-11-01",
					ExpiresAt:      "2027-01-30",
					AutoRenew:      true,
					LastDeployHook: "service nginx reload",
				},
			},
		},
		Docker: DockerRegistrySettings{
			DockerHubUsername:    "",
			DockerHubTokenEnvVar: "DOCKER_HUB_TOKEN",
			RegistryMirrorURL:    "",
			HTTPProxy:            "",
			HTTPSProxy:           "",
			NoProxy:              "localhost,127.0.0.1,10.240.0.0/16",
			MaxConcurrentPulls:   3,
			PullTimeoutSec:       120,
			Registries: []DockerRegistryEntry{
				{ID: "reg-dockerhub", Name: "Docker Hub", URL: "https://registry-1.docker.io", Username: "", TokenEnvVar: "DOCKER_HUB_TOKEN", IsDefault: true, Enabled: true},
				{ID: "reg-ghcr", Name: "GitHub Container Registry", URL: "https://ghcr.io", Username: "", TokenEnvVar: "GHCR_TOKEN", IsDefault: false, Enabled: true},
			},
		},
		Orchestration: OrchestrationSettings{
			WatchdogEnabled:         true,
			DefaultCheckIntervalSec: 15,
			MaxHostReplicasTotal:    12,
			LoadBalanceStrategy:     "round-robin",
			Policies: []OrchestrationPolicy{
				{
					ID:                   "pol-web-api",
					Name:                 "web-api-node Auto-Heal & Scale",
					Enabled:              true,
					TargetType:           "jail",
					TargetID:             "101",
					TargetLabel:          "web-api-node",
					CPULimitPct:          200,
					CPUTriggerPct:        85,
					RAMLimitMB:           4096,
					RAMTriggerPct:        85,
					HddLimitGB:           25,
					HddTriggerPct:        90,
					OnLimitReached:       "spawn-replica",
					MinReplicas:          1,
					MaxReplicas:          4,
					CurrentReplicas:      1,
					CooldownSec:          60,
					ScaleDownIdleMin:     15,
					HealthCheckEnabled:   true,
					HealthProtocol:       "http",
					HealthPath:           "/health",
					HealthPort:           8080,
					HealthIntervalSec:    15,
					HealthTimeoutSec:     5,
					FailureThreshold:     3,
					TriggerMode:          "5xx",
					UnhealthyStatusCodes: []int{500, 502, 503, 504},
					OnUnhealthy:          "restart",
					ConsecutiveFailures:  0,
					LastHealthStatus:     "Healthy",
					LastHTTPCode:         200,
				},
			},
			Events: []OrchestrationEvent{},
		},
		AI: AiPlatformSettings{
			Endpoints: []AiEndpointConfig{
				{ID: "ai-gemini-default", Name: "Gemini SRE Default", Provider: "gemini", Model: "gemini-2.5-flash", BaseURL: "https://generativelanguage.googleapis.com/v1beta", APIKeyEnvVar: "GEMINI_API_KEY", ThinkingLevel: "low", RoleHint: "general", Enabled: true},
				{ID: "ai-ollama-local", Name: "Local Ollama (FreeBSD)", Provider: "ollama", Model: "llama3.1:8b", BaseURL: "http://127.0.0.1:11434/v1", APIKeyEnvVar: "", ThinkingLevel: "off", RoleHint: "working", Enabled: false},
			},
			Routing: AiAreaRouting{
				Thinking: "ai-gemini-default",
				Working:  "ai-gemini-default",
				Audit:    "ai-gemini-default",
				Triage:   "ai-gemini-default",
			},
		},
		Alerts: AlertsSettings{
			AdminEmail:             "ops@datacenter.internal",
			CcEmails:               "",
			MailTransport:          "local-postfix",
			SmtpHost:               "127.0.0.1",
			SmtpPort:               25,
			SmtpFrom:               "daemondeck@datacenter.internal",
			SmtpUseTLS:             true,
			SmtpUserEnvVar:         "SMTP_USER",
			SmtpPassEnvVar:         "SMTP_PASS",
			TelegramEnabled:        false,
			TelegramChatID:         "",
			TelegramBotTokenEnvVar: "TELEGRAM_BOT_TOKEN",
			TelegramSilent:         false,
			Rules: []AlertRuleConfig{
				{Event: "jail_crash", Label: "Jail Crash / Unexpected Stop", Description: "Triggers when a supervised rc.d jail exits unexpectedly", Email: true, Telegram: true},
				{Event: "pf_block_spike", Label: "PF Block Spike", Description: "High rate of blocked packets on external interface", Email: true, Telegram: false},
				{Event: "zfs_degraded_quota", Label: "ZFS Quota / Pool Health", Description: "Dataset exceeds 85% quota or pool degrades", Email: true, Telegram: true},
				{Event: "ssl_expiry", Label: "SSL Certificate Renewal", Description: "ACME renewal failure or certificate expiring soon", Email: true, Telegram: true},
				{Event: "auth_lockout", Label: "Admin Login Lockout", Description: "Repeated failed control-plane authentication attempts", Email: true, Telegram: true},
			},
		},
		LogRotation: LogRotationSettings{
			SyslogLevel:        "notice",
			Schedule:           "daily",
			MaxSizeMB:          50,
			RetainCount:        14,
			RetainDays:         30,
			Compression:        "zstd",
			RotateJails:        true,
			RotatePflog:        true,
			RotateProxy:        true,
			RotateAudit:        true,
			RemoteSyslogTarget: "",
		},
		ScopedUsers: []ScopedUserAccount{},
		Policies: BasicPolicyRules{
			DefaultDenyInboundPf:      true,
			BlockPrivilegedContainers: true,
			EnforceReadOnlyWebRoot:    false,
			RequireHttpsTls13:         true,
			RequirePortBasicAuth:      false,
			EnforceRctlQuotas:         true,
			AutoSnapshotBeforeDeploy:  true,
			MaxFailedLogins:           8,
			SessionTimeoutHours:       12,
			AllowedAdminCidrs:         "127.0.0.1/32, 10.0.0.0/8",
		},
		PkgRepos: []PkgRepoEntry{
			{ID: "repo-freebsd-latest", Name: "FreeBSD-latest", Ecosystem: "freebsd-pkg", URL: "pkg+https://pkg.FreeBSD.org/${ABI}/latest", MirrorType: "srv", SignatureType: "fingerprints", Priority: 10, Enabled: true, BuiltIn: true},
			{ID: "repo-alpine-319", Name: "Alpine-3.19-main", Ecosystem: "alpine-apk", URL: "https://dl-cdn.alpinelinux.org/alpine/v3.19/main", MirrorType: "http", SignatureType: "pubkey", Priority: 5, Enabled: true, BuiltIn: true},
		},
		Backups: BackupSettings{
			Enabled:               true,
			Schedule:              "daily",
			TimeUTC:               "03:00",
			Compression:           "zstd",
			EncryptArchives:       true,
			EncryptionEnvVar:      "BACKUP_ENCRYPTION_PASSPHRASE",
			IncludeJails:          true,
			IncludeVolumes:        true,
			IncludeConfigs:        true,
			IncludeProxyCerts:     true,
			KeepHourly:            6,
			KeepDaily:             7,
			KeepWeekly:            4,
			KeepMonthly:           6,
			DeleteLocalAfterDays:  30,
			DeleteRemoteAfterDays: 90,
			MaxLocalStorageGB:     100,
			Remotes:               []BackupRemoteTarget{},
			History:               []BackupRecord{},
		},
	}
}

func HydrateHostSettingsGo(cur HostSettings) HostSettings {
	def := CreateDefaultHostSettingsGo()
	if cur.Zpool == "" {
		cur.Zpool = def.Zpool
	}
	if cur.BaseRelease == "" {
		cur.BaseRelease = def.BaseRelease
	}
	if cur.DefaultPfPolicy == "" {
		cur.DefaultPfPolicy = def.DefaultPfPolicy
	}
	if !validEnginesGo[cur.ActiveProxyEngine] {
		cur.ActiveProxyEngine = def.ActiveProxyEngine
	}
	if len(cur.BsdServices) == 0 {
		cur.BsdServices = def.BsdServices
	}
	if cur.CustomInstalls == nil {
		cur.CustomInstalls = []CustomSourceInstall{}
	}
	if cur.SSL.AcmeEmail == "" {
		cur.SSL = def.SSL
	}
	if cur.SSL.Certificates == nil {
		cur.SSL.Certificates = []SslCertificateRecord{}
	}
	if cur.Docker.MaxConcurrentPulls <= 0 {
		cur.Docker = def.Docker
	}
	if cur.Docker.Registries == nil {
		cur.Docker.Registries = def.Docker.Registries
	}
	if cur.Orchestration.DefaultCheckIntervalSec <= 0 {
		cur.Orchestration = def.Orchestration
	}
	if cur.Orchestration.Policies == nil {
		cur.Orchestration.Policies = []OrchestrationPolicy{}
	}
	if cur.Orchestration.Events == nil {
		cur.Orchestration.Events = []OrchestrationEvent{}
	}
	if len(cur.AI.Endpoints) == 0 {
		cur.AI = def.AI
	}
	if len(cur.Alerts.Rules) == 0 {
		cur.Alerts = def.Alerts
	}
	if cur.LogRotation.MaxSizeMB <= 0 {
		cur.LogRotation = def.LogRotation
	}
	if cur.ScopedUsers == nil {
		cur.ScopedUsers = []ScopedUserAccount{}
	}
	if cur.Policies.MaxFailedLogins <= 0 {
		cur.Policies = def.Policies
	}
	if len(cur.PkgRepos) == 0 {
		cur.PkgRepos = def.PkgRepos
	}
	if cur.Backups.Schedule == "" {
		cur.Backups = def.Backups
	}
	if cur.Backups.Remotes == nil {
		cur.Backups.Remotes = []BackupRemoteTarget{}
	}
	if cur.Backups.History == nil {
		cur.Backups.History = []BackupRecord{}
	}
	AnnotateSettingsEnvStatusGo(&cur)
	return cur
}

func AnnotateSettingsEnvStatusGo(s *HostSettings) {
	for i := range s.AI.Endpoints {
		envName := strings.TrimSpace(s.AI.Endpoints[i].APIKeyEnvVar)
		s.AI.Endpoints[i].EnvConfigured = envName != "" && strings.TrimSpace(os.Getenv(envName)) != ""
	}
	s.Alerts.SmtpSecretConfigured = strings.TrimSpace(os.Getenv(s.Alerts.SmtpPassEnvVar)) != ""
	s.Alerts.TelegramSecretConfigured = strings.TrimSpace(os.Getenv(s.Alerts.TelegramBotTokenEnvVar)) != ""
	s.SSL.DefaultDnsEnvConfigured = strings.TrimSpace(os.Getenv(s.SSL.DefaultDnsEnvVar)) != ""
	for i := range s.SSL.Certificates {
		ev := strings.TrimSpace(s.SSL.Certificates[i].DnsAPIEnvVar)
		s.SSL.Certificates[i].DnsEnvConfigured = ev != "" && strings.TrimSpace(os.Getenv(ev)) != ""
	}
	s.Docker.DockerHubTokenConfigured = strings.TrimSpace(os.Getenv(s.Docker.DockerHubTokenEnvVar)) != ""
	for i := range s.Docker.Registries {
		ev := strings.TrimSpace(s.Docker.Registries[i].TokenEnvVar)
		s.Docker.Registries[i].TokenEnvConfigured = ev != "" && strings.TrimSpace(os.Getenv(ev)) != ""
	}
	s.Backups.EncryptionSecretConfigured = strings.TrimSpace(os.Getenv(s.Backups.EncryptionEnvVar)) != ""
	for i := range s.Backups.Remotes {
		ev := strings.TrimSpace(s.Backups.Remotes[i].AuthEnvVar)
		s.Backups.Remotes[i].EnvConfigured = ev != "" && strings.TrimSpace(os.Getenv(ev)) != ""
	}
}

func GenerateNewsyslogConfGo(cfg LogRotationSettings) string {
	flag := "J"
	switch cfg.Compression {
	case "zstd":
		flag = "Y"
	case "gzip":
		flag = "Z"
	case "none":
		flag = "-"
	}
	when := "@T00"
	switch cfg.Schedule {
	case "hourly":
		when = "$H"
	case "weekly":
		when = "$W0D0"
	case "size-only":
		when = "*"
	}
	sizeKB := cfg.MaxSizeMB * 1024
	if sizeKB < 1024 {
		sizeKB = 1024
	}
	lines := []string{
		"# /etc/newsyslog.conf.d/daemondeck.conf — Generated by DaemonDeck Go Backend",
		fmt.Sprintf("# logfilename\towner:group\tmode\tcount\tsize(KB)\twhen\tflags"),
	}
	if cfg.RotateAudit {
		lines = append(lines, fmt.Sprintf("/var/db/daemondeck/audit.log\troot:wheel\t600\t%d\t%d\t%s\t%sC", cfg.RetainCount, sizeKB, when, flag))
	}
	if cfg.RotateJails {
		lines = append(lines, fmt.Sprintf("/var/log/daemondeck-jails/*.log\troot:wheel\t640\t%d\t%d\t%s\t%sGC", cfg.RetainCount, sizeKB, when, flag))
	}
	if cfg.RotateProxy {
		lines = append(lines, fmt.Sprintf("/var/log/nginx/*.log\troot:wheel\t640\t%d\t%d\t%s\t%sGC\t/var/run/nginx.pid\t30", cfg.RetainCount, sizeKB, when, flag))
	}
	if cfg.RotatePflog {
		lines = append(lines, fmt.Sprintf("/var/log/pflog\troot:wheel\t600\t%d\t%d\t%s\t%sB\t/var/run/pflogd.pid", cfg.RetainCount, sizeKB, when, flag))
	}
	return strings.Join(lines, "\n") + "\n"
}

func GeneratePkgReposConfGo(repos []PkgRepoEntry) (string, string) {
	var bsdLines []string
	bsdLines = append(bsdLines, "# /usr/local/etc/pkg/repos/daemondeck.conf — Generated by DaemonDeck Go Backend")
	var apkLines []string
	apkLines = append(apkLines, "# /usr/local/etc/daemondeck/apk-repositories")
	for _, r := range repos {
		if r.Ecosystem == "alpine-apk" {
			prefix := ""
			if !r.Enabled {
				prefix = "# "
			}
			apkLines = append(apkLines, fmt.Sprintf("%s%s", prefix, sanitizeSingleLineGo(r.URL, 240)))
			continue
		}
		enabled := "no"
		if r.Enabled {
			enabled = "yes"
		}
		bsdLines = append(bsdLines, fmt.Sprintf(`%s: {
  url: "%s",
  mirror_type: "%s",
  signature_type: "%s",
  priority: %d,
  enabled: %s
}`, SanitizeJailID(r.Name), escapeShellDoubleQuote(r.URL), escapeShellDoubleQuote(r.MirrorType), escapeShellDoubleQuote(r.SignatureType), r.Priority, enabled))
	}
	return strings.Join(bsdLines, "\n") + "\n", strings.Join(apkLines, "\n") + "\n"
}

func GenerateServicesInstallScriptGo(activeEngine string, services []BsdServicePackage) string {
	lines := []string{
		"#!/bin/sh",
		"# /usr/local/etc/daemondeck/services-install.sh — Generated by DaemonDeck Go Backend",
		"set -eu",
		fmt.Sprintf("# Active reverse proxy engine: %s", activeEngine),
	}
	for _, s := range services {
		if s.Installed && reGoPkgName.MatchString(s.PkgName) {
			lines = append(lines, fmt.Sprintf("pkg install -y %s", s.PkgName))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func GenerateBackupPolicyConfGo(b BackupSettings, zpool string) string {
	lines := []string{
		"# /usr/local/etc/daemondeck/backup-policy.conf — Generated by DaemonDeck Go Backend",
		fmt.Sprintf("BACKUP_ENABLED=%v", b.Enabled),
		fmt.Sprintf("BACKUP_ZPOOL=%q", zpool),
		fmt.Sprintf("BACKUP_SCHEDULE=%q", b.Schedule),
		fmt.Sprintf("BACKUP_TIME_UTC=%q", b.TimeUTC),
		fmt.Sprintf("BACKUP_COMPRESSION=%q", b.Compression),
		fmt.Sprintf("BACKUP_ENCRYPT=%v", b.EncryptArchives),
		fmt.Sprintf("BACKUP_KEEP_DAILY=%d", b.KeepDaily),
		fmt.Sprintf("BACKUP_KEEP_WEEKLY=%d", b.KeepWeekly),
		fmt.Sprintf("BACKUP_MAX_LOCAL_GB=%d", b.MaxLocalStorageGB),
	}
	return strings.Join(lines, "\n") + "\n"
}

func GenerateAcmeScriptGo(ssl SslPlatformSettings, engine string) string {
	lines := []string{
		"#!/bin/sh",
		"# /usr/local/etc/daemondeck/acme-ssl.sh — Generated by DaemonDeck Go Backend",
		"set -eu",
		fmt.Sprintf("ACME_EMAIL=%s", shellSingleQuoteGo(ssl.AcmeEmail)),
		fmt.Sprintf("PROXY_ENGINE=%s", shellSingleQuoteGo(engine)),
	}
	for _, c := range ssl.Certificates {
		if !reGoCertDom.MatchString(strings.ToLower(strings.TrimSpace(c.PrimaryDomain))) {
			continue
		}
		if c.ChallengeMode == "behind-cloud-dns01" {
			lines = append(lines, fmt.Sprintf("acme.sh --issue --dns dns_%s -d %s --keylength %s --reloadcmd %s",
				SanitizeJailID(c.DnsProvider), shellSingleQuoteGo(c.PrimaryDomain), shellSingleQuoteGo(c.KeyType), shellSingleQuoteGo("service "+engine+" reload")))
		} else {
			lines = append(lines, fmt.Sprintf("acme.sh --issue --webroot /usr/local/www/acme -d %s --keylength %s --reloadcmd %s",
				shellSingleQuoteGo(c.PrimaryDomain), shellSingleQuoteGo(c.KeyType), shellSingleQuoteGo("service "+engine+" reload")))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func GenerateEngineSslConfigGo(engine string, ssl SslPlatformSettings) string {
	switch engine {
	case "caddy":
		return fmt.Sprintf("# Caddyfile SSL Config\n{\n  email %s\n}\n", sanitizeSingleLineGo(ssl.AcmeEmail, 120))
	case "haproxy":
		return fmt.Sprintf("# HAProxy TLS 1.3 Frontend\nglobal\n  ssl-default-bind-options ssl-min-ver TLSv1.2\n")
	default:
		lines := []string{
			fmt.Sprintf("# /usr/local/etc/daemondeck/ssl-%s.conf", engine),
			"ssl_protocols TLSv1.2 TLSv1.3;",
			"ssl_prefer_server_ciphers off;",
			"ssl_session_cache shared:SSL:10m;",
		}
		if ssl.TrustCloudflareIPs {
			lines = append(lines, fmt.Sprintf("real_ip_header %s;", sanitizeSingleLineGo(ssl.RealIPHeader, 32)))
		}
		return strings.Join(lines, "\n") + "\n"
	}
}

func GenerateDockerConfigGo(d DockerRegistrySettings) string {
	lines := []string{
		"# /usr/local/etc/daemondeck/docker-registry.conf — Generated by DaemonDeck Go Backend",
		fmt.Sprintf("DOCKER_HUB_TOKEN_ENV=%q", d.DockerHubTokenEnvVar),
		fmt.Sprintf("MAX_CONCURRENT_PULLS=%d", d.MaxConcurrentPulls),
		fmt.Sprintf("PULL_TIMEOUT_SEC=%d", d.PullTimeoutSec),
	}
	if d.RegistryMirrorURL != "" {
		lines = append(lines, fmt.Sprintf("REGISTRY_MIRROR=%q", d.RegistryMirrorURL))
	}
	if d.HTTPProxy != "" {
		lines = append(lines, fmt.Sprintf("HTTP_PROXY=%q", d.HTTPProxy))
	}
	if d.HTTPSProxy != "" {
		lines = append(lines, fmt.Sprintf("HTTPS_PROXY=%q", d.HTTPSProxy))
	}
	return strings.Join(lines, "\n") + "\n"
}

func GenerateWatchdogScriptGo(orch OrchestrationSettings) string {
	lines := []string{
		"#!/bin/sh",
		"# /usr/local/etc/daemondeck/autoscale-watchdog.sh — Generated by DaemonDeck Go Backend",
		"set -eu",
		fmt.Sprintf("WATCHDOG_ENABLED=%v", orch.WatchdogEnabled),
		fmt.Sprintf("CHECK_INTERVAL=%d", orch.DefaultCheckIntervalSec),
		fmt.Sprintf("MAX_HOST_REPLICAS=%d", orch.MaxHostReplicasTotal),
	}
	for _, p := range orch.Policies {
		if !p.Enabled {
			continue
		}
		lines = append(lines, fmt.Sprintf("# Policy %s -> target=%s (%s) cpu>=%d%% ram>=%d%% on_unhealthy=%s",
			sanitizeSingleLineGo(p.Name, 80), sanitizeSingleLineGo(p.TargetLabel, 64), p.TargetType, p.CPUTriggerPct, p.RAMTriggerPct, p.OnUnhealthy))
	}
	return strings.Join(lines, "\n") + "\n"
}

func InferDefaultPortGo(image string) int {
	lower := strings.ToLower(image)
	switch {
	case strings.Contains(lower, "postgres"):
		return 5432
	case strings.Contains(lower, "redis") || strings.Contains(lower, "valkey"):
		return 6379
	case strings.Contains(lower, "mysql") || strings.Contains(lower, "mariadb"):
		return 3306
	case strings.Contains(lower, "grafana"):
		return 3000
	case strings.Contains(lower, "prometheus"):
		return 9090
	case strings.Contains(lower, "nginx") || strings.Contains(lower, "caddy") || strings.Contains(lower, "httpd"):
		return 80
	default:
		return 8080
	}
}

// SearchDockerHubGo performs a live Docker Hub API search with graceful cached fallback.
func SearchDockerHubGo(ctx context.Context, query string) (string, []DockerSearchResultItem) {
	q := strings.TrimSpace(query)
	if q == "" {
		q = "nginx"
	}
	endpoint := "https://hub.docker.com/v2/search/repositories/?query=" + url.QueryEscape(q) + "&page_size=12"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err == nil {
		req.Header.Set("Accept", "application/json")
		client := &http.Client{Timeout: 8 * time.Second}
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				var parsed struct {
					Results []struct {
						RepoName    string `json:"repo_name"`
						ShortDesc   string `json:"short_description"`
						StarCount   int    `json:"star_count"`
						PullCount   int64  `json:"pull_count"`
						IsOfficial  bool   `json:"is_official"`
						IsAutomated bool   `json:"is_automated"`
					} `json:"results"`
				}
				if json.Unmarshal(body, &parsed) == nil && len(parsed.Results) > 0 {
					out := make([]DockerSearchResultItem, 0, len(parsed.Results))
					for _, r := range parsed.Results {
						out = append(out, DockerSearchResultItem{
							Name:        r.RepoName,
							Description: r.ShortDesc,
							StarCount:   r.StarCount,
							PullCount:   r.PullCount,
							IsOfficial:  r.IsOfficial,
							IsAutomated: r.IsAutomated,
							DefaultTag:  "latest",
							DefaultPort: InferDefaultPortGo(r.RepoName),
							Registry:    "docker.io",
						})
					}
					return "docker-hub-live", out
				}
			}
		}
	}

	// Offline/rate-limited fallback catalog
	fallback := []DockerSearchResultItem{
		{Name: "nginx", Description: "Official Nginx web server & reverse proxy", StarCount: 20500, IsOfficial: true, DefaultTag: "alpine", DefaultPort: 80, Registry: "docker.io"},
		{Name: "postgres", Description: "PostgreSQL object-relational database system", StarCount: 13400, IsOfficial: true, DefaultTag: "16-alpine", DefaultPort: 5432, Registry: "docker.io"},
		{Name: "redis", Description: "In-memory data structure store and cache", StarCount: 13100, IsOfficial: true, DefaultTag: "7.2-alpine", DefaultPort: 6379, Registry: "docker.io"},
		{Name: "node", Description: "Node.js JavaScript runtime", StarCount: 13800, IsOfficial: true, DefaultTag: "20-alpine", DefaultPort: 8080, Registry: "docker.io"},
		{Name: "caddy", Description: "Fast multi-platform web server with automatic HTTPS", StarCount: 1900, IsOfficial: true, DefaultTag: "2-alpine", DefaultPort: 80, Registry: "docker.io"},
	}
	return "cached-catalog", fallback
}
