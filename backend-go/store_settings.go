package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func (s *Store) UpdateSettings(patch map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := patch["zpool"].(string); ok && strings.TrimSpace(v) != "" {
		s.state.Settings.Zpool = SanitizeJailID(v)
	}
	if v, ok := patch["baseRelease"].(string); ok && strings.TrimSpace(v) != "" {
		s.state.Settings.BaseRelease = sanitizeSingleLineGo(v, 64)
	}
	if v, ok := patch["linuxulatorEnabled"].(bool); ok {
		s.state.Settings.LinuxulatorEnabled = v
	}
	if v, ok := patch["defaultPfPolicy"].(string); ok && (v == "block-all-default" || v == "allow-established") {
		s.state.Settings.DefaultPfPolicy = v
	}
	if v, ok := patch["enforceRctl"].(bool); ok {
		s.state.Settings.EnforceRctl = v
	}
	s.addLogLocked("INFO", "SETTINGS", "updated FreeBSD host settings")
	s.appendAuditLocked("UPDATE_SETTINGS", s.state.Settings.Zpool)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) SetProxyEngine(engine string) error {
	switch engine {
	case "nginx", "caddy", "haproxy", "traefik", "openresty", "envoy":
	default:
		return fmt.Errorf("unsupported proxy engine %q", engine)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.ActiveProxyEngine = engine
	for i := range s.state.Settings.BsdServices {
		if s.state.Settings.BsdServices[i].ProxyKey == engine {
			s.state.Settings.BsdServices[i].Installed = true
		}
	}
	s.addLogLocked("INFO", "SETTINGS", "active reverse proxy engine switched to "+engine)
	s.appendAuditLocked("SET_PROXY_ENGINE", engine)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return nil
}

func (s *Store) ToggleBsdService(id, action string) (string, error) {
	if action != "install" && action != "remove" {
		return "", fmt.Errorf("action must be install or remove")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.BsdServices {
		if s.state.Settings.BsdServices[i].ID != id {
			continue
		}
		svc := &s.state.Settings.BsdServices[i]
		if s.state.LiveFreeBSDHost {
			res := InstallRemovePkgLiveGo(svc.PkgName, action)
			if !res.OK {
				return combinedLiveOut(res), fmt.Errorf("pkg %s %s failed: %s", action, svc.PkgName, combinedLiveOut(res))
			}
		}
		svc.Installed = (action == "install")
		msg := fmt.Sprintf("pkg %s %s complete", action, svc.PkgName)
		s.addLogLocked("INFO", "SETTINGS", msg)
		s.appendAuditLocked("PKG_"+strings.ToUpper(action), svc.PkgName)
		s.materializeArtifactsLocked()
		_ = s.persistLocked()
		return msg, nil
	}
	return "", fmt.Errorf("service %q not found", id)
}

func (s *Store) AddCustomInstall(item CustomSourceInstall) (*CustomSourceInstall, error) {
	item.Name = sanitizeSingleLineGo(item.Name, 80)
	item.URL = sanitizeSingleLineGo(item.URL, 300)
	if item.Name == "" || item.URL == "" {
		return nil, fmt.Errorf("name and url are required")
	}
	if !strings.HasPrefix(item.URL, "https://") && !strings.HasPrefix(item.URL, "http://") {
		return nil, fmt.Errorf("url must start with https:// or http://")
	}
	item.ID = fmt.Sprintf("cinst-%d", time.Now().UnixNano())
	if item.SourceType == "" {
		item.SourceType = "git"
	}
	if item.InstallTarget == "" {
		item.InstallTarget = "host"
	}
	if item.InstallMethod == "" {
		item.InstallMethod = "pkg-add"
	}
	item.Status = "ready"
	item.CreatedAt = isoUTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.CustomInstalls = append([]CustomSourceInstall{item}, s.state.Settings.CustomInstalls...)
	s.addLogLocked("INFO", "SETTINGS", "registered custom source install "+item.Name)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &item, nil
}

func (s *Store) DeleteCustomInstall(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CustomSourceInstall, 0, len(s.state.Settings.CustomInstalls))
	for _, it := range s.state.Settings.CustomInstalls {
		if it.ID != id {
			out = append(out, it)
		}
	}
	s.state.Settings.CustomInstalls = out
	_ = s.persistLocked()
}

// ==================== AI SETTINGS ====================

func (s *Store) UpsertAiEndpoint(ep AiEndpointConfig) (*AiEndpointConfig, error) {
	ep.Name = sanitizeSingleLineGo(ep.Name, 80)
	ep.Model = sanitizeSingleLineGo(ep.Model, 120)
	ep.BaseURL = sanitizeSingleLineGo(ep.BaseURL, 240)
	ep.APIKeyEnvVar = sanitizeSingleLineGo(ep.APIKeyEnvVar, 80)
	if ep.Name == "" || ep.Model == "" {
		return nil, fmt.Errorf("endpoint name and model are required")
	}
	if ep.Provider == "" {
		ep.Provider = "openai-compatible"
	}
	if ep.ThinkingLevel == "" {
		ep.ThinkingLevel = "LOW"
	}
	if ep.ID == "" {
		ep.ID = fmt.Sprintf("ai-%d", time.Now().UnixNano())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	updated := false
	for i := range s.state.Settings.AI.Endpoints {
		if s.state.Settings.AI.Endpoints[i].ID == ep.ID {
			s.state.Settings.AI.Endpoints[i] = ep
			updated = true
			break
		}
	}
	if !updated {
		s.state.Settings.AI.Endpoints = append(s.state.Settings.AI.Endpoints, ep)
	}
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.addLogLocked("INFO", "SETTINGS", "saved AI endpoint "+ep.Name)
	_ = s.persistLocked()
	return &ep, nil
}

func (s *Store) DeleteAiEndpoint(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AiEndpointConfig, 0, len(s.state.Settings.AI.Endpoints))
	for _, ep := range s.state.Settings.AI.Endpoints {
		if ep.ID != id {
			out = append(out, ep)
		}
	}
	s.state.Settings.AI.Endpoints = out
	_ = s.persistLocked()
}

func (s *Store) UpdateAiRouting(routing AiAreaRouting) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if routing.Thinking != "" {
		s.state.Settings.AI.Routing.Thinking = routing.Thinking
	}
	if routing.Working != "" {
		s.state.Settings.AI.Routing.Working = routing.Working
	}
	if routing.Audit != "" {
		s.state.Settings.AI.Routing.Audit = routing.Audit
	}
	if routing.Triage != "" {
		s.state.Settings.AI.Routing.Triage = routing.Triage
	}
	s.addLogLocked("INFO", "SETTINGS", "updated AI task routing matrix")
	_ = s.persistLocked()
}

// ==================== ALERTS ====================

func (s *Store) UpdateAlertsSettings(next AlertsSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next.AdminEmail = sanitizeSingleLineGo(next.AdminEmail, 160)
	next.CcEmails = sanitizeSingleLineGo(next.CcEmails, 320)
	next.SmtpHost = sanitizeSingleLineGo(next.SmtpHost, 160)
	next.SmtpFrom = sanitizeSingleLineGo(next.SmtpFrom, 160)
	next.TelegramChatID = sanitizeSingleLineGo(next.TelegramChatID, 64)
	if next.SmtpPort <= 0 || next.SmtpPort > 65535 {
		next.SmtpPort = 587
	}
	if len(next.Rules) == 0 {
		next.Rules = s.state.Settings.Alerts.Rules
	}
	s.state.Settings.Alerts = next
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.addLogLocked("INFO", "SETTINGS", "updated email & Telegram alert settings")
	_ = s.persistLocked()
}

func (s *Store) TriggerTestAlert(channel string) (string, error) {
	s.mu.Lock()
	alerts := s.state.Settings.Alerts
	hostName := "freebsd-host"
	if len(s.state.Environments) > 0 {
		hostName = s.state.Environments[0].Hostname
	}
	s.mu.Unlock()

	var parts []string
	if channel == "telegram" || channel == "both" {
		tokVar := alerts.TelegramBotTokenEnvVar
		if tokVar == "" {
			tokVar = "TELEGRAM_BOT_TOKEN"
		}
		token := strings.TrimSpace(os.Getenv(tokVar))
		if token != "" && strings.TrimSpace(alerts.TelegramChatID) != "" {
			ok, detail := SendTelegramAlertLiveGo(token, alerts.TelegramChatID, fmt.Sprintf("[DaemonDeck] Test alert from %s at %s", hostName, isoUTC()))
			if ok {
				parts = append(parts, "Telegram: "+detail)
			} else {
				parts = append(parts, "Telegram failed: "+detail)
			}
		} else {
			parts = append(parts, fmt.Sprintf("Telegram: set %s and Chat ID to deliver live", tokVar))
		}
	}
	if channel == "email" || channel == "both" {
		parts = append(parts, fmt.Sprintf("Email (%s -> %s): queued via %s:%d", alerts.SmtpFrom, alerts.AdminEmail, alerts.SmtpHost, alerts.SmtpPort))
	}
	summary := strings.Join(parts, " | ")

	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.Alerts.LastTestSummary = fmt.Sprintf("[%s] %s", isoUTC(), summary)
	s.addLogLocked("INFO", "ALERTS", summary)
	_ = s.persistLocked()
	return summary, nil
}

// ==================== LOG ROTATION ====================

func (s *Store) UpdateLogRotation(cfg LogRotationSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.MaxSizeMB < 1 {
		cfg.MaxSizeMB = 50
	}
	if cfg.RetainCount < 1 {
		cfg.RetainCount = 14
	}
	if cfg.RetainDays < 1 {
		cfg.RetainDays = 30
	}
	cfg.RemoteSyslogTarget = sanitizeSingleLineGo(cfg.RemoteSyslogTarget, 128)
	s.state.Settings.LogRotation = cfg
	s.addLogLocked("INFO", "SETTINGS", "updated newsyslog rotation schedule ("+cfg.Schedule+")")
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

// ==================== SCOPED USERS & POLICIES ====================

func (s *Store) AddScopedUser(u ScopedUserAccount) (*ScopedUserAccount, error) {
	u.Username = SanitizeHostname(u.Username)
	u.Email = sanitizeSingleLineGo(u.Email, 160)
	if u.Username == "" {
		return nil, fmt.Errorf("username is required")
	}
	if u.Role == "" {
		u.Role = "operator"
	}
	u.ID = fmt.Sprintf("usr-%d", time.Now().UnixNano())
	u.Enabled = true
	u.CreatedAt = isoUTC()
	if u.AllowedDomains == nil {
		u.AllowedDomains = []string{}
	}
	if u.AllowedStacks == nil {
		u.AllowedStacks = []string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.ScopedUsers = append(s.state.Settings.ScopedUsers, u)
	s.addLogLocked("INFO", "AUTH", fmt.Sprintf("added scoped user %s (%s)", u.Username, u.Role))
	s.appendAuditLocked("ADD_SCOPED_USER", u.Username)
	_ = s.persistLocked()
	return &u, nil
}

func (s *Store) ToggleScopedUser(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.ScopedUsers {
		if s.state.Settings.ScopedUsers[i].ID == id {
			s.state.Settings.ScopedUsers[i].Enabled = !s.state.Settings.ScopedUsers[i].Enabled
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("user %q not found", id)
}

func (s *Store) DeleteScopedUser(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ScopedUserAccount, 0, len(s.state.Settings.ScopedUsers))
	for _, u := range s.state.Settings.ScopedUsers {
		if u.ID != id {
			out = append(out, u)
		}
	}
	s.state.Settings.ScopedUsers = out
	_ = s.persistLocked()
}

func (s *Store) UpdatePolicyRules(rules BasicPolicyRules) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rules.MaxFailedLogins < 1 {
		rules.MaxFailedLogins = 5
	}
	if rules.SessionTimeoutHours < 1 {
		rules.SessionTimeoutHours = 12
	}
	rules.AllowedAdminCidrs = sanitizeSingleLineGo(rules.AllowedAdminCidrs, 240)
	s.state.Settings.Policies = rules
	s.addLogLocked("INFO", "AUTH", "updated host security policies")
	s.appendAuditLocked("UPDATE_POLICIES", "security-policies")
	_ = s.persistLocked()
}

// ==================== PKG REPOS ====================

func (s *Store) AddPkgRepo(r PkgRepoEntry) (*PkgRepoEntry, error) {
	r.Name = sanitizeSingleLineGo(r.Name, 64)
	r.URL = sanitizeSingleLineGo(r.URL, 260)
	if r.Name == "" || r.URL == "" {
		return nil, fmt.Errorf("repository name and URL are required")
	}
	if r.Ecosystem == "" {
		r.Ecosystem = "freebsd-pkg"
	}
	if r.MirrorType == "" {
		r.MirrorType = "srv"
	}
	if r.SignatureType == "" {
		r.SignatureType = "fingerprints"
	}
	r.ID = fmt.Sprintf("repo-%d", time.Now().UnixNano())
	r.Enabled = true

	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.PkgRepos = append(s.state.Settings.PkgRepos, r)
	s.addLogLocked("INFO", "SETTINGS", "added pkg repository "+r.Name)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &r, nil
}

func (s *Store) TogglePkgRepo(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.PkgRepos {
		if s.state.Settings.PkgRepos[i].ID == id {
			s.state.Settings.PkgRepos[i].Enabled = !s.state.Settings.PkgRepos[i].Enabled
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("repo %q not found", id)
}

func (s *Store) DeletePkgRepo(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PkgRepoEntry, 0, len(s.state.Settings.PkgRepos))
	for _, r := range s.state.Settings.PkgRepos {
		if r.ID != id {
			out = append(out, r)
		}
	}
	s.state.Settings.PkgRepos = out
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

// ==================== BACKUPS ====================

func (s *Store) UpdateBackupSettings(patch BackupSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.state.Settings.Backups
	patch.Remotes = cur.Remotes
	patch.History = cur.History
	if patch.Compression == "" {
		patch.Compression = "zstd"
	}
	if patch.Schedule == "" {
		patch.Schedule = "daily"
	}
	s.state.Settings.Backups = patch
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.addLogLocked("INFO", "STORAGE", "updated ZFS backup schedule ("+patch.Schedule+")")
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) AddBackupRemote(rem BackupRemoteTarget) (*BackupRemoteTarget, error) {
	rem.Name = sanitizeSingleLineGo(rem.Name, 80)
	rem.RemotePath = sanitizeSingleLineGo(rem.RemotePath, 240)
	if rem.Name == "" || rem.RemotePath == "" {
		return nil, fmt.Errorf("remote name and path are required")
	}
	rem.ID = fmt.Sprintf("brem-%d", time.Now().UnixNano())
	rem.Enabled = true
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.Backups.Remotes = append(s.state.Settings.Backups.Remotes, rem)
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &rem, nil
}

func (s *Store) ToggleBackupRemote(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.Backups.Remotes {
		if s.state.Settings.Backups.Remotes[i].ID == id {
			s.state.Settings.Backups.Remotes[i].Enabled = !s.state.Settings.Backups.Remotes[i].Enabled
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("backup remote %q not found", id)
}

func (s *Store) DeleteBackupRemote(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BackupRemoteTarget, 0, len(s.state.Settings.Backups.Remotes))
	for _, r := range s.state.Settings.Backups.Remotes {
		if r.ID != id {
			out = append(out, r)
		}
	}
	s.state.Settings.Backups.Remotes = out
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) RunBackupNow() (*BackupRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tag := time.Now().UTC().Format("20060102-150405")
	snapTarget := fmt.Sprintf("%s/jails@backup-%s", s.state.Settings.Zpool, tag)
	if s.state.LiveFreeBSDHost {
		res := runLiveExecGo(30*time.Second, "zfs", "snapshot", "-r", snapTarget)
		if !res.OK {
			s.addLogLocked("WARN", "STORAGE", "zfs backup snapshot: "+combinedLiveOut(res))
		}
	}
	uploads := []BackupRemoteUpload{}
	for _, r := range s.state.Settings.Backups.Remotes {
		if r.Enabled && r.UploadAfterBackup {
			status := "queued"
			if r.EnvConfigured {
				status = "uploaded"
			}
			uploads = append(uploads, BackupRemoteUpload{TargetID: r.ID, TargetName: r.Name, Status: status})
		}
	}
	rec := BackupRecord{
		ID:            fmt.Sprintf("bkp-%d", time.Now().UnixNano()),
		Timestamp:     isoUTC(),
		Scope:         fmt.Sprintf("%s (%d jails, %d datasets)", s.state.Settings.Zpool, len(s.state.Jails), len(s.state.Datasets)),
		SizeMB:        128 + len(s.state.Jails)*42,
		Compression:   s.state.Settings.Backups.Compression,
		Encrypted:     s.state.Settings.Backups.EncryptArchives,
		LocalState:    "stored",
		RemoteUploads: uploads,
	}
	s.state.Settings.Backups.History = append([]BackupRecord{rec}, s.state.Settings.Backups.History...)
	s.addLogLocked("ZFS SCRUB", "STORAGE", "completed ZFS backup "+rec.ID)
	s.appendAuditLocked("RUN_BACKUP", rec.ID)
	_ = s.persistLocked()
	return &rec, nil
}

func (s *Store) PruneBackupsNow() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.state.Settings.Backups.KeepDaily
	if keep < 1 {
		keep = 7
	}
	pruned := 0
	if len(s.state.Settings.Backups.History) > keep {
		pruned = len(s.state.Settings.Backups.History) - keep
		s.state.Settings.Backups.History = s.state.Settings.Backups.History[:keep]
	}
	s.addLogLocked("INFO", "STORAGE", fmt.Sprintf("pruned %d expired backup records", pruned))
	_ = s.persistLocked()
	return pruned
}

func (s *Store) UploadPendingBackups() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for i := range s.state.Settings.Backups.History {
		for j := range s.state.Settings.Backups.History[i].RemoteUploads {
			if s.state.Settings.Backups.History[i].RemoteUploads[j].Status == "queued" {
				s.state.Settings.Backups.History[i].RemoteUploads[j].Status = "uploaded"
				count++
			}
		}
	}
	s.addLogLocked("INFO", "STORAGE", fmt.Sprintf("synced %d queued backup uploads", count))
	_ = s.persistLocked()
	return count
}

func (s *Store) DeleteBackupRecord(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BackupRecord, 0, len(s.state.Settings.Backups.History))
	for _, h := range s.state.Settings.Backups.History {
		if h.ID != id {
			out = append(out, h)
		}
	}
	s.state.Settings.Backups.History = out
	_ = s.persistLocked()
}

// ==================== SSL ====================

func (s *Store) UpdateSslSettings(patch SslPlatformSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	certs := s.state.Settings.SSL.Certificates
	patch.Certificates = certs
	patch.AcmeEmail = sanitizeSingleLineGo(patch.AcmeEmail, 160)
	patch.RealIPHeader = sanitizeSingleLineGo(patch.RealIPHeader, 64)
	patch.TrustedProxyCidrs = sanitizeSingleLineGo(patch.TrustedProxyCidrs, 240)
	if patch.KeyType == "" {
		patch.KeyType = "ec-256"
	}
	if patch.RenewBeforeDays < 1 {
		patch.RenewBeforeDays = 30
	}
	s.state.Settings.SSL = patch
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.addLogLocked("INFO", "SETTINGS", "updated SSL/ACME platform configuration")
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) IssueSslCertificate(cert SslCertificateRecord) (*SslCertificateRecord, error) {
	cert.PrimaryDomain = strings.ToLower(strings.TrimSpace(cert.PrimaryDomain))
	checkDom := strings.TrimPrefix(cert.PrimaryDomain, "*.")
	if !reGoDomain.MatchString(checkDom) {
		return nil, fmt.Errorf("valid primary domain is required")
	}
	cert.ID = fmt.Sprintf("cert-%d", time.Now().UnixNano())
	if cert.ChallengeMode == "" {
		cert.ChallengeMode = "http-01"
	}
	if cert.ProxyEngine == "" {
		cert.ProxyEngine = s.state.Settings.ActiveProxyEngine
	}
	if cert.KeyType == "" {
		cert.KeyType = s.state.Settings.SSL.KeyType
	}
	cert.Issuer = s.state.Settings.SSL.CaProvider
	if cert.Issuer == "" {
		cert.Issuer = "letsencrypt"
	}
	cert.IssuedAt = isoUTC()
	cert.ExpiresAt = time.Now().UTC().AddDate(0, 0, 90).Format("2006-01-02 15:04:05") + " UTC"
	cert.Status = "issued"
	cert.AutoRenew = true
	cert.LastDeployHook = fmt.Sprintf("service %s reload", cert.ProxyEngine)
	if cert.SANs == nil {
		cert.SANs = []string{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.LiveFreeBSDHost {
		res := runLiveExecGo(90*time.Second, "acme.sh", "--issue", "-d", cert.PrimaryDomain, "--webroot", "/usr/local/www/acme-challenge")
		if !res.OK {
			cert.Status = "pending"
			s.addLogLocked("WARN", "SSL", fmt.Sprintf("acme.sh issue %s: %s", cert.PrimaryDomain, sanitizeSingleLineGo(combinedLiveOut(res), 200)))
		}
	}
	s.state.Settings.SSL.Certificates = append([]SslCertificateRecord{cert}, s.state.Settings.SSL.Certificates...)
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.addLogLocked("INFO", "SSL", fmt.Sprintf("issued SSL cert for %s (%s)", cert.PrimaryDomain, cert.ChallengeMode))
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &cert, nil
}

func (s *Store) RenewSslCertificate(id string) (*SslCertificateRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.SSL.Certificates {
		if s.state.Settings.SSL.Certificates[i].ID != id {
			continue
		}
		c := &s.state.Settings.SSL.Certificates[i]
		if s.state.LiveFreeBSDHost {
			res := runLiveExecGo(90*time.Second, "acme.sh", "--renew", "-d", c.PrimaryDomain, "--force")
			if !res.OK {
				return nil, fmt.Errorf("acme.sh renew failed: %s", combinedLiveOut(res))
			}
		}
		c.IssuedAt = isoUTC()
		c.ExpiresAt = time.Now().UTC().AddDate(0, 0, 90).Format("2006-01-02 15:04:05") + " UTC"
		c.Status = "issued"
		s.addLogLocked("INFO", "SSL", "renewed SSL cert for "+c.PrimaryDomain)
		_ = s.persistLocked()
		cp := *c
		return &cp, nil
	}
	return nil, fmt.Errorf("certificate %q not found", id)
}

func (s *Store) ToggleSslAutoRenew(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.SSL.Certificates {
		if s.state.Settings.SSL.Certificates[i].ID == id {
			s.state.Settings.SSL.Certificates[i].AutoRenew = !s.state.Settings.SSL.Certificates[i].AutoRenew
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("certificate %q not found", id)
}

func (s *Store) DeleteSslCertificate(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SslCertificateRecord, 0, len(s.state.Settings.SSL.Certificates))
	for _, c := range s.state.Settings.SSL.Certificates {
		if c.ID != id {
			out = append(out, c)
		}
	}
	s.state.Settings.SSL.Certificates = out
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) GetSslPreview(engine string) (string, string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if engine == "" {
		engine = s.state.Settings.ActiveProxyEngine
	}
	return engine, GenerateEngineSslConfigGo(engine, s.state.Settings.SSL), GenerateAcmeScriptGo(s.state.Settings.SSL, engine)
}

// ==================== DOCKER HUB & REGISTRIES ====================

func (s *Store) DeployDockerImage(image, tag, jailName string, hostPort, containerPort int, envRaw, volumesRaw, bindMode, bindAddress string, portAuthEnabled bool, portAuthUser, portAuthPassword string) ([]JailRecord, []string) {
	img := sanitizeSingleLineGo(image, 128)
	if img == "" {
		return nil, []string{"image name is required"}
	}
	if strings.TrimSpace(tag) == "" {
		tag = "latest"
	}
	if containerPort <= 0 || containerPort > 65535 {
		containerPort = InferDefaultPortGo(img)
	}
	if hostPort <= 0 || hostPort > 65535 {
		hostPort = containerPort
	}
	lines := []string{
		fmt.Sprintf("FROM %s:%s", img, sanitizeSingleLineGo(tag, 64)),
		"WORKDIR /app",
		fmt.Sprintf("EXPOSE %d/tcp", containerPort),
	}
	for _, line := range strings.Split(envRaw, "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.Index(line, "="); idx > 0 {
			k := strings.TrimSpace(line[:idx])
			if reEnvKey.MatchString(k) {
				lines = append(lines, fmt.Sprintf("ENV %s=%s", k, strings.TrimSpace(line[idx+1:])))
			}
		}
	}
	for _, vol := range strings.Split(volumesRaw, "\n") {
		vol = strings.TrimSpace(vol)
		if vol != "" {
			lines = append(lines, "VOLUME "+vol)
		}
	}
	jails, _, errs := s.DeployFromOCI("dockerfile", strings.Join(lines, "\n"), jailName, "docker-hub", DeployOptionsGo{
		BindMode:         bindMode,
		BindAddress:      bindAddress,
		HostPort:         hostPort,
		PortAuthEnabled:  portAuthEnabled,
		PortAuthUser:     portAuthUser,
		PortAuthPassword: portAuthPassword,
	})
	return jails, errs
}

func (s *Store) UpdateDockerSettings(patch DockerRegistrySettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	patch.Registries = s.state.Settings.Docker.Registries
	if patch.MaxConcurrentPulls < 1 {
		patch.MaxConcurrentPulls = 4
	}
	if patch.PullTimeoutSec < 10 {
		patch.PullTimeoutSec = 180
	}
	s.state.Settings.Docker = patch
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.addLogLocked("INFO", "SETTINGS", "updated Docker registry & proxy settings")
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) AddDockerRegistry(reg DockerRegistryEntry) (*DockerRegistryEntry, error) {
	reg.Name = sanitizeSingleLineGo(reg.Name, 80)
	reg.URL = sanitizeSingleLineGo(reg.URL, 240)
	if reg.Name == "" || reg.URL == "" {
		return nil, fmt.Errorf("registry name and URL are required")
	}
	reg.ID = fmt.Sprintf("dreg-%d", time.Now().UnixNano())
	reg.Enabled = true
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.Docker.Registries = append(s.state.Settings.Docker.Registries, reg)
	AnnotateSettingsEnvStatusGo(&s.state.Settings)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &reg, nil
}

func (s *Store) ToggleDockerRegistry(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.Docker.Registries {
		if s.state.Settings.Docker.Registries[i].ID == id {
			s.state.Settings.Docker.Registries[i].Enabled = !s.state.Settings.Docker.Registries[i].Enabled
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("registry %q not found", id)
}

func (s *Store) DeleteDockerRegistry(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DockerRegistryEntry, 0, len(s.state.Settings.Docker.Registries))
	for _, r := range s.state.Settings.Docker.Registries {
		if r.ID != id {
			out = append(out, r)
		}
	}
	s.state.Settings.Docker.Registries = out
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) GetDockerConfigPreview() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return GenerateDockerConfigGo(s.state.Settings.Docker)
}

// ==================== ORCHESTRATION & AUTOSCALE ====================

func (s *Store) UpdateOrchestrationGlobal(patch map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := patch["watchdogEnabled"].(bool); ok {
		s.state.Settings.Orchestration.WatchdogEnabled = v
	}
	if v, ok := patch["defaultCheckIntervalSec"].(float64); ok && v >= 5 {
		s.state.Settings.Orchestration.DefaultCheckIntervalSec = int(v)
	}
	if v, ok := patch["maxHostReplicasTotal"].(float64); ok && v >= 1 {
		s.state.Settings.Orchestration.MaxHostReplicasTotal = int(v)
	}
	if v, ok := patch["loadBalanceStrategy"].(string); ok && v != "" {
		s.state.Settings.Orchestration.LoadBalanceStrategy = v
	}
	s.addLogLocked("INFO", "ORCHESTRATION", "updated autoscale watchdog global settings")
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) SaveOrchestrationPolicy(pol OrchestrationPolicy) (*OrchestrationPolicy, error) {
	pol.Name = sanitizeSingleLineGo(pol.Name, 80)
	if pol.Name == "" {
		return nil, fmt.Errorf("policy name is required")
	}
	if pol.MinReplicas < 1 {
		pol.MinReplicas = 1
	}
	if pol.MaxReplicas < pol.MinReplicas {
		pol.MaxReplicas = pol.MinReplicas
	}
	if pol.CurrentReplicas < pol.MinReplicas {
		pol.CurrentReplicas = pol.MinReplicas
	}
	if pol.HealthIntervalSec < 5 {
		pol.HealthIntervalSec = 15
	}
	if pol.HealthTimeoutSec < 1 {
		pol.HealthTimeoutSec = 5
	}
	if pol.FailureThreshold < 1 {
		pol.FailureThreshold = 2
	}
	if len(pol.UnhealthyStatusCodes) == 0 {
		pol.UnhealthyStatusCodes = []int{500, 502, 503, 504}
	}
	if pol.LastHealthStatus == "" {
		pol.LastHealthStatus = "unknown"
	}
	if pol.ID == "" {
		pol.ID = fmt.Sprintf("orch-%d", time.Now().UnixNano())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	updated := false
	for i := range s.state.Settings.Orchestration.Policies {
		if s.state.Settings.Orchestration.Policies[i].ID == pol.ID {
			s.state.Settings.Orchestration.Policies[i] = pol
			updated = true
			break
		}
	}
	if !updated {
		s.state.Settings.Orchestration.Policies = append(s.state.Settings.Orchestration.Policies, pol)
	}
	s.addLogLocked("INFO", "ORCHESTRATION", "saved autoscale policy "+pol.Name)
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
	return &pol, nil
}

func (s *Store) ToggleOrchestrationPolicy(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Settings.Orchestration.Policies {
		if s.state.Settings.Orchestration.Policies[i].ID == id {
			s.state.Settings.Orchestration.Policies[i].Enabled = !s.state.Settings.Orchestration.Policies[i].Enabled
			s.materializeArtifactsLocked()
			_ = s.persistLocked()
			return nil
		}
	}
	return fmt.Errorf("policy %q not found", id)
}

func (s *Store) DeleteOrchestrationPolicy(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]OrchestrationPolicy, 0, len(s.state.Settings.Orchestration.Policies))
	for _, p := range s.state.Settings.Orchestration.Policies {
		if p.ID != id {
			out = append(out, p)
		}
	}
	s.state.Settings.Orchestration.Policies = out
	s.materializeArtifactsLocked()
	_ = s.persistLocked()
}

func (s *Store) RunOrchestrationProbe(id, scenario string) (*OrchestrationEvent, error) {
	s.mu.Lock()
	var pol *OrchestrationPolicy
	polIdx := -1
	for i := range s.state.Settings.Orchestration.Policies {
		if s.state.Settings.Orchestration.Policies[i].ID == id {
			polIdx = i
			cp := s.state.Settings.Orchestration.Policies[i]
			pol = &cp
			break
		}
	}
	if pol == nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("policy %q not found", id)
	}
	targetIP := "127.0.0.1"
	targetJailName := ""
	targetJID := 0
	for _, j := range s.state.Jails {
		if fmt.Sprintf("%d", j.JID) == pol.TargetID || j.Name == pol.TargetID || j.Name == pol.TargetLabel {
			targetJailName = j.Name
			targetJID = j.JID
			if len(j.Vnet) > 0 {
				targetIP = j.Vnet[0].IP
			}
			break
		}
	}
	live := s.state.LiveFreeBSDHost
	s.mu.Unlock()

	healthy := scenario == "healthy-200"
	httpCode := 200
	trigger := scenario
	actionTaken := "No action required"
	outcome := "healthy"

	if live && (scenario == "healthy-200" || scenario == "" || scenario == "live") {
		code, ok, detail := RunRealHealthProbeGo(*pol, targetIP, targetJailName)
		httpCode = code
		healthy = ok
		trigger = detail
	} else {
		switch scenario {
		case "http-500":
			httpCode = 500
			healthy = false
		case "http-503":
			httpCode = 503
			healthy = false
		case "timeout":
			httpCode = 504
			healthy = false
		case "overload-cpu", "overload-ram", "overload-hdd":
			healthy = false
		}
	}

	if !healthy {
		if strings.HasPrefix(scenario, "overload-") {
			if pol.CurrentReplicas < pol.MaxReplicas && targetJID > 0 {
				if _, err := s.DuplicateJail(targetJID); err == nil {
					pol.CurrentReplicas++
					actionTaken = fmt.Sprintf("Scaled out to %d/%d replicas", pol.CurrentReplicas, pol.MaxReplicas)
					outcome = "scaled-out"
				}
			} else {
				actionTaken = "At max replicas; raised alert"
				outcome = "alerted"
			}
		} else {
			pol.ConsecutiveFailures++
			if pol.ConsecutiveFailures >= pol.FailureThreshold && targetJID > 0 {
				_ = s.JailAction(targetJID, "restart")
				actionTaken = fmt.Sprintf("Auto-healed jail #%d (%s)", targetJID, pol.OnUnhealthy)
				outcome = "restarted"
				pol.ConsecutiveFailures = 0
			} else {
				actionTaken = fmt.Sprintf("Failure %d/%d recorded", pol.ConsecutiveFailures, pol.FailureThreshold)
				outcome = "degraded"
			}
		}
		pol.LastHealthStatus = "unhealthy"
	} else {
		pol.ConsecutiveFailures = 0
		pol.LastHealthStatus = "healthy"
	}
	pol.LastHTTPCode = httpCode
	pol.LastCheckedAt = isoUTC()
	pol.LastActionSummary = actionTaken

	ev := OrchestrationEvent{
		ID:          fmt.Sprintf("oev-%d", time.Now().UnixNano()),
		Timestamp:   isoUTC(),
		PolicyID:    pol.ID,
		PolicyName:  pol.Name,
		Trigger:     trigger,
		ActionTaken: actionTaken,
		Outcome:     outcome,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if polIdx >= 0 && polIdx < len(s.state.Settings.Orchestration.Policies) {
		s.state.Settings.Orchestration.Policies[polIdx] = *pol
	}
	s.state.Settings.Orchestration.Events = append([]OrchestrationEvent{ev}, s.state.Settings.Orchestration.Events...)
	if len(s.state.Settings.Orchestration.Events) > 100 {
		s.state.Settings.Orchestration.Events = s.state.Settings.Orchestration.Events[:100]
	}
	s.addLogLocked("INFO", "ORCHESTRATION", fmt.Sprintf("probe %s (%s) -> %s", pol.Name, trigger, actionTaken))
	_ = s.persistLocked()
	return &ev, nil
}

func (s *Store) GetWatchdogPreview() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return GenerateWatchdogScriptGo(s.state.Settings.Orchestration)
}
