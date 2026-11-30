package main

type EnvironmentNode struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Hostname       string `json:"hostname"`
	EndpointURL    string `json:"endpointUrl"`
	FreeBSDRelease string `json:"freebsdRelease"`
	Arch           string `json:"arch"`
	Zpool          string `json:"zpool"`
	CPUModel       string `json:"cpuModel"`
	Cores          int    `json:"cores"`
	RAMTotalGB     int    `json:"ramTotalGb"`
	Status         string `json:"status"`
	LiveExec       bool   `json:"liveExec"`
}

type JailVolumeMount struct {
	Source     string `json:"source"`
	Target     string `json:"target"`
	ZfsDataset string `json:"zfsDataset"`
	Mode       string `json:"mode"`
	Kind       string `json:"kind"`
	Recordsize string `json:"recordsize,omitempty"`
}

type JailPortBinding struct {
	HostIP   string `json:"hostIp"`
	HostPort int    `json:"hostPort"`
	JailPort int    `json:"jailPort"`
	Protocol string `json:"protocol"`
}

type JailNetworkAttachment struct {
	NetworkName  string `json:"networkName"`
	Bridge       string `json:"bridge"`
	EpairHost    string `json:"epairHost"`
	EpairJail    string `json:"epairJail"`
	IP           string `json:"ip"`
	Subnet       string `json:"subnet"`
	Gateway      string `json:"gateway"`
	InternalOnly bool   `json:"internalOnly"`
}

type ZfsSnapshot struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Dataset   string `json:"dataset"`
	CreatedAt string `json:"createdAt"`
	SizeMB    int    `json:"sizeMb"`
}

type JailRecord struct {
	JID             int                     `json:"jid"`
	Name            string                  `json:"name"`
	Hostname        string                  `json:"hostname"`
	State           string                  `json:"state"`
	OriginImage     string                  `json:"originImage"`
	SourceType      string                  `json:"sourceType"`
	StackName       string                  `json:"stackName,omitempty"`
	CPUPct          float64                 `json:"cpuPct"`
	CPULimitPct     int                     `json:"cpuLimitPct"`
	MemUsedMB       int                     `json:"memUsedMb"`
	MemLimitMB      int                     `json:"memLimitMb"`
	HddUsedGB       float64                 `json:"hddUsedGb,omitempty"`
	HddLimitGB      int                     `json:"hddLimitGb,omitempty"`
	ReplicaOf       string                  `json:"replicaOf,omitempty"`
	HealthStatus    string                  `json:"healthStatus,omitempty"`
	BaseTemplate    string                  `json:"baseTemplate"`
	Linuxulator     bool                    `json:"linuxulator"`
	ReadOnlyRoot    bool                    `json:"readOnlyRoot"`
	RestartPolicy   string                  `json:"restartPolicy"`
	User            string                  `json:"user"`
	Workdir         string                  `json:"workdir"`
	Cmd             string                  `json:"cmd"`
	Env             map[string]string       `json:"env"`
	Vnet            []JailNetworkAttachment `json:"vnet"`
	Volumes         []JailVolumeMount       `json:"volumes"`
	Ports           []JailPortBinding       `json:"ports"`
	BindMode        string                  `json:"bindMode,omitempty"`
	BindAddress     string                  `json:"bindAddress,omitempty"`
	PortAuthEnabled bool                    `json:"portAuthEnabled,omitempty"`
	PortAuthUser    string                  `json:"portAuthUser,omitempty"`
	RcServiceName   string                  `json:"rcServiceName"`
	RcScript        string                  `json:"rcScript"`
	JailConf        string                  `json:"jailConf"`
	FstabConf       string                  `json:"fstabConf"`
	PfRules         []string                `json:"pfRules"`
	ZfsDataset      string                  `json:"zfsDataset"`
	Snapshots       []ZfsSnapshot           `json:"snapshots"`
	Logs            []string                `json:"logs"`
	CreatedAt       string                  `json:"createdAt"`
}

type ProxyDomain struct {
	ID               string `json:"id"`
	Domain           string `json:"domain"`
	TargetJailJID    int    `json:"targetJailJid"`
	TargetJailName   string `json:"targetJailName"`
	UpstreamIP       string `json:"upstreamIp"`
	UpstreamPort     int    `json:"upstreamPort"`
	SSL              bool   `json:"ssl"`
	ForceHTTPS       bool   `json:"forceHttps"`
	HTTP2            bool   `json:"http2"`
	Websockets       bool   `json:"websockets"`
	BasicAuthEnabled bool   `json:"basicAuthEnabled"`
	BasicAuthUser    string `json:"basicAuthUser,omitempty"`
	Enabled          bool   `json:"enabled"`
	CreatedAt        string `json:"createdAt"`
}

type VnetBridge struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	BridgeIface  string `json:"bridgeIface"`
	Subnet       string `json:"subnet"`
	Gateway      string `json:"gateway"`
	InternalOnly bool   `json:"internalOnly"`
	Driver       string `json:"driver"`
	MTU          int    `json:"mtu"`
}

type ZfsDataset struct {
	Name        string        `json:"name"`
	Mountpoint  string        `json:"mountpoint"`
	UsedGB      float64       `json:"usedGb"`
	QuotaGB     int           `json:"quotaGb"`
	Compression string        `json:"compression"`
	Recordsize  string        `json:"recordsize"`
	OwnerJail   string        `json:"ownerJail,omitempty"`
	ReadOnly    bool          `json:"readOnly,omitempty"`
	Snapshots   []ZfsSnapshot `json:"snapshots,omitempty"`
}

type BaseTemplate struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Release          string   `json:"release"`
	Kind             string   `json:"kind"`
	SizeMB           int      `json:"sizeMb"`
	Packages         []string `json:"packages"`
	CreatedAt        string   `json:"createdAt"`
	SourceDockerfile string   `json:"sourceDockerfile,omitempty"`
}

type CatalogApp struct {
	ID               string `json:"id"`
	Title            string `json:"title"`
	Category         string `json:"category"`
	Description      string `json:"description"`
	Mode             string `json:"mode"`
	DefaultStackName string `json:"defaultStackName"`
	OriginTag        string `json:"originTag"`
	Source           string `json:"source"`
}

type PfRule struct {
	ID        string `json:"id"`
	Order     int    `json:"order"`
	Action    string `json:"action"`
	Direction string `json:"direction"`
	Iface     string `json:"iface"`
	Proto     string `json:"proto"`
	Src       string `json:"src"`
	Dst       string `json:"dst"`
	Port      string `json:"port"`
	Comment   string `json:"comment"`
	Enabled   bool   `json:"enabled"`
	Hits      int    `json:"hits"`
}

type ComposeStack struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	SourceFormat string   `json:"sourceFormat,omitempty"`
	RawYaml      string   `json:"rawYaml"`
	Networks     []string `json:"networks"`
	Volumes      []string `json:"volumes"`
	ServiceNames []string `json:"serviceNames"`
	JailJids     []int    `json:"jailJids"`
	CreatedAt    string   `json:"createdAt"`
	Status       string   `json:"status"`
}

type HostDaemon struct {
	ID          string   `json:"id"`
	Category    string   `json:"category"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Status      string   `json:"status"`
	Summary     string   `json:"summary"`
	MetricLeft  string   `json:"metricLeft"`
	MetricRight string   `json:"metricRight"`
	TuningNote  string   `json:"tuningNote,omitempty"`
	PortLabel   string   `json:"portLabel,omitempty"`
	Actions     []string `json:"actions"`
}

type SyslogEntry struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Category  string `json:"category"`
	Message   string `json:"message"`
}

type TerminalSession struct {
	ID      string `json:"id"`
	User    string `json:"user"`
	Group   string `json:"group"`
	TTY     string `json:"tty"`
	FromIP  string `json:"fromIp"`
	Command string `json:"command"`
	Idle    string `json:"idle"`
	Tone    string `json:"tone"`
}

type ArtifactFileEntry struct {
	RelativePath string `json:"relativePath"`
	SizeBytes    int    `json:"sizeBytes"`
	Category     string `json:"category"`
}

// ==================== PLATFORM SETTINGS TYPES (11 TABS) ====================

type BsdServicePackage struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	PkgName          string `json:"pkgName"`
	PortOrigin       string `json:"portOrigin"`
	Category         string `json:"category"`
	Summary          string `json:"summary"`
	DefaultPort      int    `json:"defaultPort"`
	FreeBSDSupported bool   `json:"freebsdSupported"`
	Installed        bool   `json:"installed"`
	IsProxyEngine    bool   `json:"isProxyEngine,omitempty"`
	ProxyKey         string `json:"proxyKey,omitempty"`
}

type CustomSourceInstall struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	SourceType    string `json:"sourceType"`
	URL           string `json:"url"`
	InstallTarget string `json:"installTarget"`
	InstallMethod string `json:"installMethod"`
	SHA256        string `json:"sha256,omitempty"`
	Status        string `json:"status"`
	CreatedAt     string `json:"createdAt"`
}

type AiEndpointConfig struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	BaseURL       string `json:"baseUrl"`
	APIKeyEnvVar  string `json:"apiKeyEnvVar"`
	ThinkingLevel string `json:"thinkingLevel"`
	RoleHint      string `json:"roleHint"`
	Enabled       bool   `json:"enabled"`
	EnvConfigured bool   `json:"envConfigured,omitempty"`
}

type AiAreaRouting struct {
	Thinking string `json:"thinking"`
	Working  string `json:"working"`
	Audit    string `json:"audit"`
	Triage   string `json:"triage"`
}

type AiPlatformSettings struct {
	Endpoints []AiEndpointConfig `json:"endpoints"`
	Routing   AiAreaRouting      `json:"routing"`
}

type AlertRuleConfig struct {
	Event       string `json:"event"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Email       bool   `json:"email"`
	Telegram    bool   `json:"telegram"`
}

type AlertsSettings struct {
	AdminEmail               string            `json:"adminEmail"`
	CcEmails                 string            `json:"ccEmails"`
	MailTransport            string            `json:"mailTransport"`
	SmtpHost                 string            `json:"smtpHost"`
	SmtpPort                 int               `json:"smtpPort"`
	SmtpFrom                 string            `json:"smtpFrom"`
	SmtpUseTLS               bool              `json:"smtpUseTls"`
	SmtpUserEnvVar           string            `json:"smtpUserEnvVar"`
	SmtpPassEnvVar           string            `json:"smtpPassEnvVar"`
	SmtpSecretConfigured     bool              `json:"smtpSecretConfigured,omitempty"`
	TelegramEnabled          bool              `json:"telegramEnabled"`
	TelegramChatID           string            `json:"telegramChatId"`
	TelegramBotTokenEnvVar   string            `json:"telegramBotTokenEnvVar"`
	TelegramSilent           bool              `json:"telegramSilent"`
	TelegramSecretConfigured bool              `json:"telegramSecretConfigured,omitempty"`
	Rules                    []AlertRuleConfig `json:"rules"`
	LastTestSummary          string            `json:"lastTestSummary,omitempty"`
}

type LogRotationSettings struct {
	SyslogLevel        string `json:"syslogLevel"`
	Schedule           string `json:"schedule"`
	MaxSizeMB          int    `json:"maxSizeMb"`
	RetainCount        int    `json:"retainCount"`
	RetainDays         int    `json:"retainDays"`
	Compression        string `json:"compression"`
	RotateJails        bool   `json:"rotateJails"`
	RotatePflog        bool   `json:"rotatePflog"`
	RotateProxy        bool   `json:"rotateProxy"`
	RotateAudit        bool   `json:"rotateAudit"`
	RemoteSyslogTarget string `json:"remoteSyslogTarget"`
}

type ScopedUserPermissions struct {
	EditStacks         bool `json:"editStacks"`
	ManageDomains      bool `json:"manageDomains"`
	ControlJails       bool `json:"controlJails"`
	ViewLogsAndShell   bool `json:"viewLogsAndShell"`
	ManageFirewall     bool `json:"manageFirewall"`
	ManageHostSettings bool `json:"manageHostSettings"`
}

type ScopedUserAccount struct {
	ID             string                `json:"id"`
	Username       string                `json:"username"`
	Email          string                `json:"email"`
	Role           string                `json:"role"`
	Enabled        bool                  `json:"enabled"`
	AllowedDomains []string              `json:"allowedDomains"`
	AllowedStacks  []string              `json:"allowedStacks"`
	Permissions    ScopedUserPermissions `json:"permissions"`
	CreatedAt      string                `json:"createdAt"`
}

type BasicPolicyRules struct {
	DefaultDenyInboundPf      bool   `json:"defaultDenyInboundPf"`
	BlockPrivilegedContainers bool   `json:"blockPrivilegedContainers"`
	EnforceReadOnlyWebRoot    bool   `json:"enforceReadOnlyWebRoot"`
	RequireHttpsTls13         bool   `json:"requireHttpsTls13"`
	RequirePortBasicAuth      bool   `json:"requirePortBasicAuth"`
	EnforceRctlQuotas         bool   `json:"enforceRctlQuotas"`
	AutoSnapshotBeforeDeploy  bool   `json:"autoSnapshotBeforeDeploy"`
	MaxFailedLogins           int    `json:"maxFailedLogins"`
	SessionTimeoutHours       int    `json:"sessionTimeoutHours"`
	AllowedAdminCidrs         string `json:"allowedAdminCidrs"`
}

type PkgRepoEntry struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Ecosystem     string `json:"ecosystem"`
	URL           string `json:"url"`
	MirrorType    string `json:"mirrorType"`
	SignatureType string `json:"signatureType"`
	Priority      int    `json:"priority"`
	Enabled       bool   `json:"enabled"`
	BuiltIn       bool   `json:"builtIn,omitempty"`
}

type BackupRemoteTarget struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Provider           string `json:"provider"`
	RemotePath         string `json:"remotePath"`
	AuthEnvVar         string `json:"authEnvVar"`
	BandwidthLimitMbps int    `json:"bandwidthLimitMbps"`
	UploadAfterBackup  bool   `json:"uploadAfterBackup"`
	AutoPruneRemote    bool   `json:"autoPruneRemote"`
	Enabled            bool   `json:"enabled"`
	EnvConfigured      bool   `json:"envConfigured,omitempty"`
}

type BackupRemoteUpload struct {
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
	Status     string `json:"status"`
}

type BackupRecord struct {
	ID            string               `json:"id"`
	Timestamp     string               `json:"timestamp"`
	Scope         string               `json:"scope"`
	SizeMB        int                  `json:"sizeMb"`
	Compression   string               `json:"compression"`
	Encrypted     bool                 `json:"encrypted"`
	LocalState    string               `json:"localState"`
	RemoteUploads []BackupRemoteUpload `json:"remoteUploads"`
}

type BackupSettings struct {
	Enabled                   bool                 `json:"enabled"`
	Schedule                  string               `json:"schedule"`
	TimeUTC                   string               `json:"timeUtc"`
	Compression               string               `json:"compression"`
	EncryptArchives           bool                 `json:"encryptArchives"`
	EncryptionEnvVar          string               `json:"encryptionEnvVar"`
	EncryptionSecretConfigured bool                `json:"encryptionSecretConfigured,omitempty"`
	IncludeJails              bool                 `json:"includeJails"`
	IncludeVolumes            bool                 `json:"includeVolumes"`
	IncludeConfigs            bool                 `json:"includeConfigs"`
	IncludeProxyCerts         bool                 `json:"includeProxyCerts"`
	KeepHourly                int                  `json:"keepHourly"`
	KeepDaily                 int                  `json:"keepDaily"`
	KeepWeekly                int                  `json:"keepWeekly"`
	KeepMonthly               int                  `json:"keepMonthly"`
	DeleteLocalAfterDays      int                  `json:"deleteLocalAfterDays"`
	DeleteRemoteAfterDays     int                  `json:"deleteRemoteAfterDays"`
	MaxLocalStorageGB         int                  `json:"maxLocalStorageGb"`
	Remotes                   []BackupRemoteTarget `json:"remotes"`
	History                   []BackupRecord       `json:"history"`
}

type SslCertificateRecord struct {
	ID               string   `json:"id"`
	PrimaryDomain    string   `json:"primaryDomain"`
	SANs             []string `json:"sans"`
	ChallengeMode    string   `json:"challengeMode"`
	DnsProvider      string   `json:"dnsProvider,omitempty"`
	DnsAPIEnvVar     string   `json:"dnsApiEnvVar,omitempty"`
	DnsEnvConfigured bool     `json:"dnsEnvConfigured,omitempty"`
	ProxyEngine      string   `json:"proxyEngine"`
	BehindCloud      bool     `json:"behindCloud"`
	ForceHTTPS       bool     `json:"forceHttps"`
	HstsEnabled      bool     `json:"hstsEnabled"`
	Http2Enabled     bool     `json:"http2Enabled"`
	Wildcard         bool     `json:"wildcard"`
	Status           string   `json:"status"`
	Issuer           string   `json:"issuer"`
	KeyType          string   `json:"keyType"`
	IssuedAt         string   `json:"issuedAt"`
	ExpiresAt        string   `json:"expiresAt"`
	AutoRenew        bool     `json:"autoRenew"`
	LastDeployHook   string   `json:"lastDeployHook"`
}

type SslPlatformSettings struct {
	AcmeEmail             string                 `json:"acmeEmail"`
	CaProvider            string                 `json:"caProvider"`
	KeyType               string                 `json:"keyType"`
	AutoRenewEnabled      bool                   `json:"autoRenewEnabled"`
	RenewBeforeDays       int                    `json:"renewBeforeDays"`
	BehindCloudDefault    bool                   `json:"behindCloudDefault"`
	TrustCloudflareIPs    bool                   `json:"trustCloudflareIps"`
	ProxyProtocolV2       bool                   `json:"proxyProtocolV2"`
	RealIPHeader          string                 `json:"realIpHeader"`
	TrustedProxyCidrs     string                 `json:"trustedProxyCidrs"`
	DefaultDnsProvider    string                 `json:"defaultDnsProvider"`
	DefaultDnsEnvVar      string                 `json:"defaultDnsEnvVar"`
	DefaultDnsEnvConfigured bool                 `json:"defaultDnsEnvConfigured,omitempty"`
	Certificates          []SslCertificateRecord `json:"certificates"`
}

type DockerSearchResultItem struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	StarCount   int    `json:"starCount"`
	PullCount   int64  `json:"pullCount,omitempty"`
	IsOfficial  bool   `json:"isOfficial"`
	IsAutomated bool   `json:"isAutomated,omitempty"`
	DefaultTag  string `json:"defaultTag"`
	DefaultPort int    `json:"defaultPort"`
	Registry    string `json:"registry"`
}

type DockerRegistryEntry struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	Username           string `json:"username"`
	TokenEnvVar        string `json:"tokenEnvVar"`
	TokenEnvConfigured bool   `json:"tokenEnvConfigured,omitempty"`
	IsDefault          bool   `json:"isDefault"`
	InsecureSkipTLS    bool   `json:"insecureSkipTls"`
	Enabled            bool   `json:"enabled"`
}

type DockerRegistrySettings struct {
	DockerHubUsername        string                `json:"dockerHubUsername"`
	DockerHubTokenEnvVar     string                `json:"dockerHubTokenEnvVar"`
	DockerHubTokenConfigured bool                  `json:"dockerHubTokenConfigured,omitempty"`
	RegistryMirrorURL        string                `json:"registryMirrorUrl"`
	HTTPProxy                string                `json:"httpProxy"`
	HTTPSProxy               string                `json:"httpsProxy"`
	NoProxy                  string                `json:"noProxy"`
	MaxConcurrentPulls       int                   `json:"maxConcurrentPulls"`
	PullTimeoutSec           int                   `json:"pullTimeoutSec"`
	Registries               []DockerRegistryEntry `json:"registries"`
}

type OrchestrationPolicy struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	Enabled              bool   `json:"enabled"`
	TargetType           string `json:"targetType"`
	TargetID             string `json:"targetId"`
	TargetLabel          string `json:"targetLabel"`
	CPULimitPct          int    `json:"cpuLimitPct"`
	CPUTriggerPct        int    `json:"cpuTriggerPct"`
	RAMLimitMB           int    `json:"ramLimitMb"`
	RAMTriggerPct        int    `json:"ramTriggerPct"`
	HddLimitGB           int    `json:"hddLimitGb"`
	HddTriggerPct        int    `json:"hddTriggerPct"`
	OnLimitReached       string `json:"onLimitReached"`
	MinReplicas          int    `json:"minReplicas"`
	MaxReplicas          int    `json:"maxReplicas"`
	CurrentReplicas      int    `json:"currentReplicas"`
	CooldownSec          int    `json:"cooldownSec"`
	ScaleDownIdleMin     int    `json:"scaleDownIdleMin"`
	HealthCheckEnabled   bool   `json:"healthCheckEnabled"`
	HealthProtocol       string `json:"healthProtocol"`
	HealthPath           string `json:"healthPath"`
	HealthPort           int    `json:"healthPort"`
	HealthIntervalSec    int    `json:"healthIntervalSec"`
	HealthTimeoutSec     int    `json:"healthTimeoutSec"`
	FailureThreshold     int    `json:"failureThreshold"`
	TriggerMode          string `json:"triggerMode"`
	UnhealthyStatusCodes []int  `json:"unhealthyStatusCodes"`
	OnUnhealthy          string `json:"onUnhealthy"`
	ConsecutiveFailures  int    `json:"consecutiveFailures"`
	LastHealthStatus     string `json:"lastHealthStatus"`
	LastHTTPCode         int    `json:"lastHttpCode,omitempty"`
	LastCheckedAt        string `json:"lastCheckedAt,omitempty"`
	LastActionSummary    string `json:"lastActionSummary,omitempty"`
}

type OrchestrationEvent struct {
	ID          string `json:"id"`
	Timestamp   string `json:"timestamp"`
	PolicyID    string `json:"policyId"`
	PolicyName  string `json:"policyName"`
	Trigger     string `json:"trigger"`
	ActionTaken string `json:"actionTaken"`
	Outcome     string `json:"outcome"`
}

type OrchestrationSettings struct {
	WatchdogEnabled         bool                  `json:"watchdogEnabled"`
	DefaultCheckIntervalSec int                   `json:"defaultCheckIntervalSec"`
	MaxHostReplicasTotal    int                   `json:"maxHostReplicasTotal"`
	LoadBalanceStrategy     string                `json:"loadBalanceStrategy"`
	Policies                []OrchestrationPolicy `json:"policies"`
	Events                  []OrchestrationEvent  `json:"events"`
}

type HostSettings struct {
	Zpool              string                 `json:"zpool"`
	BaseRelease        string                 `json:"baseRelease"`
	LinuxulatorEnabled bool                   `json:"linuxulatorEnabled"`
	DefaultPfPolicy    string                 `json:"defaultPfPolicy"`
	EnforceRctl        bool                   `json:"enforceRctl"`
	ActiveProxyEngine  string                 `json:"activeProxyEngine"`
	BsdServices        []BsdServicePackage    `json:"bsdServices"`
	CustomInstalls     []CustomSourceInstall  `json:"customInstalls"`
	SSL                SslPlatformSettings    `json:"ssl"`
	Docker             DockerRegistrySettings `json:"docker"`
	Orchestration      OrchestrationSettings  `json:"orchestration"`
	AI                 AiPlatformSettings     `json:"ai"`
	Alerts             AlertsSettings         `json:"alerts"`
	LogRotation        LogRotationSettings    `json:"logRotation"`
	ScopedUsers        []ScopedUserAccount    `json:"scopedUsers"`
	Policies           BasicPolicyRules       `json:"policies"`
	PkgRepos           []PkgRepoEntry         `json:"pkgRepos"`
	Backups            BackupSettings         `json:"backups"`
}

type BackendState struct {
	ActiveEnvironmentID string              `json:"activeEnvironmentId"`
	Environments        []EnvironmentNode   `json:"environments"`
	Settings            HostSettings        `json:"settings"`
	Jails               []JailRecord        `json:"jails"`
	Domains             []ProxyDomain       `json:"domains"`
	Stacks              []ComposeStack      `json:"stacks"`
	Bridges             []VnetBridge        `json:"bridges"`
	Datasets            []ZfsDataset        `json:"datasets"`
	Templates           []BaseTemplate      `json:"templates"`
	PfRules             []PfRule            `json:"pfRules"`
	Daemons             []HostDaemon        `json:"daemons"`
	Logs                []SyslogEntry       `json:"logs"`
	Sessions            []TerminalSession   `json:"sessions"`
	Artifacts           []ArtifactFileEntry `json:"artifacts"`
	LiveFreeBSDHost     bool                `json:"liveFreeBsdHost"`
}

type CopyDirective struct {
	Src       string `json:"src"`
	Dest      string `json:"dest"`
	FromStage string `json:"fromStage,omitempty"`
}

type HealthcheckSpec struct {
	Cmd      string `json:"cmd"`
	Interval string `json:"interval,omitempty"`
	Timeout  string `json:"timeout,omitempty"`
	Retries  int    `json:"retries,omitempty"`
}

type TranspiledServiceSpec struct {
	ServiceName    string                  `json:"serviceName"`
	JailName       string                  `json:"jailName"`
	Hostname       string                  `json:"hostname"`
	OriginImage    string                  `json:"originImage"`
	BaseTemplate   string                  `json:"baseTemplate"`
	Linuxulator    bool                    `json:"linuxulator"`
	ReadOnlyRoot   bool                    `json:"readOnlyRoot"`
	RestartPolicy  string                  `json:"restartPolicy"`
	User           string                  `json:"user"`
	Workdir        string                  `json:"workdir"`
	Cmd            string                  `json:"cmd"`
	Env            map[string]string       `json:"env"`
	PkgInstalls    []string                `json:"pkgInstalls"`
	RunCommands    []string                `json:"runCommands"`
	CopyDirectives []CopyDirective         `json:"copyDirectives"`
	BuildStages    []string                `json:"buildStages,omitempty"`
	StopSignal     string                  `json:"stopSignal,omitempty"`
	Healthcheck    *HealthcheckSpec        `json:"healthcheck,omitempty"`
	HostsEntries   []string                `json:"hostsEntries,omitempty"`
	CPULimitPct    int                     `json:"cpuLimitPct"`
	MemLimitMB     int                     `json:"memLimitMb"`
	DependsOn      []string                `json:"dependsOn"`
	Networks       []JailNetworkAttachment `json:"networks"`
	Volumes        []JailVolumeMount       `json:"volumes"`
	Ports          []JailPortBinding       `json:"ports"`
	ZfsDataset     string                  `json:"zfsDataset"`
	RcServiceName  string                  `json:"rcServiceName"`
	RcScript       string                  `json:"rcScript"`
	JailConf       string                  `json:"jailConf"`
	FstabConf      string                  `json:"fstabConf"`
	PfRules        []string                `json:"pfRules"`
}

type TranspileResult struct {
	OK                     bool                    `json:"ok"`
	Mode                   string                  `json:"mode"`
	StackName              string                  `json:"stackName"`
	Errors                 []string                `json:"errors"`
	Warnings               []string                `json:"warnings"`
	Services               []TranspiledServiceSpec `json:"services"`
	Networks               []VnetBridge            `json:"networks"`
	Datasets               []ZfsDataset            `json:"datasets"`
	CombinedJailConf       string                  `json:"combinedJailConf"`
	CombinedRcScripts      string                  `json:"combinedRcScripts"`
	CombinedFstab          string                  `json:"combinedFstab"`
	CombinedPfRules        string                  `json:"combinedPfRules"`
	ZfsProvisionScript     string                  `json:"zfsProvisionScript"`
	NetworkBootstrapScript string                  `json:"networkBootstrapScript,omitempty"`
}

type TranspilerPreset struct {
	ID              string `json:"id"`
	Label           string `json:"label"`
	Mode            string `json:"mode"`
	Description     string `json:"description"`
	SourcePath      string `json:"sourcePath,omitempty"`
	DefaultJailName string `json:"defaultJailName,omitempty"`
	StackName       string `json:"stackName,omitempty"`
	Content         string `json:"content"`
}
