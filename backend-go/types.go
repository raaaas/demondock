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
	JID           int                     `json:"jid"`
	Name          string                  `json:"name"`
	Hostname      string                  `json:"hostname"`
	State         string                  `json:"state"`
	OriginImage   string                  `json:"originImage"`
	SourceType    string                  `json:"sourceType"`
	StackName     string                  `json:"stackName,omitempty"`
	CPUPct        float64                 `json:"cpuPct"`
	CPULimitPct   int                     `json:"cpuLimitPct"`
	MemUsedMB     int                     `json:"memUsedMb"`
	MemLimitMB    int                     `json:"memLimitMb"`
	BaseTemplate  string                  `json:"baseTemplate"`
	Linuxulator   bool                    `json:"linuxulator"`
	ReadOnlyRoot  bool                    `json:"readOnlyRoot"`
	RestartPolicy string                  `json:"restartPolicy"`
	User          string                  `json:"user"`
	Workdir       string                  `json:"workdir"`
	Cmd           string                  `json:"cmd"`
	Env           map[string]string       `json:"env"`
	Vnet          []JailNetworkAttachment `json:"vnet"`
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

type HostSettings struct {
	Zpool              string `json:"zpool"`
	BaseRelease        string `json:"baseRelease"`
	LinuxulatorEnabled bool   `json:"linuxulatorEnabled"`
	DefaultPfPolicy    string `json:"defaultPfPolicy"`
	EnforceRctl        bool   `json:"enforceRctl"`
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
	SourcePath      string `json:"sourcePath"`
	DefaultJailName string `json:"defaultJailName,omitempty"`
	StackName       string `json:"stackName,omitempty"`
	Content         string `json:"content"`
}
