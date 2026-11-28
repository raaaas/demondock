package main

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type TranspileOptions struct {
	DefaultJailName  string
	StackName        string
	Zpool            string
	BaseRelease      string
	StartIPOctet     int
	StartBridgeIndex int
	StartEpairIndex  int
}

var nonAlnumUnderscore = regexp.MustCompile(`[^a-z0-9_]+`)
var nonAlnumDash = regexp.MustCompile(`[^a-z0-9-]+`)
var multiDash = regexp.MustCompile(`-+`)

func SanitizeJailID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = nonAlnumUnderscore.ReplaceAllString(s, "_")
	s = strings.Trim(s, "_")
	if s == "" {
		return "jail_svc"
	}
	if s[0] >= '0' && s[0] <= '9' {
		s = "j_" + s
	}
	return s
}

func SanitizeHostname(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = nonAlnumDash.ReplaceAllString(s, "-")
	s = multiDash.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "jail-svc"
	}
	return s
}

func detectLinuxulator(image string) (bool, string) {
	lower := strings.ToLower(image)
	if strings.Contains(lower, "debian") ||
		strings.Contains(lower, "bookworm") ||
		strings.Contains(lower, "ubuntu") ||
		strings.Contains(lower, "centos") ||
		strings.Contains(lower, "rocky") ||
		strings.Contains(lower, "fedora") ||
		strings.Contains(lower, "glibc") {
		return true, "linuxulator-c7"
	}
	return false, "14.1-RELEASE-base"
}

func inferZfsRecordsize(image, volName, target string) string {
	joined := strings.ToLower(image + " " + volName + " " + target)
	switch {
	case strings.Contains(joined, "postgres") || strings.Contains(joined, "mariadb") || strings.Contains(joined, "mysql"):
		return "16k"
	case strings.Contains(joined, "redis") || strings.Contains(joined, "valkey") || strings.Contains(joined, "etcd"):
		return "8k"
	case strings.Contains(joined, "media") || strings.Contains(joined, "backup") || strings.Contains(joined, "ftp"):
		return "1M"
	default:
		return "128k"
	}
}

func parseMemoryMB(raw string) int {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return 2048
	}
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "GB") || strings.HasSuffix(s, "G"):
		mult = 1024
		s = strings.TrimRight(s, "GB")
	case strings.HasSuffix(s, "MB") || strings.HasSuffix(s, "M"):
		mult = 1
		s = strings.TrimRight(s, "MB")
	case strings.HasSuffix(s, "KB") || strings.HasSuffix(s, "K"):
		mult = 1.0 / 1024.0
		s = strings.TrimRight(s, "KB")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v <= 0 {
		return 2048
	}
	out := int(v * mult)
	if out < 128 {
		return 128
	}
	return out
}

func parsePortSpec(spec string) *JailPortBinding {
	clean := strings.Trim(strings.TrimSpace(spec), `"'`)
	if clean == "" {
		return nil
	}
	proto := "tcp"
	if strings.HasSuffix(clean, "/udp") {
		proto = "udp"
		clean = strings.TrimSuffix(clean, "/udp")
	} else {
		clean = strings.TrimSuffix(clean, "/tcp")
	}
	parts := strings.Split(clean, ":")
	hostIP := "0.0.0.0"
	var hp, jp int
	var err1, err2 error
	switch len(parts) {
	case 1:
		hp, err1 = strconv.Atoi(parts[0])
		jp, err2 = hp, err1
	case 2:
		hp, err1 = strconv.Atoi(parts[0])
		jp, err2 = strconv.Atoi(parts[1])
	default:
		hostIP = parts[0]
		hp, err1 = strconv.Atoi(parts[1])
		jp, err2 = strconv.Atoi(parts[2])
	}
	if err1 != nil || err2 != nil || hp <= 0 || jp <= 0 {
		return nil
	}
	return &JailPortBinding{
		HostIP:   hostIP,
		HostPort: hp,
		JailPort: jp,
		Protocol: proto,
	}
}

func parseVolumeSpec(spec, zpool, jailID, originImage string) *JailVolumeMount {
	clean := strings.Trim(strings.TrimSpace(spec), `"'`)
	if clean == "" {
		return nil
	}
	parts := strings.Split(clean, ":")
	if len(parts) < 2 {
		target := parts[0]
		volName := SanitizeJailID(jailID + "_" + strings.ReplaceAll(strings.TrimPrefix(target, "/"), "/", "_"))
		ds := fmt.Sprintf("%s/volumes/%s", zpool, volName)
		return &JailVolumeMount{
			Source:     "/" + ds,
			Target:     target,
			ZfsDataset: ds,
			Mode:       "rw",
			Kind:       "volume",
			Recordsize: inferZfsRecordsize(originImage, volName, target),
		}
	}
	src := strings.TrimSpace(parts[0])
	target := strings.TrimSpace(parts[1])
	mode := "rw"
	if len(parts) >= 3 && strings.TrimSpace(parts[2]) == "ro" {
		mode = "ro"
	}
	isBind := strings.HasPrefix(src, "/") || strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../")
	if isBind {
		normSrc := src
		if strings.HasPrefix(src, "./") {
			normSrc = fmt.Sprintf("/%s/stacks/%s/%s", zpool, jailID, strings.TrimPrefix(src, "./"))
		}
		return &JailVolumeMount{
			Source:     normSrc,
			Target:     target,
			ZfsDataset: fmt.Sprintf("%s/stacks/%s", zpool, jailID),
			Mode:       mode,
			Kind:       "bind",
		}
	}
	volID := SanitizeJailID(src)
	ds := fmt.Sprintf("%s/volumes/%s", zpool, volID)
	return &JailVolumeMount{
		Source:     "/" + ds,
		Target:     target,
		ZfsDataset: ds,
		Mode:       mode,
		Kind:       "volume",
		Recordsize: inferZfsRecordsize(originImage, volID, target),
	}
}

func buildRcScript(svc TranspiledServiceSpec) string {
	restartFlags := ""
	if svc.RestartPolicy != "no" {
		restartFlags = " -r -R 3"
	}
	var envLines []string
	keys := make([]string, 0, len(svc.Env))
	for k := range svc.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		val := strings.ReplaceAll(svc.Env[k], `"`, `\"`)
		envLines = append(envLines, fmt.Sprintf(`export %s="%s"`, k, val))
	}
	envBlock := ""
	if len(envLines) > 0 {
		envBlock = strings.Join(envLines, "\n") + "\n"
	}
	userFlag := ""
	if svc.User != "" && svc.User != "root" {
		userFlag = fmt.Sprintf(" -u %s", svc.User)
	}
	workdirCd := ""
	if svc.Workdir != "" && svc.Workdir != "/" {
		workdirCd = fmt.Sprintf("cd %s && ", svc.Workdir)
	}
	return fmt.Sprintf(`#!/bin/sh
# PROVIDE: %s
# REQUIRE: NETWORKING LOGIN
# KEYWORD: shutdown
# Generated by DaemonDeck Go Backend (BSD rc.subr + daemon(8) supervisor)

. /etc/rc.subr

name="%s"
rcvar="${name}_enable"
pidfile="/var/run/${name}.pid"
command="/usr/sbin/daemon"
%scommand_args="-f%s%s -P ${pidfile} -o /var/log/${name}.log -- /bin/sh -c '%s%s'"

load_rc_config $name
: ${%s_enable:="YES"}
run_rc_command "$1"`,
		svc.RcServiceName,
		svc.RcServiceName,
		envBlock,
		restartFlags,
		userFlag,
		workdirCd,
		strings.ReplaceAll(svc.Cmd, `'`, `'\''`),
		svc.RcServiceName,
	)
}

func buildJailConf(svc TranspiledServiceSpec, zpool string) string {
	var lines []string
	lines = append(lines, fmt.Sprintf("# FreeBSD VNET Jail definition (%s)", svc.OriginImage))
	lines = append(lines, fmt.Sprintf("%s {", svc.JailName))
	lines = append(lines, fmt.Sprintf(`  host.hostname = "%s";`, svc.Hostname))
	lines = append(lines, fmt.Sprintf(`  path = "/%s/jails/%s/root";`, zpool, svc.ServiceName))
	lines = append(lines, `  vnet = "new";`)
	for i, n := range svc.Networks {
		if i == 0 {
			lines = append(lines, fmt.Sprintf(`  vnet.interface = "%s";`, n.EpairJail))
		} else {
			lines = append(lines, fmt.Sprintf(`  vnet.interface += "%s";`, n.EpairJail))
		}
	}
	lines = append(lines, fmt.Sprintf(`  mount.fstab = "/etc/fstab.%s";`, svc.JailName))
	lines = append(lines, `  mount.devfs;`)
	lines = append(lines, `  devfs_ruleset = 5;`)
	lines = append(lines, `  enforce_statfs = 2;`)
	lines = append(lines, `  securelevel = 2;`)
	if svc.Linuxulator {
		lines = append(lines, `  linux = "new";`)
		lines = append(lines, `  mount.linprocfs;`)
		lines = append(lines, `  mount.linsysfs;`)
	}
	for _, n := range svc.Networks {
		epairBase := strings.TrimSuffix(n.EpairHost, "a")
		lines = append(lines, fmt.Sprintf(`  exec.prestart += "ifconfig %s create up && ifconfig %s addm %s";`, epairBase, n.Bridge, n.EpairHost))
		lines = append(lines, fmt.Sprintf(`  exec.start += "ifconfig %s inet %s/24 up";`, n.EpairJail, n.IP))
		lines = append(lines, fmt.Sprintf(`  exec.poststop += "ifconfig %s destroy || true";`, n.EpairHost))
	}
	if len(svc.Networks) > 0 && !svc.Networks[0].InternalOnly {
		lines = append(lines, fmt.Sprintf(`  exec.start += "route add default %s";`, svc.Networks[0].Gateway))
	}
	lines = append(lines, `  exec.start += "/bin/sh /etc/rc";`)
	lines = append(lines, `  exec.stop = "/bin/sh /etc/rc.shutdown";`)
	lines = append(lines, fmt.Sprintf(`  rctl.pcpu = "%d%%";`, svc.CPULimitPct))
	lines = append(lines, fmt.Sprintf(`  rctl.memoryuse = "%dM";`, svc.MemLimitMB))
	lines = append(lines, "}")
	return strings.Join(lines, "\n")
}

func buildFstabConf(svc TranspiledServiceSpec, zpool string) string {
	lines := []string{fmt.Sprintf("# /etc/fstab.%s — ZFS + nullfs/tmpfs Storage Separation", svc.JailName)}
	if len(svc.Volumes) == 0 {
		lines = append(lines, fmt.Sprintf("# Root dataset isolated at /%s/jails/%s/root", zpool, svc.ServiceName))
		return strings.Join(lines, "\n")
	}
	for _, v := range svc.Volumes {
		dst := fmt.Sprintf("/%s/jails/%s/root%s", zpool, svc.ServiceName, v.Target)
		if v.Kind == "tmpfs" {
			lines = append(lines, fmt.Sprintf("tmpfs\t%s\ttmpfs\trw,size=256M\t0\t0", dst))
		} else {
			lines = append(lines, fmt.Sprintf("%s\t%s\tnullfs\t%s\t0\t0", v.Source, dst, v.Mode))
		}
	}
	return strings.Join(lines, "\n")
}

func TranspileDockerfile(source string, opts TranspileOptions) TranspileResult {
	res := TranspileResult{
		Mode:     "dockerfile",
		Errors:   []string{},
		Warnings: []string{},
		Services: []TranspiledServiceSpec{},
		Networks: []VnetBridge{},
		Datasets: []ZfsDataset{},
	}
	if strings.TrimSpace(source) == "" {
		res.Errors = append(res.Errors, "Dockerfile input is empty.")
		return res
	}
	zpool := opts.Zpool
	if zpool == "" {
		zpool = "zroot"
	}
	startIP := opts.StartIPOctet
	if startIP == 0 {
		startIP = 40
	}
	epairIdx := opts.StartEpairIndex
	if epairIdx == 0 {
		epairIdx = 200
	}

	var originImage string
	workdir := "/app"
	user := "root"
	cmd := "/bin/sh /etc/rc"
	env := map[string]string{}
	var ports []JailPortBinding
	var volumes []JailVolumeMount
	var runCmds []string
	var copies []CopyDirective

	for _, rawLine := range strings.Split(source, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		instr := strings.ToUpper(fields[0])
		rest := strings.TrimSpace(line[len(fields[0]):])
		switch instr {
		case "FROM":
			originImage = fields[1]
		case "WORKDIR":
			workdir = fields[1]
		case "USER":
			user = fields[1]
		case "ENV":
			if strings.Contains(rest, "=") {
				kv := strings.SplitN(rest, "=", 2)
				env[strings.TrimSpace(kv[0])] = strings.Trim(strings.TrimSpace(kv[1]), `"'`)
			} else if len(fields) >= 3 {
				env[fields[1]] = strings.Join(fields[2:], " ")
			}
		case "EXPOSE":
			for _, tok := range fields[1:] {
				if p := parsePortSpec(tok); p != nil {
					ports = append(ports, *p)
				}
			}
		case "VOLUME":
			cleaned := strings.NewReplacer("[", "", "]", "", `"`, "", "'", "", ",", " ").Replace(rest)
			for _, target := range strings.Fields(cleaned) {
				if v := parseVolumeSpec(target, zpool, SanitizeJailID(opts.DefaultJailName), originImage); v != nil {
					volumes = append(volumes, *v)
				}
			}
		case "RUN":
			runCmds = append(runCmds, rest)
		case "COPY", "ADD":
			if len(fields) >= 3 {
				copies = append(copies, CopyDirective{Src: fields[1], Dest: fields[len(fields)-1]})
			}
		case "CMD", "ENTRYPOINT":
			if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
				inner := strings.Trim(rest, "[]")
				parts := strings.Split(inner, ",")
				var argv []string
				for _, p := range parts {
					argv = append(argv, strings.Trim(strings.TrimSpace(p), `"'`))
				}
				cmd = strings.Join(argv, " ")
			} else {
				cmd = rest
			}
		}
	}

	if originImage == "" {
		res.Errors = append(res.Errors, "Dockerfile must include a valid FROM instruction.")
		return res
	}

	nameBase := opts.DefaultJailName
	if nameBase == "" {
		imgPart := strings.Split(originImage, ":")[0]
		segs := strings.Split(imgPart, "/")
		nameBase = segs[len(segs)-1] + "-jail"
	}
	serviceSlug := SanitizeHostname(nameBase)
	jailID := SanitizeJailID(serviceSlug)
	linuxulator, baseTpl := detectLinuxulator(originImage)
	if opts.BaseRelease != "" && !linuxulator {
		baseTpl = opts.BaseRelease
	}

	bridge := VnetBridge{
		ID:           "vnet-bridge0",
		Name:         "default_vnet",
		BridgeIface:  "bridge0",
		Subnet:       "10.240.0.0/24",
		Gateway:      "10.240.0.1",
		InternalOnly: false,
		Driver:       "vnet-bridge",
		MTU:          1500,
	}
	netAtt := JailNetworkAttachment{
		NetworkName:  bridge.Name,
		Bridge:       bridge.BridgeIface,
		EpairHost:    fmt.Sprintf("epair%da", epairIdx),
		EpairJail:    fmt.Sprintf("epair%db", epairIdx),
		IP:           fmt.Sprintf("10.240.0.%d", startIP),
		Subnet:       bridge.Subnet,
		Gateway:      bridge.Gateway,
		InternalOnly: false,
	}

	var pfLines []string
	for _, p := range ports {
		pfLines = append(pfLines, fmt.Sprintf("rdr pass on $ext_if proto %s to ($ext_if) port %d -> %s port %d # %s", p.Protocol, p.HostPort, netAtt.IP, p.JailPort, jailID))
	}

	svc := TranspiledServiceSpec{
		ServiceName:    serviceSlug,
		JailName:       jailID,
		Hostname:       serviceSlug + ".datacenter.internal",
		OriginImage:    originImage,
		BaseTemplate:   baseTpl,
		Linuxulator:    linuxulator,
		RestartPolicy:  "unless-stopped",
		User:           user,
		Workdir:        workdir,
		Cmd:            cmd,
		Env:            env,
		PkgInstalls:    []string{},
		RunCommands:    runCmds,
		CopyDirectives: copies,
		CPULimitPct:    200,
		MemLimitMB:     4096,
		DependsOn:      []string{},
		Networks:       []JailNetworkAttachment{netAtt},
		Volumes:        volumes,
		Ports:          ports,
		ZfsDataset:     fmt.Sprintf("%s/jails/%s", zpool, serviceSlug),
		RcServiceName:  jailID + "_svc",
		PfRules:        pfLines,
	}
	svc.RcScript = buildRcScript(svc)
	svc.JailConf = buildJailConf(svc, zpool)
	svc.FstabConf = buildFstabConf(svc, zpool)

	datasets := []ZfsDataset{
		{
			Name:        svc.ZfsDataset,
			Mountpoint:  "/" + svc.ZfsDataset,
			UsedGB:      0.42,
			QuotaGB:     20,
			Compression: "lz4",
			Recordsize:  "128k",
			OwnerJail:   serviceSlug,
		},
	}
	for _, v := range volumes {
		if v.Kind == "volume" {
			datasets = append(datasets, ZfsDataset{
				Name:        v.ZfsDataset,
				Mountpoint:  v.Source,
				UsedGB:      0.10,
				QuotaGB:     50,
				Compression: "lz4",
				Recordsize:  v.Recordsize,
				OwnerJail:   serviceSlug,
			})
		}
	}

	var zfsLines []string
	zfsLines = append(zfsLines, "#!/bin/sh", "set -eu")
	for _, d := range datasets {
		zfsLines = append(zfsLines, fmt.Sprintf("zfs create -p -o compression=%s -o recordsize=%s -o quota=%dG %s", d.Compression, d.Recordsize, d.QuotaGB, d.Name))
	}

	res.OK = true
	res.StackName = serviceSlug
	res.Services = []TranspiledServiceSpec{svc}
	res.Networks = []VnetBridge{bridge}
	res.Datasets = datasets
	res.CombinedJailConf = svc.JailConf
	res.CombinedRcScripts = svc.RcScript
	res.CombinedFstab = svc.FstabConf
	res.CombinedPfRules = strings.Join(append([]string{"# PF NAT & RDR Rules", "nat on $ext_if from 10.240.0.0/24 to any -> ($ext_if)"}, pfLines...), "\n")
	res.ZfsProvisionScript = strings.Join(zfsLines, "\n")
	return res
}

// Lightweight zero-dependency docker-compose.yml parser tailored for services, networks, and volumes.
type rawComposeService struct {
	Image       string
	Restart     string
	ReadOnly    bool
	User        string
	Workdir     string
	Command     string
	Ports       []string
	Volumes     []string
	Tmpfs       []string
	Networks    []string
	DependsOn   []string
	Env         map[string]string
	CPUs        float64
	Memory      string
}

func indentOf(line string) int {
	n := 0
	for _, ch := range line {
		if ch == ' ' {
			n++
		} else {
			break
		}
	}
	return n
}

func TranspileComposeYAML(source string, opts TranspileOptions) TranspileResult {
	res := TranspileResult{
		Mode:     "compose",
		Errors:   []string{},
		Warnings: []string{},
		Services: []TranspiledServiceSpec{},
		Networks: []VnetBridge{},
		Datasets: []ZfsDataset{},
	}
	if strings.TrimSpace(source) == "" {
		res.Errors = append(res.Errors, "docker-compose.yml input is empty.")
		return res
	}

	zpool := opts.Zpool
	if zpool == "" {
		zpool = "zroot"
	}
	bridgeIdx := opts.StartBridgeIndex
	if bridgeIdx == 0 {
		bridgeIdx = 10
	}
	epairIdx := opts.StartEpairIndex
	if epairIdx == 0 {
		epairIdx = 220
	}

	stackName := opts.StackName
	section := ""
	currentSvcName := ""
	currentSvcSub := ""
	currentNetName := ""
	svcOrder := []string{}
	servicesMap := map[string]*rawComposeService{}
	netInternal := map[string]bool{}
	netOrder := []string{}

	lines := strings.Split(source, "\n")
	for _, raw := range lines {
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if strings.HasPrefix(raw, "\t") {
			res.Errors = append(res.Errors, "Invalid YAML indentation: tabs are not allowed in docker-compose.yml.")
			return res
		}
		ind := indentOf(raw)
		trimmed := strings.TrimSpace(raw)

		if ind == 0 {
			currentSvcName = ""
			currentSvcSub = ""
			currentNetName = ""
			switch {
			case strings.HasPrefix(trimmed, "name:"):
				val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "name:")), `"'`)
				if stackName == "" && val != "" {
					stackName = val
				}
			case trimmed == "services:":
				section = "services"
			case trimmed == "networks:":
				section = "networks"
			case trimmed == "volumes:":
				section = "volumes"
			default:
				section = ""
			}
			continue
		}

		if section == "services" {
			if ind == 2 && strings.HasSuffix(trimmed, ":") {
				currentSvcName = strings.TrimSuffix(trimmed, ":")
				currentSvcSub = ""
				if _, ok := servicesMap[currentSvcName]; !ok {
					servicesMap[currentSvcName] = &rawComposeService{
						Restart: "unless-stopped",
						User:    "root",
						Workdir: "/app",
						Env:     map[string]string{},
						CPUs:    1.0,
						Memory:  "2G",
					}
					svcOrder = append(svcOrder, currentSvcName)
				}
				continue
			}
			svc := servicesMap[currentSvcName]
			if svc == nil {
				continue
			}
			if ind == 4 && !strings.HasPrefix(trimmed, "-") {
				kv := strings.SplitN(trimmed, ":", 2)
				key := strings.TrimSpace(kv[0])
				val := ""
				if len(kv) == 2 {
					val = strings.Trim(strings.TrimSpace(kv[1]), `"'`)
				}
				currentSvcSub = key
				switch key {
				case "image":
					svc.Image = val
				case "restart":
					if val != "" {
						svc.Restart = val
					}
				case "read_only":
					svc.ReadOnly = val == "true"
				case "user":
					if val != "" {
						svc.User = val
					}
				case "working_dir":
					if val != "" {
						svc.Workdir = val
					}
				case "command":
					if val != "" {
						cleaned := strings.NewReplacer("[", "", "]", "", `"`, "", "'", "").Replace(val)
						svc.Command = strings.Join(strings.Split(cleaned, ","), " ")
					}
				case "networks":
					if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
						for _, item := range strings.Split(strings.Trim(val, "[]"), ",") {
							n := strings.Trim(strings.TrimSpace(item), `"'`)
							if n != "" {
								svc.Networks = append(svc.Networks, n)
							}
						}
					}
				}
				continue
			}
			if ind >= 6 {
				if strings.HasPrefix(trimmed, "- ") {
					item := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"'`)
					switch currentSvcSub {
					case "ports":
						svc.Ports = append(svc.Ports, item)
					case "volumes":
						svc.Volumes = append(svc.Volumes, item)
					case "tmpfs":
						svc.Tmpfs = append(svc.Tmpfs, item)
					case "networks":
						svc.Networks = append(svc.Networks, item)
					case "depends_on":
						svc.DependsOn = append(svc.DependsOn, item)
					case "environment":
						if idx := strings.Index(item, "="); idx > 0 {
							svc.Env[item[:idx]] = item[idx+1:]
						}
					}
				} else if strings.Contains(trimmed, ":") {
					kv := strings.SplitN(trimmed, ":", 2)
					k := strings.TrimSpace(kv[0])
					v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
					switch {
					case currentSvcSub == "environment":
						svc.Env[k] = v
					case k == "cpus":
						if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
							svc.CPUs = f
						}
					case k == "memory":
						if v != "" {
							svc.Memory = v
						}
					}
				}
			}
		} else if section == "networks" {
			if ind == 2 && strings.HasSuffix(trimmed, ":") {
				currentNetName = strings.TrimSuffix(trimmed, ":")
				if _, exists := netInternal[currentNetName]; !exists {
					netInternal[currentNetName] = false
					netOrder = append(netOrder, currentNetName)
				}
			} else if ind >= 4 && currentNetName != "" && strings.HasPrefix(trimmed, "internal:") {
				val := strings.TrimSpace(strings.TrimPrefix(trimmed, "internal:"))
				netInternal[currentNetName] = val == "true"
			}
		}
	}

	if len(svcOrder) == 0 {
		res.Errors = append(res.Errors, "docker-compose.yml must define at least one service under services:")
		return res
	}
	if stackName == "" {
		stackName = "compose-stack"
	}
	stackName = SanitizeHostname(stackName)

	// Ensure default network exists if any service lacks one
	for _, sName := range svcOrder {
		if len(servicesMap[sName].Networks) == 0 {
			defNet := stackName + "_default"
			servicesMap[sName].Networks = []string{defNet}
			if _, ok := netInternal[defNet]; !ok {
				netInternal[defNet] = false
				netOrder = append(netOrder, defNet)
			}
		} else {
			for _, n := range servicesMap[sName].Networks {
				if _, ok := netInternal[n]; !ok {
					netInternal[n] = false
					netOrder = append(netOrder, n)
				}
			}
		}
	}

	bridgeByNet := map[string]VnetBridge{}
	bridges := []VnetBridge{}
	for i, netName := range netOrder {
		bNum := bridgeIdx + i
		octet := 10 + (bNum % 220)
		internal := netInternal[netName]
		driver := "vnet-bridge"
		if internal {
			driver = "vnet-internal"
		}
		b := VnetBridge{
			ID:           fmt.Sprintf("vnet-bridge%d", bNum),
			Name:         netName,
			BridgeIface:  fmt.Sprintf("bridge%d", bNum),
			Subnet:       fmt.Sprintf("10.240.%d.0/24", octet),
			Gateway:      fmt.Sprintf("10.240.%d.1", octet),
			InternalOnly: internal,
			Driver:       driver,
			MTU:          1500,
		}
		bridgeByNet[netName] = b
		bridges = append(bridges, b)
	}

	datasetSeen := map[string]bool{}
	var datasets []ZfsDataset
	var jailConfs, rcScripts, fstabs, pfLines []string
	pfLines = append(pfLines, "# PF Multi-Bridge VNET Isolation Rules")

	for _, b := range bridges {
		if b.InternalOnly {
			pfLines = append(pfLines, fmt.Sprintf("block out quick on %s from %s to ! %s # Internal-only VNET isolation for %s", b.BridgeIface, b.Subnet, b.Subnet, b.Name))
		} else {
			pfLines = append(pfLines, fmt.Sprintf("nat on $ext_if from %s to any -> ($ext_if) # Outbound NAT for %s", b.Subnet, b.Name))
		}
	}
	for i := 0; i < len(bridges); i++ {
		for j := i + 1; j < len(bridges); j++ {
			pfLines = append(pfLines, fmt.Sprintf("block in quick on %s from %s to %s # Cross-bridge isolation", bridges[i].BridgeIface, bridges[i].Subnet, bridges[j].Subnet))
		}
	}

	for svcIdx, sName := range svcOrder {
		rawSvc := servicesMap[sName]
		slug := SanitizeHostname(sName)
		jailID := SanitizeJailID(slug)
		origin := rawSvc.Image
		if origin == "" {
			origin = "alpine:3.19"
		}
		linuxulator, baseTpl := detectLinuxulator(origin)
		if opts.BaseRelease != "" && !linuxulator {
			baseTpl = opts.BaseRelease
		}

		var attachments []JailNetworkAttachment
		for _, netName := range rawSvc.Networks {
			b := bridgeByNet[netName]
			prefix := strings.Join(strings.Split(b.Subnet, ".")[:3], ".")
			ip := fmt.Sprintf("%s.%d", prefix, 10+svcIdx)
			att := JailNetworkAttachment{
				NetworkName:  b.Name,
				Bridge:       b.BridgeIface,
				EpairHost:    fmt.Sprintf("epair%da", epairIdx),
				EpairJail:    fmt.Sprintf("epair%db", epairIdx),
				IP:           ip,
				Subnet:       b.Subnet,
				Gateway:      b.Gateway,
				InternalOnly: b.InternalOnly,
			}
			epairIdx++
			attachments = append(attachments, att)
		}

		var vols []JailVolumeMount
		for _, vSpec := range rawSvc.Volumes {
			if v := parseVolumeSpec(vSpec, zpool, jailID, origin); v != nil {
				vols = append(vols, *v)
			}
		}
		for _, tPath := range rawSvc.Tmpfs {
			vols = append(vols, JailVolumeMount{
				Source:     "tmpfs",
				Target:     tPath,
				ZfsDataset: "tmpfs",
				Mode:       "rw",
				Kind:       "tmpfs",
			})
		}

		var ports []JailPortBinding
		var svcPf []string
		for _, pSpec := range rawSvc.Ports {
			if p := parsePortSpec(pSpec); p != nil {
				ports = append(ports, *p)
				if len(attachments) > 0 {
					rule := fmt.Sprintf("rdr pass on $ext_if proto %s to ($ext_if) port %d -> %s port %d # %s", p.Protocol, p.HostPort, attachments[0].IP, p.JailPort, jailID)
					svcPf = append(svcPf, rule)
					pfLines = append(pfLines, rule)
				}
			}
		}

		cmd := rawSvc.Command
		if cmd == "" {
			cmd = "/bin/sh /etc/rc"
		}

		svc := TranspiledServiceSpec{
			ServiceName:    slug,
			JailName:       jailID,
			Hostname:       slug + ".datacenter.internal",
			OriginImage:    origin,
			BaseTemplate:   baseTpl,
			Linuxulator:    linuxulator,
			ReadOnlyRoot:   rawSvc.ReadOnly,
			RestartPolicy:  rawSvc.Restart,
			User:           rawSvc.User,
			Workdir:        rawSvc.Workdir,
			Cmd:            cmd,
			Env:            rawSvc.Env,
			PkgInstalls:    []string{},
			RunCommands:    []string{},
			CopyDirectives: []CopyDirective{},
			CPULimitPct:    int(rawSvc.CPUs * 100),
			MemLimitMB:     parseMemoryMB(rawSvc.Memory),
			DependsOn:      rawSvc.DependsOn,
			Networks:       attachments,
			Volumes:        vols,
			Ports:          ports,
			ZfsDataset:     fmt.Sprintf("%s/jails/%s", zpool, slug),
			RcServiceName:  jailID + "_svc",
			PfRules:        svcPf,
		}
		svc.RcScript = buildRcScript(svc)
		svc.JailConf = buildJailConf(svc, zpool)
		svc.FstabConf = buildFstabConf(svc, zpool)
		res.Services = append(res.Services, svc)

		jailConfs = append(jailConfs, svc.JailConf)
		rcScripts = append(rcScripts, svc.RcScript)
		fstabs = append(fstabs, svc.FstabConf)

		if !datasetSeen[svc.ZfsDataset] {
			datasetSeen[svc.ZfsDataset] = true
			datasets = append(datasets, ZfsDataset{
				Name:        svc.ZfsDataset,
				Mountpoint:  "/" + svc.ZfsDataset,
				UsedGB:      0.35,
				QuotaGB:     20,
				Compression: "lz4",
				Recordsize:  "128k",
				OwnerJail:   slug,
				ReadOnly:    svc.ReadOnlyRoot,
			})
		}
		for _, v := range vols {
			if v.Kind == "volume" && !datasetSeen[v.ZfsDataset] {
				datasetSeen[v.ZfsDataset] = true
				datasets = append(datasets, ZfsDataset{
					Name:        v.ZfsDataset,
					Mountpoint:  v.Source,
					UsedGB:      0.15,
					QuotaGB:     50,
					Compression: "lz4",
					Recordsize:  v.Recordsize,
					OwnerJail:   slug,
				})
			}
		}
	}

	zfsLines := []string{"#!/bin/sh", "set -eu"}
	for _, d := range datasets {
		zfsLines = append(zfsLines, fmt.Sprintf("zfs create -p -o compression=%s -o recordsize=%s -o quota=%dG %s", d.Compression, d.Recordsize, d.QuotaGB, d.Name))
	}

	res.OK = true
	res.StackName = stackName
	res.Networks = bridges
	res.Datasets = datasets
	res.CombinedJailConf = strings.Join(jailConfs, "\n\n")
	res.CombinedRcScripts = strings.Join(rcScripts, "\n\n")
	res.CombinedFstab = strings.Join(fstabs, "\n\n")
	res.CombinedPfRules = strings.Join(pfLines, "\n")
	res.ZfsProvisionScript = strings.Join(zfsLines, "\n")
	return res
}
