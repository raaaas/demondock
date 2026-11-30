package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type LiveExecResult struct {
	OK       bool
	Stdout   string
	Stderr   string
	ExitCode int
}

var (
	goAllowedDaemons = map[string]bool{
		"nginx":        true,
		"caddy":        true,
		"apache24":     true,
		"haproxy":      true,
		"traefik":      true,
		"varnishd":     true,
		"h2o":          true,
		"postgresql":   true,
		"mariadb":      true,
		"mysql-server": true,
		"postfix":      true,
		"dovecot":      true,
		"proftpd":      true,
		"pf":           true,
		"jail":         true,
		"sshd":         true,
	}
	goAllowedDaemonActions = map[string]bool{
		"reload":     true,
		"configtest": true,
		"graceful":   true,
		"restart":    true,
		"start":      true,
		"stop":       true,
		"onestatus":  true,
		"status":     true,
	}
	goAllowedZfsComp = map[string]bool{"lz4": true, "zstd": true, "off": true}
	goAllowedZfsRec  = map[string]bool{"4k": true, "8k": true, "16k": true, "32k": true, "64k": true, "128k": true, "256k": true, "512k": true, "1M": true}
	reGoZfsDataset   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}(/[a-zA-Z0-9_.:-]+)*$`)
	reGoSnapTag      = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	reGoTTY          = regexp.MustCompile(`^[a-zA-Z0-9/_-]+$`)
	reGoPkgName      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$`)
	reGoMTU          = regexp.MustCompile(`\bmtu\s+(\d+)`)
	reGoDesc         = regexp.MustCompile(`description:\s+([^\n]+)`)
	reGoInet         = regexp.MustCompile(`\binet\s+(\d+\.\d+\.\d+\.\d+)`)
	reGoPfPackets    = regexp.MustCompile(`Packets:\s+(\d+)`)
	reGoParenIP      = regexp.MustCompile(`\(([^)]+)\)`)
)

func isValidGoZfsDataset(ds string) bool {
	s := strings.TrimSpace(ds)
	return reGoZfsDataset.MatchString(s) && !strings.Contains(s, "..")
}

func runLiveExecGo(timeout time.Duration, binary string, args ...string) LiveExecResult {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binary, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	stdout := outBuf.String()
	stderr := strings.TrimSpace(errBuf.String())
	if len(stdout) > 256*1024 {
		stdout = stdout[:256*1024] + "\n...[output truncated at 256KB]"
	}
	if len(stderr) > 64*1024 {
		stderr = stderr[:64*1024]
	}

	if err != nil {
		code := 1
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		}
		if stderr == "" {
			stderr = err.Error()
		}
		return LiveExecResult{OK: false, Stdout: stdout, Stderr: stderr, ExitCode: code}
	}
	return LiveExecResult{OK: true, Stdout: stdout, Stderr: stderr, ExitCode: 0}
}

func combinedLiveOut(r LiveExecResult) string {
	out := strings.TrimSpace(r.Stdout)
	errStr := strings.TrimSpace(r.Stderr)
	if out != "" && errStr != "" {
		return out + "\n" + errStr
	}
	if out != "" {
		return out
	}
	if errStr != "" {
		return errStr
	}
	if r.OK {
		return "OK"
	}
	return fmt.Sprintf("exit %d", r.ExitCode)
}

func parseCidrMaskGo(cidr string) int {
	parts := strings.Split(strings.TrimSpace(cidr), "/")
	if len(parts) == 2 {
		if m, err := strconv.Atoi(parts[1]); err == nil && m >= 8 && m <= 30 {
			return m
		}
	}
	return 24
}

// SyncLiveHostState discovers real FreeBSD host state (jls, ps/rctl, zfs, ifconfig, pfctl, service, who, sysctl, /var/log/messages).
func SyncLiveHostState(state *BackendState) {
	// 1. Hardware & OS info
	var activeEnv *EnvironmentNode
	for i := range state.Environments {
		if state.Environments[i].ID == state.ActiveEnvironmentID {
			activeEnv = &state.Environments[i]
			break
		}
	}
	if activeEnv == nil && len(state.Environments) > 0 {
		activeEnv = &state.Environments[0]
	}
	if activeEnv != nil {
		if r := runLiveExecGo(3*time.Second, "freebsd-version", "-u"); r.OK && strings.TrimSpace(r.Stdout) != "" {
			activeEnv.FreeBSDRelease = strings.TrimSpace(r.Stdout)
		}
		if r := runLiveExecGo(3*time.Second, "sysctl", "-n", "hw.model"); r.OK && strings.TrimSpace(r.Stdout) != "" {
			activeEnv.CPUModel = sanitizeSingleLineGo(r.Stdout, 96)
		}
		if r := runLiveExecGo(3*time.Second, "sysctl", "-n", "hw.ncpu"); r.OK {
			if n, err := strconv.Atoi(strings.TrimSpace(r.Stdout)); err == nil && n > 0 {
				activeEnv.Cores = n
			}
		}
		if r := runLiveExecGo(3*time.Second, "sysctl", "-n", "hw.physmem"); r.OK {
			if mem, err := strconv.ParseInt(strings.TrimSpace(r.Stdout), 10, 64); err == nil && mem > 0 {
				gb := int(mem / (1024 * 1024 * 1024))
				if gb < 1 {
					gb = 1
				}
				activeEnv.RAMTotalGB = gb
			}
		}
		if r := runLiveExecGo(3*time.Second, "hostname"); r.OK && strings.TrimSpace(r.Stdout) != "" {
			activeEnv.Hostname = sanitizeSingleLineGo(r.Stdout, 120)
		}
	}

	// 2. Discover running jails via `jls --libxo json -n` (picks up hand-created jails like JID 1 real-nginx)
	type liveJailInfo struct {
		JID      int
		Name     string
		Hostname string
		Path     string
		IP       string
	}
	runningByName := map[string]liveJailInfo{}
	if jlsRes := runLiveExecGo(5*time.Second, "jls", "--libxo", "json", "-n"); jlsRes.OK && strings.TrimSpace(jlsRes.Stdout) != "" {
		var parsed struct {
			JailInformation struct {
				Jail []map[string]any `json:"jail"`
			} `json:"jail-information"`
		}
		if err := json.Unmarshal([]byte(jlsRes.Stdout), &parsed); err == nil {
			for _, item := range parsed.JailInformation.Jail {
				name := strings.TrimSpace(fmt.Sprint(item["name"]))
				if name == "" || name == "<nil>" {
					continue
				}
				jid := 0
				switch v := item["jid"].(type) {
				case float64:
					jid = int(v)
				case string:
					jid, _ = strconv.Atoi(v)
				}
				if jid <= 0 {
					continue
				}
				host := strings.TrimSpace(fmt.Sprint(item["host.hostname"]))
				if host == "" || host == "<nil>" {
					host = name
				}
				jpath := strings.TrimSpace(fmt.Sprint(item["path"]))
				if jpath == "" || jpath == "<nil>" {
					jpath = fmt.Sprintf("/%s/jails/%s/root", state.Settings.Zpool, name)
				}
				ip := ""
				switch v := item["ip4.addr"].(type) {
				case string:
					ip = strings.TrimSpace(v)
				case []any:
					if len(v) > 0 {
						ip = strings.TrimSpace(fmt.Sprint(v[0]))
					}
				}
				runningByName[name] = liveJailInfo{JID: jid, Name: name, Hostname: host, Path: jpath, IP: ip}
			}
		}
	}

	// Real per-jail CPU% & RSS via `ps -axo jid,%cpu,rss`
	type jStat struct {
		cpu   float64
		memMB float64
	}
	statsByJid := map[int]*jStat{}
	if psRes := runLiveExecGo(4*time.Second, "ps", "-axo", "jid,%cpu,rss"); psRes.OK {
		lines := strings.Split(psRes.Stdout, "\n")
		for idx, line := range lines {
			if idx == 0 {
				continue
			}
			cols := strings.Fields(line)
			if len(cols) < 3 {
				continue
			}
			jid, err := strconv.Atoi(cols[0])
			if err != nil || jid <= 0 {
				continue
			}
			cpuVal, _ := strconv.ParseFloat(cols[1], 64)
			rssKB, _ := strconv.ParseFloat(cols[2], 64)
			st, ok := statsByJid[jid]
			if !ok {
				st = &jStat{}
				statsByJid[jid] = st
			}
			st.cpu += cpuVal
			st.memMB += rssKB / 1024.0
		}
	}

	seenNames := map[string]bool{}
	for i := range state.Jails {
		j := &state.Jails[i]
		safeName := SanitizeJailID(j.Name)
		live, ok := runningByName[j.Name]
		if !ok {
			live, ok = runningByName[safeName]
		}
		if ok {
			seenNames[live.Name] = true
			j.JID = live.JID
			j.State = "Running"
			if st, has := statsByJid[live.JID]; has {
				j.CPUPct = float64(int(st.cpu*10+0.5)) / 10.0
				j.MemUsedMB = int(st.memMB + 0.5)
			} else {
				j.CPUPct = 0
				j.MemUsedMB = 0
			}
			if ip := net.ParseIP(live.IP); ip != nil && ip.To4() != nil && len(j.Vnet) > 0 {
				j.Vnet[0].IP = live.IP
			}
		} else if j.State == "Running" {
			j.State = "Stopped"
			j.CPUPct = 0
			j.MemUsedMB = 0
		}
	}

	// Add discovered running jails not yet in state.json (e.g. JID 1 real-nginx)
	for name, live := range runningByName {
		if seenNames[name] {
			continue
		}
		safeID := SanitizeJailID(name)
		ipStr := "127.0.0.1"
		if ip := net.ParseIP(live.IP); ip != nil && ip.To4() != nil {
			ipStr = live.IP
		}
		cpuVal := 0.0
		memVal := 0
		if st, has := statsByJid[live.JID]; has {
			cpuVal = float64(int(st.cpu*10+0.5)) / 10.0
			memVal = int(st.memMB + 0.5)
		}
		discovered := JailRecord{
			JID:           live.JID,
			Name:          live.Name,
			Hostname:      live.Hostname,
			State:         "Running",
			OriginImage:   "freebsd-host-discovered",
			SourceType:    "bastille",
			CPUPct:        cpuVal,
			CPULimitPct:   100,
			MemUsedMB:     memVal,
			MemLimitMB:    2048,
			HddUsedGB:     0.5,
			HddLimitGB:    25,
			HealthStatus:  "Healthy",
			BaseTemplate:  state.Settings.BaseRelease,
			RestartPolicy: "always",
			User:          "root",
			Workdir:       "/",
			Cmd:           "/bin/sh /etc/rc",
			Env:           map[string]string{},
			Vnet: []JailNetworkAttachment{
				{
					NetworkName:  "host_discovered",
					Bridge:       "bridge0",
					EpairHost:    fmt.Sprintf("epair%da", live.JID),
					EpairJail:    fmt.Sprintf("epair%db", live.JID),
					IP:           ipStr,
					Subnet:       "10.240.0.0/24",
					Gateway:      "10.240.0.1",
					InternalOnly: false,
				},
			},
			Volumes:       []JailVolumeMount{},
			Ports:         []JailPortBinding{},
			BindMode:      "vnet",
			BindAddress:   ipStr,
			RcServiceName: safeID + "_svc",
			RcScript:      fmt.Sprintf("# Discovered live FreeBSD jail %q (JID %d)", live.Name, live.JID),
			JailConf:      fmt.Sprintf("# Discovered live FreeBSD jail %q at %s", live.Name, live.Path),
			FstabConf:     fmt.Sprintf("# /etc/fstab.%s", safeID),
			PfRules:       []string{},
			ZfsDataset:    fmt.Sprintf("%s/jails/%s", state.Settings.Zpool, live.Name),
			Snapshots:     []ZfsSnapshot{},
			Logs:          []string{fmt.Sprintf("[live] Discovered running FreeBSD jail %q (JID %d, path=%s)", live.Name, live.JID, live.Path)},
			CreatedAt:     time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		}
		state.Jails = append([]JailRecord{discovered}, state.Jails...)
	}

	// 3. Real ZFS datasets via `zfs list -Hp`
	if zfsRes := runLiveExecGo(5*time.Second, "zfs", "list", "-Hp", "-o", "name,mountpoint,used,quota,compression,recordsize"); zfsRes.OK && strings.TrimSpace(zfsRes.Stdout) != "" {
		var datasets []ZfsDataset
		for _, line := range strings.Split(strings.TrimSpace(zfsRes.Stdout), "\n") {
			cols := strings.Split(line, "\t")
			if len(cols) < 6 || cols[0] == "" {
				continue
			}
			usedBytes, _ := strconv.ParseFloat(cols[2], 64)
			quotaBytes, _ := strconv.ParseInt(cols[3], 10, 64)
			recBytes, _ := strconv.ParseInt(cols[5], 10, 64)
			usedGB := float64(int((usedBytes/(1024*1024*1024))*100+0.5)) / 100.0
			quotaGB := 100
			if quotaBytes > 0 {
				quotaGB = int(quotaBytes / (1024 * 1024 * 1024))
				if quotaGB < 1 {
					quotaGB = 1
				}
			}
			comp := "lz4"
			if cols[4] == "zstd" || cols[4] == "off" {
				comp = cols[4]
			}
			recStr := "128k"
			if recBytes >= 1048576 {
				recStr = "1M"
			} else if recBytes >= 4096 {
				recStr = fmt.Sprintf("%dk", recBytes/1024)
			}
			datasets = append(datasets, ZfsDataset{
				Name:        cols[0],
				Mountpoint:  cols[1],
				UsedGB:      usedGB,
				QuotaGB:     quotaGB,
				Compression: comp,
				Recordsize:  recStr,
			})
		}
		if len(datasets) > 0 {
			state.Datasets = datasets
		}
	}

	// 4. Real VNET bridges via `ifconfig -g bridge`
	if brRes := runLiveExecGo(4*time.Second, "ifconfig", "-g", "bridge"); brRes.OK && strings.TrimSpace(brRes.Stdout) != "" {
		existing := map[string]VnetBridge{}
		for _, b := range state.Bridges {
			existing[b.BridgeIface] = b
		}
		var liveBridges []VnetBridge
		for _, iface := range strings.Fields(brRes.Stdout) {
			if !reGoIface.MatchString(iface) {
				continue
			}
			prev, hasPrev := existing[iface]
			b := VnetBridge{
				ID:           "vnet-" + iface,
				Name:         iface,
				BridgeIface:  iface,
				Subnet:       "10.240.0.0/24",
				Gateway:      "10.240.0.1",
				InternalOnly: false,
				Driver:       "vnet-bridge",
				MTU:          1500,
			}
			if hasPrev {
				b = prev
			}
			if info := runLiveExecGo(3*time.Second, "ifconfig", iface); info.OK {
				if m := reGoMTU.FindStringSubmatch(info.Stdout); len(m) == 2 {
					if v, err := strconv.Atoi(m[1]); err == nil && v >= 576 {
						b.MTU = v
					}
				}
				if m := reGoDesc.FindStringSubmatch(info.Stdout); len(m) == 2 {
					b.Name = SanitizeJailID(m[1])
				}
				if m := reGoInet.FindStringSubmatch(info.Stdout); len(m) == 2 {
					b.Gateway = m[1]
					if !hasPrev {
						parts := strings.Split(m[1], ".")
						if len(parts) == 4 {
							b.Subnet = fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2])
						}
					}
				}
			}
			liveBridges = append(liveBridges, b)
		}
		if len(liveBridges) > 0 {
			state.Bridges = liveBridges
		}
	}

	// 5. Real PF packet hit counts via `pfctl -sr -v`
	if pfRes := runLiveExecGo(4*time.Second, "pfctl", "-sr", "-v"); pfRes.OK {
		var counts []int
		for _, m := range reGoPfPackets.FindAllStringSubmatch(pfRes.Stdout, -1) {
			if len(m) == 2 {
				if n, err := strconv.Atoi(m[1]); err == nil {
					counts = append(counts, n)
				}
			}
		}
		if len(counts) > 0 {
			idx := 0
			for i := range state.PfRules {
				r := &state.PfRules[i]
				if r.Enabled && r.Action != "nat" && r.Action != "rdr pass" && idx < len(counts) {
					r.Hits = counts[idx]
					idx++
				}
			}
		}
	}

	// 6. Real daemon status via `service <id> onestatus`
	for i := range state.Daemons {
		d := &state.Daemons[i]
		if !goAllowedDaemons[d.ID] {
			continue
		}
		if st := runLiveExecGo(3*time.Second, "service", d.ID, "onestatus"); st.OK {
			d.Status = "active"
		} else {
			d.Status = "stopped"
		}
	}

	// 7. Real active terminal sessions via `who -u`
	if whoRes := runLiveExecGo(3*time.Second, "who", "-u"); whoRes.OK {
		var sessions []TerminalSession
		for idx, line := range strings.Split(strings.TrimSpace(whoRes.Stdout), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			user := fields[0]
			tty := fields[1]
			fromIP := "local"
			if m := reGoParenIP.FindStringSubmatch(line); len(m) == 2 {
				fromIP = m[1]
			}
			idle := "0s"
			if len(fields) >= 6 {
				idle = fields[5]
			}
			grp := "staff"
			tone := "cyan"
			if user == "root" {
				grp = "wheel"
				tone = "emerald"
			}
			sessions = append(sessions, TerminalSession{
				ID:      fmt.Sprintf("live-tty-%s-%d", SanitizeJailID(tty), idx),
				User:    user,
				Group:   grp,
				TTY:     tty,
				FromIP:  fromIP,
				Command: "login shell",
				Idle:    idle,
				Tone:    tone,
			})
		}
		state.Sessions = sessions
	}

	// 8. Real host syslog tail (/var/log/messages)
	if raw, err := os.ReadFile("/var/log/messages"); err == nil {
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		start := len(lines) - 40
		if start < 0 {
			start = 0
		}
		var logs []SyslogEntry
		for i := len(lines) - 1; i >= start; i-- {
			ln := strings.TrimSpace(lines[i])
			if ln == "" {
				continue
			}
			lower := strings.ToLower(ln)
			lvl := "INFO"
			cat := "DAEMONS"
			if strings.Contains(lower, "pf") || strings.Contains(lower, "block") {
				lvl = "PF BLOCK"
				cat = "PF LOG"
			} else if strings.Contains(lower, "zfs") {
				lvl = "ZFS SCRUB"
			} else if strings.Contains(lower, "jail") || strings.Contains(lower, "bastille") {
				cat = "JAILS"
			}
			ts := ln
			if len(ts) > 15 {
				ts = ts[:15]
			}
			logs = append(logs, SyslogEntry{
				ID:        fmt.Sprintf("sys-live-%d", i),
				Timestamp: strings.TrimSpace(ts),
				Level:     lvl,
				Category:  cat,
				Message:   sanitizeSingleLineGo(ln, 400),
			})
		}
		if len(logs) > 0 {
			state.Logs = logs
		}
	}
}

func ApplyPfConfLiveGo(masterPfConf string) LiveExecResult {
	tmp := fmt.Sprintf("/tmp/daemondeck-pf.%d.conf", os.Getpid())
	defer func() { _ = os.Remove(tmp) }()
	if err := atomicWriteFileGo(tmp, []byte(masterPfConf), 0o600); err != nil {
		return LiveExecResult{OK: false, Stderr: err.Error(), ExitCode: 1}
	}
	check := runLiveExecGo(8*time.Second, "pfctl", "-nf", tmp)
	if !check.OK {
		return LiveExecResult{OK: false, Stdout: check.Stdout, Stderr: "pfctl validation failed: " + check.Stderr, ExitCode: check.ExitCode}
	}
	if err := atomicWriteFileGo("/etc/pf.conf", []byte(masterPfConf), 0o600); err != nil {
		return LiveExecResult{OK: false, Stderr: err.Error(), ExitCode: 1}
	}
	return runLiveExecGo(8*time.Second, "pfctl", "-f", "/etc/pf.conf")
}

func CreateBridgeLiveGo(b VnetBridge) LiveExecResult {
	if !reGoIface.MatchString(b.BridgeIface) || net.ParseIP(b.Gateway) == nil {
		return LiveExecResult{OK: false, Stderr: "invalid bridge parameters", ExitCode: 1}
	}
	_ = runLiveExecGo(5*time.Second, "sysrc", "gateway_enable=YES")
	_ = runLiveExecGo(5*time.Second, "sysctl", "-q", "net.inet.ip.forwarding=1")
	if exists := runLiveExecGo(3*time.Second, "ifconfig", b.BridgeIface); exists.OK {
		return exists
	}
	mask := parseCidrMaskGo(b.Subnet)
	mtu := b.MTU
	if mtu < 576 || mtu > 9000 {
		mtu = 1500
	}
	return runLiveExecGo(8*time.Second, "ifconfig", b.BridgeIface, "create", "inet", fmt.Sprintf("%s/%d", b.Gateway, mask), "mtu", strconv.Itoa(mtu), "description", SanitizeJailID(b.Name), "up")
}

func DeleteBridgeLiveGo(bridgeIface string) LiveExecResult {
	if !reGoIface.MatchString(bridgeIface) {
		return LiveExecResult{OK: false, Stderr: "invalid bridge interface", ExitCode: 1}
	}
	return runLiveExecGo(8*time.Second, "ifconfig", bridgeIface, "destroy")
}

func CreateZfsVolumeLiveGo(ds ZfsDataset) LiveExecResult {
	if !isValidGoZfsDataset(ds.Name) {
		return LiveExecResult{OK: false, Stderr: "invalid ZFS dataset name", ExitCode: 1}
	}
	if check := runLiveExecGo(4*time.Second, "zfs", "list", ds.Name); check.OK {
		return check
	}
	comp := ds.Compression
	if !goAllowedZfsComp[comp] {
		comp = "lz4"
	}
	rec := ds.Recordsize
	if !goAllowedZfsRec[rec] {
		rec = "128k"
	}
	quota := ds.QuotaGB
	if quota < 1 {
		quota = 50
	}
	return runLiveExecGo(12*time.Second, "zfs", "create", "-p", "-o", "compression="+comp, "-o", "recordsize="+rec, "-o", fmt.Sprintf("quota=%dG", quota), ds.Name)
}

func DeleteZfsVolumeLiveGo(datasetName string) LiveExecResult {
	if !isValidGoZfsDataset(datasetName) {
		return LiveExecResult{OK: false, Stderr: "invalid ZFS dataset name", ExitCode: 1}
	}
	return runLiveExecGo(12*time.Second, "zfs", "destroy", datasetName)
}

func SnapshotZfsLiveGo(snapName string) LiveExecResult {
	parts := strings.SplitN(snapName, "@", 2)
	if len(parts) != 2 || !isValidGoZfsDataset(parts[0]) || !reGoSnapTag.MatchString(parts[1]) {
		return LiveExecResult{OK: false, Stderr: "invalid ZFS snapshot name", ExitCode: 1}
	}
	return runLiveExecGo(12*time.Second, "zfs", "snapshot", parts[0]+"@"+parts[1])
}

func RollbackZfsLiveGo(snapName string) LiveExecResult {
	parts := strings.SplitN(snapName, "@", 2)
	if len(parts) != 2 || !isValidGoZfsDataset(parts[0]) || !reGoSnapTag.MatchString(parts[1]) {
		return LiveExecResult{OK: false, Stderr: "invalid ZFS snapshot name", ExitCode: 1}
	}
	return runLiveExecGo(15*time.Second, "zfs", "rollback", "-r", parts[0]+"@"+parts[1])
}

func ProvisionJailLiveGo(j JailRecord, bridges []VnetBridge, datasets []ZfsDataset, masterPfConf string) ([]string, error) {
	var details []string
	safeName := SanitizeJailID(j.Name)
	safeRc := SanitizeJailID(j.RcServiceName)
	if safeRc == "" {
		safeRc = safeName + "_svc"
	}

	// 1. ZFS datasets
	volSet := map[string]bool{j.ZfsDataset: true}
	for _, v := range j.Volumes {
		if v.ZfsDataset != "" && v.Kind == "volume" {
			volSet[v.ZfsDataset] = true
		}
	}
	for _, ds := range datasets {
		if !volSet[ds.Name] {
			continue
		}
		if res := CreateZfsVolumeLiveGo(ds); !res.OK {
			return details, fmt.Errorf("zfs create %s failed: %s", ds.Name, combinedLiveOut(res))
		}
		details = append(details, fmt.Sprintf("zfs create %s: OK", ds.Name))
	}

	// 2. Jail rootfs dirs
	rootPath := "/" + strings.TrimLeft(j.ZfsDataset, "/") + "/root"
	if err := os.MkdirAll(filepath.Join(rootPath, "usr/local/etc/rc.d"), 0o755); err != nil {
		return details, fmt.Errorf("mkdir jail rootfs rc.d failed: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(rootPath, "usr/local/etc/daemondeck/env"), 0o700); err != nil {
		return details, fmt.Errorf("mkdir jail env dir failed: %w", err)
	}

	// 3. VNET bridges
	for _, v := range j.Vnet {
		for _, b := range bridges {
			if b.BridgeIface == v.Bridge {
				if res := CreateBridgeLiveGo(b); !res.OK {
					return details, fmt.Errorf("bridge %s setup failed: %s", b.BridgeIface, combinedLiveOut(res))
				}
				details = append(details, fmt.Sprintf("ifconfig %s: OK", b.BridgeIface))
			}
		}
	}

	// 4. Write jail.conf.d, fstab, rc.d (0755), and isolated mode-0600 service env file
	if err := os.MkdirAll("/etc/jail.conf.d", 0o755); err != nil {
		return details, err
	}
	if err := atomicWriteFileGo(fmt.Sprintf("/etc/jail.conf.d/%s.conf", safeName), []byte(j.JailConf+"\n"), 0o644); err != nil {
		return details, err
	}
	if err := atomicWriteFileGo(fmt.Sprintf("/etc/fstab.%s", safeName), []byte(j.FstabConf+"\n"), 0o644); err != nil {
		return details, err
	}
	if err := atomicWriteFileGo(filepath.Join(rootPath, "usr/local/etc/rc.d", safeRc), []byte(j.RcScript+"\n"), 0o755); err != nil {
		return details, err
	}
	if envContent := buildServiceEnvFileGo(j.Env); envContent != "" {
		if err := atomicWriteFileGo(filepath.Join(rootPath, "usr/local/etc/daemondeck/env", safeRc+".env"), []byte(envContent+"\n"), 0o600); err != nil {
			return details, err
		}
	}
	details = append(details, fmt.Sprintf("installed /etc/jail.conf.d/%s.conf, /etc/fstab.%s, rc.d/%s", safeName, safeName, safeRc))

	// 5. Validate & reload PF
	if pfRes := ApplyPfConfLiveGo(masterPfConf); !pfRes.OK {
		return details, fmt.Errorf("pf reload failed: %s", combinedLiveOut(pfRes))
	}
	details = append(details, "pfctl -nf && pfctl -f /etc/pf.conf: OK")

	// 6. Start jail
	startRes := runLiveExecGo(25*time.Second, "jail", "-c", "-f", fmt.Sprintf("/etc/jail.conf.d/%s.conf", safeName), safeName)
	if !startRes.OK {
		startRes = runLiveExecGo(25*time.Second, "service", "jail", "onestart", safeName)
	}
	if !startRes.OK {
		return details, fmt.Errorf("jail start failed for %q: %s", safeName, combinedLiveOut(startRes))
	}
	details = append(details, fmt.Sprintf("jail started: %s", safeName))

	// 7. Enable/start rc.d inside jail + enforce rctl limits
	_ = runLiveExecGo(8*time.Second, "sysrc", "-j", safeName, fmt.Sprintf("%s_enable=YES", safeRc))
	if svcRes := runLiveExecGo(15*time.Second, "service", "-j", safeName, safeRc, "start"); svcRes.OK {
		details = append(details, fmt.Sprintf("service -j %s %s start: OK", safeName, safeRc))
	}
	_ = runLiveExecGo(4*time.Second, "rctl", "-a", fmt.Sprintf("jail:%s:pcpu:deny=%d", safeName, j.CPULimitPct))
	_ = runLiveExecGo(4*time.Second, "rctl", "-a", fmt.Sprintf("jail:%s:memoryuse:deny=%dM", safeName, j.MemLimitMB))
	return details, nil
}

func JailActionLiveGo(j JailRecord, action string) LiveExecResult {
	safeName := SanitizeJailID(j.Name)
	switch action {
	case "start":
		r := runLiveExecGo(20*time.Second, "jail", "-c", "-f", fmt.Sprintf("/etc/jail.conf.d/%s.conf", safeName), safeName)
		if r.OK {
			return r
		}
		return runLiveExecGo(20*time.Second, "service", "jail", "onestart", safeName)
	case "stop":
		r := runLiveExecGo(20*time.Second, "service", "jail", "onestop", safeName)
		if r.OK {
			return r
		}
		return runLiveExecGo(20*time.Second, "jail", "-r", safeName)
	case "kill":
		return runLiveExecGo(15*time.Second, "jail", "-r", safeName)
	case "restart", "recreate":
		r := runLiveExecGo(25*time.Second, "service", "jail", "onerestart", safeName)
		if r.OK {
			return r
		}
		return runLiveExecGo(25*time.Second, "bastille", "restart", safeName)
	case "pause":
		return runLiveExecGo(8*time.Second, "pkill", "-STOP", "-j", safeName)
	case "resume":
		return runLiveExecGo(8*time.Second, "pkill", "-CONT", "-j", safeName)
	case "remove":
		_ = runLiveExecGo(15*time.Second, "jail", "-r", safeName)
		_ = os.Remove(fmt.Sprintf("/etc/jail.conf.d/%s.conf", safeName))
		_ = os.Remove(fmt.Sprintf("/etc/fstab.%s", safeName))
		if isValidGoZfsDataset(j.ZfsDataset) {
			return runLiveExecGo(20*time.Second, "zfs", "destroy", "-r", j.ZfsDataset)
		}
		return LiveExecResult{OK: true, Stdout: "removed " + safeName}
	default:
		return LiveExecResult{OK: false, Stderr: "unsupported jail action: " + action, ExitCode: 1}
	}
}

func ExecLiveCommandGo(jailName string, command string) (string, bool) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return "", false
	}
	if trimmed == "clear" {
		return "", true
	}
	if jailName != "" {
		safeName := SanitizeJailID(jailName)
		res := runLiveExecGo(15*time.Second, "jexec", safeName, "/bin/sh", "-c", trimmed)
		return combinedLiveOut(res), false
	}
	res := runLiveExecGo(15*time.Second, "/bin/sh", "-c", trimmed)
	return combinedLiveOut(res), false
}

func DaemonActionLiveGo(daemonID, action string) (bool, string) {
	if !goAllowedDaemons[daemonID] {
		return false, fmt.Sprintf("daemon %q is not in FreeBSD service allowlist", sanitizeSingleLineGo(daemonID, 40))
	}
	verb := action
	if verb == "test" {
		verb = "configtest"
	}
	if !goAllowedDaemonActions[verb] {
		return false, fmt.Sprintf("unsupported daemon action %q", sanitizeSingleLineGo(action, 32))
	}
	res := runLiveExecGo(15*time.Second, "service", daemonID, verb)
	out := sanitizeSingleLineGo(combinedLiveOut(res), 320)
	if res.OK {
		return true, fmt.Sprintf("service %s %s -> OK: %s", daemonID, verb, out)
	}
	return false, fmt.Sprintf("service %s %s -> FAILED (exit %d): %s", daemonID, verb, res.ExitCode, out)
}

func CheckAllDaemonsLiveGo(daemons []HostDaemon) (bool, string) {
	active := 0
	stopped := 0
	for i := range daemons {
		if !goAllowedDaemons[daemons[i].ID] {
			continue
		}
		if res := runLiveExecGo(4*time.Second, "service", daemons[i].ID, "onestatus"); res.OK {
			daemons[i].Status = "active"
			active++
		} else {
			daemons[i].Status = "stopped"
			stopped++
		}
	}
	return stopped == 0, fmt.Sprintf("rc.subr live check: %d active, %d stopped across %d host daemons", active, stopped, len(daemons))
}

func ApplyDomainVhostLiveGo(domain ProxyDomain, vhostContent string) LiveExecResult {
	cleanDom := strings.ToLower(strings.TrimSpace(domain.Domain))
	if !reGoDomain.MatchString(cleanDom) {
		return LiveExecResult{OK: false, Stderr: "invalid domain name", ExitCode: 1}
	}
	confPath := filepath.Join("/usr/local/etc/nginx/conf.d", cleanDom+".conf")
	if err := os.MkdirAll("/usr/local/etc/nginx/conf.d", 0o755); err != nil {
		return LiveExecResult{OK: false, Stderr: err.Error(), ExitCode: 1}
	}
	if err := atomicWriteFileGo(confPath, []byte(vhostContent), 0o644); err != nil {
		return LiveExecResult{OK: false, Stderr: err.Error(), ExitCode: 1}
	}
	if test := runLiveExecGo(8*time.Second, "nginx", "-t"); !test.OK {
		return test
	}
	return runLiveExecGo(8*time.Second, "service", "nginx", "reload")
}

func KillSessionLiveGo(tty string) LiveExecResult {
	clean := strings.TrimSpace(tty)
	if !reGoTTY.MatchString(clean) {
		return LiveExecResult{OK: false, Stderr: "invalid tty identifier", ExitCode: 1}
	}
	return runLiveExecGo(5*time.Second, "pkill", "-HUP", "-t", clean)
}

func InstallRemovePkgLiveGo(pkgName, action string) LiveExecResult {
	clean := strings.TrimSpace(pkgName)
	if !reGoPkgName.MatchString(clean) {
		return LiveExecResult{OK: false, Stderr: "invalid FreeBSD package name", ExitCode: 1}
	}
	if action == "remove" {
		return runLiveExecGo(60*time.Second, "pkg", "delete", "-y", clean)
	}
	return runLiveExecGo(90*time.Second, "pkg", "install", "-y", clean)
}

// RunRealHealthProbeGo executes a genuine HTTP/HTTPS/TCP/jexec health check against a target jail or domain.
func RunRealHealthProbeGo(policy OrchestrationPolicy, targetIP, targetJailName string) (int, bool, string) {
	timeout := time.Duration(policy.HealthTimeoutSec) * time.Second
	if timeout < time.Second || timeout > 30*time.Second {
		timeout = 5 * time.Second
	}
	port := policy.HealthPort
	if port < 1 || port > 65535 {
		port = 80
	}
	host := targetIP
	if host == "" {
		host = "127.0.0.1"
	}

	switch policy.HealthProtocol {
	case "tcp":
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), timeout)
		if err != nil {
			return 0, false, fmt.Sprintf("TCP %s:%d failed: %v", host, port, err)
		}
		_ = conn.Close()
		return 200, true, fmt.Sprintf("TCP %s:%d connected", host, port)
	case "exec":
		if targetJailName == "" {
			return 0, false, "exec health probe requires a target jail"
		}
		res := runLiveExecGo(timeout, "jexec", SanitizeJailID(targetJailName), "/bin/sh", "-c", "true")
		if !res.OK {
			return 500, false, combinedLiveOut(res)
		}
		return 200, true, "jexec probe OK"
	default:
		scheme := "http"
		if policy.HealthProtocol == "https" {
			scheme = "https"
		}
		hp := policy.HealthPath
		if !strings.HasPrefix(hp, "/") {
			hp = "/" + hp
		}
		client := &http.Client{Timeout: timeout}
		probeURL := fmt.Sprintf("%s://%s:%d%s", scheme, host, port, hp)
		resp, err := client.Get(probeURL)
		if err != nil {
			return 0, false, fmt.Sprintf("%s probe error: %v", probeURL, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		healthy := resp.StatusCode >= 200 && resp.StatusCode < 400
		return resp.StatusCode, healthy, fmt.Sprintf("HTTP %d from %s", resp.StatusCode, probeURL)
	}
}

// SendTelegramAlertLiveGo sends a real Telegram Bot API notification when TELEGRAM_BOT_TOKEN & chatId are configured.
func SendTelegramAlertLiveGo(botToken, chatID, text string) (bool, string) {
	if strings.TrimSpace(botToken) == "" || strings.TrimSpace(chatID) == "" {
		return false, "Telegram bot token env var or chat ID not configured"
	}
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", url.PathEscape(strings.TrimSpace(botToken)))
	body, _ := json.Marshal(map[string]any{
		"chat_id": strings.TrimSpace(chatID),
		"text":    text,
	})
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return false, fmt.Sprintf("Telegram send failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, fmt.Sprintf("Telegram alert delivered to chat %s (HTTP %d)", chatID, resp.StatusCode)
	}
	return false, fmt.Sprintf("Telegram API returned HTTP %d", resp.StatusCode)
}
