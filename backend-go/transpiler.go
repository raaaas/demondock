package main

import (
	"encoding/json"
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

var (
	nonAlnumUnderscore = regexp.MustCompile(`[^a-z0-9_]+`)
	nonAlnumDash       = regexp.MustCompile(`[^a-z0-9-]+`)
	multiDash          = regexp.MustCompile(`-+`)
	reStopSignal       = regexp.MustCompile(`^[A-Z0-9]{1,12}$`)
	rePortRange        = regexp.MustCompile(`^(\d+)-(\d+)$`)
	reDockerVar        = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	reEnvKeyVal        = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S+))`)
	reEnvStartsEq      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	reHealthInterval   = regexp.MustCompile(`(?i)--interval=([^\s]+)`)
	reHealthTimeout    = regexp.MustCompile(`(?i)--timeout=([^\s]+)`)
	reHealthRetries    = regexp.MustCompile(`(?i)--retries=(\d+)`)
	reHealthCmd        = regexp.MustCompile(`(?i)\bCMD(?:-SHELL)?\s+`)
	rePosixUser        = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,64}$`)
	reEnvKey           = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	reBuildkitFlags    = regexp.MustCompile(`^(?i)(?:--[a-z0-9-]+=[^\s]+\s+)+`)
	reApkAdd           = regexp.MustCompile(`(?i)apk\s+(?:--no-cache\s+)?add\s+(?:--no-cache\s+|--virtual\s+\S+\s+)*([^;&|]+)`)
	reAptInstall       = regexp.MustCompile(`(?i)apt(?:-get)?\s+install\s+(?:-y\s+|--yes\s+|--no-install-recommends\s+|-qq\s+)*([^;&|]+)`)
	reSensitiveEnvKey  = regexp.MustCompile(`(?i)(?:SECRET|TOKEN|PASS|PWD|API_KEY|PRIVATE_KEY|AUTH|CREDENTIAL|DATABASE_URL|DSN|COOKIE_KEY)`)
	reSafePkgToken     = regexp.MustCompile(`^[A-Za-z0-9._+@/-]{1,96}$`)
)

var linuxToFreeBSDPkg = map[string]string{
	"nodejs":            "node20",
	"node":              "node20",
	"npm":               "npm-node20",
	"postgresql-client": "postgresql16-client",
	"postgresql":        "postgresql16-server",
	"redis-server":      "redis",
	"redis":             "redis",
	"python3":           "python311",
	"py3-pip":           "py311-pip",
	"python3-pip":       "py311-pip",
	"nginx":             "nginx",
	"caddy":             "caddy",
	"curl":              "curl",
	"wget":              "wget",
	"git":               "git-lite",
	"bash":              "bash",
	"jq":                "jq",
	"ca-certificates":   "ca_root_nss",
	"tzdata":            "zoneinfo",
	"build-base":        "gmake",
	"build-essential":   "gmake",
	"make":              "gmake",
	"gcc":               "gcc",
	"g++":               "gcc",
	"openssl":           "openssl",
	"sqlite":            "sqlite3",
	"sqlite3":           "sqlite3",
	"go":                "go",
	"golang":            "go",
	"rust":              "rust",
}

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

func sanitizeMountPath(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'A' && r <= 'Z') ||
			(r >= 'a' && r <= 'z') ||
			(r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '/' || r == '@' || r == ':' || r == '+' || r == '-' {
			b.WriteRune(r)
		}
	}
	cleaned := b.String()
	for strings.Contains(cleaned, "..") {
		cleaned = strings.ReplaceAll(cleaned, "..", "")
	}
	for strings.Contains(cleaned, "//") {
		cleaned = strings.ReplaceAll(cleaned, "//", "/")
	}
	if cleaned == "" {
		return "/app"
	}
	if !strings.HasPrefix(cleaned, "/") {
		return "/" + cleaned
	}
	return cleaned
}

func shellSingleQuoteGo(val string) string {
	cleaned := strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(val)
	return "'" + strings.ReplaceAll(cleaned, "'", `'\''`) + "'"
}

func isSensitiveEnvKeyGo(key string) bool {
	return reSensitiveEnvKey.MatchString(key)
}

func buildServiceEnvFileGo(env map[string]string) string {
	keys := make([]string, 0, len(env))
	for k := range env {
		if reEnvKey.MatchString(k) && isSensitiveEnvKeyGo(k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	lines := []string{
		"# Restricted service secrets (install with chmod 0600, root-only)",
	}
	for _, k := range keys {
		lines = append(lines, fmt.Sprintf(`export %s="%s"`, k, escapeShellDoubleQuote(env[k])))
	}
	return strings.Join(lines, "\n") + "\n"
}

func sanitizeCopyTokenGo(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'A' && r <= 'Z') ||
			(r >= 'a' && r <= 'z') ||
			(r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '/' || r == '-' || r == '+' || r == '*' || r == '@' || r == ':' {
			b.WriteRune(r)
		}
	}
	cleaned := b.String()
	for strings.Contains(cleaned, "..") {
		cleaned = strings.ReplaceAll(cleaned, "..", "")
	}
	if cleaned == "" {
		return "."
	}
	return cleaned
}

func sanitizeCopyUrlGo(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "https://") && !strings.HasPrefix(trimmed, "http://") {
		return ""
	}
	var b strings.Builder
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f || r == '\'' || r == '"' || r == '`' || r == '$' || r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizePkgTokenGo(raw string) string {
	t := strings.TrimSpace(raw)
	if reSafePkgToken.MatchString(t) {
		return t
	}
	return ""
}

func DetectSourceModeGo(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "dockerfile"
	}
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		upper := strings.ToUpper(t)
		if strings.HasPrefix(upper, "FROM ") || strings.HasPrefix(upper, "ARG ") {
			return "dockerfile"
		}
		break
	}
	hasStages := regexp.MustCompile(`(?m)^\s*stages\s*:`).MatchString(trimmed)
	hasFromKey := regexp.MustCompile(`(?m)^\s*from\s*:\s*\S+`).MatchString(trimmed)
	hasServices := regexp.MustCompile(`(?m)^services\s*:`).MatchString(trimmed)
	if hasStages || hasFromKey {
		return "dockerfile-yaml"
	}
	if hasServices {
		return "compose"
	}
	return "dockerfile"
}

func sanitizePosixUser(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.Index(trimmed, ":"); idx > 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	if rePosixUser.MatchString(trimmed) {
		return trimmed
	}
	return "root"
}

func escapeShellDoubleQuote(val string) string {
	var b strings.Builder
	for _, r := range val {
		switch r {
		case '\r', '\n', 0:
			b.WriteByte(' ')
		case '\\', '"', '$', '`':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeShellSingleQuoteContent(val string) string {
	var b strings.Builder
	for _, r := range val {
		switch r {
		case '\r', '\n', 0:
			b.WriteByte(' ')
		case '\'', '"', '`', '$', '\\':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeSingleQuotedShellArg(val string) string {
	cleaned := strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(val)
	return strings.ReplaceAll(cleaned, `'`, `'\''`)
}

func normalizeStopSignal(raw string) string {
	cleaned := strings.ToUpper(strings.TrimSpace(raw))
	cleaned = strings.Trim(cleaned, `"'`)
	cleaned = strings.TrimPrefix(cleaned, "SIG")
	if cleaned == "" || !reStopSignal.MatchString(cleaned) {
		return ""
	}
	return cleaned
}

func interpolateDockerVars(input string, vars map[string]string) string {
	if !strings.Contains(input, "$") || len(vars) == 0 {
		if !strings.Contains(input, "${") {
			return input
		}
	}
	return reDockerVar.ReplaceAllStringFunc(input, func(full string) string {
		m := reDockerVar.FindStringSubmatch(full)
		if len(m) < 4 {
			return full
		}
		key := m[1]
		if key == "" {
			key = m[3]
		}
		if key != "" {
			if val, ok := vars[key]; ok && val != "" {
				return val
			}
		}
		// Check if default syntax ${VAR:-default} or ${VAR-default} was used
		if m[1] != "" && (strings.Contains(full, ":-") || strings.Contains(full, "-")) {
			return m[2]
		}
		return full
	})
}

func mergeVarMaps(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func detectLinuxulator(image string) (bool, string) {
	lower := strings.ToLower(strings.TrimSpace(image))
	if strings.Contains(lower, "bookworm") ||
		strings.Contains(lower, "bullseye") ||
		strings.Contains(lower, "trixie") ||
		strings.Contains(lower, "buster") ||
		strings.Contains(lower, "ubuntu") ||
		strings.Contains(lower, "jammy") ||
		strings.Contains(lower, "noble") ||
		strings.Contains(lower, "focal") ||
		strings.Contains(lower, "debian") ||
		strings.Contains(lower, "centos") ||
		strings.Contains(lower, "rockylinux") ||
		strings.Contains(lower, "rocky") ||
		strings.Contains(lower, "almalinux") ||
		strings.Contains(lower, "fedora") ||
		strings.Contains(lower, "oraclelinux") ||
		strings.Contains(lower, "glibc") ||
		strings.HasSuffix(lower, "-slim") ||
		strings.Contains(lower, "-slim-") {
		return true, "linuxulator-c7"
	}
	return false, "14.1-RELEASE-base"
}

func inferZfsRecordsize(image, volName, target string) string {
	joined := strings.ToLower(image + " " + volName + " " + target)
	switch {
	case strings.Contains(joined, "postgres") || strings.Contains(joined, "pgdata") || strings.Contains(joined, "mariadb") || strings.Contains(joined, "mysql"):
		return "16k"
	case strings.Contains(joined, "redis") || strings.Contains(joined, "valkey") || strings.Contains(joined, "etcd") || strings.Contains(joined, "sqlite"):
		return "8k"
	case strings.Contains(joined, "media") || strings.Contains(joined, "backup") || strings.Contains(joined, "ftp") || strings.Contains(joined, "minio"):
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

func parsePortRangeSegment(seg string) []int {
	s := strings.TrimSpace(seg)
	if m := rePortRange.FindStringSubmatch(s); m != nil {
		start, err1 := strconv.Atoi(m[1])
		end, err2 := strconv.Atoi(m[2])
		if err1 != nil || err2 != nil || start <= 0 || end < start || start > 65535 {
			return nil
		}
		if end > 65535 {
			end = 65535
		}
		if end > start+31 {
			end = start + 31 // guard against excessively large ranges
		}
		out := make([]int, 0, end-start+1)
		for p := start; p <= end; p++ {
			out = append(out, p)
		}
		return out
	}
	single, err := strconv.Atoi(s)
	if err != nil || single <= 0 || single > 65535 {
		return nil
	}
	return []int{single}
}

func parsePortSpecs(spec string) []JailPortBinding {
	clean := strings.Trim(strings.TrimSpace(spec), `"'`)
	if clean == "" {
		return nil
	}
	proto := "tcp"
	lower := strings.ToLower(clean)
	if strings.HasSuffix(lower, "/udp") {
		proto = "udp"
		clean = clean[:len(clean)-4]
	} else if strings.HasSuffix(lower, "/tcp") {
		proto = "tcp"
		clean = clean[:len(clean)-4]
	}
	parts := strings.Split(clean, ":")
	hostIP := "0.0.0.0"
	var hostSeg, jailSeg string
	switch len(parts) {
	case 1:
		hostSeg = parts[0]
		jailSeg = parts[0]
	case 2:
		hostSeg = parts[0]
		jailSeg = parts[1]
	case 3:
		if strings.TrimSpace(parts[0]) != "" {
			hostIP = strings.TrimSpace(parts[0])
		}
		hostSeg = parts[1]
		jailSeg = parts[2]
	default:
		return nil
	}
	hostPorts := parsePortRangeSegment(hostSeg)
	jailPorts := parsePortRangeSegment(jailSeg)
	if len(hostPorts) == 0 || len(jailPorts) == 0 {
		return nil
	}
	out := make([]JailPortBinding, 0, len(hostPorts))
	for i, hp := range hostPorts {
		jp := jailPorts[len(jailPorts)-1]
		if i < len(jailPorts) {
			jp = jailPorts[i]
		}
		out = append(out, JailPortBinding{
			HostIP:   hostIP,
			HostPort: hp,
			JailPort: jp,
			Protocol: proto,
		})
	}
	return out
}

func parseCommandValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		var argv []string
		if err := json.Unmarshal([]byte(trimmed), &argv); err == nil && len(argv) > 0 {
			formatted := make([]string, 0, len(argv))
			for _, part := range argv {
				if strings.ContainsAny(part, " \t;'\"$") {
					formatted = append(formatted, `"`+strings.ReplaceAll(part, `"`, `\"`)+`"`)
				} else {
					formatted = append(formatted, part)
				}
			}
			return strings.Join(formatted, " ")
		}
		// Fallback for single-quoted YAML inline list like ['CMD', 'curl', '-f']
		inner := strings.Trim(trimmed, "[]")
		parts := strings.Split(inner, ",")
		fallback := make([]string, 0, len(parts))
		for _, p := range parts {
			tok := strings.Trim(strings.TrimSpace(p), `"'`)
			if tok != "" {
				fallback = append(fallback, tok)
			}
		}
		if len(fallback) > 0 {
			return strings.Join(fallback, " ")
		}
	}
	return trimmed
}

func parseDockerfileHealthcheck(rest string) *HealthcheckSpec {
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" || strings.EqualFold(trimmed, "NONE") {
		return nil
	}
	loc := reHealthCmd.FindStringIndex(trimmed)
	if loc == nil {
		return nil
	}
	afterCmd := strings.TrimSpace(trimmed[loc[1]:])
	cmd := parseCommandValue(afterCmd)
	if cmd == "" {
		return nil
	}
	hc := &HealthcheckSpec{Cmd: cmd}
	if m := reHealthInterval.FindStringSubmatch(trimmed); m != nil {
		hc.Interval = m[1]
	}
	if m := reHealthTimeout.FindStringSubmatch(trimmed); m != nil {
		hc.Timeout = m[1]
	}
	if m := reHealthRetries.FindStringSubmatch(trimmed); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			hc.Retries = n
		}
	}
	return hc
}

func mapLinuxPackagesFromRun(cmd string) []string {
	var pkgs []string
	seen := map[string]bool{}
	for _, re := range []*regexp.Regexp{reApkAdd, reAptInstall} {
		matches := re.FindAllStringSubmatch(cmd, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			for _, tok := range strings.Fields(m[1]) {
				if tok == "" || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "$") {
					continue
				}
				clean := strings.Trim(strings.Split(tok, "=")[0], `"'`)
				if clean == "" || clean == "&&" || clean == "||" {
					continue
				}
				mapped := clean
				if mPkg, ok := linuxToFreeBSDPkg[strings.ToLower(clean)]; ok {
					mapped = mPkg
				}
				if mapped != "" && !seen[mapped] {
					seen[mapped] = true
					pkgs = append(pkgs, mapped)
				}
			}
		}
	}
	return pkgs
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

func selectPrimaryEgressNetwork(networks []JailNetworkAttachment) *JailNetworkAttachment {
	for i := range networks {
		if !networks[i].InternalOnly {
			return &networks[i]
		}
	}
	if len(networks) > 0 {
		return &networks[0]
	}
	return nil
}

func buildRcScript(svc TranspiledServiceSpec) string {
	requireLine := "NETWORKING LOGIN"
	if len(svc.DependsOn) > 0 {
		deps := make([]string, 0, len(svc.DependsOn))
		for _, d := range svc.DependsOn {
			deps = append(deps, SanitizeJailID(d))
		}
		requireLine = "NETWORKING LOGIN " + strings.Join(deps, " ")
	}

	restartFlags := ""
	if svc.RestartPolicy != "no" {
		restartFlags = " -r -R 3"
	}

	var envLines []string
	hasSensitiveEnv := false
	keys := make([]string, 0, len(svc.Env))
	for k := range svc.Env {
		if reEnvKey.MatchString(k) {
			if isSensitiveEnvKeyGo(k) {
				hasSensitiveEnv = true
			} else {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		envLines = append(envLines, fmt.Sprintf(`export %s="%s"`, k, escapeShellDoubleQuote(svc.Env[k])))
	}
	envBlock := ""
	if len(envLines) > 0 || hasSensitiveEnv {
		envBlock = "\n# OCI ENV variables\n"
		if len(envLines) > 0 {
			envBlock += strings.Join(envLines, "\n") + "\n"
		}
		if hasSensitiveEnv {
			envBlock += fmt.Sprintf(`# Sensitive credentials are loaded from 0600 root-only env file
if [ -r "/usr/local/etc/daemondeck/env/%s.env" ]; then
  set -a
  . "/usr/local/etc/daemondeck/env/%s.env"
  set +a
fi
`, svc.RcServiceName, svc.RcServiceName)
		}
	}

	safeUser := sanitizePosixUser(svc.User)
	safeWorkdir := sanitizeMountPath(svc.Workdir)
	safeStop := normalizeStopSignal(svc.StopSignal)
	sigStopLine := ""
	if safeStop != "" {
		sigStopLine = fmt.Sprintf("\nsig_stop=\"%s\"", safeStop)
	}

	healthcheckBlock := ""
	if svc.Healthcheck != nil && strings.TrimSpace(svc.Healthcheck.Cmd) != "" {
		interval := svc.Healthcheck.Interval
		if interval == "" {
			interval = "30s"
		}
		timeout := svc.Healthcheck.Timeout
		if timeout == "" {
			timeout = "10s"
		}
		retries := svc.Healthcheck.Retries
		if retries <= 0 {
			retries = 3
		}
		healthcheckBlock = fmt.Sprintf(`
# OCI HEALTHCHECK (interval=%s, timeout=%s, retries=%d)
extra_commands="healthcheck"
healthcheck_cmd="%s_healthcheck"
%s_healthcheck() {
  /bin/sh -c '%s'
}`,
			escapeShellSingleQuoteContent(interval),
			escapeShellSingleQuoteContent(timeout),
			retries,
			svc.RcServiceName,
			svc.RcServiceName,
			escapeSingleQuotedShellArg(svc.Healthcheck.Cmd),
		)
	}

	safeCmd := escapeShellDoubleQuote(svc.Cmd)

	return fmt.Sprintf(`#!/bin/sh
# PROVIDE: %s
# REQUIRE: %s
# KEYWORD: shutdown
# Generated by DaemonDeck Go Backend (BSD rc.subr + daemon(8) supervisor)

. /etc/rc.subr

name="%s"
rcvar="${name}_enable"
pidfile="/var/run/${name}.pid"
logfile="/var/log/${name}.log"
command="/usr/sbin/daemon"
%s_chdir="%s"
%s_user="%s"%s
%scommand_args="-f%s -P ${pidfile} -t ${name} -o ${logfile} -- %s"

start_precmd="%s_prestart"
%s_prestart() {
  mkdir -p "%s" /var/run /var/log
  touch "${logfile}"
  chown "${%s_user}" "${logfile}" 2>/dev/null || true
}%s

load_rc_config $name
: ${%s_enable:="YES"}
run_rc_command "$1"`,
		svc.RcServiceName,
		requireLine,
		svc.RcServiceName,
		svc.RcServiceName,
		safeWorkdir,
		svc.RcServiceName,
		safeUser,
		sigStopLine,
		envBlock,
		restartFlags,
		safeCmd,
		svc.RcServiceName,
		svc.RcServiceName,
		safeWorkdir,
		svc.RcServiceName,
		healthcheckBlock,
		svc.RcServiceName,
	)
}

func buildJailConf(svc TranspiledServiceSpec, zpool string) string {
	jailRoot := fmt.Sprintf("/%s/jails/%s/root", zpool, svc.ServiceName)
	var defaultRouteNet *JailNetworkAttachment
	for i := range svc.Networks {
		if !svc.Networks[i].InternalOnly {
			defaultRouteNet = &svc.Networks[i]
			break
		}
	}

	var lines []string
	lines = append(lines, fmt.Sprintf("# FreeBSD VNET Jail definition (%s)", svc.OriginImage))
	lines = append(lines, fmt.Sprintf("%s {", svc.JailName))
	lines = append(lines, fmt.Sprintf(`  host.hostname = "%s";`, svc.Hostname))
	lines = append(lines, fmt.Sprintf(`  path = "%s";`, jailRoot))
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
	if svc.ReadOnlyRoot {
		lines = append(lines, `  # Read-only rootfs enforced via ZFS dataset`)
		lines = append(lines, fmt.Sprintf(`  exec.prestart += "zfs set readonly=on %s/jails/%s/root";`, zpool, svc.ServiceName))
	}
	if svc.Linuxulator {
		lines = append(lines, `  linux = "new";`)
		lines = append(lines, fmt.Sprintf(`  mount += "linprocfs %s/compat/linux/proc linprocfs rw 0 0";`, jailRoot))
		lines = append(lines, fmt.Sprintf(`  mount += "linsysfs %s/compat/linux/sys linsysfs rw 0 0";`, jailRoot))
	}
	lines = append(lines, `  exec.prestart += "sysctl -q net.inet.ip.forwarding=1";`)
	for _, n := range svc.Networks {
		epairBase := strings.TrimSuffix(n.EpairHost, "a")
		lines = append(lines, fmt.Sprintf(`  exec.prestart += "ifconfig %s >/dev/null 2>&1 || ifconfig %s create inet %s/24 description '%s' up";`, n.Bridge, n.Bridge, n.Gateway, escapeShellSingleQuoteContent(n.NetworkName)))
		lines = append(lines, fmt.Sprintf(`  exec.prestart += "ifconfig %s create && ifconfig %s up && ifconfig %s addm %s";`, epairBase, n.EpairHost, n.Bridge, n.EpairHost))
	}
	if len(svc.HostsEntries) > 0 {
		escaped := make([]string, 0, len(svc.HostsEntries))
		for _, h := range svc.HostsEntries {
			s := escapeShellSingleQuoteContent(h)
			if s != "" {
				escaped = append(escaped, s)
			}
		}
		if len(escaped) > 0 {
			lines = append(lines, `  # Auto-configured Docker-compatible service discovery (/etc/hosts)`)
			lines = append(lines, fmt.Sprintf(`  exec.prestart += "printf '%s\n' > %s/etc/hosts";`, strings.Join(escaped, `\n`), jailRoot))
		}
	}
	if defaultRouteNet != nil {
		lines = append(lines, fmt.Sprintf(`  exec.prestart += "printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > %s/etc/resolv.conf";`, jailRoot))
	}
	lines = append(lines, `  exec.start += "ifconfig lo0 127.0.0.1/8 up";`)
	for _, n := range svc.Networks {
		lines = append(lines, fmt.Sprintf(`  exec.start += "ifconfig %s inet %s/24 up";`, n.EpairJail, n.IP))
	}
	if defaultRouteNet != nil {
		lines = append(lines, fmt.Sprintf(`  exec.start += "route add default %s";`, defaultRouteNet.Gateway))
	}
	lines = append(lines, `  exec.start += "/bin/sh /etc/rc";`)
	lines = append(lines, `  exec.stop = "/bin/sh /etc/rc.shutdown";`)
	for _, n := range svc.Networks {
		lines = append(lines, fmt.Sprintf(`  exec.poststop += "ifconfig %s destroy 2>/dev/null || true";`, n.EpairHost))
	}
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
		dst := fmt.Sprintf("/%s/jails/%s/root%s", zpool, svc.ServiceName, sanitizeMountPath(v.Target))
		if v.Kind == "tmpfs" {
			lines = append(lines, fmt.Sprintf("tmpfs\t%s\ttmpfs\trw,size=256m\t0\t0", dst))
		} else {
			mode := "rw"
			if v.Mode == "ro" {
				mode = "ro"
			}
			lines = append(lines, fmt.Sprintf("%s\t%s\tnullfs\t%s\t0\t0", sanitizeMountPath(v.Source), dst, mode))
		}
	}
	return strings.Join(lines, "\n")
}

func buildNetworkBootstrapScript(bridges []VnetBridge) string {
	lines := []string{
		"# Auto-configured FreeBSD if_bridge(4) & IP forwarding (Docker network parity)",
		`sysrc gateway_enable="YES"`,
		"sysctl -q net.inet.ip.forwarding=1",
	}
	for _, b := range bridges {
		lines = append(lines, fmt.Sprintf(`ifconfig %s >/dev/null 2>&1 || ifconfig %s create inet %s/24 mtu %d description "%s" up`, b.BridgeIface, b.BridgeIface, b.Gateway, b.MTU, escapeShellDoubleQuote(b.Name)))
	}
	return strings.Join(lines, "\n")
}

func buildZfsProvisionScriptGo(datasets []ZfsDataset, services []TranspiledServiceSpec, zpool string) string {
	lines := []string{"#!/bin/sh", "set -eu"}
	for _, d := range datasets {
		lines = append(lines, fmt.Sprintf("zfs list %s >/dev/null 2>&1 || zfs create -p -o compression=%s -o recordsize=%s -o quota=%dG %s", d.Name, d.Compression, d.Recordsize, d.QuotaGB, d.Name))
	}
	for _, svc := range services {
		jailRoot := fmt.Sprintf("/%s/jails/%s/root", zpool, svc.ServiceName)
		safeWorkdir := sanitizeMountPath(svc.Workdir)
		safeUser := sanitizePosixUser(svc.User)
		if len(svc.PkgInstalls) > 0 {
			safePkgs := make([]string, 0, len(svc.PkgInstalls))
			for _, p := range svc.PkgInstalls {
				if tok := sanitizePkgTokenGo(p); tok != "" {
					safePkgs = append(safePkgs, shellSingleQuoteGo(tok))
				}
			}
			if len(safePkgs) > 0 {
				lines = append(lines, fmt.Sprintf("pkg -j %s install -y %s", svc.JailName, strings.Join(safePkgs, " ")))
			}
		}
		if safeUser != "" && safeUser != "root" && safeUser != "0" {
			lines = append(lines, fmt.Sprintf("pw -R %s usershow %s >/dev/null 2>&1 || pw -R %s useradd %s -m -s /bin/sh", shellSingleQuoteGo(jailRoot), shellSingleQuoteGo(safeUser), shellSingleQuoteGo(jailRoot), shellSingleQuoteGo(safeUser)))
		}
		for _, cp := range svc.CopyDirectives {
			destPath := sanitizeMountPath(cp.Dest)
			if cp.Dest == "." || cp.Dest == "./" || !strings.HasPrefix(cp.Dest, "/") {
				trimmedDest := strings.TrimPrefix(strings.TrimPrefix(cp.Dest, "./"), ".")
				if trimmedDest == "" {
					destPath = safeWorkdir
				} else {
					destPath = sanitizeMountPath(safeWorkdir + "/" + trimmedDest)
				}
			}
			fullDest := jailRoot + destPath
			lines = append(lines, fmt.Sprintf("mkdir -p %s", shellSingleQuoteGo(fullDest)))
			if cp.FromStage != "" {
				safeStage := SanitizeHostname(cp.FromStage)
				safeSrc := sanitizeCopyTokenGo(cp.Src)
				lines = append(lines, fmt.Sprintf("# Multi-stage COPY --from=%s", safeStage))
				lines = append(lines, fmt.Sprintf("cp -R -- %s %s", shellSingleQuoteGo(fmt.Sprintf("/%s/staging/%s/%s", zpool, safeStage, strings.TrimPrefix(safeSrc, "/"))), shellSingleQuoteGo(fullDest)))
			} else if strings.HasPrefix(cp.Src, "http://") || strings.HasPrefix(cp.Src, "https://") {
				safeURL := sanitizeCopyUrlGo(cp.Src)
				if safeURL != "" {
					lines = append(lines, fmt.Sprintf("fetch -o %s %s", shellSingleQuoteGo(fullDest), shellSingleQuoteGo(safeURL)))
				}
			} else {
				safeSrc := sanitizeCopyTokenGo(cp.Src)
				lines = append(lines, fmt.Sprintf("cp -R -- %s %s", shellSingleQuoteGo(safeSrc), shellSingleQuoteGo(fullDest)))
			}
		}
		for _, rc := range svc.RunCommands {
			if strings.TrimSpace(rc) == "" {
				continue
			}
			inner := fmt.Sprintf("cd %s && %s", shellSingleQuoteGo(safeWorkdir), rc)
			lines = append(lines, fmt.Sprintf("jexec %s /bin/sh -c %s", svc.JailName, shellSingleQuoteGo(inner)))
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

	// Merge backslash line continuations and skip comments
	rawLines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	var logicalLines []string
	var buf strings.Builder
	for _, rawLine := range rawLines {
		trimmed := strings.TrimSpace(rawLine)
		if buf.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if buf.Len() > 0 && strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasSuffix(trimmed, `\`) {
			buf.WriteString(strings.TrimSuffix(trimmed, `\`))
			buf.WriteByte(' ')
		} else {
			buf.WriteString(trimmed)
			if s := strings.TrimSpace(buf.String()); s != "" {
				logicalLines = append(logicalLines, s)
			}
			buf.Reset()
		}
	}
	if s := strings.TrimSpace(buf.String()); s != "" {
		logicalLines = append(logicalLines, s)
	}

	globalArgs := map[string]string{}
	stageArgs := map[string]string{}
	var buildStages []string
	stageCount := 0

	var originImage string
	workdir := "/app"
	user := "root"
	entrypoint := ""
	cmd := ""
	stopSignal := ""
	var healthcheck *HealthcheckSpec
	env := map[string]string{}
	var pkgInstalls []string
	pkgSeen := map[string]bool{}
	var ports []JailPortBinding
	var rawVolumes []string
	var runCmds []string
	var copies []CopyDirective

	currentVars := func() map[string]string {
		return mergeVarMaps(globalArgs, stageArgs, env)
	}

	for _, line := range logicalLines {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		instr := strings.ToUpper(fields[0])
		rest := strings.TrimSpace(line[len(fields[0]):])

		switch instr {
		case "FROM":
			tokens := strings.Fields(rest)
			idx := 0
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "--") {
				idx++
			}
			if idx >= len(tokens) {
				res.Errors = append(res.Errors, "FROM directive requires a base image.")
				continue
			}
			imageToken := interpolateDockerVars(tokens[idx], globalArgs)
			stageCount++
			stageLabel := imageToken
			if idx+2 < len(tokens) && strings.EqualFold(tokens[idx+1], "AS") {
				stageLabel = fmt.Sprintf("%s (%s)", tokens[idx+2], imageToken)
			}
			buildStages = append(buildStages, stageLabel)
			if stageCount > 1 {
				// Multi-stage build: reset runtime-stage directives so builder stage does not leak
				stageArgs = map[string]string{}
				workdir = "/app"
				user = "root"
				entrypoint = ""
				cmd = ""
				stopSignal = ""
				healthcheck = nil
				env = map[string]string{}
				pkgInstalls = nil
				pkgSeen = map[string]bool{}
				ports = nil
				rawVolumes = nil
				runCmds = nil
				copies = nil
			}
			originImage = imageToken

		case "ARG":
			eqIdx := strings.Index(rest, "=")
			var k, v string
			if eqIdx >= 0 {
				k = strings.TrimSpace(rest[:eqIdx])
				v = strings.Trim(strings.TrimSpace(rest[eqIdx+1:]), `"'`)
			} else {
				k = strings.TrimSpace(rest)
			}
			if k != "" {
				if stageCount == 0 {
					globalArgs[k] = v
				} else {
					if v == "" {
						v = globalArgs[k]
					}
					stageArgs[k] = v
				}
			}

		case "WORKDIR":
			workdir = interpolateDockerVars(rest, currentVars())

		case "USER":
			rawUser := interpolateDockerVars(rest, currentVars())
			user = sanitizePosixUser(rawUser)

		case "ENV":
			vars := currentVars()
			if reEnvStartsEq.MatchString(rest) {
				matches := reEnvKeyVal.FindAllStringSubmatch(rest, -1)
				for _, m := range matches {
					rawVal := m[2]
					if rawVal == "" && m[3] != "" {
						rawVal = m[3]
					} else if rawVal == "" && m[4] != "" {
						rawVal = m[4]
					}
					env[m[1]] = interpolateDockerVars(rawVal, vars)
				}
			} else if len(fields) >= 3 {
				k := fields[1]
				valIdx := strings.Index(rest, k)
				rawVal := strings.TrimSpace(rest[valIdx+len(k):])
				rawVal = strings.Trim(rawVal, `"'`)
				env[k] = interpolateDockerVars(rawVal, vars)
			}

		case "EXPOSE":
			interpolated := interpolateDockerVars(rest, currentVars())
			for _, tok := range strings.Fields(interpolated) {
				for _, p := range parsePortSpecs(tok) {
					dup := false
					for _, ex := range ports {
						if ex.HostPort == p.HostPort && ex.Protocol == p.Protocol {
							dup = true
							break
						}
					}
					if !dup {
						ports = append(ports, p)
					}
				}
			}

		case "VOLUME":
			interpolated := interpolateDockerVars(rest, currentVars())
			cleaned := strings.NewReplacer("[", "", "]", "", `"`, "", "'", "", ",", " ").Replace(interpolated)
			for _, target := range strings.Fields(cleaned) {
				if target != "" {
					rawVolumes = append(rawVolumes, target)
				}
			}

		case "RUN":
			cleanedRun := strings.TrimSpace(reBuildkitFlags.ReplaceAllString(rest, ""))
			if cleanedRun != "" {
				interpolated := interpolateDockerVars(cleanedRun, currentVars())
				runCmds = append(runCmds, interpolated)
				for _, pkg := range mapLinuxPackagesFromRun(interpolated) {
					if !pkgSeen[pkg] {
						pkgSeen[pkg] = true
						pkgInstalls = append(pkgInstalls, pkg)
					}
				}
			}

		case "COPY", "ADD":
			rawTokens := strings.Fields(rest)
			fromStage := ""
			var pathTokens []string
			for _, t := range rawTokens {
				if strings.HasPrefix(t, "--from=") {
					fromStage = strings.TrimPrefix(t, "--from=")
				} else if strings.HasPrefix(t, "--") {
					continue
				} else {
					pathTokens = append(pathTokens, interpolateDockerVars(t, currentVars()))
				}
			}
			if len(pathTokens) >= 2 {
				copies = append(copies, CopyDirective{
					Src:       strings.Join(pathTokens[:len(pathTokens)-1], " "),
					Dest:      pathTokens[len(pathTokens)-1],
					FromStage: fromStage,
				})
			}

		case "ENTRYPOINT":
			entrypoint = parseCommandValue(rest)

		case "CMD":
			cmd = parseCommandValue(rest)

		case "STOPSIGNAL":
			stopSignal = normalizeStopSignal(interpolateDockerVars(rest, currentVars()))

		case "HEALTHCHECK":
			healthcheck = parseDockerfileHealthcheck(interpolateDockerVars(rest, currentVars()))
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
	hostname := serviceSlug + ".datacenter.internal"
	linuxulator, baseTpl := detectLinuxulator(originImage)
	if opts.BaseRelease != "" && !linuxulator {
		baseTpl = opts.BaseRelease
	}

	var volumes []JailVolumeMount
	for _, target := range rawVolumes {
		if v := parseVolumeSpec(target, zpool, jailID, originImage); v != nil {
			volumes = append(volumes, *v)
		}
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

	hostsEntries := []string{
		fmt.Sprintf("127.0.0.1 localhost %s %s", hostname, serviceSlug),
		fmt.Sprintf("%s host.docker.internal host.bsd.internal", bridge.Gateway),
		fmt.Sprintf("%s %s %s", netAtt.IP, serviceSlug, hostname),
	}

	var pfLines []string
	for _, p := range ports {
		bindTarget := "$ext_if"
		if p.HostIP == "127.0.0.1" {
			bindTarget = "lo0"
		}
		pfLines = append(pfLines, fmt.Sprintf("rdr pass on %s proto %s to (%s) port %d -> %s port %d # %s", bindTarget, p.Protocol, bindTarget, p.HostPort, netAtt.IP, p.JailPort, jailID))
	}

	fullCmd := strings.TrimSpace(strings.TrimSpace(entrypoint) + " " + strings.TrimSpace(cmd))
	if fullCmd == "" {
		fullCmd = "/bin/sh /etc/rc"
	}
	if pkgInstalls == nil {
		pkgInstalls = []string{}
	}
	if runCmds == nil {
		runCmds = []string{}
	}
	if copies == nil {
		copies = []CopyDirective{}
	}
	if volumes == nil {
		volumes = []JailVolumeMount{}
	}
	if ports == nil {
		ports = []JailPortBinding{}
	}
	if pfLines == nil {
		pfLines = []string{}
	}

	svc := TranspiledServiceSpec{
		ServiceName:    serviceSlug,
		JailName:       jailID,
		Hostname:       hostname,
		OriginImage:    originImage,
		BaseTemplate:   baseTpl,
		Linuxulator:    linuxulator,
		RestartPolicy:  "unless-stopped",
		User:           user,
		Workdir:        workdir,
		Cmd:            fullCmd,
		Env:            env,
		PkgInstalls:    pkgInstalls,
		RunCommands:    runCmds,
		CopyDirectives: copies,
		BuildStages:    buildStages,
		StopSignal:     stopSignal,
		Healthcheck:    healthcheck,
		HostsEntries:   hostsEntries,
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

	res.OK = true
	res.StackName = serviceSlug
	res.Services = []TranspiledServiceSpec{svc}
	res.Networks = []VnetBridge{bridge}
	res.Datasets = datasets
	res.CombinedJailConf = svc.JailConf
	res.CombinedRcScripts = svc.RcScript
	res.CombinedFstab = svc.FstabConf
	res.CombinedPfRules = strings.Join(append([]string{"# PF NAT & RDR Rules", "nat on $ext_if from 10.240.0.0/24 to any -> ($ext_if)"}, pfLines...), "\n")
	res.ZfsProvisionScript = buildZfsProvisionScriptGo(datasets, res.Services, zpool)
	res.NetworkBootstrapScript = buildNetworkBootstrapScript(res.Networks)
	return res
}

// Lightweight zero-dependency docker-compose.yml parser tailored for services, networks, and volumes.
type rawComposeService struct {
	Image       string
	Restart     string
	ReadOnly    bool
	User        string
	Workdir     string
	Entrypoint  string
	Command     string
	StopSignal  string
	Healthcheck *HealthcheckSpec
	HealthOff   bool
	Ports       []string
	Volumes     []string
	Tmpfs       []string
	Networks    []string
	NetAliases  map[string][]string
	DependsOn   []string
	ExtraHosts  []string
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

func stripYAMLInlineComment(val string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(val); i++ {
		ch := val[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble && (i == 0 || val[i-1] == ' ' || val[i-1] == '\t') {
			return strings.TrimSpace(val[:i])
		}
	}
	return strings.TrimSpace(val)
}

func parseComposeHealthcheckTest(val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		var arr []string
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil && len(arr) > 0 {
			first := strings.ToUpper(strings.TrimSpace(arr[0]))
			if first == "NONE" {
				return ""
			}
			if (first == "CMD" || first == "CMD-SHELL") && len(arr) > 1 {
				arr = arr[1:]
			}
			formatted := make([]string, 0, len(arr))
			for _, part := range arr {
				if strings.ContainsAny(part, " \t;'\"$") {
					formatted = append(formatted, `"`+strings.ReplaceAll(part, `"`, `\"`)+`"`)
				} else {
					formatted = append(formatted, part)
				}
			}
			return strings.Join(formatted, " ")
		}
	}
	return strings.Trim(trimmed, `"'`)
}

func appendUniqueString(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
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
	currentSvcNet := ""
	inSvcNetAliases := false
	currentNetName := ""
	svcOrder := []string{}
	servicesMap := map[string]*rawComposeService{}
	netInternal := map[string]bool{}
	netOrder := []string{}

	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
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
			currentSvcNet = ""
			inSvcNetAliases = false
			currentNetName = ""
			switch {
			case strings.HasPrefix(trimmed, "name:"):
				val := strings.Trim(stripYAMLInlineComment(strings.TrimPrefix(trimmed, "name:")), `"'`)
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
			if ind == 2 && strings.Contains(trimmed, ":") {
				keyPart := strings.TrimSpace(strings.SplitN(trimmed, ":", 2)[0])
				if keyPart != "" {
					currentSvcName = keyPart
					currentSvcSub = ""
					currentSvcNet = ""
					inSvcNetAliases = false
					if _, ok := servicesMap[currentSvcName]; !ok {
						servicesMap[currentSvcName] = &rawComposeService{
							Restart:    "unless-stopped",
							User:       "root",
							Workdir:    "/app",
							Env:        map[string]string{},
							NetAliases: map[string][]string{},
							CPUs:       1.0,
							Memory:     "2G",
						}
						svcOrder = append(svcOrder, currentSvcName)
					}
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
					val = strings.Trim(stripYAMLInlineComment(kv[1]), `"'`)
				}
				currentSvcSub = key
				currentSvcNet = ""
				inSvcNetAliases = false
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
						svc.User = sanitizePosixUser(val)
					}
				case "working_dir":
					if val != "" {
						svc.Workdir = val
					}
				case "entrypoint":
					if val != "" {
						svc.Entrypoint = parseCommandValue(stripYAMLInlineComment(kv[1]))
					}
				case "command":
					if val != "" {
						svc.Command = parseCommandValue(stripYAMLInlineComment(kv[1]))
					}
				case "stop_signal", "stopsignal":
					if val != "" {
						svc.StopSignal = normalizeStopSignal(val)
					}
				case "networks":
					if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
						for _, item := range strings.Split(strings.Trim(val, "[]"), ",") {
							n := strings.Trim(strings.TrimSpace(item), `"'`)
							if n != "" {
								svc.Networks = appendUniqueString(svc.Networks, n)
							}
						}
					}
				}
				continue
			}
			if ind >= 6 {
				if strings.HasPrefix(trimmed, "- ") {
					item := strings.Trim(stripYAMLInlineComment(strings.TrimPrefix(trimmed, "- ")), `"'`)
					switch currentSvcSub {
					case "ports":
						svc.Ports = append(svc.Ports, item)
					case "volumes":
						svc.Volumes = append(svc.Volumes, item)
					case "tmpfs":
						svc.Tmpfs = append(svc.Tmpfs, item)
					case "networks":
						if inSvcNetAliases && currentSvcNet != "" {
							svc.NetAliases[currentSvcNet] = appendUniqueString(svc.NetAliases[currentSvcNet], item)
						} else if item != "" {
							svc.Networks = appendUniqueString(svc.Networks, item)
						}
					case "depends_on":
						if item != "" {
							svc.DependsOn = appendUniqueString(svc.DependsOn, item)
						}
					case "extra_hosts":
						if item != "" {
							svc.ExtraHosts = append(svc.ExtraHosts, item)
						}
					case "environment":
						if idx := strings.Index(item, "="); idx > 0 {
							svc.Env[strings.TrimSpace(item[:idx])] = item[idx+1:]
						}
					case "healthcheck":
						if svc.Healthcheck == nil {
							svc.Healthcheck = &HealthcheckSpec{}
						}
						upper := strings.ToUpper(item)
						if upper == "NONE" {
							svc.HealthOff = true
						} else if upper != "CMD" && upper != "CMD-SHELL" && item != "" {
							part := item
							if strings.ContainsAny(part, " \t;'\"$") {
								part = `"` + strings.ReplaceAll(part, `"`, `\"`) + `"`
							}
							if svc.Healthcheck.Cmd == "" {
								svc.Healthcheck.Cmd = part
							} else {
								svc.Healthcheck.Cmd += " " + part
							}
						}
					}
				} else if strings.Contains(trimmed, ":") {
					kv := strings.SplitN(trimmed, ":", 2)
					k := strings.TrimSpace(kv[0])
					rawVal := stripYAMLInlineComment(kv[1])
					v := strings.Trim(rawVal, `"'`)
					switch {
					case currentSvcSub == "environment":
						svc.Env[k] = v
					case currentSvcSub == "depends_on" && ind == 6:
						if k != "" {
							svc.DependsOn = appendUniqueString(svc.DependsOn, k)
						}
					case currentSvcSub == "networks" && ind == 6:
						if k != "" {
							currentSvcNet = k
							inSvcNetAliases = false
							svc.Networks = appendUniqueString(svc.Networks, k)
						}
					case currentSvcSub == "networks" && ind >= 8 && k == "aliases":
						inSvcNetAliases = true
						if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") && currentSvcNet != "" {
							for _, a := range strings.Split(strings.Trim(v, "[]"), ",") {
								alias := strings.Trim(strings.TrimSpace(a), `"'`)
								if alias != "" {
									svc.NetAliases[currentSvcNet] = appendUniqueString(svc.NetAliases[currentSvcNet], alias)
								}
							}
						}
					case currentSvcSub == "healthcheck":
						if svc.Healthcheck == nil {
							svc.Healthcheck = &HealthcheckSpec{}
						}
						switch k {
						case "test":
							svc.Healthcheck.Cmd = parseComposeHealthcheckTest(rawVal)
						case "interval":
							svc.Healthcheck.Interval = v
						case "timeout":
							svc.Healthcheck.Timeout = v
						case "retries":
							if n, err := strconv.Atoi(v); err == nil && n > 0 {
								svc.Healthcheck.Retries = n
							}
						case "disable":
							if strings.EqualFold(v, "true") {
								svc.HealthOff = true
							}
						}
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
			if ind == 2 && strings.Contains(trimmed, ":") {
				netKey := strings.TrimSpace(strings.SplitN(trimmed, ":", 2)[0])
				if netKey != "" {
					currentNetName = netKey
					if _, exists := netInternal[currentNetName]; !exists {
						netInternal[currentNetName] = false
						netOrder = append(netOrder, currentNetName)
					}
				}
			} else if ind >= 4 && currentNetName != "" && strings.HasPrefix(trimmed, "internal:") {
				val := strings.Trim(stripYAMLInlineComment(strings.TrimPrefix(trimmed, "internal:")), `"'`)
				netInternal[currentNetName] = strings.EqualFold(val, "true")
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

	// Pass 1: allocate VNET attachments, volumes, ports, and service drafts
	type composeServiceDraft struct {
		rawKey     string
		spec       TranspiledServiceSpec
		netAliases map[string][]string
		extraHosts []string
	}
	drafts := make([]composeServiceDraft, 0, len(svcOrder))

	var rdrPfLines []string

	for svcIdx, sName := range svcOrder {
		rawSvc := servicesMap[sName]
		slug := SanitizeHostname(sName)
		jailID := SanitizeJailID(slug)
		hostname := fmt.Sprintf("%s.%s.internal", slug, stackName)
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
		if vols == nil {
			vols = []JailVolumeMount{}
		}

		targetNet := selectPrimaryEgressNetwork(attachments)
		var ports []JailPortBinding
		var svcPf []string
		for _, pSpec := range rawSvc.Ports {
			for _, p := range parsePortSpecs(pSpec) {
				ports = append(ports, p)
				if targetNet != nil {
					bindTarget := "$ext_if"
					if p.HostIP == "127.0.0.1" {
						bindTarget = "lo0"
					}
					rule := fmt.Sprintf("rdr pass on %s proto %s to (%s) port %d -> %s port %d # %s", bindTarget, p.Protocol, bindTarget, p.HostPort, targetNet.IP, p.JailPort, jailID)
					svcPf = append(svcPf, rule)
					rdrPfLines = append(rdrPfLines, rule)
				}
			}
		}
		if ports == nil {
			ports = []JailPortBinding{}
		}
		if svcPf == nil {
			svcPf = []string{}
		}

		fullCmd := strings.TrimSpace(strings.TrimSpace(rawSvc.Entrypoint) + " " + strings.TrimSpace(rawSvc.Command))
		if fullCmd == "" {
			fullCmd = "/bin/sh /etc/rc"
		}

		var hc *HealthcheckSpec
		if !rawSvc.HealthOff && rawSvc.Healthcheck != nil && strings.TrimSpace(rawSvc.Healthcheck.Cmd) != "" {
			hc = rawSvc.Healthcheck
		}

		dependsOn := rawSvc.DependsOn
		if dependsOn == nil {
			dependsOn = []string{}
		}

		spec := TranspiledServiceSpec{
			ServiceName:    slug,
			JailName:       jailID,
			Hostname:       hostname,
			OriginImage:    origin,
			BaseTemplate:   baseTpl,
			Linuxulator:    linuxulator,
			ReadOnlyRoot:   rawSvc.ReadOnly,
			RestartPolicy:  rawSvc.Restart,
			User:           rawSvc.User,
			Workdir:        rawSvc.Workdir,
			Cmd:            fullCmd,
			Env:            rawSvc.Env,
			PkgInstalls:    []string{},
			RunCommands:    []string{},
			CopyDirectives: []CopyDirective{},
			StopSignal:     rawSvc.StopSignal,
			Healthcheck:    hc,
			CPULimitPct:    int(rawSvc.CPUs * 100),
			MemLimitMB:     parseMemoryMB(rawSvc.Memory),
			DependsOn:      dependsOn,
			Networks:       attachments,
			Volumes:        vols,
			Ports:          ports,
			ZfsDataset:     fmt.Sprintf("%s/jails/%s", zpool, slug),
			RcServiceName:  jailID + "_svc",
			PfRules:        svcPf,
		}
		drafts = append(drafts, composeServiceDraft{
			rawKey:     sName,
			spec:       spec,
			netAliases: rawSvc.NetAliases,
			extraHosts: rawSvc.ExtraHosts,
		})
	}

	// Pass 2: compute peer /etc/hosts service discovery across shared VNET bridges & materialize configs
	datasetSeen := map[string]bool{}
	var datasets []ZfsDataset
	var jailConfs, rcScripts, fstabs []string

	for i := range drafts {
		draft := &drafts[i]
		hostsLines := []string{
			fmt.Sprintf("127.0.0.1 localhost %s %s", draft.spec.Hostname, draft.spec.ServiceName),
		}
		primaryEgress := selectPrimaryEgressNetwork(draft.spec.Networks)
		if primaryEgress != nil {
			hostsLines = append(hostsLines, fmt.Sprintf("%s host.docker.internal host.bsd.internal", primaryEgress.Gateway))
		}

		myBridges := map[string]bool{}
		for _, n := range draft.spec.Networks {
			myBridges[n.Bridge] = true
		}

		seenHostLine := map[string]bool{}
		for j := range drafts {
			peer := &drafts[j]
			for _, peerNet := range peer.spec.Networks {
				if !myBridges[peerNet.Bridge] {
					continue
				}
				names := []string{}
				names = appendUniqueString(names, peer.rawKey)
				names = appendUniqueString(names, peer.spec.ServiceName)
				names = appendUniqueString(names, peer.spec.Hostname)
				for _, alias := range peer.netAliases[peerNet.NetworkName] {
					names = appendUniqueString(names, alias)
				}
				line := fmt.Sprintf("%s %s", peerNet.IP, strings.Join(names, " "))
				if !seenHostLine[line] {
					seenHostLine[line] = true
					hostsLines = append(hostsLines, line)
				}
			}
		}

		for _, eh := range draft.extraHosts {
			sep := strings.Index(eh, ":")
			if sep <= 0 {
				continue
			}
			hName := strings.TrimSpace(eh[:sep])
			ipVal := strings.TrimSpace(eh[sep+1:])
			if ipVal == "host-gateway" {
				if primaryEgress != nil {
					ipVal = primaryEgress.Gateway
				} else {
					ipVal = "10.240.0.1"
				}
			}
			if hName != "" && ipVal != "" {
				hostsLines = appendUniqueString(hostsLines, fmt.Sprintf("%s %s", ipVal, hName))
			}
		}

		draft.spec.HostsEntries = hostsLines
		draft.spec.RcScript = buildRcScript(draft.spec)
		draft.spec.JailConf = buildJailConf(draft.spec, zpool)
		draft.spec.FstabConf = buildFstabConf(draft.spec, zpool)
		res.Services = append(res.Services, draft.spec)

		jailConfs = append(jailConfs, draft.spec.JailConf)
		rcScripts = append(rcScripts, draft.spec.RcScript)
		fstabs = append(fstabs, draft.spec.FstabConf)

		if !datasetSeen[draft.spec.ZfsDataset] {
			datasetSeen[draft.spec.ZfsDataset] = true
			datasets = append(datasets, ZfsDataset{
				Name:        draft.spec.ZfsDataset,
				Mountpoint:  "/" + draft.spec.ZfsDataset,
				UsedGB:      0.35,
				QuotaGB:     20,
				Compression: "lz4",
				Recordsize:  "128k",
				OwnerJail:   draft.spec.ServiceName,
				ReadOnly:    draft.spec.ReadOnlyRoot,
			})
		}
		for _, v := range draft.spec.Volumes {
			if v.Kind == "volume" && !datasetSeen[v.ZfsDataset] {
				datasetSeen[v.ZfsDataset] = true
				datasets = append(datasets, ZfsDataset{
					Name:        v.ZfsDataset,
					Mountpoint:  v.Source,
					UsedGB:      0.15,
					QuotaGB:     50,
					Compression: "lz4",
					Recordsize:  v.Recordsize,
					OwnerJail:   draft.spec.ServiceName,
				})
			}
		}
	}

	// Strict pfctl(8) section ordering: translation (nat + rdr) BEFORE filter (block/pass)
	var natLines []string
	var filterLines []string
	for _, b := range bridges {
		if b.InternalOnly {
			filterLines = append(filterLines, fmt.Sprintf("block out quick on %s from %s to ! %s # Internal-only VNET isolation for %s", b.BridgeIface, b.Subnet, b.Subnet, b.Name))
		} else {
			natLines = append(natLines, fmt.Sprintf("nat on $ext_if from %s to any -> ($ext_if) # Outbound NAT for %s", b.Subnet, b.Name))
		}
	}
	for i := 0; i < len(bridges); i++ {
		for j := i + 1; j < len(bridges); j++ {
			filterLines = append(filterLines, fmt.Sprintf("block in quick on %s from %s to %s # Cross-bridge isolation", bridges[i].BridgeIface, bridges[i].Subnet, bridges[j].Subnet))
		}
	}
	pfLines := []string{"# PF Multi-Bridge VNET Isolation Rules"}
	pfLines = append(pfLines, natLines...)
	pfLines = append(pfLines, rdrPfLines...)
	pfLines = append(pfLines, filterLines...)

	res.OK = true
	res.StackName = stackName
	res.Networks = bridges
	res.Datasets = datasets
	res.CombinedJailConf = strings.Join(jailConfs, "\n\n")
	res.CombinedRcScripts = strings.Join(rcScripts, "\n\n")
	res.CombinedFstab = strings.Join(fstabs, "\n\n")
	res.CombinedPfRules = strings.Join(pfLines, "\n")
	res.ZfsProvisionScript = buildZfsProvisionScriptGo(datasets, res.Services, zpool)
	res.NetworkBootstrapScript = buildNetworkBootstrapScript(bridges)
	return res
}

// TranspileDockerfileYAML parses declarative docker-file.yaml (single-service or multi-service/stages)
// and compiles it into native FreeBSD VNET Jail, ZFS, PF, and rc.d artifacts.
func TranspileDockerfileYAML(source string, opts TranspileOptions) TranspileResult {
	trimmed := strings.TrimSpace(source)
	if trimmed == "" {
		return TranspileResult{
			OK:       false,
			Mode:     "dockerfile-yaml",
			Errors:   []string{"docker-file.yaml input is empty."},
			Warnings: []string{},
			Services: []TranspiledServiceSpec{},
			Networks: []VnetBridge{},
			Datasets: []ZfsDataset{},
		}
	}

	// If multi-service YAML defines `services:`, normalize into Compose YAML (with image/from mapping)
	// and transpile via TranspileComposeYAML while tagging mode="dockerfile-yaml".
	if regexp.MustCompile(`(?m)^services\s*:`).MatchString(trimmed) {
		normalized := regexp.MustCompile(`(?m)^(\s{4})from\s*:`).ReplaceAllString(trimmed, "${1}image:")
		normalized = regexp.MustCompile(`(?m)^(\s{4})workdir\s*:`).ReplaceAllString(normalized, "${1}working_dir:")
		normalized = regexp.MustCompile(`(?m)^(\s{4})cmd\s*:`).ReplaceAllString(normalized, "${1}command:")
		normalized = regexp.MustCompile(`(?m)^(\s{4})env\s*:`).ReplaceAllString(normalized, "${1}environment:")
		res := TranspileComposeYAML(normalized, opts)
		res.Mode = "dockerfile-yaml"
		return res
	}

	// Single-service docker-file.yaml (with optional stages:): synthesize Dockerfile instructions
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	var dfLines []string
	var nameVal string
	section := ""
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ind := indentOf(raw)
		if ind == 0 && strings.Contains(t, ":") {
			kv := strings.SplitN(t, ":", 2)
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			v := strings.Trim(stripYAMLInlineComment(kv[1]), `"'`)
			section = k
			switch k {
			case "name":
				if v != "" {
					nameVal = v
				}
			case "from", "image":
				if v != "" {
					dfLines = append(dfLines, "FROM "+v)
				}
			case "workdir", "working_dir":
				if v != "" {
					dfLines = append(dfLines, "WORKDIR "+v)
				}
			case "user":
				if v != "" {
					dfLines = append(dfLines, "USER "+v)
				}
			case "cmd", "command":
				if v != "" {
					dfLines = append(dfLines, "CMD "+v)
				}
			case "entrypoint":
				if v != "" {
					dfLines = append(dfLines, "ENTRYPOINT "+v)
				}
			case "stop_signal", "stopsignal":
				if v != "" {
					dfLines = append(dfLines, "STOPSIGNAL "+v)
				}
			}
			continue
		}
		if ind > 0 {
			if strings.HasPrefix(t, "- ") {
				item := strings.Trim(stripYAMLInlineComment(strings.TrimPrefix(t, "- ")), `"'`)
				switch section {
				case "packages":
					if tok := sanitizePkgTokenGo(item); tok != "" {
						dfLines = append(dfLines, "RUN apk add --no-cache "+tok)
					}
				case "run":
					if item != "" {
						dfLines = append(dfLines, "RUN "+item)
					}
				case "ports", "expose":
					if item != "" {
						dfLines = append(dfLines, "EXPOSE "+item)
					}
				case "volumes":
					if item != "" {
						dfLines = append(dfLines, "VOLUME "+item)
					}
				case "copy":
					if item != "" {
						dfLines = append(dfLines, "COPY "+item)
					}
				case "env", "environment":
					if item != "" {
						dfLines = append(dfLines, "ENV "+item)
					}
				}
			} else if strings.Contains(t, ":") {
				kv := strings.SplitN(t, ":", 2)
				k := strings.TrimSpace(kv[0])
				v := strings.Trim(stripYAMLInlineComment(kv[1]), `"'`)
				switch section {
				case "env", "environment":
					if reEnvKey.MatchString(k) {
						dfLines = append(dfLines, fmt.Sprintf("ENV %s=%s", k, v))
					}
				case "stages":
					switch strings.ToLower(k) {
					case "from", "image":
						if v != "" {
							dfLines = append(dfLines, "FROM "+v)
						}
					case "workdir":
						if v != "" {
							dfLines = append(dfLines, "WORKDIR "+v)
						}
					case "user":
						if v != "" {
							dfLines = append(dfLines, "USER "+v)
						}
					case "cmd", "command":
						if v != "" {
							dfLines = append(dfLines, "CMD "+v)
						}
					case "entrypoint":
						if v != "" {
							dfLines = append(dfLines, "ENTRYPOINT "+v)
						}
					}
				}
			}
		}
	}

	if opts.DefaultJailName == "" && nameVal != "" {
		opts.DefaultJailName = nameVal
	}
	res := TranspileDockerfile(strings.Join(dfLines, "\n"), opts)
	res.Mode = "dockerfile-yaml"
	return res
}

