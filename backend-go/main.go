package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func safeReadSubdirFileGo(baseDir, rel string) (string, error) {
	if strings.ContainsRune(rel, 0) || strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("invalid path")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	cleaned := strings.TrimLeft(rel, "/")
	target := filepath.Clean(filepath.Join(absBase, cleaned))
	if !strings.HasPrefix(target, absBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("access denied: path outside directory")
	}
	realBase, err1 := filepath.EvalSymlinks(absBase)
	realTarget, err2 := filepath.EvalSymlinks(target)
	if err1 != nil || err2 != nil || !strings.HasPrefix(realTarget, realBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("access denied: invalid file")
	}
	b, err := os.ReadFile(realTarget)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func listFilesRecursiveGo(baseDir string, allowedExts map[string]bool) []map[string]any {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return []map[string]any{}
	}
	out := []map[string]any{}
	_ = filepath.Walk(absBase, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(absBase, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if len(allowedExts) > 0 {
			ext := filepath.Ext(info.Name())
			if !allowedExts[ext] && info.Name() != "Makefile" && info.Name() != "daemondeckd" {
				return nil
			}
		}
		out = append(out, map[string]any{
			"relativePath": rel,
			"sizeBytes":    info.Size(),
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i]["relativePath"].(string) < out[j]["relativePath"].(string)
	})
	return out
}

func main() {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "3000"
	}
	bindHost := strings.TrimSpace(os.Getenv("BIND_HOST"))
	if bindHost == "" {
		bindHost = strings.TrimSpace(os.Getenv("HOST"))
	}
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	distDir := strings.TrimSpace(os.Getenv("DIST_DIR"))
	if distDir == "" {
		distDir = "../dist"
	}
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		dataDir = "./data"
	}

	auth, err := NewGoAuthManager(dataDir)
	if err != nil {
		log.Fatalf("failed to initialize DaemonDeck Go auth manager: %v", err)
	}
	if err := auth.ValidateStartupAuth(bindHost); err != nil {
		log.Fatalf("refusing to start without configured auth: %v", err)
	}

	store, err := NewStore(dataDir)
	if err != nil {
		log.Fatalf("failed to initialize DaemonDeck Go store: %v", err)
	}

	trustProxy := isGoTrustProxyEnabled()
	mux := http.NewServeMux()

	// ==================== HEALTH & AUTH ====================

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"runtime":  "DaemonDeck-Go-FreeBSD",
			"port":     port,
			"liveExec": store.IsLiveFreeBSDHost(),
		})
	})

	mux.HandleFunc("GET /api/auth/status", func(w http.ResponseWriter, r *http.Request) {
		ok, user, _ := auth.VerifyBearer(r.Header.Get("Authorization"))
		var username any
		if ok {
			username = user
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                 true,
			"configured":         auth.IsConfigured(),
			"envOverride":        auth.IsEnvOverride(),
			"setupTokenRequired": auth.IsSetupTokenRequired(),
			"authenticated":      ok,
			"username":           username,
		})
	})

	mux.HandleFunc("POST /api/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username   string `json:"username"`
			Password   string `json:"password"`
			SetupToken string `json:"setupToken"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		clientKey := resolveGoClientIP(r, trustProxy)
		status, payload := auth.SetupFirstAdmin(body.Username, body.Password, body.SetupToken, clientKey)
		writeJSON(w, status, payload)
	})

	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		clientKey := resolveGoClientIP(r, trustProxy)
		status, payload := auth.Login(body.Username, body.Password, clientKey)
		writeJSON(w, status, payload)
	})

	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		auth.RevokeBearer(r.Header.Get("Authorization"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// ==================== STATE, TRANSPILER & DEPLOY ====================

	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"state":   store.GetState(),
			"presets": DefaultPresets,
			"catalog": DefaultCatalog,
		})
	})

	mux.HandleFunc("POST /api/transpile", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Mode      string `json:"mode"`
			Source    string `json:"source"`
			StackName string `json:"stackName"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		mode := body.Mode
		if mode != "compose" && mode != "dockerfile" && mode != "dockerfile-yaml" {
			mode = DetectSourceModeGo(body.Source)
		}
		writeJSON(w, http.StatusOK, store.Transpile(mode, body.Source, body.StackName))
	})

	mux.HandleFunc("POST /api/deploy", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Mode             string `json:"mode"`
			Source           string `json:"source"`
			StackName        string `json:"stackName"`
			BindMode         string `json:"bindMode"`
			BindAddress      string `json:"bindAddress"`
			HostPort         int    `json:"hostPort"`
			PortAuthEnabled  bool   `json:"portAuthEnabled"`
			PortAuthUser     string `json:"portAuthUser"`
			PortAuthPassword string `json:"portAuthPassword"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		mode := body.Mode
		if mode != "compose" && mode != "dockerfile" && mode != "dockerfile-yaml" {
			mode = DetectSourceModeGo(body.Source)
		}
		jails, stack, errs := store.DeployFromOCI(mode, body.Source, body.StackName, mode, DeployOptionsGo{
			BindMode:         body.BindMode,
			BindAddress:      body.BindAddress,
			HostPort:         body.HostPort,
			PortAuthEnabled:  body.PortAuthEnabled,
			PortAuthUser:     body.PortAuthUser,
			PortAuthPassword: body.PortAuthPassword,
		})
		if len(errs) > 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": errs})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"ok":    true,
			"jails": jails,
			"stack": stack,
			"state": store.GetState(),
		})
	})

	// ==================== JAILS ====================

	mux.HandleFunc("POST /api/jails", func(w http.ResponseWriter, r *http.Request) {
		var req CreateJailRequestGo
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		j, err := store.CreateCustomJail(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "jail": j, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/jails/bulk", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			JIDs   []int  `json:"jids"`
			Action string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.JIDs) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "select at least one jail"})
			return
		}
		affected := store.BulkJailAction(body.JIDs, body.Action)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "affected": affected, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/jails/{jid}/action", func(w http.ResponseWriter, r *http.Request) {
		jid, err := strconv.Atoi(r.PathValue("jid"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid jid"})
			return
		}
		var body struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := store.JailAction(jid, body.Action); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/jails/{jid}/duplicate", func(w http.ResponseWriter, r *http.Request) {
		jid, err := strconv.Atoi(r.PathValue("jid"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid jid"})
			return
		}
		dup, err := store.DuplicateJail(jid)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "jail": dup, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/jails/{jid}/snapshots", func(w http.ResponseWriter, r *http.Request) {
		jid, err := strconv.Atoi(r.PathValue("jid"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid jid"})
			return
		}
		snap, err := store.SnapshotJail(jid)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "snapshot": snap, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/jails/{jid}/snapshots/rollback", func(w http.ResponseWriter, r *http.Request) {
		jid, err := strconv.Atoi(r.PathValue("jid"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid jid"})
			return
		}
		var body struct {
			SnapshotName string `json:"snapshotName"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := store.RollbackJailSnapshot(jid, body.SnapshotName); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/jails/{jid}/exec", func(w http.ResponseWriter, r *http.Request) {
		jid, err := strconv.Atoi(r.PathValue("jid"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid jid"})
			return
		}
		var body struct {
			Command string `json:"command"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		out, clr := store.ExecCommand(&jid, body.Command)
		writeJSON(w, http.StatusOK, map[string]any{"output": out, "clear": clr})
	})

	mux.HandleFunc("POST /api/terminal/exec", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Command string `json:"command"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		out, clr := store.ExecCommand(nil, body.Command)
		writeJSON(w, http.StatusOK, map[string]any{"output": out, "clear": clr})
	})

	// ==================== STACKS & CATALOG ====================

	mux.HandleFunc("PUT /api/stacks/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RawYaml string `json:"rawYaml"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		st, err := store.UpdateStack(r.PathValue("id"), body.RawYaml)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stack": st, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/stacks/{id}/action", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := store.StackAction(r.PathValue("id"), body.Action); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/stacks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := store.DeleteStack(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("GET /api/stacks/{id}/export", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		st := store.GetState()
		for _, stack := range st.Stacks {
			if stack.ID == id {
				mode := stack.SourceFormat
				if mode == "" {
					mode = DetectSourceModeGo(stack.RawYaml)
				}
				tr := store.Transpile(mode, stack.RawYaml, stack.Name)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-freebsd-bundle.sh"`, SanitizeHostname(stack.Name)))
				_, _ = w.Write([]byte(tr.ZfsProvisionScript + "\n\n" + tr.NetworkBootstrapScript + "\n"))
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "stack not found"})
	})

	mux.HandleFunc("POST /api/catalog/{id}/deploy", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			StackName string `json:"stackName"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		jails, stack, errs := store.DeployCatalog(r.PathValue("id"), body.StackName)
		if len(errs) > 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": errs})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "jails": jails, "stack": stack, "state": store.GetState()})
	})

	// ==================== NETWORKS, VOLUMES, TEMPLATES ====================

	mux.HandleFunc("POST /api/networks", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name         string `json:"name"`
			Subnet       string `json:"subnet"`
			InternalOnly bool   `json:"internalOnly"`
			MTU          int    `json:"mtu"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		br, err := store.CreateNetwork(body.Name, body.Subnet, body.InternalOnly, body.MTU)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "bridge": br, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/networks/{id}/attach", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			JID int `json:"jid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := store.AttachJailToNetwork(r.PathValue("id"), body.JID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/networks/{id}/detach", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			JID int `json:"jid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := store.DetachJailFromNetwork(r.PathValue("id"), body.JID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/networks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := store.DeleteNetwork(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/volumes", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name        string `json:"name"`
			Compression string `json:"compression"`
			Recordsize  string `json:"recordsize"`
			QuotaGB     int    `json:"quotaGb"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		ds, err := store.CreateVolume(body.Name, body.Compression, body.Recordsize, body.QuotaGB)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "dataset": ds, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/volumes/snapshot", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DatasetName string `json:"datasetName"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		snap, err := store.SnapshotVolume(body.DatasetName)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "snapshot": snap, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/volumes", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DatasetName string `json:"datasetName"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := store.DeleteVolume(body.DatasetName); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/templates/pull", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name             string `json:"name"`
			Release          string `json:"release"`
			Kind             string `json:"kind"`
			SourceDockerfile string `json:"sourceDockerfile"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		tpl, err := store.PullTemplate(body.Name, body.Release, body.Kind, body.SourceDockerfile)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "template": tpl, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/templates/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteTemplate(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	// ==================== PF FIREWALL & DOMAINS ====================

	mux.HandleFunc("POST /api/pf", func(w http.ResponseWriter, r *http.Request) {
		var rule PfRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddPfRule(rule)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "rule": created, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/pf/{id}", func(w http.ResponseWriter, r *http.Request) {
		var patch PfRule
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		rule, err := store.UpdatePfRule(r.PathValue("id"), patch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rule, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/pf/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		rule, err := store.TogglePfRule(r.PathValue("id"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rule, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/pf/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := store.DeletePfRule(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/domains", func(w http.ResponseWriter, r *http.Request) {
		var dom ProxyDomain
		if err := json.NewDecoder(r.Body).Decode(&dom); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddDomain(dom)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "domain": created, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/domains/{id}", func(w http.ResponseWriter, r *http.Request) {
		var patch ProxyDomain
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		updated, err := store.UpdateDomain(r.PathValue("id"), patch)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": updated, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/domains/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		updated, err := store.ToggleDomain(r.PathValue("id"))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": updated, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/domains/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteDomain(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	// ==================== DAEMONS, ENVIRONMENTS, SESSIONS, USERS ====================

	mux.HandleFunc("POST /api/daemons/check-all", func(w http.ResponseWriter, r *http.Request) {
		summary := store.CheckAllDaemons()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "summary": summary, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/daemons/{id}/action", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		msg, err := store.DaemonAction(r.PathValue("id"), body.Action)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "output": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": msg, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/environments", func(w http.ResponseWriter, r *http.Request) {
		var node EnvironmentNode
		if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddEnvironment(node)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "environment": created, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/environments/{id}/select", func(w http.ResponseWriter, r *http.Request) {
		if err := store.SelectEnvironment(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/environments/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := store.DeleteEnvironment(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := store.KillSession(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/users/policy", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Summary string `json:"summary"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		store.RunUserPolicy(body.Summary)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	// ==================== SETTINGS (ALL 11 TABS) ====================

	mux.HandleFunc("PUT /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var patch map[string]any
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateSettings(patch)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/settings/proxy-engine", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Engine string `json:"engine"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := store.SetProxyEngine(body.Engine); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/services/{id}/action", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		msg, err := store.ToggleBsdService(r.PathValue("id"), body.Action)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "output": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": msg, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/custom-installs", func(w http.ResponseWriter, r *http.Request) {
		var item CustomSourceInstall
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddCustomInstall(item)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "install": created, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/custom-installs/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteCustomInstall(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/ai/endpoints", func(w http.ResponseWriter, r *http.Request) {
		var ep AiEndpointConfig
		if err := json.NewDecoder(r.Body).Decode(&ep); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		saved, err := store.UpsertAiEndpoint(ep)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "endpoint": saved, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/ai/endpoints/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteAiEndpoint(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/settings/ai/routing", func(w http.ResponseWriter, r *http.Request) {
		var routing AiAreaRouting
		if err := json.NewDecoder(r.Body).Decode(&routing); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateAiRouting(routing)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/settings/alerts", func(w http.ResponseWriter, r *http.Request) {
		var next AlertsSettings
		if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateAlertsSettings(next)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/alerts/test", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Channel string `json:"channel"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Channel == "" {
			body.Channel = "both"
		}
		summary, _ := store.TriggerTestAlert(body.Channel)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "summary": summary, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/settings/logs", func(w http.ResponseWriter, r *http.Request) {
		var cfg LogRotationSettings
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateLogRotation(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/users", func(w http.ResponseWriter, r *http.Request) {
		var u ScopedUserAccount
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddScopedUser(u)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "user": created, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/settings/users/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		if err := store.ToggleScopedUser(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteScopedUser(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/settings/policies", func(w http.ResponseWriter, r *http.Request) {
		var rules BasicPolicyRules
		if err := json.NewDecoder(r.Body).Decode(&rules); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdatePolicyRules(rules)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/repos", func(w http.ResponseWriter, r *http.Request) {
		var repo PkgRepoEntry
		if err := json.NewDecoder(r.Body).Decode(&repo); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddPkgRepo(repo)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "repo": created, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/settings/repos/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		if err := store.TogglePkgRepo(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/repos/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeletePkgRepo(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	// ==================== BACKUPS ====================

	mux.HandleFunc("PUT /api/settings/backups", func(w http.ResponseWriter, r *http.Request) {
		var cfg BackupSettings
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateBackupSettings(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/backups/remotes", func(w http.ResponseWriter, r *http.Request) {
		var rem BackupRemoteTarget
		if err := json.NewDecoder(r.Body).Decode(&rem); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddBackupRemote(rem)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "remote": created, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/settings/backups/remotes/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		if err := store.ToggleBackupRemote(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/backups/remotes/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteBackupRemote(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/backups/run", func(w http.ResponseWriter, r *http.Request) {
		rec, err := store.RunBackupNow()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "backup": rec, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/backups/prune", func(w http.ResponseWriter, r *http.Request) {
		pruned := store.PruneBackupsNow()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pruned": pruned, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/backups/upload-pending", func(w http.ResponseWriter, r *http.Request) {
		uploaded := store.UploadPendingBackups()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "uploaded": uploaded, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/backups/history/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteBackupRecord(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	// ==================== SSL ====================

	mux.HandleFunc("PUT /api/settings/ssl", func(w http.ResponseWriter, r *http.Request) {
		var cfg SslPlatformSettings
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateSslSettings(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/ssl/certificates", func(w http.ResponseWriter, r *http.Request) {
		var cert SslCertificateRecord
		if err := json.NewDecoder(r.Body).Decode(&cert); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.IssueSslCertificate(cert)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "certificate": created, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/ssl/certificates/{id}/renew", func(w http.ResponseWriter, r *http.Request) {
		cert, err := store.RenewSslCertificate(r.PathValue("id"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "certificate": cert, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/settings/ssl/certificates/{id}/auto-renew", func(w http.ResponseWriter, r *http.Request) {
		if err := store.ToggleSslAutoRenew(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/ssl/certificates/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteSslCertificate(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("GET /api/settings/ssl/preview", func(w http.ResponseWriter, r *http.Request) {
		eng, cfg, acme := store.GetSslPreview(r.URL.Query().Get("engine"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "engine": eng, "config": cfg, "acmeScript": acme})
	})

	// ==================== DOCKER HUB & REGISTRIES ====================

	mux.HandleFunc("GET /api/docker/search", func(w http.ResponseWriter, r *http.Request) {
		q := strings.TrimSpace(r.URL.Query().Get("q"))
		src, results := SearchDockerHubGo(r.Context(), q)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "query": q, "source": src, "results": results})
	})

	mux.HandleFunc("POST /api/docker/deploy", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Image            string `json:"image"`
			Tag              string `json:"tag"`
			JailName         string `json:"jailName"`
			HostPort         int    `json:"hostPort"`
			ContainerPort    int    `json:"containerPort"`
			EnvRaw           string `json:"envRaw"`
			VolumesRaw       string `json:"volumesRaw"`
			BindMode         string `json:"bindMode"`
			BindAddress      string `json:"bindAddress"`
			PortAuthEnabled  bool   `json:"portAuthEnabled"`
			PortAuthUser     string `json:"portAuthUser"`
			PortAuthPassword string `json:"portAuthPassword"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		jails, errs := store.DeployDockerImage(body.Image, body.Tag, body.JailName, body.HostPort, body.ContainerPort, body.EnvRaw, body.VolumesRaw, body.BindMode, body.BindAddress, body.PortAuthEnabled, body.PortAuthUser, body.PortAuthPassword)
		if len(errs) > 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": errs})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "jails": jails, "state": store.GetState()})
	})

	mux.HandleFunc("PUT /api/settings/docker", func(w http.ResponseWriter, r *http.Request) {
		var cfg DockerRegistrySettings
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateDockerSettings(cfg)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/docker/registries", func(w http.ResponseWriter, r *http.Request) {
		var reg DockerRegistryEntry
		if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		created, err := store.AddDockerRegistry(reg)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "registry": created, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/settings/docker/registries/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		if err := store.ToggleDockerRegistry(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/docker/registries/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteDockerRegistry(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("GET /api/settings/docker/preview", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": store.GetDockerConfigPreview()})
	})

	// ==================== AUTOSCALE & ORCHESTRATION ====================

	mux.HandleFunc("PUT /api/settings/autoscale", func(w http.ResponseWriter, r *http.Request) {
		var patch map[string]any
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		store.UpdateOrchestrationGlobal(patch)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/autoscale/policies", func(w http.ResponseWriter, r *http.Request) {
		var pol OrchestrationPolicy
		if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		saved, err := store.SaveOrchestrationPolicy(pol)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": saved, "state": store.GetState()})
	})

	mux.HandleFunc("PATCH /api/settings/autoscale/policies/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		if err := store.ToggleOrchestrationPolicy(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("DELETE /api/settings/autoscale/policies/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteOrchestrationPolicy(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/settings/autoscale/policies/{id}/probe", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Scenario string `json:"scenario"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ev, err := store.RunOrchestrationProbe(r.PathValue("id"), body.Scenario)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "event": ev, "state": store.GetState()})
	})

	mux.HandleFunc("GET /api/settings/autoscale/preview", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "script": store.GetWatchdogPreview()})
	})

	// ==================== AI, ARTIFACTS, EXPORTS & EXPLORERS ====================

	mux.HandleFunc("POST /api/ai/chat", func(w http.ResponseWriter, r *http.Request) {
		var body AIChatRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		result, err := AskFreeBSDAIAssistant(r.Context(), store.GetState(), body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"reply":        result.Reply,
			"model":        result.Model,
			"endpointName": result.EndpointName,
			"area":         result.Area,
		})
	})

	mux.HandleFunc("GET /api/artifacts/file", func(w http.ResponseWriter, r *http.Request) {
		rel := r.URL.Query().Get("path")
		content, err := store.ReadArtifact(rel)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relativePath": rel, "content": content})
	})

	mux.HandleFunc("GET /api/export/host-bundle", func(w http.ResponseWriter, r *http.Request) {
		store.mu.RLock()
		script := store.BuildMasterBootstrapScriptLocked()
		store.mu.RUnlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="daemondeck-freebsd-host-bundle.sh"`)
		_, _ = w.Write([]byte(script))
	})

	repoRoot := filepath.Clean(filepath.Join(distDir, ".."))
	goBackendDir := filepath.Join(repoRoot, "backend-go")
	if _, err := os.Stat(goBackendDir); err != nil {
		goBackendDir = "."
	}
	scriptsDir := filepath.Join(repoRoot, "scripts", "freebsd")

	mux.HandleFunc("GET /api/go-backend/files", func(w http.ResponseWriter, r *http.Request) {
		exts := map[string]bool{".go": true, ".mod": true, ".md": true}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "files": listFilesRecursiveGo(goBackendDir, exts)})
	})

	mux.HandleFunc("GET /api/go-backend/file", func(w http.ResponseWriter, r *http.Request) {
		rel := r.URL.Query().Get("path")
		content, err := safeReadSubdirFileGo(goBackendDir, rel)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relativePath": rel, "content": content})
	})

	mux.HandleFunc("GET /api/scripts/files", func(w http.ResponseWriter, r *http.Request) {
		rawFiles := listFilesRecursiveGo(scriptsDir, map[string]bool{".sh": true, ".md": true})
		enriched := make([]map[string]any, 0, len(rawFiles))
		for _, f := range rawFiles {
			rel := f["relativePath"].(string)
			enriched = append(enriched, map[string]any{
				"relativePath": rel,
				"category":     "freebsd-ops",
				"description":  "FreeBSD host operations script (" + rel + ")",
				"sizeBytes":    f["sizeBytes"],
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "files": enriched})
	})

	mux.HandleFunc("GET /api/scripts/file", func(w http.ResponseWriter, r *http.Request) {
		rel := r.URL.Query().Get("path")
		content, err := safeReadSubdirFileGo(scriptsDir, rel)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relativePath": rel, "content": content})
	})

	mux.HandleFunc("GET /api/agent-doc", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(filepath.Join(repoRoot, "AGENT.md"))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "AGENT.md not found"})
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="AGENT.md"`)
		_, _ = w.Write(b)
	})

	mux.HandleFunc("GET /api/ssl-guide", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(filepath.Join(repoRoot, "SSL_GUIDE.md"))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "SSL_GUIDE.md not found"})
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="SSL_GUIDE.md"`)
		_, _ = w.Write(b)
	})

	// ==================== SPA STATIC ASSETS ====================

	absDist, _ := filepath.Abs(distDir)
	distPrefix := absDist + string(os.PathSeparator)
	fsHandler := http.FileServer(http.Dir(absDist))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "endpoint not found"})
			return
		}
		rel := strings.TrimLeft(filepath.Clean("/"+r.URL.Path), "/")
		target := filepath.Join(absDist, rel)
		if strings.HasPrefix(target, distPrefix) {
			if info, err := os.Stat(target); err == nil && !info.IsDir() {
				fsHandler.ServeHTTP(w, r)
				return
			}
		}
		http.ServeFile(w, r, filepath.Join(absDist, "index.html"))
	})

	handler := wrapSecurityMiddleware(mux, auth, store.IsLiveFreeBSDHost())

	addr := bindHost + ":" + port
	fmt.Printf("[DaemonDeck-Go] FreeBSD Control Plane listening on http://%s (liveExec=%v)\n", addr, store.IsLiveFreeBSDHost())
	log.Fatal(http.ListenAndServe(addr, handler))
}
