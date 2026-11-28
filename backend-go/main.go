package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func wrapSecurityMiddleware(next http.Handler, apiToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)

			if apiToken != "" && r.URL.Path != "/api/health" {
				expected := "Bearer " + apiToken
				supplied := r.Header.Get("Authorization")
				if len(supplied) != len(expected) || subtle.ConstantTimeCompare([]byte(supplied), []byte(expected)) != 1 {
					writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "authentication required"})
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}
	distDir := os.Getenv("DIST_DIR")
	if distDir == "" {
		distDir = "../dist"
	}

	store, err := NewStore(os.Getenv("DATA_DIR"))
	if err != nil {
		log.Fatalf("failed to initialize DaemonDeck Go store: %v", err)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"runtime": "DaemonDeck-Go-FreeBSD",
			"port":    port,
		})
	})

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
		if body.Mode != "compose" {
			body.Mode = "dockerfile"
		}
		writeJSON(w, http.StatusOK, store.Transpile(body.Mode, body.Source, body.StackName))
	})

	mux.HandleFunc("POST /api/deploy", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Mode      string `json:"mode"`
			Source    string `json:"source"`
			StackName string `json:"stackName"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		if body.Mode != "compose" {
			body.Mode = "dockerfile"
		}
		jails, stack, errs := store.DeployFromOCI(body.Mode, body.Source, body.StackName, body.Mode)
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
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/jails/{jid}/snapshots", func(w http.ResponseWriter, r *http.Request) {
		jid, err := strconv.Atoi(r.PathValue("jid"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid jid"})
			return
		}
		snap, err := store.SnapshotJail(jid)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "snapshot": snap, "state": store.GetState()})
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

	mux.HandleFunc("PUT /api/pf/{id}", func(w http.ResponseWriter, r *http.Request) {
		var patch PfRule
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		rule, err := store.UpdatePfRule(r.PathValue("id"), patch)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": rule, "state": store.GetState()})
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

	mux.HandleFunc("DELETE /api/domains/{id}", func(w http.ResponseWriter, r *http.Request) {
		store.DeleteDomain(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": store.GetState()})
	})

	mux.HandleFunc("POST /api/ai/chat", func(w http.ResponseWriter, r *http.Request) {
		var body AIChatRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid JSON"})
			return
		}
		reply, err := AskFreeBSDAIAssistant(r.Context(), store.GetState(), body)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reply": reply})
	})

	// Serve compiled vanilla frontend from ../dist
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

	apiToken := strings.TrimSpace(os.Getenv("DAEMONDECK_API_TOKEN"))
	handler := wrapSecurityMiddleware(mux, apiToken)

	addr := "0.0.0.0:" + port
	fmt.Printf("[DaemonDeck-Go] FreeBSD Control Plane listening on http://%s\n", addr)
	log.Fatal(http.ListenAndServe(addr, handler))
}
