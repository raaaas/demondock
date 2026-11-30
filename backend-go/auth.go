package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	goSessionTTL         = 12 * time.Hour
	goRateLimitWindow    = 15 * time.Minute
	goRateLimitMaxFail   = 8
	goMaxRateLimitBucket = 4096
	goPBKDF2Iterations   = 120000
)

var reGoAuthUser = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

type goStoredAdminCred struct {
	Username  string `json:"username"`
	Salt      string `json:"salt"`
	Hash      string `json:"hash"`
	ClaimedAt string `json:"claimedAt"`
}

type goActiveSession struct {
	Username  string `json:"username"`
	ExpiresAt int64  `json:"expiresAt"`
}

type goRateLimitBucket struct {
	Failures  int
	ResetAt   time.Time
	UpdatedAt time.Time
}

type GoAuthManager struct {
	mu              sync.Mutex
	authFile        string
	sessionsFile    string
	persistSessions bool
	signingKey      []byte
	claimedCred     *goStoredAdminCred
	activeSessions  map[string]goActiveSession
	rateLimits      map[string]*goRateLimitBucket
}

// pbkdf2SHA256 derives a 32-byte key using standard RFC 2898 PBKDF2-HMAC-SHA256 with zero external dependencies.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	buf := make([]byte, 4)

	for block := 1; block <= numBlocks; block++ {
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)

		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write(buf)
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)

		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func hashGoPassword(password, saltHex string) string {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		salt = []byte(saltHex)
	}
	derived := pbkdf2SHA256([]byte(password), salt, goPBKDF2Iterations, 32)
	return hex.EncodeToString(derived)
}

func constantTimeEqualStr(a, b string) bool {
	if len(a) != len(b) {
		// Compare against self to keep timing uniform
		subtle.ConstantTimeCompare([]byte(a), []byte(a))
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func atomicWriteFileGo(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	rnd := make([]byte, 6)
	_, _ = rand.Read(rnd)
	tmp := fmt.Sprintf("%s.tmp.%d.%s", target, os.Getpid(), hex.EncodeToString(rnd))
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func NewGoAuthManager(dataDir string) (*GoAuthManager, error) {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "./data"
	}
	absDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, err
	}

	envSecret := strings.TrimSpace(os.Getenv("DAEMONDECK_SESSION_SECRET"))
	var signingKey []byte
	persist := false
	if envSecret != "" {
		sum := sha256.Sum256([]byte(envSecret))
		signingKey = sum[:]
		persist = true
	} else {
		signingKey = make([]byte, 32)
		if _, err := rand.Read(signingKey); err != nil {
			return nil, err
		}
	}

	mgr := &GoAuthManager{
		authFile:        filepath.Join(absDir, "admin-auth.json"),
		sessionsFile:    filepath.Join(absDir, "sessions.json"),
		persistSessions: persist,
		signingKey:      signingKey,
		activeSessions:  map[string]goActiveSession{},
		rateLimits:      map[string]*goRateLimitBucket{},
	}
	mgr.loadClaimedCred()
	if mgr.persistSessions {
		mgr.loadPersistedSessions()
	}
	return mgr, nil
}

func (a *GoAuthManager) loadClaimedCred() {
	raw, err := os.ReadFile(a.authFile)
	if err != nil {
		return
	}
	var cred goStoredAdminCred
	if err := json.Unmarshal(raw, &cred); err == nil && cred.Username != "" && cred.Salt != "" && cred.Hash != "" {
		a.claimedCred = &cred
	}
}

func (a *GoAuthManager) loadPersistedSessions() {
	raw, err := os.ReadFile(a.sessionsFile)
	if err != nil {
		return
	}
	var saved map[string]goActiveSession
	if err := json.Unmarshal(raw, &saved); err != nil {
		return
	}
	now := time.Now().UnixMilli()
	for jti, sess := range saved {
		if sess.Username != "" && sess.ExpiresAt > now {
			a.activeSessions[jti] = sess
		}
	}
}

func (a *GoAuthManager) savePersistedSessionsLocked() {
	if !a.persistSessions {
		return
	}
	raw, err := json.MarshalIndent(a.activeSessions, "", "  ")
	if err != nil {
		return
	}
	_ = atomicWriteFileGo(a.sessionsFile, raw, 0o600)
}

func (a *GoAuthManager) envAdminUser() string {
	u := strings.TrimSpace(os.Getenv("DAEMONDECK_ADMIN_USER"))
	if reGoAuthUser.MatchString(u) {
		return u
	}
	return "admin"
}

func (a *GoAuthManager) envAdminPassword() string {
	return strings.TrimSpace(os.Getenv("DAEMONDECK_ADMIN_PASSWORD"))
}

func (a *GoAuthManager) envAPIToken() string {
	return strings.TrimSpace(os.Getenv("DAEMONDECK_API_TOKEN"))
}

func (a *GoAuthManager) envSetupToken() string {
	return strings.TrimSpace(os.Getenv("DAEMONDECK_SETUP_TOKEN"))
}

func (a *GoAuthManager) IsConfigured() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.envAdminPassword() != "" || a.claimedCred != nil
}

func (a *GoAuthManager) IsEnvOverride() bool {
	return a.envAdminPassword() != ""
}

func (a *GoAuthManager) IsSetupTokenRequired() bool {
	return !a.IsConfigured() && a.envSetupToken() != ""
}

// ValidateStartupAuth enforces fail-closed authentication on daemondeckd startup.
func (a *GoAuthManager) ValidateStartupAuth(bindHost string) error {
	a.mu.Lock()
	claimed := a.claimedCred != nil
	a.mu.Unlock()

	if a.envAPIToken() != "" || a.envAdminPassword() != "" || a.envSetupToken() != "" || claimed {
		return nil
	}
	isLoopback := bindHost == "127.0.0.1" || bindHost == "::1" || bindHost == "localhost"
	if isLoopback && strings.EqualFold(strings.TrimSpace(os.Getenv("DAEMONDECK_ALLOW_INSECURE_LOCALHOST")), "true") {
		return nil
	}
	return fmt.Errorf("refusing to start without authentication configured: set DAEMONDECK_ADMIN_PASSWORD, DAEMONDECK_API_TOKEN, or DAEMONDECK_SETUP_TOKEN (or DAEMONDECK_ALLOW_INSECURE_LOCALHOST=true on loopback)")
}

func (a *GoAuthManager) checkRateLimitLocked(clientKey string) (bool, int) {
	now := time.Now()
	bucket, ok := a.rateLimits[clientKey]
	if !ok || now.After(bucket.ResetAt) {
		if ok {
			delete(a.rateLimits, clientKey)
		}
		return true, 0
	}
	if bucket.Failures >= goRateLimitMaxFail {
		retry := int(time.Until(bucket.ResetAt).Seconds()) + 1
		if retry < 1 {
			retry = 1
		}
		return false, retry
	}
	return true, 0
}

func (a *GoAuthManager) pruneRateLimitsLocked(now time.Time) {
	for k, b := range a.rateLimits {
		if now.After(b.ResetAt) {
			delete(a.rateLimits, k)
		}
	}
	for len(a.rateLimits) >= goMaxRateLimitBucket {
		var oldestKey string
		var oldestTime time.Time
		for k, b := range a.rateLimits {
			if oldestKey == "" || b.UpdatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = b.UpdatedAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(a.rateLimits, oldestKey)
	}
}

func (a *GoAuthManager) recordFailureLocked(clientKey string) {
	now := time.Now()
	bucket, ok := a.rateLimits[clientKey]
	if !ok || now.After(bucket.ResetAt) {
		if len(a.rateLimits) >= goMaxRateLimitBucket {
			a.pruneRateLimitsLocked(now)
		}
		a.rateLimits[clientKey] = &goRateLimitBucket{
			Failures:  1,
			ResetAt:   now.Add(goRateLimitWindow),
			UpdatedAt: now,
		}
		return
	}
	bucket.Failures++
	bucket.UpdatedAt = now
}

func (a *GoAuthManager) issueTokenLocked(username string) (string, int64) {
	jtiBytes := make([]byte, 24)
	_, _ = rand.Read(jtiBytes)
	jti := base64.RawURLEncoding.EncodeToString(jtiBytes)
	expiresAt := time.Now().Add(goSessionTTL).UnixMilli()

	payloadBytes, _ := json.Marshal(map[string]any{
		"u":   username,
		"jti": jti,
		"exp": expiresAt,
	})
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, a.signingKey)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	a.activeSessions[jti] = goActiveSession{Username: username, ExpiresAt: expiresAt}
	a.pruneExpiredSessionsLocked()
	a.savePersistedSessionsLocked()
	return payload + "." + sig, expiresAt
}

func (a *GoAuthManager) pruneExpiredSessionsLocked() {
	now := time.Now().UnixMilli()
	for jti, s := range a.activeSessions {
		if now >= s.ExpiresAt {
			delete(a.activeSessions, jti)
		}
	}
}

func (a *GoAuthManager) SetupFirstAdmin(usernameRaw, password, setupToken, clientKey string) (int, map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if allowed, retry := a.checkRateLimitLocked(clientKey); !allowed {
		return http.StatusTooManyRequests, map[string]any{"ok": false, "error": fmt.Sprintf("Too many attempts. Try again in %ds.", retry)}
	}
	if a.envAdminPassword() != "" {
		return http.StatusForbidden, map[string]any{"ok": false, "error": "Admin password is already managed by DAEMONDECK_ADMIN_PASSWORD."}
	}
	if a.claimedCred != nil {
		return http.StatusConflict, map[string]any{"ok": false, "error": "Admin account has already been claimed. Please sign in."}
	}
	if reqTok := a.envSetupToken(); reqTok != "" {
		if !constantTimeEqualStr(strings.TrimSpace(setupToken), reqTok) {
			a.recordFailureLocked(clientKey)
			return http.StatusForbidden, map[string]any{"ok": false, "error": "Valid setup token is required to claim this control plane."}
		}
	}

	username := strings.TrimSpace(usernameRaw)
	if username == "" {
		username = "admin"
	}
	if !reGoAuthUser.MatchString(username) {
		a.recordFailureLocked(clientKey)
		return http.StatusBadRequest, map[string]any{"ok": false, "error": "Username must be 1-64 alphanumeric/._- characters."}
	}
	if len(password) < 8 || len(password) > 128 {
		a.recordFailureLocked(clientKey)
		return http.StatusBadRequest, map[string]any{"ok": false, "error": "Password must be between 8 and 128 characters."}
	}

	saltBytes := make([]byte, 16)
	_, _ = rand.Read(saltBytes)
	saltHex := hex.EncodeToString(saltBytes)
	cred := &goStoredAdminCred{
		Username:  username,
		Salt:      saltHex,
		Hash:      hashGoPassword(password, saltHex),
		ClaimedAt: time.Now().UTC().Format(time.RFC3339),
	}
	raw, _ := json.MarshalIndent(cred, "", "  ")
	if err := atomicWriteFileGo(a.authFile, raw, 0o600); err != nil {
		return http.StatusInternalServerError, map[string]any{"ok": false, "error": "Failed to persist admin credential."}
	}
	a.claimedCred = cred
	delete(a.rateLimits, clientKey)
	tok, exp := a.issueTokenLocked(username)
	return http.StatusCreated, map[string]any{
		"ok":        true,
		"token":     tok,
		"username":  username,
		"expiresAt": exp,
	}
}

func (a *GoAuthManager) Login(usernameRaw, password, clientKey string) (int, map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if allowed, retry := a.checkRateLimitLocked(clientKey); !allowed {
		return http.StatusTooManyRequests, map[string]any{"ok": false, "error": fmt.Sprintf("Too many failed sign-in attempts. Try again in %ds.", retry)}
	}
	if a.envAdminPassword() == "" && a.claimedCred == nil {
		return http.StatusBadRequest, map[string]any{"ok": false, "error": "Initial admin password has not been set up yet."}
	}
	if password == "" {
		a.recordFailureLocked(clientKey)
		return http.StatusUnauthorized, map[string]any{"ok": false, "error": "Invalid credentials."}
	}

	if envPass := a.envAdminPassword(); envPass != "" {
		expectedUser := a.envAdminUser()
		supplied := strings.TrimSpace(usernameRaw)
		if supplied == "" {
			supplied = expectedUser
		}
		if !constantTimeEqualStr(supplied, expectedUser) || !constantTimeEqualStr(password, envPass) {
			a.recordFailureLocked(clientKey)
			return http.StatusUnauthorized, map[string]any{"ok": false, "error": "Invalid credentials."}
		}
		delete(a.rateLimits, clientKey)
		tok, exp := a.issueTokenLocked(expectedUser)
		return http.StatusOK, map[string]any{"ok": true, "token": tok, "username": expectedUser, "expiresAt": exp}
	}

	cred := a.claimedCred
	supplied := strings.TrimSpace(usernameRaw)
	if supplied == "" {
		supplied = cred.Username
	}
	userOK := constantTimeEqualStr(supplied, cred.Username)
	passOK := constantTimeEqualStr(hashGoPassword(password, cred.Salt), cred.Hash)
	if !userOK || !passOK {
		a.recordFailureLocked(clientKey)
		return http.StatusUnauthorized, map[string]any{"ok": false, "error": "Invalid credentials."}
	}
	delete(a.rateLimits, clientKey)
	tok, exp := a.issueTokenLocked(cred.Username)
	return http.StatusOK, map[string]any{"ok": true, "token": tok, "username": cred.Username, "expiresAt": exp}
}

func (a *GoAuthManager) VerifyBearer(authHeader string) (bool, string, string) {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return false, "", ""
	}
	token := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if token == "" {
		return false, "", ""
	}
	if apiTok := a.envAPIToken(); apiTok != "" && constantTimeEqualStr(token, apiTok) {
		return true, a.envAdminUser(), "static-api-token"
	}

	dotIdx := strings.IndexByte(token, '.')
	if dotIdx <= 0 {
		return false, "", ""
	}
	payload := token[:dotIdx]
	sig := token[dotIdx+1:]

	mac := hmac.New(sha256.New, a.signingKey)
	mac.Write([]byte(payload))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !constantTimeEqualStr(sig, expectedSig) {
		return false, "", ""
	}

	decodedBytes, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false, "", ""
	}
	var claims struct {
		U   string `json:"u"`
		JTI string `json:"jti"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(decodedBytes, &claims); err != nil || claims.U == "" || claims.JTI == "" {
		return false, "", ""
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Now().UnixMilli() > claims.Exp {
		delete(a.activeSessions, claims.JTI)
		a.savePersistedSessionsLocked()
		return false, "", ""
	}
	sess, ok := a.activeSessions[claims.JTI]
	if !ok || sess.Username != claims.U {
		return false, "", ""
	}
	return true, claims.U, claims.JTI
}

func (a *GoAuthManager) RevokeBearer(authHeader string) {
	ok, _, jti := a.VerifyBearer(authHeader)
	if !ok || jti == "" || jti == "static-api-token" {
		return
	}
	a.mu.Lock()
	delete(a.activeSessions, jti)
	a.savePersistedSessionsLocked()
	a.mu.Unlock()
}

func resolveGoClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if fwd := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); fwd != "" {
			first := strings.TrimSpace(strings.Split(fwd, ",")[0])
			if first != "" {
				return first
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

func isGoTrustProxyEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("TRUST_PROXY")))
	return v != "" && v != "false" && v != "0" && v != "off"
}

func buildGoCSPHeader(freeBsdHost bool) string {
	custom := sanitizeSingleLineGo(os.Getenv("FRAME_ANCESTORS"), 240)
	ancestors := custom
	if ancestors == "" {
		if freeBsdHost {
			ancestors = "'none'"
		} else {
			ancestors = "'self' https://aistudio.google.com https://*.google.com https://*.googleusercontent.com https://*.run.app"
		}
	}
	return strings.Join([]string{
		"default-src 'self'",
		"script-src 'self' 'unsafe-inline'",
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
		"font-src 'self' https://fonts.gstatic.com data:",
		"img-src 'self' data: blob:",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"frame-ancestors " + ancestors,
	}, "; ")
}

func wrapSecurityMiddleware(next http.Handler, auth *GoAuthManager, freeBsdHost bool) http.Handler {
	trustProxy := isGoTrustProxyEnabled()
	csp := buildGoCSPHeader(freeBsdHost)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", csp)

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)

			// Same-origin CSRF check for mutating requests with an Origin header
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
					u, err := url.Parse(origin)
					if err != nil || u.Host == "" {
						writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Invalid Origin header"})
						return
					}
					originHost := strings.ToLower(u.Host)
					hostHeader := strings.ToLower(strings.TrimSpace(r.Host))
					fwdHost := ""
					if trustProxy {
						fwdHost = strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]))
					}
					if originHost != hostHeader && (fwdHost == "" || originHost != fwdHost) {
						writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "Cross-origin state-changing request rejected"})
						return
					}
				}
			}

			// Mandatory authentication on all control-plane endpoints except health & auth bootstrap
			isPublic := r.URL.Path == "/api/health" ||
				r.URL.Path == "/api/auth/status" ||
				r.URL.Path == "/api/auth/setup" ||
				r.URL.Path == "/api/auth/login" ||
				r.URL.Path == "/api/auth/logout"
			if !isPublic {
				if valid, _, _ := auth.VerifyBearer(r.Header.Get("Authorization")); !valid {
					writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "Authentication required"})
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}
