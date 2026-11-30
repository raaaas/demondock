import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

// ==================== STRICT INPUT VALIDATION & SANITIZATION ====================

export function isValidIpv4(ip: string): boolean {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

export function isValidCidr(cidr: string): boolean {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  if (!isValidIpv4(parts[0])) return false;
  if (!/^\d{1,2}$/.test(parts[1])) return false;
  const mask = Number(parts[1]);
  return mask >= 0 && mask <= 32;
}

export function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function isValidIfaceName(iface: string): boolean {
  const s = iface.trim();
  return s === '$ext_if' || /^[a-zA-Z][a-zA-Z0-9_.:-]{0,31}$/.test(s);
}

export function isValidZpoolName(zpool: string): boolean {
  return /^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/.test(zpool.trim());
}

export function isValidZfsDatasetName(ds: string): boolean {
  const s = ds.trim();
  return /^[a-zA-Z][a-zA-Z0-9_.-]{0,63}(\/[a-zA-Z0-9_.:-]+)*$/.test(s) && !s.includes('..');
}

export function isValidReleaseName(rel: string): boolean {
  return /^[a-zA-Z0-9._-]{2,64}$/.test(rel.trim());
}

export function isValidEnvKey(key: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(key);
}

export function isValidAuthUser(user: string): boolean {
  return /^[a-zA-Z0-9._-]{1,64}$/.test(user.trim());
}

export function isValidDomainName(domain: string): boolean {
  const d = domain.trim().toLowerCase();
  if (d.length < 3 || d.length > 253) return false;
  if (d.includes('..')) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d);
}

export function isValidPfAction(action: string): action is 'pass' | 'block' | 'rdr pass' | 'nat' {
  return action === 'pass' || action === 'block' || action === 'rdr pass' || action === 'nat';
}

export function isValidPfDirection(dir: string): dir is 'in' | 'out' | 'rdr' | 'nat' {
  return dir === 'in' || dir === 'out' || dir === 'rdr' || dir === 'nat';
}

export function isValidPfProto(proto: string): proto is 'tcp' | 'udp' | 'icmp' | 'all' | 'any' {
  return proto === 'tcp' || proto === 'udp' || proto === 'icmp' || proto === 'all' || proto === 'any';
}

export function isValidPfAddr(addr: string): boolean {
  const s = addr.trim();
  if (!s) return false;
  if (s === 'any' || s === '$ext_if' || s === '($ext_if)') return true;
  const body = s.startsWith('!') ? s.slice(1).trim() : s;
  return isValidIpv4(body) || isValidCidr(body);
}

export function isValidPfPort(port: string): boolean {
  const s = port.trim();
  if (s === '*') return true;
  if (/^\d{1,5}$/.test(s)) return isValidPort(Number(s));
  const rdrMatch = s.match(/^(\d{1,5})\s*->\s*(\d{1,5})$/);
  if (rdrMatch) return isValidPort(Number(rdrMatch[1])) && isValidPort(Number(rdrMatch[2]));
  const rangeMatch = s.match(/^(\d{1,5}):(\d{1,5})$/);
  if (rangeMatch) {
    const a = Number(rangeMatch[1]);
    const b = Number(rangeMatch[2]);
    return isValidPort(a) && isValidPort(b) && a <= b;
  }
  return false;
}

/**
 * Strips CR/LF, NUL, ANSI terminal escape sequences, and C0/C1 control chars
 * to defeat log forging, PF/Nginx newline injection, and terminal escape injection.
 */
export function sanitizeSingleLine(input: unknown, maxLen = 240): string {
  const s = String(input ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ')
    .trim();
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

export function sanitizeFilename(input: string, fallback = 'download.txt'): string {
  const clean = (input || '')
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/\.{2,}/g, '_')
    .replace(/^[._-]+/, '')
    .slice(0, 100);
  return clean || fallback;
}

/**
 * Escapes a value for safe interpolation inside a double-quoted POSIX sh string ("...").
 * Strips CR/LF/NUL so shell lines can never be broken.
 */
export function shellDoubleQuoteEscape(val: unknown): string {
  return String(val ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\r\n\x00]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\$/g, '\\$')
    .replace(/`/g, '\\`');
}

/**
 * Wraps a string safely in POSIX single quotes ('...'), escaping embedded single quotes.
 */
export function shellSingleQuote(val: unknown): string {
  // eslint-disable-next-line no-control-regex
  const clean = String(val ?? '').replace(/[\r\n\x00]/g, ' ');
  return `'${clean.replace(/'/g, `'\\''`)}'`;
}

/**
 * Strips dangerous prototype-pollution keys recursively from parsed YAML/JSON objects.
 */
export function stripPrototypeKeys<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => stripPrototypeKeys(item)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = Object.create(null);
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      out[k] = stripPrototypeKeys(v);
    }
    return out as T;
  }
  return value;
}

/**
 * Atomic file write (write temp file with restricted mode, then rename).
 */
export function atomicWriteFileSync(targetPath: string, content: string, mode = 0o600): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${targetPath}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf-8', mode });
  fs.renameSync(tmpPath, targetPath);
}

// ==================== SERVER-SIDE ADMIN AUTHENTICATION ====================

interface StoredAdminCredential {
  username: string;
  salt: string;
  hash: string;
  claimedAt: string;
}

interface ActiveSession {
  username: string;
  expiresAt: number;
}

interface RateLimitBucket {
  failures: number;
  resetAt: number;
}

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const RATE_LIMIT_MAX_FAILURES = 8;
const MAX_RATE_LIMIT_BUCKETS = 4096;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 } as const;

export function hashPasswordScryptAsync(password: string, saltHex: string): Promise<string> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, saltHex, 64, SCRYPT_PARAMS, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(derivedKey.toString('hex'));
    });
  });
}

export function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length) {
    // Compare against dummy buffer to keep timing uniform
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Resolves the client IP key for rate-limiting and audit logging.
 * NEVER trusts X-Forwarded-For unless trustProxy is explicitly enabled.
 */
export function resolveClientKey(
  req: { ip?: string; socket?: { remoteAddress?: string } },
  trustProxy: boolean
): string {
  if (trustProxy && typeof req.ip === 'string' && req.ip.trim()) {
    return req.ip.trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

export function parseTrustProxyConfig(raw?: string): false | number | string {
  const val = (raw || '').trim();
  if (!val || val === 'false' || val === '0' || val === 'off') return false;
  if (val === 'true') return 1;
  if (/^\d+$/.test(val)) return Math.max(1, Math.min(10, Number(val)));
  return val;
}

export function isFreeBsdHostRuntime(): boolean {
  return os.platform() === 'freebsd' || process.env.FREEBSD_LIVE_EXEC === 'true';
}

export function buildCspHeader(opts?: { freeBsdHost?: boolean; frameAncestorsEnv?: string }): string {
  const isFreeBsd = opts?.freeBsdHost ?? isFreeBsdHostRuntime();
  const customAncestors = sanitizeSingleLine(opts?.frameAncestorsEnv ?? process.env.FRAME_ANCESTORS ?? '', 240);
  const frameAncestors =
    customAncestors ||
    (isFreeBsd
      ? "'none'"
      : "'self' https://aistudio.google.com https://*.google.com https://*.googleusercontent.com https://*.run.app");

  return [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    `frame-ancestors ${frameAncestors}`,
  ].join('; ');
}

export class PanelAuthManager {
  private authFile: string;
  private sessionsFile: string;
  private persistSessions: boolean;
  private signingKey: Buffer;
  private claimedCred: StoredAdminCredential | null = null;
  private activeSessions = new Map<string, ActiveSession>();
  private rateLimits = new Map<string, RateLimitBucket>();

  constructor(dataDir?: string) {
    const resolvedDir = path.resolve(dataDir || process.env.DATA_DIR || './data');
    fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });
    this.authFile = path.join(resolvedDir, 'admin-auth.json');
    this.sessionsFile = path.join(resolvedDir, 'sessions.json');

    const envSecret = (process.env.DAEMONDECK_SESSION_SECRET || '').trim();
    this.persistSessions = Boolean(envSecret);
    this.signingKey = envSecret
      ? crypto.createHash('sha256').update(envSecret).digest()
      : crypto.randomBytes(32);

    this.loadClaimedCredential();
    if (this.persistSessions) {
      this.loadPersistedSessions();
    }
  }

  private loadClaimedCredential(): void {
    if (!fs.existsSync(this.authFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.authFile, 'utf-8')) as StoredAdminCredential;
      if (parsed && typeof parsed.username === 'string' && typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
        this.claimedCred = parsed;
      }
    } catch {
      this.claimedCred = null;
    }
  }

  private loadPersistedSessions(): void {
    if (!fs.existsSync(this.sessionsFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.sessionsFile, 'utf-8')) as Record<string, ActiveSession>;
      const now = Date.now();
      if (parsed && typeof parsed === 'object') {
        for (const [jti, sess] of Object.entries(parsed)) {
          if (sess && typeof sess.username === 'string' && typeof sess.expiresAt === 'number' && sess.expiresAt > now) {
            this.activeSessions.set(jti, { username: sess.username, expiresAt: sess.expiresAt });
          }
        }
      }
    } catch {
      // Ignore corrupt session store
    }
  }

  private savePersistedSessions(): void {
    if (!this.persistSessions) return;
    try {
      const out: Record<string, ActiveSession> = {};
      for (const [jti, sess] of this.activeSessions.entries()) {
        out[jti] = sess;
      }
      atomicWriteFileSync(this.sessionsFile, JSON.stringify(out, null, 2), 0o600);
    } catch {
      // Non-fatal
    }
  }

  private getEnvPassword(): string {
    return (process.env.DAEMONDECK_ADMIN_PASSWORD || '').trim();
  }

  private getEnvUsername(): string {
    const u = (process.env.DAEMONDECK_ADMIN_USER || 'admin').trim();
    return isValidAuthUser(u) ? u : 'admin';
  }

  private getEnvApiToken(): string {
    return (process.env.DAEMONDECK_API_TOKEN || '').trim();
  }

  private getEnvSetupToken(): string {
    return (process.env.DAEMONDECK_SETUP_TOKEN || '').trim();
  }

  public isConfigured(): boolean {
    return Boolean(this.getEnvPassword()) || this.claimedCred !== null;
  }

  public isEnvOverrideActive(): boolean {
    return Boolean(this.getEnvPassword());
  }

  public isSetupTokenRequired(): boolean {
    return !this.isConfigured() && Boolean(this.getEnvSetupToken());
  }

  public getRateLimitBucketCount(): number {
    return this.rateLimits.size;
  }

  public checkRateLimit(clientKey: string): { allowed: boolean; retryAfterSec?: number } {
    const now = Date.now();
    const bucket = this.rateLimits.get(clientKey);
    if (!bucket || now >= bucket.resetAt) {
      if (bucket) this.rateLimits.delete(clientKey);
      return { allowed: true };
    }
    if (bucket.failures >= RATE_LIMIT_MAX_FAILURES) {
      return { allowed: false, retryAfterSec: Math.ceil((bucket.resetAt - now) / 1000) };
    }
    return { allowed: true };
  }

  private pruneRateLimits(now: number): void {
    for (const [key, bucket] of this.rateLimits.entries()) {
      if (now >= bucket.resetAt) {
        this.rateLimits.delete(key);
      }
    }
    // Bound map size to prevent memory exhaustion under spoofed/distributed brute force
    while (this.rateLimits.size >= MAX_RATE_LIMIT_BUCKETS) {
      const oldestKey = this.rateLimits.keys().next().value;
      if (oldestKey === undefined) break;
      this.rateLimits.delete(oldestKey);
    }
  }

  private recordFailure(clientKey: string): void {
    const now = Date.now();
    const bucket = this.rateLimits.get(clientKey);
    if (!bucket || now >= bucket.resetAt) {
      if (this.rateLimits.size >= MAX_RATE_LIMIT_BUCKETS) {
        this.pruneRateLimits(now);
      }
      this.rateLimits.set(clientKey, { failures: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    } else {
      bucket.failures += 1;
    }
  }

  private clearFailures(clientKey: string): void {
    this.rateLimits.delete(clientKey);
  }

  /**
   * One-time first-run admin setup. Atomically locks itself once claimed,
   * refuses execution whenever DAEMONDECK_ADMIN_PASSWORD is configured,
   * and requires DAEMONDECK_SETUP_TOKEN when that env var is set.
   */
  public async setupFirstAdmin(
    usernameRaw: string,
    password: string,
    clientKey: string,
    setupToken?: string
  ): Promise<
    { ok: true; token: string; username: string; expiresAt: number } | { ok: false; status: number; error: string }
  > {
    const rl = this.checkRateLimit(clientKey);
    if (!rl.allowed) {
      return { ok: false, status: 429, error: `Too many attempts. Try again in ${rl.retryAfterSec}s.` };
    }
    if (this.isEnvOverrideActive()) {
      return {
        ok: false,
        status: 403,
        error: 'Admin password is already managed by DAEMONDECK_ADMIN_PASSWORD environment variable.',
      };
    }
    if (this.claimedCred !== null) {
      return { ok: false, status: 409, error: 'Admin account has already been claimed. Please sign in.' };
    }

    const requiredSetupToken = this.getEnvSetupToken();
    if (requiredSetupToken) {
      const supplied = typeof setupToken === 'string' ? setupToken.trim() : '';
      if (!supplied || !constantTimeEquals(supplied, requiredSetupToken)) {
        this.recordFailure(clientKey);
        return { ok: false, status: 403, error: 'Valid setup token is required to claim this control plane.' };
      }
    }

    const username = (usernameRaw || 'admin').trim();
    if (!isValidAuthUser(username)) {
      this.recordFailure(clientKey);
      return { ok: false, status: 400, error: 'Username must be 1–64 alphanumeric/._- characters.' };
    }
    if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
      this.recordFailure(clientKey);
      return { ok: false, status: 400, error: 'Password must be between 8 and 128 characters.' };
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hash = await hashPasswordScryptAsync(password, salt);
    // Re-check race condition after async key derivation
    if (this.claimedCred !== null) {
      return { ok: false, status: 409, error: 'Admin account has already been claimed. Please sign in.' };
    }

    const cred: StoredAdminCredential = {
      username,
      salt,
      hash,
      claimedAt: new Date().toISOString(),
    };
    atomicWriteFileSync(this.authFile, JSON.stringify(cred, null, 2), 0o600);
    this.claimedCred = cred;
    this.clearFailures(clientKey);
    const session = this.issueToken(username);
    return { ok: true, ...session };
  }

  public async login(
    usernameRaw: string,
    password: string,
    clientKey: string
  ): Promise<
    { ok: true; token: string; username: string; expiresAt: number } | { ok: false; status: number; error: string }
  > {
    const rl = this.checkRateLimit(clientKey);
    if (!rl.allowed) {
      return { ok: false, status: 429, error: `Too many failed sign-in attempts. Try again in ${rl.retryAfterSec}s.` };
    }
    if (!this.isConfigured()) {
      return { ok: false, status: 400, error: 'Initial admin password has not been set up yet.' };
    }
    if (typeof password !== 'string' || !password) {
      this.recordFailure(clientKey);
      return { ok: false, status: 401, error: 'Invalid credentials.' };
    }

    const envPass = this.getEnvPassword();
    if (envPass) {
      const expectedUser = this.getEnvUsername();
      const suppliedUser = (usernameRaw || expectedUser).trim();
      const userOk = constantTimeEquals(suppliedUser, expectedUser);
      const passOk = constantTimeEquals(password, envPass);
      if (!userOk || !passOk) {
        this.recordFailure(clientKey);
        return { ok: false, status: 401, error: 'Invalid credentials.' };
      }
      this.clearFailures(clientKey);
      const session = this.issueToken(expectedUser);
      return { ok: true, ...session };
    }

    // Fallback to claimed first-run async scrypt credential
    const cred = this.claimedCred!;
    const suppliedUser = (usernameRaw || cred.username).trim();
    const userOk = constantTimeEquals(suppliedUser, cred.username);
    const computedHash = await hashPasswordScryptAsync(password, cred.salt);
    const passOk = constantTimeEquals(computedHash, cred.hash);
    if (!userOk || !passOk) {
      this.recordFailure(clientKey);
      return { ok: false, status: 401, error: 'Invalid credentials.' };
    }

    this.clearFailures(clientKey);
    const session = this.issueToken(cred.username);
    return { ok: true, ...session };
  }

  private issueToken(username: string): { token: string; username: string; expiresAt: number } {
    const jti = crypto.randomBytes(24).toString('base64url');
    const expiresAt = Date.now() + SESSION_TTL_MS;
    const payload = Buffer.from(JSON.stringify({ u: username, jti, exp: expiresAt }), 'utf-8').toString('base64url');
    const sig = crypto.createHmac('sha256', this.signingKey).update(payload).digest('base64url');
    const token = `${payload}.${sig}`;
    this.activeSessions.set(jti, { username, expiresAt });
    this.pruneExpiredSessions();
    this.savePersistedSessions();
    return { token, username, expiresAt };
  }

  public verifyBearerToken(authHeader?: string): { valid: true; username: string; jti: string } | { valid: false } {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return { valid: false };
    const token = authHeader.slice(7).trim();
    if (!token) return { valid: false };

    // Allow static automation token when DAEMONDECK_API_TOKEN is configured
    const envApiToken = this.getEnvApiToken();
    if (envApiToken && constantTimeEquals(token, envApiToken)) {
      return { valid: true, username: this.getEnvUsername(), jti: 'static-api-token' };
    }

    const dotIdx = token.indexOf('.');
    if (dotIdx <= 0) return { valid: false };
    const payload = token.slice(0, dotIdx);
    const sig = token.slice(dotIdx + 1);
    const expectedSig = crypto.createHmac('sha256', this.signingKey).update(payload).digest('base64url');
    if (!constantTimeEquals(sig, expectedSig)) return { valid: false };

    try {
      const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8')) as {
        u?: string;
        jti?: string;
        exp?: number;
      };
      if (!decoded.u || !decoded.jti || typeof decoded.exp !== 'number') return { valid: false };
      if (Date.now() > decoded.exp) {
        this.activeSessions.delete(decoded.jti);
        this.savePersistedSessions();
        return { valid: false };
      }
      const sess = this.activeSessions.get(decoded.jti);
      if (!sess || sess.username !== decoded.u) return { valid: false };
      return { valid: true, username: decoded.u, jti: decoded.jti };
    } catch {
      return { valid: false };
    }
  }

  public revokeBearerToken(authHeader?: string): void {
    const verified = this.verifyBearerToken(authHeader);
    if (verified.valid && verified.jti !== 'static-api-token') {
      this.activeSessions.delete(verified.jti);
      this.savePersistedSessions();
    }
  }

  private pruneExpiredSessions(): void {
    const now = Date.now();
    let changed = false;
    for (const [jti, sess] of this.activeSessions.entries()) {
      if (now >= sess.expiresAt) {
        this.activeSessions.delete(jti);
        changed = true;
      }
    }
    if (changed) this.savePersistedSessions();
  }
}
