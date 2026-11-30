import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { DaemonDeckStore, PORTAINER_APP_CATALOG, TRANSPILER_PRESETS } from './src/server/store.ts';
import { runFreeBsdAiAssistant } from './src/server/ai.ts';
import {
  buildOpsScriptsBundle,
  listOpsScriptFiles,
  readOpsScriptFile,
} from './src/server/opsScripts.ts';
import {
  PanelAuthManager,
  buildCspHeader,
  isFreeBsdHostRuntime,
  parseTrustProxyConfig,
  resolveClientKey,
  sanitizeFilename,
  sanitizeSingleLine,
} from './src/server/security.ts';
import { searchDockerHubImages } from './src/server/orchestratorEngine.ts';

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;
  const freeBsdHost = isFreeBsdHostRuntime();
  const bindHost =
    (process.env.BIND_HOST || process.env.HOST || '').trim() ||
    (freeBsdHost ? '127.0.0.1' : '0.0.0.0');
  const trustProxyCfg = parseTrustProxyConfig(process.env.TRUST_PROXY);
  const trustProxyEnabled = trustProxyCfg !== false;
  if (trustProxyEnabled) {
    app.set('trust proxy', trustProxyCfg);
  }
  const cspHeader = buildCspHeader({ freeBsdHost });

  const store = new DaemonDeckStore();
  const auth = new PanelAuthManager(process.env.DATA_DIR);

  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  // Baseline HTTP security headers including Content-Security-Policy with frame-ancestors
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Content-Security-Policy', cspHeader);
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  });

  // Same-origin defense for state-changing API requests when Origin header is present
  app.use('/api', (req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
      next();
      return;
    }
    const origin = req.headers.origin;
    if (typeof origin === 'string' && origin.trim()) {
      try {
        const originHost = new URL(origin).host.toLowerCase();
        const forwardedHost =
          (trustProxyEnabled || !freeBsdHost) && typeof req.headers['x-forwarded-host'] === 'string'
            ? req.headers['x-forwarded-host'].split(',')[0].trim().toLowerCase()
            : '';
        const hostHeader = typeof req.headers.host === 'string' ? req.headers.host.trim().toLowerCase() : '';
        if (originHost !== forwardedHost && originHost !== hostHeader) {
          res.status(403).json({ ok: false, error: 'Cross-origin state-changing request rejected' });
          return;
        }
      } catch {
        res.status(403).json({ ok: false, error: 'Invalid Origin header' });
        return;
      }
    }
    next();
  });

  // ==================== PUBLIC HEALTH & AUTH ROUTES ====================

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, runtime: 'DaemonDeck-Express-FreeBSD', port: PORT });
  });

  app.get('/api/auth/status', (req, res) => {
    const verified = auth.verifyBearerToken(req.headers.authorization);
    res.json({
      ok: true,
      configured: auth.isConfigured(),
      envOverride: auth.isEnvOverrideActive(),
      setupTokenRequired: auth.isSetupTokenRequired(),
      authenticated: verified.valid,
      username: verified.valid ? verified.username : null,
    });
  });

  app.post('/api/auth/setup', async (req, res) => {
    const username = typeof req.body?.username === 'string' ? req.body.username : 'admin';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const setupToken = typeof req.body?.setupToken === 'string' ? req.body.setupToken : '';
    const clientKey = resolveClientKey(req, trustProxyEnabled);
    const result = await auth.setupFirstAdmin(username, password, clientKey, setupToken);
    if (!result.ok) {
      store.appendAuditEvent(
        'AUTH',
        `[WARN] auth.setup rejected (${result.status}) from ${sanitizeSingleLine(clientKey, 64)}: ${result.error}`
      );
      res.status(result.status).json({ ok: false, error: result.error });
      return;
    }
    store.appendAuditEvent(
      'AUTH',
      `[INFO] auth.setup claimed initial admin account "${result.username}" from ${sanitizeSingleLine(clientKey, 64)}`
    );
    res.status(201).json(result);
  });

  app.post('/api/auth/login', async (req, res) => {
    const username = typeof req.body?.username === 'string' ? req.body.username : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const clientKey = resolveClientKey(req, trustProxyEnabled);
    const result = await auth.login(username, password, clientKey);
    if (!result.ok) {
      store.appendAuditEvent(
        'AUTH',
        `[WARN] auth.login failed (${result.status}) for "${sanitizeSingleLine(username || 'unknown', 64)}" from ${sanitizeSingleLine(clientKey, 64)}`
      );
      res.status(result.status).json({ ok: false, error: result.error });
      return;
    }
    store.appendAuditEvent(
      'AUTH',
      `[INFO] auth.login succeeded for "${result.username}" from ${sanitizeSingleLine(clientKey, 64)}`
    );
    res.json(result);
  });

  app.post('/api/auth/logout', (req, res) => {
    const verified = auth.verifyBearerToken(req.headers.authorization);
    auth.revokeBearerToken(req.headers.authorization);
    if (verified.valid) {
      store.appendAuditEvent('AUTH', `[INFO] auth.logout for "${verified.username}"`);
    }
    res.json({ ok: true });
  });

  // ==================== ADMIN AUTH GUARD FOR ALL CONTROL-PLANE APIS ====================
  app.use('/api', (req, res, next) => {
    const verified = auth.verifyBearerToken(req.headers.authorization);
    if (!verified.valid) {
      res.status(401).json({ ok: false, error: 'Authentication required' });
      return;
    }
    next();
  });

  // ==================== FULL PORTAINER-PARITY FREEBSD API ====================

  app.get('/api/state', (_req, res) => {
    res.json({
      state: store.getState(),
      presets: TRANSPILER_PRESETS,
      catalog: PORTAINER_APP_CATALOG,
    });
  });

  // Transpile Dockerfile, docker-compose.yml, or docker-file.yaml on the server
  app.post('/api/transpile', (req, res) => {
    const mode =
      req.body?.mode === 'dockerfile-yaml'
        ? 'dockerfile-yaml'
        : req.body?.mode === 'compose'
          ? 'compose'
          : 'dockerfile';
    const source = typeof req.body?.source === 'string' ? req.body.source : '';
    const stackName = typeof req.body?.stackName === 'string' ? req.body.stackName : undefined;
    const result = store.transpile(mode, source, stackName);
    res.json(result);
  });

  // Deploy Dockerfile, Compose YAML, or docker-file.yaml into live FreeBSD Jails + write disk artifacts
  app.post('/api/deploy', (req, res) => {
    const mode =
      req.body?.mode === 'dockerfile-yaml'
        ? 'dockerfile-yaml'
        : req.body?.mode === 'compose'
          ? 'compose'
          : 'dockerfile';
    const source = typeof req.body?.source === 'string' ? req.body.source : '';
    const stackName = typeof req.body?.stackName === 'string' ? req.body.stackName : undefined;
    const bindMode =
      req.body?.bindMode === 'local' || req.body?.bindMode === 'vnet' || req.body?.bindMode === 'all'
        ? req.body.bindMode
        : undefined;
    const bindAddress = typeof req.body?.bindAddress === 'string' ? req.body.bindAddress : undefined;
    const hostPort = Number.isFinite(Number(req.body?.hostPort)) && Number(req.body?.hostPort) > 0
      ? Number(req.body.hostPort)
      : undefined;
    const portAuthEnabled = Boolean(req.body?.portAuthEnabled);
    const portAuthUser = typeof req.body?.portAuthUser === 'string' ? req.body.portAuthUser : undefined;
    const portAuthPassword = typeof req.body?.portAuthPassword === 'string' ? req.body.portAuthPassword : undefined;

    const result = store.deployFromOci({
      mode,
      source,
      stackName,
      bindMode,
      bindAddress,
      hostPort,
      portAuthEnabled,
      portAuthUser,
      portAuthPassword,
    });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  // Containers / Jails CRUD & Portainer Bulk Actions
  app.get('/api/jails', (_req, res) => {
    res.json({ jails: store.getState().jails });
  });

  app.post('/api/jails', (req, res) => {
    const result = store.createCustomJail(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/jails/bulk', (req, res) => {
    const jids = Array.isArray(req.body?.jids)
      ? req.body.jids.map((n: unknown) => Number(n)).filter((n: number) => Number.isFinite(n))
      : [];
    const allowed = ['start', 'stop', 'restart', 'pause', 'resume', 'kill', 'remove'];
    const action = allowed.includes(req.body?.action) ? req.body.action : null;
    if (!action || jids.length === 0) {
      res.status(400).json({ ok: false, error: 'Select at least one jail and a valid bulk action.' });
      return;
    }
    const result = store.bulkJailAction(jids, action);
    res.json({ ...result, state: store.getState() });
  });

  app.get('/api/jails/:jid', (req, res) => {
    const jid = Number(req.params.jid);
    const jail = store.getState().jails.find((j) => j.jid === jid);
    if (!jail) {
      res.status(404).json({ ok: false, error: 'Jail not found' });
      return;
    }
    res.json({ ok: true, jail });
  });

  app.post('/api/jails/:jid/action', (req, res) => {
    const jid = Number(req.params.jid);
    const allowed = ['start', 'stop', 'restart', 'pause', 'resume', 'kill', 'recreate', 'remove'];
    const action = allowed.includes(req.body?.action) ? req.body.action : null;
    if (!action) {
      res.status(400).json({ ok: false, error: 'Invalid jail action' });
      return;
    }
    const result = store.performJailAction(jid, action);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/jails/:jid/duplicate', (req, res) => {
    const jid = Number(req.params.jid);
    const result = store.duplicateJail(jid);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/jails/:jid/snapshots', (req, res) => {
    const jid = Number(req.params.jid);
    const result = store.snapshotJail(jid);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/jails/:jid/snapshots/rollback', (req, res) => {
    const jid = Number(req.params.jid);
    const snapshotName = typeof req.body?.snapshotName === 'string' ? req.body.snapshotName : '';
    const result = store.rollbackJailSnapshot(jid, snapshotName);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/jails/:jid/exec', (req, res) => {
    const jid = Number(req.params.jid);
    const command = typeof req.body?.command === 'string' ? req.body.command : '';
    const result = store.execCommand(jid, command);
    res.json(result);
  });

  app.delete('/api/jails/:jid', (req, res) => {
    const jid = Number(req.params.jid);
    const result = store.performJailAction(jid, 'remove');
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // Stacks (Compose YAML CRUD & Export)
  app.get('/api/stacks', (_req, res) => {
    res.json({ stacks: store.getState().stacks });
  });

  app.put('/api/stacks/:id', (req, res) => {
    const rawYaml = typeof req.body?.rawYaml === 'string' ? req.body.rawYaml : '';
    const result = store.updateStack(req.params.id, rawYaml);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ...result, state: store.getState() });
  });

  app.post('/api/stacks/:id/action', (req, res) => {
    const allowed = ['start', 'stop', 'restart'];
    const action = allowed.includes(req.body?.action) ? req.body.action : null;
    if (!action) {
      res.status(400).json({ ok: false, error: 'Invalid stack action' });
      return;
    }
    const result = store.stackAction(req.params.id, action);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/stacks/:id', (req, res) => {
    const result = store.deleteStack(req.params.id);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.get('/api/stacks/:id/export', (req, res) => {
    const result = store.exportStackBundle(req.params.id);
    if (!result.ok || !result.content) {
      res.status(404).json(result);
      return;
    }
    const safeName = sanitizeFilename(result.filename || 'stack-freebsd-bundle.sh', 'stack-freebsd-bundle.sh');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
    res.send(result.content);
  });

  // App Catalog (One-click Portainer App Templates)
  app.post('/api/catalog/:id/deploy', (req, res) => {
    const item = PORTAINER_APP_CATALOG.find((c) => c.id === req.params.id);
    if (!item) {
      res.status(404).json({ ok: false, error: 'Catalog template not found' });
      return;
    }
    const customName =
      typeof req.body?.stackName === 'string' && req.body.stackName.trim()
        ? req.body.stackName.trim()
        : item.defaultStackName;
    const result = store.deployFromOci({
      mode: item.mode,
      source: item.source,
      stackName: customName,
      sourceType: 'catalog',
    });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  // Networks (VNET Bridges)
  app.post('/api/networks', (req, res) => {
    const result = store.createNetwork(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/networks/:id/attach', (req, res) => {
    const jid = Number(req.body?.jid);
    const result = store.attachJailToNetwork(req.params.id, jid);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/networks/:id/detach', (req, res) => {
    const jid = Number(req.body?.jid);
    const result = store.detachJailFromNetwork(req.params.id, jid);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/networks/:id', (req, res) => {
    const result = store.deleteNetwork(req.params.id);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // Volumes (ZFS Datasets)
  app.post('/api/volumes', (req, res) => {
    const result = store.createVolume(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/volumes/snapshot', (req, res) => {
    const datasetName = typeof req.body?.datasetName === 'string' ? req.body.datasetName : '';
    const result = store.snapshotVolume(datasetName);
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.delete('/api/volumes', (req, res) => {
    const datasetName = typeof req.body?.datasetName === 'string' ? req.body.datasetName : '';
    const result = store.deleteVolume(datasetName);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // Templates / Images
  app.post('/api/templates/pull', (req, res) => {
    const result = store.pullTemplate(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.delete('/api/templates/:id', (req, res) => {
    store.deleteTemplate(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  // PF Firewall Rules
  app.post('/api/pf', (req, res) => {
    const result = store.addPfRule({
      action: req.body?.action || 'block',
      direction: req.body?.action === 'rdr pass' ? 'rdr' : req.body?.direction || 'in',
      iface: req.body?.iface || 'igb0',
      proto: req.body?.proto || 'tcp',
      src: req.body?.src || 'any',
      dst: req.body?.dst || 'any',
      port: req.body?.port || '*',
      comment: req.body?.comment || '',
      enabled: true,
    });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.put('/api/pf/:id', (req, res) => {
    const result = store.updatePfRule(req.params.id, {
      order: req.body?.order !== undefined ? Number(req.body.order) : undefined,
      action: req.body?.action,
      direction: req.body?.direction,
      iface: req.body?.iface,
      proto: req.body?.proto,
      src: req.body?.src,
      dst: req.body?.dst,
      port: req.body?.port,
      comment: req.body?.comment,
      enabled: typeof req.body?.enabled === 'boolean' ? req.body.enabled : undefined,
    });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ...result, state: store.getState() });
  });

  app.patch('/api/pf/:id/toggle', (req, res) => {
    store.togglePfRule(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/pf/:id', (req, res) => {
    store.deletePfRule(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  // Nginx Proxy Manager — Domains
  app.post('/api/domains', (req, res) => {
    const result = store.addDomain(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.put('/api/domains/:id', (req, res) => {
    const result = store.updateDomain(req.params.id, req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ...result, state: store.getState() });
  });

  app.patch('/api/domains/:id/toggle', (req, res) => {
    store.toggleDomain(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/domains/:id', (req, res) => {
    store.deleteDomain(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  // Daemons
  app.post('/api/daemons/:id/action', (req, res) => {
    const action = typeof req.body?.action === 'string' ? req.body.action : 'reload';
    const result = store.daemonAction(req.params.id, action);
    res.json({ ...result, state: store.getState() });
  });

  app.post('/api/daemons/check-all', (_req, res) => {
    const result = store.checkAllDaemons();
    res.json({ ...result, state: store.getState() });
  });

  // Environments (Portainer Endpoints)
  app.post('/api/environments', (req, res) => {
    const result = store.addEnvironment(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/environments/:id/select', (req, res) => {
    const result = store.selectEnvironment(req.params.id);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/environments/:id', (req, res) => {
    const result = store.deleteEnvironment(req.params.id);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // Artifacts on disk + Host Export
  app.get('/api/artifacts/file', (req, res) => {
    const rel = typeof req.query.path === 'string' ? req.query.path : '';
    try {
      const file = store.readArtifact(rel);
      res.json({ ok: true, ...file });
    } catch (err) {
      res.status(400).json({ ok: false, error: err instanceof Error ? err.message : 'Invalid file path' });
    }
  });

  app.get('/api/export/host-bundle', (_req, res) => {
    const script = store.buildMasterBootstrapScript();
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="daemondeck-freebsd-host-bundle.sh"');
    res.send(script);
  });

  // Host Terminal, Sessions, Users, Settings
  app.post('/api/terminal/exec', (req, res) => {
    const command = typeof req.body?.command === 'string' ? req.body.command : '';
    res.json(store.execCommand(null, command));
  });

  app.delete('/api/sessions/:id', (req, res) => {
    store.killSession(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/users/policy', (req, res) => {
    const summary = typeof req.body?.summary === 'string' ? req.body.summary : 'Policy updated';
    store.runUserPolicy(summary);
    res.json({ ok: true, state: store.getState() });
  });

  app.put('/api/settings', (req, res) => {
    const result = store.updateSettings(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ...result, state: store.getState() });
  });

  // Web/Proxy Engine & FreeBSD Services + Custom GitHub/URL Installs
  app.put('/api/settings/proxy-engine', (req, res) => {
    const engine = typeof req.body?.engine === 'string' ? req.body.engine : '';
    const result = store.setActiveProxyEngine(engine);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ...result, state: store.getState() });
  });

  app.post('/api/settings/services/:id/action', (req, res) => {
    const action = req.body?.action === 'remove' ? 'remove' : 'install';
    const result = store.toggleBsdService(req.params.id, action);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ...result, state: store.getState() });
  });

  app.post('/api/settings/custom-installs', (req, res) => {
    const result = store.addCustomInstall(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.delete('/api/settings/custom-installs/:id', (req, res) => {
    store.deleteCustomInstall(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  // Multi-Model AI Endpoints & Area Routing
  app.post('/api/settings/ai/endpoints', (req, res) => {
    const result = store.upsertAiEndpoint(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.delete('/api/settings/ai/endpoints/:id', (req, res) => {
    const result = store.deleteAiEndpoint(req.params.id);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.put('/api/settings/ai/routing', (req, res) => {
    const result = store.updateAiRouting(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // Admin Email, Alert Matrix & Telegram
  app.put('/api/settings/alerts', (req, res) => {
    const result = store.updateAlertsSettings(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/settings/alerts/test', (req, res) => {
    const ch = req.body?.channel === 'email' || req.body?.channel === 'telegram' ? req.body.channel : 'both';
    const result = store.triggerTestAlert(ch);
    res.json({ ...result, state: store.getState() });
  });

  // Log Rotation (newsyslog.conf)
  app.put('/api/settings/logs', (req, res) => {
    const result = store.updateLogRotation(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // Scoped Users & Basic Policy Rules
  app.post('/api/settings/users', (req, res) => {
    const result = store.addScopedUser(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.patch('/api/settings/users/:id/toggle', (req, res) => {
    store.toggleScopedUser(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/settings/users/:id', (req, res) => {
    store.deleteScopedUser(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.put('/api/settings/policies', (req, res) => {
    const result = store.updatePolicyRules(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // FreeBSD pkg(8) & Alpine apk Repositories
  app.post('/api/settings/repos', (req, res) => {
    const result = store.addPkgRepo(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.patch('/api/settings/repos/:id/toggle', (req, res) => {
    store.togglePkgRepo(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/settings/repos/:id', (req, res) => {
    const result = store.deletePkgRepo(req.params.id);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  // Backups, Rotation, Deletion & Remote Upload (Google Drive / S3 / SFTP)
  app.put('/api/settings/backups', (req, res) => {
    const result = store.updateBackupSettings(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/settings/backups/remotes', (req, res) => {
    const result = store.addBackupRemote(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.patch('/api/settings/backups/remotes/:id/toggle', (req, res) => {
    store.toggleBackupRemote(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/settings/backups/remotes/:id', (req, res) => {
    store.deleteBackupRemote(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/settings/backups/run', (_req, res) => {
    const result = store.runBackupNow();
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/settings/backups/prune', (_req, res) => {
    const result = store.pruneBackupsNow();
    res.json({ ...result, state: store.getState() });
  });

  app.post('/api/settings/backups/upload-pending', (_req, res) => {
    const result = store.uploadPendingBackups();
    res.json({ ...result, state: store.getState() });
  });

  app.delete('/api/settings/backups/history/:id', (req, res) => {
    store.deleteBackupRecord(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  // Let's Encrypt / ACME Multi-Engine SSL (Direct HTTP-01 & Behind-Cloud DNS-01)
  app.put('/api/settings/ssl', (req, res) => {
    const result = store.updateSslSettings(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/settings/ssl/certificates', (req, res) => {
    const result = store.issueSslCertificate(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.post('/api/settings/ssl/certificates/:id/renew', (req, res) => {
    const result = store.renewSslCertificate(req.params.id);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.patch('/api/settings/ssl/certificates/:id/auto-renew', (req, res) => {
    const result = store.toggleSslAutoRenew(req.params.id);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/settings/ssl/certificates/:id', (req, res) => {
    store.deleteSslCertificate(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.get('/api/settings/ssl/preview', (req, res) => {
    const engine = typeof req.query.engine === 'string' ? req.query.engine : undefined;
    const preview = store.getSslEnginePreview(engine);
    res.json({ ok: true, ...preview });
  });

  // Direct Docker Hub Search & 1-Click Deploy to FreeBSD VNET Jail
  app.get('/api/docker/search', async (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    const result = await searchDockerHubImages(q, store.getState().settings.docker);
    res.json({ ok: true, query: q, ...result });
  });

  app.post('/api/docker/deploy', (req, res) => {
    const result = store.deployDockerImage(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  // Docker Token, Custom Registries & Pull Proxy Settings
  app.put('/api/settings/docker', (req, res) => {
    const result = store.updateDockerSettings(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/settings/docker/registries', (req, res) => {
    const result = store.addDockerRegistry(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.patch('/api/settings/docker/registries/:id/toggle', (req, res) => {
    store.toggleDockerRegistry(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/settings/docker/registries/:id', (req, res) => {
    const result = store.deleteDockerRegistry(req.params.id);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.get('/api/settings/docker/preview', (_req, res) => {
    res.json({ ok: true, ...store.getDockerConfigPreview() });
  });

  // Minimal K8s Autoscaling, Resource Limits & Health Check Watchdog
  app.put('/api/settings/autoscale', (req, res) => {
    const result = store.updateOrchestrationGlobal(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/settings/autoscale/policies', (req, res) => {
    const result = store.saveOrchestrationPolicy(req.body || {});
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.status(201).json({ ...result, state: store.getState() });
  });

  app.patch('/api/settings/autoscale/policies/:id/toggle', (req, res) => {
    store.toggleOrchestrationPolicy(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.delete('/api/settings/autoscale/policies/:id', (req, res) => {
    store.deleteOrchestrationPolicy(req.params.id);
    res.json({ ok: true, state: store.getState() });
  });

  app.post('/api/settings/autoscale/policies/:id/probe', (req, res) => {
    const allowedScenarios = [
      'healthy-200',
      'http-500',
      'http-503',
      'timeout',
      'overload-cpu',
      'overload-ram',
      'overload-hdd',
    ] as const;
    const scenario = allowedScenarios.includes(req.body?.scenario)
      ? req.body.scenario
      : 'http-500';
    const result = store.runOrchestrationProbe(req.params.id, scenario);
    if (!result.ok) {
      res.status(404).json(result);
      return;
    }
    res.json({ ...result, state: store.getState() });
  });

  app.get('/api/settings/autoscale/preview', (_req, res) => {
    res.json({ ok: true, ...store.getWatchdogScriptPreview() });
  });

  // ==================== AI FREEBSD SRE ASSISTANT ====================
  app.post('/api/ai/chat', async (req, res) => {
    const messages = Array.isArray(req.body?.messages) ? req.body.messages : [];
    const currentSource = typeof req.body?.currentSource === 'string' ? req.body.currentSource : undefined;
    const transpilerMode =
      req.body?.transpilerMode === 'dockerfile-yaml'
        ? 'dockerfile-yaml'
        : req.body?.transpilerMode === 'compose'
          ? 'compose'
          : 'dockerfile';
    const rawArea = req.body?.area;
    const area =
      rawArea === 'thinking' || rawArea === 'working' || rawArea === 'audit' || rawArea === 'triage'
        ? rawArea
        : 'thinking';
    const endpointId = typeof req.body?.endpointId === 'string' ? req.body.endpointId : undefined;
    const rawSummary = req.body?.transpileSummary;
    const transpileSummary =
      rawSummary && typeof rawSummary === 'object'
        ? {
            ok: Boolean(rawSummary.ok),
            errors: Array.isArray(rawSummary.errors) ? rawSummary.errors.map(String).slice(0, 10) : [],
            warnings: Array.isArray(rawSummary.warnings) ? rawSummary.warnings.map(String).slice(0, 10) : [],
            services: Number(rawSummary.services) || 0,
            networks: Array.isArray(rawSummary.networks) ? rawSummary.networks.map(String).slice(0, 12) : [],
          }
        : undefined;

    const result = await runFreeBsdAiAssistant(store.getState(), {
      messages,
      currentSource,
      transpilerMode,
      transpileSummary,
      area,
      endpointId,
    });
    if (!result.ok) {
      res.status(502).json(result);
      return;
    }
    res.json(result);
  });

  // ==================== GOLANG BACKEND SOURCE EXPLORER ====================
  const goBackendDir = path.resolve(import.meta.dirname, 'backend-go');

  const listGoFiles = (): { relativePath: string; sizeBytes: number }[] => {
    const results: { relativePath: string; sizeBytes: number }[] = [];
    const walk = (dir: string) => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else {
          const stat = fs.statSync(full);
          results.push({
            relativePath: path.relative(goBackendDir, full).replace(/\\/g, '/'),
            sizeBytes: stat.size,
          });
        }
      }
    };
    walk(goBackendDir);
    return results.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  };

  app.get('/api/go-backend/files', (_req, res) => {
    res.json({ ok: true, files: listGoFiles() });
  });

  app.get('/api/go-backend/file', (req, res) => {
    const rel = typeof req.query.path === 'string' ? req.query.path.replace(/^\/+/, '') : '';
    if (!rel || rel.includes('\0')) {
      res.status(400).json({ ok: false, error: 'Invalid Go backend file path' });
      return;
    }
    const resolved = path.resolve(goBackendDir, rel);
    if (!resolved.startsWith(goBackendDir + path.sep) || !fs.existsSync(resolved)) {
      res.status(400).json({ ok: false, error: 'Invalid Go backend file path' });
      return;
    }
    const realRoot = fs.realpathSync(goBackendDir);
    const realTarget = fs.realpathSync(resolved);
    if (!realTarget.startsWith(realRoot + path.sep) || !fs.statSync(realTarget).isFile()) {
      res.status(400).json({ ok: false, error: 'Invalid Go backend file path' });
      return;
    }
    res.json({ ok: true, relativePath: rel, content: fs.readFileSync(realTarget, 'utf-8') });
  });

  app.get('/api/go-backend/bundle', (_req, res) => {
    const files = listGoFiles();
    const lines = [
      '#!/bin/sh',
      '# DaemonDeck Native Go FreeBSD Backend Extractor',
      '# Usage: sh daemondeck-go-backend.sh && cd backend-go && make freebsd-amd64',
      'set -eu',
      'mkdir -p backend-go/rc.d',
      '',
    ];
    for (const f of files) {
      const content = fs.readFileSync(path.join(goBackendDir, f.relativePath), 'utf-8');
      const marker = 'EOF_DAEMONDECK_' + f.relativePath.replace(/[^a-zA-Z0-9]/g, '_').toUpperCase();
      lines.push(`cat <<'${marker}' > backend-go/${f.relativePath}`);
      lines.push(content.replace(/\n$/, ''));
      lines.push(marker, '');
    }
    lines.push('echo "Extracted backend-go/. Build for FreeBSD: cd backend-go && make freebsd-amd64"');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="daemondeck-go-backend.sh"');
    res.send(lines.join('\n') + '\n');
  });

  // ==================== FREEBSD SERVER OPS SCRIPTS & AGENT.md ====================
  const projectRootDir = path.resolve(import.meta.dirname);

  app.get('/api/scripts/files', (_req, res) => {
    res.json({ ok: true, files: listOpsScriptFiles(projectRootDir) });
  });

  app.get('/api/scripts/file', (req, res) => {
    const rel = typeof req.query.path === 'string' ? req.query.path : '';
    try {
      const file = readOpsScriptFile(projectRootDir, rel);
      res.json({ ok: true, ...file });
    } catch (err) {
      res.status(400).json({ ok: false, error: err instanceof Error ? err.message : 'Invalid script path' });
    }
  });

  app.get('/api/scripts/bundle', (_req, res) => {
    const bundle = buildOpsScriptsBundle(projectRootDir);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="daemondeck-freebsd-ops-scripts.sh"');
    res.send(bundle);
  });

  app.get('/api/agent-doc', (_req, res) => {
    try {
      const doc = readOpsScriptFile(projectRootDir, 'AGENT.md');
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="AGENT.md"');
      res.send(doc.content);
    } catch (err) {
      res.status(404).json({ ok: false, error: err instanceof Error ? err.message : 'AGENT.md not found' });
    }
  });

  app.get('/api/ssl-guide', (_req, res) => {
    try {
      const doc = readOpsScriptFile(projectRootDir, 'docs/SSL_PROXY_GUIDE.md');
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="SSL_PROXY_GUIDE.md"');
      res.send(doc.content);
    } catch (err) {
      res.status(404).json({ ok: false, error: err instanceof Error ? err.message : 'SSL_PROXY_GUIDE.md not found' });
    }
  });

  // ==================== FRONTEND SERVING (VANILLA VITE / DIST) ====================
  if (process.env.NODE_ENV !== 'production') {
    // Serve a WebSocket-free @vite/client shim so Vite CSS injection works without
    // spawning broken HMR WebSocket connections behind reverse proxies.
    app.get('/@vite/client', (_req, res) => {
      res.type('application/javascript').send(`
export function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    invalidate() {},
    on() {},
    off() {},
    send() {},
  };
}
export function updateStyle(id, content) {
  let style = document.querySelector('style[data-vite-dev-id="' + CSS.escape(id) + '"]');
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('data-vite-dev-id', id);
    document.head.appendChild(style);
  }
  style.textContent = content;
}
export function removeStyle(id) {
  const style = document.querySelector('style[data-vite-dev-id="' + CSS.escape(id) + '"]');
  if (style) style.remove();
}
export function injectQuery(url) { return url; }
export class ErrorOverlay {}
`);
    });

    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(import.meta.dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, bindHost, () => {
    console.log(`[DaemonDeck] Full-stack FreeBSD Control Plane listening on http://${bindHost}:${PORT}`);
  });
}

startServer();
