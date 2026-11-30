import type {
  BackendState,
  CatalogApp,
  DockerSearchResultItem,
  HostSettings,
  TranspileResult,
  TranspilerMode,
  TranspilerPreset,
} from '../types/freebsd';

export interface InitialPayload {
  state: BackendState;
  presets: TranspilerPreset[];
  catalog: CatalogApp[];
}

export interface ApiMutationResponse {
  ok: boolean;
  error?: string;
  errors?: string[];
  state?: BackendState;
  [key: string]: unknown;
}

export interface AuthStatusResponse {
  ok: boolean;
  configured: boolean;
  envOverride: boolean;
  setupTokenRequired?: boolean;
  authenticated: boolean;
  username: string | null;
}

export interface AuthSessionResponse {
  ok: boolean;
  token?: string;
  username?: string;
  expiresAt?: number;
  error?: string;
}

// Keep admin session token strictly in JS memory (never localStorage/sessionStorage)
let authToken: string | null = null;
let onUnauthorizedCb: (() => void) | null = null;

export function setAuthToken(token: string | null): void {
  authToken = token;
}

export function setOnUnauthorized(cb: () => void): void {
  onUnauthorizedCb = cb;
}

function buildAuthHeaders(extra?: HeadersInit): Record<string, string> {
  const headers: Record<string, string> = {};
  if (extra) {
    if (extra instanceof Headers) {
      extra.forEach((v, k) => {
        headers[k] = v;
      });
    } else if (Array.isArray(extra)) {
      for (const [k, v] of extra) headers[k] = v;
    } else {
      Object.assign(headers, extra);
    }
  }
  if (authToken) {
    headers['Authorization'] = `Bearer ${authToken}`;
  }
  return headers;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...buildAuthHeaders(init?.headers),
    },
  });
  const data = (await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }))) as T;
  if (!res.ok) {
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      authToken = null;
      onUnauthorizedCb?.();
    }
    const errObj = data as { error?: string; errors?: string[] };
    const msg =
      errObj?.error ||
      (Array.isArray(errObj?.errors) ? errObj.errors.join('; ') : '') ||
      `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data;
}

export const api = {
  getAuthStatus: () => requestJson<AuthStatusResponse>('/api/auth/status'),

  setupAdmin: (username: string, password: string, setupToken?: string) =>
    requestJson<AuthSessionResponse>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password, ...(setupToken ? { setupToken } : {}) }),
    }),

  loginAdmin: (username: string, password: string) =>
    requestJson<AuthSessionResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  logoutAdmin: () =>
    requestJson<{ ok: boolean }>('/api/auth/logout', {
      method: 'POST',
    }),

  downloadProtected: async (
    url: string,
    fallbackFilename: string
  ): Promise<{ filename: string; content: string }> => {
    const res = await fetch(url, {
      method: 'GET',
      headers: buildAuthHeaders(),
    });
    if (!res.ok) {
      if (res.status === 401) {
        authToken = null;
        onUnauthorizedCb?.();
      }
      const errData = (await res.json().catch(() => ({ error: `HTTP ${res.status}` }))) as {
        error?: string;
      };
      throw new Error(errData.error || `Download failed (${res.status})`);
    }
    const disp = res.headers.get('Content-Disposition') || '';
    const match = disp.match(/filename="([^"]+)"/i);
    const filename = match?.[1] || fallbackFilename;
    const content = await res.text();
    return { filename, content };
  },

  getState: () => requestJson<InitialPayload>('/api/state'),

  transpile: (mode: TranspilerMode, source: string, stackName?: string) =>
    requestJson<TranspileResult>('/api/transpile', {
      method: 'POST',
      body: JSON.stringify({ mode, source, stackName }),
    }),

  deploy: (
    mode: TranspilerMode,
    source: string,
    stackName?: string,
    opts?: {
      bindMode?: 'local' | 'vnet' | 'all';
      bindAddress?: string;
      hostPort?: number;
      portAuthEnabled?: boolean;
      portAuthUser?: string;
      portAuthPassword?: string;
    }
  ) =>
    requestJson<ApiMutationResponse>('/api/deploy', {
      method: 'POST',
      body: JSON.stringify({ mode, source, stackName, ...(opts || {}) }),
    }),

  createJail: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/jails', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  jailAction: (
    jid: number,
    action: 'start' | 'stop' | 'restart' | 'pause' | 'resume' | 'kill' | 'recreate' | 'remove'
  ) =>
    requestJson<ApiMutationResponse>(`/api/jails/${jid}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    }),

  bulkJailAction: (
    jids: number[],
    action: 'start' | 'stop' | 'restart' | 'pause' | 'resume' | 'kill' | 'remove'
  ) =>
    requestJson<ApiMutationResponse>('/api/jails/bulk', {
      method: 'POST',
      body: JSON.stringify({ jids, action }),
    }),

  duplicateJail: (jid: number) =>
    requestJson<ApiMutationResponse>(`/api/jails/${jid}/duplicate`, {
      method: 'POST',
    }),

  snapshotJail: (jid: number) =>
    requestJson<ApiMutationResponse>(`/api/jails/${jid}/snapshots`, {
      method: 'POST',
    }),

  rollbackSnapshot: (jid: number, snapshotName: string) =>
    requestJson<ApiMutationResponse>(`/api/jails/${jid}/snapshots/rollback`, {
      method: 'POST',
      body: JSON.stringify({ snapshotName }),
    }),

  execJail: (jid: number, command: string) =>
    requestJson<{ output: string; clear?: boolean }>(`/api/jails/${jid}/exec`, {
      method: 'POST',
      body: JSON.stringify({ command }),
    }),

  execHost: (command: string) =>
    requestJson<{ output: string; clear?: boolean }>('/api/terminal/exec', {
      method: 'POST',
      body: JSON.stringify({ command }),
    }),

  updateStack: (id: string, rawYaml: string) =>
    requestJson<ApiMutationResponse>(`/api/stacks/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify({ rawYaml }),
    }),

  stackAction: (id: string, action: 'start' | 'stop' | 'restart') =>
    requestJson<ApiMutationResponse>(`/api/stacks/${encodeURIComponent(id)}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    }),

  deleteStack: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/stacks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  deployCatalog: (id: string, stackName?: string) =>
    requestJson<ApiMutationResponse>(`/api/catalog/${encodeURIComponent(id)}/deploy`, {
      method: 'POST',
      body: JSON.stringify({ stackName }),
    }),

  createNetwork: (payload: { name: string; subnet: string; internalOnly: boolean; mtu?: number }) =>
    requestJson<ApiMutationResponse>('/api/networks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  attachNetwork: (bridgeId: string, jid: number) =>
    requestJson<ApiMutationResponse>(`/api/networks/${encodeURIComponent(bridgeId)}/attach`, {
      method: 'POST',
      body: JSON.stringify({ jid }),
    }),

  detachNetwork: (bridgeId: string, jid: number) =>
    requestJson<ApiMutationResponse>(`/api/networks/${encodeURIComponent(bridgeId)}/detach`, {
      method: 'POST',
      body: JSON.stringify({ jid }),
    }),

  deleteNetwork: (bridgeId: string) =>
    requestJson<ApiMutationResponse>(`/api/networks/${encodeURIComponent(bridgeId)}`, {
      method: 'DELETE',
    }),

  createVolume: (payload: {
    name: string;
    compression: 'lz4' | 'zstd' | 'off';
    recordsize: string;
    quotaGb: number;
  }) =>
    requestJson<ApiMutationResponse>('/api/volumes', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  snapshotVolume: (datasetName: string) =>
    requestJson<ApiMutationResponse>('/api/volumes/snapshot', {
      method: 'POST',
      body: JSON.stringify({ datasetName }),
    }),

  deleteVolume: (datasetName: string) =>
    requestJson<ApiMutationResponse>('/api/volumes', {
      method: 'DELETE',
      body: JSON.stringify({ datasetName }),
    }),

  pullTemplate: (payload: {
    name: string;
    release: string;
    kind: 'freebsd-release' | 'linuxulator-abi' | 'oci-dockerfile';
    sourceDockerfile?: string;
  }) =>
    requestJson<ApiMutationResponse>('/api/templates/pull', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteTemplate: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/templates/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  addPfRule: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/pf', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updatePfRule: (id: string, payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>(`/api/pf/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  togglePfRule: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/pf/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deletePfRule: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/pf/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  addDomain: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/domains', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateDomain: (id: string, payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>(`/api/domains/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  toggleDomain: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/domains/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deleteDomain: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/domains/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  daemonAction: (id: string, action: string) =>
    requestJson<ApiMutationResponse>(`/api/daemons/${encodeURIComponent(id)}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    }),

  checkAllDaemons: () =>
    requestJson<ApiMutationResponse>('/api/daemons/check-all', {
      method: 'POST',
    }),

  addEnvironment: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/environments', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  selectEnvironment: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/environments/${encodeURIComponent(id)}/select`, {
      method: 'POST',
    }),

  deleteEnvironment: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/environments/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  readArtifact: (relativePath: string) =>
    requestJson<{ ok: boolean; relativePath: string; content: string }>(
      `/api/artifacts/file?path=${encodeURIComponent(relativePath)}`
    ),

  killSession: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/sessions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  runUserPolicy: (summary: string) =>
    requestJson<ApiMutationResponse>('/api/users/policy', {
      method: 'POST',
      body: JSON.stringify({ summary }),
    }),

  updateSettings: (payload: Partial<HostSettings>) =>
    requestJson<ApiMutationResponse>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  setProxyEngine: (engine: string) =>
    requestJson<ApiMutationResponse>('/api/settings/proxy-engine', {
      method: 'PUT',
      body: JSON.stringify({ engine }),
    }),

  serviceAction: (id: string, action: 'install' | 'remove') =>
    requestJson<ApiMutationResponse>(`/api/settings/services/${encodeURIComponent(id)}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    }),

  addCustomInstall: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/custom-installs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteCustomInstall: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/custom-installs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  saveAiEndpoint: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/ai/endpoints', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteAiEndpoint: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/ai/endpoints/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  updateAiRouting: (payload: Record<string, string>) =>
    requestJson<ApiMutationResponse>('/api/settings/ai/routing', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  updateAlerts: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/alerts', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  testAlert: (channel: 'email' | 'telegram' | 'both') =>
    requestJson<ApiMutationResponse>('/api/settings/alerts/test', {
      method: 'POST',
      body: JSON.stringify({ channel }),
    }),

  updateLogRotation: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/logs', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  addScopedUser: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  toggleScopedUser: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/users/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deleteScopedUser: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  updatePolicies: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/policies', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  addPkgRepo: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/repos', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  togglePkgRepo: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/repos/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deletePkgRepo: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/repos/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  updateBackups: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/backups', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  addBackupRemote: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/backups/remotes', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  toggleBackupRemote: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/backups/remotes/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deleteBackupRemote: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/backups/remotes/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  runBackupNow: () =>
    requestJson<ApiMutationResponse>('/api/settings/backups/run', {
      method: 'POST',
    }),

  pruneBackupsNow: () =>
    requestJson<ApiMutationResponse>('/api/settings/backups/prune', {
      method: 'POST',
    }),

  uploadPendingBackups: () =>
    requestJson<ApiMutationResponse>('/api/settings/backups/upload-pending', {
      method: 'POST',
    }),

  deleteBackupRecord: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/backups/history/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  updateSslSettings: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/ssl', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  issueSslCertificate: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/ssl/certificates', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  renewSslCertificate: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/ssl/certificates/${encodeURIComponent(id)}/renew`, {
      method: 'POST',
    }),

  toggleSslAutoRenew: (id: string) =>
    requestJson<ApiMutationResponse>(
      `/api/settings/ssl/certificates/${encodeURIComponent(id)}/auto-renew`,
      { method: 'PATCH' }
    ),

  deleteSslCertificate: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/ssl/certificates/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getSslPreview: (engine?: string) =>
    requestJson<{ ok: boolean; engine: string; config: string; acmeScript: string }>(
      `/api/settings/ssl/preview${engine ? `?engine=${encodeURIComponent(engine)}` : ''}`
    ),

  searchDockerHub: (q: string) =>
    requestJson<{
      ok: boolean;
      query: string;
      source: 'docker-hub-live' | 'cached-catalog';
      results: DockerSearchResultItem[];
    }>(`/api/docker/search?q=${encodeURIComponent(q)}`),

  deployDockerImage: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/docker/deploy', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateDockerSettings: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/docker', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  addDockerRegistry: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/docker/registries', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  toggleDockerRegistry: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/docker/registries/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    }),

  deleteDockerRegistry: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/docker/registries/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getDockerConfigPreview: () =>
    requestJson<{ ok: boolean; config: string }>('/api/settings/docker/preview'),

  updateAutoscaleGlobal: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/autoscale', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  saveAutoscalePolicy: (payload: Record<string, unknown>) =>
    requestJson<ApiMutationResponse>('/api/settings/autoscale/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  toggleAutoscalePolicy: (id: string) =>
    requestJson<ApiMutationResponse>(
      `/api/settings/autoscale/policies/${encodeURIComponent(id)}/toggle`,
      { method: 'PATCH' }
    ),

  deleteAutoscalePolicy: (id: string) =>
    requestJson<ApiMutationResponse>(`/api/settings/autoscale/policies/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  probeAutoscalePolicy: (
    id: string,
    scenario:
      | 'healthy-200'
      | 'http-500'
      | 'http-503'
      | 'timeout'
      | 'overload-cpu'
      | 'overload-ram'
      | 'overload-hdd'
  ) =>
    requestJson<ApiMutationResponse>(
      `/api/settings/autoscale/policies/${encodeURIComponent(id)}/probe`,
      {
        method: 'POST',
        body: JSON.stringify({ scenario }),
      }
    ),

  getWatchdogPreview: () =>
    requestJson<{ ok: boolean; script: string }>('/api/settings/autoscale/preview'),

  aiChat: (payload: {
    messages: { role: 'user' | 'model'; text: string }[];
    currentSource?: string;
    transpilerMode?: TranspilerMode;
    area?: 'thinking' | 'working' | 'audit' | 'triage';
    endpointId?: string;
    transpileSummary?: {
      ok: boolean;
      errors: string[];
      warnings: string[];
      services: number;
      networks: string[];
    };
  }) =>
    requestJson<{
      ok: boolean;
      reply?: string;
      model?: string;
      endpointName?: string;
      area?: string;
      error?: string;
    }>('/api/ai/chat', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listGoBackendFiles: () =>
    requestJson<{ ok: boolean; files: { relativePath: string; sizeBytes: number }[] }>(
      '/api/go-backend/files'
    ),

  readGoBackendFile: (relativePath: string) =>
    requestJson<{ ok: boolean; relativePath: string; content: string }>(
      `/api/go-backend/file?path=${encodeURIComponent(relativePath)}`
    ),

  listOpsScripts: () =>
    requestJson<{
      ok: boolean;
      files: { relativePath: string; category: string; description: string; sizeBytes: number }[];
    }>('/api/scripts/files'),

  readOpsScript: (relativePath: string) =>
    requestJson<{ ok: boolean; relativePath: string; content: string }>(
      `/api/scripts/file?path=${encodeURIComponent(relativePath)}`
    ),
};
