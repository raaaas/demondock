import '../index.css';
import type {
  AiWorkspaceArea,
  NavSection,
  ReverseProxyEngine,
  SettingsTabId,
  SslChallengeMode,
  TranspilerMode,
} from '../types/freebsd';
import { api, setAuthToken, setOnUnauthorized } from './api';
import {
  advanceDeployStep,
  completeDeployProgress,
  createDeployProgress,
  extractCreatedJails,
  failDeployProgress,
  type DeployMode,
} from './deployProgress';
import { downloadTextFile, escapeHtml, icon } from './dom';
import { renderOverlays } from './modals';
import { buildDocumentTitle, buildRoutePath, parseRoute } from './router';
import type { ClientUIState, InspectorTab, OutputTab } from './state';
import { renderActiveSection } from './views';

function detectClientOciMode(raw: string, filename?: string): TranspilerMode {
  if (filename && /docker[-_]?file\.ya?ml$/i.test(filename.trim())) {
    return 'dockerfile-yaml';
  }
  const trimmed = (raw || '').trim();
  if (/^\s*(containers|jails)\s*:/m.test(trimmed)) return 'dockerfile-yaml';
  if (/^\s*services\s*:/m.test(trimmed)) {
    if (/^\s+(from|base|stages|run|copy|add|packages|pkg|dockerfile)\s*:/m.test(trimmed)) {
      return 'dockerfile-yaml';
    }
    return 'compose';
  }
  if (!/^\s*FROM\s+/im.test(trimmed) && /^\s*(from|base|stages|dockerfile)\s*:/m.test(trimmed)) {
    return 'dockerfile-yaml';
  }
  return 'dockerfile';
}

const appRoot = document.getElementById('app') as HTMLElement;

const initialRoute = parseRoute(window.location.pathname);

const ui: ClientUIState = {
  loading: true,
  busyLabel: null,
  activeNav: initialRoute.nav,
  mobileNavOpen: false,
  searchQuery: '',

  authChecked: false,
  authConfigured: false,
  authEnvOverride: false,
  authSetupTokenRequired: false,
  authAuthenticated: false,
  authUsername: null,
  authError: null,
  authSubmitting: false,

  backend: null,
  presets: [],
  catalog: [],

  transpilerMode: 'dockerfile',
  selectedPresetId: '',
  sourceCode: '',
  stackNameInput: '',
  outputTab: 'jailconf',
  transpileResult: null,
  transpiling: false,

  selectedJids: new Set<number>(),
  jailStateFilter: 'ALL',

  editingStackId: null,
  editingStackYaml: '',

  catalogCategory: 'All',

  selectedArtifactPath: null,
  selectedArtifactContent: '',
  artifactLoading: false,

  goFiles: [],
  selectedGoPath: null,
  selectedGoContent: '',
  goLoading: false,

  opsFiles: [],
  selectedOpsPath: null,
  selectedOpsContent: '',
  opsLoading: false,

  logFilter: 'ALL',

  aiOpen: false,
  aiLoading: false,
  aiError: null,
  aiMessages: [],
  aiArea: 'thinking',

  settingsTab: initialRoute.settingsTab || 'general',
  serviceCategoryFilter: 'all',
  sslPreviewEngine: 'nginx',
  sslPreviewMode: 'engine-config',
  sslPreviewConfig: '',
  sslPreviewScript: '',
  sslPreviewLoading: false,
  sslFormChallengeMode: 'behind-cloud-dns01',

  dockerSearchQuery: '',
  dockerSearchResults: [],
  dockerSearchSource: '',
  dockerSearchLoading: false,
  selectedDockerImage: null,
  dockerConfigPreviewText: '',
  watchdogPreviewText: '',
  autoscaleFormTargetType: 'jail',

  activeJailJid: initialRoute.jailJid,
  activeJailTab: initialRoute.jailTab,
  justDeployedJid: null,

  inspectorJid: null,
  inspectorTab: 'overview',
  terminalOpen: false,
  terminalTargetJid: null,
  terminalHistory: [],
  addJailModalOpen: false,
  addJailMode: 'oci',
  addJailDraft: null,
  deployProgress: null,
  domainModalOpen: false,
  editingDomainId: null,
  domainSourceMode: 'existing',
  pfModalOpen: false,
  editingPfRuleId: null,
  networkModalOpen: false,
  volumeModalOpen: false,
  overviewShowAllJails: false,
  rebootModalOpen: false,
  helpModalOpen: false,

  toast: null,
};

let toastTimer: number | null = null;
let transpileTimer: number | null = null;
let deployRedirectTimer: number | null = null;

function syncDocumentTitle(): void {
  const jailName =
    ui.activeNav === 'jails' && ui.activeJailJid != null
      ? ui.backend?.jails.find((j) => j.jid === ui.activeJailJid)?.name || null
      : null;
  document.title = buildDocumentTitle({
    nav: ui.activeNav,
    jailJid: ui.activeJailJid,
    jailName,
  });
}

function triggerRouteSideEffects(nav: NavSection, settingsTab?: SettingsTabId): void {
  if (nav === 'artifacts' && ui.backend && ui.backend.artifacts.length > 0 && !ui.selectedArtifactPath) {
    void openArtifactFile(ui.backend.artifacts[0].relativePath);
  }
  if (nav === 'gobackend') {
    void ensureGoFilesLoaded();
  }
  if (nav === 'scripts') {
    void ensureOpsFilesLoaded();
  }
  if (nav === 'transpiler' && !ui.transpileResult) {
    void runServerTranspile();
  }
  if (nav === 'settings') {
    const tab = settingsTab || ui.settingsTab;
    if (tab === 'ssl') {
      void loadSslPreview(ui.sslPreviewEngine || ui.backend?.settings.activeProxyEngine || 'nginx');
    } else if (tab === 'docker') {
      void loadDockerConfigPreview();
    } else if (tab === 'autoscale') {
      void loadWatchdogPreview();
    }
  }
}

function navigateTo(
  target: {
    nav: NavSection;
    jailJid?: number | null;
    jailTab?: InspectorTab;
    settingsTab?: SettingsTabId;
  },
  opts?: { replace?: boolean; skipHistory?: boolean; keepJustDeployed?: boolean }
): void {
  ui.activeNav = target.nav;
  ui.mobileNavOpen = false;

  if (target.nav === 'jails') {
    ui.activeJailJid = target.jailJid ?? null;
    ui.activeJailTab = target.jailTab || 'overview';
  } else {
    ui.activeJailJid = null;
    ui.activeJailTab = 'overview';
  }

  if (target.nav === 'settings' && target.settingsTab) {
    ui.settingsTab = target.settingsTab;
  }

  if (!opts?.keepJustDeployed && ui.justDeployedJid !== ui.activeJailJid) {
    ui.justDeployedJid = null;
  }

  const nextPath = buildRoutePath({
    nav: ui.activeNav,
    jailJid: ui.activeJailJid,
    jailTab: ui.activeJailTab,
    settingsTab: ui.activeNav === 'settings' ? ui.settingsTab : null,
  });

  if (!opts?.skipHistory && window.location.pathname !== nextPath) {
    if (opts?.replace) {
      window.history.replaceState({ path: nextPath }, '', nextPath);
    } else {
      window.history.pushState({ path: nextPath }, '', nextPath);
    }
  }

  syncDocumentTitle();
  renderFull();
  triggerRouteSideEffects(ui.activeNav, ui.settingsTab);
}

function scrollDeployLogsToBottom(): void {
  const pre = document.getElementById('dd-deploy-log-output');
  if (pre) pre.scrollTop = pre.scrollHeight;
}

function finalizeDeployRedirect(jid: number): void {
  if (deployRedirectTimer) {
    window.clearTimeout(deployRedirectTimer);
    deployRedirectTimer = null;
  }
  ui.addJailModalOpen = false;
  ui.deployProgress = null;
  ui.addJailDraft = null;
  ui.justDeployedJid = jid;
  navigateTo({ nav: 'jails', jailJid: jid, jailTab: 'overview' }, { keepJustDeployed: true });
}

function showToast(message: string, tone: 'ok' | 'err' | 'info' = 'ok'): void {
  const id = Date.now();
  ui.toast = { id, message, tone };
  renderOverlaysOnly();
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    if (ui.toast?.id === id) {
      ui.toast = null;
      renderOverlaysOnly();
    }
  }, 3600);
}

const NAV_GROUPS: {
  title: string;
  items: { id: NavSection; label: string; iconName: string; count?: (ui: ClientUIState) => string | null }[];
}[] = [
  {
    title: 'Control Plane',
    items: [
      { id: 'overview', label: 'Overview', iconName: 'dashboard' },
      { id: 'jails', label: 'Containers / Jails', iconName: 'box', count: (s) => (s.backend ? String(s.backend.jails.length) : null) },
      { id: 'transpiler', label: 'OCI Transpiler', iconName: 'filecode' },
      { id: 'stacks', label: 'Compose Stacks', iconName: 'layers', count: (s) => (s.backend ? String(s.backend.stacks.length) : null) },
      { id: 'catalog', label: 'App Templates', iconName: 'grid' },
      { id: 'templates', label: 'Base Images', iconName: 'disc' },
    ],
  },
  {
    title: 'FreeBSD Systems',
    items: [
      { id: 'networks', label: 'VNET Networks', iconName: 'network', count: (s) => (s.backend ? String(s.backend.bridges.length) : null) },
      { id: 'volumes', label: 'ZFS Volumes', iconName: 'database', count: (s) => (s.backend ? String(s.backend.datasets.length) : null) },
      { id: 'pf', label: 'PF Firewall', iconName: 'shield', count: (s) => (s.backend ? String(s.backend.pfRules.length) : null) },
      { id: 'daemons', label: 'Host Daemons', iconName: 'cpu' },
    ],
  },
  {
    title: 'Host & Artifacts',
    items: [
      { id: 'artifacts', label: 'Disk Artifacts', iconName: 'filetext', count: (s) => (s.backend ? String(s.backend.artifacts.length) : null) },
      { id: 'scripts', label: 'Server Scripts & Docs', iconName: 'terminal' },
      { id: 'gobackend', label: 'Go Backend', iconName: 'code' },
      { id: 'events', label: 'Events & Syslog', iconName: 'activity' },
      { id: 'environments', label: 'Environments', iconName: 'server' },
      { id: 'settings', label: 'Host Settings', iconName: 'settings' },
    ],
  },
];

function renderAuthGate(): string {
  if (!ui.authChecked) {
    return `
      <div class="min-h-screen bg-[#0f131c] text-[#dfe2ee] flex items-center justify-center p-6">
        <div class="w-full max-w-md bg-[#181c24] border border-[#5c3f40] rounded-lg p-7 text-center space-y-3">
          <img src="/logo.webp" alt="DaemonDeck logo" class="w-12 h-12 mx-auto rounded-lg object-cover shrink-0" />
          <div class="font-semibold text-base text-[#dfe2ee]">DaemonDeck Control Plane</div>
          <p class="text-xs font-mono text-[#ac8889]">Checking FreeBSD admin session...</p>
        </div>
      </div>
    `;
  }

  const isSetup = !ui.authConfigured;

  return `
    <div class="min-h-screen bg-[#0f131c] text-[#dfe2ee] flex items-center justify-center p-6">
      <div class="w-full max-w-md bg-[#181c24] border border-[#5c3f40] rounded-lg shadow-2xl overflow-hidden">
        <div class="px-6 py-5 bg-[#0a0e16] border-b border-[#5c3f40] flex items-center gap-3">
          <img src="/logo.webp" alt="DaemonDeck logo" class="w-10 h-10 rounded-lg object-cover shrink-0" />
          <div>
            <h1 class="text-base font-semibold text-[#dfe2ee] leading-tight">DaemonDeck Control Plane</h1>
            <p class="text-xs font-mono text-[#e5bdbe] mt-0.5">${isSetup ? 'First-Run Admin Setup' : 'Operator Sign-In'}</p>
          </div>
        </div>

        <form data-form="${isSetup ? 'auth-setup' : 'auth-login'}" class="p-6 space-y-4 text-xs">
          <p class="text-[#e5bdbe] leading-relaxed">
            ${
              isSetup
                ? 'Claim this FreeBSD control plane by setting an initial administrator password. Once saved, setup locks automatically and all API routes require a verified Bearer session.'
                : ui.authEnvOverride
                  ? 'Sign in with the administrator credentials configured via DAEMONDECK_ADMIN_PASSWORD.'
                  : 'Sign in with your administrator credentials to manage VNET Jails, PF firewall rules, ZFS volumes, and host scripts.'
            }
          </p>

          ${
            ui.authError
              ? `<div role="alert" class="px-3.5 py-2.5 rounded-md bg-[#93000a]/35 border border-[#e11d48]/60 text-[#ffb3b6] font-mono text-xs">${escapeHtml(ui.authError)}</div>`
              : ''
          }

          <label class="block">
            <span class="block text-[#e5bdbe] mb-1.5">Admin Username</span>
            <input
              required
              name="username"
              type="text"
              autocomplete="username"
              value="${escapeHtml(ui.authUsername || 'admin')}"
              class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]"
            />
          </label>

          <label class="block">
            <span class="block text-[#e5bdbe] mb-1.5">${isSetup ? 'New Admin Password (min 8 chars)' : 'Admin Password'}</span>
            <input
              required
              name="password"
              type="password"
              minlength="${isSetup ? '8' : '1'}"
              autocomplete="${isSetup ? 'new-password' : 'current-password'}"
              placeholder="Enter password"
              class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]"
            />
          </label>

          ${
            isSetup
              ? `
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Confirm Password</span>
              <input
                required
                name="confirmPassword"
                type="password"
                minlength="8"
                autocomplete="new-password"
                placeholder="Re-enter password"
                class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]"
              />
            </label>
            ${
              ui.authSetupTokenRequired
                ? `
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Host Setup Token (<span class="font-mono text-[#89ceff]">DAEMONDECK_SETUP_TOKEN</span>)</span>
              <input
                required
                name="setupToken"
                type="password"
                autocomplete="one-time-code"
                placeholder="Enter one-time host setup token"
                class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]"
              />
            </label>`
                : ''
            }`
              : ''
          }

          <button
            type="submit"
            ${ui.authSubmitting ? 'disabled' : ''}
            class="w-full py-2.5 rounded-md bg-[#e11d48] hover:bg-[#be0037] disabled:opacity-50 text-white font-semibold cursor-pointer transition-colors"
          >
            ${ui.authSubmitting ? 'Authenticating...' : isSetup ? 'Claim Admin Access & Launch Panel' : 'Sign In to Control Plane'}
          </button>

          <div class="pt-3 border-t border-[#5c3f40]/50 font-mono text-[11px] text-[#ac8889]">
            Session tokens stay in memory only and expire after 12 hours. Override credentials anytime with <span class="text-[#89ceff]">DAEMONDECK_ADMIN_PASSWORD</span>.
          </div>
        </form>
      </div>
    </div>
  `;
}

function renderShell(): string {
  if (!ui.authAuthenticated) {
    return renderAuthGate();
  }
  const backend = ui.backend;
  const activeEnv =
    backend?.environments.find((e) => e.id === backend.activeEnvironmentId) ||
    backend?.environments[0];
  const runningCount = backend?.jails.filter((j) => j.state === 'Running').length ?? 0;

  return `
    <div class="min-h-screen bg-[#0f131c] text-[#dfe2ee] flex">
      <!-- Mobile Backdrop -->
      ${
        ui.mobileNavOpen
          ? '<div data-action="close-mobile-nav" class="fixed inset-0 z-30 bg-black/60 lg:hidden"></div>'
          : ''
      }

      <!-- Sidebar -->
      <aside class="fixed lg:sticky top-0 left-0 z-40 h-screen w-[252px] shrink-0 bg-[#0a0e16] border-r border-[#5c3f40] flex flex-col transition-transform duration-200 ${
        ui.mobileNavOpen
          ? 'translate-x-0 visible pointer-events-auto'
          : '-translate-x-full invisible pointer-events-none lg:translate-x-0 lg:visible lg:pointer-events-auto'
      }">
        <div class="px-4 h-15 border-b border-[#5c3f40] flex items-center justify-between gap-2">
          <div class="flex items-center gap-2.5 min-w-0">
            <img src="/logo.webp" alt="DaemonDeck logo" class="w-9 h-9 rounded-lg object-cover shrink-0" />
            <div class="min-w-0">
              <div class="font-bold text-sm tracking-wide text-[#dfe2ee] leading-none">DaemonDeck</div>
              <div class="font-mono text-[10px] text-[#e5bdbe] mt-1 flex items-center gap-1.5 whitespace-nowrap">
                <span class="w-1.5 h-1.5 rounded-full bg-[#4edea3] shrink-0"></span>
                <span>${escapeHtml(activeEnv?.freebsdRelease || '14.1-RELEASE-p2')}</span>
              </div>
            </div>
          </div>
          <span class="hidden lg:inline-block font-mono text-[11px] text-[#89ceff] px-1.5 py-0.5 rounded bg-[#1c2028] border border-[#5c3f40] shrink-0">${escapeHtml(activeEnv?.arch || 'amd64')}</span>
          <button data-action="close-mobile-nav" class="lg:hidden p-1 rounded hover:bg-[#1c2028] text-[#e5bdbe] cursor-pointer" aria-label="Close navigation">${icon('x', 'w-4 h-4')}</button>
        </div>

        <!-- Active Host Endpoint -->
        <div class="px-3.5 py-3 border-b border-[#5c3f40]/60">
          <button data-action="nav" data-nav="environments" class="w-full px-3 py-2 rounded bg-[#181c24] hover:bg-[#1c2028] border border-[#5c3f40] flex items-center justify-between gap-2 text-left transition-colors cursor-pointer">
            <div class="min-w-0">
              <div class="font-mono text-xs text-[#dfe2ee] truncate">${escapeHtml(activeEnv?.name || 'bsd-prod-node01')}</div>
              <div class="font-mono text-[11px] text-[#ac8889] truncate mt-0.5">${escapeHtml(activeEnv?.zpool || 'zroot')} · ${activeEnv?.cores || 8} cores</div>
            </div>
            <span class="text-[11px] font-mono text-[#4edea3] tabular-nums shrink-0">${runningCount} up</span>
          </button>
        </div>

        <!-- Navigation -->
        <nav aria-label="Primary" class="flex-1 overflow-y-auto py-3.5 space-y-5">
          ${NAV_GROUPS.map(
            (g) => `
            <div>
              <div class="px-4 mb-1.5 text-[11px] font-semibold tracking-wider text-[#ac8889]">${escapeHtml(g.title)}</div>
              <div class="space-y-0.5">
                ${g.items
                  .map((item) => {
                    const active = ui.activeNav === item.id;
                    const countVal = item.count ? item.count(ui) : null;
                    const href = buildRoutePath({ nav: item.id });
                    return `
                      <a href="${escapeHtml(href)}" data-action="nav" data-nav="${item.id}" class="w-full px-4 py-2 text-[13px] border-l-2 flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                        active
                          ? 'bg-[#262a33] text-[#89ceff] border-[#e11d48] font-semibold'
                          : 'text-[#dfe2ee] border-transparent hover:bg-[#1c2028]'
                      }">
                        <span class="flex items-center gap-2.5 min-w-0">
                          <span class="${active ? 'text-[#89ceff]' : 'text-[#e5bdbe]'}">${icon(item.iconName as never, 'w-4 h-4')}</span>
                          <span class="truncate">${escapeHtml(item.label)}</span>
                        </span>
                        ${
                          countVal
                            ? `<span class="font-mono text-[11px] px-1.5 py-0.5 rounded bg-[#1c2028] text-[#89ceff] tabular-nums">${escapeHtml(countVal)}</span>`
                            : ''
                        }
                      </a>`;
                  })
                  .join('')}
              </div>
            </div>`
          ).join('')}
        </nav>

        <!-- Operator Footer -->
        <div class="px-4 py-3 border-t border-[#5c3f40] flex items-center justify-between gap-2">
          <div class="flex items-center gap-2.5 min-w-0">
            <span class="w-7 h-7 rounded bg-[#1c2028] border border-[#5c3f40] text-[#89ceff] font-mono text-[11px] font-semibold flex items-center justify-center shrink-0">${escapeHtml((ui.authUsername || 'AD').slice(0, 2).toUpperCase())}</span>
            <div class="min-w-0">
              <div class="text-xs font-medium text-[#dfe2ee] truncate">${escapeHtml(ui.authUsername || 'admin')}@wheel</div>
              <div class="font-mono text-[11px] text-[#ac8889] truncate">zroot · port 3000</div>
            </div>
          </div>
          <div class="flex items-center gap-1 shrink-0">
            <button data-action="open-help" class="p-1.5 rounded hover:bg-[#1c2028] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" title="FreeBSD Reference" aria-label="Help">${icon('help', 'w-4 h-4')}</button>
            <button data-action="logout" class="px-2 py-1 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[11px] font-mono text-[#ffb3b6] cursor-pointer" title="Sign Out">Out</button>
          </div>
        </div>
      </aside>

      <!-- Main Column -->
      <div class="flex-1 min-w-0 flex flex-col">
        <!-- Quiet Top Header -->
        <header class="sticky top-0 z-20 h-15 px-6 lg:px-10 bg-[#0f131c]/95 backdrop-blur border-b border-[#5c3f40] flex items-center justify-between gap-4">
          <div class="flex items-center gap-3 min-w-0 flex-1">
            <button data-action="open-mobile-nav" class="lg:hidden p-2 rounded bg-[#181c24] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer" aria-label="Open navigation">${icon('menu', 'w-4 h-4')}</button>
            <div class="relative flex-1 max-w-sm">
              <span class="absolute left-3 top-1/2 -translate-y-1/2 text-[#ac8889]">${icon('search', 'w-3.5 h-3.5')}</span>
              <input
                id="dd-global-search"
                data-input="global-search"
                type="search"
                value="${escapeHtml(ui.searchQuery)}"
                placeholder="Search domains, jails, IPs... (Ctrl+K)"
                class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded pl-9 pr-3 py-1.5 text-xs text-[#dfe2ee] placeholder:text-[#ac8889] focus:outline-none focus:border-[#89ceff]"
              />
            </div>
          </div>

          <div class="flex items-center gap-2 shrink-0">
            <button data-action="open-ai" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-xs text-[#dfe2ee] inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer">
              <span class="text-[#ffb3b6]">${icon('sparkles', 'w-3.5 h-3.5')}</span>
              <span class="hidden sm:inline">AI Assistant</span>
            </button>
            <button data-action="open-terminal" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-xs text-[#e5bdbe] hover:text-[#dfe2ee] inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer">
              ${icon('terminal', 'w-3.5 h-3.5')}
              <span class="hidden sm:inline">Terminal</span>
            </button>
            <button type="button" data-action="download-protected" data-url="/api/export/host-bundle" data-filename="daemondeck-freebsd-host-bundle.sh" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-xs text-[#e5bdbe] hover:text-[#dfe2ee] inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer">
              ${icon('download', 'w-3.5 h-3.5')}
              <span class="hidden md:inline">Export .sh</span>
            </button>
            <button data-action="open-reboot" class="p-1.5 rounded bg-[#181c24] hover:bg-[#93000a] border border-[#5c3f40] text-[#ffb3b6] hover:text-[#fffaf9] cursor-pointer" title="Graceful Host Reboot" aria-label="Graceful Host Reboot">
              ${icon('power', 'w-4 h-4')}
            </button>
          </div>
        </header>

        <!-- Airy Main Content Canvas -->
        <main id="dd-main-content" class="flex-1 px-6 py-7 lg:px-10 lg:py-8 max-w-[1360px] w-full mx-auto">
          ${renderActiveSection(ui)}
        </main>
      </div>

      <!-- Overlays & Modals -->
      <div id="dd-overlays">${renderOverlays(ui)}</div>
    </div>
  `;
}

function renderFull(): void {
  appRoot.innerHTML = renderShell();
  focusTerminalIfOpen();
}

function renderMainOnly(): void {
  const main = document.getElementById('dd-main-content');
  if (main) {
    main.innerHTML = renderActiveSection(ui);
  } else {
    renderFull();
  }
}

function renderOverlaysOnly(): void {
  const overlays = document.getElementById('dd-overlays');
  if (overlays) {
    overlays.innerHTML = renderOverlays(ui);
    focusTerminalIfOpen();
    scrollDeployLogsToBottom();
  } else {
    renderFull();
  }
}

function focusTerminalIfOpen(): void {
  if (!ui.terminalOpen) return;
  const scroll = document.getElementById('dd-terminal-scroll');
  if (scroll) scroll.scrollTop = scroll.scrollHeight;
  const inp = document.getElementById('dd-terminal-input') as HTMLInputElement | null;
  if (inp) inp.focus();
}

async function runServerTranspile(preserveFocus = false): Promise<void> {
  ui.transpiling = true;
  if (!preserveFocus) renderMainOnly();
  try {
    ui.transpileResult = await api.transpile(
      ui.transpilerMode,
      ui.sourceCode,
      ui.stackNameInput.trim() || undefined
    );
  } catch (err) {
    ui.transpileResult = {
      ok: false,
      mode: ui.transpilerMode,
      stackName: ui.stackNameInput || 'error',
      errors: [err instanceof Error ? err.message : 'Transpile request failed'],
      warnings: [],
      services: [],
      networks: [],
      datasets: [],
      combinedJailConf: '',
      combinedRcScripts: '',
      combinedFstab: '',
      combinedPfRules: '',
      zfsProvisionScript: '',
    };
  } finally {
    ui.transpiling = false;
    if (
      preserveFocus &&
      (document.activeElement?.id === 'dd-source-editor' ||
        document.activeElement?.getAttribute('data-input') === 'stack-name')
    ) {
      const res = ui.transpileResult;
      const pre = document.getElementById('dd-output-preview');
      const filenameEl = document.getElementById('dd-output-filename');
      if (pre && res) {
        if (!res.ok) {
          pre.textContent = `# Transpilation Errors:\n${res.errors.map((e) => `# [ERR] ${e}`).join('\n')}`;
          if (filenameEl) filenameEl.textContent = 'Transpilation Error';
        } else {
          const map: Record<OutputTab, { text: string; filename: string }> = {
            jailconf: { text: res.combinedJailConf, filename: `/etc/jail.conf.d/${res.stackName}.conf` },
            rcd: { text: res.combinedRcScripts, filename: `/usr/local/etc/rc.d/${res.services[0]?.rcServiceName || 'app_svc'}` },
            fstab: { text: res.combinedFstab, filename: `/etc/fstab.${res.stackName}` },
            pf: { text: res.combinedPfRules, filename: '/etc/pf.conf (VNET bridge isolation + NAT/rdr)' },
            zfs: { text: res.zfsProvisionScript, filename: `provision_${res.stackName}_zfs.sh` },
          };
          pre.textContent = map[ui.outputTab].text;
          if (filenameEl) filenameEl.textContent = map[ui.outputTab].filename;
        }
      }
      const statusEl = document.getElementById('dd-transpile-status');
      if (statusEl && res) {
        const svcCount = res.ok ? res.services.length : 0;
        const netCount = res.ok ? res.networks.length : 0;
        const dsCount = res.ok ? res.datasets.length : 0;
        const internalCount = res.ok ? res.networks.filter((n) => n.internalOnly).length : 0;
        statusEl.className = `text-xs font-mono ${res.ok ? 'text-[#4edea3]' : 'text-[#ffb3b6]'}`;
        statusEl.textContent = res.ok
          ? `${svcCount} jail${svcCount === 1 ? '' : 's'} · ${netCount} VNET${internalCount > 0 ? ` (${internalCount} internal)` : ''} · ${dsCount} ZFS`
          : `${res.errors.length || 1} error(s)`;
      }
      const footerEl = document.getElementById('dd-transpile-footer-msg');
      if (footerEl && res) {
        if (!res.ok && res.errors.length) {
          footerEl.innerHTML = `<span class="text-[#ffb3b6]">${escapeHtml(res.errors[0])}</span>`;
        } else if (res.warnings.length) {
          footerEl.innerHTML = `<span class="text-[#fbbf24]">${escapeHtml(res.warnings[0])}</span>`;
        } else {
          footerEl.textContent = 'Writes jail.conf.d, rc.d, fstab, and pf.conf to disk';
        }
      }
      const deployBtn = document.getElementById('dd-deploy-oci-btn') as HTMLButtonElement | null;
      if (deployBtn && res) {
        deployBtn.disabled = !res.ok || Boolean(ui.busyLabel);
      }
      const netStrip = document.getElementById('dd-transpile-net-strip');
      if (netStrip && res) {
        if (res.ok && res.networks.length > 0) {
          const dnsPeers = res.services.reduce((sum, s) => sum + (s.hostsEntries?.length || 0), 0);
          netStrip.innerHTML =
            `<span class="text-[#ac8889] shrink-0">Auto-Network:</span>` +
            res.networks
              .map(
                (n) =>
                  `<span class="font-mono text-[11px] px-2 py-0.5 rounded bg-[#0a0e16] border border-[#5c3f40] text-[#dfe2ee]">` +
                  `<span class="text-[#89ceff]">${escapeHtml(n.bridgeIface)}</span> ${escapeHtml(n.name)} (${escapeHtml(n.subnet)}) ` +
                  `<span class="${n.internalOnly ? 'text-[#ffb3b6]' : 'text-[#4edea3]'}">${n.internalOnly ? 'internal' : 'NAT'}</span></span>`
              )
              .join('') +
            `<span class="font-mono text-[11px] text-[#e5bdbe] ml-auto">DNS /etc/hosts: ${dnsPeers} entries</span>`;
          netStrip.classList.remove('hidden');
        } else {
          netStrip.classList.add('hidden');
        }
      }
    } else if (ui.activeNav === 'transpiler') {
      renderMainOnly();
    }
  }
}

async function openArtifactFile(relativePath: string): Promise<void> {
  ui.selectedArtifactPath = relativePath;
  ui.artifactLoading = true;
  renderMainOnly();
  try {
    const file = await api.readArtifact(relativePath);
    ui.selectedArtifactContent = file.content;
  } catch (err) {
    ui.selectedArtifactContent = `# Error reading artifact: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    ui.artifactLoading = false;
    renderMainOnly();
  }
}

async function openGoBackendFile(relativePath: string): Promise<void> {
  ui.selectedGoPath = relativePath;
  ui.goLoading = true;
  renderMainOnly();
  try {
    const file = await api.readGoBackendFile(relativePath);
    ui.selectedGoContent = file.content;
  } catch (err) {
    ui.selectedGoContent = `// Error reading Go backend file: ${err instanceof Error ? err.message : String(err)}`;
  } finally {
    ui.goLoading = false;
    renderMainOnly();
  }
}

async function ensureGoFilesLoaded(): Promise<void> {
  if (ui.goFiles.length === 0) {
    try {
      const res = await api.listGoBackendFiles();
      ui.goFiles = res.files || [];
    } catch {
      ui.goFiles = [];
    }
  }
  if (ui.goFiles.length > 0 && !ui.selectedGoPath) {
    const preferred = ui.goFiles.find((f) => f.relativePath === 'main.go') || ui.goFiles[0];
    await openGoBackendFile(preferred.relativePath);
  } else {
    renderMainOnly();
  }
}

async function openOpsScriptFile(relativePath: string): Promise<void> {
  ui.selectedOpsPath = relativePath;
  ui.opsLoading = true;
  renderMainOnly();
  try {
    const res = await api.readOpsScript(relativePath);
    ui.selectedOpsContent = res.content;
  } catch (err) {
    ui.selectedOpsContent = `# Error reading script: ${err instanceof Error ? err.message : 'failed'}`;
  } finally {
    ui.opsLoading = false;
    renderMainOnly();
  }
}

async function ensureOpsFilesLoaded(preferredPath?: string): Promise<void> {
  if (ui.opsFiles.length === 0) {
    try {
      const res = await api.listOpsScripts();
      ui.opsFiles = res.files || [];
    } catch {
      ui.opsFiles = [];
    }
  }
  const target =
    preferredPath ||
    ui.selectedOpsPath ||
    ui.opsFiles.find((f) => f.relativePath === 'scripts/freebsd/install.sh')?.relativePath ||
    ui.opsFiles[0]?.relativePath;
  if (target) {
    await openOpsScriptFile(target);
  } else {
    renderMainOnly();
  }
}

async function sendAiPrompt(promptText: string): Promise<void> {
  const clean = promptText.trim();
  if (!clean || ui.aiLoading) return;
  ui.aiError = null;
  ui.aiMessages.push({ role: 'user', text: clean });
  ui.aiLoading = true;
  renderOverlaysOnly();
  const scroll = document.getElementById('dd-ai-scroll');
  if (scroll) scroll.scrollTop = scroll.scrollHeight;

  try {
    const tr = ui.transpileResult;
    const res = await api.aiChat({
      messages: ui.aiMessages,
      currentSource: ui.sourceCode,
      transpilerMode: ui.transpilerMode,
      area: ui.aiArea,
      transpileSummary: tr
        ? {
            ok: tr.ok,
            errors: tr.errors,
            warnings: tr.warnings,
            services: tr.services.length,
            networks: tr.networks.map(
              (n) => `${n.bridgeIface}:${n.name}(${n.subnet},${n.internalOnly ? 'internal' : 'NAT'})`
            ),
          }
        : undefined,
    });
    if (res.reply) {
      ui.aiMessages.push({ role: 'model', text: res.reply });
    } else if (res.error) {
      ui.aiError = res.error;
    }
  } catch (err) {
    ui.aiError = err instanceof Error ? err.message : 'AI request failed';
  } finally {
    ui.aiLoading = false;
    renderOverlaysOnly();
    const sc = document.getElementById('dd-ai-scroll');
    if (sc) sc.scrollTop = sc.scrollHeight;
  }
}

async function execTerminalCommand(command: string): Promise<void> {
  const cmd = command.trim();
  if (!cmd) return;
  const jail =
    ui.terminalTargetJid != null
      ? ui.backend?.jails.find((j) => j.jid === ui.terminalTargetJid) || null
      : null;
  const prompt = jail ? `root@${jail.name}:~ #` : 'root@bsd-prod-node01:~ #';
  try {
    const res =
      ui.terminalTargetJid != null
        ? await api.execJail(ui.terminalTargetJid, cmd)
        : await api.execHost(cmd);
    if (res.clear) {
      ui.terminalHistory = [];
    } else {
      ui.terminalHistory.push({ prompt, command: cmd, output: res.output });
    }
  } catch (err) {
    ui.terminalHistory.push({
      prompt,
      command: cmd,
      output: `Error: ${err instanceof Error ? err.message : String(err)}`,
    });
  }
  renderOverlaysOnly();
}

function buildTranspilerBundleScript(): string {
  const res = ui.transpileResult;
  if (!res || !res.ok) return '# Invalid transpilation state';
  return [
    '#!/bin/sh',
    `# DaemonDeck Transpiled FreeBSD Bundle: ${res.stackName}`,
    'set -eu',
    '',
    '# === 1. ZFS Datasets ===',
    res.zfsProvisionScript,
    '',
    '# === 2. /etc/jail.conf.d ===',
    `cat <<'EOF_JAILCONF' > /etc/jail.conf.d/${res.stackName}.conf`,
    res.combinedJailConf,
    'EOF_JAILCONF',
    '',
    '# === 3. /usr/local/etc/rc.d (daemon(8) supervisors) ===',
    res.combinedRcScripts,
    '',
    '# === 4. /etc/fstab.* (nullfs / tmpfs isolation) ===',
    res.combinedFstab,
    '',
    '# === 5. /etc/pf.conf (VNET bridge isolation & NAT/rdr) ===',
    res.combinedPfRules,
  ].join('\n');
}

// ==================== GLOBAL DELEGATED EVENTS ====================

appRoot.addEventListener('click', async (e) => {
  const target = e.target as HTMLElement;

  const backdrop = target.getAttribute('data-modal-backdrop');
  if (backdrop) {
    if (backdrop === 'inspector') ui.inspectorJid = null;
    if (backdrop === 'ai') ui.aiOpen = false;
    if (backdrop === 'terminal') ui.terminalOpen = false;
    if (backdrop === 'add-jail') {
      if (ui.deployProgress?.status === 'running') return;
      if (deployRedirectTimer) {
        window.clearTimeout(deployRedirectTimer);
        deployRedirectTimer = null;
      }
      ui.addJailModalOpen = false;
      ui.deployProgress = null;
    }
    if (backdrop === 'domain') {
      ui.domainModalOpen = false;
      ui.editingDomainId = null;
    }
    if (backdrop === 'pf') {
      ui.pfModalOpen = false;
      ui.editingPfRuleId = null;
    }
    if (backdrop === 'network') ui.networkModalOpen = false;
    if (backdrop === 'volume') ui.volumeModalOpen = false;
    if (backdrop === 'reboot') ui.rebootModalOpen = false;
    if (backdrop === 'help') ui.helpModalOpen = false;
    renderOverlaysOnly();
    return;
  }

  const btn = target.closest<HTMLElement>('[data-action]');
  if (!btn) return;
  if (btn.tagName === 'A') {
    const me = e as MouseEvent;
    if (me.metaKey || me.ctrlKey || me.shiftKey || me.altKey || me.button !== 0) {
      return;
    }
    e.preventDefault();
  }
  const action = btn.dataset.action;

  try {
    switch (action) {
      case 'logout': {
        try {
          await api.logoutAdmin();
        } catch {
          // ignore network errors on sign-out
        }
        setAuthToken(null);
        ui.authAuthenticated = false;
        ui.authError = null;
        ui.backend = null;
        renderFull();
        break;
      }

      case 'download-protected': {
        const url = btn.dataset.url || '';
        const fallback = btn.dataset.filename || 'daemondeck-export.sh';
        if (!url) break;
        const { filename, content } = await api.downloadProtected(url, fallback);
        downloadTextFile(filename, content);
        showToast(`Downloaded ${filename}.`);
        break;
      }

      case 'nav': {
        const nav = btn.dataset.nav as NavSection;
        navigateTo({ nav, jailJid: null });
        break;
      }

      case 'nav-to-compose': {
        const composePreset = ui.presets.find((p) => p.mode === 'compose');
        if (composePreset) {
          ui.transpilerMode = 'compose';
          ui.selectedPresetId = composePreset.id;
          ui.sourceCode = composePreset.content;
          ui.stackNameInput = composePreset.stackName || 'new-stack';
        }
        navigateTo({ nav: 'transpiler' });
        await runServerTranspile();
        break;
      }

      case 'nav-to-dockerfile-yaml': {
        const dfYamlPreset = ui.presets.find((p) => p.mode === 'dockerfile-yaml');
        if (dfYamlPreset) {
          ui.transpilerMode = 'dockerfile-yaml';
          ui.selectedPresetId = dfYamlPreset.id;
          ui.sourceCode = dfYamlPreset.content;
          ui.stackNameInput = dfYamlPreset.stackName || 'dockerfile-stack';
        }
        navigateTo({ nav: 'transpiler' });
        await runServerTranspile();
        break;
      }

      case 'toggle-overview-jails':
        ui.overviewShowAllJails = !ui.overviewShowAllJails;
        renderMainOnly();
        break;

      case 'open-mobile-nav':
        ui.mobileNavOpen = true;
        renderFull();
        break;
      case 'close-mobile-nav':
        ui.mobileNavOpen = false;
        renderFull();
        break;

      // Domains (Nginx Proxy Manager)
      case 'open-add-domain':
        ui.editingDomainId = null;
        ui.domainSourceMode = 'existing';
        ui.domainModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'open-edit-domain':
        ui.editingDomainId = btn.dataset.id || null;
        ui.domainSourceMode = 'existing';
        ui.domainModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'close-domain-modal':
        ui.domainModalOpen = false;
        ui.editingDomainId = null;
        renderOverlaysOnly();
        break;
      case 'domain-source-mode':
        ui.domainSourceMode = btn.dataset.mode === 'oci' ? 'oci' : 'existing';
        renderOverlaysOnly();
        break;
      case 'domain-toggle': {
        const res = await api.toggleDomain(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Updated domain proxy status and reloaded Nginx.');
        break;
      }
      case 'domain-delete': {
        const res = await api.deleteDomain(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed domain route and regenerated Nginx config.');
        break;
      }

      // Add Jailed System Modal
      case 'open-add-jail':
        ui.deployProgress = null;
        ui.addJailDraft = null;
        ui.addJailModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'close-add-jail':
        if (ui.deployProgress?.status === 'running') break;
        if (deployRedirectTimer) {
          window.clearTimeout(deployRedirectTimer);
          deployRedirectTimer = null;
        }
        ui.addJailModalOpen = false;
        ui.deployProgress = null;
        renderOverlaysOnly();
        break;
      case 'deploy-back-to-form':
        ui.deployProgress = null;
        renderOverlaysOnly();
        break;
      case 'deploy-open-created-jail': {
        const jid = Number(btn.dataset.jid);
        if (Number.isInteger(jid) && jid > 0) {
          finalizeDeployRedirect(jid);
        }
        break;
      }
      case 'add-jail-mode':
        ui.addJailMode =
          btn.dataset.mode === 'custom'
            ? 'custom'
            : btn.dataset.mode === 'docker-hub'
              ? 'docker-hub'
              : 'oci';
        renderOverlaysOnly();
        break;

      case 'modal-docker-search': {
        const input = document.getElementById('dd-modal-docker-query') as HTMLInputElement | null;
        const q = (input?.value || ui.dockerSearchQuery || '').trim();
        await runDockerHubSearch(q, true);
        break;
      }

      case 'modal-select-docker-image': {
        const name = btn.dataset.image || '';
        const tag = btn.dataset.tag || 'latest';
        const port = Number(btn.dataset.port) || 8080;
        const existing = ui.dockerSearchResults.find((r) => r.name === name);
        ui.selectedDockerImage = existing || {
          name,
          description: '',
          starCount: 0,
          isOfficial: false,
          defaultTag: tag,
          defaultPort: port,
          registry: 'docker.io',
        };
        renderOverlaysOnly();
        break;
      }

      case 'docker-quick-query': {
        const q = btn.dataset.query || '';
        await runDockerHubSearch(q, false);
        break;
      }

      case 'docker-clear-search':
        ui.dockerSearchResults = [];
        ui.dockerSearchSource = '';
        renderMainOnly();
        break;

      case 'docker-load-modal': {
        const name = btn.dataset.image || '';
        const tag = btn.dataset.tag || 'latest';
        const port = Number(btn.dataset.port) || 8080;
        const existing = ui.dockerSearchResults.find((r) => r.name === name);
        ui.selectedDockerImage = existing || {
          name,
          description: '',
          starCount: 0,
          isOfficial: false,
          defaultTag: tag,
          defaultPort: port,
          registry: 'docker.io',
        };
        ui.addJailMode = 'docker-hub';
        ui.addJailModalOpen = true;
        renderOverlaysOnly();
        break;
      }

      case 'docker-quick-deploy': {
        const image = btn.dataset.image || '';
        const tag = btn.dataset.tag || 'latest';
        const port = Number(btn.dataset.port) || 8080;
        if (!image) break;
        const prevJids = new Set((ui.backend?.jails || []).map((j) => j.jid));
        const res = await api.deployDockerImage({
          image,
          tag,
          port,
          hostPort: port,
          bindMode: 'local',
        });
        if (res.state) ui.backend = res.state;
        const created = extractCreatedJails(res, prevJids);
        if (created.length > 0) {
          ui.justDeployedJid = created[0].jid;
          navigateTo(
            { nav: 'jails', jailJid: created[0].jid, jailTab: 'overview' },
            { keepJustDeployed: true }
          );
        } else {
          renderFull();
        }
        showToast(`Deployed ${image}:${tag} as an isolated FreeBSD VNET jail.`);
        break;
      }

      case 'open-docker-settings':
        ui.domainModalOpen = false;
        ui.addJailModalOpen = false;
        navigateTo({ nav: 'settings', settingsTab: 'docker' });
        break;

      case 'open-autoscale-settings':
        ui.domainModalOpen = false;
        ui.addJailModalOpen = false;
        navigateTo({ nav: 'settings', settingsTab: 'autoscale' });
        break;

      // PF Modal
      case 'open-add-pf':
        ui.editingPfRuleId = null;
        ui.pfModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'open-edit-pf':
        ui.editingPfRuleId = btn.dataset.id || null;
        ui.pfModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'close-pf-modal':
        ui.pfModalOpen = false;
        ui.editingPfRuleId = null;
        renderOverlaysOnly();
        break;

      // VNET & ZFS Modals
      case 'open-network-modal':
        ui.networkModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'close-network-modal':
        ui.networkModalOpen = false;
        renderOverlaysOnly();
        break;
      case 'open-volume-modal':
        ui.volumeModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'close-volume-modal':
        ui.volumeModalOpen = false;
        renderOverlaysOnly();
        break;

      // Transpiler Workbench
      case 'transpiler-mode': {
        const mode: TranspilerMode =
          btn.dataset.mode === 'dockerfile-yaml'
            ? 'dockerfile-yaml'
            : btn.dataset.mode === 'compose'
              ? 'compose'
              : 'dockerfile';
        if (ui.transpilerMode !== mode) {
          ui.transpilerMode = mode;
          const matching = ui.presets.find((p) => p.mode === mode);
          if (matching) {
            ui.selectedPresetId = matching.id;
            ui.sourceCode = matching.content;
            ui.stackNameInput = matching.stackName || matching.defaultJailName || '';
          }
          renderMainOnly();
          await runServerTranspile();
        }
        break;
      }
      case 'output-tab':
        ui.outputTab = (btn.dataset.tab as OutputTab) || 'jailconf';
        renderMainOnly();
        break;
      case 'copy-output': {
        const pre = document.getElementById('dd-output-preview');
        if (pre?.textContent) {
          await navigator.clipboard.writeText(pre.textContent);
          showToast('Copied generated FreeBSD config.');
        }
        break;
      }
      case 'copy-text': {
        const txt = btn.dataset.copy || '';
        if (txt) {
          await navigator.clipboard.writeText(txt);
          showToast('Copied to clipboard.');
        }
        break;
      }
      case 'download-bundle': {
        const script = buildTranspilerBundleScript();
        downloadTextFile(`${ui.transpileResult?.stackName || 'daemondeck'}-freebsd-bundle.sh`, script);
        showToast('Downloaded FreeBSD provisioning bundle (.sh).');
        break;
      }
      case 'deploy-oci': {
        const currentMode = ui.transpilerMode;
        const prevJids = new Set((ui.backend?.jails || []).map((j) => j.jid));
        ui.busyLabel = currentMode === 'dockerfile-yaml' ? 'Creating & launching stack...' : 'Deploying...';
        renderMainOnly();
        const res = await api.deploy(
          currentMode,
          ui.sourceCode,
          ui.stackNameInput.trim() || undefined
        );
        if (res.state) ui.backend = res.state;
        ui.busyLabel = null;
        const created = extractCreatedJails(res, prevJids);
        if (currentMode === 'dockerfile-yaml') {
          navigateTo({ nav: 'stacks' });
        } else if (currentMode === 'dockerfile' && created.length > 0) {
          ui.justDeployedJid = created[0].jid;
          navigateTo(
            { nav: 'jails', jailJid: created[0].jid, jailTab: 'overview' },
            { keepJustDeployed: true }
          );
        } else {
          renderFull();
        }
        const launchedName =
          (res.stack as { name?: string } | undefined)?.name || ui.stackNameInput || 'stack';
        showToast(
          currentMode === 'dockerfile-yaml'
            ? `Created & launched docker-file.yaml stack "${launchedName}" in isolated VNET Jails.`
            : currentMode === 'compose'
              ? `Deployed Compose stack "${launchedName}" and wrote disk artifacts.`
              : `Provisioned FreeBSD VNET Jail and wrote disk artifacts.`
        );
        break;
      }

      // Jails
      case 'jail-state-filter':
        ui.jailStateFilter = (btn.dataset.state as ClientUIState['jailStateFilter']) || 'ALL';
        renderMainOnly();
        break;
      case 'bulk-jail': {
        const op = btn.dataset.op as
          | 'start'
          | 'stop'
          | 'restart'
          | 'pause'
          | 'resume'
          | 'kill'
          | 'remove';
        const jids = [...ui.selectedJids];
        if (jids.length === 0) return;
        const res = await api.bulkJailAction(jids, op);
        if (res.state) ui.backend = res.state;
        if (op === 'remove') ui.selectedJids.clear();
        renderFull();
        showToast(`Executed "${op}" across ${jids.length} jail(s).`);
        break;
      }
      case 'jail-op': {
        const jid = Number(btn.dataset.jid);
        const op = btn.dataset.op as
          | 'start'
          | 'stop'
          | 'restart'
          | 'pause'
          | 'resume'
          | 'kill'
          | 'recreate'
          | 'remove';
        const res = await api.jailAction(jid, op);
        if (res.state) ui.backend = res.state;
        if (op === 'remove') {
          ui.selectedJids.delete(jid);
          if (ui.inspectorJid === jid) ui.inspectorJid = null;
          if (ui.activeJailJid === jid) {
            navigateTo({ nav: 'jails', jailJid: null });
            showToast(`Jail #${jid}: removed.`);
            break;
          }
        }
        renderFull();
        showToast(`Jail #${jid}: ${op} completed.`);
        break;
      }
      case 'jail-duplicate': {
        const jid = Number(btn.dataset.jid);
        const prevJids = new Set((ui.backend?.jails || []).map((j) => j.jid));
        const res = await api.duplicateJail(jid);
        if (res.state) ui.backend = res.state;
        const created = extractCreatedJails(res, prevJids);
        if (ui.activeJailJid != null && created.length > 0) {
          navigateTo({ nav: 'jails', jailJid: created[0].jid, jailTab: 'overview' });
        } else {
          renderFull();
        }
        showToast(`Cloned Jail #${jid} with fresh VNET epair and ZFS dataset.`);
        break;
      }
      case 'jail-snapshot': {
        const jid = Number(btn.dataset.jid);
        const res = await api.snapshotJail(jid);
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(`Created ZFS snapshot for Jail #${jid}.`);
        break;
      }
      case 'jail-rollback': {
        const jid = Number(btn.dataset.jid);
        const snap = btn.dataset.snap || '';
        const res = await api.rollbackSnapshot(jid, snap);
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(`Rolled back Jail #${jid} to ${snap}.`);
        break;
      }

      // Routed Jail Detail & Inspector
      case 'inspect-jail': {
        const jid = Number(btn.dataset.jid);
        const tab = (btn.dataset.tab as InspectorTab) || 'overview';
        ui.inspectorJid = null;
        navigateTo({ nav: 'jails', jailJid: jid, jailTab: tab });
        break;
      }
      case 'jail-detail-tab': {
        const jid = Number(btn.dataset.jid) || ui.activeJailJid;
        const tab = (btn.dataset.tab as InspectorTab) || 'overview';
        if (jid != null) {
          navigateTo({ nav: 'jails', jailJid: jid, jailTab: tab }, { keepJustDeployed: true });
        }
        break;
      }
      case 'dismiss-just-deployed':
        ui.justDeployedJid = null;
        renderMainOnly();
        break;
      case 'inspector-tab':
        ui.inspectorTab = (btn.dataset.tab as InspectorTab) || 'overview';
        renderOverlaysOnly();
        break;
      case 'close-inspector':
        ui.inspectorJid = null;
        renderOverlaysOnly();
        break;

      // Terminal
      case 'open-terminal': {
        const rawJid = btn.dataset.jid;
        ui.terminalTargetJid = rawJid ? Number(rawJid) : null;
        ui.terminalOpen = true;
        ui.terminalHistory = [];
        renderOverlaysOnly();
        break;
      }
      case 'close-terminal':
        ui.terminalOpen = false;
        renderOverlaysOnly();
        break;
      case 'terminal-clear':
        ui.terminalHistory = [];
        renderOverlaysOnly();
        break;
      case 'terminal-quick':
        await execTerminalCommand(btn.dataset.cmd || '');
        break;

      // Reboot & Help
      case 'open-reboot':
        ui.rebootModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'close-reboot':
        ui.rebootModalOpen = false;
        renderOverlaysOnly();
        break;
      case 'confirm-reboot': {
        const res = await api.runUserPolicy('Scheduled graceful FreeBSD host reboot (quiesce jails + zfs sync)');
        if (res.state) ui.backend = res.state;
        ui.rebootModalOpen = false;
        renderFull();
        showToast('Graceful host reboot logged to syslog.', 'info');
        break;
      }
      case 'open-help':
        ui.helpModalOpen = true;
        renderOverlaysOnly();
        break;
      case 'close-help':
        ui.helpModalOpen = false;
        renderOverlaysOnly();
        break;

      // Stacks
      case 'stack-op': {
        const id = btn.dataset.id || '';
        const op = btn.dataset.op as 'start' | 'stop' | 'restart';
        const res = await api.stackAction(id, op);
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(`Stack ${op} executed.`);
        break;
      }
      case 'stack-edit-toggle': {
        const id = btn.dataset.id || '';
        if (ui.editingStackId === id) {
          ui.editingStackId = null;
        } else {
          const st = ui.backend?.stacks.find((s) => s.id === id);
          if (st) {
            ui.editingStackId = id;
            ui.editingStackYaml = st.rawYaml;
          }
        }
        renderMainOnly();
        break;
      }
      case 'stack-delete': {
        const res = await api.deleteStack(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Compose stack torn down.');
        break;
      }

      // Catalog & Templates
      case 'catalog-cat':
        ui.catalogCategory = btn.dataset.cat || 'All';
        renderMainOnly();
        break;
      case 'delete-template': {
        const res = await api.deleteTemplate(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed base template.');
        break;
      }

      // Networks
      case 'delete-network': {
        const res = await api.deleteNetwork(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Deleted VNET bridge.');
        break;
      }
      case 'detach-network': {
        const res = await api.detachNetwork(btn.dataset.bridge || '', Number(btn.dataset.jid));
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Detached interface from VNET bridge.');
        break;
      }

      // Volumes
      case 'snap-volume': {
        const res = await api.snapshotVolume(btn.dataset.ds || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(`Created ZFS snapshot on ${btn.dataset.ds}.`);
        break;
      }
      case 'delete-volume': {
        const res = await api.deleteVolume(btn.dataset.ds || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(`Destroyed ZFS dataset ${btn.dataset.ds}.`);
        break;
      }

      // PF Firewall
      case 'pf-toggle': {
        const res = await api.togglePfRule(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Updated PF ruleset and regenerated /etc/pf.conf.');
        break;
      }
      case 'pf-delete': {
        const res = await api.deletePfRule(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Deleted PF rule and regenerated /etc/pf.conf.');
        break;
      }

      // Daemons
      case 'daemon-op': {
        const res = await api.daemonAction(btn.dataset.id || '', btn.dataset.op || 'reload');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(`service ${btn.dataset.id} ${btn.dataset.op} succeeded.`);
        break;
      }
      case 'check-all-daemons': {
        const res = await api.checkAllDaemons();
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Verified all host rc.d services.');
        break;
      }

      // Artifacts & Go Backend
      case 'open-artifact': {
        const rel = btn.dataset.path || '';
        if (rel) await openArtifactFile(rel);
        break;
      }
      case 'open-go-file': {
        const rel = btn.dataset.path || '';
        if (rel) await openGoBackendFile(rel);
        break;
      }
      case 'open-ops-file': {
        const rel = btn.dataset.path || '';
        if (rel) await openOpsScriptFile(rel);
        break;
      }
      case 'open-agent-doc': {
        ui.aiOpen = false;
        navigateTo({ nav: 'scripts' });
        await ensureOpsFilesLoaded('AGENT.md');
        break;
      }

      // AI Assistant
      case 'open-ai':
        ui.aiOpen = true;
        renderOverlaysOnly();
        document.getElementById('dd-ai-input')?.focus();
        break;
      case 'close-ai':
        ui.aiOpen = false;
        renderOverlaysOnly();
        break;
      case 'ai-clear':
        ui.aiMessages = [];
        ui.aiError = null;
        renderOverlaysOnly();
        break;
      case 'ai-quick': {
        const p = btn.dataset.prompt || '';
        if (p) await sendAiPrompt(p);
        break;
      }
      case 'ai-load-code': {
        const rawMode = btn.dataset.mode;
        const code = btn.dataset.code || '';
        const mode: TranspilerMode =
          rawMode === 'dockerfile-yaml' || rawMode === 'compose' || rawMode === 'dockerfile'
            ? rawMode
            : detectClientOciMode(code);
        if (code) {
          ui.transpilerMode = mode;
          ui.sourceCode = code;
          if (mode === 'compose' || mode === 'dockerfile-yaml') {
            const nameMatch = code.match(/^\s*name\s*:\s*["']?([a-zA-Z0-9._-]+)["']?/m);
            ui.stackNameInput = nameMatch ? nameMatch[1] : '';
          } else {
            ui.stackNameInput = '';
          }
          ui.aiOpen = false;
          navigateTo({ nav: 'transpiler' });
          await runServerTranspile();
          const modeLabel =
            mode === 'dockerfile-yaml'
              ? 'docker-file.yaml'
              : mode === 'compose'
                ? 'docker-compose.yml'
                : 'Dockerfile';
          showToast(`Loaded AI-generated ${modeLabel} into transpiler.`);
        }
        break;
      }

      // Syslog & Sessions
      case 'log-filter':
        ui.logFilter = (btn.dataset.filter as ClientUIState['logFilter']) || 'ALL';
        renderMainOnly();
        break;
      case 'export-logs': {
        const lines = (ui.backend?.logs || [])
          .map((l) => `${l.timestamp} [${l.level}] ${l.message}`)
          .join('\n');
        downloadTextFile('daemondeck-freebsd-syslog.log', lines);
        showToast('Exported syslog stream.');
        break;
      }
      case 'kill-session': {
        const res = await api.killSession(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Terminated TTY session.');
        break;
      }

      // Environments
      case 'select-env': {
        const res = await api.selectEnvironment(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Switched active FreeBSD endpoint.');
        break;
      }
      case 'delete-env': {
        const res = await api.deleteEnvironment(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed endpoint.');
        break;
      }

      // Platform Host Settings & Multi-Model AI
      case 'open-ai-settings':
        ui.aiOpen = false;
        navigateTo({ nav: 'settings', settingsTab: 'ai' });
        break;

      case 'settings-tab': {
        const tab = (btn.dataset.tab as SettingsTabId) || 'general';
        navigateTo({ nav: 'settings', settingsTab: tab });
        break;
      }

      case 'settings-toggle-docker-registry': {
        const res = await api.toggleDockerRegistry(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        await loadDockerConfigPreview();
        renderFull();
        showToast('Updated container registry status.');
        break;
      }

      case 'settings-delete-docker-registry': {
        const res = await api.deleteDockerRegistry(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        await loadDockerConfigPreview();
        renderFull();
        showToast('Removed container registry.');
        break;
      }

      case 'copy-docker-config':
        if (ui.dockerConfigPreviewText) {
          await navigator.clipboard?.writeText(ui.dockerConfigPreviewText).catch(() => {});
          showToast('Copied docker-registry.conf to clipboard.');
        }
        break;

      case 'settings-toggle-policy': {
        const res = await api.toggleAutoscalePolicy(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        await loadWatchdogPreview();
        renderFull();
        showToast('Updated autoscale / health policy state.');
        break;
      }

      case 'settings-delete-policy': {
        const res = await api.deleteAutoscalePolicy(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        await loadWatchdogPreview();
        renderFull();
        showToast('Deleted autoscale / health policy.');
        break;
      }

      case 'settings-probe-policy': {
        const id = btn.dataset.id || '';
        const scenario = (btn.dataset.scenario || 'http-500') as
          | 'healthy-200'
          | 'http-500'
          | 'http-503'
          | 'timeout'
          | 'overload-cpu'
          | 'overload-ram'
          | 'overload-hdd';
        const res = await api.probeAutoscalePolicy(id, scenario);
        if (res.state) ui.backend = res.state;
        await loadWatchdogPreview();
        renderFull();
        const ev = res.event as { actionTaken?: string } | undefined;
        showToast(ev?.actionTaken || `Executed ${scenario} probe.`);
        break;
      }

      case 'copy-watchdog-script':
        if (ui.watchdogPreviewText) {
          await navigator.clipboard?.writeText(ui.watchdogPreviewText).catch(() => {});
          showToast('Copied autoscale-watchdog.sh to clipboard.');
        }
        break;

      case 'settings-select-proxy': {
        const engine = btn.dataset.engine || '';
        if (!engine) break;
        const res = await api.setProxyEngine(engine);
        if (res.state) ui.backend = res.state;
        ui.sslPreviewEngine = engine as ReverseProxyEngine;
        renderFull();
        showToast(`Switched primary reverse proxy to ${engine}.`);
        break;
      }

      case 'settings-ssl-preview-engine': {
        const engine = (btn.dataset.engine as ReverseProxyEngine) || 'nginx';
        ui.sslPreviewEngine = engine;
        ui.sslPreviewMode = 'engine-config';
        await loadSslPreview(engine);
        break;
      }

      case 'settings-ssl-preview-mode': {
        ui.sslPreviewMode = btn.dataset.mode === 'acme-script' ? 'acme-script' : 'engine-config';
        if (!ui.sslPreviewScript) {
          await loadSslPreview(ui.sslPreviewEngine);
        } else {
          renderMainOnly();
        }
        break;
      }

      case 'settings-ssl-renew': {
        const res = await api.renewSslCertificate(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        await loadSslPreview(ui.sslPreviewEngine);
        renderFull();
        showToast("Renewed Let's Encrypt certificate and updated deploy hook.");
        break;
      }

      case 'settings-ssl-toggle-autorenew': {
        const res = await api.toggleSslAutoRenew(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Updated certificate auto-renew schedule.');
        break;
      }

      case 'settings-ssl-delete': {
        const res = await api.deleteSslCertificate(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        await loadSslPreview(ui.sslPreviewEngine);
        renderFull();
        showToast('Removed certificate record and regenerated FreeBSD SSL artifacts.');
        break;
      }

      case 'open-ssl-guide': {
        navigateTo({ nav: 'scripts' });
        await ensureOpsFilesLoaded('docs/SSL_PROXY_GUIDE.md');
        break;
      }

      case 'download-ssl-guide': {
        const dl = await api.downloadProtected('/api/ssl-guide', 'SSL_PROXY_GUIDE.md');
        downloadTextFile(dl.filename, dl.content);
        showToast('Downloaded SSL_PROXY_GUIDE.md.');
        break;
      }

      case 'settings-svc-filter':
        ui.serviceCategoryFilter =
          (btn.dataset.filter as ClientUIState['serviceCategoryFilter']) || 'all';
        renderMainOnly();
        break;

      case 'settings-svc-toggle': {
        const id = btn.dataset.id || '';
        const op = btn.dataset.op === 'remove' ? 'remove' : 'install';
        const res = await api.serviceAction(id, op);
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(op === 'install' ? 'Installed FreeBSD service package.' : 'Removed FreeBSD service package.');
        break;
      }

      case 'settings-delete-custom-install': {
        const res = await api.deleteCustomInstall(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed custom source package.');
        break;
      }

      case 'settings-delete-ai-endpoint': {
        const res = await api.deleteAiEndpoint(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed AI endpoint.');
        break;
      }

      case 'settings-test-alert': {
        const channel = (btn.dataset.channel as 'email' | 'telegram' | 'both') || 'both';
        const res = await api.testAlert(channel);
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Dispatched test alert (see status summary).', 'info');
        break;
      }

      case 'settings-toggle-user': {
        const res = await api.toggleScopedUser(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Updated scoped user account status.');
        break;
      }

      case 'settings-delete-user': {
        const res = await api.deleteScopedUser(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed scoped user account.');
        break;
      }

      case 'settings-toggle-repo': {
        const res = await api.togglePkgRepo(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Updated repository status and regenerated pkg config.');
        break;
      }

      case 'settings-delete-repo': {
        const res = await api.deletePkgRepo(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed repository.');
        break;
      }

      case 'settings-backup-run': {
        const res = await api.runBackupNow();
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('ZFS backup archive created and queued for remotes.');
        break;
      }

      case 'settings-backup-prune': {
        const res = await api.pruneBackupsNow();
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Applied backup rotation and retention pruning.');
        break;
      }

      case 'settings-backup-upload': {
        const res = await api.uploadPendingBackups();
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Synced pending backup archives to enabled remotes.');
        break;
      }

      case 'settings-toggle-remote': {
        const res = await api.toggleBackupRemote(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Updated remote backup destination.');
        break;
      }

      case 'settings-delete-remote': {
        const res = await api.deleteBackupRemote(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Removed remote backup destination.');
        break;
      }

      case 'settings-delete-backup': {
        const res = await api.deleteBackupRecord(btn.dataset.id || '');
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Deleted backup archive record.');
        break;
      }
    }
  } catch (err) {
    ui.busyLabel = null;
    showToast(err instanceof Error ? err.message : 'Action failed', 'err');
  }
});

appRoot.addEventListener('change', async (e) => {
  const el = e.target as HTMLInputElement | HTMLSelectElement;

  if (el.dataset.select === 'ai-area') {
    const val = el.value as AiWorkspaceArea;
    if (val === 'thinking' || val === 'working' || val === 'audit' || val === 'triage') {
      ui.aiArea = val;
      renderOverlaysOnly();
    }
    return;
  }

  if (el.dataset.select === 'ssl-challenge-mode') {
    const val = el.value as SslChallengeMode;
    if (val === 'direct-http01' || val === 'direct-tls-alpn01' || val === 'behind-cloud-dns01') {
      ui.sslFormChallengeMode = val;
      renderMainOnly();
    }
    return;
  }

  if (el.dataset.select === 'preset') {
    const preset = ui.presets.find((p) => p.id === el.value);
    if (preset) {
      ui.selectedPresetId = preset.id;
      ui.transpilerMode = preset.mode;
      ui.sourceCode = preset.content;
      ui.stackNameInput = preset.stackName || preset.defaultJailName || '';
      renderMainOnly();
      await runServerTranspile();
    }
    return;
  }

  if (el.dataset.select === 'autoscale-target-type' && el instanceof HTMLSelectElement) {
    ui.autoscaleFormTargetType = el.value === 'domain' ? 'domain' : 'jail';
    renderMainOnly();
    return;
  }

  if (el.dataset.file === 'oci-upload' && el instanceof HTMLInputElement && el.files?.[0]) {
    const file = el.files[0];
    const text = await file.text();
    ui.transpilerMode = detectClientOciMode(text, file.name);
    ui.sourceCode = text;
    const yamlNameMatch = text.match(/^\s*name\s*:\s*["']?([a-zA-Z0-9._-]+)["']?/m);
    ui.stackNameInput =
      (ui.transpilerMode !== 'dockerfile' && yamlNameMatch ? yamlNameMatch[1] : '') ||
      file.name.replace(/\.(ya?ml|txt|dockerfile)$/i, '') ||
      'uploaded-stack';
    renderMainOnly();
    await runServerTranspile();
    showToast(`Loaded "${file.name}" (${ui.transpilerMode}).`, 'info');
    return;
  }

  if (el.dataset.checkbox === 'jails-all' && el instanceof HTMLInputElement) {
    const backend = ui.backend;
    if (!backend) return;
    if (el.checked) {
      backend.jails.forEach((j) => ui.selectedJids.add(j.jid));
    } else {
      ui.selectedJids.clear();
    }
    renderMainOnly();
    return;
  }

  if (el.dataset.checkbox === 'jail-row' && el instanceof HTMLInputElement) {
    const jid = Number(el.dataset.jid);
    if (el.checked) ui.selectedJids.add(jid);
    else ui.selectedJids.delete(jid);
    renderMainOnly();
  }
});

appRoot.addEventListener('input', (e) => {
  const el = e.target as HTMLInputElement | HTMLTextAreaElement;

  if (el.dataset.input === 'global-search') {
    ui.searchQuery = el.value;
    renderMainOnly();
    return;
  }

  if (el.dataset.input === 'stack-name') {
    ui.stackNameInput = el.value;
    if (transpileTimer) window.clearTimeout(transpileTimer);
    transpileTimer = window.setTimeout(() => void runServerTranspile(true), 250);
    return;
  }

  if (el.dataset.input === 'oci-source') {
    ui.sourceCode = el.value;
    if (transpileTimer) window.clearTimeout(transpileTimer);
    transpileTimer = window.setTimeout(() => void runServerTranspile(true), 280);
  }
});

appRoot.addEventListener('submit', async (e) => {
  const form = e.target as HTMLFormElement;
  const kind = form.dataset.form;
  if (!kind) return;
  e.preventDefault();

  const fd = new FormData(form);
  try {
    switch (kind) {
      case 'auth-setup': {
        const username = String(fd.get('username') || 'admin').trim();
        const password = String(fd.get('password') || '');
        const confirmPassword = String(fd.get('confirmPassword') || '');
        const setupToken = String(fd.get('setupToken') || '').trim();
        if (password !== confirmPassword) {
          ui.authError = 'Passwords do not match.';
          renderFull();
          return;
        }
        ui.authSubmitting = true;
        ui.authError = null;
        renderFull();
        try {
          const res = await api.setupAdmin(username, password, setupToken || undefined);
          if (res.ok && res.token) {
            setAuthToken(res.token);
            ui.authConfigured = true;
            ui.authSetupTokenRequired = false;
            ui.authAuthenticated = true;
            ui.authUsername = res.username || username;
            ui.authError = null;
            ui.authSubmitting = false;
            await loadControlPlaneState();
            return;
          }
          ui.authError = res.error || 'Setup failed.';
        } catch (err) {
          ui.authError = err instanceof Error ? err.message : 'Setup failed.';
        } finally {
          ui.authSubmitting = false;
          if (!ui.authAuthenticated) renderFull();
        }
        break;
      }

      case 'auth-login': {
        const username = String(fd.get('username') || 'admin').trim();
        const password = String(fd.get('password') || '');
        ui.authSubmitting = true;
        ui.authError = null;
        renderFull();
        try {
          const res = await api.loginAdmin(username, password);
          if (res.ok && res.token) {
            setAuthToken(res.token);
            ui.authConfigured = true;
            ui.authAuthenticated = true;
            ui.authUsername = res.username || username;
            ui.authError = null;
            ui.authSubmitting = false;
            await loadControlPlaneState();
            return;
          }
          ui.authError = res.error || 'Invalid credentials.';
        } catch (err) {
          ui.authError = err instanceof Error ? err.message : 'Invalid credentials.';
        } finally {
          ui.authSubmitting = false;
          if (!ui.authAuthenticated) renderFull();
        }
        break;
      }

      case 'ai-chat': {
        const prompt = String(fd.get('prompt') || '');
        form.reset();
        await sendAiPrompt(prompt);
        break;
      }

      case 'terminal-exec': {
        const cmd = String(fd.get('command') || '');
        form.reset();
        await execTerminalCommand(cmd);
        break;
      }

      case 'add-domain': {
        const sourceMode = String(fd.get('sourceMode') || 'existing') as 'existing' | 'oci';
        const ociSource = String(fd.get('ociSource') || '');
        const ociMode = detectClientOciMode(ociSource);
        const res = await api.addDomain({
          domain: String(fd.get('domain') || ''),
          sourceMode,
          targetJailJid: fd.get('targetJailJid') ? Number(fd.get('targetJailJid')) : undefined,
          upstreamPort: Number(fd.get('upstreamPort') || 8080),
          ociMode,
          ociSource: sourceMode === 'oci' ? ociSource : undefined,
          stackName: String(fd.get('stackName') || '') || undefined,
          ssl: fd.get('ssl') === 'on',
          forceHttps: fd.get('forceHttps') === 'on',
          http2: fd.get('http2') === 'on',
          websockets: fd.get('websockets') === 'on',
          basicAuthEnabled: fd.get('basicAuthEnabled') === 'on',
          basicAuthUser: String(fd.get('basicAuthUser') || ''),
          basicAuthPassword: String(fd.get('basicAuthPassword') || ''),
        });
        if (res.state) ui.backend = res.state;
        ui.domainModalOpen = false;
        ui.editingDomainId = null;
        renderFull();
        showToast(
          sourceMode === 'oci'
            ? 'Installed jailed service and configured Nginx domain route.'
            : 'Configured Nginx proxy domain route.'
        );
        break;
      }

      case 'edit-domain': {
        const id = form.dataset.id || '';
        const res = await api.updateDomain(id, {
          domain: String(fd.get('domain') || ''),
          targetJailJid: fd.get('targetJailJid') ? Number(fd.get('targetJailJid')) : undefined,
          upstreamPort: Number(fd.get('upstreamPort') || 8080),
          ssl: fd.get('ssl') === 'on',
          forceHttps: fd.get('forceHttps') === 'on',
          http2: fd.get('http2') === 'on',
          websockets: fd.get('websockets') === 'on',
          basicAuthEnabled: fd.get('basicAuthEnabled') === 'on',
          basicAuthUser: String(fd.get('basicAuthUser') || ''),
        });
        if (res.state) ui.backend = res.state;
        ui.domainModalOpen = false;
        ui.editingDomainId = null;
        renderFull();
        showToast('Saved Nginx proxy domain settings.');
        break;
      }

      case 'add-jail': {
        const deployMode = String(fd.get('deployMode') || 'oci') as DeployMode;
        const bindMode = String(fd.get('bindMode') || 'local') as 'local' | 'vnet' | 'all';
        const bindAddress = String(fd.get('bindAddress') || '').trim() || undefined;
        const portAuthEnabled = fd.get('portAuthEnabled') === 'on';
        const portAuthUser = String(fd.get('portAuthUser') || 'ops');
        const portAuthPassword = String(fd.get('portAuthPassword') || '');

        const rawName = String(fd.get('name') || '').trim();
        const dockerImage = String(fd.get('dockerImage') || '').trim();
        const dockerTag = String(fd.get('dockerTag') || 'latest').trim();
        const ociSource = String(fd.get('ociSource') || '');
        const baseTemplate = String(fd.get('baseTemplate') || '');

        // Save draft so "Back to Configuration" restores user inputs if provisioning fails
        ui.addJailDraft = {
          name: rawName,
          hostPort: String(fd.get('hostPort') || ''),
          ociSource,
          dockerImage,
          dockerTag,
          dockerPort: String(fd.get('dockerPort') || ''),
          originImage: String(fd.get('originImage') || ''),
          baseTemplate,
          bridgeIface: String(fd.get('bridgeIface') || ''),
          cmd: String(fd.get('cmd') || ''),
          ports: String(fd.get('ports') || ''),
          cpuLimitPct: String(fd.get('cpuLimitPct') || ''),
          memLimitMb: String(fd.get('memLimitMb') || ''),
          hddLimitGb: String(fd.get('hddLimitGb') || ''),
          readOnlyRoot: fd.get('readOnlyRoot') === 'on',
          bindMode,
          bindAddress: bindAddress || '',
          portAuthEnabled,
          portAuthUser,
        };

        const targetLabel =
          rawName ||
          (deployMode === 'docker-hub'
            ? dockerImage.split('/').pop() || 'docker-jail'
            : 'jailed-system');
        const subtitle =
          deployMode === 'docker-hub'
            ? `${dockerImage || 'nginx'}:${dockerTag || 'latest'}`
            : deployMode === 'oci'
              ? detectClientOciMode(ociSource)
              : baseTemplate || '14.1-RELEASE-base';

        const prevJids = new Set((ui.backend?.jails || []).map((j) => j.jid));
        ui.deployProgress = createDeployProgress(deployMode, targetLabel, subtitle);
        renderOverlaysOnly();

        const sleep = (ms: number) => new Promise<void>((resolve) => window.setTimeout(resolve, ms));

        const apiPromise =
          deployMode === 'docker-hub'
            ? api.deployDockerImage({
                image: dockerImage,
                tag: dockerTag,
                name: rawName || undefined,
                port: Number(fd.get('dockerPort') || 80),
                hostPort: Number(fd.get('hostPort') || 8080),
                cpuLimitPct: Number(fd.get('cpuLimitPct') || 200),
                memLimitMb: Number(fd.get('memLimitMb') || 1024),
                hddLimitGb: Number(fd.get('hddLimitGb') || 20),
                bindMode,
                bindAddress,
                portAuthEnabled,
                portAuthUser,
                portAuthPassword,
              })
            : deployMode === 'oci'
              ? (() => {
                  const mode = detectClientOciMode(ociSource);
                  const hostPortRaw = Number(fd.get('hostPort') || 0);
                  return api.deploy(mode, ociSource, rawName || undefined, {
                    bindMode,
                    bindAddress,
                    hostPort: hostPortRaw > 0 ? hostPortRaw : undefined,
                    portAuthEnabled,
                    portAuthUser,
                    portAuthPassword,
                  });
                })()
              : api.createJail({
                  name: rawName,
                  originImage: String(fd.get('originImage') || ''),
                  baseTemplate,
                  bridgeIface: String(fd.get('bridgeIface') || ''),
                  cmd: String(fd.get('cmd') || ''),
                  ports: String(fd.get('ports') || ''),
                  cpuLimitPct: Number(fd.get('cpuLimitPct') || 200),
                  memLimitMb: Number(fd.get('memLimitMb') || 2048),
                  hddLimitGb: Number(fd.get('hddLimitGb') || 25),
                  readOnlyRoot: fd.get('readOnlyRoot') === 'on',
                  bindMode,
                  bindAddress,
                  portAuthEnabled,
                  portAuthUser,
                  portAuthPassword,
                });

        // Capture API settlement immediately so unhandled rejection never occurs while stepping UI
        type SettledDeploy =
          | { ok: true; res: Awaited<typeof apiPromise> }
          | { ok: false; err: string };
        let settledEarlyErr: string | null = null;
        const trackedPromise: Promise<SettledDeploy> = apiPromise.then(
          (res): SettledDeploy => ({ ok: true, res }),
          (err): SettledDeploy => {
            const msg = err instanceof Error ? err.message : 'Provisioning request failed.';
            settledEarlyErr = msg;
            return { ok: false, err: msg };
          }
        );

        const stageLogs = [
          '[ok] Manifest validated and host preconditions verified.',
          '[ok] ZFS dataset allocated and mountpoints prepared.',
          '[ok] Generated /etc/jail.conf.d, rc.d supervisor, and fstab.',
          '[ok] VNET bridge epair attached and PF rules reloaded.',
        ];

        for (let stepIdx = 1; stepIdx <= 4; stepIdx += 1) {
          await sleep(270);
          if (settledEarlyErr) break;
          if (!ui.deployProgress || !ui.addJailModalOpen) break;
          ui.deployProgress = advanceDeployStep(ui.deployProgress, stepIdx, stageLogs[stepIdx - 1]);
          renderOverlaysOnly();
        }

        const settled = await trackedPromise;

        if (!settled.ok) {
          if (ui.deployProgress) {
            ui.deployProgress = failDeployProgress(
              ui.deployProgress,
              settled.err || 'Provisioning failed on FreeBSD host.'
            );
            renderOverlaysOnly();
          }
          showToast(settled.err || 'Failed to deploy jailed system.', 'err');
          break;
        }

        const settledRes = settled.res;
        if (settledRes.state) ui.backend = settledRes.state;
        const createdJails = extractCreatedJails(settledRes, prevJids);
        const primaryJail = createdJails[0] || ui.backend?.jails[0] || null;

        if (primaryJail && ui.deployProgress) {
          ui.deployProgress = completeDeployProgress(
            ui.deployProgress,
            {
              jid: primaryJail.jid,
              name: primaryJail.name,
              ip: primaryJail.vnet[0]?.ip,
              bridge: primaryJail.vnet[0]?.bridge,
              zfsDataset: primaryJail.zfsDataset,
            },
            createdJails.length || 1
          );
          renderOverlaysOnly();
          showToast(`Provisioned "${primaryJail.name}" (#${primaryJail.jid}) — opening jail view.`);
          deployRedirectTimer = window.setTimeout(() => {
            finalizeDeployRedirect(primaryJail.jid);
          }, 700);
        } else {
          ui.addJailModalOpen = false;
          ui.deployProgress = null;
          ui.addJailDraft = null;
          navigateTo({ nav: 'jails', jailJid: null });
          showToast('Provisioned jailed system and updated FreeBSD disk artifacts.');
        }
        break;
      }

      case 'docker-hub-search': {
        const q = String(fd.get('query') || '').trim();
        await runDockerHubSearch(q, false);
        break;
      }

      case 'update-stack': {
        const id = form.dataset.id || '';
        const rawYaml = String(fd.get('rawYaml') || '');
        const res = await api.updateStack(id, rawYaml);
        if (res.state) ui.backend = res.state;
        ui.editingStackId = null;
        renderFull();
        showToast('Re-transpiled and redeployed stack.');
        break;
      }

      case 'deploy-catalog': {
        const id = form.dataset.id || '';
        const stackName = String(fd.get('stackName') || '');
        const res = await api.deployCatalog(id, stackName);
        if (res.state) ui.backend = res.state;
        navigateTo({ nav: 'stacks' });
        showToast(`Deployed "${stackName}" into isolated VNET Jails.`);
        break;
      }

      case 'pull-template': {
        const res = await api.pullTemplate({
          name: String(fd.get('name') || ''),
          release: String(fd.get('release') || ''),
          kind: String(fd.get('kind') || 'freebsd-release') as
            | 'freebsd-release'
            | 'linuxulator-abi'
            | 'oci-dockerfile',
          sourceDockerfile: String(fd.get('sourceDockerfile') || '') || undefined,
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Template pulled and persisted.');
        break;
      }

      case 'create-network': {
        const res = await api.createNetwork({
          name: String(fd.get('name') || ''),
          subnet: String(fd.get('subnet') || ''),
          internalOnly: fd.get('internalOnly') === 'on',
          mtu: Number(fd.get('mtu') || 1500),
        });
        if (res.state) ui.backend = res.state;
        ui.networkModalOpen = false;
        renderFull();
        showToast('Created VNET bridge and updated PF rules.');
        break;
      }

      case 'attach-network': {
        const bridgeId = form.dataset.bridge || '';
        const jid = Number(fd.get('jid'));
        const res = await api.attachNetwork(bridgeId, jid);
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast(`Attached Jail #${jid} to VNET bridge.`);
        break;
      }

      case 'create-volume': {
        const res = await api.createVolume({
          name: String(fd.get('name') || ''),
          compression: String(fd.get('compression') || 'lz4') as 'lz4' | 'zstd' | 'off',
          recordsize: String(fd.get('recordsize') || '128k'),
          quotaGb: Number(fd.get('quotaGb') || 50),
        });
        if (res.state) ui.backend = res.state;
        ui.volumeModalOpen = false;
        renderFull();
        showToast('Created ZFS dataset volume.');
        break;
      }

      case 'add-pf': {
        const res = await api.addPfRule({
          action: String(fd.get('action') || 'block'),
          direction: String(fd.get('direction') || 'in'),
          iface: String(fd.get('iface') || 'bridge1'),
          proto: String(fd.get('proto') || 'tcp'),
          src: String(fd.get('src') || 'any'),
          dst: String(fd.get('dst') || 'any'),
          port: String(fd.get('port') || '*'),
          comment: String(fd.get('comment') || ''),
        });
        if (res.state) ui.backend = res.state;
        ui.pfModalOpen = false;
        renderFull();
        showToast('Added PF rule and regenerated /etc/pf.conf.');
        break;
      }

      case 'edit-pf': {
        const id = form.dataset.id || '';
        const res = await api.updatePfRule(id, {
          order: Number(fd.get('order') || 10),
          action: String(fd.get('action') || 'block'),
          direction: String(fd.get('direction') || 'in'),
          iface: String(fd.get('iface') || 'bridge1'),
          proto: String(fd.get('proto') || 'tcp'),
          src: String(fd.get('src') || 'any'),
          dst: String(fd.get('dst') || 'any'),
          port: String(fd.get('port') || '*'),
          comment: String(fd.get('comment') || ''),
        });
        if (res.state) ui.backend = res.state;
        ui.pfModalOpen = false;
        ui.editingPfRuleId = null;
        renderFull();
        showToast('Updated PF rule and regenerated /etc/pf.conf.');
        break;
      }

      case 'add-env': {
        const res = await api.addEnvironment({
          name: String(fd.get('name') || ''),
          hostname: String(fd.get('hostname') || ''),
          endpointUrl: String(fd.get('endpointUrl') || ''),
          zpool: String(fd.get('zpool') || 'zroot'),
          freebsdRelease: String(fd.get('freebsdRelease') || '14.1-RELEASE-p2'),
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Registered new FreeBSD endpoint.');
        break;
      }

      case 'update-settings': {
        const res = await api.updateSettings({
          zpool: String(fd.get('zpool') || 'zroot'),
          baseRelease: String(fd.get('baseRelease') || '14.1-RELEASE-base'),
          defaultPfPolicy: String(fd.get('defaultPfPolicy') || 'block-all-default') as
            | 'block-all-default'
            | 'allow-outbound',
          linuxulatorEnabled: fd.get('linuxulatorEnabled') === 'on',
          enforceRctl: fd.get('enforceRctl') === 'on',
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Saved core host defaults.');
        break;
      }

      case 'settings-add-custom-install': {
        const res = await api.addCustomInstall({
          name: String(fd.get('name') || ''),
          sourceType: String(fd.get('sourceType') || 'github'),
          url: String(fd.get('url') || ''),
          installMethod: String(fd.get('installMethod') || 'git-build'),
          installTarget: String(fd.get('installTarget') || 'host'),
          sha256: String(fd.get('sha256') || '').trim() || undefined,
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Added custom source and updated services-install.sh.');
        break;
      }

      case 'settings-ai-routing': {
        const res = await api.updateAiRouting({
          thinking: String(fd.get('thinking') || ''),
          working: String(fd.get('working') || ''),
          audit: String(fd.get('audit') || ''),
          triage: String(fd.get('triage') || ''),
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Saved multi-model area routing.');
        break;
      }

      case 'settings-add-ai-endpoint': {
        const res = await api.saveAiEndpoint({
          name: String(fd.get('name') || ''),
          provider: String(fd.get('provider') || 'gemini'),
          model: String(fd.get('model') || ''),
          baseUrl: String(fd.get('baseUrl') || '').trim(),
          apiKeyEnvVar: String(fd.get('apiKeyEnvVar') || '').trim(),
          thinkingLevel: String(fd.get('thinkingLevel') || 'low'),
          enabled: true,
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Registered new AI model endpoint.');
        break;
      }

      case 'settings-alerts': {
        const existingRules = ui.backend?.settings.alerts.rules || [];
        const rules = existingRules.map((r) => ({
          ...r,
          email: fd.get(`rule_email_${r.event}`) === 'on',
          telegram: fd.get(`rule_tg_${r.event}`) === 'on',
        }));
        const res = await api.updateAlerts({
          adminEmail: String(fd.get('adminEmail') || ''),
          ccEmails: String(fd.get('ccEmails') || ''),
          mailTransport: String(fd.get('mailTransport') || 'local-postfix'),
          smtpHost: String(fd.get('smtpHost') || ''),
          smtpPort: Number(fd.get('smtpPort') || 587),
          smtpFrom: String(fd.get('smtpFrom') || ''),
          smtpUserEnvVar: String(fd.get('smtpUserEnvVar') || 'SMTP_USER'),
          smtpPassEnvVar: String(fd.get('smtpPassEnvVar') || 'SMTP_PASS'),
          smtpUseTls: fd.get('smtpUseTls') === 'on',
          telegramEnabled: fd.get('telegramEnabled') === 'on',
          telegramChatId: String(fd.get('telegramChatId') || ''),
          telegramBotTokenEnvVar: String(fd.get('telegramBotTokenEnvVar') || 'TELEGRAM_BOT_TOKEN'),
          telegramSilent: fd.get('telegramSilent') === 'on',
          rules,
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Saved Email & Telegram alert settings.');
        break;
      }

      case 'settings-logs': {
        const res = await api.updateLogRotation({
          syslogLevel: String(fd.get('syslogLevel') || 'info'),
          schedule: String(fd.get('schedule') || 'daily'),
          maxSizeMb: Number(fd.get('maxSizeMb') || 50),
          retainCount: Number(fd.get('retainCount') || 14),
          retainDays: Number(fd.get('retainDays') || 30),
          compression: String(fd.get('compression') || 'zstd'),
          rotateJails: fd.get('rotateJails') === 'on',
          rotatePflog: fd.get('rotatePflog') === 'on',
          rotateProxy: fd.get('rotateProxy') === 'on',
          rotateAudit: fd.get('rotateAudit') === 'on',
          remoteSyslogTarget: String(fd.get('remoteSyslogTarget') || ''),
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Saved log rotation settings and regenerated newsyslog.conf.');
        break;
      }

      case 'settings-add-user': {
        const allowedDomains = fd.getAll('allowedDomains').map(String).filter(Boolean);
        const allowedStacks = fd.getAll('allowedStacks').map(String).filter(Boolean);
        const role = String(fd.get('role') || 'domain-operator');
        const res = await api.addScopedUser({
          username: String(fd.get('username') || ''),
          email: String(fd.get('email') || ''),
          role,
          allowedDomains,
          allowedStacks,
          permissions: {
            editStacks: fd.get('perm_editStacks') === 'on',
            manageDomains: fd.get('perm_manageDomains') === 'on',
            controlJails: fd.get('perm_controlJails') === 'on',
            viewLogsAndShell: fd.get('perm_viewLogsAndShell') === 'on',
            manageFirewall: fd.get('perm_manageFirewall') === 'on',
            manageHostSettings: role === 'admin',
          },
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Created scoped operator account.');
        break;
      }

      case 'settings-policies': {
        const res = await api.updatePolicies({
          defaultDenyInboundPf: fd.get('defaultDenyInboundPf') === 'on',
          blockPrivilegedContainers: fd.get('blockPrivilegedContainers') === 'on',
          requireHttpsTls13: fd.get('requireHttpsTls13') === 'on',
          requirePortBasicAuth: fd.get('requirePortBasicAuth') === 'on',
          enforceReadOnlyWebRoot: fd.get('enforceReadOnlyWebRoot') === 'on',
          autoSnapshotBeforeDeploy: fd.get('autoSnapshotBeforeDeploy') === 'on',
          maxFailedLogins: Number(fd.get('maxFailedLogins') || 5),
          sessionTimeoutHours: Number(fd.get('sessionTimeoutHours') || 12),
          allowedAdminCidrs: String(fd.get('allowedAdminCidrs') || ''),
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Saved security & deployment policy rules.');
        break;
      }

      case 'settings-add-repo': {
        const res = await api.addPkgRepo({
          name: String(fd.get('name') || ''),
          ecosystem: String(fd.get('ecosystem') || 'freebsd-pkg'),
          url: String(fd.get('url') || ''),
          mirrorType: String(fd.get('mirrorType') || 'srv'),
          signatureType: String(fd.get('signatureType') || 'fingerprints'),
          priority: Number(fd.get('priority') || 25),
          enabled: true,
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Added package repository and regenerated repo config.');
        break;
      }

      case 'settings-backups': {
        const res = await api.updateBackups({
          enabled: fd.get('enabled') === 'on',
          schedule: String(fd.get('schedule') || 'daily'),
          timeUtc: String(fd.get('timeUtc') || '03:15'),
          compression: String(fd.get('compression') || 'zstd'),
          encryptArchives: fd.get('encryptArchives') === 'on',
          encryptionEnvVar: String(fd.get('encryptionEnvVar') || 'BACKUP_ENCRYPTION_PASSPHRASE'),
          includeJails: fd.get('includeJails') === 'on',
          includeVolumes: fd.get('includeVolumes') === 'on',
          includeConfigs: fd.get('includeConfigs') === 'on',
          includeProxyCerts: fd.get('includeProxyCerts') === 'on',
          keepDaily: Number(fd.get('keepDaily') || 7),
          keepWeekly: Number(fd.get('keepWeekly') || 4),
          keepMonthly: Number(fd.get('keepMonthly') || 3),
          deleteLocalAfterDays: Number(fd.get('deleteLocalAfterDays') || 30),
          deleteRemoteAfterDays: Number(fd.get('deleteRemoteAfterDays') || 90),
          maxLocalStorageGb: Number(fd.get('maxLocalStorageGb') || 250),
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Saved backup rotation & retention policy.');
        break;
      }

      case 'settings-add-remote': {
        const res = await api.addBackupRemote({
          name: String(fd.get('name') || ''),
          provider: String(fd.get('provider') || 'gdrive'),
          remotePath: String(fd.get('remotePath') || ''),
          authEnvVar: String(fd.get('authEnvVar') || '').trim(),
          bandwidthLimitMbps: Number(fd.get('bandwidthLimitMbps') || 25),
          uploadAfterBackup: fd.get('uploadAfterBackup') === 'on',
          autoPruneRemote: fd.get('autoPruneRemote') === 'on',
          enabled: true,
        });
        if (res.state) ui.backend = res.state;
        renderFull();
        showToast('Added remote backup upload target.');
        break;
      }

      case 'settings-ssl-global': {
        const res = await api.updateSslSettings({
          acmeEmail: String(fd.get('acmeEmail') || ''),
          caProvider: String(fd.get('caProvider') || 'letsencrypt-prod'),
          keyType: String(fd.get('keyType') || 'ec-256'),
          renewBeforeDays: Number(fd.get('renewBeforeDays') || 30),
          realIpHeader: String(fd.get('realIpHeader') || 'CF-Connecting-IP'),
          defaultDnsProvider: String(fd.get('defaultDnsProvider') || 'cloudflare'),
          defaultDnsEnvVar: String(fd.get('defaultDnsEnvVar') || 'CF_API_TOKEN'),
          trustedProxyCidrs: String(fd.get('trustedProxyCidrs') || ''),
          behindCloudDefault: fd.get('behindCloudDefault') === 'on',
          trustCloudflareIps: fd.get('trustCloudflareIps') === 'on',
          proxyProtocolV2: fd.get('proxyProtocolV2') === 'on',
          autoRenewEnabled: fd.get('autoRenewEnabled') === 'on',
        });
        if (res.state) ui.backend = res.state;
        await loadSslPreview(ui.sslPreviewEngine);
        renderFull();
        showToast("Saved global Let's Encrypt & Behind-Cloud settings.");
        break;
      }

      case 'settings-ssl-issue': {
        const res = await api.issueSslCertificate({
          primaryDomain: String(fd.get('primaryDomain') || ''),
          sans: String(fd.get('sans') || ''),
          challengeMode: String(fd.get('challengeMode') || 'behind-cloud-dns01'),
          proxyEngine: String(fd.get('proxyEngine') || 'active'),
          dnsProvider: String(fd.get('dnsProvider') || '') || undefined,
          dnsApiEnvVar: String(fd.get('dnsApiEnvVar') || '') || undefined,
          forceHttps: fd.get('forceHttps') === 'on',
          hstsEnabled: fd.get('hstsEnabled') === 'on',
          http2Enabled: fd.get('http2Enabled') === 'on',
          autoRenew: fd.get('autoRenew') === 'on',
        });
        if (res.state) ui.backend = res.state;
        await loadSslPreview(ui.sslPreviewEngine);
        renderFull();
        showToast("Issued Let's Encrypt certificate and updated engine TLS config.");
        break;
      }

      case 'settings-update-docker': {
        const res = await api.updateDockerSettings({
          dockerHubUsername: String(fd.get('dockerHubUsername') || ''),
          dockerHubTokenEnvVar: String(fd.get('dockerHubTokenEnvVar') || 'DOCKER_HUB_TOKEN'),
          registryMirrorUrl: String(fd.get('registryMirrorUrl') || ''),
          httpProxy: String(fd.get('httpProxy') || ''),
          httpsProxy: String(fd.get('httpsProxy') || ''),
          noProxy: String(fd.get('noProxy') || ''),
          maxConcurrentPulls: Number(fd.get('maxConcurrentPulls') || 3),
          pullTimeoutSec: Number(fd.get('pullTimeoutSec') || 120),
        });
        if (res.state) ui.backend = res.state;
        await loadDockerConfigPreview();
        renderFull();
        showToast('Saved Docker registry token env & pull proxy settings.');
        break;
      }

      case 'settings-add-docker-registry': {
        const res = await api.addDockerRegistry({
          name: String(fd.get('name') || ''),
          url: String(fd.get('url') || ''),
          username: String(fd.get('username') || ''),
          tokenEnvVar: String(fd.get('tokenEnvVar') || 'PRIVATE_REGISTRY_TOKEN'),
          isDefault: fd.get('isDefault') === 'on',
          insecureSkipTls: fd.get('insecureSkipTls') === 'on',
        });
        if (res.state) ui.backend = res.state;
        await loadDockerConfigPreview();
        renderFull();
        showToast('Added custom OCI registry and updated docker-registry.conf.');
        break;
      }

      case 'settings-update-autoscale-global': {
        const res = await api.updateAutoscaleGlobal({
          watchdogEnabled: fd.get('watchdogEnabled') === 'on',
          defaultCheckIntervalSec: Number(fd.get('defaultCheckIntervalSec') || 15),
          maxHostReplicasTotal: Number(fd.get('maxHostReplicasTotal') || 16),
          loadBalanceStrategy: String(fd.get('loadBalanceStrategy') || 'least-conn'),
        });
        if (res.state) ui.backend = res.state;
        await loadWatchdogPreview();
        renderFull();
        showToast('Updated minimal K8s watchdog controller settings.');
        break;
      }

      case 'settings-save-autoscale-policy': {
        const res = await api.saveAutoscalePolicy({
          name: String(fd.get('name') || ''),
          targetType: String(fd.get('targetType') || 'jail'),
          targetId: String(fd.get('targetId') || ''),
          cpuLimitPct: Number(fd.get('cpuLimitPct') || 200),
          cpuTriggerPct: Number(fd.get('cpuTriggerPct') || 80),
          ramLimitMb: Number(fd.get('ramLimitMb') || 2048),
          ramTriggerPct: Number(fd.get('ramTriggerPct') || 85),
          hddLimitGb: Number(fd.get('hddLimitGb') || 25),
          hddTriggerPct: Number(fd.get('hddTriggerPct') || 90),
          onLimitReached: String(fd.get('onLimitReached') || 'spawn-replica'),
          minReplicas: Number(fd.get('minReplicas') || 1),
          maxReplicas: Number(fd.get('maxReplicas') || 4),
          cooldownSec: Number(fd.get('cooldownSec') || 60),
          healthCheckEnabled: fd.get('healthCheckEnabled') === 'on',
          healthProtocol: String(fd.get('healthProtocol') || 'http'),
          healthPath: String(fd.get('healthPath') || '/healthz'),
          healthPort: Number(fd.get('healthPort') || 8080),
          failureThreshold: Number(fd.get('failureThreshold') || 2),
          triggerMode: String(fd.get('triggerMode') || '5xx'),
          unhealthyStatusCodes: String(fd.get('unhealthyStatusCodes') || '500,502,503,504'),
          onUnhealthy: String(fd.get('onUnhealthy') || 'spawn-replica'),
        });
        if (res.state) ui.backend = res.state;
        await loadWatchdogPreview();
        renderFull();
        showToast('Armed autoscale, resource limit & health check policy.');
        break;
      }
    }
  } catch (err) {
    showToast(err instanceof Error ? err.message : 'Operation failed', 'err');
  }
});

async function runDockerHubSearch(query: string, inModal: boolean): Promise<void> {
  ui.dockerSearchQuery = query;
  ui.dockerSearchLoading = true;
  if (inModal) renderOverlaysOnly();
  else renderMainOnly();
  try {
    const res = await api.searchDockerHub(query);
    ui.dockerSearchResults = res.results || [];
    ui.dockerSearchSource = res.source;
    if (inModal && ui.dockerSearchResults.length > 0 && !ui.selectedDockerImage) {
      ui.selectedDockerImage = ui.dockerSearchResults[0];
    }
  } catch (err) {
    showToast(err instanceof Error ? err.message : 'Docker Hub search failed', 'err');
  } finally {
    ui.dockerSearchLoading = false;
    if (inModal) renderOverlaysOnly();
    else renderMainOnly();
  }
}

async function loadDockerConfigPreview(): Promise<void> {
  try {
    const res = await api.getDockerConfigPreview();
    ui.dockerConfigPreviewText = res.config;
  } catch (err) {
    ui.dockerConfigPreviewText = `# Preview error: ${err instanceof Error ? err.message : String(err)}`;
  }
  if (ui.activeNav === 'settings' && ui.settingsTab === 'docker') renderMainOnly();
}

async function loadWatchdogPreview(): Promise<void> {
  try {
    const res = await api.getWatchdogPreview();
    ui.watchdogPreviewText = res.script;
  } catch (err) {
    ui.watchdogPreviewText = `# Preview error: ${err instanceof Error ? err.message : String(err)}`;
  }
  if (ui.activeNav === 'settings' && ui.settingsTab === 'autoscale') renderMainOnly();
}

async function loadSslPreview(engine?: ReverseProxyEngine): Promise<void> {
  const target = engine || ui.backend?.settings.activeProxyEngine || 'nginx';
  ui.sslPreviewEngine = target;
  ui.sslPreviewLoading = true;
  if (ui.activeNav === 'settings' && ui.settingsTab === 'ssl') renderMainOnly();
  try {
    const res = await api.getSslPreview(target);
    ui.sslPreviewConfig = res.config;
    ui.sslPreviewScript = res.acmeScript;
  } catch (err) {
    ui.sslPreviewConfig = `# Preview error: ${err instanceof Error ? err.message : String(err)}`;
    ui.sslPreviewScript = ui.sslPreviewConfig;
  } finally {
    ui.sslPreviewLoading = false;
    if (ui.activeNav === 'settings' && ui.settingsTab === 'ssl') renderMainOnly();
  }
}

// Browser history back/forward routing sync
window.addEventListener('popstate', () => {
  const parsed = parseRoute(window.location.pathname);
  ui.activeNav = parsed.nav;
  ui.activeJailJid = parsed.jailJid;
  ui.activeJailTab = parsed.jailTab;
  if (parsed.nav === 'settings' && parsed.settingsTab) {
    ui.settingsTab = parsed.settingsTab;
  }
  ui.mobileNavOpen = false;
  if (ui.justDeployedJid !== ui.activeJailJid) {
    ui.justDeployedJid = null;
  }
  syncDocumentTitle();
  if (ui.authAuthenticated && ui.backend) {
    renderFull();
    triggerRouteSideEffects(ui.activeNav, ui.settingsTab);
  }
});

// Keyboard shortcuts
window.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    const search = document.getElementById('dd-global-search') as HTMLInputElement | null;
    search?.focus();
  } else if (e.key === 'Escape') {
    let changed = false;
    if (ui.inspectorJid != null) { ui.inspectorJid = null; changed = true; }
    if (ui.aiOpen) { ui.aiOpen = false; changed = true; }
    if (ui.terminalOpen) { ui.terminalOpen = false; changed = true; }
    if (ui.addJailModalOpen && ui.deployProgress?.status !== 'running') {
      if (deployRedirectTimer) {
        window.clearTimeout(deployRedirectTimer);
        deployRedirectTimer = null;
      }
      ui.addJailModalOpen = false;
      ui.deployProgress = null;
      changed = true;
    }
    if (ui.domainModalOpen) { ui.domainModalOpen = false; ui.editingDomainId = null; changed = true; }
    if (ui.pfModalOpen) { ui.pfModalOpen = false; ui.editingPfRuleId = null; changed = true; }
    if (ui.networkModalOpen) { ui.networkModalOpen = false; changed = true; }
    if (ui.volumeModalOpen) { ui.volumeModalOpen = false; changed = true; }
    if (ui.rebootModalOpen) { ui.rebootModalOpen = false; changed = true; }
    if (ui.helpModalOpen) { ui.helpModalOpen = false; changed = true; }
    if (changed) renderOverlaysOnly();
  }
});

async function loadControlPlaneState(): Promise<void> {
  ui.loading = true;
  renderFull();
  try {
    const initial = await api.getState();
    ui.backend = initial.state;
    ui.presets = initial.presets;
    ui.catalog = initial.catalog;

    const defaultPreset = ui.presets[0];
    if (defaultPreset) {
      ui.selectedPresetId = defaultPreset.id;
      ui.transpilerMode = defaultPreset.mode;
      ui.sourceCode = defaultPreset.content;
      ui.stackNameInput = defaultPreset.stackName || defaultPreset.defaultJailName || '';
    }

    // Apply current browser URL route (supports deep links like /jails/101 or /settings/docker)
    const route = parseRoute(window.location.pathname);
    ui.activeNav = route.nav;
    ui.activeJailJid = route.jailJid;
    ui.activeJailTab = route.jailTab;
    if (route.nav === 'settings' && route.settingsTab) {
      ui.settingsTab = route.settingsTab;
    }
    const canonicalPath = buildRoutePath({
      nav: ui.activeNav,
      jailJid: ui.activeJailJid,
      jailTab: ui.activeJailTab,
      settingsTab: ui.activeNav === 'settings' ? ui.settingsTab : null,
    });
    if (window.location.pathname !== canonicalPath) {
      window.history.replaceState({ path: canonicalPath }, '', canonicalPath);
    }

    ui.loading = false;
    syncDocumentTitle();
    renderFull();
    triggerRouteSideEffects(ui.activeNav, ui.settingsTab);
    await runServerTranspile();
  } catch (err) {
    ui.loading = false;
    if (ui.authAuthenticated) {
      showToast(
        `Failed to load control plane state: ${err instanceof Error ? err.message : String(err)}`,
        'err'
      );
    }
  }
}

setOnUnauthorized(() => {
  ui.authAuthenticated = false;
  ui.authError = 'Your session expired or was revoked. Please sign in again.';
  ui.backend = null;
  renderFull();
});

async function init(): Promise<void> {
  syncDocumentTitle();
  renderFull();
  try {
    const status = await api.getAuthStatus();
    ui.authChecked = true;
    ui.authConfigured = status.configured;
    ui.authEnvOverride = status.envOverride;
    ui.authSetupTokenRequired = Boolean(status.setupTokenRequired);
    ui.authAuthenticated = status.authenticated;
    ui.authUsername = status.username || 'admin';
    if (status.authenticated) {
      await loadControlPlaneState();
    } else {
      ui.loading = false;
      renderFull();
    }
  } catch (err) {
    ui.authChecked = true;
    ui.loading = false;
    ui.authError = err instanceof Error ? err.message : 'Unable to reach DaemonDeck auth endpoint.';
    renderFull();
  }
}

void init();
