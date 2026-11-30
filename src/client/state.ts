import type {
  BackendState,
  CatalogApp,
  DockerSearchResultItem,
  NavSection,
  ReverseProxyEngine,
  SettingsTabId,
  SslChallengeMode,
  TranspileResult,
  TranspilerMode,
  TranspilerPreset,
} from '../types/freebsd';
import type { DeployProgressState } from './deployProgress';

export type OutputTab = 'jailconf' | 'rcd' | 'fstab' | 'pf' | 'zfs';
export type InspectorTab = 'overview' | 'logs' | 'jailconf' | 'rcd' | 'fstab' | 'snapshots' | 'json';

export interface AddJailFormDraft {
  name?: string;
  hostPort?: string;
  ociSource?: string;
  dockerImage?: string;
  dockerTag?: string;
  dockerPort?: string;
  originImage?: string;
  baseTemplate?: string;
  bridgeIface?: string;
  cmd?: string;
  ports?: string;
  cpuLimitPct?: string;
  memLimitMb?: string;
  hddLimitGb?: string;
  readOnlyRoot?: boolean;
  bindMode?: string;
  bindAddress?: string;
  portAuthEnabled?: boolean;
  portAuthUser?: string;
}

export interface TerminalEntry {
  prompt: string;
  command: string;
  output: string;
}

export interface AiChatItem {
  role: 'user' | 'model';
  text: string;
}

export interface GoBackendFile {
  relativePath: string;
  sizeBytes: number;
}

export interface OpsScriptFile {
  relativePath: string;
  category: string;
  description: string;
  sizeBytes: number;
}

export interface ClientUIState {
  loading: boolean;
  busyLabel: string | null;
  activeNav: NavSection;
  mobileNavOpen: boolean;
  searchQuery: string;

  // Admin Authentication (in-memory Bearer session)
  authChecked: boolean;
  authConfigured: boolean;
  authEnvOverride: boolean;
  authSetupTokenRequired: boolean;
  authAuthenticated: boolean;
  authUsername: string | null;
  authError: string | null;
  authSubmitting: boolean;

  // Backend synced state
  backend: BackendState | null;
  presets: TranspilerPreset[];
  catalog: CatalogApp[];

  // OCI -> FreeBSD Transpiler Workbench
  transpilerMode: TranspilerMode;
  selectedPresetId: string;
  sourceCode: string;
  stackNameInput: string;
  outputTab: OutputTab;
  transpileResult: TranspileResult | null;
  transpiling: boolean;

  // Portainer Jails Table
  selectedJids: Set<number>;
  jailStateFilter: 'ALL' | 'Running' | 'Paused' | 'Stopped';

  // Stacks View
  editingStackId: string | null;
  editingStackYaml: string;

  // Catalog View
  catalogCategory: string;

  // Artifacts Browser
  selectedArtifactPath: string | null;
  selectedArtifactContent: string;
  artifactLoading: boolean;

  // Go Backend Browser
  goFiles: GoBackendFile[];
  selectedGoPath: string | null;
  selectedGoContent: string;
  goLoading: boolean;

  // FreeBSD Ops Scripts & AGENT.md Browser
  opsFiles: OpsScriptFile[];
  selectedOpsPath: string | null;
  selectedOpsContent: string;
  opsLoading: boolean;

  // Syslog Filter
  logFilter: 'ALL' | 'JAILS' | 'PF LOG' | 'DAEMONS';

  // AI FreeBSD SRE Assistant Drawer
  aiOpen: boolean;
  aiLoading: boolean;
  aiError: string | null;
  aiMessages: AiChatItem[];
  aiArea: 'thinking' | 'working' | 'audit' | 'triage';

  // Host & Platform Settings Workspace
  settingsTab: SettingsTabId;
  serviceCategoryFilter: 'all' | 'reverse-proxy' | 'apache-ecosystem';
  sslPreviewEngine: ReverseProxyEngine;
  sslPreviewMode: 'engine-config' | 'acme-script';
  sslPreviewConfig: string;
  sslPreviewScript: string;
  sslPreviewLoading: boolean;
  sslFormChallengeMode: SslChallengeMode;

  // Direct Docker Hub Search & Autoscale Watchdog Previews
  dockerSearchQuery: string;
  dockerSearchResults: DockerSearchResultItem[];
  dockerSearchSource: 'docker-hub-live' | 'cached-catalog' | '';
  dockerSearchLoading: boolean;
  selectedDockerImage: DockerSearchResultItem | null;
  dockerConfigPreviewText: string;
  watchdogPreviewText: string;
  autoscaleFormTargetType: 'jail' | 'domain';

  // Routed Jail Detail View (/jails/:jid)
  activeJailJid: number | null;
  activeJailTab: InspectorTab;
  justDeployedJid: number | null;

  // Drawers & Modals
  inspectorJid: number | null;
  inspectorTab: InspectorTab;
  terminalOpen: boolean;
  terminalTargetJid: number | null; // null = host root
  terminalHistory: TerminalEntry[];
  addJailModalOpen: boolean;
  addJailMode: 'oci' | 'custom' | 'docker-hub';
  addJailDraft: AddJailFormDraft | null;
  deployProgress: DeployProgressState | null;
  domainModalOpen: boolean;
  editingDomainId: string | null;
  domainSourceMode: 'existing' | 'oci';
  pfModalOpen: boolean;
  editingPfRuleId: string | null;
  networkModalOpen: boolean;
  volumeModalOpen: boolean;
  overviewShowAllJails: boolean;
  rebootModalOpen: boolean;
  helpModalOpen: boolean;

  // Toast
  toast: { id: number; message: string; tone: 'ok' | 'err' | 'info' } | null;
}
