import type { NavSection, SettingsTabId } from '../types/freebsd';
import type { InspectorTab } from './state';

export interface ParsedRoute {
  nav: NavSection;
  jailJid: number | null;
  jailTab: InspectorTab;
  settingsTab: SettingsTabId | null;
}

const VALID_NAV_SECTIONS: ReadonlySet<NavSection> = new Set<NavSection>([
  'overview',
  'jails',
  'transpiler',
  'stacks',
  'catalog',
  'templates',
  'networks',
  'volumes',
  'pf',
  'daemons',
  'artifacts',
  'scripts',
  'gobackend',
  'events',
  'environments',
  'settings',
]);

const VALID_JAIL_TABS: ReadonlySet<InspectorTab> = new Set<InspectorTab>([
  'overview',
  'logs',
  'jailconf',
  'rcd',
  'fstab',
  'snapshots',
  'json',
]);

const VALID_SETTINGS_TABS: ReadonlySet<SettingsTabId> = new Set<SettingsTabId>([
  'general',
  'services',
  'ssl',
  'docker',
  'autoscale',
  'ai',
  'alerts',
  'logs',
  'access',
  'repos',
  'backups',
]);

const NAV_TITLES: Record<NavSection, string> = {
  overview: 'System Overview',
  jails: 'Containers & Jails',
  transpiler: 'OCI Transpiler',
  stacks: 'Compose Stacks',
  catalog: 'App Templates',
  templates: 'Base Images',
  networks: 'VNET Networks',
  volumes: 'ZFS Volumes',
  pf: 'PF Firewall',
  daemons: 'Host Daemons',
  artifacts: 'Disk Artifacts',
  scripts: 'Server Scripts & Docs',
  gobackend: 'Go Backend',
  events: 'Events & Syslog',
  environments: 'Environments',
  settings: 'Host Settings',
};

export function parseRoute(pathname: string): ParsedRoute {
  const clean = (pathname || '/').split('?')[0].split('#')[0];
  const segments = clean
    .split('/')
    .map((s) => s.trim())
    .filter(Boolean);

  if (segments.length === 0 || segments[0] === 'overview') {
    return {
      nav: 'overview',
      jailJid: null,
      jailTab: 'overview',
      settingsTab: null,
    };
  }

  const head = segments[0].toLowerCase();

  if (head === 'jails') {
    if (segments.length >= 2) {
      const parsedJid = Number(segments[1]);
      if (Number.isInteger(parsedJid) && parsedJid > 0) {
        const rawTab = (segments[2] || 'overview').toLowerCase() as InspectorTab;
        const jailTab: InspectorTab = VALID_JAIL_TABS.has(rawTab) ? rawTab : 'overview';
        return {
          nav: 'jails',
          jailJid: parsedJid,
          jailTab,
          settingsTab: null,
        };
      }
    }
    return {
      nav: 'jails',
      jailJid: null,
      jailTab: 'overview',
      settingsTab: null,
    };
  }

  if (head === 'settings') {
    const rawTab = (segments[1] || 'general').toLowerCase() as SettingsTabId;
    const settingsTab: SettingsTabId = VALID_SETTINGS_TABS.has(rawTab) ? rawTab : 'general';
    return {
      nav: 'settings',
      jailJid: null,
      jailTab: 'overview',
      settingsTab,
    };
  }

  if (VALID_NAV_SECTIONS.has(head as NavSection)) {
    return {
      nav: head as NavSection,
      jailJid: null,
      jailTab: 'overview',
      settingsTab: null,
    };
  }

  return {
    nav: 'overview',
    jailJid: null,
    jailTab: 'overview',
    settingsTab: null,
  };
}

export function buildRoutePath(route: {
  nav: NavSection;
  jailJid?: number | null;
  jailTab?: InspectorTab;
  settingsTab?: SettingsTabId | null;
}): string {
  if (route.nav === 'overview') {
    return '/';
  }
  if (route.nav === 'jails') {
    if (route.jailJid != null && Number.isInteger(route.jailJid) && route.jailJid > 0) {
      const tab = route.jailTab && VALID_JAIL_TABS.has(route.jailTab) ? route.jailTab : 'overview';
      return tab === 'overview' ? `/jails/${route.jailJid}` : `/jails/${route.jailJid}/${tab}`;
    }
    return '/jails';
  }
  if (route.nav === 'settings') {
    const tab =
      route.settingsTab && VALID_SETTINGS_TABS.has(route.settingsTab)
        ? route.settingsTab
        : 'general';
    return tab === 'general' ? '/settings' : `/settings/${tab}`;
  }
  return `/${route.nav}`;
}

export function buildDocumentTitle(route: {
  nav: NavSection;
  jailJid?: number | null;
  jailName?: string | null;
}): string {
  if (route.nav === 'jails' && route.jailJid != null) {
    const label = route.jailName ? `${route.jailName} (#${route.jailJid})` : `Jail #${route.jailJid}`;
    return `${label} · DaemonDeck`;
  }
  const sectionTitle = NAV_TITLES[route.nav] || 'Control Plane';
  return `${sectionTitle} · DaemonDeck`;
}
