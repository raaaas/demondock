import type { JailRecord } from '../types/freebsd';

export type DeployMode = 'oci' | 'docker-hub' | 'custom';
export type DeployStepStatus = 'pending' | 'active' | 'done' | 'error';

export interface DeployProgressStep {
  id: string;
  label: string;
  detail: string;
  command: string;
  status: DeployStepStatus;
}

export interface DeployProgressState {
  status: 'running' | 'completed' | 'failed';
  mode: DeployMode;
  targetName: string;
  subtitle: string;
  percent: number;
  steps: DeployProgressStep[];
  logs: string[];
  error: string | null;
  createdJailJid: number | null;
  createdJailName: string | null;
  createdJailCount: number;
}

export function createDeployProgress(
  mode: DeployMode,
  targetName: string,
  subtitle: string
): DeployProgressState {
  const safeTarget = targetName.trim() || 'new-jail';

  const steps: DeployProgressStep[] =
    mode === 'docker-hub'
      ? [
          {
            id: 'registry',
            label: 'Resolve OCI registry manifest & pull layers',
            detail: `Fetching ${subtitle || safeTarget} metadata & digest`,
            command: `oci-pull --verify ${subtitle || safeTarget}`,
            status: 'active',
          },
          {
            id: 'zfs',
            label: 'Allocate ZFS dataset & apply disk quota',
            detail: `Creating zroot/jails/${safeTarget} with lz4 compression`,
            command: `zfs create -o compression=lz4 zroot/jails/${safeTarget}`,
            status: 'pending',
          },
          {
            id: 'transpile',
            label: 'Transpile OCI image to jail.conf & rc.d supervisor',
            detail: 'Generating /etc/jail.conf.d, fstab & daemon(8) wrapper',
            command: `daemondeck transpile --target=${safeTarget}`,
            status: 'pending',
          },
          {
            id: 'vnet',
            label: 'Attach VNET epair interface & update PF ruleset',
            detail: 'Wiring bridge epair, bind address & NAT/rdr forwarding',
            command: `ifconfig epair create && pfctl -f /etc/pf.conf`,
            status: 'pending',
          },
          {
            id: 'boot',
            label: 'Boot isolated FreeBSD jail & verify readiness',
            detail: 'Starting rc.d supervised process & checking health status',
            command: `service jail onestart ${safeTarget} && jls -j ${safeTarget}`,
            status: 'pending',
          },
        ]
      : mode === 'oci'
        ? [
            {
              id: 'parse',
              label: 'Parse & validate OCI / YAML definition',
              detail: `Inspecting directives, exposed ports & volume mounts for ${safeTarget}`,
              command: `daemondeck validate --name=${safeTarget}`,
              status: 'active',
            },
            {
              id: 'artifacts',
              label: 'Generate FreeBSD jail.conf, rc.d & fstab manifests',
              detail: 'Translating container instructions to native FreeBSD configs',
              command: `daemondeck transpile --write /etc/jail.conf.d/${safeTarget}.conf`,
              status: 'pending',
            },
            {
              id: 'zfs',
              label: 'Provision ZFS datasets & nullfs volume mounts',
              detail: `Cloning base template into zroot/jails/${safeTarget}`,
              command: `zfs clone zroot/templates/base@init zroot/jails/${safeTarget}`,
              status: 'pending',
            },
            {
              id: 'network',
              label: 'Wire VNET bridge epairs, /etc/hosts & PF rules',
              detail: 'Assigning isolated subnet IP and reloading packet filter',
              command: `pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf`,
              status: 'pending',
            },
            {
              id: 'boot',
              label: 'Launch jailed system & materialize disk artifacts',
              detail: 'Booting VNET jail and verifying daemon(8) PID',
              command: `bastille start ${safeTarget}`,
              status: 'pending',
            },
          ]
        : [
            {
              id: 'template',
              label: 'Clone FreeBSD base template on ZFS',
              detail: `Cloning ${subtitle || '14.1-RELEASE-base'} into zroot/jails/${safeTarget}`,
              command: `zfs clone zroot/templates/base@latest zroot/jails/${safeTarget}`,
              status: 'active',
            },
            {
              id: 'rctl',
              label: 'Apply rctl CPU/RAM limits & ZFS storage quota',
              detail: 'Enforcing kernel resource ceilings via rctl(8)',
              command: `rctl -a jail:${safeTarget}:pcpu:deny=...`,
              status: 'pending',
            },
            {
              id: 'vnet',
              label: 'Create VNET epair interface & bind target IP',
              detail: 'Attaching epair to if_bridge(4) & updating PF rdr table',
              command: `ifconfig bridge0 addm epair0a && pfctl -f /etc/pf.conf`,
              status: 'pending',
            },
            {
              id: 'config',
              label: 'Write /etc/jail.conf.d & rc.d service script',
              detail: 'Persisting jail manifest and daemon(8) supervisor to disk',
              command: `install -m 0755 rc.d/${safeTarget} /usr/local/etc/rc.d/`,
              status: 'pending',
            },
            {
              id: 'boot',
              label: 'Start FreeBSD jail & verify running state',
              detail: 'Launching isolated jail and registering in control plane',
              command: `service jail onestart ${safeTarget}`,
              status: 'pending',
            },
          ];

  return {
    status: 'running',
    mode,
    targetName: safeTarget,
    subtitle,
    percent: 12,
    steps,
    logs: [`[init] Provisioning workflow started for "${safeTarget}" (${mode})`, `$ ${steps[0].command}`],
    error: null,
    createdJailJid: null,
    createdJailName: null,
    createdJailCount: 0,
  };
}

export function advanceDeployStep(
  state: DeployProgressState,
  stepIndex: number,
  logLine?: string
): DeployProgressState {
  const total = state.steps.length;
  const clamped = Math.max(0, Math.min(stepIndex, total - 1));
  const steps: DeployProgressStep[] = state.steps.map((s, idx) => ({
    ...s,
    status: idx < clamped ? 'done' : idx === clamped ? 'active' : 'pending',
  }));

  const percent = Math.min(92, Math.round(((clamped + 0.45) / total) * 100));
  const nextLogs = [...state.logs];
  if (logLine) nextLogs.push(logLine);
  if (steps[clamped] && clamped > 0) {
    nextLogs.push(`$ ${steps[clamped].command}`);
  }

  return {
    ...state,
    status: 'running',
    percent,
    steps,
    logs: nextLogs,
  };
}

export function completeDeployProgress(
  state: DeployProgressState,
  createdJail: { jid: number; name: string; ip?: string; bridge?: string; zfsDataset?: string },
  createdCount = 1
): DeployProgressState {
  const steps: DeployProgressStep[] = state.steps.map((s) => ({
    ...s,
    status: 'done',
  }));
  const detailParts = [
    `JID #${createdJail.jid}`,
    createdJail.ip ? `IP ${createdJail.ip}` : null,
    createdJail.bridge ? `Bridge ${createdJail.bridge}` : null,
    createdJail.zfsDataset ? `ZFS ${createdJail.zfsDataset}` : null,
  ].filter(Boolean);

  return {
    ...state,
    status: 'completed',
    percent: 100,
    steps,
    createdJailJid: createdJail.jid,
    createdJailName: createdJail.name,
    createdJailCount: createdCount,
    logs: [
      ...state.logs,
      `[ok] Spawned "${createdJail.name}" (${detailParts.join(' · ')})`,
      createdCount > 1
        ? `[ok] Stack ready (${createdCount} jails provisioned). Redirecting to /jails/${createdJail.jid}...`
        : `[ok] Provisioning complete. Redirecting to /jails/${createdJail.jid}...`,
    ],
  };
}

export function failDeployProgress(
  state: DeployProgressState,
  errorMessage: string
): DeployProgressState {
  const activeIdx = state.steps.findIndex((s) => s.status === 'active');
  const targetIdx = activeIdx >= 0 ? activeIdx : Math.max(0, state.steps.length - 1);
  const steps: DeployProgressStep[] = state.steps.map((s, idx) => ({
    ...s,
    status: idx === targetIdx ? 'error' : s.status,
  }));

  return {
    ...state,
    status: 'failed',
    error: errorMessage,
    steps,
    logs: [...state.logs, `[err] Deployment aborted: ${errorMessage}`],
  };
}

export function extractCreatedJails(
  response: { jail?: unknown; jails?: unknown; state?: { jails?: JailRecord[] } },
  previousJids: ReadonlySet<number>
): JailRecord[] {
  if (Array.isArray(response.jails) && response.jails.length > 0) {
    return response.jails as JailRecord[];
  }
  if (response.jail && typeof response.jail === 'object' && 'jid' in response.jail) {
    return [response.jail as JailRecord];
  }
  const all = response.state?.jails || [];
  const added = all.filter((j) => !previousJids.has(j.jid));
  return added;
}
