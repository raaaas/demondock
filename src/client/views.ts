import type { BackendState, JailRecord, PfRule, ProxyDomain } from '../types/freebsd';
import type { ClientUIState, InspectorTab, OutputTab } from './state';
import { escapeHtml, formatBytes, formatMem, icon } from './dom';
import { renderPlatformSettingsView } from './settingsView';

const ZFS_SEGMENT_COLORS = [
  '#89ceff',
  '#4edea3',
  '#a78bfa',
  '#fbbf24',
  '#f472b6',
  '#ac8889',
];

function getActiveOutputContent(ui: ClientUIState): { filename: string; text: string } {
  const res = ui.transpileResult;
  if (!res) {
    return { filename: 'translating...', text: '# Waiting for backend /api/transpile...' };
  }
  if (!res.ok) {
    return {
      filename: 'transpile-errors.log',
      text: `# Transpilation Errors:\n${res.errors.map((e) => `# [ERR] ${e}`).join('\n')}`,
    };
  }
  switch (ui.outputTab) {
    case 'jailconf':
      return { filename: `/etc/jail.conf.d/${res.stackName}.conf`, text: res.combinedJailConf };
    case 'rcd':
      return { filename: `/usr/local/etc/rc.d/* (daemon(8) supervisor)`, text: res.combinedRcScripts };
    case 'fstab':
      return { filename: `/etc/fstab.* (ZFS + nullfs isolation)`, text: res.combinedFstab };
    case 'pf':
      return { filename: `/etc/pf.conf (VNET bridge isolation + NAT/rdr)`, text: res.combinedPfRules };
    case 'zfs':
      return { filename: `zfs-provision-${res.stackName}.sh`, text: res.zfsProvisionScript };
  }
}

function formatJailBindSummary(j: JailRecord): { primary: string; detail: string } {
  const firstPort = j.ports[0];
  const vnetIp = j.vnet[0]?.ip || 'unassigned';
  const mode = j.bindMode || (firstPort?.hostIp === '127.0.0.1' ? 'local' : firstPort ? 'all' : 'vnet');
  const addr = j.bindAddress || (mode === 'local' ? '127.0.0.1' : mode === 'all' ? '0.0.0.0' : vnetIp);

  if (mode === 'local') {
    const portSuffix = firstPort ? `:${firstPort.hostPort}` : '';
    return {
      primary: `${addr}${portSuffix}`,
      detail: firstPort ? `Localhost → ${vnetIp}:${firstPort.jailPort}` : 'Localhost loopback (lo0)',
    };
  }
  if (mode === 'all') {
    const portSuffix = firstPort ? `:${firstPort.hostPort}` : '';
    return {
      primary: `${addr}${portSuffix}`,
      detail: firstPort ? `Public PF rdr → ${vnetIp}:${firstPort.jailPort}` : 'All interfaces',
    };
  }
  return {
    primary: vnetIp,
    detail: `VNET internal · ${j.vnet[0]?.bridge || 'bridge0'}`,
  };
}

// ==================== ZEN OVERVIEW (3 CALM SECTIONS ONLY) ====================

export function renderOverviewView(ui: ClientUIState): string {
  const backend = ui.backend!;
  const activeEnv =
    backend.environments.find((e) => e.id === backend.activeEnvironmentId) ||
    backend.environments[0];
  const runningJails = backend.jails.filter((j) => j.state === 'Running');
  const totalCpu = backend.jails.reduce((acc, j) => acc + j.cpuPct, 0);
  const totalMemGb = backend.jails.reduce((acc, j) => acc + j.memUsedMb, 0) / 1024;
  const totalZfsUsedGb = backend.datasets.reduce((acc, d) => acc + d.usedGb, 0);
  const totalZfsQuotaGb = backend.datasets.reduce((acc, d) => acc + d.quotaGb, 0);
  const domains = backend.domains || [];
  const activeDomains = domains.filter((d) => d.enabled).length;

  const q = ui.searchQuery.trim().toLowerCase();
  const visibleDomains = domains.filter((d) => {
    if (!q) return true;
    return (
      d.domain.toLowerCase().includes(q) ||
      d.targetJailName.toLowerCase().includes(q) ||
      d.upstreamIp.includes(q)
    );
  });

  const baseJails = ui.overviewShowAllJails ? backend.jails : runningJails;
  const visibleJails = baseJails.filter((j) => {
    if (!q) return true;
    return (
      j.name.toLowerCase().includes(q) ||
      j.originImage.toLowerCase().includes(q) ||
      String(j.jid).includes(q) ||
      (j.bindAddress || '').includes(q) ||
      j.vnet.some((v) => v.ip.includes(q) || v.bridge.includes(q))
    );
  });

  return `
    <div class="space-y-10">
      <!-- 1. System Status Strip -->
      <section aria-label="System Status">
        <div class="flex flex-wrap items-baseline justify-between gap-2 mb-4">
          <div>
            <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">System Overview</h1>
            <p class="text-sm text-[#e5bdbe] mt-1">${escapeHtml(activeEnv?.hostname || 'bsd-prod-node01')} · ${escapeHtml(activeEnv?.freebsdRelease || '14.1-RELEASE-p2')} · ${escapeHtml(activeEnv?.arch || 'amd64')}</p>
          </div>
          <div class="text-xs font-mono text-[#4edea3] tabular-nums">
            Host healthy · ${backend.daemons.filter((d) => d.status === 'active').length}/${backend.daemons.length} daemons active
          </div>
        </div>

        <div class="bg-[#181c24] border border-[#5c3f40] rounded-lg grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#5c3f40]/45">
          <div class="px-6 py-5">
            <div class="text-xs text-[#e5bdbe]">Running Jails</div>
            <div class="mt-2 flex items-baseline gap-2">
              <span class="text-2xl font-semibold text-[#dfe2ee] tabular-nums">${runningJails.length}</span>
              <span class="text-xs font-mono text-[#ac8889] tabular-nums">of ${backend.jails.length} total</span>
            </div>
            <div class="mt-1.5 text-xs font-mono text-[#4edea3] tabular-nums">${totalCpu.toFixed(1)}% rctl CPU</div>
          </div>

          <div class="px-6 py-5">
            <div class="text-xs text-[#e5bdbe]">Memory Allocation</div>
            <div class="mt-2 flex items-baseline gap-2">
              <span class="text-2xl font-semibold text-[#dfe2ee] tabular-nums">${totalMemGb.toFixed(1)}</span>
              <span class="text-xs font-mono text-[#ac8889]">/ ${activeEnv?.ramTotalGb || 32} GB</span>
            </div>
            <div class="mt-1.5 text-xs font-mono text-[#89ceff] tabular-nums">ZFS ARC 98.4% hit</div>
          </div>

          <div class="px-6 py-5">
            <div class="text-xs text-[#e5bdbe]">ZFS Storage (${escapeHtml(backend.settings.zpool)})</div>
            <div class="mt-2 flex items-baseline gap-2">
              <span class="text-2xl font-semibold text-[#dfe2ee] tabular-nums">${totalZfsUsedGb.toFixed(0)}</span>
              <span class="text-xs font-mono text-[#ac8889]">/ ${totalZfsQuotaGb} GB</span>
            </div>
            <div class="mt-1.5 text-xs font-mono text-[#e5bdbe] tabular-nums">${backend.datasets.length} datasets · 0 errors</div>
          </div>

          <div class="px-6 py-5">
            <div class="text-xs text-[#e5bdbe]">Nginx Proxy Domains</div>
            <div class="mt-2 flex items-baseline gap-2">
              <span class="text-2xl font-semibold text-[#dfe2ee] tabular-nums">${activeDomains}</span>
              <span class="text-xs font-mono text-[#ac8889]">of ${domains.length} routes</span>
            </div>
            <div class="mt-1.5 text-xs font-mono text-[#e5bdbe] tabular-nums">${backend.bridges.length} VNET bridges · ${backend.pfRules.filter((r) => r.enabled).length} PF rules</div>
          </div>
        </div>
      </section>

      <!-- 2. Domains (Built-in Nginx Proxy Manager) -->
      <section aria-label="Domains">
        <div class="flex flex-wrap items-end justify-between gap-4 mb-4">
          <div>
            <h2 class="text-base font-semibold text-[#dfe2ee]">Domains</h2>
            <p class="text-sm text-[#e5bdbe] mt-0.5">Built-in Nginx reverse proxy. Attach a domain to an existing jail or install directly from a Dockerfile or Compose YAML.</p>
          </div>
          <button
            data-action="open-add-domain"
            class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 transition-colors cursor-pointer shrink-0"
          >
            ${icon('plus', 'w-3.5 h-3.5')} Add Domain
          </button>
        </div>

        <div class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr class="border-b border-[#5c3f40]/55 text-xs font-medium text-[#ac8889]">
                  <th class="px-6 py-3.5">Domain</th>
                  <th class="px-5 py-3.5">Target Jail &amp; Upstream</th>
                  <th class="px-5 py-3.5">Transport</th>
                  <th class="px-5 py-3.5">Access</th>
                  <th class="px-5 py-3.5">Status</th>
                  <th class="px-6 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-[#5c3f40]/45 text-sm">
                ${
                  visibleDomains.length === 0
                    ? `<tr><td colspan="6" class="px-6 py-10 text-center text-sm text-[#e5bdbe]">No proxy domains configured yet. Click <span class="text-[#dfe2ee] font-medium">Add Domain</span> to publish a jail or deploy from a Dockerfile.</td></tr>`
                    : visibleDomains
                        .map((d: ProxyDomain) => {
                          const transport = [
                            d.ssl ? 'TLS 1.3' : 'HTTP',
                            d.http2 ? 'HTTP/2' : null,
                            d.websockets ? 'WS' : null,
                          ]
                            .filter(Boolean)
                            .join(' · ');
                          return `
                            <tr class="hover:bg-[#1c2028]/70 transition-colors ${d.enabled ? '' : 'opacity-55'}">
                              <td class="px-6 py-4 whitespace-nowrap">
                                <div class="flex items-center gap-2.5">
                                  <span class="text-[#89ceff]">${icon('globe', 'w-4 h-4')}</span>
                                  <div>
                                    <div class="font-medium text-[#dfe2ee] font-mono text-[13px]">${escapeHtml(d.domain)}</div>
                                    <div class="text-xs text-[#ac8889] mt-0.5">${d.forceHttps ? 'HTTPS enforced' : 'HTTP allowed'}</div>
                                  </div>
                                </div>
                              </td>
                              <td class="px-5 py-4 whitespace-nowrap">
                                <button data-action="inspect-jail" data-jid="${d.targetJailJid}" data-tab="overview" class="text-[13px] font-medium text-[#dfe2ee] hover:text-[#89ceff] transition-colors cursor-pointer">${escapeHtml(d.targetJailName)}</button>
                                <div class="font-mono text-xs text-[#89ceff] tabular-nums mt-0.5">${escapeHtml(d.upstreamIp)}:${d.upstreamPort}</div>
                              </td>
                              <td class="px-5 py-4 whitespace-nowrap font-mono text-xs text-[#e5bdbe]">${escapeHtml(transport)}</td>
                              <td class="px-5 py-4 whitespace-nowrap text-xs">
                                ${
                                  d.basicAuthEnabled
                                    ? `<span class="inline-flex items-center gap-1.5 text-[#fbbf24] font-mono">${icon('lock', 'w-3.5 h-3.5')} Auth · ${escapeHtml(d.basicAuthUser || 'admin')}</span>`
                                    : `<span class="text-[#ac8889]">Public</span>`
                                }
                              </td>
                              <td class="px-5 py-4 whitespace-nowrap text-xs font-medium ${d.enabled ? 'text-[#4edea3]' : 'text-[#ac8889]'}">
                                ${d.enabled ? 'Active' : 'Disabled'}
                              </td>
                              <td class="px-6 py-4 text-right whitespace-nowrap">
                                <div class="inline-flex items-center gap-3 text-xs">
                                  <button data-action="open-edit-domain" data-id="${escapeHtml(d.id)}" class="text-[#e5bdbe] hover:text-[#dfe2ee] transition-colors cursor-pointer" aria-label="Edit ${escapeHtml(d.domain)}">Edit</button>
                                  <button data-action="domain-toggle" data-id="${escapeHtml(d.id)}" class="text-[#e5bdbe] hover:text-[#dfe2ee] transition-colors cursor-pointer">${d.enabled ? 'Disable' : 'Enable'}</button>
                                  <button data-action="domain-delete" data-id="${escapeHtml(d.id)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] transition-colors cursor-pointer" aria-label="Delete ${escapeHtml(d.domain)}">Remove</button>
                                </div>
                              </td>
                            </tr>
                          `;
                        })
                        .join('')
                }
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- 3. Running Jailed Systems -->
      <section aria-label="Running Jailed Systems">
        <div class="flex flex-wrap items-end justify-between gap-4 mb-4">
          <div>
            <div class="flex items-center gap-3">
              <h2 class="text-base font-semibold text-[#dfe2ee]">Running Jailed Systems</h2>
              <button
                data-action="toggle-overview-jails"
                class="text-xs text-[#89ceff] hover:text-[#dfe2ee] transition-colors cursor-pointer"
              >
                ${ui.overviewShowAllJails ? `Showing all (${backend.jails.length})` : `Show all (${backend.jails.length})`}
              </button>
            </div>
            <p class="text-sm text-[#e5bdbe] mt-0.5">Isolated FreeBSD VNET jails bound to localhost or VNET IPs with optional per-port password protection.</p>
          </div>
          <div class="flex items-center gap-3 shrink-0">
            <button
              data-action="nav"
              data-nav="jails"
              class="px-3.5 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] text-xs font-medium transition-colors cursor-pointer"
            >
              Manage Fleet
            </button>
            <button
              data-action="open-add-jail"
              class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 transition-colors cursor-pointer"
            >
              ${icon('plus', 'w-3.5 h-3.5')} Add Jailed System
            </button>
          </div>
        </div>

        <div class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse">
              <thead>
                <tr class="border-b border-[#5c3f40]/55 text-xs font-medium text-[#ac8889]">
                  <th class="px-6 py-3.5">Jailed System</th>
                  <th class="px-5 py-3.5">Bind Target</th>
                  <th class="px-5 py-3.5">Port Protection</th>
                  <th class="px-5 py-3.5">Resources</th>
                  <th class="px-5 py-3.5">State</th>
                  <th class="px-6 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-[#5c3f40]/45 text-sm">
                ${
                  visibleJails.length === 0
                    ? `<tr><td colspan="6" class="px-6 py-10 text-center text-sm text-[#e5bdbe]">No jailed systems match your filter.</td></tr>`
                    : visibleJails
                        .map((j: JailRecord) => {
                          const bind = formatJailBindSummary(j);
                          const stateColor =
                            j.state === 'Running'
                              ? 'text-[#4edea3]'
                              : j.state === 'Paused'
                                ? 'text-[#fbbf24]'
                                : 'text-[#ffb3b6]';
                          return `
                            <tr class="hover:bg-[#1c2028]/70 transition-colors">
                              <td class="px-6 py-4 whitespace-nowrap">
                                <button data-action="inspect-jail" data-jid="${j.jid}" data-tab="overview" class="text-[13px] font-medium text-[#dfe2ee] hover:text-[#89ceff] transition-colors cursor-pointer text-left block">${escapeHtml(j.name)}</button>
                                <div class="font-mono text-xs text-[#ac8889] mt-0.5">#${j.jid} · ${escapeHtml(j.originImage)}</div>
                              </td>
                              <td class="px-5 py-4 whitespace-nowrap">
                                <div class="font-mono text-[13px] text-[#89ceff] tabular-nums">${escapeHtml(bind.primary)}</div>
                                <div class="text-xs text-[#ac8889] mt-0.5">${escapeHtml(bind.detail)}</div>
                              </td>
                              <td class="px-5 py-4 whitespace-nowrap text-xs">
                                ${
                                  j.portAuthEnabled
                                    ? `<span class="inline-flex items-center gap-1.5 text-[#fbbf24] font-mono">${icon('lock', 'w-3.5 h-3.5')} Password · ${escapeHtml(j.portAuthUser || 'admin')}</span>`
                                    : `<span class="text-[#ac8889]">${j.bindMode === 'vnet' ? 'VNET private' : 'No port auth'}</span>`
                                }
                              </td>
                              <td class="px-5 py-4 whitespace-nowrap font-mono text-xs tabular-nums">
                                <div class="text-[#dfe2ee]">${j.cpuPct.toFixed(1)}% CPU</div>
                                <div class="text-[#ac8889] mt-0.5">${formatMem(j.memUsedMb)} / ${formatMem(j.memLimitMb)}</div>
                              </td>
                              <td class="px-5 py-4 whitespace-nowrap text-xs font-medium ${stateColor}">
                                ${escapeHtml(j.state)}
                              </td>
                              <td class="px-6 py-4 text-right whitespace-nowrap">
                                <div class="inline-flex items-center gap-3 text-xs">
                                  <button data-action="open-terminal" data-jid="${j.jid}" class="text-[#e5bdbe] hover:text-[#89ceff] transition-colors cursor-pointer" aria-label="Shell ${escapeHtml(j.name)}">Shell</button>
                                  <button data-action="inspect-jail" data-jid="${j.jid}" data-tab="overview" class="text-[#e5bdbe] hover:text-[#dfe2ee] transition-colors cursor-pointer">Inspect</button>
                                  ${
                                    j.state === 'Running'
                                      ? `<button data-action="jail-op" data-jid="${j.jid}" data-op="stop" class="text-[#e5bdbe] hover:text-[#ffb3b6] transition-colors cursor-pointer">Stop</button>`
                                      : `<button data-action="jail-op" data-jid="${j.jid}" data-op="start" class="text-[#4edea3] hover:text-[#dfe2ee] transition-colors cursor-pointer">Start</button>`
                                  }
                                </div>
                              </td>
                            </tr>
                          `;
                        })
                        .join('')
                }
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  `;
}

// ==================== OCI TRANSPILER WORKBENCH (DEDICATED PAGE) ====================

export function renderTranspilerEngine(ui: ClientUIState): string {
  const res = ui.transpileResult;
  const activeOut = getActiveOutputContent(ui);
  const tabs: { id: OutputTab; label: string }[] = [
    { id: 'jailconf', label: 'jail.conf' },
    { id: 'rcd', label: 'rc.d' },
    { id: 'fstab', label: 'fstab' },
    { id: 'pf', label: 'VNET / PF' },
    { id: 'zfs', label: 'ZFS' },
  ];

  const svcCount = res?.ok ? res.services.length : 0;
  const netCount = res?.ok ? res.networks.length : 0;
  const dsCount = res?.ok ? res.datasets.length : 0;
  const internalCount = res?.ok ? res.networks.filter((n) => n.internalOnly).length : 0;

  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">OCI to FreeBSD Jail Transpiler</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">Translate Dockerfiles, docker-compose.yml, and docker-file.yaml stacks into native FreeBSD VNET Jails, rc.d/daemon(8) supervisors, ZFS datasets, and PF isolation rules.</p>
        </div>

        <div class="flex flex-wrap items-center gap-2.5">
          <div class="inline-flex rounded-md bg-[#181c24] border border-[#5c3f40] p-0.5 text-xs">
            <button data-action="transpiler-mode" data-mode="dockerfile" class="px-3 py-1.5 rounded transition-colors cursor-pointer ${
              ui.transpilerMode === 'dockerfile'
                ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
            }">Dockerfile</button>
            <button data-action="transpiler-mode" data-mode="compose" class="px-3 py-1.5 rounded transition-colors cursor-pointer ${
              ui.transpilerMode === 'compose'
                ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
            }">docker-compose.yml</button>
            <button data-action="transpiler-mode" data-mode="dockerfile-yaml" class="px-3 py-1.5 rounded transition-colors cursor-pointer ${
              ui.transpilerMode === 'dockerfile-yaml'
                ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
            }">docker-file.yaml</button>
          </div>

          <select data-select="preset" aria-label="Load preset" class="bg-[#181c24] border border-[#5c3f40] rounded-md px-3 py-1.5 text-xs font-mono text-[#dfe2ee] max-w-[240px]">
            ${ui.presets
              .map(
                (p) =>
                  `<option value="${escapeHtml(p.id)}" ${ui.selectedPresetId === p.id ? 'selected' : ''}>${escapeHtml(p.label)}</option>`
              )
              .join('')}
          </select>

          <label class="px-3 py-1.5 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-xs text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">
            ${icon('upload', 'w-3.5 h-3.5')} Upload
            <input type="file" data-file="oci-upload" accept=".yml,.yaml,.txt,Dockerfile,*" class="hidden" />
          </label>
        </div>
      </div>

      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="grid grid-cols-1 xl:grid-cols-2 divide-y xl:divide-y-0 xl:divide-x divide-[#5c3f40]/45">
          <!-- Left: Docker Input -->
          <div class="flex flex-col">
            <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2.5 font-mono text-xs">
                <span class="text-[#89ceff]">${
                  ui.transpilerMode === 'dockerfile-yaml'
                    ? 'docker-file.yaml'
                    : ui.transpilerMode === 'compose'
                      ? 'docker-compose.yml'
                      : 'Dockerfile'
                }</span>
                <span class="text-[#ac8889]">·</span>
                <input data-input="stack-name" value="${escapeHtml(ui.stackNameInput)}" placeholder="${
                  ui.transpilerMode === 'dockerfile' ? 'jail-name' : 'stack-name'
                }" class="bg-[#0a0e16] border border-[#5c3f40] rounded px-2.5 py-1 text-xs font-mono text-[#dfe2ee] w-40 focus:outline-none focus:border-[#89ceff]" />
              </div>
              <div id="dd-transpile-status" class="text-xs font-mono ${ui.transpiling ? 'text-[#89ceff]' : res?.ok ? 'text-[#4edea3]' : 'text-[#ffb3b6]'}">
                ${
                  ui.transpiling
                    ? 'Transpiling...'
                    : res?.ok
                      ? `${svcCount} jail${svcCount === 1 ? '' : 's'} · ${netCount} VNET${internalCount > 0 ? ` (${internalCount} internal)` : ''} · ${dsCount} ZFS`
                      : `${res?.errors.length || 1} error(s)`
                }
              </div>
            </div>
            <textarea
              id="dd-source-editor"
              data-input="oci-source"
              spellcheck="false"
              class="w-full h-[380px] bg-[#0a0e16] p-5 font-mono text-xs text-[#dfe2ee] leading-relaxed resize-none focus:outline-none"
            >${escapeHtml(ui.sourceCode)}</textarea>
            <div class="px-5 py-3.5 bg-[#1c2028] border-t border-[#5c3f40]/55 flex items-center justify-between gap-3">
              <div id="dd-transpile-footer-msg" class="text-xs font-mono text-[#e5bdbe] truncate flex-1 min-w-0">
                ${
                  !res?.ok && res?.errors?.length
                    ? `<span class="text-[#ffb3b6]">${escapeHtml(res.errors[0])}</span>`
                    : res?.warnings?.length
                      ? `<span class="text-[#fbbf24]">${escapeHtml(res.warnings[0])}</span>`
                      : `Writes jail.conf.d, rc.d, fstab, and pf.conf to disk`
                }
              </div>
              <button
                id="dd-deploy-oci-btn"
                data-action="deploy-oci"
                ${!res?.ok || ui.busyLabel ? 'disabled' : ''}
                class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] disabled:opacity-50 text-white text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer shrink-0"
              >
                ${icon('zap', 'w-3.5 h-3.5')} ${
                  ui.transpilerMode === 'dockerfile-yaml'
                    ? 'Create &amp; Launch Stack'
                    : ui.transpilerMode === 'compose'
                      ? 'Deploy Compose Stack'
                      : 'Deploy VNET Jail'
                }
              </button>
            </div>
          </div>

          <!-- Right: FreeBSD Output -->
          <div class="flex flex-col">
            <div class="px-4 py-2.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-1 overflow-x-auto">
                ${tabs
                  .map(
                    (t) => `
                  <button data-action="output-tab" data-tab="${t.id}" class="px-2.5 py-1 text-xs font-mono rounded whitespace-nowrap transition-colors cursor-pointer ${
                    ui.outputTab === t.id
                      ? 'bg-[#262a33] text-[#89ceff]'
                      : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
                  }">${escapeHtml(t.label)}</button>`
                  )
                  .join('')}
              </div>
              <div class="flex items-center gap-2 shrink-0 text-xs">
                <button data-action="copy-output" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
                  ${icon('copy', 'w-3 h-3')} Copy
                </button>
                <button data-action="download-bundle" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#4edea3] inline-flex items-center gap-1 cursor-pointer">
                  ${icon('download', 'w-3 h-3')} Bundle .sh
                </button>
              </div>
            </div>
            <div class="px-5 py-2 bg-[#0f131c] border-b border-[#5c3f40]/55 text-[11px] font-mono text-[#ac8889] flex items-center justify-between gap-3">
              <span id="dd-output-filename" class="truncate min-w-0">${escapeHtml(activeOut.filename)}</span>
              <span class="shrink-0">FreeBSD 14.1 rc.subr / VNET</span>
            </div>
            <pre id="dd-output-preview" class="h-[380px] p-5 bg-[#0a0e16] font-mono text-xs leading-relaxed overflow-auto text-[#dfe2ee] whitespace-pre">${escapeHtml(activeOut.text)}</pre>
          </div>
        </div>
        ${(() => {
          const hasNets = Boolean(res?.ok && res.networks.length > 0);
          const dnsPeers = res?.ok
            ? res.services.reduce((sum, s) => sum + (s.hostsEntries?.length || 0), 0)
            : 0;
          return `
        <div id="dd-transpile-net-strip" class="${hasNets ? 'flex' : 'hidden'} px-5 py-2.5 bg-[#121620] border-t border-[#5c3f40]/55 flex-wrap items-center gap-2 text-xs">
          <span class="text-[#ac8889] shrink-0">Auto-Network:</span>
          ${
            hasNets
              ? res!.networks
                  .map(
                    (n) =>
                      `<span class="font-mono text-[11px] px-2 py-0.5 rounded bg-[#0a0e16] border border-[#5c3f40] text-[#dfe2ee]"><span class="text-[#89ceff]">${escapeHtml(n.bridgeIface)}</span> ${escapeHtml(n.name)} (${escapeHtml(n.subnet)}) <span class="${n.internalOnly ? 'text-[#ffb3b6]' : 'text-[#4edea3]'}">${n.internalOnly ? 'internal' : 'NAT'}</span></span>`
                  )
                  .join('')
              : ''
          }
          <span class="font-mono text-[11px] text-[#e5bdbe] ml-auto">DNS /etc/hosts: ${dnsPeers} entries</span>
        </div>`;
        })()}
      </section>
    </div>
  `;
}

// ==================== CONTAINERS / JAILS FLEET (DETAILED PORTAINER LIST) ====================

export function renderJailsTableSection(ui: ClientUIState): string {
  const backend = ui.backend!;
  const q = ui.searchQuery.trim().toLowerCase();
  const filtered = backend.jails.filter((j) => {
    if (ui.jailStateFilter !== 'ALL' && j.state !== ui.jailStateFilter) return false;
    if (!q) return true;
    return (
      j.name.toLowerCase().includes(q) ||
      j.originImage.toLowerCase().includes(q) ||
      String(j.jid).includes(q) ||
      (j.stackName || '').toLowerCase().includes(q) ||
      j.vnet.some((v) => v.ip.includes(q) || v.bridge.includes(q) || v.networkName.toLowerCase().includes(q))
    );
  });

  const selectedCount = [...ui.selectedJids].filter((id) => backend.jails.some((j) => j.jid === id)).length;
  const allFilteredSelected = filtered.length > 0 && filtered.every((j) => ui.selectedJids.has(j.jid));

  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Containers &amp; Jails</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">${filtered.length} of ${backend.jails.length} isolated VNET jails · Search Docker Hub directly or select rows for bulk actions.</p>
        </div>

        <div class="flex flex-wrap items-center gap-2.5">
          <button data-action="open-autoscale-settings" class="px-3.5 py-2 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-xs text-[#89ceff] font-medium inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer">
            ${icon('activity', 'w-3.5 h-3.5')} Autoscale &amp; Health
          </button>
          <button data-action="open-add-jail" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer">
            ${icon('plus', 'w-3.5 h-3.5')} Add Jailed System
          </button>
        </div>
      </div>

      <!-- Direct Docker Hub / OCI Registry Search & 1-Click Jail Deploy -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-5 space-y-4">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 class="text-sm font-semibold text-[#dfe2ee] flex items-center gap-2">
              ${icon('search', 'w-4 h-4 text-[#89ceff]')} Search Docker Hub &amp; Deploy Directly to FreeBSD Jail
            </h2>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Query Docker Hub images directly, transpile into a VNET jail with CPU/RAM/HDD quotas, or customize before launch.</p>
          </div>
          <button type="button" data-action="open-docker-settings" class="px-3 py-1.5 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-xs text-[#e5bdbe] hover:text-[#dfe2ee] inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer">
            ${icon('settings', 'w-3.5 h-3.5')} Docker Token &amp; Proxy Settings
          </button>
        </div>

        <form data-form="docker-hub-search" class="flex flex-wrap items-center gap-2.5">
          <div class="relative flex-1 min-w-[220px]">
            <input
              name="query"
              value="${escapeHtml(ui.dockerSearchQuery)}"
              placeholder="Search Docker Hub (e.g. redis, nginx, postgres, grafana, apache/spark)..."
              class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3.5 py-2 text-xs font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]"
            />
          </div>
          <button type="submit" ${ui.dockerSearchLoading ? 'disabled' : ''} class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] disabled:opacity-50 text-white text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer">
            ${icon('search', 'w-3.5 h-3.5')} ${ui.dockerSearchLoading ? 'Searching...' : 'Search Docker Hub'}
          </button>
          <div class="flex items-center gap-1.5 text-[11px] font-mono text-[#ac8889]">
            <span>Quick:</span>
            ${(['redis', 'nginx', 'postgres', 'grafana', 'caddy'] as const)
              .map(
                (kw) =>
                  `<button type="button" data-action="docker-quick-query" data-query="${kw}" class="px-2 py-1 rounded bg-[#0a0e16] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] cursor-pointer">${kw}</button>`
              )
              .join('')}
          </div>
        </form>

        ${
          ui.dockerSearchResults.length > 0
            ? `
          <div class="space-y-2.5">
            <div class="flex items-center justify-between text-[11px] font-mono text-[#ac8889]">
              <span>${ui.dockerSearchResults.length} image result${ui.dockerSearchResults.length === 1 ? '' : 's'} · Source: <span class="${ui.dockerSearchSource === 'docker-hub-live' ? 'text-[#4edea3]' : 'text-[#89ceff]'}">${ui.dockerSearchSource === 'docker-hub-live' ? 'Docker Hub Live API' : 'Curated OCI Catalog'}</span></span>
              <button type="button" data-action="docker-clear-search" class="text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer">Clear results</button>
            </div>
            <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              ${ui.dockerSearchResults
                .slice(0, 6)
                .map(
                  (img) => `
                <div class="bg-[#0f131c] border border-[#5c3f40]/75 rounded-md p-3.5 flex flex-col justify-between gap-3">
                  <div>
                    <div class="flex items-center justify-between gap-2">
                      <span class="font-mono text-xs font-semibold text-[#dfe2ee] truncate">${escapeHtml(img.name)}<span class="text-[#ac8889]">:${escapeHtml(img.defaultTag)}</span></span>
                      <span class="font-mono text-[11px] text-[#fbbf24] tabular-nums shrink-0">${img.isOfficial ? 'Official · ' : ''}★ ${img.starCount.toLocaleString()}</span>
                    </div>
                    <p class="text-[11px] text-[#e5bdbe] mt-1 line-clamp-2 leading-relaxed">${escapeHtml(img.description)}</p>
                  </div>
                  <div class="flex items-center justify-between gap-2 pt-2 border-t border-[#5c3f40]/40 text-[11px]">
                    <span class="font-mono text-[#ac8889]">Port ${img.defaultPort}</span>
                    <div class="flex items-center gap-2">
                      <button type="button" data-action="docker-load-modal" data-image="${escapeHtml(img.name)}" data-tag="${escapeHtml(img.defaultTag)}" data-port="${img.defaultPort}" class="px-2.5 py-1 rounded bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] whitespace-nowrap shrink-0 cursor-pointer">Configure</button>
                      <button type="button" data-action="docker-quick-deploy" data-image="${escapeHtml(img.name)}" data-tag="${escapeHtml(img.defaultTag)}" data-port="${img.defaultPort}" class="px-2.5 py-1 rounded bg-[#e11d48] hover:bg-[#be0037] text-white font-medium whitespace-nowrap shrink-0 cursor-pointer">Deploy Jail</button>
                    </div>
                  </div>
                </div>`
                )
                .join('')}
            </div>
          </div>`
            : ''
        }
      </section>

      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <!-- Filter & Bulk Action Toolbar -->
        <div class="px-5 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-3">
          <div class="inline-flex items-center gap-1 rounded-md bg-[#0a0e16] border border-[#5c3f40] p-0.5 text-xs">
            ${(['ALL', 'Running', 'Paused', 'Stopped'] as const)
              .map(
                (st) => `
              <button data-action="jail-state-filter" data-state="${st}" class="px-3 py-1 rounded transition-colors cursor-pointer ${
                ui.jailStateFilter === st
                  ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                  : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
              }">${st === 'ALL' ? 'All' : st}</button>`
              )
              .join('')}
          </div>

          <div class="inline-flex flex-wrap items-center rounded-md bg-[#0a0e16] border border-[#5c3f40] divide-x divide-[#5c3f40]/45 text-xs font-mono">
            <button data-action="bulk-jail" data-op="start" ${selectedCount === 0 ? 'disabled' : ''} class="px-2.5 py-1.5 text-[#4edea3] hover:bg-[#1c2028] disabled:opacity-35 inline-flex items-center gap-1 cursor-pointer">${icon('play', 'w-3 h-3')} Start</button>
            <button data-action="bulk-jail" data-op="stop" ${selectedCount === 0 ? 'disabled' : ''} class="px-2.5 py-1.5 text-[#dfe2ee] hover:bg-[#1c2028] disabled:opacity-35 inline-flex items-center gap-1 cursor-pointer">${icon('square', 'w-3 h-3')} Stop</button>
            <button data-action="bulk-jail" data-op="restart" ${selectedCount === 0 ? 'disabled' : ''} class="px-2.5 py-1.5 text-[#89ceff] hover:bg-[#1c2028] disabled:opacity-35 inline-flex items-center gap-1 cursor-pointer">${icon('refresh', 'w-3 h-3')} Restart</button>
            <button data-action="bulk-jail" data-op="pause" ${selectedCount === 0 ? 'disabled' : ''} class="px-2.5 py-1.5 text-[#fbbf24] hover:bg-[#1c2028] disabled:opacity-35 cursor-pointer">Pause</button>
            <button data-action="bulk-jail" data-op="resume" ${selectedCount === 0 ? 'disabled' : ''} class="px-2.5 py-1.5 text-[#4edea3] hover:bg-[#1c2028] disabled:opacity-35 cursor-pointer">Resume</button>
            <button data-action="bulk-jail" data-op="kill" ${selectedCount === 0 ? 'disabled' : ''} class="px-2.5 py-1.5 text-[#ffb3b6] hover:bg-[#1c2028] disabled:opacity-35 cursor-pointer">Kill</button>
            <button data-action="bulk-jail" data-op="remove" ${selectedCount === 0 ? 'disabled' : ''} class="px-2.5 py-1.5 text-[#e11d48] hover:bg-[#e11d48]/10 disabled:opacity-35 inline-flex items-center gap-1 cursor-pointer">${icon('trash', 'w-3 h-3')} Remove${selectedCount > 0 ? ` (${selectedCount})` : ''}</button>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-[#5c3f40]/55 text-xs font-medium text-[#ac8889]">
                <th class="px-5 py-3.5 w-10">
                  <input type="checkbox" data-checkbox="jails-all" ${allFilteredSelected ? 'checked' : ''} aria-label="Select all jails" class="accent-[#e11d48] cursor-pointer" />
                </th>
                <th class="px-3 py-3.5">JID</th>
                <th class="px-3 py-3.5">Jail &amp; Image</th>
                <th class="px-3 py-3.5">State</th>
                <th class="px-3 py-3.5">VNET &amp; Bind</th>
                <th class="px-3 py-3.5">Isolation</th>
                <th class="px-3 py-3.5">CPU / RAM / HDD</th>
                <th class="px-5 py-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#5c3f40]/45 text-sm">
              ${
                filtered.length === 0
                  ? `<tr><td colspan="8" class="px-6 py-10 text-center text-sm text-[#e5bdbe]">No jails match the active filter.</td></tr>`
                  : filtered
                      .map((j: JailRecord) => {
                        const checked = ui.selectedJids.has(j.jid);
                        const primaryNet = j.vnet[0];
                        const bind = formatJailBindSummary(j);
                        const stateColor =
                          j.state === 'Running'
                            ? 'text-[#4edea3]'
                            : j.state === 'Paused'
                              ? 'text-[#fbbf24]'
                              : 'text-[#ffb3b6]';
                        return `
                          <tr class="hover:bg-[#1c2028]/70 transition-colors ${checked ? 'bg-[#e11d48]/5' : ''}">
                            <td class="px-5 py-3.5">
                              <input type="checkbox" data-checkbox="jail-row" data-jid="${j.jid}" ${checked ? 'checked' : ''} aria-label="Select ${escapeHtml(j.name)}" class="accent-[#e11d48] cursor-pointer" />
                            </td>
                            <td class="px-3 py-3.5 font-mono text-xs text-[#ac8889] tabular-nums whitespace-nowrap">#${j.jid}</td>
                            <td class="px-3 py-3.5 min-w-[180px]">
                              <button data-action="inspect-jail" data-jid="${j.jid}" data-tab="overview" class="text-[13px] font-medium text-[#dfe2ee] hover:text-[#89ceff] text-left cursor-pointer block leading-snug">${escapeHtml(j.name)}</button>
                              <div class="font-mono text-xs text-[#ac8889] truncate max-w-[220px] mt-0.5">
                                ${escapeHtml(j.originImage)}${j.stackName ? ` · ${escapeHtml(j.stackName)}` : ''}${j.replicaOf ? ` · <span class="text-[#89ceff]">replica of ${escapeHtml(j.replicaOf)}</span>` : ''}
                              </div>
                            </td>
                            <td class="px-3 py-3.5 whitespace-nowrap text-xs font-medium">
                              <div class="${stateColor}">${escapeHtml(j.state)}</div>
                              ${
                                j.healthStatus && j.healthStatus !== 'Unknown'
                                  ? `<div class="font-mono text-[11px] mt-0.5 ${j.healthStatus === 'Healthy' ? 'text-[#4edea3]' : j.healthStatus === 'Degraded' ? 'text-[#fbbf24]' : 'text-[#ffb3b6]'}">${escapeHtml(j.healthStatus)}</div>`
                                  : ''
                              }
                            </td>
                            <td class="px-3 py-3.5 font-mono text-xs whitespace-nowrap">
                              <div class="text-[#89ceff] tabular-nums">${escapeHtml(bind.primary)}</div>
                              <div class="text-[#ac8889] mt-0.5">${escapeHtml(primaryNet?.bridge || '-')} · ${escapeHtml(primaryNet?.epairJail || '-')}${j.vnet.length > 1 ? ` +${j.vnet.length - 1}` : ''}</div>
                            </td>
                            <td class="px-3 py-3.5 font-mono text-xs whitespace-nowrap">
                              <div class="text-[#e5bdbe]">
                                <span class="${primaryNet?.internalOnly ? 'text-[#ffb3b6]' : 'text-[#e5bdbe]'}">${primaryNet?.internalOnly ? 'Internal' : 'NAT'}</span>
                                · ${j.linuxulator ? '<span class="text-[#fbbf24]">LinuxABI</span>' : 'rc.d'}
                                ${j.portAuthEnabled ? ' · <span class="text-[#fbbf24]">Auth</span>' : ''}
                              </div>
                              <div class="text-[#ac8889] mt-0.5">${j.volumes.length} vol · ${j.ports.length} pf rdr</div>
                            </td>
                            <td class="px-3 py-3.5 font-mono text-xs tabular-nums whitespace-nowrap">
                              <div class="text-[#dfe2ee]">${j.cpuPct.toFixed(1)}% <span class="text-[#ac8889]">/ ${j.cpuLimitPct}%</span></div>
                              <div class="text-[#ac8889] mt-0.5">${formatMem(j.memUsedMb)} / ${formatMem(j.memLimitMb)} · ${(j.hddUsedGb ?? 1.2).toFixed(1)}/${j.hddLimitGb ?? 25}G</div>
                            </td>
                            <td class="px-5 py-3.5 text-right whitespace-nowrap">
                              <div class="inline-flex items-center gap-1.5">
                                <button data-action="open-terminal" data-jid="${j.jid}" class="p-1.5 rounded hover:bg-[#262a33] text-[#89ceff] cursor-pointer" title="jexec Shell" aria-label="Shell ${escapeHtml(j.name)}">${icon('terminal', 'w-3.5 h-3.5')}</button>
                                <button data-action="inspect-jail" data-jid="${j.jid}" data-tab="logs" class="p-1.5 rounded hover:bg-[#262a33] text-[#4edea3] cursor-pointer" title="Logs" aria-label="Logs ${escapeHtml(j.name)}">${icon('filetext', 'w-3.5 h-3.5')}</button>
                                <button data-action="open-autoscale-settings" class="p-1.5 rounded hover:bg-[#262a33] text-[#fbbf24] cursor-pointer" title="Autoscale &amp; Health Policy" aria-label="Autoscale ${escapeHtml(j.name)}">${icon('activity', 'w-3.5 h-3.5')}</button>
                                <button data-action="jail-snapshot" data-jid="${j.jid}" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" title="ZFS Snapshot" aria-label="Snapshot ${escapeHtml(j.name)}">${icon('camera', 'w-3.5 h-3.5')}</button>
                                <button data-action="inspect-jail" data-jid="${j.jid}" data-tab="rcd" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" title="Inspect rc.d &amp; jail.conf" aria-label="Inspect ${escapeHtml(j.name)}">${icon('eye', 'w-3.5 h-3.5')}</button>
                                <button data-action="jail-duplicate" data-jid="${j.jid}" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" title="Clone Jail" aria-label="Clone ${escapeHtml(j.name)}">${icon('clone', 'w-3.5 h-3.5')}</button>
                              </div>
                            </td>
                          </tr>
                        `;
                      })
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `;
}

// ==================== HOST DAEMONS (MINIMAL, STRUCTURED, CONFIDENT) ====================

export function renderDaemonsView(ui: ClientUIState): string {
  const backend = ui.backend!;
  const groups: { title: string; subtitle: string; key: 'web' | 'database' | 'protocol' }[] = [
    {
      title: 'Web & Reverse Proxy',
      subtitle: 'Host ingress daemons serving TLS, HTTP/3, and domain proxy routes',
      key: 'web',
    },
    {
      title: 'Database Engines',
      subtitle: 'Native ZFS-tuned relational and in-memory data stores',
      key: 'database',
    },
    {
      title: 'Mail & Transfer Services',
      subtitle: 'Chrooted transfer and SMTP relay daemons',
      key: 'protocol',
    },
  ];

  return `
    <div class="space-y-8">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Host Daemons</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">FreeBSD <code class="font-mono text-[#89ceff]">rc.subr</code> system services running on the host control plane.</p>
        </div>
        <button data-action="check-all-daemons" class="px-4 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-xs font-medium text-[#4edea3] inline-flex items-center gap-2 cursor-pointer">
          ${icon('check', 'w-3.5 h-3.5')} Verify All Services
        </button>
      </div>

      <div class="space-y-6">
        ${groups
          .map((g) => {
            const items = backend.daemons.filter((d) => d.category === g.key);
            const activeCount = items.filter((i) => i.status === 'active').length;
            return `
              <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
                <div class="px-6 py-4 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-baseline justify-between gap-2">
                  <div>
                    <h2 class="text-sm font-semibold text-[#dfe2ee]">${escapeHtml(g.title)}</h2>
                    <p class="text-xs text-[#e5bdbe] mt-0.5">${escapeHtml(g.subtitle)}</p>
                  </div>
                  <span class="font-mono text-xs text-[#4edea3] tabular-nums">${activeCount} of ${items.length} active</span>
                </div>

                <div class="divide-y divide-[#5c3f40]/45">
                  ${items
                    .map(
                      (d) => `
                    <div class="px-6 py-4 grid grid-cols-1 md:grid-cols-12 gap-4 items-center hover:bg-[#1c2028]/50 transition-colors">
                      <div class="md:col-span-5 min-w-0">
                        <div class="flex items-baseline gap-2.5">
                          <span class="text-sm font-semibold text-[#dfe2ee]">${escapeHtml(d.name)}</span>
                          <span class="font-mono text-xs text-[#ac8889]">${/^\d/.test(d.version) ? `v${escapeHtml(d.version)}` : escapeHtml(d.version)}</span>
                        </div>
                        <div class="text-xs text-[#e5bdbe] mt-1">${escapeHtml(d.summary)}${d.tuningNote ? ` · <span class="font-mono text-[#89ceff]">${escapeHtml(d.tuningNote)}</span>` : ''}</div>
                      </div>

                      <div class="md:col-span-4 font-mono text-xs tabular-nums flex flex-wrap items-center gap-x-4 gap-y-1">
                        <span class="text-[#dfe2ee]">${escapeHtml(d.metricLeft)}</span>
                        <span class="text-[#ac8889]">·</span>
                        <span class="text-[#e5bdbe]">${escapeHtml(d.metricRight)}</span>
                      </div>

                      <div class="md:col-span-3 flex items-center md:justify-end gap-4">
                        <span class="text-xs font-medium ${d.status === 'active' ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${d.status === 'active' ? 'Active' : escapeHtml(d.status)}</span>
                        <div class="inline-flex items-center gap-2">
                          ${d.actions
                            .map(
                              (act) =>
                                `<button data-action="daemon-op" data-id="${escapeHtml(d.id)}" data-op="${escapeHtml(act)}" class="px-2.5 py-1 text-xs font-mono rounded bg-[#1c2028] hover:bg-[#31353e] border border-[#5c3f40] text-[#dfe2ee] transition-colors cursor-pointer">${escapeHtml(act)}</button>`
                            )
                            .join('')}
                        </div>
                      </div>
                    </div>`
                    )
                    .join('')}
                </div>
              </section>
            `;
          })
          .join('')}
      </div>
    </div>
  `;
}

// ==================== VNET NETWORKS (100% REDESIGNED COMPACT GRID) ====================

export function renderNetworksView(ui: ClientUIState): string {
  const backend = ui.backend!;
  const internalCount = backend.bridges.filter((b) => b.internalOnly).length;
  const natCount = backend.bridges.length - internalCount;

  return `
    <div class="space-y-8">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">VNET Networks</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">${backend.bridges.length} FreeBSD <code class="font-mono text-[#89ceff]">if_bridge(4)</code> subnets · ${natCount} NAT · ${internalCount} internal-only zero-trust.</p>
        </div>
        <button data-action="open-network-modal" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
          ${icon('plus', 'w-3.5 h-3.5')} New VNET Bridge
        </button>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-6">
        ${backend.bridges
          .map((b) => {
            const members = backend.jails.filter((j) => j.vnet.some((v) => v.bridge === b.bridgeIface));
            const nonMembers = backend.jails.filter((j) => !j.vnet.some((v) => v.bridge === b.bridgeIface));
            return `
              <article class="bg-[#181c24] border border-[#5c3f40] rounded-lg flex flex-col justify-between">
                <div>
                  <!-- Card Header -->
                  <div class="px-5 pt-5 pb-4 flex items-start justify-between gap-3">
                    <div class="min-w-0">
                      <div class="flex items-baseline gap-2">
                        <h2 class="text-sm font-semibold text-[#dfe2ee] truncate">${escapeHtml(b.name)}</h2>
                        <span class="font-mono text-xs text-[#89ceff] shrink-0">${escapeHtml(b.bridgeIface)}</span>
                      </div>
                      <div class="text-xs mt-1 ${b.internalOnly ? 'text-[#ffb3b6]' : 'text-[#4edea3]'}">
                        ${b.internalOnly ? 'Internal-only · PF blocks internet egress' : 'NAT Bridge · Outbound via lagg0'}
                      </div>
                    </div>
                    ${
                      members.length === 0
                        ? `<button data-action="delete-network" data-id="${escapeHtml(b.id)}" class="text-xs text-[#e5bdbe] hover:text-[#ffb3b6] transition-colors cursor-pointer shrink-0">Delete</button>`
                        : `<span class="font-mono text-xs text-[#ac8889] tabular-nums shrink-0">${members.length} jail${members.length === 1 ? '' : 's'}</span>`
                    }
                  </div>

                  <!-- Clean 3-Column Network Spec Strip -->
                  <div class="px-5 py-3 border-y border-[#5c3f40]/55 bg-[#0f131c]/70 grid grid-cols-3 gap-2 font-mono text-xs tabular-nums">
                    <div>
                      <div class="text-[11px] font-sans text-[#ac8889]">Subnet</div>
                      <div class="text-[#dfe2ee] mt-0.5 truncate">${escapeHtml(b.subnet)}</div>
                    </div>
                    <div>
                      <div class="text-[11px] font-sans text-[#ac8889]">Gateway</div>
                      <div class="text-[#dfe2ee] mt-0.5 truncate">${escapeHtml(b.gateway)}</div>
                    </div>
                    <div>
                      <div class="text-[11px] font-sans text-[#ac8889]">MTU</div>
                      <div class="text-[#dfe2ee] mt-0.5">${b.mtu}</div>
                    </div>
                  </div>

                  <!-- Attached Jails List -->
                  <div class="px-5 py-4">
                    <div class="text-xs text-[#ac8889] mb-2.5">Attached Jails</div>
                    ${
                      members.length === 0
                        ? `<div class="text-xs text-[#ac8889] py-2">No jails attached to this subnet.</div>`
                        : `<div class="divide-y divide-[#5c3f40]/45">
                            ${members
                              .map((m) => {
                                const att = m.vnet.find((v) => v.bridge === b.bridgeIface);
                                return `
                                  <div class="py-2 first:pt-0 last:pb-0 flex items-center justify-between gap-2 text-xs">
                                    <button data-action="inspect-jail" data-jid="${m.jid}" data-tab="overview" class="text-[#dfe2ee] hover:text-[#89ceff] font-medium truncate cursor-pointer">${escapeHtml(m.name)}</button>
                                    <div class="flex items-center gap-2 shrink-0 font-mono">
                                      <span class="text-[#89ceff] tabular-nums">${escapeHtml(att?.ip || '')}</span>
                                      ${
                                        m.vnet.length > 1
                                          ? `<button data-action="detach-network" data-bridge="${escapeHtml(b.id)}" data-jid="${m.jid}" class="text-[#ac8889] hover:text-[#ffb3b6] cursor-pointer" title="Detach interface">×</button>`
                                          : ''
                                      }
                                    </div>
                                  </div>`;
                              })
                              .join('')}
                          </div>`
                    }
                  </div>
                </div>

                ${
                  nonMembers.length > 0
                    ? `
                  <form data-form="attach-network" data-bridge="${escapeHtml(b.id)}" class="px-5 py-3.5 border-t border-[#5c3f40]/55 bg-[#1c2028]/50 flex items-center gap-2 rounded-b-lg">
                    <select name="jid" aria-label="Select jail to attach to ${escapeHtml(b.name)}" class="flex-1 min-w-0 bg-[#0a0e16] border border-[#5c3f40] rounded px-2.5 py-1.5 font-mono text-xs text-[#dfe2ee]">
                      ${nonMembers.map((nm) => `<option value="${nm.jid}">#${nm.jid} ${escapeHtml(nm.name)}</option>`).join('')}
                    </select>
                    <button type="submit" class="px-3 py-1.5 rounded bg-[#262a33] hover:bg-[#31353e] text-xs font-medium text-[#dfe2ee] cursor-pointer shrink-0">Attach</button>
                  </form>`
                    : ''
                }
              </article>
            `;
          })
          .join('')}
      </div>
    </div>
  `;
}

// ==================== ZFS VOLUMES (POOL CAPACITY BREAKDOWN + USAGE BARS) ====================

export function renderVolumesView(ui: ClientUIState): string {
  const backend = ui.backend!;
  const totalUsedGb = backend.datasets.reduce((acc, d) => acc + d.usedGb, 0);
  const totalQuotaGb = Math.max(1, backend.datasets.reduce((acc, d) => acc + d.quotaGb, 0));
  const freeGb = Math.max(0, totalQuotaGb - totalUsedGb);
  const usedPct = Math.min(100, (totalUsedGb / totalQuotaGb) * 100);

  // Sort datasets by usage descending for the breakdown visual
  const sortedByUsage = [...backend.datasets].sort((a, b) => b.usedGb - a.usedGb);
  const topConsumers = sortedByUsage.slice(0, 5);
  const otherUsedGb = sortedByUsage.slice(5).reduce((acc, d) => acc + d.usedGb, 0);

  const segments: { label: string; owner: string; usedGb: number; color: string }[] = topConsumers.map(
    (d, i) => ({
      label: d.name.replace(/^[^/]+\//, ''),
      owner: d.ownerJail || 'shared',
      usedGb: d.usedGb,
      color: ZFS_SEGMENT_COLORS[i % ZFS_SEGMENT_COLORS.length],
    })
  );
  if (otherUsedGb > 0) {
    segments.push({
      label: `${sortedByUsage.length - 5} other datasets`,
      owner: 'multiple',
      usedGb: otherUsedGb,
      color: ZFS_SEGMENT_COLORS[5],
    });
  }

  return `
    <div class="space-y-8">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">ZFS Volumes</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">Storage pool <code class="font-mono text-[#89ceff]">${escapeHtml(backend.settings.zpool)}</code> capacity, per-dataset allocation, and nullfs jail volumes.</p>
        </div>
        <button data-action="open-volume-modal" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
          ${icon('plus', 'w-3.5 h-3.5')} New ZFS Volume
        </button>
      </div>

      <!-- Total Pool Storage Breakdown Panel -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <div class="flex flex-wrap items-baseline justify-between gap-4 mb-5">
          <div>
            <div class="text-xs text-[#e5bdbe]">Total Pool Storage · <span class="font-mono text-[#89ceff]">${escapeHtml(backend.settings.zpool)}</span></div>
            <div class="mt-1.5 flex items-baseline gap-3">
              <span class="text-3xl font-semibold text-[#dfe2ee] tabular-nums">${totalUsedGb.toFixed(1)} GB</span>
              <span class="text-sm font-mono text-[#ac8889] tabular-nums">used of ${totalQuotaGb} GB allocated (${usedPct.toFixed(1)}%)</span>
            </div>
          </div>
          <div class="text-right font-mono text-xs tabular-nums">
            <div class="text-[#4edea3]">${freeGb.toFixed(1)} GB available</div>
            <div class="text-[#ac8889] mt-0.5">${backend.datasets.length} datasets · Scrub healthy</div>
          </div>
        </div>

        <!-- Multi-Segment Capacity Bar -->
        <div class="h-3.5 w-full rounded-full bg-[#262a33] overflow-hidden flex gap-px" role="img" aria-label="ZFS pool storage distribution">
          ${segments
            .map((seg) => {
              const widthPct = Math.max(0.8, (seg.usedGb / totalQuotaGb) * 100);
              return `<div style="width:${widthPct.toFixed(2)}%;background-color:${seg.color}" title="${escapeHtml(seg.label)}: ${seg.usedGb.toFixed(2)} GB"></div>`;
            })
            .join('')}
        </div>

        <!-- What Is Using Storage Legend -->
        <div class="mt-5 pt-5 border-t border-[#5c3f40]/55 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-3">
          ${segments
            .map((seg) => {
              const share = totalUsedGb > 0 ? ((seg.usedGb / totalUsedGb) * 100).toFixed(1) : '0.0';
              return `
                <div class="flex items-center justify-between gap-3 text-xs">
                  <div class="flex items-center gap-2.5 min-w-0">
                    <span class="w-2.5 h-2.5 rounded-sm shrink-0" style="background-color:${seg.color}"></span>
                    <div class="min-w-0">
                      <div class="font-mono text-[#dfe2ee] truncate">${escapeHtml(seg.label)}</div>
                      <div class="text-[11px] text-[#ac8889] truncate">${escapeHtml(seg.owner)}</div>
                    </div>
                  </div>
                  <div class="font-mono tabular-nums text-right shrink-0">
                    <div class="text-[#dfe2ee]">${seg.usedGb.toFixed(2)} GB</div>
                    <div class="text-[11px] text-[#ac8889]">${share}%</div>
                  </div>
                </div>
              `;
            })
            .join('')}
        </div>
      </section>

      <!-- Datasets Table -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-[#5c3f40]/55 text-xs font-medium text-[#ac8889]">
                <th class="px-6 py-3.5">ZFS Dataset</th>
                <th class="px-5 py-3.5">Recordsize · Comp</th>
                <th class="px-5 py-3.5 w-60">Usage / Quota</th>
                <th class="px-5 py-3.5">Owner</th>
                <th class="px-6 py-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#5c3f40]/45 text-xs font-mono">
              ${backend.datasets
                .map((d) => {
                  const pct = Math.min(100, (d.usedGb / Math.max(1, d.quotaGb)) * 100);
                  const barColor = pct > 80 ? '#e11d48' : pct > 55 ? '#fbbf24' : '#89ceff';
                  return `
                    <tr class="hover:bg-[#1c2028]/70 transition-colors">
                      <td class="px-6 py-4">
                        <div class="text-[#89ceff] text-[13px]">${escapeHtml(d.name)}</div>
                        <div class="text-[#ac8889] mt-0.5">${escapeHtml(d.mountpoint)}</div>
                      </td>
                      <td class="px-5 py-4 text-[#e5bdbe] whitespace-nowrap">${escapeHtml(d.recordsize)} · ${escapeHtml(d.compression)}</td>
                      <td class="px-5 py-4 tabular-nums">
                        <div class="flex items-center justify-between text-[#dfe2ee] mb-1.5">
                          <span>${d.usedGb.toFixed(2)} GB</span>
                          <span class="text-[#ac8889]">${d.quotaGb} GB (${pct.toFixed(0)}%)</span>
                        </div>
                        <div class="h-1.5 w-full rounded-full bg-[#262a33] overflow-hidden">
                          <div class="h-full rounded-full" style="width:${Math.max(2, pct).toFixed(1)}%;background-color:${barColor}"></div>
                        </div>
                      </td>
                      <td class="px-5 py-4 text-[#e5bdbe] font-sans whitespace-nowrap">${escapeHtml(d.ownerJail || 'shared')}</td>
                      <td class="px-6 py-4 text-right whitespace-nowrap font-sans">
                        <div class="inline-flex items-center gap-3">
                          <button data-action="snap-volume" data-ds="${escapeHtml(d.name)}" class="text-[#4edea3] hover:text-[#dfe2ee] transition-colors cursor-pointer">Snapshot</button>
                          <button data-action="delete-volume" data-ds="${escapeHtml(d.name)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] transition-colors cursor-pointer">Destroy</button>
                        </div>
                      </td>
                    </tr>`;
                })
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `;
}

// ==================== PF FIREWALL (FULL WIDTH + EDIT BUTTON ON EVERY RULE) ====================

export function renderPfView(ui: ClientUIState): string {
  const backend = ui.backend!;
  const activeCount = backend.pfRules.filter((r) => r.enabled).length;

  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">PF Firewall</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">${activeCount} of ${backend.pfRules.length} packet filter rules active · Changes regenerate <code class="font-mono text-[#89ceff]">/etc/pf.conf</code> on disk.</p>
        </div>
        <button data-action="open-add-pf" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
          ${icon('plus', 'w-3.5 h-3.5')} Add Rule
        </button>
      </div>

      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="border-b border-[#5c3f40]/55 text-xs font-medium text-[#ac8889]">
                <th class="px-6 py-3.5 w-16">Order</th>
                <th class="px-4 py-3.5">Action</th>
                <th class="px-4 py-3.5">Interface</th>
                <th class="px-4 py-3.5">Flow &amp; Port</th>
                <th class="px-4 py-3.5">Description</th>
                <th class="px-6 py-3.5 text-right">Controls</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#5c3f40]/45 text-xs font-mono">
              ${backend.pfRules
                .map((r: PfRule) => {
                  const actionColor =
                    r.action === 'block'
                      ? 'text-[#ffb3b6]'
                      : r.action === 'rdr pass'
                        ? 'text-[#89ceff]'
                        : 'text-[#4edea3]';
                  return `
                    <tr class="${r.enabled ? '' : 'opacity-45'} hover:bg-[#1c2028]/70 transition-colors">
                      <td class="px-6 py-4 text-[#ac8889] tabular-nums">@${r.order}</td>
                      <td class="px-4 py-4 whitespace-nowrap font-medium ${actionColor}">${escapeHtml(r.action)} <span class="text-[#ac8889] font-normal">${escapeHtml(r.direction)}</span></td>
                      <td class="px-4 py-4 text-[#dfe2ee] whitespace-nowrap">${escapeHtml(r.iface)} · <span class="text-[#ac8889]">${escapeHtml(r.proto)}</span></td>
                      <td class="px-4 py-4 text-[#dfe2ee] whitespace-nowrap tabular-nums">
                        ${escapeHtml(r.src)} → ${escapeHtml(r.dst)} <span class="text-[#89ceff]">(${escapeHtml(r.port)})</span>
                      </td>
                      <td class="px-4 py-4 text-[#e5bdbe] font-sans max-w-[280px] truncate">${escapeHtml(r.comment)}</td>
                      <td class="px-6 py-4 text-right whitespace-nowrap font-sans">
                        <div class="inline-flex items-center gap-3">
                          <button data-action="open-edit-pf" data-id="${escapeHtml(r.id)}" class="text-[#89ceff] hover:text-[#dfe2ee] transition-colors cursor-pointer" aria-label="Edit rule ${r.order}">Edit</button>
                          <button data-action="pf-toggle" data-id="${escapeHtml(r.id)}" class="text-[#e5bdbe] hover:text-[#dfe2ee] transition-colors cursor-pointer">${r.enabled ? 'Disable' : 'Enable'}</button>
                          <button data-action="pf-delete" data-id="${escapeHtml(r.id)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] transition-colors cursor-pointer" aria-label="Delete rule ${r.order}">Delete</button>
                        </div>
                      </td>
                    </tr>`;
                })
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `;
}

// ==================== COMPOSE STACKS ====================

export function renderStacksView(ui: ClientUIState): string {
  const backend = ui.backend!;
  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Compose Stacks</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">Multi-jail VNET topologies deployed from docker-compose.yml and docker-file.yaml blueprints.</p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button data-action="nav-to-dockerfile-yaml" class="px-3.5 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
            ${icon('plus', 'w-3.5 h-3.5')} New docker-file.yaml Stack
          </button>
          <button data-action="nav-to-compose" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
            ${icon('plus', 'w-3.5 h-3.5')} New Compose Stack
          </button>
        </div>
      </div>

      <div class="space-y-5">
        ${
          backend.stacks.length === 0
            ? '<div class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-10 text-center text-sm text-[#e5bdbe]">No stacks deployed yet. Deploy a docker-compose.yml or docker-file.yaml stack from OCI Transpiler or App Templates.</div>'
            : backend.stacks
                .map((st) => {
                  const isEditing = ui.editingStackId === st.id;
                  const stackJails = backend.jails.filter((j) => st.jailJids.includes(j.jid));
                  const formatLabel = st.sourceFormat === 'dockerfile-yaml' ? 'docker-file.yaml' : 'docker-compose.yml';
                  return `
                    <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
                      <div class="px-6 py-4 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-4">
                        <div>
                          <div class="flex flex-wrap items-baseline gap-3">
                            <h2 class="text-sm font-semibold text-[#dfe2ee] font-mono">${escapeHtml(st.name)}</h2>
                            <span class="text-xs font-medium ${st.status === 'Active' ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${escapeHtml(st.status)}</span>
                            <span class="text-[11px] font-mono text-[#89ceff]">${escapeHtml(formatLabel)}</span>
                            <span class="text-xs font-mono text-[#ac8889]">${stackJails.length} jails · ${st.networks.length} VNETs · ${st.volumes.length} ZFS vols</span>
                          </div>
                          <div class="text-xs font-mono text-[#ac8889] mt-1">Deployed ${escapeHtml(st.createdAt)}</div>
                        </div>
                        <div class="flex flex-wrap items-center gap-2 text-xs">
                          <button data-action="stack-op" data-id="${escapeHtml(st.id)}" data-op="start" class="px-2.5 py-1 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#4edea3] cursor-pointer">Start</button>
                          <button data-action="stack-op" data-id="${escapeHtml(st.id)}" data-op="stop" class="px-2.5 py-1 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer">Stop</button>
                          <button data-action="stack-op" data-id="${escapeHtml(st.id)}" data-op="restart" class="px-2.5 py-1 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] cursor-pointer">Restart</button>
                          <button data-action="stack-edit-toggle" data-id="${escapeHtml(st.id)}" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">${isEditing ? 'Close Editor' : 'Edit YAML'}</button>
                          <button type="button" data-action="download-protected" data-url="/api/stacks/${encodeURIComponent(st.id)}/export" data-filename="${escapeHtml(st.name)}-freebsd-stack.sh" class="px-2.5 py-1 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#e5bdbe] hover:text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">${icon('download', 'w-3 h-3')} Export .sh</button>
                          <button data-action="stack-delete" data-id="${escapeHtml(st.id)}" class="px-2.5 py-1 rounded text-[#ffb3b6] hover:bg-[#e11d48]/15 cursor-pointer">Teardown</button>
                        </div>
                      </div>

                      <div class="divide-y divide-[#5c3f40]/45">
                        ${stackJails
                          .map(
                            (j) => `
                          <div class="px-6 py-3 flex items-center justify-between gap-3 text-xs">
                            <div class="flex items-center gap-3 min-w-0">
                              <button data-action="inspect-jail" data-jid="${j.jid}" data-tab="overview" class="text-[#dfe2ee] hover:text-[#89ceff] font-medium font-mono cursor-pointer">${escapeHtml(j.name)}</button>
                              <span class="font-mono text-[#89ceff] truncate">${escapeHtml(j.vnet.map((v) => `${v.bridge}:${v.ip}`).join(', '))}</span>
                            </div>
                            <span class="font-medium ${j.state === 'Running' ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${escapeHtml(j.state)}</span>
                          </div>`
                          )
                          .join('')}
                      </div>

                      ${
                        isEditing
                          ? `
                        <form data-form="update-stack" data-id="${escapeHtml(st.id)}" class="p-6 border-t border-[#5c3f40]/55 bg-[#0f131c]">
                          <label class="block text-xs font-mono text-[#89ceff] mb-2">Edit ${escapeHtml(formatLabel)} &amp; Re-Transpile Jails</label>
                          <textarea name="rawYaml" rows="12" spellcheck="false" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4 font-mono text-xs text-[#dfe2ee] leading-relaxed">${escapeHtml(ui.editingStackYaml)}</textarea>
                          <div class="mt-3 flex justify-end gap-2">
                            <button type="button" data-action="stack-edit-toggle" data-id="${escapeHtml(st.id)}" class="px-3.5 py-1.5 text-xs rounded-md bg-[#262a33] text-[#dfe2ee] cursor-pointer">Cancel</button>
                            <button type="submit" class="px-4 py-1.5 text-xs rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Update &amp; Redeploy</button>
                          </div>
                        </form>`
                          : ''
                      }
                    </section>
                  `;
                })
                .join('')
        }
      </div>
    </div>
  `;
}

// ==================== APP TEMPLATES (CATALOG) ====================

export function renderCatalogView(ui: ClientUIState): string {
  const categories = ['All', 'Web & Proxy', 'Database', 'DevOps', 'Observability', 'Networking'];
  const items =
    ui.catalogCategory === 'All'
      ? ui.catalog
      : ui.catalog.filter((c) => c.category === ui.catalogCategory);

  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">App Templates</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">Curated Docker Compose stacks pre-configured for FreeBSD VNET isolation and ZFS tuning.</p>
        </div>
        <div class="inline-flex flex-wrap items-center gap-1 rounded-md bg-[#181c24] border border-[#5c3f40] p-0.5 text-xs">
          ${categories
            .map(
              (cat) => `
            <button data-action="catalog-cat" data-cat="${escapeHtml(cat)}" class="px-3 py-1 rounded transition-colors cursor-pointer ${
              ui.catalogCategory === cat
                ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
            }">${escapeHtml(cat)}</button>`
            )
            .join('')}
        </div>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-6">
        ${items
          .map(
            (app) => `
          <article class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 flex flex-col justify-between">
            <div>
              <div class="flex items-center justify-between gap-2 text-xs font-mono mb-2">
                <span class="text-[#89ceff]">${escapeHtml(app.category)}</span>
                <span class="text-[#ac8889]">${escapeHtml(app.originTag)}</span>
              </div>
              <h2 class="text-sm font-semibold text-[#dfe2ee]">${escapeHtml(app.title)}</h2>
              <p class="text-xs text-[#e5bdbe] mt-2 leading-relaxed">${escapeHtml(app.description)}</p>
            </div>
            <form data-form="deploy-catalog" data-id="${escapeHtml(app.id)}" class="mt-5 pt-4 border-t border-[#5c3f40]/55 flex items-center gap-2">
              <input name="stackName" value="${escapeHtml(app.defaultStackName)}" aria-label="Stack name" class="flex-1 min-w-0 bg-[#0a0e16] border border-[#5c3f40] rounded px-3 py-1.5 font-mono text-xs text-[#dfe2ee]" />
              <button type="submit" class="px-3.5 py-1.5 rounded bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer shrink-0">
                ${icon('zap', 'w-3.5 h-3.5')} Deploy
              </button>
            </form>
          </article>`
          )
          .join('')}
      </div>
    </div>
  `;
}

// ==================== BASE IMAGES / TEMPLATES ====================

export function renderTemplatesView(ui: ClientUIState): string {
  const backend = ui.backend!;
  return `
    <div class="space-y-6">
      <div>
        <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Base Images &amp; Templates</h1>
        <p class="text-sm text-[#e5bdbe] mt-1">Reusable FreeBSD releases, Linuxulator ABI layers, and compiled OCI jail templates.</p>
      </div>

      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden h-fit">
          <div class="px-6 py-4 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between">
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Installed Templates</h2>
            <span class="font-mono text-xs text-[#ac8889]">${backend.templates.length} templates</span>
          </div>
          <div class="divide-y divide-[#5c3f40]/45">
            ${backend.templates
              .map(
                (t) => `
              <div class="px-6 py-4 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <div class="flex items-baseline gap-2.5">
                    <span class="font-mono text-sm font-medium text-[#dfe2ee]">${escapeHtml(t.name)}</span>
                    <span class="font-mono text-xs ${
                      t.kind === 'linuxulator-abi'
                        ? 'text-[#fbbf24]'
                        : t.kind === 'oci-dockerfile'
                          ? 'text-[#89ceff]'
                          : 'text-[#4edea3]'
                    }">${escapeHtml(t.kind)}</span>
                  </div>
                  <div class="text-xs font-mono text-[#ac8889] mt-1">${escapeHtml(t.release)} · ${t.sizeMb} MB · pkg: ${escapeHtml(t.packages.join(', '))}</div>
                </div>
                <button data-action="delete-template" data-id="${escapeHtml(t.id)}" class="text-xs text-[#e5bdbe] hover:text-[#ffb3b6] transition-colors cursor-pointer">Delete</button>
              </div>`
              )
              .join('')}
          </div>
        </section>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <h2 class="text-sm font-semibold text-[#dfe2ee] mb-1">Pull Base Release / Build OCI</h2>
          <p class="text-xs text-[#e5bdbe] mb-4">Fetch a FreeBSD release, Linuxulator ABI rootfs, or compile a Dockerfile into a template.</p>
          <form data-form="pull-template" class="space-y-3.5 text-xs">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Template Name</span>
              <input required name="name" placeholder="e.g. 14.2-RELEASE-base" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Release / ABI Tag</span>
              <input required name="release" value="14.2-RELEASE-p1" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Template Kind</span>
              <select name="kind" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="freebsd-release">freebsd-release</option>
                <option value="linuxulator-abi">linuxulator-abi</option>
                <option value="oci-dockerfile">oci-dockerfile</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Optional Dockerfile</span>
              <textarea name="sourceDockerfile" rows="4" placeholder="FROM alpine:3.19&#10;RUN apk add nginx" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]"></textarea>
            </label>
            <button type="submit" class="w-full py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Pull / Build Template</button>
          </form>
        </section>
      </div>
    </div>
  `;
}

// ==================== DISK ARTIFACTS ====================

export function renderArtifactsView(ui: ClientUIState): string {
  const backend = ui.backend!;
  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Disk Artifacts</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">Real FreeBSD configuration files written to <code class="font-mono text-[#89ceff]">./data/freebsd-artifacts/</code> — including jail.conf, rc.d, fstab, pf.conf, Nginx vhosts, newsyslog, pkg/apk repos, and backup policies.</p>
        </div>
        <button type="button" data-action="download-protected" data-url="/api/export/host-bundle" data-filename="daemondeck-freebsd-host-bundle.sh" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
          ${icon('download', 'w-3.5 h-3.5')} Export Host Bundle (.sh)
        </button>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="px-4 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 text-xs font-mono text-[#e5bdbe]">
            ${backend.artifacts.length} files on disk
          </div>
          <div class="divide-y divide-[#5c3f40]/45 max-h-[560px] overflow-y-auto">
            ${backend.artifacts
              .map(
                (f) => `
              <button data-action="open-artifact" data-path="${escapeHtml(f.relativePath)}" class="w-full text-left px-4 py-3 hover:bg-[#1c2028] flex items-center justify-between gap-2 font-mono text-xs cursor-pointer ${
                ui.selectedArtifactPath === f.relativePath ? 'bg-[#262a33] text-[#89ceff]' : 'text-[#dfe2ee]'
              }">
                <span class="truncate">${escapeHtml(f.relativePath)}</span>
                <span class="text-[11px] text-[#ac8889] shrink-0 tabular-nums">${formatBytes(f.sizeBytes)}</span>
              </button>`
              )
              .join('')}
          </div>
        </section>

        <section class="lg:col-span-2 bg-[#0a0e16] border border-[#5c3f40] rounded-lg overflow-hidden flex flex-col">
          <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2">
            <span class="font-mono text-xs text-[#89ceff] truncate">${escapeHtml(ui.selectedArtifactPath || 'Select an artifact file')}</span>
            ${
              ui.selectedArtifactContent
                ? `<button data-action="copy-text" data-copy="${escapeHtml(ui.selectedArtifactContent)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">${icon('copy', 'w-3 h-3')} Copy</button>`
                : ''
            }
          </div>
          <pre class="p-5 font-mono text-xs text-[#dfe2ee] leading-relaxed overflow-auto flex-1 min-h-[440px] max-h-[560px] whitespace-pre">${escapeHtml(
            ui.artifactLoading
              ? 'Loading artifact from disk...'
              : ui.selectedArtifactContent || '# Select a generated file on the left to inspect its contents.'
          )}</pre>
        </section>
      </div>
    </div>
  `;
}

// ==================== EVENTS & SYSLOG ====================

function renderSyslogAndSessions(ui: ClientUIState): string {
  const backend = ui.backend!;
  const logs =
    ui.logFilter === 'ALL'
      ? backend.logs
      : backend.logs.filter((l) => l.category === ui.logFilter);

  return `
    <div class="space-y-6">
      <div>
        <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Events &amp; Syslog</h1>
        <p class="text-sm text-[#e5bdbe] mt-1">Kernel audit stream and active host TTY sessions.</p>
      </div>

      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden flex flex-col">
          <div class="px-5 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-2">
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Syslog Stream</h2>
            <div class="flex items-center gap-1.5 text-xs">
              ${(['ALL', 'JAILS', 'PF LOG', 'DAEMONS'] as const)
                .map(
                  (f) => `
                <button data-action="log-filter" data-filter="${f}" class="px-2.5 py-1 rounded font-mono cursor-pointer ${
                  ui.logFilter === f
                    ? 'bg-[#262a33] text-[#89ceff]'
                    : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
                }">${f}</button>`
                )
                .join('')}
              <button data-action="export-logs" class="ml-1 px-2.5 py-1 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer">Export</button>
            </div>
          </div>
          <div class="p-5 bg-[#0a0e16] font-mono text-xs space-y-2.5 max-h-[480px] overflow-y-auto">
            ${logs
              .slice(0, 30)
              .map((l) => {
                const lvlColor =
                  l.level === 'PF BLOCK'
                    ? 'text-[#ffb3b6]'
                    : l.level === 'JAIL'
                      ? 'text-[#89ceff]'
                      : 'text-[#4edea3]';
                return `
                  <div class="flex items-start gap-3 leading-relaxed">
                    <span class="text-[#ac8889] shrink-0 tabular-nums">${escapeHtml(l.timestamp)}</span>
                    <span class="shrink-0 w-20 ${lvlColor}">${escapeHtml(l.level)}</span>
                    <span class="text-[#dfe2ee] break-all">${escapeHtml(l.message)}</span>
                  </div>
                `;
              })
              .join('')}
          </div>
        </section>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden h-fit">
          <div class="px-5 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between">
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Active TTY Sessions</h2>
            <button data-action="open-terminal" class="text-xs font-mono text-[#89ceff] hover:text-[#dfe2ee] cursor-pointer">Host Shell</button>
          </div>
          <div class="divide-y divide-[#5c3f40]/45">
            ${
              backend.sessions.length === 0
                ? '<div class="p-6 text-xs text-[#e5bdbe] text-center">No active SSH/TTY sessions.</div>'
                : backend.sessions
                    .map(
                      (s) => `
                  <div class="px-5 py-4 font-mono text-xs">
                    <div class="flex items-center justify-between gap-2">
                      <div>
                        <span class="${s.tone === 'emerald' ? 'text-[#4edea3]' : 'text-[#89ceff]'} font-medium">${escapeHtml(s.user)}</span>
                        <span class="text-[#ac8889]">(${escapeHtml(s.group)}) · ${escapeHtml(s.tty)}</span>
                      </div>
                      <button data-action="kill-session" data-id="${escapeHtml(s.id)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] font-sans cursor-pointer">Kill</button>
                    </div>
                    <div class="text-[#dfe2ee] mt-1.5 truncate">$ ${escapeHtml(s.command)}</div>
                    <div class="text-[#ac8889] mt-1 flex justify-between">
                      <span>from ${escapeHtml(s.fromIp)}</span>
                      <span>idle ${escapeHtml(s.idle)}</span>
                    </div>
                  </div>`
                    )
                    .join('')
            }
          </div>
        </section>
      </div>
    </div>
  `;
}

// ==================== ENVIRONMENTS ====================

export function renderEnvironmentsView(ui: ClientUIState): string {
  const backend = ui.backend!;
  return `
    <div class="space-y-6">
      <div>
        <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">FreeBSD Host Endpoints</h1>
        <p class="text-sm text-[#e5bdbe] mt-1">Manage bare-metal or VM FreeBSD Bastille control plane nodes.</p>
      </div>

      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg divide-y divide-[#5c3f40]/45 h-fit">
          ${backend.environments
            .map((env) => {
              const active = env.id === backend.activeEnvironmentId;
              return `
                <div class="px-6 py-5 flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <div class="flex items-baseline gap-2.5">
                      <h2 class="text-sm font-semibold text-[#dfe2ee] font-mono">${escapeHtml(env.name)}</h2>
                      ${active ? '<span class="text-xs font-medium text-[#4edea3]">Active endpoint</span>' : ''}
                    </div>
                    <div class="font-mono text-xs text-[#89ceff] mt-1">${escapeHtml(env.endpointUrl)}</div>
                    <div class="font-mono text-xs text-[#ac8889] mt-1">${escapeHtml(env.freebsdRelease)} (${escapeHtml(env.arch)}) · Pool ${escapeHtml(env.zpool)} · ${env.cores} cores / ${env.ramTotalGb} GB</div>
                  </div>
                  <div class="flex items-center gap-3 text-xs">
                    ${
                      !active
                        ? `<button data-action="select-env" data-id="${escapeHtml(env.id)}" class="px-3 py-1.5 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">Connect</button>
                           <button data-action="delete-env" data-id="${escapeHtml(env.id)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] cursor-pointer">Remove</button>`
                        : '<span class="font-mono text-[#4edea3]">Connected</span>'
                    }
                  </div>
                </div>`;
            })
            .join('')}
        </div>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <h2 class="text-sm font-semibold text-[#dfe2ee] mb-1">Register Endpoint</h2>
          <p class="text-xs text-[#e5bdbe] mb-4">Add another FreeBSD jail host over SSH or Unix agent socket.</p>
          <form data-form="add-env" class="space-y-3.5 text-xs">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Environment Name</span>
              <input required name="name" placeholder="e.g. bsd-nyc-03" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Hostname</span>
              <input name="hostname" placeholder="bsd-nyc-03.datacenter.internal" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Endpoint URL</span>
              <input required name="endpointUrl" placeholder="ssh://root@10.0.4.33:22/bastille" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">ZFS Pool</span>
                <input name="zpool" value="zroot" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Release</span>
                <input name="freebsdRelease" value="14.1-RELEASE-p2" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>
            <button type="submit" class="w-full py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Add Endpoint</button>
          </form>
        </section>
      </div>
    </div>
  `;
}

// ==================== HOST SETTINGS ====================

export function renderSettingsView(ui: ClientUIState): string {
  return renderPlatformSettingsView(ui);
}

// ==================== GO BACKEND EXPLORER ====================

export function renderGoBackendView(ui: ClientUIState): string {
  const buildCmd = 'cd backend-go && CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o daemondeckd-freebsd-amd64 .';
  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Native Go Backend</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">Zero-dependency Go 1.22 binary for FreeBSD (<code class="font-mono text-[#89ceff]">./backend-go/</code>) with full REST API, transpiler, and <code class="font-mono">rc.d/daemondeckd</code>.</p>
        </div>
        <button type="button" data-action="download-protected" data-url="/api/go-backend/bundle" data-filename="daemondeck-go-backend.sh" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
          ${icon('download', 'w-3.5 h-3.5')} Download Go Backend (.sh)
        </button>
      </div>

      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-5">
        <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
          <span class="text-xs font-medium text-[#4edea3]">Cross-Compile Static FreeBSD Binary (amd64 / arm64)</span>
          <button data-action="copy-text" data-copy="${escapeHtml(buildCmd)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
            ${icon('copy', 'w-3 h-3')} Copy Command
          </button>
        </div>
        <pre class="bg-[#0a0e16] border border-[#5c3f40]/55 rounded-md p-4 font-mono text-xs text-[#89ceff] overflow-x-auto">${escapeHtml(buildCmd)}
# Run unit tests:   cd backend-go && go test -v ./...
# Install service:  install -m 755 daemondeckd-freebsd-amd64 /usr/local/sbin/daemondeckd && install -m 755 rc.d/daemondeckd /usr/local/etc/rc.d/daemondeckd</pre>
      </section>

      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="px-4 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 text-xs font-mono text-[#e5bdbe]">
            ${ui.goFiles.length} Go backend files
          </div>
          <div class="divide-y divide-[#5c3f40]/45 max-h-[540px] overflow-y-auto">
            ${
              ui.goFiles.length === 0
                ? '<div class="p-4 font-mono text-xs text-[#e5bdbe]">Loading Go backend files...</div>'
                : ui.goFiles
                    .map(
                      (f) => `
                    <button data-action="open-go-file" data-path="${escapeHtml(f.relativePath)}" class="w-full text-left px-4 py-3 hover:bg-[#1c2028] flex items-center justify-between gap-2 font-mono text-xs cursor-pointer ${
                      ui.selectedGoPath === f.relativePath ? 'bg-[#262a33] text-[#89ceff]' : 'text-[#dfe2ee]'
                    }">
                      <span class="truncate">${escapeHtml(f.relativePath)}</span>
                      <span class="text-[11px] text-[#ac8889] shrink-0 tabular-nums">${formatBytes(f.sizeBytes)}</span>
                    </button>`
                    )
                    .join('')
            }
          </div>
        </section>

        <section class="lg:col-span-2 bg-[#0a0e16] border border-[#5c3f40] rounded-lg overflow-hidden flex flex-col">
          <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2">
            <span class="font-mono text-xs text-[#89ceff]">backend-go/${escapeHtml(ui.selectedGoPath || '')}</span>
            ${
              ui.selectedGoContent
                ? `<button data-action="copy-text" data-copy="${escapeHtml(ui.selectedGoContent)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">${icon('copy', 'w-3 h-3')} Copy</button>`
                : ''
            }
          </div>
          <pre class="p-5 font-mono text-xs text-[#dfe2ee] leading-relaxed overflow-auto flex-1 min-h-[420px] max-h-[540px] whitespace-pre">${escapeHtml(
            ui.goLoading
              ? 'Loading Go source file...'
              : ui.selectedGoContent || '// Select a file in ./backend-go/ on the left to inspect its source.'
          )}</pre>
        </section>
      </div>
    </div>
  `;
}

// ==================== FREEBSD SERVER SCRIPTS & AGENT.md ====================

export function renderScriptsAndDocsView(ui: ClientUIState): string {
  const quickCommands = [
    {
      label: '1. Install FreeBSD Host + Panel',
      cmd: 'sh scripts/freebsd/install.sh --with-linuxulator',
    },
    {
      label: '2. Schedule Automated Maintenance (cron)',
      cmd: 'sh /usr/local/libexec/daemondeck/scripts/maintain.sh --install-cron',
    },
    {
      label: '3. Snapshot-Protected Update (OS + Jails + Panel)',
      cmd: 'sh /usr/local/libexec/daemondeck/scripts/update.sh --all',
    },
    {
      label: '4. Apply Materialized Panel Artifacts to Host',
      cmd: 'sh /usr/local/libexec/daemondeck/scripts/jail-ops.sh apply-artifacts',
    },
    {
      label: '5. Atomic ZFS Backup + SHA-256 Manifest',
      cmd: 'sh /usr/local/libexec/daemondeck/scripts/backup-restore.sh backup',
    },
  ];

  const selectedMeta = ui.opsFiles.find((f) => f.relativePath === ui.selectedOpsPath);

  return `
    <div class="space-y-6">
      <div class="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">FreeBSD Server Scripts &amp; AGENT.md</h1>
          <p class="text-sm text-[#e5bdbe] mt-1">POSIX <code class="font-mono text-[#89ceff]">/bin/sh</code> scripts to install, update, maintain, and back up your FreeBSD host, plus the <code class="font-mono text-[#4edea3]">AGENT.md</code> handbook loaded into the AI Assistant.</p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" data-action="download-protected" data-url="/api/agent-doc" data-filename="AGENT.md" class="px-3.5 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
            ${icon('download', 'w-3.5 h-3.5')} Download AGENT.md
          </button>
          <button type="button" data-action="download-protected" data-url="/api/scripts/bundle" data-filename="daemondeck-freebsd-ops-scripts.sh" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-2 cursor-pointer">
            ${icon('download', 'w-3.5 h-3.5')} Download All Scripts (.sh)
          </button>
        </div>
      </div>

      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2">
          <span class="text-xs font-medium text-[#4edea3]">FreeBSD Server Lifecycle Quick Commands (all scripts support --dry-run)</span>
          <span class="text-[11px] font-mono text-[#ac8889]">POSIX /bin/sh · FreeBSD 13.x / 14.x</span>
        </div>
        <div class="divide-y divide-[#5c3f40]/45">
          ${quickCommands
            .map(
              (item) => `
            <div class="px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div class="min-w-0">
                <div class="text-[#e5bdbe] mb-0.5">${escapeHtml(item.label)}</div>
                <code class="font-mono text-[#89ceff] break-all">${escapeHtml(item.cmd)}</code>
              </div>
              <button data-action="copy-text" data-copy="${escapeHtml(item.cmd)}" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer shrink-0">
                ${icon('copy', 'w-3 h-3')} Copy
              </button>
            </div>`
            )
            .join('')}
        </div>
      </section>

      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="px-4 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 text-xs font-mono text-[#e5bdbe]">
            ${ui.opsFiles.length} Server Ops Scripts &amp; Docs
          </div>
          <div class="divide-y divide-[#5c3f40]/45 max-h-[580px] overflow-y-auto">
            ${
              ui.opsFiles.length === 0
                ? '<div class="p-4 font-mono text-xs text-[#e5bdbe]">Loading FreeBSD server scripts...</div>'
                : ui.opsFiles
                    .map(
                      (f) => `
                    <button data-action="open-ops-file" data-path="${escapeHtml(f.relativePath)}" class="w-full text-left px-4 py-3 hover:bg-[#1c2028] transition-colors cursor-pointer ${
                      ui.selectedOpsPath === f.relativePath ? 'bg-[#262a33]' : ''
                    }">
                      <div class="flex items-center justify-between gap-2 font-mono text-xs">
                        <span class="truncate ${ui.selectedOpsPath === f.relativePath ? 'text-[#89ceff] font-medium' : 'text-[#dfe2ee]'}">${escapeHtml(f.relativePath)}</span>
                        <span class="text-[11px] text-[#ac8889] shrink-0 tabular-nums">${formatBytes(f.sizeBytes)}</span>
                      </div>
                      <div class="flex items-center gap-2 mt-1">
                        <span class="text-[10px] font-mono uppercase tracking-wider whitespace-nowrap shrink-0 ${f.relativePath === 'AGENT.md' ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${escapeHtml(f.category)}</span>
                        <span class="text-[11px] text-[#ac8889] truncate">${escapeHtml(f.description)}</span>
                      </div>
                    </button>`
                    )
                    .join('')
            }
          </div>
        </section>

        <section class="lg:col-span-2 bg-[#0a0e16] border border-[#5c3f40] rounded-lg overflow-hidden flex flex-col">
          <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-3">
            <div class="min-w-0 flex-1">
              <div class="font-mono text-xs text-[#89ceff] truncate">${escapeHtml(ui.selectedOpsPath || 'Select a file')}</div>
              ${
                selectedMeta
                  ? `<div class="text-[11px] text-[#ac8889] truncate mt-0.5">${escapeHtml(selectedMeta.description)}</div>`
                  : ''
              }
            </div>
            ${
              ui.selectedOpsContent
                ? `<button data-action="copy-text" data-copy="${escapeHtml(ui.selectedOpsContent)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer shrink-0">${icon('copy', 'w-3 h-3')} Copy File</button>`
                : ''
            }
          </div>
          <pre class="p-5 font-mono text-xs text-[#dfe2ee] leading-relaxed overflow-auto flex-1 min-h-[440px] max-h-[580px] whitespace-pre">${escapeHtml(
            ui.opsLoading
              ? 'Loading script...'
              : ui.selectedOpsContent || '# Select a FreeBSD server script or AGENT.md on the left.'
          )}</pre>
        </section>
      </div>
    </div>
  `;
}

// ==================== ROUTED JAIL DETAIL PAGE (/jails/:jid) ====================

export function renderJailDetailView(ui: ClientUIState): string {
  const backend = ui.backend!;
  const jid = ui.activeJailJid!;
  const jail = backend.jails.find((j) => j.jid === jid) || null;

  if (!jail) {
    return `
      <div class="space-y-6">
        <div class="flex items-center gap-2 text-xs font-mono text-[#ac8889]">
          <button data-action="nav" data-nav="jails" class="text-[#89ceff] hover:text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">
            ${icon('arrowLeft', 'w-3.5 h-3.5')} Containers &amp; Jails
          </button>
          <span>${icon('chevronRight', 'w-3.5 h-3.5')}</span>
          <span>#${jid}</span>
        </div>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-10 text-center space-y-4">
          <div class="w-11 h-11 rounded-lg bg-[#0a0e16] border border-[#5c3f40] text-[#ffb3b6] mx-auto flex items-center justify-center">
            ${icon('alert', 'w-5 h-5')}
          </div>
          <div>
            <h1 class="text-lg font-semibold text-[#dfe2ee]">Jailed System #${jid} Not Found</h1>
            <p class="text-sm text-[#e5bdbe] mt-1">This jail may have been destroyed or its JID has changed.</p>
          </div>
          <button data-action="nav" data-nav="jails" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer">
            ${icon('arrowLeft', 'w-3.5 h-3.5')} Back to Containers &amp; Jails
          </button>
        </section>
      </div>
    `;
  }

  const bind = formatJailBindSummary(jail);
  const stateColor =
    jail.state === 'Running'
      ? 'text-[#4edea3]'
      : jail.state === 'Paused'
        ? 'text-[#fbbf24]'
        : 'text-[#ffb3b6]';
  const stateDot =
    jail.state === 'Running'
      ? 'bg-[#4edea3]'
      : jail.state === 'Paused'
        ? 'bg-[#fbbf24]'
        : 'bg-[#ffb3b6]';

  const tabs: { id: InspectorTab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'logs', label: `Logs (${jail.logs.length})` },
    { id: 'jailconf', label: 'jail.conf' },
    { id: 'rcd', label: 'rc.d' },
    { id: 'fstab', label: 'fstab' },
    { id: 'snapshots', label: `Snapshots (${jail.snapshots.length})` },
    { id: 'json', label: 'JSON' },
  ];

  const siblingJails = jail.stackName
    ? backend.jails.filter((other) => other.stackName === jail.stackName && other.jid !== jail.jid)
    : [];

  let tabBody = '';
  if (ui.activeJailTab === 'overview') {
    tabBody = `
      <div class="space-y-6">
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5 space-y-2">
            <div class="text-xs font-medium text-[#ac8889]">Origin Image &amp; Base Template</div>
            <div class="font-mono text-sm text-[#dfe2ee]">${escapeHtml(jail.originImage)}</div>
            <div class="text-xs font-mono text-[#89ceff]">
              ${escapeHtml(jail.baseTemplate)}${jail.linuxulator ? ' · Linuxulator ABI' : ' · Native FreeBSD rc.d'}
            </div>
            <div class="text-[11px] font-mono text-[#ac8889] pt-1">
              Created ${escapeHtml(jail.createdAt)} · Source ${escapeHtml(jail.sourceType)}${jail.stackName ? ` · Stack ${escapeHtml(jail.stackName)}` : ''}
            </div>
          </div>

          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5 space-y-2">
            <div class="text-xs font-medium text-[#ac8889]">Bind Target &amp; Access Policy</div>
            <div class="font-mono text-sm text-[#89ceff] tabular-nums">${escapeHtml(bind.primary)}</div>
            <div class="text-xs font-mono text-[#e5bdbe]">${escapeHtml(bind.detail)}</div>
            <div class="text-[11px] font-mono text-[#ac8889] pt-1">
              Mode: ${escapeHtml(jail.bindMode || 'vnet')} · ${
                jail.portAuthEnabled
                  ? `Password protected (${escapeHtml(jail.portAuthUser || 'ops')})`
                  : 'No port auth'
              }
            </div>
          </div>
        </div>

        <div>
          <h2 class="text-xs font-semibold uppercase tracking-wider text-[#ac8889] mb-2.5">VNET Network Interfaces</h2>
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg divide-y divide-[#5c3f40]/45 font-mono text-xs">
            ${jail.vnet
              .map(
                (n) => `
              <div class="px-5 py-3.5 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span class="text-[#89ceff] font-medium">${escapeHtml(n.ip)}</span>
                  <span class="text-[#e5bdbe] ml-2.5">${escapeHtml(n.epairJail)} ↔ ${escapeHtml(n.bridge)}</span>
                  <span class="text-[#ac8889] ml-2">(${escapeHtml(n.networkName)} · ${escapeHtml(n.subnet)})</span>
                </div>
                <span class="${n.internalOnly ? 'text-[#ffb3b6]' : 'text-[#4edea3]'}">${n.internalOnly ? 'Internal-only' : 'NAT Bridge'}</span>
              </div>`
              )
              .join('')}
          </div>
        </div>

        ${
          jail.ports.length > 0
            ? `
          <div>
            <h2 class="text-xs font-semibold uppercase tracking-wider text-[#ac8889] mb-2.5">Published Ports &amp; PF Redirection</h2>
            <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg divide-y divide-[#5c3f40]/45 font-mono text-xs">
              ${jail.ports
                .map(
                  (p) => `
                <div class="px-5 py-3 flex items-center justify-between gap-2">
                  <span class="text-[#dfe2ee]">${escapeHtml(p.hostIp)}:${p.hostPort} → ${escapeHtml(jail.vnet[0]?.ip || 'vnet')}:${p.jailPort}</span>
                  <span class="text-[#89ceff] uppercase">${escapeHtml(p.protocol)}</span>
                </div>`
                )
                .join('')}
            </div>
          </div>`
            : ''
        }

        <div>
          <h2 class="text-xs font-semibold uppercase tracking-wider text-[#ac8889] mb-2.5">ZFS Dataset &amp; nullfs Storage</h2>
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5 font-mono text-xs space-y-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="text-[#89ceff]">${escapeHtml(jail.zfsDataset)}</span>
              <span class="text-[#ac8889]">${jail.readOnlyRoot ? 'Read-only root' : 'Read-write root'} · ${(jail.hddUsedGb ?? 0.4).toFixed(1)} / ${jail.hddLimitGb ?? 25} GB quota</span>
            </div>
            ${
              jail.volumes.length > 0
                ? jail.volumes
                    .map(
                      (v) => `
                  <div class="flex flex-wrap items-center justify-between gap-2 pt-2.5 border-t border-[#5c3f40]/55">
                    <span class="text-[#dfe2ee]">${escapeHtml(v.source)} → ${escapeHtml(v.target)}</span>
                    <span class="${v.mode === 'ro' ? 'text-[#fbbf24]' : 'text-[#4edea3]'}">${escapeHtml(v.kind)} · ${escapeHtml(v.mode)}</span>
                  </div>`
                    )
                    .join('')
                : `<div class="text-[#ac8889] pt-2 border-t border-[#5c3f40]/45">No additional nullfs volume mounts attached.</div>`
            }
          </div>
        </div>

        <div>
          <h2 class="text-xs font-semibold uppercase tracking-wider text-[#ac8889] mb-2.5">Supervised Command &amp; Environment</h2>
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5 font-mono text-xs space-y-2">
            <div class="text-[#89ceff]">${escapeHtml(jail.cmd)}</div>
            <div class="text-[#ac8889]">Workdir ${escapeHtml(jail.workdir)} · User ${escapeHtml(jail.user)} · Restart ${escapeHtml(jail.restartPolicy)}</div>
            ${Object.entries(jail.env)
              .map(([k, v]) => `<div class="text-[#dfe2ee]">${escapeHtml(k)}=${escapeHtml(v)}</div>`)
              .join('')}
          </div>
        </div>

        ${
          siblingJails.length > 0
            ? `
          <div>
            <h2 class="text-xs font-semibold uppercase tracking-wider text-[#ac8889] mb-2.5">Other Jails in Stack "${escapeHtml(jail.stackName)}"</h2>
            <div class="flex flex-wrap gap-2">
              ${siblingJails
                .map(
                  (sib) => `
                <button data-action="inspect-jail" data-jid="${sib.jid}" data-tab="overview" class="px-3 py-2 rounded-md bg-[#0a0e16] hover:bg-[#1c2028] border border-[#5c3f40] font-mono text-xs text-[#89ceff] inline-flex items-center gap-2 cursor-pointer">
                  <span>#${sib.jid} ${escapeHtml(sib.name)}</span>
                  <span class="text-[#ac8889]">${escapeHtml(sib.vnet[0]?.ip || '')}</span>
                </button>`
                )
                .join('')}
            </div>
          </div>`
            : ''
        }
      </div>
    `;
  } else if (ui.activeJailTab === 'logs') {
    tabBody = `
      <div class="space-y-3">
        <div class="flex items-center justify-between">
          <span class="text-xs font-mono text-[#e5bdbe]">/var/log/${escapeHtml(jail.rcServiceName)}.log</span>
          <button data-action="copy-text" data-copy="${escapeHtml(jail.logs.join('\n'))}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
            ${icon('copy', 'w-3 h-3')} Copy Logs
          </button>
        </div>
        <pre class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5 font-mono text-xs text-[#4edea3] overflow-auto max-h-[60vh] whitespace-pre-wrap leading-relaxed">${escapeHtml(jail.logs.join('\n'))}</pre>
      </div>
    `;
  } else if (
    ui.activeJailTab === 'jailconf' ||
    ui.activeJailTab === 'rcd' ||
    ui.activeJailTab === 'fstab'
  ) {
    const content =
      ui.activeJailTab === 'jailconf'
        ? jail.jailConf
        : ui.activeJailTab === 'rcd'
          ? jail.rcScript
          : jail.fstabConf;
    const filename =
      ui.activeJailTab === 'jailconf'
        ? `/etc/jail.conf.d/${jail.name.replace(/-/g, '_')}.conf`
        : ui.activeJailTab === 'rcd'
          ? `/usr/local/etc/rc.d/${jail.rcServiceName}`
          : `/etc/fstab.${jail.name.replace(/-/g, '_')}`;
    tabBody = `
      <div class="space-y-3">
        <div class="flex items-center justify-between">
          <span class="text-xs font-mono text-[#89ceff]">${escapeHtml(filename)}</span>
          <button data-action="copy-text" data-copy="${escapeHtml(content)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
            ${icon('copy', 'w-3 h-3')} Copy File
          </button>
        </div>
        <pre class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5 font-mono text-xs text-[#dfe2ee] overflow-auto max-h-[60vh] whitespace-pre leading-relaxed">${escapeHtml(content)}</pre>
      </div>
    `;
  } else if (ui.activeJailTab === 'snapshots') {
    tabBody = `
      <div class="space-y-4">
        <div class="flex items-center justify-between">
          <span class="text-xs font-mono text-[#89ceff]">${escapeHtml(jail.zfsDataset)}</span>
          <button data-action="jail-snapshot" data-jid="${jail.jid}" class="px-3.5 py-1.5 text-xs font-medium rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white inline-flex items-center gap-1.5 cursor-pointer">
            ${icon('camera', 'w-3.5 h-3.5')} Take Snapshot
          </button>
        </div>
        <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg divide-y divide-[#5c3f40]/45">
          ${
            jail.snapshots.length === 0
              ? `<div class="px-5 py-8 text-center text-xs text-[#e5bdbe]">No ZFS snapshots taken yet.</div>`
              : jail.snapshots
                  .map(
                    (s) => `
                <div class="px-5 py-3.5 flex items-center justify-between gap-2">
                  <div>
                    <div class="font-mono text-xs text-[#dfe2ee]">${escapeHtml(s.name)}</div>
                    <div class="text-[11px] font-mono text-[#ac8889] mt-0.5">${escapeHtml(s.createdAt)} · ${s.sizeMb} MB</div>
                  </div>
                  <button data-action="jail-rollback" data-jid="${jail.jid}" data-snap="${escapeHtml(s.name)}" class="px-3 py-1 text-xs font-mono rounded bg-[#262a33] hover:bg-[#31353e] text-[#89ceff] cursor-pointer">
                    Rollback
                  </button>
                </div>`
                  )
                  .join('')
          }
        </div>
      </div>
    `;
  } else {
    const inspectJson = JSON.stringify(jail, null, 2);
    tabBody = `
      <div class="space-y-3">
        <div class="flex items-center justify-between">
          <span class="text-xs font-mono text-[#e5bdbe]">Jail JSON Payload</span>
          <button data-action="copy-text" data-copy="${escapeHtml(inspectJson)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
            ${icon('copy', 'w-3 h-3')} Copy JSON
          </button>
        </div>
        <pre class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5 font-mono text-xs text-[#89ceff] overflow-auto max-h-[60vh] whitespace-pre leading-relaxed">${escapeHtml(inspectJson)}</pre>
      </div>
    `;
  }

  return `
    <div class="space-y-6" data-testid="jail-detail-page">
      <!-- Breadcrumb -->
      <nav aria-label="Breadcrumb" class="flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div class="flex items-center gap-2 text-[#ac8889]">
          <button data-action="nav" data-nav="jails" class="text-[#89ceff] hover:text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">
            ${icon('arrowLeft', 'w-3.5 h-3.5')} Containers &amp; Jails
          </button>
          <span>${icon('chevronRight', 'w-3.5 h-3.5')}</span>
          <span class="text-[#dfe2ee]">${escapeHtml(jail.name)}</span>
          <span class="text-[#ac8889]">#${jail.jid}</span>
        </div>
        <span class="text-[11px] px-2 py-0.5 rounded bg-[#181c24] border border-[#5c3f40] text-[#89ceff]">/jails/${jail.jid}${ui.activeJailTab !== 'overview' ? `/${ui.activeJailTab}` : ''}</span>
      </nav>

      ${
        ui.justDeployedJid === jail.jid
          ? `
        <div role="status" class="px-5 py-3.5 rounded-lg bg-[#4edea3]/10 border border-[#4edea3]/45 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div class="flex items-center gap-2.5 text-[#dfe2ee]">
            <span class="text-[#4edea3]">${icon('check', 'w-4 h-4')}</span>
            <span><strong class="text-[#4edea3]">Deployment complete:</strong> <span class="font-mono">${escapeHtml(jail.name)}</span> (#${jail.jid}) is provisioned on <span class="font-mono text-[#89ceff]">${escapeHtml(jail.vnet[0]?.ip || 'VNET')}</span> and FreeBSD disk configs are materialized.</span>
          </div>
          <button data-action="dismiss-just-deployed" class="text-[#e5bdbe] hover:text-[#dfe2ee] font-mono text-[11px] cursor-pointer">Dismiss</button>
        </div>`
          : ''
      }

      <!-- Header & Lifecycle Controls -->
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="min-w-0">
          <div class="flex items-center gap-3 flex-wrap">
            <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">${escapeHtml(jail.name)}</h1>
            <span class="font-mono text-xs px-2 py-0.5 rounded bg-[#181c24] border border-[#5c3f40] text-[#ac8889]">JID #${jail.jid}</span>
            <span class="inline-flex items-center gap-1.5 text-xs font-medium ${stateColor}">
              <span class="w-2 h-2 rounded-full ${stateDot}"></span>
              ${escapeHtml(jail.state)}
            </span>
          </div>
          <p class="text-xs font-mono text-[#e5bdbe] mt-1.5">${escapeHtml(jail.hostname)} · ${escapeHtml(jail.originImage)} · ${escapeHtml(jail.zfsDataset)}</p>
        </div>

        <div class="flex flex-wrap items-center gap-2 text-xs">
          ${
            jail.state !== 'Running'
              ? `<button data-action="jail-op" data-jid="${jail.jid}" data-op="start" class="px-3 py-2 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#4edea3] inline-flex items-center gap-1.5 cursor-pointer">${icon('play', 'w-3.5 h-3.5')} Start</button>`
              : `<button data-action="jail-op" data-jid="${jail.jid}" data-op="stop" class="px-3 py-2 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">${icon('square', 'w-3.5 h-3.5')} Stop</button>`
          }
          <button data-action="jail-op" data-jid="${jail.jid}" data-op="restart" class="px-3 py-2 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">${icon('refresh', 'w-3.5 h-3.5')} Restart</button>
          <button data-action="jail-op" data-jid="${jail.jid}" data-op="${jail.state === 'Paused' ? 'resume' : 'pause'}" class="px-3 py-2 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#fbbf24] inline-flex items-center gap-1.5 cursor-pointer">${icon('pause', 'w-3.5 h-3.5')} ${jail.state === 'Paused' ? 'Resume' : 'Pause'}</button>
          <button data-action="open-terminal" data-jid="${jail.jid}" class="px-3 py-2 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] inline-flex items-center gap-1.5 cursor-pointer">${icon('terminal', 'w-3.5 h-3.5')} jexec Shell</button>
          <button data-action="jail-duplicate" data-jid="${jail.jid}" class="px-3 py-2 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#e5bdbe] hover:text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">${icon('clone', 'w-3.5 h-3.5')} Clone</button>
          <button data-action="jail-op" data-jid="${jail.jid}" data-op="remove" class="px-3 py-2 rounded-md bg-[#181c24] hover:bg-[#93000a]/50 border border-[#5c3f40] text-[#ffb3b6] inline-flex items-center gap-1.5 cursor-pointer">${icon('trash', 'w-3.5 h-3.5')} Destroy</button>
        </div>
      </div>

      <!-- Resource Summary Strip -->
      <div class="bg-[#181c24] border border-[#5c3f40] rounded-lg grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#5c3f40]/45">
        <div class="px-5 py-4">
          <div class="text-xs text-[#e5bdbe]">rctl CPU</div>
          <div class="mt-1.5 font-mono text-lg font-semibold text-[#dfe2ee] tabular-nums">${jail.cpuPct.toFixed(1)}% <span class="text-xs font-normal text-[#ac8889]">/ ${jail.cpuLimitPct}%</span></div>
        </div>
        <div class="px-5 py-4">
          <div class="text-xs text-[#e5bdbe]">Memory Usage</div>
          <div class="mt-1.5 font-mono text-lg font-semibold text-[#dfe2ee] tabular-nums">${formatMem(jail.memUsedMb)} <span class="text-xs font-normal text-[#ac8889]">/ ${formatMem(jail.memLimitMb)}</span></div>
        </div>
        <div class="px-5 py-4">
          <div class="text-xs text-[#e5bdbe]">ZFS Storage Quota</div>
          <div class="mt-1.5 font-mono text-lg font-semibold text-[#dfe2ee] tabular-nums">${(jail.hddUsedGb ?? 0.4).toFixed(1)} GB <span class="text-xs font-normal text-[#ac8889]">/ ${jail.hddLimitGb ?? 25} GB</span></div>
        </div>
        <div class="px-5 py-4">
          <div class="text-xs text-[#e5bdbe]">Primary Endpoint</div>
          <div class="mt-1.5 font-mono text-sm font-semibold text-[#89ceff] tabular-nums truncate">${escapeHtml(bind.primary)}</div>
          <div class="text-[11px] font-mono text-[#ac8889] truncate mt-0.5">${escapeHtml(jail.vnet[0]?.bridge || 'bridge0')} · ${escapeHtml(jail.vnet[0]?.ip || '-')}</div>
        </div>
      </div>

      <!-- Tabbed Workspace -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-5 border-b border-[#5c3f40]/55 bg-[#1c2028] flex items-center gap-1 overflow-x-auto" role="tablist" aria-label="Jail inspection tabs">
          ${tabs
            .map(
              (t) => `
            <button
              role="tab"
              aria-selected="${ui.activeJailTab === t.id ? 'true' : 'false'}"
              data-action="jail-detail-tab"
              data-jid="${jail.jid}"
              data-tab="${t.id}"
              class="px-3.5 py-3 text-xs font-mono whitespace-nowrap border-b-2 transition-colors cursor-pointer ${
                ui.activeJailTab === t.id
                  ? 'border-[#e11d48] text-[#dfe2ee] font-semibold'
                  : 'border-transparent text-[#e5bdbe] hover:text-[#dfe2ee]'
              }"
            >${escapeHtml(t.label)}</button>`
            )
            .join('')}
        </div>
        <div class="p-6">
          ${tabBody}
        </div>
      </section>
    </div>
  `;
}

export function renderActiveSection(ui: ClientUIState): string {
  if (!ui.backend) {
    return `
      <div class="py-24 text-center font-mono text-xs text-[#e5bdbe]">
        Connecting to DaemonDeck FreeBSD Control Plane...
      </div>
    `;
  }

  switch (ui.activeNav) {
    case 'overview':
      return renderOverviewView(ui);
    case 'transpiler':
      return renderTranspilerEngine(ui);
    case 'jails':
      return ui.activeJailJid != null ? renderJailDetailView(ui) : renderJailsTableSection(ui);
    case 'stacks':
      return renderStacksView(ui);
    case 'catalog':
      return renderCatalogView(ui);
    case 'templates':
      return renderTemplatesView(ui);
    case 'networks':
      return renderNetworksView(ui);
    case 'volumes':
      return renderVolumesView(ui);
    case 'pf':
      return renderPfView(ui);
    case 'daemons':
      return renderDaemonsView(ui);
    case 'artifacts':
      return renderArtifactsView(ui);
    case 'scripts':
      return renderScriptsAndDocsView(ui);
    case 'gobackend':
      return renderGoBackendView(ui);
    case 'events':
      return renderSyslogAndSessions(ui);
    case 'environments':
      return renderEnvironmentsView(ui);
    case 'settings':
      return renderSettingsView(ui);
  }
}
