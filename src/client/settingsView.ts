import type { HostSettings, LogRotationSettings, SettingsTabId } from '../types/freebsd';
import type { ClientUIState } from './state';
import { escapeHtml, icon } from './dom';

const SETTINGS_TABS: { id: SettingsTabId; label: string }[] = [
  { id: 'general', label: 'General' },
  { id: 'services', label: 'Web, Proxy & BSD' },
  { id: 'ai', label: 'AI & Multi-Model' },
  { id: 'alerts', label: 'Email & Telegram' },
  { id: 'logs', label: 'Log Rotation' },
  { id: 'access', label: 'Users & Policies' },
  { id: 'repos', label: 'Pkg & Apk Repos' },
  { id: 'backups', label: 'Backups & Remote' },
];

function previewNewsyslogSnippet(cfg: LogRotationSettings): string {
  const compFlag =
    cfg.compression === 'zstd'
      ? 'Y'
      : cfg.compression === 'gzip'
        ? 'Z'
        : cfg.compression === 'bzip2'
          ? 'J'
          : '-';
  const whenField =
    cfg.schedule === 'hourly'
      ? '$D0'
      : cfg.schedule === 'weekly'
        ? '$W0D0'
        : cfg.schedule === 'size-only'
          ? '*'
          : '@T00';
  const sizeKb = Math.max(1024, Math.round((cfg.maxSizeMb || 50) * 1024));
  const lines = [
    '# /etc/newsyslog.conf.d/daemondeck.conf',
    `# Level: ${cfg.syslogLevel} | Keep ${cfg.retainCount} archives (${cfg.retainDays}d) | Compression: ${cfg.compression}`,
  ];
  if (cfg.rotateAudit) {
    lines.push(`/var/log/daemondeck/audit.log root:wheel 600 ${cfg.retainCount} ${sizeKb} ${whenField} ${compFlag}C`);
  }
  if (cfg.rotateJails) {
    lines.push(`/var/log/jails/*.log          root:wheel 640 ${cfg.retainCount} ${sizeKb} ${whenField} ${compFlag}GN`);
  }
  if (cfg.rotateProxy) {
    lines.push(`/var/log/nginx/*.log          www:wheel  640 ${cfg.retainCount} ${sizeKb} ${whenField} ${compFlag}G`);
  }
  if (cfg.rotatePflog) {
    lines.push(`/var/log/pflog                root:wheel 600 ${cfg.retainCount} ${sizeKb} ${whenField} ${compFlag}B`);
  }
  if (cfg.remoteSyslogTarget?.trim()) {
    lines.push(`*.* @${cfg.remoteSyslogTarget.trim()}`);
  }
  return lines.join('\n');
}

function renderGeneralTab(s: HostSettings): string {
  const installedCount = s.bsdServices.filter((x) => x.installed).length;
  const activeRemotes = s.backups.remotes.filter((r) => r.enabled).length;
  return `
    <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
      <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <div class="mb-5">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Core FreeBSD Host Defaults</h2>
          <p class="text-xs text-[#e5bdbe] mt-1">Applied to new VNET jails, Bastille templates, PF firewall baselines, and ZFS provisioning.</p>
        </div>

        <form data-form="update-settings" class="space-y-5 text-xs">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Default ZFS Pool</span>
              <input name="zpool" value="${escapeHtml(s.zpool)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Default Bastille Base Release</span>
              <input name="baseRelease" value="${escapeHtml(s.baseRelease)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
            </label>
          </div>

          <label class="block">
            <span class="block text-[#e5bdbe] mb-1.5">PF Firewall Default Policy</span>
            <select name="defaultPfPolicy" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]">
              <option value="block-all-default" ${s.defaultPfPolicy === 'block-all-default' ? 'selected' : ''}>block-all-default (Zero-Trust Strict)</option>
              <option value="allow-outbound" ${s.defaultPfPolicy === 'allow-outbound' ? 'selected' : ''}>allow-outbound (NAT Permissive)</option>
            </select>
          </label>

          <div class="space-y-3 pt-1">
            <label class="flex items-center gap-3 cursor-pointer">
              <input type="checkbox" name="linuxulatorEnabled" ${s.linuxulatorEnabled ? 'checked' : ''} class="accent-[#e11d48]" />
              <span class="text-[#dfe2ee]">Auto-enable FreeBSD Linuxulator ABI for Debian/Ubuntu glibc Docker images</span>
            </label>
            <label class="flex items-center gap-3 cursor-pointer">
              <input type="checkbox" name="enforceRctl" ${s.enforceRctl ? 'checked' : ''} class="accent-[#e11d48]" />
              <span class="text-[#dfe2ee]">Enforce kernel rctl(8) CPU and memoryuse limits on every jail</span>
            </label>
          </div>

          <div class="pt-4 border-t border-[#5c3f40]/55 flex justify-end">
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Save Core Defaults</button>
          </div>
        </form>
      </section>

      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit space-y-4">
        <h2 class="text-sm font-semibold text-[#dfe2ee]">Active Platform Profile</h2>
        <div class="divide-y divide-[#5c3f40]/45 text-xs">
          <div class="py-2.5 flex items-center justify-between gap-2">
            <span class="text-[#ac8889]">Reverse Proxy</span>
            <span class="font-mono text-[#89ceff]">${escapeHtml(s.activeProxyEngine)}</span>
          </div>
          <div class="py-2.5 flex items-center justify-between gap-2">
            <span class="text-[#ac8889]">BSD Packages Installed</span>
            <span class="font-mono text-[#dfe2ee] tabular-nums">${installedCount} / ${s.bsdServices.length}</span>
          </div>
          <div class="py-2.5 flex items-center justify-between gap-2">
            <span class="text-[#ac8889]">AI Endpoints</span>
            <span class="font-mono text-[#dfe2ee] tabular-nums">${s.ai.endpoints.length}</span>
          </div>
          <div class="py-2.5 flex items-center justify-between gap-2">
            <span class="text-[#ac8889]">Admin Alert Email</span>
            <span class="font-mono text-[#dfe2ee] truncate max-w-[180px]">${escapeHtml(s.alerts.adminEmail)}</span>
          </div>
          <div class="py-2.5 flex items-center justify-between gap-2">
            <span class="text-[#ac8889]">Telegram Alerts</span>
            <span class="font-mono ${s.alerts.telegramEnabled ? 'text-[#4edea3]' : 'text-[#ac8889]'}">${s.alerts.telegramEnabled ? 'Enabled' : 'Disabled'}</span>
          </div>
          <div class="py-2.5 flex items-center justify-between gap-2">
            <span class="text-[#ac8889]">Scoped Operators</span>
            <span class="font-mono text-[#dfe2ee] tabular-nums">${s.scopedUsers.length}</span>
          </div>
          <div class="py-2.5 flex items-center justify-between gap-2">
            <span class="text-[#ac8889]">Backup Remotes</span>
            <span class="font-mono text-[#4edea3] tabular-nums">${activeRemotes} active</span>
          </div>
        </div>
      </section>
    </div>
  `;
}

function renderServicesTab(ui: ClientUIState, s: HostSettings): string {
  const filter = ui.serviceCategoryFilter;
  const visibleServices = s.bsdServices.filter((svc) =>
    filter === 'all' ? true : svc.category === filter
  );
  const proxyEngines = s.bsdServices.filter((svc) => svc.isProxyEngine);

  return `
    <div class="space-y-6">
      <!-- Active Reverse Proxy Engine Selector -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <div class="flex flex-wrap items-start justify-between gap-4 mb-5">
          <div>
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Primary FreeBSD Reverse Proxy &amp; Web Server Engine</h2>
            <p class="text-xs text-[#e5bdbe] mt-1">Select the native FreeBSD ingress proxy used for domain routing, TLS termination, and load balancing.</p>
          </div>
          <div class="text-xs font-mono text-[#4edea3]">Active: ${escapeHtml(s.activeProxyEngine)}</div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3.5">
          ${proxyEngines
            .map((p) => {
              const isActive = p.proxyKey === s.activeProxyEngine;
              return `
                <div class="bg-[#0a0e16] border ${isActive ? 'border-[#89ceff]' : 'border-[#5c3f40]'} rounded-md p-4 flex flex-col justify-between gap-3">
                  <div>
                    <div class="flex items-baseline justify-between gap-2">
                      <span class="text-xs font-semibold text-[#dfe2ee]">${escapeHtml(p.name)}</span>
                      <span class="font-mono text-[11px] ${isActive ? 'text-[#4edea3]' : 'text-[#ac8889]'}">${isActive ? 'Active' : `:${p.defaultPort}`}</span>
                    </div>
                    <div class="font-mono text-[11px] text-[#89ceff] mt-0.5">${escapeHtml(p.portOrigin)}</div>
                    <p class="text-[11px] text-[#e5bdbe] mt-2 leading-relaxed">${escapeHtml(p.summary)}</p>
                  </div>
                  <button
                    type="button"
                    data-action="settings-select-proxy"
                    data-engine="${escapeHtml(p.proxyKey || '')}"
                    ${isActive ? 'disabled' : ''}
                    class="w-full py-1.5 rounded text-xs font-medium transition-colors cursor-pointer ${
                      isActive
                        ? 'bg-[#1c2028] text-[#4edea3] cursor-default'
                        : 'bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee]'
                    }"
                  >
                    ${isActive ? 'Selected Engine' : `Switch to ${escapeHtml(p.name)}`}
                  </button>
                </div>
              `;
            })
            .join('')}
        </div>
      </section>

      <!-- FreeBSD Supported Services & Apache Family Catalog -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-6 py-4 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 class="text-sm font-semibold text-[#dfe2ee]">FreeBSD-Supported Reverse Proxies &amp; Apache Ecosystem</h2>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Verified FreeBSD <code class="font-mono text-[#89ceff]">pkg(8)</code> / ports packages including Apache Spark, Kafka, Tomcat, Traffic Server, Solr, Cassandra, ZooKeeper, and Guacamole.</p>
          </div>
          <div class="inline-flex rounded-md bg-[#0a0e16] border border-[#5c3f40] p-0.5 text-xs">
            <button type="button" data-action="settings-svc-filter" data-filter="all" class="px-3 py-1 rounded whitespace-nowrap cursor-pointer ${filter === 'all' ? 'bg-[#262a33] text-[#dfe2ee] font-medium' : 'text-[#e5bdbe]'}">All (${s.bsdServices.length})</button>
            <button type="button" data-action="settings-svc-filter" data-filter="reverse-proxy" class="px-3 py-1 rounded whitespace-nowrap cursor-pointer ${filter === 'reverse-proxy' ? 'bg-[#262a33] text-[#dfe2ee] font-medium' : 'text-[#e5bdbe]'}">Proxies &amp; Web</button>
            <button type="button" data-action="settings-svc-filter" data-filter="apache-ecosystem" class="px-3 py-1 rounded whitespace-nowrap cursor-pointer ${filter === 'apache-ecosystem' ? 'bg-[#262a33] text-[#dfe2ee] font-medium' : 'text-[#e5bdbe]'}">Apache Family</button>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead class="bg-[#0a0e16]/70 border-b border-[#5c3f40]/55 text-[#ac8889]">
              <tr>
                <th class="px-6 py-3 font-medium">Service</th>
                <th class="px-4 py-3 font-medium">FreeBSD Port / pkg</th>
                <th class="px-4 py-3 font-medium">Default Port</th>
                <th class="px-4 py-3 font-medium">Status</th>
                <th class="px-6 py-3 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#5c3f40]/40">
              ${visibleServices
                .map((svc) => {
                  const isActiveProxy = svc.proxyKey && svc.proxyKey === s.activeProxyEngine;
                  return `
                    <tr class="hover:bg-[#1c2028]/60">
                      <td class="px-6 py-3.5">
                        <div class="font-medium text-[#dfe2ee]">${escapeHtml(svc.name)}</div>
                        <div class="text-[11px] text-[#ac8889] mt-0.5 max-w-md">${escapeHtml(svc.summary)}</div>
                      </td>
                      <td class="px-4 py-3.5 font-mono text-[#89ceff] whitespace-nowrap">${escapeHtml(svc.portOrigin)} · ${escapeHtml(svc.pkgName)}</td>
                      <td class="px-4 py-3.5 font-mono tabular-nums text-[#dfe2ee]">${svc.defaultPort}</td>
                      <td class="px-4 py-3.5 font-mono whitespace-nowrap">
                        ${
                          isActiveProxy
                            ? '<span class="text-[#4edea3]">Active Proxy</span>'
                            : svc.installed
                              ? '<span class="text-[#89ceff]">Installed</span>'
                              : '<span class="text-[#ac8889]">Available</span>'
                        }
                      </td>
                      <td class="px-6 py-3.5 text-right whitespace-nowrap">
                        ${
                          isActiveProxy
                            ? '<span class="font-mono text-[11px] text-[#ac8889]">In use</span>'
                            : svc.installed
                              ? `<button type="button" data-action="settings-svc-toggle" data-id="${escapeHtml(svc.id)}" data-op="remove" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#93000a] text-[#ffb3b6] cursor-pointer">Remove</button>`
                              : `<button type="button" data-action="settings-svc-toggle" data-id="${escapeHtml(svc.id)}" data-op="install" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">Install pkg</button>`
                        }
                      </td>
                    </tr>
                  `;
                })
                .join('')}
            </tbody>
          </table>
        </div>
      </section>

      <!-- Custom GitHub / Direct Download URL Installer -->
      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Install from GitHub or Direct URL</h2>
          <p class="text-xs text-[#e5bdbe] mt-1 mb-4">Add custom FreeBSD packages, GitHub repositories, or HTTPS tarballs/binaries to the host provisioning script.</p>
          <form data-form="settings-add-custom-install" class="space-y-3.5 text-xs">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Package / Tool Name *</span>
              <input required name="name" placeholder="e.g. caddy-custom or spark-exporter" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Source Type</span>
                <select name="sourceType" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                  <option value="github">GitHub Repo</option>
                  <option value="url">Direct HTTPS</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Install Method</span>
                <select name="installMethod" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                  <option value="git-build">git build</option>
                  <option value="pkg-add">pkg add</option>
                  <option value="tarball">tar -xzf</option>
                  <option value="binary">bin install</option>
                </select>
              </label>
            </div>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Repository or Download URL (HTTPS) *</span>
              <input required name="url" type="url" placeholder="https://github.com/owner/repo" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Target</span>
                <select name="installTarget" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="host">FreeBSD Host</option>
                  <option value="jail">Dedicated VNET Jail</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">SHA-256 (optional)</span>
                <input name="sha256" placeholder="64-char hex digest" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>
            <button type="submit" class="w-full py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Add &amp; Provision Source</button>
          </form>
        </section>

        <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden h-fit">
          <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2">
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Registered Custom Sources (${s.customInstalls.length})</h2>
            <span class="font-mono text-[11px] text-[#89ceff]">Materialized to services-install.sh</span>
          </div>
          ${
            s.customInstalls.length === 0
              ? '<div class="p-8 text-center text-xs text-[#ac8889]">No custom GitHub or download URLs added yet.</div>'
              : `<div class="divide-y divide-[#5c3f40]/45">
                  ${s.customInstalls
                    .map(
                      (c) => `
                    <div class="px-6 py-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                      <div class="min-w-0">
                        <div class="font-mono font-medium text-[#dfe2ee]">${escapeHtml(c.name)} <span class="text-[#ac8889] font-normal">· ${escapeHtml(c.sourceType)} · ${escapeHtml(c.installMethod)} · ${escapeHtml(c.installTarget)}</span></div>
                        <div class="font-mono text-[11px] text-[#89ceff] truncate mt-1">${escapeHtml(c.url)}</div>
                        <div class="font-mono text-[11px] text-[#ac8889] mt-0.5">${escapeHtml(c.createdAt)} · <span class="text-[#4edea3]">${escapeHtml(c.status)}</span></div>
                      </div>
                      <button type="button" data-action="settings-delete-custom-install" data-id="${escapeHtml(c.id)}" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#93000a] text-[#ffb3b6] cursor-pointer shrink-0">Remove</button>
                    </div>`
                    )
                    .join('')}
                </div>`
          }
        </section>
      </div>
    </div>
  `;
}

function renderAiTab(s: HostSettings): string {
  const endpoints = s.ai.endpoints;
  const routing = s.ai.routing;
  const areaDefs: { key: keyof typeof routing; label: string; desc: string }[] = [
    { key: 'thinking', label: 'Thinking & Architecture', desc: 'Deep VNET topology, ZFS design, and multi-tier planning (e.g. Gemini Thinking).' },
    { key: 'working', label: 'Working & Code / Transpiler', desc: 'Dockerfile, Compose YAML, and script authoring (e.g. Kiro / fast coder).' },
    { key: 'audit', label: 'Security & PF Firewall Audit', desc: 'Zero-trust PF ruleset review and RBAC hardening.' },
    { key: 'triage', label: 'Incident & Syslog Triage', desc: 'Rapid diagnosis of jail crashes, rc.d failures, and pflog spikes.' },
  ];

  return `
    <div class="space-y-6">
      <!-- Area-to-Model Routing Matrix -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <div class="mb-5">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Multi-Model Area Routing</h2>
          <p class="text-xs text-[#e5bdbe] mt-1">Assign different AI endpoints and models to each operational area — for example Gemini for deep thinking and Kiro for fast code/stack work.</p>
        </div>

        <form data-form="settings-ai-routing" class="space-y-4 text-xs">
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            ${areaDefs
              .map(
                (a) => `
              <label class="block bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4">
                <span class="block font-semibold text-[#dfe2ee]">${escapeHtml(a.label)}</span>
                <span class="block text-[11px] text-[#ac8889] mt-0.5 mb-2.5">${escapeHtml(a.desc)}</span>
                <select name="${a.key}" class="w-full bg-[#181c24] border border-[#5c3f40] rounded px-3 py-2 font-mono text-[#89ceff]">
                  ${endpoints
                    .map(
                      (ep) =>
                        `<option value="${escapeHtml(ep.id)}" ${routing[a.key] === ep.id ? 'selected' : ''}>${escapeHtml(ep.name)} (${escapeHtml(ep.provider)} / ${escapeHtml(ep.model)})</option>`
                    )
                    .join('')}
                </select>
              </label>`
              )
              .join('')}
          </div>
          <div class="flex justify-end pt-2">
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Save Area Routing</button>
          </div>
        </form>
      </section>

      <!-- Configured AI Endpoints + Add Endpoint Form -->
      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden h-fit">
          <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2">
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Registered AI Endpoints (${endpoints.length})</h2>
            <span class="font-mono text-[11px] text-[#ac8889]">API keys stay strictly in server process.env</span>
          </div>
          <div class="divide-y divide-[#5c3f40]/45">
            ${endpoints
              .map(
                (ep) => `
              <div class="px-6 py-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div class="min-w-0">
                  <div class="flex items-baseline gap-2 flex-wrap">
                    <span class="font-semibold text-[#dfe2ee]">${escapeHtml(ep.name)}</span>
                    <span class="font-mono text-[11px] text-[#89ceff]">${escapeHtml(ep.provider)} / ${escapeHtml(ep.model)}</span>
                    <span class="font-mono text-[11px] ${ep.envConfigured ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">· ${ep.envConfigured ? 'Env Ready' : `Set ${escapeHtml(ep.apiKeyEnvVar)}`}</span>
                  </div>
                  <div class="font-mono text-[11px] text-[#ac8889] mt-1 truncate">${escapeHtml(ep.baseUrl)} · thinking=${escapeHtml(ep.thinkingLevel)} · secret=${escapeHtml(ep.apiKeyEnvVar)}</div>
                </div>
                <button
                  type="button"
                  data-action="settings-delete-ai-endpoint"
                  data-id="${escapeHtml(ep.id)}"
                  ${endpoints.length <= 1 ? 'disabled' : ''}
                  class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#93000a] disabled:opacity-40 text-[#ffb3b6] cursor-pointer shrink-0"
                >
                  Remove
                </button>
              </div>`
              )
              .join('')}
          </div>
        </section>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Add AI Model Endpoint</h2>
          <p class="text-xs text-[#e5bdbe] mt-1 mb-4">Connect Gemini, Kiro, OpenAI-compatible, Anthropic, OpenRouter, or local FreeBSD Ollama endpoints.</p>
          <form data-form="settings-add-ai-endpoint" class="space-y-3.5 text-xs">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Display Name *</span>
              <input required name="name" placeholder="e.g. Kiro Fast Worker" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Provider</span>
                <select name="provider" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="gemini">Google Gemini</option>
                  <option value="kiro">Kiro / Bedrock</option>
                  <option value="openai-compatible">OpenAI-Compatible</option>
                  <option value="anthropic">Anthropic</option>
                  <option value="openrouter">OpenRouter</option>
                  <option value="ollama">Ollama (Local)</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Thinking Level</span>
                <select name="thinkingLevel" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="high">High (Deep)</option>
                  <option value="medium">Medium</option>
                  <option value="low" selected>Low (Fast)</option>
                  <option value="off">Off</option>
                </select>
              </label>
            </div>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Model Identifier *</span>
              <input required name="model" placeholder="e.g. gemini-4-hydrogen or kiro-agent-v1" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Endpoint Base URL</span>
              <input name="baseUrl" placeholder="https://api.kiro.dev/v1 (leave blank for provider default)" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Server API Key Env Variable Name</span>
              <input name="apiKeyEnvVar" placeholder="e.g. KIRO_API_KEY" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              <span class="block text-[11px] text-[#ac8889] mt-1">Secret values are configured in server environment / Secrets — never stored in browser or state.json.</span>
            </label>
            <button type="submit" class="w-full py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Add Endpoint</button>
          </form>
        </section>
      </div>
    </div>
  `;
}

function renderAlertsTab(s: HostSettings): string {
  const a = s.alerts;
  return `
    <form data-form="settings-alerts" class="space-y-6 text-xs">
      <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <!-- Admin Email & SMTP Relay -->
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 space-y-4">
          <div class="flex items-start justify-between gap-3">
            <div>
              <h2 class="text-sm font-semibold text-[#dfe2ee]">Admin Email &amp; Mail Transport</h2>
              <p class="text-xs text-[#e5bdbe] mt-0.5">Primary operator recipient and Postfix/SMTP delivery settings.</p>
            </div>
            <span class="font-mono text-[11px] shrink-0 whitespace-nowrap ${a.smtpSecretConfigured ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${a.smtpSecretConfigured ? 'Transport Ready' : `Set ${escapeHtml(a.smtpPassEnvVar)}`}</span>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Admin Email *</span>
              <input required type="email" name="adminEmail" value="${escapeHtml(a.adminEmail)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">CC / On-Call Emails</span>
              <input name="ccEmails" value="${escapeHtml(a.ccEmails)}" placeholder="ops@example.com, sre@example.com" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Mail Transport</span>
              <select name="mailTransport" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="local-postfix" ${a.mailTransport === 'local-postfix' ? 'selected' : ''}>Local FreeBSD Postfix / Sendmail</option>
                <option value="smtp-relay" ${a.mailTransport === 'smtp-relay' ? 'selected' : ''}>External SMTP Relay (STARTTLS)</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Sender (From) Address</span>
              <input required type="email" name="smtpFrom" value="${escapeHtml(a.smtpFrom)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>

          <div class="grid grid-cols-3 gap-3">
            <label class="block col-span-2">
              <span class="block text-[#e5bdbe] mb-1">SMTP Host</span>
              <input name="smtpHost" value="${escapeHtml(a.smtpHost)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Port</span>
              <input type="number" name="smtpPort" value="${a.smtpPort}" min="1" max="65535" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
          </div>

          <div class="grid grid-cols-2 gap-3">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">SMTP User Env Var</span>
              <input name="smtpUserEnvVar" value="${escapeHtml(a.smtpUserEnvVar)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">SMTP Password Env Var</span>
              <input name="smtpPassEnvVar" value="${escapeHtml(a.smtpPassEnvVar)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>

          <label class="flex items-center gap-2.5 cursor-pointer pt-1">
            <input type="checkbox" name="smtpUseTls" ${a.smtpUseTls ? 'checked' : ''} class="accent-[#e11d48]" />
            <span class="text-[#dfe2ee]">Require STARTTLS / TLS 1.3 for SMTP relay</span>
          </label>
        </section>

        <!-- Telegram Channel Settings -->
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 space-y-4">
          <div class="flex items-start justify-between gap-3">
            <div>
              <h2 class="text-sm font-semibold text-[#dfe2ee]">Telegram Channel Alerts</h2>
              <p class="text-xs text-[#e5bdbe] mt-0.5">Push instant FreeBSD alerts to an operations Telegram channel or group.</p>
            </div>
            <span class="font-mono text-[11px] shrink-0 whitespace-nowrap ${a.telegramSecretConfigured ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${a.telegramSecretConfigured ? 'Bot Token Set' : `Set ${escapeHtml(a.telegramBotTokenEnvVar)}`}</span>
          </div>

          <label class="flex items-center gap-2.5 cursor-pointer">
            <input type="checkbox" name="telegramEnabled" ${a.telegramEnabled ? 'checked' : ''} class="accent-[#e11d48]" />
            <span class="text-[#dfe2ee] font-medium">Enable Telegram Channel Notifications</span>
          </label>

          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Telegram Channel / Chat ID</span>
            <input name="telegramChatId" value="${escapeHtml(a.telegramChatId)}" placeholder="-1002145689012 or @freebsd_ops" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>

          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Bot Token Server Env Var</span>
            <input name="telegramBotTokenEnvVar" value="${escapeHtml(a.telegramBotTokenEnvVar)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            <span class="block text-[11px] text-[#ac8889] mt-1">Configure the bot token in server Secrets / .env under this variable name.</span>
          </label>

          <label class="flex items-center gap-2.5 cursor-pointer">
            <input type="checkbox" name="telegramSilent" ${a.telegramSilent ? 'checked' : ''} class="accent-[#e11d48]" />
            <span class="text-[#dfe2ee]">Send silent notifications for non-critical events (disable sound)</span>
          </label>

          ${
            a.lastTestSummary
              ? `<div class="p-3 rounded bg-[#0a0e16] border border-[#5c3f40] font-mono text-[11px] text-[#4edea3]">${escapeHtml(a.lastTestSummary)}</div>`
              : ''
          }

          <div class="pt-2 flex flex-wrap gap-2">
            <button type="button" data-action="settings-test-alert" data-channel="both" class="px-3.5 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] font-medium cursor-pointer">Send Test Alert</button>
          </div>
        </section>
      </div>

      <!-- Granular Event Notification Matrix -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-3">
          <div>
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Alert Event Routing Matrix</h2>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Choose exactly which operational and security events dispatch to Admin Email and Telegram.</p>
          </div>
          <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer shrink-0">Save Alert Settings</button>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead class="bg-[#0a0e16]/70 border-b border-[#5c3f40]/55 text-[#ac8889]">
              <tr>
                <th class="px-6 py-3 font-medium">Event Trigger</th>
                <th class="px-4 py-3 font-medium text-center w-28">Email</th>
                <th class="px-6 py-3 font-medium text-center w-28">Telegram</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#5c3f40]/40">
              ${a.rules
                .map(
                  (r) => `
                <tr class="hover:bg-[#1c2028]/60">
                  <td class="px-6 py-3.5">
                    <div class="font-medium text-[#dfe2ee]">${escapeHtml(r.label)}</div>
                    <div class="text-[11px] text-[#ac8889] mt-0.5">${escapeHtml(r.description)}</div>
                  </td>
                  <td class="px-4 py-3.5 text-center">
                    <input type="checkbox" aria-label="Email alert for ${escapeHtml(r.label)}" name="rule_email_${escapeHtml(r.event)}" ${r.email ? 'checked' : ''} class="accent-[#e11d48] w-4 h-4 cursor-pointer" />
                  </td>
                  <td class="px-6 py-3.5 text-center">
                    <input type="checkbox" aria-label="Telegram alert for ${escapeHtml(r.label)}" name="rule_tg_${escapeHtml(r.event)}" ${r.telegram ? 'checked' : ''} class="accent-[#e11d48] w-4 h-4 cursor-pointer" />
                  </td>
                </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>
    </form>
  `;
}

function renderLogsTab(s: HostSettings): string {
  const l = s.logRotation;
  return `
    <div class="grid grid-cols-1 xl:grid-cols-5 gap-6">
      <section class="xl:col-span-3 bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <h2 class="text-sm font-semibold text-[#dfe2ee]">FreeBSD Log Settings &amp; newsyslog(8) Rotation</h2>
        <p class="text-xs text-[#e5bdbe] mt-1 mb-5">Configure syslog verbosity, archive rotation schedules, size caps, compression, and automatic purging.</p>

        <form data-form="settings-logs" class="space-y-4 text-xs">
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Syslog Level</span>
              <select name="syslogLevel" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                ${(['debug', 'info', 'notice', 'warning', 'err'] as const)
                  .map((lvl) => `<option value="${lvl}" ${l.syslogLevel === lvl ? 'selected' : ''}>${lvl}</option>`)
                  .join('')}
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Rotation Schedule</span>
              <select name="schedule" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="hourly" ${l.schedule === 'hourly' ? 'selected' : ''}>Hourly ($D0)</option>
                <option value="daily" ${l.schedule === 'daily' ? 'selected' : ''}>Daily (@T00)</option>
                <option value="weekly" ${l.schedule === 'weekly' ? 'selected' : ''}>Weekly ($W0D0)</option>
                <option value="size-only" ${l.schedule === 'size-only' ? 'selected' : ''}>Size Threshold Only (*)</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Archive Compression</span>
              <select name="compression" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="zstd" ${l.compression === 'zstd' ? 'selected' : ''}>zstd (Y flag)</option>
                <option value="gzip" ${l.compression === 'gzip' ? 'selected' : ''}>gzip (Z flag)</option>
                <option value="bzip2" ${l.compression === 'bzip2' ? 'selected' : ''}>bzip2 (J flag)</option>
                <option value="none" ${l.compression === 'none' ? 'selected' : ''}>None</option>
              </select>
            </label>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Max Log Size (MB)</span>
              <input type="number" name="maxSizeMb" value="${l.maxSizeMb}" min="1" max="2048" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Retained Archives</span>
              <input type="number" name="retainCount" value="${l.retainCount}" min="1" max="365" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Auto-Delete After (Days)</span>
              <input type="number" name="retainDays" value="${l.retainDays}" min="1" max="3650" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
          </div>

          <div class="pt-2 space-y-2.5">
            <div class="text-[#e5bdbe] font-medium">Managed Log Streams</div>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="rotateJails" ${l.rotateJails ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Jail daemon logs (/var/log/jails/*.log)</span>
              </label>
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="rotatePflog" ${l.rotatePflog ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">PF firewall binary log (/var/log/pflog)</span>
              </label>
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="rotateProxy" ${l.rotateProxy ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Reverse proxy access &amp; error logs</span>
              </label>
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="rotateAudit" ${l.rotateAudit ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">DaemonDeck admin audit.log</span>
              </label>
            </div>
          </div>

          <label class="block pt-1">
            <span class="block text-[#e5bdbe] mb-1.5">Remote Syslog Forwarder (optional)</span>
            <input name="remoteSyslogTarget" value="${escapeHtml(l.remoteSyslogTarget)}" placeholder="e.g. logs.datacenter.internal:514" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>

          <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end">
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Save Log Rotation</button>
          </div>
        </form>
      </section>

      <section class="xl:col-span-2 bg-[#0a0e16] border border-[#5c3f40] rounded-lg overflow-hidden h-fit">
        <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2">
          <span class="font-mono text-xs text-[#89ceff]">/etc/newsyslog.conf.d/daemondeck.conf</span>
          <button type="button" data-action="copy-text" data-copy="${escapeHtml(previewNewsyslogSnippet(l))}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
            ${icon('copy', 'w-3 h-3')} Copy
          </button>
        </div>
        <pre class="p-4 font-mono text-[11px] text-[#4edea3] leading-relaxed overflow-x-auto whitespace-pre">${escapeHtml(previewNewsyslogSnippet(l))}</pre>
      </section>
    </div>
  `;
}

function renderAccessAndPoliciesTab(ui: ClientUIState, s: HostSettings): string {
  const domains = ui.backend?.domains || [];
  const stacks = ui.backend?.stacks || [];
  const p = s.policies;

  return `
    <div class="space-y-6">
      <!-- Scoped Users & Domain-Level Docker Stack Access -->
      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden h-fit">
          <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2">
            <div>
              <h2 class="text-sm font-semibold text-[#dfe2ee]">Scoped Users &amp; Domain Access (${s.scopedUsers.length})</h2>
              <p class="text-xs text-[#e5bdbe] mt-0.5">Grant operators access strictly to assigned domains and their Docker/Compose stacks without exposing host settings or PF rules.</p>
            </div>
          </div>

          ${
            s.scopedUsers.length === 0
              ? '<div class="p-8 text-center text-xs text-[#ac8889]">No scoped operator accounts yet. Add one on the right.</div>'
              : `<div class="divide-y divide-[#5c3f40]/45">
                  ${s.scopedUsers
                    .map((u) => {
                      const caps: string[] = [];
                      if (u.permissions.editStacks) caps.push('Edit Stacks');
                      if (u.permissions.manageDomains) caps.push('Manage Domains');
                      if (u.permissions.controlJails) caps.push('Control Jails');
                      if (u.permissions.viewLogsAndShell) caps.push('Logs/Shell');
                      if (u.permissions.manageFirewall) caps.push('PF Firewall');
                      if (u.permissions.manageHostSettings) caps.push('Host Settings');
                      return `
                        <div class="px-6 py-4 flex flex-wrap items-start justify-between gap-4 text-xs">
                          <div class="space-y-1 min-w-0">
                            <div class="flex items-baseline gap-2 flex-wrap">
                              <span class="font-mono font-semibold text-[#dfe2ee]">${escapeHtml(u.username)}</span>
                              <span class="font-mono text-[11px] text-[#89ceff]">${escapeHtml(u.role)}</span>
                              <span class="font-mono text-[11px] ${u.enabled ? 'text-[#4edea3]' : 'text-[#ffb3b6]'}">· ${u.enabled ? 'Active' : 'Suspended'}</span>
                            </div>
                            <div class="text-[11px] text-[#ac8889] font-mono">${escapeHtml(u.email)}</div>
                            <div class="text-[11px] text-[#e5bdbe]">
                              Domains: <span class="font-mono text-[#dfe2ee]">${u.allowedDomains.length > 0 ? escapeHtml(u.allowedDomains.join(', ')) : u.role === 'admin' ? 'All Domains' : 'None assigned'}</span>
                              · Stacks: <span class="font-mono text-[#dfe2ee]">${u.allowedStacks.length > 0 ? escapeHtml(u.allowedStacks.join(', ')) : u.role === 'admin' ? 'All Stacks' : 'None assigned'}</span>
                            </div>
                            <div class="text-[11px] text-[#ac8889]">Capabilities: ${escapeHtml(caps.join(' · ') || 'Read-only')}</div>
                          </div>
                          <div class="flex items-center gap-2 shrink-0">
                            <button type="button" data-action="settings-toggle-user" data-id="${escapeHtml(u.id)}" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">${u.enabled ? 'Suspend' : 'Enable'}</button>
                            <button type="button" data-action="settings-delete-user" data-id="${escapeHtml(u.id)}" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#93000a] text-[#ffb3b6] cursor-pointer">Remove</button>
                          </div>
                        </div>`;
                    })
                    .join('')}
                </div>`
          }
        </section>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Add Scoped Operator</h2>
          <p class="text-xs text-[#e5bdbe] mt-1 mb-4">Restrict a user to specific domain(s) and allow them to change only their assigned Docker/Compose stack.</p>
          <form data-form="settings-add-user" class="space-y-3.5 text-xs">
            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Username *</span>
                <input required name="username" placeholder="e.g. shop-ops" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Role</span>
                <select name="role" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="domain-operator">Domain &amp; Stack Operator</option>
                  <option value="jail-operator">Jail Operator</option>
                  <option value="auditor">Read-Only Auditor</option>
                  <option value="admin">Full Host Admin</option>
                </select>
              </label>
            </div>

            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Operator Email *</span>
              <input required type="email" name="email" placeholder="operator@datacenter.internal" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>

            <div>
              <span class="block text-[#e5bdbe] mb-1.5">Allowed Domains (Scope)</span>
              <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-2.5 space-y-1.5 max-h-28 overflow-y-auto">
                ${
                  domains.length === 0
                    ? '<div class="text-[11px] text-[#ac8889]">No domains configured yet.</div>'
                    : domains
                        .map(
                          (d) => `
                      <label class="flex items-center gap-2 cursor-pointer font-mono text-[11px] text-[#dfe2ee]">
                        <input type="checkbox" name="allowedDomains" value="${escapeHtml(d.domain)}" class="accent-[#e11d48]" />
                        <span>${escapeHtml(d.domain)}</span>
                      </label>`
                        )
                        .join('')
                }
              </div>
            </div>

            <div>
              <span class="block text-[#e5bdbe] mb-1.5">Allowed Docker / Compose Stacks</span>
              <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-2.5 space-y-1.5 max-h-28 overflow-y-auto">
                ${
                  stacks.length === 0
                    ? '<div class="text-[11px] text-[#ac8889]">No Compose stacks deployed yet.</div>'
                    : stacks
                        .map(
                          (st) => `
                      <label class="flex items-center gap-2 cursor-pointer font-mono text-[11px] text-[#dfe2ee]">
                        <input type="checkbox" name="allowedStacks" value="${escapeHtml(st.name)}" class="accent-[#e11d48]" />
                        <span>${escapeHtml(st.name)}</span>
                      </label>`
                        )
                        .join('')
                }
              </div>
            </div>

            <div class="space-y-1.5 pt-1">
              <span class="block text-[#e5bdbe] mb-1">Permissions</span>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="perm_editStacks" checked class="accent-[#e11d48]" />
                <span>Can edit &amp; redeploy assigned Docker stacks</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="perm_manageDomains" checked class="accent-[#e11d48]" />
                <span>Can manage assigned domain proxy &amp; TLS</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="perm_controlJails" checked class="accent-[#e11d48]" />
                <span>Can start / stop / restart scoped jails</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="perm_viewLogsAndShell" checked class="accent-[#e11d48]" />
                <span>Can view logs &amp; scoped jexec shell</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="perm_manageFirewall" class="accent-[#e11d48]" />
                <span>Can edit PF firewall rules</span>
              </label>
            </div>

            <button type="submit" class="w-full py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Create Scoped User</button>
          </form>
        </section>
      </div>

      <!-- Basic Security & Operational Policy Rules -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <h2 class="text-sm font-semibold text-[#dfe2ee]">Basic Security &amp; Deployment Policy Rules</h2>
        <p class="text-xs text-[#e5bdbe] mt-1 mb-5">Host-wide guardrails applied across VNET jails, reverse proxy domains, and control-plane authentication.</p>

        <form data-form="settings-policies" class="space-y-5 text-xs">
          <div class="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            <label class="flex items-start gap-3 p-3.5 rounded bg-[#0a0e16] border border-[#5c3f40] cursor-pointer">
              <input type="checkbox" name="defaultDenyInboundPf" ${p.defaultDenyInboundPf ? 'checked' : ''} class="accent-[#e11d48] mt-0.5" />
              <span><strong class="block text-[#dfe2ee] font-medium">Default Deny Inbound PF Firewall</strong><span class="text-[11px] text-[#ac8889]">Block all unspecified ingress traffic on external interfaces.</span></span>
            </label>
            <label class="flex items-start gap-3 p-3.5 rounded bg-[#0a0e16] border border-[#5c3f40] cursor-pointer">
              <input type="checkbox" name="blockPrivilegedContainers" ${p.blockPrivilegedContainers ? 'checked' : ''} class="accent-[#e11d48] mt-0.5" />
              <span><strong class="block text-[#dfe2ee] font-medium">Block Privileged &amp; Host-Network Containers</strong><span class="text-[11px] text-[#ac8889]">Reject raw socket / host-namespace escalations during transpilation.</span></span>
            </label>
            <label class="flex items-start gap-3 p-3.5 rounded bg-[#0a0e16] border border-[#5c3f40] cursor-pointer">
              <input type="checkbox" name="requireHttpsTls13" ${p.requireHttpsTls13 ? 'checked' : ''} class="accent-[#e11d48] mt-0.5" />
              <span><strong class="block text-[#dfe2ee] font-medium">Require HTTPS &amp; TLS 1.3 on New Domains</strong><span class="text-[11px] text-[#ac8889]">Force HTTP-&gt;HTTPS redirects on all managed reverse proxy routes.</span></span>
            </label>
            <label class="flex items-start gap-3 p-3.5 rounded bg-[#0a0e16] border border-[#5c3f40] cursor-pointer">
              <input type="checkbox" name="requirePortBasicAuth" ${p.requirePortBasicAuth ? 'checked' : ''} class="accent-[#e11d48] mt-0.5" />
              <span><strong class="block text-[#dfe2ee] font-medium">Require Auth Guard on Exposed Host Ports</strong><span class="text-[11px] text-[#ac8889]">Protect non-domain host-bound jail ports with HTTP Basic Auth.</span></span>
            </label>
            <label class="flex items-start gap-3 p-3.5 rounded bg-[#0a0e16] border border-[#5c3f40] cursor-pointer">
              <input type="checkbox" name="enforceReadOnlyWebRoot" ${p.enforceReadOnlyWebRoot ? 'checked' : ''} class="accent-[#e11d48] mt-0.5" />
              <span><strong class="block text-[#dfe2ee] font-medium">Enforce Read-Only Root on Web Jails</strong><span class="text-[11px] text-[#ac8889]">Mount web jail rootfs read-only with isolated writable ZFS data volumes.</span></span>
            </label>
            <label class="flex items-start gap-3 p-3.5 rounded bg-[#0a0e16] border border-[#5c3f40] cursor-pointer">
              <input type="checkbox" name="autoSnapshotBeforeDeploy" ${p.autoSnapshotBeforeDeploy ? 'checked' : ''} class="accent-[#e11d48] mt-0.5" />
              <span><strong class="block text-[#dfe2ee] font-medium">Auto-Snapshot ZFS Before Stack Updates</strong><span class="text-[11px] text-[#ac8889]">Take an instant rollback snapshot prior to redeploying any stack.</span></span>
            </label>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-1">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Max Failed Logins Before Lockout</span>
              <input type="number" name="maxFailedLogins" value="${p.maxFailedLogins}" min="3" max="20" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Session Timeout (Hours)</span>
              <input type="number" name="sessionTimeoutHours" value="${p.sessionTimeoutHours}" min="1" max="168" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Allowed Admin CIDRs</span>
              <input name="allowedAdminCidrs" value="${escapeHtml(p.allowedAdminCidrs)}" placeholder="10.0.0.0/8, 192.168.0.0/16" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>

          <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end">
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Save Policy Rules</button>
          </div>
        </form>
      </section>
    </div>
  `;
}

function renderReposTab(s: HostSettings): string {
  const pkgRepos = s.pkgRepos.filter((r) => r.ecosystem === 'freebsd-pkg');
  const apkRepos = s.pkgRepos.filter((r) => r.ecosystem === 'alpine-apk');

  const renderRepoRows = (list: typeof s.pkgRepos) =>
    list.length === 0
      ? '<div class="p-6 text-xs text-[#ac8889] text-center">No repositories in this group.</div>'
      : `<div class="divide-y divide-[#5c3f40]/45">
          ${list
            .map(
              (r) => `
            <div class="px-6 py-4 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div class="min-w-0">
                <div class="flex items-baseline gap-2">
                  <span class="font-mono font-semibold text-[#dfe2ee]">${escapeHtml(r.name)}</span>
                  <span class="font-mono text-[11px] text-[#ac8889]">priority ${r.priority} · ${escapeHtml(r.mirrorType)} · ${escapeHtml(r.signatureType)}</span>
                  <span class="font-mono text-[11px] ${r.enabled ? 'text-[#4edea3]' : 'text-[#ac8889]'}">· ${r.enabled ? 'Enabled' : 'Disabled'}</span>
                </div>
                <div class="font-mono text-[11px] text-[#89ceff] truncate mt-1">${escapeHtml(r.url)}</div>
              </div>
              <div class="flex items-center gap-2 shrink-0">
                <button type="button" data-action="settings-toggle-repo" data-id="${escapeHtml(r.id)}" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">${r.enabled ? 'Disable' : 'Enable'}</button>
                <button type="button" data-action="settings-delete-repo" data-id="${escapeHtml(r.id)}" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#93000a] text-[#ffb3b6] cursor-pointer">Remove</button>
              </div>
            </div>`
            )
            .join('')}
        </div>`;

  return `
    <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
      <div class="xl:col-span-2 space-y-6">
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between">
            <div>
              <h2 class="text-sm font-semibold text-[#dfe2ee]">Main FreeBSD pkg(8) Repositories (${pkgRepos.length})</h2>
              <p class="text-xs text-[#e5bdbe] mt-0.5">Written to <code class="font-mono text-[#89ceff]">/usr/local/etc/pkg/repos/daemondeck.conf</code>.</p>
            </div>
          </div>
          ${renderRepoRows(pkgRepos)}
        </section>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between">
            <div>
              <h2 class="text-sm font-semibold text-[#dfe2ee]">Alpine apk / Container Mirror Repositories (${apkRepos.length})</h2>
              <p class="text-xs text-[#e5bdbe] mt-0.5">Used when translating Alpine <code class="font-mono text-[#89ceff]">apk add</code> packages and Linuxulator container builds.</p>
            </div>
          </div>
          ${renderRepoRows(apkRepos)}
        </section>
      </div>

      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
        <h2 class="text-sm font-semibold text-[#dfe2ee]">Add pkg / apk Repository</h2>
        <p class="text-xs text-[#e5bdbe] mt-1 mb-4">Add an official FreeBSD latest/quarterly branch, private Poudriere pkg mirror, or Alpine apk repository.</p>
        <form data-form="settings-add-repo" class="space-y-3.5 text-xs">
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Repository Name *</span>
            <input required name="name" placeholder="e.g. FreeBSD-latest or poudriere-local" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>
          <div class="grid grid-cols-3 gap-2.5">
            <label class="block col-span-2">
              <span class="block text-[#e5bdbe] mb-1">Ecosystem</span>
              <select name="ecosystem" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="freebsd-pkg">FreeBSD Host (pkg)</option>
                <option value="alpine-apk">Alpine / OCI (apk)</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Priority</span>
              <input type="number" name="priority" value="25" min="0" max="100" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
          </div>
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Repository URL *</span>
            <input required name="url" placeholder="pkg+https://pkg.FreeBSD.org/\${ABI}/latest" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>
          <div class="grid grid-cols-2 gap-3">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Mirror Type</span>
              <select name="mirrorType" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                <option value="srv">srv</option>
                <option value="http">http</option>
                <option value="none">none</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Signature</span>
              <select name="signatureType" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                <option value="fingerprints">fingerprints</option>
                <option value="pubkey">pubkey</option>
                <option value="none">none</option>
              </select>
            </label>
          </div>
          <button type="submit" class="w-full py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Add Repository</button>
        </form>
      </section>
    </div>
  `;
}

function renderBackupsTab(s: HostSettings): string {
  const b = s.backups;
  const providerLabels: Record<string, string> = {
    gdrive: 'Google Drive (rclone)',
    s3: 'S3 / R2 / Backblaze B2',
    sftp: 'SFTP / SSH',
    webdav: 'WebDAV',
  };

  return `
    <div class="space-y-6">
      <!-- Schedule, Rotation & Auto-Delete Policy -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <div class="flex flex-wrap items-start justify-between gap-4 mb-5">
          <div>
            <h2 class="text-sm font-semibold text-[#dfe2ee]">ZFS Backup Schedule, Rotation &amp; Auto-Delete Policy</h2>
            <p class="text-xs text-[#e5bdbe] mt-1">Automated snapshots, GFS retention, local/remote auto-deletion, and encrypted offsite archives.</p>
          </div>
          <div class="flex flex-wrap items-center gap-2 text-xs">
            <button type="button" data-action="settings-backup-run" class="px-3.5 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Run Backup Now</button>
            <button type="button" data-action="settings-backup-prune" class="px-3 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">Apply Rotation / Prune</button>
            <button type="button" data-action="settings-backup-upload" class="px-3 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] text-[#89ceff] cursor-pointer">Sync Pending Remotes</button>
          </div>
        </div>

        <form data-form="settings-backups" class="space-y-5 text-xs">
          <div class="grid grid-cols-1 sm:grid-cols-4 gap-4">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Schedule</span>
              <select name="schedule" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="hourly" ${b.schedule === 'hourly' ? 'selected' : ''}>Hourly</option>
                <option value="daily" ${b.schedule === 'daily' ? 'selected' : ''}>Daily</option>
                <option value="weekly" ${b.schedule === 'weekly' ? 'selected' : ''}>Weekly</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Run Time (UTC)</span>
              <input name="timeUtc" value="${escapeHtml(b.timeUtc)}" placeholder="03:15" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Compression</span>
              <select name="compression" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="zstd" ${b.compression === 'zstd' ? 'selected' : ''}>zstd</option>
                <option value="gzip" ${b.compression === 'gzip' ? 'selected' : ''}>gzip</option>
                <option value="lz4" ${b.compression === 'lz4' ? 'selected' : ''}>lz4</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Encryption Env Var</span>
              <input name="encryptionEnvVar" value="${escapeHtml(b.encryptionEnvVar)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>

          <div class="grid grid-cols-2 sm:grid-cols-6 gap-3">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Keep Daily</span>
              <input type="number" name="keepDaily" value="${b.keepDaily}" min="1" max="90" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Keep Weekly</span>
              <input type="number" name="keepWeekly" value="${b.keepWeekly}" min="0" max="52" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Keep Monthly</span>
              <input type="number" name="keepMonthly" value="${b.keepMonthly}" min="0" max="36" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Delete Local (d)</span>
              <input type="number" name="deleteLocalAfterDays" value="${b.deleteLocalAfterDays}" min="1" max="3650" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Delete Remote (d)</span>
              <input type="number" name="deleteRemoteAfterDays" value="${b.deleteRemoteAfterDays}" min="1" max="3650" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Max Local (GB)</span>
              <input type="number" name="maxLocalStorageGb" value="${b.maxLocalStorageGb}" min="5" max="100000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
            </label>
          </div>

          <div class="flex flex-wrap gap-5 pt-1">
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="enabled" ${b.enabled ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>Enable Scheduled Backups</span>
            </label>
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="encryptArchives" ${b.encryptArchives ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>Encrypt Archives (${b.encryptionSecretConfigured ? 'Passphrase Ready' : `Set ${escapeHtml(b.encryptionEnvVar)}`})</span>
            </label>
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="includeJails" ${b.includeJails ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>Jails</span>
            </label>
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="includeVolumes" ${b.includeVolumes ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>ZFS Volumes</span>
            </label>
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="includeConfigs" ${b.includeConfigs ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>/etc &amp; PF Configs</span>
            </label>
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="includeProxyCerts" ${b.includeProxyCerts ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>ACME TLS Certs</span>
            </label>
          </div>

          <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end">
            <button type="submit" class="px-4 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] border border-[#5c3f40] text-[#dfe2ee] font-medium cursor-pointer">Save Backup Policy</button>
          </div>
        </form>
      </section>

      <!-- Remote Upload Targets (Google Drive, S3, SFTP, WebDAV) -->
      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden h-fit">
          <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between">
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Remote Upload Destinations (${b.remotes.length})</h2>
            <span class="font-mono text-[11px] text-[#89ceff]">rclone · Google Drive / S3 / SFTP</span>
          </div>
          ${
            b.remotes.length === 0
              ? '<div class="p-8 text-center text-xs text-[#ac8889]">No remote backup targets configured yet.</div>'
              : `<div class="divide-y divide-[#5c3f40]/45">
                  ${b.remotes
                    .map(
                      (r) => `
                    <div class="px-6 py-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                      <div class="min-w-0">
                        <div class="flex items-baseline gap-2 flex-wrap">
                          <span class="font-semibold text-[#dfe2ee]">${escapeHtml(r.name)}</span>
                          <span class="font-mono text-[11px] text-[#89ceff]">${escapeHtml(providerLabels[r.provider] || r.provider)}</span>
                          <span class="font-mono text-[11px] ${r.enabled ? 'text-[#4edea3]' : 'text-[#ac8889]'}">· ${r.enabled ? 'Enabled' : 'Paused'}</span>
                          <span class="font-mono text-[11px] ${r.envConfigured ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">· ${r.envConfigured ? 'Auth Ready' : `Set ${escapeHtml(r.authEnvVar)}`}</span>
                        </div>
                        <div class="font-mono text-[11px] text-[#e5bdbe] truncate mt-1">${escapeHtml(r.remotePath)} · ${r.bandwidthLimitMbps > 0 ? `${r.bandwidthLimitMbps} MB/s cap` : 'unlimited'} · ${r.uploadAfterBackup ? 'auto-upload' : 'manual sync'} · ${r.autoPruneRemote ? 'auto-delete remote' : 'keep remote'}</div>
                      </div>
                      <div class="flex items-center gap-2 shrink-0">
                        <button type="button" data-action="settings-toggle-remote" data-id="${escapeHtml(r.id)}" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">${r.enabled ? 'Pause' : 'Enable'}</button>
                        <button type="button" data-action="settings-delete-remote" data-id="${escapeHtml(r.id)}" class="px-3 py-1 rounded bg-[#262a33] hover:bg-[#93000a] text-[#ffb3b6] cursor-pointer">Remove</button>
                      </div>
                    </div>`
                    )
                    .join('')}
                </div>`
          }
        </section>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Add Remote Backup Target</h2>
          <p class="text-xs text-[#e5bdbe] mt-1 mb-4">Stream rotated ZFS backup archives directly to Google Drive, S3/R2/B2, SFTP, or WebDAV via FreeBSD <code class="font-mono text-[#89ceff]">rclone</code>.</p>
          <form data-form="settings-add-remote" class="space-y-3.5 text-xs">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Target Name *</span>
              <input required name="name" placeholder="e.g. Google Drive DR Folder" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Provider</span>
                <select name="provider" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="gdrive">Google Drive (rclone)</option>
                  <option value="s3">S3 / R2 / Backblaze B2</option>
                  <option value="sftp">SFTP / SSH Server</option>
                  <option value="webdav">WebDAV</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Bandwidth Cap (MB/s)</span>
                <input type="number" name="bandwidthLimitMbps" value="25" min="0" max="10000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
              </label>
            </div>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Remote Path / Bucket *</span>
              <input required name="remotePath" placeholder="gdrive:/FreeBSD-Backups/node01" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Credential Env Var Name</span>
              <input name="authEnvVar" placeholder="RCLONE_CONFIG_GDRIVE_TOKEN" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="uploadAfterBackup" checked class="accent-[#e11d48]" />
              <span>Upload automatically after each backup</span>
            </label>
            <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="autoPruneRemote" checked class="accent-[#e11d48]" />
              <span>Auto-delete expired archives on remote</span>
            </label>
            <button type="submit" class="w-full py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Add Remote Target</button>
          </form>
        </section>
      </div>

      <!-- Backup Archive History -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Backup Archive History (${b.history.length})</h2>
          <span class="font-mono text-[11px] text-[#ac8889]">Local ZFS snapshots &amp; remote sync status</span>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead class="bg-[#0a0e16]/70 border-b border-[#5c3f40]/55 text-[#ac8889]">
              <tr>
                <th class="px-6 py-3 font-medium">Archive ID &amp; Timestamp</th>
                <th class="px-4 py-3 font-medium">Scope</th>
                <th class="px-4 py-3 font-medium">Size</th>
                <th class="px-4 py-3 font-medium">Local State</th>
                <th class="px-4 py-3 font-medium">Remote Uploads</th>
                <th class="px-6 py-3 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#5c3f40]/40">
              ${
                b.history.length === 0
                  ? '<tr><td colspan="6" class="px-6 py-8 text-center text-[#ac8889]">No backup archives yet. Click "Run Backup Now" above.</td></tr>'
                  : b.history
                      .map(
                        (h) => `
                    <tr class="hover:bg-[#1c2028]/60">
                      <td class="px-6 py-3 font-mono">
                        <div class="text-[#dfe2ee]">${escapeHtml(h.id)}</div>
                        <div class="text-[11px] text-[#ac8889] tabular-nums">${escapeHtml(h.timestamp)}</div>
                      </td>
                      <td class="px-4 py-3 font-mono text-[#e5bdbe]">${escapeHtml(h.scope)} · ${escapeHtml(h.compression)}${h.encrypted ? ' · enc' : ''}</td>
                      <td class="px-4 py-3 font-mono tabular-nums text-[#dfe2ee]">${h.sizeMb} MB</td>
                      <td class="px-4 py-3 font-mono ${h.localState === 'Stored' ? 'text-[#4edea3]' : 'text-[#ac8889]'}">${escapeHtml(h.localState)}</td>
                      <td class="px-4 py-3 font-mono text-[11px]">
                        ${
                          h.remoteUploads.length === 0
                            ? '<span class="text-[#ac8889]">Local only</span>'
                            : h.remoteUploads
                                .map(
                                  (u) =>
                                    `<span class="${u.status === 'Uploaded' ? 'text-[#89ceff]' : 'text-[#fbbf24]'}">${escapeHtml(u.targetName)}: ${escapeHtml(u.status)}</span>`
                                )
                                .join(' · ')
                        }
                      </td>
                      <td class="px-6 py-3 text-right">
                        <button type="button" data-action="settings-delete-backup" data-id="${escapeHtml(h.id)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] cursor-pointer">Delete</button>
                      </td>
                    </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </section>
    </div>
  `;
}

export function renderPlatformSettingsView(ui: ClientUIState): string {
  const s = ui.backend!.settings;
  const activeTab = ui.settingsTab || 'general';

  let bodyHtml = '';
  switch (activeTab) {
    case 'general':
      bodyHtml = renderGeneralTab(s);
      break;
    case 'services':
      bodyHtml = renderServicesTab(ui, s);
      break;
    case 'ai':
      bodyHtml = renderAiTab(s);
      break;
    case 'alerts':
      bodyHtml = renderAlertsTab(s);
      break;
    case 'logs':
      bodyHtml = renderLogsTab(s);
      break;
    case 'access':
      bodyHtml = renderAccessAndPoliciesTab(ui, s);
      break;
    case 'repos':
      bodyHtml = renderReposTab(s);
      break;
    case 'backups':
      bodyHtml = renderBackupsTab(s);
      break;
  }

  return `
    <div class="space-y-6">
      <div>
        <h1 class="text-xl font-semibold tracking-tight text-[#dfe2ee]">Host &amp; Platform Settings</h1>
        <p class="text-sm text-[#e5bdbe] mt-1">Configure FreeBSD reverse proxies &amp; Apache services, multi-model AI routing, Email/Telegram alerts, log rotation, domain-scoped users, pkg/apk repos, and remote backups.</p>
      </div>

      <!-- Segmented Sub-Tab Navigation -->
      <div role="tablist" aria-label="Settings sections" class="flex items-center gap-1 overflow-x-auto pb-1 border-b border-[#5c3f40]/60">
        ${SETTINGS_TABS.map((t) => {
          const isSelected = activeTab === t.id;
          return `
            <button
              type="button"
              role="tab"
              aria-selected="${isSelected ? 'true' : 'false'}"
              data-action="settings-tab"
              data-tab="${t.id}"
              class="px-3.5 py-2 text-xs font-medium rounded-t-md border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                isSelected
                  ? 'border-[#e11d48] text-[#89ceff] bg-[#181c24]'
                  : 'border-transparent text-[#e5bdbe] hover:text-[#dfe2ee] hover:bg-[#181c24]/60'
              }"
            >
              ${escapeHtml(t.label)}
            </button>`;
        }).join('')}
      </div>

      ${bodyHtml}
    </div>
  `;
}
