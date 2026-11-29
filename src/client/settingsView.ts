import type {
  HostSettings,
  LogRotationSettings,
  ReverseProxyEngine,
  SettingsTabId,
} from '../types/freebsd';
import type { ClientUIState } from './state';
import { escapeHtml, icon } from './dom';

const SETTINGS_TABS: { id: SettingsTabId; label: string }[] = [
  { id: 'general', label: 'General' },
  { id: 'services', label: 'Web, Proxy & BSD' },
  { id: 'ssl', label: "SSL & Let's Encrypt" },
  { id: 'docker', label: 'Docker & Registry' },
  { id: 'autoscale', label: 'Autoscale & Health' },
  { id: 'ai', label: 'AI & Multi-Model' },
  { id: 'alerts', label: 'Email & Telegram' },
  { id: 'logs', label: 'Log Rotation' },
  { id: 'access', label: 'Users & Policies' },
  { id: 'repos', label: 'Pkg & Apk Repos' },
  { id: 'backups', label: 'Backups & Remote' },
];

const SSL_ENGINE_TABS: { id: ReverseProxyEngine; label: string }[] = [
  { id: 'nginx', label: 'Nginx' },
  { id: 'caddy', label: 'Caddy' },
  { id: 'apache24', label: 'Apache 2.4' },
  { id: 'haproxy', label: 'HAProxy' },
  { id: 'traefik', label: 'Traefik' },
  { id: 'varnish7', label: 'Varnish 7 + Hitch' },
  { id: 'h2o', label: 'H2O' },
];

const SSL_DNS_OPTIONS: { id: string; label: string; envVar: string }[] = [
  { id: 'cloudflare', label: 'Cloudflare (Proxy / Tunnel / DNS)', envVar: 'CF_API_TOKEN' },
  { id: 'route53', label: 'AWS Route53', envVar: 'AWS_ACCESS_KEY_ID' },
  { id: 'digitalocean', label: 'DigitalOcean DNS', envVar: 'DO_API_KEY' },
  { id: 'hetzner', label: 'Hetzner DNS', envVar: 'HETZNER_DNS_TOKEN' },
  { id: 'gandi', label: 'Gandi LiveDNS', envVar: 'GANDI_LIVEDNS_KEY' },
  { id: 'porkbun', label: 'Porkbun DNS', envVar: 'PORKBUN_API_KEY' },
  { id: 'duckdns', label: 'DuckDNS', envVar: 'DUCKDNS_TOKEN' },
  { id: 'custom-acme-dns', label: 'Custom acme.sh DNS Hook', envVar: 'ACME_DNS_API_TOKEN' },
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
            <span class="text-[#ac8889]">Let's Encrypt Certs</span>
            <span class="font-mono text-[#4edea3] tabular-nums">${s.ssl?.certificates?.length || 0} managed</span>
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

function renderSslTab(ui: ClientUIState, s: HostSettings): string {
  const ssl = s.ssl;
  const certs = ssl?.certificates || [];
  const challengeMode = ui.sslFormChallengeMode || 'behind-cloud-dns01';
  const isDns01 = challengeMode === 'behind-cloud-dns01';
  const previewEngine = ui.sslPreviewEngine || s.activeProxyEngine;
  const previewMode = ui.sslPreviewMode || 'engine-config';
  const previewText =
    previewMode === 'acme-script'
      ? ui.sslPreviewScript || '# Loading acme-ssl.sh...'
      : ui.sslPreviewConfig || `# Loading ${previewEngine} TLS config...`;

  return `
    <div class="space-y-6">
      <!-- Top Action & Guide Strip -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div class="min-w-0">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Unified Let's Encrypt &amp; ACME SSL Manager (All 7 FreeBSD Engines)</h2>
          <p class="text-xs text-[#e5bdbe] mt-0.5">
            Request certificates directly (<span class="font-mono text-[#89ceff]">HTTP-01</span> / <span class="font-mono text-[#89ceff]">TLS-ALPN-01</span>) or behind Cloudflare, CDNs &amp; Tunnels (<span class="font-mono text-[#4edea3]">DNS-01</span> with wildcard <span class="font-mono">*.domain</span> support).
          </p>
        </div>
        <div class="flex items-center gap-2 shrink-0 flex-wrap">
          <button type="button" data-action="open-ssl-guide" class="px-3.5 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer">
            ${icon('filetext', 'w-3.5 h-3.5 text-[#89ceff]')} Open SSL_PROXY_GUIDE.md
          </button>
          <button type="button" data-action="download-ssl-guide" class="px-3.5 py-2 rounded-md bg-[#0a0e16] border border-[#5c3f40] hover:bg-[#1c2028] text-[#e5bdbe] text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer">
            ${icon('download', 'w-3.5 h-3.5 text-[#4edea3]')} Download Guide (.md)
          </button>
        </div>
      </section>

      <!-- Request Certificate + Global ACME & Behind-Cloud Settings -->
      <div class="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <!-- NPM-Style Certificate Issuer -->
        <section class="xl:col-span-7 bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <div class="flex items-start justify-between gap-3 mb-4">
            <div>
              <h3 class="text-sm font-semibold text-[#dfe2ee]">Request Let's Encrypt Certificate</h3>
              <p class="text-xs text-[#e5bdbe] mt-0.5">Issue &amp; deploy directly to the active proxy engine or target a specific FreeBSD proxy engine.</p>
            </div>
            <span class="font-mono text-[11px] text-[#89ceff] whitespace-nowrap shrink-0">Active: ${escapeHtml(s.activeProxyEngine)}</span>
          </div>

          <form data-form="settings-ssl-issue" class="space-y-4 text-xs">
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Primary Domain or Wildcard *</span>
                <input required name="primaryDomain" placeholder="${isDns01 ? '*.app.example.com' : 'portal.example.com'}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Additional SAN Domains (optional)</span>
                <input name="sans" placeholder="example.com, www.example.com" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
              </label>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">ACME Challenge &amp; Network Mode</span>
                <select name="challengeMode" data-select="ssl-challenge-mode" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="behind-cloud-dns01" ${challengeMode === 'behind-cloud-dns01' ? 'selected' : ''}>Behind Cloud / CDN (DNS-01 · Wildcards OK)</option>
                  <option value="direct-http01" ${challengeMode === 'direct-http01' ? 'selected' : ''}>Direct Public IP (HTTP-01 · Port 80)</option>
                  <option value="direct-tls-alpn01" ${challengeMode === 'direct-tls-alpn01' ? 'selected' : ''}>Direct Public IP (TLS-ALPN-01 · Port 443)</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Target Reverse Proxy Engine</span>
                <select name="proxyEngine" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="active">Follow Active Engine (${escapeHtml(s.activeProxyEngine)})</option>
                  ${SSL_ENGINE_TABS.map(
                    (eng) => `<option value="${eng.id}">${escapeHtml(eng.label)} (${eng.id})</option>`
                  ).join('')}
                </select>
              </label>
            </div>

            ${
              isDns01
                ? `<div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5 p-3.5 rounded-md bg-[#0a0e16] border border-[#5c3f40]">
                    <label class="block">
                      <span class="block text-[#e5bdbe] mb-1">DNS-01 Provider (Behind Cloud / CDN)</span>
                      <select name="dnsProvider" class="w-full bg-[#181c24] border border-[#5c3f40] rounded px-3 py-2 font-mono text-[#89ceff]">
                        ${SSL_DNS_OPTIONS.map(
                          (p) =>
                            `<option value="${p.id}" ${ssl.defaultDnsProvider === p.id ? 'selected' : ''}>${escapeHtml(p.label)}</option>`
                        ).join('')}
                      </select>
                    </label>
                    <label class="block">
                      <span class="block text-[#e5bdbe] mb-1">DNS API Token Server Env Var</span>
                      <input name="dnsApiEnvVar" value="${escapeHtml(ssl.defaultDnsEnvVar)}" placeholder="CF_API_TOKEN" class="w-full bg-[#181c24] border border-[#5c3f40] rounded px-3 py-2 font-mono text-[#dfe2ee]" />
                      <span class="block text-[11px] text-[#ac8889] mt-1">Stored only in server Secrets / .env — never sent from browser.</span>
                    </label>
                  </div>`
                : `<div class="p-3 rounded-md bg-[#0a0e16] border border-[#5c3f40] text-[11px] text-[#e5bdbe]">
                    Direct challenge validates <span class="font-mono text-[#89ceff]">/.well-known/acme-challenge/</span> or TLS-ALPN on this FreeBSD host. Switch to <span class="font-mono text-[#4edea3]">Behind Cloud (DNS-01)</span> for Cloudflare Orange Cloud, Tunnels, or wildcard certs.
                  </div>`
            }

            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
              <label class="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" name="forceHttps" checked class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Force HTTPS</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" name="hstsEnabled" checked class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">HSTS Header</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" name="http2Enabled" checked class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">HTTP/2 ALPN</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" name="autoRenew" checked class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Auto-Renew</span>
              </label>
            </div>

            <div class="pt-3 border-t border-[#5c3f40]/55 flex items-center justify-between gap-3">
              <span class="font-mono text-[11px] text-[#ac8889]">CA: ${escapeHtml(ssl.caProvider)} · Key: ${escapeHtml(ssl.keyType)}</span>
              <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium whitespace-nowrap cursor-pointer">Issue &amp; Deploy Certificate</button>
            </div>
          </form>
        </section>

        <!-- Global ACME & Behind-the-Cloud Real-IP Defaults -->
        <section class="xl:col-span-5 bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 h-fit">
          <div class="flex items-start justify-between gap-2 mb-4">
            <div>
              <h3 class="text-sm font-semibold text-[#dfe2ee]">ACME &amp; Behind-Cloud Defaults</h3>
              <p class="text-xs text-[#e5bdbe] mt-0.5">CA environment, renewal window, and upstream proxy real-IP headers.</p>
            </div>
            <span class="font-mono text-[11px] whitespace-nowrap shrink-0 ${ssl.defaultDnsEnvConfigured ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${ssl.defaultDnsEnvConfigured ? 'DNS Env Ready' : `Set ${escapeHtml(ssl.defaultDnsEnvVar)}`}</span>
          </div>

          <form data-form="settings-ssl-global" class="space-y-3.5 text-xs">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">ACME Account Email *</span>
              <input required type="email" name="acmeEmail" value="${escapeHtml(ssl.acmeEmail)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>

            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Certificate Authority</span>
                <select name="caProvider" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                  <option value="letsencrypt-prod" ${ssl.caProvider === 'letsencrypt-prod' ? 'selected' : ''}>Let's Encrypt Prod</option>
                  <option value="letsencrypt-staging" ${ssl.caProvider === 'letsencrypt-staging' ? 'selected' : ''}>Let's Encrypt Staging</option>
                  <option value="zerossl" ${ssl.caProvider === 'zerossl' ? 'selected' : ''}>ZeroSSL ACME</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Key Algorithm</span>
                <select name="keyType" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                  <option value="ec-256" ${ssl.keyType === 'ec-256' ? 'selected' : ''}>ECDSA P-256</option>
                  <option value="ec-384" ${ssl.keyType === 'ec-384' ? 'selected' : ''}>ECDSA P-384</option>
                  <option value="rsa-2048" ${ssl.keyType === 'rsa-2048' ? 'selected' : ''}>RSA 2048</option>
                  <option value="rsa-4096" ${ssl.keyType === 'rsa-4096' ? 'selected' : ''}>RSA 4096</option>
                </select>
              </label>
            </div>

            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Renew Before (Days)</span>
                <input type="number" name="renewBeforeDays" value="${ssl.renewBeforeDays}" min="7" max="85" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono tabular-nums text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Behind-Cloud Real-IP Header</span>
                <select name="realIpHeader" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                  <option value="CF-Connecting-IP" ${ssl.realIpHeader === 'CF-Connecting-IP' ? 'selected' : ''}>CF-Connecting-IP</option>
                  <option value="X-Forwarded-For" ${ssl.realIpHeader === 'X-Forwarded-For' ? 'selected' : ''}>X-Forwarded-For</option>
                  <option value="X-Real-IP" ${ssl.realIpHeader === 'X-Real-IP' ? 'selected' : ''}>X-Real-IP</option>
                </select>
              </label>
            </div>

            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Default DNS-01 Provider</span>
                <select name="defaultDnsProvider" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]">
                  ${SSL_DNS_OPTIONS.map(
                    (p) =>
                      `<option value="${p.id}" ${ssl.defaultDnsProvider === p.id ? 'selected' : ''}>${escapeHtml(p.label.split(' ')[0])}</option>`
                  ).join('')}
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Default DNS Env Var</span>
                <input name="defaultDnsEnvVar" value="${escapeHtml(ssl.defaultDnsEnvVar)}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>

            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Trusted Upstream Proxy CIDRs</span>
              <input name="trustedProxyCidrs" value="${escapeHtml(ssl.trustedProxyCidrs)}" placeholder="173.245.48.0/20, 104.16.0.0/13" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>

            <div class="space-y-2 pt-0.5">
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="behindCloudDefault" ${ssl.behindCloudDefault ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Enable Behind-Cloud / CDN Real-IP restoration globally</span>
              </label>
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="trustCloudflareIps" ${ssl.trustCloudflareIps ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Include official Cloudflare edge IPv4 ranges</span>
              </label>
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="proxyProtocolV2" ${ssl.proxyProtocolV2 ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Enable PROXY Protocol v2 (upstream TCP LB / Spectrum)</span>
              </label>
              <label class="flex items-center gap-2.5 cursor-pointer">
                <input type="checkbox" name="autoRenewEnabled" ${ssl.autoRenewEnabled ? 'checked' : ''} class="accent-[#e11d48]" />
                <span class="text-[#dfe2ee]">Run daily FreeBSD acme.sh renewal cron</span>
              </label>
            </div>

            <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end">
              <button type="submit" class="px-4 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] font-medium cursor-pointer">Save Global ACME Defaults</button>
            </div>
          </form>
        </section>
      </div>

      <!-- Managed Certificates Inventory Table -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-6 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 class="text-sm font-semibold text-[#dfe2ee]">Managed SSL Certificates (${certs.length})</h3>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Deployed under <code class="font-mono text-[#89ceff]">/usr/local/etc/ssl/acme/&lt;domain&gt;/</code> with automated engine reload hooks.</p>
          </div>
          <span class="font-mono text-[11px] text-[#4edea3]">Materialized to acme-ssl.sh &amp; ssl-${escapeHtml(s.activeProxyEngine)}.conf</span>
        </div>

        ${
          certs.length === 0
            ? '<div class="p-8 text-center text-xs text-[#ac8889]">No SSL certificates configured yet. Request one above using Direct HTTP-01 or Behind-Cloud DNS-01.</div>'
            : `<div class="overflow-x-auto">
                <table class="w-full text-left text-xs">
                  <thead class="bg-[#0a0e16]/70 border-b border-[#5c3f40]/55 text-[#ac8889]">
                    <tr>
                      <th class="px-6 py-3 font-medium">Domain &amp; SANs</th>
                      <th class="px-4 py-3 font-medium">Validation &amp; Exposure</th>
                      <th class="px-4 py-3 font-medium">Engine &amp; Reload Hook</th>
                      <th class="px-4 py-3 font-medium">Status &amp; Expiry</th>
                      <th class="px-6 py-3 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-[#5c3f40]/40">
                    ${certs
                      .map((c) => {
                        const modeLabel =
                          c.challengeMode === 'behind-cloud-dns01'
                            ? `Behind Cloud · DNS-01 (${c.dnsProvider || 'cloudflare'})`
                            : c.challengeMode === 'direct-tls-alpn01'
                              ? 'Direct · TLS-ALPN-01 (:443)'
                              : 'Direct · HTTP-01 (:80)';
                        const engineLabel =
                          c.proxyEngine === 'active'
                            ? `active (${s.activeProxyEngine})`
                            : c.proxyEngine;
                        return `
                          <tr class="hover:bg-[#1c2028]/60">
                            <td class="px-6 py-3.5">
                              <div class="font-mono font-medium text-[#dfe2ee]">${escapeHtml(c.primaryDomain)}${c.wildcard ? ' <span class="text-[#4edea3] font-normal">· wildcard</span>' : ''}</div>
                              ${
                                c.sans && c.sans.length > 0
                                  ? `<div class="font-mono text-[11px] text-[#ac8889] mt-0.5">SAN: ${escapeHtml(c.sans.join(', '))}</div>`
                                  : ''
                              }
                              <div class="font-mono text-[11px] text-[#ac8889] mt-0.5">${escapeHtml(c.keyType)} · ${c.forceHttps ? 'HTTPS redirect' : 'Dual HTTP/HTTPS'}${c.hstsEnabled ? ' · HSTS' : ''}</div>
                            </td>
                            <td class="px-4 py-3.5">
                              <div class="font-mono text-[11px] ${c.challengeMode === 'behind-cloud-dns01' ? 'text-[#4edea3]' : 'text-[#89ceff]'}">${escapeHtml(modeLabel)}</div>
                              ${
                                c.challengeMode === 'behind-cloud-dns01' && c.dnsApiEnvVar
                                  ? `<div class="font-mono text-[11px] mt-0.5 ${c.dnsEnvConfigured ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">env: ${escapeHtml(c.dnsApiEnvVar)} (${c.dnsEnvConfigured ? 'Ready' : 'Not set'})</div>`
                                  : `<div class="font-mono text-[11px] text-[#ac8889] mt-0.5">Webroot / direct socket</div>`
                              }
                            </td>
                            <td class="px-4 py-3.5">
                              <div class="font-mono text-[#89ceff]">${escapeHtml(engineLabel)}</div>
                              <div class="font-mono text-[11px] text-[#ac8889] mt-0.5 max-w-[260px] truncate" title="${escapeHtml(c.lastDeployHook)}">${escapeHtml(c.lastDeployHook)}</div>
                            </td>
                            <td class="px-4 py-3.5 whitespace-nowrap">
                              <div class="font-mono ${c.status === 'Active' ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">${escapeHtml(c.status)}</div>
                              <div class="font-mono text-[11px] text-[#ac8889] tabular-nums mt-0.5">Exp: ${escapeHtml(c.expiresAt.slice(0, 10))}</div>
                            </td>
                            <td class="px-6 py-3.5 text-right whitespace-nowrap space-x-1.5">
                              <button type="button" data-action="settings-ssl-renew" data-id="${escapeHtml(c.id)}" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">Renew</button>
                              <button type="button" data-action="settings-ssl-toggle-autorenew" data-id="${escapeHtml(c.id)}" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] ${c.autoRenew ? 'text-[#4edea3]' : 'text-[#ac8889]'} cursor-pointer">${c.autoRenew ? 'Auto: ON' : 'Auto: OFF'}</button>
                              <button type="button" data-action="settings-ssl-delete" data-id="${escapeHtml(c.id)}" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#93000a] text-[#ffb3b6] cursor-pointer">Remove</button>
                            </td>
                          </tr>
                        `;
                      })
                      .join('')}
                  </tbody>
                </table>
              </div>`
        }
      </section>

      <!-- Multi-Engine FreeBSD TLS Config & acme.sh Script Preview -->
      <section class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-1 overflow-x-auto">
            ${SSL_ENGINE_TABS.map(
              (eng) => `
                <button
                  type="button"
                  data-action="settings-ssl-preview-engine"
                  data-engine="${eng.id}"
                  class="px-2.5 py-1.5 rounded text-xs font-mono whitespace-nowrap shrink-0 cursor-pointer ${
                    previewEngine === eng.id && previewMode === 'engine-config'
                      ? 'bg-[#262a33] text-[#89ceff] font-medium'
                      : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
                  }"
                >
                  ${escapeHtml(eng.label)}
                </button>`
            ).join('')}
            <button
              type="button"
              data-action="settings-ssl-preview-mode"
              data-mode="acme-script"
              class="px-2.5 py-1.5 rounded text-xs font-mono whitespace-nowrap shrink-0 cursor-pointer ${
                previewMode === 'acme-script'
                  ? 'bg-[#262a33] text-[#4edea3] font-medium'
                  : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
              }"
            >
              acme-ssl.sh
            </button>
          </div>
          <button type="button" data-action="copy-text" data-copy="${escapeHtml(previewText)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 shrink-0 cursor-pointer">
            ${icon('copy', 'w-3 h-3')} Copy
          </button>
        </div>
        <pre class="p-4 font-mono text-[11px] ${previewMode === 'acme-script' ? 'text-[#4edea3]' : 'text-[#dfe2ee]'} leading-relaxed overflow-x-auto max-h-[380px] whitespace-pre">${escapeHtml(ui.sslPreviewLoading ? 'Generating FreeBSD TLS preview...' : previewText)}</pre>
      </section>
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

function renderDockerTab(ui: ClientUIState, s: HostSettings): string {
  const d = s.docker;
  const previewText =
    ui.dockerConfigPreviewText || '# Click Refresh Preview or save settings to view docker-registry.conf';

  return `
    <div class="space-y-6">
      <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <!-- Docker Hub Token & Pull Proxy Form -->
        <section class="xl:col-span-2 bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
          <div class="flex flex-wrap items-start justify-between gap-3 mb-5">
            <div>
              <h2 class="text-sm font-semibold text-[#dfe2ee]">Docker Hub Access Token &amp; Registry Pull Proxy</h2>
              <p class="text-xs text-[#e5bdbe] mt-1">Authenticate Docker Hub pulls using a server-side environment variable and route OCI downloads through an HTTP/HTTPS proxy or registry mirror.</p>
            </div>
            <span class="font-mono text-xs ${d.dockerHubTokenConfigured ? 'text-[#4edea3]' : 'text-[#fbbf24]'}">
              ${d.dockerHubTokenConfigured ? `Env Ready (${escapeHtml(d.dockerHubTokenEnvVar)})` : `Set ${escapeHtml(d.dockerHubTokenEnvVar)} in server .env`}
            </span>
          </div>

          <form data-form="settings-update-docker" class="space-y-4 text-xs">
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Docker Hub Username</span>
                <input name="dockerHubUsername" value="${escapeHtml(d.dockerHubUsername)}" placeholder="e.g. myorg-ops" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Docker Hub Token Env Var *</span>
                <input required name="dockerHubTokenEnvVar" value="${escapeHtml(d.dockerHubTokenEnvVar)}" placeholder="DOCKER_HUB_TOKEN" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
                <span class="block text-[11px] text-[#ac8889] mt-1">Secret PAT stays strictly in host <code class="font-mono text-[#89ceff]">.env</code> — never stored in browser or state.json.</span>
              </label>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Registry Pull-Through Mirror URL (optional)</span>
                <input name="registryMirrorUrl" value="${escapeHtml(d.registryMirrorUrl)}" placeholder="https://mirror.gcr.io or http://10.0.0.5:5000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">NO_PROXY Bypass List</span>
                <input name="noProxy" value="${escapeHtml(d.noProxy)}" placeholder="localhost,127.0.0.1,10.240.0.0/16" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">HTTP_PROXY (optional)</span>
                <input name="httpProxy" value="${escapeHtml(d.httpProxy)}" placeholder="http://127.0.0.1:3128" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">HTTPS_PROXY (optional)</span>
                <input name="httpsProxy" value="${escapeHtml(d.httpsProxy)}" placeholder="http://127.0.0.1:3128" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Max Concurrent Image Pulls</span>
                <input type="number" name="maxConcurrentPulls" value="${d.maxConcurrentPulls}" min="1" max="16" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Pull Timeout (seconds)</span>
                <input type="number" name="pullTimeoutSec" value="${d.pullTimeoutSec}" min="15" max="900" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>

            <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end">
              <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Save Docker &amp; Proxy Settings</button>
            </div>
          </form>
        </section>

        <!-- Add Custom Registry -->
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
          <h2 class="text-sm font-semibold text-[#dfe2ee] mb-1">Add Private / OCI Registry</h2>
          <p class="text-xs text-[#e5bdbe] mb-4">Add GHCR, Harbor, Quay, GitLab, or LAN OCI registries for authenticated image pulls.</p>

          <form data-form="settings-add-docker-registry" class="space-y-3.5 text-xs">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Registry Name *</span>
              <input required name="name" placeholder="e.g. Harbor Private LAN" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Registry URL *</span>
              <input required name="url" placeholder="https://registry.example.com" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <div class="grid grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Username</span>
                <input name="username" placeholder="robot$ci" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Token Env Var *</span>
                <input required name="tokenEnvVar" value="PRIVATE_REGISTRY_TOKEN" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>
            <div class="space-y-2 pt-1">
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="isDefault" class="accent-[#e11d48]" />
                <span>Set as default pull registry</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="insecureSkipTls" class="accent-[#e11d48]" />
                <span>Allow self-signed TLS (LAN registry only)</span>
              </label>
            </div>
            <button type="submit" class="w-full px-4 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] border border-[#5c3f40] text-[#dfe2ee] font-medium cursor-pointer">Add Container Registry</button>
          </form>
        </section>
      </div>

      <!-- Configured Registries Table -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-6 py-4 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between">
          <div>
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Configured OCI / Docker Registries</h2>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Materialized into <code class="font-mono text-[#89ceff]">/usr/local/etc/daemondeck/docker-registry.conf</code> for skopeo / podman logins.</p>
          </div>
          <span class="font-mono text-xs text-[#ac8889]">${d.registries.length} registries</span>
        </div>
        <div class="overflow-x-auto">
          <table class="w-full text-left border-collapse text-xs">
            <thead>
              <tr class="border-b border-[#5c3f40]/55 text-[#ac8889]">
                <th class="px-6 py-3">Registry</th>
                <th class="px-4 py-3">Endpoint URL</th>
                <th class="px-4 py-3">Token Env Var</th>
                <th class="px-4 py-3">Status</th>
                <th class="px-6 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[#5c3f40]/45">
              ${d.registries
                .map(
                  (r) => `
                <tr class="hover:bg-[#1c2028]/60">
                  <td class="px-6 py-3 font-medium text-[#dfe2ee]">
                    ${escapeHtml(r.name)} ${r.isDefault ? '<span class="font-mono text-[11px] text-[#89ceff]">(Default)</span>' : ''}
                  </td>
                  <td class="px-4 py-3 font-mono text-[#89ceff]">${escapeHtml(r.url)}</td>
                  <td class="px-4 py-3 font-mono">
                    <span class="text-[#dfe2ee]">${escapeHtml(r.tokenEnvVar)}</span>
                    <span class="ml-2 text-[11px] ${r.tokenEnvConfigured ? 'text-[#4edea3]' : 'text-[#ac8889]'}">${r.tokenEnvConfigured ? 'Env Ready' : 'Not set'}</span>
                  </td>
                  <td class="px-4 py-3 font-mono ${r.enabled ? 'text-[#4edea3]' : 'text-[#ac8889]'}">${r.enabled ? 'Enabled' : 'Disabled'}</td>
                  <td class="px-6 py-3 text-right whitespace-nowrap space-x-3">
                    <button type="button" data-action="settings-toggle-docker-registry" data-id="${escapeHtml(r.id)}" class="text-[#89ceff] hover:text-[#dfe2ee] cursor-pointer">${r.enabled ? 'Disable' : 'Enable'}</button>
                    ${
                      r.id !== 'reg-dockerhub'
                        ? `<button type="button" data-action="settings-delete-docker-registry" data-id="${escapeHtml(r.id)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] cursor-pointer">Delete</button>`
                        : ''
                    }
                  </td>
                </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </section>

      <!-- Materialized Config Preview -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2 text-xs">
          <span class="font-mono text-[#89ceff]">/usr/local/etc/daemondeck/docker-registry.conf</span>
          <button type="button" data-action="copy-docker-config" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
            ${icon('copy', 'w-3 h-3')} Copy
          </button>
        </div>
        <pre class="p-4 bg-[#0a0e16] font-mono text-xs text-[#dfe2ee] leading-relaxed overflow-x-auto max-h-64 whitespace-pre">${escapeHtml(previewText)}</pre>
      </section>
    </div>
  `;
}

function renderAutoscaleTab(ui: ClientUIState, s: HostSettings): string {
  const orch = s.orchestration;
  const backend = ui.backend!;
  const targetType = ui.autoscaleFormTargetType || 'jail';
  const watchdogPreview =
    ui.watchdogPreviewText || '# Save a policy or refresh to inspect autoscale-watchdog.sh';

  return `
    <div class="space-y-6">
      <!-- Global Minimal K8s Controller Settings -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <div class="mb-4">
          <h2 class="text-sm font-semibold text-[#dfe2ee]">Minimal K8s-Style FreeBSD Jail Autoscale &amp; Self-Healing Watchdog</h2>
          <p class="text-xs text-[#e5bdbe] mt-1">Automatically enforce CPU (<code class="font-mono text-[#89ceff]">rctl pcpu</code>), RAM (<code class="font-mono text-[#89ceff]">rctl memoryuse</code>), and HDD (<code class="font-mono text-[#89ceff]">ZFS quota</code>) limits plus HTTP/TCP backend health probes (HTTP 500/5xx/timeouts). Spawn new replica jails, restart, kill, or roll back snapshots automatically.</p>
        </div>

        <form data-form="settings-update-autoscale-global" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4 items-end text-xs">
          <label class="flex items-center gap-2.5 py-2 cursor-pointer text-[#dfe2ee]">
            <input type="checkbox" name="watchdogEnabled" ${orch.watchdogEnabled ? 'checked' : ''} class="accent-[#e11d48]" />
            <span>Enable Watchdog Controller</span>
          </label>
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Probe Interval (sec)</span>
            <input type="number" name="defaultCheckIntervalSec" value="${orch.defaultCheckIntervalSec}" min="5" max="300" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Max Host Replicas Cap</span>
            <input type="number" name="maxHostReplicasTotal" value="${orch.maxHostReplicasTotal}" min="1" max="64" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Proxy Load Balance</span>
            <select name="loadBalanceStrategy" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
              <option value="least-conn" ${orch.loadBalanceStrategy === 'least-conn' ? 'selected' : ''}>least-conn</option>
              <option value="round-robin" ${orch.loadBalanceStrategy === 'round-robin' ? 'selected' : ''}>round-robin</option>
              <option value="ip-hash" ${orch.loadBalanceStrategy === 'ip-hash' ? 'selected' : ''}>ip-hash</option>
            </select>
          </label>
          <button type="submit" class="px-4 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] border border-[#5c3f40] text-[#dfe2ee] font-medium whitespace-nowrap cursor-pointer">Save Controller</button>
        </form>
      </section>

      <!-- Active Autoscale & Health Policies with Live Remediation Triggers -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
        <div class="px-6 py-4 bg-[#1c2028] border-b border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 class="text-sm font-semibold text-[#dfe2ee]">Active Container &amp; Domain Scaling / Health Policies</h2>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Trigger live probe simulations to watch DaemonDeck spawn real replica jails, restart, kill, or roll back snapshots.</p>
          </div>
          <span class="font-mono text-xs text-[#ac8889]">${orch.policies.length} policies</span>
        </div>

        <div class="divide-y divide-[#5c3f40]/45">
          ${
            orch.policies.length === 0
              ? `<div class="p-6 text-xs text-[#ac8889]">No autoscale or health policies configured yet. Add one below.</div>`
              : orch.policies
                  .map(
                    (pol) => `
              <div class="p-5 space-y-3">
                <div class="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div class="flex flex-wrap items-center gap-2.5">
                      <span class="text-sm font-semibold text-[#dfe2ee]">${escapeHtml(pol.name)}</span>
                      <span class="font-mono text-xs text-[#89ceff]">${pol.targetType === 'domain' ? 'Domain' : 'Jail'}: ${escapeHtml(pol.targetLabel)}</span>
                      <span class="font-mono text-xs ${pol.lastHealthStatus === 'Healthy' ? 'text-[#4edea3]' : pol.lastHealthStatus === 'Degraded' ? 'text-[#fbbf24]' : 'text-[#ffb3b6]'}">
                        ${escapeHtml(pol.lastHealthStatus)}${pol.lastHttpCode ? ` (HTTP ${pol.lastHttpCode})` : ''}
                      </span>
                      <span class="font-mono text-xs text-[#e5bdbe] tabular-nums">Replicas: ${pol.currentReplicas}/${pol.maxReplicas}</span>
                    </div>
                    <div class="font-mono text-[11px] text-[#ac8889] mt-1">
                      Limits: CPU ≤ ${pol.cpuLimitPct}% (@${pol.cpuTriggerPct}%) · RAM ≤ ${pol.ramLimitMb}MB (@${pol.ramTriggerPct}%) · HDD ≤ ${pol.hddLimitGb}GB (@${pol.hddTriggerPct}%) → <span class="text-[#fbbf24]">${escapeHtml(pol.onLimitReached)}</span>
                    </div>
                    <div class="font-mono text-[11px] text-[#ac8889] mt-0.5">
                      Health Probe: ${pol.healthCheckEnabled ? `${escapeHtml(pol.healthProtocol.toUpperCase())} :${pol.healthPort}${escapeHtml(pol.healthPath)} · trigger=${escapeHtml(pol.triggerMode)} (${pol.failureThreshold}x) → <span class="text-[#ffb3b6]">${escapeHtml(pol.onUnhealthy)}</span>` : 'Disabled'}
                    </div>
                    <div class="text-xs text-[#e5bdbe] mt-1">Last status: ${escapeHtml(pol.lastActionSummary)}</div>
                  </div>
                  <div class="flex items-center gap-3 text-xs shrink-0">
                    <button type="button" data-action="settings-toggle-policy" data-id="${escapeHtml(pol.id)}" class="text-[#89ceff] hover:text-[#dfe2ee] cursor-pointer">${pol.enabled ? 'Disable' : 'Enable'}</button>
                    <button type="button" data-action="settings-delete-policy" data-id="${escapeHtml(pol.id)}" class="text-[#e5bdbe] hover:text-[#ffb3b6] cursor-pointer">Delete</button>
                  </div>
                </div>

                <!-- Live Backend Probe & Trigger Toolbar -->
                <div class="flex flex-wrap items-center gap-2 pt-2 border-t border-[#5c3f40]/35 text-[11px] font-mono">
                  <span class="text-[#ac8889] mr-1">Test Watchdog Action:</span>
                  <button type="button" data-action="settings-probe-policy" data-id="${escapeHtml(pol.id)}" data-scenario="http-500" class="px-2.5 py-1 rounded bg-[#e11d48]/15 hover:bg-[#e11d48]/25 border border-[#e11d48]/60 text-[#ffb3b6] whitespace-nowrap shrink-0 cursor-pointer">Simulate HTTP 500</button>
                  <button type="button" data-action="settings-probe-policy" data-id="${escapeHtml(pol.id)}" data-scenario="timeout" class="px-2.5 py-1 rounded bg-[#0a0e16] hover:bg-[#262a33] border border-[#5c3f40] text-[#fbbf24] whitespace-nowrap shrink-0 cursor-pointer">Simulate Timeout</button>
                  <button type="button" data-action="settings-probe-policy" data-id="${escapeHtml(pol.id)}" data-scenario="overload-cpu" class="px-2.5 py-1 rounded bg-[#0a0e16] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] whitespace-nowrap shrink-0 cursor-pointer">Simulate CPU Overload</button>
                  <button type="button" data-action="settings-probe-policy" data-id="${escapeHtml(pol.id)}" data-scenario="overload-ram" class="px-2.5 py-1 rounded bg-[#0a0e16] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] whitespace-nowrap shrink-0 cursor-pointer">Simulate RAM Limit</button>
                  <button type="button" data-action="settings-probe-policy" data-id="${escapeHtml(pol.id)}" data-scenario="overload-hdd" class="px-2.5 py-1 rounded bg-[#0a0e16] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] whitespace-nowrap shrink-0 cursor-pointer">Simulate HDD Quota</button>
                  <button type="button" data-action="settings-probe-policy" data-id="${escapeHtml(pol.id)}" data-scenario="healthy-200" class="px-2.5 py-1 rounded bg-[#0a0e16] hover:bg-[#262a33] border border-[#5c3f40] text-[#4edea3] whitespace-nowrap shrink-0 cursor-pointer">Probe HTTP 200 OK</button>
                </div>
              </div>`
                  )
                  .join('')
          }
        </div>
      </section>

      <!-- Create New Autoscale + Resource Limits + Health Check Policy -->
      <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg p-6">
        <h2 class="text-sm font-semibold text-[#dfe2ee] mb-1">Add Autoscale, Resource Limits &amp; Backend Health Check Policy</h2>
        <p class="text-xs text-[#e5bdbe] mb-5">Attach CPU, RAM, and HDD ZFS quota limits plus HTTP 500 / 5xx / timeout self-healing actions to any jailed container or proxy domain.</p>

        <form data-form="settings-save-autoscale-policy" class="space-y-5 text-xs">
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Policy Name *</span>
              <input required name="name" placeholder="e.g. Storefront Overload & 500 Guard" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Target Scope *</span>
              <select name="targetType" data-select="autoscale-target-type" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="jail" ${targetType === 'jail' ? 'selected' : ''}>Container / FreeBSD Jail</option>
                <option value="domain" ${targetType === 'domain' ? 'selected' : ''}>Proxy Domain</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">${targetType === 'domain' ? 'Target Domain *' : 'Target Container / Jail *'}</span>
              <select required name="targetId" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                ${
                  targetType === 'domain'
                    ? (backend.domains || [])
                        .map(
                          (dom) =>
                            `<option value="${escapeHtml(dom.id)}">${escapeHtml(dom.domain)} → ${escapeHtml(dom.targetJailName)}</option>`
                        )
                        .join('')
                    : backend.jails
                        .map(
                          (j) =>
                            `<option value="${j.jid}">#${j.jid} ${escapeHtml(j.name)} (${escapeHtml(j.originImage)})</option>`
                        )
                        .join('')
                }
              </select>
            </label>
          </div>

          <!-- Resource Limits & Scaling -->
          <div class="pt-4 border-t border-[#5c3f40]/55 space-y-3">
            <div class="text-xs font-semibold text-[#89ceff]">1. CPU, RAM &amp; HDD Limits + Overload Action</div>
            <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">CPU Limit (%)</span>
                <input type="number" name="cpuLimitPct" value="200" min="25" max="1600" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">CPU Trigger (%)</span>
                <input type="number" name="cpuTriggerPct" value="80" min="30" max="100" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">RAM Limit (MB)</span>
                <input type="number" name="ramLimitMb" value="2048" min="128" max="65536" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">RAM Trigger (%)</span>
                <input type="number" name="ramTriggerPct" value="85" min="30" max="100" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">HDD Limit (GB)</span>
                <input type="number" name="hddLimitGb" value="25" min="1" max="2000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">HDD Trigger (%)</span>
                <input type="number" name="hddTriggerPct" value="90" min="30" max="100" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <label class="block sm:col-span-2">
                <span class="block text-[#e5bdbe] mb-1">When CPU / RAM / HDD Limit Is Reached</span>
                <select name="onLimitReached" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="spawn-replica">Spawn Another Jailed Replica (Minimal K8s)</option>
                  <option value="restart">Graceful Restart Container / Jail</option>
                  <option value="kill-respawn">Kill &amp; Respawn Fresh Replica Jail</option>
                  <option value="throttle-rctl">Hard rctl CPU Throttle (-25% cap)</option>
                  <option value="snapshot-stop">Capture ZFS Snapshot &amp; Stop Jail</option>
                  <option value="alert-only">Alert Only (Email / Telegram)</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Min / Max Replicas</span>
                <div class="grid grid-cols-2 gap-2">
                  <input type="number" name="minReplicas" value="1" min="1" max="16" aria-label="Min replicas" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]" />
                  <input type="number" name="maxReplicas" value="4" min="1" max="32" aria-label="Max replicas" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-2.5 py-2 font-mono text-[#dfe2ee]" />
                </div>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Cooldown (sec)</span>
                <input type="number" name="cooldownSec" value="60" min="10" max="3600" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>
          </div>

          <!-- Backend Health Check & Error 500 Remediation -->
          <div class="pt-4 border-t border-[#5c3f40]/55 space-y-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="text-xs font-semibold text-[#89ceff]">2. Backend Health Check &amp; Error 500 / Failure Remediation</div>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="healthCheckEnabled" checked class="accent-[#e11d48]" />
                <span>Enable Health Check Probe</span>
              </label>
            </div>

            <div class="grid grid-cols-2 sm:grid-cols-5 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Protocol</span>
                <select name="healthProtocol" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                  <option value="tcp">TCP Socket</option>
                  <option value="exec">jexec Command</option>
                </select>
              </label>
              <label class="block sm:col-span-2">
                <span class="block text-[#e5bdbe] mb-1">Health Endpoint Path</span>
                <input name="healthPath" value="/healthz" placeholder="/healthz" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Port</span>
                <input type="number" name="healthPort" value="8080" min="1" max="65535" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Retries Before Action</span>
                <input type="number" name="failureThreshold" value="2" min="1" max="10" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Failure Trigger Mode</span>
                <select name="triggerMode" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="5xx">Any 5xx Error (500, 502, 503, 504)</option>
                  <option value="500-only">HTTP 500 Internal Server Error Only</option>
                  <option value="non-2xx">Any Non-2xx (4xx &amp; 5xx)</option>
                  <option value="timeout-only">Timeout / Connection Refused Only</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Custom Error Codes</span>
                <input name="unhealthyStatusCodes" value="500,502,503,504" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1">Action on Error 500 / Unhealthy</span>
                <select name="onUnhealthy" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="spawn-replica">Spawn New Replica Jail</option>
                  <option value="restart">Restart Jail Immediately</option>
                  <option value="kill">Kill Failing Jail</option>
                  <option value="kill-respawn">Kill &amp; Spawn Clean Replacement</option>
                  <option value="rollback-snapshot">Rollback ZFS Snapshot &amp; Restart</option>
                  <option value="drain-proxy">Drain Backend from Proxy Pool</option>
                  <option value="alert-only">Alert Only (Email / Telegram)</option>
                </select>
              </label>
            </div>
          </div>

          <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end">
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Save &amp; Arm Autoscale / Health Policy</button>
          </div>
        </form>
      </section>

      <!-- Recent Watchdog Events & Materialized Script -->
      <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden">
          <div class="px-5 py-3.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between text-xs">
            <h2 class="font-semibold text-[#dfe2ee]">Recent Watchdog &amp; Scaling Events</h2>
            <span class="font-mono text-[#ac8889]">${orch.events.length} events</span>
          </div>
          <div class="divide-y divide-[#5c3f40]/45 max-h-72 overflow-y-auto text-xs">
            ${orch.events
              .slice(0, 12)
              .map(
                (ev) => `
              <div class="px-5 py-3 space-y-1">
                <div class="flex items-center justify-between gap-2">
                  <span class="font-medium text-[#dfe2ee]">${escapeHtml(ev.policyName)}</span>
                  <span class="font-mono text-[11px] ${ev.outcome === 'Scaled' ? 'text-[#89ceff]' : ev.outcome === 'Recovered' ? 'text-[#4edea3]' : ev.outcome === 'Killed' ? 'text-[#ffb3b6]' : 'text-[#fbbf24]'}">${escapeHtml(ev.outcome)}</span>
                </div>
                <div class="font-mono text-[11px] text-[#ac8889]">${escapeHtml(ev.trigger)}</div>
                <div class="text-[11px] text-[#e5bdbe]">${escapeHtml(ev.actionTaken)}</div>
                <div class="font-mono text-[10px] text-[#ac8889]">${escapeHtml(ev.timestamp)}</div>
              </div>`
              )
              .join('')}
          </div>
        </section>

        <section class="bg-[#181c24] border border-[#5c3f40] rounded-lg overflow-hidden flex flex-col">
          <div class="px-5 py-3 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2 text-xs">
            <span class="font-mono text-[#89ceff]">/usr/local/etc/daemondeck/autoscale-watchdog.sh</span>
            <button type="button" data-action="copy-watchdog-script" class="px-2.5 py-1 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
              ${icon('copy', 'w-3 h-3')} Copy
            </button>
          </div>
          <pre class="p-4 bg-[#0a0e16] font-mono text-xs text-[#dfe2ee] leading-relaxed overflow-auto max-h-72 whitespace-pre flex-1">${escapeHtml(watchdogPreview)}</pre>
        </section>
      </div>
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
    case 'ssl':
      bodyHtml = renderSslTab(ui, s);
      break;
    case 'docker':
      bodyHtml = renderDockerTab(ui, s);
      break;
    case 'autoscale':
      bodyHtml = renderAutoscaleTab(ui, s);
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
        <p class="text-sm text-[#e5bdbe] mt-1">Configure FreeBSD reverse proxies, Let's Encrypt SSL, Docker registry &amp; pull proxies, minimal K8s autoscaling &amp; health watchdogs, multi-model AI, alerts, RBAC, and backups.</p>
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
