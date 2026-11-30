import type { JailRecord, PfRule, ProxyDomain } from '../types/freebsd';
import type { ClientUIState, InspectorTab } from './state';
import { escapeHtml, formatMem, icon } from './dom';

// ==================== ADD / EDIT DOMAIN MODAL (NGINX PROXY MANAGER) ====================

function renderDomainModal(ui: ClientUIState): string {
  const backend = ui.backend!;
  const editing: ProxyDomain | null = ui.editingDomainId
    ? (backend.domains || []).find((d) => d.id === ui.editingDomainId) || null
    : null;
  const isEdit = Boolean(editing);
  const mode = isEdit ? 'existing' : ui.domainSourceMode;
  const defaultDockerfile =
    ui.presets[0]?.content ||
    `FROM alpine:3.19\nRUN apk add --no-cache nodejs npm\nWORKDIR /app\nEXPOSE 8080/tcp\nCMD ["node", "server.js"]`;

  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="domain">
      <div class="w-full max-w-2xl bg-[#181c24] border border-[#5c3f40] rounded-lg shadow-2xl flex flex-col max-h-[90vh]">
        <div class="px-6 py-4 border-b border-[#5c3f40]/55 flex items-center justify-between">
          <div>
            <h3 class="text-base font-semibold text-[#dfe2ee]">${isEdit ? 'Edit Proxy Domain' : 'Add Proxy Domain'}</h3>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Configure Nginx reverse proxy routing and TLS for a FreeBSD jail.</p>
          </div>
          <button data-action="close-domain-modal" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close modal">${icon('x', 'w-4 h-4')}</button>
        </div>

        <form data-form="${isEdit ? 'edit-domain' : 'add-domain'}" ${editing ? `data-id="${escapeHtml(editing.id)}"` : ''} class="p-6 overflow-y-auto space-y-5 text-xs">
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <label class="block sm:col-span-2">
              <span class="block text-[#e5bdbe] mb-1.5">Domain Name *</span>
              <input required name="domain" value="${escapeHtml(editing?.domain || '')}" placeholder="app.datacenter.internal" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Upstream Port</span>
              <input type="number" name="upstreamPort" value="${editing?.upstreamPort || 8080}" min="1" max="65535" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
            </label>
          </div>

          ${
            !isEdit
              ? `
            <div>
              <span class="block text-[#e5bdbe] mb-2">Backend Source</span>
              <div class="inline-flex rounded-md bg-[#0a0e16] border border-[#5c3f40] p-0.5 text-xs">
                <button type="button" data-action="domain-source-mode" data-mode="existing" class="px-3.5 py-1.5 rounded transition-colors cursor-pointer ${
                  mode === 'existing'
                    ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                    : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
                }">Route to Existing Jail</button>
                <button type="button" data-action="domain-source-mode" data-mode="oci" class="px-3.5 py-1.5 rounded transition-colors cursor-pointer ${
                  mode === 'oci'
                    ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                    : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
                }">Install from Dockerfile / YAML</button>
              </div>
              <input type="hidden" name="sourceMode" value="${mode}" />
            </div>`
              : ''
          }

          ${
            mode === 'existing'
              ? `
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1.5">Target FreeBSD Jail</span>
              <select name="targetJailJid" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                ${backend.jails
                  .map(
                    (j) =>
                      `<option value="${j.jid}" ${editing?.targetJailJid === j.jid ? 'selected' : ''}>#${j.jid} ${escapeHtml(j.name)} (${escapeHtml(j.vnet[0]?.ip || 'no-ip')} · ${escapeHtml(j.state)})</option>`
                  )
                  .join('')}
              </select>
            </label>`
              : `
            <div class="space-y-3">
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1.5">Jail / Stack Name (optional)</span>
                <input name="stackName" placeholder="auto-derived from domain" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1.5">Dockerfile, docker-compose.yml, or docker-file.yaml *</span>
                <textarea required name="ociSource" rows="7" spellcheck="false" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md p-3 font-mono text-xs text-[#dfe2ee] leading-relaxed focus:outline-none focus:border-[#89ceff]">${escapeHtml(defaultDockerfile)}</textarea>
              </label>
              <p class="text-[11px] text-[#ac8889]">DaemonDeck will automatically transpile this container definition into an isolated VNET jail, start it, and write the Nginx reverse proxy config.</p>
            </div>`
          }

          <!-- TLS & Transport -->
          <div class="pt-2 border-t border-[#5c3f40]/55">
            <div class="text-[#e5bdbe] mb-2.5">TLS &amp; Proxy Options</div>
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="ssl" ${editing ? (editing.ssl ? 'checked' : '') : 'checked'} class="accent-[#e11d48]" />
                <span>SSL / TLS 1.3</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="forceHttps" ${editing ? (editing.forceHttps ? 'checked' : '') : 'checked'} class="accent-[#e11d48]" />
                <span>Force HTTPS</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="http2" ${editing ? (editing.http2 ? 'checked' : '') : 'checked'} class="accent-[#e11d48]" />
                <span>HTTP/2</span>
              </label>
              <label class="flex items-center gap-2 cursor-pointer text-[#dfe2ee]">
                <input type="checkbox" name="websockets" ${editing ? (editing.websockets ? 'checked' : '') : 'checked'} class="accent-[#e11d48]" />
                <span>WebSockets</span>
              </label>
            </div>
          </div>

          <!-- Optional Basic Auth -->
          <div class="pt-2 border-t border-[#5c3f40]/55 space-y-3">
            <label class="flex items-center gap-2.5 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="basicAuthEnabled" ${editing?.basicAuthEnabled ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>Require HTTP Basic Auth password on this domain</span>
            </label>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label class="block">
                <span class="block text-[#ac8889] mb-1">Username</span>
                <input name="basicAuthUser" value="${escapeHtml(editing?.basicAuthUser || 'admin')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#ac8889] mb-1">Password ${isEdit ? '(leave blank to keep)' : ''}</span>
                <input type="password" name="basicAuthPassword" placeholder="••••••••" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>
          </div>

          <div class="pt-4 border-t border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-2.5">
            <button type="button" data-action="open-autoscale-settings" class="px-3 py-1.5 rounded-md bg-[#0f131c] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] inline-flex items-center gap-1.5 cursor-pointer">
              ${icon('activity', 'w-3.5 h-3.5')} Domain Autoscale &amp; 500 Health Policy
            </button>
            <div class="flex items-center gap-2.5">
              <button type="button" data-action="close-domain-modal" class="px-4 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer">Cancel</button>
              <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">
                ${isEdit ? 'Save Domain Route' : mode === 'oci' ? 'Install Jail & Route Domain' : 'Create Domain Route'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  `;
}

// ==================== ADD JAILED SYSTEM MODAL (DOCKERFILE OR CUSTOM + BIND IP/LOCAL + PORT PASSWORD) ====================

function renderAddJailProgressBody(ui: ClientUIState): string {
  const dp = ui.deployProgress!;
  const isRunning = dp.status === 'running';
  const isCompleted = dp.status === 'completed';
  const isFailed = dp.status === 'failed';

  const modeBadge =
    dp.mode === 'docker-hub'
      ? 'Docker Hub OCI'
      : dp.mode === 'oci'
        ? 'Dockerfile / YAML'
        : 'Custom FreeBSD Jail';

  const statusHeadline = isRunning
    ? 'Provisioning FreeBSD VNET Jail...'
    : isCompleted
      ? `Jail #${dp.createdJailJid} Provisioned — Redirecting...`
      : 'Deployment Failed';

  const statusColor = isRunning
    ? 'text-[#89ceff]'
    : isCompleted
      ? 'text-[#4edea3]'
      : 'text-[#ffb3b6]';

  const barColor = isFailed
    ? 'bg-[#e11d48]'
    : isCompleted
      ? 'bg-[#4edea3]'
      : 'bg-[#89ceff]';

  return `
    <div class="p-6 overflow-y-auto space-y-5 text-xs" data-testid="deploy-progress-panel">
      <!-- Top Summary & Animated Progress Bar -->
      <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-4 space-y-3">
        <div class="flex items-start justify-between gap-3">
          <div class="flex items-center gap-3 min-w-0">
            <div class="w-9 h-9 rounded-md border flex items-center justify-center shrink-0 ${
              isRunning
                ? 'bg-[#181c24] border-[#89ceff]/50 text-[#89ceff]'
                : isCompleted
                  ? 'bg-[#4edea3]/10 border-[#4edea3]/50 text-[#4edea3]'
                  : 'bg-[#e11d48]/15 border-[#e11d48]/60 text-[#ffb3b6]'
            }">
              ${
                isRunning
                  ? `<svg class="w-4 h-4 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><circle cx="12" cy="12" r="9" class="opacity-25"></circle><path d="M21 12a9 9 0 0 0-9-9" stroke-linecap="round"></path></svg>`
                  : isCompleted
                    ? icon('check', 'w-4 h-4')
                    : icon('alert', 'w-4 h-4')
              }
            </div>
            <div class="min-w-0">
              <div class="font-semibold text-sm ${statusColor} truncate">${escapeHtml(statusHeadline)}</div>
              <div class="font-mono text-[11px] text-[#e5bdbe] mt-0.5 truncate">
                ${escapeHtml(dp.createdJailName || dp.targetName)} · ${escapeHtml(modeBadge)}${dp.subtitle ? ` · ${escapeHtml(dp.subtitle)}` : ''}
              </div>
            </div>
          </div>
          <div class="font-mono text-sm font-semibold tabular-nums shrink-0 ${statusColor}">${dp.percent}%</div>
        </div>

        <div
          role="progressbar"
          aria-label="Jailed system deployment progress"
          aria-valuemin="0"
          aria-valuemax="100"
          aria-valuenow="${dp.percent}"
          class="w-full h-2 rounded-full bg-[#181c24] border border-[#5c3f40]/60 overflow-hidden"
        >
          <div class="h-full ${barColor} transition-all duration-300 ease-out" style="width: ${dp.percent}%"></div>
        </div>
      </div>

      ${
        isFailed && dp.error
          ? `
        <div role="alert" class="px-4 py-3 rounded-md bg-[#93000a]/35 border border-[#e11d48]/70 text-[#ffb3b6] flex items-start gap-2.5">
          <span class="mt-0.5 shrink-0">${icon('alert', 'w-4 h-4')}</span>
          <div class="min-w-0">
            <div class="font-semibold text-[#dfe2ee]">Provisioning stopped with an error</div>
            <div class="font-mono text-[11px] mt-1 break-words">${escapeHtml(dp.error)}</div>
          </div>
        </div>`
          : ''
      }

      <!-- Provisioning Pipeline Steps -->
      <div class="space-y-2">
        <div class="text-[11px] font-mono uppercase tracking-wider text-[#ac8889]">Provisioning Pipeline</div>
        <ol class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg divide-y divide-[#5c3f40]/45">
          ${dp.steps
            .map((step, idx) => {
              const badge =
                step.status === 'done'
                  ? `<span class="w-5 h-5 rounded-full bg-[#4edea3]/15 border border-[#4edea3]/50 text-[#4edea3] inline-flex items-center justify-center shrink-0">${icon('check', 'w-3 h-3')}</span>`
                  : step.status === 'active'
                    ? `<span class="w-5 h-5 rounded-full bg-[#89ceff]/15 border border-[#89ceff]/60 text-[#89ceff] inline-flex items-center justify-center shrink-0"><svg class="w-3 h-3 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true"><circle cx="12" cy="12" r="9" class="opacity-25"></circle><path d="M21 12a9 9 0 0 0-9-9" stroke-linecap="round"></path></svg></span>`
                    : step.status === 'error'
                      ? `<span class="w-5 h-5 rounded-full bg-[#e11d48]/20 border border-[#e11d48] text-[#ffb3b6] inline-flex items-center justify-center shrink-0">${icon('x', 'w-3 h-3')}</span>`
                      : `<span class="w-5 h-5 rounded-full bg-[#181c24] border border-[#5c3f40] text-[#ac8889] font-mono text-[10px] inline-flex items-center justify-center shrink-0">${idx + 1}</span>`;

              const labelCls =
                step.status === 'done'
                  ? 'text-[#dfe2ee]'
                  : step.status === 'active'
                    ? 'text-[#89ceff] font-medium'
                    : step.status === 'error'
                      ? 'text-[#ffb3b6] font-medium'
                      : 'text-[#ac8889]';

              const rightTag =
                step.status === 'done'
                  ? '<span class="font-mono text-[11px] text-[#4edea3] shrink-0">Done</span>'
                  : step.status === 'active'
                    ? '<span class="font-mono text-[11px] text-[#89ceff] shrink-0">Running...</span>'
                    : step.status === 'error'
                      ? '<span class="font-mono text-[11px] text-[#ffb3b6] shrink-0">Failed</span>'
                      : '<span class="font-mono text-[11px] text-[#ac8889]/70 shrink-0">Queued</span>';

              return `
                <li class="px-4 py-3 flex items-center justify-between gap-3 ${step.status === 'active' ? 'bg-[#181c24]/70' : ''}">
                  <div class="flex items-start gap-3 min-w-0">
                    <div class="mt-0.5">${badge}</div>
                    <div class="min-w-0">
                      <div class="text-xs ${labelCls}">${escapeHtml(step.label)}</div>
                      <div class="font-mono text-[11px] text-[#ac8889] truncate mt-0.5">${escapeHtml(step.detail)}</div>
                    </div>
                  </div>
                  ${rightTag}
                </li>`;
            })
            .join('')}
        </ol>
      </div>

      <!-- Live FreeBSD Provisioning Console -->
      <div class="space-y-1.5">
        <div class="flex items-center justify-between text-[11px] font-mono text-[#ac8889]">
          <span class="uppercase tracking-wider">Provisioning Output</span>
          <span>bastille / zfs / pfctl</span>
        </div>
        <pre id="dd-deploy-log-output" class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-3.5 font-mono text-[11px] leading-relaxed max-h-36 overflow-y-auto whitespace-pre-wrap text-[#dfe2ee]">${dp.logs
          .map((line) => {
            if (line.startsWith('[ok]')) return `<span class="text-[#4edea3]">${escapeHtml(line)}</span>`;
            if (line.startsWith('[err]')) return `<span class="text-[#ffb3b6]">${escapeHtml(line)}</span>`;
            if (line.startsWith('$ ')) return `<span class="text-[#89ceff]">${escapeHtml(line)}</span>`;
            return `<span class="text-[#e5bdbe]">${escapeHtml(line)}</span>`;
          })
          .join('\n')}</pre>
      </div>

      <!-- Footer Actions -->
      <div class="pt-3 border-t border-[#5c3f40]/55 flex flex-wrap items-center justify-between gap-2.5">
        ${
          isRunning
            ? `<span class="font-mono text-[11px] text-[#ac8889]">Executing FreeBSD host tasks — you will be redirected automatically upon completion.</span>
               <button type="button" disabled class="px-4 py-2 rounded-md bg-[#262a33] border border-[#5c3f40] text-[#89ceff] font-medium opacity-80 inline-flex items-center gap-2">
                 Deploying...
               </button>`
            : isCompleted && dp.createdJailJid != null
              ? `<span class="font-mono text-[11px] text-[#4edea3]">Redirecting to /jails/${dp.createdJailJid}...</span>
                 <button type="button" data-action="deploy-open-created-jail" data-jid="${dp.createdJailJid}" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium inline-flex items-center gap-1.5 cursor-pointer">
                   Open Jail #${dp.createdJailJid} ${icon('arrowRight', 'w-3.5 h-3.5')}
                 </button>`
              : `<button type="button" data-action="deploy-back-to-form" class="px-4 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] border border-[#5c3f40] text-[#dfe2ee] font-medium inline-flex items-center gap-1.5 cursor-pointer">
                   ${icon('arrowLeft', 'w-3.5 h-3.5')} Back to Configuration
                 </button>
                 <button type="button" data-action="close-add-jail" class="px-4 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#e5bdbe] cursor-pointer">
                   Close
                 </button>`
        }
      </div>
    </div>
  `;
}

function renderAddJailModal(ui: ClientUIState): string {
  const bridges = ui.backend?.bridges || [];
  const templates = ui.backend?.templates || [];
  const mode = ui.addJailMode;
  const draft = ui.addJailDraft;
  const isDeploying = Boolean(ui.deployProgress);
  const canClose = ui.deployProgress?.status !== 'running';
  const defaultOci =
    draft?.ociSource ||
    ui.presets[0]?.content ||
    `FROM alpine:3.19\nRUN apk add --no-cache nodejs npm\nWORKDIR /app\nEXPOSE 8080/tcp\nCMD ["node", "server.js"]`;

  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="add-jail">
      <div role="dialog" aria-modal="true" aria-labelledby="dd-add-jail-title" class="w-full max-w-2xl bg-[#181c24] border border-[#5c3f40] rounded-lg shadow-2xl flex flex-col max-h-[90vh]">
        <div class="px-6 py-4 border-b border-[#5c3f40]/55 flex items-center justify-between">
          <div>
            <h3 id="dd-add-jail-title" class="text-base font-semibold text-[#dfe2ee]">${
              isDeploying ? 'Deploying Jailed System' : 'Add Jailed System'
            }</h3>
            <p class="text-xs text-[#e5bdbe] mt-0.5">${
              isDeploying
                ? 'Provisioning ZFS storage, VNET epairs, PF rules, and rc.d supervisor on FreeBSD.'
                : 'Deploy a Dockerfile, docker-compose.yml, or docker-file.yaml stack, or a custom FreeBSD jail.'
            }</p>
          </div>
          ${
            canClose
              ? `<button data-action="close-add-jail" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close modal">${icon('x', 'w-4 h-4')}</button>`
              : `<span class="font-mono text-[11px] px-2 py-1 rounded bg-[#0a0e16] border border-[#89ceff]/40 text-[#89ceff]">In Progress</span>`
          }
        </div>

        ${
          isDeploying
            ? renderAddJailProgressBody(ui)
            : `
        <form data-form="add-jail" class="p-6 overflow-y-auto space-y-5 text-xs">
          <!-- Mode Toggle -->
          <div>
            <div class="inline-flex flex-wrap rounded-md bg-[#0a0e16] border border-[#5c3f40] p-0.5 text-xs">
              <button type="button" data-action="add-jail-mode" data-mode="oci" class="px-3.5 py-1.5 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'oci'
                  ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                  : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
              }">Dockerfile / YAML Stack</button>
              <button type="button" data-action="add-jail-mode" data-mode="docker-hub" class="px-3.5 py-1.5 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'docker-hub'
                  ? 'bg-[#262a33] text-[#89ceff] font-medium'
                  : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
              }">Docker Hub Search</button>
              <button type="button" data-action="add-jail-mode" data-mode="custom" class="px-3.5 py-1.5 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'custom'
                  ? 'bg-[#262a33] text-[#dfe2ee] font-medium'
                  : 'text-[#e5bdbe] hover:text-[#dfe2ee]'
              }">Custom FreeBSD Jail</button>
            </div>
            <input type="hidden" name="deployMode" value="${mode}" />
          </div>

          ${
            mode === 'docker-hub'
              ? `
            <div class="space-y-4">
              <div class="space-y-2">
                <span class="block text-[#e5bdbe]">Search Docker Hub Registry Directly</span>
                <div class="flex items-center gap-2">
                  <input
                    id="dd-modal-docker-query"
                    type="text"
                    value="${escapeHtml(ui.dockerSearchQuery)}"
                    placeholder="e.g. redis, postgres, nginx, grafana/grafana"
                    class="flex-1 bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]"
                  />
                  <button type="button" data-action="modal-docker-search" ${ui.dockerSearchLoading ? 'disabled' : ''} class="px-3.5 py-2 rounded-md bg-[#262a33] hover:bg-[#31353e] border border-[#5c3f40] text-[#89ceff] font-medium whitespace-nowrap shrink-0 cursor-pointer">
                    ${ui.dockerSearchLoading ? 'Searching...' : 'Search'}
                  </button>
                </div>
                ${
                  ui.dockerSearchResults.length > 0
                    ? `
                  <div class="max-h-40 overflow-y-auto bg-[#0a0e16] border border-[#5c3f40] rounded-md divide-y divide-[#5c3f40]/40">
                    ${ui.dockerSearchResults
                      .slice(0, 8)
                      .map(
                        (img) => `
                      <button type="button" data-action="modal-select-docker-image" data-image="${escapeHtml(img.name)}" data-tag="${escapeHtml(img.defaultTag)}" data-port="${img.defaultPort}" class="w-full px-3 py-2 text-left hover:bg-[#1c2028] flex items-center justify-between gap-2 cursor-pointer ${
                        ui.selectedDockerImage?.name === img.name ? 'bg-[#1c2028] text-[#89ceff]' : ''
                      }">
                        <div class="min-w-0">
                          <div class="font-mono text-xs text-[#dfe2ee] truncate">${escapeHtml(img.name)}:${escapeHtml(img.defaultTag)} ${img.isOfficial ? '<span class="text-[#4edea3]">(Official)</span>' : ''}</div>
                          <div class="text-[11px] text-[#ac8889] truncate">${escapeHtml(img.description)}</div>
                        </div>
                        <span class="font-mono text-[11px] text-[#fbbf24] shrink-0">★ ${img.starCount.toLocaleString()}</span>
                      </button>`
                      )
                      .join('')}
                  </div>`
                    : `<div class="text-[11px] text-[#ac8889]">Search Docker Hub above or type any image reference below (uses server token env if configured).</div>`
                }
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label class="block sm:col-span-2">
                  <span class="block text-[#e5bdbe] mb-1">Docker Image *</span>
                  <input required name="dockerImage" value="${escapeHtml(draft?.dockerImage || ui.selectedDockerImage?.name || 'nginx')}" placeholder="e.g. redis or grafana/grafana" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1">Tag *</span>
                  <input required name="dockerTag" value="${escapeHtml(draft?.dockerTag || ui.selectedDockerImage?.defaultTag || 'alpine')}" placeholder="latest" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1">Jail Name (optional)</span>
                  <input name="name" value="${escapeHtml(draft?.name ?? (ui.selectedDockerImage ? ui.selectedDockerImage.name.split('/').pop() || '' : ''))}" placeholder="auto from image" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1">Container Port</span>
                  <input type="number" name="dockerPort" value="${escapeHtml(draft?.dockerPort || String(ui.selectedDockerImage?.defaultPort || 80))}" min="1" max="65535" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1">Host Port</span>
                  <input type="number" name="hostPort" value="${escapeHtml(draft?.hostPort || String(ui.selectedDockerImage?.defaultPort || 8080))}" min="1" max="65535" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1">rctl CPU Limit (%)</span>
                  <input type="number" name="cpuLimitPct" value="${escapeHtml(draft?.cpuLimitPct || '200')}" min="25" max="1600" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1">rctl RAM Limit (MB)</span>
                  <input type="number" name="memLimitMb" value="${escapeHtml(draft?.memLimitMb || '1024')}" min="128" max="65536" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1">ZFS HDD Quota (GB)</span>
                  <input type="number" name="hddLimitGb" value="${escapeHtml(draft?.hddLimitGb || '20')}" min="1" max="2000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
              </div>
            </div>`
              : mode === 'oci'
                ? `
            <div class="space-y-4">
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">Jail / Stack Name *</span>
                  <input required name="name" value="${escapeHtml(draft?.name || '')}" placeholder="e.g. billing-api" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">Host Bind Port</span>
                  <input type="number" name="hostPort" value="${escapeHtml(draft?.hostPort || '')}" placeholder="e.g. 8085" min="1" max="65535" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
              </div>
              <label class="block">
                <span class="block text-[#e5bdbe] mb-1.5">Dockerfile, docker-compose.yml, or docker-file.yaml *</span>
                <textarea required name="ociSource" rows="7" spellcheck="false" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md p-3 font-mono text-xs text-[#dfe2ee] leading-relaxed">${escapeHtml(defaultOci)}</textarea>
              </label>
            </div>`
                : `
            <div class="space-y-4">
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">Jail Name *</span>
                  <input required name="name" value="${escapeHtml(draft?.name || '')}" placeholder="e.g. billing-worker" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">Origin Image / Tag</span>
                  <input name="originImage" value="${escapeHtml(draft?.originImage || 'freebsd:14.1-base')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">Base Template</span>
                  <select name="baseTemplate" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                    ${templates.map((t) => `<option value="${escapeHtml(t.name)}" ${draft?.baseTemplate === t.name ? 'selected' : ''}>${escapeHtml(t.name)}</option>`).join('')}
                  </select>
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">VNET Bridge</span>
                  <select name="bridgeIface" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                    ${bridges
                      .map(
                        (b) =>
                          `<option value="${escapeHtml(b.bridgeIface)}" ${draft?.bridgeIface === b.bridgeIface ? 'selected' : ''}>${escapeHtml(b.bridgeIface)} — ${escapeHtml(b.name)} (${escapeHtml(b.subnet)})</option>`
                      )
                      .join('')}
                  </select>
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">Supervised rc.d Command</span>
                  <input name="cmd" value="${escapeHtml(draft?.cmd || '/usr/local/bin/node /app/server.js')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">Published Ports (host:jail)</span>
                  <input name="ports" value="${escapeHtml(draft?.ports || '')}" placeholder="3005:3000/tcp" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">rctl CPU (%)</span>
                  <input type="number" name="cpuLimitPct" value="${escapeHtml(draft?.cpuLimitPct || '200')}" min="25" max="1600" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">rctl RAM (MB)</span>
                  <input type="number" name="memLimitMb" value="${escapeHtml(draft?.memLimitMb || '2048')}" min="128" max="65536" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="block">
                  <span class="block text-[#e5bdbe] mb-1.5">ZFS HDD (GB)</span>
                  <input type="number" name="hddLimitGb" value="${escapeHtml(draft?.hddLimitGb || '25')}" min="1" max="2000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
                </label>
                <label class="flex items-center gap-2 py-2 cursor-pointer text-[#dfe2ee]">
                  <input type="checkbox" name="readOnlyRoot" ${draft?.readOnlyRoot ? 'checked' : ''} class="accent-[#e11d48]" />
                  <span>Read-only root</span>
                </label>
              </div>
            </div>`
          }

          <!-- Bind Target (Local vs IP) -->
          <div class="pt-3 border-t border-[#5c3f40]/55 space-y-3">
            <div class="text-[#e5bdbe]">Network Bind Target</div>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label class="block">
                <span class="block text-[#ac8889] mb-1">Bind Mode</span>
                <select name="bindMode" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                  <option value="local" ${!draft?.bindMode || draft.bindMode === 'local' ? 'selected' : ''}>Localhost only (127.0.0.1 / lo0)</option>
                  <option value="vnet" ${draft?.bindMode === 'vnet' ? 'selected' : ''}>VNET Subnet IP only (internal)</option>
                  <option value="all" ${draft?.bindMode === 'all' ? 'selected' : ''}>Public / Specific IP (0.0.0.0)</option>
                </select>
              </label>
              <label class="block">
                <span class="block text-[#ac8889] mb-1">Custom Bind IP (optional)</span>
                <input name="bindAddress" value="${escapeHtml(draft?.bindAddress || '')}" placeholder="auto (e.g. 127.0.0.1 or 10.240.0.45)" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>
          </div>

          <!-- Optional Port Password Protection -->
          <div class="pt-3 border-t border-[#5c3f40]/55 space-y-3">
            <label class="flex items-center gap-2.5 cursor-pointer text-[#dfe2ee]">
              <input type="checkbox" name="portAuthEnabled" ${draft?.portAuthEnabled ? 'checked' : ''} class="accent-[#e11d48]" />
              <span>Password-protect the bound port (Nginx auth guard)</span>
            </label>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label class="block">
                <span class="block text-[#ac8889] mb-1">Port Auth Username</span>
                <input name="portAuthUser" value="${escapeHtml(draft?.portAuthUser || 'ops')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
              <label class="block">
                <span class="block text-[#ac8889] mb-1">Port Auth Password</span>
                <input type="password" name="portAuthPassword" placeholder="••••••••" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
              </label>
            </div>
          </div>

          <div class="pt-4 border-t border-[#5c3f40]/55 flex justify-end gap-2.5">
            <button type="button" data-action="close-add-jail" class="px-4 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer">Cancel</button>
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium inline-flex items-center gap-1.5 cursor-pointer">
              ${icon('plus', 'w-3.5 h-3.5')} Deploy Jailed System
            </button>
          </div>
        </form>`
        }
      </div>
    </div>
  `;
}

// ==================== ADD / EDIT PF FIREWALL RULE MODAL ====================

function renderPfModal(ui: ClientUIState): string {
  const backend = ui.backend!;
  const editing: PfRule | null = ui.editingPfRuleId
    ? backend.pfRules.find((r) => r.id === ui.editingPfRuleId) || null
    : null;
  const isEdit = Boolean(editing);

  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="pf">
      <div class="w-full max-w-lg bg-[#181c24] border border-[#5c3f40] rounded-lg shadow-2xl">
        <div class="px-6 py-4 border-b border-[#5c3f40]/55 flex items-center justify-between">
          <div>
            <h3 class="text-base font-semibold text-[#dfe2ee]">${isEdit ? `Edit PF Rule @${editing?.order}` : 'Add PF Firewall Rule'}</h3>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Updates <code class="font-mono text-[#89ceff]">/etc/pf.conf</code> on disk immediately.</p>
          </div>
          <button data-action="close-pf-modal" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close modal">${icon('x', 'w-4 h-4')}</button>
        </div>

        <form data-form="${isEdit ? 'edit-pf' : 'add-pf'}" ${editing ? `data-id="${escapeHtml(editing.id)}"` : ''} class="p-6 space-y-4 text-xs">
          <div class="grid grid-cols-3 gap-3">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Action</span>
              <select name="action" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="block" ${editing?.action === 'block' ? 'selected' : ''}>block</option>
                <option value="pass" ${editing?.action === 'pass' ? 'selected' : ''}>pass</option>
                <option value="rdr pass" ${editing?.action === 'rdr pass' ? 'selected' : ''}>rdr pass</option>
                <option value="nat" ${editing?.action === 'nat' ? 'selected' : ''}>nat</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Direction</span>
              <select name="direction" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="in" ${editing?.direction === 'in' ? 'selected' : ''}>in</option>
                <option value="out" ${editing?.direction === 'out' ? 'selected' : ''}>out</option>
                <option value="rdr" ${editing?.direction === 'rdr' ? 'selected' : ''}>rdr</option>
                <option value="nat" ${editing?.direction === 'nat' ? 'selected' : ''}>nat</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Order</span>
              <input type="number" name="order" value="${editing?.order ?? 50}" min="1" max="9999" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>

          <div class="grid grid-cols-2 gap-3">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Interface</span>
              <input required name="iface" value="${escapeHtml(editing?.iface || 'bridge1')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Protocol</span>
              <select name="proto" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="tcp" ${editing?.proto === 'tcp' ? 'selected' : ''}>tcp</option>
                <option value="udp" ${editing?.proto === 'udp' ? 'selected' : ''}>udp</option>
                <option value="icmp" ${editing?.proto === 'icmp' ? 'selected' : ''}>icmp</option>
                <option value="all" ${editing?.proto === 'all' ? 'selected' : ''}>all</option>
              </select>
            </label>
          </div>

          <div class="grid grid-cols-2 gap-3">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Source</span>
              <input required name="src" value="${escapeHtml(editing?.src || 'any')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Destination</span>
              <input required name="dst" value="${escapeHtml(editing?.dst || '10.240.10.14')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>

          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Port (or hostPort -&gt; jailPort for rdr)</span>
            <input required name="port" value="${escapeHtml(editing?.port || '5432')}" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>

          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Comment *</span>
            <input required name="comment" value="${escapeHtml(editing?.comment || '')}" placeholder="Describe rule purpose" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>

          <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end gap-2.5">
            <button type="button" data-action="close-pf-modal" class="px-4 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer">Cancel</button>
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">${isEdit ? 'Save Rule' : 'Apply Rule'}</button>
          </div>
        </form>
      </div>
    </div>
  `;
}

// ==================== CREATE VNET BRIDGE MODAL ====================

function renderNetworkModal(): string {
  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="network">
      <div class="w-full max-w-md bg-[#181c24] border border-[#5c3f40] rounded-lg shadow-2xl">
        <div class="px-6 py-4 border-b border-[#5c3f40]/55 flex items-center justify-between">
          <div>
            <h3 class="text-base font-semibold text-[#dfe2ee]">Create VNET Bridge</h3>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Provisions a FreeBSD <code class="font-mono text-[#89ceff]">if_bridge(4)</code> subnet and PF policy.</p>
          </div>
          <button data-action="close-network-modal" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close modal">${icon('x', 'w-4 h-4')}</button>
        </div>

        <form data-form="create-network" class="p-6 space-y-4 text-xs">
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Network Name *</span>
            <input required name="name" placeholder="e.g. payments_vlan" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>
          <div class="grid grid-cols-3 gap-3">
            <label class="block col-span-2">
              <span class="block text-[#e5bdbe] mb-1">IPv4 Subnet CIDR *</span>
              <input required name="subnet" value="10.240.50.0/24" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">MTU</span>
              <input type="number" name="mtu" value="1500" min="576" max="9000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
            </label>
          </div>
          <label class="flex items-center gap-2.5 cursor-pointer text-[#dfe2ee]">
            <input type="checkbox" name="internalOnly" checked class="accent-[#e11d48]" />
            <span>Internal-only (PF blocks outbound internet egress)</span>
          </label>
          <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end gap-2.5">
            <button type="button" data-action="close-network-modal" class="px-4 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer">Cancel</button>
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Create Bridge</button>
          </div>
        </form>
      </div>
    </div>
  `;
}

// ==================== CREATE ZFS VOLUME MODAL ====================

function renderVolumeModal(): string {
  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="volume">
      <div class="w-full max-w-md bg-[#181c24] border border-[#5c3f40] rounded-lg shadow-2xl">
        <div class="px-6 py-4 border-b border-[#5c3f40]/55 flex items-center justify-between">
          <div>
            <h3 class="text-base font-semibold text-[#dfe2ee]">Create ZFS Volume</h3>
            <p class="text-xs text-[#e5bdbe] mt-0.5">Allocate a workload-tuned ZFS dataset for nullfs jail mounts.</p>
          </div>
          <button data-action="close-volume-modal" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close modal">${icon('x', 'w-4 h-4')}</button>
        </div>

        <form data-form="create-volume" class="p-6 space-y-4 text-xs">
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Volume Name *</span>
            <input required name="name" placeholder="e.g. pg_wal_archive" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>
          <div class="grid grid-cols-2 gap-3">
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Recordsize</span>
              <select name="recordsize" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="128k">128k (General)</option>
                <option value="16k">16k (PostgreSQL)</option>
                <option value="8k">8k (Redis / KV)</option>
                <option value="1M">1M (Backups)</option>
              </select>
            </label>
            <label class="block">
              <span class="block text-[#e5bdbe] mb-1">Compression</span>
              <select name="compression" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]">
                <option value="lz4">lz4 (Fast)</option>
                <option value="zstd">zstd (High Ratio)</option>
                <option value="off">off</option>
              </select>
            </label>
          </div>
          <label class="block">
            <span class="block text-[#e5bdbe] mb-1">Quota (GB)</span>
            <input type="number" name="quotaGb" value="50" min="1" max="10000" class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-2 font-mono text-[#dfe2ee]" />
          </label>
          <div class="pt-3 border-t border-[#5c3f40]/55 flex justify-end gap-2.5">
            <button type="button" data-action="close-volume-modal" class="px-4 py-2 rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer">Cancel</button>
            <button type="submit" class="px-4 py-2 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Create Dataset</button>
          </div>
        </form>
      </div>
    </div>
  `;
}

// ==================== JAIL INSPECTOR DRAWER ====================

function renderJailInspector(ui: ClientUIState, jail: JailRecord): string {
  const tabs: { id: InspectorTab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'logs', label: `Logs (${jail.logs.length})` },
    { id: 'jailconf', label: 'jail.conf' },
    { id: 'rcd', label: 'rc.d' },
    { id: 'fstab', label: 'fstab' },
    { id: 'snapshots', label: `Snapshots (${jail.snapshots.length})` },
    { id: 'json', label: 'JSON' },
  ];

  const stateColor =
    jail.state === 'Running'
      ? 'text-[#4edea3]'
      : jail.state === 'Paused'
        ? 'text-[#fbbf24]'
        : 'text-[#ffb3b6]';

  let bodyHtml = '';
  if (ui.inspectorTab === 'overview') {
    bodyHtml = `
      <div class="space-y-6">
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4">
            <div class="text-xs text-[#ac8889]">Origin Image &amp; Base</div>
            <div class="font-mono text-xs text-[#dfe2ee] mt-1">${escapeHtml(jail.originImage)}</div>
            <div class="text-xs font-mono text-[#89ceff] mt-1">${escapeHtml(jail.baseTemplate)}${jail.linuxulator ? ' · Linuxulator ABI' : ''}</div>
          </div>
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4">
            <div class="text-xs text-[#ac8889]">rctl Bounds &amp; Bind</div>
            <div class="font-mono text-xs text-[#dfe2ee] tabular-nums mt-1">CPU ${jail.cpuPct}% / ${jail.cpuLimitPct}% · RAM ${formatMem(jail.memUsedMb)} / ${formatMem(jail.memLimitMb)}</div>
            <div class="text-xs font-mono text-[#e5bdbe] mt-1">Bind: ${escapeHtml(jail.bindMode || 'vnet')} (${escapeHtml(jail.bindAddress || jail.vnet[0]?.ip || '-')})${jail.portAuthEnabled ? ` · Auth (${escapeHtml(jail.portAuthUser || 'admin')})` : ''}</div>
          </div>
        </div>

        <div>
          <h4 class="text-xs font-medium text-[#e5bdbe] mb-2">VNET Interfaces</h4>
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md divide-y divide-[#5c3f40]/45 font-mono text-xs">
            ${jail.vnet
              .map(
                (n) => `
              <div class="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span class="text-[#89ceff]">${escapeHtml(n.ip)}</span>
                  <span class="text-[#e5bdbe] ml-2">${escapeHtml(n.epairJail)} ↔ ${escapeHtml(n.bridge)}</span>
                  <span class="text-[#ac8889] ml-2">(${escapeHtml(n.networkName)})</span>
                </div>
                <span class="${n.internalOnly ? 'text-[#ffb3b6]' : 'text-[#4edea3]'}">${n.internalOnly ? 'Internal-only' : 'NAT Bridge'}</span>
              </div>`
              )
              .join('')}
          </div>
        </div>

        <div>
          <h4 class="text-xs font-medium text-[#e5bdbe] mb-2">ZFS &amp; nullfs Storage</h4>
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4 font-mono text-xs space-y-2">
            <div class="flex items-center justify-between">
              <span class="text-[#89ceff]">${escapeHtml(jail.zfsDataset)}</span>
              <span class="text-[#ac8889]">${jail.readOnlyRoot ? 'Read-only root' : 'Read-write root'}</span>
            </div>
            ${jail.volumes
              .map(
                (v) => `
              <div class="flex items-center justify-between pt-2 border-t border-[#5c3f40]/55">
                <span class="text-[#dfe2ee]">${escapeHtml(v.source)} → ${escapeHtml(v.target)}</span>
                <span class="${v.mode === 'ro' ? 'text-[#fbbf24]' : 'text-[#4edea3]'}">${escapeHtml(v.kind)} · ${escapeHtml(v.mode)}</span>
              </div>`
              )
              .join('')}
          </div>
        </div>

        <div>
          <h4 class="text-xs font-medium text-[#e5bdbe] mb-2">Command &amp; Environment</h4>
          <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4 font-mono text-xs space-y-1.5">
            <div class="text-[#89ceff]">${escapeHtml(jail.cmd)}</div>
            <div class="text-[#ac8889]">Workdir ${escapeHtml(jail.workdir)} · User ${escapeHtml(jail.user)} · Restart ${escapeHtml(jail.restartPolicy)}</div>
            ${Object.entries(jail.env)
              .map(([k, v]) => `<div class="text-[#dfe2ee]">${escapeHtml(k)}=${escapeHtml(v)}</div>`)
              .join('')}
          </div>
        </div>
      </div>
    `;
  } else if (ui.inspectorTab === 'logs') {
    bodyHtml = `
      <div class="flex items-center justify-between mb-3">
        <span class="text-xs font-mono text-[#e5bdbe]">/var/log/${escapeHtml(jail.rcServiceName)}.log</span>
        <button data-action="copy-text" data-copy="${escapeHtml(jail.logs.join('\n'))}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
          ${icon('copy', 'w-3 h-3')} Copy
        </button>
      </div>
      <pre class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4 font-mono text-xs text-[#4edea3] overflow-auto max-h-[62vh] whitespace-pre-wrap leading-relaxed">${escapeHtml(jail.logs.join('\n'))}</pre>
    `;
  } else if (ui.inspectorTab === 'jailconf' || ui.inspectorTab === 'rcd' || ui.inspectorTab === 'fstab') {
    const content =
      ui.inspectorTab === 'jailconf'
        ? jail.jailConf
        : ui.inspectorTab === 'rcd'
          ? jail.rcScript
          : jail.fstabConf;
    const filename =
      ui.inspectorTab === 'jailconf'
        ? `/etc/jail.conf.d/${jail.name.replace(/-/g, '_')}.conf`
        : ui.inspectorTab === 'rcd'
          ? `/usr/local/etc/rc.d/${jail.rcServiceName}`
          : `/etc/fstab.${jail.name.replace(/-/g, '_')}`;
    bodyHtml = `
      <div class="flex items-center justify-between mb-3">
        <span class="text-xs font-mono text-[#89ceff]">${escapeHtml(filename)}</span>
        <button data-action="copy-text" data-copy="${escapeHtml(content)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
          ${icon('copy', 'w-3 h-3')} Copy
        </button>
      </div>
      <pre class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4 font-mono text-xs text-[#dfe2ee] overflow-auto max-h-[62vh] whitespace-pre leading-relaxed">${escapeHtml(content)}</pre>
    `;
  } else if (ui.inspectorTab === 'snapshots') {
    bodyHtml = `
      <div class="flex items-center justify-between mb-4">
        <span class="text-xs font-mono text-[#89ceff]">${escapeHtml(jail.zfsDataset)}</span>
        <button data-action="jail-snapshot" data-jid="${jail.jid}" class="px-3 py-1.5 text-xs font-medium rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white inline-flex items-center gap-1.5 cursor-pointer">
          ${icon('camera', 'w-3.5 h-3.5')} Take Snapshot
        </button>
      </div>
      <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md divide-y divide-[#5c3f40]/45">
        ${jail.snapshots
          .map(
            (s) => `
          <div class="px-4 py-3 flex items-center justify-between gap-2">
            <div>
              <div class="font-mono text-xs text-[#dfe2ee]">${escapeHtml(s.name)}</div>
              <div class="text-[11px] font-mono text-[#ac8889] mt-0.5">${escapeHtml(s.createdAt)} · ${s.sizeMb} MB</div>
            </div>
            <button data-action="jail-rollback" data-jid="${jail.jid}" data-snap="${escapeHtml(s.name)}" class="px-2.5 py-1 text-xs font-mono rounded bg-[#262a33] hover:bg-[#31353e] text-[#89ceff] cursor-pointer">
              Rollback
            </button>
          </div>`
          )
          .join('')}
      </div>
    `;
  } else {
    const inspectJson = JSON.stringify(jail, null, 2);
    bodyHtml = `
      <div class="flex items-center justify-between mb-3">
        <span class="text-xs font-mono text-[#e5bdbe]">Jail JSON Payload</span>
        <button data-action="copy-text" data-copy="${escapeHtml(inspectJson)}" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] inline-flex items-center gap-1 cursor-pointer">
          ${icon('copy', 'w-3 h-3')} Copy
        </button>
      </div>
      <pre class="bg-[#0a0e16] border border-[#5c3f40] rounded-md p-4 font-mono text-xs text-[#89ceff] overflow-auto max-h-[62vh] whitespace-pre leading-relaxed">${escapeHtml(inspectJson)}</pre>
    `;
  }

  return `
    <div class="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]" data-modal-backdrop="inspector">
      <div class="w-full max-w-3xl bg-[#181c24] border-l border-[#5c3f40] h-full flex flex-col shadow-2xl">
        <div class="px-6 py-4 border-b border-[#5c3f40]/55 flex items-start justify-between gap-4">
          <div class="min-w-0">
            <div class="flex items-baseline gap-2.5 flex-wrap">
              <h3 class="text-base font-semibold text-[#dfe2ee] truncate">${escapeHtml(jail.name)}</h3>
              <span class="font-mono text-xs text-[#ac8889]">#${jail.jid}</span>
              <span class="text-xs font-medium ${stateColor}">${escapeHtml(jail.state)}</span>
            </div>
            <p class="text-xs font-mono text-[#ac8889] mt-1">${escapeHtml(jail.hostname)} · ${escapeHtml(jail.sourceType)}</p>
          </div>
          <button data-action="close-inspector" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close inspector">
            ${icon('x', 'w-4 h-4')}
          </button>
        </div>

        <div class="px-6 py-3 border-b border-[#5c3f40]/55 bg-[#1c2028] flex flex-wrap items-center gap-2 text-xs">
          ${
            jail.state !== 'Running'
              ? `<button data-action="jail-op" data-jid="${jail.jid}" data-op="start" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#4edea3] inline-flex items-center gap-1.5 cursor-pointer">${icon('play', 'w-3 h-3')} Start</button>`
              : `<button data-action="jail-op" data-jid="${jail.jid}" data-op="stop" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">${icon('square', 'w-3 h-3')} Stop</button>`
          }
          <button data-action="jail-op" data-jid="${jail.jid}" data-op="restart" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] inline-flex items-center gap-1.5 cursor-pointer">${icon('refresh', 'w-3 h-3')} Restart</button>
          <button data-action="jail-op" data-jid="${jail.jid}" data-op="${jail.state === 'Paused' ? 'resume' : 'pause'}" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#fbbf24] inline-flex items-center gap-1.5 cursor-pointer">${icon('pause', 'w-3 h-3')} ${jail.state === 'Paused' ? 'Resume' : 'Pause'}</button>
          <button data-action="open-terminal" data-jid="${jail.jid}" class="px-3 py-1.5 rounded bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] inline-flex items-center gap-1.5 cursor-pointer">${icon('terminal', 'w-3 h-3')} jexec</button>
          <button data-action="jail-op" data-jid="${jail.jid}" data-op="remove" class="ml-auto px-3 py-1.5 rounded text-[#ffb3b6] hover:bg-[#e11d48]/15 inline-flex items-center gap-1.5 cursor-pointer">${icon('trash', 'w-3 h-3')} Destroy</button>
        </div>

        <div class="px-6 border-b border-[#5c3f40]/55 flex items-center gap-2 overflow-x-auto">
          ${tabs
            .map(
              (t) => `
            <button data-action="inspector-tab" data-tab="${t.id}" class="px-3 py-2.5 text-xs font-mono whitespace-nowrap border-b-2 transition-colors cursor-pointer ${
              ui.inspectorTab === t.id
                ? 'border-[#e11d48] text-[#dfe2ee]'
                : 'border-transparent text-[#e5bdbe] hover:text-[#dfe2ee]'
            }">${escapeHtml(t.label)}</button>`
            )
            .join('')}
        </div>

        <div class="p-6 overflow-y-auto flex-1">
          ${bodyHtml}
        </div>
      </div>
    </div>
  `;
}

// ==================== TERMINAL MODAL ====================

function renderTerminalModal(ui: ClientUIState): string {
  const jail =
    ui.terminalTargetJid != null
      ? ui.backend?.jails.find((j) => j.jid === ui.terminalTargetJid) || null
      : null;
  const prompt = jail ? `root@${jail.name}:~ #` : `root@bsd-prod-node01:~ #`;
  const quickCmds = jail
    ? ['ifconfig', 'ps aux', 'service -e', 'cat /etc/fstab', 'cat /etc/jail.conf', 'rctl -u']
    : ['jls', 'ifconfig', 'zfs list', 'pfctl -sr', 'service -e', 'uname -a'];

  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="terminal">
      <div class="w-full max-w-4xl bg-[#0a0e16] border border-[#5c3f40] rounded-lg shadow-2xl flex flex-col max-h-[85vh]">
        <div class="px-5 py-3.5 border-b border-[#5c3f40]/55 flex items-center justify-between bg-[#181c24] rounded-t-lg">
          <div class="flex items-center gap-2.5 font-mono text-xs">
            <span class="text-[#dfe2ee] font-semibold">${jail ? `jexec ${escapeHtml(jail.name)} /bin/sh (#${jail.jid})` : 'Host Root Console'}</span>
            ${jail ? `<span class="text-[#89ceff]">${escapeHtml(jail.vnet[0]?.ip || '')}</span>` : ''}
          </div>
          <div class="flex items-center gap-2">
            <button data-action="terminal-clear" class="px-2.5 py-1 text-xs font-mono rounded bg-[#262a33] hover:bg-[#31353e] text-[#e5bdbe] cursor-pointer">clear</button>
            <button data-action="close-terminal" class="p-1 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close terminal">${icon('x', 'w-4 h-4')}</button>
          </div>
        </div>

        <div class="px-5 py-2.5 border-b border-[#5c3f40]/55 bg-[#181c24]/60 flex items-center gap-2 flex-wrap">
          <span class="text-[11px] font-mono text-[#ac8889]">Quick:</span>
          ${quickCmds
            .map(
              (c) =>
                `<button data-action="terminal-quick" data-cmd="${escapeHtml(c)}" class="px-2 py-0.5 text-xs font-mono rounded bg-[#1c2028] hover:bg-[#262a33] text-[#89ceff] border border-[#5c3f40] cursor-pointer">${escapeHtml(c)}</button>`
            )
            .join('')}
        </div>

        <div id="dd-terminal-scroll" class="p-5 font-mono text-xs overflow-y-auto flex-1 space-y-3 min-h-[280px]">
          <div class="text-[#ac8889]">Connected to ${jail ? `jexec -u root ${escapeHtml(jail.name)}` : 'FreeBSD 14.1-RELEASE-p2 amd64'}. Type <span class="text-[#4edea3]">help</span> for commands.</div>
          ${ui.terminalHistory
            .map(
              (h) => `
            <div>
              <div class="flex items-center gap-2">
                <span class="text-[#4edea3]">${escapeHtml(h.prompt)}</span>
                <span class="text-[#dfe2ee]">${escapeHtml(h.command)}</span>
              </div>
              ${h.output ? `<pre class="mt-1.5 text-[#e5bdbe] whitespace-pre-wrap leading-relaxed pl-3 border-l border-[#5c3f40]">${escapeHtml(h.output)}</pre>` : ''}
            </div>`
            )
            .join('')}
        </div>

        <form data-form="terminal-exec" class="px-5 py-3.5 border-t border-[#5c3f40]/55 bg-[#181c24] rounded-b-lg flex items-center gap-2.5">
          <span class="font-mono text-xs text-[#4edea3] shrink-0">${escapeHtml(prompt)}</span>
          <input id="dd-terminal-input" name="command" type="text" autocomplete="off" placeholder="Enter FreeBSD command..." class="flex-1 bg-[#0a0e16] border border-[#5c3f40] rounded-md px-3 py-1.5 font-mono text-xs text-[#dfe2ee] focus:outline-none focus:border-[#89ceff]" />
          <button type="submit" class="px-3.5 py-1.5 rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white text-xs font-medium cursor-pointer">Run</button>
        </form>
      </div>
    </div>
  `;
}

// ==================== AI SRE ASSISTANT DRAWER ====================

function formatAiProseHtml(rawProse: string): string {
  const cleaned = rawProse
    .trim()
    .replace(/[\uE000\uE001]/g, '')
    .replace(/\$\\rightarrow\$/g, '→')
    .replace(/\$\\leftrightarrow\$/g, '↔')
    .replace(/\$\\Rightarrow\$/g, '⇒');
  let html = escapeHtml(cleaned);
  // Render inline code spans first so bold syntax inside code stays literal
  const codeTokens: string[] = [];
  html = html.replace(/`([^`\n]+)`/g, (_m, inner: string) => {
    const idx = codeTokens.length;
    codeTokens.push(
      `<code class="px-1.5 py-0.5 rounded bg-[#1c2028] border border-[#5c3f40]/70 font-mono text-[11px] text-[#89ceff]">${inner}</code>`
    );
    return `\uE000CODE_${idx}\uE001`;
  });
  html = html.replace(/\*\*([^*\n]+)\*\*/g, '<strong class="font-semibold text-[#fffaf9]">$1</strong>');
  html = html.replace(
    /^(#{1,4})\s+(.+)$/gm,
    '<div class="font-semibold text-[#89ceff] mt-2 mb-0.5">$2</div>'
  );
  html = html.replace(/\uE000CODE_(\d+)\uE001/g, (_m, idxStr: string) => codeTokens[Number(idxStr)] || '');
  return `<div class="whitespace-pre-wrap leading-relaxed text-[#dfe2ee]">${html}</div>`;
}

function formatAiReplyHtml(rawText: string): string {
  const regex = /```([a-zA-Z0-9_-]*)[ \t]*\r?\n([\s\S]*?)```/g;
  let lastIdx = 0;
  const parts: string[] = [];
  let match: RegExpExecArray | null;

  while ((match = regex.exec(rawText)) !== null) {
    const before = rawText.slice(lastIdx, match.index);
    if (before.trim()) {
      parts.push(formatAiProseHtml(before));
    }
    const lang = (match[1] || '').toLowerCase();
    const code = match[2].replace(/\n$/, '');
    const looksLikeDockerfile = lang === 'dockerfile' || /^\s*FROM\s+\S+/im.test(code);
    const looksLikeDockerfileYaml =
      !looksLikeDockerfile &&
      (/^\s*(containers|jails)\s*:/m.test(code) ||
        (/^\s*services\s*:/m.test(code) &&
          /^\s+(from|base|stages|run|copy|add|packages|pkg|dockerfile)\s*:/m.test(code)) ||
        /^\s*(from|base|stages|dockerfile)\s*:/m.test(code));
    const looksLikeCompose = !looksLikeDockerfileYaml && /^\s*services\s*:/m.test(code);
    const isLoadable = looksLikeDockerfile || looksLikeCompose || looksLikeDockerfileYaml;
    const loadMode = looksLikeDockerfileYaml
      ? 'dockerfile-yaml'
      : looksLikeDockerfile && !looksLikeCompose
        ? 'dockerfile'
        : 'compose';

    parts.push(`
      <div class="my-2.5 bg-[#0a0e16] border border-[#5c3f40] rounded-md overflow-hidden">
        <div class="px-3 py-1.5 bg-[#1c2028] border-b border-[#5c3f40]/55 flex items-center justify-between gap-2 text-[11px] font-mono">
          <span class="text-[#89ceff]">${escapeHtml(
            looksLikeDockerfileYaml
              ? 'docker-file.yaml'
              : lang || (looksLikeDockerfile ? 'dockerfile' : looksLikeCompose ? 'yaml' : 'freebsd')
          )}</span>
          <div class="flex items-center gap-2">
            ${
              isLoadable
                ? `<button data-action="ai-load-code" data-mode="${loadMode}" data-code="${escapeHtml(code)}" class="px-2 py-0.5 rounded bg-[#e11d48] hover:bg-[#be0037] text-white cursor-pointer">Open in Transpiler</button>`
                : ''
            }
            <button data-action="copy-text" data-copy="${escapeHtml(code)}" class="px-2 py-0.5 rounded bg-[#262a33] hover:bg-[#31353e] text-[#dfe2ee] cursor-pointer">Copy</button>
          </div>
        </div>
        <pre class="p-3 font-mono text-xs text-[#4edea3] overflow-x-auto whitespace-pre">${escapeHtml(code)}</pre>
      </div>
    `);
    lastIdx = regex.lastIndex;
  }

  const tail = rawText.slice(lastIdx);
  if (tail.trim()) {
    parts.push(formatAiProseHtml(tail));
  }
  return parts.join('');
}

function renderAiAssistantDrawer(ui: ClientUIState): string {
  const quickPrompts = [
    'Generate a docker-file.yaml stack for a Node.js API (multi-stage build) + PostgreSQL across public and internal VNET bridges.',
    'Generate a docker-compose.yml for Nginx + Node API + PostgreSQL with public and internal-only VNET bridges.',
    'Audit my active PF firewall rules and VNET bridge isolation for gaps.',
    'Explain how the current Dockerfile/YAML maps to FreeBSD jail.conf, VNET, and rc.d/daemon(8).',
  ];

  const aiCfg = ui.backend?.settings?.ai;
  const endpoints = aiCfg?.endpoints || [];
  const routing = aiCfg?.routing;
  const areaLabels: { id: ClientUIState['aiArea']; label: string }[] = [
    { id: 'thinking', label: 'Thinking' },
    { id: 'working', label: 'Working' },
    { id: 'audit', label: 'PF Audit' },
    { id: 'triage', label: 'Log Triage' },
  ];
  const resolveAreaEndpoint = (area: ClientUIState['aiArea']) => {
    const epId = routing?.[area];
    return endpoints.find((ep) => ep.id === epId) || endpoints[0];
  };
  const activeEndpoint = resolveAreaEndpoint(ui.aiArea);

  return `
    <div class="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]" data-modal-backdrop="ai">
      <div class="w-full max-w-xl bg-[#181c24] border-l border-[#5c3f40] h-full flex flex-col shadow-2xl">
        <div class="px-6 py-4 border-b border-[#5c3f40]/55 flex items-center justify-between gap-3">
          <div class="min-w-0">
            <h3 class="text-sm font-semibold text-[#dfe2ee] truncate">FreeBSD SRE Assistant</h3>
            <p class="text-xs font-mono text-[#ac8889] truncate mt-0.5">${
              activeEndpoint
                ? `${escapeHtml(activeEndpoint.name)} · ${escapeHtml(activeEndpoint.model)}`
                : 'Grounded in AGENT.md · Live VNET / ZFS / PF'
            }</p>
          </div>
          <div class="flex items-center gap-2">
            <button type="button" data-action="open-ai-settings" class="px-2.5 py-1 text-xs font-mono rounded bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#4edea3] cursor-pointer whitespace-nowrap">Models</button>
            <button type="button" data-action="open-agent-doc" class="px-2.5 py-1 text-xs font-mono rounded bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#89ceff] cursor-pointer whitespace-nowrap">AGENT.md</button>
            ${
              ui.aiMessages.length > 0
                ? `<button type="button" data-action="ai-clear" class="px-2.5 py-1 text-xs rounded bg-[#262a33] hover:bg-[#31353e] text-[#e5bdbe] cursor-pointer">Clear</button>`
                : ''
            }
            <button type="button" data-action="close-ai" class="p-1.5 rounded hover:bg-[#262a33] text-[#e5bdbe] hover:text-[#dfe2ee] cursor-pointer" aria-label="Close AI assistant">${icon('x', 'w-4 h-4')}</button>
          </div>
        </div>

        <div class="px-6 py-2.5 bg-[#0a0e16] border-b border-[#5c3f40]/55 flex items-center justify-between gap-3 text-xs">
          <label class="flex items-center gap-2 min-w-0 flex-1">
            <span class="font-mono text-[#ac8889] shrink-0">Area:</span>
            <select data-select="ai-area" aria-label="AI Workspace Area" class="flex-1 min-w-0 bg-[#181c24] border border-[#5c3f40] rounded px-2.5 py-1 font-mono text-xs text-[#89ceff]">
              ${areaLabels
                .map((a) => {
                  const ep = resolveAreaEndpoint(a.id);
                  const epDesc = ep ? `${ep.name} (${ep.model})` : 'Default';
                  return `<option value="${a.id}" ${ui.aiArea === a.id ? 'selected' : ''}>${escapeHtml(a.label)} → ${escapeHtml(epDesc)}</option>`;
                })
                .join('')}
            </select>
          </label>
        </div>

        <div id="dd-ai-scroll" class="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          ${
            ui.aiMessages.length === 0
              ? `
            <div class="bg-[#0a0e16] border border-[#5c3f40] rounded-lg p-5">
              <div class="font-mono text-xs text-[#4edea3] mb-2">Connected to live host state (${ui.backend?.jails.length || 0} jails · ${ui.backend?.domains?.length || 0} domains · ${ui.backend?.bridges.length || 0} bridges)</div>
              <p class="text-[#e5bdbe] leading-relaxed mb-4">Ask for hardened Docker-to-FreeBSD blueprints, PF rule reviews, ZFS tuning, or Nginx reverse proxy guidance.</p>
              <div class="space-y-2">
                ${quickPrompts
                  .map(
                    (p) => `
                  <button data-action="ai-quick" data-prompt="${escapeHtml(p)}" class="w-full text-left px-3.5 py-2.5 rounded-md bg-[#181c24] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] text-xs cursor-pointer transition-colors">
                    ${escapeHtml(p)}
                  </button>`
                  )
                  .join('')}
              </div>
            </div>`
              : ui.aiMessages
                  .map((m) =>
                    m.role === 'user'
                      ? `
                    <div class="flex justify-end">
                      <div class="max-w-[85%] bg-[#262a33] border border-[#ac8889] rounded-lg px-4 py-3 text-[#dfe2ee] whitespace-pre-wrap leading-relaxed">${escapeHtml(m.text)}</div>
                    </div>`
                      : `
                    <div class="flex justify-start">
                      <div class="w-full bg-[#0a0e16] border border-[#5c3f40] rounded-lg px-4 py-3.5 space-y-2">
                        <div class="font-mono text-[11px] text-[#89ceff]">DaemonDeck SRE</div>
                        ${formatAiReplyHtml(m.text)}
                      </div>
                    </div>`
                  )
                  .join('')
          }

          ${
            ui.aiLoading
              ? `<div class="bg-[#0a0e16] border border-[#5c3f40] rounded-md px-4 py-3 font-mono text-xs text-[#89ceff]">Analyzing FreeBSD host state...</div>`
              : ''
          }

          ${
            ui.aiError
              ? `<div class="bg-[#93000a]/30 border border-[#e11d48]/50 rounded-md px-4 py-3 font-mono text-xs text-[#ffb3b6]">${escapeHtml(ui.aiError)}</div>`
              : ''
          }
        </div>

        <form data-form="ai-chat" class="p-4 border-t border-[#5c3f40]/55 bg-[#0a0e16] flex items-end gap-2.5">
          <textarea
            id="dd-ai-input"
            name="prompt"
            rows="2"
            placeholder="Ask about FreeBSD Jails, PF rules, ZFS volumes, or Nginx routes..."
            class="flex-1 bg-[#181c24] border border-[#5c3f40] rounded-md px-3 py-2 text-xs font-mono text-[#dfe2ee] placeholder:text-[#ac8889] resize-none focus:outline-none focus:border-[#89ceff]"
          ></textarea>
          <button type="submit" ${ui.aiLoading ? 'disabled' : ''} class="px-4 py-2.5 rounded-md bg-[#e11d48] hover:bg-[#be0037] disabled:opacity-50 text-white text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer shrink-0">
            ${icon('send', 'w-3.5 h-3.5')} Send
          </button>
        </form>
      </div>
    </div>
  `;
}

// ==================== REBOOT & HELP MODALS ====================

function renderRebootModal(): string {
  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="reboot">
      <div class="w-full max-w-md bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 shadow-2xl">
        <h3 class="text-base font-semibold text-[#dfe2ee] mb-2">Confirm Graceful Host Reboot</h3>
        <p class="text-xs text-[#e5bdbe] leading-relaxed mb-5">
          Executes <code class="font-mono text-[#dfe2ee]">service jail onestop &amp;&amp; zfs sync &amp;&amp; shutdown -r now</code> on the active endpoint. Running VNET jails are cleanly quiesced first.
        </p>
        <div class="flex justify-end gap-2.5">
          <button data-action="close-reboot" class="px-4 py-2 text-xs rounded-md bg-[#1c2028] hover:bg-[#262a33] border border-[#5c3f40] text-[#dfe2ee] cursor-pointer">Cancel</button>
          <button data-action="confirm-reboot" class="px-4 py-2 text-xs rounded-md bg-[#e11d48] hover:bg-[#be0037] text-white font-medium cursor-pointer">Schedule Reboot</button>
        </div>
      </div>
    </div>
  `;
}

function renderHelpModal(): string {
  return `
    <div class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-[2px]" data-modal-backdrop="help">
      <div class="w-full max-w-xl bg-[#181c24] border border-[#5c3f40] rounded-lg p-6 shadow-2xl">
        <div class="flex items-center justify-between mb-4">
          <h3 class="text-base font-semibold text-[#dfe2ee]">Docker to FreeBSD Reference</h3>
          <button data-action="close-help" class="p-1 rounded hover:bg-[#262a33] text-[#e5bdbe] cursor-pointer" aria-label="Close help">${icon('x', 'w-4 h-4')}</button>
        </div>
        <div class="divide-y divide-[#5c3f40]/45 text-xs font-mono">
          <div class="py-3"><span class="text-[#89ceff]">Docker Container</span> → <span class="text-[#4edea3]">FreeBSD VNET Jail</span> (isolated kernel stack + epair)</div>
          <div class="py-3"><span class="text-[#89ceff]">CMD / restart</span> → <span class="text-[#4edea3]">/usr/local/etc/rc.d/*</span> supervised by daemon(8)</div>
          <div class="py-3"><span class="text-[#89ceff]">Docker Networks</span> → <span class="text-[#4edea3]">if_bridge(4)</span> + PF internal-only no-egress isolation</div>
          <div class="py-3"><span class="text-[#89ceff]">Docker Volumes</span> → <span class="text-[#4edea3]">ZFS Datasets</span> (tuned recordsize) + nullfs fstab</div>
          <div class="py-3"><span class="text-[#89ceff]">Domains / Port Auth</span> → <span class="text-[#4edea3]">Nginx vhosts</span> under /usr/local/etc/nginx/conf.d/</div>
          <div class="py-3 text-[#e5bdbe]">Shortcuts: <kbd class="px-1.5 py-0.5 rounded bg-[#262a33] text-[#dfe2ee]">Ctrl+K</kbd> Filter · <kbd class="px-1.5 py-0.5 rounded bg-[#262a33] text-[#dfe2ee]">Esc</kbd> Close</div>
        </div>
      </div>
    </div>
  `;
}

export function renderOverlays(ui: ClientUIState): string {
  const parts: string[] = [];
  if (ui.inspectorJid != null && ui.backend) {
    const jail = ui.backend.jails.find((j) => j.jid === ui.inspectorJid);
    if (jail) parts.push(renderJailInspector(ui, jail));
  }
  if (ui.aiOpen) parts.push(renderAiAssistantDrawer(ui));
  if (ui.terminalOpen) parts.push(renderTerminalModal(ui));
  if (ui.domainModalOpen && ui.backend) parts.push(renderDomainModal(ui));
  if (ui.addJailModalOpen) parts.push(renderAddJailModal(ui));
  if (ui.pfModalOpen && ui.backend) parts.push(renderPfModal(ui));
  if (ui.networkModalOpen) parts.push(renderNetworkModal());
  if (ui.volumeModalOpen) parts.push(renderVolumeModal());
  if (ui.rebootModalOpen) parts.push(renderRebootModal());
  if (ui.helpModalOpen) parts.push(renderHelpModal());
  if (ui.toast) {
    const toneClass =
      ui.toast.tone === 'err'
        ? 'bg-[#93000a]/30 border-[#e11d48]/60 text-[#ffb3b6]'
        : ui.toast.tone === 'info'
          ? 'bg-[#1c2028] border-[#89ceff]/50 text-[#89ceff]'
          : 'bg-[#003824] border-[#4edea3]/50 text-[#4edea3]';
    parts.push(`
      <div class="fixed bottom-5 right-5 z-[60] max-w-md px-4 py-3 rounded-md border shadow-xl font-mono text-xs flex items-center gap-2.5 ${toneClass}">
        ${icon(ui.toast.tone === 'err' ? 'alert' : 'check', 'w-4 h-4')}
        <span>${escapeHtml(ui.toast.message)}</span>
      </div>
    `);
  }
  return parts.join('');
}
