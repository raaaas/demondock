import fs from 'fs';
import path from 'path';

export interface OpsScriptEntry {
  relativePath: string;
  category:
    | 'Install'
    | 'Update'
    | 'Maintain'
    | 'Backup'
    | 'Operations'
    | 'Library'
    | 'AI Docs'
    | 'SSL Docs';
  description: string;
  sizeBytes: number;
}

const SCRIPT_METADATA: Record<
  string,
  { category: OpsScriptEntry['category']; description: string; order: number }
> = {
  'AGENT.md': {
    category: 'AI Docs',
    description: 'Complete AI Assistant operational handbook, REST API spec, docker-file.yaml schema, and FreeBSD SRE playbooks.',
    order: 0,
  },
  'docs/SSL_PROXY_GUIDE.md': {
    category: 'SSL Docs',
    description: 'FreeBSD Let\'s Encrypt direct (HTTP-01) & behind-the-cloud (DNS-01) SSL guide across all 7 proxy engines + instructions to add a new engine.',
    order: 0.5,
  },
  'scripts/freebsd/install.sh': {
    category: 'Install',
    description: 'Full FreeBSD 13/14 host & DaemonDeck installer (ZFS datasets, VNET bridges, PF firewall, Bastille, Nginx, Linuxulator, rc.d).',
    order: 1,
  },
  'scripts/freebsd/update.sh': {
    category: 'Update',
    description: 'Snapshot-protected (bectl + ZFS) updater for FreeBSD base OS, host pkg, Bastille jails, and DaemonDeck panel with rollback.',
    order: 2,
  },
  'scripts/freebsd/maintain.sh': {
    category: 'Maintain',
    description: 'Automated ZFS health/capacity/scrub, rolling snapshots + pruning, daemon self-healing, orphan epair cleanup, and cron setup.',
    order: 3,
  },
  'scripts/freebsd/backup-restore.sh': {
    category: 'Backup',
    description: 'Atomic ZFS send/receive streams + host config archive with SHA-256 checksums and off-site SCP replication.',
    order: 4,
  },
  'scripts/freebsd/jail-ops.sh': {
    category: 'Operations',
    description: 'Applies materialized panel artifacts to /etc/*, launches exported stack bundles, and runs FreeBSD pre-flight doctor.',
    order: 5,
  },
  'scripts/freebsd/uninstall.sh': {
    category: 'Operations',
    description: 'Safely removes daemondeckd while preserving FreeBSD Jails and ZFS data unless --purge-data is passed.',
    order: 6,
  },
  'scripts/freebsd/common.sh': {
    category: 'Library',
    description: 'Shared POSIX /bin/sh helper library (lockfiles, ZFS helpers, pfctl/nginx validation, syslog logging, dry-run wrapper).',
    order: 7,
  },
};

export function listOpsScriptFiles(projectRoot: string): OpsScriptEntry[] {
  const results: OpsScriptEntry[] = [];
  const agentPath = path.resolve(projectRoot, 'AGENT.md');
  if (fs.existsSync(agentPath) && fs.statSync(agentPath).isFile()) {
    const meta = SCRIPT_METADATA['AGENT.md'];
    results.push({
      relativePath: 'AGENT.md',
      category: meta.category,
      description: meta.description,
      sizeBytes: fs.statSync(agentPath).size,
    });
  }

  const sslGuidePath = path.resolve(projectRoot, 'docs', 'SSL_PROXY_GUIDE.md');
  if (fs.existsSync(sslGuidePath) && fs.statSync(sslGuidePath).isFile()) {
    const meta = SCRIPT_METADATA['docs/SSL_PROXY_GUIDE.md'];
    results.push({
      relativePath: 'docs/SSL_PROXY_GUIDE.md',
      category: meta.category,
      description: meta.description,
      sizeBytes: fs.statSync(sslGuidePath).size,
    });
  }

  const scriptsDir = path.resolve(projectRoot, 'scripts', 'freebsd');
  if (fs.existsSync(scriptsDir)) {
    for (const entry of fs.readdirSync(scriptsDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.sh')) continue;
      const rel = `scripts/freebsd/${entry.name}`;
      const full = path.join(scriptsDir, entry.name);
      const meta = SCRIPT_METADATA[rel] || {
        category: 'Operations' as const,
        description: 'FreeBSD host management script.',
        order: 99,
      };
      results.push({
        relativePath: rel,
        category: meta.category,
        description: meta.description,
        sizeBytes: fs.statSync(full).size,
      });
    }
  }

  return results.sort((a, b) => {
    const oa = SCRIPT_METADATA[a.relativePath]?.order ?? 99;
    const ob = SCRIPT_METADATA[b.relativePath]?.order ?? 99;
    return oa !== ob ? oa - ob : a.relativePath.localeCompare(b.relativePath);
  });
}

export function resolveOpsScriptPath(projectRoot: string, rawRelativePath: string): string {
  const cleaned = (rawRelativePath || '').trim().replace(/^\/+/, '');
  if (!cleaned || cleaned.includes('\0')) {
    throw new Error('Invalid script path');
  }
  const normalizedRoot = path.resolve(projectRoot);
  if (cleaned === 'AGENT.md') {
    const agentPath = path.resolve(normalizedRoot, 'AGENT.md');
    if (!fs.existsSync(agentPath) || !fs.statSync(agentPath).isFile()) {
      throw new Error('AGENT.md not found');
    }
    return agentPath;
  }

  if (cleaned === 'docs/SSL_PROXY_GUIDE.md') {
    const guidePath = path.resolve(normalizedRoot, 'docs', 'SSL_PROXY_GUIDE.md');
    if (!fs.existsSync(guidePath) || !fs.statSync(guidePath).isFile()) {
      throw new Error('docs/SSL_PROXY_GUIDE.md not found');
    }
    const realDocs = fs.realpathSync(path.resolve(normalizedRoot, 'docs'));
    const realGuide = fs.realpathSync(guidePath);
    if (!realGuide.startsWith(realDocs + path.sep)) {
      throw new Error('Access denied: symlink escape blocked');
    }
    return realGuide;
  }

  const scriptsBase = path.resolve(normalizedRoot, 'scripts', 'freebsd');
  const resolved = path.resolve(normalizedRoot, cleaned);
  if (!resolved.startsWith(scriptsBase + path.sep) || !resolved.endsWith('.sh')) {
    throw new Error('Access denied: path outside scripts/freebsd');
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    throw new Error('Script file not found');
  }
  const realBase = fs.realpathSync(scriptsBase);
  const realTarget = fs.realpathSync(resolved);
  if (!realTarget.startsWith(realBase + path.sep)) {
    throw new Error('Access denied: symlink escape blocked');
  }
  return realTarget;
}

export function readOpsScriptFile(
  projectRoot: string,
  rawRelativePath: string
): { relativePath: string; content: string } {
  const fullPath = resolveOpsScriptPath(projectRoot, rawRelativePath);
  const rel = path.relative(path.resolve(projectRoot), fullPath).replace(/\\/g, '/');
  return {
    relativePath: rel,
    content: fs.readFileSync(fullPath, 'utf-8'),
  };
}

export function buildOpsScriptsBundle(projectRoot: string): string {
  const files = listOpsScriptFiles(projectRoot);
  const lines: string[] = [
    '#!/bin/sh',
    '# DaemonDeck FreeBSD Server Management Scripts & AGENT.md Extractor',
    '# Usage on FreeBSD host:',
    '#   sh daemondeck-freebsd-ops-scripts.sh',
    '#   sh scripts/freebsd/install.sh --dry-run',
    'set -eu',
    'mkdir -p scripts/freebsd docs',
    '',
  ];

  for (const f of files) {
    const { content } = readOpsScriptFile(projectRoot, f.relativePath);
    const marker = 'EOF_DAEMONDECK_OPS_' + f.relativePath.replace(/[^a-zA-Z0-9]/g, '_').toUpperCase();
    lines.push(`cat <<'${marker}' > "${f.relativePath}"`);
    lines.push(content.replace(/\n$/, ''));
    lines.push(marker);
    if (f.relativePath.endsWith('.sh')) {
      lines.push(`chmod 755 "${f.relativePath}"`);
    }
    lines.push('');
  }

  lines.push('echo "Extracted FreeBSD server management scripts to ./scripts/freebsd/ and ./AGENT.md"');
  lines.push('echo "Next: sh scripts/freebsd/install.sh --help"');
  return lines.join('\n') + '\n';
}

export function loadAgentHandbook(projectRoot: string): string {
  try {
    const p = path.resolve(projectRoot, 'AGENT.md');
    if (fs.existsSync(p)) {
      return fs.readFileSync(p, 'utf-8').trim();
    }
  } catch {
    // Fallback if AGENT.md is unavailable
  }
  return '';
}
