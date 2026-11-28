import type { JailRecord, PfRule, VnetBridge, ZfsDataset } from '../types/freebsd';

export interface TerminalContext {
  targetJail: JailRecord | null;
  jails: JailRecord[];
  bridges: VnetBridge[];
  datasets: ZfsDataset[];
  pfRules: PfRule[];
}

export function executeBsdCommand(rawInput: string, ctx: TerminalContext): {
  output: string;
  clear?: boolean;
} {
  const cmd = rawInput.trim();
  if (!cmd) return { output: '' };

  if (cmd === 'clear' || cmd === 'cls') {
    return { output: '', clear: true };
  }

  if (cmd === 'help' || cmd === '?') {
    return {
      output: [
        'Available FreeBSD console commands:',
        '  jls                    List active VNET Jails & IPs',
        '  uname -a               Display FreeBSD kernel version',
        '  ifconfig               Show VNET epair / bridge interfaces',
        '  zfs list               List ZFS datasets, quotas, compression',
        '  service -e             List enabled rc.d daemons inside context',
        '  pfctl -sr              Show active PF firewall & isolation rules',
        '  rctl -u                Inspect CPU & memory rctl resource limits',
        '  cat /etc/jail.conf     Print generated jail.conf spec',
        '  cat /etc/fstab         Print nullfs ZFS storage mounts',
        '  ps aux                 Show running supervised processes',
        '  clear                  Clear terminal buffer',
      ].join('\n'),
    };
  }

  if (cmd.startsWith('uname')) {
    return {
      output:
        'FreeBSD bsd-prod-node01.datacenter.internal 14.1-RELEASE-p2 FreeBSD 14.1-RELEASE-p2 GENERIC amd64',
    };
  }

  if (cmd === 'jls' || cmd === 'bastille list') {
    const header = 'JID   STATE    IP Address      Hostname                                Path';
    const rows = ctx.jails.map(
      (j) =>
        `${String(j.jid).padEnd(5)} ${j.state.padEnd(8)} ${(j.vnet[0]?.ip || '-').padEnd(15)} ${j.hostname.padEnd(39)} /${j.zfsDataset}/root`
    );
    return { output: [header, ...rows].join('\n') };
  }

  if (cmd.startsWith('ifconfig')) {
    if (ctx.targetJail) {
      const blocks = ctx.targetJail.vnet.map(
        (n) =>
          `${n.epairJail}: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n` +
          `        options=8<VLAN_MTU>\n` +
          `        inet ${n.ip} netmask 0xffffff00 broadcast ${n.subnet.replace('0/24', '255')}\n` +
          `        groups: epair vnet (${n.networkName} via ${n.bridge}${n.internalOnly ? ' INTERNAL-ONLY' : ''})\n` +
          `        status: active`
      );
      return { output: blocks.join('\n\n') };
    }
    const blocks = ctx.bridges.map(
      (b) =>
        `${b.bridgeIface}: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu ${b.mtu}\n` +
        `        description: Docker-compat VNET "${b.name}" (${b.internalOnly ? 'internal' : 'nat-egress'})\n` +
        `        inet ${b.gateway} netmask 0xffffff00 (${b.subnet})`
    );
    return { output: blocks.join('\n\n') };
  }

  if (cmd.startsWith('zfs list')) {
    const header = 'NAME                                 USED    QUOTA   COMP   RECSIZE  MOUNTPOINT';
    const list = ctx.targetJail
      ? ctx.datasets.filter(
          (d) => d.ownerJail === ctx.targetJail?.name || d.name.includes(ctx.targetJail?.name || '')
        )
      : ctx.datasets;
    const rows = (list.length > 0 ? list : ctx.datasets).map(
      (d) =>
        `${d.name.padEnd(36)} ${(d.usedGb.toFixed(2) + 'G').padEnd(7)} ${(d.quotaGb + 'G').padEnd(7)} ${d.compression.padEnd(6)} ${d.recordsize.padEnd(8)} ${d.mountpoint}`
    );
    return { output: [header, ...rows].join('\n') };
  }

  if (cmd.startsWith('service')) {
    if (ctx.targetJail) {
      return {
        output: [
          `/etc/rc.d/syslogd`,
          `/usr/local/etc/rc.d/${ctx.targetJail.rcServiceName}  [daemon(8) supervised: ${ctx.targetJail.cmd}]`,
        ].join('\n'),
      };
    }
    return {
      output: [
        '/etc/rc.d/pf',
        '/etc/rc.d/jail',
        '/usr/local/etc/rc.d/bastille',
        '/usr/local/etc/rc.d/nginx',
        '/usr/local/etc/rc.d/caddy',
        '/usr/local/etc/rc.d/apache24',
        '/usr/local/etc/rc.d/postgresql',
        '/usr/local/etc/rc.d/mysql-server',
        '/usr/local/etc/rc.d/postfix',
        '/usr/local/etc/rc.d/dovecot',
        '/usr/local/etc/rc.d/proftpd',
      ].join('\n'),
    };
  }

  if (cmd.startsWith('pfctl')) {
    const active = ctx.pfRules.filter((r) => r.enabled);
    return {
      output: active
        .map(
          (r) =>
            `@${r.order} ${r.action} ${r.direction !== r.action && r.direction !== 'rdr' && r.direction !== 'nat' ? r.direction + ' ' : ''}on ${r.iface} proto ${r.proto} from ${r.src} to ${r.dst} port ${r.port} # ${r.comment}`
        )
        .join('\n'),
    };
  }

  if (cmd.startsWith('rctl')) {
    const list = ctx.targetJail ? [ctx.targetJail] : ctx.jails;
    return {
      output: list
        .map(
          (j) =>
            `jail:${j.name}:pcpu:deny=${j.cpuLimitPct} (current ${j.cpuPct.toFixed(1)}%)\n` +
            `jail:${j.name}:memoryuse:deny=${j.memLimitMb}M (current ${j.memUsedMb}M)`
        )
        .join('\n'),
    };
  }

  if (cmd.includes('/etc/jail.conf')) {
    if (ctx.targetJail) return { output: ctx.targetJail.jailConf };
    return { output: ctx.jails.map((j) => j.jailConf).join('\n\n') };
  }

  if (cmd.includes('/etc/fstab')) {
    if (ctx.targetJail) return { output: ctx.targetJail.fstabConf };
    return { output: ctx.jails.map((j) => j.fstabConf).join('\n\n') };
  }

  if (cmd.startsWith('ps')) {
    if (ctx.targetJail) {
      return {
        output: [
          'USER       PID  %CPU %MEM  STAT COMMAND',
          `root      1001   0.0  0.1  Is   /usr/sbin/daemon -f -r -P /var/run/${ctx.targetJail.rcServiceName}.pid`,
          `${ctx.targetJail.user.padEnd(10)}1002  ${ctx.targetJail.cpuPct.toFixed(1).padStart(4)}  ${((ctx.targetJail.memUsedMb / Math.max(1, ctx.targetJail.memLimitMb)) * 100).toFixed(1).padStart(4)}  S    ${ctx.targetJail.cmd}`,
        ].join('\n'),
      };
    }
    return {
      output: [
        'USER       PID  %CPU %MEM  STAT COMMAND',
        'root         1   0.0  0.0  ILs  /sbin/init',
        'root       812   0.4  0.8  Ss   /usr/local/sbin/nginx',
        'postgres  1402   2.1  9.4  Ss   /usr/local/bin/postgres -D /var/db/postgres/data16',
        'root      2901   0.2  0.3  Ss   /usr/local/bin/bastille daemon',
      ].join('\n'),
    };
  }

  return {
    output: `sh: ${cmd.split(' ')[0]}: command not found (type 'help' for supported FreeBSD inspection commands)`,
  };
}
