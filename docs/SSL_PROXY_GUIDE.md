# DaemonDeck FreeBSD Let's Encrypt SSL & Reverse Proxy Engine Guide

This guide explains how DaemonDeck issues, deploys, and auto-renews **Let's Encrypt / ACME TLS certificates** — both when your FreeBSD host is **directly exposed to the public internet** and when it sits **behind a cloud proxy, CDN, or tunnel** (Cloudflare Orange Cloud, Cloudflare Tunnel, AWS CloudFront, Fastly, or an upstream NAT/load balancer) — across **every supported reverse proxy engine**, plus step-by-step instructions for **adding a new proxy engine** to DaemonDeck.

---

## 1. Direct vs. Behind-the-Cloud Let's Encrypt Issuance

Like Nginx Proxy Manager (NPM), DaemonDeck supports both direct domain validation and DNS-based validation — but generates native FreeBSD configs and reload hooks for **all 7 engines** (`nginx`, `caddy`, `apache24`, `haproxy`, `traefik`, `varnish7 + hitch`, and `h2o`).

| Mode | ACME Challenge | Ports Needed | Wildcards (`*.example.com`) | When to Use |
| :--- | :--- | :--- | :--- | :--- |
| **Direct Public** | `HTTP-01` (webroot) | TCP `80` open | No | Host has a public IPv4/IPv6 with DNS A/AAAA pointing directly to FreeBSD. |
| **Direct Public** | `TLS-ALPN-01` | TCP `443` open | No | Port 80 is blocked by ISP, but TCP 443 reaches the FreeBSD proxy directly. |
| **Behind Cloud / CDN** | `DNS-01` (API token) | None (`80`/`443` can stay private) | **Yes** (`*.domain.tld`) | Host sits behind Cloudflare Proxy (Orange Cloud), Cloudflare Tunnel, Tailscale, NAT, or private split-horizon DNS. |

### FreeBSD Prerequisites

Install `acme.sh` (POSIX `/bin/sh`, zero Python dependency bloat, supports 150+ DNS providers) or `py-certbot`:

```sh
# Recommended: acme.sh (lightweight POSIX sh + built-in cron + DNS-01 hooks)
pkg install -y security/acme.sh curl ca_root_nss

# Ensure certificate storage directory exists with strict permissions
mkdir -p /usr/local/etc/ssl/acme /usr/local/www/acme-challenge
chmod 750 /usr/local/etc/ssl/acme
```

### Secret Management (Never Store DNS Tokens in Browser or `state.json`)

DaemonDeck **never** accepts raw Cloudflare, Route53, or DNS provider API tokens in the browser UI or writes them to `data/state.json`. Instead, configure the API token once on the FreeBSD host environment (e.g. `/usr/local/etc/daemondeck.env` with `chmod 600`) and reference only the **environment variable name** in Settings:

| DNS Provider | `acme.sh` Flag | Server Env Var(s) |
| :--- | :--- | :--- |
| **Cloudflare** | `--dns dns_cf` | `CF_API_TOKEN` (Zone:DNS:Edit scoped token) |
| **AWS Route53** | `--dns dns_aws` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` |
| **DigitalOcean** | `--dns dns_dgon` | `DO_API_KEY` |
| **Hetzner DNS** | `--dns dns_hetzner` | `HETZNER_DNS_TOKEN` |
| **Gandi LiveDNS** | `--dns dns_gandi_livedns` | `GANDI_LIVEDNS_KEY` |
| **Porkbun** | `--dns dns_porkbun` | `PORKBUN_API_KEY`, `PORKBUN_SECRET_API_KEY` |
| **DuckDNS** | `--dns dns_duckdns` | `DUCKDNS_TOKEN` |
| **Custom acme.sh hook** | `--dns dns_myapi` | User-specified `UPPER_SNAKE_CASE` env var |

> **Tip:** Always test new DNS-01 credentials with **Let's Encrypt Staging** (`--staging`) first to avoid hitting Let's Encrypt's 5-failed-validations/hour rate limit.

---

## 2. Behind-the-Cloud Real IP & Origin TLS Modes

When running behind Cloudflare, Fastly, or a cloud L4/L7 load balancer:

1. **Cloudflare SSL/TLS Mode:** Set Cloudflare to **Full (Strict)** so traffic between Cloudflare and FreeBSD is encrypted and validated against your Let's Encrypt DNS-01 origin certificate.
2. **Real Client IP Restoration:** Enable **Behind Cloud Mode** in *Host Settings → SSL & Let's Encrypt* to automatically inject trusted CDN CIDRs and real-IP headers (`CF-Connecting-IP`, `X-Forwarded-For`, or `X-Real-IP`) into your chosen proxy engine's config.
3. **PROXY Protocol v2:** If an upstream TCP load balancer (HAProxy/NLB/Cloudflare Spectrum) forwards raw TCP to your FreeBSD host, enable **PROXY Protocol v2** so Nginx (`proxy_protocol`), HAProxy (`accept-proxy`), Caddy, Traefik, or Hitch preserves the true client IP before TLS handshakes.

---

## 3. Built-In FreeBSD Engine Matrix (All 7 Engines)

DaemonDeck materializes `/usr/local/etc/daemondeck/acme-ssl.sh` and `/usr/local/etc/daemondeck/ssl-<engine>.conf` automatically on every SSL change.

| Engine | FreeBSD `pkg` | Cert Format | Behind-Cloud Real IP | Zero-Downtime Reload Hook |
| :--- | :--- | :--- | :--- | :--- |
| **Nginx** | `www/nginx` | `fullchain.pem` + `privkey.pem` | `ngx_http_realip_module` (`set_real_ip_from`, `real_ip_header`) | `service nginx reload` |
| **Caddy** | `www/caddy` | Native ACME / `tls fullchain privkey` or `dns <provider> {env.VAR}` | `servers { trusted_proxies static ... }` | `service caddy reload` |
| **Apache 2.4** | `www/apache24` | `SSLCertificateFile` + `SSLCertificateKeyFile` | `mod_remoteip` (`RemoteIPHeader`, `RemoteIPTrustedProxy`) | `service apache24 graceful` |
| **HAProxy** | `net/haproxy` | **Combined PEM** (`cat fullchain.pem privkey.pem > combined.pem`) | `option forwardfor` / `accept-proxy` | `service haproxy reload` |
| **Traefik** | `net/traefik` | Dynamic `tls.certificates` + native `dnsChallenge` | `forwardedHeaders.trustedIPs` / `proxyProtocol` | `service traefik reload` |
| **Varnish 7 + Hitch** | `www/varnish7` + `security/hitch` | **Combined PEM** in Hitch (`pem-file`), PROXY v2 to Varnish `:6086` | `write-proxy-v2 = on` -> Varnish `PROXY` listener | `service hitch reload` |
| **H2O** | `www/h2o` | YAML `listen.ssl` (`certificate-file`, `key-file`) | `proxy.preserve-host: ON` + `header.set` | `service h2o reload` |

> **Note on Varnish 7:** Varnish Cache intentionally does not terminate TLS in-process. On FreeBSD, the standard production architecture pairs `www/varnish7` with `security/hitch` (the official Varnish Software TLS proxy) on port `443`, forwarding decrypted HTTP/2 + client IP via PROXY protocol v2 to `varnishd -a 127.0.0.1:6086,PROXY`.

---

## 4. Step-by-Step: Adding a New Reverse Proxy Engine to DaemonDeck

Want to add another FreeBSD-native reverse proxy or web server — such as **OpenResty** (`www/openresty`), **Angie** (`www/angie`), **Envoy** (`net/envoy`), or **Lighttpd** (`www/lighttpd`)? Follow these 6 steps:

### Step 1: Verify the FreeBSD Port & `rc.d` Service
Confirm the package exists in FreeBSD Ports and check its `rc.d` script name and config directory:

```sh
pkg search openresty
pkg info -l openresty | grep -E 'rc\.d|etc/'
# Example: portOrigin = "www/openresty", pkgName = "openresty", rcService = "openresty"
```

### Step 2: Register the Engine Key in `src/types/freebsd.ts`
Add your engine identifier to the `ReverseProxyEngine` union type:

```ts
export type ReverseProxyEngine =
  | 'nginx'
  | 'caddy'
  | 'apache24'
  | 'haproxy'
  | 'traefik'
  | 'varnish7'
  | 'h2o'
  | 'openresty'; // <-- new engine
```

### Step 3: Add the Catalog Entry in `src/server/settingsEngine.ts`
Add your service record to `createDefaultBsdServices()` with `isProxyEngine: true` and `proxyKey: 'openresty'`:

```ts
{
  id: 'svc-openresty',
  name: 'OpenResty (Nginx + LuaJIT)',
  category: 'reverse-proxy',
  pkgName: 'openresty',
  portOrigin: 'www/openresty',
  rcService: 'openresty',
  defaultPort: 443,
  installed: false,
  isProxyEngine: true,
  proxyKey: 'openresty',
  summary: 'Nginx core extended with LuaJIT for programmable edge routing and WAF logic.',
},
```

Also add `'openresty'` to `VALID_PROXY_ENGINES` in `src/server/settingsEngine.ts` (and `src/server/store.ts` if validated there).

### Step 4: Add the ACME Deploy & Reload Hook in `src/server/settingsEngine.ts`
Update `getEngineDeployHook(engine, slug)` in `src/server/settingsEngine.ts`:

- If the engine reads separate `fullchain.pem` and `privkey.pem` files (Nginx, OpenResty, Angie, Apache, Caddy, Traefik, H2O):
  ```ts
  case 'openresty':
    return 'service openresty configtest && service openresty reload';
  ```
- If the engine requires a **combined PEM** bundle (HAProxy, Hitch/Varnish, Lighttpd `ssl.pemfile`):
  ```ts
  case 'lighttpd':
    return `cat /usr/local/etc/ssl/acme/${slug}/fullchain.pem /usr/local/etc/ssl/acme/${slug}/privkey.pem > /usr/local/etc/ssl/acme/${slug}/combined.pem && chmod 600 /usr/local/etc/ssl/acme/${slug}/combined.pem && service lighttpd reload`;
  ```

### Step 5: Add the Engine TLS Config Generator in `src/server/settingsEngine.ts`
Add a `case 'openresty':` branch inside `generateEngineSslConfig(engine, ssl)` that outputs:
1. HTTP-01 `/.well-known/acme-challenge/` pass-through (when direct HTTP-01 certs exist).
2. HTTPS `:443` listener with TLS 1.2/1.3, HTTP/2, HSTS (when enabled), and certificate paths under `/usr/local/etc/ssl/acme/<slug>/`.
3. Behind-the-cloud real-IP directives (`set_real_ip_from` / `trusted_proxies` / `accept-proxy`) when `ssl.behindCloudDefault` or any certificate has `behindCloud: true`.

DaemonDeck's `store.ts` (`materializeAllArtifacts()`) will automatically write `usr/local/etc/daemondeck/ssl-openresty.conf` whenever that engine is active, and the **SSL & Let's Encrypt** UI preview tabs will pick it up automatically.

### Step 6: Add Unit Tests & Verify
Add test assertions in `src/server/settingsEngine.test.ts` verifying:
- `generateEngineSslConfig('openresty', ssl)` includes certificate paths, behind-cloud real-IP rules, and rejects malformed domains.
- `generateAcmeIssueScript(ssl, 'openresty')` passes `sh -n` syntax validation and invokes the right `service openresty reload` hook.

Run the test suite:
```sh
npx --yes tsx --test src/server/settingsEngine.test.ts src/server/opsScripts.test.ts
```

---

## 5. Automated Renewal Cron on FreeBSD

`acme.sh` installs a daily cron check, or you can run DaemonDeck's materialized script via `/etc/crontab` or `periodic(8)`:

```cron
# Renew any certificate within renewBeforeDays and reload the active FreeBSD proxy
17 3 * * * root /bin/sh /usr/local/etc/daemondeck/acme-ssl.sh renew >> /var/log/daemondeck/acme-renew.log 2>&1
```

If an alert rule is configured under **Host Settings → Email & Telegram**, SSL expiry warnings and renewal failures are dispatched to the Admin Email and Telegram Ops Channel automatically.
