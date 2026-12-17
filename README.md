# Clubflare

**English** · [فارسی](README.fa.md)

A small headless core with no third-party dependencies (Go standard library only):

```
app → local SOCKS5 → WebSocket (VLESS) → a Worker in your own Cloudflare account → internet
```

You create the Worker yourself in a free Cloudflare account; there is no shared server. The same core is the fifth core of the [8vpn](https://github.com/clubapp8) Android app.

## 1. Quick start

### a) Create the Worker (once per user)
1. Sign up for a free Cloudflare account and open **Workers & Pages** once so the `workers.dev` subdomain exists. (If it does not, the deploy registers it.)
2. Under **My Profile → API Tokens** create a token with only **Workers Scripts: Edit**. (The *Edit Cloudflare Workers* template also works but grants more.) Copy your **Account ID** from the dashboard, or leave `account_id` out: if the token can use exactly one account (it needs **Account Settings: Read** for this), the core finds it with `GET /accounts`.
3. Start the core with the API on and deploy:

```sh
CLUBFLARE_API_TOKEN=some-random-secret ./clubflare -config clubflare.json &

curl -X POST http://127.0.0.1:1820/deploy \
  -H "Authorization: Bearer some-random-secret" \
  -d '{"profile":"home","account_id":"<ACCOUNT_ID>","api_token":"<CF_API_TOKEN>"}'
```

This creates a Worker named `cf-xxxxxxxx`, stores its address (`host`) and UUID in profile `home` and makes it active. The Cloudflare token is used for this request only and is never saved.

### b) Connect
After `READY socks5://127.0.0.1:1819` appears in the log, point any SOCKS5-capable app at it:

```sh
curl --socks5-hostname 127.0.0.1:1819 https://example.com
```

## 2. Running and flags

```sh
./clubflare -config clubflare.json -listen 127.0.0.1:1819 -api 127.0.0.1:1820
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-config` | `clubflare.json` | settings file (created if missing) |
| `-listen` | `127.0.0.1:1819` | SOCKS5 address |
| `-api` | `127.0.0.1:1820` | control API address |
| `-ech-listen` | empty (off) | ECH gateway (section 7); loopback only |

- The API starts only when the environment variable `CLUBFLARE_API_TOKEN` is set. It is separate from your Cloudflare token and only protects the local API.
- Only the SOCKS5 `CONNECT` command (TCP) is supported.
- Changes made through the API apply to **new** connections without a restart.

## 3. Profile settings

`clubflare.json` looks like `{"active":"home","profiles":{"home":{...}}}`. One profile:

```json
{
  "host": "cf-1a2b3c4d.sub.workers.dev",
  "uuid": "00000000-0000-0000-0000-000000000000",
  "clean_ips": ["104.16.1.1", "[2606:4700::1]:443"],
  "exits": {"de": "proxy.example.com"},
  "exit": "de",
  "fragment": true
}
```

| Field | Meaning |
| --- | --- |
| `host` | Worker address (`workers.dev` or your own domain). Also the `Host` header and the default SNI. |
| `uuid` | VLESS id the Worker knows. |
| `clean_ips` | Cloudflare entry IPs (IPv4, IPv6, `[IPv6]`, optional `:port`). Empty = DNS lookup of `host`. **Required on Android.** |
| `exits` / `exit` | name → ProxyIP; `exit` picks one. Only changes the exit for sites behind Cloudflare. |
| `fragment` | split the ClientHello to hide the SNI from simple DPI. |
| `frag_len` | `[min,max]` bytes per piece (1..1000). Default 40. |
| `frag_interval` | `[min,max]` ms between pieces (0..1000). Default 5. |
| `frag_mode` | `first` (default) or `sni` (also cut inside the server name; falls back to `first` if no SNI is found). |
| `sni` | SNI different from `host` (optional, host name only). |
| `alpn` | ALPN list (at most 4; default only `http/1.1`). |
| `keepalive` | seconds between pings on an idle tunnel (5..120; 0 = off). |
| `warm` | number of ready connections kept (0..2; 0 = off). |
| `plain` | no TLS; local testing only. |

Notes:
- Fragment fields only matter while `fragment` is on. Out-of-range values are clamped and reversed ranges are swapped. Absent fields = the old behavior (40-byte pieces, 5 ms apart, only the first write, the ClientHello).
- `sni`/`alpn`: the `Host` header always stays `host`, and the Worker's certificate is still verified against `host` (not `sni`). **Warning:** Cloudflare usually rejects, or routes elsewhere, a connection whose SNI and `Host` differ; set it only when you know why. If the server picks `h2` the connection is refused, because the WebSocket upgrade needs HTTP/1.1.
- If `workers.dev` is filtered where you are, put your own domain in `host`.

## 4. Control API

Header required: `Authorization: Bearer <CLUBFLARE_API_TOKEN>`.

| Request | Does |
| --- | --- |
| `GET /config` | all profiles and the active one |
| `PUT /profiles/{name}` | add or fully replace a profile |
| `DELETE /profiles/{name}` | remove the profile from the core (the Worker stays on Cloudflare) |
| `POST /active/{name}` | switch the active profile |
| `POST /accounts` | body `{"api_token"}`: the accounts the token can use (`[{"id","name"}]`), so `account_id` need not be typed; the token is not saved |
| `POST /deploy` | create or update the Worker (below) |

`POST /deploy` body:

| Field | Required | Meaning |
| --- | --- | --- |
| `profile` | yes | profile to save/update |
| `api_token` | yes | Cloudflare API token; not saved |
| `account_id` | no | 32-hex Cloudflare Account ID. Left out, the token's only account is used; if the token can use several, the error lists them (name and ID) and `account_id` becomes required. Also applies to update/delete |
| `script_name` | no | `cf-xxxxxxxx`; if given, **that Worker** is overwritten with the same UUID (update), otherwise a new Worker is created |
| `pips` | no | ProxyIP list for the Worker (up to 16; host or IP without a port) |
| `fb` | no | cover site URL (`http://` or `https://` only) |

`pips` and `fb` are written to a text binding named `ENV` and are **not** stored in the profile. An upload replaces all bindings, so **send them again on every update** or ENV is wiped (including anything you set by hand in the dashboard).

## 5. The Worker

`worker.js` (about 8 KB, with a `WORKER_VERSION` constant) handles WebSocket/VLESS only:

- **Early data** in the `Sec-WebSocket-Protocol` header (saves a round trip).
- **DNS:** a connection to **port 53 (DNS over TCP)** is turned into DoH (default `security.cloudflare-dns.com`, override with `DOH_URL`). Send DNS through SOCKS5 to `any-ip:53` over TCP. `GET /<uuid>?dns=...` and `POST /<uuid>` (`application/dns-message`) are a plain DoH endpoint. DNS over UDP is not supported.
- **ProxyIP:** order: `?proxyip=` on the request (from the profile's `exit`) → random pick from `pips` → `PROXY_IP` variable. If the direct connection returns no bytes, it retries once through the ProxyIP.
- **Cover site (`fb`):** non-WebSocket (and non-DoH) requests are proxied to that URL so the Worker looks like an ordinary site. The target is fixed by the Worker owner's ENV, so it is not an open proxy. Without `fb` the answer is 404.
- **Compatibility:** old Workers that only have `env.UUID` keep working. Update the Worker (the same `POST /deploy` with `script_name`) to get new features.
- Versions: 2 (stability, early data), 3 (DNS over DoH), 4 (ENV with `pips` and `fb`).

> The copy of this Worker inside 8vpn (`clubflare-worker.js`) must always stay identical.

## 6. Core features

- **Smart IP choice:** the last good IP is tried first; failed IPs go to the back for 2 minutes (and are still tried if everything fails); up to 3 of the first IPs race in parallel, 300 ms apart, and the winner cancels the rest. TCP connect 4 s, TLS + upgrade 8 s.
- **TLS:** standard Go `crypto/tls` (Go fingerprint), default ALPN `http/1.1`, default SNI `host`.
- **Keepalive (optional):** while the tunnel is idle a WebSocket ping is sent every few seconds so NATs and middle boxes do not drop it. Pings are control frames and **do not count as Worker requests**.
- **Warm connections (optional):** `warm` keeps ready connections (TCP + TLS + upgrade done) so the next SOCKS connection starts faster.
  - **Cost:** each warm connection is one Worker request (free plan: 100,000 a day). The pool refills only for 2 minutes after the last real connection, then stays empty and costs nothing. A warm connection is closed after 45 seconds.
  - A connection the server closed, or sent anything on, is not used; a fresh one is dialed instead.
  - Changing the profile, exit, fragment or TLS settings empties the pool. The UUID is not part of the key.
- In 8vpn (9.9+) `keepalive` and `warm` are in the Clubflare settings; `warm = 2` only by editing the JSON.

## 7. ECH gateway for Cloudflare's API

If `api.cloudflare.com` is blocked by **name** (SNI) where you are, the core can start a local HTTP gateway that connects **only** to `https://api.cloudflare.com/client/v4/...` and hides the name with ECH (Encrypted Client Hello):

```sh
./clubflare -ech-listen 127.0.0.1:1825
curl -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:1825/client/v4/user/tokens/verify
```

- Off by default. The address must be loopback (otherwise it refuses to start).
- Not a general proxy: fixed destination host, only `/client/v4/…` paths and GET/POST/PUT/PATCH/DELETE, the `Host` header must be loopback, body up to 2 MB.
- The ECH config and addresses come from DoH (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`) and are cached for 30 minutes; if the server rejects ECH and sends a fresh config, it retries once with it. If all those DoH servers are blocked too, the gateway does not work.
- Needs Go 1.23 or newer. The real ECH handshake tests run only on Go 1.24+.
- Helps only against SNI blocking; useless if Cloudflare's IPs are blocked altogether.

## 8. Using it in an app

Run the binary, wait for the `READY` line and send TUN traffic to the SOCKS5 port.
- Exclude your own app from the VPN to avoid a loop.
- **Android:** ship the binary as `libclubflare.so` in `jniLibs` and always fill `clean_ips` (Go's built-in DNS does not work on Android).
- 8vpn does all of this (deploy, update, delete, IP test and scan, usage, custom domain) with a graphical interface.

## 9. Limits

- TCP only (no UDP, no QUIC). Send DNS over TCP (port 53, Worker 3+) or DoH.
- iOS is not supported.
- The TLS fingerprint is Go's (uTLS is not added yet).
- Using a Worker as a proxy may violate Cloudflare's terms and the account may be suspended; that is your responsibility.
- Not tested against real Cloudflare or a real network during development; the automated tests use a fake Worker.

## 10. Build and test

```sh
./build.sh          # outputs in dist/ (linux, windows, darwin, android/arm64)
go vet ./...
go test -race ./...
```

Go 1.23 or newer is required.

## 11. License and credits

Clubflare is released under **AGPL-3.0** (see `LICENSE`, same license as 8vpn).
Several ideas (Worker versioning, DoH, the deploy flow, the IP scanner, …) were inspired by [BPB-VPN](https://github.com/bia-pain-bache/BPB-VPN) (GPL-3.0), but none of its code was copied; everything was written from scratch. See `NOTICE`.
Contribution rule: take ideas, do not copy code; if code from another project is ever needed, check its license and record it in `NOTICE`.
