import { connect } from 'cloudflare:sockets';

// Bump when the worker changes; the app compares it with the deployed copy.
const WORKER_VERSION = 4;

// Upstream DNS-over-HTTPS resolver (override with env.DOH_URL).
const DOH_URL = 'https://security.cloudflare-dns.com/dns-query';
const DNS_BUF_MAX = 1 << 17; // cap buffered DNS-over-TCP bytes per connection

export default {
  async fetch(req, env) {
    const cfg = settings(env);
    if ((req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
      // DoH endpoint at /<uuid> (GET ?dns=... or POST).
      const u = new URL(req.url);
      if (cfg.uuid && u.pathname.slice(1).toLowerCase() === String(cfg.uuid).toLowerCase() &&
          (req.method === 'GET' || req.method === 'POST')) {
        try {
          return await dohProxy(req, u, env);
        } catch {
          return new Response('Bad gateway', { status: 502 });
        }
      }
      // Cover site: pass everything else to cfg.fb so the worker looks like a normal site.
      if (cfg.fb) {
        try { return await cover(req, u, cfg.fb); } catch {}
      }
      return new Response('Not found', { status: 404 });
    }
    const [client, ws] = Object.values(new WebSocketPair());
    ws.accept();
    ws.binaryType = 'arraybuffer';
    // /?proxyip=host picks the fallback exit used for Cloudflare-hosted sites
    const proxyIP = new URL(req.url).searchParams.get('proxyip') || pick(cfg.pips) || env.PROXY_IP || '';
    // Early data: some clients carry the first bytes (base64url) in Sec-WebSocket-Protocol.
    const proto = req.headers.get('sec-websocket-protocol') || '';
    relay(ws, env, cfg.uuid, proxyIP, earlyData(proto));
    const headers = proto ? { 'Sec-WebSocket-Protocol': proto } : {};
    return new Response(null, { status: 101, webSocket: client, headers });
  },
};

// Optional env.ENV: JSON (or base64 JSON) {"v":1,"id":"<uuid>","pips":["host",...],"fb":"https://site"}.
// Missing or invalid ENV falls back to env.UUID, so older deployments keep working.
function settings(env) {
  let c = {};
  const raw = typeof env.ENV === 'string' ? env.ENV.trim() : '';
  if (raw) {
    try { c = JSON.parse(raw.startsWith('{') ? raw : new TextDecoder().decode(earlyData(raw))) || {}; } catch { c = {}; }
  }
  const pips = Array.isArray(c.pips) ? c.pips.filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim()) : [];
  let fb = '';
  if (typeof c.fb === 'string' && /^https?:\/\//i.test(c.fb.trim())) fb = c.fb.trim();
  return { uuid: (typeof c.id === 'string' && c.id) || env.UUID, pips, fb };
}

function pick(a) { return a.length ? a[Math.floor(Math.random() * a.length)] : ''; }

async function cover(req, u, fb) {
  const t = new URL(new URL(fb).origin + u.pathname + u.search); // origin + path: a path like //evil.com must not become a new host
  const h = new Headers(req.headers);
  h.delete('host');
  const init = { method: req.method, headers: h, redirect: 'manual' };
  if (req.method !== 'GET' && req.method !== 'HEAD') init.body = req.body;
  return fetch(t, init);
}

function dohUrl(env) { return env.DOH_URL || DOH_URL; }

// Forward one DNS wire-format query to the upstream DoH resolver.
async function doh(env, query) {
  const r = await fetch(dohUrl(env), {
    method: 'POST',
    headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' },
    body: query,
  });
  if (!r.ok) throw new Error('doh ' + r.status);
  return new Uint8Array(await r.arrayBuffer());
}

async function dohProxy(req, u, env) {
  let query;
  if (req.method === 'POST') query = new Uint8Array(await req.arrayBuffer());
  else {
    const d = u.searchParams.get('dns');
    if (!d) return new Response('Bad request', { status: 400 });
    query = earlyData(d);
  }
  if (!query || !query.length || query.length > 65535) return new Response('Bad request', { status: 400 });
  const ans = await doh(env, query);
  return new Response(ans, { headers: { 'content-type': 'application/dns-message', 'cache-control': 'no-store' } });
}

function earlyData(s) {
  if (!s) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

function relay(ws, env, uuid, proxyIP, early) {
  let writer, socket, dns, ver = 0, closed = false, chain = Promise.resolve();
  const close = () => {
    if (closed) return;
    closed = true;
    try { socket?.close(); } catch {}
    try { ws.close(1000); } catch {}
  };

  const feed = (data) => {
    if (typeof data === 'string') return;
    chain = chain.then(async () => {
      if (closed) return;
      const chunk = new Uint8Array(data);
      if (dns) return dns.push(chunk);
      if (writer) return writer.write(chunk);
      const { host, port, rest, version } = parse(chunk, uuid);
      ver = version;
      // DNS (TCP port 53): answer through DoH instead of dialing a resolver.
      if (port === 53) { dns = dnsRelay(rest); return; }
      await open(host, port, rest);
      pipe(host, port, rest);
    }).catch(close);
  };

  ws.addEventListener('close', close);
  ws.addEventListener('error', close);
  ws.addEventListener('message', ({ data }) => feed(data));
  if (early && early.length) feed(early);

  // DNS-over-TCP framing (2-byte length + message) <-> DoH. Answers keep query order.
  function dnsRelay(first) {
    let buf = new Uint8Array(0), sent = false, tail = Promise.resolve();
    const push = (chunk) => {
      buf = buf.length ? join(buf, chunk) : chunk;
      if (buf.length > DNS_BUF_MAX) throw new Error('dns buffer');
      while (buf.length >= 2) {
        const n = (buf[0] << 8) | buf[1];
        if (n === 0) throw new Error('dns frame');
        if (buf.length < 2 + n) break;
        const q = buf.slice(2, 2 + n);
        buf = buf.slice(2 + n);
        const p = doh(env, q); // run lookups in parallel, send in order
        p.catch(() => {});
        tail = tail.then(async () => {
          const a = await p;
          if (closed) return;
          const framed = join(new Uint8Array([a.length >> 8, a.length & 255]), a);
          ws.send(sent ? framed : join(new Uint8Array([ver, 0]), framed));
          sent = true;
        }).catch(close);
      }
    };
    if (first.length) push(first);
    return { push };
  }

  async function open(host, port, first) {
    socket = connect({ hostname: host, port });
    writer = socket.writable.getWriter();
    if (first.length) await writer.write(first);
  }

  async function pipe(host, port, first) {
    let got = false;
    try {
      for await (const chunk of socket.readable) {
        if (closed) return;
        // VLESS response header: request version + 0 bytes of addons
        ws.send(got ? chunk : join(new Uint8Array([ver, 0]), chunk));
        got = true;
      }
    } catch {}
    // Workers cannot dial Cloudflare's own IPs: retry once through proxyIP
    if (!got && proxyIP && !closed) {
      const p = proxyIP;
      proxyIP = '';
      chain = chain.then(async () => { await open(p, port, first); pipe(host, port, first); }).catch(close);
    } else close();
  }
}

function parse(b, uuid) {
  const id = [...b.slice(1, 17)].map((x) => x.toString(16).padStart(2, '0')).join('');
  if (b[0] !== 0 || id !== String(uuid).replaceAll('-', '').toLowerCase()) throw new Error('auth');
  const version = b[0];
  let i = 18 + b[17];
  if (b[i++] !== 1) throw new Error('tcp only');
  const port = (b[i] << 8) | b[i + 1];
  i += 2;
  const type = b[i++];
  let host;
  if (type === 1) host = b.slice(i, (i += 4)).join('.');
  else if (type === 2) { const n = b[i++]; host = new TextDecoder().decode(b.slice(i, (i += n))); }
  else if (type === 3) {
    const h = [];
    for (let k = 0; k < 8; k++, i += 2) h.push(((b[i] << 8) | b[i + 1]).toString(16));
    host = `[${h.join(':')}]`;
  } else throw new Error('address');
  return { host, port, rest: b.slice(i), version };
}

function join(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
