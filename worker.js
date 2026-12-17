import { connect } from 'cloudflare:sockets';

export default {
  async fetch(req, env) {
    if ((req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket')
      return new Response('Not found', { status: 404 });
    const [client, ws] = Object.values(new WebSocketPair());
    ws.accept();
    // /?proxyip=host picks the fallback exit used for Cloudflare-hosted sites
    const proxyIP = new URL(req.url).searchParams.get('proxyip') || env.PROXY_IP || '';
    relay(ws, env.UUID, proxyIP);
    return new Response(null, { status: 101, webSocket: client });
  },
};

function relay(ws, uuid, proxyIP) {
  let writer, socket, chain = Promise.resolve();
  const close = () => { try { socket?.close(); } catch {} try { ws.close(); } catch {} };

  ws.addEventListener('close', close);
  ws.addEventListener('message', ({ data }) => {
    chain = chain.then(async () => {
      const chunk = new Uint8Array(data);
      if (writer) return writer.write(chunk);
      const { host, port, rest } = parse(chunk, uuid);
      await open(host, port, rest);
      pipe(host, port, rest);
    }).catch(close);
  });

  async function open(host, port, first) {
    socket = connect({ hostname: host, port });
    writer = socket.writable.getWriter();
    if (first.length) await writer.write(first);
  }

  async function pipe(host, port, first) {
    let got = false;
    try {
      for await (const chunk of socket.readable) {
        ws.send(got ? chunk : join(new Uint8Array([0, 0]), chunk));
        got = true;
      }
    } catch {}
    // Workers cannot dial Cloudflare's own IPs: retry once through proxyIP
    if (!got && proxyIP) {
      const p = proxyIP;
      proxyIP = '';
      chain = chain.then(async () => { await open(p, port, first); pipe(host, port, first); }).catch(close);
    } else close();
  }
}

function parse(b, uuid) {
  const id = [...b.slice(1, 17)].map((x) => x.toString(16).padStart(2, '0')).join('');
  if (b[0] !== 0 || id !== String(uuid).replaceAll('-', '').toLowerCase()) throw new Error('auth');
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
  return { host, port, rest: b.slice(i) };
}

function join(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
