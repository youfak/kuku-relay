import { adminKeyBytes, buildInfo, failure } from './protocol.js';
import { consolePage } from './console.js';
import { readiness } from './readiness.js';
import { SAMPLE_RATE } from './control.js';

const readOnly = new Set(['status', 'ready']);
const writes = new Set(['login', 'logout', 'mode', 'issue', 'block', 'unblock', 'revoke', 'probe', 'limits', 'rotate']);
const control = env => env.DIRECTORY.getByName('/admin');
const forbidden = () => failure(401, 'unauthorized');
const invalid = () => failure(400, 'invalid request');

export function sampleUsage(env, ctx) {
  // 只统计 Worker 入口，不将 WS 消息当作 Worker 请求。
  if (Math.random() < 1 / SAMPLE_RATE) {
    ctx.waitUntil((async () => control(env).sampleRequest())().catch(() => {}));
  }
}

export async function relayAuthorized(env, token, digest, shared, request, url) {
  if (env.KUKU_ADMIN_KEY === undefined) return shared;
  if (shared) return control(env).manage('shared');
  if (!/^kr[db]_[a-f0-9]{64}$/.test(token)) return false;
  let proof;
  if (token.startsWith('krb_')) {
    const header = request.headers.get('x-kuku-device-proof') ?? '';
    if (url.protocol !== 'https:' || url.searchParams.has('token') || header.length !== 172 ||
        url.href.length > 4096) return false;
    proof = { method: request.method, host: url.host.toLowerCase(), path: url.pathname,
      query: url.search.slice(1), header };
  }
  // 使用入口已经算好的摘要。原始设备密钥不转交给 Durable Object。
  const hash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
  return control(env).manage('verify', { hash, proof });
}

async function readInput(request) {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type') ?? '') ||
      !request.body || Number(request.headers.get('content-length')) > 1024) return null;
  const buf = new Uint8Array(1024);
  let n = 0;
  try {
    for await (const chunk of request.body) {
      if (n + chunk.length > buf.length) return null;
      buf.set(chunk, n);
      n += chunk.length;
    }
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buf.subarray(0, n)));
    return value && !Array.isArray(value) && typeof value === 'object' ? value : null;
  } catch { return null; }
}

async function probe(request, stub) {
  const protocol = request.headers.get('sec-websocket-protocol') ?? '';
  const ticket = /^kuku\.probe\.([a-f0-9]{32})$/.exec(protocol)?.[1];
  if (request.method !== 'GET' || request.headers.get('upgrade')?.toLowerCase() !== 'websocket') {
    return failure(426, 'upgrade required');
  }
  if (!ticket || !(await stub.manage('consume', { ticket }))) return forbidden();
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  let count = 0;
  const timer = setTimeout(() => server.close(1000, 'timeout'), 20_000);
  const stop = () => clearTimeout(timer);
  server.addEventListener('error', stop);
  server.addEventListener('close', stop);
  server.addEventListener('message', e => {
    if (server.readyState !== WebSocket.OPEN) return;
    if (typeof e.data !== 'string' || !/^\d{1,16}$/.test(e.data) || ++count > 5) {
      stop();
      return server.close(1008, 'invalid probe');
    }
    server.send(e.data);
    if (count === 5) {
      stop();
      server.close(1000, 'done');
    }
  });
  return new Response(null, {
    status: 101, webSocket: client, headers: { 'Sec-WebSocket-Protocol': protocol },
  });
}

export async function adminRoute(request, url, env, ctx) {
  const key = adminKeyBytes(env);
  if (!key) return failure(404, 'not found');
  const origin = request.headers.get('origin');
  if (url.search || (origin && origin !== url.origin) ||
      request.headers.get('sec-fetch-site') === 'cross-site') return failure(403, 'forbidden');
  if (url.pathname === '/admin' || url.pathname === '/admin/') {
    return request.method === 'GET' ? consolePage(request, env.KUKU_ADMIN_TOTP_SECRET !== undefined) : failure(405, 'method not allowed');
  }
  const ip = request.headers.get('cf-connecting-ip') || 'local';
  if (!(await env.ADMISSION.limit({ key: 'admin:' + ip })).success) return failure(429, 'too many requests');
  const stub = control(env);
  if (url.pathname === '/admin/probe') return probe(request, stub);
  const action = /^\/admin\/api\/([a-z]+)$/.exec(url.pathname)?.[1];
  if (!readOnly.has(action) && !writes.has(action)) return failure(404, 'not found');
  if (request.method !== (readOnly.has(action) ? 'GET' : 'POST')) return failure(405, 'method not allowed');

  const auth = request.headers.get('authorization') ?? '';
  const value = /^Bearer ([!-~]{32,256})$/i.exec(auth)?.[1];
  const session = /^Session ([a-f0-9]{64})$/i.exec(auth)?.[1];
  const validKey = value && value.length === key.length &&
    crypto.subtle.timingSafeEqual(key, new TextEncoder().encode(value));
  if (action === 'login') {
    const fail = () => ctx.waitUntil(stub.manage('login_failed').catch(() => {}));
    if (!validKey) {
      fail();
      return forbidden();
    }
    const input = await readInput(request);
    if (!input) return invalid();
    const grant = await stub.manage('admin_session', { op: 'login', otp: input.otp });
    if (!grant?.ok) {
      fail();
      if (grant?.status === 429) return failure(429, 'too many requests');
      if (grant?.status === 503) return failure(503, 'invalid admin configuration');
      return forbidden();
    }
    await stub.manage('login');
    return Response.json(grant);
  }
  // 第二因子设置后，长期密钥只能用于登录；其余管理操作必须提供尚未过期的会话。
  if (!session && (!validKey || env.KUKU_ADMIN_TOTP_SECRET !== undefined)) return forbidden();
  const body = readOnly.has(action) ? null : await readInput(request);
  if (!readOnly.has(action) && !body) return invalid();
  if (session && !(await stub.manage('admin_session', {
    op: action === 'logout' ? 'logout' : 'check', session,
  }))?.ok) {
    return forbidden();
  }
  if (action === 'ready') {
    await stub.manage('ready');
    return readiness(env);
  }
  if (action === 'status') {
    const [state, online] = await Promise.all([
      stub.manage('status'), env.DIRECTORY.getByName('private').online(),
    ]);
    const budget = Number(env.KUKU_REQUEST_BUDGET);
    state.usage.budget = Number.isSafeInteger(budget) && budget > 0 ? budget : 100_000;
    return Response.json({ ...state, ...buildInfo(env), online });
  }
  const { label, id, deviceOnly, ttlSeconds, graceSeconds, maxConnections, rateKbps, publicKeyHex } = body;
  const result = await stub.manage(action, {
    label, id, deviceOnly, ttlSeconds, graceSeconds, maxConnections, rateKbps, publicKeyHex,
  });
  return result ? Response.json(result) : invalid();
}
