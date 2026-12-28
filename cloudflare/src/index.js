import { adminKeyBytes, buildInfo, capabilities, failure, relayKeyBytes, splitSession } from './protocol.js';
import { adminRoute, relayAuthorized, sampleUsage } from './admin.js';
import { homeResponse } from './home.js';
import { readiness } from './readiness.js';
export { RelayRoom } from './room.js';
export { Directory } from './directory.js';

const encode = value => new TextEncoder().encode(value);
const digest = bytes => crypto.subtle.digest('SHA-256', bytes);
const directory = new Map([
  ['/v1/self-hosted/signal', 'GET'],
  ['/v1/self-hosted/announce', 'POST'],
  ['/v1/self-hosted/punch', 'POST'],
]);
const readyPath = '/v1/diag/ready';
const privateGets = new Set([readyPath, '/v1/rendezvous/whoami', '/v1/peers', '/v1/self-hosted/peers']);

async function authorized(request, url, key, env) {
  const auth = request.headers.get('authorization') || '';
  const token = url.searchParams.get('token')?.trim() ||
    (/^[Bb]earer /.test(auth) ? auth.slice(7) : request.headers.get('x-kuku-relay-key'))?.trim();
  if (!token || token.length > 256) return false;
  const [a, b] = await Promise.all([digest(key), digest(encode(token))]);
  return relayAuthorized(env, token, b, crypto.subtle.timingSafeEqual(a, b), request, url);
}

async function route(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
    return failure(403, 'HTTPS required');
  }
  const key = relayKeyBytes(env.KUKU_RELAY_KEY);
  const managed = !!adminKeyBytes(env);
  // 管理密钥缺失不能自动恢复共享访问，二次验证缺失不能退回单因素管理。
  if (((env.KUKU_REQUIRE_ADMIN === '1' || env.KUKU_REQUIRE_TOTP === '1') && !managed) ||
      (env.KUKU_REQUIRE_TOTP === '1' && !env.KUKU_ADMIN_TOTP_SECRET)) {
    return failure(503, 'required management secret unavailable');
  }
  if (managed) sampleUsage(env, ctx);
  if (path === '/admin' || path.startsWith('/admin/')) {
    return adminRoute(request, url, env, ctx);
  }
  if (request.method === 'OPTIONS') return new Response(null, { status: 204 });
  if (path === '/' && request.method === 'GET') return homeResponse(Boolean(key), managed);
  if (!key) return failure(503, 'relay key not configured');
  if (env.KUKU_ADMIN_KEY !== undefined && !managed) return failure(503, 'invalid admin configuration');
  if (request.method === 'GET') {
    if (path === '/healthz' || path === '/v1/healthz') {
      return Response.json({
        ok: true, runtime: 'kuku-relay', mode: 'self_hosted', platform: 'cloudflare',
        ...buildInfo(env),
        protocol_version: 2, auth_required: true, tls_enabled: true, udp_fast_enabled: false,
        draining: false, auto_update_enabled: false, capabilities,
      });
    }
    if (path === '/v1/relay/capabilities') return Response.json(capabilities);
    if (path === '/v1/diag/ping') {
      return Response.json({ ok: true, runtime: 'kuku-relay', ts: Number(url.searchParams.get('ts')),
        server_ms: Date.now(), protocol_version: 2 });
    }
  }

  const relay = /^\/v1\/relay\/([^/]+)$/.exec(path);
  const http = /^\/v1\/relay-http\/([^/]+)\/(up|down|poll|close)$/.exec(path);
  if (!http && !relay && !directory.has(path) && !privateGets.has(path)) return failure(404, 'not found');
  const method = http && ['up', 'close'].includes(http[2]) ? 'POST' : directory.get(path) || 'GET';
  if (request.method !== method) return failure(405, 'method not allowed');
  const ip = request.headers.get('CF-Connecting-IP') || '';
  const valid = await authorized(request, url, key, env);
  // 每批上行与轮询仍需认证，但不是一次新的 WS 握手。
  // 已认证的只读探针单独计数，不与正常会话竞争握手额度。
  const bucket = valid && path === readyPath ? 'ready' : (valid ? 'open:' : 'fail:') + (ip || 'unknown');
  if ((!http || !valid) && !(await env.ADMISSION.limit({ key: bucket })).success) {
    return failure(429, 'too many requests');
  }
  if (!valid) return failure(401, 'missing or invalid access key');

  if (path === readyPath) return readiness(env);
  if (path === '/v1/rendezvous/whoami') {
    return Response.json({ observed_ip: ip, observed_addr: ip, protocol_version: 2,
      server_pubkey_hex: null, node_pubkey_hex: null });
  }
  if (privateGets.has(path)) {
    return Response.json({ observed_ip: ip, discovery_disabled: true, peers: [], capabilities });
  }

  // 只向 DO 转交路由参数；不传播原始 URL、密钥或客户端伪造的内部头。
  const headers = new Headers({ 'x-observed-ip': ip });
  if (valid.id) {
    headers.set('x-device-id', valid.id);
    headers.set('x-device-rev', String(valid.rev));
  }
  if (!http && request.method === 'GET') {
    if (request.headers.get('upgrade')?.toLowerCase() !== 'websocket') {
      return failure(426, 'WebSocket upgrade required');
    }
    headers.set('Upgrade', 'websocket');
  }
  if (relay || http) {
    let sid;
    try { sid = decodeURIComponent((relay || http)[1]).trim(); }
    catch { return failure(400, 'invalid session_id'); }
    const role = url.searchParams.get('role')?.trim();
    if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(sid)) return failure(400, 'invalid session_id');
    if (!['host', 'controller'].includes(role)) return failure(400, 'invalid role');
    const { base, lane } = splitSession(sid);
    headers.set('x-role', role);
    headers.set('x-lane', lane);
    const dest = new URL('https://room.internal/' + (http?.[2] || ''));
    if (http) {
      for (const name of ['ack', 'seq', 'wait_ms', 'claim', 'rewind']) {
        const value = url.searchParams.get(name);
        if (value === null) continue;
        const max = name === 'claim' || name === 'rewind' ? 255n : 0xffffffffffffffffn;
        if (!/^\d{1,20}$/.test(value) || BigInt(value) > max) return failure(400, 'invalid ' + name);
        dest.searchParams.set(name, value);
      }
    }
    return env.ROOMS.getByName(base).fetch(dest.href, {
      method, headers, body: request.body, signal: request.signal,
    });
  }
  return env.DIRECTORY.getByName('private').fetch('https://directory.internal' + path, {
    method: request.method, headers, body: request.body,
  });
}

export default {
  async fetch(request, env, ctx) {
    let response;
    try { response = await route(request, env, ctx); }
    catch { response = failure(503, 'relay temporarily unavailable'); }
    if (response.status === 101) return response;
    const result = new Response(response.body, response);
    const path = new URL(request.url).pathname;
    if (path === '/admin' || path.startsWith('/admin/')) {
      result.headers.set('Cache-Control', 'no-store');
      result.headers.set('X-Content-Type-Options', 'nosniff');
      result.headers.set('Referrer-Policy', 'no-referrer');
      return result;
    }
    if (response.ok && path === '/v1/self-hosted/punch') {
      result.headers.set('X-Kuku-Relay-Caps', JSON.stringify(capabilities));
    }
    if (!result.headers.has('Cache-Control')) result.headers.set('Cache-Control', 'no-store');
    result.headers.set('Access-Control-Expose-Headers', 'x-kuku-relay-caps, content-length');
    result.headers.set('Access-Control-Allow-Origin', '*');
    result.headers.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    result.headers.set('Access-Control-Allow-Headers', 'authorization, content-type, x-kuku-relay-key, cache-control');
    return result;
  },
};
