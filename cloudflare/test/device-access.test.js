import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import WebSocket from 'ws';
import { start, hibernate } from './fixture.js';
import { totpAt } from '../src/admin-session.js';
import { encodeFrame } from '../src/wire.js';

const origin = 'https://relay.test';
const secret = 'test-only-independent-admin-key-123456';
const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const presence = '/v1/self-hosted/signal';
const relay = (room, role = 'host') => '/v1/relay/' + room + '?role=' + role;
const tokenHeaders = token => ({ 'X-Kuku-Relay-Key': token });
const frame = length => {
  const data = new Uint8Array(length);
  data[0] = 0x7f;
  return data.buffer;
};

async function setup(t) {
  const mf = await start(t, undefined, { KUKU_ADMIN_KEY: secret, KUKU_ADMIN_TOTP_SECRET: seed });
  let authorization = 'Bearer ' + secret;
  async function manage(action, body = {}) {
    const res = await mf.dispatchFetch(origin + '/admin/api/' + action, {
      method: 'POST', headers: { authorization, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    assert.equal(res.status, 200, action);
    return res.json();
  }
  const grant = await manage('login', { otp: await totpAt(seed, Date.now()) });
  authorization = 'Session ' + grant.session;
  const issue = (label, options = {}) => manage('issue', { label, ...options });
  const request = (path, headers, body) => mf.dispatchFetch(origin + path, {
    headers, ...(body === undefined ? {} : { method: 'POST', body }),
  });
  const upgrade = (path, headers) => request(path, { ...headers, Upgrade: 'websocket' });
  async function connect(path, headers) {
    // 签名绑定 HTTPS Origin；普通令牌用真实回环 socket 回应服务端关闭帧。
    if (!headers['X-Kuku-Device-Proof']) {
      const ws = new WebSocket('ws://' + (await mf.ready).host + path, {
        headers, closeTimeout: 300, handshakeTimeout: 3000,
      });
      await once(ws, 'open');
      t.after(() => { if (ws.readyState === WebSocket.OPEN) ws.close(1000); });
      return ws;
    }
    const result = await upgrade(path, headers);
    assert.equal(result.status, 101, 'WebSocket handshake');
    const ws = result.webSocket;
    ws.accept();
    t.after(() => { if (ws.readyState === 1) ws.close(1000); });
    return ws;
  }
  return { mf, manage, issue, request, connect, upgrade };
}

// 独立于 Worker 实现的原生端签名夹具。密钥仅在测试进程内生成，不写入磁盘。
function signer() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const headers = (token, path, method = 'GET', offsetSeconds = 0) => {
    const url = new URL(path, origin);
    const now = Math.floor(Date.now() / 1000) + offsetSeconds;
    const nonce = randomBytes(16).toString('hex');
    const hash = createHash('sha256').update(token).digest('hex');
    const payload = [
      'kuku-device-v1', method, url.host, url.pathname, url.search.slice(1), now, nonce, hash,
    ].join('\n');
    const signature = sign(null, Buffer.from(payload), privateKey).toString('hex');
    return { ...tokenHeaders(token), 'X-Kuku-Device-Proof': [now, nonce, signature].join('.') };
  };
  return { publicKeyHex, headers };
}

async function forward(sender, receiver) {
  const delivered = once(receiver, 'message', { signal: AbortSignal.timeout(3000) });
  const payload = frame(12);
  sender.send(payload);
  const [message] = await delivered;
  assert.deepEqual(new Uint8Array(message.data ?? message), new Uint8Array(payload));
}

test('设备签名绑定 HTTP 方法、目标、查询参数；并发和休眠后均拒绝重放', async t => {
  const { mf, issue, request, upgrade, connect } = await setup(t);
  const device = signer();
  const { token } = await issue('签名设备', { publicKeyHex: device.publicKeyHex });
  assert.match(token, /^krb_[a-f0-9]{64}$/);
  const path = '/v1/peers';
  for (const headers of [
    tokenHeaders(token), device.headers(token, path, 'POST'),
    device.headers(token, '/v1/rendezvous/whoami'),
    device.headers(token, 'https://other.test/v1/peers'),
    device.headers(token, path + '?extra=1'), device.headers(token, path, 'GET', -120),
    signer().headers(token, path),
  ]) assert.equal((await request(path, headers)).status, 401);
  const replay = device.headers(token, path);
  const responses = await Promise.all([request(path, replay), request(path, replay)]);
  assert.deepEqual(responses.map(r => r.status).sort(), [200, 401]);
  await hibernate(mf, 'Directory', '/admin');
  assert.equal((await request(path, replay)).status, 401);
  const route = relay('signed');
  assert.equal((await upgrade(route, tokenHeaders(token))).status, 401);
  assert.equal((await upgrade(route, device.headers(token, relay('signed', 'controller')))).status, 401);
  const signed = device.headers(token, route);
  const host = await connect(route, signed);
  assert.equal((await upgrade(route, signed)).status, 401);
  const peer = await issue('控制端');
  const controller = await connect(relay('signed', 'controller'), tokenHeaders(peer.token));
  await forward(host, controller);
  const up = '/v1/relay-http/proof/up?role=host&seq=1';
  const data = encodeFrame(1, 1n, frame(10));
  assert.equal((await request(up, device.headers(token, up), data)).status, 401);
  const proof = device.headers(token, up, 'POST');
  assert.equal((await request(up, proof, data)).status, 204);
  assert.equal((await request(up, proof, data)).status, 401);
  const close = '/v1/relay-http/proof/close?role=host';
  assert.equal((await request(close, tokenHeaders(peer.token), '')).status, 403);
  assert.equal((await request(close, device.headers(token, close, 'POST'), '')).status, 204);
});

test('轮换宽限期间两代均可用，旧代到期主动断开而新代保留', { timeout: 15_000 }, async t => {
  const { manage, issue, connect, request } = await setup(t);
  const old = await issue('轮换设备');
  const ws = await connect(relay('rotation'), tokenHeaders(old.token));
  const closed = once(ws, 'close');
  const next = await manage('rotate', { id: old.id, graceSeconds: 3 });
  assert.equal(next.id, old.id);
  assert.equal((await request('/v1/peers', tokenHeaders(old.token))).status, 200);
  const current = await connect(relay('new-rotation'), tokenHeaders(next.token));
  assert.equal((await closed)[0], 4403);
  assert.equal((await request('/v1/peers', tokenHeaders(old.token))).status, 401);
  assert.equal((await request('/v1/peers', tokenHeaders(next.token))).status, 200);
  assert.equal(current.readyState, 1);
  current.close(1000);
});

test('撤销反向通知休眠信令和中继，不断开无关设备', { timeout: 12_000 }, async t => {
  const { mf, issue, connect, manage, upgrade } = await setup(t);
  const a = await issue('撤销设备');
  const b = await issue('保留设备');
  const signal = await connect(presence, tokenHeaders(a.token));
  const host = await connect(relay('revoke-device'), tokenHeaders(a.token));
  const other = await connect(relay('keep-device'), tokenHeaders(b.token));
  const otherSignal = await connect(presence, tokenHeaders(b.token));
  const closing = Promise.all([once(signal, 'close'), once(host, 'close')]);
  await hibernate(mf, 'RelayRoom', 'revoke-device');
  await hibernate(mf, 'Directory', 'private');
  await hibernate(mf, 'Directory', '/admin');
  const result = await manage('revoke', { id: a.id });
  assert.equal(result.pending, 0);
  assert.deepEqual((await closing).map(([code]) => code), [4403, 4403]);
  assert.equal((await upgrade(presence, tokenHeaders(a.token))).status, 401);
  assert.equal(otherSignal.readyState, 1);
  const c = await issue('其他控制端');
  const peer = await connect(relay('keep-device', 'controller'), tokenHeaders(c.token));
  await forward(other, peer);
  other.close(1000);
  otherSignal.close(1000);
  peer.close(1000);
});

test('短期设备过期停止已有信令与中继，拒绝新的 HTTP 请求', { timeout: 15_000 }, async t => {
  const { issue, connect, request } = await setup(t);
  const a = await issue('临时设备', { ttlSeconds: 3 });
  const host = await connect(relay('expire'), tokenHeaders(a.token));
  const signal = await connect(presence, tokenHeaders(a.token));
  const closed = await Promise.all([once(host, 'close'), once(signal, 'close')]);
  assert.deepEqual(closed.map(([code]) => code), [4403, 4403]);
  assert.equal((await request('/v1/peers', tokenHeaders(a.token))).status, 401);
});

test('跨房间并发上限包含 HTTP 和信令；仅限速设备的超额上行被拒绝', async t => {
  const { issue, connect, request, upgrade } = await setup(t);
  const a = await issue('单连接', { maxConnections: 1 });
  const b = await issue('不限速');
  const c = await issue('低速设备', { rateKbps: 1 });
  await connect(presence, tokenHeaders(a.token));
  assert.equal((await upgrade(relay('too-many'), tokenHeaders(a.token))).status, 429);
  const up = '/v1/relay-http/throttle/up?role=host&seq=1';
  const payload = encodeFrame(1, 1n, frame(512));
  assert.equal((await request(up, tokenHeaders(a.token), payload)).status, 429);
  assert.equal((await request(up, tokenHeaders(c.token), payload)).status, 429);
  assert.equal((await request(up, tokenHeaders(b.token), payload)).status, 204);
  const ws = await connect(relay('lowrate'), tokenHeaders(c.token));
  const closed = once(ws, 'close');
  ws.send(frame(512));
  assert.equal((await closed)[0], 4429);
});
