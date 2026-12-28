import test from 'node:test';
import assert from 'node:assert/strict';
import { start, headers } from './fixture.js';
import { readiness } from '../src/readiness.js';

test('管理保护标志保留时，密钥丢失不能恢复共享密钥或降级为单因素登录', async t => {
  const admin = 'isolated-test-admin-key-123456789012345';
  for (const vars of [
    { KUKU_REQUIRE_ADMIN: '1' },
    { KUKU_REQUIRE_TOTP: '1', KUKU_ADMIN_KEY: admin },
  ]) {
    const mf = await start(t, undefined, vars);
    for (const path of ['/healthz', '/v1/peers', '/admin/api/status']) {
      const r = await mf.dispatchFetch('https://relay.test' + path, {
        headers: path.startsWith('/admin') ? { authorization: 'Bearer ' + admin } : headers,
      });
      assert.equal(r.status, 503);
      assert.ok(!(await r.text()).includes(admin));
    }
  }
});

test('历史 Compose 占位值不应作为有效凭证', async t => {
  const value = 'kuku_replace_with_your_key';
  const mf = await start(t, value);
  const r = await mf.dispatchFetch('https://relay.test/v1/peers', {
    headers: { 'x-kuku-relay-key': value },
  });
  assert.equal(r.status, 503);
});

test('missing secret fails closed, including readiness', async t => {
  const mf = await start(t, '');
  const page = await (await mf.dispatchFetch('https://relay.test/')).text();
  assert.match(page, /id="setup"/);
  assert.doesNotMatch(page, /type="password"/);
  for (const path of ['/healthz', '/v1/diag/ready', '/v1/peers', '/v1/relay/r?role=host']) {
    const res = await mf.dispatchFetch('https://relay.test' + path, { headers });
    assert.equal(res.status, 503);
  }
});

test('公开健康页区分构建版本和协议版本；只读就绪诊断需要密钥', async t => {
  const mf = await start(t, undefined, {
    KUKU_RELAY_VERSION: '0.1.9.0042', KUKU_RELAY_REVISION: '123456789abc',
  });
  for (const path of ['/healthz', '/v1/healthz']) {
    const health = await (await mf.dispatchFetch('https://relay.test' + path)).json();
    assert.equal(health.version, '0.1.9.0042');
    assert.equal(health.revision, '123456789abc');
    assert.equal(health.protocol_version, 2);
    assert.equal(health.components, undefined);
  }
  const url = 'https://relay.test/v1/diag/ready';
  assert.equal((await mf.dispatchFetch(url)).status, 401);
  assert.equal((await mf.dispatchFetch(url, { method: 'POST', headers })).status, 405);
  const res = await mf.dispatchFetch(url, { headers });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await res.json(), { ok: true, components: { rooms: 'ok', directory: 'ok' } });
  assert.equal((await mf.dispatchFetch(url + '?token=bad', { headers })).status, 401);
});

test('只读探针使用固定对象，短暂复用脱敏结果，超时不掩盖其他组件状态', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'] });
  const calls = [];
  const binding = ready => ({ getByName(name) { calls.push(name); return { ready }; } });
  const env = {
    ROOMS: binding(() => 'rooms'),
    DIRECTORY: binding(() => new Promise(() => {})),
  };
  const pending = readiness(env);
  assert.deepEqual(calls, ['/diag/ready', 'private']);
  t.mock.timers.tick(2000);
  const failed = await pending;
  assert.equal(failed.status, 503);
  assert.deepEqual(await failed.json(), { ok: false, components: { rooms: 'ok', directory: 'timeout' } });
  env.DIRECTORY = binding(() => 'directory');
  assert.equal((await readiness(env)).status, 503);
  assert.equal(calls.length, 2);
  t.mock.timers.tick(5000);
  assert.equal((await readiness(env)).status, 200);
  assert.equal((await (await readiness(env)).json()).ok, true);
  assert.equal(calls.length, 4);
});

test('探针拒绝错配绑定，组件异常和缺失均返回脱敏 503', async () => {
  for (const ROOMS of [undefined, { getByName() { throw new Error('private details'); } }]) {
    const DIRECTORY = { getByName: () => ({ ready: () => 'rooms' }) };
    const res = await readiness({ ROOMS, DIRECTORY });
    assert.equal(res.status, 503);
    assert.deepEqual(await res.json(), { ok: false, components: { rooms: 'error', directory: 'error' } });
  }
});

test('节点首页只提供本地导入工具，不回显服务端密钥', async t => {
  const secret = 'fixture-key-must-never-appear-in-html';
  const mf = await start(t, secret, { KUKU_RELAY_VERSION: secret });
  const health = await (await mf.dispatchFetch('https://relay.test/healthz')).json();
  assert.equal(health.version, 'unknown');
  const response = await mf.dispatchFetch('https://relay.test/');
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /text\/html/);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const csp = response.headers.get('content-security-policy');
  assert.match(csp, /connect-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  const html = await response.text();
  assert.equal(html.includes(secret), false);
  assert.match(html, /id="key" type="password"/);
  assert.match(html, /id="copy"/);
  const nonce = html.match(/<script nonce="([^"]+)"/)[1];
  assert.ok(csp.includes("script-src 'nonce-" + nonce + "'"));
});

test('capabilities, private endpoints and credential precedence', async t => {
  const mf = await start(t);
  const get = (path, headers = {}) => mf.dispatchFetch('https://relay.test' + path, { headers });
  const health = await (await get('/healthz')).json();
  assert.equal(health.ok, true);
  assert.equal(health.mode, 'self_hosted');
  const caps = await (await get('/v1/relay/capabilities')).json();
  assert.deepEqual(health.capabilities, caps);
  for (const feature of ['udp_fast', 'stun_udp', 'raw_stream']) {
    assert.equal(caps['supports_' + feature], false);
  }
  assert.equal(caps.supports_http_tunnel, true);
  assert.equal(caps.supports_p2p_punch, true);
  assert.deepEqual(caps.stun_servers, ['stun:stun.cloudflare.com:3478']);
  const key = headers['x-kuku-relay-key'];
  assert.deepEqual((await (await get('/v1/self-hosted/peers', headers)).json()).capabilities, caps);
  const lookup = await mf.dispatchFetch('https://relay.test/v1/self-hosted/punch', {
    method: 'POST', headers, body: JSON.stringify({ target: 'offline' }),
  });
  assert.equal(lookup.status, 200);
  assert.deepEqual(JSON.parse(lookup.headers.get('x-kuku-relay-caps')), caps);
  assert.equal((await get('/v1/rendezvous/whoami')).status, 401);
  assert.equal((await get('/v1/peers?token=bad', headers)).status, 401);
  assert.equal((await get('/v1/peers?token=' + key)).status, 200);
  assert.equal((await get('/v1/peers', { authorization: 'Bearer ' + key })).status, 200);
  assert.equal((await get('/v1/relay/test?role=host', headers)).status, 426);
  assert.equal((await get('/v1/relay/%FF?role=host', { ...headers, Upgrade: 'websocket' })).status, 400);
  assert.equal((await get('/v1/stream/test', headers)).status, 404);
});
