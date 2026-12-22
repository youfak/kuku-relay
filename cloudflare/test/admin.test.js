import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { start, headers, hibernate } from './fixture.js';
import { Control } from '../src/control.js';

const origin = 'https://relay.test';
const admin = 'fixture-only-admin-secret-000000000001';
const vars = { KUKU_ADMIN_KEY: admin, KUKU_REQUEST_BUDGET: '9000' };
const auth = { authorization: 'Bearer ' + admin };
const api = (mf, path, data, more = {}) => mf.dispatchFetch(origin + '/admin/api/' + path, {
  headers: { ...auth, 'content-type': 'application/json', ...more },
  ...(data === undefined ? {} : { method: 'POST', body: JSON.stringify(data) }),
});

test('默认关闭管理入口，禁止共享管理员密钥和不合规配置', async t => {
  const mf = await start(t);
  assert.equal((await api(mf, 'status')).status, 404);
  assert.equal((await mf.dispatchFetch(origin + '/admin')).status, 404);
  assert.equal((await mf.dispatchFetch(origin + '/v1/peers', { headers })).status, 200);
  const bad = await start(t, admin, vars);
  assert.equal((await api(bad, 'status')).status, 404);
  assert.equal((await bad.dispatchFetch(origin + '/v1/peers', { headers: auth })).status, 503);
});

test('管理接口拒绝跨域、查询串、错误类型及越权，错误不回显凭证', async t => {
  const mf = await start(t, undefined, vars);
  const page = await mf.dispatchFetch(origin + '/admin');
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('access-control-allow-origin'), null);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.ok(!(await page.text()).includes(admin));
  assert.equal((await api(mf, 'status?token=' + admin)).status, 403);
  assert.equal((await api(mf, 'login', {}, { origin: 'https://other.test' })).status, 403);
  assert.equal((await api(mf, 'issue', {}, { 'content-type': 'text/plain' })).status, 400);
  assert.equal((await api(mf, 'issue', { label: 'x'.repeat(1025) })).status, 400);
  assert.equal((await api(mf, 'issue')).status, 405);
  assert.equal((await api(mf, 'verify', {})).status, 404);
  assert.equal((await mf.dispatchFetch(origin + '/admin/api/status', { headers })).status, 401);
  assert.equal((await mf.dispatchFetch(origin + '/v1/peers', { headers: auth })).status, 401);
  for (let i = 0; i < 2; i++) {
    assert.equal((await api(mf, 'login', {}, { authorization: 'Bearer ' + 'x'.repeat(36) })).status, 401);
  }
  assert.equal((await api(mf, 'login', {})).status, 200);
  assert.equal((await api(mf, 'ready')).status, 200);
  const status = await (await api(mf, 'status')).json();
  assert.equal(status.usage.budget, 9000);
  assert.equal(status.audit.filter(e => e.action === 'login_failed').length, 1);
  assert.ok(!JSON.stringify(status).includes(admin));
});

test('设备凭据独立可撤销、白名单跨休眠生效、在线摘要不暴露地址', async t => {
  const mf = await start(t, undefined, vars);
  const access = token => mf.dispatchFetch(origin + '/v1/peers', {
    headers: token ? { 'x-kuku-relay-key': token } : headers,
  });
  assert.equal((await api(mf, 'mode', { deviceOnly: true })).status, 400);
  const first = await (await api(mf, 'issue', { label: '电脑' })).json();
  const second = await (await api(mf, 'issue', { label: '手机' })).json();
  assert.match(first.token, /^krd_[0-9a-f]{64}$/);
  assert.notEqual(first.token, second.token);
  assert.equal((await access()).status, 200);
  assert.equal((await api(mf, 'mode', { deviceOnly: true })).status, 200);
  await hibernate(mf, 'Directory', '/admin');
  assert.equal((await access()).status, 401);
  assert.equal((await access(first.token)).status, 200);
  assert.equal((await api(mf, 'status', undefined, { authorization: 'Bearer ' + first.token })).status, 401);
  const data = { device_id: 'office', lan_addrs: ['192.168.1.99:3456'] };
  const announce = () => mf.dispatchFetch(origin + '/v1/self-hosted/announce', {
    method: 'POST', headers: { authorization: 'Bearer ' + first.token }, body: JSON.stringify(data),
  });
  assert.equal((await announce()).status, 200);
  const status = await (await api(mf, 'status')).json();
  assert.equal(status.online.length, 1);
  assert.equal(status.online[0].id, 'office');
  assert.deepEqual(Object.keys(status.online[0]).sort(), ['at', 'id']);
  assert.doesNotMatch(JSON.stringify(status), /krd_|192\.168\.1|[a-f0-9]{64}/);
  const change = action => api(mf, action, { id: first.id });
  assert.equal((await change('block')).status, 200);
  assert.equal((await announce()).status, 401);
  assert.equal((await access(second.token)).status, 200);
  assert.equal((await change('unblock')).status, 200);
  assert.equal((await access(first.token)).status, 200);
  assert.equal((await change('revoke')).status, 200);
  assert.equal((await access(first.token)).status, 401);
  assert.equal((await change('unblock')).status, 400);
  assert.equal((await api(mf, 'mode', { deviceOnly: false })).status, 200);
  assert.equal((await access()).status, 200);
});

test('两个设备凭据双向转发；封禁只拦截对应凭据的后续握手', async t => {
  const mf = await start(t, undefined, vars);
  const host = await (await api(mf, 'issue', { label: 'host' })).json();
  const ctrl = await (await api(mf, 'issue', { label: 'controller' })).json();
  assert.equal((await api(mf, 'mode', { deviceOnly: true })).status, 200);
  const upgrade = (sid, role, device) => mf.dispatchFetch(
    origin + '/v1/relay/' + sid + '?role=' + role,
    { headers: { upgrade: 'websocket', 'x-kuku-relay-key': device.token } },
  );
  const a = (await upgrade('live', 'host', host)).webSocket;
  const b = (await upgrade('live', 'controller', ctrl)).webSocket;
  a.accept();
  b.accept();
  for (const [from, to] of [[a, b], [b, a]]) {
    const received = once(to, 'message');
    from.send(Uint8Array.of(0x7f, 9).buffer);
    assert.deepEqual(new Uint8Array((await received)[0].data), Uint8Array.of(0x7f, 9));
  }
  assert.equal((await api(mf, 'block', { id: host.id })).status, 200);
  assert.equal((await upgrade('next', 'host', host)).status, 401);
  const fresh = await upgrade('next', 'controller', ctrl);
  assert.equal(fresh.status, 101);
  fresh.webSocket.accept();
  fresh.webSocket.close(1000);
  a.close(1000);
  b.close(1000);
});

test('诊断 WebSocket 使用独立单次票据，回显五次后结束', async t => {
  const mf = await start(t, undefined, vars);
  const { ticket } = await (await api(mf, 'probe', {})).json();
  assert.match(ticket, /^[a-f0-9]{32}$/);
  const protocol = 'kuku.probe.' + ticket;
  const connect = () => mf.dispatchFetch(origin + '/admin/probe', {
    headers: { origin, upgrade: 'websocket', 'sec-websocket-protocol': protocol },
  });
  const res = await connect();
  assert.equal(res.status, 101);
  assert.equal(res.headers.get('sec-websocket-protocol'), protocol);
  const ws = res.webSocket;
  const closed = once(ws, 'close');
  ws.accept();
  for (let i = 1; i <= 5; i++) {
    const reply = once(ws, 'message');
    ws.send(String(i));
    assert.equal((await reply)[0].data, String(i));
  }
  await closed;
  assert.equal((await connect()).status, 401);
});

test('额度抽样、速率衰减、汇总持久化与 UTC 换日', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_000 });
  const rows = new Map();
  const ctx = { storage: { kv: { get: k => structuredClone(rows.get(k)), put: (k,v) => rows.set(k,structuredClone(v)) } } };
  const c = new Control(ctx);
  assert.equal((await c.run('status')).usage.requests, null);
  c.sample();
  c.traffic({ up: 200, down: 330 });
  assert.deepEqual((await c.run('status')).traffic, { up: 200, down: 330, upBps: 20, downBps: 33 });
  t.mock.timers.tick(30_000);
  assert.equal((await c.run('status')).traffic.upBps, 0);
  assert.equal((await new Control(ctx).run('status')).traffic.down, 330);
  assert.equal((await c.run('status')).usage.requests, 64);
  t.mock.timers.tick(86_400_000);
  assert.equal((await c.run('status')).usage.requests, null);
  assert.equal((await c.run('status')).traffic.up, 0);
});
