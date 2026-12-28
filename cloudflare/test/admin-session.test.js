import assert from 'node:assert/strict';
import test from 'node:test';
import { adminSession, totpAt } from '../src/admin-session.js';
import { start, hibernate } from './fixture.js';

// RFC 6238 附录 B 的 SHA-1 公开测试种子。生产环境必须独立生成。
const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const admin = 'fixture-only-admin-secret-000000000001';
const vars = { KUKU_ADMIN_KEY: admin, KUKU_ADMIN_TOTP_SECRET: seed };
const bearer = 'Bearer ' + admin;
const api = (mf, path, data, authorization = bearer) =>
  mf.dispatchFetch('https://relay.test/admin/api/' + path, {
    headers: { authorization, 'content-type': 'application/json' },
    ...(data ? { method: 'POST', body: JSON.stringify(data) } : {}),
  });

test('RFC 6238 SHA-1 标准向量的六位截断结果，含 2038 年以后时间步', async () => {
  for (const [time, code] of [
    [59, '287082'], [1111111109, '081804'], [1111111111, '050471'],
    [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130'],
  ]) assert.equal(await totpAt(seed, time * 1000), code);
  assert.equal(await totpAt('bad key', Date.now()), null);
});

test('TOTP 保护所有管理 API；并发验证码只通过一次，休眠不重置，退出即失效', async t => {
  const mf = await start(t, undefined, vars);
  const page = await (await mf.dispatchFetch('https://relay.test/admin')).text();
  assert.match(page, /id="otp"/);
  assert.ok(!page.includes(seed));
  for (const [name, data] of [['status'], ['ready'], ['issue', {label: 'denied'}], ['probe', {}], ['login', {}]]) {
    assert.equal((await api(mf, name, data)).status, 401);
  }
  const otp = await totpAt(seed, Date.now());
  const replies = await Promise.all([api(mf, 'login', { otp }), api(mf, 'login', { otp })]);
  assert.deepEqual(replies.map(r => r.status).sort(), [200, 401]);
  const grant = await replies.find(r => r.status === 200).json();
  assert.match(grant.session, /^[a-f0-9]{64}$/);
  assert.equal(grant.expiresAt - grant.now, 900_000);
  const auth = 'Session ' + grant.session;
  await hibernate(mf, 'Directory', '/admin');
  assert.equal((await api(mf, 'login', { otp })).status, 401);
  const status = await api(mf, 'status', undefined, auth);
  assert.equal(status.status, 200);
  const raw = await status.text();
  assert.ok(![seed, admin, grant.session].some(secret => raw.includes(secret)));
  assert.equal((await api(mf, 'logout', {}, auth)).status, 200);
  assert.equal((await api(mf, 'status', undefined, auth)).status, 401);
});

test('无效 TOTP 配置不降级；正确密钥下重复无效验证码限流', async t => {
  const invalid = await start(t, undefined, { ...vars, KUKU_ADMIN_TOTP_SECRET: 'bad' });
  assert.equal((await api(invalid, 'status')).status, 401);
  assert.equal((await api(invalid, 'login', {})).status, 503);
  const mf = await start(t, undefined, vars);
  for (let i = 0; i < 5; i++) {
    assert.equal((await api(mf, 'login', { otp: 'abc' })).status, 401);
  }
  assert.equal((await api(mf, 'login', { otp: 'abc' })).status, 429);
});

test('会话只存摘要，密钥轮换立即失效，读操作不续期，到期边界拒绝', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000 });
  const rows = new Map();
  const ctx = { storage: { kv: { get: k => structuredClone(rows.get(k)), put: (k,v) => rows.set(k,structuredClone(v)) },
    transactionSync: fn => fn() } };
  const env = { KUKU_ADMIN_KEY: admin, KUKU_ADMIN_SESSION_SECONDS: '60' };
  const { session } = await adminSession(ctx, env, { op: 'login' });
  const stored = JSON.stringify([...rows]);
  assert.ok(!stored.includes(session) && !stored.includes(admin));
  const check = { op: 'check', session };
  assert.equal((await adminSession(ctx, { ...env, KUKU_ADMIN_KEY: 'x'.repeat(32) }, check)).status, 401);
  t.mock.timers.tick(59_999);
  assert.ok((await adminSession(ctx, env, check)).ok);
  t.mock.timers.tick(1);
  assert.equal((await adminSession(ctx, env, check)).status, 401);
});
