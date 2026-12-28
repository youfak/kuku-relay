import test from 'node:test';
import assert from 'node:assert/strict';
import { Policy } from '../src/policy.js';
import { createHash } from 'node:crypto';
const hash = token => createHash('sha256').update(token).digest('hex');

function fixture() {
  let rows = new Map();
  let writes = 0;
  const kv = {
    get: key => structuredClone(rows.get(key)),
    put(key, value) { writes++; rows.set(key, structuredClone(value)); },
    delete(key) { writes++; return rows.delete(key); },
  };
  const storage = {
    kv,
    transactionSync(fn) {
      const previous = structuredClone(rows);
      try { return fn(); }
      catch (error) { rows = previous; throw error; }
    },
  };
  const open = () => new Policy({ storage });
  return { open, kv, writes: () => writes, stored: () => JSON.stringify([...rows]) };
}

test('每台设备单独授权，重启仍可鉴权，查询不写入或回显密钥和摘要', async () => {
  const db = fixture();
  const policy = db.open();
  const first = await policy.issue('  办公室  ');
  const other = await policy.issue('手机');
  assert.match(first.id, /^[0-9a-f]{16}$/);
  assert.match(first.token, /^krd_[0-9a-f]{64}$/);
  assert.notEqual(first.id, other.id);
  assert.notEqual(first.token, other.token);
  assert.ok(!db.stored().includes(first.token));
  const writes = db.writes();
  const reopened = db.open();
  const { devices, audit } = reopened.list();
  assert.deepEqual(devices.map(d => d.label), ['手机', '办公室']);
  assert.ok(!/[a-f0-9]{64}/.test(JSON.stringify({ devices, audit })));
  assert.ok(devices.every(d => d.createdAt > 0 && !d.blocked));
  assert.equal(await reopened.verify(first.token), first.id);
  for (const bad of [null, [], {}, 0, '', 'krd_' + '0'.repeat(64), first.token + ' ']) {
    assert.equal(await reopened.verify(bad), null);
  }
  assert.equal(db.writes(), writes);
  assert.equal(policy.change('block', first.id), true);
  assert.equal(await reopened.verify(first.token), null);
  assert.equal(await reopened.verify(other.token), other.id);
  assert.equal(policy.change('unblock', first.id), true);
  assert.equal(await reopened.verify(first.token), first.id);
  assert.equal(policy.change('revoke', first.id), true);
  assert.equal(await reopened.verify(first.token), null);
  assert.equal(policy.change('unblock', first.id), false);
  assert.equal(policy.change('revoke', other.id), true);
  assert.deepEqual(reopened.list().devices, []);
  assert.deepEqual(reopened.list().audit.map(e => e.action),
    ['revoke', 'revoke', 'unblock', 'block', 'issue', 'issue']);
});

test('非法标签、未知操作及包含凭证的日志不会进入持久层', async () => {
  const db = fixture();
  const policy = db.open();
  for (const bad of [undefined, null, [], 0, '', '   ', 'a\nb', 'a\u0000', '中'.repeat(33)]) {
    assert.equal(await policy.issue(bad), null);
  }
  const { id, token } = await policy.issue('桌'.repeat(32));
  const count = db.writes();
  assert.equal(policy.change('invalid', id), false);
  assert.equal(policy.change('revoke', [id]), false);
  policy.log('login', token);
  policy.log(token);
  policy.log('login', '192.0.2.1');
  assert.equal(db.writes(), count);
});

test('审计记录切换模式，不含请求内容，重复封禁不刷写', async () => {
  const db = fixture();
  const policy = db.open();
  const { id } = await policy.issue('设备');
  policy.log('login');
  policy.log('device_only');
  policy.log('shared_enabled');
  assert.ok(policy.change('block', id));
  const writes = db.writes();
  assert.ok(policy.change('block', id));
  assert.equal(db.writes(), writes);
  assert.deepEqual(policy.list().audit.map(({ action, id }) => [action, id]),
    [['block', id], ['shared_enabled', ''], ['device_only', ''], ['login', ''], ['issue', id]]);
  assert.ok(policy.change('revoke', id));
  assert.equal(policy.change('unblock', id), false);
});

test('并发签发上限 128，审计保留最近 100 项，撤销归还名额', async () => {
  const policy = fixture().open();
  const issued = (await Promise.all(Array.from({ length: 132 }, (_, i) => policy.issue('D' + i)))).filter(Boolean);
  assert.equal(issued.length, 128);
  assert.equal(new Set(issued.map(d => d.id)).size, 128);
  assert.equal(policy.list().devices.length, 128);
  assert.equal(await policy.issue('满额'), null);
  assert.ok(policy.change('revoke', issued[0].id));
  const next = await policy.issue('新设备');
  const { audit } = policy.list();
  assert.equal(audit.length, 100);
  assert.equal(audit[0].id, next.id);
  assert.equal(audit[1].action, 'revoke');
  assert.ok(audit.every(a => Number.isSafeInteger(a.at)));
});

test('审计写入失败时回滚凭证变更', async () => {
  const db = fixture();
  const policy = db.open();
  const { id, token } = await policy.issue('客户机');
  const original = db.kv.put;
  db.kv.put = (key, value) => {
    if (value[0]?.action) throw new Error('audit write failed');
    original(key, value);
  };
  assert.throws(() => policy.change('revoke', id), /audit write failed/);
  assert.equal(await db.open().verify(token), id);
  assert.equal(policy.list().devices.length, 1);
});

test('绑定设备轮换只保留上一代，限额同步更新，宽限期不能延长原截止时间', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const db = fixture();
  const p = db.open();
  const publicKeyHex = 'ab'.repeat(32);
  const first = await p.issue('绑定设备', { ttlSeconds: 120, publicKeyHex, maxConnections: 4, rateKbps: 200 });
  const { id } = first;
  assert.match(first.token, /^krb_[0-9a-f]{64}$/);
  assert.deepEqual(p.grant(hash(first.token)), { id, rev: 0, expiresAt: 1_120_000, publicKeyHex, maxConnections: 4, rateKbps: 200 });
  const second = await p.rotate(id, 10);
  assert.match(second.token, /^krb_[0-9a-f]{64}$/);
  assert.equal(p.current(id, 0).expiresAt, 1_010_000);
  assert.ok(p.limits(id, 1, 10));
  for (const [rev, grant] of [first, second].entries()) {
    assert.deepEqual(p.grant(hash(grant.token)), p.current(id, rev));
    assert.equal(p.current(id, rev).rateKbps, 10);
    assert.equal(p.current(id, rev).maxConnections, 1);
  }
  const third = await p.rotate(id, 86400);
  assert.equal(p.grant(hash(first.token)), null);
  assert.equal(p.current(id, 0), null);
  assert.equal(p.current(id, 1).expiresAt, 1_120_000);
  const state = db.open().list();
  assert.equal(state.devices[0].graceUntil, 1_120_000);
  assert.equal(state.devices[0].publicKeyHex, publicKeyHex);
  assert.deepEqual(state.audit.map(e => e.action), ['rotate', 'limits', 'rotate', 'issue']);
  for (const { token } of [first, second, third]) {
    assert.ok(!db.stored().includes(token));
    assert.ok(!JSON.stringify(state).includes(hash(token)));
  }
  t.mock.timers.tick(120000);
  for (const { token } of [second, third]) assert.equal(await p.verify(token), null);
  assert.equal(p.current(id, 2), null);
  assert.equal(await p.rotate(id, 1), null);
});

test('轮换旧代准时到期、两代封禁和撤销同时生效，重启后仍有效', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const db = fixture();
  const p = db.open();
  const { token, id } = await p.issue('电脑');
  const second = await p.rotate(id, 1);
  assert.equal(await p.verify(token), id);
  assert.ok(p.change('block', id));
  assert.equal(p.current(id, 0), null);
  assert.equal(await p.verify(second.token), null);
  assert.equal(await p.rotate(id, 0), null);
  assert.ok(p.change('unblock', id));
  assert.equal(await p.verify(token), id);
  t.mock.timers.tick(1000);
  assert.equal(await p.verify(token), null);
  assert.equal(p.list().devices[0].graceUntil, 0);
  const third = await p.rotate(id, 0);
  assert.equal(await p.verify(second.token), null);
  const fourth = await p.rotate(id, 30);
  assert.ok(p.change('revoke', id));
  assert.equal(await db.open().verify(third.token), null);
  assert.equal(await db.open().verify(fourth.token), null);
  assert.equal(db.open().current(id, 3), null);
});

test('旧版字符串索引兼容及异常策略参数拒绝，不写入无效状态', async () => {
  const db = fixture();
  const p = db.open();
  const id = '0123456789abcdef';
  const token = 'krd_' + '1'.repeat(64);
  db.kv.put('policy:devices', [{ id, label: 'Legacy', blocked: false, createdAt: 12, hash: hash(token) }]);
  db.kv.put('policy:key:' + hash(token), id);
  assert.equal(p.lookup(hash(token)), id);
  assert.deepEqual(p.current(id, 0), { id, rev: 0, expiresAt: 0, maxConnections: 0, rateKbps: 0, publicKeyHex: '' });
  const before = db.writes();
  for (const bad of [null, [], { ttlSeconds: -1 }, { ttlSeconds: 31536001 }, { rateKbps: '123' },
    { maxConnections: 129 }, { publicKeyHex: 'A'.repeat(64) }, { publicKeyHex: 1 }]) {
    assert.equal(await p.issue('bad', bad), null);
  }
  for (const bad of [-1, 0.9, '1', 86401]) assert.equal(await p.rotate(id, bad), null);
  assert.equal(p.limits(id, -5, 0), false);
  assert.equal(p.limits(id, 0, 1_000_001), false);
  assert.equal(db.writes(), before);
  const updated = await p.rotate(id, 0);
  assert.equal(await db.open().verify(token), null);
  assert.equal(await db.open().verify(updated.token), id);
});

test('并发轮换只有一代成功，撤销不会被较慢的轮换任务覆盖', async () => {
  const db = fixture();
  const p = db.open();
  const first = await p.issue('手机');
  const grants = (await Promise.all([p.rotate(first.id, 30), p.rotate(first.id, 30)])).filter(Boolean);
  assert.equal(grants.length, 1);
  assert.equal(p.grant(hash(grants[0].token)).rev, 1);
  const pending = p.rotate(first.id, 10);
  assert.ok(p.change('revoke', first.id));
  assert.equal(await pending, null);
  assert.equal(p.current(first.id, 1), null);
  assert.ok(!db.stored().includes(hash(grants[0].token)));
  assert.ok(!db.stored().includes(hash(first.token)));
});
