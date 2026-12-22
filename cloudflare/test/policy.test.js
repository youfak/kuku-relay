import test from 'node:test';
import assert from 'node:assert/strict';
import { Policy } from '../src/policy.js';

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
