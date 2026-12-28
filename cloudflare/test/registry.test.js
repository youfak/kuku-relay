import assert from 'node:assert/strict';
import test from 'node:test';
import { DeviceRegistry } from '../src/device.js';

function fixture() {
  const kv = new Map();
  kv.put = (key, value) => kv.set(key, structuredClone(value));
  kv.list = ({prefix}) => [...kv].filter(([key]) => key.startsWith(prefix));
  const alarms = [], notifications = [];
  const target = {
    fail: false,
    async terminateLeases(keys) {
      notifications.push([...keys]);
      if (this.fail) throw new Error('simulated outage');
    },
  };
  const ctx = { storage: { kv, setAlarm: at => alarms.push(at) } };
  const env = { ROOMS: { getByName: () => target } };
  const policy = {
    current: (id,rev) => ({ id, rev, expiresAt: Date.now() + rev * 10000, maxConnections: 3, rateKbps: 0 }),
  };
  return { open: () => new DeviceRegistry(ctx, env, policy), kv, alarms, target, notifications };
}

test('管理对象重启后不会用晚到的租约覆盖更早的闹钟', async () => {
  const { open, alarms } = fixture();
  const first = await open().acquire({id:'one',rev:1,room:'r'});
  await open().acquire({id:'two',rev:2,room:'r'});
  assert.deepEqual(alarms, [first.expiresAt]);
});

test('撤销通知失败后跨实例重试，不断开新建立的租约', async () => {
  const { open, target, notifications, kv } = fixture();
  const reg = open();
  const active = await reg.acquire({id:'one', rev:1,room:'r'});
  target.fail = true;
  assert.equal(await reg.refresh('one', true), 1);
  const next = await reg.acquire({id:'one', rev:2,room:'r'});
  target.fail = false;
  await open().alarm();
  assert.deepEqual(notifications, [[active.key], [active.key]]);
  assert.equal(kv.has('retry:one'), false);
  assert.deepEqual(open().leases('one').map(l => l.key), [next.key]);
});
