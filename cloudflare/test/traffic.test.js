import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { RoomTraffic } from '../src/traffic.js';
import { Control } from '../src/control.js';
import { encodeFrame } from '../src/wire.js';
import { headers, start } from './fixture.js';

function metrics() {
  const store = new Map();
  return new Control({ storage: { kv: {
    get: key => structuredClone(store.get(key)),
    put: (key, value) => store.set(key, structuredClone(value)),
  } } });
}

function reporter(t, report) {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_000 });
  const calls = [];
  const work = [];
  const traffic = new RoomTraffic({ waitUntil: promise => work.push(promise) }, {
    getByName(name) {
      return { recordTraffic(delta) {
        calls.push({ name, ...delta });
        return report?.(delta);
      } };
    },
  });
  return { traffic, calls, work };
}

test('空闲五秒提交尾批；空帧和空闲房间不触发额外 RPC', async t => {
  const { traffic, calls, work } = reporter(t);
  traffic.add('host', 0);
  assert.equal(calls.length, 0);
  traffic.add('controller', 19);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].recent, [{ second: 1, up: 0, down: 19 }]);
  await work[0];
  for (let i = 0; i < 1000; i++) {
    traffic.add('host', 2);
    traffic.add('controller', 9);
  }
  t.mock.timers.tick(4999);
  assert.equal(calls.length, 1);
  t.mock.timers.tick(1);
  await work[1];
  assert.deepEqual(calls[1].recent, [{ second: 1, up: 2000, down: 9000 }]);
  t.mock.timers.tick(60_000);
  assert.equal(calls.length, 2);
});

test('统计 RPC 阻塞时不并发堆积；失败后仅发送后续增量', async t => {
  let fail;
  const blocked = new Promise((_, reject) => { fail = reject; });
  const { traffic, calls, work } = reporter(t, () => blocked);
  traffic.add('host', 3);
  t.mock.timers.tick(20_000);
  traffic.add('controller', 100);
  assert.equal(calls.length, 1);
  fail(new Error('unavailable'));
  await work[0];
  t.mock.timers.tick(5000);
  await work[1];
  assert.deepEqual(calls[1].recent, [{ second: 21, up: 0, down: 100 }]);
});

test('持续传输每 30 秒合并上报，面板可见租约生效后 5 秒刷新，超时恢复慢速', async t => {
  const control = metrics();
  const { traffic, calls, work } = reporter(t, delta => control.traffic(delta));
  traffic.add('host', 100);
  await work[0];
  const transfer = async seconds => {
    for (let i = 0; i < seconds; i++) {
      t.mock.timers.tick(1000);
      await work.at(-1);
      traffic.add('host', 100);
    }
  };
  await transfer(29);
  assert.equal(calls.length, 1);
  await control.run('status');
  await transfer(1);
  assert.equal(calls.length, 2);
  const stats = (await control.run('status')).traffic;
  assert.equal(stats.up, 3000);
  assert.equal(stats.upBps, 90);
  assert.ok(calls[1].recent.length <= 10);
  await transfer(10);
  assert.equal(calls.length, 4);
  assert.equal(calls[2].up, 500);
  await transfer(70);
  const count = calls.length;
  await transfer(20);
  assert.equal(calls.length, count);
  await transfer(10);
  assert.equal(calls.length, count + 1);
  t.mock.timers.tick(5_000);
  await work.at(-1);
  const total = calls.reduce((sum, c) => sum + c.up, 0);
  assert.equal(total, 14100);
  t.mock.timers.tick(120_000);
  assert.equal(calls.length, count + 2);
});

test('跨房间不同延迟的秒桶合并，不把过期增量和昨日尾批算进当前速率', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 86_420_000 });
  const control = metrics();
  control.traffic({ day: 0, up: 10_000, down: 4_000, recent: [] });
  control.traffic({ day: 1, up: 3000, down: 0, recent: [
    { second: 86409, up: 2500, down: 0 }, { second: 86418, up: 500, down: 0 },
  ] });
  control.traffic({ day: 1, up: 700, down: 800, recent: [
    { second: 86418, up: 700, down: 0 }, { second: 86417, up: 0, down: 800 },
  ] });
  const status = await control.run('status');
  assert.deepEqual(status.traffic, { up: 3700, down: 800, upBps: 120, downBps: 80 });
  t.mock.timers.tick(10_000);
  assert.equal((await control.run('status')).traffic.upBps, 0);
});
test('混合隧道按成功转发的载荷计数，不计重复上传、下行重读或未配对帧', { timeout: 15_000 }, async t => {
  const key = 'test-only-traffic-admin-key-0123456789';
  const mf = await start(t, undefined, { KUKU_ADMIN_KEY: key });
  async function readTraffic() {
    const res = await mf.dispatchFetch('https://relay.test/admin/api/status', {
      headers: { authorization: 'Bearer ' + key },
    });
    assert.equal(res.status, 200);
    return (await res.json()).traffic;
  }
  const base = 'https://relay.test/v1/relay-http/stats/';
  const up = Uint8Array.of(0x7f, 2, 1);
  const down = Uint8Array.of(0x7f, 9, 8, 7);
  const upload = () => mf.dispatchFetch(base + 'up?role=host&seq=1', {
    headers, method: 'POST', body: encodeFrame(1, 1n, up.buffer),
  });
  assert.equal((await upload()).status, 204);
  assert.equal((await readTraffic()).up, 0);
  const res = await mf.dispatchFetch('https://relay.test/v1/relay/stats?role=controller', {
    headers: { ...headers, Upgrade: 'websocket' },
  });
  assert.equal(res.status, 101);
  const ws = res.webSocket;
  const early = once(ws, 'message');
  ws.accept();
  assert.deepEqual(new Uint8Array((await early)[0].data), up);
  assert.equal((await upload()).status, 204);
  ws.send(down.buffer);
  for (let i = 0; i < 2; i++) {
    const poll = await mf.dispatchFetch(base + 'poll?role=host&wait_ms=1500', { headers });
    assert.deepEqual(new Uint8Array(await poll.arrayBuffer()), encodeFrame(1, 1n, down.buffer));
  }
  ws.close(1000);
  await sleep(5050);
  let traffic = await readTraffic();
  for (let i = 0; !traffic.down && i < 6; i++) {
    await sleep(200);
    traffic = await readTraffic();
  }
  assert.equal(traffic.up, up.length);
  assert.equal(traffic.down, down.length);
});
