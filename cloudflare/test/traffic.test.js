import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { RoomTraffic } from '../src/traffic.js';
import { encodeFrame } from '../src/wire.js';
import { headers, start } from './fixture.js';

function reporter(t, report) {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_000 });
  const calls = [];
  const work = [];
  const traffic = new RoomTraffic({ waitUntil: promise => work.push(promise) }, {
    getByName(name) {
      return { recordTraffic(delta) {
        calls.push({ name, ...delta });
        return report?.();
      } };
    },
  });
  return { traffic, calls, work };
}

test('活跃窗口聚合双向字节；空帧和空闲房间不触发 RPC', async t => {
  const { traffic, calls, work } = reporter(t);
  traffic.add('host', 0);
  assert.equal(calls.length, 0);
  traffic.add('controller', 19);
  assert.deepEqual(calls, [{ name: '/admin', up: 0, down: 19 }]);
  await work[0];
  for (let i = 0; i < 1000; i++) {
    traffic.add('host', 2);
    traffic.add('controller', 9);
  }
  t.mock.timers.tick(4999);
  assert.equal(calls.length, 1);
  t.mock.timers.tick(1);
  await work[1];
  assert.deepEqual(calls[1], { name: '/admin', up: 2000, down: 9000 });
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
  await work[1];
  assert.deepEqual(calls[1], { name: '/admin', up: 0, down: 100 });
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
