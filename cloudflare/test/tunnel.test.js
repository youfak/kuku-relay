import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import { headers, start } from './fixture.js';
import { HttpBudget, HttpTunnel, readBatch } from '../src/tunnel.js';

// 独立按 Rust append_wire_frame 构造期望字节，避免与 Worker 编解码共享错误。
function frame(kind, seq = 0, payload = []) {
  const bytes = new Uint8Array(13 + payload.length);
  const view = new DataView(bytes.buffer);
  view.setUint8(0, kind);
  view.setBigUint64(1, BigInt(seq), true);
  view.setUint32(9, payload.length, true);
  bytes.set(payload, 13);
  return bytes;
}

const keepalive = frame(0);
const eof = frame(0xff);
const hello = Uint8Array.of(0x7e, 1, 0xaa);
const data = Uint8Array.of(0x7f, 0, 0xff);
const first = frame(1, 1, hello);
const second = frame(1, 2, data);
const both = Uint8Array.of(...first, ...second);

test('上行读取超时、取消与背压均停止读取，不等待慢取消钩子', { timeout: 1500 }, async () => {
  for (const status of [408, 499, 429]) {
    const abort = new AbortController();
    let cancelled = false;
    const body = new ReadableStream({
      start(controller) { controller.enqueue(first.slice(0, 1)); },
      cancel() {
        cancelled = true;
        return new Promise(() => {});
      },
    });
    const batch = readBatch(body, () => {
      if (status === 429) throw Object.assign(new Error('full'), { status });
      if (status === 499) abort.abort();
    }, abort.signal, 30);
    await assert.rejects(batch, { status });
    assert.equal(cancelled, true);
    assert.equal(body.locked, false);
  }
});

test('上行支持单字节分片，读取中断不交付已读的部分批次', async () => {
  let reserved = 0;
  const body = new ReadableStream({
    start(controller) {
      for (const byte of both) controller.enqueue(Uint8Array.of(byte));
      controller.close();
    },
  });
  assert.deepEqual(await readBatch(body, n => { reserved += n; }), [hello.buffer, data.buffer]);
  assert.equal(reserved, both.length);
  const broken = new ReadableStream({
    start(controller) { controller.enqueue(first); },
    pull(controller) { controller.error(new Error('request body interrupted')); },
  });
  await assert.rejects(readBatch(broken, () => {}), { status: 400 });
  assert.equal(broken.locked, false);
});

async function checkExpired(response) {
  assert.equal(response.status, 410);
  assert.deepEqual(await response.json(), { error: 'replay_window_expired' });
}

test('流式裁剪不同于 ACK：断流后拒绝缺帧重放，过期重连不抢占正常流', async () => {
  const http = new HttpTunnel(() => {});
  const payload = new ArrayBuffer(1024 * 1024);
  for (let i = 0; i < 3; i++) http.send(payload);
  const reader = http.down(0n).body.getReader();
  await readBytes(reader, keepalive);
  for (let i = 1; i <= 3; i++) {
    const { value } = await reader.read();
    assert.equal(new DataView(value.buffer).getBigUint64(1, true), BigInt(i));
  }
  await checkExpired(http.down(0n));
  http.send(data.buffer);
  await readBytes(reader, frame(1, 4, data));
  await reader.cancel();

  const poll = (ack, params = '') => http.poll(new URLSearchParams('wait_ms=0&' + params), ack);
  await checkExpired(await poll(0n));
  await checkExpired(await poll(1n, 'claim=1'));
  const resumed = await poll(2n, 'claim=1');
  assert.equal(new DataView(await resumed.arrayBuffer()).getBigUint64(1, true), 3n);
  http.ack(3n);
  http.ack(1n);
  assert.deepEqual(new Uint8Array(await (await poll(0n, 'rewind=1')).arrayBuffer()), frame(1, 4, data));
});

test('领取进度能跨过裁剪线，但过期的 rewind 不得破坏并发领取', async () => {
  const http = new HttpTunnel(() => {});
  const q = new URLSearchParams('claim=1&wait_ms=0');
  const payload = new ArrayBuffer(2 * 1024 * 1024);
  http.send(payload);
  assert.equal((await http.poll(q, 0n)).status, 200);
  const reader = http.down(0n).body.getReader();
  await readBytes(reader, keepalive);
  await reader.read();
  await reader.cancel();
  await checkExpired(await http.poll(new URLSearchParams('claim=1&rewind=1'), 0n));
  http.send(data.buffer);
  assert.deepEqual(new Uint8Array(await (await http.poll(q, 0n)).arrayBuffer()), second);
});

test('挂起的轮询被唤醒时再次检查裁剪线', async () => {
  const http = new HttpTunnel(() => {});
  const reader = http.down(0n).body.getReader();
  await readBytes(reader, keepalive);
  const streaming = reader.read();
  const waiting = http.poll(new URLSearchParams('wait_ms=1000'), 0n);
  http.send(new ArrayBuffer(2 * 1024 * 1024));
  http.send(data.buffer);
  await streaming;
  await checkExpired(await waiting);
  await reader.cancel();
});

test('已发送响应头的下行在未读帧被释放时显式报错，不以成功 EOF 掩盖丢帧', async () => {
  const http = new HttpTunnel(() => {});
  const reader = http.down(0n).body.getReader();
  await readBytes(reader, keepalive);
  const waiting = reader.read();
  http.send(data.buffer);
  http.dispose();
  await assert.rejects(waiting, /replay_window_expired/);
});

test('房间共享下行/乱序预算；补洞、ACK、关闭和重复释放正确归还额度', () => {
  const budget = new HttpBudget(first.length + data.length, 2);
  const a = new HttpTunnel(() => {}, budget);
  const b = new HttpTunnel(() => {}, budget);
  a.send(hello.buffer);
  b.uplink.push(2n, [data.buffer]);
  b.uplink.push(2n, [data.buffer]);
  assert.throws(() => b.uplink.push(3n, [new ArrayBuffer(0)]), { status: 413 });
  assert.throws(() => b.send(hello.buffer), { status: 413 });
  assert.equal(b.seq, 0n);
  assert.deepEqual(b.uplink.push(1n, []), [data.buffer]);
  a.ack(1n);
  b.send(hello.buffer);
  a.uplink.push(2n, [data.buffer]);
  a.close();
  b.close();
  const c = new HttpTunnel(() => {}, budget);
  assert.throws(() => c.uplink.push(2n, [new ArrayBuffer(4)]), { status: 413 });
  b.dispose();
  b.dispose();
  c.send(hello.buffer);
  assert.throws(() => c.send(data.buffer), { status: 413 });
  c.uplink.push(2n, [data.buffer]);
});

test('取消挂起的 poll 不抢占随后到达的帧，也不耗尽并发名额', { timeout: 2000 }, async () => {
  const http = new HttpTunnel(() => {});
  const query = new URLSearchParams('claim=1&wait_ms=500');
  const controllers = Array.from({ length: 16 }, () => new AbortController());
  const polls = controllers.map(({ signal }) => http.poll(query, 0n, signal));
  assert.equal((await http.poll(query, 0n)).status, 429);
  for (const controller of controllers) controller.abort();
  http.send(hello.buffer);
  for (const result of await Promise.all(polls)) assert.equal(result.status, 499);
  const response = await http.poll(query, 0n);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), first);
});

function checkBinary(res) {
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'application/octet-stream');
  assert.match(res.headers.get('cache-control'), /no-store/);
  assert.match(res.headers.get('cache-control'), /no-transform/);
  assert.equal(res.headers.get('x-accel-buffering'), 'no');
  assert.equal(JSON.parse(res.headers.get('x-kuku-relay-caps')).supports_http_tunnel, true);
}

function tunnel(mf, sid, role = 'host') {
  function request(action, params = {}, body, auth = headers) {
    const query = new URLSearchParams({ role, ...params });
    const method = action === 'up' || action === 'close' ? 'POST' : 'GET';
    return mf.dispatchFetch(`https://relay.test/v1/relay-http/${sid}/${action}?${query}`, {
      method, body, headers: auth, duplex: 'half',
    });
  }
  return {
    request,
    async up(body, params, status = 204) {
      const res = await request('up', params, body);
      assert.equal(res.status, status, await res.text());
    },
    async poll(params = {}) {
      const res = await request('poll', { wait_ms: 0, ...params });
      checkBinary(res);
      return new Uint8Array(await res.arrayBuffer());
    },
    async close() {
      assert.equal((await request('close')).status, 204);
    },
  };
}

// 每次只触发一段输出，读齐再发下一段；网络可以拆分任意一帧。
async function readBytes(reader, expected) {
  let offset = 0;
  while (offset < expected.length) {
    const { done, value } = await reader.read();
    assert.equal(done, false, '下行流提前结束');
    assert.deepEqual(new Uint8Array(value), expected.subarray(offset, offset + value.length));
    offset += value.length;
  }
}

test('KRP-HTTP v1 隧道', { timeout: 18_000 }, async t => {
  const mf = await start(t);
  const limit = { timeout: 4_000 };

  await t.test('所有操作独立鉴权，拒绝非法角色、孤立子流和畸形帧', limit, async () => {
    const host = tunnel(mf, 'auth');
    assert.deepEqual(await host.poll(), keepalive);
    for (const op of ['poll', 'down', 'up', 'close']) {
      const res = await host.request(op, {}, undefined, {});
      assert.equal(res.status, 401, op);
      await res.text();
    }
    assert.equal((await host.request('poll', { role: 'viewer', wait_ms: 0 })).status, 400);
    assert.equal((await tunnel(mf, 'missing__media').request('poll', { wait_ms: 0 })).status, 403);
    await host.up(first.slice(0, 12), {}, 400);
    await host.up(first.slice(0, -1), {}, 400);
    await host.up(first, { seq: 66 }, 410);
    await host.close();
  });

  await t.test('按批次重排、去重；轮询支持重读、独占领取、回退和确认', limit, async () => {
    const host = tunnel(mf, 'order');
    const controller = tunnel(mf, 'order', 'controller');
    assert.deepEqual(await host.poll(), keepalive);
    await controller.up(second, { seq: 2 });
    await controller.up(second, { seq: 2 });
    assert.deepEqual(await host.poll(), keepalive);
    // 上行帧内序号不是批次号，下行从 1 独立编号；保活不占序号。
    const batch = Uint8Array.of(...keepalive, ...frame(1, 0x100000001n, hello));
    await controller.up(batch, { seq: 1 });
    await controller.up(batch, { seq: 1 });
    await host.up(first, { seq: 66, ack: 1 }, 410);
    assert.deepEqual(await host.poll(), both);
    assert.deepEqual(await host.poll({ claim: 1 }), both);
    assert.deepEqual(await host.poll({ claim: 1 }), keepalive);
    assert.deepEqual(await host.poll(), both);
    assert.deepEqual(await host.poll({ claim: 1, rewind: 1, ack: 1 }), second);
    assert.deepEqual(await host.poll({ claim: 1, rewind: 1 }), second);
    await host.up(undefined, { ack: 2 });
    assert.deepEqual(await host.poll(), keepalive);
    await controller.close();
  });

  await t.test('HTTP 提前帧按序回放，严格限制 16 条及 64 KiB', limit, async () => {
    const host = tunnel(mf, 'early-http');
    const controller = tunnel(mf, 'early-http', 'controller');
    await host.up(both);
    assert.deepEqual(await controller.poll(), both);
    await host.close();
    const many = tunnel(mf, 'early-count');
    await many.up(Buffer.concat(Array(16).fill(first)));
    await many.up(frame(1), {}, 410);
    assert.deepEqual(await many.poll(), eof);
    const large = tunnel(mf, 'early-size');
    const payload = new Uint8Array(65536);
    payload[0] = 0x7f;
    await large.up(frame(1, 0, payload));
    await large.up(first, {}, 410);
    assert.deepEqual(await large.poll(), eof);
  });

  await t.test('流式下行先保活，实时传输，重连替换旧流，关闭后收到 EOF', limit, async () => {
    const host = tunnel(mf, 'stream');
    const controller = tunnel(mf, 'stream', 'controller');
    const res = await host.request('down');
    checkBinary(res);
    const reader = res.body.getReader();
    await readBytes(reader, keepalive);
    await controller.up(both);
    await readBytes(reader, both);
    const next = await host.request('down', { ack: 1 });
    checkBinary(next);
    const resumed = next.body.getReader();
    await readBytes(resumed, Uint8Array.of(...keepalive, ...second));
    assert.equal((await reader.read()).done, true);
    await controller.close();
    await readBytes(resumed, eof);
    assert.equal((await resumed.read()).done, true);
  });

  await t.test('流式断线后轮询和重连均报告过期，边界 ACK 可继续读取', limit, async () => {
    const host = tunnel(mf, 'expired');
    const controller = tunnel(mf, 'expired', 'controller');
    const reader = (await host.request('down')).body.getReader();
    await readBytes(reader, keepalive);
    const payload = new Uint8Array(2 * 1024 * 1024);
    payload[0] = 0x7f;
    const large = frame(1, 1, payload);
    await controller.up(large);
    await readBytes(reader, large);
    await reader.cancel();
    await controller.up(first);
    await checkExpired(await host.request('poll', { wait_ms: 0 }));
    await checkExpired(await host.request('down'));
    assert.deepEqual(await host.poll({ ack: 1 }), frame(1, 2, hello));
    await host.close();
  });

  await t.test('HTTP 下行缓冲区满时上行收到原始 413，不误报隧道已关闭', limit, async () => {
    const host = tunnel(mf, 'buffer-full');
    const controller = tunnel(mf, 'buffer-full', 'controller');
    await host.poll();
    await controller.up(Buffer.concat(Array(4096).fill(frame(1))));
    const response = await controller.request('up', {}, first);
    assert.equal(response.status, 413);
    assert.deepEqual(await response.json(), { error: 'downlink full' });
    await host.close();
    await controller.close();
  });

  await t.test('HTTP 与 WS 混合配对，双向透传并拒绝明文', limit, async () => {
    const host = tunnel(mf, 'mixed');
    const res = await mf.dispatchFetch('https://relay.test/v1/relay/mixed?role=controller', {
      headers: { ...headers, Upgrade: 'websocket' },
    });
    assert.equal(res.status, 101);
    const ws = res.webSocket;
    ws.accept();
    const message = once(ws, 'message');
    await host.up(first);
    assert.deepEqual(new Uint8Array((await message)[0].data), hello);
    const pending = host.poll({ wait_ms: 1500 });
    ws.send(data.buffer);
    assert.deepEqual(await pending, frame(1, 1, data));
    const closed = once(ws, 'close');
    await host.up(frame(1, 0, [0x7c, 1]), {}, 403);
    assert.equal((await closed)[0].code, 4403);
    await tunnel(mf, 'plaintext').up(frame(2, 0, [65]), {}, 403);
  });

  await t.test('WS 到 HTTP 保持 8 MiB 帧完整，EOF 另发，超限按 1009 关闭', limit, async () => {
    const host = tunnel(mf, 'mixed-size');
    await host.poll();
    const { webSocket: ws } = await mf.dispatchFetch(
      'https://relay.test/v1/relay/mixed-size?role=controller',
      { headers: { ...headers, Upgrade: 'websocket' } },
    );
    ws.accept();
    const payload = new Uint8Array(8 * 1024 * 1024 + 1);
    payload[0] = 0x7f;
    payload[payload.length - 2] = 0xaa;
    const closed = once(ws, 'close');
    ws.send(payload.buffer.slice(0, -1));
    ws.send(payload.buffer);
    const [event] = await closed;
    assert.equal(event.code, 1009);
    assert.match(event.reason, /HTTP message too large/);
    const result = await host.poll({ claim: 1 });
    assert.equal(result.length, 8 * 1024 * 1024 + 13);
    assert.deepEqual(result, frame(1, 1, payload.subarray(0, -1)));
    assert.deepEqual(await host.poll({ claim: 1, ack: 1 }), eof);
  });

  await t.test('同一隧道的持续上行不消耗每分钟 120 次准入配额', { timeout: 7_000 }, async () => {
    const host = tunnel(mf, 'traffic');
    const controller = tunnel(mf, 'traffic', 'controller');
    await host.poll();
    await controller.up(first);
    for (let i = 0; i < 16; i++) {
      await Promise.all(Array.from({ length: 8 }, () => controller.up(keepalive)));
    }
    await controller.up(second);
    assert.deepEqual(await host.poll(), both);
    await host.close();
  });

  await t.test('非法 ACK 不能注册主房间，已收到 EOF 的房间能立即重连', limit, async () => {
    const host = tunnel(mf, 'restart');
    const controller = tunnel(mf, 'restart', 'controller');
    const media = tunnel(mf, 'restart__media');
    assert.equal((await host.request('poll', { ack: 1, wait_ms: 0 })).status, 400);
    assert.equal((await media.request('poll', { wait_ms: 0 })).status, 403);
    await host.poll();
    await controller.up(first);
    assert.deepEqual(await host.poll(), first);
    await controller.close();
    assert.deepEqual(await host.poll({ ack: 1 }), eof);
    await host.up(second, { seq: 1 });
    assert.deepEqual(await controller.poll(), frame(1, 1, data));
    await controller.close();
    await host.close();
  });

  await t.test('首批上行读取中关闭并重连，旧上传不能向新连接注入帧', limit, async () => {
    const host = tunnel(mf, 'delayed-up');
    const controller = tunnel(mf, 'delayed-up', 'controller');
    await controller.poll();
    let writer;
    const body = new ReadableStream({
      start(stream) {
        writer = stream;
        stream.enqueue(first.slice(0, 1));
      },
    });
    const pending = host.request('up', {}, body);
    // 给回环代理时间送达请求头和首字节，故意延迟发送本批剩余字节。
    await new Promise(resolve => setTimeout(resolve, 200));
    await host.close();
    await host.up(second);
    writer.enqueue(first.slice(1));
    writer.close();
    const stale = await pending;
    assert.equal(stale.status, 410, await stale.text());
    assert.deepEqual(await controller.poll(), frame(1, 1, data));
    await host.close();
  });

  await t.test('同端点最多 8 路上行读取，慢请求不阻塞对端，结束后释放名额', limit, async () => {
    const host = tunnel(mf, 'slow-upload');
    const controller = tunnel(mf, 'slow-upload', 'controller');
    await host.poll();
    const writers = [];
    const uploads = Array.from({ length: 8 }, () => host.request('up', {}, new ReadableStream({
      start(writer) {
        writers.push(writer);
        writer.enqueue(keepalive.slice(0, 1));
      },
    })));
    await new Promise(resolve => setTimeout(resolve, 200));
    try {
      await host.up(keepalive, {}, 429);
      await controller.up(first);
      assert.deepEqual(await host.poll(), first);
    } finally {
      for (const writer of writers) {
        writer.enqueue(keepalive.slice(1));
        writer.close();
      }
    }
    for (const response of await Promise.all(uploads)) assert.equal(response.status, 204);
    await host.up(first);
    assert.deepEqual(await controller.poll(), first);
    await host.close();
  });

  await t.test('HTTP 主桥关闭时结束子流，挂起的 poll 收到 EOF', limit, async () => {
    const main = tunnel(mf, 'tree');
    await main.poll();
    await tunnel(mf, 'tree', 'controller').up(keepalive);
    const media = tunnel(mf, 'tree__media');
    await media.poll();
    await tunnel(mf, 'tree__media', 'controller').up(first);
    assert.deepEqual(await media.poll(), first);
    const pending = media.poll({ wait_ms: 1500, ack: 1 });
    await main.close();
    assert.deepEqual(await pending, eof);
  });

  await t.test('对端关闭提前唤醒空闲回收，未读取 EOF 的端点过期后可以重连', { timeout: 8000 }, async () => {
    const host = tunnel(mf, 'reap');
    const controller = tunnel(mf, 'reap', 'controller');
    await host.poll();
    await controller.up(first);
    await controller.close();
    await host.up(first, {}, 410);
    await new Promise(resolve => setTimeout(resolve, 5400));
    await host.up(second);
    assert.deepEqual(await controller.poll(), frame(1, 1, data));
    await host.close();
  });
});
