import assert from 'node:assert/strict';
import test from 'node:test';
import WebSocket from 'ws';
import { once } from 'node:events';
import { start, headers, hibernate } from './fixture.js';

// 升级时就可能收到提前帧；先监听，并让消息和关闭共用一个有序队列。
function observe(socket, label) {
  const events = new ReadableStream({
    start(queue) {
      socket.addEventListener('message', event => queue.enqueue(event));
      socket.addEventListener('close', event => queue.enqueue(event));
      socket.addEventListener('error', event => queue.error(event.error));
    },
  }).getReader();
  return {
    send: data => socket.send(data),
    close: () => socket.close(1000),
    async frame(expected) {
      const { value } = await events.read();
      assert.equal(value.type, 'message', `${label} 意外关闭：${value.code}`);
      assert.deepEqual(new Uint8Array(value.data), expected, label);
    },
    async closed(code) {
      const { value } = await events.read();
      assert.equal(value.type, 'close', `${label} 关闭前收到意外数据`);
      assert.notEqual(value.code, 1006, `${label} 异常断开`);
      if (code !== undefined) assert.equal(value.code, code, label);
    },
  };
}

test('WSS 中继', { timeout: 28_000 }, async t => {
  const mf = await start(t);
  const upgrade = (sid, role, auth = headers) =>
    mf.dispatchFetch(`https://relay.test/v1/relay/${sid}?role=${role}`, {
      headers: { ...auth, Upgrade: 'websocket' },
    });

  async function connect(sid, role) {
    // 通过真实回环 TCP 验证握手。收到关闭帧后最多等 300ms 收尾，不等待默认 30s 的 FIN。
    const url = `ws://${(await mf.ready).host}/v1/relay/${sid}?role=${role}`;
    const ws = new WebSocket(url, { headers, closeTimeout: 300, handshakeTimeout: 3000 });
    const client = observe(ws, `${sid} ${role}`);
    const [[res]] = await Promise.all([once(ws, 'upgrade'), once(ws, 'open')]);
    assert.equal(res.statusCode, 101);
    const caps = JSON.parse(res.headers['x-kuku-relay-caps']);
    assert.equal(caps.protocol_version, 2);
    assert.equal(caps.tls_enabled, true);
    assert.equal(caps.supports_udp_fast, false);
    return client;
  }

  async function pair(sid) {
    const host = await connect(sid, 'host');
    const controller = await connect(sid, 'controller');
    return { host, controller };
  }

  const limit = { timeout: 5_000 };
  await t.test('升级前拒绝未授权、非法参数和孤立子通道', limit, async () => {
    for (const [sid, role, auth, status] of [
      ['room', 'controller', {}, 401],
      ['room', 'host', { 'x-kuku-relay-key': 'wrong-key' }, 401],
      ['room', 'viewer', headers, 400],
      ['bad%20room', 'host', headers, 400],
      ['a'.repeat(129), 'host', headers, 400],
      ['orphan__media', 'host', headers, 403],
    ]) {
      const res = await upgrade(sid, role, auth);
      assert.equal(res.status, status, `${sid} ${role}`);
      await res.text();
    }
  });

  await t.test('按序交付提前发送的帧，双向透传握手和密文', limit, async () => {
    const controller = await connect('early', 'controller');
    const hello = Uint8Array.of(0x7e, 0x01, 0xaa);
    const first = Uint8Array.of(0x7f, 0, 1);
    const second = Uint8Array.of(0x7f, 0, 2);
    controller.send(hello);
    controller.send(first);
    const host = await connect('early', 'host');
    controller.send(second);
    await host.frame(hello);
    await host.frame(first);
    await host.frame(second);

    const reply = Uint8Array.of(0x7e, 0x02, 0xbb);
    const data = Uint8Array.of(0x7f, 0xff, 0x80, 0);
    host.send(reply);
    host.send(data);
    await controller.frame(reply);
    await controller.frame(data);
    controller.close();
    await host.closed();
  });

  await t.test('休眠后恢复主子通道，备用 host 离开不干扰主桥，主桥关闭时联动断开', limit, async () => {
    const main = await pair('live');
    const media = await pair('live__media_0');
    await hibernate(mf, 'RelayRoom', 'live');
    const standby = await connect('live', 'host');
    standby.close();
    await standby.closed();

    const bind = Uint8Array.of(0x7e, 0x11, 0xcc);
    const ack = Uint8Array.of(0x7e, 0x12, 0xdd);
    media.controller.send(bind);
    await media.host.frame(bind);
    media.host.send(ack);
    await media.controller.frame(ack);

    const control = Uint8Array.of(0x7f, 1, 2);
    const video = Uint8Array.of(0x7f, 3, 4);
    main.host.send(control);
    media.host.send(video);
    await main.controller.frame(control);
    await media.controller.frame(video);
    main.host.close();
    await Promise.all([main.controller.closed(), media.controller.closed(), media.host.closed()]);
  });

  await t.test('等待队列休眠后仍按 FIFO 配对，不同对之间消息隔离', limit, async () => {
    const first = await connect('fifo', 'controller');
    const second = await connect('fifo', 'controller');
    const a = Uint8Array.of(0x7f, 1);
    const b = Uint8Array.of(0x7f, 2);
    first.send(a);
    second.send(b);
    await hibernate(mf, 'RelayRoom', 'fifo');
    const one = await connect('fifo', 'host');
    const two = await connect('fifo', 'host');
    await one.frame(a);
    await two.frame(b);
    one.close();
    await first.closed();
    two.send(b);
    await second.frame(b);
    two.close();
    await second.closed();
  });

  await t.test('提前帧总量限制', limit, async () => {
    const host = await connect('too-early', 'host');
    const bytes = new Uint8Array(65536);
    bytes[0] = 0x7f;
    host.send(bytes);
    host.send(Uint8Array.of(0x7f));
    await host.closed(1009);
  });

  await t.test('纯 WS 仍能整帧转发 16 MiB 密文', limit, async () => {
    const { host, controller } = await pair('ws-size');
    const payload = new Uint8Array(16 * 1024 * 1024);
    payload[0] = 0x7f;
    payload[payload.length - 1] = 0xaa;
    host.send(payload);
    await controller.frame(payload);
    host.close();
    await controller.closed();
  });

  for (const [name, payload] of [
    ['text', 'hello'],
    ['weak', Uint8Array.of(0x7d, 1, 2)],
    ['clear', Uint8Array.of(0x7c, 1, 2)],
    ['invalid-opcode', Uint8Array.of(0x7e, 0x99)],
    ['oversized-handshake', Uint8Array.of(0x7e, 1, ...new Uint8Array(63))],
  ]) {
    await t.test(`禁止转发 ${name}，对端收到 4403`, limit, async () => {
      const { host, controller } = await pair(name);
      host.send(payload);
      await controller.closed(4403);
    });
  }

  await t.test('配对前也拒绝明文', limit, async () => {
    const controller = await connect('pending', 'controller');
    controller.send('hello');
    await controller.closed(4403);
  });

  await t.test('controller 等待 host 约 7.5 秒后收到 4408', { timeout: 12_000 }, async () => {
    const startTime = performance.now();
    const controller = await connect('timeout', 'controller');
    await controller.closed(4408);
    assert.ok(performance.now() - startTime >= 7_000, '控制端等待过早结束');
  });
});
