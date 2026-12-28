import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import test from 'node:test';
import { start, headers, hibernate } from './fixture.js';

const base = 'https://relay.test/v1/self-hosted/';

function post(mf, path, data) {
  return mf.dispatchFetch(base + path, {
    method: 'POST',
    headers: { ...headers, 'content-type': 'application/json' },
    body: JSON.stringify(data),
  });
}

async function lookup(mf, target) {
  const result = await post(mf, 'punch', { target });
  assert.equal(result.status, 200);
  assert.equal(result.headers.get('cache-control'), 'no-store');
  const body = await result.json();
  assert.equal(body.ok, true);
  assert.equal(body.punched, false);
  assert.deepEqual(body.host_addrs, body.peer?.wan_addrs ?? []);
  return body.peer;
}

test('announce 与 Rust 的设备码算法一致，精确设备 ID 优先，未命中不返回其他设备', async t => {
  const mf = await start(t);
  const registration = { device_id: ' desk ', room_id: 'Main-1', public_key_hex: 'AB'.repeat(32) };
  const reply = await post(mf, 'announce', registration);
  assert.equal((await reply.json()).peer_code, '600708937');
  await post(mf, 'announce', { device_id: 'desk', display_name: '办公室' });
  await post(mf, 'announce', { device_id: 'other', room_id: 'desk' });
  for (const target of ['desk', '600 708-937', 'main-1', 'Main1']) {
    const peer = await lookup(mf, target);
    assert.equal(peer.device_id, 'desk');
    assert.equal(peer.display_name, '办公室');
    assert.equal(peer.public_key_hex, 'ab'.repeat(32));
  }
  assert.equal(await lookup(mf, 'unknown'), undefined);
});

async function signal(mf) {
  const res = await mf.dispatchFetch(base + 'signal', { headers: { ...headers, Upgrade: 'websocket' } });
  assert.equal(res.status, 101);
  const ws = res.webSocket;
  ws.accept();
  return ws;
}

test('未登记设备也能定向识别等待中的主房间', async t => {
  const mf = await start(t);
  const res = await mf.dispatchFetch('https://relay.test/v1/relay/123456?role=host', {
    headers: { ...headers, Upgrade: 'websocket' },
  });
  const ws = res.webSocket;
  ws.accept();
  const result = await post(mf, 'punch', { target: '123-456' });
  assert.equal((await result.json()).standby_room_waiting, true);
  ws.close();
});

test('HTTP 满额后允许续报，独立信令的精确 ID 优先于 HTTP 房间别名', async t => {
  const mf = await start(t);
  for (let i = 0; i < 64; i++) {
    assert.equal((await post(mf, 'announce', { device_id: 'dev-' + i })).status, 200);
  }
  const ws = await signal(mf);
  t.after(() => ws.close());
  const registration = { device_id: 'live', room_id: 'office' };
  await exchange(ws, 'register_host', { registration });
  await hibernate(mf, 'Directory', 'private');
  const update = { device_id: 'dev-0', room_id: 'live', peer_code: '987654321' };
  assert.equal((await post(mf, 'announce', update)).status, 200);
  assert.equal((await post(mf, 'announce', registration)).status, 503);
  assert.equal((await lookup(mf, 'dev-0')).room_id, 'live');
  assert.equal((await lookup(mf, '987-654-321')).device_id, 'dev-0');
  assert.equal((await lookup(mf, 'live')).room_id, 'office');
  assert.equal((await lookup(mf, 'OFFICE')).device_id, 'live');
});

async function receive(ws) {
  const message = await new Promise(resolve => ws.addEventListener('message', resolve, { once: true }));
  return JSON.parse(message.data);
}

function exchange(ws, type, payload) {
  const reply = receive(ws);
  ws.send(JSON.stringify({ type, payload }));
  return reply;
}

test('节点池将超慢的主机 RTT 限制到 30 秒，过期样本不当作低延迟', async t => {
  const mf = await start(t);
  const device_id = 'slow-host';
  for (const [rtt, expected] of [[30_000, 30_000], [45_000, 30_000], [90_000, 30_000]]) {
    assert.equal((await post(mf, 'announce', { device_id, relay_rtt_ms: rtt })).status, 200);
    const info = await (await post(mf, 'punch', { target: device_id })).json();
    assert.equal(info.host_rtt_ms, expected);
  }
});

test('signal 注册和心跳只更新本连接的地址，休眠后定向查询不泄露扩展字段', async t => {
  const mf = await start(t);
  const ws = await signal(mf);
  try {
    const registration = {
      device_id: 'desktop', peer_code: '123-456 789', room_id: 'desk:1',
      public_key_hex: 'ab'.repeat(32), requires_pin: true, node_kind: 'desktop_agent',
      lan_addrs: ['192.168.0.1:17590'], wan_addrs: ['udp://198.51.100.1:17590'],
      targets: [{ kind: 'desktop' }], extra: 'x'.repeat(50_000),
    };
    const registered = await exchange(ws, 'register_host', { registration });
    assert.equal(registered.type, 'registered');
    assert.equal(registered.payload.peer_code, '123456789');
    assert.equal(typeof registered.payload.server_time_ms, 'number');
    assert.deepEqual((await lookup(mf, '123456789')).targets, registration.targets);
    await hibernate(mf, 'Directory', 'private');
    const targets = [{ kind: 'desktop', fps_cap: 144 }];
    const ack = await exchange(ws, 'heartbeat', { device_id: 'desktop', targets, relay_rtt_ms: 42, relay_load_percent: 100 });
    assert.equal(ack.type, 'heartbeat_ack');
    const metrics = await (await post(mf, 'punch', {target: '123456789'})).json();
    assert.equal(metrics.host_rtt_ms, 42);
    assert.equal(metrics.relay_load_percent, 2);
    assert.equal(metrics.relay_load_kind, 'signal_slots');
    const peer = await lookup(mf, 'desk:1');
    assert.equal(peer.public_key_hex, registration.public_key_hex);
    assert.equal(peer.requires_pin, true);
    assert.equal(peer.last_seen_ms, ack.payload.server_time_ms);
    assert.deepEqual(peer.targets, targets);
    assert.deepEqual(peer.lan_addrs, registration.lan_addrs);
    assert.deepEqual(peer.wan_addrs, registration.wan_addrs);
    assert.equal(peer.extra, undefined);
    const large = await exchange(ws, 'heartbeat', {
      device_id: 'desktop', targets: [{ label: 'x'.repeat(2_048) }],
      lan_addrs: ['192.168.0.2:17590', 'invalid'], wan_addrs: [host, host],
    });
    assert.equal(large.type, 'heartbeat_ack');
    await hibernate(mf, 'Directory', 'private');
    await exchange(ws, 'heartbeat', { device_id: 'desktop', lan_addrs: [], wan_addrs: [] });
    const updated = await lookup(mf, 'desk:1');
    assert.deepEqual(updated.targets, []);
    assert.deepEqual(updated.lan_addrs, ['192.168.0.2:17590']);
    assert.deepEqual(updated.wan_addrs, [host]);
    const err = await exchange(ws, 'heartbeat', { device_id: 'other' });
    assert.equal(err.payload.code, 'peer_not_registered');
    assert.equal(await lookup(mf, 'other'), undefined);
  } finally {
    ws.close();
  }
});

test('HTTP 目录仅在已认证且命中目标时返回经过过滤的候选地址', async t => {
  const mf = await start(t);
  const registration = {
    device_id: 'desktop', lan_addrs: ['10.0.0.9:17590', 'invalid'],
    wan_addrs: [host, host, 'udp://0.0.0.0:55'], punch_token: '1122334455667788',
  };
  const ack = await (await post(mf, 'announce', registration)).json();
  assert.equal(ack.lan_addrs, undefined);
  assert.equal(ack.wan_addrs, undefined);
  const denied = await mf.dispatchFetch(base + 'punch', {
    method: 'POST', body: JSON.stringify({ target: 'desktop' }),
  });
  assert.equal(denied.status, 401);
  const peers = await mf.dispatchFetch(base + 'peers', { headers });
  assert.deepEqual((await peers.json()).peers, []);
  await hibernate(mf, 'Directory', 'private');
  assert.equal(await lookup(mf, 'unknown'), undefined);
  const peer = await lookup(mf, 'desktop');
  assert.deepEqual(peer.lan_addrs, ['10.0.0.9:17590']);
  assert.deepEqual(peer.wan_addrs, [host]);
  assert.equal(peer.punch_token, undefined);
  // 旧版 HTTP 续报只带 TCP 时，近期的 UDP 候选仍应排在前面。
  await post(mf, 'announce', { device_id: 'desktop', wan_addrs: ['198.51.100.10:17590'] });
  assert.deepEqual((await lookup(mf, 'desktop')).wan_addrs, [host, '198.51.100.10:17590']);
});

test('大量 IPv6 候选地址按附件预算截尾，保留两组首选地址和 UTF-8 资料', async t => {
  const mf = await start(t);
  const ws = await signal(mf);
  t.after(() => ws.close());
  const ips = prefix => Array.from({ length: 64 }, (_, i) =>
    prefix + '[2001:db8:abcd:1234:5678:9abc:def0:ffff]:' + (10000 + i));
  const registration = {
    device_id: 'desk', display_name: '🖥'.repeat(96), targets: [{ label: '桌面' }],
    lan_addrs: ips(''), wan_addrs: ips('udp://'),
  };
  assert.equal((await exchange(ws, 'register_host', { registration })).type, 'registered');
  await hibernate(mf, 'Directory', 'private');
  const peer = await lookup(mf, 'desk');
  assert.equal(peer.display_name, registration.display_name);
  assert.deepEqual(peer.targets, []);
  for (const field of ['lan_addrs', 'wan_addrs']) {
    assert.ok(peer[field].length > 0);
    assert.deepEqual(peer[field], registration[field].slice(0, peer[field].length));
  }
});

test('目录拒绝无效输入和过大消息，未注册的心跳不能续期', async t => {
  const mf = await start(t);
  assert.equal((await post(mf, 'punch', { target: ' ' })).status, 400);
  assert.equal((await post(mf, 'announce', { device_id: '设'.repeat(43) })).status, 400);
  assert.equal((await post(mf, 'announce', { device_id: 'a', targets: Array(65).fill({}) })).status, 400);
  assert.equal((await post(mf, 'announce', { device_id: 'a', extra: 'x'.repeat(65536) })).status, 413);
  const ws = await signal(mf);
  try {
    const err = await exchange(ws, 'heartbeat', { device_id: 'a' });
    assert.equal(err.payload.code, 'peer_not_registered');
  } finally {
    ws.close();
  }
});

test('重复注册保留同一设备的房间与公钥，休眠后心跳不回滚 HTTP 资料', async t => {
  const mf = await start(t);
  const ws = await signal(mf);
  const device_id = 'desk';
  const registration = { device_id, room_id: 'old', public_key_hex: 'ab'.repeat(32) };
  try {
    await exchange(ws, 'register_host', { registration });
    await exchange(ws, 'register_host', { registration: { device_id } });
    assert.equal((await lookup(mf, 'old')).public_key_hex, registration.public_key_hex);
    const update = {
      device_id, room_id: 'new', public_key_hex: 'cd'.repeat(32),
      display_name: '新名称', targets: [{ kind: 'desktop' }], wan_addrs: [host],
    };
    assert.equal((await post(mf, 'announce', update)).status, 200);
    await hibernate(mf, 'Directory', 'private');
    await exchange(ws, 'heartbeat', { device_id });
    const peer = await lookup(mf, 'new');
    for (const [field, value] of Object.entries(update)) assert.deepEqual(peer[field], value, field);
    await exchange(ws, 'heartbeat', { device_id, targets: [] });
    assert.deepEqual((await lookup(mf, 'new')).targets, []);
    await exchange(ws, 'register_host', { registration: { device_id: 'other' } });
    const other = await lookup(mf, 'other');
    assert.equal(other.room_id, undefined);
    assert.equal(other.public_key_hex, undefined);
  } finally {
    ws.close();
  }
});

const controller = 'udp://203.0.113.55:53100';
const host = 'udp://198.51.100.10:41201';

function ready(ws, session_id, host_addrs) {
  ws.send(JSON.stringify({ type: 'punch_hole_ready', payload: { session_id, host_addrs } }));
}

test('打洞按方向转发扁平扩展，无地址也能交换令牌和 NAT 提示', async t => {
  const mf = await start(t);
  const ws = await signal(mf);
  t.after(() => ws.close());
  await exchange(ws, 'register_host', { registration: { device_id: 'desk' } });
  const offers = [];
  const offerHint = { punch_token: 'fedcba9876543210', nat_kind: 'sym_dec', nat_stride: -64, hairpin: 'no' };
  const readyHint = { nat_kind: 'sym_inc', nat_stride: 64, hairpin: 'yes' };
  ws.addEventListener('message', event => {
    const { payload } = JSON.parse(event.data);
    offers.push(payload);
    ws.send(JSON.stringify({ type: 'punch_hole_ready', payload: {
      session_id: payload.session_id, ...readyHint, punch_token: '1234567890abcdef',
      peer: 'spoof', observed_ip: 'spoof', punched: false, private: 'ignore',
    } }));
  });
  for (const controller_addrs of [[controller], undefined]) {
    const body = await (await post(mf, 'punch', {
      target: 'desk', controller_addrs, ...offerHint, peer_addrs: [host], private: 'ignore',
    })).json();
    assert.equal(body.punched, true);
    const offer = offers.at(-1);
    assert.deepEqual(offer, {
      session_id: offer.session_id, controller_device_id: 'anonymous-controller',
      peer_addrs: controller_addrs ?? [], ...offerHint,
    });
    assert.deepEqual(body.host_addrs, []);
    assert.equal(body.peer.device_id, 'desk');
    for (const [k, v] of Object.entries(readyHint)) assert.equal(body[k], v);
    assert.notEqual(body.observed_ip, 'spoof');
    assert.equal(body.punch_token, undefined);
    assert.equal(body.private, undefined);
  }
  const invalid = await post(mf, 'punch', {
    target: 'desk', punch_token: '0'.repeat(16), nat_kind: 'invalid', nat_stride: 65,
    hairpin: true, ext: offerHint, private: 'ignore',
  });
  assert.equal((await invalid.json()).punched, false);
  assert.equal(offers.length, 2);
});

test('双方按 Worker 信令交换的候选地址用本机 UDP 双向直连', { timeout: 6000 }, async t => {
  async function bind() {
    const socket = createSocket('udp4');
    socket.bind(0, '127.0.0.1');
    await once(socket, 'listening');
    t.after(() => socket.close());
    return socket;
  }
  const address = socket => 'udp://127.0.0.1:' + socket.address().port;
  const mf = await start(t);
  const ws = await signal(mf);
  t.after(() => ws.close());
  const [a, b] = await Promise.all([bind(), bind()]);
  await exchange(ws, 'register_host', { registration: { device_id: 'udp-loop' } });
  const offer = receive(ws);
  const reply = post(mf, 'punch', { target: 'udp-loop', controller_addrs: [address(a)] });
  const { payload } = await offer;
  ready(ws, payload.session_id, [address(b)]);
  const response = await (await reply).json();
  assert.equal(response.punched, true);
  const destA = new URL(payload.peer_addrs[0]);
  const destB = new URL(response.host_addrs[0]);
  assert.equal(destA.href, address(a));
  assert.equal(destB.href, address(b));
  const onA = once(a, 'message');
  const onB = once(b, 'message');
  a.send('a-to-b', Number(destB.port), destB.hostname);
  b.send('b-to-a', Number(destA.port), destA.hostname);
  assert.equal((await onA)[0].toString(), 'b-to-a');
  assert.equal((await onB)[0].toString(), 'a-to-b');
});

test('定向打洞匹配连接和会话，只在本次响应中返回新地址', { timeout: 5000 }, async t => {
  const mf = await start(t);
  const ws = await signal(mf);
  const other = await signal(mf);
  try {
    const registration = { device_id: 'office', room_id: 'desk', wan_addrs: ['198.51.100.1:1000'] };
    await exchange(ws, 'register_host', { registration });
    await exchange(other, 'register_host', { registration: { device_id: 'other' } });
    await hibernate(mf, 'Directory', 'private');
    const offer = receive(ws);
    const result = post(mf, 'punch', {
      target: 'desk', session_id: 'try-1', controller_device_id: ' ctrl ',
      controller_addrs: [controller, controller, 'invalid'],
    });
    const { type, payload } = await offer;
    assert.equal(type, 'punch_hole_offer');
    assert.match(payload.session_id, /^shp-try-1-[0-9a-f]{16}$/);
    assert.deepEqual(payload.peer_addrs, [controller]);
    assert.equal(payload.controller_device_id, 'ctrl');
    ready(other, payload.session_id, ['198.51.100.20:1000']);
    await exchange(other, 'heartbeat', { device_id: 'other' });
    ready(ws, 'wrong-session', ['198.51.100.21:1000']);
    const error = await exchange(ws, 'punch_hole_ready', {
      session_id: payload.session_id, host_addrs: Array(65).fill(host),
    });
    assert.equal(error.payload.code, 'bad_envelope');
    ready(ws, payload.session_id, [host, host, 'invalid', '198.51.100.10:17590']);
    const response = await result;
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.punched, true);
    assert.deepEqual(body.host_addrs, [host, '198.51.100.10:17590', ...registration.wan_addrs]);
    assert.deepEqual(body.peer.wan_addrs, body.host_addrs);
    assert.deepEqual((await lookup(mf, 'desk')).wan_addrs, registration.wan_addrs);
  } finally {
    ws.close();
    other.close();
  }
});

test('同一房间并发打洞按会话匹配反序应答', { timeout: 5000 }, async t => {
  const mf = await start(t);
  const ws = await signal(mf);
  try {
    await exchange(ws, 'register_host', { registration: { device_id: 'desk' } });
    const offers = [];
    const addresses = { first: host, second: 'udp://198.51.100.10:41202' };
    ws.addEventListener('message', event => {
      offers.push(JSON.parse(event.data).payload);
      if (offers.length === 2) {
        for (const { session_id, controller_device_id } of offers.reverse()) {
          ready(ws, session_id, [addresses[controller_device_id]]);
        }
      }
    });
    await Promise.all(Object.entries(addresses).map(async ([controller_device_id, expected]) => {
      const result = await post(mf, 'punch', {
        target: 'desk', session_id: 'same', controller_device_id, controller_addrs: [controller],
      });
      assert.deepEqual((await result.json()).host_addrs, [expected]);
    }));
    assert.notEqual(offers[0].session_id, offers[1].session_id);
  } finally {
    ws.close();
  }
});

test('打洞超时、设备切换和信令断开均回退目录结果，迟到应答无效', { timeout: 5000 }, async t => {
  const mf = await start(t);
  const ws = await signal(mf);
  const registration = { device_id: 'desk' };
  await exchange(ws, 'register_host', { registration });
  const punch = target => post(mf, 'punch', { target, controller_addrs: [controller] });
  const expectFallback = async result => {
    const body = await (await result).json();
    assert.equal(body.punched, false);
    assert.deepEqual(body.host_addrs, []);
    assert.deepEqual(body.peer.wan_addrs, []);
  };
  const first = receive(ws);
  const timedOut = punch('desk');
  const { payload } = await first;
  assert.match(payload.session_id, /^shp-p2p-[0-9a-f]{16}$/);
  assert.equal(payload.controller_device_id, 'anonymous-controller');
  await expectFallback(timedOut);
  ready(ws, payload.session_id, [host]);
  assert.deepEqual((await lookup(mf, 'desk')).wan_addrs, []);
  const second = receive(ws);
  const switched = punch('desk');
  const secondId = (await second).payload.session_id;
  await exchange(ws, 'register_host', { registration: { device_id: 'new' } });
  ready(ws, secondId, [host]);
  await expectFallback(switched);
  const third = receive(ws);
  const closed = punch('new');
  await third;
  ws.close();
  await expectFallback(closed);
});

test('重复注册释放旧连接、结束在途打洞，休眠后只有新连接接收有效 offer', { timeout: 5000 }, async t => {
  const mf = await start(t);
  const old = await signal(mf);
  const ws = await signal(mf);
  try {
    const registration = { device_id: 'desk' };
    await exchange(old, 'register_host', { registration: { ...registration, room_id: 'office' } });
    const offer = receive(old);
    const pending = post(mf, 'punch', { target: 'desk', controller_addrs: [controller] });
    assert.equal((await offer).type, 'punch_hole_offer');
    const closed = once(old, 'close');
    await exchange(ws, 'register_host', { registration });
    assert.equal((await closed)[0].code, 1000);
    assert.equal((await (await pending).json()).punched, false);
    await hibernate(mf, 'Directory', 'private');
    let offers = 0;
    ws.addEventListener('message', event => {
      const frame = JSON.parse(event.data);
      if (frame.type === 'punch_hole_offer') {
        offers++;
        ready(ws, frame.payload.session_id, [host]);
      }
    });
    for (const controller_addrs of [[], ['invalid'], [controller]]) {
      const reply = await post(mf, 'punch', { target: 'office', controller_addrs });
      assert.equal((await reply.json()).punched, controller_addrs[0] === controller);
    }
    assert.equal(offers, 1);
  } finally {
    old.close();
    ws.close();
  }
});
