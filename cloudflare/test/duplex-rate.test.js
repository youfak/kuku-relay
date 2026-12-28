import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import WebSocket from 'ws';
import { headers, start } from './fixture.js';
import { encodeFrame } from '../src/wire.js';

const frame = n => {
  const data = new Uint8Array(n);
  data[0] = 0x7f;
  return data.buffer;
};

test('收发共享设备额度：WS 接收端限速、HTTP 拒绝不推进序号、同设备只扣一次', { timeout: 15_000 }, async t => {
  const secret = 'fixture-duplex-rate-admin-1234567890';
  const mf = await start(t, undefined, { KUKU_ADMIN_KEY: secret });
  const base = (await mf.ready).origin;
  const issue = async label => {
    const r = await fetch(base + '/admin/api/issue', {
      method: 'POST', headers: { authorization: 'Bearer ' + secret, 'content-type': 'application/json' },
      body: JSON.stringify({ label, rateKbps: 1 }),
    });
    assert.equal(r.status, 200);
    return { 'x-kuku-relay-key': (await r.json()).token };
  };
  const ws = async (role, auth) => {
    const s = new WebSocket(base.replace('http:', 'ws:') + '/v1/relay/rate-ws?role=' + role, {
      headers: auth, closeTimeout: 300, handshakeTimeout: 3000,
    });
    t.after(() => s.terminate());
    await once(s, 'open');
    return s;
  };
  const receiver = await ws('controller', await issue('WS 接收'));
  const sender = await ws('host', headers);
  const closed = Promise.all([once(receiver, 'close'), once(sender, 'close')]);
  sender.send(frame(512));
  assert.deepEqual((await closed).map(([code]) => code), [4429, 4429]);

  async function scenario(room, source, dest) {
    const path = base + '/v1/relay-http/' + room;
    const poll = () => fetch(path + '/poll?role=controller&wait_ms=0', { headers: dest });
    const upload = n => fetch(path + '/up?role=host&seq=1', {
      method: 'POST', headers: source, body: encodeFrame(1, 1n, frame(n)),
    });
    assert.equal((await poll()).status, 200);
    assert.equal((await upload(512)).status, 429);
    const duplicate = await Promise.all([upload(100), upload(100)]);
    assert.deepEqual(duplicate.map(r => r.status), [204, 204]);
    for (let i = 0; i < 2; i++) {
      assert.deepEqual(new Uint8Array(await (await poll()).arrayBuffer()), encodeFrame(1, 1n, frame(100)));
    }
  }
  await scenario('rate-http', headers, await issue('HTTP 接收'));
  const same = await issue('共用凭据');
  await scenario('rate-same', same, same);
});
