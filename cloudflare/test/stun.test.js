import test from 'node:test';
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { mappedAddress, probe } from '../stun.js';
import { sanitizeAddresses } from '../src/protocol.js';

test('实际本机 UDP Binding：忽略错误事务，解析有填充属性的 IPv4 响应', async t => {
  const server = createSocket('udp4');
  server.bind(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  server.on('message', (req, peer) => {
    assert.equal(req.length, 20);
    assert.equal(req.subarray(0, 8).toString('hex'), '000100002112a442');
    const ok = Buffer.concat([req, Buffer.from('80220001610000000020000800012c84e112a643', 'hex')]);
    ok.writeUInt16BE(0x0101);
    ok.writeUInt16BE(20, 2);
    const stale = Buffer.from(ok);
    stale[8] ^= 1;
    stale[39] ^= 1;
    server.send(stale, peer.port, peer.address);
    server.send(ok, peer.port, peer.address);
  });
  assert.equal(await probe('127.0.0.1', server.address().port), '192.0.2.1:3478');
});

test('IPv6 映射与 UDP 直连候选过滤', () => {
  const req = Buffer.from('000100002112a442000000000000000000000000', 'hex');
  const reply = Buffer.from('010100182112a4420000000000000000000000000020001400022c840113a9fa000000000000000000000001', 'hex');
  assert.equal(mappedAddress(reply, req), '[2001:db8::1]:3478');
  assert.equal(mappedAddress(reply.subarray(0, -4), req), undefined);
  assert.deepEqual(sanitizeAddresses([
    'udp://[2001:0db8::1]:00080', 'udp://[2001:db8::1]:80', '0.0.0.0:9', '[::]:1',
    '[ff02::1]:42', 'udp://224.0.0.1:9', 'example.org:1', '127.0.0.1:0', '192.0.2.1:3478',
  ], 12), ['udp://[2001:db8::1]:80', '192.0.2.1:3478']);
});
