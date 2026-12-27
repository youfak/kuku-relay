import assert from 'node:assert/strict';
import test from 'node:test';
import { splitSession } from '../src/protocol.js';
import { decodeBatch, encodeFrame, EOF, Uplink } from '../src/wire.js';

const data = (...bytes) => Uint8Array.of(...bytes).buffer;

test('与 Rust 的子流分隔规则一致，保留主会话中的双下划线', () => {
  for (const sid of ['__leading__audio', 'sess___triple', 'trailing__', 'sid__' + 'x'.repeat(33)]) {
    assert.deepEqual(splitSession(sid), { base: sid, lane: '' });
  }
  assert.deepEqual(splitSession('room__prod__media'), { base: 'room__prod', lane: 'media' });
  assert.deepEqual(splitSession('room__prod__plg_files'), { base: 'room__prod', lane: 'plg_files' });
});

test('KRP-HTTP 使用小端 u64 序号和 u32 长度，控制帧默认全零字段', () => {
  const wire = encodeFrame(1, 0xfedcba9876543210n, Uint8Array.of(0x7f, 0xaa).buffer);
  assert.deepEqual(wire, Uint8Array.of(
    1, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 2, 0, 0, 0, 0x7f, 0xaa,
  ));
  assert.deepEqual(encodeFrame(0), new Uint8Array(13));
  assert.deepEqual(encodeFrame(0xff), Uint8Array.of(0xff, ...new Uint8Array(12)));
});

test('上行跳过保活与保留类型，透传扩展帧并区分空帧和 EOF', () => {
  const body = Buffer.concat([
    Buffer.of(42),
    ...[0, 3, 15, 128, 254].map(kind => encodeFrame(kind, 0n, data(0))),
    encodeFrame(1),
    encodeFrame(16, 99n, data(0x7e, 1)),
    encodeFrame(127, 1n, data(0x7f, 2)),
    encodeFrame(255),
    Buffer.of(43),
  ]);
  const frames = decodeBatch(body.subarray(1, -1));
  body.fill(0);
  assert.deepEqual(frames, [data(), data(0x7e, 1), data(0x7f, 2), EOF]);
  assert.notEqual(frames[0], EOF);
  assert.equal(frames[3], EOF);
  assert.deepEqual(decodeBatch(new Uint8Array()), []);
});

test('批次原子校验：拒绝文本、非法 KRP 和截断或超长的线帧', () => {
  const valid = encodeFrame(1, 1n, data(0x7f));
  for (const invalid of [
    encodeFrame(2), encodeFrame(1, 0n, data(0x7d)), encodeFrame(16, 0n, data(0x7e, 3)),
  ]) {
    assert.throws(() => decodeBatch(Buffer.concat([valid, invalid])), { status: 403 });
  }
  const oversized = encodeFrame(0);
  oversized.set([1, 0, 128, 0], 9); // 声明 8 MiB + 1 字节
  for (const invalid of [valid.subarray(0, 12), valid.subarray(0, 13), oversized]) {
    assert.throws(() => decodeBatch(invalid), { status: 400 });
  }
  for (const size of [8 * 1024 * 1024 + 1, 4097 * 13]) {
    assert.throws(() => decodeBatch(new Uint8Array(size)), { status: 413 });
  }
});

test('上行按批次补洞去重，序号 0 直发不推进，保活批次推进，EOF 保序', () => {
  const up = new Uplink();
  const a = data(0x7f, 1);
  const b = data(0x7f, 2);
  assert.deepEqual(up.push(4n, [EOF]), []);
  assert.deepEqual(up.push(2n, [b, a]), []);
  assert.deepEqual(up.push(2n, [a]), []);
  assert.equal(up.bytes, 4);
  assert.deepEqual(up.push(0n, [a]), [a]);
  assert.deepEqual(up.push(1n, [a]), [a, b, a]);
  assert.equal(up.bytes, 0);
  assert.deepEqual(up.push(1n, [b]), []);
  assert.equal(up.push(3n, [])[0], EOF);
  assert.deepEqual(up.push(4n, [b]), []);
});

test('乱序窗口允许超前 64 批，超窗、超字节和超帧数均不污染队列', () => {
  const up = new Uplink();
  const big = new ArrayBuffer(8 * 1024 * 1024);
  assert.throws(() => up.push(66n, []), { status: 410 });
  assert.deepEqual(up.push(65n, []), []);
  assert.deepEqual(up.push(2n, [big]), []);
  assert.deepEqual(up.push(2n, [big]), []);
  assert.throws(() => up.push(3n, [data(0x7f)]), { status: 413 });
  assert.equal(up.bytes, big.byteLength);
  assert.equal(up.push(1n, [])[0], big);
  assert.equal(up.bytes, 0);
  assert.deepEqual(up.push(4n, Array(4096).fill(data())), []);
  assert.throws(() => up.push(5n, [EOF]), { status: 413 });
  assert.equal(up.push(3n, []).length, 4096);
  assert.equal(up.push(5n, [EOF])[0], EOF);
});
