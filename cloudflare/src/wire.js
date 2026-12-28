import { validFrame } from './protocol.js';

export const HEADER_LEN = 13;
export const MAX_BATCH_BYTES = 8 * 1024 * 1024;
export const MAX_FRAMES = 4096;
const REORDER_WINDOW = 64n;
// 空二进制帧也是有效消息，关闭标记只按引用判断。
export const EOF = new ArrayBuffer(0);

function wireError(status, message) {
  return Object.assign(new Error(message), { status });
}

export function encodeFrame(kind, seq = 0n, payload = new ArrayBuffer(0)) {
  const wire = new Uint8Array(HEADER_LEN + payload.byteLength);
  const header = new DataView(wire.buffer);
  wire[0] = kind;
  header.setBigUint64(1, seq, true);
  header.setUint32(9, payload.byteLength, true);
  wire.set(new Uint8Array(payload), HEADER_LEN);
  return wire;
}

// 与 http_relay.rs::decode_uplink_frames 一致：上行按请求 seq 排序，忽略帧内 seq。
export function decodeBatch(bytes) {
  if (bytes.byteLength > MAX_BATCH_BYTES) throw wireError(413, 'uplink body too large');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const frames = [];
  let count = 0;
  let pos = 0;
  while (pos < bytes.byteLength) {
    if (++count > MAX_FRAMES) throw wireError(413, 'uplink frame count limit exceeded');
    if (bytes.byteLength - pos < HEADER_LEN) {
      throw wireError(400, 'truncated KRP-HTTP frame header');
    }
    const kind = bytes[pos];
    const len = view.getUint32(pos + 9, true);
    pos += HEADER_LEN;
    if (len > MAX_BATCH_BYTES) throw wireError(400, 'KRP-HTTP frame exceeds maximum allowed size');
    if (len > bytes.byteLength - pos) throw wireError(400, 'truncated KRP-HTTP frame payload');

    if (kind === 1 || (kind >= 0x10 && kind <= 0x7f)) {
      const start = bytes.byteOffset + pos;
      const payload = bytes.buffer.slice(start, start + len);
      if (!validFrame(payload)) {
        throw wireError(403, 'e2ee_full_required_on_relay: weak or unencrypted KRP frame forbidden on relay');
      }
      frames.push(payload);
    } else if (kind === 2) {
      throw wireError(403, 'e2ee_full_required_on_relay: plaintext text frame forbidden on relay');
    } else if (kind === 0xff) {
      frames.push(EOF);
    }
    pos += len;
  }
  return frames;
}

export class Uplink {
  constructor(budget) {
    this.budget = budget;
  }

  #expected = 1n;
  #pending = new Map();
  #bytes = 0;
  #count = 0;

  get bytes() {
    return this.#bytes;
  }

  clear() {
    this.budget?.release(this.#bytes, this.#count);
    this.#pending.clear();
    this.#bytes = this.#count = 0;
  }

  has(seq) {
    return seq !== 0n && (seq < this.#expected || this.#pending.has(seq));
  }

  push(seq, frames) {
    if (seq === 0n) return frames;
    if (this.has(seq)) return [];
    if (seq > this.#expected + REORDER_WINDOW) {
      throw wireError(410, 'uplink sequence window exceeded');
    }

    // 仅暂存乱序批次；即使队列已满，也要允许缺失的批次到达、释放缓存。
    if (seq !== this.#expected) {
      const bytes = frames.reduce((sum, frame) => sum + frame.byteLength, 0);
      if (this.#bytes + bytes > MAX_BATCH_BYTES || this.#count + frames.length > MAX_FRAMES) {
        throw wireError(413, 'uplink reorder buffer limit exceeded');
      }
      this.budget?.reserve(bytes, frames.length);
      this.#pending.set(seq, { frames, bytes });
      this.#bytes += bytes;
      this.#count += frames.length;
      return [];
    }

    const ready = frames.slice();
    this.#expected++;
    while (this.#pending.has(this.#expected)) {
      const batch = this.#pending.get(this.#expected);
      this.#pending.delete(this.#expected);
      this.budget?.release(batch.bytes, batch.frames.length);
      this.#bytes -= batch.bytes;
      this.#count -= batch.frames.length;
      ready.push(...batch.frames);
      this.#expected++;
    }
    return ready;
  }
}
