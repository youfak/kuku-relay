import { capabilities, failure } from './protocol.js';
import { decodeBatch, encodeFrame, MAX_BATCH_BYTES, MAX_FRAMES, Uplink } from './wire.js';

const MiB = 1024 * 1024;
const binaryHeaders = {
  'Content-Type': 'application/octet-stream',
  'Cache-Control': 'no-store, no-transform',
  'X-Accel-Buffering': 'no',
  'X-Content-Type-Options': 'nosniff',
  'X-Kuku-Relay-Caps': JSON.stringify(capabilities),
};

export async function readBatch(body, reserve) {
  if (!body) return null;
  let size = 0;
  const chunks = [];
  for await (const chunk of body) {
    size += chunk.byteLength;
    if (size > MAX_BATCH_BYTES) throw Object.assign(new Error('uplink too large'), { status: 413 });
    reserve(chunk.byteLength);
    chunks.push(chunk);
  }
  return size ? decodeBatch(join(chunks, size)) : null;
}

function join(chunks, size) {
  const result = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}

// 每个 (lane, role) 一个 HTTP 端点。流的读取游标、抢占式轮询游标、客户端 ACK 互相独立。
export class HttpTunnel {
  constructor(onEof) {
    this.onEof = onEof;
  }

  uplink = new Uplink();
  lastSeen = Date.now();
  closed = false;
  epoch = 0;
  waiters = new Set();
  frames = new Map();
  buffered = 0;
  seq = 0n;
  claimed = 0n;

  get bytes() { return this.buffered + this.uplink.bytes; }

  notify() {
    for (const wake of this.waiters) wake();
  }

  wait(ms) {
    return new Promise(resolve => {
      const wake = () => {
        clearTimeout(timer);
        this.waiters.delete(wake);
        resolve();
      };
      const timer = setTimeout(wake, ms);
      this.waiters.add(wake);
    });
  }

  send(data) {
    if (this.closed || this.buffered + data.byteLength > 16 * MiB || this.frames.size >= MAX_FRAMES) {
      throw new Error('downlink full');
    }
    const frame = encodeFrame(1, ++this.seq, data);
    this.frames.set(this.seq, frame);
    this.buffered += frame.length;
    this.notify();
  }

  close() {
    this.closed = true;
    this.uplink = new Uplink();
    this.notify();
  }

  trim(through, keep = 0) {
    for (const [seq, frame] of this.frames) {
      if (seq > through || this.buffered <= keep) break;
      this.frames.delete(seq);
      this.buffered -= frame.length;
    }
  }

  ack(seq) {
    this.lastSeen = Date.now();
    if (seq > this.claimed) this.claimed = seq;
    if (seq > 0n) this.trim(seq);
  }

  chunk(cursor, limit) {
    const chunks = [];
    let size = 0;
    for (const [seq, frame] of this.frames) {
      if (seq <= cursor) continue;
      if (size && size + frame.length > limit) break;
      cursor = seq;
      size += frame.length;
      chunks.push(frame);
    }
    const eof = this.closed && cursor >= this.seq;
    if (eof) {
      const end = encodeFrame(255);
      chunks.push(end);
      size += end.length;
    }
    return { cursor, eof, data: size ? join(chunks, size) : null };
  }

  async poll(q, ack) {
    if (this.waiters.size >= 16) return failure(429, 'too many polls');
    if (Number(q.get('rewind'))) {
      this.claimed = ack;
      this.notify();
    }
    const claim = Number(q.get('claim')) !== 0;
    const end = Date.now() + Math.min(Number(q.get('wait_ms') ?? 15000), 20000);
    for (;;) {
      const start = claim && this.claimed > ack ? this.claimed : ack;
      const { data, cursor, eof } = this.chunk(start, MiB);
      if (claim) this.claimed = cursor;
      if (eof) this.onEof();
      if (data || Date.now() >= end) {
        this.lastSeen = Date.now();
        return new Response(data ?? encodeFrame(0), { headers: binaryHeaders });
      }
      await this.wait(end - Date.now());
    }
  }

  down(cursor) {
    const epoch = ++this.epoch;
    this.notify();
    const end = Date.now() + 75000;
    let cancelled = false;
    const stream = new ReadableStream({
      start: controller => controller.enqueue(encodeFrame(0)),
      pull: async controller => {
        const heartbeat = Date.now() + 12000;
        while (!cancelled) {
          if (epoch !== this.epoch || Date.now() >= end) return controller.close();
          const next = this.chunk(cursor, 256 * 1024);
          if (next.data || Date.now() >= heartbeat) {
            this.lastSeen = Date.now();
            controller.enqueue(next.data ?? encodeFrame(0));
            cursor = next.cursor;
            this.trim(cursor, 2 * MiB);
            if (next.eof) {
              this.onEof();
              controller.close();
            }
            return;
          }
          await this.wait(Math.min(heartbeat, end) - Date.now());
        }
      },
      cancel: () => {
        cancelled = true;
        this.notify();
      },
    });
    return new Response(stream, { headers: binaryHeaders });
  }
}
