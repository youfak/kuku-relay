import { capabilities, failure } from './protocol.js';
import { decodeBatch, encodeFrame, HEADER_LEN, MAX_BATCH_BYTES, MAX_FRAMES, Uplink } from './wire.js';

const MiB = 1024 * 1024;
// 原生端按整条 KRP 消息解码；单帧可超过轮询目标大小，但不能超过接收硬上限。
const MAX_PAYLOAD_BYTES = 8 * MiB;
const MAX_POLL_BYTES = MAX_PAYLOAD_BYTES + HEADER_LEN;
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
    if (!chunk.byteLength) continue;
    size += chunk.byteLength;
    if (size > MAX_BATCH_BYTES) throw Object.assign(new Error('uplink too large'), { status: 413 });
    reserve(chunk.byteLength);
    chunks.push(chunk);
  }
  return size ? decodeBatch(chunks.length === 1 ? chunks[0] : join(chunks, size)) : null;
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

// 房间内所有下行（含帧头）和乱序上行（仅载荷）共用额度；空帧也占对象数。
export class HttpBudget {
  constructor(bytes = 32 * MiB, frames = 65536) {
    this.bytes = bytes;
    this.frames = frames;
  }

  reserve(bytes, frames) {
    if (bytes > this.bytes || frames > this.frames) {
      throw Object.assign(new Error('room buffer full'), { status: 413 });
    }
    this.bytes -= bytes;
    this.frames -= frames;
  }

  release(bytes, frames) {
    this.bytes += bytes;
    this.frames += frames;
  }
}

// 每个 (lane, role) 一个 HTTP 端点。流的读取游标、抢占式轮询游标、客户端 ACK 互相独立。
export class HttpTunnel {
  constructor(onEof, budget = new HttpBudget()) {
    this.onEof = onEof;
    this.budget = budget;
    this.uplink = new Uplink(budget);
  }

  lastSeen = Date.now();
  closed = false;
  epoch = 0;
  waiters = new Set();
  frames = new Map();
  early = [];
  earlyBytes = 0;
  buffered = 0;
  seq = 0n;
  claimed = 0n;

  get expiresAt() { return this.lastSeen + (this.closed ? 5000 : 40000); }

  holdEarly(frame) {
    this.budget.reserve(frame.byteLength, 1);
    this.early.push(frame);
    this.earlyBytes += frame.byteLength;
  }

  clearEarly() {
    this.budget.release(this.earlyBytes, this.early.length);
    this.early = [];
    this.earlyBytes = 0;
  }

  notify() {
    for (const wake of this.waiters) wake();
  }

  wait(ms, signal) {
    return new Promise(resolve => {
      const wake = () => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', wake);
        this.waiters.delete(wake);
        resolve();
      };
      const timer = setTimeout(wake, ms);
      this.waiters.add(wake);
      signal?.addEventListener('abort', wake, { once: true });
    });
  }

  send(data) {
    if (data.byteLength > MAX_PAYLOAD_BYTES) {
      throw Object.assign(new Error('HTTP message too large'), { status: 413 });
    }
    if (this.closed || this.buffered + HEADER_LEN + data.byteLength > 16 * MiB || this.frames.size >= MAX_FRAMES) {
      throw Object.assign(new Error('downlink full'), { status: 413 });
    }
    this.budget.reserve(HEADER_LEN + data.byteLength, 1);
    const frame = encodeFrame(1, ++this.seq, data);
    this.frames.set(this.seq, frame);
    this.buffered += frame.length;
    this.notify();
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.lastSeen = Date.now();
    this.clearEarly();
    this.uplink.clear();
    this.notify();
  }

  // 对端关闭后仍保留下行，直到收到 EOF、显式 close 或超时才彻底释放。
  dispose() {
    this.close();
    this.budget.release(this.buffered, this.frames.size);
    this.frames.clear();
    this.buffered = 0;
  }

  trim(through, keep = 0) {
    for (const [seq, frame] of this.frames) {
      if (seq > through || this.buffered <= keep) break;
      this.frames.delete(seq);
      this.buffered -= frame.length;
      this.budget.release(frame.length, 1);
    }
  }

  ack(seq) {
    if (!this.closed) this.lastSeen = Date.now();
    if (seq > this.claimed) this.claimed = seq;
    if (seq > 0n) this.trim(seq);
  }

  chunk(cursor, limit) {
    const chunks = [];
    let size = 0;
    // trim 只删除前缀，剩余帧连续；不要在每次流式读取时遍历整个重放窗口。
    const trimmed = this.seq - BigInt(this.frames.size);
    if (cursor < trimmed) cursor = trimmed;
    while (cursor < this.seq) {
      const frame = this.frames.get(cursor + 1n);
      if (size && size + frame.length > limit) break;
      cursor++;
      size += frame.length;
      chunks.push(frame);
    }
    // 最后一帧已用满客户端缓冲区时，保留端点直到下一次读取 EOF。
    const eof = this.closed && cursor >= this.seq && size + HEADER_LEN <= MAX_POLL_BYTES;
    if (eof) {
      const end = encodeFrame(255);
      chunks.push(end);
      size += end.length;
    }
    return { cursor, eof, data: size ? join(chunks, size) : null };
  }

  async poll(q, ack, signal) {
    if (this.waiters.size >= 16) return failure(429, 'too many polls');
    if (Number(q.get('rewind'))) {
      this.claimed = ack;
      this.notify();
    }
    const claim = Number(q.get('claim')) !== 0;
    const end = Date.now() + Math.min(Number(q.get('wait_ms') ?? 15000), 20000);
    for (;;) {
      if (signal?.aborted) return failure(499, 'poll cancelled');
      const start = claim && this.claimed > ack ? this.claimed : ack;
      const { data, cursor, eof } = this.chunk(start, MiB);
      if (claim) this.claimed = cursor;
      if (eof) this.onEof(this);
      if (data || Date.now() >= end) {
        if (!this.closed) this.lastSeen = Date.now();
        return new Response(data ?? encodeFrame(0), { headers: binaryHeaders });
      }
      await this.wait(end - Date.now(), signal);
    }
  }

  down(cursor, signal) {
    const epoch = ++this.epoch;
    this.notify();
    const end = Date.now() + 75000;
    let cancelled = false;
    const stream = new ReadableStream({
      start: controller => controller.enqueue(encodeFrame(0)),
      pull: async controller => {
        const heartbeat = Date.now() + 12000;
        while (!cancelled) {
          if (signal?.aborted || epoch !== this.epoch || Date.now() >= end) return controller.close();
          const next = this.chunk(cursor, 256 * 1024);
          if (next.data || Date.now() >= heartbeat) {
            if (!this.closed) this.lastSeen = Date.now();
            controller.enqueue(next.data ?? encodeFrame(0));
            cursor = next.cursor;
            this.trim(cursor, 2 * MiB);
            if (next.eof) {
              this.onEof(this);
              controller.close();
            }
            return;
          }
          await this.wait(Math.min(heartbeat, end) - Date.now(), signal);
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
