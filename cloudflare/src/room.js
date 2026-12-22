import { DurableObject } from 'cloudflare:workers';
import { capabilities, failure, validFrame } from './protocol.js';
import { HttpTunnel, readBatch } from './tunnel.js';
import { EOF, HEADER_LEN } from './wire.js';

const MAX_SOCKETS = 128;
const MAX_WAITERS = 32;
const MAX_LANES = 32;
const MAX_MESSAGE = 16 * 1024 * 1024;
const MAX_EARLY_BYTES = 64 * 1024;
const MAX_EARLY_FRAMES = 16;
const MAX_ROOM_HTTP_BYTES = 32 * 1024 * 1024;
const openSocket = s => s.http ? !s.http.closed : s.ws.readyState === WebSocket.OPEN;
const empty = () => new Response(null, { status: 204 });

// 一个主会话及其子流共用一个对象。附件只存配对元数据，不持久化已配对的媒体。
export class RelayRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sockets = new Map();
    this.http = new Map();
    this.reading = 0;
    this.seq = 0;
    for (const ws of ctx.getWebSockets()) {
      const meta = ws.deserializeAttachment();
      this.sockets.set(meta.id, { ws, meta });
      this.seq = Math.max(this.seq, meta.seq);
    }
    // 混合会话的 HTTP 端点只驻留在内存；异常重启时不保留失去对端的 WS。
    for (const { meta } of this.sockets.values()) {
      if (meta.peer && !this.sockets.has(meta.peer)) this.disconnect(meta, 1011, 'peer lost');
    }
  }

  // 仅供目录 DO 调用，兼容仅占用房间、未登记设备信息的被控端。
  hasWaitingHost() {
    return [...this.sockets.values()].some(s => !s.meta.lane && s.meta.role === 'host' &&
      !s.meta.peer && s.meta.deadline > Date.now() && openSocket(s));
  }

  async fetch(request) {
    const lane = request.headers.get('x-lane');
    const role = request.headers.get('x-role');
    const url = new URL(request.url);
    if (url.pathname !== '/') return this.tunnel(request, url, lane, role);
    this.expire();
    const [client, ws] = Object.values(new WebSocketPair());
    const result = this.attach({ ws }, lane, role);
    if (result instanceof Response) return result;
    if (!result.meta.peer) await this.schedule();
    return new Response(null, {
      status: 101, webSocket: client,
      headers: { 'x-kuku-relay-caps': JSON.stringify(capabilities) },
    });
  }

  attach(socket, lane, role) {
    const open = [...this.sockets.values()].filter(openSocket);
    if (open.length >= MAX_SOCKETS) return failure(429, 'room full');
    if (lane) {
      if (!open.some(s => !s.meta.lane)) return failure(403, 'primary relay session required');
      const lanes = new Set(open.map(s => s.meta.lane).filter(Boolean));
      if (!lanes.has(lane) && lanes.size >= MAX_LANES) return failure(429, 'too many substreams');
    }

    // 休眠唤醒后 getWebSockets 的顺序不代表加入顺序。
    const queue = open.filter(s => s.meta.lane === lane && !s.meta.peer);
    const partner = queue.filter(s => s.meta.role !== role).sort((a, b) => a.meta.seq - b.meta.seq)[0];
    if (!partner && queue.length >= MAX_WAITERS) return failure(429, 'waiting queue full');
    const meta = {
      id: crypto.randomUUID(), seq: ++this.seq, role, lane, peer: partner?.meta.id || null,
      deadline: partner ? 0 : Date.now() + (role === 'host' ? 90_000 : 7_500),
    };
    socket.meta = meta;
    if (socket.ws) {
      this.ctx.acceptWebSocket(socket.ws);
      socket.ws.serializeAttachment(meta);
    }
    this.sockets.set(meta.id, socket);
    if (partner) {
      partner.meta.peer = meta.id;
      partner.meta.deadline = 0;
      partner.ws?.serializeAttachment(partner.meta);
      if (partner.meta.early !== undefined) {
        const key = partner.meta.id;
        for (const frame of this.ctx.storage.kv.get(key) || []) (socket.http || socket.ws).send(frame);
        this.ctx.storage.kv.delete(key);
      }
    }
    return socket;
  }

  httpBytes() {
    let total = 0;
    for (const socket of this.http.values()) total += socket.http.bytes;
    return total;
  }

  // 有 HTTP 端点时保留重排队列和重放窗口；最后一个端点离开后允许纯 WS 房间再次休眠。
  reapHttp() {
    clearTimeout(this.httpTimer);
    this.expire();
    for (const [key, socket] of this.http) {
      if (Date.now() - socket.http.lastSeen < (socket.http.closed ? 5000 : 40000)) continue;
      if (!socket.http.closed) this.disconnect(socket.meta);
      this.http.delete(key);
    }
    if (this.http.size) this.httpTimer = setTimeout(() => this.reapHttp(), 5000);
  }

  async tunnel(request, url, lane, role) {
    const key = role + ':' + lane;
    const op = url.pathname;
    const q = url.searchParams;
    const ack = BigInt(q.get('ack') || 0);
    const initial = this.http.get(key);
    if (op === '/close') {
      if (initial && !initial.http.closed) this.disconnect(initial.meta);
      this.http.delete(key);
      return empty();
    }
    let reserved = 0;
    try {
      // 并发 POST 共享 16 MiB 读入预算，不能仅对每个请求单独设上限。
      const batch = op === '/up' ? await readBatch(request.body, bytes => {
        if (this.reading + bytes > 16 * 1024 * 1024) {
          throw Object.assign(new Error('too many concurrent uploads'), { status: 429 });
        }
        reserved += bytes;
        this.reading += bytes;
      }) : null;
      this.expire();
      let socket = this.http.get(key);
      if (initial && initial !== socket) return failure(410, 'tunnel replaced');
      if (socket?.http.closed && op === '/up') return failure(410, 'tunnel closed');
      // 在配对前完成参数和批次校验，错误请求不能占用主房间或抢走等待端。
      const http = socket?.http ?? new HttpTunnel(() => {
        if (this.http.get(key)?.http === http) this.http.delete(key);
      });
      if (ack > http.seq) return failure(400, 'ack beyond last frame');
      const frames = batch ? http.uplink.push(BigInt(q.get('seq') || 0), batch) : [];
      if (!socket) {
        if (this.http.size >= MAX_SOCKETS) return failure(429, 'too many tunnels');
        socket = this.attach({ http }, lane, role);
        if (socket instanceof Response) return socket;
        this.http.set(key, socket);
        this.reapHttp();
        if (!socket.meta.peer) await this.schedule();
      }
      const { meta } = socket;
      http.ack(ack);
      if (op === '/up') {
        if (batch) {
          if (this.httpBytes() > MAX_ROOM_HTTP_BYTES) {
            this.disconnect(meta, 1009, 'room buffer full');
            return failure(413, 'room buffer full');
          }
          for (const frame of frames) {
            if (frame === EOF) {
              this.disconnect(meta);
              break;
            }
            if (!this.forward(socket, frame)) return failure(410, 'tunnel closed');
          }
        }
        return empty();
      }
      return op === '/down' ? http.down(ack) : http.poll(q, ack);
    } catch (err) {
      if (!err.status) throw err;
      if (err.status === 403 && initial && !initial.http.closed && initial === this.http.get(key)) {
        this.disconnect(initial.meta, 4403, 'e2ee_full_required_on_relay');
      }
      return failure(err.status, err.message);
    } finally {
      this.reading -= reserved;
    }
  }

  webSocketMessage(ws, data) {
    const { id } = ws.deserializeAttachment();
    const socket = this.sockets.get(id);
    if (!socket) return;
    const { meta } = socket;
    if (data.byteLength > MAX_MESSAGE) return this.disconnect(meta, 1009, 'message too large');
    if (!validFrame(data)) return this.disconnect(meta, 4403, 'e2ee_full_required_on_relay');
    this.forward(socket, data);
  }

  forward(socket, data) {
    const { meta } = socket;
    const { id } = meta;
    if (!meta.peer) {
      if (Date.now() >= meta.deadline) return this.expire();
      // 等待阶段的握手可能超过附件容量，单独暂存并在配对或离开时删除。
      const frames = this.ctx.storage.kv.get(id) || [];
      const bytes = (meta.early || 0) + data.byteLength;
      if (frames.length >= MAX_EARLY_FRAMES || bytes > MAX_EARLY_BYTES) {
        return this.disconnect(meta, 1009, 'early frame limit');
      }
      frames.push(data);
      this.ctx.storage.kv.put(id, frames);
      meta.early = bytes;
      socket.ws?.serializeAttachment(meta);
      return true;
    }
    const peer = this.sockets.get(meta.peer);
    if (!peer || !openSocket(peer)) return this.disconnect(meta);
    if (peer.http && this.httpBytes() + data.byteLength + HEADER_LEN > MAX_ROOM_HTTP_BYTES) {
      return this.disconnect(meta, 1009, 'room buffer full');
    }
    try {
      (peer.http || peer.ws).send(data);
      return true;
    } catch {
      this.disconnect(meta, 1011, 'relay send failed');
    }
  }

  drop(id, code, reason) {
    const socket = this.sockets.get(id);
    if (!socket) return;
    this.sockets.delete(id);
    if (!socket.meta.peer && socket.meta.early !== undefined) this.ctx.storage.kv.delete(id);
    if (socket.http) socket.http.close();
    else if (socket.ws.readyState === WebSocket.OPEN) socket.ws.close(code, reason);
  }

  disconnect(meta, code = 1000, reason = 'peer disconnected') {
    this.drop(meta.id, code, reason);
    if (meta.peer) this.drop(meta.peer, code, reason);
    if (meta.lane) return;
    // 备用等待者离开不影响已连接的主桥；最后一个主桥断开时取消所有子流。
    const remaining = [...this.sockets.values()];
    if (remaining.some(s => !s.meta.lane && (!meta.peer || s.meta.peer))) return;
    for (const s of remaining) {
      if (s.meta.lane) this.drop(s.meta.id, code, 'primary disconnected');
    }
  }

  webSocketClose(ws) {
    const meta = ws.deserializeAttachment();
    if (this.sockets.has(meta.id) && ws.readyState === WebSocket.CLOSING) ws.close(1000, 'closed');
    if (this.sockets.has(meta.id) || this.sockets.has(meta.peer)) this.disconnect(meta);
  }

  webSocketError(ws) {
    this.webSocketClose(ws);
  }

  expire() {
    const now = Date.now();
    for (const { meta } of this.sockets.values()) {
      if (!meta.peer && meta.deadline <= now) {
        this.disconnect(meta, 4408, 'relay_host_join_timeout');
      }
    }
  }

  async schedule() {
    let next = Infinity;
    for (const { meta } of this.sockets.values()) {
      if (!meta.peer) next = Math.min(next, meta.deadline);
    }
    if (Number.isFinite(next)) await this.ctx.storage.setAlarm(next);
  }

  async alarm() {
    this.expire();
    // 运行时重启而非正常 close 时，清除已失去连接的提前帧。
    for (const id of this.ctx.storage.kv.list().keys()) {
      if (!this.sockets.has(id)) this.ctx.storage.kv.delete(id);
    }
    await this.schedule();
  }
}
