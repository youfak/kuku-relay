import { DurableObject } from 'cloudflare:workers';
import { adminKeyBytes, capabilities, failure, validFrame } from './protocol.js';
import { RoomTraffic } from './traffic.js';
import { HttpBudget, HttpTunnel, readBatch } from './tunnel.js';
import { EOF } from './wire.js';

const MAX_SOCKETS = 128;
const MAX_WAITERS = 32;
const MAX_LANES = 32;
const MAX_MESSAGE = 16 * 1024 * 1024;
const MAX_EARLY_BYTES = 64 * 1024;
const MAX_EARLY_FRAMES = 16;
const MAX_ROOM_UPLOADS = 64;
const MAX_ENDPOINT_UPLOADS = 8;
const openSocket = s => s.http ? !s.http.closed : s.ws.readyState === WebSocket.OPEN;
const empty = () => new Response(null, { status: 204 });

// 一个主会话及其子流共用一个对象。附件只存配对元数据，不持久化已配对的媒体。
export class RelayRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.traffic = adminKeyBytes(env) ? new RoomTraffic(ctx, env.DIRECTORY) : null;
    this.sockets = new Map();
    this.http = new Map();
    this.httpBudget = new HttpBudget();
    this.uploads = new Map();
    this.uploadCount = 0;
    this.httpDeadline = Infinity;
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

  ready() {
    this.ctx.storage.kv.get('/diag/ready');
    return 'rooms';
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
    // HTTP 回放也要占用房间预算。配对前完成，超额时保留原等待端及其提前帧。
    const early = partner?.meta.early !== undefined
      ? partner.http?.early ?? this.ctx.storage.kv.get(partner.meta.id) ?? [] : [];
    if (socket.http) {
      for (const frame of early) socket.http.send(frame);
    }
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
        if (socket.ws) {
          for (const frame of early) socket.ws.send(frame);
        }
        // 未配对时只缓存；确认对端接受整批后再计数一次。
        this.traffic?.add(partner.meta.role, partner.meta.early);
        if (partner.http) partner.http.clearEarly();
        else this.ctx.storage.kv.delete(partner.meta.id);
      }
    }
    return socket;
  }

  removeHttp(key, http) {
    if (this.http.get(key)?.http !== http) return;
    this.uploads.delete(key);
    this.http.delete(key);
    http.dispose();
    if (!this.http.size) {
      clearTimeout(this.httpTimer);
      this.httpDeadline = Infinity;
    }
  }

  // HTTP 队列在内存中，需要常驻定时器。仅在截止时间提前时重设，续期在到点时惰性检查。
  armHttp(deadline) {
    if (this.httpDeadline <= deadline) return;
    clearTimeout(this.httpTimer);
    this.httpDeadline = deadline;
    this.httpTimer = setTimeout(() => this.reapHttp(), Math.max(0, deadline - Date.now()));
  }

  reapHttp() {
    this.httpDeadline = Infinity;
    this.expire();
    const now = Date.now();
    let next = Infinity;
    for (const [key, { http, meta }] of this.http) {
      if (http.expiresAt <= now) {
        if (!http.closed) this.disconnect(meta);
        this.removeHttp(key, http);
      } else {
        next = Math.min(next, http.expiresAt);
        if (!http.closed && !meta.peer) next = Math.min(next, meta.deadline);
      }
    }
    this.armHttp(next);
  }

  async tunnel(request, url, lane, role) {
    const key = role + ':' + lane;
    const op = url.pathname;
    const q = url.searchParams;
    const ack = BigInt(q.get('ack') || 0);
    const initial = this.http.get(key);
    if (op === '/close') {
      this.uploads.delete(key);
      if (initial && !initial.http.closed) this.disconnect(initial.meta);
      if (initial) this.removeHttp(key, initial.http);
      return empty();
    }
    let reserved = 0;
    let creating;
    // 首字节未到也计入并发。关闭时移除分组，防止旧批次注入重连后的端点。
    let group;
    if (op === '/up') {
      group = this.uploads.get(key) ?? { readers: 0 };
      if (this.uploadCount >= MAX_ROOM_UPLOADS || group.readers >= MAX_ENDPOINT_UPLOADS) {
        return failure(429, 'too many concurrent uploads');
      }
      this.uploads.set(key, group);
      group.readers++;
      this.uploadCount++;
    }
    try {
      // 并发 POST 共享 16 MiB 读入预算，不能仅对每个请求单独设上限。
      const batch = op === '/up' ? await readBatch(request.body, bytes => {
        if (this.reading + bytes > 16 * 1024 * 1024) {
          throw Object.assign(new Error('too many concurrent uploads'), { status: 429 });
        }
        reserved += bytes;
        this.reading += bytes;
      }, request.signal) : null;
      if (request.signal?.aborted) return failure(499, 'request cancelled');
      let socket = this.http.get(key);
      if ((initial && initial !== socket) || (group && group !== this.uploads.get(key))) {
        return failure(410, 'tunnel replaced');
      }
      // 已配对的高频上传不扫描其他等待者；仅新配对或当前端点到期时检查。
      if (!socket || (!socket.meta.peer && socket.meta.deadline <= Date.now())) this.expire();
      if (socket?.http.closed && op === '/up') return failure(410, 'tunnel closed');
      // 在配对前完成参数和批次校验，错误请求不能占用主房间或抢走等待端。
      if (!socket) {
        if (this.http.size >= MAX_SOCKETS) return failure(429, 'too many tunnels');
        creating = new HttpTunnel(http => this.removeHttp(key, http), this.httpBudget);
      }
      const http = socket?.http ?? creating;
      if (ack > http.seq) return failure(400, 'ack beyond last frame');
      const frames = batch ? http.uplink.push(BigInt(q.get('seq') || 0), batch) : [];
      if (op === '/up') http.ack(ack);
      if (!socket) {
        socket = this.attach({ http }, lane, role);
        if (socket instanceof Response) return socket;
        this.http.set(key, socket);
        creating = undefined;
        this.armHttp(Math.min(http.expiresAt, socket.meta.deadline || Infinity));
      }
      const { meta } = socket;
      if (op === '/up') {
        if (batch) {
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
      return op === '/down' ? http.down(ack, request.signal) : http.poll(q, ack, request.signal);
    } catch (err) {
      if (!err.status) throw err;
      if (err.status === 403 && initial && !initial.http.closed && initial === this.http.get(key)) {
        this.disconnect(initial.meta, 4403, 'e2ee_full_required_on_relay');
      }
      return failure(err.status, err.message);
    } finally {
      if (group) {
        this.uploadCount--;
        if (--group.readers === 0 && group === this.uploads.get(key)) this.uploads.delete(key);
      }
      creating?.dispose();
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
      // 仅可休眠的 WS 等待端需要持久化；HTTP 的提前帧与隧道同寿命。
      const frames = socket.http?.early ?? this.ctx.storage.kv.get(id) ?? [];
      const bytes = (meta.early || 0) + data.byteLength;
      if (frames.length >= MAX_EARLY_FRAMES || bytes > MAX_EARLY_BYTES) {
        return this.disconnect(meta, 1009, 'early frame limit');
      }
      if (socket.http) {
        try {
          socket.http.holdEarly(data);
        } catch (err) {
          this.disconnect(meta, 1009, 'room buffer full');
          throw err;
        }
      } else {
        frames.push(data);
        this.ctx.storage.kv.put(id, frames);
      }
      meta.early = bytes;
      socket.ws?.serializeAttachment(meta);
      return true;
    }
    const peer = this.sockets.get(meta.peer);
    if (!peer || !openSocket(peer)) return this.disconnect(meta);
    try {
      (peer.http || peer.ws).send(data);
      this.traffic?.add(meta.role, data.byteLength);
      return true;
    } catch (err) {
      if (err.status === 413) {
        this.disconnect(meta, 1009, err.message);
        if (socket.http) throw err;
      } else {
        this.disconnect(meta, 1011, 'relay send failed');
      }
    }
  }

  drop(id, code, reason) {
    const socket = this.sockets.get(id);
    if (!socket) return;
    this.sockets.delete(id);
    if (socket.http) {
      socket.http.close();
      this.armHttp(socket.http.expiresAt);
    } else {
      if (!socket.meta.peer && socket.meta.early !== undefined) this.ctx.storage.kv.delete(id);
      if (socket.ws.readyState === WebSocket.OPEN) socket.ws.close(code, reason);
    }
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
    for (const { meta, ws } of this.sockets.values()) {
      if (ws && !meta.peer) next = Math.min(next, meta.deadline);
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
