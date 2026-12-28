import { DurableObject } from 'cloudflare:workers';
import { adminKeyBytes, capabilities, failure, validFrame } from './protocol.js';
import { RoomTraffic } from './traffic.js';
import { HttpBudget, HttpTunnel, readBatch } from './tunnel.js';
import { EOF } from './wire.js';
import { admitDevice, chargeDevice, deviceId, releaseDevice } from './device.js';

const MAX_SOCKETS = 128;
const MAX_WAITERS = 32;
const MAX_LANES = 32;
const MAX_MESSAGE = 16 * 1024 * 1024;
const MAX_EARLY_BYTES = 64 * 1024;
const MAX_EARLY_FRAMES = 16;
const MAX_ROOM_UPLOADS = 64;
const MAX_ENDPOINT_UPLOADS = 8;
const MAX_RATE_QUEUE = 16;
const expired = owner => owner?.expiresAt > 0 && owner.expiresAt <= Date.now();
const limited = owner => owner?.rateKbps > 0;
const receivingLimit = (owner, peer) => limited(peer) && peer.id !== owner?.id;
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
    this.pending = new Set();
    this.opening = new Map();
    this.rateBytes = 0;
    this.rateCount = 0;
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

  // 从发出 acquire 到完成 attach 的整个期间均可被撤销；不依赖 RPC 返回顺序。
  async #admit(request, entry) {
    if (this.pending.size >= MAX_SOCKETS) {
      throw Object.assign(new Error('too many pending leases'), { status: 429 });
    }
    entry.revoked = new Set();
    this.pending.add(entry);
    entry.owner = await admitDevice(this.ctx, this.env, request);
    if (entry.owner && entry.revoked.has(entry.owner.key)) entry.cancelled = true;
    if (entry.owner?.id !== deviceId(request) || entry.cancelled || expired(entry.owner)) {
      throw Object.assign(new Error('lease no longer valid'), { status: 403 });
    }
  }

  #finish(entry) {
    if (this.pending.delete(entry)) releaseDevice(this.ctx, this.env, entry.owner);
  }

  hasLease(key) {
    if (!key) return false;
    for (const entry of this.pending) if (!entry.cancelled && entry.owner?.key === key) return true;
    for (const s of this.sockets.values()) {
      if (s.meta.owner?.key === key && openSocket(s) && !expired(s.meta.owner)) return true;
    }
    return false;
  }

  terminateLeases(keys) {
    const revoked = new Set(keys.filter(key => typeof key === 'string' && key));
    let count = 0;
    for (const entry of this.pending) {
      if (entry.owner) {
        if (revoked.has(entry.owner.key)) entry.cancelled = true;
      } else {
        for (const key of revoked) {
          if (entry.revoked.size >= MAX_SOCKETS) { entry.cancelled = true; break; }
          entry.revoked.add(key);
        }
      }
    }
    for (const { meta } of this.sockets.values()) {
      if (!revoked.has(meta.owner?.key)) continue;
      this.disconnect(meta, 4403, 'device authorization ended');
      count++;
    }
    // 已关闭的 HTTP 回放不再出现在 sockets 中，撤销时仍须清理并唤醒长轮询。
    for (const [key, { http, meta }] of this.http) {
      if (revoked.has(meta.owner?.key)) this.removeHttp(key, http);
    }
    return count;
  }

  // 仅供目录 DO 调用，兼容仅占用房间、未登记设备信息的被控端。
  hasWaitingHost() {
    return [...this.sockets.values()].some(s => !s.meta.lane && s.meta.role === 'host' &&
      !s.meta.peer && s.meta.deadline > Date.now() && !expired(s.meta.owner) && openSocket(s));
  }

  async fetch(request) {
    const lane = request.headers.get('x-lane');
    const role = request.headers.get('x-role');
    const url = new URL(request.url);
    if (url.pathname !== '/') return this.tunnel(request, url, lane, role);
    const entry = {};
    let socket;
    try {
      if (deviceId(request)) await this.#admit(request, entry);
      if (request.signal?.aborted) return failure(499, 'request cancelled');
      this.expire();
      const [client, ws] = Object.values(new WebSocketPair());
      socket = { ws };
      const result = this.attach(socket, lane, role, entry);
      if (result instanceof Response) return result;
      if (!result.meta.peer || result.meta.owner?.expiresAt) await this.schedule();
      if (!this.sockets.has(result.meta.id)) return failure(410, 'connection closed');
      return new Response(null, {
        status: 101, webSocket: client,
        headers: { 'x-kuku-relay-caps': JSON.stringify(capabilities) },
      });
    } catch (err) {
      if (socket?.meta && this.sockets.has(socket.meta.id)) this.disconnect(socket.meta, 1011, 'attach failed');
      if (err.status) return failure(err.status, 'device admission denied');
      throw err;
    } finally {
      this.#finish(entry);
    }
  }

  #waiting(lane, role) {
    let first;
    for (const s of this.sockets.values()) {
      if (s.meta.lane !== lane || s.meta.role === role || s.meta.peer || !openSocket(s)) continue;
      if (!first || s.meta.seq < first.meta.seq) first = s;
    }
    return first;
  }

  attach(socket, lane, role, entry) {
    if (entry?.cancelled || expired(entry?.owner)) return failure(403, 'lease no longer valid');
    const open = [...this.sockets.values()].filter(openSocket);
    if (open.length >= MAX_SOCKETS) return failure(429, 'room full');
    if (lane) {
      if (!open.some(s => !s.meta.lane)) return failure(403, 'primary relay session required');
      const lanes = new Set(open.map(s => s.meta.lane).filter(Boolean));
      if (!lanes.has(lane) && lanes.size >= MAX_LANES) return failure(429, 'too many substreams');
    }

    // 休眠唤醒后 getWebSockets 的顺序不代表加入顺序。
    const queue = open.filter(s => s.meta.lane === lane && !s.meta.peer);
    const partner = this.#waiting(lane, role);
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
      owner: entry?.owner ?? null,
    };
    socket.meta = meta;
    if (socket.ws) {
      this.ctx.acceptWebSocket(socket.ws);
      socket.ws.serializeAttachment(meta);
    }
    this.sockets.set(meta.id, socket);
    // 从此处起，只有 drop 负责归还这一份租约。
    if (entry) this.pending.delete(entry);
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
      if (http.expiresAt <= now || expired(meta.owner)) {
        if (!http.closed) this.disconnect(meta);
        this.removeHttp(key, http);
      } else {
        next = Math.min(next, http.expiresAt, meta.owner?.expiresAt || Infinity);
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
    const id = deviceId(request);
    const pending = this.opening.get(key);
    const readers = this.uploads.get(key);
    if ((initial && (initial.meta.owner?.id ?? '') !== id) ||
        (pending && pending.id !== id) || (readers && readers.id !== id)) {
      return failure(403, 'different tunnel owner');
    }
    if (op === '/close') {
      if (pending) {
        pending.cancelled = true;
        this.opening.delete(key);
        pending.resolve();
      }
      this.uploads.delete(key);
      if (initial && !initial.http.closed) this.disconnect(initial.meta);
      if (initial) this.removeHttp(key, initial.http);
      return empty();
    }
    let reserved = 0;
    let creating;
    let opening;
    let attaching;
    let unlock;
    // 首字节未到也计入并发。关闭时移除分组，防止旧批次注入重连后的端点。
    let group;
    if (op === '/up') {
      group = readers ?? { id, readers: 0 };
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
      // 只串行化设备限额准入，不持锁等待 HTTP 长轮询或读取上传体。
      while (this.opening.has(key)) {
        const active = this.opening.get(key);
        if (active.id !== id) return failure(403, 'different tunnel owner');
        if (active.waiters >= MAX_WAITERS) return failure(429, 'too many opening requests');
        active.waiters++;
        await active.done;
        if (active.cancelled) return failure(410, 'tunnel replaced');
        if (request.signal?.aborted) return failure(499, 'request cancelled');
      }
      // 限速扣费与提交 seq 不可交错，避免同一序号的并发重试重复扣费。
      while (group?.debit) await group.debit;
      let socket = this.http.get(key);
      if (socket && (socket.meta.owner?.id ?? '') !== id) return failure(403, 'different tunnel owner');
      if ((initial && initial !== socket) || (group && group !== this.uploads.get(key))) {
        return failure(410, 'tunnel replaced');
      }
      if (expired(socket?.meta.owner)) {
        this.terminateLeases([socket.meta.owner.key]);
        return failure(403, 'device expired');
      }
      // 已配对的高频上传不扫描其他等待者；仅新配对或当前端点到期时检查。
      if (!socket || (!socket.meta.peer && socket.meta.deadline <= Date.now())) this.expire();
      if (socket?.http.closed && op === '/up') return failure(410, 'tunnel closed');
      // 在配对前完成参数和批次校验，错误请求不能占用主房间或抢走等待端。
      if (!socket) {
        if (this.http.size >= MAX_SOCKETS) return failure(429, 'too many tunnels');
        if (ack !== 0n) return failure(400, 'ack beyond last frame');
        if (id || batch) {
          opening = { id, waiters: 0 };
          opening.done = new Promise(resolve => { opening.resolve = resolve; });
          this.opening.set(key, opening);
          if (id) await this.#admit(request, opening);
        }
        creating = new HttpTunnel(http => this.removeHttp(key, http), this.httpBudget);
      }
      const http = socket?.http ?? creating;
      if (ack > http.seq) return failure(400, 'ack beyond last frame');
      const owner = socket?.meta.owner ?? opening?.owner;
      const seq = BigInt(q.get('seq') || 0);
      // 先限速后提交批次及 ACK：拒绝时 seq 仍可重试，补洞释放的暂存帧不重复扣费。
      if (batch && !http.uplink.has(seq)) {
        const target = () => socket ? this.sockets.get(socket.meta.peer) : this.#waiting(lane, role);
        const peer = target();
        const receiver = peer?.meta.owner;
        const unpairedReorder = !peer && (seq !== 0n || http.uplink.bytes !== 0);
        if (limited(owner) || receivingLimit(owner, receiver) || unpairedReorder) {
          const bytes = batch.reduce((sum, frame) => sum + frame.byteLength, 0);
          // 未配对时尚无接收凭据；乱序提前帧与普通提前帧共享 64 KiB 例外。
          if (unpairedReorder && http.earlyBytes + http.uplink.bytes + bytes > MAX_EARLY_BYTES) {
            return failure(410, 'early frame limit');
          }
          if (bytes && (limited(owner) || receivingLimit(owner, receiver))) {
            group.debit = new Promise(resolve => { unlock = resolve; });
            if (limited(owner) && !(await chargeDevice(this.env, owner, bytes))) return failure(429, 'device rate exceeded');
            if (opening?.cancelled || group !== this.uploads.get(key) || target() !== peer ||
                (peer && (!openSocket(peer) || expired(receiver)))) return failure(410, 'partner changed');
            if (receivingLimit(owner, receiver) && !(await chargeDevice(this.env, receiver, bytes))) {
              return failure(429, 'receiver rate exceeded');
            }
            if (!socket || !socket.meta.peer) this.expire();
            if (target() !== peer || (peer && (!openSocket(peer) || expired(receiver)))) return failure(410, 'partner changed');
          }
        }
      }
      if (request.signal?.aborted) return failure(499, 'request cancelled');
      if (opening?.cancelled || expired(owner) ||
          (socket && this.http.get(key) !== socket) || (group && group !== this.uploads.get(key))) {
        return failure(410, 'tunnel replaced');
      }
      if (http.closed && op === '/up') return failure(410, 'tunnel closed');
      const frames = batch ? http.uplink.push(seq, batch) : [];
      if (op === '/up') http.ack(ack);
      if (!socket) {
        if (this.http.size >= MAX_SOCKETS) return failure(429, 'too many tunnels');
        if (opening) this.expire();
        attaching = { http };
        socket = this.attach(attaching, lane, role, opening);
        if (socket instanceof Response) return socket;
        this.http.set(key, socket);
        attaching = undefined;
        creating = undefined;
        this.armHttp(Math.min(http.expiresAt, socket.meta.deadline || Infinity, owner?.expiresAt || Infinity));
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
      if (attaching?.meta && this.sockets.has(attaching.meta.id)) this.disconnect(attaching.meta, 1011, 'attach failed');
      if (!err.status) throw err;
      if (err.status === 403 && initial && !initial.http.closed && initial === this.http.get(key)) {
        this.disconnect(initial.meta, 4403, 'e2ee_full_required_on_relay');
      }
      return failure(err.status, err.message);
    } finally {
      if (opening) {
        if (this.opening.get(key) === opening) this.opening.delete(key);
        this.#finish(opening);
        opening.resolve();
      }
      if (group) {
        if (unlock) {
          group.debit = null;
          unlock();
        }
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
    if (expired(meta.owner)) return this.disconnect(meta, 4403, 'device expired');
    if (data.byteLength > MAX_MESSAGE) return this.disconnect(meta, 1009, 'message too large');
    if (!validFrame(data)) return this.disconnect(meta, 4403, 'e2ee_full_required_on_relay');
    if (limited(meta.owner) || receivingLimit(meta.owner, this.sockets.get(meta.peer)?.meta.owner)) {
      // 等待远端扣费时后续事件可重入；每连接串行，整个房间也限制在途数量与字节。
      if ((socket.queued ?? 0) >= MAX_RATE_QUEUE || this.rateCount >= MAX_SOCKETS ||
          this.rateBytes + data.byteLength > MAX_MESSAGE) {
        return this.disconnect(meta, 4429, 'device queue full');
      }
      socket.queued = (socket.queued ?? 0) + 1;
      this.rateCount++;
      this.rateBytes += data.byteLength;
      socket.tail = this.#forwardCharged(socket, data, socket.tail);
      return socket.tail;
    }
    this.forward(socket, data);
  }

  async #forwardCharged(socket, data, previous) {
    const { meta } = socket;
    const bytes = data.byteLength;
    try {
      if (previous) await previous;
      if (this.sockets.get(meta.id) !== socket) return;
      const allowed = !limited(meta.owner) || await chargeDevice(this.env, meta.owner, bytes);
      if (this.sockets.get(meta.id) !== socket) return;
      if (expired(meta.owner)) return this.disconnect(meta, 4403, 'device expired');
      if (!allowed) return this.disconnect(meta, 4429, 'device rate exceeded');
      const peer = this.sockets.get(meta.peer);
      if (receivingLimit(meta.owner, peer?.meta.owner)) {
        const accepted = await chargeDevice(this.env, peer.meta.owner, bytes);
        if (this.sockets.get(meta.id) !== socket || this.sockets.get(meta.peer) !== peer) return;
        if (!accepted) return this.disconnect(meta, 4429, 'receiver rate exceeded');
      }
      this.forward(socket, data);
    } catch {
      if (this.sockets.get(meta.id) === socket) this.disconnect(meta, 1011, 'rate service unavailable');
    } finally {
      socket.queued--;
      this.rateCount--;
      this.rateBytes -= bytes;
    }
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
    if (expired(peer.meta.owner)) return this.disconnect(meta, 4403, 'device expired');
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
    releaseDevice(this.ctx, this.env, socket.meta.owner);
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
      if (expired(meta.owner)) {
        this.disconnect(meta, 4403, 'device expired');
      } else if (!meta.peer && meta.deadline <= now) {
        this.disconnect(meta, 4408, 'relay_host_join_timeout');
      }
    }
  }

  async schedule() {
    let next = Infinity;
    for (const { meta, ws } of this.sockets.values()) {
      if (ws && !meta.peer) next = Math.min(next, meta.deadline);
      if (ws && meta.owner?.expiresAt) next = Math.min(next, meta.owner.expiresAt);
    }
    if (Number.isFinite(next)) await this.ctx.storage.setAlarm(next);
  }

  async alarm() {
    this.expire();
    // 运行时重启而非正常 close 时，清除已失去连接的提前帧。
    for (const [id] of this.ctx.storage.kv.list()) {
      if (!this.sockets.has(id)) this.ctx.storage.kv.delete(id);
    }
    await this.schedule();
  }
}
