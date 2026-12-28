import { DurableObject } from 'cloudflare:workers';
import { Control } from './control.js';
import { adminSession } from './admin-session.js';
import { admitDevice, releaseDevice } from './device.js';
import { failure, sanitizeAddresses } from './protocol.js';

const TTL = 40_000;
const CAPACITY = 64; // HTTP 记录和信令连接各自的上限
const MAX_PENDING = 64;
const PUNCH_TIMEOUT = 520;
const MAX_INPUT = 64 * 1024;
const SNAPSHOT_BUDGET = 1900;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const bytes = (value) => encoder.encode(value).length;
const encode = (value) => encoder.encode(JSON.stringify(value));
const normalize = (value) => value.replace(/[\s-]/gu, '');
const text = (value) => typeof value === 'string' ? value.trim() : '';
const validId = (value) => !!value && bytes(value) <= 128 && !/\p{C}/u.test(value);
const list = (items = [], max = 64) => Array.isArray(items) && items.length <= max;
const boundedRtt = ms => Number.isSafeInteger(ms) && ms > 0 ? Math.min(ms, 30_000) : undefined;

// 与客户端 preflight.rs 的 from_wire_str 和 cloud.rs 的解码范围一致。
const NAT_KINDS = new Set([
  'open', 'open_internet', 'cone', 'sym_inc', 'symmetric_easy_inc',
  'sym_dec', 'symmetric_easy_dec', 'sym_hard', 'symmetric_hard', 'blocked',
]);
const HAIRPIN = new Set(['yes', 'supported', 'true', '1', 'no', 'unsupported', 'false', '0']);

function natHints(data) {
  const hints = {};
  const kind = text(data.nat_kind).toLowerCase();
  const hairpin = text(data.hairpin).toLowerCase();
  const stride = data.nat_stride;
  if (NAT_KINDS.has(kind)) hints.nat_kind = kind;
  if (Number.isInteger(stride) && stride !== 0 && Math.abs(stride) <= 64) hints.nat_stride = stride;
  if (HAIRPIN.has(hairpin)) hints.hairpin = hairpin;
  return hints;
}

function offerExtensions(body) {
  const ext = natHints(body);
  // 令牌仅发给本次会话的被控端；避免用 JS Number 转换 u64。
  const token = text(body.punch_token);
  if (/^(?:0x)?[0-9a-f]{1,16}$/i.test(token) && !/^(?:0x)?0+$/i.test(token)) ext.punch_token = token;
  return ext;
}

async function readBody(request) {
  if (!request.body) return failure(400, 'missing JSON body');
  if (Number(request.headers.get('content-length')) > MAX_INPUT) return failure(413, 'body too large');
  const buffer = new Uint8Array(MAX_INPUT);
  let size = 0;
  try {
    for await (const chunk of request.body) {
      if (size + chunk.length > MAX_INPUT) return failure(413, 'body too large');
      buffer.set(chunk, size);
      size += chunk.length;
    }
    return JSON.parse(decoder.decode(buffer.subarray(0, size)));
  } catch {
    return failure(400, 'invalid JSON body');
  }
}

// 与 Rust derive_peer_code 相同：SHA-256 前八字节按小端无符号整数取模。
async function deriveCode(id) {
  const hash = await crypto.subtle.digest('SHA-256', encoder.encode(id));
  return String(100000000n + new DataView(hash).getBigUint64(0, true) % 900000000n);
}

function validTarget(value, depth = 1) {
  if (depth > 6) return false;
  if (value === null || typeof value !== 'object') return true;
  if (Array.isArray(value)) return list(value, 128) && value.every(v => validTarget(v, depth + 1));
  const keys = Object.keys(value);
  return keys.length <= 64 && keys.every(k => k && bytes(k) <= 64 &&
    !/^(?:__proto__|constructor|prototype|lan_addrs|wan_addrs|host_addrs|observed_ip)$/iu.test(k) &&
    validTarget(value[k], depth + 1));
}

function validLists(data) {
  const targets = data.targets ?? [];
  return list(data.lan_addrs) && list(data.wan_addrs) && list(targets) &&
    targets.every(v => validTarget(v)) && encode(targets).length <= 32768;
}

// 只保留定向查询需要的字段和合法候选地址，不转发上报 IP 或未知扩展。
async function summarize(data) {
  const id = text(data?.device_id);
  if (!validId(id) || !validLists(data)) return null;
  const code = normalize(text(data.peer_code));
  const room = text(data.room_id);
  const key = text(data.public_key_hex).toLowerCase();
  const label = (value, max) => [...text(value).replace(/\p{C}/gu, '')].slice(0, max).join('');
  return {
    device_id: id,
    peer_code: code && bytes(code) <= 32 ? code : await deriveCode(id),
    room_id: /^[\w.:-]{1,128}$/.test(room) ? room : undefined,
    public_key_hex: /^[a-f0-9]{64}$/.test(key) ? key : undefined,
    display_name: label(data.display_name, 96) || id,
    os_platform: label(data.os_platform, 32),
    node_kind: label(data.node_kind, 32) || null,
    apk_flavor: label(data.apk_flavor, 32) || undefined,
    online: true,
    krp_port: Number.isInteger(data.krp_port) && data.krp_port >= 0 && data.krp_port <= 65535 ? data.krp_port : 0,
    requires_pin: data.requires_pin === true,
    targets: data.targets ?? [],
    lan_addrs: sanitizeAddresses(data.lan_addrs, 32),
    wan_addrs: sanitizeAddresses(data.wan_addrs, 28),
    last_seen_ms: Date.now(),
    relay_rtt_ms: boundedRtt(data.relay_rtt_ms),
  };
}

function active(peer, now) {
  return peer && now - peer.last_seen_ms < TTL ? peer : undefined;
}

// 同毫秒内信令优先；先合并同设备的资料再匹配别名，避免命中旧房间。
function newest(previous, live) {
  return live && (!previous || live.last_seen_ms >= previous.last_seen_ms) ? live : previous;
}

function listActiveHttp(kv, now) {
  const peers = new Map();
  for (const [id, record] of kv.list()) {
    if (active(record, now)) peers.set(id, record);
    else kv.delete(id);
  }
  return peers;
}

function lookupAlias(peers, target) {
  const code = normalize(target);
  let best;
  for (const peer of peers.values()) {
    const room = peer.room_id || '';
    if ((code && (peer.peer_code === code || normalize(room) === code)) ||
        room.toLowerCase() === target.toLowerCase()) {
      if (!best || peer.last_seen_ms > best.last_seen_ms) best = peer;
    }
  }
  return best;
}

function snapshot(ws) {
  return JSON.parse(decoder.decode(ws.deserializeAttachment()));
}

function save(ws, state) {
  // 优先保留身份信息、LAN/WAN 首选地址，先舍弃可选目标，再从较长的列表尾部截断。
  let packed = encode(state);
  if (state.peer && packed.length > SNAPSHOT_BUDGET) {
    state.peer.targets = [];
    packed = encode(state);
    if (packed.length > SNAPSHOT_BUDGET) {
      const { lan_addrs, wan_addrs } = state.peer;
      let excess = packed.length - SNAPSHOT_BUDGET;
      while (excess > 0 && (lan_addrs.length || wan_addrs.length)) {
        const group = lan_addrs.length >= wan_addrs.length ? lan_addrs : wan_addrs;
        excess -= encode(group.pop()).length + (group.length ? 1 : 0);
      }
      packed = encode(state);
    }
  }
  ws.serializeAttachment(packed);
}

function inheritRegistration(peer, previous) {
  if (!previous) return;
  peer.relay_rtt_ms ??= previous.relay_rtt_ms;
  peer.room_id ??= previous.room_id;
  peer.public_key_hex ??= previous.public_key_hex;
  // 对齐 Rust：兼容仅上报 TCP 的旧客户端，保留近期登记的 UDP、QUIC 等候选。
  const hasScheme = address => address.includes('://');
  if (peer.last_seen_ms - previous.last_seen_ms < 25_000 && !peer.wan_addrs.some(hasScheme)) {
    const recent = previous.wan_addrs.filter(hasScheme).slice(0, 32 - peer.wan_addrs.length);
    peer.wan_addrs.unshift(...recent);
  }
}

export class Directory extends DurableObject {
  // 等待者仅在对应 HTTP 请求存活期间驻留内存，打洞令牌与即时应答不写入 KV 或附件。
  #pending = new Map();
  #control;
  #opening = new Set();

  #admin() {
    if (this.ctx.id.name !== '/admin') throw new Error('wrong object');
    return this.#control ??= new Control(this.ctx, this.env);
  }

  manage(action, data) {
    if (action === 'admin_session') {
      this.#admin();
      return adminSession(this.ctx, this.env, data);
    }
    return this.#admin().run(action, data);
  }
  recordTraffic(delta) { return this.#admin().traffic(delta); }
  sampleRequest() { this.#admin().sample(); }

  async alarm() {
    if (this.ctx.id.name === '/admin') await this.#admin().registry.alarm();
  }

  hasLease(key) {
    return this.ctx.getWebSockets().some(ws =>
      ws.readyState === WebSocket.OPEN && snapshot(ws).owner?.key === key);
  }

  terminateLeases(keys) {
    const closing = new Set(keys);
    for (const pending of this.#opening) {
      for (const key of closing) pending.add(key);
    }
    let count = 0;
    for (const ws of this.ctx.getWebSockets()) {
      if (closing.has(snapshot(ws).owner?.key)) {
        this.#close(ws, 4403, 'device authorization ended');
        count++;
      }
    }
    return count;
  }

  online() {
    // 只返回在线标识与上报时间，避免将 IP、地址候选或公钥带进控制台。
    const now = Date.now();
    const seen = new Map();
    const add = peer => {
      if (active(peer, now) && peer.last_seen_ms > (seen.get(peer.device_id) ?? 0)) {
        seen.set(peer.device_id, peer.last_seen_ms);
      }
    };
    for (const [, peer] of this.ctx.storage.kv.list()) add(peer);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState === WebSocket.OPEN) add(snapshot(ws).peer);
    }
    return [...seen].map(([id, at]) => ({ id, at })).sort((a, b) => b.at - a.at);
  }

  ready() {
    // 控制字符不属于合法的 device_id；仅读取，不遍历或清理业务记录。
    this.ctx.storage.kv.get('\n/diag/ready');
    return 'directory';
  }

  #cancelPending(ws) {
    for (const pending of this.#pending.values()) {
      if (pending.ws === ws) pending.finish(null);
    }
  }

  #close(ws, code, reason) {
    this.#cancelPending(ws);
    releaseDevice(this.ctx, this.env, snapshot(ws).owner);
    if (ws.readyState === WebSocket.OPEN) ws.close(code, reason);
  }

  #requestPunch(ws, deviceId, body, addrs, ext) {
    const tag = text(body.session_id);
    const base = /^[\w.:-]{1,48}$/.test(tag) ? tag : 'p2p';
    const suffix = crypto.randomUUID().replaceAll('-', '').slice(-16);
    const session_id = `shp-${base}-${suffix}`;
    const payload = {
      session_id,
      controller_device_id: [...text(body.controller_device_id)].slice(0, 128).join('') || 'anonymous-controller',
      peer_addrs: addrs,
      ...ext,
    };
    return new Promise(resolve => {
      const finish = result => {
        clearTimeout(timer);
        this.#pending.delete(session_id);
        resolve(result);
      };
      const timer = setTimeout(() => finish(null), PUNCH_TIMEOUT);
      this.#pending.set(session_id, { ws, deviceId, finish, deadline: Date.now() + PUNCH_TIMEOUT });
      try {
        ws.send(JSON.stringify({ type: 'punch_hole_offer', payload }));
      } catch {
        finish(null);
      }
    });
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    const ip = request.headers.get('x-observed-ip') || '';
    const observed_ip = /^[0-9a-f:.]{1,45}$/i.test(ip) ? ip : '';
    if (path.endsWith('/signal')) {
      const sockets = this.ctx.getWebSockets().filter(ws => ws.readyState === WebSocket.OPEN);
      if (sockets.length >= CAPACITY) {
        let expired = false;
        for (const ws of sockets) {
          const { peer, opened } = snapshot(ws);
          if (Date.now() - (peer?.last_seen_ms ?? opened) >= TTL) {
            this.#close(ws, 1001, 'expired');
            expired = true;
          }
        }
        if (!expired) return failure(503, 'signal directory full');
      }
      const cancelled = new Set();
      if (this.#opening.size >= CAPACITY) return failure(429, 'too many pending signals');
      this.#opening.add(cancelled);
      let owner;
      try {
        owner = await admitDevice(this.ctx, this.env, request);
        if (owner && cancelled.has(owner.key)) return failure(403, 'authorization ended');
        if (this.ctx.getWebSockets().filter(ws => ws.readyState === WebSocket.OPEN).length >= CAPACITY) {
          return failure(503, 'signal directory full');
        }
        const [client, server] = Object.values(new WebSocketPair());
        this.ctx.acceptWebSocket(server);
        save(server, { observed_ip, opened: Date.now(), owner });
        owner = null;
        return new Response(null, { status: 101, webSocket: client });
      } catch (err) {
        return failure(err.status || 503, 'signal admission failed');
      } finally {
        this.#opening.delete(cancelled);
        releaseDevice(this.ctx, this.env, owner);
      }
    }

    const body = await readBody(request);
    if (body instanceof Response) return body;
    const announce = path.endsWith('/announce');
    const target = text(body?.target);
    const peer = announce ? await summarize(body) : null;
    if (announce ? !peer : (!validId(target) || !list(body.controller_addrs, 32))) {
      return failure(400, 'invalid directory request');
    }

    // 续报和精确查询只读一个 KV 键。仅新增设备需清理过期记录、检查 HTTP 容量。
    const kv = this.ctx.storage.kv;
    const now = Date.now();
    const id = announce ? peer.device_id : target;
    const record = kv.get(id);
    if (announce && !record && listActiveHttp(kv, now).size >= CAPACITY) {
      return failure(503, 'directory full');
    }
    let found = active(record, now);
    if (!announce && record && !found) kv.delete(id);
    // 休眠后仍以附件为准。精确命中后只需找到对应连接，其他设备无需参与别名匹配。
    const signals = new Map();
    const sockets = this.ctx.getWebSockets();
    for (const ws of sockets) {
      if (ws.readyState !== WebSocket.OPEN) continue;
      const state = snapshot(ws);
      const live = active(state.peer, now);
      if (!announce && !live) continue;
      if (state.peer?.device_id === id) {
        signals.set(id, { ws, state });
        found = newest(found, live);
        break;
      }
      if (!announce && !found) signals.set(live.device_id, { ws, state });
    }
    if (announce) {
      inheritRegistration(peer, found);
      if (encode(peer).length > SNAPSHOT_BUDGET) peer.targets = [];
      kv.put(peer.device_id, peer);
      // 同步最新资料，但 HTTP 上报不替代信令心跳，也不延长旧连接的有效期。
      const signal = signals.get(peer.device_id);
      if (signal) {
        const { ws, state } = signal;
        state.peer = { ...peer, last_seen_ms: state.peer.last_seen_ms };
        save(ws, state);
      }
      return Response.json({ ok: true, peer_code: peer.peer_code, observed_ip });
    }
    if (!found) {
      const peers = listActiveHttp(kv, now);
      for (const [deviceId, { state }] of signals) {
        peers.set(deviceId, newest(peers.get(deviceId), state.peer));
      }
      found = lookupAlias(peers, target);
    }
    const answer = { ok: true, punched: false, observed_ip, host_addrs: found?.wan_addrs ?? [], peer: found };
    // 复用已获取的信令连接数，不另查房间，也不把信令占用率当作 CPU 负载。
    if (found) {
      answer.relay_load_kind = 'signal_slots';
      answer.relay_load_percent = Math.min(100, Math.round(100 * sockets.length / CAPACITY));
      answer.host_rtt_ms = boundedRtt(found.relay_rtt_ms);
    }
    const signal = signals.get(found?.device_id);
    if (signal && this.#pending.size < MAX_PENDING) {
      const addrs = sanitizeAddresses(body.controller_addrs, 12);
      const ext = offerExtensions(body);
      if (addrs.length || Object.keys(ext).length) {
        const fresh = await this.#requestPunch(signal.ws, found.device_id, body, addrs, ext);
        if (fresh !== null) {
          answer.punched = true;
          Object.assign(answer, fresh.hints);
          answer.host_addrs = [...new Set([...fresh.addrs, ...found.wan_addrs])].slice(0, 32);
          answer.peer = { ...found, wan_addrs: answer.host_addrs };
        }
      }
    } else if (!found) {
      answer.standby_room_waiting = false;
      for (const id of new Set([target, normalize(target)])) {
        if (/^[A-Za-z0-9_.:-]{1,128}$/.test(id) && await this.env.ROOMS.getByName(id).hasWaitingHost()) {
          answer.standby_room_waiting = true;
          break;
        }
      }
    }
    return Response.json(answer, { headers: { 'cache-control': 'no-store' } });
  }

  async webSocketMessage(ws, message) {
    if (ws.readyState !== WebSocket.OPEN) return;
    const send = (type, payload) => ws.send(JSON.stringify({ type, payload }));
    const fail = (code, message) => send('error', { code, message });
    if (typeof message !== 'string') return this.#close(ws, 1003, 'text only');
    if (message.length > MAX_INPUT || bytes(message) > MAX_INPUT) return this.#close(ws, 1009, 'message too large');
    let frame;
    try {
      frame = JSON.parse(message);
    } catch {
      return fail('bad_envelope', 'invalid JSON');
    }
    if (!text(frame?.type)) return fail('bad_envelope', 'missing type');
    const { type, payload } = frame;
    const state = snapshot(ws);
    const { observed_ip } = state;
    if (state.owner?.expiresAt && state.owner.expiresAt <= Date.now()) {
      return this.#close(ws, 4403, 'device authorization ended');
    }
    if (type === 'register_host') {
      const peer = await summarize(payload?.registration);
      if (!peer) return fail('invalid_registration', 'invalid registration');
      if (ws.readyState !== WebSocket.OPEN) return;
      const now = Date.now();
      let previous = active(this.ctx.storage.kv.get(peer.device_id), now);
      // 同一设备只把 offer 交给最近注册的连接，旧连接的心跳不能覆盖新资料。
      for (const other of this.ctx.getWebSockets()) {
        if (other.readyState !== WebSocket.OPEN) continue;
        const old = snapshot(other);
        if (old.peer?.device_id !== peer.device_id) continue;
        previous = newest(previous, active(old.peer, now));
        if (other !== ws) this.#close(other, 1000, 'registration replaced');
      }
      inheritRegistration(peer, previous);
      if (state.peer?.device_id !== peer.device_id) this.#cancelPending(ws);
      state.peer = peer;
      save(ws, state);
      send('registered', { peer_code: peer.peer_code, observed_ip, server_time_ms: peer.last_seen_ms });
    } else if (type === 'heartbeat') {
      const peer = state.peer;
      if (!peer || text(payload?.device_id) !== peer.device_id) {
        return fail('peer_not_registered', 'send register_host before heartbeat');
      }
      if (!validLists(payload)) return fail('bad_envelope', 'invalid heartbeat');
      // 即使目录已超过 TTL，也只允许用本连接的注册快照恢复。
      peer.last_seen_ms = Date.now();
      peer.relay_rtt_ms = boundedRtt(payload.relay_rtt_ms) ?? peer.relay_rtt_ms;
      peer.targets = payload.targets ?? peer.targets;
      // 客户端探测未完成时可能传空列表，不覆盖上次的可用候选。
      const lan = sanitizeAddresses(payload.lan_addrs, 32);
      const wan = sanitizeAddresses(payload.wan_addrs, 28);
      if (lan.length) peer.lan_addrs = lan;
      if (wan.length) peer.wan_addrs = wan;
      save(ws, state);
      send('heartbeat_ack', { observed_ip, server_time_ms: peer.last_seen_ms });
    } else if (type === 'punch_hole_ready') {
      const pending = this.#pending.get(text(payload?.session_id));
      if (!pending || pending.ws !== ws || pending.deviceId !== state.peer?.device_id) return;
      if (Date.now() >= pending.deadline) return pending.finish(null);
      if (!list(payload.host_addrs)) {
        return fail('bad_envelope', 'invalid host_addrs');
      }
      pending.finish({ addrs: sanitizeAddresses(payload.host_addrs, 20), hints: natHints(payload) });
    } else if (frame.must_understand === true || payload?.must_understand === true) {
      fail('unsupported_signal_type', 'unsupported signal type');
    }
  }

  webSocketClose(ws) {
    this.#cancelPending(ws);
    releaseDevice(this.ctx, this.env, snapshot(ws).owner);
    if (ws.readyState === WebSocket.CLOSING) ws.close();
  }

  webSocketError(ws) {
    this.#close(ws, 1011, 'signal error');
  }
}
