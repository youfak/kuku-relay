import { Policy } from './policy.js';
import { DeviceRegistry } from './device.js';

export const SAMPLE_RATE = 64;
const DAY = 86_400_000;

// 复用 Directory 绑定但只在 /admin 对象中实例化，与在线设备的 KV 和附件隔离。
export class Control {
  constructor(ctx, env) {
    this.kv = ctx.storage.kv;
    this.policy = new Policy(ctx);
    this.registry = new DeviceRegistry(ctx, env, this.policy);
    this.tickets = new Map();
    this.lastFailure = -Infinity;
    this.recent = [];
    this.totals = this.kv.get('metrics');
    this.saved = -Infinity;
  }

  #usage(now, up = 0, down = 0, sample = 0, recent) {
    const day = Math.floor(now / DAY);
    if (this.totals?.day !== day) {
      this.totals = { day, up: 0, down: 0, samples: 0 };
      this.saved = -Infinity;
      this.recent.length = 0;
    }
    const totals = this.totals;
    totals.up += up;
    totals.down += down;
    totals.samples += sample;
    // 聚合到秒桶；容量与房间数和帧率无关。
    const second = Math.floor(now / 1000);
    this.recent = this.recent.filter(b => b.second > second - 10);
    if (up || down) {
      // 新版按事件时间合并，兼容旧版只发累计增量的房间。
      for (const b of recent ?? [{ second, up, down }]) {
        if (!Number.isSafeInteger(b?.second) || b.second <= second - 10 || b.second > second ||
            !Number.isSafeInteger(b.up) || !Number.isSafeInteger(b.down) || b.up < 0 || b.down < 0) continue;
        let bin = this.recent.find(slot => slot.second === b.second);
        if (!bin) {
          bin = { second: b.second, up: 0, down: 0 };
          this.recent.push(bin);
        }
        bin.up += b.up;
        bin.down += b.down;
      }
    }
    if (up || down || sample) {
      // 全节点合并写入；最后一批也会落盘。只在有未落盘数据时保留一次定时器。
      const delay = this.saved + 5_000 - now;
      if (sample || delay <= 0) this.#save();
      else if (!this.timer) this.timer = setTimeout(() => this.#save(), delay);
    }
    return totals;
  }

  #save() {
    clearTimeout(this.timer);
    this.timer = undefined;
    this.kv.put('metrics', this.totals);
    this.saved = Date.now();
  }

  traffic({ up, down, day, recent }) {
    const now = Date.now();
    if ((day === undefined || day === Math.floor(now / DAY)) &&
        [up, down].every(n => Number.isSafeInteger(n) && n >= 0) &&
        (recent === undefined || (Array.isArray(recent) && recent.length <= 10))) {
      this.#usage(now, up, down, 0, recent);
    }
    return this.liveUntil ?? 0;
  }

  sample() { this.#usage(Date.now(), 0, 0, 1); }

  #status(now) {
    // 覆盖 60 秒刷新档，查看停止后自动失效，不写 KV 或安排常驻定时器。
    this.liveUntil = now + 75_000;
    const totals = this.#usage(now);
    const rate = field => this.recent.reduce((sum, b) => sum + b[field], 0) / 10;
    return {
      ...this.policy.list(), now, deviceOnly: this.kv.get('deviceOnly') === true,
      traffic: { up: totals.up, down: totals.down, upBps: rate('up'), downBps: rate('down') },
      usage: {
        date: new Date(now).toISOString().slice(0, 10),
        sampleRate: SAMPLE_RATE, requests: totals.samples ? totals.samples * SAMPLE_RATE : null,
      },
    };
  }

  // 管理页只收到一次性票据，WS 握手不携带管理员密钥；票据随实例回收而失效。
  async run(action, data = {}) {
    const now = Date.now();
    switch (action) {
      case 'status': return this.#status(now);
      case 'shared': return this.kv.get('deviceOnly') !== true;
      case 'verify': return this.registry.verify(data);
      case 'acquire': return this.registry.acquire(data);
      case 'release': return this.registry.release(data);
      case 'debit': return this.registry.debit(data);
      case 'mode':
        if (typeof data.deviceOnly !== 'boolean') return null;
        if (data.deviceOnly && !this.policy.list().devices.some(d => !d.blocked && (!d.expiresAt || d.expiresAt > now))) return null;
        this.kv.put('deviceOnly', data.deviceOnly);
        this.policy.log(data.deviceOnly ? 'device_only' : 'shared_enabled');
        break;
      case 'block': case 'unblock': case 'revoke':
        if (!this.policy.change(action, data.id)) return null;
        if (action !== 'unblock') {
          this.registry.buckets.delete(data.id);
          if (action === 'revoke') {
            for (const key of '0123456789abcdef') this.kv.delete('proof:' + data.id + ':' + key);
          }
          return { ok: true, pending: await this.registry.refresh(data.id) };
        }
        break;
      case 'issue': return this.policy.issue(data.label, data);
      case 'rotate': {
        const issued = await this.policy.rotate(data.id, data.graceSeconds);
        if (!issued) return null;
        return { ...issued, pending: await this.registry.refresh(data.id) };
      }
      case 'limits':
        if (!this.policy.limits(data.id, data.maxConnections, data.rateKbps)) return null;
        this.registry.buckets.delete(data.id);
        return { ok: true, pending: await this.registry.refresh(data.id, true) };
      case 'probe': {
        for (const [key, until] of this.tickets) if (until <= now) this.tickets.delete(key);
        if (this.tickets.size >= 32) return null;
        const ticket = crypto.randomUUID().replaceAll('-', '');
        this.tickets.set(ticket, now + 30_000);
        this.policy.log('probe');
        return { ticket };
      }
      case 'consume': {
        const until = this.tickets.get(data.ticket);
        this.tickets.delete(data.ticket);
        return until > now;
      }
      case 'login_failed':
        if (now - this.lastFailure >= 60_000) {
          this.policy.log(action);
          this.lastFailure = now;
        }
        break;
      case 'login': case 'logout': case 'ready':
        this.policy.log(action);
        break;
      default: return null;
    }
    return { ok: true };
  }
}
