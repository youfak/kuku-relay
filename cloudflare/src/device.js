// 只有 Worker 才能构造内部头；外部请求头永远不会直接透传。
const admin = env => env.DIRECTORY.getByName('/admin');
export const deviceId = request => request.headers.get('x-device-id') || '';
export async function admitDevice(ctx, env, request) {
  const id = deviceId(request);
  if (!id) return null;
  const rev = Number(request.headers.get('x-device-rev'));
  const room = ctx.id.name;
  if (!room) throw Object.assign(new Error('missing owner'), { status: 503 });
  const grant = await admin(env).manage('acquire', {
    id, rev, room, signal: new URL(request.url).hostname === 'directory.internal',
  });
  if (!grant?.key) throw Object.assign(new Error('device admission denied'), { status: grant?.status || 403 });
  return grant;
}

export function releaseDevice(ctx, env, owner) {
  if (!owner) return;
  ctx.waitUntil(admin(env).manage('release', { id: owner.id, key: owner.key }).catch(() => {}));
}

// 同一设备跨房间共享上行令牌桶。小帧预领至多约 125 ms 的额度；不限制时无 RPC。
const credits = new WeakMap();
export async function chargeDevice(env, owner, bytes) {
  if (!owner) return true;
  const now = Date.now();
  if (owner.expiresAt && owner.expiresAt <= now) return false;
  if (!owner.rateKbps || !bytes) return true;
  const entry = credits.get(owner);
  const available = entry && entry.until > now ? entry.bytes : 0;
  if (available >= bytes) {
    entry.bytes -= bytes;
    return true;
  }
  credits.delete(owner);
  const need = bytes - available;
  const received = await admin(env).manage('debit', { id: owner.id, rev: owner.rev, need });
  if (received < need) return false;
  credits.set(owner, { until: now + 1000, bytes: received - need });
  return true;
}

const unhex = value => Uint8Array.from(value.match(/../g), pair => parseInt(pair, 16));
export async function validProof(grant, hash, proof, now) {
  if (!grant.publicKeyHex) return true;
  if (!proof || !/^\d{10}\.[0-9a-f]{32}\.[0-9a-f]{128}$/.test(proof.header)) return false;
  const [stamp, nonce, signature] = proof.header.split('.');
  if (Math.abs(Number(stamp) * 1000 - now) > 60_000) return false;
  const input = ['kuku-device-v1', proof.method, proof.host, proof.path, proof.query, stamp, nonce, hash].join('\n');
  try {
    const key = await crypto.subtle.importKey('raw', unhex(grant.publicKeyHex), 'Ed25519', false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, unhex(signature), new TextEncoder().encode(input));
  } catch { return false; }
}

export class DeviceRegistry {
  constructor(ctx, env, policy) {
    this.ctx = ctx;
    this.env = env;
    this.policy = policy;
    this.kv = ctx.storage.kv;
    this.buckets = new Map();
    this.next = this.kv.get('lease:next') || 0;
  }

  async verify({ hash, proof }) {
    let grant = this.policy.grant(hash);
    if (!grant) return false;
    if (grant.publicKeyHex) {
      if (!await validProof(grant, hash, proof, Date.now())) return false;
      // 等待验签后再次检查吊销/轮换，随后同步消费 nonce，防止并发重放。
      grant = this.policy.grant(hash);
      if (!grant) return false;
      const now = Date.now();
      const [stamp, nonce] = proof.header.split('.');
      if (Math.abs(Number(stamp) * 1000 - now) > 60_000) return false;
      // 按 nonce 首字符分桶；避免高频隧道每次鉴权重写整个历史。
      const name = 'proof:' + grant.id + ':' + nonce[0];
      const stamps = (this.kv.get(name) || []).filter(item => item.until > now);
      if (stamps.length >= 1024 || stamps.some(item => item.nonce === nonce)) return false;
      stamps.push({ nonce, until: Number(stamp) * 1000 + 60_001 });
      this.kv.put(name, stamps);
    }
    return { id: grant.id, rev: grant.rev };
  }

  debit({ id, rev, need }) {
    const grant = this.policy.current(id, rev);
    if (!grant || !Number.isSafeInteger(need) || need <= 0) return 0;
    if (!grant.rateKbps) return need;
    const now = Date.now();
    const speed = grant.rateKbps * 125;
    const bucket = this.buckets.get(id) || { last: now, balance: speed };
    bucket.balance = Math.min(speed, bucket.balance + Math.max(0, now - bucket.last) * speed / 1000);
    bucket.last = now;
    this.buckets.set(id, bucket);
    if (need > bucket.balance) return 0;
    const reserved = Math.min(Math.floor(bucket.balance), Math.max(need, Math.floor(speed / 8)));
    bucket.balance -= reserved;
    return reserved;
  }

  // 连接索引独立于房间生命周期，休眠后仍可主动通知对应房间关闭。
  stub(lease) {
    return lease.signal ? this.env.DIRECTORY.getByName('private') : this.env.ROOMS.getByName(lease.room);
  }

  leases(id) { return this.kv.get('live:' + id) || []; }

  release({ id, key }) {
    const list = this.leases(id);
    const remaining = list.filter(l => l.key !== key);
    if (remaining.length === list.length) return;
    if (remaining.length) this.kv.put('live:' + id, remaining);
    else this.kv.delete('live:' + id);
  }

  async schedule(at) {
    if (!at || (this.next && this.next <= at)) return;
    this.next = at;
    this.kv.put('lease:next', at);
    try {
      await this.ctx.storage.setAlarm(at);
    } catch (error) {
      if (this.next === at) {
        this.next = 0;
        this.kv.delete('lease:next');
      }
      throw error;
    }
  }

  async acquire({ id, rev, room, signal }) {
    let grant = this.policy.current(id, rev);
    if (!grant) return { status: 403 };
    let list = this.leases(id);
    if (list.length >= (grant.maxConnections || 128)) {
      // 只在满额时核实老连接，收回异常重启后丢失的 HTTP 租约。
      const old = list.filter(l => l.opened < Date.now() - 15_000);
      await Promise.all(old.map(async l => {
        try {
          if (!(await this.stub(l).hasLease(l.key))) this.release({ id, key: l.key });
        } catch { /* 暂时不可达不能当作已关闭 */ }
      }));
      grant = this.policy.current(id, rev);
      if (!grant) return { status: 403 };
      list = this.leases(id);
    }
    if (list.length >= (grant.maxConnections || 128)) return { status: 429 };
    const key = crypto.randomUUID();
    list.push({ key, rev, room, signal, opened: Date.now() });
    this.kv.put('live:' + id, list);
    try {
      if (grant.expiresAt) await this.schedule(grant.expiresAt);
    } catch (error) {
      this.release({ id, key });
      throw error;
    }
    return { key, id, rev, expiresAt: grant.expiresAt, rateKbps: grant.rateKbps };
  }

  async refresh(id, reset = false) {
    const groups = new Map();
    const leases = this.leases(id);
    const retry = new Set(this.kv.get('retry:' + id) || []);
    for (const lease of leases) {
      const active = this.policy.current(id, lease.rev);
      if (active && !reset && !retry.has(lease.key)) {
        if (active.expiresAt) await this.schedule(active.expiresAt);
        continue;
      }
      const name = (lease.signal ? 'signal:' : 'room:') + lease.room;
      if (!groups.has(name)) groups.set(name, { lease, keys: [] });
      groups.get(name).keys.push(lease.key);
    }
    // 重试只针对当时的租约，不能误杀解封后新建立的连接。
    const failed = [];
    await Promise.all([...groups.values()].map(async ({ lease, keys }) => {
      try {
        await this.stub(lease).terminateLeases(keys);
        for (const key of keys) this.release({ id, key });
      } catch {
        failed.push(...keys);
      }
    }));
    if (failed.length) {
      const stored = this.kv.get('retry:' + id) || [];
      this.kv.put('retry:' + id, [...new Set([...stored.filter(k => !retry.has(k)), ...failed])]);
      await this.schedule(Date.now() + 5_000);
    } else if (retry.size) {
      const rest = (this.kv.get('retry:' + id) || []).filter(k => !retry.has(k));
      if (rest.length) this.kv.put('retry:' + id, rest);
      else this.kv.delete('retry:' + id);
    }
    return failed.length;
  }

  async alarm() {
    this.next = 0;
    this.kv.delete('lease:next');
    const ids = new Set([...this.kv.list({ prefix: 'live:' })].map(([k]) => k.slice(5)));
    for (const [k] of this.kv.list({ prefix: 'retry:' })) ids.add(k.slice(6));
    for (const id of ids) await this.refresh(id);
  }
}
