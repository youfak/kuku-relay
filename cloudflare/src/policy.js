const DEVICES = 'policy:devices';
const AUDIT = 'policy:audit';
const MAX_DEVICES = 128;
const MAX_AUDIT = 100;
const ID = /^[a-f0-9]{16}$/;
const CHANGES = new Set(['block', 'unblock', 'revoke']);
const EVENTS = new Set([
  ...CHANGES, 'issue', 'login', 'login_failed', 'logout', 'probe', 'ready',
  'device_only', 'shared_enabled', 'rotate', 'limits',
]);
const HASH = /^[a-f0-9]{64}$/;
const validId = id => typeof id === 'string' && ID.test(id);
const bounded = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;
const validLimits = (max, rate) => bounded(max, 128) && bounded(rate, 1_000_000);
const usable = (device, now) => !device.blocked && (!device.expiresAt || now < device.expiresAt);
const overlap = (device, now) => device.previous && now < device.graceUntil ? device.graceUntil : 0;
const permissions = d => ({
  maxConnections: d.maxConnections ?? 0, rateKbps: d.rateKbps ?? 0,
  publicKeyHex: d.publicKeyHex ?? '',
});
const access = (d, prev = false) => ({
  id: d.id, rev: (d.rev ?? 0) - Number(prev), ...permissions(d),
  expiresAt: prev ? d.graceUntil : (d.expiresAt ?? 0),
});
const collision = (devices, hash) => devices.some(d => d.hash === hash || d.previous === hash);

const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const randomHex = size => hex(crypto.getRandomValues(new Uint8Array(size)));
async function digest(token) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token))));
}

// 仅用于独立管理对象。日常鉴权只读取一个摘要索引，不扫描设备表、不写入心跳。
export class Policy {
  constructor(ctx) {
    this.storage = ctx.storage;
    this.kv = ctx.storage.kv;
  }

  list() {
    const now = Date.now();
    const devices = (this.kv.get(DEVICES) ?? []).map(d => ({
      id: d.id, label: d.label, createdAt: d.createdAt, blocked: d.blocked,
      ...permissions(d), expiresAt: d.expiresAt ?? 0, graceUntil: overlap(d, now),
    }));
    return { devices, audit: this.kv.get(AUDIT) ?? [] };
  }

  log(action, id = '') {
    if (!EVENTS.has(action) || typeof id !== 'string' || (id && !ID.test(id))) return;
    const audit = this.kv.get(AUDIT) ?? [];
    audit.unshift({ at: Date.now(), action, id });
    this.kv.put(AUDIT, audit.slice(0, MAX_AUDIT));
  }

  // 设备资料、凭据索引、会话索引与审计始终同事务更新。两代共享限额和封禁状态。
  #save(devices, device, action, now) {
    const kv = this.kv;
    const revoked = action === 'revoke';
    const id = device.id;
    kv.put(DEVICES, devices);
    const grants = [];
    for (const previous of [false, true]) {
      const hash = previous ? device.previous : device.hash;
      if (!hash) continue;
      if (revoked || !usable(device, now) || (previous && !overlap(device, now))) {
        kv.delete('policy:key:' + hash);
      } else {
        const grant = access(device, previous);
        kv.put('policy:key:' + hash, grant);
        grants.push(grant);
      }
    }
    if (revoked) kv.delete('policy:grants:' + id);
    else kv.put('policy:grants:' + id, grants);
    this.log(action, id);
  }

  async issue(label, options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) return null;
    const { ttlSeconds = 0, maxConnections = 0, rateKbps = 0, publicKeyHex = '' } = options;
    if (!bounded(ttlSeconds, 31_536_000) || !validLimits(maxConnections, rateKbps) ||
        typeof publicKeyHex !== 'string' || (publicKeyHex !== '' && !HASH.test(publicKeyHex))) return null;
    if (typeof label !== 'string' || /[\p{Cc}\p{Cf}]/u.test(label)) return null;
    label = label.trim();
    if (!label || [...label].length > 32) return null;
    const id = randomHex(8);
    const token = (publicKeyHex ? 'krb_' : 'krd_') + randomHex(32);
    const hash = await digest(token);
    // 异步计算摘要后再同步检查容量，避免并发发放超限或覆盖另一张凭证。
    return this.storage.transactionSync(() => {
      const devices = this.kv.get(DEVICES) ?? [];
      if (devices.length >= MAX_DEVICES || devices.some(d => d.id === id) || collision(devices, hash)) return null;
      const now = Date.now();
      const device = { id, label, createdAt: now, blocked: false, hash, rev: 0,
        expiresAt: ttlSeconds ? now + ttlSeconds * 1000 : 0, maxConnections, rateKbps, publicKeyHex };
      devices.unshift(device);
      this.#save(devices, device, 'issue', now);
      return { id, token };
    });
  }

  async verify(token) {
    if (typeof token !== 'string' || !/^kr[db]_[a-f0-9]{64}$/.test(token)) return null;
    return this.lookup(await digest(token));
  }

  lookup(hash) {
    return this.grant(hash)?.id ?? null;
  }

  grant(hash) {
    if (typeof hash !== 'string' || !HASH.test(hash)) return null;
    const entry = this.kv.get('policy:key:' + hash);
    if (validId(entry)) return this.current(entry, 0);
    return entry && validId(entry.id) && usable(entry, Date.now()) ? entry : null;
  }

  current(id, rev) {
    if (!validId(id) || !Number.isSafeInteger(rev) || rev < 0) return null;
    const grants = this.kv.get('policy:grants:' + id);
    const now = Date.now();
    if (grants) return grants.find(g => g.rev === rev && usable(g, now)) ?? null;
    // 升级前的字符串索引无代号，仅兼容第 0 代；首次修改时建立完整索引。
    if (rev !== 0) return null;
    const legacy = (this.kv.get(DEVICES) ?? []).find(d => d.id === id && d.rev === undefined);
    return legacy && usable(legacy, now) ? access(legacy) : null;
  }

  async rotate(id, graceSeconds = 0) {
    if (!validId(id) || !bounded(graceSeconds, 86_400)) return null;
    const original = (this.kv.get(DEVICES) ?? []).find(d => d.id === id);
    if (!original || !usable(original, Date.now())) return null;
    const token = (original.publicKeyHex ? 'krb_' : 'krd_') + randomHex(32);
    const hash = await digest(token);
    return this.storage.transactionSync(() => {
      const devices = this.kv.get(DEVICES) ?? [];
      const device = devices.find(d => d.id === id);
      const now = Date.now();
      // 与异步生成新密钥期间完成的撤销或轮换保持一致，不覆盖已更新的代。
      if (!device || !usable(device, now) || device.hash !== original.hash || collision(devices, hash)) return null;
      if (device.previous) this.kv.delete('policy:key:' + device.previous);
      this.kv.delete('policy:key:' + device.hash);
      device.previous = graceSeconds ? device.hash : null;
      device.graceUntil = graceSeconds ? Math.min(now + graceSeconds * 1000, device.expiresAt || Infinity) : 0;
      device.rev = (device.rev ?? 0) + 1;
      device.hash = hash;
      this.#save(devices, device, 'rotate', now);
      return { id, token };
    });
  }

  limits(id, maxConnections, rateKbps) {
    if (!validId(id) || !validLimits(maxConnections, rateKbps)) return false;
    return this.storage.transactionSync(() => {
      const devices = this.kv.get(DEVICES) ?? [];
      const device = devices.find(d => d.id === id);
      if (!device || (device.expiresAt && device.expiresAt <= Date.now())) return false;
      device.maxConnections = maxConnections;
      device.rateKbps = rateKbps;
      this.#save(devices, device, 'limits', Date.now());
      return true;
    });
  }

  change(action, id) {
    if (!CHANGES.has(action) || typeof id !== 'string' || !ID.test(id)) return false;
    return this.storage.transactionSync(() => {
      const devices = this.kv.get(DEVICES) ?? [];
      const index = devices.findIndex(device => device.id === id);
      if (index < 0) return false;
      const device = devices[index];
      if (action === 'revoke') {
        devices.splice(index, 1);
      } else {
        const blocked = action === 'block';
        if (device.blocked === blocked) return true;
        device.blocked = blocked;
      }
      this.#save(devices, device, action, Date.now());
      return true;
    });
  }
}
