const DEVICES = 'policy:devices';
const AUDIT = 'policy:audit';
const MAX_DEVICES = 128;
const MAX_AUDIT = 100;
const ID = /^[a-f0-9]{16}$/;
const CHANGES = new Set(['block', 'unblock', 'revoke']);
const EVENTS = new Set([
  ...CHANGES, 'issue', 'login', 'login_failed', 'logout', 'probe', 'ready',
  'device_only', 'shared_enabled',
]);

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
    const devices = (this.kv.get(DEVICES) ?? []).map(({ id, label, createdAt, blocked }) =>
      ({ id, label, createdAt, blocked }));
    return { devices, audit: this.kv.get(AUDIT) ?? [] };
  }

  log(action, id = '') {
    if (!EVENTS.has(action) || typeof id !== 'string' || (id && !ID.test(id))) return;
    const audit = this.kv.get(AUDIT) ?? [];
    audit.unshift({ at: Date.now(), action, id });
    this.kv.put(AUDIT, audit.slice(0, MAX_AUDIT));
  }

  async issue(label) {
    if (typeof label !== 'string' || /[\p{Cc}\p{Cf}]/u.test(label)) return null;
    label = label.trim();
    if (!label || [...label].length > 32) return null;
    const id = randomHex(8);
    const token = 'krd_' + randomHex(32);
    const hash = await digest(token);
    // 异步计算摘要后再同步检查容量，避免并发发放超限或覆盖另一张凭证。
    return this.storage.transactionSync(() => {
      const devices = this.kv.get(DEVICES) ?? [];
      if (devices.length >= MAX_DEVICES || devices.some(d => d.id === id || d.hash === hash)) return null;
      devices.unshift({ id, label, createdAt: Date.now(), blocked: false, hash });
      this.kv.put(DEVICES, devices);
      this.kv.put('policy:key:' + hash, id);
      this.log('issue', id);
      return { id, token };
    });
  }

  async verify(token) {
    if (typeof token !== 'string' || !/^krd_[a-f0-9]{64}$/.test(token)) return null;
    return this.lookup(await digest(token));
  }

  lookup(hash) {
    if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) return null;
    const id = this.kv.get('policy:key:' + hash);
    return typeof id === 'string' && ID.test(id) ? id : null;
  }

  change(action, id) {
    if (!CHANGES.has(action) || typeof id !== 'string' || !ID.test(id)) return false;
    return this.storage.transactionSync(() => {
      const devices = this.kv.get(DEVICES) ?? [];
      const index = devices.findIndex(device => device.id === id);
      if (index < 0) return false;
      const device = devices[index];
      const key = 'policy:key:' + device.hash;
      if (action === 'revoke') {
        devices.splice(index, 1);
        this.kv.delete(key);
      } else {
        const blocked = action === 'block';
        if (device.blocked === blocked) return true;
        device.blocked = blocked;
        if (blocked) this.kv.delete(key);
        else this.kv.put(key, id);
      }
      this.kv.put(DEVICES, devices);
      this.log(action, id);
      return true;
    });
  }
}
