// RFC 6238：兼容标准身份验证器的 SHA-1、6 位、30 秒时间步。
const PERIOD = 30_000;
const SESSIONS = 'admin:sessions';
const REPLAY = 'admin:totp';
const MAX_SESSIONS = 16;
const encoder = new TextEncoder();
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const digest = async value => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value))));

function base32(value) {
  if (typeof value !== 'string' || value.length > 256) return null;
  const tidy = value.replaceAll(' ', '').toUpperCase();
  const raw = tidy.replace(/=+$/, '');
  if (!/^[A-Z2-7]{32,103}$/.test(raw) || ![0, 2, 4, 5, 7].includes(raw.length % 8)) return null;
  if (tidy !== raw && tidy.length !== Math.ceil(raw.length / 8) * 8) return null;
  const result = [];
  let bits = 0, acc = 0;
  for (const c of raw) {
    acc = (acc << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      result.push((acc >> bits) & 255);
      acc &= (1 << bits) - 1;
    }
  }
  return acc === 0 ? new Uint8Array(result) : null;
}

async function codeAt(key, counter) {
  const message = new DataView(new ArrayBuffer(8));
  message.setBigUint64(0, BigInt(counter));
  const mac = new DataView(await crypto.subtle.sign('HMAC', key, message));
  const offset = mac.getUint8(19) & 15;
  return String((mac.getUint32(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

// 纯时间向量，用于校验标准测试密钥和时间步。路由从不返回 OTP 或种子。
export async function totpAt(seed, now) {
  const bytes = base32(seed);
  if (!bytes) return null;
  const key = await crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  return codeAt(key, Math.floor(now / PERIOD));
}

async function matchingStep(bytes, otp, now) {
  if (typeof otp !== 'string' || !/^[0-9]{6}$/.test(otp)) return -1;
  const key = await crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const step = Math.floor(now / PERIOD);
  const supplied = encoder.encode(otp);
  let match = -1;
  for (const i of [step - 1, step, step + 1]) {
    const expected = encoder.encode(await codeAt(key, i));
    if (crypto.subtle.timingSafeEqual(expected, supplied)) match = i;
  }
  return match;
}

// 只有入口已经验证管理员密钥才会调用 login；其他调用只验证短期会话。
export async function adminSession(ctx, env, data) {
  const raw = env.KUKU_ADMIN_TOTP_SECRET;
  const seed = raw === undefined ? null : base32(raw);
  const seconds = Number(env.KUKU_ADMIN_SESSION_SECONDS ?? 900);
  const sameSecret = raw !== undefined && [env.KUKU_ADMIN_KEY, env.KUKU_RELAY_KEY]
    .some(value => typeof value === 'string' && typeof raw === 'string' &&
      value.replace(/[ =]/g, '').toUpperCase() === raw.replace(/[ =]/g, '').toUpperCase());
  if (!env.KUKU_ADMIN_KEY || sameSecret || (raw !== undefined && !seed) ||
      !Number.isInteger(seconds) || seconds < 60 || seconds > 3600) return { status: 503 };
  const login = data.op === 'login';
  const token = login ? hex(crypto.getRandomValues(new Uint8Array(32))) : data.session;
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) return { status: 401 };
  // 绑定当前凭据及过期策略，轮换配置即令旧会话失效。KV 中仅保存有界摘要列表。
  const hash = await digest(JSON.stringify([env.KUKU_ADMIN_KEY, raw, seconds, token]));
  const kv = ctx.storage.kv;
  if (!login) {
    const sessions = kv.get(SESSIONS) ?? [];
    if (!sessions.some(s => s.hash === hash && s.expiresAt > Date.now())) return { status: 401 };
    if (data.op === 'logout') kv.put(SESSIONS, sessions.filter(s => s.hash !== hash));
    return { ok: true };
  }

  const step = seed ? await matchingStep(seed, data.otp, Date.now()) : null;
  const seedId = seed ? await digest(hex(seed)) : null;
  // 所有异步运算在事务前完成；并发登录不得消费同一时间步两次。
  return ctx.storage.transactionSync(() => {
    const now = Date.now();
    if (seed) {
      const old = kv.get(REPLAY);
      const last = old?.seedId === seedId ? old.step : -1;
      const failures = old?.seedId === seedId ? old.failures.filter(t => now - t < 60_000) : [];
      if (failures.length >= 5) return { status: 429 };
      if (step <= last || Math.abs(step - Math.floor(now / PERIOD)) > 1) {
        failures.push(now);
        kv.put(REPLAY, { seedId, step: last, failures });
        return { status: 401 };
      }
      kv.put(REPLAY, { seedId, step, failures: [] });
    }
    const expiresAt = now + seconds * 1000;
    const sessions = (kv.get(SESSIONS) ?? []).filter(s => s.expiresAt > now);
    sessions.push({ hash, expiresAt });
    kv.put(SESSIONS, sessions.slice(-MAX_SESSIONS));
    return { ok: true, session: token, expiresAt, now };
  });
}
