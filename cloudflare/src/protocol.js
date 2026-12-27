export function relayKeyBytes(value) {
  if (typeof value !== 'string') return null;
  const key = value.trim();
  if (key.length > 256 || /\p{Cc}/u.test(key) ||
      key === 'kuku_replace_with_your_key' || key === 'kuku_your_secret_key_here') return null;
  const bytes = new TextEncoder().encode(key);
  return bytes.length >= 8 && bytes.length <= 256 ? bytes : null;
}

// 管理凭据只允许 HTTP 头可安全承载的可见 ASCII，不与节点或设备凭据共用。
export function adminKeyBytes(env) {
  const admin = env.KUKU_ADMIN_KEY;
  if (typeof admin !== 'string' || !/^[!-~]{32,256}$/.test(admin) ||
      admin.startsWith('krd_') || admin === env.KUKU_RELAY_KEY?.trim()) return null;
  return new TextEncoder().encode(admin);
}

export function buildInfo(env) {
  const version = env.KUKU_RELAY_VERSION;
  const revision = env.KUKU_RELAY_REVISION;
  return {
    version: typeof version === 'string' && /^\d{1,8}(?:\.\d{1,8}){2,3}$/.test(version)
      ? version : 'unknown',
    revision: typeof revision === 'string' && /^[0-9a-f]{12}$/i.test(revision)
      ? revision : 'unknown',
  };
}

export const capabilities = {
  protocol_version: 2,
  max_parallel_lanes: 8,
  supports_raw_stream: false,
  supports_udp_fast: false,
  supports_stun_udp: false,
  // 外部 STUN 仅供能识别此扩展的客户端使用，节点自身不监听 UDP。
  stun_servers: ['stun:stun.cloudflare.com:3478'],
  supports_p2p_punch: true,
  supports_diag_speedtest: false,
  supports_http_tunnel: true,
  tls_enabled: true,
  socket_buf_mb: 0,
  effective_session_kbps: 0,
};

// 与 lib.rs::split_substream_sid 一致：不符合子流语法的 ID 自身就是主会话。
export function splitSession(sid) {
  const i = sid.lastIndexOf('__');
  const tag = sid.slice(i + 2);
  if (i <= 0 || sid.startsWith('__') || sid[i - 1] === '_' ||
      tag.startsWith('_') || !/^[a-zA-Z0-9_-]{1,32}$/.test(tag)) {
    return { base: sid, lane: '' };
  }
  return { base: sid.slice(0, i), lane: tag };
}

export function validFrame(data) {
  if (!(data instanceof ArrayBuffer)) return false;
  const b = new Uint8Array(data);
  return b.length === 0 || b[0] === 0x7f ||
    (b[0] === 0x7e && b.length <= 64 && [1, 2, 17, 18].includes(b[1]));
}

export function failure(status, error) {
  return Response.json({ error }, { status });
}

// 仅交换字面 IP:端口，拒绝主机名、凭证、未指定地址和组播地址。
export function sanitizeAddresses(values, max) {
  const result = new Set();
  if (!Array.isArray(values)) return [];
  for (const value of values) {
    if (result.size >= max) break;
    if (typeof value !== 'string' || value.length > 128) continue;
    const match = /^(?:([a-z][a-z0-9+.\-]{0,15}:\/\/))?(\[[0-9A-Fa-f:.]+\]|(?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/.exec(value.trim());
    if (!match) continue;
    const [, scheme = '', host, raw] = match;
    const port = Number(raw);
    if (!port || port > 65535) continue;
    let ip;
    try { ip = new URL('http://' + host).hostname; } catch { continue; }
    if (ip === '[::]' || ip === '0.0.0.0' || /^\[ff[a-f0-9]{2}:/i.test(ip)) continue;
    if (!ip.startsWith('[') && (ip !== host || /^2(?:2[4-9]|3\d)\./.test(ip))) continue;
    result.add(scheme + ip + ':' + port);
  }
  return [...result];
}
