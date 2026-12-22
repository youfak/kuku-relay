const DEADLINE_MS = 1500;
const CACHE_MS = 5000;
const timedOut = Symbol('timeout');
const snapshots = new WeakMap();

async function probe(binding, name, expected) {
  let timer;
  try {
    const reply = await Promise.race([
      binding.getByName(name).ready(),
      new Promise(resolve => { timer = setTimeout(() => resolve(timedOut), DEADLINE_MS); }),
    ]);
    if (reply === timedOut) return 'timeout';
    return reply === expected ? 'ok' : 'error';
  } catch {
    return 'error';
  } finally {
    clearTimeout(timer);
  }
}

export async function readiness(env) {
  // 只在同一环境内短暂复用脱敏结果，不跨请求共享 RPC、Promise 或响应流。
  let snapshot = snapshots.get(env);
  if (!snapshot || snapshot.expires <= Date.now()) {
    const [rooms, directory] = await Promise.all([
      // 斜杠不在业务会话 ID 允许的字符集内。
      probe(env.ROOMS, '/diag/ready', 'rooms'),
      probe(env.DIRECTORY, 'private', 'directory'),
    ]);
    const ok = rooms === 'ok' && directory === 'ok';
    snapshot = { expires: Date.now() + CACHE_MS, body: { ok, components: { rooms, directory } } };
    snapshots.set(env, snapshot);
  }
  return Response.json(snapshot.body, { status: snapshot.body.ok ? 200 : 503 });
}
