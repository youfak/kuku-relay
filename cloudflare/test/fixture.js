import { readFileSync } from 'node:fs';
import { Miniflare, Log, LogLevel, convertV4MiniflareOptions } from 'miniflare';

const config = JSON.parse(readFileSync(new URL('../wrangler.jsonc', import.meta.url)));
const key = 'test-only-relay-key';
export const headers = { 'x-kuku-relay-key': key };
export const hibernate = (mf, className, name) =>
  mf.unsafeEvictDurableObject(config.name, className, { name, webSockets: 'hibernate' });

export async function start(t, secret = key, vars = {}) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    log: new Log(LogLevel.ERROR),
    workers: [{
      name: config.name,
      modules: [config.main, 'src/home.js', 'src/protocol.js', 'src/readiness.js',
        'src/admin-session.js', 'src/device.js',
        'src/traffic.js', 'src/policy.js', 'src/admin.js', 'src/control.js', 'src/console.js',
        'src/room.js', 'src/directory.js', 'src/tunnel.js', 'src/wire.js']
        .map(path => ({ type: 'ESModule', path })),
      compatibilityDate: config.compatibility_date,
      bindings: { ...config.vars, ...vars, KUKU_RELAY_KEY: secret },
      durableObjects: Object.fromEntries(config.durable_objects.bindings.map(
        ({ name, class_name }) => [name, { className: class_name, useSQLite: true }]
      )),
      ratelimits: Object.fromEntries(config.ratelimits.map(({ name, ...rest }) => [name, rest])),
    }],
  }));
  t.after(() => mf.dispose());
  await mf.ready;
  return mf;
}
