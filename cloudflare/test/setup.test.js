import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { importCode } from '../setup.js';

test('一键部署：模板不含真实密钥，云端不依赖本地密钥文件', () => {
  const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');
  const pkg = JSON.parse(read('package.json'));
  const config = JSON.parse(read('wrangler.jsonc'));
  assert.equal(read('.dev.vars.example').trim(), 'KUKU_RELAY_KEY=');
  assert.equal(config.keep_vars, true);
  assert.deepEqual(config.secrets.required, ['KUKU_RELAY_KEY']);
  assert.ok(pkg.cloudflare.bindings.KUKU_RELAY_KEY.description);
  assert.equal(pkg.scripts.deploy, 'node deploy.js');
  assert.equal(pkg.scripts['deploy:admin'], 'node deploy.js --require-admin');
  assert.equal(pkg.scripts['deploy:local'], 'node deploy.js --local-key');
  assert.deepEqual(config.migrations[0].new_sqlite_classes, ['RelayRoom', 'Directory']);
});

test('导入码与 Rust QuickImportPayload 字段一致，保留密钥特殊字符', () => {
  const key = '测试密钥 +/#?';
  const code = importCode('https://test.workers.dev/', key);
  assert.match(code, /^kuku-relay:\/\/v1\/[A-Za-z0-9_-]+$/);
  const value = JSON.parse(Buffer.from(code.split('/').at(-1), 'base64url'));
  const ws_url = 'wss://test.workers.dev';
  assert.deepEqual(value, { v: 1, nodes: [{ name: ws_url, ws_url, access_token: key, connection_mode: 'auto' }] });
  assert.throws(() => importCode('http://test.workers.dev', key));
  assert.throws(() => importCode('https://test.workers.dev/healthz', key));
  assert.throws(() => importCode('https://test.workers.dev', 'short'));
  for (const key of ['kuku_replace_with_your_key', 'kuku_your_secret_key_here', 'test\nrelay-key']) {
    assert.throws(() => importCode('https://test.workers.dev', key));
  }
});
