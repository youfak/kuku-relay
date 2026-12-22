import test from 'node:test';
import assert from 'node:assert/strict';
import { importCode } from '../setup.js';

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
});
