import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { relayKeyBytes } from './src/protocol.js';

export function importCode(address, token) {
  const url = new URL(address);
  if (!['https:', 'wss:'].includes(url.protocol) || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) {
    throw new Error('请使用部署输出的 https:// 或 wss:// 根地址，不带路径或凭证');
  }
  const key = typeof token === 'string' ? token.trim() : '';
  if (!relayKeyBytes(key)) {
    throw new Error('密钥须为 8～256 字节，请勿使用示例值或控制字符');
  }
  const ws_url = 'wss://' + url.host;
  const nodes = [{ name: ws_url, ws_url, access_token: key, connection_mode: 'auto' }];
  return 'kuku-relay://v1/' + Buffer.from(JSON.stringify({ v: 1, nodes })).toString('base64url');
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = new URL('.relay-secret.json', import.meta.url);
  const [, , command, address] = process.argv;
  if (command === 'init') {
    try {
      const KUKU_RELAY_KEY = 'kuku_' + randomBytes(32).toString('hex');
      writeFileSync(file, JSON.stringify({ KUKU_RELAY_KEY }), { flag: 'wx', mode: 0o600 });
      console.log('已生成本地密钥 .relay-secret.json，请妥善保管。');
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      console.log('沿用已有 .relay-secret.json。');
    }
  } else if (command === 'import') {
    const { KUKU_RELAY_KEY } = JSON.parse(readFileSync(file, 'utf8'));
    console.log(importCode(address, KUKU_RELAY_KEY));
  } else {
    throw new Error('使用 npm run setup 或 npm run import-code -- https://节点域名');
  }
}
