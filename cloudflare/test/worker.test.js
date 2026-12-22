import test from 'node:test';
import assert from 'node:assert/strict';
import { start, headers } from './fixture.js';

test('历史 Compose 占位值不应作为有效凭证', async t => {
  const value = 'kuku_replace_with_your_key';
  const mf = await start(t, value);
  const r = await mf.dispatchFetch('https://relay.test/v1/peers', {
    headers: { 'x-kuku-relay-key': value },
  });
  assert.equal(r.status, 503);
});

test('missing secret fails closed, including readiness', async t => {
  const mf = await start(t, '');
  const page = await (await mf.dispatchFetch('https://relay.test/')).text();
  assert.match(page, /id="setup"/);
  assert.doesNotMatch(page, /type="password"/);
  for (const path of ['/healthz', '/v1/peers', '/v1/relay/r?role=host']) {
    const res = await mf.dispatchFetch('https://relay.test' + path, { headers });
    assert.equal(res.status, 503);
  }
});

test('节点首页只提供本地导入工具，不回显服务端密钥', async t => {
  const secret = 'fixture-key-must-never-appear-in-html';
  const mf = await start(t, secret);
  const response = await mf.dispatchFetch('https://relay.test/');
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /text\/html/);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const csp = response.headers.get('content-security-policy');
  assert.match(csp, /connect-src 'none'/);
  assert.match(csp, /frame-ancestors 'none'/);
  const html = await response.text();
  assert.equal(html.includes(secret), false);
  assert.match(html, /id="key" type="password"/);
  assert.match(html, /id="copy"/);
  const nonce = html.match(/<script nonce="([^"]+)"/)[1];
  assert.ok(csp.includes("script-src 'nonce-" + nonce + "'"));
});

test('capabilities, private endpoints and credential precedence', async t => {
  const mf = await start(t);
  const get = (path, headers = {}) => mf.dispatchFetch('https://relay.test' + path, { headers });
  const health = await (await get('/healthz')).json();
  assert.equal(health.ok, true);
  assert.equal(health.mode, 'self_hosted');
  const caps = await (await get('/v1/relay/capabilities')).json();
  assert.deepEqual(health.capabilities, caps);
  for (const feature of ['udp_fast', 'stun_udp', 'raw_stream']) {
    assert.equal(caps['supports_' + feature], false);
  }
  assert.equal(caps.supports_http_tunnel, true);
  assert.equal(caps.supports_p2p_punch, true);
  assert.deepEqual(caps.stun_servers, ['stun:stun.cloudflare.com:3478']);
  const key = headers['x-kuku-relay-key'];
  assert.deepEqual((await (await get('/v1/self-hosted/peers', headers)).json()).capabilities, caps);
  const lookup = await mf.dispatchFetch('https://relay.test/v1/self-hosted/punch', {
    method: 'POST', headers, body: JSON.stringify({ target: 'offline' }),
  });
  assert.equal(lookup.status, 200);
  assert.deepEqual(JSON.parse(lookup.headers.get('x-kuku-relay-caps')), caps);
  assert.equal((await get('/v1/rendezvous/whoami')).status, 401);
  assert.equal((await get('/v1/peers?token=bad', headers)).status, 401);
  assert.equal((await get('/v1/peers?token=' + key)).status, 200);
  assert.equal((await get('/v1/peers', { authorization: 'Bearer ' + key })).status, 200);
  assert.equal((await get('/v1/relay/test?role=host', headers)).status, 426);
  assert.equal((await get('/v1/relay/%FF?role=host', { ...headers, Upgrade: 'websocket' })).status, 400);
  assert.equal((await get('/v1/stream/test', headers)).status, 404);
});
