import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { consolePage } from '../src/console.js';

const request = new Request('https://relay.test/admin');
const password = 'test-only-administrator-key-for-local-console';
const grant = { ok: true, session: 'a'.repeat(64), now: 0, expiresAt: 900_000 };
const ticket = 'b'.repeat(32);
const forged = '<svg onload="alert(1)">';
const state = {
  version: '0.1.9.029', revision: '123456789abc', now: 10000,
  devices: [{ id: 'one', label: forged, createdAt: 10, blocked: false }],
  online: [{ id: 'demo', at: 10 }], audit: [{ action: 'issue', id: 'one', at: 10 }],
  traffic: { up: 42, down: 55, upBps: 2, downBps: 3 },
  usage: { date: '2026-01-02', requests: 92, budget: 100, sampleRate: 64 },
  deviceOnly: false,
};
const script = html => html.match(/<script nonce="[^"]+">([\s\S]+)<\/script>/)[1];

test('管理页采用每响应独立 nonce，仅允许同源请求与指定 WebSocket 探针', async () => {
  const res = consolePage(request);
  const html = await res.text();
  const csp = res.headers.get('content-security-policy');
  const nonce = html.match(/<script nonce="([^"]+)"[^>]*>/)[1];
  assert.notEqual(csp, consolePage(request).headers.get('content-security-policy'));
  assert.ok(csp.includes("connect-src 'self' wss://relay.test/admin/probe;"));
  for (const directive of ['default-src', 'base-uri', 'frame-ancestors', 'form-action']) {
    assert.ok(csp.includes(directive + " 'none'"));
  }
  assert.ok(csp.includes("script-src 'nonce-" + nonce + "'"));
  assert.ok(csp.includes("style-src 'nonce-" + nonce + "'"));
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.doesNotMatch(html, /innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|document\.cookie|unsafe-inline/);
  assert.ok(!html.includes(password));
});

// 直接运行页面实际发出的脚本，不连接公网、不依赖额外 DOM 库。
async function client(handler, WebSocket, confirm, totp = false) {
  const html = await consolePage(request, totp).text();
  const elements = new Map();
  const listeners = {};
  const calls = [];
  const element = (tag, id, hidden = false) => ({
    tag, id, hidden, children: [], value: '',
    matches: selector => selector.split(', ').includes(tag) || selector.includes('#' + id),
    replaceChildren() { this.children = []; },
    append(child) { this.children.push(child); },
    querySelectorAll: type => [...elements.values()].filter(e => e.tag === type),
  });
  for (const [, tag, id, attrs] of html.matchAll(/<(\w+)[^>]* id="([^"]+)"([^>]*)>/g)) {
    elements.set(id, element(tag, id, attrs.includes('hidden')));
  }
  const get = id => elements.get(id);
  const document = {
    createElement: tag => element(tag),
    getElementById: get,
    addEventListener: (name, action) => { listeners[name] = action; },
    querySelectorAll: () => [...elements.values()].filter(e => e.id !== 'notice'),
  };
  vm.runInNewContext(script(html), {
    document, location: new URL(request.url), window: document, performance,
    setTimeout: (...args) => setTimeout(...args).unref(), clearTimeout, AbortController, AbortSignal, WebSocket, confirm,
    fetch: async (url, init) => {
      calls.push({ url, init });
      return handler(url, init);
    },
  });
  const login = () => {
    get('secret').value = password;
    return get('auth').onsubmit({ preventDefault() {} });
  };
  return { get, calls, login, listeners };
}

test('登录失败不显示管理信息，清理密码，没有 URL 凭据', async () => {
  const { get, calls, login } = await client(() => Response.json({}, { status: 401 }));
  await login();
  assert.equal(get('secret').value, '');
  assert.equal(get('dashboard').hidden, true);
  assert.match(get('notice').textContent, /认证失败/);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/admin/api/login');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer ' + password);
  assert.equal(calls[0].init.redirect, 'error');
  assert.equal(calls[0].init.body, '{}');
});

test('管理员密钥和 OTP 只传登录接口，后续和退出使用会话', async () => {
  const { get, login, calls } = await client(url => Response.json(url.endsWith('/login') ? grant : state),
    undefined, undefined, true);
  get('otp').value = '012345';
  await login();
  assert.equal(get('otp').value, '');
  assert.equal(JSON.parse(calls[0].init.body).otp, '012345');
  assert.equal(calls[1].init.headers.Authorization, 'Session ' + grant.session);
  get('logout').onclick();
  assert.equal(calls[2].init.headers.Authorization, 'Session ' + grant.session);
  assert.ok(!JSON.stringify(calls.slice(1)).includes(password));
});

test('预算警戒线暂停自动刷新；设备名称只渲染文本；退出后延迟签发不回填密钥', async () => {
  let complete;
  const { get, login, calls } = await client(url => {
    if (url.endsWith('/issue')) return new Promise(resolve => { complete = resolve; });
    return Response.json(url.endsWith('/login') ? grant : state);
  });
  await login();
  assert.equal(get('dashboard').hidden, false);
  assert.equal(get('interval').disabled, true);
  assert.equal(get('meter').value, 92);
  assert.equal(get('devices').children[0].children[0].textContent, forged);
  assert.equal(get('count').textContent, 1);
  assert.equal(get('upRate').textContent, '2 B/s');
  get('label').value = '测试设备';
  const issued = get('grant').onsubmit({ preventDefault() {} });
  assert.equal(calls.length, 3);
  get('logout').onclick();
  complete(Response.json({ id: 'one', token: password }));
  await issued;
  assert.equal(get('token').value, '');
  assert.equal(get('dashboard').hidden, true);
  assert.equal(get('issued').hidden, true);
  assert.equal(calls.length, 4);
  assert.equal(calls[3].url, '/admin/api/logout');
});

test('切换模式必须确认；成功后重新读取策略；无可用设备时不能关闭共享', async () => {
  let deviceOnly = false, approve = false;
  const { get, calls, login } = await client((url, init) => {
    if (url.endsWith('/login')) return Response.json(grant);
    if (url.endsWith('/mode')) deviceOnly = JSON.parse(init.body).deviceOnly;
    return Response.json({ ...state, deviceOnly });
  }, undefined, () => approve);
  await login();
  await get('mode').onclick();
  assert.equal(calls.length, 2);
  approve = true;
  await get('mode').onclick();
  assert.equal(calls[2].url, '/admin/api/mode');
  assert.equal(calls[3].url, '/admin/api/status');
  assert.equal(get('policy').textContent, '仅设备密钥');
  const empty = await client(url => Response.json(url.endsWith('/login') ? grant : { ...state, devices: [] }));
  await empty.login();
  assert.equal(empty.get('mode').disabled, true);
});

test('连接诊断只传短票据子协议，连续回显五次并关闭', async () => {
  const frames = [];
  let closed = false;
  let address, protocol;
  class FakeWebSocket {
    constructor(url, value) {
      address = url;
      protocol = value;
      this.readyState = 1;
      queueMicrotask(() => this.onopen());
    }
    send(data) {
      frames.push(data);
      queueMicrotask(() => this.onmessage({ data }));
    }
    close() { closed = true; }
  }
  const { get, login, calls } = await client(url => Response.json(
    url.endsWith('/login') ? grant : url.endsWith('/probe') ? { ticket } : { ...state, usage: { ...state.usage, requests: null } }
  ), FakeWebSocket);
  await login();
  assert.equal(get('meter').hidden, true);
  assert.equal(get('requests').textContent, '未采样');
  await get('probe').onclick();
  assert.equal(calls[2].url, '/admin/api/probe');
  assert.equal(address, 'wss://relay.test/admin/probe');
  assert.equal(protocol, 'kuku.probe.' + ticket);
  assert.deepEqual(frames, ['1','2','3','4','5']);
  assert.equal(closed, true);
  assert.match(get('rtt').textContent, /平均 RTT .*回显超时 0\/5/);
});
