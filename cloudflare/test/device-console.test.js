import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { consolePage } from '../src/console.js';

// 只测试设备表单。替换发送与刷新函数，不使用管理会话或访问实际 Worker。
async function form() {
  const html = await consolePage(new Request('https://relay.test/admin')).text();
  const script = html.match(/<script nonce="[^"]+">([\s\S]+)<\/script>/)[1];
  const fields = new Map();
  for (const [, id, attrs] of html.matchAll(/<\w+[^>]* id="([^"]+)"([^>]*)>/g)) {
    fields.set(id, {
      id, hidden: attrs.includes('hidden'), value: attrs.match(/value="([^"]*)"/)?.[1] || '',
      querySelectorAll: () => [], addEventListener() {},
    });
  }
  const calls = [];
  const get = id => fields.get(id);
  const sandbox = vm.createContext({
    document: { getElementById: get, addEventListener() {} },
    window: { addEventListener() {} }, location: new URL('https://relay.test/'),
    setTimeout, clearTimeout, AbortController, AbortSignal, confirm: () => true,
    sendForm: async (_, command, data) => {
      calls.push([command, JSON.parse(JSON.stringify(data))]);
      return { id: 'demo', token: 'mock-' + command };
    },
  });
  const methods = vm.runInContext(script + '\nsession = {}; api = sendForm; refresh = async () => {}; ' +
    'run = async fn => fn(session); ({editDevice, deviceDescription});', sandbox);
  const submit = id => get(id).onsubmit({ preventDefault() {} });
  return { get, calls, submit, ...methods };
}

test('设备签发校验秒数、连接数、速率和可选公钥；新密钥未清除时禁止覆盖', async () => {
  const { get, calls, submit, editDevice } = await form();
  get('label').value = 'phone';
  get('publicKeyHex').value = 'not-a-key';
  await submit('grant');
  assert.equal(calls.length, 0);
  get('publicKeyHex').value = 'AB'.repeat(32);
  get('ttlSeconds').value = '31536001';
  await assert.rejects(submit('grant'), { status: 400 });
  get('ttlSeconds').value = '7200';
  get('maxConnections').value = '2';
  get('rateKbps').value = '1024';
  await submit('grant');
  assert.deepEqual(calls, [['issue', { label: 'phone', ttlSeconds: 7200, maxConnections: 2, rateKbps: 1024, publicKeyHex: 'ab'.repeat(32) }]]);
  assert.equal(get('publicKeyHex').value, '');
  editDevice({ id: 'demo' }, 'rotate');
  assert.equal(get('deviceEdit').hidden, true);
  assert.equal(get('token').value, 'mock-issue');
  get('clear').onclick();
  assert.equal(get('token').value, '');
  get('label').value = 'desktop';
  await submit('grant');
  assert.deepEqual(calls[1], ['issue', { label: 'desktop', ttlSeconds: 0, maxConnections: 0, rateKbps: 0 }]);
});

test('设备限额、轮换过渡期和生命周期显示', async () => {
  const { get, calls, submit, editDevice, deviceDescription } = await form();
  const device = { id: 'abc', label: 'A', createdAt: 1, expiresAt: 10000, graceUntil: 5000, maxConnections: 3, rateKbps: 50 };
  assert.match(deviceDescription(device, 100)[1], /旧密钥过渡至/);
  assert.match(deviceDescription(device, 10000)[1], /已过期/);
  assert.deepEqual([...deviceDescription(device, 10000)[2]], ['revoke']);
  editDevice(device, 'limits');
  assert.equal(get('editConnections').value, '3');
  get('editConnections').value = '129';
  await assert.rejects(submit('deviceEdit'), { status: 400 });
  get('editConnections').value = '4';
  await submit('deviceEdit');
  assert.deepEqual(calls[0], ['limits', { id: 'abc', maxConnections: 4, rateKbps: 50 }]);
  editDevice(device, 'rotate');
  get('graceSeconds').value = '86401';
  await assert.rejects(submit('deviceEdit'), { status: 400 });
  get('graceSeconds').value = '120';
  await submit('deviceEdit');
  assert.deepEqual(calls[1], ['rotate', { id: 'abc', graceSeconds: 120 }]);
  assert.equal(get('token').value, 'mock-rotate');
});
