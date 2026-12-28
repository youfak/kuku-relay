import test from 'node:test';
import assert from 'node:assert/strict';
import { deploy } from '../deploy.js';

const key = 'KUKU_RELAY_KEY';
const fake = 'fixture-that-must-not-be-logged';
const ok = stdout => ({ status: 0, stdout });
const listed = ok(JSON.stringify([{ name: key, type: 'secret_text' }]));
const unknownBuild = ['--var', 'KUKU_RELAY_VERSION:unknown', '--var', 'KUKU_RELAY_REVISION:unknown'];

function simulate(args, list, options = {}) {
  const calls = [];
  const result = deploy(args, {
    run(argv) {
      calls.push(argv);
      return argv[0] === 'secret' ? (calls.length === 1 ? list : options.after ?? list)
        : ok('Current Version ID: 01234567-1234-1234-1234-0123456789ab');
    },
    readKey: () => JSON.stringify({ [key]: fake }),
    ciName: '',
    version: '',
    revision: '',
    ...options,
  });
  assert.ok(!JSON.stringify({ calls, result }).includes(fake));
  return { calls, result };
}

test('仅注入符合格式的版本和提交短 ID，不把任意环境值写入公开变量', () => {
  const { calls } = simulate(['--dry-run'], null, { version: '0.1.9.029', revision: 'a'.repeat(40) });
  assert.deepEqual(calls[0].slice(2), [
    '--var', 'KUKU_RELAY_VERSION:0.1.9.029', '--var', 'KUKU_RELAY_REVISION:aaaaaaaaaaaa', '--dry-run',
  ]);
  const invalid = simulate(['--dry-run'], null, { version: fake, revision: fake });
  assert.deepEqual(invalid.calls, [['deploy', '--keep-vars', ...unknownBuild, '--dry-run']]);
});

test('云端：预检和部署指向同一个 Worker，密钥只按类型确认', () => {
  for (const [args, ciName] of [[[], 'demo-cf'], [['--name', 'demo-cf'], '']]) {
    const { calls, result } = simulate(args, listed, { ciName });
    assert.equal(result.ok, true);
    assert.deepEqual(calls, [
      ['secret', 'list', '--format', 'json', '--name', 'demo-cf'],
      ['deploy', '--keep-vars', '--name', 'demo-cf', ...unknownBuild],
      ['secret', 'list', '--format', 'json', '--name', 'demo-cf'],
    ]);
  }
});

const admin = 'KUKU_ADMIN_KEY';
const totp = 'KUKU_ADMIN_TOTP_SECRET';
const bindings = (...names) => ok(JSON.stringify(names.map(name => ({ name, type: 'secret_text' }))));

test('托管升级自动识别已有管理员与 TOTP，前后只检查同一 Worker 的名称和类型', () => {
  const { result, calls } = simulate(['--name', 'demo-cf'], bindings(key, admin, totp));
  assert.equal(result.ok, true);
  assert.deepEqual(calls[0], ['secret', 'list', '--format', 'json', '--name', 'demo-cf']);
  assert.deepEqual(calls[2], calls[0]);
  assert.ok(calls[1].includes('KUKU_REQUIRE_ADMIN:1'));
  assert.ok(calls[1].includes('KUKU_REQUIRE_TOTP:1'));
  assert.ok(!calls[1].includes('--secrets-file'));
  assert.ok(!calls[1].some(x => x.startsWith(admin + ':') || x.startsWith(totp + ':')));
  assert.match(result.message, /KUKU_ADMIN_KEY/);
});

test('管理模式和二次验证模式缺少必需 Secret 时停止上传，不接受本地文件绕过', () => {
  for (const [args, before] of [
    [['--require-admin'], listed],
    [['--require-totp'], bindings(key, admin)],
    [[], bindings(key, totp)],
  ]) {
    const { result, calls } = simulate(args, before);
    assert.equal(result.ok, false);
    assert.deepEqual(calls.map(argv => argv[0]), ['secret']);
    assert.match(result.message, /KUKU_ADMIN/);
  }
  assert.equal(simulate(['--require-admin'], bindings(key, admin)).result.ok, true);
  assert.equal(simulate(['--require-totp'], bindings(key, admin, totp)).result.ok, true);
  assert.deepEqual(simulate(['--require-admin', '--local-key'], null).calls, []);
  const dry = simulate(['--require-admin', '--dry-run'], null);
  assert.equal(dry.result.ok, true);
  assert.deepEqual(dry.calls.map(argv => argv[0]), ['deploy']);
});

test('发布后缺失原有 Secret 或查询失败不能误报成功，不输出凭据或执行回写', () => {
  for (const after of [listed, bindings(key, admin), bindings(admin, totp),
    { status: 1, stdout: fake }, ok('invalid'), ok(JSON.stringify([
      { name: key, type: 'secret_text' }, { name: admin, type: 'plain_text', text: fake },
    ]))]) {
    const { calls, result } = simulate([], bindings(key, admin, totp), { after });
    assert.equal(result.ok, false);
    assert.match(result.message, /已发布/);
    assert.deepEqual(calls.map(argv => argv[0]), ['secret', 'deploy', 'secret']);
  }
});

test('缺失、明文、无权限或列表异常均在 deploy 前失败，不打印原始输出', () => {
  for (const list of [
    ok('[]'), ok('{}'), ok(fake), { status: 1, stderr: fake },
    ok(JSON.stringify([{ name: key, type: 'plain_text', text: fake }])),
    ok(JSON.stringify([{ name: key, type: 'secret_text' }, { name: 'KUKU_ADMIN_KEY', type: 'plain_text' }])),
    ok(JSON.stringify([{ name: 'OTHER', type: 'secret_text' }])),
  ]) {
    const { calls, result } = simulate([], list);
    assert.equal(result.ok, false);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], 'secret');
  }
});

test('仅显式本地部署使用密钥文件，拒绝不合规或夹带其他字段的 JSON', () => {
  const { calls } = simulate(['--local-key'], null);
  assert.deepEqual(calls, [['deploy', '--keep-vars', ...unknownBuild, '--secrets-file', '.relay-secret.json']]);
  for (const body of ['{', '{}', '{"KUKU_RELAY_KEY":"short"}',
    JSON.stringify({[key]: '汉'.repeat(86)}), JSON.stringify({[key]: fake, OTHER: fake})]) {
    const { calls, result } = simulate(['--local-key'], null, { readKey: () => body });
    assert.equal(result.ok, false);
    assert.deepEqual(calls, []);
  }
});

test('预演不访问账号；参数或目标冲突不触发任一命令', () => {
  const { calls } = simulate(['--dry-run', '--outdir', '../dist'], null);
  assert.deepEqual(calls, [['deploy', '--keep-vars', ...unknownBuild, '--dry-run', '--outdir', '../dist']]);
  for (const args of [['--name', 'another'], ['--name'], ['--var', fake], ['--config', 'other.json']]) {
    const { calls, result } = simulate(args, listed, { ciName: 'demo' });
    assert.equal(result.ok, false);
    assert.deepEqual(calls, []);
  }
});

test('原始部署差异、报错与未完成上传的结果不会误报成功或泄露值', () => {
  for (const status of [0, 1, null]) {
    const result = deploy([], {
      ciName: '', run: argv => argv[0] === 'secret' ? listed : { status, stderr: fake, stdout: fake },
    });
    assert.equal(result.ok, false);
    assert.ok(!JSON.stringify(result).includes(fake));
  }
});

test('成功日志只提取标准节点地址和版本，不显示配置差异或含查询参数的地址', () => {
  const result = deploy([], {
    ciName: '',
    run: argv => argv[0] === 'secret' ? listed : {
      status: 0, stderr: 'KUKU_RELAY_KEY: ' + fake,
      stdout: ['https://bad.test.workers.dev/?token=' + fake, '  https://node.test.workers.dev',
        'Current Version ID: 01234567-1234-1234-1234-0123456789ab'].join('\r\n'),
    },
  });
  assert.equal(result.ok, true);
  assert.ok(result.message.includes('https://node.test.workers.dev/healthz'));
  assert.ok(!result.message.includes(fake));
});
