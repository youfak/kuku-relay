// 同时支持按钮创建的独立项目，以及从 Rust 仓库根目录调用。
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { relayKeyBytes } from './src/protocol.js';

const keyFile = '.relay-secret.json';
const secret = 'KUKU_RELAY_KEY';
const admin = 'KUKU_ADMIN_KEY';
const totp = 'KUKU_ADMIN_TOTP_SECRET';
const fail = message => ({ ok: false, message });

// secret list 仅列出 Secret，不能据此判断后台普通文本变量是否存在。
// 只取白名单内的名称和类型，任何异常都不把 CLI 原始输出传到构建日志。
function inspectSecrets(run, target, required) {
  let items;
  try {
    const result = run(['secret', 'list', '--format', 'json', ...target]);
    if (result.status === 0) items = JSON.parse(result.stdout);
  } catch { /* 统一脱敏 */ }
  if (!Array.isArray(items)) {
    return fail('未能查询运行时 Secret。请检查 Worker 名称、账号和读取权限。');
  }
  const found = new Set();
  for (const item of items) {
    if (![secret, admin, totp].includes(item?.name)) continue;
    if (item.type !== 'secret_text') return fail(item.name + ' 必须是运行时 Secret。');
    found.add(item.name);
  }
  const needed = new Set(required);
  if (found.has(totp)) needed.add(admin);
  const missing = [...needed].filter(name => !found.has(name));
  if (missing.length) {
    return fail('缺少运行时 Secret：' + missing.join('、') +
      '。请在目标 Worker 的生产环境 → 设置 → 运行时变量和密钥中添加 Secret，不要填写构建变量或普通文本。');
  }
  return { ok: true, found };
}

function wrangler(args) {
  let cli;
  try {
    cli = new URL('bin/wrangler.js', import.meta.resolve('wrangler/package.json'));
  } catch {
    throw new Error('未找到 Wrangler。请在 Worker 目录执行 npm ci，或在完整仓库根目录执行 npm --prefix cloudflare ci。');
  }
  // 不继承输出流：控制台中的旧明文变量可能出现在 Wrangler 的配置差异中。
  return spawnSync(process.execPath, [fileURLToPath(cli), ...args], {
    cwd: import.meta.dirname,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, WRANGLER_WRITE_LOGS: 'false', NO_COLOR: '1' },
  });
}

function validLocalKey(read) {
  try {
    const data = JSON.parse(read());
    const key = data[secret];
    return Object.keys(data).length === 1 && relayKeyBytes(key) && key === key.trim();
  } catch {
    return false;
  }
}

// 模板克隆只有 Worker 目录，不假定其父目录一定包含 Rust 仓库。
function localVersion() {
  try {
    return readFileSync(new URL('../VERSION', import.meta.url), 'utf8').trim();
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return '';
  }
}

export function deploy(args, {
  run = wrangler,
  readKey = () => readFileSync(new URL(keyFile, import.meta.url), 'utf8'),
  ciName = process.env.WRANGLER_CI_OVERRIDE_NAME || '',
  version: relayVersion = localVersion(),
  revision = process.env.WORKERS_CI_COMMIT_SHA || process.env.GITHUB_SHA || '',
} = {}) {
  let opts;
  try {
    opts = parseArgs({ args, options: {
      name: { type: 'string' },
      'dry-run': { type: 'boolean' },
      'local-key': { type: 'boolean' },
      'require-admin': { type: 'boolean' },
      'require-totp': { type: 'boolean' },
      outdir: { type: 'string' },
    } }).values;
  } catch {
    return fail('支持的参数：--name <Worker 名称>、--dry-run、--outdir <目录>、--require-admin、--require-totp、--local-key。');
  }

  const name = opts.name ?? ciName;
  if (ciName && ciName !== name) return fail('指定的 Worker 与 Cloudflare 构建目标不同，已停止。');
  if ((name || opts.name !== undefined) && !/^[a-z0-9][a-z0-9-]{0,62}$/.test(name)) {
    return fail('请检查 Worker 名称，使用小写字母、数字、连字符。');
  }
  const target = name ? ['--name', name] : [];
  const required = new Set([secret]);
  if (opts['require-admin'] || opts['require-totp']) required.add(admin);
  if (opts['require-totp']) required.add(totp);
  if (opts['local-key'] && required.has(admin)) {
    return fail('管理模式不能与 --local-key 同时使用。请使用已配置运行时 Secret 的 Worker。');
  }
  const command = ['deploy', '--keep-vars', ...target];
  // --keep-vars 会保留上次部署的值；缺少构建信息时明确重置，避免误报旧版本。
  const release = /^\d{1,8}(?:\.\d{1,8}){2,3}$/.test(relayVersion) ? relayVersion : 'unknown';
  const commit = /^[a-f0-9]{40}$/i.test(revision) ? revision.slice(0, 12) : 'unknown';
  command.push('--var', 'KUKU_RELAY_VERSION:' + release, '--var', 'KUKU_RELAY_REVISION:' + commit);
  if (opts['dry-run']) command.push('--dry-run');
  if (opts.outdir) command.push('--outdir', opts.outdir);
  if (opts['local-key']) {
    if (!validLocalKey(readKey)) {
      return fail('请先运行 npm run setup，或检查 .relay-secret.json：只允许一个 8～256 字节的 KUKU_RELAY_KEY。');
    }
    command.push('--secrets-file', keyFile);
  } else if (!opts['dry-run']) {
    const before = inspectSecrets(run, target, required);
    if (!before.ok) return fail('已在上传前停止。' + before.message);
    for (const name of before.found) required.add(name);
  }
  // 独立的非敏感标志随 --keep-vars 保留，不将密钥内容传入 --var。
  if (required.has(admin)) command.push('--var', 'KUKU_REQUIRE_ADMIN:1');
  if (required.has(totp)) command.push('--var', 'KUKU_REQUIRE_TOTP:1');

  const result = run(command);
  if (result.status !== 0) {
    return fail('Wrangler 执行失败。请运行 npm run check 检查打包，并核对部署权限、Worker 名称和绑定。为保护密钥未输出远端配置差异。');
  }
  if (opts['dry-run']) return { ok: true, message: '打包预检通过（未连接线上账号或校验云端密钥）。' };
  // Wrangler 取消上传时也可能正常退出，不能仅凭退出码宣布部署成功。
  const version = result.stdout?.match(/^Current Version ID:[ \t]*([0-9a-f-]{36})[ \t]*\r?$/im)?.[1];
  if (!version) {
    return fail('未检测到已发布的版本 ID。请先查看 Cloudflare 部署记录，确认是否已上线。');
  }
  let summary = '';
  if (!opts['local-key']) {
    const after = inspectSecrets(run, target, required);
    if (!after.ok) return fail('版本 ' + version + ' 已发布，但 Secret 复核失败。' + after.message);
    summary = '\n已复核运行时 Secret：' + [...after.found].join('、');
    if (!after.found.has(admin)) summary += '\n未检测到 KUKU_ADMIN_KEY Secret。管理节点请使用 deploy:admin。';
  }
  // 仅显示独占一行的标准 workers.dev 地址，绝不拼接查询参数或原始构建日志。
  const url = result.stdout.match(/^[ \t]*(https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev)\/?[ \t]*\r?$/im)?.[1];
  const next = url ? '首页：' + url + '/\n健康检查：' + url + '/healthz' : '请打开自己的 Worker 首页和 /healthz。';
  return { ok: true, message: '已发布版本 ' + version + summary + '\n' + next };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = deploy(process.argv.slice(2));
  if (result.ok) console.log(result.message);
  else {
    console.error(result.message);
    process.exitCode = 1;
  }
}
