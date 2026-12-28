// 同时支持按钮创建的独立项目，以及从 Rust 仓库根目录调用。
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { relayKeyBytes } from './src/protocol.js';

const keyFile = '.relay-secret.json';
const secret = 'KUKU_RELAY_KEY';
const fail = message => ({ ok: false, message });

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
      outdir: { type: 'string' },
    } }).values;
  } catch {
    return fail('支持的参数：--name <Worker 名称>、--dry-run、--outdir <目录>、--local-key。');
  }

  const name = opts.name ?? ciName;
  if (ciName && ciName !== name) return fail('指定的 Worker 与 Cloudflare 构建目标不同，已停止。');
  if ((name || opts.name !== undefined) && !/^[a-z0-9][a-z0-9-]{0,62}$/.test(name)) {
    return fail('请检查 Worker 名称，使用小写字母、数字、连字符。');
  }
  const target = name ? ['--name', name] : [];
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
    // secrets.required 只指定绑定名；先核实类型，避免部署继承错误的明文变量。
    const list = run(['secret', 'list', '--format', 'json', ...target]);
    let items;
    try {
      if (list.status === 0) items = JSON.parse(list.stdout);
    } catch { /* 不回显 CLI 返回内容 */ }
    if (!Array.isArray(items)) {
      return fail('未能检查 Worker 的 Secret，部署已停止。请核对目标名称、账号授权和读取权限。新建节点请用部署按钮填写 Secret，或使用 npm run deploy:local。');
    }
    if (!items.some(item => item?.name === secret && item.type === 'secret_text')) {
      return fail('缺少运行时 Secret：KUKU_RELAY_KEY。请在 Worker → 设置 → 运行时变量和密钥中选择 Secret 并设置新随机密钥，再重试。普通文本变量和构建变量不适用。');
    }
    if (items.some(item => ['KUKU_ADMIN_KEY', 'KUKU_ADMIN_TOTP_SECRET'].includes(item?.name) && item.type !== 'secret_text')) {
      return fail('管理员密钥和 TOTP 种子必须使用 Secret 类型。');
    }
  }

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
  // 仅显示独占一行的标准 workers.dev 地址，绝不拼接查询参数或原始构建日志。
  const url = result.stdout.match(/^[ \t]*(https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev)\/?[ \t]*\r?$/im)?.[1];
  const next = url ? '首页：' + url + '/\n健康检查：' + url + '/healthz' : '请打开自己的 Worker 首页和 /healthz。';
  return { ok: true, message: '已发布版本 ' + version + '\n' + next };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = deploy(process.argv.slice(2));
  if (result.ok) console.log(result.message);
  else {
    console.error(result.message);
    process.exitCode = 1;
  }
}
