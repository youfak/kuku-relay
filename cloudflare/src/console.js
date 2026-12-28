const styles = `
  * { box-sizing: border-box }
  [hidden] { display: none !important }
  body { margin: 0; background: #f2f7f7; color: #16313b; font: 15px/1.6 system-ui,sans-serif;
    font-variant-numeric: tabular-nums; overflow-wrap: anywhere }
  main { width: min(100% - 32px, 1060px); margin: 28px auto 60px }
  header,.row,li { display: flex; flex-wrap: wrap; gap: 10px; align-items: center }
  header,h1 { font-weight: 750; font-size: 22px; letter-spacing: -.03em }
  h1,h2,p,ul { margin: 0 }
  h2 { font-size: 18px }
  p,small,label { color: #506670; font-size: 14px }
  a { color: #086555; font-size: 15px; letter-spacing: 0 }
  .fill { flex: 1; min-width: 115px }
  .stack,section { display: grid; gap: 14px; align-content: start; min-width: 0 }
  .grid { display: grid; gap: 14px; grid-template-columns: repeat(auto-fit,minmax(min(100%,365px),1fr)) }
  section { background: white; border: 1px solid #d5e2e6; border-radius: 18px; padding: clamp(16px,3vw,24px);
    box-shadow: 0 10px 35px #123c4708 }
  #login { width: min(100%,440px); margin: 10vh auto 0 }
  input,select,button { border-radius: 9px; padding: 9px 14px; min-height: 42px; font: inherit; color: inherit }
  input,select { min-width: 0; border: 1px solid #a7bbc1; background: white; font-size: 16px }
  input { width: 100% }
  button { border: 0; cursor: pointer; background: #e9f1f3; font-weight: 600 }
  .primary { color: white; background: #087363 }
  .danger { background: #fff0ed; color: #9b321e }
  button:disabled { opacity: .55; cursor: not-allowed }
  button:enabled:hover { filter: brightness(.94) }
  :focus-visible { outline: 3px solid #1485a1; outline-offset: 3px }
  #notice { text-align: center; min-height: 28px; color: #985122; margin: 6px 0 }
  .hero { background: #133e48; color: white; border-color: transparent }
  .hero small,.hero p { color: #c6e5e3 }
  .hero .row { gap: 16px }
  strong { display: block; font-size: clamp(22px,4vw,30px); letter-spacing: -.03em }
  small { display: block }
  progress { accent-color: #087363; height: 13px; width: 100% }
  .warning { color: #9d4119; accent-color: #c97737 }
  ul { padding: 0; max-height: 370px; overflow-y: auto }
  li { padding: 10px 3px; border-top: 1px solid #e0ebec }
  #issued { background: #e6f7f2; padding: 14px; border-radius: 12px }
  #grant, #deviceEdit { padding: 14px; border-radius: 12px; background: #f3f7f7 }
  .fields { display: grid; align-items: end; gap: 12px; grid-template-columns: repeat(auto-fit,minmax(min(100%,175px),1fr)) }
  .fields label { display: grid; gap: 4px; min-width: 0 }
  #devices li .fill { flex-basis: min(100%,340px) }
  #devices li small { white-space: pre-line }
  #token { font-family: ui-monospace,monospace }
  #tests { white-space: pre-line }
  #build { text-align: center }
`;

const markup = totpRequired => `
<main>
  <header>
    <svg aria-hidden="true" width="32" height="32" viewBox="0 0 32 32" fill="none">
      <rect width="32" height="32" rx="9" fill="#087363"/>
      <path d="M9 9v14m14-14-14 7 14 7" stroke="white" stroke-width="2.5"/>
      <circle cx="23" cy="9" r="3" fill="#a9f6da"/><circle cx="23" cy="23" r="3" fill="#a9f6da"/>
    </svg>
    <span class="fill">KuKu Relay</span><a href="/">节点首页</a>
    <button id="logout" hidden>退出管理</button>
  </header>
  <p id="notice" role="status"></p>
  <section id="login">
    <h1>登录节点管理</h1>
    <p id="host"></p>
    <noscript>请启用 JavaScript 以管理节点。</noscript>
    <form id="auth" class="stack" autocomplete="off">
      <label for="secret">管理员密钥 · KUKU_ADMIN_KEY</label>
      <input id="secret" required type="password" maxlength="256" spellcheck="false" autocomplete="off" autocapitalize="none">
      ${totpRequired ? '<label for="otp">动态验证码（6 位）</label><input id="otp" type="text" inputmode="numeric" pattern="[0-9]{6}" required maxlength="6" autocomplete="one-time-code">' : ''}
      <button class="primary" id="enter">登录</button>
    </form>
    <small>请使用独立的管理员密钥。登录后仅使用短期会话，过期、退出或刷新后需重新登录。</small>
  </section>
  <div id="dashboard" class="stack" hidden>
    <div class="row">
      <h1 class="fill">运行概览</h1>
      <small id="updated"></small>
      <select id="interval" aria-label="刷新间隔">
        <option value="0">手动刷新</option>
        <option value="60">每 60 秒</option>
        <option value="5">每 5 秒</option>
      </select>
      <button id="refresh">刷新</button>
    </div>
    <section class="hero">
      <div class="row">
        <div class="fill"><small>信令在线</small><strong id="count"></strong><small id="grants"></small></div>
        <div class="fill"><small>↑ 上行速率</small><strong id="upRate"></strong><small id="up"></small></div>
        <div class="fill"><small>↓ 下行速率</small><strong id="downRate"></strong><small id="down"></small></div>
      </div>
      <p>按被控端视角统计，速率取近 10 秒。自动刷新会消耗请求额度，页面隐藏或闲置 5 分钟时暂停。</p>
    </section>
    <div class="grid">
      <section>
        <h2>Workers 今日请求预算</h2>
        <strong id="requests"></strong>
        <progress aria-label="预计请求预算使用比例" id="meter" max="100" value="0"></progress>
        <p id="budget"></p>
        <small id="sample"></small>
      </section>
      <section>
        <h2>连接诊断</h2>
        <div class="row"><button id="ready">就绪检查</button><button id="probe">WebSocket 测试</button></div>
        <div id="tests" role="status"><p id="readiness">尚未检查房间与目录</p><p id="rtt">尚未测量回显延迟</p></div>
        <small>仅检查浏览器到节点。回显超过 1.5 秒视为应用层丢失，不代表底层网络丢包。</small>
      </section>
    </div>
    <section>
      <div class="row">
        <h2 class="fill">设备授权</h2><p id="policy"></p><button id="mode"></button>
      </div>
      <p>每台设备使用独立密钥。封禁或撤销将拒绝新请求，并立即通知已有连接断开；实际断开可能有延迟。若共享密钥仍开启，持有者仍可使用共享密钥。</p>
      <form id="grant" class="stack" autocomplete="off">
        <div class="fields">
          <label>设备名称<input id="label" required maxlength="32" placeholder="例如：书房台式机"></label>
          <label>有效期（秒）<input id="ttlSeconds" type="number" min="0" max="31536000" step="1" value="0" required></label>
          <label>并发连接上限<input id="maxConnections" type="number" min="0" max="128" step="1" value="0" required></label>
          <label>速率上限（kbps）<input id="rateKbps" type="number" min="0" max="1000000" step="1" value="0" required></label>
        </div>
        <small>有效期为 0 表示长期，最长 365 天。并发为 0 使用系统上限 128，信令和子通道分别计数。限速为 0 不限，非零时收发共享额度；超限可能断开连接。</small>
        <label>绑定 Ed25519 公钥（可选）<input id="publicKeyHex" maxlength="64" pattern="[0-9a-fA-F]{64}" placeholder="普通客户端请留空" spellcheck="false" autocapitalize="none"></label>
        <small>仅支持请求签名的客户端才能使用绑定密钥。普通客户端请留空；只填 64 位十六进制公钥，切勿填写私钥。</small>
        <button class="primary" id="issue">签发密钥</button>
      </form>
      <div id="issued" class="stack" hidden>
        <label for="token">新设备密钥只显示一次。请立即保存，前往 <a href="/" target="_blank" rel="noopener noreferrer">节点首页</a> 生成导入码。</label>
        <input id="token" readonly autocomplete="off" spellcheck="false">
        <div class="row"><button id="copy">复制密钥</button><button id="clear">已保存，清除</button></div>
        <small role="status" id="copied"></small>
      </div>
      <form id="deviceEdit" class="stack" hidden autocomplete="off">
        <h3 id="deviceTitle"></h3>
        <div class="fields" id="limitsFields">
          <label>并发上限（0 使用系统上限 128）<input id="editConnections" type="number" min="0" max="128" step="1" required></label>
          <label>速率上限（kbps，0 不限制）<input id="editRate" type="number" min="0" max="1000000" step="1" required></label>
        </div>
        <div class="stack" id="rotateFields">
          <label>旧密钥过渡期（秒）<input id="graceSeconds" type="number" min="0" max="86400" step="1" required></label>
          <small>最长 24 小时。请在过渡期结束前更新客户端。设为 0 会立即停用旧密钥；再次轮换前请确认上次已迁移完成。</small>
        </div>
        <div class="row"><button class="primary" id="applyDevice">保存</button><button type="button" id="cancelDevice">取消</button></div>
      </form>
      <ul id="devices" aria-label="已签发设备密钥"></ul>
    </section>
    <div class="grid">
      <section><h2>在线设备</h2><small>信令识别码与授权编号不同。</small><ul id="online"></ul></section>
      <section><h2>近期操作</h2><ul id="audit"></ul></section>
    </div>
    <small id="build"></small>
  </div>
</main>`;


// 用字符串保留独立浏览器上下文，构建器不会将客户端代码移动到 Worker 闭包。
const script = `
'use strict';
const $ = id => document.getElementById(id);
const text = (id, value) => { $(id).textContent = value; };
const date = ms => new Date(ms).toLocaleString('zh-CN', { hour12: false });
const actions = new Map([
  ['login', '登录管理'], ['issue', '签发密钥'], ['revoke', '撤销密钥'],
  ['limits', '调整限额'], ['rotate', '轮换密钥'],
  ['block', '封禁密钥'], ['unblock', '解封密钥'], ['mode', '切换模式'], ['login_failed', '登录失败'],
  ['device_only', '仅允许设备密钥'], ['shared_enabled', '允许共享密钥'],
  ['logout', '退出管理'], ['probe', '连接测试'], ['ready', '就绪检查']
]);
let session, timer, expiryTimer;
let lastActive = Date.now();
text('host', location.host);

function clearToken() {
  $('token').value = '';
  $('issued').hidden = true;
  text('copied', '');
  if (!session) {
    closeDeviceEdit();
    resetGrant();
  }
}

function exit(reason = '') {
  clearTimeout(timer);
  clearTimeout(expiryTimer);
  if ($('otp')) $('otp').value = '';
  session?.abort.abort();
  session = null;
  for (const el of document.querySelectorAll('#dashboard [id]')) {
    if (el.matches('p, strong, small, ul, #mode')) el.textContent = '';
  }
  clearToken();
  $('secret').value = $('label').value = '';
  $('interval').value = '0';
  $('meter').value = 0;
  $('dashboard').hidden = $('logout').hidden = true;
  $('login').hidden = $('enter').disabled = false;
  text('notice', reason);
}

async function api(s, name, data, password) {
  const options = {
    mode: 'same-origin', redirect: 'error', cache: 'no-store', credentials: 'omit',
    headers: { Authorization: name === 'login' ? 'Bearer ' + password : 'Session ' + s.token },
    signal: AbortSignal.any([s.abort.signal, AbortSignal.timeout(12000)])
  };
  if (data) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(data);
  }
  const res = await fetch('/admin/api/' + name, options);
  const result = await res.json().catch(() => null);
  s.abort.signal.throwIfAborted();
  if (!res.ok && !(name === 'ready' && res.status === 503 && result?.components)) {
    throw Object.assign(new Error(), { status: res.status });
  }
  if (!result) throw new Error();
  return result;
}

function schedule() {
  clearTimeout(timer);
  const seconds = Number($('interval').value);
  if (session?.capped || session?.busy || !session || !seconds || document.hidden) return;
  timer = setTimeout(() => {
    if (!document.hidden && Date.now() - lastActive < 300000) run(refresh);
  }, seconds * 1000);
}

function activity() {
  const idle = Date.now() - lastActive >= 300000;
  lastActive = Date.now();
  if (idle) schedule();
}

function controls(s) {
  for (const button of $('dashboard').querySelectorAll('button')) {
    if (!['copy','clear'].includes(button.id)) button.disabled = s.busy;
  }
  $('enter').disabled = s.busy;
  $('issue').disabled = s.busy || !$('issued').hidden || !!s.deviceEdit;
  $('mode').disabled = s.busy || (!s.deviceOnly && !s.active);
}

// 同一会话只执行一个操作。注销后即使先前响应才返回，也不能回填另一会话。
async function run(task) {
  const s = session;
  if (!s || s.busy) return;
  s.busy = true;
  clearTimeout(timer);
  controls(s);
  text('notice', '');
  try {
    await task(s);
  } catch (error) {
    if (session !== s) return;
    const status = error.status;
    const message = status === 401 || status === 403 ? '认证失败或会话过期，请核对管理员密钥和动态验证码。'
      : status === 429 ? '请求过于频繁，请稍后再试。'
      : status === 503 ? '管理服务未就绪，请检查密钥配置与服务状态。'
      : status === 409 || status === 400 ? '操作被拒绝，请检查名称、可用密钥或刷新后再试。'
      : '请求失败，请检查网络并刷新确认当前状态。';
    if (status === 401 || status === 403 || !$('login').hidden) return exit(message);
    $('interval').value = '0';
    text('notice', message);
  } finally {
    if (s === session) {
      s.busy = false;
      controls(s);
      schedule();
    }
  }
}

function bytes(n) {
  if (!Number.isFinite(n)) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return n.toLocaleString('zh-CN', { maximumFractionDigits: 1 }) + ' ' + units[i];
}

function resetGrant() {
  $('label').value = $('publicKeyHex').value = '';
  $('ttlSeconds').value = $('maxConnections').value = $('rateKbps').value = '0';
}

function closeDeviceEdit() {
  if (session) session.deviceEdit = null;
  $('deviceEdit').hidden = true;
  text('deviceTitle', '');
  $('editConnections').value = $('editRate').value = $('graceSeconds').value = '';
}

function editDevice(device, command) {
  if (!session || session.busy) return;
  if (!$('issued').hidden) {
    text('notice', '请先保存并清除上一次签发的密钥。');
    return;
  }
  const rotate = command === 'rotate';
  session.deviceEdit = { command, id: device.id };
  text('deviceTitle', actions.get(command) + ' · ' + device.label + '（' + device.id + '）');
  text('applyDevice', rotate ? '生成新密钥' : '保存限额');
  $('limitsFields').hidden = $('editConnections').disabled = $('editRate').disabled = rotate;
  $('rotateFields').hidden = $('graceSeconds').disabled = !rotate;
  $('editConnections').value = String(device.maxConnections ?? 0);
  $('editRate').value = String(device.rateKbps ?? 0);
  $('graceSeconds').value = '300';
  $('deviceEdit').hidden = false;
  controls(session);
  $(rotate ? 'graceSeconds' : 'editConnections').focus?.();
}

function numberField(id, max) {
  const raw = $(id).value.trim();
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > max) throw Object.assign(new Error(), { status: 400 });
  return n;
}

function showDeviceToken(data) {
  if (typeof data.token !== 'string' || !data.token) throw new Error();
  $('token').value = data.token;
  $('issued').hidden = false;
  $('token').focus?.();
}

function deviceDescription(d, now) {
  const expired = d.expiresAt > 0 && d.expiresAt <= now;
  const status = [d.blocked ? '已封禁' : '', expired ? '已过期' : ''].filter(Boolean).join(' · ') || '有效';
  const details = [
    status + ' · ' + d.id + ' · 签发于 ' + date(d.createdAt),
    d.expiresAt > 0 ? '到期 ' + date(d.expiresAt) : '长期有效',
    '并发 ' + (d.maxConnections || '默认 128') + ' · 速率 ' + (d.rateKbps ? d.rateKbps + ' kbps' : '不限'),
  ];
  if (d.graceUntil > now && !expired) details.push('旧密钥过渡至 ' + date(d.graceUntil));
  if (d.publicKeyHex) details.push('已绑定公钥 ' + d.publicKeyHex.slice(0, 8) + '…' + d.publicKeyHex.slice(-8));
  const commands = expired ? [] : ['limits', ...(d.blocked ? ['unblock'] : ['rotate', 'block'])];
  return [d.label, details.join('\\n'), [...commands, 'revoke']];
}

function list(id, items, describe) {
  const ul = $(id);
  ul.replaceChildren();
  if (!items.length) text(id, '暂无记录');
  for (const item of items) {
    const [title, sub, commands = []] = describe(item);
    const row = document.createElement('li');
    const main = document.createElement('div');
    const caption = document.createElement('small');
    main.className = 'fill';
    main.textContent = title;
    caption.textContent = sub;
    main.append(caption);
    row.append(main);
    for (const command of commands) {
      const button = document.createElement('button');
      button.textContent = actions.get(command);
      if (command === 'revoke') button.className = 'danger';
      button.onclick = () => {
        if (command === 'limits' || command === 'rotate') return editDevice(item, command);
        if (command !== 'unblock' && !confirm(actions.get(command) + '：' + item.label +
          '（' + item.id + '）？将立即通知现有连接断开，实际断开可能有延迟。' +
          (command === 'revoke' ? '此操作不可恢复。' : ''))) return;
        return run(async s => {
          const result = await api(s, command, { id: item.id });
          await refresh(s);
          if (session === s && result.pending) text('notice', '策略已生效，部分连接的断开通知正在重试。');
        });
      };
      row.append(button);
    }
    ul.append(row);
  }
}

function usageView(s, { date, requests, budget, sampleRate }) {
  const measured = Number.isFinite(requests);
  const ratio = measured && budget > 0 ? requests / budget : null;
  s.capped = ratio >= .9;
  if (s.capped) $('interval').value = '0';
  $('interval').disabled = s.capped;
  text('requests', measured ? '≈ ' + requests.toLocaleString('zh-CN') : '未采样');
  $('meter').hidden = ratio === null;
  $('meter').value = Math.min(100, 100 * ratio);
  $('meter').className = $('budget').className = s.capped ? 'warning' : '';
  text('budget', ratio === null ? '日预算 ' + budget.toLocaleString('zh-CN') + ' · 等待首个样本' :
    '日预算 ' + budget.toLocaleString('zh-CN') + ' · 约 ' + (100 * ratio).toFixed(1) + '%' +
    (s.capped ? ' · 达到 90% 警戒线，已暂停自动刷新' : ''));
  text('sample', date + ' UTC' + (sampleRate ? ' · 采样 1/' + sampleRate : '') +
    ' · 仅本节点，不含其他 Worker 或 DO 配额，不代表实际账单。');
}

async function refresh(s) {
  const data = await api(s, 'status');
  if (s !== session) return;
  const { devices, online, traffic, audit } = data;
  const active = devices.filter(d => !d.blocked && (!d.expiresAt || d.expiresAt > data.now));
  s.active = active.length;
  if (s.deviceEdit && !devices.some(d => d.id === s.deviceEdit.id &&
      (!d.expiresAt || d.expiresAt > data.now) && (!d.blocked || s.deviceEdit.command !== 'rotate'))) {
    closeDeviceEdit();
  }
  s.deviceOnly = data.deviceOnly;
  text('count', online.length);
  text('grants', '可用密钥 ' + s.active + ' / ' + devices.length);
  for (const dir of ['up', 'down']) {
    text(dir, '今日 ' + bytes(traffic[dir]));
    text(dir + 'Rate', bytes(traffic[dir + 'Bps']) + '/s');
  }
  usageView(s, data.usage);
  text('build', location.host + ' · v' + data.version + ' · ' + data.revision);
  text('updated', '更新于 ' + date(data.now));
  text('policy', s.deviceOnly ? '仅设备密钥' : '允许共享密钥' +
    (s.active ? '' : ' · 至少启用一枚设备密钥才能关闭共享'));
  text('mode', s.deviceOnly ? '恢复共享密钥' : '关闭共享密钥');
  list('devices', devices, d => deviceDescription(d, data.now));
  list('online', online, d => [d.id, '最近上报 ' + date(d.at)]);
  list('audit', audit, d => [(actions.get(d.action) || d.action) +
    (d.id ? ' · ' + d.id : ''), date(d.at)]);
}

$('auth').onsubmit = event => {
  event.preventDefault();
  const key = $('secret').value.trim();
  const otp = $('otp')?.value.trim();
  $('secret').value = '';
  if ($('otp')) $('otp').value = '';
  if (!key || session) return;
  session = { abort: new AbortController() };
  return run(async s => {
    const grant = await api(s, 'login', otp ? { otp } : {}, key);
    if (s !== session) return;
    const timeout = grant.expiresAt - grant.now;
    if (!/^[a-f0-9]{64}$/.test(grant.session) || !Number.isFinite(timeout) ||
        timeout <= 0 || timeout > 3600000) throw new Error();
    s.token = grant.session;
    expiryTimer = setTimeout(() => {
      if (session === s) exit('会话已到期，请重新登录。');
    }, timeout);
    await refresh(s);
    if (s !== session) return;
    $('login').hidden = true;
    $('logout').hidden = $('dashboard').hidden = false;
    text('readiness', '尚未检查房间与目录');
    text('rtt', '尚未测量回显延迟');
  });
};
$('grant').onsubmit = event => {
  event.preventDefault();
  const label = $('label').value.trim();
  if (!label || !$('issued').hidden || session?.deviceEdit) return;
  const publicKeyHex = $('publicKeyHex').value.trim().toLowerCase();
  if (publicKeyHex && !/^[0-9a-f]{64}$/.test(publicKeyHex)) {
    text('notice', '请填写 64 位十六进制 Ed25519 公钥，普通客户端请留空。');
    return;
  }
  return run(async s => {
    const data = await api(s, 'issue', {
      label, ttlSeconds: numberField('ttlSeconds', 31536000),
      maxConnections: numberField('maxConnections', 128), rateKbps: numberField('rateKbps', 1000000),
      ...(publicKeyHex ? { publicKeyHex } : {}),
    });
    if (s !== session) return;
    resetGrant();
    showDeviceToken(data);
    await refresh(s);
  });
};
$('cancelDevice').onclick = () => { closeDeviceEdit(); if (session) controls(session); };
$('deviceEdit').onsubmit = event => {
  event.preventDefault();
  if (!session?.deviceEdit || !$('issued').hidden) return;
  const { id, command } = session.deviceEdit;
  const rotate = command === 'rotate';
  if (rotate && !confirm('确认为 ' + id + ' 轮换密钥？新密钥仅显示一次。')) return;
  if (!rotate && !confirm('保存限额后将通知该设备的现有中继连接断开，重连时应用新限额。确定继续？')) return;
  return run(async s => {
    const data = await api(s, command, rotate
      ? { id, graceSeconds: numberField('graceSeconds', 86400) }
      : { id, maxConnections: numberField('editConnections', 128), rateKbps: numberField('editRate', 1000000) });
    if (s !== session) return;
    closeDeviceEdit();
    if (rotate) showDeviceToken(data);
    await refresh(s);
    if (session === s && data.pending) text('notice', '策略已生效，部分连接的断开通知正在重试。');
  });
};
$('clear').onclick = () => { clearToken(); if (session) controls(session); };
$('copy').onclick = async () => {
  const value = $('token').value;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    if ($('token').value === value) text('copied', '已复制。清除页面内容不会清空剪贴板。');
  } catch {
    if ($('token').value !== value) return;
    $('token').select();
    text('copied', '请手动复制所选密钥。');
  }
};
$('mode').onclick = () => run(async s => {
  const deviceOnly = !s.deviceOnly;
  const reason = deviceOnly ? '共享密钥将失效，请先确保两端已导入设备密钥。'
    : '所有持有共享密钥的设备都将能使用中继，即使其设备密钥已封禁。';
  if (!confirm(reason + '确认切换？')) return;
  await api(s, 'mode', { deviceOnly });
  await refresh(s);
});
$('logout').onclick = () => {
  // 退出不等待审计请求，鉴权状态立即清除；审计失败不重试。
  if (session?.token) api({ token: session.token, abort: new AbortController() }, 'logout', {}).catch(() => {});
  exit();
};
$('interval').onchange = schedule;
$('refresh').onclick = () => run(refresh);
document.addEventListener('visibilitychange', schedule);
for (const type of ['pointerdown','keydown','scroll']) {
  document.addEventListener(type, activity, { passive: true });
}
window.addEventListener('pagehide', () => exit());

$('ready').onclick = () => run(async s => {
  text('readiness', '检查中…');
  const { components } = await api(s, 'ready').catch(error => {
    if (s === session) text('readiness', '就绪检查失败');
    throw error;
  });
  if (s !== session) return;
  const status = value => value === 'ok' ? '正常' : value === 'timeout' ? '超时' : '异常';
  text('readiness', '房间 ' + status(components.rooms) + ' · 目录 ' + status(components.directory));
});

function measure(ticket, signal) {
  return new Promise((resolve, reject) => {
    if (!/^[a-f0-9]{32}$/.test(ticket) || signal.aborted) return reject(new Error());
    const scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const socket = new WebSocket(scheme + location.host + '/admin/probe', 'kuku.probe.' + ticket);
    const times = [];
    let sent = 0, start, done = false;
    let timeout = setTimeout(fail, 5000);
    function finish(ok) {
      if (done) return;
      done = true;
      signal.removeEventListener('abort', fail);
      clearTimeout(timeout);
      socket.close();
      if (ok) resolve(times);
      else reject(new Error());
    }
    function fail() { finish(false); }
    function next() {
      if (done) return;
      clearTimeout(timeout);
      if (sent === 5) return finish(true);
      if (socket.readyState !== 1) return fail();
      start = performance.now();
      socket.send(String(++sent));
      timeout = setTimeout(next, 1500);
    }
    signal.addEventListener('abort', fail, { once: true });
    socket.onopen = next;
    socket.onmessage = event => {
      if (!done && event.data === String(sent)) {
        times.push(performance.now() - start);
        next();
      }
    };
    socket.onerror = socket.onclose = fail;
  });
}

$('probe').onclick = () => run(async s => {
  text('rtt', '正在测试 WebSocket…');
  try {
    const { ticket } = await api(s, 'probe', {});
    const times = await measure(ticket, s.abort.signal);
    if (s !== session) return;
    const avg = times.reduce((a, b) => a + b, 0) / times.length;
    text('rtt', (times.length ? '平均 RTT ' + avg.toFixed(1) + ' ms' : '无回显') +
      ' · 回显超时 ' + (5 - times.length) + '/5 · 未响应率 ' + (5 - times.length) * 20 + '%');
  } catch (error) {
    if (s === session) text('rtt', 'WebSocket 连接失败或超时');
    if (error.status) throw error;
  }
});`;

export function consolePage(request, totpRequired = false) {
  const nonce = crypto.randomUUID();
  const url = request && new URL(request.url);
  // 部分浏览器的 'self' 不覆盖 WSS。只放行当前主机的回显路径，拒绝拼入任意 CSP 指令。
  const ws = url && /^[a-z0-9.:[\]-]+$/i.test(url.host)
    ? ' ' + (url.protocol === 'https:' ? 'wss://' : 'ws://') + url.host + '/admin/probe' : '';
  return new Response(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>节点管理 · KuKu Relay</title><style nonce="${nonce}">${styles}</style>
</head><body>${markup(totpRequired)}<script nonce="${nonce}">${script}</script></body></html>`, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': `default-src 'none'; connect-src 'self'${ws}; frame-ancestors 'none'; ` +
        `base-uri 'none'; form-action 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'`,
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
