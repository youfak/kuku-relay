const setup = `
  <section id="setup">
    <h1>配置访问密钥</h1>
    <p>此节点尚未配置有效的密钥。请在 Cloudflare 控制台完成以下操作：</p>
    <ol>
      <li>进入 <b>Workers &amp; Pages</b>，选择此 Worker。</li>
      <li>打开 <b>Settings → Variables and Secrets</b>，添加或编辑
        <code>KUKU_RELAY_KEY</code>，类型选 <b>Secret</b>。</li>
      <li>填入随机密钥（UTF-8 编码 8～256 字节），妥善保存副本。
        点击 <b>Deploy</b>，部署完成后刷新本页。</li>
    </ol>
  </section>`;

const importer = `
  <section>
    <h1>生成节点导入码</h1>
    <p>输入共享访问密钥或管理员为此设备签发的独立密钥。请勿输入管理员密钥。</p>
    <label for="key">访问密钥</label>
    <input id="key" type="password" autocomplete="off" placeholder="KUKU_RELAY_KEY"
      spellcheck="false" autocapitalize="none" aria-describedby="privacy">
    <div class="actions">
      <button id="generate" type="button">生成导入码</button>
      <button id="clear" type="button">清除</button>
    </div>
    <div id="result" hidden>
      <label for="code">节点导入码</label>
      <textarea id="code" rows="3" readonly spellcheck="false" autocomplete="off"></textarea>
      <button id="copy" type="button">复制导入码</button>
    </div>
    <p id="message" role="status"></p>
    <p id="privacy">本页只在浏览器内生成导入码，不上传或验证密钥。
      <strong>导入码包含密钥，请勿公开。</strong></p>
  </section>`;

const script = `
  const byId = id => document.getElementById(id);
  const ws_url = 'wss://' + location.host;
  byId('address').textContent = ws_url;
  if (byId('key')) {
    const key = byId('key');
    const code = byId('code');
    const message = byId('message');
    const encoder = new TextEncoder();

    function resetResult() {
      code.value = '';
      byId('result').hidden = true;
      message.textContent = '';
    }

    function clearFields() {
      key.value = '';
      resetResult();
    }

    function generate() {
      resetResult();
      const token = key.value.trim();
      const size = encoder.encode(token).length;
      if (size < 8 || size > 256 || /\\p{Cc}/u.test(token) ||
          token === 'kuku_replace_with_your_key' || token === 'kuku_your_secret_key_here') {
        message.textContent = '请输入 8～256 字节的访问密钥，不要使用示例值或控制字符。';
        key.focus();
        return;
      }
      // 与 setup.js 的 QuickImportPayload 保持一致，按 UTF-8 字节生成无填充 base64url。
      const nodes = [{ name: ws_url, ws_url, access_token: token, connection_mode: 'auto' }];
      const bytes = encoder.encode(JSON.stringify({ v: 1, nodes }));
      const data = btoa(String.fromCharCode(...bytes))
        .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
      code.value = 'kuku-relay://v1/' + data;
      byId('result').hidden = false;
      message.textContent = '已生成导入码。';
    }

    byId('generate').addEventListener('click', generate);
    key.addEventListener('keydown', event => {
      if (event.key === 'Enter' && !event.isComposing) generate();
    });
    key.addEventListener('input', resetResult);
    byId('clear').addEventListener('click', () => {
      clearFields();
      key.focus();
      message.textContent = '已清除页面内容，剪贴板不受影响。';
    });
    window.addEventListener('pagehide', clearFields);
    byId('copy').addEventListener('click', async () => {
      const value = code.value;
      if (!value) return;
      try {
        await navigator.clipboard.writeText(value);
        if (code.value === value) message.textContent = '已复制导入码。';
      } catch {
        if (code.value !== value) return;
        code.focus();
        code.select();
        message.textContent = '已选中导入码，请手动复制。';
      }
    });
  }`;

const styles = `
  * { box-sizing: border-box }
  body { margin: 0; background: #f3f7f8; color: #16313b; font: 16px/1.65 system-ui, sans-serif }
  main { width: min(100% - 32px, 580px); margin: clamp(24px, 8vh, 88px) auto }
  header, .actions { display: flex; align-items: center; gap: 12px }
  header { margin-bottom: 18px; font-size: 20px; font-weight: 750; letter-spacing: -.03em }
  #status { margin-left: auto; padding: 4px 12px; font-size: 14px; border-radius: 20px;
    color: #116453; background: #d5f4e8 }
  #status.pending { color: #84460a; background: #ffebc7 }
  article { background: white; border: 1px solid #d5e2e6; border-radius: 18px;
    overflow: hidden; box-shadow: 0 10px 35px #123c470c }
  section, aside { padding: clamp(18px, 5vw, 30px) }
  aside { background: #133e48; color: #b0e9e1; font-size: 14px }
  code, textarea { font: 14px/1.6 ui-monospace, monospace; overflow-wrap: anywhere }
  #address { display: block; color: white; margin-top: 4px; font-size: 16px; user-select: all }
  h1 { font-size: 24px; line-height: 1.35; margin: 0 }
  p, ol, footer { font-size: 15px; color: #506670; margin: 10px 0 0 }
  ol { padding-left: 22px }
  li { margin-top: 12px }
  label { display: block; margin: 20px 0 6px; font-weight: 600 }
  input, textarea, button { border-radius: 9px; padding: 11px 14px; min-height: 46px; color: inherit }
  input, textarea { width: 100%; display: block; border: 1px solid #a7bbc1 }
  input { font-size: 16px }
  button { background: #e9f1f3; border: 0; font-size: 16px; cursor: pointer; font-weight: 600 }
  button:hover { filter: brightness(.94) }
  :focus-visible { outline: 3px solid #1485a1; outline-offset: 3px }
  .actions, #copy { margin-top: 14px }
  #generate { flex: 1; background: #087363; color: white }
  #clear { padding-inline: 22px }
  #copy { width: 100% }
  #message, a { color: #086555 }
  #privacy { margin-top: 22px; border-top: 1px solid #e2ebed; padding-top: 16px; font-size: 14px }
  footer { display: flex; justify-content: space-between; margin-top: 16px; font-size: 14px }`;

export function homeResponse(configured, managed = false) {
  const nonce = crypto.randomUUID();
  const html = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>KuKu Relay · 私有中继节点</title>
  <style nonce="${nonce}">${styles}</style>
</head>
<body>
  <main>
    <header>
      <svg aria-hidden="true" width="32" height="32" viewBox="0 0 32 32" fill="none">
        <rect width="32" height="32" rx="9" fill="#087363"/>
        <path d="M9 9v14m14-14-14 7 14 7" stroke="white" stroke-width="2.5"/>
        <circle cx="23" cy="9" r="3" fill="#a9f6da"/>
        <circle cx="23" cy="23" r="3" fill="#a9f6da"/>
      </svg>
      KuKu Relay
      <span id="status" class="${configured ? 'ready' : 'pending'}">${configured ? '已配置' : '未配置'}</span>
    </header>
    <article>
      <aside>私有中继地址<code id="address"></code></aside>
      <noscript>请启用 JavaScript 以显示节点地址和生成导入码。</noscript>
      ${configured ? importer : setup}
    </article>
    <footer>Cloudflare Workers ${managed ? '<a href="/admin">节点管理</a>' : ''} <a id="health" href="/healthz">健康检查 →</a></footer>
  </main>
  <script nonce="${nonce}">${script}</script>
</body>
</html>`;
  return new Response(html, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'; connect-src 'none'; frame-ancestors 'none'; " +
        `base-uri 'none'; form-action 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'`,
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
