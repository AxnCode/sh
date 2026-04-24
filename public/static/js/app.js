/* ============================================================
   WebSSH v6 — Round 1 重构
   Regions: TopBar / Sidebar / Main / StatusBar / Drawer
   ============================================================ */

// ==================== State ====================
var sessions = [];
var activeIdx = -1;
var sftpCurrentPath = '/';
var currentDrawer = null;   // 'sftp' | 'sysinfo' | 'theme' | 'settings' | null

// ==================== Utility ====================
function esc(s) { var d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
function fmtB(b) { b = parseInt(b) || 0; if (!b) return '0B'; var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = Math.floor(Math.log(b) / Math.log(1024)); return (b / Math.pow(1024, i)).toFixed(i > 1 ? 1 : 0) + u[i]; }
function pct(u, t) { return Math.round((parseInt(u) || 0) / (parseInt(t) || 1) * 100); }
function pillCls(v) { return v >= 90 ? 'danger' : v >= 70 ? 'warn' : ''; }

function showToast(msg, type) {
    type = type || 'info';
    var c = document.getElementById('toastContainer');
    var d = document.createElement('div');
    d.className = 'toast ' + type;
    var span = document.createElement('span');
    span.textContent = msg == null ? '' : String(msg);
    d.appendChild(span);
    c.appendChild(d);
    setTimeout(function () { d.classList.add('removing'); setTimeout(function () { d.remove(); }, 260); }, 3000);
}

function setStatus(s, t) { var e = document.getElementById('statusIndicator'); if (!e) return; e.className = 'status-indicator ' + s; var txt = e.querySelector('.status-text'); if (txt) txt.textContent = t; }
function showView(id) { document.querySelectorAll('.view').forEach(function (v) { v.classList.remove('active'); }); document.getElementById(id).classList.add('active'); }

// ==================== Login Form ====================
function switchAuthTab(tab) {
    document.querySelectorAll('.auth-tab').forEach(function (t) { t.classList.remove('active'); });
    document.querySelectorAll('.auth-panel').forEach(function (p) { p.classList.remove('active'); });
    document.querySelector('[data-tab="' + tab + '"]').classList.add('active');
    document.getElementById(tab === 'password' ? 'passwordAuth' : 'keyAuth').classList.add('active');
}
function togglePassword() { var i = document.getElementById('password'); i.type = i.type === 'password' ? 'text' : 'password'; }

document.getElementById('loginForm').addEventListener('submit', function (e) {
    e.preventDefault();
    var h = document.getElementById('hostname').value.trim();
    if (!h) { showToast('请输入主机', 'error'); return; }
    document.getElementById('username').value = document.getElementById('username').value.trim() || 'root';
    connectFromLogin();
});

// ==================== Proxy Config ====================
var PROXY_KEY = 'webssh_proxy';
function toggleProxyPanel() {
    var checked = document.getElementById('enableProxy').checked;
    document.getElementById('proxyPanel').classList.toggle('show', checked);
}
function saveProxyConfig() {
    if (document.getElementById('rememberProxy').checked) {
        var cfg = {
            host: document.getElementById('proxyHost').value,
            port: document.getElementById('proxyPort').value,
            user: document.getElementById('proxyUser').value,
            pass: document.getElementById('proxyPass').value
        };
        localStorage.setItem(PROXY_KEY, JSON.stringify(cfg));
        showToast('代理配置已保存', 'success');
    } else {
        localStorage.removeItem(PROXY_KEY);
    }
}
function loadProxyConfig() {
    try {
        var cfg = JSON.parse(localStorage.getItem(PROXY_KEY));
        if (cfg) {
            document.getElementById('proxyHost').value = cfg.host || '';
            document.getElementById('proxyPort').value = cfg.port || '1080';
            document.getElementById('proxyUser').value = cfg.user || '';
            document.getElementById('proxyPass').value = cfg.pass || '';
            document.getElementById('enableProxy').checked = true;
            document.getElementById('rememberProxy').checked = true;
            toggleProxyPanel();
        }
    } catch (e) { }
}
function getProxyInfo() {
    if (!document.getElementById('enableProxy').checked) return {};
    var h = document.getElementById('proxyHost').value.trim();
    if (!h) return {};
    return { proxyHost: h, proxyPort: parseInt(document.getElementById('proxyPort').value) || 1080, proxyUser: document.getElementById('proxyUser').value, proxyPass: document.getElementById('proxyPass').value };
}

// ==================== Build SSH Info ====================
function buildSSHInfoFromForm() {
    var at = document.querySelector('.auth-tab.active').dataset.tab;
    var info = { hostname: document.getElementById('hostname').value.trim(), port: parseInt(document.getElementById('port').value) || 22, username: document.getElementById('username').value.trim() || 'root', logintype: at === 'key' ? 1 : 0 };
    if (at === 'password') { info.password = document.getElementById('password').value; }
    else { info.privateKey = document.getElementById('privateKey').value; info.passphrase = document.getElementById('passphrase').value; }
    var proxy = getProxyInfo();
    if (proxy.proxyHost) { info.proxyHost = proxy.proxyHost; info.proxyPort = proxy.proxyPort; info.proxyUser = proxy.proxyUser; info.proxyPass = proxy.proxyPass; }
    return btoa(unescape(encodeURIComponent(JSON.stringify(info))));
}
function buildSSHInfoDirect(host, port, user, pass) {
    var info = { hostname: host, port: parseInt(port) || 22, username: user || 'root', logintype: 0, password: pass || '' };
    var proxy = getProxyInfo();
    if (proxy.proxyHost) { info.proxyHost = proxy.proxyHost; info.proxyPort = proxy.proxyPort; info.proxyUser = proxy.proxyUser; info.proxyPass = proxy.proxyPass; }
    return btoa(unescape(encodeURIComponent(JSON.stringify(info))));
}

// ==================== Session Token ====================
function obtainToken(sshInfo) {
    return fetch('/session', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sshInfo: sshInfo }) })
        .then(function (r) {
            if (!r.ok) return r.json().catch(function () { return { msg: 'HTTP ' + r.status }; }).then(function (d) { throw new Error(d.msg || ('HTTP ' + r.status)); });
            return r.json();
        });
}
function releaseToken(token) {
    if (!token) return;
    try { fetch('/session?token=' + encodeURIComponent(token), { method: 'DELETE', keepalive: true }); } catch (e) { }
}
// Token-expired / dead-connection handler. We DO NOT auto-close the tab —
// user wants to see the state and decide (reconnect or close manually).
function handleTokenExpired(session) {
    markSessionDisconnected(session, '会话已过期或连接已断开');
}

// Mark a session disconnected: stop its timers, leave the tab visible, draw a
// banner inside the terminal so the user knows state + how to proceed.
function markSessionDisconnected(session, reason) {
    if (!session || session.status === 'disconnected') return;
    session.status = 'disconnected';
    if (session.sysInfoTimer) { clearInterval(session.sysInfoTimer); session.sysInfoTimer = null; }
    if (session.heartbeat) { clearInterval(session.heartbeat); session.heartbeat = null; }
    if (session.ws) { try { session.ws.close(); } catch (e) { } session.ws = null; }
    renderTabs();
    renderStatusBar();
    renderSidebarInfo();
    showToast(session.hostname + ' ' + (reason || '连接已断开'), 'error');
    if (session.term) {
        var line1 = '\r\n\x1b[1;31m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\x1b[0m';
        var line2 = '\r\n\x1b[1;31m  ⚠  ' + (reason || '连接已断开') + '\x1b[0m';
        var line3 = '\r\n\x1b[90m     按 Ctrl+R 或右键菜单 → 重新连接；按 Esc / × 关闭此标签\x1b[0m';
        var line4 = '\r\n\x1b[1;31m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\x1b[0m\r\n';
        try { session.term.write(line1 + line2 + line3 + line4); } catch (e) { }
    }
}

// ==================== Refresh-recovery ====================
var OPEN_SESSIONS_KEY = 'webssh_open_sessions_v1';
function persistOpenSessions() {
    try {
        var data = sessions.map(function (s) { return { token: s.token, sshInfo: s.sshInfo, hostname: s.hostname, port: s.port, username: s.username }; });
        if (data.length) sessionStorage.setItem(OPEN_SESSIONS_KEY, JSON.stringify(data));
        else sessionStorage.removeItem(OPEN_SESSIONS_KEY);
    } catch (e) { }
}
function loadPersistedSessions() {
    try { var raw = sessionStorage.getItem(OPEN_SESSIONS_KEY); if (!raw) return []; var arr = JSON.parse(raw); return Array.isArray(arr) ? arr : []; } catch (e) { return []; }
}
function restoreOpenSessions() {
    var saved = loadPersistedSessions();
    if (!saved.length) return Promise.resolve(false);
    return Promise.all(saved.map(function (meta) {
        return fetch('/session/ping?token=' + encodeURIComponent(meta.token)).then(function (r) { return r.status === 204 ? meta : null; }).catch(function () { return null; });
    })).then(function (results) {
        var alive = results.filter(Boolean);
        if (!alive.length) { sessionStorage.removeItem(OPEN_SESSIONS_KEY); return false; }
        enterWorkspace();
        alive.forEach(function (m) { createSession(m.hostname, m.port, m.username, m.sshInfo, m.token); });
        switchTab(0);
        alive.forEach(function (_, i) {
            setTimeout(function () {
                var s = sessions[i];
                if (!s) return;
                reflowSession(s);   // fit BEFORE connect so URL carries correct cols/rows
                connectSession(s);
            }, 100 + i * 50);
        });
        persistOpenSessions();
        showToast('已恢复 ' + alive.length + ' 个连接', 'info');
        return true;
    });
}

// ==================== Terminal Themes (预设，避免色彩冲突) ====================
var TERM_THEMES = {
    'github-light': {
        name: 'GitHub Light',
        bg: '#ffffff', fg: '#24292e', cursor: '#0366d6', cursorAccent: '#ffffff', selection: 'rgba(3,102,214,.2)',
        black: '#24292e', red: '#d73a49', green: '#22863a', yellow: '#b08800', blue: '#0366d6', magenta: '#6f42c1', cyan: '#1b7c83', white: '#6a737d',
        brightBlack: '#959da5', brightRed: '#cb2431', brightGreen: '#28a745', brightYellow: '#dbab09', brightBlue: '#005cc5', brightMagenta: '#5a32a3', brightCyan: '#3192aa', brightWhite: '#d1d5da'
    },
    'solarized-light': {
        name: 'Solarized Light',
        bg: '#fdf6e3', fg: '#657b83', cursor: '#586e75', cursorAccent: '#fdf6e3', selection: 'rgba(101,123,131,.2)',
        black: '#073642', red: '#dc322f', green: '#859900', yellow: '#b58900', blue: '#268bd2', magenta: '#d33682', cyan: '#2aa198', white: '#eee8d5',
        brightBlack: '#002b36', brightRed: '#cb4b16', brightGreen: '#586e75', brightYellow: '#657b83', brightBlue: '#839496', brightMagenta: '#6c71c4', brightCyan: '#93a1a1', brightWhite: '#fdf6e3'
    },
    'dracula': {
        name: 'Dracula',
        bg: '#282a36', fg: '#f8f8f2', cursor: '#bd93f9', cursorAccent: '#282a36', selection: 'rgba(189,147,249,.35)',
        black: '#21222c', red: '#ff5555', green: '#50fa7b', yellow: '#f1fa8c', blue: '#bd93f9', magenta: '#ff79c6', cyan: '#8be9fd', white: '#f8f8f2',
        brightBlack: '#6272a4', brightRed: '#ff6e6e', brightGreen: '#69ff94', brightYellow: '#ffffa5', brightBlue: '#d6acff', brightMagenta: '#ff92df', brightCyan: '#a4ffff', brightWhite: '#ffffff'
    },
    'solarized-dark': {
        name: 'Solarized Dark',
        bg: '#002b36', fg: '#839496', cursor: '#93a1a1', cursorAccent: '#002b36', selection: 'rgba(147,161,161,.2)',
        black: '#073642', red: '#dc322f', green: '#859900', yellow: '#b58900', blue: '#268bd2', magenta: '#d33682', cyan: '#2aa198', white: '#eee8d5',
        brightBlack: '#002b36', brightRed: '#cb4b16', brightGreen: '#586e75', brightYellow: '#657b83', brightBlue: '#839496', brightMagenta: '#6c71c4', brightCyan: '#93a1a1', brightWhite: '#fdf6e3'
    },
    'monokai': {
        name: 'Monokai',
        bg: '#272822', fg: '#f8f8f2', cursor: '#f8f8f0', cursorAccent: '#272822', selection: 'rgba(248,248,240,.2)',
        black: '#272822', red: '#f92672', green: '#a6e22e', yellow: '#f4bf75', blue: '#66d9ef', magenta: '#ae81ff', cyan: '#a1efe4', white: '#f8f8f2',
        brightBlack: '#75715e', brightRed: '#f92672', brightGreen: '#a6e22e', brightYellow: '#f4bf75', brightBlue: '#66d9ef', brightMagenta: '#ae81ff', brightCyan: '#a1efe4', brightWhite: '#f9f8f5'
    },
    'tokyo-night': {
        name: 'Tokyo Night',
        bg: '#1a1b26', fg: '#a9b1d6', cursor: '#c0caf5', cursorAccent: '#1a1b26', selection: 'rgba(52,59,88,.6)',
        black: '#32344a', red: '#f7768e', green: '#9ece6a', yellow: '#e0af68', blue: '#7aa2f7', magenta: '#ad8ee6', cyan: '#449dab', white: '#787c99',
        brightBlack: '#444b6a', brightRed: '#ff7a93', brightGreen: '#b9f27c', brightYellow: '#ff9e64', brightBlue: '#7da6ff', brightMagenta: '#bb9af7', brightCyan: '#0db9d7', brightWhite: '#acb0d0'
    },
    'one-dark': {
        name: 'One Dark',
        bg: '#282c34', fg: '#abb2bf', cursor: '#528bff', cursorAccent: '#282c34', selection: 'rgba(60,100,150,.4)',
        black: '#282c34', red: '#e06c75', green: '#98c379', yellow: '#e5c07b', blue: '#61afef', magenta: '#c678dd', cyan: '#56b6c2', white: '#abb2bf',
        brightBlack: '#5c6370', brightRed: '#e06c75', brightGreen: '#98c379', brightYellow: '#e5c07b', brightBlue: '#61afef', brightMagenta: '#c678dd', brightCyan: '#56b6c2', brightWhite: '#ffffff'
    },
    'vscode-dark': {
        name: 'VS Code Dark+',
        bg: '#1e1e1e', fg: '#d4d4d4', cursor: '#aeafad', cursorAccent: '#1e1e1e', selection: 'rgba(38,79,120,.6)',
        black: '#000000', red: '#cd3131', green: '#0dbc79', yellow: '#e5e510', blue: '#2472c8', magenta: '#bc3fbc', cyan: '#11a8cd', white: '#e5e5e5',
        brightBlack: '#666666', brightRed: '#f14c4c', brightGreen: '#23d18b', brightYellow: '#f5f543', brightBlue: '#3b8eea', brightMagenta: '#d670d6', brightCyan: '#29b8db', brightWhite: '#ffffff'
    }
};
var TERM_THEME_KEY = 'webssh_term_theme';

function getCurrentTermThemeId() {
    var id = localStorage.getItem(TERM_THEME_KEY);
    if (id && TERM_THEMES[id]) return id;
    // 默认跟随 UI 主题
    var isLight = document.documentElement.getAttribute('data-theme') === 'light' || (!document.documentElement.getAttribute('data-theme') && window.matchMedia('(prefers-color-scheme: light)').matches);
    return isLight ? 'github-light' : 'one-dark';
}
function getCurrentTermTheme() { return TERM_THEMES[getCurrentTermThemeId()]; }

// Apply CSS custom properties for the saved term theme. These are inline styles
// on <html> that get wiped on refresh — re-apply here so the terminal padding
// / main-area background matches the xterm's internal theme after page reload.
function applyTermThemeCSSVars() {
    var th = getCurrentTermTheme();
    if (!th) return;
    document.documentElement.style.setProperty('--term-bg', th.bg);
    document.documentElement.style.setProperty('--term-fg', th.fg);
}
function applyTermTheme(id) {
    if (!TERM_THEMES[id]) return;
    localStorage.setItem(TERM_THEME_KEY, id);
    var th = TERM_THEMES[id];
    var xtermTheme = { background: th.bg, foreground: th.fg, cursor: th.cursor, cursorAccent: th.cursorAccent, selectionBackground: th.selection, black: th.black, red: th.red, green: th.green, yellow: th.yellow, blue: th.blue, magenta: th.magenta, cyan: th.cyan, white: th.white, brightBlack: th.brightBlack, brightRed: th.brightRed, brightGreen: th.brightGreen, brightYellow: th.brightYellow, brightBlue: th.brightBlue, brightMagenta: th.brightMagenta, brightCyan: th.brightCyan, brightWhite: th.brightWhite };
    sessions.forEach(function (s) { try { s.term.options.theme = xtermTheme; } catch (e) { } });
    document.documentElement.style.setProperty('--term-bg', th.bg);
    document.documentElement.style.setProperty('--term-fg', th.fg);
    if (currentDrawer === 'theme') renderThemeDrawer();
    showToast('已切换终端主题：' + th.name, 'success');
}

// ==================== Session & Terminal ====================
function createSession(hostname, port, username, sshInfo, token) {
    var id = Date.now() + '_' + Math.random().toString(36).slice(2, 7);
    var termDiv = document.createElement('div');
    termDiv.className = 'term-instance';
    termDiv.id = 'term_' + id;
    document.getElementById('terminalContainer').appendChild(termDiv);

    var th = getCurrentTermTheme();
    var savedFont = getCurrentFontSize();
    var t = new Terminal({
        cursorBlink: true, cursorStyle: 'bar',
        fontSize: savedFont,
        fontFamily: "'JetBrains Mono','Fira Code','Cascadia Code',Consolas,monospace",
        theme: { background: th.bg, foreground: th.fg, cursor: th.cursor, cursorAccent: th.cursorAccent, selectionBackground: th.selection, black: th.black, red: th.red, green: th.green, yellow: th.yellow, blue: th.blue, magenta: th.magenta, cyan: th.cyan, white: th.white, brightBlack: th.brightBlack, brightRed: th.brightRed, brightGreen: th.brightGreen, brightYellow: th.brightYellow, brightBlue: th.brightBlue, brightMagenta: th.brightMagenta, brightCyan: th.brightCyan, brightWhite: th.brightWhite },
        allowTransparency: false, scrollback: 10000
    });
    var fa = new FitAddon.FitAddon();
    t.loadAddon(fa);
    t.loadAddon(new WebLinksAddon.WebLinksAddon());
    t.open(termDiv);

    var session = {
        id: id, hostname: hostname, port: port, username: username,
        sshInfo: sshInfo, token: token,
        ws: null, term: t, fitAddon: fa, termDiv: termDiv,
        heartbeat: null, sysInfoTimer: null, resizeObs: null,
        status: 'connecting'  // 'connecting' | 'connected' | 'disconnected'
    };
    session.resizeObs = new ResizeObserver(function () { reflowSession(session); });
    session.resizeObs.observe(termDiv);

    sessions.push(session);
    return session;
}

function switchTab(idx) {
    if (idx < 0 || idx >= sessions.length) return;
    activeIdx = idx;
    sessions.forEach(function (s, i) { s.termDiv.classList.toggle('active', i === idx); });
    renderTabs();
    renderStatusBar();
    renderSidebarInfo();
    var s = sessions[idx];
    // Defer to next frame so the newly-active term-instance has real dimensions.
    setTimeout(function () {
        reflowSession(s);
        try { s.term.focus(); } catch (e) { }
    }, 80);
}

// Fit + notify backend PTY of new dimensions.
// - Skips when termDiv has no real size (hidden tab, pre-layout) to avoid sending
//   resize:0:0 which would corrupt the remote PTY.
// - Debounces the WS send (80ms) so rapid tab switches / drawer toggles coalesce
//   into a single resize message, avoiding SIGWINCH floods that cause redraw glitches.
function reflowSession(session) {
    if (!session || !session.termDiv) return;
    var rect = session.termDiv.getBoundingClientRect();
    if (rect.width < 50 || rect.height < 50) return;  // not rendered yet → skip
    try { if (session.fitAddon) session.fitAddon.fit(); } catch (e) { }
    if (session._resizeDebounce) clearTimeout(session._resizeDebounce);
    session._resizeDebounce = setTimeout(function () {
        session._resizeDebounce = null;
        try {
            if (session.ws && session.ws.readyState === 1 && session.term) {
                var r = session.term.rows, c = session.term.cols;
                if (r > 0 && c > 0) session.ws.send('resize:' + r + ':' + c);
            }
        } catch (e) { }
    }, 80);
}

// Reflow every session that currently has a valid termDiv — called from global
// window resize so ALL open tabs keep their PTY in sync with the new viewport.
function reflowAllSessions() { sessions.forEach(reflowSession); }

function renderTabs() {
    var bar = document.getElementById('tabBar');
    bar.innerHTML = sessions.map(function (s, i) {
        var active = i === activeIdx;
        var status = s.status || 'connecting';
        var cls = 'ssh-tab status-' + status + (active ? ' active' : '');
        var statusTip = ({
            connecting: '连接中…',
            connected: '已连接',
            disconnected: '已断开（Ctrl+R 重连 / × 关闭）'
        })[status] || '';
        var title = (active ? '点击复制 IP' : '切换到此连接') + ' · ' + statusTip;
        return '<div class="' + cls + '" onclick="onTabClick(' + i + ')" title="' + esc(title) + '">' +
            '<span class="tab-ip">' + esc(s.hostname) + '</span>' +
            '<button class="tab-close" onclick="event.stopPropagation();closeTab(' + i + ')" title="关闭" aria-label="关闭">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button></div>';
    }).join('');
}
function onTabClick(i) {
    if (i === activeIdx) { if (sessions[i]) copyIP(sessions[i].hostname); }
    else { switchTab(i); }
}

function copyIP(ip) {
    navigator.clipboard.writeText(ip).then(showCopyToast).catch(function () { fallbackCopy(ip); });
}

// ==================== Connect / Disconnect ====================
function connectSession(session) {
    session.status = 'connecting';
    renderTabs();
    renderStatusBar();
    var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    var cols = session.term.cols, rows = session.term.rows;
    var wsUrl = proto + '//' + location.host + '/term?token=' + encodeURIComponent(session.token || '') + '&cols=' + cols + '&rows=' + rows;
    var ws = new WebSocket(wsUrl);
    session.ws = ws;
    var got = false;

    ws.onopen = function () { /* token via URL */ };
    ws.onmessage = function (e) {
        if (!got) {
            got = true;
            session.status = 'connected';
            renderTabs();
            renderStatusBar();
            showToast(session.hostname + ' 连接成功', 'success');
            setupAutoCopy(session);
            session.heartbeat = setInterval(function () { if (ws.readyState === 1) ws.send('ping'); }, 30000);
            if (document.getElementById('enableSysInfo').checked) {
                fetchSysInfoFor(session);
                session.sysInfoTimer = setInterval(function () { fetchSysInfoFor(session); }, getSysInterval() * 1000);
            }
        }
        session.term.write(e.data);
    };
    ws.onerror = function () {
        // error precedes close; don't double-fire toast — onclose handles final state
    };
    ws.onclose = function () {
        if (session.heartbeat) { clearInterval(session.heartbeat); session.heartbeat = null; }
        if (session.sysInfoTimer) { clearInterval(session.sysInfoTimer); session.sysInfoTimer = null; }
        // Never auto-close the tab. Transition to 'disconnected' so the user sees
        // exactly what happened and chooses: reconnect (Ctrl+R) or close (×).
        if (!got) {
            // Handshake never succeeded — can't connect to remote.
            markSessionDisconnected(session, '无法连接到服务器');
        } else {
            // Was connected, now dropped (remote reboot / network loss / sshd restart).
            markSessionDisconnected(session, '连接已断开（服务器可能重启或网络中断）');
        }
    };
    session.term.onData(function (data) { if (ws.readyState === 1) ws.send(data); });
    // NOTE: window resize is handled by a single global listener (see init),
    // so we don't attach per-session listeners here anymore.
}

function enterWorkspace() {
    showView('workspaceView');
    renderSidebar();
}

function connectFromLogin() {
    var btn = document.getElementById('connectBtn');
    btn.classList.add('loading');
    setStatus('connecting', '连接中...');
    var sshInfo = buildSSHInfoFromForm();
    var h = document.getElementById('hostname').value.trim();
    var p = parseInt(document.getElementById('port').value) || 22;
    var u = document.getElementById('username').value.trim() || 'root';

    obtainToken(sshInfo).then(function (res) {
        var session = createSession(h, p, u, sshInfo, res.token);
        enterWorkspace();
        switchTab(sessions.length - 1);
        persistOpenSessions();
        setTimeout(function () {
            try { session.fitAddon.fit(); } catch (e) { }
            connectSession(session);
            btn.classList.remove('loading');
            setStatus('', '就绪');
        }, 200);
    }).catch(function (err) {
        btn.classList.remove('loading');
        setStatus('error', '登录失败');
        showToast(String(err.message || err), 'error');
    });
}

// ==================== Tab Actions ====================
function closeTab(idx) {
    if (idx < 0 || idx >= sessions.length) return;
    var s = sessions[idx];
    if (s.ws) s.ws.close();
    if (s.heartbeat) clearInterval(s.heartbeat);
    if (s.sysInfoTimer) clearInterval(s.sysInfoTimer);
    if (s.resizeObs) s.resizeObs.disconnect();
    if (s._resizeDebounce) { clearTimeout(s._resizeDebounce); s._resizeDebounce = null; }
    if (s.term) s.term.dispose();
    if (s.termDiv) s.termDiv.remove();
    releaseToken(s.token);
    sessions.splice(idx, 1);
    persistOpenSessions();

    if (sessions.length === 0) {
        activeIdx = -1;
        closeDrawer();
        showView('loginView');
        setStatus('', '就绪');
        showToast('已断开', 'info');
    } else {
        activeIdx = Math.min(idx, sessions.length - 1);
        switchTab(activeIdx);
    }
    renderTabs();
    renderStatusBar();
}
function closeActiveTab() { if (activeIdx >= 0) closeTab(activeIdx); }

function reconnectTab() {
    if (activeIdx < 0 || !sessions[activeIdx]) return;
    var s = sessions[activeIdx];
    if (s.ws) { try { s.ws.close(); } catch (e) { } s.ws = null; }
    if (s.heartbeat) { clearInterval(s.heartbeat); s.heartbeat = null; }
    if (s.sysInfoTimer) { clearInterval(s.sysInfoTimer); s.sysInfoTimer = null; }
    s.status = 'connecting';
    renderTabs();
    renderStatusBar();
    if (s.term) { try { s.term.write('\r\n\x1b[33m[正在重连 ' + s.hostname + ' …]\x1b[0m\r\n'); } catch (e) { } }
    showToast('重新连接 ' + s.hostname + '...', 'info');
    obtainToken(s.sshInfo).then(function (res) {
        s.token = res.token;
        persistOpenSessions();
        setTimeout(function () { connectSession(s); }, 200);
    }).catch(function (err) {
        markSessionDisconnected(s, '重连失败：' + (err.message || err));
    });
}

function showAddTab() { document.getElementById('addTabModal').classList.add('show'); document.getElementById('newTabHost').focus(); }
function hideAddTab() { document.getElementById('addTabModal').classList.remove('show'); }
function addNewTab() {
    var h = document.getElementById('newTabHost').value.trim();
    var p = document.getElementById('newTabPort').value || '22';
    var u = document.getElementById('newTabUser').value.trim() || 'root';
    var pw = document.getElementById('newTabPass').value;
    if (!h) { showToast('请输入主机地址', 'error'); return; }
    var sshInfo = buildSSHInfoDirect(h, p, u, pw);
    hideAddTab();
    obtainToken(sshInfo).then(function (res) {
        var session = createSession(h, parseInt(p), u, sshInfo, res.token);
        switchTab(sessions.length - 1);
        persistOpenSessions();
        setTimeout(function () { try { session.fitAddon.fit(); } catch (e) { } connectSession(session); }, 200);
    }).catch(function (err) { showToast(String(err.message || err), 'error'); });
}

// 从 workspace 返回登录页准备新连接
function showLoginForNewConnection() { showView('loginView'); document.getElementById('hostname').focus(); }

// ==================== System Info ====================
// Capture static server fields once per session. Subsequent polls never overwrite
// these with "unknown"/garbage even if a particular /sysinfo response is bad.
function captureStaticInfo(session, data) {
    var cur = session._staticInfo || {};
    function keep(key, raw) {
        if (cur[key] && cur[key] !== '未知') return cur[key];  // already locked in
        var v = cn(raw);
        return v === '未知' ? (cur[key] || '未知') : v;
    }
    function keepCores(raw) {
        if (cur.cpuCores && cur.cpuCores !== '未知') return cur.cpuCores;
        if (raw && raw !== 'unknown' && raw !== '0') return String(raw);
        return cur.cpuCores || '未知';
    }
    session._staticInfo = {
        os: keep('os', data.os),
        arch: keep('arch', data.arch),
        cpuModel: keep('cpuModel', data.cpuModel),
        cpuCores: keepCores(data.cpuCores)
    };
}

// Check if a poll has anything useful (used to decide which copy to *prefer* in
// the last-good cache — not to block display).
function isUsefulMetrics(d) {
    if (!d) return false;
    if ((parseInt(d.memTotal) || 0) > 0) return true;
    if ((parseInt(d.diskTotal) || 0) > 0) return true;
    if (cn(d.os) !== '未知') return true;
    if (cn(d.cpuModel) !== '未知') return true;
    return false;
}

function fetchSysInfoFor(session) {
    if (!session.token) return;
    // In-flight guard: if a previous poll is still running (e.g. slow remote, 1s
    // command + flaky net), skip this tick instead of piling up duplicate fetches
    // that would then race each other on SSH channel open.
    if (session._sysinfoInFlight) return;
    session._sysinfoInFlight = true;
    fetch('/sysinfo?token=' + encodeURIComponent(session.token))
        .then(function (r) {
            if (r.status === 401 || r.status === 403) { handleTokenExpired(session); throw new Error('expired'); }
            return r.json();
        })
        .then(function (d) {
            if (!d || d.Msg !== 'success' || !d.Data) return;
            captureStaticInfo(session, d.Data);
            if (isUsefulMetrics(d.Data)) {
                session._lastMetrics = d.Data;
                session._lastGoodMetrics = d.Data;
                // Compute live rx/tx rate from delta between polls.
                var now = Date.now();
                var rxNow = parseInt(d.Data.rxTotal) || 0;
                var txNow = parseInt(d.Data.txTotal) || 0;
                if (session._prevTs && now > session._prevTs) {
                    var dt = (now - session._prevTs) / 1000;
                    var drx = rxNow - (session._prevRx || 0);
                    var dtx = txNow - (session._prevTx || 0);
                    // guard against counter reset (reboot, wrap) → set to 0
                    session._rxRate = drx >= 0 && dt > 0 ? drx / dt : 0;
                    session._txRate = dtx >= 0 && dt > 0 ? dtx / dt : 0;
                }
                session._prevRx = rxNow;
                session._prevTx = txNow;
                session._prevTs = now;
            } else if (session._lastGoodMetrics) {
                session._lastMetrics = session._lastGoodMetrics;
            } else {
                session._lastMetrics = d.Data;
            }
            if (sessions[activeIdx] === session) {
                renderStatusBar();
                renderSidebarInfo();
                if (currentDrawer === 'sysinfo') renderSysInfoDrawer();
            }
        })
        .catch(function () { /* network / parse error, keep current state */ })
        .finally(function () { session._sysinfoInFlight = false; });
}

function fmtRate(bytesPerSec) {
    if (bytesPerSec == null) return '—';
    var bps = Math.max(0, Math.round(bytesPerSec));
    return fmtB(bps) + '/s';
}

// Normalize backend fields that may literally return "unknown" (shell fallback branch).
function cn(v) {
    if (v == null) return '未知';
    var s = String(v).trim();
    if (!s || s.toLowerCase() === 'unknown') return '未知';
    return s;
}

// Parse uptime to Chinese form: 天 + 小时.
// Handles: "up 3 days, 4 hours", "up 1 week, 2 days, 5 hours",
//          "up 1 month, 3 days", "up 5 minutes", "2 days 03:15", etc.
function fmtUptime(raw) {
    if (!raw) return '未知';
    var s = String(raw).trim();
    if (!s || s.toLowerCase() === 'unknown') return '未知';
    s = s.replace(/^up\s+/i, '');

    var d = 0, h = 0, m = 0;
    var mo = s.match(/(\d+)\s*(?:month|months|月)/i);
    var mw = s.match(/(\d+)\s*(?:week|weeks|周)/i);
    var md = s.match(/(\d+)\s*(?:day|days|天)/i);
    var mh = s.match(/(\d+)\s*(?:hour|hours|hr|hrs|小时)/i);
    var mm = s.match(/(\d+)\s*(?:minute|minutes|min|mins|分钟)/i);
    if (mo) d += parseInt(mo[1], 10) * 30;   // approximation
    if (mw) d += parseInt(mw[1], 10) * 7;
    if (md) d += parseInt(md[1], 10);
    if (mh) h = parseInt(mh[1], 10);
    if (mm) m = parseInt(mm[1], 10);
    // Handle "H:MM" fallback from `uptime | sed` output
    if (!h && !m) {
        var mhm = s.match(/(\d+):(\d+)/);
        if (mhm) { h = parseInt(mhm[1], 10); m = parseInt(mhm[2], 10); }
    }

    if (!d && !h && !m) return s;  // couldn't parse → raw
    var parts = [];
    if (d > 0) parts.push(d + '天');
    if (h > 0) parts.push(h + '小时');
    if (!parts.length) return '不足 1 小时';
    return parts.join('');
}

// ==================== StatusBar ====================
function renderStatusBar() {
    var hostEl = document.getElementById('statusHost');
    var fontEl = document.getElementById('statusFont');
    var midEl = document.getElementById('statusMetrics');
    if (!hostEl) return;
    if (activeIdx < 0 || !sessions[activeIdx]) {
        hostEl.textContent = '—';
        fontEl.textContent = '';
        midEl.innerHTML = '';
        return;
    }
    var s = sessions[activeIdx];
    var statusLabel = ({
        connecting: ' · 连接中…',
        connected: ' · 已连接',
        disconnected: ' · 已断开'
    })[s.status] || '';
    hostEl.textContent = s.username + '@' + s.hostname + ':' + s.port + statusLabel;
    hostEl.className = 'status-chip status-chip-' + (s.status || 'connecting');
    fontEl.textContent = '字号 ' + (s.term.options.fontSize || 15);

    var d = s._lastMetrics;
    if (!d || s.status === 'disconnected') { midEl.innerHTML = ''; return; }
    var mp = pct(d.memUsed, d.memTotal), dp = pct(d.diskUsed, d.diskTotal), cv = parseFloat(d.cpuUsage) || 0;
    var items = [
        { icon: 'activity', label: 'CPU', value: cv.toFixed(0) + '%', cls: pillCls(cv) },
        { icon: 'memory', label: 'MEM', value: fmtB(d.memUsed) + '/' + fmtB(d.memTotal), cls: pillCls(mp) },
        { icon: 'hdd', label: 'DISK', value: fmtB(d.diskUsed) + '/' + fmtB(d.diskTotal), cls: pillCls(dp) },
        { icon: 'clock', label: '', value: fmtUptime(d.uptime) }
    ];
    var sv = {
        activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
        memory: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="6" width="20" height="12" rx="2"/></svg>',
        hdd: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5.45 5.11L2 12v6a2 2 0 002 2h16a2 2 0 002-2v-6l-3.45-6.89A2 2 0 0016.76 4H7.24a2 2 0 00-1.79 1.11z"/></svg>',
        clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>'
    };
    midEl.innerHTML = items.map(function (p) {
        var label = p.label ? ' ' + p.label + ' ' : ' ';
        return '<span class="status-metric ' + (p.cls || '') + '">' + (sv[p.icon] || '') + label + p.value + '</span>';
    }).join('');
}

// ==================== Sidebar ====================
// Server Info Panel (Finalshell-style) + Scripts (with inline add + drag-sort)

function renderSidebar() { renderSidebarInfo(); renderSidebarScripts(); }

// ---- Sidebar: 服务器信息面板 ----
function renderSidebarInfo() {
    var el = document.getElementById('sidebarInfo');
    if (!el) return;
    if (activeIdx < 0 || !sessions[activeIdx]) {
        el.innerHTML = '<div class="info-placeholder">尚无活动连接<br>请登录或点击 "+ 新建连接"</div>';
        return;
    }
    var s = sessions[activeIdx];
    var d = s._lastMetrics;
    if (!d) {
        el.innerHTML = '<div class="info-block">' + infoRow('主机', s.hostname) + '</div>' +
            '<div class="info-placeholder">等待系统信息…</div>';
        return;
    }
    var mp = pct(d.memUsed, d.memTotal), dp = pct(d.diskUsed, d.diskTotal), cv = parseFloat(d.cpuUsage) || 0;
    var sf = s._staticInfo || {};
    var cpuLine = (sf.cpuModel && sf.cpuModel !== '未知') ? sf.cpuModel : '未知处理器';
    if (sf.cpuCores && sf.cpuCores !== '未知') cpuLine += ' · ' + sf.cpuCores + ' 核';

    var html = '';

    // ── Block 1: 系统概况（主机 / OS / 架构 / 运行时间）
    html += '<div class="info-block">';
    html += infoRow('主机', s.hostname);
    html += infoRow('系统', sf.os || '未知');
    html += infoRow('架构', sf.arch || '未知');
    html += infoRow('运行时间', fmtUptime(d.uptime));
    html += '</div>';

    // ── Block 2: 资源用量（CPU / 内存 / 磁盘 / 负载）
    html += '<div class="info-block">';
    html += '<div class="info-subtle" title="' + esc(cpuLine) + '">' + esc(cpuLine) + '</div>';
    html += infoRowWithBar('CPU', cv.toFixed(1) + '%', cv, pillCls(cv));
    html += infoRowWithBar('内存', fmtB(d.memUsed) + ' / ' + fmtB(d.memTotal), mp, pillCls(mp));
    html += infoRowWithBar('磁盘', fmtB(d.diskUsed) + ' / ' + fmtB(d.diskTotal), dp, pillCls(dp));
    html += infoRow('负载', cn(d.load) === '未知' ? '0' : d.load);
    html += '</div>';

    // ── Block 3: 网络（实时速率 + 累计小字）
    var downArrow = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 5v14M5 12l7 7 7-7"/></svg>';
    var upArrow   = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 19V5M5 12l7-7 7 7"/></svg>';
    html += '<div class="info-block info-net">';
    html += '<div class="info-net-row"><span class="info-net-icon down">' + downArrow + '</span><span class="info-net-label">下载</span><span class="info-net-value">' + esc(fmtRate(s._rxRate)) + '</span></div>';
    html += '<div class="info-net-row"><span class="info-net-icon up">' + upArrow + '</span><span class="info-net-label">上传</span><span class="info-net-value">' + esc(fmtRate(s._txRate)) + '</span></div>';
    html += '<div class="info-net-total">累计 · ↓ ' + esc(fmtB(d.rxTotal)) + ' · ↑ ' + esc(fmtB(d.txTotal)) + '</div>';
    html += '</div>';

    el.innerHTML = html;
}

function infoRow(label, value, cls) {
    return '<div class="info-row"><span class="info-label">' + esc(label) + '</span><span class="info-value ' + (cls || '') + '" title="' + esc(String(value)) + '">' + esc(String(value)) + '</span></div>';
}
function infoRowWithBar(label, value, percent, cls) {
    percent = Math.max(0, Math.min(100, percent));
    return '<div class="info-row info-row-bar"><span class="info-label">' + esc(label) + '</span><span class="info-value ' + (cls || '') + '">' + esc(String(value)) + '</span></div>' +
        '<div class="info-bar"><div class="info-bar-fill ' + (cls || '') + '" style="width:' + percent + '%"></div></div>';
}

// ---- Sidebar: 快捷命令（含预设 + 自定义 + 拖拽排序 + 内嵌添加表单） ----
var PRESET_SCRIPTS = [
    { name: '系统信息 uname -a', cmd: 'uname -a' },
    { name: '磁盘 df -h', cmd: 'df -h' },
    { name: '内存 free -h', cmd: 'free -h' },
    { name: '端口监听', cmd: 'ss -tlnp' },
    { name: 'CPU 占用排行', cmd: 'ps aux --sort=-%cpu | head -20' },
    { name: '内存占用排行', cmd: 'ps aux --sort=-%mem | head -20' },
    { name: '网卡信息', cmd: 'ip addr show' },
    { name: '公网 IP', cmd: 'curl -s ip.sb && echo ""' },
    { name: '登录历史', cmd: 'last -20' },
    { name: '系统日志', cmd: 'journalctl -xe --no-pager | tail -50' },
    { name: 'Docker 容器', cmd: 'docker ps -a' },
    { name: 'Docker 镜像', cmd: 'docker images' },
    { name: '切换到 root', cmd: 'sudo -i' },
    { name: '重启（需确认）', cmd: 'reboot' },
    { name: '关机（需确认）', cmd: 'shutdown -h now' }
];
var DANGEROUS_CMD_RE = /(^|\b)(reboot|shutdown|halt|poweroff|mkfs(\.|$| )|dd\s+if=)(\b|$)|rm\s+-rf|iptables\s+-F/i;

var SBK = 'webssh_script_bm';
// 统一排序键：全部脚本（预设 + 自定义）存于同一有序数组。
// 初次加载时若 localStorage 为空，用 PRESET_SCRIPTS 填充；用户可删/加/拖动排序。
var SCRIPTS_KEY = 'webssh_scripts_v2';

function loadScripts() {
    try {
        var arr = JSON.parse(localStorage.getItem(SCRIPTS_KEY));
        if (Array.isArray(arr) && arr.length) return arr;
    } catch (e) { }
    // Migration: 旧版 SBK 的自定义脚本也拉进来
    var legacy = [];
    try { legacy = JSON.parse(localStorage.getItem(SBK)) || []; } catch (e) { }
    var init = PRESET_SCRIPTS.slice();
    legacy.forEach(function (b) { init.push({ name: b.name, cmd: b.cmd }); });
    localStorage.setItem(SCRIPTS_KEY, JSON.stringify(init));
    return init;
}
function saveScripts(list) { localStorage.setItem(SCRIPTS_KEY, JSON.stringify(list)); }

function renderSidebarScripts() {
    var el = document.getElementById('sidebarScripts');
    if (!el) return;
    var list = loadScripts();
    if (!list.length) { el.innerHTML = '<div class="sidebar-empty">暂无命令，点击右上 + 添加</div>'; return; }
    el.innerHTML = list.map(function (b, i) {
        return '<div class="sidebar-item" draggable="true" data-idx="' + i + '" ' +
            'ondragstart="onScriptDragStart(event,' + i + ')" ' +
            'ondragover="onScriptDragOver(event)" ' +
            'ondragleave="onScriptDragLeave(event)" ' +
            'ondrop="onScriptDrop(event,' + i + ')" ' +
            'ondragend="onScriptDragEnd(event)" ' +
            'onclick="runScriptByIdx(' + i + ')" title="' + esc(b.cmd) + '">' +
            '<span class="sidebar-item-drag" title="拖拽排序">⋮⋮</span>' +
            '<div class="sidebar-item-main">' + esc(b.name) + '</div>' +
            '<button type="button" class="sidebar-item-edit" onclick="event.stopPropagation();editScript(' + i + ')" title="编辑" aria-label="编辑">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="11" height="11"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg></button>' +
            '<button type="button" class="sidebar-item-del" onclick="event.stopPropagation();delScript(' + i + ')" title="删除" aria-label="删除">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="11" height="11"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>' +
            '</div>';
    }).join('');
}

function runScriptByIdx(i) {
    var list = loadScripts();
    var b = list[i]; if (!b) return;
    if (activeIdx < 0 || !sessions[activeIdx] || !sessions[activeIdx].ws || sessions[activeIdx].ws.readyState !== 1) { showToast('无活动连接', 'error'); return; }
    if (DANGEROUS_CMD_RE.test(b.cmd) && !confirm('⚠️ 此命令可能破坏系统，确认执行？\n\n' + b.cmd)) return;
    sessions[activeIdx].ws.send(b.cmd + '\n');
    showToast('已执行: ' + b.name, 'success');
    sessions[activeIdx].term.focus();
}
function delScript(i) {
    var list = loadScripts();
    list.splice(i, 1);
    saveScripts(list);
    renderSidebarScripts();
    showToast('已删除', 'info');
}
var _editingScriptIdx = null;

function editScript(i) {
    var list = loadScripts();
    var b = list[i]; if (!b) return;
    _editingScriptIdx = i;
    var f = document.getElementById('scriptForm');
    f.classList.add('show');
    document.getElementById('scriptFormTitle').textContent = '编辑命令';
    document.getElementById('scriptFormName').value = b.name;
    document.getElementById('scriptFormCmd').value = b.cmd;
    setTimeout(function () { document.getElementById('scriptFormName').focus(); }, 50);
}
function toggleScriptForm(forceState) {
    var f = document.getElementById('scriptForm');
    var show = forceState === undefined ? !f.classList.contains('show') : forceState;
    f.classList.toggle('show', show);
    if (show) {
        _editingScriptIdx = null;
        document.getElementById('scriptFormTitle').textContent = '添加命令';
        document.getElementById('scriptFormName').value = '';
        document.getElementById('scriptFormCmd').value = '';
        setTimeout(function () { document.getElementById('scriptFormName').focus(); }, 50);
    } else {
        _editingScriptIdx = null;
    }
}
function submitScriptForm() {
    var name = document.getElementById('scriptFormName').value.trim();
    var cmd = document.getElementById('scriptFormCmd').value.trim();
    if (!name || !cmd) { showToast('名称和命令不能为空', 'error'); return; }
    var list = loadScripts();
    if (_editingScriptIdx !== null) {
        list[_editingScriptIdx] = { name: name, cmd: cmd };
        showToast('命令已更新', 'success');
    } else {
        list.unshift({ name: name, cmd: cmd });
        showToast('命令已保存', 'success');
    }
    saveScripts(list);
    renderSidebarScripts();
    toggleScriptForm(false);
}

// ---- Drag-sort ----
var _dragSrcIdx = null;
function onScriptDragStart(e, i) {
    _dragSrcIdx = i;
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', String(i));
    e.currentTarget.classList.add('dragging');
}
function onScriptDragOver(e) { e.preventDefault(); e.dataTransfer.dropEffect = 'move'; e.currentTarget.classList.add('drag-over'); }
function onScriptDragLeave(e) { e.currentTarget.classList.remove('drag-over'); }
function onScriptDrop(e, targetIdx) {
    e.preventDefault();
    e.currentTarget.classList.remove('drag-over');
    if (_dragSrcIdx === null || _dragSrcIdx === targetIdx) return;
    var list = loadScripts();
    var moved = list.splice(_dragSrcIdx, 1)[0];
    list.splice(targetIdx, 0, moved);
    saveScripts(list);
    renderSidebarScripts();
    _dragSrcIdx = null;
}
function onScriptDragEnd(e) {
    e.currentTarget.classList.remove('dragging');
    document.querySelectorAll('.sidebar-item.drag-over').forEach(function (el) { el.classList.remove('drag-over'); });
    _dragSrcIdx = null;
}

function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('collapsed');
    setTimeout(function () { if (activeIdx >= 0) reflowSession(sessions[activeIdx]); }, 230);
}

// ==================== Sidebar / Section Resize ====================
var SIDEBAR_WIDTH_KEY = 'webssh_sidebar_width';
var SIDEBAR_INFO_HEIGHT_KEY = 'webssh_sidebar_info_height';
var SIDEBAR_WIDTH_MIN = 200;
var SIDEBAR_WIDTH_MAX = 520;
var SECTION_MIN_HEIGHT = 80;

function applyPersistedSidebarSizing() {
    var sb = document.getElementById('sidebar');
    if (sb) {
        var w = parseInt(localStorage.getItem(SIDEBAR_WIDTH_KEY));
        if (w && w >= SIDEBAR_WIDTH_MIN && w <= SIDEBAR_WIDTH_MAX) {
            sb.style.width = w + 'px';
        }
    }
    var top = document.getElementById('sidebarInfoSection');
    if (top) {
        var h = parseInt(localStorage.getItem(SIDEBAR_INFO_HEIGHT_KEY));
        if (h && h >= SECTION_MIN_HEIGHT) {
            top.style.flex = '0 0 ' + h + 'px';
        }
    }
}

function initSidebarResize() {
    var handle = document.getElementById('sidebarResize');
    var sidebar = document.getElementById('sidebar');
    if (!handle || !sidebar) return;
    var dragging = false;
    var startX = 0, startWidth = 0;

    function onDown(e) {
        if (sidebar.classList.contains('collapsed')) return;
        dragging = true;
        startX = (e.touches ? e.touches[0].clientX : e.clientX);
        startWidth = sidebar.offsetWidth;
        handle.classList.add('dragging');
        sidebar.classList.add('resizing');
        document.body.style.cursor = 'ew-resize';
        if (e.cancelable) e.preventDefault();
    }
    function onMove(e) {
        if (!dragging) return;
        var x = (e.touches ? e.touches[0].clientX : e.clientX);
        var nw = Math.max(SIDEBAR_WIDTH_MIN, Math.min(SIDEBAR_WIDTH_MAX, startWidth + (x - startX)));
        sidebar.style.width = nw + 'px';
    }
    function onUp() {
        if (!dragging) return;
        dragging = false;
        handle.classList.remove('dragging');
        sidebar.classList.remove('resizing');
        document.body.style.cursor = '';
        localStorage.setItem(SIDEBAR_WIDTH_KEY, sidebar.offsetWidth);
        if (activeIdx >= 0) reflowSession(sessions[activeIdx]);
    }
    handle.addEventListener('mousedown', onDown);
    handle.addEventListener('touchstart', onDown, { passive: false });
    document.addEventListener('mousemove', onMove);
    document.addEventListener('touchmove', onMove, { passive: false });
    document.addEventListener('mouseup', onUp);
    document.addEventListener('touchend', onUp);
}

function initSectionResize() {
    var handle = document.getElementById('sectionResize');
    var top = document.getElementById('sidebarInfoSection');
    var bot = document.getElementById('sidebarScriptsSection');
    if (!handle || !top || !bot) return;
    var dragging = false;
    var startY = 0, startTopH = 0, totalH = 0;

    function onDown(e) {
        dragging = true;
        startY = (e.touches ? e.touches[0].clientY : e.clientY);
        startTopH = top.offsetHeight;
        totalH = top.offsetHeight + bot.offsetHeight;
        handle.classList.add('dragging');
        document.body.style.cursor = 'ns-resize';
        if (e.cancelable) e.preventDefault();
    }
    function onMove(e) {
        if (!dragging) return;
        var y = (e.touches ? e.touches[0].clientY : e.clientY);
        var nh = Math.max(SECTION_MIN_HEIGHT,
            Math.min(totalH - SECTION_MIN_HEIGHT, startTopH + (y - startY)));
        top.style.flex = '0 0 ' + nh + 'px';
    }
    function onUp() {
        if (!dragging) return;
        dragging = false;
        handle.classList.remove('dragging');
        document.body.style.cursor = '';
        localStorage.setItem(SIDEBAR_INFO_HEIGHT_KEY, top.offsetHeight);
    }
    handle.addEventListener('mousedown', onDown);
    handle.addEventListener('touchstart', onDown, { passive: false });
    document.addEventListener('mousemove', onMove);
    document.addEventListener('touchmove', onMove, { passive: false });
    document.addEventListener('mouseup', onUp);
    document.addEventListener('touchend', onUp);
}

// Mobile: collapse sidebar by default; flip state on crossing the 720px breakpoint.
var _wasMobile = window.innerWidth <= 720;
function applyResponsiveSidebar() {
    var isMobile = window.innerWidth <= 720;
    var sb = document.getElementById('sidebar');
    if (!sb) return;
    if (isMobile && !_wasMobile) sb.classList.add('collapsed');        // enter mobile → hide
    else if (!isMobile && _wasMobile) sb.classList.remove('collapsed'); // leave mobile → show
    _wasMobile = isMobile;
}
if (window.innerWidth <= 720) {
    document.addEventListener('DOMContentLoaded', function () {
        var sb = document.getElementById('sidebar');
        if (sb) sb.classList.add('collapsed');
    });
}
window.addEventListener('resize', function () {
    applyResponsiveSidebar();
    reflowAllSessions();
});

// ==================== Drawer (SFTP / SysInfo / Theme / Settings) ====================
function openDrawer(type) {
    currentDrawer = type;
    var drawer = document.getElementById('drawer');
    var title = document.getElementById('drawerTitle');
    var body = document.getElementById('drawerBody');
    if (type === 'sftp') { title.textContent = 'SFTP 文件管理'; body.innerHTML = renderSftpShell(); sftpLoad(sftpCurrentPath); }
    else if (type === 'sysinfo') { title.textContent = '系统详情'; renderSysInfoDrawer(); }
    else if (type === 'theme') { title.textContent = '终端主题'; renderThemeDrawer(); }
    else if (type === 'settings') { title.textContent = '设置'; renderSettingsDrawer(); }
    drawer.classList.add('open');
    setTimeout(function () { if (activeIdx >= 0) reflowSession(sessions[activeIdx]); }, 230);
}
function closeDrawer() {
    currentDrawer = null;
    document.getElementById('drawer').classList.remove('open');
    setTimeout(function () { if (activeIdx >= 0) reflowSession(sessions[activeIdx]); }, 230);
}
function toggleDrawer(type) { if (currentDrawer === type) closeDrawer(); else openDrawer(type); }

// ---- Drawer: SFTP ----
function renderSftpShell() {
    return '<div class="sftp-path">' +
        '<input type="text" id="sftpPathInput" placeholder="/" value="' + esc(sftpCurrentPath) + '">' +
        '<button class="sftp-btn" onclick="sftpGo()" title="前往" aria-label="前往"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="12" height="12"><path d="M5 12h14M12 5l7 7-7 7"/></svg></button>' +
        '<button class="sftp-btn" onclick="sftpUp()" title="上级" aria-label="上级"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="12" height="12"><path d="M18 15l-6-6-6 6"/></svg></button>' +
        '</div>' +
        '<div class="sftp-actions">' +
        '<label class="sftp-btn upload-label" title="上传" aria-label="上传"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="12" height="12"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12"/></svg><input type="file" id="sftpUploadInput" onchange="sftpUpload()" hidden multiple></label>' +
        '</div>' +
        '<div class="sftp-list" id="sftpList"><div class="sftp-loading">加载中…</div></div>';
}

function sftpLoad(path) {
    if (activeIdx < 0 || !sessions[activeIdx]) { var b = document.getElementById('sftpList'); if (b) b.innerHTML = '<div class="sftp-loading">无活动连接</div>'; return; }
    var session = sessions[activeIdx];
    sftpCurrentPath = path;
    var pathInput = document.getElementById('sftpPathInput'); if (pathInput) pathInput.value = path;
    var list = document.getElementById('sftpList'); if (!list) return;
    list.innerHTML = '<div class="sftp-loading">加载中…</div>';
    fetch('/file/list?token=' + encodeURIComponent(session.token) + '&path=' + encodeURIComponent(path))
        .then(function (r) { if (r.status === 401 || r.status === 403) { handleTokenExpired(session); throw new Error('expired'); } return r.json(); })
        .then(function (d) {
            if (d.Msg !== 'success') { list.innerHTML = '<div class="sftp-loading" style="color:var(--err)">' + esc(d.Msg) + '</div>'; return; }
            var items = (d.Data && d.Data.list) || [];
            if (!items.length) { list.innerHTML = '<div class="sftp-loading">空目录</div>'; return; }
            list.innerHTML = items.map(function (f) {
                var isDir = f.IsDir;
                var fp = (path === '/' ? '/' : path + '/') + f.Name;
                var fpSafe = fp.replace(/'/g, "\\'");
                var icon = isDir
                    ? '<svg class="sftp-icon dir" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/></svg>'
                    : '<svg class="sftp-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>';
                var click = isDir ? 'onclick="sftpLoad(\'' + fpSafe + '\')"' : 'onclick="sftpDownload(\'' + fpSafe + '\')"';
                return '<div class="sftp-row" ' + click + '>' + icon + '<span class="sftp-name">' + esc(f.Name) + '</span><span class="sftp-meta">' + esc(f.Size || '') + '</span></div>';
            }).join('');
        })
        .catch(function () { list.innerHTML = '<div class="sftp-loading" style="color:var(--err)">加载失败</div>'; });
}
function sftpGo() { var v = document.getElementById('sftpPathInput').value.trim() || '/'; sftpLoad(v); }
function sftpUp() { var p = sftpCurrentPath.replace(/\/$/, ''); var i = p.lastIndexOf('/'); sftpLoad(i <= 0 ? '/' : p.substring(0, i)); }
function sftpDownload(path) { if (activeIdx < 0 || !sessions[activeIdx]) return; window.open('/file/download?token=' + encodeURIComponent(sessions[activeIdx].token) + '&path=' + encodeURIComponent(path), '_blank'); }
function sftpUpload() {
    var input = document.getElementById('sftpUploadInput');
    if (!input.files.length || activeIdx < 0) return;
    var session = sessions[activeIdx];
    Array.from(input.files).forEach(function (f, i) {
        var fd = new FormData();
        var uploadId = Date.now() + '_' + i + '_' + Math.random().toString(36).slice(2, 10);
        fd.append('file', f); fd.append('token', session.token); fd.append('path', sftpCurrentPath); fd.append('id', uploadId);
        fetch('/file/upload', { method: 'POST', body: fd })
            .then(function (r) { if (r.status === 401 || r.status === 403) { handleTokenExpired(session); throw new Error('expired'); } return r.json(); })
            .then(function (d) { if (d.Msg === 'success') { showToast('上传成功: ' + f.name, 'success'); sftpLoad(sftpCurrentPath); } else showToast('上传失败', 'error'); })
            .catch(function () { showToast('上传失败', 'error'); });
    });
    input.value = '';
}

// ---- Drawer: System Info (完整 pill) ----
function renderSysInfoDrawer() {
    var body = document.getElementById('drawerBody');
    if (!body) return;
    if (activeIdx < 0 || !sessions[activeIdx] || !sessions[activeIdx]._lastMetrics) {
        body.innerHTML = '<div class="sftp-loading">等待数据…</div>';
        return;
    }
    var s = sessions[activeIdx];
    var d = s._lastMetrics;
    var sf = s._staticInfo || {};
    var mp = pct(d.memUsed, d.memTotal), dp = pct(d.diskUsed, d.diskTotal), cv = parseFloat(d.cpuUsage) || 0;
    var coresLabel = (sf.cpuCores && sf.cpuCores !== '未知') ? (sf.cpuCores + ' 核') : '未知';
    var pills = [
        { l: '操作系统', v: sf.os || '未知' },
        { l: '架构', v: sf.arch || '未知' },
        { l: 'CPU 型号', v: sf.cpuModel || '未知' },
        { l: 'CPU 核数', v: coresLabel },
        { l: 'CPU 使用率', v: cv.toFixed(1) + '%', cls: pillCls(cv) },
        { l: '内存', v: fmtB(d.memUsed) + ' / ' + fmtB(d.memTotal) + ' (' + mp + '%)', cls: pillCls(mp) },
        { l: '磁盘', v: fmtB(d.diskUsed) + ' / ' + fmtB(d.diskTotal) + ' (' + dp + '%)', cls: pillCls(dp) },
        { l: '负载', v: cn(d.load) === '未知' ? '0' : d.load },
        { l: '运行时间', v: fmtUptime(d.uptime) },
        { l: '下载速率', v: fmtRate(s._rxRate) },
        { l: '上传速率', v: fmtRate(s._txRate) },
        { l: '入流量总计', v: fmtB(d.rxTotal) },
        { l: '出流量总计', v: fmtB(d.txTotal) }
    ];
    body.innerHTML = '<div class="sysinfo-grid">' + pills.map(function (p) {
        return '<div class="sysinfo-pill ' + (p.cls || '') + '"><div class="sysinfo-pill-label">' + esc(p.l) + '</div><div class="sysinfo-pill-value">' + esc(p.v) + '</div></div>';
    }).join('') + '</div>';
}

// ---- Drawer: Theme ----
function renderThemeDrawer() {
    var body = document.getElementById('drawerBody');
    if (!body) return;
    var currentId = getCurrentTermThemeId();
    body.innerHTML = '<div class="theme-grid">' + Object.keys(TERM_THEMES).map(function (id) {
        var th = TERM_THEMES[id];
        var active = id === currentId ? ' active' : '';
        return '<div class="theme-preview' + active + '" onclick="applyTermTheme(\'' + id + '\')">' +
            '<div class="theme-name">' + esc(th.name) + '</div>' +
            '<div class="theme-sample" style="background:' + th.bg + ';color:' + th.fg + '">' +
            '<span style="color:' + th.green + '">user@host</span>' +
            '<span style="color:' + th.fg + '">:</span>' +
            '<span style="color:' + th.blue + '">~$</span> ' +
            '<span style="color:' + th.red + '">ls</span> ' +
            '<span style="color:' + th.yellow + '">-la</span>' +
            '</div></div>';
    }).join('') + '</div>';
}

// ---- Drawer: Settings ----
function renderSettingsDrawer() {
    var body = document.getElementById('drawerBody');
    if (!body) return;
    var sysIv = getSysInterval();
    body.innerHTML =
        '<div class="settings-block">' +
            '<div class="settings-block-title">外观</div>' +
            '<div class="settings-row"><div class="settings-row-label">界面主题<div class="settings-row-desc">' + getThemeLabel() + '</div></div>' +
                '<button class="settings-btn" style="width:auto" onclick="cycleTheme();renderSettingsDrawer()">切换</button></div>' +
            '<div class="settings-row"><div class="settings-row-label">终端字号<div class="settings-row-desc">当前 tab 有效</div></div>' +
                '<div class="settings-stepper">' +
                    '<button class="stepper-btn" onclick="changeFontSize(-1);renderSettingsDrawer();renderStatusBar()">−</button>' +
                    '<span class="stepper-value" id="settFont">' + (activeIdx >= 0 && sessions[activeIdx] ? sessions[activeIdx].term.options.fontSize : 15) + '</span>' +
                    '<button class="stepper-btn" onclick="changeFontSize(1);renderSettingsDrawer();renderStatusBar()">+</button>' +
                '</div></div>' +
        '</div>' +
        '<div class="settings-block">' +
            '<div class="settings-block-title">系统信息</div>' +
            '<div class="settings-row"><div class="settings-row-label">刷新间隔<div class="settings-row-desc">1-600 秒（≤10 秒时步进 1s，大于 10 秒步进 5s）</div></div>' +
                '<div class="settings-stepper">' +
                    '<button class="stepper-btn" onclick="changeSysIntervalStep(-1)">−</button>' +
                    '<span class="stepper-value" id="settIv">' + sysIv + 's</span>' +
                    '<button class="stepper-btn" onclick="changeSysIntervalStep(1)">+</button>' +
                '</div></div>' +
        '</div>' +
        '';
}

function getThemeLabel() { var t = localStorage.getItem(THEME_KEY) || 'light'; return ({ light: '亮色', dark: '暗色', auto: '跟随系统' })[t] || '亮色'; }

// ==================== Command Dock (底部命令输入，常驻) ====================
function initCmdDock() {
    var input = document.getElementById('cmdInput');
    if (!input) return;
    input.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            sendCmdInput();
        }
    });
    input.addEventListener('input', function () {
        this.style.height = 'auto';
        this.style.height = Math.min(this.scrollHeight, 120) + 'px';
    });
}
function sendCmdInput() {
    var input = document.getElementById('cmdInput');
    var text = input.value;
    if (!text) return;
    if (activeIdx < 0 || !sessions[activeIdx] || !sessions[activeIdx].ws || sessions[activeIdx].ws.readyState !== 1) { showToast('无活动连接', 'error'); return; }
    sessions[activeIdx].ws.send(text + '\n');
    input.value = '';
    input.style.height = 'auto';
    sessions[activeIdx].term.focus();
}

// ==================== Copy / Paste ====================
function termCopy() {
    if (activeIdx < 0 || !sessions[activeIdx]) return;
    var sel = sessions[activeIdx].term.getSelection();
    if (!sel) { showToast('没有选中内容', 'info'); return; }
    navigator.clipboard.writeText(sel).then(showCopyToast).catch(function () { fallbackCopy(sel); });
    hideCtxMenu();
}
function termPaste() {
    if (activeIdx < 0 || !sessions[activeIdx]) return;
    navigator.clipboard.readText().then(function (text) {
        if (text && sessions[activeIdx].ws && sessions[activeIdx].ws.readyState === 1) {
            sessions[activeIdx].ws.send(text);
            sessions[activeIdx].term.focus();
        }
    }).catch(function () { showToast('无法读取剪贴板，请使用 Ctrl+Shift+V', 'info'); });
    hideCtxMenu();
}
function termSelectAll() { if (activeIdx < 0 || !sessions[activeIdx]) return; sessions[activeIdx].term.selectAll(); hideCtxMenu(); }
function termClear() { if (activeIdx < 0 || !sessions[activeIdx]) return; sessions[activeIdx].term.clear(); hideCtxMenu(); }

function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); showCopyToast(); } catch (e) { }
    document.body.removeChild(ta);
}
function showCopyToast() { var d = document.createElement('div'); d.className = 'copy-toast'; d.textContent = '已复制到剪贴板'; document.body.appendChild(d); setTimeout(function () { d.remove(); }, 1400); }
function setupAutoCopy(session) {
    session.term.onSelectionChange(function () {
        var sel = session.term.getSelection();
        if (sel && sel.length > 0) {
            navigator.clipboard.writeText(sel).then(showCopyToast).catch(function () { fallbackCopy(sel); });
        }
    });
}

// Right-click menu
document.getElementById('terminalContainer').addEventListener('contextmenu', function (e) {
    e.preventDefault();
    var menu = document.getElementById('ctxMenu');
    menu.style.left = Math.min(e.clientX, window.innerWidth - 220) + 'px';
    menu.style.top = Math.min(e.clientY, window.innerHeight - 280) + 'px';
    menu.classList.add('show');
});
document.addEventListener('click', function (e) {
    var menu = document.getElementById('ctxMenu');
    if (menu && !menu.contains(e.target)) hideCtxMenu();
});
function hideCtxMenu() { document.getElementById('ctxMenu').classList.remove('show'); }

// ==================== Keyboard Shortcuts ====================
document.addEventListener('keydown', function (e) {
    // Esc: close tab / close drawer / close modal
    if (e.key === 'Escape') {
        if (document.getElementById('addTabModal').classList.contains('show')) { hideAddTab(); return; }
        if (currentDrawer) { closeDrawer(); return; }
        if (document.getElementById('workspaceView').classList.contains('active')) { closeActiveTab(); return; }
    }
    if (activeIdx >= 0 && sessions[activeIdx]) {
        if (e.ctrlKey && e.shiftKey && e.key === 'C') { e.preventDefault(); termCopy(); }
        else if (e.ctrlKey && e.shiftKey && e.key === 'V') { e.preventDefault(); termPaste(); }
        else if (e.ctrlKey && !e.shiftKey && !e.altKey && (e.key === '=' || e.key === '+')) { e.preventDefault(); changeFontSize(1); }
        else if (e.ctrlKey && !e.shiftKey && !e.altKey && (e.key === '-' || e.key === '_')) { e.preventDefault(); changeFontSize(-1); }
        else if (e.ctrlKey && !e.shiftKey && e.key.toLowerCase() === 'r') { e.preventDefault(); reconnectTab(); }
        else if (e.ctrlKey && !e.shiftKey && e.key.toLowerCase() === 'b') { e.preventDefault(); toggleSidebar(); }
        else if (e.ctrlKey && !e.shiftKey && e.key.toLowerCase() === 'n') { e.preventDefault(); showAddTab(); }
    }
});

// ==================== Font Size ====================
var FONT_KEY = 'webssh_fontsize';
function getCurrentFontSize() { var s = parseInt(localStorage.getItem(FONT_KEY)); return s || (window.innerWidth <= 520 ? 13 : 15); }
function changeFontSize(delta) {
    if (activeIdx < 0 || !sessions[activeIdx]) return;
    var s = sessions[activeIdx];
    var cur = s.term.options.fontSize || 15;
    var nv = Math.max(8, Math.min(30, cur + delta));
    s.term.options.fontSize = nv;
    localStorage.setItem(FONT_KEY, nv);
    try { s.fitAddon.fit(); } catch (e) { }
    if (s.ws && s.ws.readyState === 1) s.ws.send('resize:' + s.term.rows + ':' + s.term.cols);
    renderStatusBar();
}

// ==================== Theme ====================
var THEME_KEY = 'webssh_theme';
var themes = ['light', 'dark', 'auto'];
var themeIcons = {
    light: '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>',
    dark: '<path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/>',
    auto: '<circle cx="12" cy="12" r="4" fill="none"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>'
};
var themeLabels = { light: '亮色模式', dark: '暗色模式', auto: '跟随系统' };
function applyTheme(theme) {
    if (theme === 'auto') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme', theme);
    var icon = document.getElementById('themeIcon');
    if (icon) icon.innerHTML = themeIcons[theme] || themeIcons.auto;
}
function cycleTheme() {
    var cur = localStorage.getItem(THEME_KEY) || 'light';
    var idx = themes.indexOf(cur);
    var next = themes[(idx + 1) % themes.length];
    localStorage.setItem(THEME_KEY, next);
    applyTheme(next);
    showToast(themeLabels[next], 'info');
    // 如果用户没显式选过终端主题，UI 主题变化时同步换默认终端主题
    if (!localStorage.getItem(TERM_THEME_KEY)) {
        var isLight = next === 'light' || (next === 'auto' && window.matchMedia('(prefers-color-scheme: light)').matches);
        var defaultId = isLight ? 'github-light' : 'one-dark';
        var th = TERM_THEMES[defaultId];
        var xtermTheme = { background: th.bg, foreground: th.fg, cursor: th.cursor, cursorAccent: th.cursorAccent, selectionBackground: th.selection, black: th.black, red: th.red, green: th.green, yellow: th.yellow, blue: th.blue, magenta: th.magenta, cyan: th.cyan, white: th.white, brightBlack: th.brightBlack, brightRed: th.brightRed, brightGreen: th.brightGreen, brightYellow: th.brightYellow, brightBlue: th.brightBlue, brightMagenta: th.brightMagenta, brightCyan: th.brightCyan, brightWhite: th.brightWhite };
        sessions.forEach(function (s) { try { s.term.options.theme = xtermTheme; } catch (e) { } });
        document.documentElement.style.setProperty('--term-bg', th.bg);
        document.documentElement.style.setProperty('--term-fg', th.fg);
    }
}
function initTheme() { applyTheme(localStorage.getItem(THEME_KEY) || 'light'); }

// ==================== System Info Interval ====================
var SYS_INTERVAL_KEY = 'webssh_sys_interval';
var SYS_INTERVAL_MIN = 1;
var SYS_INTERVAL_MAX = 600;
var SYS_INTERVAL_DEFAULT = 3;

function getSysInterval() {
    var v = parseInt(localStorage.getItem(SYS_INTERVAL_KEY));
    return (v && v >= SYS_INTERVAL_MIN && v <= SYS_INTERVAL_MAX) ? v : SYS_INTERVAL_DEFAULT;
}
// dir is +1 or -1 from the stepper buttons; step size scales with current value
// so the user can fine-tune 1-10s range without wasting clicks at higher ranges.
function changeSysIntervalStep(dir) {
    var cur = getSysInterval();
    var step = cur <= 10 ? 1 : 5;
    var nv = Math.max(SYS_INTERVAL_MIN, Math.min(SYS_INTERVAL_MAX, cur + dir * step));
    localStorage.setItem(SYS_INTERVAL_KEY, nv);
    sessions.forEach(function (s) {
        if (s.sysInfoTimer) {
            clearInterval(s.sysInfoTimer);
            s.sysInfoTimer = setInterval(function () { fetchSysInfoFor(s); }, nv * 1000);
        }
    });
    var el = document.getElementById('settIv'); if (el) el.textContent = nv + 's';
    showToast('刷新间隔已设为 ' + nv + ' 秒', 'success');
}

// ==================== URL Auto-Login ====================
function parseUrlLogin() {
    var path = location.pathname;
    if (!path || path === '/') return null;
    path = path.replace(/^\/+/, '').replace(/\/+$/, '');
    if (!path) return null;
    var parts = path.split('/');
    var host, port, user, pass;
    if (parts.length === 2) {
        var hp = parts[0].split(':');
        host = hp[0]; port = hp[1] ? parseInt(hp[1]) : 22;
        pass = decodeURIComponent(parts[1]); user = 'root';
    } else if (parts.length === 3) {
        var hp2 = parts[0].split(':');
        if (hp2.length === 2) { host = hp2[0]; port = parseInt(hp2[1]); user = decodeURIComponent(parts[1]); pass = decodeURIComponent(parts[2]); }
        else if (/^\d+$/.test(parts[1])) { host = parts[0]; port = parseInt(parts[1]); pass = decodeURIComponent(parts[2]); user = 'root'; }
        else { host = parts[0]; port = 22; user = decodeURIComponent(parts[1]); pass = decodeURIComponent(parts[2]); }
    } else if (parts.length === 4) {
        host = parts[0]; port = parseInt(parts[1]); user = decodeURIComponent(parts[2]); pass = decodeURIComponent(parts[3]);
    } else { return null; }
    if (!host) return null;
    return { host: host, port: port || 22, user: user || 'root', pass: pass || '' };
}
function tryAutoLogin() {
    var info = parseUrlLogin();
    if (info) {
        sessionStorage.removeItem(OPEN_SESSIONS_KEY);
        document.getElementById('hostname').value = info.host;
        document.getElementById('port').value = info.port;
        document.getElementById('username').value = info.user;
        switchAuthTab('password');
        document.getElementById('password').value = info.pass;
        history.replaceState(null, '', '/');
        setTimeout(function () { connectFromLogin(); }, 400);
        return;
    }
    restoreOpenSessions();
}

// ==================== Init ====================
initTheme();
applyTermThemeCSSVars();   // restore terminal theme colors to CSS vars on page load
loadProxyConfig();
renderSidebar();
initCmdDock();
applyPersistedSidebarSizing();
initSidebarResize();
initSectionResize();
tryAutoLogin();
