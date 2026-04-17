# WebSSH

基于 Go + WebSocket 的 Web SSH 终端。多 tab、SFTP、实时服务器监控、可拖拽布局。

## 功能特性

### 连接
- 密码 / SSH 密钥 双认证
- SOCKS5 代理支持
- 多 tab 同时连接多台服务器
- URL 自动登录（6 种路径格式）
- 刷新浏览器自动恢复所有 tab（F5 持久化）
- 连接断开 / 远端踢掉后自动检测（SSH 心跳）

### 终端
- xterm.js 完整终端模拟
- **8 套预设主题**（GitHub / Solarized / Dracula / Monokai / Tokyo Night / One Dark / VS Code Dark+ 等）—— 前景 / 背景 / 16 ANSI 颜色整体协调，永远不会出现"白底白字看不清"
- 字号可调（顶栏或快捷键 `Ctrl+=` / `Ctrl+-`）
- 选中自动复制 + `Ctrl+Shift+C/V` + 右键菜单
- 底部常驻命令输入条（Enter 发送 / Shift+Enter 换行）
- 窗口/侧栏/抽屉变化时自动 resize，后端 PTY 同步

### 侧栏（Finalshell 风格）
- **实时服务器信息**：OS、CPU 型号与核数、CPU 使用率（带进度条）、内存、磁盘（带进度条）、系统负载、运行时间
- **实时流量速率**：下载 / 上传速率 + 累计总量（每 N 秒自动更新，默认 3s，可调 1-600s）
- **快捷命令**：内置 15 条常用运维命令 + 支持添加自定义命令 + **拖拽排序**
- 破坏性命令（reboot/shutdown/rm -rf 等）执行前 confirm 确认
- 可拖拽侧栏宽度 (200-520px) + 两区块高度比，状态自动保存

### SFTP
- 抽屉式文件管理
- 浏览 / 多文件上传 / 下载
- 中文文件名支持（RFC 5987）

### 其他
- 亮色 / 暗色 / 跟随系统 三态主题
- 整页毛玻璃 UI
- 响应式（桌面 / 平板 / 手机）
- 会话池化 + 30min idle TTL：同一 token 下的多个请求复用 SSH 连接，显著降低远端登录次数

## 技术栈

- **后端**：Go 1.22 + Gin + gorilla/websocket + golang.org/x/crypto/ssh
- **前端**：原生 HTML/CSS/JS + xterm.js（本地 embed，不走 CDN）
- **部署**：Docker / Render / Railway / 裸机

## 快速开始

### 从源码运行

```bash
git clone https://github.com/AxnCode/sh.git webssh
cd webssh
go mod tidy
go run .                      # 默认端口 8008
go run . -p 3000              # 自定义端口
go run . -a admin:password    # 开启 Web 登录验证
go run . -dev                 # 开发模式：前端热加载（改 HTML/CSS/JS 刷新即生效）
```

### Docker Compose 一键

```bash
git clone https://github.com/AxnCode/sh.git webssh && cd webssh && docker compose up -d
```

浏览器打开 `http://你的服务器IP:8008`。

```bash
docker compose ps              # 状态
docker compose logs -f         # 日志
docker compose down            # 停止
git pull && docker compose up -d --build   # 更新
```

开启 Web 登录验证：编辑 `docker-compose.yml`，取消 `authInfo` 注释并设置账号密码：
```yaml
environment:
  - authInfo=admin:your_password
```

### Render 部署

1. Fork 本仓库到你自己的 GitHub
2. 打开 https://dashboard.render.com/
3. 右上 **New → Blueprint → 选你 fork 的仓库**
4. Render 自动读取 `render.yaml` 构建 Docker 镜像
5. 服务起来后在 **Environment** 加：
   - `authInfo` = `admin:你的强密码`（**强烈建议**，避免公网裸奔）
6. 拿到 `https://xxx.onrender.com` 直接访问

### Railway 部署

1. Fork 本仓库
2. Railway 新建项目 → GitHub → 选仓库
3. 设置环境变量 `PORT=8008`
4. 拿到公网域名

## 启动参数

| flag | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `-p` | `PORT` / `port` | 8008 | 服务端口 |
| `-a` | `authInfo` | 空 | Web 登录验证，格式 `user:pass` |
| `-t` | — | 120 | 终端硬超时（分钟）。长期挂机改大，如 `1440` = 24h |
| `-s` | `savePass` | true | 允许前端保存密码到 localStorage |
| `-k` | — | `$HOME/.webssh/known_hosts` | SSH 主机指纹文件路径（TOFU） |
| `-insecure-host-key` | — | false | 跳过主机指纹校验（**仅测试**，生产别开） |
| `-dev` | — | false | 开发模式，前端资源从磁盘读 |

## URL 自动登录

```
你的域名/ip:port/pass                → root@ip:port
你的域名/ip:port/user/pass           → user@ip:port
你的域名/ip/port/pass                → root@ip:port
你的域名/ip/port/user/pass           → user@ip:port
你的域名/ip/user/pass                → user@ip:22
你的域名/ip/pass                     → root@ip:22
```

## 快捷键

| 键 | 动作 |
|---|---|
| `Ctrl+Shift+C` / `Ctrl+Shift+V` | 复制 / 粘贴（选中自动复制也开着） |
| `Ctrl+=` / `Ctrl+-` | 终端字号增大 / 减小 |
| `Ctrl+B` | 折叠 / 展开左侧栏 |
| `Ctrl+R` | 重连当前 tab |
| `Ctrl+N` | 新建连接 |
| `Esc` | 关闭当前 tab / drawer / modal |

## Cloudflare Worker 反代

```javascript
export default {
  async fetch(request) {
    const TARGET_IP = "你的服务器IP";
    const TARGET_PORT = "8008";
    const url = new URL(request.url);
    url.hostname = TARGET_IP;
    url.port = TARGET_PORT;
    url.protocol = "http:";
    if (request.headers.get("Upgrade") === "websocket") {
      return fetch(url.toString(), request);
    }
    return fetch(url.toString(), {
      method: request.method,
      headers: request.headers,
      body: request.body,
      redirect: "follow",
    });
  },
};
```

## 安全说明

- 所有 SSH 凭证只在 **`POST /session`** 首次握手时通过 body 传递；其后所有 API 只拿 session token（不可猜测的 32 字节随机串），凭证不会出现在 URL、Referer、access log 里
- token idle 30 分钟后自动从后端池回收，过期时前端只关闭对应 tab，不影响其它连接
- 默认启用 SSH `keepalive@openssh.com` 心跳（30s/次），既防远端 sshd idle 踢人，也能在连接实际断开时快速感知（~1 分钟）
- 主机指纹 TOFU：首次连接记录到 `known_hosts`；后续若指纹变化硬拒绝，避免 MITM

## License

MIT
