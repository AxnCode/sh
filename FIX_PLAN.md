# WebSSH 修复计划

> 按严重程度顺序执行。每一项完成后再进入下一项，避免修复相互干扰。
> 所有 Go 改动完成后用 `go run -race .` 回归一遍（专盯竞态）。

---

## 🔴 高危（P0，优先修）

### P0-1 `UploadProgressWs` 忙等循环 → CPU 烧满 + goroutine 泄漏
- **位置**: [controller/file.go:155-190](controller/file.go#L155-L190)
- **根因**:
  - `for { if !ready && core.WcList == nil { continue } ... }` 无 `sleep`，空载 100% CPU。
  - 若 id 永远不出现在 `WcList`，`ready` 不会置 true，循环永不退出。
  - 客户端断开没有检测（`wsConn.WriteMessage` 错误被丢）。
- **修复方案**:
  1. 改为事件驱动：`Upload` 在每次 `WriteCounter.Write` 后通过 channel 通知 `UploadProgressWs`，去掉轮询；或至少把轮询间隔统一为 `time.After(300 * time.Millisecond)`。
  2. 给循环加总超时（例如 5 分钟无匹配 id 即退出）。
  3. 每次 `WriteMessage` 检查 error，非 nil 立即 `return`，并在函数入口 `defer wsConn.Close()`。
  4. 监听 `c.Request.Context().Done()`，客户端断开立即退出。
- **验证**: 连续触发 10 次 `/file/progress?id=notexist`，观察进程 CPU 回到 <1%，goroutine 数量稳定。

---

### P0-2 `InitTerminal` 失败路径：nil panic + 会话泄漏
- **位置**:
  - [controller/terminal.go:56-57](controller/terminal.go#L56-L57)
  - [core/sshclient.go:122-146](core/sshclient.go#L122-L146)
- **根因**:
  - `InitTerminal` 在 `NewSession / RequestPty / Shell` 任一步失败都 `return nil`，但 `TermWs` 不检查返回值直接 `Connect`。
  - `StdinPipe()` 的 error 被 `_` 吞掉。
  - `RequestPty` 成功、`Shell()` 失败的分支不关闭已创建的 session → 远端 sshd 残留。
- **修复方案**:
  1. `InitTerminal` 改为 `(*SSHClient, error)`。所有失败分支前 `sshSession.Close()`。
  2. `TermWs` 拿到 error 后 `wsConn.WriteMessage` 发红色错误并 `return`，不再调用 `Connect`。
  3. `StdinPipe()` 的 error 改为 `return nil, err` 而不是 `_`。
- **验证**: 在测试环境下临时把 `Shell()` 强制返回 error，确认客户端收到友好错误、服务端无泄漏 goroutine、远端 `ps` 无残留 sshd 子进程。

---

### P0-3 `core.WcList` 全局共享数据竞争
- **位置**:
  - [core/models.go:12-23](core/models.go#L12-L23)
  - [core/sftpclient.go:35-57](core/sftpclient.go#L35-L57)
  - [controller/file.go:165-187](controller/file.go#L165-L187)
- **根因**:
  - `append` / 切片删除 / `range` 读 / `wc.Total += n` 全部无锁并发。
  - `if len(WcList) < 2 { WcList = nil }` 会把别的正在上传的计数器一起清空。
- **修复方案**:
  1. 新增 `var wcMu sync.Mutex` 保护 `WcList` 的所有读写点，或者换成 `sync.Map[id]*WriteCounter`（更自然）。
  2. `WriteCounter.Total` 改为 `atomic.Int64`，`Write` 里 `wc.Total.Add(int64(n))`，读端 `wc.Total.Load()`。
  3. 删除 `len < 2 → nil` 的奇怪分支，统一按 id 精确删除。
- **验证**: `go run -race .`，并发上传 3+ 个文件无 `DATA RACE` 报警。

---

### P0-4 SFTP/sysinfo 每次请求重建完整 SSH 连接 → 性能瓶颈
- **位置**:
  - [controller/file.go:86,133,203](controller/file.go#L86)
  - [controller/sysinfo.go:23](controller/sysinfo.go#L23)
- **根因**: 浏览目录/下载/系统监控每点一次都走一次完整 TCP+SSH 握手 + 鉴权。`MaxStartups`/`fail2ban` 易被触发。
- **修复方案**:
  1. 在终端建立 WS 后把 `*ssh.Client` 按 session token 缓存（`map[token]*SSHClient` + mutex，或 `sync.Map`）。
  2. 前端所有 `/file/*`、`/sysinfo` 传 token 代替 `sshInfo`。
  3. 终端 WS 关闭时清理对应缓存条目，加空闲超时 GC（如 30 分钟未使用回收）。
  4. 过渡期可以保留 `sshInfo` 兼容路径，但标注 deprecated。
- **验证**: 浏览一个 500 个文件的目录，观察远端 `/var/log/auth.log` 登录次数由 N 次降到 1 次。

---

## 🟠 中危（P1）

### P1-5 `HostKeyCallback` 无条件信任
- **位置**: [core/sshclient.go:80-82](core/sshclient.go#L80-L82)
- **修复方案**:
  1. 首次连接记录指纹并存入 `known_hosts`（容器里挂一个 volume）。
  2. 后续连接用 `knownhosts.New(...)` 校验；指纹变化时前端弹出确认框。
  3. 提供一个 `-insecure-host-key` 开关保留旧行为（默认关闭）。
- **验证**: 修改测试服务器 host key，确认客户端被拒；恢复后可连接。

### P1-6 `resize` 消息越界 panic
- **位置**: [core/sshclient.go:160-170](core/sshclient.go#L160-L170)
- **修复方案**:
  1. `strings.Contains` → `strings.HasPrefix(s, "resize:")`。
  2. `strings.Split` 后校验 `len(parts) == 3`。
  3. `Atoi` 的 error 要处理，非法值跳过。

### P1-7 下载响应 `Content-Disposition` 未发出 + 文件名未编码
- **位置**: [controller/file.go:147-150](controller/file.go#L147-L150)
- **修复方案**:
  1. 删除显式的 `c.Writer.WriteHeader(http.StatusOK)`，让 `c.Header` 在 first write 前写入。
  2. 用 `mime.FormatMediaType` 或 RFC 5987 `filename*=UTF-8''...` 编码文件名。

### P1-8 `Mkdirs` 的 `os.IsNotExist` 误判 → 静默不建目录
- **位置**: [core/sftpclient.go:24-29](core/sftpclient.go#L24-L29)
- **修复方案**:
  - 直接调 `Sftp.MkdirAll(path)`（幂等），然后 `Stat` 校验。或用 `errors.Is(err, fs.ErrNotExist)` 配合 `pkg/sftp` 的错误类型。

### P1-9 SSH dial 超时覆盖不全（SOCKS5 分支）
- **位置**: [core/sshclient.go:89-112](core/sshclient.go#L89-L112)
- **修复方案**:
  1. 用 `proxy.ContextDialer`，配合 `ctx, cancel := context.WithTimeout(parent, 5*time.Second)`。
  2. 类型断言走 `DialContext`；老版本回退 `net.DialTimeout`。

### P1-10 WebSocket 无读/写 deadline
- **位置**: [core/sshclient.go:148-200](core/sshclient.go#L148-L200)
- **修复方案**:
  1. `ws.SetReadDeadline(time.Now().Add(60s))`，每收到一条消息（含 ping）续期。
  2. `wsOutput.Write` 前 `ws.SetWriteDeadline(time.Now().Add(10s))`。
  3. 前端 `ping` 间隔 30s 即可满足上面的 60s 读超时。

### P1-11 凭证经 GET query 明文传递
- **位置**:
  - [controller/common.go:34](controller/common.go#L34)
  - [controller/sysinfo.go:17](controller/sysinfo.go#L17)
  - [controller/file.go:127,196](controller/file.go#L127)
- **修复方案**:
  - 随 P0-4 的 token 化方案一起落地。凭证只在 WS 首帧 + `/check` 的 POST body 出现，其它接口只传 token。

### P1-12 多文件上传 `id` 冲突（同毫秒）
- **位置**: [public/static/js/app.js:579-587](public/static/js/app.js#L579-L587)
- **修复方案**: `fd.append('id', Date.now() + '_' + i + '_' + Math.random().toString(36).slice(2))`。

### P1-13 `showToast` 用 `innerHTML` 拼接用户串（潜在 XSS）
- **位置**: [public/static/js/app.js:42-46](public/static/js/app.js#L42-L46)
- **修复方案**: 图标部分照旧，文字用 `document.createElement('span')` + `textContent`；或对 `msg` 统一过 `esc()`。

### P1-14 `reconnectTab` 不移除旧 resize listener
- **位置**: [public/static/js/app.js:239-278,333-341](public/static/js/app.js#L239-L278)
- **修复方案**: `connectSession` 在挂新 handler 前先 `if (session._resizeHandler) removeEventListener('resize', session._resizeHandler)`。

---

## 🟡 低危（P2）

### P2-15 `main.go` 环境变量解析 + `server.Run` 错误静默
- **位置**: [main.go:44-52, 126](main.go#L44-L52)
- **修复方案**: 解析失败 `log.Printf` 警告；`server.Run` 返回 error 用 `log.Fatal`。

### P2-16 IPv6 hostname 判断依赖短路
- **位置**: [core/sshclient.go:28](core/sshclient.go#L28)
- **修复方案**: 直接 `net.JoinHostPort(client.Hostname, strconv.Itoa(client.Port))`，删掉手写的括号逻辑。

### P2-17 `calcCPUUsage` ParseFloat error 全丢
- **位置**: [controller/sysinfo.go:184-206](controller/sysinfo.go#L184-L206)
- **修复方案**: 解析失败时返回 `"0"` 并 `log.Printf` 一次（避免日志刷屏可以做 rate limit）。

### P2-18 xterm.js 走第三方 CDN 无 SRI（供应链）
- **位置**: [public/index.html:10,401-403](public/index.html#L10)
- **修复方案**:
  1. `npm i` 下载本地版本 embed 进二进制（首选）。
  2. 兜底方案：加 `integrity="sha384-..."` + `crossorigin="anonymous"`。

### P2-19 SSH 会话不感知 HTTP 请求取消
- **位置**: 所有 controller
- **修复方案**: 把 `c.Request.Context()` 下沉给长任务；WS 循环里用 `select { case <-ctx.Done(): ... }` 和读写 goroutine 联动。

### P2-20 连接书签明文保存密码
- **位置**: [public/static/js/app.js:425-434](public/static/js/app.js#L425-L434)
- **修复方案**: 保存时弹出"是否保存密码"复选框（默认不勾）；显示书签列表时不回填密码字段，由用户重新输入。

### P2-21 预设脚本（reboot/shutdown/iptables -F 等）点一下就发
- **位置**: [public/static/js/app.js:449-486, 516-521](public/static/js/app.js#L449-L486)
- **修复方案**: 对命中黑名单关键字（`reboot|shutdown|rm -rf|iptables -F|mkfs` 等）的预设脚本加 `confirm()` 二次确认。

---

## 执行顺序与里程碑

1. **里程碑 A（服务稳定性）**: P0-1, P0-2, P0-3 → 消除崩溃和泄漏。
2. **里程碑 B（性能/架构）**: P0-4 + P1-11 同一批重构（token 化），一次改完更干净。
3. **里程碑 C（安全/鲁棒）**: P1-5, P1-6, P1-9, P1-10。
4. **里程碑 D（前端细节）**: P1-7, P1-8, P1-12, P1-13, P1-14。
5. **里程碑 E（打磨）**: P2-* 全部。

每个里程碑结束后建议：
- `go build ./...` + `go vet ./...` + `go run -race .`
- 手工验收：登录 → 多开 tab → 上传大文件 → 断网重连 → 关闭页面看 goroutine 曲线。
