# SocksTun

Windows 上的便携式系统托盘工具：用 **Wintun + tun2socks/gVisor** 接管整机 IPv4 默认路由流量，自动发现本地 SOCKS5 代理并转发。

> 当前构建版本：`0.2.0`，目标：Windows 10/11 x64。
> 发布目录：`C:\Users\admin\SocksTun-0.2.0`（可直接整体复制到任意 Windows 电脑）。目录内包含 `SocksTun.exe`、官方签名 `wintun.dll`、`block_leak.cmd`、`harden-browsers.cmd/.ps1` 和说明。exe 内仍内嵌一份签名 DLL；若只复制了 exe 导致同目录缺少/损坏 `wintun.dll`，启动时会弹出明确提示并可选择释放内置副本。
>
> **运行位置很重要：** 请把 exe 复制到普通本地目录（例如桌面、`C:\Users\admin\SocksTun`）或把发布 ZIP 解压到普通目录后再运行。当前 DSH 工作区会给新建文件继承 `Low Mandatory Level` 标签，从该目录直接启动时进程会以低完整性运行：Walk 窗口能创建，但 Windows UIPI 会阻止它向 Explorer 注册托盘图标（`Shell_NotifyIcon` 失败）。这不是 exe 功能问题，移到普通目录即可以正常使用托盘。

## 使用方法

1. 把 `C:\Users\admin\SocksTun-0.2.0` 整体复制到新电脑（或只复制 exe 后按提示释放内置 DLL），先启动本地 SOCKS5 代理。
2. 运行 `SocksTun.exe`，同意 UAC 提权。程序启动时按以下优先级探测代理，只驻留托盘，**默认不接管**：
   - `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer` 中解析出的本地回环端口（支持 `host:port` 及 `http=...;https=...;socks=...` 形式）；
   - `config.json` 中上次手动记住的端口；
   - 常见端口 `10808,10809,1080,7890,7891,7897,2080,2081`；
   - 每个候选都必须真正回复 SOCKS5 `05 01 00 -> 05 00` 免认证握手，HTTP 端口会被拒绝。
   - 全部失败会弹窗要求手动输入端口，验证后保存到 **exe 同目录 `config.json`**（不写死路径）。
3. 左键托盘图标或右键“查看运行状态与实时日志”打开窗口。
4. 点击托盘菜单/窗口中的“开启整机接管”。
   - 每次开启都会重新检查 SOCKS5 TCP、UDP ASSOCIATE、经 UDP 的 DNS 与 STUN。
   - 若 STUN 不通过，会弹出明确警告并要求手动确认“是”才继续；不会静默开启或回退直连。
   - 若 TCP/SOCKS5 握手本身失败、找不到上游节点、发现 IPv6 默认路由等，直接拒绝开启且不修改路由。
5. “关闭整机接管并恢复网络”或“退出并恢复网络”会删除本工具新增的所有路由并关闭 TUN。
6. **可选防泄露规则**：右键托盘菜单勾选“防泄露防火墙规则：阻断 STUN/UDP 3478、19302、5349”（橙色勾选状态保存在 `config.json` 的 `auto_block_leak`）。开启接管并建立 TUN 后：
   - 若 exe 同目录存在 `block_leak.cmd`，先调用 `block_leak.cmd apply`；失败则回退内置 Windows 防火墙规则；
   - 否则用内置规则（`netsh advfirewall firewall add rule name=SocksTun_Block_STUN_UDP dir=out action=block protocol=UDP remoteport=3478,19302,5349`）阻止出站 STUN/WebRTC UDP 端口。
   - 正常退出时会询问：**是=删除规则并恢复网络过滤；否=保留规则**。关闭接管也会清理本次应用的内置规则。命令行 `--remove-firewall-rules` 可清理内置规则，`--block-leak` / `--no-block-leak` 可设置并保存偏好。
   - 桌面原件 `C:\Users\admin\Desktop\block_leak.cmd` 未被修改；便携目录里的 `block_leak.cmd` 是同语义的适配副本：保留原规则名和端口/刷新 DNS 逻辑，新增 `apply|cleanup` 参数且不在脚本内重复暂停，供工具自动调用/清理。

只读诊断（不申请管理员、不创建 TUN、不改路由）：

```powershell
.\dist\SocksTun.exe --version
.\dist\SocksTun.exe --probe     # 输出 SOCKS5/UDP 自检 JSON
.\dist\SocksTun.exe --check     # 只读检查原始出口、代理上游、IPv6 默认路由
```

内部 UI 回归：`--ui-smoke-test` 以当前非管理员权限创建真实托盘和日志窗口，2 秒后自动退出，不执行接管也不修改路由；仅用于验证界面初始化。

其他参数：`--proxy socks5://127.0.0.1:10808` 或 `--port 10808`（显式覆盖自动探测）、`--bypass 1.2.3.4`（可重复；强制指定代理节点/额外直连公网 IP）。

## 路由与防回环设计

开启时按以下顺序执行，任一步失败都会走回滚：

1. 检查代理健康状态；UDP 未通过时要求显式确认。
2. 拒绝在检测到 IPv6 默认路由时启用（当前版本只接管 IPv4，避免 IPv6 静默绕过）。
3. 记录有效跃点最低的原始 IPv4 默认路由（接口、网关、指标）。
4. 找到监听 `127.0.0.1:10808` 的进程；枚举它当前已建立的公网 TCP 对端，识别代理上游节点 IP（本机为 Anyi 的 `anyi-core.exe`）。
5. 创建 Wintun 网卡 `SocksTun`，给 TUN 配 `198.18.0.1/15`，接口跃点设为 `1`。
6. 先给原始物理接口添加直连例外：
   - 上游节点 IPv4 `/32`（自动识别 + `--bypass`）；
   - `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`；
   - `127.0.0.0/8` 保持系统原有回环路由，不修改。
7. 最后才添加一条更优先的 TUN 默认路由 `0.0.0.0/0 via 198.18.0.1 metric 1`，使 Windows 选中它。
8. 校验当前选中默认路由确实为 TUN 后才报告成功。

**原始物理默认路由从未被删除**：只是新增一条跃点更低的 TUN 默认路由覆盖它。因此删除新增的 TUN 路由就是恢复原始默认路由，比重写/回滚原始路由更安全。所有新增路由均只写入活动路由表，不写持久化注册表路由。

## 自检结果的含义（重要）

当前机器实测（2026-12-21，Anyi 本地混合端口 `127.0.0.1:10808`，出口 `203.75.191.244`）：

- SOCKS5 免认证握手：通过。
- `UDP ASSOCIATE`：通过，返回中继 `127.0.0.1:10808`。
- 经 UDP 的 DNS 数据报：通过，收到有效响应。
- 经 UDP 的公共 STUN Binding：**多次测试均超时**。因此工具会判定“UDP 转发未完全通过”，开启时弹窗警告并要求明确确认。

也就是说，当前 Anyi 线路下，启用本工具后 WebRTC/UDP 仍会被路由到 TUN→SOCKS5（不会回退直连），但可能因上游节点不转发 STUN/任意 UDP 而**不可用，而不是可用又泄露**。若将来换到支持 UDP 的线路，自检会自动变绿，无需改代码。

## 退出、崩溃与看门狗

- 托盘“退出”、`Ctrl+C`、`SIGINT/SIGTERM`：正常退出路径会删除新增路由、停止 tun2socks。日志窗口右上角的关闭按钮只隐藏窗口到托盘，不停止接管。
- 每次开启会启动一个隐藏的看门狗子进程。它等待主进程退出；若主进程被强杀/崩溃而来不及清理，且 `routes-state.json` 仍属于该 PID，看门狗会删除 TUN 默认路由及记录在案的直连例外。
- 每次改路由前先把计划/已新增的路由原子写入 `%LOCALAPPDATA%\SocksTun\routes-state.json`。若看门狗也被一起强杀，下次启动会先读取遗留状态并清理；Windows 重启后活动路由天然清空。
- 无法防御：拔电/蓝屏等内核级中断、连同看门狗一起被强杀且不再启动程序。任何用户态工具都无法保证这种场景在死亡瞬间执行代码。

## 日志与状态

- 实时日志窗口：显示状态、持续时间、原默认出口、当前默认路由、上游直连例外的数量、最近错误和最近 800 行日志。
- 日志文件：`%LOCALAPPDATA%\SocksTun\sockstun.log`（约 4 MiB 轮转一次）。
- 状态文件：`%LOCALAPPDATA%\SocksTun\routes-state.json`。
- 图标/运行时提取的 DLL：`%LOCALAPPDATA%\SocksTun\app.ico`、`wintun.dll`（或 exe 同目录的 `wintun.dll`）。

## 必须知道的安全边界

1. **TUN 路由不能单独隐藏 WebRTC 的局域网 host candidate。** TUN 会把实际 STUN/TCP/UDP 连接强制送入代理，因此不会把真实公网 IP 作为服务端反查反射地址泄露，也不会直连；但 Chromium/Electron 在生成 SDP 时可以枚举本机物理网卡地址并把 `192.168.x.x` 作为候选字符串发出去——该枚举不经过路由表。要隐藏这类“局域网 IP 字符串”，仍需：
   - Chrome/Edge 用受管策略 `disable_non_proxied_udp`（或更彻底地不用 WebRTC）；
   - Gemini、Cursor、Antigravity 等 Electron 桌面应用逐个设置 WebRTC 启动参数/限制，或接受“不泄露公网、但 SDP 可能列内网地址”的差别。
2. **DNS**：本工具保持局域网/回环直连白名单，系统 DNS 仍可能是 LAN 网关 `192.168.0.1`（直连）。遵守系统代理的浏览器通常由代理远程解析；被 TUN 捕获且直接问本地 DNS 的程序仍会把查询发给局域网 DNS。本版本未强制重写 DNS；不要把它当作匿名 DNS 工具。
3. **IPv6**：发现全局/可路由 IPv6 默认路由时拒绝启用；请先禁用 IPv6 或等待双栈版本。本机 `route print -6` 当前没有默认路由。
4. **上游识别是动态快照**：只识别开启时正在运行的本地代理进程已建立的公网 TCP 对端。Anyi 当前只有这一条公网 TCP 上游 IP。如果代理之后切换到别的服务器 IP/新增 UDP 上游，需要重开接管或 `--bypass`；否则回环防护会失效，表现为代理不通或断网（TUN 仍会接管，不会静默直连）。
5. **不保证 AI 风控通过**：只解决本机真实 IP/WebRTC 旁路，不改变出口共享度、账号画像、节点稳定性等平台侧信号。
6. 本工具不修改浏览器的 WebRTC 策略、不修改系统代理设置，也不关闭 Lenovo 浏览器的 WebRTC。保留在 Chrome/Edge 做的受管策略建议。

### 为什么仅靠 TUN 仍会在 Chrome 看到真实 IP / 局域网 IP

0.1.1 的 TUN 已能把**未绑定源地址的默认流量**送入代理；但 Chromium 的 ICE 会为每块物理网卡单独绑定本地源地址发送 STUN。Windows 对绑定到物理地址的 UDP 套接字会按该接口选路，绕过 TUN 的默认路由。因此即使默认路由指向 SocksTun，Chrome 仍可同时拿到：

- 通过 TUN/代理得到的 VPN 出口地址；
- 通过物理网卡本地源地址直接发 STUN 得到的真实公网 IP；
- 物理网卡、VMware/Radmin 及 TUN 自身的局域网 host candidate。

所以 **Chrome/Edge 必须同时应用 `harden-browsers.cmd` 的受管策略**（`disable_non_proxied_udp` + 禁用 QUIC），然后彻底关闭并重开浏览器。策略会让 WebRTC 不经非代理 UDP、不暴露本地 IP；本项目不自动修改浏览器策略，需单独运行脚本。

`harden-browsers.cmd` 写入当前用户 `HKCU\Software\Policies`，无需管理员；`harden-browsers.ps1 -Remove` 可撤销它添加的值。Lenovo、其他浏览器和桌面应用不受该脚本影响；需要保留 WebRTC 的应用若自身不限制 host candidate，仍可能泄露局域网地址。

## 版本记录

- **0.2.0**：便携版升级。自动探测本地 SOCKS5（系统 ProxyServer → config.json → 常见端口，全部真实握手验证）；未找到时 UI 手动输入并记住到 exe 同目录 `config.json`；启动依赖检查 `wintun.dll`，缺失/损坏清晰提示并可释放内置官方签名副本；新增可选 STUN/WebRTC UDP 防火墙阻断规则，同目录 `block_leak.cmd apply/cleanup` 联动与内置 Windows 防火墙回退，正常退出提供保留/清理选择。
- **0.1.2**：实测确认 0.1.1 的 TUN 仍会被 Chromium 的物理网卡源地址绑定 UDP 绕过（真实公网 IP 与 LAN candidate 同时泄露）；修正日志/警告中“所有流量只能进入 TUN”的错误表述。新增 `harden-browsers.cmd`，为当前用户 Chrome/Edge 设置 `disable_non_proxied_udp` 并禁用 QUIC。隔离 profile 实测策略生效后 WebRTC 不再产生可用 candidate。
- **0.1.1**：修复启动报 `创建日志窗口失败: TTM_ADDTOOL failed`。根因是构建时缺少 Common Controls 6 的 application manifest，Walk 的 Tooltip 初始化失败；现已把正确的 `assets/app.manifest` 连同图标嵌入 exe 资源。另增加非管理员 UI 冒烟测试入口并修复测试兼容性。
- **0.1.0**：首个构建（已废弃，请勿使用）。

## 构建

要求 Go 1.27.1+（tun2socks 当前 main 所需），`CGO_ENABLED=0`，无需 gcc。

```powershell
.\build.cmd
```

`build.cmd` 以 `-ExecutionPolicy Bypass` 调用 `build.ps1`，避免默认执行策略拦截未签名脚本；也可以直接在已允许脚本的执行环境中运行 `.\build.ps1`。脚本会运行 `go test ./...`、`go vet ./...`，再生成带嵌入图标和 application manifest 的 `dist\SocksTun.exe`（`-trimpath -ldflags "-s -w -H=windowsgui"`）。`rsrc_windows_amd64.syso` 必须同时包含 `assets/app.manifest`（启用 Common Controls 6，否则 Walk 会在启动时报 `TTM_ADDTOOL failed`）和 `internal/assets/app.ico`；生成命令：`rsrc -arch amd64 -manifest assets/app.manifest -ico internal/assets/app.ico -o rsrc_windows_amd64.syso`。`build.ps1` 在工作区存在 `rsrc.exe` 时会每次自动重生成该文件。

## 源码结构

- `main.go`：参数、CLI 诊断、UAC、托盘启动。
- `internal/probe`：SOCKS5/UDP ASSOCIATE/DNS/STUN 检测。
- `internal/netsys`：IP Helper 适配器/路由枚举与修改、TCP 表上游识别、UAC/消息框。
- `internal/core`：wintun 资源释放、tun2socks 生命周期、路由计划、状态文件、看门狗。
- `internal/ui`：Walk 系统托盘、状态窗口、日志窗口。
- `internal/assets`：内嵌签名 `wintun.dll` 和应用图标。
