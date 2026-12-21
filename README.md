# SocksTun

Windows 上的便携式系统托盘工具：用 **Wintun + tun2socks/gVisor** 接管整机 IPv4 默认路由流量，自动发现本地 SOCKS5 代理并转发。

> 当前版本：`0.2.0`，目标：Windows 10/11 x64。
> 发布包内包含 `SocksTun.exe`、官方签名 `wintun.dll`、可选的手工脚本 `block_leak.cmd`、`harden-browsers.cmd/.ps1`、`SHA256SUMS.txt`、许可文件及本文档。`SocksTun.exe` 内仍内嵌一份签名 `wintun.dll`；若仅复制了 exe 导致同目录缺少或损坏 `wintun.dll`，启动时会弹窗提示并可选择释放内置副本。
>
> **安全与运行位置说明：**
> - 请将发布包解压到**仅当前用户可写**的普通本地目录（例如个人目录或桌面新建文件夹）后再运行。避免公共共享、下载或系统临时目录，以降低程序文件被替换的风险；也避免受限（`Low Mandatory Level`）工作区，因为低完整性进程下 Windows UIPI 会阻止托盘图标注册（`Shell_NotifyIcon` 失败）。程序不会自动执行同目录脚本。
> - `SocksTun.exe` **未进行商业代码签名**，首次运行可能触发 SmartScreen 提示；运行前可用 `SHA256SUMS.txt` 校验发布包内除清单自身外的全部文件（含 exe、DLL、脚本、文档与许可）。

## 使用方法

1. 将整个发布目录复制到目标 Windows 电脑（或只复制 exe 后按提示释放内置 DLL），先启动本地 SOCKS5 代理。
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
6. **可选防泄露规则**：右键托盘菜单勾选“防泄露防火墙规则：阻断 STUN/UDP 3478、19302、5349”（状态保存在 `config.json` 的 `auto_block_leak`）。开启接管并建立 TUN 后：
   - 程序**不会执行**同目录或当前目录下的 `block_leak.cmd` 或任何外部脚本。自动防泄露只通过绝对路径 `%SystemRoot%\System32\netsh.exe` 管理内置出站阻断规则 `SocksTun_Block_STUN_UDP`（`profile=any`，UDP `3478,19302,5349`），添加后查询校验，删除后再次查询确认；
   - 该规则为**全局出站阻断**，开启期间（或退出时选择保留后）可能影响正常的 VoIP/音视频通话，且不阻断非标 STUN 端口、TCP TURN、IPv6 或 QUIC（UDP 443）；
   - 正常退出时会询问：**是=删除规则并恢复网络过滤；否=保留规则**。关闭接管也会清理本次应用的规则。命令行 `--remove-firewall-rules` 可清理内置规则，`--block-leak` / `--no-block-leak` 可设置并保存偏好。
   - 随包附带的 `block_leak.cmd` 是**可选手工工具**，不由程序调用。它以系统工具绝对路径和自提权方式运行，参数经环境变量传给 PowerShell（不再拼接进单引号字符串）；`apply` 会验证规则并在验证失败时回滚，`cleanup`/`remove` 会验证规则已删除并刷新本地 DNS 缓存，任何校验或刷新失败都会返回非零。设置 `SOCKSTUN_NONINTERACTIVE=1` 可禁止其末尾 `pause`。

只读诊断（不申请管理员、不创建 TUN、不改路由）：

```powershell
.\SocksTun.exe --version
.\SocksTun.exe --probe     # 输出 SOCKS5/UDP 自检 JSON
.\SocksTun.exe --check     # 只读检查原始出口、代理上游、IPv6 默认路由
```

内部 UI 回归：`--ui-smoke-test` 以当前非管理员权限创建真实托盘和日志窗口，2 秒后自动退出，不执行接管也不修改路由；仅用于验证界面初始化。

其他参数：`--proxy socks5://127.0.0.1:10808` 或 `--port 10808`（显式覆盖自动探测）、`--bypass 1.2.3.4`（可重复；强制指定代理节点/额外直连公网 IP）。

## 校验发布包

在发布目录中运行 PowerShell 可校验清单列出的全部文件（清单覆盖除 `SHA256SUMS.txt` 自身以外的所有发布文件）：

```powershell
Get-Content .\SHA256SUMS.txt | ForEach-Object {
    $hash, $file = $_ -split '\s+', 2
    $got = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower()
    "{0} : {1}" -f $file, $(if ($got -eq $hash) { 'OK' } else { 'MISMATCH' })
}
```

## 路由与防回环设计

开启时按以下顺序执行，任一步失败都会走回滚：

1. 检查代理健康状态；UDP 未通过时要求显式确认。
2. 拒绝在检测到 IPv6 默认路由时启用（当前版本只接管 IPv4，避免 IPv6 静默绕过）。
3. 记录有效跃点最低的原始 IPv4 默认路由（接口、网关、指标）。
4. 找到监听本地 SOCKS5 端口的进程；枚举它当前已建立的公网 TCP 对端，识别代理上游节点 IP。
5. 创建 Wintun 网卡 `SocksTun`，给 TUN 配 `198.18.0.1/15`，接口跃点设为 `1`。
6. 先给原始物理接口添加直连例外：
   - 上游节点 IPv4 `/32`（自动识别 + `--bypass`）；
   - `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`；
   - `127.0.0.0/8` 保持系统原有回环路由，不修改。
7. 最后才添加一条更优先的 TUN 默认路由 `0.0.0.0/0 via 198.18.0.1 metric 1`，使 Windows 选中它。
8. 校验当前选中默认路由确实为 TUN 后才报告成功。

**原始物理默认路由从未被删除**：只是新增一条跃点更低的 TUN 默认路由覆盖它。因此删除新增的 TUN 路由就是恢复原始默认路由。所有新增路由均只写入活动路由表，不写持久化注册表路由。

## 自检结果的含义

若某个本地代理线路出现以下现象：

- SOCKS5 免认证握手：通过；
- `UDP ASSOCIATE`：通过；
- 经 UDP 的 DNS 数据报：通过；
- 经 UDP 的公共 STUN Binding：超时。

则工具会判定“UDP 转发未完全通过”，开启时弹窗警告并要求明确确认。此时启用本工具后，经 TUN 的 WebRTC/UDP 流量会被送入 TUN→SOCKS5（不会回退直连），但可能因上游节点不转发 STUN/任意 UDP 而**不可用**。换到完整支持 UDP 的线路后，自检会自动通过。

## 退出、崩溃与看门狗

- 托盘“退出”、`Ctrl+C`、`SIGINT/SIGTERM`：正常退出路径会删除新增路由、停止 tun2socks。日志窗口右上角的关闭按钮只隐藏窗口到托盘，不停止接管。
- 每次开启会启动一个隐藏的看门狗子进程。它等待主进程退出；若主进程被强杀/崩溃而来不及清理，且 `routes-state.json` 仍属于该父进程（核对 PID 与进程创建时间），看门狗会删除 TUN 默认路由及记录在案的直连例外。
- 每次改路由前先把计划/已新增的路由原子写入 `%LOCALAPPDATA%\SocksTun\routes-state.json`，并记录当前进程创建时间，避免 PID 被复用时把活动实例误判为遗留物。若看门狗也被一起强杀，下次启动或管理员运行 `--cleanup-stale` 时会先核对状态归属，再清理遗留路由、释放遗留的 `SocksTun` Wintun 网卡并删除状态文件；Windows 重启后活动路由天然清空。
- 无法防御：拔电/蓝屏等内核级中断、连同看门狗一起被强杀且不再启动程序。

## 日志与状态

- 实时日志窗口：显示状态、持续时间、原默认出口、当前默认路由、上游直连例外的数量、最近错误和最近 800 行日志。
- 日志文件：`%LOCALAPPDATA%\SocksTun\sockstun.log`（约 4 MiB 轮转一次）。
- 状态文件：`%LOCALAPPDATA%\SocksTun\routes-state.json`。
- 浏览器策略备份：`%LOCALAPPDATA%\SocksTun\browser-policy-backup.json`（运行 `harden-browsers.cmd` 时创建，`-Remove` 恢复后删除）。
- 图标/运行时提取的 DLL：`%LOCALAPPDATA%\SocksTun\app.ico`、`wintun.dll`（或 exe 同目录的 `wintun.dll`）。

## 必须知道的安全边界

1. **TUN 路由不能单独隐藏 WebRTC 的局域网 host candidate。** Chromium/Electron 在生成 SDP 时可枚举本机网卡地址并发送局域网地址候选，同时部分 Chromium ICE 实现会绑定物理网卡源地址发 STUN，绕过 TUN 默认路由。
   - **Chrome/Edge** 建议运行 `harden-browsers.cmd` 写入当前用户受管策略（`disable_non_proxied_udp` + `QuicAllowed=0`），然后彻底关闭并重开浏览器。
   - `harden-browsers.cmd` 无需管理员权限，会在 `%LOCALAPPDATA%\SocksTun\browser-policy-backup.json` 备份原始策略值及注册表值类型；`harden-browsers.ps1 -Remove` 会还原备份值并在策略键为空时删除空键。备份损坏或缺少条目时会报错并拒绝改动；没有备份时会给出警告，仅移除本工具已知的策略值。
   - **已知副作用**：启用 `HKCU\Software\Policies` 后 Chrome/Edge 会显示 **“由贵组织管理”**；`QuicAllowed=0` 会全局禁用 HTTP/3（QUIC）。其他浏览器和 Electron 桌面应用不受该脚本影响。
2. **DNS**：本工具保持局域网/回环直连白名单，系统 DNS 仍可能是局域网网关（直连）。本版本未强制重写 DNS，不要把它当作匿名 DNS 工具。
3. **IPv6**：发现全局/可路由 IPv6 默认路由时拒绝启用；请先禁用 IPv6 或等待双栈版本。
4. **上游识别是动态快照**：只识别开启时正在运行的本地代理进程已建立的公网 TCP 对端。若代理之后切换到新服务器 IP 或新增 UDP 上游，需要重开接管或通过 `--bypass` 指定。
5. **不保证风控通过**：仅解决本机 IP/WebRTC 旁路，不改变出口共享度、账号画像等平台侧信号。

## 版本记录

- **0.2.0**：便携版升级及安全审查修复：
  - 自动探测本地 SOCKS5（系统 ProxyServer → config.json → 常见端口，全部真实握手验证）；未找到时 UI 手动输入并记住到 exe 同目录 `config.json`；
  - 启动依赖检查 `wintun.dll`，缺失/损坏清晰提示并可释放内置官方签名副本；
  - 新增可选 STUN/WebRTC UDP 防火墙阻断规则（内置 Windows 防火墙自动管理，`block_leak.cmd` 为可选手工工具），正常退出提供保留/清理选择；
  - 安全审查续修：自动防泄露路径只调用系统 `netsh.exe`，彻底移除对同目录可写脚本的提权执行面；`block_leak.cmd` 修复 `cleanup` 块内 `%errorlevel%` 二次展开导致“删除成功仍报失败、删除失败被忽略”的控制流缺陷，系统工具改为绝对路径，`apply` 校验失败回滚、`cleanup` 校验删除并刷新 DNS、失败非零退出，脚本统一 CRLF；`harden-browsers.ps1` 备份/还原保留注册表值类型并校验回读，损坏或不完整备份拒绝改动，不再吞掉还原错误，空键清理保持；`routes-state.json` 记录进程创建时间，避免 PID 复用使遗留路由清理被错误跳过，`--cleanup-stale` 会一并移除遗留 Wintun 网卡，看门狗也核对父进程创建时间；PE 版本资源由 `tools/genrsrc.go` 补齐（程序仍无商业代码签名）；构建后用 `package.ps1` 生成覆盖全部发布文件的 `SHA256SUMS.txt`；`THIRD_PARTY_LICENSES.txt` 重新生成，覆盖 `go.mod` 中 27 个模块的 36 个 LICENSE/COPYING、PATENTS、AUTHORS 等文件；清理源码测试中的公网 IP。
- **0.1.2**：实测确认 Chromium 源地址绑定 UDP 会绕过 TUN 默认路由；新增 `harden-browsers.cmd`。
- **0.1.1**：修复缺少 Common Controls 6 manifest 导致的 `TTM_ADDTOOL failed`。
- **0.1.0**：首个构建（已废弃，请勿使用）。

## 构建

要求 Go 1.27.5+，`CGO_ENABLED=0`，无需 gcc。

```powershell
.\build.cmd
.\package.ps1 -SkipBuild   # 在上级目录生成 win64 与源码 ZIP 并校验
```

`build.ps1` 会先运行 `go run tools/genrsrc.go` 生成包含图标、`assets/app.manifest`（Common Controls 6 + DPI）和 `VS_VERSION_INFO` 版本元数据的 `rsrc_windows_amd64.syso`，再执行 `go test ./...`、`go vet ./...` 并编译 `dist\SocksTun.exe`（`-trimpath -ldflags "-s -w -H=windowsgui"`）。`package.ps1` 会把 exe、官方 `wintun.dll`、脚本、文档与许可放入发布包，生成并校验哈希清单，输出 `SocksTun-0.2.0-win64.zip` 和 `SocksTun-0.2.0-source.zip`。更新 Go 依赖后可用 `powershell -ExecutionPolicy Bypass -File tools\genlicenses.ps1` 重新生成第三方许可汇编。
