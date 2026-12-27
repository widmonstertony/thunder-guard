# 0.7.2 — Release completed inspections promptly

- The direct-distribution app and network filter both use build 28. The limit stays at 8,192 active inspections.
- The Mac App Store app and filter use version 0.7.2, build 37. The two XPC peers validate Apple distribution signatures, the team and the exact application identity after TestFlight re-signing.
- Store observation leaves ordinary Internet connections on system statistics. Supplemental counting uses bounded byte windows only on non-delegated loopback TCP connections from apps explicitly set to allow BT files. Right-click a connection to see recent anonymized byte counts. Supplemented counts are marked as observed lower bounds.
- For short local TCP downloads the Store filter checks for missing trailing bytes using the matching local sender’s system counter. The diagnostic preserves the original callback counts and shows any correction separately.
- The Store filter sends a Boolean closed flag for every flow. The app also accepts numeric 0 and 1 from build 32 so active connections can appear alongside closed connections and BT verdicts.
- Store traffic accounting preserves each direction’s cumulative maximum and counts delayed short-flow reports once. Closed connections with only zero counts are flagged for verification.
- Store views use the source app name for delegated connections, including DNS. Traffic charts and menu rates track each flow separately, even when apps share a system process.
- Store views distinguish a disconnected feed from zero blocks. During interruptions, retained entries show their last update time. Store acceptance checks real loopback transfers against fresh verdicts in the main window.
- Connections awaiting their first bytes have a separate cache. A completed inspection releases its slot immediately. Later callbacks can reuse a positive verdict only for the same flow identifier.
- Regression tests cover 12,000 connections without initial data and 12,000 web connections with close reports omitted. The filter still rejects new protected flows if real inspections occupy every slot.
- The global BT loopback test verifies the exact endpoint that blocked each file piece while allowing metadata to pass.

# 0.7.1 — Login at startup

- Added a macOS-backed **登录时启动** switch to Settings and a Settings button in the menu-bar popover. System approval and registration errors are shown without reporting a failed change as enabled.
- The direct-distribution host is build 27 and retains the previously verified build 26 network filter. Store builds use the same Settings implementation.
- The installed notarized release passed the login-switch on/off checks and a real reboot. Four controlled BT file-direction checks passed after reboot. Mini remained enabled and LuLu remained disabled.
- A small native Thunder cloud return matched the public source byte for byte. Sintel’s magnet showed its file list. Ubuntu Desktop and Server magnets showed their file lists when their official HTTPS torrent URLs were supplied as metadata sources; the tracker-only variants still failed to resolve in the test environment.
- Filtering covers recognized plaintext BitTorrent TCP file messages. This is not a guarantee against every encrypted or proprietary peer protocol.

## 迅雷护栏 0.3.3（预览版）

- 修复域名正则与 LuLu 完整字符串匹配方式不兼容的问题，恢复迅雷账户和云盘界面所需的子域名连接。
- 为迅雷主程序补齐两个静态图片服务的 HTTP:80 规则和头像 CDN `xfile2.a.88cdn.com` 的 HTTPS:443 规则；下载服务仍只允许 DNS 和已核实的云盘 CDN:443。
- 在开发机确认云盘取回列表和完成记录恢复，三条任务继续取回。新增域名完整匹配与恶意后缀回归测试，7 项测试通过。

## 迅雷护栏 0.3.2（预览版）

- 下载服务进入严格云盘模式：公网出站规则仅允许 DNS 与从活跃云盘取回任务核实的 CDN IP:443；移除该进程对测速域名和整个 `xunlei.com` 的宽泛放行。迅雷主程序仍可使用云盘控制连接。
- “迅雷规则”页新增当前任务的迅雷自报源站、P2P 与 DCDN 字节计数，并显示严格模式核查状态。
- 开发机已对三条活跃云盘任务补齐精确 CDN 例外。严格模式下连续 25 秒，三条任务的源站字节分别增长 73,203,712、1,966,080、1,441,792，P2P 与 DCDN 字节增量均为 0；已建立连接仅到三个核实的 CDN:443。Mini 连接拦截保持关闭。

**边界：** 当前结果证明上述观测期间的连接、规则和迅雷计数；防火墙无法解析任意加密 HTTPS 的应用层内容，不能承诺对未来所有流量作数学意义上的 P2P 识别。新任务若使用新 CDN，需生成并导入更新的精确规则。

## 迅雷护栏 0.3.1（预览版）

- 新增“磁力云添加”：校验磁力链接格式，将链接复制到本机剪贴板并打开迅雷云盘网页版，供用户以云端任务提交。
- “迅雷规则”现在只读识别正在取回任务的云盘 CDN 域名，并将其纳入下一次精确 IP:443 规则生成，避免新任务换 CDN 后卡在 0%。
- 迅雷本机的 BT/P2P 拦截规则保持不变；云端是否接受链接、能否解析文件清单，取决于迅雷服务和资源状态。
- 已在开发机确认磁力链接云添加任务显示“已存到云盘”。同一任务本机取回原先停在 0%；只为从任务数据库核实的 `vod0418-z01-vip-lixian.xunlei.com` 两个地址添加 443 例外后，进度到 4.00%、速度约 3.3 MB/s。取回时 DownloadService 仅有到该 CDN 的已建立 TCP:443 连接，未见 UDP 远端连接；LuLu 对迅雷组件的默认拦截仍在。6 项自动测试通过。

**限制：** 当前版本需要在已登录的云盘网页中粘贴并确认链接；新 CDN 规则仍需在 LuLu 导入或手动添加。连接检查只能证明观察期间的目标和规则状态，不能证明所有时间绝无加密 P2P。未经 Developer ID 签名的安装包仍可能需要在 macOS“隐私与安全性”中手动允许。LuLu 的原版签名与公证票据没有修改。

## 迅雷护栏 0.3.0（预览版）

- 在护栏中新增“网络总览”：所有可见进程的实时上传/下载速度曲线、搜索、外网筛选、目标地址与端口、连接状态及收发字节。
- 仪表盘每 3 秒从 macOS 自带 `nettop` 采样，采样最多等待 5 秒；不会上传或保存连接记录。图表保留窗口打开期间约 3 分钟的速率历史。
- 原有迅雷专用 LuLu 规则与入站防火墙控制保留；新增 2 项采样解析测试，5 项测试通过。
- 原创蓝色护盾图标已在开发机 Finder 的“应用程序”中确认显示。
- 一个安装包内含迅雷护栏和原版已签名 LuLu 4.5.3；如 `/Applications/LuLu.app` 已存在，安装脚本不会覆盖它。Netiquette 2.3.0 随 LuLu 提供。仓库包含对应源码和 GPL-3.0 许可。

**限制：** 安装包未获 Developer ID Installer 签名，护栏为本机临时签名。macOS 可能要求在“隐私与安全性”中手动允许；首次使用 LuLu 还需批准其系统扩展。LuLu 原版签名和公证票据未修改。运行时仍需 LuLu 组件；仪表盘只能显示系统可见的连接，不能单凭地址/端口识别所有 P2P，也不显示被 LuLu 拦住且未建立的连接。

开发机上已观察到实时进程列表和连接明细，原有迅雷规则状态仍正常；发布包尚未在全新 Mac 上完成安装测试。
