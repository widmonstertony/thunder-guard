# TonTon P2PGuard for iPhone and iPad

**0.6.2 (21) · Source preview · iOS / iPadOS 16.1+ · arm64**

[Release status and compatibility](https://widmonstertony.github.io/tonyrepo/depictions/p2pguard.html) · [Tony Repo](https://widmonstertony.github.io/tonyrepo/) · [Issues](https://github.com/widmonstertony/thunder-guard/issues)

**目前只发布源码，暂停提供 DEB 和 IPA。** 在一台已越狱的 iPhone X（iOS 16.7.16）上，旧公开版 0.6.0 (18) 安装成功，但系统拒绝保存网络过滤配置（NEFilterErrorDomain 5）。如果过滤没有开启，请勿依赖它阻止传输。

本项目使用 [NEFilterManager](https://developer.apple.com/documentation/networkextension/nefiltermanager?language=objc) 在设备上创建系统过滤配置。Apple 对这种分发方式要求设备受监管。开发调试有临时例外，越狱源能安装软件并不意味着系统允许创建配置。其他部署方式见 [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)。

## 本次改动

- iPhone 和 iPad 默认显示内置卫星底图，图片无法解码时使用本地海岸线。没有过滤权限或没有记录时也能看底图。iPad 可切换为联网的 Apple 地图。
- 开关保存后重新读取系统状态，失败时保留错误原因和代码。只有本次打开并选中应用后收到匹配当前构建的检查报告，才会标为「已检查新连接」。报告扩展版本不能单独证明文件已经被拦截。

手机、平板共用一个 App 和两个随包提供的网络扩展。iPhone 点左上角「应用」选择来源，iPad 宽窗口使用左侧列表。点名称可单独看路线，只有开关会改动该来源的 BT 规则。保留旧版 iPad 标识以兼容现有数据。不要同时安装 IPA 和 DEB。

## 使用前检查

1. 打开护栏设置，查看系统网络过滤状态。需要系统允许内容过滤、加载扩展，并支持共享容器。安装本身不会开启过滤。
2. 如果系统允许，在设置中开启过滤，选择一个 App 并打开拦截开关。重新建立连接后查看该 App 的「已检查新连接」和记录。无法读取系统权限时只提供可用的本机功能。
3. 蓝线是观察到的连接，红色虚线代表对应地区曾有拒绝。点节点或「来源」查看记录。本地网络和未知地区单列，示意起点与路线不代表实际设备位置或路由。网速统计 Wi-Fi 和蜂窝网络接口，部分系统可能不提供计数。
4. 卸载前关闭护栏自己的系统过滤。不要移除其他网络过滤配置。

## 限制与隐私

- Source only. The previous public package could install but failed to enable filtering on a jailbroken iPhone X. A successful development test does not establish that a distribution build can create a filter.
- 只检查系统交给扩展、来源可识别且已选中的新流量。检查明文 BT 文件请求和文件块，支持 TCP 和实验性 µTP。加密、私有协议、来源缺失等情况可能漏过。异常帧或数据缺失也可能导致拒绝。拒绝数按连接累计，无法据此区分所有上传和下载。
- 开启过滤后可能在设备上记录未选中应用的连接统计。按来源保留最近 48 个地区的汇总，不保存完整地址、域名或传输内容。应用列表和图标使用本机非公开接口，部分系统上不可用。状态栏功能需要已有的兼容组件，安装包不会安装其他插件。
- 构建 21 已完成通用设备目标编译、协议与旧记录回归测试，以及手机尺寸、平板尺寸、空记录三组模拟器地图渲染测试。模拟数据仅用于界面测试。
- 之前的开发测试中，iPhone X 和 iPad 均验证过独立 TCP 和 µTP 样本的双向拦截。iPhone 还验证过离线地图。**构建 21 的公开包尚未在两类真机上通过过滤验收。**

## 发布前真机检查

在 iPhone 和 iPad 分别使用同一候选分发包，记录包的 SHA-256、系统版本及监管状态。主程序和两个扩展必须同版，不含调试权限。分别检查首次安装和升级。

1. 无记录时确认底图可见。启用系统过滤后退出并重新打开，核实配置确实保存。系统拒绝时应显示原因，不能显示正在保护。
2. 选择测试 App，建立新连接。核实报告版本与本次检查时间，并检查普通 HTTPS 和未选 App 正常。
3. 关闭主界面，用独立局域网样本分别测试 TCP、µTP 上传与下载。核查接收端没有收到文件块、界面有对应新记录。不要用历史拒绝计数代替验收。
4. 使用有地区数据的连接验证地图与详情。只用局域网样本时允许没有境外节点。

## Build

Use macOS with Xcode, XcodeGen and Python 3. Run from the repository root. The historical iPad directory name covers both platforms.

```sh
bash iPad/SystemFilter/Build.sh
bash iPad/VerifyRelay.sh
bash iPad/SystemFilter/PackageLocal.sh
```

The output is `Build/P2PGuard/Local-37/iPad/GuardSystem-local.ipa`. The Release bundle uses the declared App Group and content filter capability. Development signing requires your own authorized identifiers and environment. Preserve the same App Group across all three targets.

[GPL v3](../LICENSE.md). Network counters come from [Tony Native Network Speed](https://github.com/widmonstertony/tonyrepo/tree/main/sources/native-network-speed-1.1.4). IP Geolocation by [DB-IP](https://db-ip.com/), Country Lite under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), converted to local lookup tables. Natural Earth coordinates are public domain. See the [data notice](SystemFilter/Geography/Geography-NOTICE.txt) and [NASA Blue Marble attribution](SystemFilter/Geography/BlueMarble-NOTICE.txt).
