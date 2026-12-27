# TonTon P2PGuard for iPhone and iPad

**0.6.0 (18) · Community preview · iOS / iPadOS 16.1+ · arm64**

[Download and compatibility](https://widmonstertony.github.io/tonyrepo/depictions/p2pguard.html) · [Tony Repo](https://widmonstertony.github.io/tonyrepo/) · [Issues](https://github.com/widmonstertony/thunder-guard/issues)

手机、平板共用一个 App 和两个随包提供的网络扩展。iPhone 点左上角「应用」选择来源，iPad 宽窗口使用左侧列表。点名称可单独看路线，只有开关会改动该来源的 BT 规则。保留旧版 iPad 标识以兼容现有数据。不要同时安装 IPA 和 DEB。

## 使用前检查

1. 打开护栏设置，查看系统网络过滤状态。需要系统允许内容过滤、加载扩展，并支持共享容器。安装本身不会开启过滤。
2. 如果系统允许，在设置中开启过滤，选择一个 App 并打开拦截开关。重新建立连接后查看该 App 的「已检查新连接」和记录。无法读取系统权限时只提供可用的本机功能。
3. 蓝线是观察到的连接，红色虚线代表对应地区曾有拒绝。点节点或「来源」查看记录。本地网络和未知地区单列，示意起点与路线不代表实际设备位置或路由。Apple 地图需要联网。网速统计 Wi-Fi 和蜂窝网络接口，部分系统可能不提供计数。
4. 卸载前关闭护栏自己的系统过滤。不要移除其他网络过滤配置。

## 限制与隐私

- This is a community preview for compatible environments. The public build is ad-hoc signed with no Apple distribution profile, private signing material or debug entitlement. Ordinary consumer iOS installation and filtering are not supported by this package. See [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment). Rootless package installation does not establish Network Extension eligibility.
- 只检查系统交给扩展、来源可识别且已选中的新流量。检查明文 BT 文件请求和文件块，支持 TCP 和实验性 µTP。加密、私有协议、来源缺失等情况可能漏过。异常帧或数据缺失也可能导致拒绝。拒绝数按连接累计，无法据此区分所有上传和下载。
- 开启过滤后可能在设备上记录未选中应用的连接统计。按来源保留最近 48 个地区的汇总，不保存完整地址、域名或传输内容。应用列表和图标使用本机非公开接口，部分系统上不可用。状态栏功能需要已有的兼容组件，安装包不会安装其他插件。
- 构建 18 验证了 iPhone Duo 模拟器界面、设备目标编译和本机回归测试。此前 iPadOS 16.1 开发构建 17 使用局域网独立样本验证了关闭主界面后的 TCP 和 µTP 上传下载拒绝。公开构建 18 的真机安装、过滤和其他机型兼容性尚未验证。

## Build

Use macOS with Xcode, XcodeGen and Python 3. Run from the repository root. The historical iPad directory name covers both platforms.

```sh
bash iPad/SystemFilter/Build.sh
bash iPad/VerifyRelay.sh
bash iPad/SystemFilter/PackageLocal.sh
```

The output is `Build/P2PGuard/Local-37/iPad/GuardSystem-local.ipa`. The Release bundle uses the declared App Group and content filter capability. Development signing requires your own authorized identifiers and environment. Preserve the same App Group across all three targets.

[GPL v3](../LICENSE.md). Network counters come from [Tony Native Network Speed](https://github.com/widmonstertony/tonyrepo/tree/main/sources/native-network-speed-1.1.4). IP Geolocation by [DB-IP](https://db-ip.com/), Country Lite under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), converted to local lookup tables. Natural Earth coordinates are public domain. See the [data notice](SystemFilter/Geography/Geography-NOTICE.txt).
