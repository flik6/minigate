# MiniGate - OpenWrt 轻量网关管理

一个类似 Lucky 的轻量级 OpenWrt 网关管理应用，通过统一的 **7-Tab 现代 LuCI 工作台**集中管理：服务商与事件通知、多厂商动态 DNS、SSL 证书资产、Nginx 反向代理、登录防护与结构化日志。

当前版本：**v2027.1.1**。界面名称为 **MiniGate**，仓库地址为 [`flik6/minigate`](https://github.com/flik6/minigate)，OpenWrt 内部包名为 **`minigate`**。

> OpenWrt 用户请从 [Releases](https://github.com/flik6/minigate/releases/latest) 下载 `minigate_2027.1.1_all.ipk`。不要把 GitHub 自动生成的 `Source code (zip)` / `Source code (tar.gz)` 当安装包上传到 LuCI。

## 项目定位

MiniGate 面向需要自托管轻量网关能力的 OpenWrt / ImmortalWrt 用户，目标是在 LuCI 中一站式完成多厂商域名解析、独立证书签发与托管、反向代理发布、访问控制和登录防护配置，减少在路由器上手动维护多组脚本、Nginx 配置和防火墙规则的成本。

项目重点关注以下场景：

- 家庭或小型办公网络中的自托管服务入口管理
- 多 DNS 服务商（Cloudflare / 阿里云 / 腾讯云 DNSPod / DuckDNS / 自定义 Webhook）与双栈 DDNS
- 多 CA（Let's Encrypt / ZeroSSL）自动 DNS-01 通配符签发与手动证书统一托管
- 基于 Nginx 的 HTTP / HTTPS / gRPC 反向代理、站点级地区访问控制、Basic Auth 与局域网双栈直连
- 直接 IP 访问、未知 Host、SSH / LuCI 暴力登录尝试等常见暴露面防护与 Webhook 事件告警
- OpenWrt / ImmortalWrt `opkg`、`apk`、源码安装与 SDK 编译兼容

## 维护状态

- 仓库地址：[flik6/minigate](https://github.com/flik6/minigate)
- 维护者：[@flik6](https://github.com/flik6)
- 当前维护分支：`main`
- 发布方式：GitHub Releases 提供源码包和 OpenWrt/ImmortalWrt 兼容安装包
- 版本规则：按北京时间（Asia/Shanghai）发布日期使用 `年.月.日`；同日首版无后缀，后续版本依次追加 `-1`、`-2`，例如 `2026.9.14`、`2026.9.14-1`。标签加 `v` 前缀。
- 安全策略：见 [SECURITY.md](SECURITY.md)
- 贡献说明：见 [CONTRIBUTING.md](CONTRIBUTING.md)
- 许可证：MIT License

---

## 7-Tab 界面与功能特性

登录 LuCI 进入 **服务 → MiniGate**，界面由 7 个模块化标签页组成（统一深浅色主题、桌面/移动端自适应）：

| 标签页 | 定位与核心能力 |
| --- | --- |
| **总览** | 即时总开关（公网防自锁提示）、5 步新手引导、4 宫格健康状态、聚合告警、访客追踪与一键封禁、右上角「系统维护」4-Tab 抽屉 |
| **服务商** | 多 DNS 服务商凭据集中管理 + 独立事件通知 Webhook 通道 |
| **动态 DNS** | 1 服务商 → N 记录分组视图、5 类记录、IPv4/IPv6 来源解耦、LAN IPv6 前缀+后缀、即时探测、24h 变更历史 |
| **SSL 证书** | 独立证书资产管理、通配符默认含根域向导、自动复用服务商 DNS-01、手动上传公私钥校验、多 CA 凭证隔离、反代双向绑定 |
| **反向代理** | 统一单表与按主域分组双视图、4-Tab 弹窗编辑、不强依赖 DDNS、HTTPS/gRPC 上游、真实 SAN 绑定、场景预设、站点级风控与 `nginx -t` 预检 |
| **登录防护** | 防白名单/本机自锁、日志截断自动恢复、SSH/LuCI 分服务策略、递进封禁、搜索分页与批量解封、当前 IP 一键加白 |
| **日志** | 结构化日志工作台、模块 Pill 与报错红点、级别/关键字高亮检索、错误跳转、URL 深链、一键脱敏诊断导出 |

### 1. 总览与系统维护

- **即时总开关与公网防自锁**：顶栏一键启用/停用 MiniGate；当检测到当前正通过公网反向代理访问 LuCI 时，关闭总开关前会弹出红色高危确认提示，避免误操作断开自身管理入口。
- **5 步新手引导**：按「服务商 → 动态 DNS → SSL 证书 → 反向代理 → 登录防护」实时呈现配置进度并直达对应标签页，全部完成或手动隐藏后自动折叠。
- **4 宫格健康状态与聚合告警**：等高卡片集中展示动态 DNS、SSL 证书、反向代理、登录防护运行状态与关键指标，支持首页快捷触发 DDNS 全部同步及外链复制；顶部聚合告警条汇总各模块异常并支持一键跳转定位。
- **访客追踪与一键封禁**：展示近期访问的来源 IP、归属地、域名、HTTP 状态与转发/拦截结果；支持结果胶囊与域名筛选、行内**一键封禁**及跳转 Nginx 日志过滤。归属地优先查随包的离线省级地址库，境外地址再回退 HTTPS 查询（`ip9.com.cn` → `pconline`）并本地缓存。
- **右上角「系统维护」4-Tab 抽屉**：
  - **环境诊断**：按需检测核心依赖、`nginx-mod-stream`、`crond`、WAN IPv4/IPv6、NAT 状态、NTP 时间与端口占用，按绿/黄/红分级并给出修复建议。
  - **备份与恢复**：支持导出纯配置 JSON（可选是否包含脱敏/明文密钥）或 `.tar.gz` 完整迁移包；导入 JSON 前先执行 `dry_run` 预检并展示变更摘要，恢复过程原子备份、失败自动回滚。
  - **计划任务**：监控 `crond` 运行状态（未运行时提供一键启动），展示 DDNS、证书续期、日志裁剪任务周期与上次状态，并支持立即触发。
  - **更新与卸载**：静默读取更新状态缓存，有新版时顶栏亮蓝点提示；支持手动检查更新、展示 Release 更新说明后二次确认安装（校验 SHA-256、自动备份与失败回滚）；卸载入口收于折叠区，默认保留数据，支持输入确认词执行彻底清理。

### 2. 服务商与事件通知

- **多 DNS 服务商集中管理**：凭据配置一次即可被多条 DDNS 记录与 SSL 证书复用，支持在线测试连接并缓存托管根域名；删除时自动校验引用，防止误删仍在使用的服务商。
  - **Cloudflare**：API Token 认证，支持 Zone ID 留空自动反查与缓存。
  - **阿里云 DNS**：AccessKey ID / Secret 认证，支持解析线路。
  - **腾讯云 DNSPod**：同时支持 API v3（SecretId / SecretKey）与旧版 Token 认证。
  - **DuckDNS**：Token 认证，支持双栈更新。
  - **自定义 Webhook**：内置 DynDNS2 / JSON API 预设模板与 `#{domain}`、`#{ip4}`、`#{ip6}`、`#{record_type}`、`#{ttl}` 等变量替换，支持自定义请求方法、Header、Body 与成功响应匹配。
- **独立事件通知 Webhook**：按事件类型订阅告警（DDNS 变更/失败/恢复、证书签发/续期失败/恢复、登录防护封禁等），支持冷却去重防告警风暴与一键发送测试消息：
  - 内置 **飞书**（支持加签）、**钉钉**（支持加签）、**企业微信**、**Telegram**、**Bark**、**Server酱** 及 **自定义 HTTP** 7 类模板。

### 3. 动态 DNS（DDNS）

- **1 服务商 → N 记录分组视图**：按服务商分组管理解析记录，支持按状态/服务商/关键字筛选；采用 2-Tab 弹窗式添加与编辑，可在弹窗内原地新建服务商，并支持「保存并立即同步」。
- **多记录类型支持**：支持 **A / AAAA / 双栈（A+AAAA）/ CNAME / TXT** 5 类记录；自动拦截 `_acme-challenge.*` 的 TXT 写入，避免干扰 ACME DNS-01 证书校验。
- **IPv4 / IPv6 来源解耦**：
  - IPv4 与 IPv6 各自独立选择获取方式：外部 HTTPS URL（内置多源回退，支持逗号分隔自定义 URL 列表）、指定网络接口，以及 **LAN IPv6 前缀 + 静态后缀或 MAC 邻居解析**（适合为内网主机动态更新公网 IPv6）。
  - 弹窗内置**即时探测**按钮，实时验证当前获取到的地址与公网属性；默认拒绝向公网 DNS 推送私网地址（可按需勾选放行）。
- **稳定同步与 24h 变更历史**：
  - 同步成功后自动清理同名同类型重复记录，并无重启刷新 `sing-box` 与 `dnsmasq` DNS 缓存；运行状态存于 `/var/run/minigate/ddns/`，定时轮询不改写 `/etc/config/minigate`。
  - 页面底部提供折叠式 **24 小时 IP 变化历史**明细（按记录筛选，记录地址、起止时间与持续时长）。

### 4. SSL 证书（ACME & 手动托管）

- **独立证书资产管理**：证书不再强绑定 DDNS，支持作为独立资产统一申请、上传、检视、下载与续期；固定 `acme.sh` `3.1.6` 版本并校验 SHA-256 后安装。
- **通配符向导默认含根域名**：向导模式选择「通配符证书（推荐）」时，默认勾选同时包含根域名（即 `*.example.com` + `example.com` 同证签发），彻底告别旧版根域软链兼容隐患；也支持单域名/多域名 SAN，并可从现有 DDNS 或反代域名一键导入。
- **自动复用服务商 DNS-01**：自动按根域匹配具备 SSL 能力的服务商凭证（非 DNS-01 服务商自动置灰防误选），支持 DNS 传播等待（`dns_sleep`）与 CNAME 委托验证（`challenge_alias`）；签发在后台执行并实时流式呈现 4 阶段进度与日志，支持中途取消。
- **多 CA / 多账号凭证隔离防串号**：支持 **Let's Encrypt** 与 **ZeroSSL**（EAB），按 CA 隔离 `--config-home`（`/etc/minigate/acme/ca/<ca>`）并在每次签发前后清理 `SAVED_*` 残留变量；默认采用正式签发（Staging 测试模式收于折叠高级选项且默认关闭）；剩余有效期超过 30 天时手动重签弹出二次确认防触发速率限制。
- **手动上传与公私钥校验**：支持直接粘贴或选择本地 PEM 文件上传（限 64KB），后端强制校验 X.509 格式与证书/私钥公钥 SHA-256 配对一致，私钥以 `0600` 权限落盘；详情弹窗支持查看 CN/SAN/颁发者/指纹并下载 `fullchain.pem` / `key.pem`。
- **反向代理双向绑定**：证书列表直接显示自动/手动绑定的反代站点，删除被手动绑定的证书时弹出引用提示防止站点失效。

### 5. 反向代理（Nginx）

- **统一单表与按主域分组双视图**：废除旧版通配符/子域名分离表单，所有站点统一管理；支持平铺列表与按主域名自动分组切换、状态筛选、异常告警点击定位以及批量启用/停用/改端口/改访问策略/删除。
- **不强依赖 DDNS 的 4-Tab 弹窗编辑**：
  - **基础设置**：可从 DDNS 选取域名（通配符支持实时拼接多级子域前缀）或自由填写任意自定义域名及附加别名；支持 **HTTP / HTTPS / gRPC / gRPCs** 上游协议，HTTPS/gRPCs 支持忽略自签证书与自定义 SNI；内置上游连通性与延迟探测，以及 5 套**场景预设**（普通 Web / 大文件网盘 / 实时流媒体 / WebSocket 应用 / API 网关）一键填充超时、缓冲与上传上限。
  - **HTTPS 与证书联动**：基于证书真实 **SAN（RFC 6125）** 实时匹配（自动模式按「精确 SAN > 一级通配符、正式 > Staging、到期更晚」排序），绝不误匹配根域或跨级子域；支持手动指定证书与 SAN 覆盖预警；缺证书站点严格跳过不生成残缺 SSL 配置；命中 Staging 测试证书时自动禁用 HSTS 防止浏览器锁死。支持同端口自动识别明文 HTTP 并 308 跳转至 HTTPS 与 HTTP/2。
  - **访问控制与安全**：支持站点级访问策略（跟随全局 / 公开 / 仅局域网 / 自定义省级地区），多站点共享相同地区组合时自动按哈希去重生成 Nginx geo 表；支持站点 IP 黑白名单、**Basic Auth** 账号密码保护（SHA-512 哈希写入 `0600` `.htpasswd`）、`noindex`（`X-Robots-Tag`）及站点级 LAN 直连开关。
  - **高级 Nginx 选项**：每站自定义上传大小限制、连接/读/写超时、WebSocket、请求/响应缓冲、多路径路由（`proxy_location` 支持前缀/精确/正则匹配）、安全校验后的自定义请求/响应头，以及自定义 Nginx 片段（`/etc/minigate/nginx/custom/<id>.inc`）。
- **配置预览、`nginx -t` 沙箱预检与防中断**：弹窗内实时检测重复 `domain:port`、同端口协议冲突与外部端口占用；独立「配置预览与预检」弹窗可查看完整或单站配置并在沙箱执行 `nginx -t`，不触碰线上运行配置；配置校验失败自动保留上一份可用配置。
- **安全兜底与局域网双栈直连**：自动拒绝直接 IP 访问与未知 Host（返回 `444` 断开连接）；局域网直连解析支持同时写入 **LAN IPv4 与 IPv6** 到 `/tmp/hosts/minigate` 并无重启通知 `dnsmasq` 重新加载。

### 6. 登录防护（Login Guard）

- **防白名单与本机自锁**：手动或自动封禁均强制校验私有网段（IPv4/IPv6 ULA/链路本地）、动态获取的 `LAN6_NETS`、UCI 自定义白名单以及当前管理端来源 IP（`--self-ip`），从机制上杜绝将自己锁在路由器外。
- **日志截断自动恢复**：纯 POSIX `wc -c` 监测日志体积变化并配合 `USR1` 信号无感重启监听，解决日志轮转/截断后的失聪问题，且**不再依赖 `coreutils-stat`**。
- **SSH / LuCI 分服务策略与递进封禁**：分别独立配置 SSH（dropbear）与 LuCI（直连与经反代登录）的启用开关与失败阈值；支持滑动检测窗口与**递进封禁（Recidive）**（24 小时内重复触发自动翻倍封禁时长，上限 7 天）；支持触发 Webhook 封禁通知（内置防风暴聚合窗口）。
- **高效运维与白名单面板**：顶部高亮展示当前客户端 IP 受保护状态，未在白名单时支持**一键将当前 IP 加入白名单**；已封禁列表支持 IP/归属地搜索、按来源（SSH / LuCI / 手动）筛选、分页、手动指定时长封禁、复选框**批量解封**及解封并加白；失败计数列表支持进度条展示、立即封禁与清除计数。
- **防火墙联动与持久化**：封禁集合与规则位于 `/usr/share/nftables.d`，随 `fw4` 重载自动加载；封禁记录持久化于 `/etc/minigate/login-guard/bans.txt`，防火墙重载或重启后自动恢复。

### 7. 日志工作台

- **结构化模块聚合**：统一解析并合并全部、动态 DNS、SSL 证书、反向代理、Nginx、登录防护、软件更新 7 类日志源；顶部模块 Pill 标签栏对存在错误的模块实时显示**红色错误计数徽标**。
- **检索与排错体验**：支持级别筛选（全部 / 仅错误 / 警告及以上）、关键字防抖检索与 `<mark>` 高亮计数、顶部错误导航条（上一条/下一条报错快速跳转）、行数切换（100 / 300 / 500 / 1000）、自动换行与后台切页自动暂停轮询。
- **全站 URL 深链**：支持 `?source=...&level=...&q=...` 参数自动初始化并同步地址栏，总览访客、DDNS 错误、反代站点与登录防护条目均可一键直达对应过滤视图。
- **一键脱敏诊断导出**：导出日志与环境诊断摘要时自动正则脱敏 API Token、Secret、Password、Cookie、Authorization、Email、Bot Token 等敏感字段，方便安全分享与排查问题。

---

## 安装方法

### 方法 1：IPK 安装（推荐，OpenWrt / ImmortalWrt `opkg` 版本）

从 [Releases](https://github.com/flik6/minigate/releases/latest) 下载：

`minigate_2027.1.1_all.ipk`

**通过 LuCI 界面安装：**
1. 打开 LuCI → **系统** → **软件包**
2. 点击 **上传软件包**
3. 选择 `minigate_2027.1.1_all.ipk`，点击安装

**通过命令行安装：**

```bash
cd /tmp
wget -O minigate_2027.1.1_all.ipk https://github.com/flik6/minigate/releases/download/v2027.1.1/minigate_2027.1.1_all.ipk
opkg update
opkg install /tmp/minigate_2027.1.1_all.ipk
rm -f /tmp/luci-indexcache /tmp/luci-modulecache 2>/dev/null
/etc/init.d/uhttpd restart
/etc/init.d/minigate restart
```

> 如果 LuCI 上传时报 `Malformed package file`，请确认下载的是 Release 里的 `.ipk` 资产，并确认该 `.ipk` 是 OpenWrt 原生 `tar.gz` 外层格式。ImmortalWrt 24.10.5 的新版 `opkg` 对格式更严格，Debian 风格 `ar` 外层 `.ipk` 会被判定为 malformed。

### 维护者打包

Release 用的 `.ipk` 请用仓库脚本生成，避免生成 Debian 风格 `ar` 外层包：

```bash
./scripts/build-ipk.sh
```

脚本会输出：

```text
dist/minigate_2027.1.1_all.ipk
```

该文件外层是 OpenWrt/ImmortalWrt 24.10 兼容的 `tar.gz`，内部成员顺序为 `debian-binary`、`control.tar.gz`、`data.tar.gz`。

### 方法 2：SSH 一键安装（推荐，`opkg` / `apk`）

适用于使用 **`apk`** 或 **`opkg`** 的 OpenWrt / ImmortalWrt。请先确认 LuCI、Nginx SSL 等下列依赖可用，且软件源与当前固件和架构匹配；不要为了安装混用其他固件的软件源。

**已经通过 SSH 登录软路由后，执行：**

```sh
curl -fsSL https://raw.githubusercontent.com/flik6/minigate/main/scripts/install.sh | sh
```

这条短命令会自动获取 `flik6/minigate` 最新正式版。远程脚本内部会创建随机临时目录，在写入系统前检查 OpenWrt 环境、下载前后核对 Release、校验源码包 SHA-256、检查压缩包路径和版本信息，然后调用正式安装器、执行 v1 → v2 无损迁移（如需）并刷新 LuCI。

如果系统只有 `wget`，可以执行：

```sh
wget -qO- https://raw.githubusercontent.com/flik6/minigate/main/scripts/install.sh | sh
```

### 方法 3：固定版本命令安装

需要指定并核对具体版本时，执行：

```bash
d="$(mktemp -d /tmp/minigate.XXXXXX)" && cd "$d" && wget -q https://github.com/flik6/minigate/releases/download/v2027.1.1/minigate-v2027.1.1-src.tar.gz && wget -q https://github.com/flik6/minigate/releases/download/v2027.1.1/SHA256SUMS && grep 'minigate-v2027.1.1-src.tar.gz$' SHA256SUMS | sha256sum -c - && tar xzf minigate-v2027.1.1-src.tar.gz && sh install.sh && /etc/init.d/uhttpd restart && /etc/init.d/minigate restart
```

其中 `minigate.XXXXXX` 是临时目录模板，系统会自动把六个 `X` 替换为随机字符，避免与已有目录重名。该命令会校验源码包的 SHA-256、保留现有 minigate 配置并重启 LuCI 与 minigate 服务。

源码安装直接写入程序文件，不向 `opkg`/`apk` 注册软件包；希望软件包列表中显示 `minigate`，请使用 IPK 或匹配 SDK 编译的 APK。旧名包用户先阅读下方「旧包名迁移」。

**分步安装：**

```bash
# 1. SSH 到路由器
ssh root@192.168.1.1

# 2. 在路由器上直接下载 Release 源码包
cd /tmp
wget -O minigate-src.tar.gz https://github.com/flik6/minigate/releases/download/v2027.1.1/minigate-v2027.1.1-src.tar.gz
wget -O minigate-SHA256SUMS https://github.com/flik6/minigate/releases/download/v2027.1.1/SHA256SUMS
awk '$2 == "minigate-v2027.1.1-src.tar.gz" {print $1 "  minigate-src.tar.gz"}' minigate-SHA256SUMS | sha256sum -c - || exit 1

# 3. 解压到独立目录并安装
mkdir -p /tmp/minigate-v2027.1.1
tar xzf minigate-src.tar.gz -C /tmp/minigate-v2027.1.1
cd /tmp/minigate-v2027.1.1
sh install.sh

# 4. 启动服务
/etc/init.d/minigate restart

# 5. 访问 LuCI → 服务 → MiniGate
```

### 方法 4：OpenWrt SDK 编译（适用所有版本，含 APK）

如果需要正规的 `.apk` 安装包，需使用 OpenWrt SDK 编译：

```bash
# 将源码放入 SDK 的 package 目录
cp -r minigate ~/openwrt/package/

# 编译
cd ~/openwrt
make package/minigate/compile V=s

# 生成的 ipk 或 apk 在 bin/packages/ 目录下
```

APK 的内部版本格式要求将同日序号 `-N` 写为 `-rN`，SDK 会自动转换；例如发布版 `2026.9.14-1` 对应 APK 版本 `2026.9.14-r1`。网页、Release 标签和 IPK 仍使用 `2026.9.14-1`，包名均为 `minigate`。

---

## 升级方法

### LuCI 一键更新

进入 **服务 → MiniGate → 总览**，点击右上角 **系统维护 → 更新与卸载**（有新版时顶栏版本徽标会亮蓝点提示）：

1. 点击「检查更新」获取最新正式版信息
2. 有新版本时查看该版本的更新内容并点击「一键更新」
3. 在确认弹窗核对目标版本后点击「确认更新」开始安装
4. 页面实时展示下载、SHA-256 校验、备份、安装与服务验证进度，成功后自动刷新

更新器只接受 `flik6/minigate` 的固定 Release 资产，不接受自定义下载地址。确认后若最新版本已经变化，会停止并要求重新查看更新内容。更新前会备份程序、静态资源、`keep.d` 列表和 `/etc/config/minigate`；安装或服务验证失败时自动尝试回滚，详情见日志页「更新」模块或 `/var/log/minigate-update.log`。

### 源码升级（通用）

SSH 登录后执行上方「方法 2」的一条命令，保留原有配置并自动完成 v1 → v2 无损迁移。网页一键更新也采用源码覆盖方式，不会同步修改 `opkg`/`apk` 数据库中的包名或版本；包管理器安装的用户建议继续使用对应软件包升级。

### IPK 升级

```bash
opkg install --force-reinstall /tmp/minigate_2027.1.1_all.ipk
rm -f /tmp/luci-indexcache /tmp/luci-modulecache 2>/dev/null
/etc/init.d/minigate restart
```

配置文件 `/etc/config/minigate` 与 `/etc/minigate/` 下的证书、封禁数据均会自动保留，并在 `postinst` / 服务启动时自动完成 v1 → v2 迁移。

### 旧包名迁移

如果 `opkg list-installed` 或 `apk info` 中仍有 `luci-app-minigate`，它是旧版内部包名，不等于新包 `minigate`。先备份 `/etc/config/minigate` 和 `/etc/minigate/`，并提前下载新安装包和旧版本回退包，再移除旧名包并安装新包。请在 LAN 或 SSH 连接下操作，迁移会短暂中断由 minigate 提供的反向代理。

新 IPK 声明旧包的兼容/替换关系，但不同固件的自动替换行为仍需实机验证；不要使用 `--force-overwrite` 混装，不要在新文件写入后再卸载旧名包，以免旧包把同路径的新文件一并删除。源码安装的用户若没有旧包数据库记录，无需迁移。

---

## 卸载方法

### 方式 1：LuCI 一键卸载（推荐）

进入 **服务 → MiniGate → 总览**，打开右上角 **系统维护 → 更新与卸载**，展开底部「卸载 MiniGate」折叠卡片：

1. 点击「卸载」，阅读中断提示并确认卸载范围
2. 默认不勾选数据清理，保留 `/etc/config/minigate`、证书、封禁记录和日志
3. 只有确认不再使用时，才勾选「同时删除配置、证书、封禁记录和日志」
4. 输入确认词 `uninstall-minigate` 后点击「确认卸载」，完成后页面返回 LuCI 服务列表

卸载会立即停止 minigate 的 DDNS、证书续期、反向代理和登录防护。请从 LAN 或 SSH 登录 LuCI 后操作，避免通过 minigate 自身的公网反向代理入口执行。

### 方式 2：命令行保留配置卸载

适合以后还可能重装 minigate 的情况。此方式会删除 LuCI 页面、静态资源、脚本、`/lib/upgrade/keep.d/minigate` 和服务文件，但保留 `/etc/config/minigate` 以及 `/etc/minigate/` 下的证书、封禁记录等数据。

```sh
/bin/sh /usr/lib/minigate/uninstall.sh 0
```

脚本会自动识别源码安装、`opkg` 和 `apk`，清理程序、LuCI 页面、cron、运行进程及临时状态，并刷新 LuCI。

### 方式 3：命令行彻底卸载

确认不再使用 minigate 时再执行。此方式会同时删除配置、证书、封禁记录和日志。

```sh
/bin/sh /usr/lib/minigate/uninstall.sh 1
```

---

## 快速上手指南

### 第一步：启用服务与添加服务商
1. 进入 **LuCI → 服务 → MiniGate → 总览**，打开顶栏「MiniGate 总开关」。
2. 切换到 **服务商** 标签页，点击「添加服务商」，选择 Cloudflare / 阿里云 / 腾讯云 DNSPod / DuckDNS 或自定义 Webhook，填入 API 凭据后点击「测试连接」验证并保存。
3. （可选）切换到「事件通知 Webhook」子标签，配置飞书、钉钉、企业微信、Telegram、Bark 或 Server酱通道以接收状态变更与封禁通知。

### 第二步：配置动态 DNS
1. 切换到 **动态 DNS** 标签页，点击「添加记录」。
2. 选择已配置的服务商，填写域名与记录类型（A / AAAA / 双栈 / CNAME / TXT）。
3. 分别配置 IPv4 / IPv6 地址来源：软路由在上级路由 NAT 之后时，选择「从外部 URL 获取」；如需为内网设备动态解析公网 IPv6，IPv6 来源可选「LAN 前缀 + 后缀/MAC」。
4. 点击「探测当前 IP」确认地址无误后，点击「保存并立即同步」。

### 第三步：签发或上传 SSL 证书
1. 切换到 **SSL 证书** 标签页；若首次使用，点击顶栏「一键安装」获取 `acme.sh`（自动校验 SHA-256），并在「ACME 全局设置」中确认默认 CA（Let's Encrypt / ZeroSSL）与邮箱。
2. 点击「申请证书」，推荐使用默认的「通配符证书」向导（默认同时包含 `*.example.com` 与 `example.com`），选择对应服务商后点击「保存并立即签发」。
3. 若已有现成证书，可直接点击「上传证书」导入 PEM 公私钥（自动校验配对）。

### 第四步：配置反向代理
1. 切换到 **反向代理** 标签页，点击「添加代理规则」（无需提前配置 DDNS 也可直接自定义域名）。
2. 在「基础设置」填写访问域名、监听端口与上游目标（HTTP / HTTPS / gRPC / gRPCs），可点击「测试连通」或套用场景预设。
3. 在「HTTPS 与证书」启用 SSL，页面会自动按真实 SAN 匹配最佳证书（也可手动绑定），按需开启 HTTP → HTTPS 自动 308 跳转与 HTTP/2。
4. 在「访问控制与安全」按需设置站点级地区访问控制、IP 黑白名单、Basic Auth 或 LAN 直连；保存后即自动生效，也可通过顶栏「配置预览与预检」查看生成的 Nginx 配置并执行 `nginx -t`。

### 第五步：启用登录防护
1. 切换到 **登录防护** 标签页，先确认顶栏当前客户端 IP 已受保护（如未在白名单，点击「一键将当前 IP 加入白名单」）。
2. 开启总开关，按需调整 SSH / LuCI 独立阈值、封禁时长、递进封禁与 Webhook 告警。

### 局域网直连解析（IPv4 / IPv6）
宽带重新拨号后，DDNS 会很快更新公网记录，但主路由或运营商 DNS 可能在一段时间内继续返回旧 IP（部分运营商 DNS 不遵守 TTL），内网访问因此时好时坏；主路由不支持 NAT 回流时也无法从内网访问。

在 **反向代理 → 全局网络与安全** 开启「局域网直连解析」后，MiniGate 在每次启动和重载时把允许直连的具体代理域名写入 `/tmp/hosts/minigate`（支持同时写入 LAN IPv4 与可选 LAN IPv6，单站也可单独关闭直连），并无重启通知 `dnsmasq` 重新加载：

```text
192.168.1.1 app.example.com
fd00::1 app.example.com
```

- IPv4 默认取 LAN 口地址，也可手动指定 LAN IPv4 与 LAN IPv6 地址
- 只覆盖使用本机 `dnsmasq` 的设备；浏览器自行开启的安全 DNS（DoH）不受影响
- 内网访问使用与公网相同的端口，因此要求公网端口映射没有改端口号（例如外网 443 映射到内网 2000 时不适用）
- 关闭开关或停止 minigate 时会移除该文件；也可以手动执行 `/usr/lib/minigate/proxy.sh lan-dns` 重新同步

### 设置公网访问范围（全局与站点级）
在 **反向代理 → 全局网络与安全** 中可启用默认地区白名单并勾选允许的省级地区（支持多个），同时支持配置全局 IP/CIDR 白名单；单条反向代理规则还可在编辑弹窗「访问控制与安全」中单独覆盖为「公开」「仅局域网」「跟随全局」或「自定义省级地区」。默认关闭，升级不会自动收紧现有访问范围。

- 所有普通域名、子域名、HTTP 跳转及 WebSocket 均在转发前检查；未命中允许列表的公网及未知来源返回 Nginx `444`（直接断开，无响应正文）
- IPv4、IPv6 使用同一策略；RFC1918 私有 IPv4、回环、IPv6 ULA、链路本地地址及 LAN 接口已分配的全球 IPv6 子网自动豁免
- 使用实际连接来源（同端口分流时为本机 stream 提供的 PROXY protocol），不信任访客提交的 `X-Forwarded-For` / `X-Real-IP`
- 数据来自 [ip2region](https://github.com/lionsoul2014/ip2region)，随安装包附带 34 个省级地区的离线 CIDR，不需要在线归属地接口或额外 Nginx 模块。版本、源文件 SHA-256 和网段数见 `root/usr/lib/minigate/geo/metadata.json`，原许可证随包保留
- 地址归属可能误判或随运营商调整变化；数据缺失或配置为空时仍拒绝公网，不自动退回全部放行，可从局域网关闭开关恢复访问

维护离线地区数据时，从 `scripts/build-geo-data.py` 中的固定 `REVISION` 下载对应 `data/ipv4_source.txt`、`data/ipv6_source.txt`，然后运行：

```bash
python3 scripts/build-geo-data.py /path/to/ip2region/data
```

脚本核验源文件 SHA-256 后生成省级 CIDR；运行时不自动下载或替换白名单。

### Cloudflare API Token 创建方法
1. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com/)
2. 头像 → **My Profile** → **API Tokens** → **Create Token**
3. 使用 **Edit zone DNS** 模板
4. Zone Resources 选择你的域名
5. 创建并复制 Token，在 MiniGate **服务商** 页面新建 Cloudflare 服务商时填入（Zone ID 可留空自动反查）

---

## UCI v2 配置结构、无损迁移与安全机制

### UCI v2 配置结构（`/etc/config/minigate`）

v2 架构将配置版本标记为 `schema_version '2'`，职责清晰解耦为 9 类配置节：

| UCI 配置节 | 命名示例 | 说明 |
| --- | --- | --- |
| `config global 'global'` | `global` | `schema_version '2'`、总开关、IPv6 监听、默认 308 跳转、LAN DNS（IPv4/IPv6）、全局地区与白名单 |
| `config provider '<id>'` | `prov_cf_1` | 多厂商 DNS 服务商（Cloudflare / 阿里云 / 腾讯云 / DuckDNS / Webhook）及认证凭据 |
| `config notifier '<id>'` | `ntf_1` | 独立事件通知 Webhook（飞书 / 钉钉 / 企微 / Telegram / Bark / Server酱 / 自定义 HTTP）、订阅事件与冷却窗口 |
| `config ddns '<id>'` | `ddns_1` | 域名、记录类型、关联 `provider`、独立的 `ip4_*` / `ip6_*` 来源、检查间隔、TTL 与通知开关 |
| `config acme 'acme'` | `acme` | ACME 全局默认设置（默认 CA、邮箱、默认算法 `ec-256`、自动续期与提前续期天数） |
| `config cert '<id>'` | `cert_1` | 独立证书资产（来源 `acme`/`upload`、`list domains`、关联 `provider`、CA、Staging 标志、`cert_dir`） |
| `config proxy '<id>'` | `p_1` | 统一反向代理站点（域名与 `list aliases`、监听端口、4 协议上游、自动/手动证书绑定、站点级访问控制、Basic Auth、高级 Nginx 参数） |
| `config proxy_location '<id>'` | `ploc_1` | 隶属于某代理站点的多路径路由规则（`prefix`/`exact`/`regex`） |
| `config login_guard 'login_guard'` | `login_guard` | 总开关、SSH/LuCI 分服务开关与阈值、时间窗口、封禁时长、递进封禁、通知聚合窗口与自定义白名单 |

### v1 → v2 自动无损迁移

从旧版 v1 升级到 v2 无需人工重写配置，`/usr/lib/minigate/migrate.sh` 会在安装包 `postinst`、`/etc/init.d/minigate` 启动及 `proxy.sh` 初始化时自动以幂等方式执行：

1. **加锁与幂等检查**：通过 `/var/lock/minigate-migrate.lock` 防止并发冲突；若已是 `schema_version >= 2` 且无旧版 `proxy_wildcard`/`subproxy` 配置节则直接退出。
2. **`0600` 自动备份**：迁移前将原 `/etc/config/minigate` 以 `0600` 权限备份至 `/etc/minigate/backup/`。
3. **拓扑无损转换**：
   - 抽离旧 DDNS 中的 Cloudflare 凭据生成独立 `provider` 节（自动去重复用）。
   - 将匿名 `ddns` 段命名化（`ddns_N`），拆分独立的 IPv4 / IPv6 来源配置，兼容保留历史记录。
   - **无损纳管既有证书**：为已有证书目录创建 `cert` 资产节，`cert_dir` 直接指向原路径（不破坏性移动物理证书文件），反查证书颁发者自动标记 Staging 测试证书，并清理旧版 `_wildcard_` 根域软链。
   - 合并旧版 `proxy_wildcard` / `subproxy` / `proxy` 为统一 `config proxy` 节，并关联 `ddns_ref`。
4. **校验与自动回滚**：写入 `schema_version '2'` 并刷新 `/var/run/minigate/certs.cache`，随后执行 `proxy.sh prepare` 验证配置可正确生成；若校验失败则自动回滚至迁移前备份，保障线上服务不中断。

### 固件升级保留（Sysupgrade）

安装包内置 `/lib/upgrade/keep.d/minigate`，内容包含：

```text
/etc/config/minigate
/etc/minigate/
```

OpenWrt / ImmortalWrt 执行保留配置的固件升级（`sysupgrade`）时，系统会自动保留全部 UCI 配置、SSL 证书与 ACME 账号、登录防护封禁记录、DDNS 历史、Basic Auth 凭据及自定义 Nginx 片段，升级重启后自动恢复运行。

### 权限与安全机制

- **最小权限收敛**：
  - `/etc/config/minigate` 在安装、迁移、每次 LuCI 提交与服务启动时强制设为 `0600`（仅 `root` 可读写）。
  - `/etc/minigate`、`/etc/minigate/certs`、`/etc/minigate/acme` 目录强制设为 `0700`。
  - 证书私钥、Basic Auth `.htpasswd` 与自定义 Nginx 片段均以 `0600` 落盘，上传临时文件采用 `umask 077` 创建并用后即焚。
- **凭据防泄露与脱敏**：
  - 所有 DNS 服务商与通知 Webhook 密钥均通过标准输入（`-H @-` / `-K -` / `--data-binary @-`）传递给 `curl`，绝不出现在进程参数（`ps`）中。
  - 所有 LuCI 读接口永不返回明文密钥，仅返回脱敏掩码与 `*_set` 标记；编辑已有项时留空密钥字段自动保留原 UCI 密钥。
  - 配置 JSON 导出默认不含明文密钥（需显式勾选）；日志导出自动正则脱敏 Token、Secret、Password、Cookie、Authorization、Email 与 Bot Token。
- **接口与运行期防护**：
  - 全部状态变更 API 强制 `POST` 并校验 LuCI CSRF Token，所有传入 Shell 的参数均经白名单校验与安全转义。
  - 反向代理自动拒绝直接 IP 访问与未知 Host（返回 `444`），Staging 测试证书禁止启用 HSTS。
  - 公网访问关闭总开关、卸载或登录防护封禁均内置防自锁保护。

---

## 文件结构

```text
minigate/
├── CONTRIBUTING.md                              # 贡献说明
├── LICENSE                                      # MIT 许可证
├── Makefile                                     # OpenWrt 编译与打包配置
├── README.md
├── SECURITY.md                                  # 安全报告策略
├── install.sh                                   # 源码安装脚本（兼容 opkg/apk）
├── scripts/
│   ├── install.sh                               # SSH 一键联网安装脚本
│   ├── build-ipk.sh                             # OpenWrt 原生 tar.gz 格式 IPK 打包脚本
│   └── build-geo-data.py                        # ip2region 离线省级 CIDR 构建脚本
├── luasrc/
│   ├── controller/minigate.lua                  # LuCI 路由与 v2 REST/JSON API 控制器
│   └── view/minigate/
│       ├── head.htm                             # 公共头部与资源引入
│       ├── overview.htm                         # 总览与「系统维护」4-Tab 抽屉
│       ├── provider.htm                         # 服务商与事件通知 Webhook
│       ├── ddns.htm                             # 动态 DNS 分组视图与弹窗
│       ├── acme.htm                             # SSL 证书资产与签发向导
│       ├── proxy.htm                            # 反向代理双视图与 4-Tab 弹窗
│       ├── login_guard.htm                      # 登录防护策略与封禁管理
│       └── log.htm                              # 结构化日志工作台
└── root/
    ├── etc/config/minigate                      # UCI v2 默认配置（0600）
    ├── etc/init.d/minigate                      # procd 服务脚本（按模块变更精准重载）
    ├── lib/upgrade/keep.d/minigate              # sysupgrade 固件升级保留清单
    ├── usr/share/nftables.d/                    # 登录防护封禁集合与规则（随 fw4 加载）
    ├── www/luci-static/resources/minigate/
    │   ├── minigate.css                         # 统一设计系统与深浅色主题样式
    │   └── minigate.js                          # 前端公共组件（Modal/Drawer/Toast/Job 轮询）
    └── usr/lib/minigate/
        ├── providers/
        │   ├── common.sh                        # 服务商驱动公共框架与加密签名库
        │   ├── cloudflare.sh                    # Cloudflare DNS 驱动
        │   ├── aliyun.sh                        # 阿里云 DNS 驱动
        │   ├── dnspod.sh                        # 腾讯云 DNSPod 驱动
        │   ├── duckdns.sh                       # DuckDNS 驱动
        │   └── webhook.sh                       # 自定义 Webhook DNS 驱动
        ├── geo/                                 # ip2region 离线省级 CIDR 数据与摘要
        ├── migrate.sh                           # v1 -> v2 原子无损迁移脚本
        ├── notify.sh                            # 7 类事件通知 Webhook 分发器
        ├── ddns.sh                              # 多厂商双栈 DDNS 引擎
        ├── acme.sh                              # 独立 SSL 证书资产与多 CA ACME 管理
        ├── proxy.sh                             # Nginx 反代渲染、SAN 匹配、预检与探测
        ├── login_guard.sh                       # 登录防护 watcher + CLI（防自锁/递进封禁）
        ├── job.sh                               # 后台任务生命周期、进度流与取消管理
        ├── geo_lookup.sh                        # 离线省级归属地查询
        ├── uninstall.sh                         # 统一卸载脚本
        └── update.sh                            # GitHub Release 安全更新器
```

## 依赖

- `luci-base` - LuCI Web 界面
- `luci-compat` - LuCI 兼容运行库
- `nginx-ssl` - Nginx（带 SSL 支持）
- `nginx-mod-stream` - 在同一入口端口识别 HTTP 与 TLS
- `openssl-util` - 证书签发、校验、加密签名与 Basic Auth 哈希工具
- `wget` - 下载安装包和源码包
- `curl` - HTTP 客户端
- `jsonfilter` - JSON 解析
- `nftables` - 登录防护用（OpenWrt 22.03+ / ImmortalWrt 默认已装）

> 已移除对 `coreutils-stat` 的依赖，日志截断检测改用纯 POSIX `wc -c` 实现。

---

## 更新日志

### v2027.1.1
- **Web 服务与多类型子规则**：网关页面采用按端口分组结构；新建/编辑 Web 服务（端口、IPv4/IPv6、TLS、同端口 HTTP 跳转、防火墙自动放行）与子规则（反向代理 / 重定向 / 静态文件 / 关闭连接与自定义响应）拆分为独立居中弹窗。
- **多防火墙自动放行**：自动适配 OpenWrt `fw4`（nftables 集合）、`UFW` 与 `iptables`/`ip6tables`，支持 Web 服务与端口转发独立开关。
- **端口转发批量创建**：支持逗号分隔多端口、端口范围（如 `8000-8005`）与 `监听:目标` 批量创建。
- **登录防护界面重构**：精简为「封禁记录」「防护策略」「白名单」3 标签布局，按需显示失败计数与防自锁提醒。
- **代码架构全面模块化**：统一 `--mg-*` 设计系统与静态 `.gz` 预压缩，拆分 Lua 控制器、前端页面脚本与 `proxy.sh` 引擎。

### v2026.10.29（v2 全面重构）
- **7-Tab 现代 LuCI 工作台**：总览、服务商、动态 DNS、SSL 证书、反向代理、登录防护、日志全面重构为无刷新交互界面；总览新增即时总开关（公网防自锁提示）、5 步新手引导、4 宫格健康状态、聚合告警、访客一键封禁及右上角「系统维护」4-Tab 抽屉（环境诊断 / 备份恢复 / 计划任务 / 更新卸载）
- **多服务商与独立通知**：新增「服务商」模块，统一管理 Cloudflare / 阿里云 / 腾讯云 DNSPod / DuckDNS / 自定义 Webhook 凭据；新增独立事件通知 Webhook（飞书 / 钉钉 / 企业微信 / Telegram / Bark / Server酱 / 自定义 HTTP）
- **动态 DNS v2**：1 服务商 → N 记录分组视图、弹窗式编辑、支持 A / AAAA / 双栈 / CNAME / TXT、IPv4/IPv6 来源解耦、LAN IPv6 前缀+后缀/MAC 解析、即时探测与 24h 变更历史
- **SSL 证书独立资产**：通配符向导默认含根域（`*.example.com + example.com`）、自动复用服务商 DNS-01、支持 Let's Encrypt / ZeroSSL 多 CA 凭证隔离防串号、支持手动上传 PEM 公私钥校验与反代双向绑定
- **反向代理 v2**：统一单表与按主域分组双视图、4-Tab 弹窗编辑、不强依赖 DDNS、支持 HTTP/HTTPS/gRPC/gRPCs 上游与忽略自签、真实 SAN（RFC 6125）证书匹配、5 套场景预设、站点级地区访问控制/IP 黑白名单/Basic Auth、配置预览与 `nginx -t` 沙箱预检、LAN IPv4/IPv6 双栈直连
- **登录防护强化**：内置防白名单/本机自锁校验、纯 POSIX 日志截断自动恢复（移除 `coreutils-stat` 依赖）、SSH/LuCI 分服务开关与阈值、递进封禁（Recidive）、Webhook 聚合通知、封禁列表搜索分页与批量解封、当前 IP 一键加白；保留并完善访问类型列（SSH / LuCI / 手动封禁）
- **结构化日志工作台**：模块 Pill 与报错红点、级别/关键字高亮检索、错误上/下跳转、全站 URL 深链与一键脱敏诊断导出
- **无损迁移与运维安全**：新增 UCI `schema_version '2'` 与 `migrate.sh` 自动无损迁移（失败回滚）、`/lib/upgrade/keep.d/minigate` 固件升级保留，全面收敛 `/etc/config/minigate`（`0600`）与 `/etc/minigate`（`0700`）权限；仓库地址统一迁移至 `flik6/minigate`

### v2026.10.28-2
- 修复 v2026.10.28 引入的登录防护回归：达到失败阈值时，封禁地址被修复防火墙的读取过程清空，日志显示「封禁  失败」，新的攻击来源不会被封禁（已有封禁不受影响）。升级后会立即恢复正常封禁

### v2026.10.28-1
- 「公网访问范围」的地区选择改为收起式：收起时只显示已选地区标签和数量，展开后按华北、东北、华东、华中、华南、西南、西北、港澳台分组对齐排列，支持按地区名或大区名搜索、一键清空、点标签上的 × 移除
- 修复 v2026.10.28 中关闭「限制公网访问地区」后保存反向代理页会提示未选择地区、导致整页无法保存的问题

### v2026.10.28
- 修复：通配符主域名停用或删除后，其子域名会退回成 443 端口的明文 HTTP 站点，并可能让 Nginx 因两个默认站点无法加载；现在子域名随主域名一起停用，并可单独停用
- 修复：同一端口同时有 HTTP 和 HTTPS 规则时生成无法加载的配置；冲突规则会被跳过并在总览提示
- 配置检查失败时恢复上一份可用配置；生成过程加锁，避免保存、续期和更新同时触发时互相覆盖
- 服务改由 procd 管理：Nginx 与登录防护异常退出后自动拉起，LuCI「保存并应用」后只重载受影响的部分，不再轮询等待配置写入
- 登录防护支持 IPv6 来源、任意前缀长度的白名单；封禁规则随防火墙重载自动加载，重载后的封禁 30 秒内恢复；封禁失败不再误记为已封禁
- DDNS 只推送公网地址，外部查询默认用 HTTPS；运行状态移出 `/etc/config/minigate`，定时检查不再改写配置
- 证书：固定 acme.sh 3.1.6 并校验 SHA-256；剩余超过 30 天不重复签发；签发和手动同步改为后台任务，不受网页超时影响
- 所有站点自动支持 WebSocket；归属地优先查离线地址库，境外地址才用 HTTPS 接口
- 移除旧版地区日志扫描（升级时迁移到请求前准入）；定时任务只管理本插件脚本，不再误删用户任务
- 界面：名称统一为 MiniGate；总开关移到总览顶部，未启用时有提示；DDNS 卡片列出全部记录并按最差状态着色；证书卡片显示到期日期、剩余天数和测试证书；反代地址可直接点击，并显示配置问题；卸载移到底部「危险操作」区
- 界面：日志「全部」按时间合并各来源，新增登录防护、软件更新来源，向上翻看时不再被拉回底部；DDNS 手动同步不再刷新整页；反代页规则在前、高级设置在后，地区改为复选框，启用开关统一为勾选框；配置页跟随深色主题；表单增加域名、Zone ID、检查间隔、阈值和白名单校验
- CI 对每次推送和 PR 运行测试，发布任务只在测试通过后执行

### v2026.10.26
- 访问记录区分「已拦截、已转发、已响应、请求失败、结果未知」，显示最近请求的 HTTP 状态与拦截/转发/其他次数
- 「在线/离线」改为近期请求说明，避免把被拒绝的外地扫描误认为访问成功；保留拦截记录便于核查
- 新日志记录上游响应，后端 401/403 不误判为地区拦截；兼容旧日志，缺少信息时不推断转发或登录成功

### v2026.10.25
- 新增可配置的「公网访问范围」：选择一个或多个省级地区，仅允许匹配的公网 IP 访问所有反代站点，其他及未知来源在首次转发前直接断开
- 同时检查 IPv4、IPv6，覆盖 HTTP 跳转与 WebSocket；保留局域网访问，不修改防火墙或限制 SSH、RustDesk
- 随包附带离线省级地址库及来源、摘要和许可证，不依赖在线查询；限制默认关闭，启用时预选四川
- 新增真实 Nginx 请求和 LuCI 参数校验测试，地区数据缺失不自动退回全部放行

### v2026.10.17
- 新增「局域网直连解析」（默认关闭）：把已配置的代理域名直接解析到本机 LAN 地址，宽带重新拨号后主路由或运营商 DNS 继续返回旧 IP 时，内网访问不再时好时坏，流量也不进入代理
- 地区访问控制改用 BusyBox 兼容的访客提取方式（原 `grep -P` 在 BusyBox 上无法运行，扫描实际取不到任何 IP），并跳过局域网、回环、链路本地和运营商 NAT 地址

### v2026.10.14-3
- 修复 v2026.10.14-2 的登录防护进程匹配过宽：命令行中恰好含有登录防护命令文本的调用方会被当成登录防护一并结束，可能导致更新中断并自动回滚；现在只匹配登录防护的实际启动命令
- 包含 v2026.10.14-2 的全部修复：停止或重启登录防护时不再遗留 `logread -f`、`tail -f` 子进程

### v2026.10.14-2
- 修复停止或重启登录防护时遗留 `logread -f`、`tail -f` 子进程的问题；每次重启、更新或保存登录防护设置不再累积孤儿进程
- 从旧版本升级时，安装脚本先完整结束旧的登录防护进程树，升级本身也不会留下残留进程

### v2026.10.14-1
- 修复 LuCI 一键卸载和命令行卸载在停止服务后中断、程序和页面未被删除的问题
- 证书自动续期后重载 Nginx，避免继续使用旧证书直至过期
- 修复登录防护定时检查逻辑写反：不再每 5 分钟改写封禁文件，防火墙重载后立即恢复封禁
- DDNS 网络请求增加超时并串行执行；Cloudflare 令牌不再出现在进程参数中；「间隔(秒)」设置现在生效
- 保存设置后等配置提交再应用；保存动态 DNS 页不再重启反向代理
- 访问日志等内存日志设置大小上限；封禁、同步、签发等操作改为 POST 并校验 CSRF 令牌
- 界面：空列表与读取失败分开提示、归属地不再闪烁、后台标签暂停轮询、手机端卡片布局、证书页适配深色主题

### v2026.10.14
- 公网 IP 更新并经 Cloudflare 确认成功后，无重启刷新 sing-box 与 dnsmasq 的本地 DNS 缓存，减少局域网继续命中旧地址
- 只有 DNS 记录实际新增、改写、清理重复项，或 MiniGate 本地仍保存旧 IP 时才刷新；普通定时检查不会反复清缓存
- sing-box 接口或 dnsmasq 不可用时仅记录诊断，不回滚已成功的 DDNS 更新，也不重启 Open-Box、sing-box 或整套代理

### v2026.9.18-2
- 修复 DDNS 历史写入与 LuCI 查询使用不同 UCI 节名称，导致“最近一天 IP 变化明细”无法找到记录的问题
- 历史文件改用域名作为稳定标识；接口成功但暂无记录时，页面现在显示正常空状态，不再误报读取失败

### v2026.9.18-1
- 修复已有可用 OpenSSL CLI、但包管理器没有 `openssl-util` 安装记录时，一键更新仍尝试联网安装依赖并触发回滚的问题
- 源码安装现在先执行 `openssl version` 验证能力；已可用则跳过包安装，缺失时仍正常安装 `openssl-util`

### v2026.9.18
- 动态 DNS 页面新增最近 24 小时 IP 变化明细，显示 IPv4/IPv6、开始时间、结束时间和持续时长
- 历史只在 IP 实际变化时写入，稳定轮询不触碰历史文件，并保留跨越 24 小时边界的持续区间
- 桌面端使用紧凑表格，手机端优先纵向展示 IP 和持续时间，适配深浅色主题
- 修复源码安装未安装 `openssl-util`，导致 ACME 签发和续期缺少 OpenSSL CLI 的问题

### v2026.9.14-4
- 总览标题区新增「卸载」按钮，适配桌面、手机和深浅色主题
- 卸载前必须二次确认，默认保留配置、证书、封禁记录和日志
- 可主动选择彻底清理；统一兼容源码安装、opkg 和 apk 包安装

### v2026.9.14-3
- 新增 `curl -fsSL https://raw.githubusercontent.com/flik6/minigate/main/scripts/install.sh | sh` 短命令安装
- 自动获取 latest Release，并在写入系统前校验 SHA-256、压缩包路径和版本信息
- 下载前后核对 `SHA256SUMS`，避免发布切换期间混用不同版本文件
- 保留固定版本长命令，方便指定版本和手工复核

### v2026.9.14-2
- 修复一键更新启动 Nginx、登录防护和 LuCI 服务后更新锁被长驻进程继承，导致后续「检查更新」只显示旧状态的问题
- 更新流程在所有正常返回路径显式释放锁，启动长驻服务时同时关闭更新锁文件描述符

### v2026.9.14-1
- 修复子域名反向代理规则的 WebSocket 开关未生效问题
- 子域规则现在会正确生成 `Upgrade` / `Connection` 头，支持 Open-Box 等 WebSocket 动态页面通过外网穿透显示连接和日志

### v2026.9.14
- 项目、GitHub 仓库和 OpenWrt 内部包名统一为 `minigate`
- 改用北京时间发布日期版号，同一天后续版本依次追加 `-1`、`-2`
- 打开总览自动检查更新，点击一键更新先显示本次内容并要求确认
- 确认绑定具体版本，避免安装未看过说明的后续版本；修复成功状态重复刷新
- 保留 `v1.3.11` 识别的旧名源码包副本，方便迁移到首个日期版

### v1.3.11
- HTTP 自动跳转改为跟随任意 HTTPS 监听端口，同一端口同时接受 HTTP 和 TLS；非 443 端口会保留端口号
- 协议分流通过 PROXY protocol 保留真实访客 IP，未知 Host 仍直接拒绝
- 总览新增「检查更新 / 一键更新」，固定 GitHub Release 来源并执行 SHA-256 校验、备份、服务验证和失败回滚

### v1.3.10
- 新增独立 HTTP 自动跳转入口，为已配置 HTTPS 的代理域名返回 308 跳转
- 未配置 Host 继续返回 444，且禁止 HTTP 跳转端口与反向代理监听端口冲突
- 公网部署时可将 TCP 80 映射到内部跳转端口（默认 2001），无需暴露 LuCI 的 80 端口

### v1.3.9
- 修复 FanchmWrt 等 LuCI 主题使用自身深色开关时，minigate 仍显示白色卡片和表格的问题
- 页面背景、文字、边框和控件改为跟随 LuCI 主题变量，同时保留系统深色模式兼容

### v1.3.8
- 调整 LuCI 深色模式配色，降低高饱和强调色和卡片边框的突兀感
- 统一总览与登录防护页面的深色背景、文字和状态颜色

### v1.3.7
- DDNS 同步会保留一条匹配当前 IP 的 A / AAAA 记录，并删除其余同名同类型重复记录，避免旧 IP 继续参与解析
- Cloudflare 记录查询失败时不再误判为记录不存在，避免异常新建重复 DNS 记录

### v1.3.6
- 修复 ACME 重复签发/续期失败时，即使本地已有有效证书仍把 SSL/TLS 状态误标为 `error` 的问题
- ACME 现在会在失败但已有证书未过期时保留 `ok` 状态，并记录最近错误，避免总览页误报证书失效
- 修复 LuCI 手动签发证书、手动同步 DDNS 时命令参数未做安全引用的问题
- 对总览页、证书页、登录防护页中的域名、证书、访问记录、归属地等动态文本做 HTML 转义

### v1.3.5
- 修复同一监听端口下未知 Host / 任意子域名前缀会落到第一个反代站点的问题；现在会生成 `default_server` 兜底规则并直接断开
- HTTPS 反代端口自动生成 minigate 默认证书用于兜底拒绝站点，避免未知 SNI 复用真实站点
- 修复通过 minigate 反向代理访问 LuCI 时，登录防护页面保存设置导致当前反代连接被断开的问题
- 登录防护页面保存设置时改为轻量重载 minigate，不再完整重启反代 nginx
- 登录防护「失败计数中」新增最近访问时间，并按最新访问时间排在最前
- 修复 OpenWrt/ImmortalWrt 编译菜单中 `luci-app-minigate` 出现两条重复选项的问题
- Release 自动构建流程改为中文更新说明，并自动刷新安装包附件

### v1.3.4
- 🎨 修复 LuCI 白天模式下总览和登录防护页面仍显示深色卡片/表格的问题
- 🎨 保留黑夜模式原有深色显示效果，页面会跟随系统/浏览器配色切换

### v1.3.3
- 🐛 重新生成 OpenWrt opkg 更兼容的 `.ipk` ar 归档格式，修复部分系统仍提示 `Malformed package file`

### v1.3.2
- ✨ 登录防护「失败计数中」默认显示 5 条，支持 5 / 20 / 30 条下拉切换
- ✨ 失败计数归属地查询复用总览「访问记录」的查询方式
- 🐛 修复失败计数文件异常时 `lg_status` 刷新卡住的问题

### v1.3.1
- 🐛 修复手工安装脚本在 OpenWrt `/bin/sh` 下目录创建失败的问题
- 🐛 重新生成标准 `.ipk` 安装包，避免 LuCI 提示 `Malformed package file`

### v1.3.0
- ⚡ 归属地查询增加 24 小时本地缓存
- ⚡ 缩短外部归属地接口超时时间，减少页面等待

### v1.2.0
- ✨ 新增 **登录防护 (Login Guard)** —— SSH/LuCI 失败登录达到阈值自动封禁源 IP
- ✨ LuCI 网页：实时封禁列表 + 归属地 + 一键解封/封禁/清空
- ✨ 持久化封禁，重启/固件升级后自动恢复
- ✨ Watchdog 自检 nftables 资源，防 fw4 reload 后失效
- 🔧 install.sh 自动清理旧的独立 login-guard 部署（如有）+ 迁移 bans.txt

### v1.1.0
- ✨ DDNS 支持 IPv6 / 双栈模式（A + AAAA 记录）
- ✨ 反向代理支持 IPv6 监听
- ✨ 总览页面新增访客追踪（IP、归属地、在线状态）
- ✨ 归属地后端查询（解决浏览器跨域问题）
- ✨ 直接 IP 访问拒绝（防扫描器）
- ✨ 同时兼容 opkg（IPK）和 apk（源码安装）
- ✨ install.sh 自动适配 opkg/apk 环境
- 🐛 目标地址支持 IPv6 格式

### v1.0.0
- 🎉 初始版本：Cloudflare DDNS、Let's Encrypt ACME、Nginx 反向代理

## 许可证

MIT License
