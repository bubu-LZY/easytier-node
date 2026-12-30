# EasyTier Node · 私有组网与访问控制一体化 v1.0

**在线展示页（GitHub Pages）：<https://bubu-lzy.github.io/easytier-node/>**

一套把 **EasyTier 私有组网** 和 **端口级访问控制** 绑在一起的开源方案：在 Linux 云主机上一键部署
EasyTier 服务端 + 网页管理面板 + 访客准入审批，再配合 Windows 客户端 **EasyLink**，实现
「临时给某个人开几个端口、到期自动收回、访客只能访问被批准的服务」。

> 版本号统一 **1.0**：服务端部署包 `v1.0`、客户端安装程序/源码 `v1.0`。

![管理面板 · 在线设备与放行](docs/screenshots/panel-online.png)
![管理面板 · 设备与服务规则](docs/screenshots/panel-rules.png)

---

## 它由什么组成

| 端 | 组件 | 说明 |
|---|---|---|
| 服务器端 | **EasyTier** 服务端配置（`/etc/easytier/easytier.toml`） | 私有网络、固定节点、安全模式、凭据持久化，由 `deploy.sh` 生成并启动 |
| 服务器端 | **`et-acl`** 管理面板（默认 `http://<组网IP>:8899`） | 设备与服务、保护 IP、在线设备、访客准入、端口级放行规则（TTL 自动回收）、审计 |
| 服务器端 | **`et-admit`** 准入审批（`https://<组网IP>:8443`） | 访客凭接入信息申请 → 管理员在面板同意并勾选服务/有效期 → 签发通行证与子 CA |
| 服务器端 | **iptables 链 `ET_ACL`**（A/B 双链热切换） | 按源 IP 精确放行：勾选的端口才通，其余全拒（fail-closed） |
| 服务器端 | **`et-watch`** 接入监控 | 新设备接入 / 已知设备主机名变化 / 同 IP 多节点（疑似冒用）告警，可推送到 webhook |
| 服务器端 | **`et-guest`** 与 **`mesh-tls`** 自签证书体系 | SFTP-only 访客账户；组网根 CA → 按服务签专属子 CA，供 HTTPS 服务复用 |
| 客户端 | **EasyLink**（Windows 桌面端，Python + tkinter） | 粘贴接入信息 → 请求准入 → 连接 → **自动在后台安装被批准服务的证书** |

---

## 界面预览

| 面板 · 在线设备（实时刷新） | 面板 · 设备与服务规则 |
|---|---|
| ![在线设备](docs/screenshots/panel-online.png) | ![设备与服务](docs/screenshots/panel-rules.png) |
| **访客侧 · 准入申请页（approve.html）** | **面板 · 自检与防火墙链** |
| ![准入申请](docs/screenshots/admit-apply.png) | ![自检](docs/screenshots/panel-selfcheck.png) |

> 截图取自脱敏后的演示数据（示例网段 `10.10.10.0/24`，主机名/设备均为虚构），由仓库内 `docs/` 展示页渲染。
> 想看可点击的交互效果，打开展示页里的「面板演示」：<https://bubu-lzy.github.io/easytier-node/demo.html>

---

## 仓库结构

```
.
├─ install-server.sh                 ★ 服务器一键部署入口
├─ README.md                         本文件
├─ SKILL.md                          完整运维手册（原理、排障、坑位、权限边界）
├─ CHANGELOG.md                      版本变更
├─ SECURITY.md                       安全边界与漏洞报告
├─ easytier-node-v1.0.zip            产出物①：一体化部署包（= 本仓库源码 + 客户端二进制）
├─ docs/                             GitHub Pages 展示站（纯静态，无后端）
│  ├─ index.html                     项目主介绍页
│  ├─ demo.html                      管理面板静态交互演示（内置 mock 数据）
│  └─ screenshots/                   界面截图（脱敏演示数据）
├─ server/
│  ├─ easytier/easytier.toml.template   EasyTier 服务端配置参考
│  ├─ mesh-tls/                      组网自签证书（init-ca.sh / issue.sh / issue-subca.sh / lib-ca.sh / export-ca.sh / audit.sh / repair-ca.py / make-installer.py）
│  ├─ references/                    协议 / 客户端 / 坑位 / 访问控制 手册
│  └─ scripts/
│     ├─ deploy.sh                   EasyTier 安装与配置（被 install-server.sh 调用）
│     ├─ deploy-access-control.sh    管理端安装（被 install-server.sh 调用）
│     ├─ acl-panel/                  app.py · index.html · approve.html（8899 面板）
│     ├─ admit.py                    8443 准入审批服务
│     ├─ bootstrap_cert.py           证书下发脚本生成（PowerShell，带 SHA-256 指纹校验）
│     ├─ et-guest / et-watch / preflight.sh / verify.sh / relay_check.sh / quality_probe.ps1
└─ client/
   ├─ EasyLink客户端-v1.0-安装程序.exe   产出物②：客户端安装程序（Windows，带 UAC）
   ├─ EasyLink客户端-v1.0-源码.zip       产出物③：客户端源码压缩包
   └─ EasyLink-v1.0/                     客户端源码（已解包，便于直接浏览）：client.py · installer.py · *.spec · version_info.txt · icons.py · defaults.json · 使用说明.txt
```

> 三个产出物既在本仓库里，也同时附在 [Releases](../../releases) 页（附件名：`easytier-node-v1.0.zip`、`EasyLink-Setup-v1.0.exe`、`EasyLink-Source-v1.0.zip`），按需取用。

---

## 快速开始

### 1) 服务器端（Linux 云主机，root）

**前置**：Ubuntu / Debian 系；`python3 iptables openssl curl` 已装；
`/usr/local/bin/easytier-core` 与 `/usr/local/bin/easytier-cli` 已就位（与 EasyTier 2.7.0 实测配套）。

```bash
# 1. 取包：直接 clone 本仓库，或下载 easytier-node-v1.0.zip 解压
git clone https://github.com/bubu-LZY/easytier-node.git
cd easytier-node

# 2. 一条命令：先配 EasyTier，再自动部署管理端
sudo bash install-server.sh --public-ip <你的公网IP> --admin-ips <你管理电脑的组网IP>
#    例：sudo bash install-server.sh --public-ip 1.2.3.4 --admin-ips 10.10.10.3
#    （--admin-ips 可先不填，装完在面板「保护名单」里加也一样）

# 3. 云安全组 / 云防火墙只放行：TCP 8443（访客申请）、TCP 11010（组网）
```

`install-server.sh` 严格按顺序做四件事，任一步失败即中止：

1. **`server/scripts/deploy.sh`** —— 生成 `/etc/easytier/easytier.toml`（网络名/密钥本机随机生成，权限 600）、
   写 systemd 单元、启动内核并自检。可选环境变量：`PORT`（默认 11010）、`TLD_DNS_ZONE`（默认 `et.internal`）、
   `FORCE=1`（覆盖已有配置，先备份）。
2. **`server/mesh-tls/scripts/init-ca.sh`** —— 初始化组网根 CA 到 `/opt/mesh-tls`（RSA 4096 / SHA256；幂等：
   已有 `ca.crt`/`ca.key` 直接复用、绝不重建）。之后 `bootstrap_cert.py` 会按服务签专属子 CA（`/opt/mesh-tls/svc/<sid>`），
   访客连接后客户端只下载并安装**被批准服务**的子 CA，且逐张校验 SHA-256 指纹。
3. **安全模式收尾** —— 自动往 toml 补 `credential_file` 与 `[secure_mode] enabled = true, local_private_key = <随机>`，
   重启后核验进程存活，失败自动还原备份。没有这一步，面板签发的访客通行证不生效。
4. **`server/scripts/deploy-access-control.sh`** —— 装 `/opt/et-acl`（8899 面板，默认 HTTP，只监听组网地址）、
   `/opt/et-admit`（8443）、`/usr/local/bin/et-guest|et-watch`、iptables `ET_ACL` 链、首次生成管理员密码
   `/etc/et-acl/cred`（只显示一次，chmod 600）、每 3 分钟校一次的 cron。结束回显面板地址与自检结果。

装完后：

- 面板：**`http://<服务器组网IP>:8899`**（默认 HTTP；仅当部署时传了 `--tls-cert/--tls-key` 才是 HTTPS），
  账号 `admin`，密码 `cat /etc/et-acl/cred`
- 在面板「② 设备与服务 → 我的服务清单」登记要放行的服务
- 「① 入网准入」→「复制访客接入 JSON」发给访客 → 访客在客户端粘贴并点「请求准入」→ 你在面板点「同意」，
  在弹窗里勾选要放行的服务 / 组网 IP / 有效期 → 确认签发
- 访客点「连接」，看到「● 已连接」后客户端**自动在后台装好被批准服务的证书**，无需人工操作

> 升级已有部署：重跑 `install-server.sh`（或 `deploy-access-control.sh`）——默认先备份旧文件再覆盖为新版本；
> 想保留服务器上的现场版本就加 `--keep-local`。客户端同步换 v1.0。

### 2) 客户端（发给访客 / 自己留一份）

- **`client/EasyLink客户端-v1.0-安装程序.exe`**：双击 → UAC 确认 → 选目录 → 安装
  （桌面/开始菜单快捷方式、卸载入口、可选开机自启）。只覆盖程序文件，不动机器上已有的
  `%APPDATA%\EasyLink\config.json`（接入信息/通行证保留）。
- 访客拿到管理员发的接入 JSON（或一行地址）→ 粘贴 → 「请求准入」→ 批准后「连接」。

客户端 v1.0 要点：

- 内核加 `--no-listener`，不再和本机其它 EasyTier（如 QtEasyTier）抢 11010-11013；
- 「已连接」以内核真实握手日志为准（稳定 5 秒），连不上 / 内核退出时界面直接显示人话原因；
- 后台线程统一走主线程队列，界面不再随机卡死；审批等待用服务端给的相对时长，防本机时钟不准；
- **连上后自动在后台安装被批准服务的证书**（`certutil` 静默写系统受信任根证书区，已装跳过；下载后校验 SHA-256 指纹，不符即拒装）；
- 手动「安装证书」「刷新权限」入口保留。

### 3) 从源码重建客户端

需要 Windows + Python 3.11（带 tkinter）：

```bash
pip install pyinstaller pystray pillow
cd client/EasyLink-v1.0
# 把 easytier-core.exe / wintun.dll / Packet.dll / WinDivert64.sys 放进 payload/（见 payload/README-补齐二进制.txt）
python -m PyInstaller EasyLink.spec        # 产出 dist/EasyLink.exe
cp dist/EasyLink.exe payload/EasyLink.exe
python -m PyInstaller EasyLinkSetup.spec   # 产出安装程序 dist/EasyLinkSetup.exe
```

---

## 安全模型与边界（请务必读完，别对外宣称"绝对隔离"）

| 项 | 现状 |
|---|---|
| 只放行勾选的端口，其余全拒 | ✅ `ET_ACL` 上：访客 IP 仅放行勾选 TCP 端口，随后整 IP DROP + 默认 DROP；ICMP echo 单独放行；UDP 一律不通 |
| 空端口规则 | ✅ fail-closed（不会退化成整机放行） |
| 冒用服务器自身 IP | ✅ 已堵：`ET_ACL` 第一条 `-s 服务器IP -j DROP` |
| 冒用**其他成员** IP（别的访客/管理员固定 IP） | ⚠️ 源 IP ACL 挡不住，只能检测：`et-watch` 发现同一组网 IP 出现多个节点会推送「疑似冒用」告警。根治需"一客一网"，当前版本未做 |
| 看到组网内其他设备与 IP | ❌ 同一 EasyTier 网络内做不到（全网状，对端 peer 表/路由表可见）；`ET_ACL` 只管服务器自身 INPUT |
| 经公网 IP 绕过 | ⚠️ 云安全组只开 8443 / 11010 |
| 面板 / 准入服务自身加固 | 写操作同源校验（Origin==Host）+ 强制 `application/json` 防 CSRF；口令常量时间比较；`/bootstrap/*`、`/ca.*` 需管理员登录；数据文件原子写 + 损坏备份；iptables A/B 双链"先建后切" |

更详细的架构改造建议（域名网关 / 一客一网）见 `SKILL.md` 的权限边界一节，以及 [SECURITY.md](SECURITY.md)。

---

## 隐私与脱敏说明

本仓库是公开仓库，发布前已做统一脱敏：

- 文档、脚本示例与截图中的组网网段统一为 RFC1918 示例地址（`10.10.10.0/24`），不含任何真实部署的公网/内网 IP、主机名、账号或口令；
- 仓库内**不含**任何私钥、证书、`cred`、`data.json`、`join.key`、webhook 地址或服务器备份；
- 客户端 `defaults.json` 为全空模板；`docs/` 展示页只含静态演示数据，不连接任何真实服务器；
- 历史版本、补丁脚本、测试产物与旧包均未纳入本仓库。

如果你基于本仓库部署，请自行保管好 `/etc/et-acl/cred`、`/opt/mesh-tls`（根 CA）、`/etc/easytier/easytier.toml` 与 `/opt/et-admit/data.json`，不要提交到任何公开仓库。

---

## 文档索引

- `SKILL.md` —— 完整运维手册：部署、验证、权限边界、排障、坑位
- `server/references/access-control.md` —— 面板 / 准入 / 防火墙规则的操作手册
- `server/references/clients.md` —— 客户端接入协议与字段说明
- `server/references/pitfalls.md` —— 已知坑位与处理
- `server/references/protocols.md` —— EasyTier 协议、端口与中继背景
- `server/mesh-tls/SKILL.md` —— 组网自签证书体系（根 CA → 服务子 CA → 站点证书）
- `client/EasyLink-v1.0/使用说明.txt` —— 访客视角的客户端使用说明

---

## 版本

当前版本 **v1.0**，变更见 [CHANGELOG.md](CHANGELOG.md)。

## 许可证

[MIT](LICENSE)
