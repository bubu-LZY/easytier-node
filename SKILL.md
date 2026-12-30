---
name: easytier-private-node
description: Deploy a PRIVATE EasyTier node on a Linux cloud server (binary + systemd, no Docker), keep the network secret out of argv and logs, prove the overlay works end-to-end, force every transit/relay path to go through the server instead of any laptop or phone, and then use the overlay as the only SSH path by removing public port 22. Use this skill whenever the user says 自建 EasyTier 私有节点/自己的组网/搭建点对点组网/想用内网 IP SSH 上去/关掉公网 22/叠加网/overlay/et.net/10.x 地址/怎么让设备互联, mentions easytier-core, 私有接入点, 叠加网, 中继, 中转, relay, P2P 直连, 谁在转发, 远程桌面/RustDesk 画质糊 or 延迟高丢包, or hits SecretKeyError, network identity not match, "连上了但互相看不见", pingpong loss too much, "画质模糊是不是被中继搞的" - even when they never say EasyTier and only describe it as a VPN that lets devices reach each other. 也适用于：让别人临时加入组网 / 给外人开权限 / 准入审批 / 通行证 / 到期自动踢 / 访客只能访问某个端口 / 不让访客碰服务器文件 / 有没有管理面板 / 怎么让别人连进来 / 批准时勾选服务放行 / 默认全部端口拒绝 / 自动分配组网 IP / 接入信息定时轮换 / 修改网络主密码。
license: MIT
compatibility: opencode
metadata:
  opencode/autoinvoke: "false"
  version: "1.0"
---

# EasyTier 私有节点 + 叠加网当唯一 SSH 通道

在一台有公网 IP 的 Linux 云主机上部署**只服务自己的** EasyTier 节点，
然后把 SSH 从"公网 22 + 密码"迁移到"叠加网 10.x + 密钥"。

整套流程：**预检 → SSH 基线 → 凭据 → 部署 → 五级验证 → 客户端接入 → 关公网 22**。

> ⚠️ **本技能只做私有节点**：目标是「我的设备 + 这台服务器」的小型私有叠加网，
> 绝不做公共开放中继（任何人连上 11010 就能借道转发、无鉴权）。
> 端口展开表、安全组填法、无密钥中继风险、IP 白名单为何无效、et.net 泛解析
> 等背景见本技能 `references/protocols.md` 与 `references/pitfalls.md`，
> 本文档**自包含**，不依赖任何其它技能包。

## 工作方式（不可协商）

- **能测出来的不要问。** 问用户之前先跑一条命令。只问两类：意图，以及必须人肉操作的
  （云控制台、手机界面）。
- **一个阶段一个阶段做。** 每节结束停下，报告 ✅ 完成标志，等确认再继续。
  一口气跑完再排错是无效的——第三步坏掉和第八步坏掉看起来一模一样。
- **隐私是硬约束。** 密钥、口令、私钥、含第三方 IP 的原始日志，一律不得出现在
  对话、日志、截图里；只报长度、计数、指纹。**交付信息卡里只给密钥的文件路径，
  不给值。** 用户自己要密钥时，让他自己 `grep`，不要替他读出来贴进对话。
- **不要编造参数，也不要信 help 文本。** 标了"实测"的结论有几条与 `--help` 相反，
  换机器前在该机器上复验一次。
- **验证失败先诊断，不要重启服务"试试看"。**
- **中转只允许落回服务器。** 每台客户端都要写 `relay_network_whitelist = ""`，服务器保留
  白名单（§4b）。设备被选成转发方是画质糊、掉速、吃电量的常见来源，而且**服务器改不了
  别人的转发行为**——只在服务器上配一次等于没配。
- **改完要复验"生效配置"，不是复验文件。** `easytier-cli -o json node` 的 `.config`
  才是运行时真相（§4b 末尾）。

## 0. 形态确认（不能省）

| 形态 | 启动特征 | 用不用 |
|---|---|---|
| **私有节点** | `--private-mode true --relay-network-whitelist X --network-name X --network-secret Y` | ✅ **本技能唯一支持的形态** |
| 公共开放中继 | 不带 `--network-name` | ❌ 不在本技能范围，会给陌生人白嫖带宽 |

用 `question` 工具一次问完：**云安全组是否可改**、**是否真公网 IP（不是 CGNAT）**、
**是否已装 Docker**、**这台机器还有谁在用**、**打算接入哪些设备**。

> 🔓 **最常见的事故**：用户说"自建服务器"实际要私有接入点，而照抄公共模板就开出了一台
> 无鉴权中继。**选错形态不会报任何错**，所以这一步不能省。

**为什么用二进制 + systemd 而不是 Docker**：本流程要用 `--config-file` 把凭据
放进 600 权限的 TOML（见 §3），这在 Docker 里要额外挂 volume 容易被忽略；
且节点要建 TUN 设备（`-d`），`--network host` 下容器化没有额外收益。模板见
`references/protocols.md` §3（**用本技能 references 里的那份**，已带上凭据文件与
`--console-log-level` 的正确姿势）。

## 1. 预检

```bash
PORT=11010 bash "<skill 目录>/scripts/preflight.sh"
```

额外必查两项（脚本已含，判读时强调）：

```bash
# 有没有真公网 IP（决定要不要 --mapped-listeners）
curl -fsS -m 8 https://ifconfig.me; echo
ip -4 addr | grep -c "$(curl -fsS -m 8 https://ifconfig.me 2>/dev/null)"   # 0 = 必须加

# hairpin 自回连对照（决定本机测试结论可不可信）
timeout 3 bash -c 'exec 3<>/dev/tcp/<公网IP>/22' && echo "hairpin 可用"
```

- hairpin 可用 → 后面所有"本机自测"结论可信，验证能省很多事。
- hairpin 不可用 → 本机自测结论**一律作废**，只能靠外部探测。

> 坑：`curl ifconfig.me` 只证明**出方向**通，跟入站可达毫无关系。

## 2. SSH 基线（先修，再碰 EasyTier）

**这一步排在组网之前。** 云主机出厂状态就是 22 对 `0.0.0.0/0` 开、root 可密码登录、
无 fail2ban。实测见过一台机器 `Failed password` 累计数千次，而主人在精挑细选
EasyTier 该开哪些端口。

按顺序做，**每步看到实际输出再进下一步**：

1. 只读体检（**只报计数，不要贴带来源 IP 的原始日志**）：
   ```bash
   sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|maxauthtries|port)'
   systemctl is-active fail2ban; grep -c "Failed password" /var/log/auth.log 2>/dev/null
   wc -l /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null
   ```
2. **确认云控制台带外通道（VNC / OrcaTerm）真能到登录提示。** 这是最后的救命通道。
   注意它**不走 sshd**，所以 `PasswordAuthentication no` 管不到它——实测云控制台里
   `ubuntu` 登录 + `su` 到 root 是可用的，日志特征是 `su[pid]: session opened for user root`
   **没有 `sshd` 前缀**。这能解释"我明明能用密码进去"和"SSH 却登不上"看似矛盾的现象。
3. 装并启用 fail2ban。关键是 `ignoreip` 要把**用户当前出口 IP** 也加进去，
   否则改配置时把自己关在门外；jail 用发行版默认配置即可。
4. **先证明密钥能登录**，新开一个会话试，**原来的会话全程不要关**。
   ⚠️ 绑定云厂商的 SSH 密钥 **≠** 关闭密码登录，它只是往 `authorized_keys` 追加公钥。
   实测踩过：云平台自动写入 `PasswordAuthentication no` **且**追加了一把
   `ssh-rsa ... skey-xxxxx` 公钥，**但那把私钥不在用户手上** →
   密码进不去、密钥也进不去，只有改动前建立的老会话还活着。
   **绑定完必须问用户"你手上有没有对应的私钥"**，没有就先恢复密码登录（见下）。

### 2b. 临时恢复密码登录的正确姿势

需要临时开回密码时，用**排序靠前的 drop-in 覆盖**，不要去改云平台生成的文件
（cloud-init 可能在实例重建时写回）：

```bash
# /etc/ssh/sshd_config.d/00-restore-password-auth.conf   （00- 排在 50- 前面）
PasswordAuthentication yes
```

> **为什么 `00-` 有效**：OpenSSH 对每个参数取**第一个**读到的值，
> `sshd_config.d/` 里的文件按字典序读取，所以 `00-` 优先于 `50-cloud-init.conf`。

改完 `sshd -t && systemctl reload ssh`（**reload 不 restart**，不断开已建会话）。
验证完密钥登录后删掉这个文件即可。

## 3. 凭据（**本技能最重要的增量**）

`bash "<skill 目录>/scripts/deploy.sh"` 会自动完成这一整节。核心规则：

| 规则 | 原因（都是实测） |
|---|---|
| 凭据放 **600 权限的 TOML**，`--config-file` 读 | `ExecStart` 里的密钥会出现在 `ps` 和 `systemctl status` 的展开结果里 |
| **加 `--console-log-level warn`** | 默认 info 级别会把**完整配置含 `network_secret`** 打进 journald |
| 密钥**只用字母数字** | 带 `$ ! " '` ` 会��� shell 吃掉，症状是"配置看着对但连不上" |
| 在**服务器本机**生成 | 不经过聊天工具、不经过剪贴板 |
| 交付时**只给文件路径**，不给值 | 路径 mode 600，值不落对话 |

```bash
# 指纹法：只报指纹，不报值
umask 077
printf 'network_name: %s\n' "$(tr -dc 'a-z0-9' </dev/urandom | head -c 12)"
printf 'secret 指纹  : %s (%d 位)\n' \
  "$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 | sha256sum | cut -c1-16)" 24
```

### 3b. v2.6.4 的 `--config-file` 会**静默丢弃**部分字段

**实测**：`--config-file` 读 TOML 时，以下字段**读了但没生效，且不报任何错**：

| 字段 | TOML 里能否生效 | 怎么绕 |
|---|---|---|
| `peers` | ❌ **被丢弃** | 必须走命令行 |
| `rpc_portal` | ❌ **被丢弃** | 必须走命令行 |
| `rpc_portal_whitelist` | ❌ **被丢弃** | 必须走命令行 |
| `mapped_listeners` | ✅ 生效 | — |
| `private_mode` | ✅ 生效 | — |
| `relay_network_whitelist` | ✅ 生效 | — |
| `tld_dns_zone` | ✅ 生效 | — |

**推论：任何要传给客户端的 `peers` 永远不能只写在 TOML 里。**

### 3c. 密钥泄漏后的处置

一旦 `network_secret` 进了 journal 或对话，**必须轮换，不是"就算了"**：

```bash
# 1) 改 TOML 里的值（三处同步：节点 + 每台客户端）
# 2) 重启节点
systemctl restart easytier
# 3) 轮转并真空回收 journal（否则压缩包里还是明文）
journalctl --rotate && journalctl --vacuum-time=1s
# 4) 残留检查：应为 0
journalctl --no-pager | grep -c 'network_secret'
# 5) 临时验证文件 shred 掉
shred -u /tmp/verify.toml
```

> 本技能实战中密钥确实泄漏过一次（core 把完整配置打进 journal），
> 轮换 + vacuum + shred 三步做完，`grep -c 'network_secret'` 归零。

### 3d. v2.7.0 的配置键变更（升级前必读）

2.7.0 把 `[flags]` 段**严格化**了：不认识的键直接抛
`failed to load config ... failed to parse flags`，服务反复重启起不来。

实测被移除的两个键：

| 2.6.4 的写法 | 2.7.0 的结果 | 正确做法 |
|---|---|---|
| `[flags] rpc_portal = 15888` | 解析失败 | 删掉，改用 `Environment=ET_RPC_PORTAL=127.0.0.1:15888` |
| `[flags] rpc_portal_whitelist = "..."` | 解析失败 | 删掉；rpc 只绑 127.0.0.1 就不需要白名单 |

`private_mode` / `relay_network_whitelist` / `tld_dns_zone` 仍然有效。

**升级纪律（每步可回滚）**：

1. 备份二进制到 `/var/backups/easytier/easytier-core-<旧版本>`
2. 用 `systemd-run --on-active=5 /usr/local/bin/et-upgrade` 执行，**不要在前台 restart**
3. 脚本顺序：换二进制 → 改配置 → 重启 → **等对端回来** → 失败则还原再重启
4. **只有「对端回来」才算成功**。`is-active` 为 active 但零对端，等于失败

> 实测：直接换二进制后服务反复重启，日志只有一行 `failed to parse flags`。
> 只看到 systemd 报 failed 很容易误判成"二进制不兼容"，实际是配置键不认识。

## 4. 部署

```bash
bash "<skill 目录>/scripts/deploy.sh"
```

脚本行为：探测公网 IP 与 NAT → 本机生成凭据写 600 TOML → 写 systemd unit
（`--config-file` + 命令行补 `rpc_portal`/`rpc_portal_whitelist`/`--console-log-level warn`）
→ daemon-reload → enable+start → 30 秒健康检查 → **失败自动回滚**。

部署后确认这几条生效（脚本已查）：

```bash
ss -lntu | grep 11010                      # tcp+udp 都在
tr '\0' ' ' < /proc/$(pgrep -x easytier-core)/cmdline | grep -q 'network_secret' \
  && echo "警告：密钥在 argv 里" || echo "OK：argv 不含密钥"
sshd -T >/dev/null 2>&1                   # 与 22 无关，只为确认 shell 正常
```

必须带的参数（少一条就有实际风险）：

| 参数 | 为什么 |
|---|---|
| `--config-file <600 TOML>` | 凭据不进 argv、不进日志 |
| `--console-log-level warn` | **防止 core 把完整配置打进 journald** |
| `--rpc-portal 15888` + `--rpc-portal-whitelist 127.0.0.1/32,...` | **必须两个一起、且都在命令行**（TOML 里会被丢）。实测 `-r` 单独用会绑 `0.0.0.0`，与 help 文字不符 |
| `--private-mode true` | 拒绝 foreign network |
| `--relay-network-whitelist <网络名>` | 只给自己的网络转发 |
| `--mapped-listeners tcp://<公网IP>:11010` | NAT 型云主机不加会公布连不回来的地址 |
| `--tld-dns-zone et.internal` | `et.net` 是真实公网域名且泛解析，隧道一断就把请求送给陌生人 |
| `-d` | **dhcp 自动拿 10.x**，不是 daemon。私有节点需要它才能被 SSH 到 |
| `LimitNOFILE=1048576` | 默认 1024，连接数上到就拒新连接 |
| `NoNewPrivileges=true` | 进程已 root，不靠提权；加这行不影响建 TUN |

顺带做（`deploy.sh` 已含）：

```bash
# journald 容量上限——core 的日志增长快
echo 'SystemMaxUse=200M' > /etc/systemd/journald.conf.d/10-cap.conf
systemctl restart systemd-journald
```

## 4b. 中转策略：全网只让服务器当转发方（默认就要做）

**要解决的问题**：打洞失败时，EasyTier 会把网内**任何**节点当转发方。笔记本/手机被当成
转发方 = 吃它的上行带宽和电量，而且路径变成「A→某台设备→B」这种不可控的链路——
远程桌面画质糊、传文件突然掉速，多数是这里来的。

**判据只有一个，别看错**：

```bash
easytier-cli -o json route    # 看 next_hop_ipv4
#   "-"      = 本机自己
#   DIRECT   = 与该目标已 P2P 直连，没有中转
#   10.x     = 下一跳是那台设备 —— 它正在当中转方（要治的就是这个）
```

`peer` 表里某行显示"中继"，说的是「**到**这台设备的链路被中继」，不是「这台设备在转发」。
把这两件事混了就会去冤枉错的那台机器（实测踩过，见 `pitfalls.md` E3）。

**策略落点**：转发权是**每台节点自己的开关**，服务器改不了别人的行为，所以必须逐台设。

| 角色 | `[flags]` 写法 | 效果 |
|---|---|---|
| 服务器（唯一枢纽） | `relay_network_whitelist = "<网络名>"` | 只给自己的网络转发（deploy.sh 已写死） |
| 每台客户端 | `relay_network_whitelist = ""` | 谁都不转发 → 中转只能落回服务器 |
| 每台客户端 | `need_p2p = true` | 主动把每一对谈成直连，压根不需要中转 |
| 所有节点 | **绝不写** `latency_first = true` | 它会按延迟把中转从服务器改道到设备上（E4） |

**`""` 这个写法的依据**：2.6.4 `--help` 原文 *"if this parameter is empty, forwarding is
disabled"*；官方共享节点文档给的"不转发数据"写法就是把这个白名单置空。
实测 `--config-file` 读 `relay_network_whitelist = ""` 不报错，且能在
`easytier-cli -o json node` 的**生效配置**里看到那个空值。**但"真的不转发"这个行为
必须在新环境复验一次**，不要只信文字（本技能的纪律）。

**⚠️ 反直觉的风险：关客户端转发可能造成黑洞。** 路由是各节点本地算的，源节点仍可能把
一个**已声明不转发**的设备选成下一跳——结果不是回落到服务器，而是**直接不通**。
所以：

1. **一次只改一台**，改完当场验；
2. 每台客户端都跑 `RELAY=<服务器10.x> bash scripts/relay_check.sh`（不是只在服务器上跑）；
3. 再跑连通矩阵 `ping -c 20` 打全网每个 `10.x`，**0% 丢包**才算过；
4. 真出现黑洞就把那台的白名单改回 `"<网络名>"`，单独查那一对为什么被选中。

**验证只看生效配置，不看文件**：`easytier-cli -o json node` 的 `.config` 字段是解析后的
运行时配置。TOML 文件写得对但被 `--config-file` 静默丢弃是本项目踩过的坑（A1），
文件对 ≠ 生效对。

`deploy.sh` 会把上面这段写成 `/etc/easytier/client-relay-policy.txt`（644，不含密钥），
直接抄给每台客户端即可；`verify.sh` 的 4b 段会自动审计本机是否合规。

## 4c. "画面糊 / 延迟高"先分三层归因，不要一上来改中转

| 层 | 判据（都在源节点上测） | 归因 | 修法 |
|---|---|---|---|
| 1 端到端链路本身 | `ping -n 20 <目标10.x>` 的延迟与丢包（Windows 用 `ping`，别用 `-c`） | 丢包 >1% 就是这一层，**跟谁中转无关** | 降分辨率/帧率、缩放大一点；链路本身是蜂窝/远端 Wi-Fi 就只能忍 |
| 2 叠加网把谁当中转 | `easytier-cli -o json route` 的 `next_hop_ipv4` | 出现设备 = 走了不该走的路 | 本节 §4b 的策略 |
| 3 远程桌面自己 | 会话连的是哪个地址端口（`Get-NetTCPConnection`）+ 它自己的日志 | 两种：**它自己的中继层**（`rendezvous_server` 是公网免费服务器 / 用 ID 连），**它的画质策略**（编解码、4:2:0、ABR、缩放、版本） | 用叠加网 `10.x` 直连而不是用 ID 连；或自建 RustDesk Server；画质档按下面四条排 |

**别跳过第 1 层**：`relay_network_whitelist` 只决定"谁来转发"，不能凭空造出带宽，
也治不了目标设备自己那条 200ms/10% 丢包的接入链路。实测见过"链路直连 12ms 0 丢包
却仍然喊糊"的案例——那种情况改中转策略是白费。

### 取证工具（别靠猜）

**Windows 发起端**一条命令跑完前两层 + 第 3 层的连接形态：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/quality_probe.ps1 `
  -Target <对端10.x> -Seconds 60 -RelayHostHint <服务器10.x>
```
它报：会话实际连的地址/端口（有没有走工具自己的中继）、ICMP 丢包与 RTT 分布、
由叠加网卡字节增量算出的**实际码率**、以及 `next_hop` 是谁。
画面静止时码率接近 0 是正常的（只发变化帧）——**要量码率就一边让远端动一边采**。

**第 3 层的证据在远程桌面自己的日志里**（RustDesk 在 `%APPDATA%\RustDesk\log\`）：

```bash
L=$(ls -t "$APPDATA/RustDesk/log"/*.log | sed -n '2p')   # 1 往往是空壳，取第 2 新的一份
grep -ao 'supported_encoding:.*' "$L" | tail -1                          # ★ 对端能不能 4:4:4
grep -ao 'new video handler for display #0, format: [A-Z0-9]*' "$L" | tail -1  # ★ 实际在用哪个
grep -a 'Set fps to' "$L" | tail -5                                      # ★ ABR 在降规格
grep -ao 'version: "[0-9.]*"' "$L" | tail -1                             # ★ 两端版本是否一致
```

**最容易翻案的一条**：日志里 `i444: { h264: false, h265: false, vp9: true, av1: true }`
= 对端**只有 VP9/AV1 能做 4:4:4**。此时若 `codec-preference` 写死 h265，画面就是
**4:2:0**（色度水平减半），表现正好是"网络全绿但文字发虚、细线带彩边"。
解法是把编解码改成 VP9（或 AV1）**并勾 i444/4:4:4**，跟 EasyTier 一点关系都没有。

**第 3 层四个旋钮按影响排序**：① 编解码 + i444 ② ABR（关自适应 / 改"图像质量优先"，
日志出现 `Set fps to 13` 就是它在降）③ 缩放（本机 Windows 缩放 150% 之类 + 窗口非 1:1
→ 整幅重采样；用全屏 + 原始大小）④ 两端版本一致（版本差会改变编解码协商与画质策略）。

## 5. 验证（五级阶梯，4/5 级不能跳）

```bash
PORT=11010 CONTAINER_NAME= CLIENT_TEST=0 bash "<skill 目录>/scripts/verify.sh"
```

> 二进制部署没有容器日志，`CONTAINER_NAME=` 传空串跳过取日志那一项；
> `CLIENT_TEST=0` 因为真实客户端测试要在客户端机器上做（见 §6）。

| 级 | 内容 | 失败说明 |
|---|---|---|
| 1 | `ss` 看到 tcp+udp 监听 | 进程没起来，看 journal |
| 2 | 本机 loopback 能连 | 只证明内核监听正常 |
| 3 | 公网 IP 能连 + 已知开放端口对照 | 对照也失败 → hairpin 不可用，本级作废 |
| 4 | 外部探测 + 服务端日志出现陌生 IP | 安全组没放行 |
| 5 | **真实客户端建链，peer 表出现 `10.x` 且 tunnel 列有协议** | 握手层问题 |

**反向验证**（"该关的确实关着"）：

| 端口 | 期望 |
|---|---|
| `15888` / `15999` | **False**（v2.6.4 默认 RPC 白名单已是 loopback，但仍要显式配 + 实测） |
| `11011` / `11012` / `11013` | False（没监听就别放行） |
| `22` | §7 之前按现状，§7 之后应 False |

**服务端自证数据**（这几条比配置更能说明问题）：

```bash
easytier-cli --rpc-portal 127.0.0.1:15888 peer     # 应出现自己的 10.x 和客户端
ip -4 addr show tun0                                  # 节点拿到 10.x
```

## 6. 客户端接入

### 6a. 交付信息卡（**卡里绝不放密钥值**）

```
接入点地址      : tcp://<公网IP>:11010        （家用/办公宽带可再加 udp://）
网络名          : <name>                      （不是秘密，可明文）
密钥所在路径    : <path>  mode 600             ← 值不出现在这里
本节点叠加地址  : <10.x/24>
转发策略        : 客户端一律 relay_network_whitelist = ""（设备不转发），
                  中转只允许落回服务器（见 §4b + /etc/easytier/client-relay-policy.txt）
P2P 策略        : 客户端 need_p2p = true；任何节点都不要 latency_first
DNS 后缀        : et.internal
人类需要做的    : 每台客户端填 名称 + 密钥 + 接入点 + 勾 DHCP，再补上面两行 [flags]
```

各设备的具体填法（含**移动端必须纯 TCP**）见 `references/clients.md`。

### 6b. 命名术语（用户会反复问这两组，答错会引发返工）

| 用户说 | 指的是 | 一句话解释 |
|---|---|---|
| **叠加网 / overlay / 内网地址 / 10.x** | EasyTier 在加密隧道里创建的虚拟网段 | 只存在于隧道内，**公网上找不到**；想访问它，前提是你的设备已在网内 |
| **P2P 直连** | 两台设备之间直接传 | **连接是成对独立的**：A↔B 直连、B↔C 中继，这三句可以同时为真 |
| **中继 / 中转 / relay** | 经第三台节点转发 | 端到端**照样加密**，只是多一跳；打洞失败时的兜底 |
| **"我看到 X 是中继"** | 说的是「**到 X** 的那条链路被中继」 | **不等于 X 在当转发方**。谁在转发只看 `route` 的 `next_hop_ipv4`（§4b）。冤枉错的对象会白改一整轮配置 |
| "以后我是不是必须开 EasyTier 才能连" | 是，但 EasyTier 客户端**本身就是那个 VPN** | 它是后台常驻服务，连接状态看 `peer` 表在不在，不用每次"打开" |

## 6c. 访问控制三件套（谁能进 / 能碰什么 / 拿什么权限）

前面几节解决「我的设备互连」。这一节解决「**外人临时加入**」。

```bash
bash "<skill 目录>/scripts/deploy-access-control.sh" \
  --public-ip 43.x.x.x --bind <服务器地址> \
  --tls-cert /opt/mesh-tls/certs/panel.crt \
  --tls-key  /opt/mesh-tls/certs/panel.key
```

不给 `--tls-cert/--tls-key` 时面板是明文 HTTP；给了就自动变 HTTPS（端口不变，
设备端只需信任一次根 CA）。证书由 `mesh-tls` skill 签发。

面板同时是**证书分发点**（走 HTTPS，从 HTTPS 页面点下载不会被浏览器拦截）：

```
http://10.10.10.1:8899/ca.crt             → 强制下载 EasyTier-CA.crt（需管理员登录）
http://10.10.10.1:8899/ca.der             → DER 格式
http://10.10.10.1:8899/ca.mobileconfig    → iOS 描述文件（Safari 弹出安装）
```

这三个路径**不需要登录**（证书是公开信息），且只读 `/srv/ca`（私钥不在该目录）。

> 踩过的坑：把 http:// 的证书链接放在 HTTPS 页面里，Edge 会静默拦截混合内容下载，
> 用户点了没反应也不报错。证书下载必须与页面**同源**或走 HTTPS。

> ⚠️ **「地址与证书」里的每一行都必须是组网地址（如 `10.10.10.1`），不能是
> `0.0.0.0`，也不能只给公网 IP。** 实测事故：面板以 `ACL_BIND=0.0.0.0` 监听
> （监听所有网卡是对的），旧代码把 `SELF_IP` 直接回退成 `BIND`，于是整页链接
> 变成 `https://0.0.0.0:8899` —— 那是「未指定地址」，浏览器一个都打不开；
> 而管理员日常又只在组网里访问，等于这一页全废。
> 现在的取值顺序是：`ACL_SELF_IP` → `easytier.toml` 的 `ipv4` → `tun0` 上的地址，
> 都读不到才回退 BIND（部署脚本已把 `ACL_SELF_IP=$BIND_IP` 写进 unit）。
>
> **公网那一组链接直接不生成。** 面板和业务端口大多没做公网映射，列
> `https://<公网IP>:<端口>` 只会造出一堆点不开的死链；整页只保留一个
> 真正需要的公网信息——「给访客填的对端地址 `tcp://<公网IP>:11010`」。

装完得到四个组件：

| 组件 | 地址 | 作用 |
|---|---|---|
| `et-acl` 面板 | `http://10.10.10.1:8899`（组网地址，默认 HTTP） | IP+端口级规则、保护 IP、访客文件、操作审计 |
| `et-admit` 审批 | `https://<public-ip>:8443` | 申请 → 审批 → 签发凭据 |
| `et-guest` | CLI | SFTP-only 访客账户（无 shell / 无 sudo / chroot） |
| `et-watch` | cron 每 3 分钟 | 新设备接入告警 |

### 面板的目录结构（新版，别再平铺）

不要把十几张卡片平铺成一长条 —— 实测用户会明确抱怨「没有目录、没有 tab、配置层级不合理」。
`scripts/acl-panel/index.html` 已重排成**左侧固定目录 + 7 个分组页**，目录本身按三层模型组织：

| 分组 | 层级 | 内容 |
|---|---|---|
| 总览 | 工作台 | 统计、在线设备、快捷操作（一键跳到对应层） |
| ① 入网准入 | 第 1 层 | 时变接入信息、准入审批（**点同意弹 iframe 配置面板**）、通行证 |
| ② 设备与服务 | 第 2 层 | **已批准准入 · 改权限**、服务清单（可从监听端口一键生成）、已准入设备勾选放行、默认策略 |
| ③ 高级端口规则 | 第 2 层 | 手工规则列表、新增规则（IP 从下拉选）、本机暴露面 |
| ④ 账户权限 | 第 3 层 | 访客 SFTP、保护名单 |
| 地址与证书 | 工作台 | 地址备忘（业务地址由服务清单动态生成）、根证书 |
| 操作日志 | 工作台 | 最近 20 条变更 |
| 设置与原理 | 系统 | **网络主密码查看与变更**、全局默认策略、改登录密码、三层说明 |

**v5 的准入模型（别再退回旧做法）**：批准 ≠ 放行端口。点「同意」弹出
`/approve.html`（iframe）面板，管理员在**同一个弹窗里**一次配好四块：
「准入端口（勾服务）/ 组网 IP / 准入有效期 / 常用设置」，确认后才签发通行证；
不勾任何服务 = 所有端口都拒绝。
清单里没有的端口可以在弹窗的「临时放行端口」框里直接填（如 `8791`），
批准时会一并登记成服务并参与授权，不必先退出去建服务。
绝不能用一连串 `prompt()` 逐个问 IP、端口——用户当时没法勾选，这正是旧流程被否掉的原因。

- **组网 IP 自动生成（散列分配，不连号）**：弹窗打开时调 `GET /api/admit/next-ip`
  预填一个空闲地址（只预览、不占用），管理员可以直接手改、点「重新生成」，或清空 =
  继续自动分配。提交时 `mesh_ip` 传到 `POST /api/approve/<rid>`；
  `validate_manual_ip()` 在 **签发凭据之前**校验网段、自身 IP、在线节点、已分配地址，
  冲突返回 400，不会留下孤儿通行证。
  分配算法（`admit.py::_ip_priority`）：用部署时随机生成的 `join.key` 做 HMAC-SHA256，
  给网段内每个空闲尾号算一个稳定优先级，取优先级最高者。效果是——
  **尾号在整个网段里跳跃分布（如 .24 → .7 → .242 → .174），不再 .2/.3/.4 连号**，
  别人拿到一个地址推不出下一个；但密钥+网段+尾号相同则结果恒定，
  所以「预览」与「批准」拿到同一个 IP，不会漂移。密钥随机 ⇒ 换服务器顺序也不同，
  部署者之外的人无法枚举地址池。已释放/过期的地址回到池子后可被再次分配。

- **关于"绑定 MAC / 本地 IP"的请求（明确不做）**：EasyTier 是 tun 上的三层加密隧道，
  服务器只看到「源 IP = 下发的 mesh_ip」，看不到访客的物理网卡 MAC，也看不到其内网 IP
  （经过 NAT/隧道只剩公网出口）。让客户端上报 MAC 只是可随意伪造的声明值。
  强行按 MAC/本地 IP 校验会大量误判（Windows/iOS 随机 MAC、换网卡、WiFi 切流量、
  NAT），误伤自己人又拦不住冒用者。真正有效的身份绑定是三样已有的东西：
  **一机一密的 credential（可单独吊销）+ ACL 按 mesh_ip 默认拒绝 + 各业务系统自己的密码**。
  同理，"扫描/隔离"要讲清边界：服务器 ET_ACL 只挂在自身 INPUT 链，
  只守得住"谁能访问服务器"，管不到节点之间经 EasyTier 的 P2P 横向流量；
  节点互相扫描只能靠各自系统防火墙（默认即拒绝局域网入站）。
  保护 IP（服务器自身/管理端）是全端口放行的救援通道，是否收缩为"只放必要端口"
  由管理员权衡，不默认改动。
- **有效期按小时计**：快捷 1 小时 / 1 天(24) / 30 天(720) / 半年(4320) / 1 年(8760)，
  数字框可直接手写任意小时数（支持小数，下限 5 分钟、上限 8760 小时），
  前端换算成秒传给后端。面板工具栏的下拉只是弹窗的**默认值**，弹窗里随时能改。
- 批准后地址随通行证下发，设备自动进「设备与服务」列表，之后还能随时改勾选。
- **批准之后改权限的入口只有一个地方**：「② 设备与服务 → 已批准准入 · 改权限」。
  它按**准入服务里 status=approved 的申请单**列行（不是按 `managed`），所以即使
  当初批准时没拿到组网 IP、设备没进「已准入设备」表，也照样能在这里找到它。

改这个模板时的硬性约束：

- **只加外层结构和 `data-group` 属性，不要动任何原有 DOM id、事件绑定和 `render*()` 函数**。
  业务 JS 原样保留，导航逻辑放进**独立的第二个 `<script>`**；否则 `renderAll()` 会静默失效。
- 分组用 URL hash 切换（`#admit` / `#rules` …），可深链、刷新后停在原分组；窄屏自动变横向 tab 条。
- 全局「访问模式」下拉挪到设置页，但页头留一个只读徽标 + 跳转按钮 —— 这种安全开关不能藏起来。
- `index.html` 是服务启动时一次性读进内存的（`HTML = open(...).read()`），
  **改完必须 `systemctl restart et-acl`**，光刷新浏览器看不到新界面。
- 自检：`grep -c 'id="mode"' index.html` 必须等于 1；8 个 `data-group` 值要与 `data-go` 完全一致；
  `index.html` 的两段 `<script>` 和 `approve.html` 的一段都要过 `node --check`。
- `approve.html` 由 `app.py` 以 `GET /approve.html` 提供（同源、同样要 Basic 凭据），
  部署脚本必须把它一起装到 `/opt/et-acl/`，否则点「同意」会是一个空白 iframe；
  它和 `index.html` 一样是启动时读入内存，改完也要重启 `et-acl`。

### 三层模型（用户问「这有什么用」时按这个讲）

1. **能不能进组网** → EasyTier 凭据（`easytier-cli credential generate --ttl N`）
2. **进来能碰哪些端口** → 「设备与服务」里勾选服务（自动生成 `scope=only` + multiport 规则）；
   **没勾选就一个端口都不放行**，`apply_rules()` 对每台已准入设备都有强制 DROP 兜底
3. **能拿什么系统权限** → `etguest` 账户

**root 是操作系统概念，网络层给不了也收不回。** 只能靠第三层「不给入口」：
不在 sudo 组、shell 是 nologin、`Match` 块强制 `internal-sftp` + `ChrootDirectory`。

### 硬性前提（少一条就不成立）

- 服务端必须开 `[secure_mode]`，否则凭据形同虚设
- **安全模式要求全网一致**：实测 2.6.4 与 2.7.0 都不支持单向兼容
  （安全客户端连不上普通服务端，反之亦然）
- 审批端口必须在云安全组放行
- 访客入网只需「网络名 + 凭据」，**永远不要给 network_secret**

### 实测数据（可直接引用）

| 项 | 结果 |
|---|---|
| 凭据入网（无 network_secret） | 成功，对端表出现新 IP |
| TTL 到期 | 60 秒票在第 65 秒自动消失 |
| 凭据吊销 | `revoke` 后立刻失效 |
| 访客账户 shell | 拒绝：`This service allows sftp connections only` |
| 访客账户 chroot | `ls /` 只能看到自己的 `/files` |
| 访客端口转发 | `-L` 通道被拒，穿不了流量 |

### 内网服务的 HTTPS 证书

面板 8899、密码库 8223、Trae 网关 8791 都已改用同一套自签 CA（`mesh-tls` skill）。
Web 终端 7681 是**可选组件**：不需要就不要启用；若停用，记得同步清掉自检项、面板地址备忘和端口预设里的 7681。
换服务器或新增服务时，用 `mesh-tls` 的 `issue.sh` 签发，**不要为每个服务各建一套 CA** ——
那样每台设备要装 N 次证书。

**给 AI 智能体 / 程序调用**：自签 HTTPS 只对信任了 CA 的浏览器/手机有效；
Electron/Node/Go 打包的智能体用自带 CA 列表，连自签 HTTPS 会报"添加模型失败"
（详见 mesh-tls T16）。这种用途另开一个只绑组网 IP 的 HTTP 反代入口
（例如 `http://<组网IP>:8790/v1` → 回环 `127.0.0.1:8791`），
base URL 填到 `/v1`；明文只在加密隧道内跑，公网连不上。
注意 OpenAI 兼容路径是 `/v1/chat/completions`（复数），单数 404。
改 Caddyfile 后若是 `admin off` 必须重启容器才生效（T17）。

### 详细操作手册

见 `references/access-control.md`——那份写给**不懂技术的人**，
覆盖四个问题：怎么访问端口 / 我该怎么做 / 在哪管理 / 用户怎么接入。

## 7. 迁移 SSH 到叠加网（**顺序是纪律，不是建议**）

**这是本技能最有价值的一节。一次做错会把自己锁在外面。**

### 为什么这条路更安全

```
旧: 互联网 ──> 22 端口(root+密码, 公网可达)  ← 24h 自动爆破
新: 互联网 ──> 11010(加密隧道) ──> tun0 ──> 22
```

叠加网里的密码只对**已拿着 24 位随机密钥进到网内的人**有效。公网上只剩一个
加密隧道入口，没有明文密码可猜。

### 7a. 先证明这条路能用（**不能在验证前关 22**）

```bash
# 1) 节点侧：叠加网 IP 上 SSH 是否在监听
ip -4 addr show tun0                                    # 拿到 10.x
timeout 4 bash -c 'exec 3<>/dev/tcp/<10.x>/22' && echo "叠加网 SSH 通"

# 2) 客户端侧：必须开一个**新终端**真连一次
ssh root@<10.x>                                        # 或 <公网IP>，现在还能用
whoami && hostname
```

> 🔓 **实测必知**：**已建立的 TCP 连接不受云安全组规则变更影响**（连接跟踪表）。
> 所以关掉 22 之后"我当前还能用"是假象——那是因为连接早就建好了。
> **判断标准只有一个：关 22 之后有没有开过新会话并成功。**

### 7b. 再关公网 22

只能人肉操作（云控制台），规则给用户：

| 协议 | 端口 | 来源 | 动作 |
|---|---|---|---|
| TCP | 11010 | 0.0.0.0/0 | ✅ 保留 |
| UDP | 11010 | 0.0.0.0/0 | ✅ 保留 |
| TCP | 22 | 0.0.0.0/0 | ❌ **禁用/删除** |

**为什么关 22 不影响叠加网**：叠加网的包是从隧道里解出来的，长在 `tun0` 上，
**根本没经过云网络的 22 端口**，安全组看不见它。实测 `tun0` 与 `eth0` 地址完全独立。

### 7c. 兜底（关 22 前必须确认三条都可用）

| 通道 | 依赖 | 说明 |
|---|---|---|
| 腾讯云控制台 VNC / OrcaTerm | 云平台认证 | **不走 sshd**，`PasswordAuthentication` 管不到 |
| TAT 云助手 | `tat_agent` 在跑 | 控制台网页里直接执行命令，完全不经 SSH |
| 公网 22 | 已关闭 | 备胎，需要时临时放行 |

✅ 完成标志：**关 22 之后，在客户端新开一个终端 `ssh root@<10.x>` 成功。**

> 如果 §7a 的 10.x 每次重启会变（`-d` 是 DHCP），**先别急着关 22**。
> 变不变取决于 DHCP 分配顺序，实测节点先上线就一直拿 `.1`，
> 但**换机器前不要假定它稳定**。连不上时先查：
> `easytier-cli --rpc-portal 127.0.0.1:15888 peer | grep Local`
>
> 想钉成静态（`dhcp=false` + `ipv4=<10.x>/24`）**要极其谨慎**：
> 没能确认 EasyTier 虚拟 DHCP 的服务端角色落在谁身上之前，
> 关掉 `dhcp` 可能让所有客户端都拿不到地址——而此时 22 已关，将无退路。
> **保留三张牌（TAT/VNC/公网 22）之前不要动这一项。**

## 8. 运维

```bash
systemctl status easytier
journalctl -u easytier -f                              # 实时
easytier-cli --rpc-portal 127.0.0.1:15888 peer        # 拓扑
easytier-cli --rpc-portal 127.0.0.1:15888 -o json route   # 谁在转发：看 next_hop_ipv4
easytier-cli --rpc-portal 127.0.0.1:15888 -o json node | jq -r .config  # 运行时生效配置
RELAY=<本机10.x> bash scripts/relay_check.sh          # 中转策略审计（每台都要跑）
systemctl restart easytier                             # 重启
```

**排查手机连不上时挂实时监控**（实测定位神器）：

```bash
journalctl -u easytier -f -n 0 | grep --line-buffered -viE 'SecretKeyError' \
  > /tmp/watch.log &
# 让用户去点连接，然后看 /tmp/watch.log
```

| 日志特征 | 含义 |
|---|---|
| `SecretKeyError("network identity not match")` 连续刷 | 有人在爆破，**不是**你的设备 |
| 握手成功 → `pingpong loss too much ... loss_rate_1=1.0` | **NAT 打洞失败**（移动端几乎必中） |
| `session id mismatch` 后跟着 `remove_peer` | 正常重连噪声 |
| 节点 peer 表出现对方但**没有 10.x** | 三处网络名/密钥不一致，且**不报任何错** |

## 9. 排错

- 完整坑清单（含 24 条历史坑 + Windows 虚拟网卡建不起来 + 中转策略五个新坑）→ `references/pitfalls.md`
  - 看错中转方向（"X 是中继"≠"X 在转发"）→ E3
  - `latency_first` 把中转搬到设备上 → E4
  - 关掉客户端转发后出现黑洞 → E5
  - 客户端配置里的凭据新泄漏面（`cfg_str` 是 base64 明文密钥）→ A3
- 各设备接入细节 + **每台客户端怎么关转发、哪个 GUI 支持哪个不支持** → `references/clients.md` §0b
- 画质糊/延迟高的三层归因法 → 本文件 §4c；取证脚本 `scripts/quality_probe.ps1`
- 网络全绿但画面糊（4:2:0 / ABR / 缩放 / 版本）→ `pitfalls.md` E7
- Windows 诊断脚本三个坑（`netstat -s` 挂死且慢、native `2>$null` 死锁、
  `Measure-Object -StandardDeviation` 静默返空）→ `pitfalls.md` W1/W2/W3
- 中转策略与审计判据 → 本文件 §4b，脚本 `scripts/relay_check.sh`
- 凭据、密钥轮换、泄漏处置 → 本文件 §3
- 端口展开表、安全组填法 → `references/protocols.md`
- 无密钥中继风险、RPC 绑 `0.0.0.0`、IP 白名单为何无效、et.net 泛解析、Windows 新网卡被归 Private
  → `references/protocols.md`

## 10. 卸载

```bash
systemctl disable --now easytier
rm /etc/systemd/system/easytier.service
shred -u /etc/easytier/easytier.toml*          # 凭据文件必须 shred，不能 rm
systemctl daemon-reload
```

云控制台的 22 规则**如果是为了本流程关的，卸载时想清楚要不要放回去**。

## 11. 易联客户端（EasyLink）：源码、打包、谁该用哪个程序

**先分清两条路，用户问「我该用哪个桌面程序」时按这个答：**

| 谁 | 用什么 | 填什么 | 要不要凭据 |
|---|---|---|---|
| 管理员自己的固定设备 | **QtEasyTier**（GUI 可不打开；`QtEasyTier Daemon Service` 开机自启维持连接） | 网络名 + 网络密码 + 高级设置里开「安全模式」 | ❌ 不需要 |
| 临时访客 | **易联客户端 EasyLink.exe**（本节源码打包出来的） | 面板复制的一段 JSON，粘贴即可 | ✅ 批准后自动领 |
| 管理员审批 | 8899 **网页面板**，不是桌面程序 | 点「同意」→ iframe 面板勾端口 / 自动 IP（可改）/ 按小时设有效期 → 确认才签发 | — |

源码全在 `scripts/easylink-client/`：`client.py`（GUI + 申请流程）、`installer.py`（安装版）、
`EasyLink.spec` / `EasyLinkSetup.spec`（PyInstaller）、`defaults.json`（**全空模板**）、
`使用说明.txt`（通用版）。流程细节见 `references/clients.md` 的「临时访客自助申请」。

**客户端版本线（以源码 `scripts/easylink-client/` 为准，当前 v1.0）**：
v1.4.0 加「安装证书」（按被测服务下发子 CA）；v1.4.1 在它基础上修「连不上」六条（见上方坑）；
v1.4.2 把装证书改成**连上后后台自动完成**：`start_auto_certs()` 在第一次判定「已连接」时起线程，
按 `rid` 拉 `/api/bootstrap/<rid>/info` → 逐个下载 `/api/bootstrap/<rid>/ca/<sid>.der` →
算 SHA1 指纹 → `certutil -store Root <指纹>` 已存在则跳过 → 否则写临时 .cer 后
`certutil -addstore -f Root`。客户端 exe 自带 `uac_admin=True` 启动清单，所以这一步
不再弹 UAC、不弹任何确认框；失败只写 core.log 的「自动安装证书：…」一行，不打断连接。
手动「安装证书」按钮保留兜底。升级服务端时客户端要跟着换到同版本线（客户端只调
`/api/bootstrap/<rid>/…` 这组接口，v2.8.1 的 admit 已具备）。

**权限边界（v2.8.2 审计结论，别向用户打包票说"绝对隔离"）**：

| 需求 | 现状 | 说明 |
|---|---|---|
| 只给勾选的端口，其余全拒 | ✅ 做到 | ET_ACL：`-s 访客IP -p tcp --dports 勾选端口 -j ACCEPT`，随后 `-s 访客IP -j DROP`（only_ips）+ `managed` 兜底 DROP + 默认 DROP。ICMP ping 单独放行。只放 TCP，UDP 一律被 DROP。 |
| 端口规则空列表不会变全放行 | ✅ 已修（v2.8.2） | 旧版 `scope=only` 但端口全非法时 `_port_args()` 返回 `[]`，allow 退化成 `-s ip -j ACCEPT`（整机全放行）、deny 退化成整机 DROP。现在为空直接 `continue`。 |
| 冒用服务器自己的 IP | ✅ 已堵（v2.8.2） | ET_ACL 第一条：`-s SELF_IP -j DROP`（不再把 SELF_IP 放进"保护 IP 全放行"）。不依赖内核 accept_local 默认值。 |
| 冒用别的成员（另一个访客 / 管理员的固定 IP） | ⚠️ 堵不住，只能检测 | `credential` 只证明"是本网络成员"，不绑定 tun 上的源 IP；ACL 又是按源 IP 匹配。访客拿自己的凭据起 `easytier-core --ipv4 <别人的IP>` 就连人带权限一起冒用；保护名单里的管理员 IP 是全端口 ACCEPT，收益最大。缓解：`et-watch` 现在会检测 `easytier-cli peer` 里**同一个组网 IP 出现多行**并推送「疑似冒用」告警（只告警不自动踢，防重连残影误踢）。根治要"一客一网"（每位访客一个独立 network_name+credential，服务器为每个访客起独立实例/网卡），属架构改造，当前版本未做。 |
| 看不到组网里其他设备与 IP | ❌ 单网络内做不到 | 同一个 EasyTier 网络是全网状：对端的 `easytier-cli peer`、路由表都能看到同网段其他节点；访客自己装内核也能扫 10.x 网段。ET_ACL 只挂在服务器自身 `INPUT -i tun0`，管不到访客↔访客的 P2P 流量。 |
| 经公网 IP 绕过 ACL | ⚠️ 取决于云安全组 | ET_ACL 只匹配 `-i tun0`。若云安全组/公网网卡还放着别的端口，访客直连服务器公网 IP 就不经过 ET_ACL。公网只应放 8443 与 11010。 |

### 分发流程（不预置任何地址）

1. 面板 `GET /api/join/guest` **白名单构造**，只返回公共信息：
   `admit_url`、`peer`、`network_name`、`ticket`（时变票据）、`valid_until`。
   票据用 `/etc/et-acl/join.key` 按 `ACL_JOIN_PERIOD`（默认 600 秒，可设 300）做 HMAC 轮换：
   **8899 签发、8443 校验**，过期或拿去别处重放的旧 JSON 会被 `/api/apply` 以 403 拒绝。
   主网络密码、通行证、管理员口令、私钥、任何业务服务地址都**不会**进这份 JSON。
2. 面板有两个复制按钮：「复制访客接入 JSON」和「只复制申请地址（含票据）」
   ——后者是 `https://host:8443/?t=<ticket>`，客户端 `split_ticket_url()` 会解析出票据
   并去掉 query。两种形式都受轮换约束，面板上有倒计时。
   访客粘进唯一输入框点「请求准入」，`POST /api/apply` 带 `ticket`。
3. 管理员点「同意」→ 弹出 `/approve.html`（iframe）配置面板：
   **准入端口（勾服务 + `extra_ports` 临时手填）/ 组网 IP（自动填好、可手改）/
   准入有效期（按小时，快捷+手写）/ 常用设置（备注、常用设备）一次选好**，
   确认后才调 `/api/admit/approve`（body 含 `ttl` 秒、`services`、`extra_ports`、
   `mesh_ip`、`starred`、`note`）。不勾也不手填 = 一个端口都不放行。
4. 8443 批准时**使用弹窗里的 IP（留空则自动分配）**（网段来自 `ADMIT_MESH_CIDR`，
   部署脚本默认从 `--bind` 推导 `x.x.x.0/24`；排除服务器自身、在线节点、仍在有效期内的分配）。
   `/api/status/<rid>` 带回 `credential` + `network_name` + `mesh_ip` + `mesh_cidr`。
   客户端启动内核时带 `--ipv4 <mesh_ip>/<prefix> --dhcp=false`，地址因此固定，
   面板才能按它精确授权。IP 池在通行证过期 / 吊销后自动回收复用。
5. 面板同时登记 `managed[mesh_ip]` 与 `grants[mesh_ip]`，按勾选生成一条
   `origin=grant` 的 `scope=only` 放行规则；没勾选就不生成规则，
   `apply_rules()` 对所有 `managed` IP 追加强制 DROP 兜底（与全局黑白名单模式无关）。
6. **批准之后必须还能改权限**（v1.3.1 补的入口）：批准单从「待审」消失后，
   设备只出现在「② 设备与服务」。旧版只按 `managed` 渲染，于是**批准时没拿到
   `mesh_ip` 的单子**（`ADMIT_MESH_CIDR` 没配好、`toml` 没写 `ipv4`、`tun0` 没起来）
   既不在待审、也不在设备列表 —— 用户的原话是「已经批准的准入请求，没有入口进行
   权限变更」。现在的做法：
   - `/api/state` 多返回 `approved`（按准入服务 `status=approved` 且未过期/未吊销的行，
     带 `rid / cid / ip / services / remaining / online / managed`）；
   - 面板新增「已批准准入 · 改权限」卡片，勾选直接走 `POST /api/devices/grant`；
   - `_grant_device()` 接受 `rid`：目标 IP 不在 `managed` 里时，先从准入服务找回
     该单的 `expires_at` / `credential_id` **补登记**再授权，历史孤儿单因此可救；
   - 批准时若 `mesh_ip` 仍为空，返回的 `warning` 明确写「设备不会出现在已准入设备里，
     权限无法勾选，请补 `--mesh-cidr` 后重新批准」，不再静默成功。

**申请单等待上限（`ADMIT_PENDING_TTL`，默认 600 秒）**：管理员一直不点「同意」，
这张申请会自动作废，不能再补批。`/api/apply` 下发 `pending_ttl` / `pending_until`，
客户端状态栏显示剩余时间；`/api/status/<rid>` 超时返回
`status=expired` + `expired_reason=pending_timeout`，`/api/approve/<rid>` 在签发凭据前拦截。
面板待审列表有倒计时，过期项变成「请重新发接入信息」提示，管理员重新复制一份
访客接入 JSON 发给对方，对方粘贴后重新点「请求准入」。
`expire_pending()` 是唯一收口，`/api/status`、`/api/approve`、`/api/admin/state` 都会先调用。
**这条会改客户端**，升级时客户端也要换成 v1.3.1 及以上（v1.3.0 没有「刷新权限」）。

`defaults.json` 保持全空，**同一个安装包可以给任何部署使用**。换服务器 / 换公网 IP
时只要重新复制并粘贴新的 JSON，不用重装、不用重新打包。更省事的做法是给服务器绑固定域名
（11010 / 8443 是 TCP 直连，DNS 解析不需要备案），换机器只改一条 A 记录。

界面上默认隐藏的参数在「高级设置（管理员）」里，默认打码、可勾选显示；
服务端分配的组网 IP 在高级设置与状态栏里可见。

### 打包步骤（Windows，Python 3.11 + PyInstaller 6.x）

```bash
# 1. payload/ 里放齐二进制（版本必须跟服务端一致）：
#    easytier-core.exe  wintun.dll  Packet.dll  WinDivert64.sys
# 2. payload/defaults.json 保持全空模板，不要填任何 IP
# 3. 打两个 exe
python -m PyInstaller EasyLink.spec --noconfirm        # → dist/EasyLink.exe（便携版）
cp dist/EasyLink.exe payload/EasyLink.exe
python -m PyInstaller EasyLinkSetup.spec --noconfirm   # → dist/EasyLinkSetup.exe（安装版）
#    EasyLinkSetup.spec 的 datas=[('payload','payload')] 会把整个 payload 打进安装程序
```
两个 spec 都带 `uac_admin=True`（创建 TUN 虚拟网卡必须管理员权限）。
分发时源码、安装版、便携版一起给。

> 构建环境实测提醒：PyInstaller 打出来的 exe **在受限/沙箱账户下运行会直接报
> "Failed to create parent directory structure" / "Failed to extract VCRUNTIME140.dll"**
> —— 这是运行环境的写权限问题，不是包坏了（同一个 exe 在普通用户桌面可以正常启动）。
> 验收请在普通桌面会话里双击，别在被限制的自动化会话里判断成败。

### 必须记住的坑

- **访客端也要开安全模式**：服务端 `secure_mode.enabled=true` 后，客户端命令行必须带
  `--secure-mode true`，否则服务端报
  `SecretKeyError("same-network peers must use the same secure mode")`。
- **不要靠「本机多出一个 IPv4」判断"已连接"**（v1.3.1 及以前的做法，已废）：EasyTier 启动
  约 0.5 秒就建好 TUN 并配上地址，哪怕服务器根本连不上界面也已经绿了「已连接」；
  本机若还开着别的同网段虚拟网卡（QtEasyTier），新地址可能压根不出现、永远转圈。
  v1.4.1 起改看内核日志的真实握手：本次内核启动后的日志里 `new peer added` +1、
  `] peer removed peer_id=` -1，对端数 >0 且稳定 ≥5 秒才算已连接；掉线显示
  「连接中断，正在重连…」，连不上（`connect to peer error`）超 6 秒直接给人话原因。
- **内核要加 `--no-listener`**（v1.4.1）：访客只主动外连，不监听 11010-11013；否则本机
  已有别的 EasyTier（如 QtEasyTier）占着 11010 时内核 0.2 秒就以
  `some instances stopped with errors`（rc=1）退出，表现就是「连不上」。
- **客户端的后台线程一律走 `self.ui(fn)` 队列**：Tk 不是线程安全的，v1.4.1 起（含证书安装）
  不再从后台线程直接 `root.after(0, …)`，否则界面会随机卡死/状态不刷新。
- **访客电脑时钟可能差几小时**：申请单等待上限只用服务端给的 `pending_ttl` 在本机时钟上
  换算截止时间，绝不能拿服务端绝对的 `pending_until` 和本机 `time.time()` 直接比。
- **内核输出要落盘**：`subprocess.Popen` 不要用 `DEVNULL`，把 stdout/stderr 写到
  `%APPDATA%/EasyLink/core.log`，否则连不上时完全无法排障。
- **8443 自签证书**：访客还没装根 CA，客户端只在 `/api/apply` 和 `/api/status`
  两步跳过证书校验；申请接口免认证、只传设备名与时变票据，不要拿它传任何已有密码。
  服务端 8443 必须公网可达，否则访客没法申请。
- **票据要两个服务对齐**：`ACL_JOIN_KEY` / `ADMIT_JOIN_KEY` 必须指向同一个
  `/etc/et-acl/join.key`，`ACL_JOIN_PERIOD` / `ADMIT_JOIN_PERIOD` 必须相等。
  部署脚本已写成同一份变量；手工改 systemd 时别只改一边，否则所有申请都会 403。
  `ticket_valid()` 容忍当前与上一个窗口，避免刚跨窗口就失效。
- **`--ipv4` 要带掩码并关 DHCP**：格式 `<ip>/<prefix>`（前缀从 `mesh_cidr` 取），
  同时加 `--dhcp=false`，否则 DHCP 可能改掉地址、面板的 ACL 就对不上了。
  没读到网段时 `mesh_ip` 为空，客户端退回自动获取，面板会给出警告且无法按 IP 授权
  ——这类单子**不会**进「已准入设备」，改权限要去「已批准准入 · 改权限」里找，
  或者干脆吊销后补好 `--mesh-cidr` 重新批准。
- **别用一串 prompt 做审批**：旧版先问 IP 再问端口，用户当时根本没法勾选，
  这正是改成「一个 iframe 面板一次配完」的原因。
- **升级生产面板**：`deploy-access-control.sh` 的 `install_file()` 默认先备份旧文件
  再覆盖为新版本（不覆盖 = 服务器还跑旧界面）。要保留现场版本加 `--keep-local`。升级命令：
  `bash deploy-access-control.sh --public-ip <IP> --bind <组网IP> --join-period 600`
  （或直接重跑 `install-server.sh`）。
- 服务器换 IP 后旧通行证全部失效（凭据由旧服务器签发），所有人重新申请一次即可。

### 面板接口（v3）

- `GET /api/join/guest`：访客接入信息（白名单公共字段 + 时变票据，**不含任何秘密**）。
- `GET /api/join/secret`：主网络密码，只在「设置与原理」页按需 fetch。
- `POST /api/network-secret`：变更主密码（`secret` / `confirm` / `restart`）。
  自动备份 `easytier.toml`、原子写；`restart=true` 用 `systemd-run --on-active=8`
  延迟重启，**绝不在请求里同步重启**（会把管理员自己的组网 SSH 掐断）。
- `GET /api/state`：`services` / `devices` / `approved` / `grants` / `managed` /
  `join_ticket` / `self_ip` / `panel_port` / `public_ip` / `default_deny_guests` /
  `max_ports` / `nodes` / `exposure` / `admit` 等。
  `self_ip` 是**组网地址**（`ACL_SELF_IP` → toml `ipv4` → `tun0`），不是 `ACL_BIND`。
  每次会惰性 `prune_expired()`，回收过期设备的地址、勾选与自动规则。
- `GET /api/services/candidates`：`ss -lntp` 扫描的**预览**数据（端口 / 进程 / 绑定范围 /
  `known` / `risky` / `local_only`），只读、不写清单。扫描器必须收集绑定在**具体 IP** 上的
  监听（如 Caddy 的 `10.10.10.1:8791`）；早期只认 `0.0.0.0` / `*` 会漏掉业务端口。
- `POST /api/services`、`PUT|DELETE /api/services/<id>`、`POST /api/services/discover`：
  维护服务清单；discover **只接受显式勾选的 `ports`（可带 `names`）**，空列表返回 400，
  不再无脑把全部监听端口（含 8443 / 11010 / hbbs）塞进清单。
- 面板「从本机监听端口生成」是**预览勾选弹窗**：默认勾「未登记 + 非系统类 + 非仅本机」，
  另有「直接填端口」输入框；批准弹窗里还有「临时放行端口」。
- `POST /api/devices/grant`：`{ip, services:[sid...], rid?}` 改勾选，重算该 IP 唯一的
  `origin=grant` 规则；空列表 = 全部端口拒绝。带 `rid` 时若该 IP 尚未登记进 `managed`
  （历史孤儿单），先从准入服务取回有效期并补登记，再授权。
- `POST /api/admit/approve`：`{rid, ttl, services, extra_ports, mesh_ip, starred, note}`，
  先校验端口数（≤ `MAX_PORTS=15`）再签发凭据，避免签发了却建不了规则；
  `extra_ports` 是弹窗里临时手填的端口，会登记成服务并一起授权；
  `mesh_ip` 为空表示自动分配。
- `GET /api/admit/next-ip`（面板）→ `GET /api/next-ip`（8443）：只预览不占用的建议 IP。
- `POST /api/approve/<rid>`（8443）：`{ttl, mesh_ip}`；手动 IP 冲突时 400 且不签发凭据；
  响应带 `mesh_ip` / `mesh_cidr` / `mesh_ip_manual`。
- `GET /` 与 `GET /health`（8443）：**免认证**自检端点，监控用它判断服务存活，
  重写 `do_GET` 时千万别把它挪到 `_is_admin()` 后面（会变成 401，监控误报）。
- `GET /approve.html`：批准弹窗的 iframe 页面，同源、需 Basic 凭据。
- 面板 HTML 与 iframe HTML 启动时读入内存，改完必须 `systemctl restart et-acl`；
  浏览器也可能缓存旧 `index.html`，升级后第一次要 Ctrl+F5 强刷。

## 11b. 组网证书按服务分发（一键安装）

组网内的 HTTPS 站点（8899 面板、8223 密码库、8791 网关…）都用自签 CA 签发，
新设备不装证书就会提示「不安全」。本节解决：**按管理员勾选的服务，动态生成安装脚本**。

### 为什么必须「一服务一子 CA」

TLS 的信任锚点是**签发者 CA**，不是 IP、也不是端口。
若所有服务共用一张根 CA 签证书，装了根 CA 就信任全部服务 —— 无法表达
「批准了 8899，但没批准 8223」。

所以 `bootstrap_cert.py` 给每个被勾选的服务签发**专属子 CA**（由根 CA 签，`pathlen:0`），
再用它签该服务的站点证书。客户端只装被勾选服务的子 CA：

| 装了哪些 | 8899 面板 | 8223 密码库 |
|---|---|---|
| 只装面板子 CA | ✅ 安全 | ❌ 仍报警 |
| 只装密码库子 CA | ❌ 仍报警 | ✅ 安全 |
| 装根 CA（全量） | ✅ 安全 | ✅ 安全 |

**已实测验证**（`openssl verify -partial_chain` 模拟 Windows 信任锚行为）。
另有全量模式：直接装根 CA，一条搞定但范围大，面板上有开关。

### 三个实现约束（踩过才知道）

1. **服务端必须下发 fullchain**（站点证书 + 子 CA）。子 CA 不是自签证书，
   只发站点证书时 Windows 无法把链补全到已装的子 CA，装了也白装。
   `bootstrap_cert.service_chain_pem()` 提供，路径 `/bootstrap/ca/<sid>.chain.pem`。
2. **子 CA 的 CN 只能用 ASCII**。把中文服务名塞进 `openssl -subj` 会按 latin-1 解释，
   证书里留下乱码（`EasyTier Svc æ§å¶é¢æ¿`）。用 `_ascii_cn()` 降级成 `sid + 纯ASCII名`，
   中文名只在脚本/面板里显示。
3. **证书路径要能运行时重算**。模块可能在环境变量就绪前被 import，
   只算一次会永久读错目录（症状：明明有 CA 却报 `has_root_ca: false`）。
   `refresh_paths()` 在两个服务的 `main()` 里各调一次。

### 服务端接口

| 路径 | 认证 | 作用 |
|---|---|---|
| `GET /bootstrap/info` | 管理员登录 | 当前勾选服务的证书清单 + 脚本地址 |
| `GET /bootstrap/install.ps1?mode=select\|full` | 管理员登录 | **按勾选动态生成**的安装脚本（带 SHA-256 指纹固定） |
| `GET /bootstrap/install.bat` | 管理员登录 | 双击启动器（自带提权与执行策略绕过） |
| `GET /bootstrap/ca/<sid>.crt\|der` | 管理员登录 | 某服务的子 CA |
| `GET /bootstrap/ca/<sid>.chain.pem` | 管理员登录 | fullchain，给服务端配 HTTPS 用 |
| `GET /api/certs/status` | 需 | 每个服务的签发状态 |
| `POST /api/certs/issue {id}` | 需 | 为某服务签发子 CA + 站点证书 |
| `GET /api/bootstrap/<rid>/info` | 凭 rid | 客户端获批后拉自己的范围 |
| `GET /api/bootstrap/<rid>/ca/<sid>.crt` | 凭 rid | **不在批准范围就 403** |

**为什么面板侧证书下载改为必须登录**：`/bootstrap/*` 与 `/ca.*` 若匿名开放，任何能连到
8899 的人都能枚举并下载全部服务的子 CA（甚至根 CA），「只装被批准服务的子 CA」的隔离
就形同虚设。访客不需要访问面板：客户端用 `rid` 走 8443 的 `/api/bootstrap/<rid>/*`
按单、按批准范围取证书，脚本里写死了每张证书的 SHA-256 指纹，下载后先校指纹再入根存储。

**为什么客户端用 rid 而不是管理员密码**：访客拿不到管理员凭据，
但他有 32 位随机申请单号。范围严格限定该单的 `granted_services`，
未批准的服务证书一律 403（已实测）。

### 面板入口

左侧「一键安装」（`#setup`）：勾选服务 → 「签发证书」→「下载脚本 / 启动器」。
全量模式开关在同一个页面。前端逻辑在**独立的第三个 `<script>`** 里，
不触碰原有 DOM id 与 `render*()` 函数（否则 `renderAll()` 会静默失效）。

### 客户端入口

易联客户端 v1.4.0 主界面新增「安装证书」按钮（托盘菜单也有）：
获批后点一下，按批准范围拉取脚本 → UAC 提权执行 → 反馈结果。
脚本与 bat 落在 `%APPDATA%/EasyLink/certs/`，文件名 `install-easytier-certs.ps1`
（**必须与 bat 里找的名字一致**，否则双击 bat 报找不到）。

### 部署脚本已自动处理

`deploy-access-control.sh` 会自动发现根 CA（`--ca-dir` > mesh-tls > vaultwarden > /srv/ca），
都没有就现场生成一套；并把 `bootstrap_cert.py` 同时装到 `/opt/et-acl/` 与 `/opt/et-admit/`。
换服务器不用手工准备目录。

### 与 mesh-tls skill 的目录约定（改任一边必须同步）

`bootstrap_cert.py` 与 `mesh-tls` 的 `lib-ca.sh` 读写**同一套路径**，
这样两边的子 CA 可以互认 —— 谁先签都行，另一方直接复用，不会各签一套：

```
<CA_DIR>/                          CA_DIR = ACL_CA_DIR / BOOTSTRAP_CA_DIR，默认 /srv/ca
├── ca.crt  ca.key                 根 CA
├── certs/<name>.crt|.key          mesh-tls 旧式根 CA 直签的证书（本模块不用）
└── svc/<sid>/
    ├── ca.crt                     服务子 CA（可公开，下发给设备）
    ├── ca.key                     服务子 CA 私钥（600，绝不下发）
    ├── server.crt  server.key     站点证书（子 CA 签）
    └── fullchain.pem              server.crt + ca.crt（服务端 HTTPS 加载这个）
```

Python 侧对应 `SVC_DIR = os.path.join(CA_DIR, 'svc')`，文件名固定；
`<sid>` 经 `safe_sid()` 只留 `[A-Za-z0-9_-]` 并截断 40 位（防目录穿越，两边同规则）。

**已实测互通**：mesh-tls 用 `issue.sh --subca` 签的子 CA，本模块 `_ca_ready()` 返回 True、
`service_chain_pem()` 能直接拼出 fullchain；本模块 `ensure_service_cert()` 签的子 CA，
mesh-tls 的 `audit.sh` 能正常识别巡检。两边都幂等，重复调用返回「已存在」。

> ⚠️ **服务端 HTTPS 必须加载 fullchain，不能只加载 server.crt**。
> 子 CA 是中间 CA，只发叶子证书时客户端补不齐链 —— **即使设备装了根 CA 也一样**，
> 因为自签证书没有 AIA 扩展、Windows 无法自动下载中间 CA。详见 mesh-tls 的
> `references/pitfalls.md` T18。`audit.sh` 会数握手链长度并在只发 1 张时报警。



只装 8443 审批服务、不改 EasyTier 配置，签出来的 `credential` 是无效的。
必须在 `/etc/easytier/easytier.toml` 写（**顶层**，不在任何 `[xxx]` 段里）：

```toml
credential_file = "/var/lib/easytier/credentials.json"

[secure_mode]
enabled = true
local_private_key = "<openssl rand -base64 32 生成，固定保存，别每次重启换>"
```

然后 `systemctl restart easytier`。**所有节点必须同时开启安全模式**，
否则服务端会报 `same-network peers must use the same secure mode` 并拒绝握手；
访客客户端命令行必须带 `--secure-mode true`。
升级到 2.7.0 后 `[flags] rpc_portal` / `rpc_portal_whitelist` 已被移除，
改用 systemd 的 `Environment=ET_RPC_PORTAL=127.0.0.1:15888`。

## 13. 升级与生产文件保护

`deploy-access-control.sh` 默认**先备份再覆盖** `/opt/et-acl/app.py` / `index.html` /
`/opt/et-admit/admit.py` 等为新版本（旧文件存为 `*.bak.<时间>`）。若服务器上有本地定制
（`ACL_BIND`、`ACL_ADMIN_IPS`、网段推导、审批代理等）要保留现场版本，加 `--keep-local`：
有差异的文件只备份不覆盖。
改完 `index.html` 必须 `systemctl restart et-acl`（HTML 启动时读入内存）。

面板给访客的接入 JSON 由 `GET /api/join/guest` **白名单构造**：
只有 `admit_url` / `peer` / `network_name` 三项，主密码、通行证、
管理员口令、私钥、任何业务服务地址都不会出现在里面。
批准申请时**默认不放行任何端口**：需要访问某个服务就显式填端口，
留空 = 只发凭据、仅允许入网（最小权限）。

## 14. 易联客户端 v1.1.0：图标、系统托盘、安装器

- **图标**：`scripts/easylink-client/icons.py` 绘制，`make_icon.py` 生成
  `payload/easylink.ico`（16–256 共 7 种尺寸）；两个 spec 都带 `icon=`
  和 `version_info.txt`，exe 有正式图标与版本资源（1.1.0.0）。
- **系统托盘**：右下角常驻图标，灰=未连接 / 黄=连接中或等待批准 /
  绿=已连接 / 红=异常；悬停显示状态文字与组网 IP；右键菜单可
  「打开主界面 / 连接 / 断开 / 请求准入 / 退出」。
  点窗口 X 只最小化到托盘，不会断开；开机自启时只驻留托盘。
- **窗口底部状态栏**：显示连接状态、内核 PID、组网 IP、申请进度。
- **安装器**：自动检测并关闭占用安装目录的旧客户端（避免 WinError 32 /
  `Permission denied`），用「先改名再复制」兜底；升级安装保留
  `%APPDATA%/EasyLink/config.json`；创建桌面与开始菜单快捷方式、卸载入口。
- **打包输入目录**：`scripts/easylink-client/payload/` 已含图标、空
  `defaults.json`、使用说明与 `README-补齐二进制.txt`；补齐 4 个二进制后
  按 README 顺序打两个 exe。
- 托盘依赖 `pystray` + `Pillow`；PyInstaller 的 contrib hook 会收集
  Windows 后端，两个 spec 仍显式列出 `hiddenimports` 作双保险。
- **客户端里不出现任何具体业务服务**：不预置、不展示、不自动打开
  任何内网服务地址，只负责「进网」。
