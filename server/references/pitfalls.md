# 实战坑清单（本技能实测增量）

本文件记录私有节点部署实测撞到的坑，**自包含**，不依赖任何其它技能包。
客户端、协议与证书相关排障另见本技能 `clients.md` / `protocols.md` 与 `mesh-tls`。

按"部署 → 验证 → 迁移"排列。

## A. 凭据与配置

### A1. `--config-file` 静默丢弃 `peers` / `rpc_portal` / `rpc_portal_whitelist`
- **现象**：TOML 里写得好好的，启动日志一条错都没有，但
  `easytier-cli --rpc-portal 127.0.0.1:15888` 连不上；`peers` 完全不生效。
- **根因**：v2.6.4 读 TOML 时这三个字段**读了但没用**，不报错。
- **实测对照**：

  | 字段 | TOML 生效 |
  |---|---|
  | `peers` / `rpc_portal` / `rpc_portal_whitelist` | ❌ |
  | `mapped_listeners` / `private_mode` / `relay_network_whitelist` / `tld_dns_zone` | ✅ |

- **处理**：这三个**必须走命令行**。systemd unit 里 `--config-file` 和
  `--rpc-portal` / `--rpc-portal-whitelist` / `--console-log-level` 并列写。
- **推论**：将来要给节点加客户端用的 `peers`，**永远不能只写 TOML**。

### A2. core 把完整配置（含密钥）打进 journal
- **现象**：`journalctl -u easytier` 里能看到 `network_secret` 明文。
  密钥等于公开——journal 通常被备份、被采集、被别人 `sudo` 读到。
- **根因**：默认日志级别下 core 会 dump 完整配置。
- **处理**：`--console-log-level warn`（本技能默认带）。
- **已经泄漏怎么办**：**轮换**，不是"就算了"：
  ```bash
  # 1) 改 TOML 里的值，三处同步（节点 + 每台客户端）
  systemctl restart easytier
  journalctl --rotate && journalctl --vacuum-time=1s   # 压缩包里还是明文，必须 vacuum
  journalctl --no-pager | grep -c 'network_secret'    # 必须为 0
  shred -u /tmp/verify.toml                            # 临时文件 shred，不能 rm
  ```
  实测：rotate + vacuum + shred 三步做完归零。

### A3. 密钥写在 `ExecStart` 里 → 出现在 `ps` 和 `systemctl status`
- **现象**：`ps aux | grep easytier` 直接看到密钥明文；
  `systemctl status easytier` 会把展开后的命令行打出来。
- **处理**：密钥进 **600 权限的 TOML**，`--config-file` 读。
  systemd 只留配置路径。
- **自检**（应为"OK"）：
  ```bash
  tr '\0' ' ' < /proc/$(pgrep -x easytier-core)/cmdline | grep -q 'network-secret\|network_secret' \
    && echo "警告：密钥在 argv 里" || echo "OK：argv 不含密钥"
  ```

### A4. 密钥含 shell 特殊字符 → "配置看着对但连不上"
- **现象**：文件里明明是那串值，客户端就是建不起链路，不报任何错。
- **根因**：`ExecStart` 是纯文本，`$` `!` `"` `'` 反引号会被 shell 吃掉。
- **处理**：只用字母数字。

### A5. 客户端侧的凭据泄漏面：`base64(cfg_str)` 与运行时配置 dump
- **现象**：想读一台客户端的 EasyTier 配置，结果把 `network_secret` 明文打印进了
  对话/工单/截图。**客户端比服务器更容易踩**，因为它的凭据存在你没当回事的地方：
  - QtEasyTier：`%LOCALAPPDATA%\qteasytier\QtEasyTier\` 同级 `qtet-daemon.sock.json`
    里的 `cfg_str` 是 **base64 编码的完整 TOML，含明文密钥**。base64 不是加密，
    看起来像"已经编码过了很安全"，最容易被骗。
  - 任何节点：`easytier-cli -o json node` 的 `.config` 字段是**完整生效配置**，
    同样含 `network_secret`。
- **处理**：读这两处**必须当场掩码**，只报字段是否存在/长度/指纹：
  ```bash
  # 服务器 TOML / 客户端 cfg_str 通用：把 secret 的值替换掉再打印
  sed -E 's/(network_secret[[:space:]]*=[[:space:]]*).*/\1"***MASKED***"/' <file>
  # cfg_str 先解 base64 再管道进 sed；node 的 config 用 jq -r .config 后接同样的 sed
  ```
- **已经贴进对话了怎么办**：按 §A2 的轮换流程处理（节点 + 每台客户端同步改），
  不要"就算了"。**轮换要所有设备同时改**，所以必须约时间窗口，不能单方面改服务器。

## B. 验证阶段

### B1. 已建立的连接不受安全组变更影响 —— 会造成"我还能用"的假象
- **现象**：关掉公网 22 之后，当前终端**还能正常用**，于是以为没生效/以为自己判断错了。
- **根因**：云安全组走连接跟踪表，**已建立的 TCP 连接不因规则变更而断开**。
  实测关 22 之后 `ss` 里那几条 ESTAB 依然健在。
- **处理**：判断标准只有一个——**关 22 之后有没有开过新会话并成功**。
  老会话还在 ≠ 新连接能进来。
- **这也是本技能把"关 22"排到最后一节的原因**：关之前必须先用**新会话**证明叠加网能用。

### B2. `pkill -f 'easytier-core.*client.toml'` 会杀掉自己所在的 shell
- **现象**：脚本执行到一半整个 shell 消失，返回码 143，无任何错误信息。
- **根因**：`pkill -f` 匹配的是**完整命令行**，而调用它的那条 shell 命令行
  里就含这个模式 → **它匹配到了自己**。
- **处理**：用 `pgrep -x easytier-core`（只匹配进程名）再读 `/proc/<pid>/cmdline`：
  ```bash
  tr '\0' ' ' < /proc/$(pgrep -x easytier-core | head -1)/cmdline
  ```

### C1. 用 awk 猜 `ss` 的列号 → 永远误报"未监听"（**实测踩了两次**）
- **现象**：服务明明在跑、`ss` 也看得见，脚本却报 `[FAIL] 未监听`。
  差点导致误判"部署失败"。
- **根因**：**表头 `Local Address:Port` 是两个词**，所以本机地址落在第 5 列而不是第 4 列：
  ```
  Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port
  $1    $2     $3      $4     $5    $6           $7    $8
  udp   UNCONN 0      0      0.0.0.0:11010      0.0.0.0:*
  ```
  更阴的是第二层：就算猜对了列，`$5 == ":11010"` 是**精确字符串比较**，
  而实际值是 `0.0.0.0:11010`，**永远不相等**。
- **处理**：用 `ss` 自己的过滤语法 + `-H` 去掉表头，**完全不依赖列号**：
  ```bash
  ss -H -lnt "sport = :11010" | grep -c .     # TCP 条数
  ss -H -lnu "sport = :11010" | grep -c .     # UDP 条数
  ```
  本技能所有脚本统一走这个写法（`nlist()` / `ulist()` / `listening()`）。
- **推广**：任何解析 `ss`/`netstat`/`docker ps` 输出的脚本，
  **先 `head -1 | awk '{for(i=1;i<=NF;i++)print i,$i}'` 把列号打出来**，
  不要凭直觉猜。多词表头是表格类输出的通用陷阱。

### C1b. `grep -c` 匹配不到时 `|| echo 0` 会产生 `"0\n0"`
- **现象**：`[: 0\n0: integer expected` —— 脚本报奇怪的算术错误。
- **根因**：`grep -c` **匹配不到时也会输出 `0`**，只是退出码为 1。
  于是 `X=$(grep -c p f || echo 0)` 得到的是 `"0\n0"` 而不是 `"0"`。
- **处理**：`|| true` 兜退出码，默认值用参数展开补：
  ```bash
  FP=$(grep -c 'Failed password' /var/log/auth.log 2>/dev/null || true); FP=${FP:-0}
  ```

### C2. hairpin 对照要挑对端口
- **现象**：对照端口全不通，判成"hairpin 不可用"，**但其实 22 是通的**。
- **根因**：对照端口应当选**确定在安全组里放行**的。公网 22 已经被本技能关掉之后，
  再拿 22/80/443 当对照就会**假阴性**——它们不通是因为**被你自己关了**，
  不是因为 hairpin 不支持。
- **实测**：本技能执行时 22/80/443 全不通判 hairpin 不可用，
  但同一时刻 `/dev/tcp/<公网IP>/11010`（已放行）是通的 → **hairpin 其实可用**。
- **处理**：对照端口要**当场确认还开着**（`ss -lnt` + 用户确认安全组），
  或者**直接用目标端口本身做对照**：
  ```bash
  # 目标端口通了 = hairpin 可用，后续本机自测结论可信
  timeout 3 bash -c 'exec 3<>/dev/tcp/<公网IP>/11010' && echo "hairpin 可用"
  # 目标端口不通时，再用已知开放的端口做对照
  ```
  判读时明确区分两种"不通"：**被你自己关掉的** vs **hairpin 不支持的**。

### C3. 公网爆破噪音淹没真实故障
- **现象**：`journalctl` 里全是 `SecretKeyError("network identity not match")`，
  一秒钟几十条。
- **根因**：11010 对公网开放，扫描器持续尝试。**这跟你的设备无关。**
- **处理**：诊断时过滤掉：
  ```bash
  journalctl -u easytier -f -n 0 | grep --line-buffered -viE 'SecretKeyError'
  ```
  实测一次真实部署 40 分钟内 162 次，全是扫描器。

## C. 迁移 SSH 阶段

### D1. 云平台自动写入 `PasswordAuthentication no` + 一把你手上没有私钥的公钥
- **现象**：某次重启后，**公网 SSH 密码进不去、密钥也进不去**，
  只有"改动之前建立的老会话"还活着（SSH 不对已建会话重新认证）。
- **日志特征**：
  ```
  sshd_config.d/50-cloud-init.conf  mtime 与 "sshd 重启" 同一秒
  authorized_keys 里多了一把 ssh-rsa ... skey-xxxxx
  ```
  `skey-` 前缀是**平台持有私钥**的那把，不是用户的。
- **根因**：绑定云厂商 SSH 密钥 **≠** 关闭密码登录。平台在绑定/初始化时会顺带
  写入 `PasswordAuthentication no` 和自己的公钥。**但平台的私钥不在用户手上**，
  于是两条路同时断。
- **处理**：
  1. `question` 工具**直接问用户"你手上有没有对应的私钥"**，别替他假设。
  2. 没有 → 用 `00-restore-password-auth.conf` 临时恢复密码（见 SKILL.md §2b）。
  3. 让用户生成自己的 ed25519 密钥、贴**公钥**，装进 `authorized_keys`，
     **新开终端验证成功之后**再把密码关回去。
- **顺序纪律**：**先证明密钥能登录，再关密码。** 顺序反了就是又一次失联。

### D2. drop-in 覆盖顺序：`00-` 优先于 `50-`
- **现象**：想覆盖 `50-cloud-init.conf` 里的值，改了它但 `sshd -T` 不变。
- **根因**：OpenSSH 对每个参数取**第一个**读到的值；`Include` 在 `sshd_config` 靠前，
  而 `sshd_config.d/` 里文件按**字典序**读。
- **处理**：新建**排序更靠前**的文件 `00-xxx.conf`，不要去改 `50-`——
  后者是 cloud-init 生成的，实例重建时可能被写回。

### D3. 云控制台登录不受 `PasswordAuthentication` 约束（能解释看似矛盾的现象）
- **现象**：用户说"我用 root 输密码能进去"，但同时公网 SSH 密码明明被关了。
- **判据**：日志里 `su[pid]: pam_unix(su:session): session opened for user root by ubuntu`
  **没有 `sshd` 前缀** → 是**本地 console** 会话，不走 sshd，密码策略管不到。
- **推论**：**云控制台（VNC/OrcaTerm）是真实存在的带外通道**。
  改 SSH 鉴权时它是救命稻草——但**必须先验证它真能到登录提示**，别等需要时才发现进不去。

### D4. 关掉公网 22 前，必须确认三条兜底都可用
关掉 22 之后剩下的入口只有：

| 通道 | 状态怎么确认 |
|---|---|
| 腾讯云控制台 VNC / OrcaTerm | 实测登一次，别看文档 |
| TAT 云助手 | `systemctl is-active tat_agent` |
| 叠加网 SSH | **新开终端**连一次（不是复用老会话，见 B1） |

### D5. `dhcp = true`（节点侧）先别关
- **现象/风险**：想改成静态 IP（`dhcp = false` + `ipv4 = <10.x>/24`）来固定 SSH 目标。
- **未确认的点**：**EasyTier 虚拟 DHCP 的服务端角色落在谁身上**——
  客户端能不能继续拿到地址，取决于节点是否在参与服务。
  二进制是 strip 过的（`strings` 挖不到 DHCP 逻辑），源码在受限网络里取不到。
- **决策纪律**：**在确认之前不要改**。理由：
  - 收益很小：实测节点先上线，一直稳定拿 `.1`；网段由 `network_name` 哈希推导，
    **永远不会变**，变的只是段内地址。
  - 风险很大：若节点正是 DHCP 服务端，关掉它 → 所有客户端拿不到 `10.x` →
    叠加网 SSH 全废。而此时公网 22 已关，**没有退路**。
- **替代方案**：连不上时用一条命令查当前地址
  ```bash
  easytier-cli --rpc-portal 127.0.0.1:15888 peer | grep Local
  ```

### D5b. 访客端的静态 IP 与「服务器 DHCP 角色」是两回事
- **v3 的做法**：准入服务（8443）批准时从自身网段挑一个未被占用的地址写入申请单，
  `/api/status/<rid>` 把 `mesh_ip` / `mesh_cidr` 发给客户端；
  客户端启动内核时带 `--ipv4 <ip>/<前缀> --dhcp=false`。
  **不改服务器 toml、不关服务器 DHCP**，只给访客自己钉一个地址。
- **为什么必须钉**：8899 面板的放行规则是按 `-s <ip>` 写的；地址一漂，规则就匹配不上。
- **地址冲突的防护**：分配时排除服务器自身（`.1`）、在线节点
  （`easytier-cli peer`）、仍在有效期内的已分配地址、网络号与广播地址；
  凭据过期/吊销后地址回到池子复用。
- ⚠️ **尚未在独立设备上端到端实测过**（本机内网测试时连接已断开）。
  升级后务必用另一台设备走一遍「申请 → 批准 → 连接 → 面板勾选 → 访问服务」，
  并核对 `easytier-cli peer` 里该设备的地址与面板分配值一致。
  若出现 IP 冲突，core.log 会有提示，重新申请会换一个地址。

## D. 移动端

### E1. 移动端必须只填 TCP
- **现象**：名称密钥全对、握手也成功了，但 6 秒后：
  ```
  WARN peer_ospf_route: session id mismatch ... dst_peer_id=<手机>
  WARN peer_conn_ping: pingpong loss too much  loss_rate_1=1.0  closing the connection
  ```
  `peer` 表 NAT 列显示 `Symmetric`。
- **根因**：移动运营商对称 NAT，UDP 打洞失败，且会拖垮整条连接。
  桌面端（家宽）NAT 宽松，所以 `tcp,udp` 双通道 0% 丢包。
- **处理**：接入点**只填 `tcp://<host>:11010`**，UDP 留空。实测从连不上变成功。

### E2. "我看到 A 中继 B，B 也中继 A" 不是 bug
连接是**成对独立**判断的，三句可以同时为真：

```
手机 ──直连──→ 服务器
手机 ──中继──→ 平板
```

中继端到端**照样加密**，只是多一跳。要留意的只有一点：
**中继节点要吃转发方的上行带宽**——小流量无感，大流量要留意。

### E3. 把"到 X 的链路被中继"读成"X 在当中转方" → 冤枉错的设备
- **现象**：GUI/`peer` 表里 平板 那行显示"中继"，于是认定"平板 在替别人转发"，
  花一整轮去改 平板 的配置，画质没有任何变化。
- **真相**：`peer` 表那列说的是「**本机到该目标**的链路状态」。平板 显示"中继"
  恰恰说明 平板 是**目的地**，转发方另有其人（通常是服务器）。
- **唯一判据**（在**源节点**上跑，看下一跳是谁）：
  ```bash
  easytier-cli -o json route | grep -B2 -A6 <目标10.x>
  # next_hop_ipv4: "-"=本机 / DIRECT=直连无中转 / 某个 10.x=那台设备在转发
  ```
  `scripts/relay_check.sh` 就是把这张表翻译成"谁在违规转发"。
- **实测样本**（4 节点：服务器/控制端/平板/某 Windows 机）：控制端 的 route 里 平板 那一行
  `next_hop = <服务器地址>`（服务器）、`path_len = 2`，其余全是 `DIRECT`。
  也就是说"平板 当中转方"这件事**根本没发生**，画质问题要按 E6 重新归因。

### E4. `latency_first` 会把中转从服务器改道到设备上
- **现象**：默认（最短路径）下 `next_hop` 是服务器，一旦某处开了 `latency_first`，
  同一目标立刻改走某台笔记本/手机——因为设备之间的实测延迟比服务器的链路更低。
- **实测证据**（服务器上的 route JSON）：
  ```
  平板:  next_hop_ipv4 = DIRECT        path_len=1
         next_hop_ipv4_lat_first = <某设备IP>   (某 Windows 机，一台 Windows)  path_len=2
  ```
  也就是说这两个字段是**同时存在**的两套路径，开关决定用哪套。
- **处理**：服务器和所有客户端都**不要写** `latency_first = true`。
  `relay_check.sh` / `verify.sh` 4b 会检查这一项，`easytier-cli -o json node` 里能直接看到生效值。

### E5. 关掉客户端转发后可能出现"黑洞"，而不是回落到服务器
- **现象**：给某台客户端写了 `relay_network_whitelist = ""`，之后另一台设备访问它
  突然不通，而服务器上一切正常。
- **根因**：转发是**逐跳本地决定**的。源节点算路由时**并不知道**下一跳那台已经声明
  不转发，只要它按图把包交给那台，包就被丢弃——**不会自动退回服务器路径**。
- **处理**：
  1. **一次只改一台**，改完立刻从其他每台 `ping -c 20 <该设备10.x>`；
  2. 要求 0% 丢包；出现不通就把这台的白名单改回 `"<网络名>"`；
  3. 全连通矩阵 + `relay_check.sh` 都过了，再改下一台。
- **为什么还要照做**：不关的话设备会被当免费中继使（吃上行 + 吃电量），
  画质/速度事故就不可复现。策略是对的，只是**验收必须跟着走**。

### E6. 改了中转策略画质还是糊 → 归因顺序错了
- **现象**：`next_hop` 已经是服务器（甚至已经直连），远程桌面仍然时好时坏。
- **要点**：`relay_network_whitelist` 只决定**谁来转发**，不制造带宽，也治不了
  目标设备自己那条接入链路。三层归因见 `SKILL.md` §4c，先测第 1 层。
- **实测数据**（同一时刻，从 控制端 发起）：
  | 目标 | 链路 | ping 结果 |
  |---|---|---|
  | 服务器 | DIRECT | 6ms / 0% 丢包 |
  | 家里 Windows 机 | DIRECT | 12ms / 0% 丢包 |
  | 平板 | 经服务器中继 | 70ms / **10% 丢包** |
  结论：到 平板 的糊是**接入链路丢包**，不是转发方选错；到那台 Windows 机的会话
  连中继都没经过，画质还糊就只能查客户端编解码/帧率设置（或它自己的远程桌面中继层）。
- **别忘了第 3 层**：RustDesk 这类工具有**自己的** rendezvous/中继服务器。
  用 ID 连 → 走它的中继（免费公共服务器带宽很差，实测配置里 `rendezvous_server`
  指向大洋彼岸就是这种情况）；**用叠加网 `10.x` 直连**才完全绕开这一层。

### E7. 网络全绿但画面糊：真凶常是 4:2:0，不是中转
- **现象**：`next_hop=DIRECT`、ping 0% 丢包、RTT 不到 10ms，远程桌面仍然"糊"。
  第一反应去改中转策略，改完毫无变化。
- **实测取证**（一次真实案例，控制端 控制端 → 被控 某 Windows 机）：
  | 证据 | 取值 | 含义 |
  |---|---|---|
  | `Get-NetTCPConnection` | `<访客IP>:59473 → <某设备IP>:21118` | 走叠加网直连，**没走工具中继** |
  | `ping -n 20` | 0% 丢包，min7/avg9.1/max18，σ2.9ms | 第 1、2 层全部排除 |
  | 日志 `peer_info` | `h265: true, i444:{h264:false, h265:false, vp9:true, av1:true}` | **H.265 在这台机器上做不了 4:4:4** |
  | 日志 `new video handler ... format:` | `H265` | 实际就在跑 4:2:0 |
  | 日志 `Set fps to` | `30 → 26 → 13 → 30` | ABR 正在主动降规格 |
  | `version:` | 两端 1.5.0 / 1.4.9 | 版本不一致，协商策略会变 |
  | 本机显示 | 面板 1920x1200，Windows 缩放 150%（逻辑 1280x800）；远端 1920x1080 scale 1.0 | 画布被非整数倍重采样 |
- **结论与顺序**：① 编解码换 VP9/AV1 **并勾 i444** ② 关 ABR 或改"图像质量优先"
  ③ 全屏 + 原始大小（或让远端分辨率与窗口整数匹配）④ 两端版本对齐。
  **EasyTier 一个字节都不用改。**
- **教训**：`codec-preference` 写死 h265 的人，往往不知道自己的被控端只有 VP9/AV1 支持
  4:4:4。**先读日志里的 `supported_encoding.i444` 再选编解码**，比任何玄学调参都快。

## E. Windows 侧诊断脚本的三个坑（写探针前先看）

### W1. `netstat -s -p tcp` 的 stdout 直接接管道会挂死，而且单次要 68 秒
- **现象**：`netstat -s -p tcp | Select-String ...`（PowerShell）或 `| iconv`（git-bash）
  整段卡住；改成 `cmd /c "netstat -s -p tcp > 临时文件 2>nul"` 后能出结果，
  但**实测一次 68 秒**（14:10:59→14:12:07）。
- **处理**：① 永远重定向到临时文件再读；② 它是**机器全局**计数器，不按连接分，
  两次相减意义有限 → 画质探针里默认**不取**，做成 `-WithRetrans` 开关。

### W2. native 命令后面接 `2>$null` 会死锁
- **现象**：`ping ... 2>$null | Select-String`、`cmd /c ... 2>$null` 在 PowerShell 5.1
  下都能把整段脚本挂住（表现同 W1，很容易被误判成"netstat 慢"）。
- **处理**：不给 native 命令加 `2>$null`；要静默就写进命令内部（`2>nul`），
  或者先赋值给变量再处理。

### W3. `Measure-Object -StandardDeviation` 不带 `-Property` 会**静默返回空**
- **现象**：`$rtt | Measure-Object -Average -Maximum -StandardDeviation` 的
  `Average/Maximum` 全是空值，脚本又设了 `$ErrorActionPreference='SilentlyContinue'`，
  于是报表现出"丢包 0%、RTT avg=0"这种**看起来正常实则无数据**的输出。
- **处理**：RTT 的 min/avg/max/σ **手算**（见 `scripts/quality_probe.ps1`）。
  一般规律：带 `-SilentlyContinue` 的诊断脚本，凡是"指标恰好为 0/空"都要先怀疑取值失败，
  而不是先相信结论。


## F. 访问控制与版本升级（实测于 2.6.4 → 2.7.0）

### F1. 2.7.0 的 `[flags]` 段是严格模式，多一个键就起不来

- **现象**：换上新二进制后 `systemctl` 反复报 `failed`，重启计数一路涨，
  完整报错只有一行：`failed to load config from ...: failed to parse flags`
- **根因**：`rpc_portal` 和 `rpc_portal_whitelist` 在 2.7.0 的 `[flags]` 里被移除，
  而 2.7.0 对未知键**不做兼容**，直接解析失败
- **处理**：删掉这两个键；rpc 端口改用 `Environment=ET_RPC_PORTAL=127.0.0.1:15888`
  （实测这种写法能正常绑上），rpc 白名单不需要了
- **教训**：换版本前先拿一份**改过的配置副本**在隔离实例里加载一次，
  确认能起来再动生产。不要靠 `--help` 推断字段名

### F2. 安全模式**不存在单向兼容**，全网必须同时开

- **现象**：服务端一开 `[secure_mode]`，所有对端立刻消失，服务本身却是 active
- **日志原文**：
  `SecretKeyError("same-network peers must use the same secure mode")`
- **实测范围**：2.6.4 服务端 + 2.6.4 客户端 → 掉；
  2.7.0 服务端 + 2.6.4 客户端 → 也掉。
  官方文档「开启安全模式的服务端可以接受旧客户端连接」在本场景不成立
- **注意方向性**：反过来（客户端开、服务端没开）也连不上
- **正确顺序**：让所有节点准备好开关 → 服务端开（带自动回滚）→ 客户端逐个开
- **回滚陷阱**：客户端已经开了安全模式后，回滚服务端**不能恢复连接**，
  必须让客户端也关掉。所以这类改动要提前约好，别指望脚本兜底

### F3. `sshd` 的 `Match` 块不能放进 `sshd_config.d/`

- **根因**：`/etc/ssh/sshd_config` 第 24 行有 `Include /etc/ssh/sshd_config.d/*.conf`。
  `Match` 是「后面所有配置都变成条件生效」的开关，放进 include 的文件里，
  会让主配置后面所有全局指令被它接管
- **处理**：`Match User etguest` 追加到 `sshd_config` **文件末尾**；
  改完先 `sshd -t` 校验，通过再 `systemctl reload ssh`
- **配套**：`ChrootDirectory` 的目录必须 root 拥有且不可被 others 写；
  `ForceCommand internal-sftp` 不需要 chroot 里放任何二进制

### F4. 改 EasyTier 配置前，先确认「带外通道」能用

- **现象**：SSH 走的就是组网，配置一坏，人也被关在外面；公网 22 已关，进不去
- **铁律**：
  1. 先确认云控制台 WebShell 可登录（腾讯云 OrcaTerm）
  2. 用 `systemd-run --on-active=5 /path/script` 让脚本脱离当前 SSH 会话执行
  3. 脚本自带「N 秒内没有对端回来就还原并重启」
  4. 永远不要 `tmux kill-server`（会连别人的会话一起杀）

### F5. `credential_file` 必须写在 TOML **顶层**

- **现象**：写在 `[secure_mode]` 段下面，凭据不会持久化，重启后全部失效
- **正确写法**：

```toml
credential_file = "/var/lib/easytier/credentials.json"   # 必须在第一个 [table] 之前

[network_identity]
network_name = "..."
network_secret = "..."

[secure_mode]
enabled = true
local_private_key = "<base64 32 字节>"
```

- **为什么私钥要固定**：凭据是用这个私钥签的。不固定的话每次启动换密钥，
  已发出的凭据全部作废

### F6. 审批服务的限流不能用 `X-Real-IP` 取来源

- **现象**：直连（没有反向代理）时，`X-Real-IP` 由客户端随便填，
  换个头就绕过「同一 IP 最多 10 次」的限制
- **处理**：默认只认 socket 地址；只有明确部署在反向代理后面时，
  才通过 `ADMIT_TRUST_PROXY=1` 打开转发头
- **通用规律**：任何「按来源 IP 限流/封禁」的实现，都要先问一句
  「这个 IP 是内核告诉我的，还是对方告诉我的？」

### F7. `--no-tun` 是可选值参数，必须写 `--no-tun=true`

- **现象**：写 `--no-tun`（不带值）在 2.7.0 下会被忽略，仍然创建 TUN 设备；
  写 `--no-tun true`（空格分隔）直接报 `unexpected argument 'true'`
- **处理**：用等号形式 `--no-tun=true`。同类可选值参数（`--secure-mode` 等）同理
