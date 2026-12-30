# 各设备接入细节

按"填什么 → 常见问题"组织。核心信息卡见 `SKILL.md` §6a。

## 0. 通用铁律

| 项 | 值 | 说明 |
|---|---|---|
| 网络名 | 服务器生成的那个 12 位串 | **不是秘密**，任何人连上 11010 都能明文读到 |
| 网络密钥 | 24 位随机串 | **唯一的准入控制**。三处（节点 + 每台设备）必须一致 |
| 接入点 | `tcp://<公网IP>:11010` | 家用/办公宽带可加 `udp://` |
| **DHCP** | **必须勾上** | 不勾就没有 `10.x` 地址，症状是"连上了但访问不了" |
| 私有模式 | 客户端**不要**开 | 那是服务端参数 |
| `relay_network_whitelist` | 客户端写 `""` | 空 = 这台设备不给任何人转发，中转只能落回服务器（§0b） |
| `need_p2p` | 客户端写 `true` | 主动把每一对谈成直连，画质问题的正解往往在这（`SKILL.md` §4c/§4b） |
| `latency_first` | **任何节点都不要开** | 它按延迟重新选路，会把中转从服务器改道到设备上 |

密钥自己取，不要经聊天工具：

```bash
grep network_secret /etc/easytier/easytier.toml
```

## 0b. 关掉了客户端的转发：让中转只落回服务器

**为什么每台都要管**：转发权是**每个节点自己的开关**，服务器上配一次只管服务器自己。
被选中当转发方的那台设备要交出上行带宽 + 电量，路径还变成不可控的「A→设备→B」，
远程桌面画质就是这么糊的（完整论证与判据见 `SKILL.md` §4b）。

每台客户端 `[flags]` 加两行：

```toml
[flags]
relay_network_whitelist = ""   # 空 = 我不给任何人转发（这是策略，不是笔误）
need_p2p = true                # 主动把每一对谈成直连，根本不依赖中转
# 绝对不要写 latency_first = true（它会把中转从服务器改道到设备上）
```

### 各客户端到底能不能写这两行（实测矩阵）

| 客户端形态 | `relay_network_whitelist` | `need_p2p` | 说明 |
|---|---|---|---|
| easytier-core + TOML（Linux / Windows 一键装包） | ✅ | ✅ | 写进 `[flags]` 后重启，最省事 |
| easytier-core 命令行 | ✅ `--relay-network-whitelist`（**不给值**） | ✅ `--need-p2p` | 命令行不会被 `--config-file` 丢字段 |
| 官方 EasyTier GUI | 有"高级/转发白名单"项时填，没有就走 TOML | ✅ | 装之前先翻一遍设置页确认 |
| **QtEasyTier**（例：管理机上的 GUI 客户端） | ❌ **字段表里没有这一项** | ✅ GUI 里的 P2P 开关 | 实测它的 `network_config_fields` 有 48 个字段（含 `foreign_network_whitelist`、`relay_all_peer_rpc`、`latency_first`），**没有** `relay_network_whitelist` → 想关转发只能改用 easytier-core + TOML |
| 官方 iOS / Android App | 按版本，未实测 | 按版本 | 打开高级/自定义配置确认；确实没有就接受"这台仍可能被选中"，用 `need_p2p` 把依赖压到最低 |

**GUI 写不了不等于没办法**：QtEasyTier 这类客户端虽然关不了自己的转发，但只要
`latency_first` 保持关闭 + 每台都 `need_p2p = true`，实测路由就会稳定落在
「直连 或 服务器」上（例：管理机→iPad 的 `next_hop` 就是服务器）。差别是：
这条路**没有配置层保证**，链路质量一变就可能改道到设备上。

### 空值到底怎么写、怎么确认生效

写法是**空字符串** `relay_network_whitelist = ""`（不是 `[]`）。判据别看文件，
看运行时生效配置：

```bash
easytier-cli -o json node | jq -r .config | grep -E 'relay_network_whitelist|latency_first'
easytier-cli -o json route                       # next_hop_ipv4 只允许 DIRECT 或服务器的 10.x
bash scripts/relay_check.sh RELAY=<服务器10.x>
```

Windows 客户端没装 jq 时用 PowerShell：

```powershell
easytier-cli -o json node  | ConvertFrom-Json | Select-Object -ExpandProperty config
easytier-cli -o json route | ConvertFrom-Json |
  Select-Object ipv4, hostname, next_hop_ipv4, path_len
```

### 改完的验收（不能省）

**一次只改一台**。关掉客户端转发有个反直觉的风险：路由仍可能把那台选成下一跳，
而它已经声明不转发 → **黑洞**（不是回落到服务器）。所以每台改完都要：

```bash
for ip in <网内全部 10.x>; do echo "== $ip"; ping -c 20 -W 2 "$ip" | tail -2; done
```

要求 **0% 丢包**。哪一台不通，就把那一台的白名单改回 `"<网络名>"`，再单独查那一对
为什么被选中（见 `pitfalls.md` E5）。

## 1. 桌面（Windows / macOS / Linux）

最简单，双协议都填：

```
tcp://<公网IP>:11010
udp://<公网IP>:11010
```

命令行等价（带上 §0b 的两项策略参数）：

```bash
easytier-core -d --network-name <名字> --network-secret <24位> \
  -p tcp://<公网IP>:11010 -p udp://<公网IP>:11010 \
  --relay-network-whitelist --need-p2p true
```

- `-d` 是 **dhcp**，不是 daemon。最容易看错的参数。
- 想省事：给公网 IP 挂 A 记录，IP 变了客户端零改动。
- ⚠️ **验证和接入一律用内网/公网 IP，不要用 `127.0.0.1`**：EasyTier 会绑网卡做
  多路径探测，连 loopback 的包从错误网卡发出，永远卡 `SYN-SENT`
  （见 `pitfalls.md` B5/D2）。这是客户端行为，不是服务器故障。

### Windows 专属

虚拟网卡建起来之后**紧接着**的坑：Windows 把 `et_*` 网卡归入 **Private** 配置文件，
而 SMB 445 / WinRM 5985 的内置入站规则**只在 Domain/Private 下启用** →
**组内任何设备都能访问你这台机器的这些端口**。详见
`references/protocols.md` §5。

```powershell
Get-NetConnectionProfile | Format-Table -AutoSize Name,InterfaceAlias,NetworkCategory
# 二选一：
Set-NetConnectionProfile -InterfaceAlias et_xxx -NetworkCategory Public
# 或按网段显式拦截危险端口
foreach($p in 445,5985,47001){ New-NetFirewallRule -DisplayName "Block-Overlay-$p" `
  -Direction Inbound -Action Block -Protocol TCP -LocalPort $p -Profile Any }
```

虚拟网卡建不起来（`TunDeviceError`）是**客户端本机问题**，不要动服务器。
排查见 `references/pitfalls.md` D1（含那份实测命中率最高的
死 COM 组件检查脚本）。

## 2. 移动端（iOS / Android）—— **必须只填 TCP**

### 为什么

实测：手机端即使**名称和密钥全对、握手成功**，仍会在 6 秒后被打死：

```
WARN peer_ospf_route: session id mismatch ... dst_peer_id=<手机>
WARN peer_conn_ping: pingpong loss too much  loss_rate_1=1.0  closing the connection
```

对照桌面端 `tcp,udp` 双通道 0% 丢包。原因是**移动运营商的对称 NAT**：
两台移动设备都在 Symmetric NAT 后，谁也打不通谁；UDP 打洞失败还会拖垮整条连接。
`peer` 表的 NAT 列会显示 `Symmetric`。

### 怎么做

| 字段 | 填什么 |
|---|---|
| 网络名 | 服务器那个 12 位串 |
| 网络密钥 | 24 位串 |
| 接入点 | **只填 `tcp://<公网IP>:11010`** |
| UDP | **留空 / 不勾** |
| DHCP | ✅ 勾上 |

只填 TCP 后实测手机从"连不上"变成连接成功。代价是延迟比桌面高（TCP 栈 + 绕路），
但可用性从 0 到 1，这个交换永远划算。

### 验证有没有生效

节点侧（服务器上）跑：

```bash
journalctl -u easytier -f -n 0 | grep --line-buffered -viE 'SecretKeyError'
```

让用户在手机上点连接，然后看：

| 现象 | 结论 |
|---|---|
| 出现 `<手机IP>:11010` 相关日志且 peer 表多出一行 | ✅ 成功 |
| 只有 `SecretKeyError` 刷屏 | 密钥/网络名错了（**或**有人在爆破，要看 IP 是不是陌生） |
| 握手成功但立刻 `pingpong loss` / `remove_peer` | NAT 问题 → 确认只填了 TCP |
| peer 表有它但**没有 10.x** | 三处配置不一致，且**不报任何错** |

### 中继是正常的，但"谁在中转"要查对

手机和 iPad 都在 Symmetric NAT 后，它们之间互访**必然走中继**。`peer` 表会显示
"手机看到 iPad 是中继，iPad 看到手机也是中继"——

**这不是 bug，而且这两句都不说明谁在转发。** "看到 X 是中继"的含义是
「**到 X** 的这条链路是被中继的」，不是「X 在当转发方」。连接是成对独立的：

```
手机 ──直连──→ 服务器      ← 手机视角
手机 ──中继──→ iPad        ← 手机视角，中继方是服务器（不是 iPad！）
```

**唯一判据**是路由表的下一跳：

```bash
easytier-cli -o json route | grep -A1 <目标10.x>    # next_hop_ipv4 = 谁在转发
```
- `DIRECT` → 这对是直连，没经过任何人
- 服务器的 `10.x` → 正常，转发权本来就在服务器
- **别的设备的 `10.x` → 那台设备在交出带宽和电量**，按 §0b 关掉它的转发

⚠️ 常见的错误归因：喊"iPad 当中转方把画质搞糊"，实测 `next_hop` 却是服务器
——真实原因是到 iPad 那条接入链路本身有丢包（先按 `SKILL.md` §4c 分层，别白改配置）。

## 3. 叠加网内怎么访问服务

叠加网里可以互相直连 `10.x`，但有两类服务访问不到：

| 情况 | 症状 | 处理 |
|---|---|---|
| 服务只监听 `127.0.0.1` | 叠加网访问不到 | 显式搬出来绑到虚拟网卡地址 |
| 服务监听 `0.0.0.0` | 直接可用 | — |

搬出来的做法（绑虚拟网卡地址，**不要**绑 `0.0.0.0`，否则公网也敞开了）：

```powershell
# Windows
netsh interface portproxy add v4tov4 listenaddress=<10.x> listenport=<端口> `
  connectaddress=127.0.0.1 connectport=<端口>
```

⚠️ 用「网络名 + 主密码」的固定设备，虚拟 IP 由 DHCP 分配、重连后会变
（见 `pitfalls.md` D4）。依赖固定 IP 的东西（书签、portproxy、
防火墙 `-RemoteAddress`）都会失效。

> **例外**：临时访客走易联客户端时，虚拟 IP 由准入服务在批准环节**静态分配**
> 并随通行证下发（`--ipv4 <ip>/<前缀> --dhcp=false`），因此不会漂 ——
> 面板正是靠这个固定地址做端口级放行。

## 临时访客自助申请（易联客户端 / EasyLink）

**先分清两条路，别混**：自己的固定设备用「网络名 + 网络密码 + 安全模式」，
由 QtEasyTier 的后台守护服务维持，**不需要凭据**；临时访客没有主密码，
才走「粘贴接入 JSON → 申请 → 批准 → 通行证 → `--credential` 入网」。

### 用官方 EasyTier GUI / QtEasyTier 输「网络名 + 密码」登录，要不要准入？

**不需要走 8443 的准入审批，但一定需要防火墙放行 —— 这是两件事。**

| 问题 | 答案 |
|---|---|
| 要不要「申请 → 批准 → 通行证」？ | **不要**。主密码就是准入凭据，输对就能进组网。 |
| 进来之后能不能访问服务器端口？ | **默认不能**。`ET_ACL` 链按 IP 判定，跟你怎么登录的无关。 |
| 为什么连上了却什么都打不开？ | 全局模式是「默认拒绝」时，**未登记 IP 一律 DROP**。 |

判据在服务器上，一眼就能确认：

```bash
grep -E 'ACL_ADMIN_IPS' /etc/systemd/system/et-acl.service.d/*.conf
iptables -S ET_ACL          # 有 -s <它的10.x> -j ACCEPT 才是放行
```

所以固定设备用主密码登录后，还必须二选一：

1. **加一条放行规则**：面板「③ 高级端口规则」按 IP 放行；
   但主密码登录的地址是 **DHCP 分配、重连会变**，规则会失效。
2. **进保护名单**：全端口放行、永不被封，但**访客绝不能进这个名单**。

> **实践建议**：连自己人也走「易联客户端 + 准入」更省事 —— 准入会
> **静态分配固定组网 IP**（`--ipv4` 固定、关 DHCP），地址不漂、权限可勾选、
> 到期自动回收、随时可吊销。主密码那条路适合「装不了客户端」的设备
> （路由器、NAS、别人的手机），代价是地址会漂、权限只能靠手工规则。

⚠️ 反过来说：**把主密码给出去 = 给出了一张永不过期的组网门票**。
拿不到通行证的人，只要知道网络名和主密码就能进；改主密码才会全部失效。
所以主密码只给自己，访客一律发接入 JSON。

客户端**只有一个输入框**：把管理员从 8899 面板「复制访客接入 JSON」
拿到的一段 JSON 直接粘贴进去；也可以只填一行申请地址（面板另有
「只复制申请地址（含票据）」按钮，给的是 `https://…:8443/?t=<票据>`）。
点「请求准入」后：

1. `POST <申请地址>/api/apply`，带 `hostname` / `machine_id` / `note` / `ticket`
   —— **不需要任何密码，也不需要先进组网**，只要 8443 公网可达。
   `ticket` 是时变票据，5/10 分钟一换；过期返回 403，客户端会提示
   「让管理员重新复制」。
2. `POST /api/apply` 同时下发 `pending_ttl` / `pending_until`；客户端每 3 秒轮询
   `GET /api/status/<rid>`，状态栏显示剩余等待时间，本地等待与服务端上限对齐。
3. 管理员在 8899 面板点「同意」→ 弹出 iframe 配置面板，一次选好
   **准入端口（勾服务）/ 准入有效期 / 常用设置** → 点「同意并签发」才真正批准。
   **没勾服务 = 一个端口都不放行**，这是默认状态。
4. 批准后响应带 `credential` / `network_name` / `mesh_ip` / `mesh_cidr`。
   `mesh_ip` 是服务端从自己网段自动分配的组网 IP，客户端自动保存，
   不用任何人手填。
5. 点「连接」，命令行是：
   ```
   easytier-core --network-name <网络名> --credential <通行证> --secure-mode true \
                 -p <对端地址> --ipv4 <mesh_ip>/<前缀> --dhcp=false
   ```
   `--ipv4` 带掩码且关 DHCP，地址才不会漂；面板按这个 IP 精确放行端口。

⚠️ **服务端开了 secure mode 时，访客端必须同样开启**，否则连不上。

其他要点：
- **包里不预置任何地址**：`defaults.json` 全空，同一个 exe 可以给任何部署用。
  换服务器只要重新粘贴新的接入 JSON，不用重打包；绑固定域名可一劳永逸。
- **一键复制的内容由服务端白名单构造**（`GET /api/join/guest`）：
  `admit_url` / `peer` / `network_name` / `ticket` / `valid_until`；
  主密码、通行证、管理员口令、业务服务地址都不在其中。
- 客户端 `GUEST_KEYS` 只接受四项公共信息；`split_ticket_url()` 会把
  带 `?t=` 的单地址解析成「纯地址 + 票据」。粘贴内容里若含
  `secret/pass/token/key/cred` 等疑似敏感键，会弹警告并全部忽略。
- 界面不显示服务器地址、内网地址或业务服务地址，也不会自动打开浏览器；
  高级设置里的参数默认打码，但会显示服务端分配的组网 IP。
- **批准 ≠ 放行**：能访问哪些服务由管理员勾选决定，客户端不做任何探测。
- 连接状态以「本机出现新的 IPv4」判断，不依赖任何预置服务地址；
  内核日志在 `%APPDATA%/EasyLink/core.log`。
- 8443 是自签证书，访客还没装根 CA，客户端在「提交申请 / 轮询状态」两步跳过证书校验。
- 申请限流按来源 IP（同一 IP + 同一 machine_id 已有 pending 会返回原单）。

### 申请会过期（v1.3.0）

管理员在等待上限内没点「同意」，申请单在服务端自动作废，`/api/approve` 也会被拦截。
`/api/status` 返回 `status=expired` + `expired_reason=pending_timeout` 时，客户端弹
「申请已超时」，明确告诉对方：让管理员重新点「复制访客接入 JSON」发过来，
粘贴新信息后再点一次「请求准入」。旧单号不能复用。
注意区分：接入信息过期是还没点申请（票据 403），申请单过期是已经点过申请但没人批。

## v1.3.1 客户端：权限自查

批准之后管理员改了勾选，访客原来只能靠试——被挡了分不清是「没勾」还是「端口写错」。
v1.3.1 加了**刷新权限**（主界面输入框下面 + 托盘右键菜单）：

- 客户端把最近一次获批的申请单号存进 `config.json` 的 `rid`；
- 点按钮 → `GET <申请地址>/api/status/<rid>` → 显示「当前放行端口：8791, 8223」，
  没勾服务时明确显示「当前没有放行任何端口（管理员未勾选服务）」；
- 只回**端口号**，不含服务名、备注、别人的授权，也不含任何密码；
- 服务端侧：`POST /api/perm`（面板调用）写入 `granted_ports`，
  批准时也随 `/api/approve` 一起落库，所以客户端拿到的永远是最新快照。

## v1.3.0 客户端界面与系统托盘

- 右下角托盘图标常驻：灰=未连接 / 黄=连接中或等待批准 / 绿=已连接 / 红=异常；
  悬停显示状态文字与组网 IP。
- 右键菜单：打开主界面 / 连接 / 断开 / 请求准入 / 退出。
- 窗口 X 只最小化到托盘，不会断开；开机自启只驻留托盘。
- 窗口底部状态栏显示内核 PID、组网 IP、申请进度与等待批准的剩余时间。
- 程序图标、窗口图标、安装器图标与 exe 版本资源（v1.3.1 为 1.3.1.0）均已内置。
- 客户端里不包含也不展示任何具体内网业务服务地址。
