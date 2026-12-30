# systemd 模板 / 端口 / 客户端速查

本技能**只用二进制 + systemd**（原因见 `SKILL.md` §0）。
下面 §3 是权威模板，与 `scripts/deploy.sh` 生成的内容保持一致。

## 1. `-l <端口>` 的展开规则

传端口号（而非 URL）时，一个端口会展开成一整组：

| 协议 | 端口 | 传输特点 | 适用 |
|---|---|---|---|
| `tcp` | 11010 | 可靠，穿透性一般 | 基础接入 |
| `udp` | 11010 | 打洞主力 | 家宽/办公宽带加上 |
| `ws` | 11011 | 明文 WebSocket | 走反代/被 TCP 阻断时 |
| `wg` | 11011 | WireGuard 语义 | 弱网、抗封锁 |
| `quic` | 11012 | UDP 上的可靠传输 | UDP 可用但 TCP 被限速时 |
| `wss` | 11012 | TLS WebSocket | 只放行 443 类端口时可复用 |
| `faketcp` | 11013 | 伪装 TCP（走 UDP） | 对抗 QoS 限速 |

本技能默认**窄监听**，只开 11010：

```
-l tcp://0.0.0.0:11010 -l udp://0.0.0.0:11010
```

想让 wg/quic/wss 可用就整段放行 11010-11013，然后改成 `-l 11010`。
**放行范围要和实际监听严格对齐**——没人监听却放着规则 =
将来某天装了对应服务时的意外暴露。

## 2. 云安全组怎么填

私有节点最终形态是**公网只留 11010**：

| 协议 | 端口 | 来源 | 说明 |
|---|---|---|---|
| TCP | 11010 | `0.0.0.0/0` | 必留。移动端只能走这条 |
| UDP | 11010 | `0.0.0.0/0` | 家宽/办公建议留；**移动端不指望它** |
| TCP | 22 | — | 叠加网验证通过后**删掉** |
| 15888 / 15999 | — | **永远不要放行** | RPC 管理面 = 节点控制权 |

- 方向必须是**入方向 ingress**。
- 常见错误：协议只勾 TCP → UDP 打洞不可用。
- ⚠️ **不要**把 11010 的来源限定成自己的出口 IP：家宽出口会变、手机是另一个地址，
  而接入点的意义就是"任何地方都能连进来"。失败模式是"出门在外静默失效"。

主机防火墙（如果启用）：

```bash
ufw allow 11010/tcp && ufw allow 11010/udp
```

## 3. systemd 模板（权威版）

`deploy.sh` 生成的 `/etc/systemd/system/easytier.service` 就是这个形状：

```ini
[Unit]
Description=EasyTier private node (<节点名>)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# 凭据走 --config-file，【绝不】写进 ExecStart ——
# ExecStart 会被 ps 和 systemctl status 原样展开。
ExecStart=/usr/local/bin/easytier-core --config-file /etc/easytier/easytier.toml \
  --rpc-portal 15888 \
  --rpc-portal-whitelist 127.0.0.1/32,127.0.0.0/8,::1/128 \
  --console-log-level warn
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

**为什么这三项必须在命令行**（`--config-file` 对它们无效，见 `pitfalls.md` A1）：

| 参数 | 作用 |
|---|---|
| `--rpc-portal 15888` | 显式指定。**实测** `-r` 单独用会绑 `0.0.0.0`，与 help 文字不符 |
| `--rpc-portal-whitelist 127.0.0.1/32,...` | 限定只有 loopback 能调 RPC |
| `--console-log-level warn` | **防止 core 把完整配置（含 `network_secret`）打进 journal** |

配套的 `/etc/easytier/easytier.toml`（mode 600）：

```toml
instance_name = "et-node-01"
hostname = "et-node-01"
dhcp = true                    # 自动分配 10.x(不是 daemon)

listeners = [
    "tcp://0.0.0.0:11010",
    "udp://0.0.0.0:11010",
]
# NAT 型云主机必填：网卡上是内网 IP，公网由平台 NAT
mapped_listeners = ["tcp://<公网IP>:11010"]

[network_identity]
network_name = "<12位随机>"
network_secret = "<24位随机>"      # ← 这行是全部的门槛

[flags]
private_mode = true
relay_network_whitelist = "<网络名>"   # 服务器保留转发权；客户端写空值
tld_dns_zone = "et.internal"           # 绝不用 et.net（真实公网域名且泛解析）
# 不要写 latency_first = true —— 它会把中转从服务器改道到设备上(pitfalls E4)
# rpc_portal / rpc_portal_whitelist 不要写在这里：2.6.4 静默无效，
# 2.7.0 直接报 "failed to parse flags" 起不来。改用环境变量
# ET_RPC_PORTAL=127.0.0.1:15888（见 SKILL.md §3d）
```

### 每台客户端的 `[flags]`（强制"中转只走服务器"）

```toml
[flags]
relay_network_whitelist = ""   # 空 = 本机不给任何人转发（策略，不是笔误）
need_p2p = true                # 主动把每一对谈成直连，减少对中转的依赖
```

### 需要「临时访客」时追加的段（仅服务端）

```toml
credential_file = "/var/lib/easytier/credentials.json"   # 顶层，不能写在 [secure_mode] 下

[secure_mode]
enabled = true
local_private_key = "<openssl rand -base64 32 的结果>"   # 必须固定，否则重启后已发凭据全废
```

⚠️ 开了这段之后**全网所有节点都要开安全模式**，否则对端全被拒
（`same-network peers must use the same secure mode`）。迁移顺序见 SKILL.md §6c。

`deploy.sh` 会把这段连网络名、接入点一起写成 `/etc/easytier/client-relay-policy.txt`
（644，不含密钥），照抄即可。**哪些 GUI 根本没有这两个字段**（QtEasyTier 实测没有
`relay_network_whitelist`）见 `clients.md` §0b 的支持矩阵。

判据不看文件，看运行时：

```bash
easytier-cli -o json node | jq -r .config | grep -E 'relay_network_whitelist|latency_first'
easytier-cli -o json route                    # next_hop_ipv4 只允许 DIRECT 或服务器的 10.x
RELAY=<服务器10.x> bash scripts/relay_check.sh
```

`LimitNOFILE` 不能省——默认 1024，连接数上到就拒新连接。
`NoNewPrivileges=true` 不影响建 TUN（进程本来就是 root，不靠提权）。

```bash
systemctl daemon-reload && systemctl enable --now easytier
journalctl -u easytier -f
```

## 4. fail2ban

针对 SSH 爆破（比 11010 更该先做）：

```ini
# /etc/fail2ban/jail.d/sshd-hardening.local
[sshd]
enabled  = true
maxretry = 5
findtime = 10m
bantime  = 24h
bantime.increment = true
bantime.factor    = 2
bantime.maxtime  = 7d
# ⚠️ 必须把自己的出口 IP 也加进来，否则改配置时把自己关在门外
ignoreip = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 <你的出口IP>
```

```bash
fail2ban-client status sshd
fail2ban-client get sshd bantime maxretry findtime
```

针对 EasyTier 握手失败的限流，见本文 §4。

## 5. 客户端速查

```bash
# 桌面 / 家用宽带: 双协议 + 不转发 + 主动直连
easytier-core -d --network-name <名字> --network-secret <24位> \
  -p tcp://<公网IP>:11010 -p udp://<公网IP>:11010 \
  --relay-network-whitelist --need-p2p true

# 移动端: 只 TCP（同样带上后两个参数；用 App 就照 clients.md §0b 的矩阵填）
easytier-core -d --network-name <名字> --network-secret <24位> \
  -p tcp://<公网IP>:11010 \
  --relay-network-whitelist --need-p2p true
```

- `--relay-network-whitelist` **后面不给任何值** = 白名单为空 = 本机不转发。
  这是命令行写法，等价于 TOML 里的 `relay_network_whitelist = ""`。

- `-d` = **dhcp**（自动拿 10.x），不是 daemon。最容易看错的参数。
- **DHCP 必须开**，否则没有 `10.x` 地址，症状是"连上了但访问不了"。
- `-p` 可重复，客户端自动选路。
- 建议挂域名 A 记录，IP 变了客户端零改动。
- ⚠️ 不要用 `127.0.0.1` 做接入点（客户端会绑错网卡，永远 SYN-SENT）。

各设备详细填法见 `clients.md`。

## 6. 运维

```bash
systemctl status easytier
journalctl -u easytier -f
easytier-cli --rpc-portal 127.0.0.1:15888 peer     # 拓扑
systemctl restart easytier
```

排查客户端连不上时挂实时监控（过滤掉公网爆破噪音）：

```bash
journalctl -u easytier -f -n 0 | grep --line-buffered -viE 'SecretKeyError' \
  > /tmp/watch.log &
# 让用户去点连接，然后 tail /tmp/watch.log
```

| 日志特征 | 含义 |
|---|---|
| `SecretKeyError("network identity not match")` 连续刷 | 有人在爆破，**不是**你的设备 |
| 握手成功 → `pingpong loss too much ... loss_rate_1=1.0` | **NAT 打洞失败**（移动端几乎必中） |
| `session id mismatch` 跟着 `remove_peer` | 正常重连噪声 |
| peer 表有对方但**没有 10.x** | 三处配置不一致，且**不报任何错** |
