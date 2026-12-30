---
name: mesh-tls
description: 给内网 / 叠加网（EasyTier、WireGuard、Tailscale、家庭局域网）里的自建服务签发一套统一的**自签 HTTPS 证书**，让浏览器、手机 App、桌面客户端不再弹"不安全"，同时完全不暴露公网、不需要域名备案。支持**一服务一子 CA**（按服务选择性信任，批准哪个服务就只信任哪个）与全量根 CA 两种分发模式，并能生成 Windows 一键安装脚本。适用于：内网服务提示"证书不受信任"、想给自己搭的 Vaultwarden / 面板 / Web 终端 / API 加 HTTPS、多个服务各有一套自签证书想统一、换了服务器或设备要重新签发、证书到期要续签、安卓 App 连不上自签服务、iOS 装完描述文件仍然报不安全、想按服务分别授权证书。触发词：自签证书、根证书、CA、子 CA、internal CA、mkcert、HTTPS 不受信任、NET::ERR_CERT、证书过期、给内网服务加 https、self-signed、一键安装证书。
license: MIT
compatibility: opencode
metadata:
  opencode/autoinvoke: "false"
  version: "2.0.0"
---

# 内网统一自签证书（一套 CA 管所有服务）

## 为什么需要这个技能

内网服务的痛点不是"没有 HTTPS"，而是**信任分发**：每个服务各自 `openssl req -x509` 生成一张自签证书，
结果是每张都要在每台设备上单独信任一次，证书一多就没人管得过来，最后全变成"点继续访问"。

正确做法：**一个根 CA（只建一次）+ 每个服务一张由它签发的证书**。
设备只需要信任一次根 CA，以后新增服务、换证书、续期都不用再动设备。

## 什么时候用

- 内网服务浏览器提示「证书无效 / 不安全 / NET::ERR_CERT_AUTHORITY_INVALID」
- 已经有自签证书，但是**每个服务一套**，想统一
- 换了服务器、组网地址变了、证书过期，需要重签
- 要给手机 App（Bitwarden、Nextcloud、Immich 等）用，而这些 App 强制要求 HTTPS
- 用户明确问「自签证书能不能用」「安卓为什么连不上」

## 工作方式（先记住这四条）

1. **CA 只建一次，永不重建**。重建 CA = 所有设备都要重装，等于全部重来。
2. **服务器证书可以随时重签**，签完把新文件替换掉、重启服务即可，设备无感。
3. **证书绑定的是名字**（IP 或域名）。组网 IP 一变，证书立刻失效，必须重签。
4. **服务端必须下发 fullchain**（站点证书 + 签发它的 CA）。少这一段，设备装了证书
   照样报不安全 —— 这是本 skill 里最贵的一个坑，见第 2.1 节。

## 0. 先看清现状

```bash
# 有哪些服务在监听、哪些已经是 HTTPS
ss -lntp | awk 'NR>1{print $4, $NF}'

# 某个端口用的是哪张证书、谁签的
echo | openssl s_client -connect <IP>:<PORT> 2>/dev/null | openssl x509 -noout -subject -issuer -dates
```

判断标准：

| 现象 | 含义 |
|---|---|
| 端口是明文 HTTP | 需要加 TLS（见第 3 节配方） |
| `issuer` 和 `subject` 相同 | 自签单证书，没有 CA，设备无法统一信任 |
| `issuer` 是某个 CA，但有多套 | 需要统一到一套 CA |
| `issuer` 是「EasyTier Svc xxx」 | 已经是子 CA 模式，**检查服务端有没有发中间链** |

## 1. 建根 CA（幂等，只跑一次）

```bash
bash scripts/init-ca.sh --dir /opt/mesh-tls --cn "My Mesh CA"
```

输出 CA 路径与 SHA256 指纹。**指纹务必记下来**，各设备装完要核对。

- `--dir` 默认 `/opt/mesh-tls`
- 已有 `ca.crt` 时不会重建，只打印信息 —— 这是刻意设计，防止手滑把整套信任链作废
- `ca.key` 权限 600，只留在服务器上，**绝不外发**

**建完立刻自检**（这一步跳过会在 Python 客户端上翻车）：

```bash
openssl x509 -in /opt/mesh-tls/ca.crt -noout -text | grep -A1 "X509v3 Key Usage"
# 必须能看到 Certificate Sign / CRL Sign
```

`basicConstraints=CA:TRUE` 不够。缺 `keyUsage=critical,keyCertSign,cRLSign` 时，
curl / 浏览器 / Windows / iOS 都能正常用，但 **Python 3.13+ 默认开启的
`VERIFY_X509_STRICT` 会整条链拒绝**，报
`CA cert does not include key usage extension`，非常难排查。
如果手上是别人留下的旧 CA，跑 `python3 scripts/repair-ca.py --dir <CA目录> --out /srv/ca`
用**同一把私钥**补签一张合规 CA（私钥/公钥/SKID 不变，设备不用重装，服务不用重启）。

⚠️ **补签后必须同步服务器自己的系统信任库**，只更新 `/srv/ca` 分发文件是不够的：
服务器上跑的 Python / Node / curl 走系统 CA 包，如果里面还是旧 CA，
严格校验依旧会报上面那个错。检查与修复：

```bash
ls /usr/local/share/ca-certificates/
openssl x509 -in /usr/local/share/ca-certificates/<你的CA>.crt -noout -text | grep "Key Usage" || echo "旧 CA，需替换"
cp /srv/ca/ca.crt /usr/local/share/ca-certificates/<你的CA>.crt
update-ca-certificates --fresh
python3 -c "import urllib.request; print(urllib.request.urlopen('https://<内网IP>:<PORT>/', timeout=8).status)"
```

## 2. 给服务签证书

两种模式，**先选对再动手**：

| | 根 CA 直签（旧） | 一服务一子 CA（推荐） |
|---|---|---|
| 命令 | `issue.sh` | `issue.sh --subca` |
| 落地位置 | `certs/<name>.crt` | `svc/<sid>/{ca.crt,ca.key,server.crt,server.key}` |
| 设备装什么 | 根 CA | 该服务的子 CA |
| 信任范围 | 装了就信任**全部**服务 | 只信任**这一个**服务 |
| 适用 | 单人自用、服务少、不在乎范围 | 多人 / 要按服务授权 / 接组网面板 |

**为什么子 CA 能实现隔离**：TLS 的信任锚是**签发者 CA**，不是 IP、也不是端口。
每个服务一张子 CA（`pathlen:0`）之后，装 A 的子 CA 只让 A 变安全，B 的链断在未知
CA 上照样报警。已用 `openssl verify -partial_chain`（模拟 Windows「装进 Root 即信任」
的行为）实测：只装 A → A 通过、B 失败；装根 CA → A、B 都通过。

### 2.1 ★ 服务端必须发 fullchain（最容易翻车的一条）

子 CA 不是自签证书，它是被根 CA 签的中间 CA。**服务端只发站点证书时，客户端拿不到
中间 CA，链补不全，装了子 CA 也白装。**

```bash
# 签证书时直接生成 fullchain
bash scripts/issue.sh --dir /opt/mesh-tls --subca --chain \
  --name panel --san "IP:10.10.10.1"
# → svc/panel/fullchain.pem（站点证书 + 子 CA，2 张）
```

⚠️ **这条对「全量模式装根 CA」同样成立**。直觉上「装了根 CA 就什么都能验」，
实际不行：我们的证书没有 AIA 扩展，Windows 无法自动去下载中间 CA，只能靠服务端
在握手时发过来。实测结果：

```bash
# 只装根 CA、服务端只发叶子 → 失败
openssl verify -CAfile ca/ca.crt ca/svc/panel/server.crt
#   error 20 at 0 depth lookup: unable to get local issuer certificate

# 只装根 CA、服务端发 fullchain（-untrusted 模拟服务端下发的中间链）→ 通过
openssl verify -CAfile ca/ca.crt -untrusted ca/svc/panel/ca.crt ca/svc/panel/server.crt
#   OK
```

所以**不管哪种分发模式，服务端证书文件一律用 `fullchain.pem`**。
症状是「证书明明装了、浏览器还是不安全」，极难往「服务端少发一段」上想。

### 2.2 各服务的证书参数

| 参数 | 说明 |
|---|---|
| `--san` | **必填**，逗号分隔，`IP:` 或 `DNS:` 前缀。写全所有访问方式，漏一个就有一处报警告 |
| `--days` | 默认 825。**超过 825 苹果设备直接拒绝**，脚本会拦 |
| `--name` | 服务名，同时是 `svc/<name>/` 目录名与子 CA 的 CN 来源 |
| `--subca` | 用专属子 CA 签发（推荐）。不加则是旧的根 CA 直签 |
| `--chain` | 额外产出 `fullchain.pem` |
| `--force` | 已存在也强制重签。**默认幂等复用**，避免无谓打断服务 |

**幂等行为**（重要，别以为是没生效）：

- 子 CA 已存在 → 直接复用，**不重签**。重签会让已装该子 CA 的设备全部失效。
- 站点证书已存在且 SAN 没变 → 跳过。
- SAN 变了 → 只重签站点证书，子 CA 不动（设备不用重装）。

```bash
bash scripts/issue.sh --dir /opt/mesh-tls --subca --chain --name vault \
  --san "IP:10.0.0.1,DNS:vw.mesh.local"
```

**新设备 / 新服务要证书时，只需要重跑这一条**，不用碰 CA，也不用动其他设备。

### 2.3 目录布局（与 easytier-private-node 的硬约定）

`easytier-private-node` 的 `bootstrap_cert.py` 读的就是这套路径。**两边必须逐字节一致**，
否则「一边签的子 CA，另一边看不见」，表现为面板里明明有服务、证书状态却是未签发。

```
<CA_DIR>/                          CA_DIR 默认 /opt/mesh-tls
├── ca.crt  ca.key                 根 CA（ca.key 600，绝不外发）
├── certs/<name>.crt|.key          根 CA 直签的服务证书（旧模式，仍支持）
└── svc/<sid>/
    ├── ca.crt                     该服务的子 CA 证书（可公开，设备装这个）
    ├── ca.key                     子 CA 私钥（600，绝不外发）
    ├── server.crt  server.key     站点证书（子 CA 签）
    └── fullchain.pem              server.crt + ca.crt（服务端加载这个）
```

对应 Python 侧：`SVC_DIR = os.path.join(CA_DIR, 'svc')`，
文件名固定 `ca.crt` / `ca.key` / `server.crt` / `server.key`。
**改这里必须同步改 `bootstrap_cert.py`，反之亦然。**

`<sid>` 只允许 `[A-Za-z0-9_-]`，截断 40 位（防目录穿越，两边同规则 `safe_sid()`）。

**互通已验证**：mesh-tls 签的子 CA，服务端 `ensure_service_ca()` 返回「已存在」直接复用；
服务端签的子 CA，mesh-tls 的 `audit.sh` 能正常识别并巡检。谁先签都行。

## 3. 把证书挂到服务上（四种实测配方）

### Caddy

```caddyfile
https://10.0.0.1:8443 {
    tls /opt/mesh-tls/certs/vault.crt /opt/mesh-tls/certs/vault.key
    reverse_proxy 127.0.0.1:8080
}
```

⚠️ 全局块**绝对不要写 `auto_https off`** —— 它会把显式 `tls` 的站点也一起关掉，
端口变成明文，症状是"配置没报错但浏览器说协议错误"。只想干掉 :80 的自动跳转就写
`auto_https disable_redirects`。

⚠️ **Caddy 的站点地址写 `https://<IP>:<port>`，实际监听的是全接口 `:port`，不是只监听那个 IP。**
如果同一个端口已经被 docker 映射到 `127.0.0.1:<port>`，Caddy 会直接启动失败
（日志 `listen tcp :8791: bind: address already in use`），并且**把同一份 Caddyfile 里的所有站点一起拖挂**，
连原本好用的 Vaultwarden / CA 分发点都 000。两种解法：

1. 站点块里加 `bind <内网IP>`（推荐）：外部 HTTPS 占 `<内网IP>:<port>`，
   容器仍占 `127.0.0.1:<port>` 供本机程序走明文回环，两者共存、本机脚本零改动：

   ```caddyfile
   https://10.0.0.1:8791 {
       bind 10.0.0.1
       tls /opt/mesh-tls/certs/api.crt /opt/mesh-tls/certs/api.key
       reverse_proxy 127.0.0.1:8791
   }
   ```

2. 把容器映射挪到另一个回环端口（如 `127.0.0.1:8792:8791`），Caddy 反代到新端口。

改完后本机定时任务 / 监控脚本里若写着 `http://<IP>:<port>`，会撞上 Caddy 的 TLS 端口而返回
400 —— 统一改成 `http://127.0.0.1:<port>` 最省事，也免得本机程序还要管证书信任。

### ttyd（Web 终端，可选）

不需要浏览器终端就整段跳过，直接用 SSH 登录即可。停用时务必同步清掉
`server-guard` 的必检服务/端口、面板地址备忘、端口预设里的 7681，
否则监控会每 5 分钟推一次"Web 终端异常"。

```bash
exec /usr/bin/ttyd -S -C /opt/mesh-tls/certs/term.crt -K /opt/mesh-tls/certs/term.key \
  -i 10.0.0.1 -p 7681 -W -c user:pass bash -l
```

⚠️ `-C` / `-K` 只是**指定**证书，**必须再加 `-S`** 才真正启用 TLS。

### Python `http.server`

```python
import ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/opt/mesh-tls/certs/panel.crt', '/opt/mesh-tls/certs/panel.key')
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
```

建议写成"有证书就 HTTPS、没有就回退 HTTP"，换服务器时不会因为缺文件起不来。

### nginx

```nginx
listen 8443 ssl;
ssl_certificate     /opt/mesh-tls/certs/web.crt;
ssl_certificate_key /opt/mesh-tls/certs/web.key;
ssl_protocols       TLSv1.2 TLSv1.3;
```

### 容器里的服务

**不要让 docker 做端口映射再在容器内跑 TLS** —— 实测会让握手报 `internal error`
（容器内正常、宿主机失败）。两种可行做法：

1. 容器用 `network_mode: host`，证书目录只读挂载进去
2. 容器只监听 `127.0.0.1`，宿主机上的 Caddy / nginx 做 TLS 终止

### 给程序 / AI 智能体的明文 HTTP 入口（可选但常用）

自签 HTTPS 对"人用浏览器/手机"没问题，但 **Electron / Node / Go 打包的第三方
智能体、SDK、Agent 用自带 CA 列表，不读系统证书库**，连自签 HTTPS 一律失败，
界面只报"添加模型失败"之类笼统错误（详见 T16）。这类程序走明文 HTTP 最省事：

```caddyfile
http://<内网IP>:<新端口> {
    bind <内网IP>          # 必须只绑组网 IP，防止绑到公网
    reverse_proxy 127.0.0.1:<后端端口> {
        header_up X-Real-IP {remote_host}
    }
    encode gzip
}
```

- 前提：服务在 EasyTier / WireGuard 之类的**加密叠加网内**——明文只在加密隧道里跑，
  公网看不到，安全上可接受；如果服务直接暴露公网则不要这么做。
- 智能体 base URL 填 `http://<内网IP>:<新端口>/v1`；浏览器人工访问仍走 HTTPS 端口。
- 验收：模型列表 200 / 对话 200 / 无 key 401 / 公网 telnet 该端口不通。
- 改完 Caddyfile：配置若是 `admin off`，`caddy reload` 会报 2019 拒绝连接且**不生效**，
  必须 `caddy validate` 通过后 `docker restart <容器>`（详见 T17）。

## 4. 分发信任（每台设备只做一次）

```bash
# 全量：根 CA + 所有服务的子 CA + 清单
bash scripts/export-ca.sh --dir /opt/mesh-tls --out /srv/ca --all-svc --serve-ip <内网IP>

# 只要某一个服务的子 CA（最小化分发）
bash scripts/export-ca.sh --dir /opt/mesh-tls --out /srv/ca --svc panel --serve-ip <内网IP>

# 只要根 CA（老流程，行为不变）
bash scripts/export-ca.sh --dir /opt/mesh-tls --out /srv/ca --serve-ip <内网IP>
```

输出文件名：

| 文件 | 内容 | 装了它信任谁 |
|---|---|---|
| `ca.crt` / `.der` / `.mobileconfig` | 根 CA | **全部** HTTPS 服务 |
| `svc-<sid>.crt` / `.der` / `.mobileconfig` | 某服务的子 CA | **只有该服务** |
| `manifest.json` | 清单：sid、指纹、到期、下载链接 | 给程序读，不含秘密 |

**子 CA 之间互不通用**：装 `svc-panel.crt` 不会让 `svc-vault` 变安全。这是特性不是 bug。

**先起一个只读 HTTP 分发点**（必须走 HTTP，因为设备还没信任任何证书）：

```bash
cd /srv/ca && python3 -m http.server 8080 --bind <内网IP>
```

🔴 **分发目录里只能放公开文件**（`ca.crt` / `svc-*.crt` / `*.der` / `*.mobileconfig` / `*.json`）。
把存放 `ca.key` 或 `svc/<sid>/ca.key` 的目录直接 `file_server` 出去，等于把 CA 私钥公开 ——
拿到它就能为任意域名签证书、MITM 掉所有设备。部署完必须自检：

```bash
for f in ca.key server.key svc/panel/ca.key; do
  printf "/%s -> %s\n" "$f" "$(curl -s -o /dev/null -w '%{http_code}' http://<IP>:8080/$f)"
done   # 必须全是 404
```

`audit.sh` 也会自动扫一遍分发目录里有没有 `.key` 泄漏。

同时把 `.crt` 设成附件下载，否则浏览器会把证书当文本显示，用户找不到"安装"按钮：

```caddyfile
@crt path *.crt *.der
header @crt Content-Type application/x-x509-ca-cert
header @crt Content-Disposition "attachment; filename=EasyTier-CA.crt"
```

详见 `references/pitfalls.md` 的 T11 / T12。

### 各平台

| 平台 | 命令 / 步骤 | 备注 |
|---|---|---|
| **Windows** | `certutil -addstore -user Root ca.crt` | 当前用户即可，不需要管理员；装完**完全退出浏览器** |
| **Windows 验证** | `Get-ChildItem Cert:\CurrentUser\Root \| ? Subject -like '*你的CA*'` | |
| **macOS** | 双击 `ca.crt` → 钥匙串 → 始终信任 | 系统钥匙串需管理员 |
| **iOS / iPadOS** | **Safari** 打开 `ca.mobileconfig` → 安装 → **再去「设置 → 通用 → 关于本机 → 证书信任设置」打开** | 第二步不做等于没装 |
| **Firefox** | 自带证书库，需 `about:config` 打开 `security.enterprise_roots.enabled`，或手动导入 | 系统库对它不生效 |
| **Android（浏览器）** | 设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书 | 只有浏览器认 |
| **Android（App）** | ❌ 多数 App 不认 | 见下方边界 |

### 4.1 一键安装脚本（不部署面板也能用）

让用户自己 `certutil` 是最大的失败来源：命令打错、权限不够、装错存储区。
`make-installer.py` 直接生成「双击就好」的安装包：

```bash
# 全部服务子 CA（自动探测 svc/ 下有哪些）
python3 scripts/make-installer.py --dir /opt/mesh-tls \
  --server <内网IP> --port 8080 --out /srv/ca

# 只给某几个服务
python3 scripts/make-installer.py --dir /opt/mesh-tls \
  --server <内网IP> --svc panel,vault --out /srv/ca

# 全量模式（根 CA）
python3 scripts/make-installer.py --dir /opt/mesh-tls \
  --server <内网IP> --full --out /srv/ca
```

产物（默认写到 `<dir>/installer/`）：

| 文件 | 说明 |
|---|---|
| `install-easytier-certs.bat` | **双击这个**。自带提权 + 执行策略绕过 |
| `install-easytier-certs.ps1` | 实际执行体，UTF-8 **with BOM** |
| `安装证书.txt` | 给用户看的说明（装了什么、怎么验证、失败怎么排查） |
| `dist-manifest.json` | 哪些文件要放到 HTTP 目录的哪个路径 |

把 ps1/bat 和证书放进同一个 HTTP 目录（证书放根目录，名字按 `dist-manifest.json`），
然后让用户打开 `http://<IP>:8080/install-easytier-certs.bat` 下载后双击。

**三个编码坑（都踩过，改代码时别动）**：

1. **ps1 必须 UTF-8 with BOM**。PowerShell 5.1 读无 BOM 的 UTF-8 会按 ANSI 解析，
   中文注释的字节被当成语法，报「意外的标记 }」且行号完全对不上。
2. **bat 必须 GBK**。`cmd.exe` 按本地代码页读文件，UTF-8 的中文提示在双击窗口里是乱码。
3. **bat 必须带 `-ExecutionPolicy Bypass`**。新机器默认 `Restricted`，双击 ps1 直接被拦。

脚本把证书导入 **`LocalMachine\Root`**（机器级），不是 `CurrentUser`。
装到用户存储时「浏览器好了、系统级程序还报错」，极难查。所以必须提权。

> 已部署 `easytier-private-node` 时不用这个脚本 —— 那边的面板会按管理员勾选的服务
> **动态生成**同样内容的脚本，并支持客户端获批后自助拉取。两者格式一致，可互换。

## 5. 巡检与续期

```bash
bash scripts/audit.sh --dir /opt/mesh-tls --pub /srv/ca \
  --ports "<内网IP>:8223,<内网IP>:8899"
```

检查项（任一项不过就退出码 1，可直接挂监控）：

- 根 CA 是否带 `keyUsage=keyCertSign`（Python 3.13+ 会因缺它拒绝整条链）
- 每张证书的到期日与剩余天数（`--warn 30` 可调）
- 每个服务子 CA 是否被根 CA 签、是否带 `pathlen:0`
- 站点证书能否被**自己的**子 CA 验证（文件配对）
- **`fullchain.pem` 是否真有 2 张证书**（只有 1 张 = 只发了叶子，见 2.1）
- 端口实测：签发者是根 CA 还是哪个子 CA，握手时**实际下发了几张证书**
- 分发目录里有没有 `.key` 泄漏

端口那段最关键。它不只看到期时间，还会数握手链长度：

```
10.10.10.1:8899  ⚠ 服务 [panel] 子 CA 签发，但只发了 1 张证书（缺中间链）
    症状：设备装了 svc-panel.crt 仍显示不安全
    修：服务端证书改成 fullchain（站点证书 + 子 CA）后重启服务
```

**续期 = 重新签发同名证书 + 替换文件 + 重启服务**，不需要动 CA、不需要动任何设备。
子 CA 模式下 `issue.sh` 默认复用子 CA，只换站点证书，设备端完全无感：

```bash
bash scripts/issue.sh --dir /opt/mesh-tls --subca --chain --force --name panel --san "IP:<内网IP>"
```

## 6. 边界（务必提前告知用户）

| 限制 | 说明 | 出路 |
|---|---|---|
| **安卓 App 不认用户 CA** | Android 7+ 默认只信任系统 CA，Bitwarden / Immich 这类 App 会直接连不上 | 真证书（公网域名 + Let's Encrypt），或让 App 支持自定义 CA |
| **证书绑定名字** | 组网 IP 变了，证书立刻失效 | 用 DNS 名签证书（`DNS:` SAN），IP 变了只要 DNS 跟着变 |
| **每台新设备要装一次** | 这是自签的固有成本，无法避免 | 真证书可免除 |
| **CA 有效期** | 默认 10 年。到期要重建 CA，**所有设备重装** | 提前在监控里挂到期提醒 |
| **CA 私钥泄露 = 全盘失守** | 拿到私钥的人可以为任意域名签证书并 MITM | 私钥只留服务器、600 权限、不进备份的明文包 |

## 7. 排错速查

| 现象 | 原因 | 处理 |
|---|---|---|
| 浏览器仍报警告 | CA 装了但浏览器没重启 | 完全退出进程再开 |
| **装了证书仍不安全，证书本身没问题** | **服务端只发叶子证书，没带中间 CA** | 服务端证书改用 `fullchain.pem`（见 2.1）。**全量模式也会中招** |
| 装了子 CA 只对部分服务生效 | 子 CA 之间不通用，这是设计如此 | 要全信任就装根 CA；要单服务就装那个服务的子 CA |
| 面板显示「未签发」但目录里明明有子 CA | 两边目录布局不一致 | 检查 `<CA_DIR>/svc/<sid>/ca.crt`，见 2.3 |
| iOS 装完仍报警告 | 没开「证书信任设置」 | 设置 → 通用 → 关于本机 → 证书信任设置 |
| `curl --cacert` 在 Windows 报 `CRYPT_E_NO_REVOCATION_CHECK` | Windows curl 用 Schannel，不支持自定义 CA 且强制查吊销 | 用 `openssl s_client -CAfile` 或 `Invoke-WebRequest` 验证，别用 curl |
| 配置没报错但浏览器说协议错误 | Caddy 全局写了 `auto_https off` | 删掉，或改成 `disable_redirects` |
| ttyd 仍是明文 | 只给了 `-C/-K`，缺 `-S` | 加 `-S` |
| 容器内能连、宿主机不能 | docker 端口映射破坏 TLS | 用 host 网络，或宿主机反代 |
| 换 CA 后所有设备报错 | 设备还信任旧 CA | 先分发新 CA，再换服务端证书 |
| **签子 CA 时报「意外的标记 }」** | ps1 存成了 UTF-8 无 BOM | 加 BOM（`\xef\xbb\xbf`） |
| **双击 bat 窗口中文乱码** | bat 存成了 UTF-8 | 转 GBK |
| **双击 ps1 一闪而过** | 执行策略 `Restricted` | 用 bat 启动，或 `-ExecutionPolicy Bypass` |
| **子 CA 私钥出现在分发目录** | 整个 CA 目录被 `file_server` 出去了 | 只发 `svc-*.crt`，`audit.sh` 会扫出来 |
| Python 3.13+ 报 `CA cert does not include key usage extension` | 旧 CA 只有 `CA:TRUE`，缺 `keyUsage=keyCertSign` | 跑 `scripts/repair-ca.py` 同私钥补签（保留原 DN / 序列号 / SKID / 到期时间，不加 pathlen）；浏览器/手机不用重装，但严格校验的客户端要重新下载新 `ca.crt`，服务器本机要同步系统信任库 |
| Caddy 加了个新站点后所有站点都挂、`address already in use` | Caddy 默认 bind 全接口 `:port`，和 docker 的 `127.0.0.1:<port>` 抢端口 | 站点块加 `bind <内网IP>`，或把容器映射改到别的回环端口 |
| 加完 HTTPS 后本机程序/定时任务返回 400 | 还在用 `http://<IP>:<port>` 明文打 TLS 端口 | 本机一律改走 `http://127.0.0.1:<port>` |

## 8. 与其他 skill 的关系

- **easytier-private-node**：组网本身 + 证书的**动态分发**。两者共用同一套 CA 目录布局
  （见 2.3），谁先签子 CA 都行：
  - 本 skill 负责：建 CA、签证书、巡检、生成静态安装包
  - 它负责：面板上按管理员勾选的服务**动态生成**安装脚本、客户端获批后自助拉取、
    按 `granted_services` 做 403 隔离
  - 它在 `deploy-access-control.sh` 里自动发现 CA 目录（`--ca-dir` > `/opt/mesh-tls` >
    vaultwarden > `/srv/ca`），没有就现场生成一套，换服务器不用手工准备
- **vaultwarden-mesh**：密码库部署。`deploy.sh` 检测到 `/opt/mesh-tls/ca.crt` + `ca.key`
  时直接复用本 skill 的统一 CA 并重签服务端证书；没有时才自建独立 CA（见其 SKILL.md §10）。
- 三者互不复制逻辑：组网管"通不通"，本 skill 管"信不信"，密码库管"业务"。

## 9. 换服务器 / 加新设备时的完整交付顺序

照这个顺序跑，一条不漏：

```bash
# 0. 脚本可能丢失执行位（从压缩包解出来的常见问题）
chmod +x scripts/*.sh

# 1. 建 CA（已有则复用，不会重建）
bash scripts/init-ca.sh --dir /opt/mesh-tls

# 2. 给当前所有服务签证书（有几个服务跑几条，SAN 写全 IP 和域名）
#    --subca：一服务一子 CA，可按服务选择性授权（推荐）
#    --chain：同时产出 fullchain.pem，服务端必须用它
bash scripts/issue.sh --dir /opt/mesh-tls --subca --chain --name vault  --san "IP:<内网IP>"
bash scripts/issue.sh --dir /opt/mesh-tls --subca --chain --name panel  --san "IP:<内网IP>"
bash scripts/issue.sh --dir /opt/mesh-tls --subca --chain --name term   --san "IP:<内网IP>"

# 3. 挂到各服务（见第 3 节配方），证书路径指向 svc/<sid>/fullchain.pem
#    重启服务

# 4. 导出 CA 并起分发点（HTTP，设备此时还不信任任何证书）
bash scripts/export-ca.sh --dir /opt/mesh-tls --out /srv/ca --all-svc --serve-ip <内网IP>

# 4b. 生成一键安装包（可选，但强烈建议：用户不用碰命令行）
python3 scripts/make-installer.py --dir /opt/mesh-tls --server <内网IP> --port 8080 --out /srv/ca

cd /srv/ca && python3 -m http.server 8080 --bind <内网IP>

# 5. 每台设备装一次证书（见第 4 节平台表，或直接双击 install-easytier-certs.bat）

# 6. 验收：证书是否都由本 CA 签发、链是否配齐、有没有快过期的
bash scripts/audit.sh --dir /opt/mesh-tls --pub /srv/ca \
  --ports "<内网IP>:8223,<内网IP>:8899"
```

> ⚠️ **交付里的每个地址都必须是「人实际能点开」的那个 IP —— 通常是组网地址
> （如 `10.10.10.1`），不是 `0.0.0.0`、不是 `127.0.0.1`。**
> `0.0.0.0` 是「监听所有网卡」的写法，写进链接里是「未指定地址」，浏览器一律打不开；
> `127.0.0.1` 只有服务器本机能访问。Caddy 的站点地址写 `https://10.x.x.x:8899`，
> 交付清单里就照这个抄。同理：证书 SAN 里必须带上这个组网 IP，否则设备装完根 CA
> 仍会报「名称不匹配」。`make-installer.py` 会直接拒绝 `--server 0.0.0.0`。

**交付给用户时必须包含：**

```
根 CA 指纹（SHA256）：__:__:...
一键安装（双击）：    http://<内网IP>:8080/install-easytier-certs.bat
全量根证书：          http://<内网IP>:8080/ca.crt
iOS 描述文件：        http://<内网IP>:8080/ca.mobileconfig
单服务子证书：        http://<内网IP>:8080/svc-panel.crt

服务地址：
  https://<内网IP>:8223
  https://<内网IP>:8899
  # 可选：https://<内网IP>:7681  Web 终端，不部署就不必签这张证书

每台设备要做的一步：
  Windows  → 双击 install-easytier-certs.bat，UAC 点「是」，然后完全退出浏览器
  iPhone   → Safari 装描述文件，再去「证书信任设置」打开
  安卓     → 只能浏览器用，App 不认（要 App 可用需改真证书）

装哪个、信谁：
  ca.crt          → 组网内所有 HTTPS 站点都安全（范围最大）
  svc-panel.crt   → 只有面板安全，其他服务照样报警（按服务隔离）
```

## 输出要求

做完后必须向用户交付这四项：

1. **CA 指纹**（SHA256，供各设备核对）
2. **每个服务的访问地址**（含 https 前缀和端口）
3. **每台设备要做的一步**（按平台列，不要笼统说"装证书"）
4. **哪些设备用不了**（安卓 App 之类，提前说明，别让用户自己撞墙）
