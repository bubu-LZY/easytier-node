# 自签证书实战坑（全部来自真实排障）

## T1. Caddy 写 `auto_https off` 会把显式 `tls` 的站点一起关掉

- **症状**：配置里明明写了 `tls /path/cert.pem /path/key.pem`，`caddy validate` 也没报错，
  但用 https 访问直接协议错误；`ss -lntp` 能看到端口在监听，实际跑的是**明文 HTTP**
- **根因**：`auto_https off` 是全局开关，它连"手工指定的 tls"也一起禁用
- **正解**：不要用 `auto_https off`。只想去掉 :80 的自动跳转，用：

```caddyfile
{
    admin off
    auto_https disable_redirects
}
```

- **怎么确认当前是明文还是 TLS**：

```bash
echo | openssl s_client -connect <IP>:<PORT> 2>&1 | head -5
# 有 CONNECTED + 证书输出 = TLS；直接返回 HTTP 响应头 = 明文
```

## T2. docker 端口映射会让 TLS 握手失败（`internal error`）

- **症状**：同一份证书，容器内 `wget https://127.0.0.1` 正常，宿主机 `curl` 报
  `error:0A000438:SSL routines::tlsv1 alert internal error`；`openssl s_client` 却能拿到证书
- **根因**：docker-proxy 在转发 TLS 流时对握手包处理有问题（只在部分版本/场景出现）
- **正解**：二选一
  1. 容器改 `network_mode: host`，直接监听宿主机地址
  2. 容器只监听 `127.0.0.1`，宿主机上的 Caddy / nginx 做 TLS 终止
- **不要**为了省事把容器端口映射到公网再关防火墙 —— 网络层过滤不等于没有监听

## T3. ttyd 只给 `-C` / `-K` 不会启用 TLS

- **症状**：加了 `-C cert.pem -K key.pem`，端口还是明文
- **根因**：`-C/-K` 只是**指定**证书路径，真正开关是 `-S`
- **正解**：

```bash
ttyd -S -C cert.pem -K key.pem -i <IP> -p 7681 -W -c user:pass bash -l
```

## T4. Windows 自带 curl 验不了自签证书

- **症状**：`curl --cacert ca.crt https://...` 返回 `HTTP 000`、退出码 35，
  或报 `CRYPT_E_NO_REVOCATION_CHECK (0x80092012)`
- **根因**：Windows curl 用 **Schannel** 后端
  1. 基本不读 `--cacert` 指定的文件（只认系统证书库）
  2. 默认强制吊销检查，自签证书没有 CRL/OCSP，直接判失败
- **正解**：在 Windows 上验自签证书用这两种，别用 curl

```powershell
# 等同浏览器的信任路径，最准
Invoke-WebRequest https://<IP>:<PORT>/ -UseBasicParsing -Proxy $null

# 看具体哪一环失败
curl.exe -sv https://<IP>:<PORT>/ 2>&1 | Select-String "schannel|cert"
```

```bash
# Git Bash 里用 openssl（权威）
echo | openssl s_client -connect <IP>:<PORT> -CAfile ca.crt -verify_return_error
# 期望：Verify return code: 0 (ok)
```

真要用 curl 加 `--ssl-no-revoke`。

## T5. 苹果对服务端证书有硬性要求，缺一项就拒绝

| 要求 | 不满足的后果 |
|---|---|
| **有效期 ≤ 825 天** | 直接不受信任（这是最常见的坑，别想着签 10 年） |
| **必须有 SAN**（`subjectAltName`），且包含访问用的 IP 或域名 | 只写 CN 不生效 |
| **必须有 `extendedKeyUsage=serverAuth`** | 链验证失败 |
| **RSA ≥ 2048** 或 ECDSA P-256 | 拒绝 |
| **根 CA 必须有 `basicConstraints=critical,CA:TRUE`** | 整条链不被接受 |

签发后自查：

```bash
openssl x509 -in svc.crt -noout -ext subjectAltName,extendedKeyUsage
openssl x509 -in ca.crt  -noout -text | grep -A1 "Basic Constraints"
```

## T6. 安卓 App 不信任用户安装的 CA

- **根因**：Android 7（API 24）起，App 默认只信任系统 CA；用户手动装的 CA 只对浏览器生效
- **症状**：Chrome 能打开内网服务，Bitwarden / Immich / Nextcloud 等 App 报网络错误
- **结论**：**"自签 + 安卓 App" 这个组合基本不成立**，除非 App 自己支持指定 CA
- **出路**：
  1. 真证书（公网域名 + Let's Encrypt），所有平台零配置信任
  2. 真证书 + 域名 A 记录指向内网私网 IP（DNS-01 签发）——
     证书是公信 CA 签的，但公网不可达、不开端口、不需要备案
- **给用户承诺前先问一句：你用安卓还是 iPhone**

## T7. 证书绑定的是名字，不是机器

- 证书 SAN 写 `IP:10.0.0.1`，组网地址改成 `10.0.0.5` 之后，这张证书立刻失效
- 所有设备会同时报"证书与地址不匹配"，看起来像服务挂了
- **对策**：内网服务尽量用 **DNS 名**签证书（`DNS:svc.mesh.local`），
  IP 变了只改解析，不用重签、不用动设备
- 用 IP 签就必须接受"改地址 = 重签 + 重启服务"

## T8. 重建 CA 会造成全设备同时失效

- 新 CA 与旧 CA 无关，设备信任的是旧 CA，换完之后**所有设备同时报错**
- 正确顺序（CA 轮换）：
  1. 先创建新 CA
  2. 把**新 CA 分发到所有设备**（此时两套 CA 并存，互不影响）
  3. 再用新 CA 重签服务端证书
  4. 确认所有设备正常后，再删旧 CA
- 最忌讳：直接删 CA 目录重建 —— 你会在几分钟内失去所有内网服务的访问

## T9. 装完 CA 不重启浏览器等于没装

- Chrome / Edge 的证书校验在独立网络进程里，可能缓存旧的验证结果
- 必须**完全退出进程**（托盘也退），只关标签页不算
- Firefox 用的是**自己的证书库**，系统库对它不生效：
  `about:config` → `security.enterprise_roots.enabled` → `true`

## T10. iOS 装完描述文件还要单独打开信任开关

- 装 `mobileconfig` 只是把证书"放进去"，是否信任是另一个开关
- **设置 → 通用 → 关于本机 → 证书信任设置 → 打开该 CA**
- 不做这一步，Safari 依旧报"不安全"，而且系统不会有任何提示

## T11. 用 `file_server` 把证书目录整个发出去 = 私钥可被下载

- **现象**：`http://<内网IP>:8080/ca.key` 返回 `200`，内容就是 PEM 私钥
- **根因**：Caddy 以 root 运行，文件的 `600` 权限对它无效；
  `file_server` 不区分"证书"和"私钥"，只要在 root 目录下就照发
- **后果（最严重的一种）**：拿到 CA 私钥的人可以为**任意域名**签证书，
  所有信任该 CA 的设备都会被静默 MITM —— 包括网银、邮箱
- **正解**：**分发目录与私钥目录物理分开**

```
私钥目录: /opt/mesh-tls/certs/       # 只在服务里用，绝不 file_server
分发目录: /srv/ca/                   # 只放 ca.crt / ca.der / *.mobileconfig
```

Caddy 用独立 root：

```caddyfile
http://<内网IP>:8080 {
    root * /pub        # 挂载 /srv/ca:/pub:ro
    file_server
}
```

- **自检（部署完必须跑）**：

```bash
for f in ca.key server.key server.csr; do
  printf "  /%s -> %s\n" "$f" "$(curl -s -o /dev/null -w '%{http_code}' http://<IP>:8080/$f)"
done
# 全部必须是 404
```

## T12. `.crt` 没设成附件，浏览器会把它当文本显示

- **现象**：用户点开下载链接，满屏 `-----BEGIN CERTIFICATE-----`，
  找不到"安装证书"按钮，以为文件坏了
- **根因**：没有 `Content-Type` / `Content-Disposition`，浏览器按 `text/plain` 渲染
- **正解**：

```caddyfile
@crt path *.crt *.der
header @crt Content-Type application/x-x509-ca-cert
header @crt Content-Disposition "attachment; filename=EasyTier-CA.crt"

@mc path *.mobileconfig
header @mc Content-Type application/x-apple-aspen-config
header @mc Content-Disposition "attachment; filename=EasyTier-CA.mobileconfig"
```

- 给文件一个有意义的下载名（`EasyTier-CA.crt`），用户更容易在"下载"文件夹里找到
- 验证：`curl -sI http://<IP>:8080/ca.crt | grep -i content-` 应看到
  `application/x-x509-ca-cert` 与 `attachment; filename=...`

## T13. CA 缺 `keyUsage`，浏览器能用、Python 客户端全挂

- **现象**：`curl --cacert ca.crt` 返回 `ssl_verify_result=0`，Edge / iPhone 也都正常，
  但 Python 3.13+（实测 3.14）报
  `CERTIFICATE_VERIFY_FAILED: CA cert does not include key usage extension`
- **根因**：早期手工生成的 CA 只写了 `basicConstraints=critical,CA:TRUE`，
  漏了 `keyUsage=critical,keyCertSign,cRLSign`。Python 3.13 起
  `ssl.create_default_context()` 默认带 `VERIFY_X509_STRICT`，会检查链里每一张 CA 的扩展
- **自查**：

```bash
openssl x509 -in ca.crt -noout -text | grep -A2 "X509v3 Key Usage"
# 有 Certificate Sign 才合格
```

- **正解（不要重建 CA！）**：`python3 scripts/repair-ca.py --dir <CA目录> --out /srv/ca`
  用**同一把私钥**重签一张合规 CA，保持 subject / 公钥 / SKID 不变：

  - 旧 CA 仍能验证所有已签发的服务证书 → **已装根证书的设备不作废**
  - 服务端 TLS 只发叶子证书 → **Caddy / nginx / ttyd 不用重启**
  - 只有 CA 证书自身指纹变了；`ca.der` 与 `*.mobileconfig` 必须一起重新导出
  - 严格校验的客户端（Python / Node / 某些 SDK）要把新的 `ca.crt` 再装一次，
    因为它们本地信任的旧证书仍不合规

- **验证**：

```bash
python3 - <<'PY'
import ssl, urllib.request
ctx = ssl.create_default_context(cafile="/srv/ca/ca.crt")
print(urllib.request.urlopen("https://<IP>:<PORT>/", context=ctx, timeout=8).status)
PY
# 必须 200（或业务层的 401），不能抛 CERTIFICATE_VERIFY_FAILED
```

## T14. Caddy 与 docker 抢同一个端口，整份 Caddyfile 全挂

- **现象**：给 API 网关加了个 `https://<IP>:8791` 站点后，Caddy 进入 restart 循环，
  连本来正常的密码库 `8223`、CA 分发 `8080` 一起返回 000
- **日志**：`loading initial config: listening on :8791: listen tcp :8791: bind: address already in use`
- **根因**：站点地址里写了 IP，Caddy 实际仍监听**全接口 `:port`**；
  而容器映射的是 `127.0.0.1:8791`，`0.0.0.0:8791` 与之冲突。
  Caddy 是"整份配置原子加载"，一个端口绑不上就整进程退出
- **正解**：站点块加 `bind <内网IP>`，把 Caddy 收敛到组网地址，与回环地址共存：

```caddyfile
https://<内网IP>:8791 {
    bind <内网IP>
    tls /certs/server.crt /certs/server.key
    reverse_proxy 127.0.0.1:8791
}
```

- 验收：`ss -lntp | grep 8791` 应看到**两行**
  （`<内网IP>:8791` 是 caddy，`127.0.0.1:8791` 是 docker-proxy）
- **连带坑**：改完后本机脚本里写 `http://<IP>:8791` 的地方会变成明文打 TLS 端口，
  返回 400，定时任务会静默失败。把 Goose / 监控 / 模型列表脚本统一改成
  `http://127.0.0.1:8791`（本机回环，不需要证书信任）；面板里给「人」看的地址改成 `https://`

## T15. 补签 CA 后，服务器本机仍报 `CA cert does not include key usage extension`

- **现象**：`/srv/ca/ca.crt`、`/opt/.../certs/ca.crt` 都已换成新 CA，
  浏览器和 curl 指定 `--cacert /srv/ca/ca.crt` 也全通过，
  但服务器本机一句 `urllib.request.urlopen("https://<IP>:8223/")` 仍抛
  `CERTIFICATE_VERIFY_FAILED: CA cert does not include key usage extension`
- **根因**：`/usr/local/share/ca-certificates/<名字>.crt` 是**最早装进系统信任库的那张旧 CA**，
  补签时不会自动更新它。Python / Node / curl 不指定 cafile 时读的是 `/etc/ssl/certs/ca-certificates.crt`
- **正解**：用新 CA 覆盖系统里的那份，重建信任库：

```bash
cp -a /usr/local/share/ca-certificates/<名字>.crt /usr/local/share/ca-certificates/<名字>.crt.bak.oldca
cp /srv/ca/ca.crt /usr/local/share/ca-certificates/<名字>.crt
chmod 644 /usr/local/share/ca-certificates/<名字>.crt
update-ca-certificates --fresh
```

- 验收：`openssl x509 -in /usr/local/share/ca-certificates/<名字>.crt -noout -fingerprint -sha256`
  应与 `/srv/ca/ca.crt` 一致；再用**不指定 cafile** 的 Python 请求逐个打内网 HTTPS 端口，必须 200
- 新 CA 是同私钥重签（SKID 不变），替换系统信任库不会让已装证书的设备失效，服务也不用重启
- 顺带：处理密钥/token 时别用 `tr -d "\"\x27"` 清洗——`\x27` 会被 GNU tr 当成字符集
  `x/2/7`，悄悄删掉密钥里的字母 `x`，制造一连串假 401。用 Python 读原始 bytes

## T16. 智能体 / API 客户端连自签 HTTPS 一律"添加模型失败"，浏览器却正常

- **现象**：自签 CA 已在 Windows 系统信任库、PowerShell 严格校验对
  `https://<IP>:<PORT>/v1/models` 返回 401（=证书已被信任），浏览器也能打开；
  但第三方 AI 智能体（Trae、各类 Agent 的"自定义 OpenAI 模型"）填同一个地址，
  全部报"添加模型失败 / 连接失败"
- **根因**：这些客户端多是 Electron / Node / Go 打包，**用自带的 CA 列表，
  不读 Windows 系统证书库**。系统里装的根证书对它们不存在，TLS 握手直接失败；
  界面不会告诉你是证书问题，只笼统说"添加失败"。安卓 App 同理（见平台表）
- **排查顺序（别一上来就改服务端）**：
  1. 服务器侧带 key 打 `/v1/models` → 200 说明网关/key 没问题
  2. Windows PowerShell 严格校验打同地址 → 401/200 说明证书链本身没问题
  3. 前两步都通而智能体不通 → 100% 是客户端信任库问题
- **两个解法**：
  - **A（推荐给智能体）**：另开一个**纯 HTTP 入口**，反代到同一个后端。
    EasyTier 组网本身是加密隧道，HTTP 只在隧道内明文跑，外面看不到，安全上可接受。
    Caddyfile 追加（务必 `bind` 到组网 IP，防止绑到公网）：

    ```caddyfile
    http://<内网IP>:<新端口> {
        bind <内网IP>
        reverse_proxy 127.0.0.1:<后端端口> {
            header_up X-Real-IP {remote_host}
        }
        encode gzip
    }
    ```

    智能体 base URL 填 `http://<内网IP>:<新端口>/v1`，
    验收：模型列表 200、对话 200、无 key 401、公网 telnet 该端口不通。
    **浏览器人工访问仍用 HTTPS 那个端口，HTTP 入口只给程序用。**
  - **B**：客户端若有"跳过证书验证 / 允许自签"开关就打开；
    或给 Electron/Node 客户端设 `NODE_EXTRA_CA_CERTS=<ca.crt路径>` 后重启
- **连带坑**：OpenAI 兼容路径是 `/v1/chat/completions`（复数），写成单数
  `/v1/chat/completion` 一律 404，看着也像"添加模型失败"

## T17. `admin off` 的 Caddy 无法热 reload，改完配置必须重启容器

- **现象**：Caddyfile 里写了 `admin off`（本部署默认如此），改完配置执行
  `caddy reload --config /etc/caddy/Caddyfile` 报
  `dial tcp [::1]:2019: connect: connection refused`，但命令返回码可能是 0，
  配置**看起来生效了实则没有**，新端口 curl 返回 000
- **根因**：reload 靠 admin API（默认 :2019），`admin off` 把它关了
- **正解**：先 `caddy validate --config ... --adapter caddyfile` 确认
  `Valid configuration`，再 `docker restart <caddy容器>`（host 网络容器重启很快，
  其他站点秒级恢复）；重启后 `ss -lntp` 必须看到新端口监听才算生效
- **验收不能只看命令返回**：一定要用 `ss` 看监听 + `curl` 看实际状态码，
  不能因为 reload 没报错就认为成功

## T18. 装了子 CA 仍不安全 —— 服务端只发了叶子证书，没带中间链

**这是本 skill 里最贵的一个坑，症状和「证书没装对」完全一样，但根因在服务端。**

- **现象**：设备上 `certutil -addstore Root svc-panel.crt` 明确成功，
  `Get-ChildItem Cert:\LocalMachine\Root` 也能看到这张子 CA，
  但浏览器访问 `https://10.x.x.x:8899` 还是「不安全 / NET::ERR_CERT_AUTHORITY_INVALID」
- **根因**：子 CA 是**中间 CA**（被根 CA 签），不是自签证书。
  TLS 握手时服务端只发站点证书，客户端手里没有中间 CA，链补不全，
  验签走到「找不到签发者」就停了。设备装了什么并不重要 —— 缺的那一环在服务端。
- **★ 反直觉的地方**：**装根 CA 的全量模式也会中招**。
  直觉是「根 CA 在 Root 存储里，往上找总能找到」，但 Windows 补链的路径是：
  先看服务端下发的中间证书 → 再看本地 `Intermediate CA` 存储 → 最后看证书里的
  AIA 扩展去下载。我们的证书**没有 AIA**（自签 CA 没有公网地址可填），
  中间存储里也没有，服务端又不发 → 直接失败。
- **实测对比**（`-untrusted` 模拟服务端下发的中间链）：

  ```bash
  # 只装根 CA、服务端只发叶子 → 失败
  openssl verify -CAfile ca/ca.crt ca/svc/panel/server.crt
  #   error 20 at 0 depth lookup: unable to get local issuer certificate

  # 只装根 CA、服务端发 fullchain → 通过
  openssl verify -CAfile ca/ca.crt -untrusted ca/svc/panel/ca.crt ca/svc/panel/server.crt
  #   ca/svc/panel/server.crt: OK
  ```

- **正解**：服务端证书文件一律用 `fullchain.pem`（站点证书 + 子 CA）：

  ```bash
  # 签发时直接生成
  bash scripts/issue.sh --dir /opt/mesh-tls --subca --chain --name panel --san "IP:<内网IP>"
  # → svc/panel/fullchain.pem

  # 或事后手工拼（顺序不能反：叶子在前，CA 在后）
  cat svc/panel/server.crt svc/panel/ca.crt > svc/panel/fullchain.pem
  ```

  各服务的写法：

  | 服务 | 证书配置 |
  |---|---|
  | Caddy | `tls /opt/mesh-tls/svc/panel/fullchain.pem /opt/mesh-tls/svc/panel/server.key` |
  | nginx | `ssl_certificate .../fullchain.pem;` `ssl_certificate_key .../server.key;` |
  | Python | `ctx.load_cert_chain('.../fullchain.pem', '.../server.key')` |
  | ttyd | `-C .../fullchain.pem -K .../server.key -S` |

- **怎么快速确认是不是这个坑**：

  ```bash
  echo | openssl s_client -connect <IP>:<PORT> -showcerts 2>/dev/null | grep -c "BEGIN CERTIFICATE"
  # 1 = 只发了叶子（就是这个坑）；2 = 正常
  ```

  `audit.sh` 的端口巡检会自动数这个数，并在发现「子 CA 签发但只发 1 张」时直接点明。
- **关联**：与 T13（CA 缺 keyUsage）症状类似但不同 —— T13 是浏览器能开、Python 挂；
  本条是浏览器和 Python 一起挂，且只发生在子 CA 模式。

## T19. 子 CA 私钥被一起分发出去

- **现象**：`/srv/ca` 目录被 `file_server` / `python3 -m http.server` 整个暴露，
  目录里除了 `svc-*.crt` 还有 `svc/<sid>/ca.key`
- **根因**：`export-ca.sh` 的产物是「挑出来的公开文件」，但如果直接把
  `/opt/mesh-tls` 或它的子目录挂到 web 根，私钥就一起出去了
- **危害等级比根 CA 泄漏低、但足够致命**：拿到某服务的子 CA 私钥，
  可以为**任意域名/任意 IP** 签证书并冒充该服务做 MITM（`pathlen:0` 只挡住「再签下级 CA」，
  挡不住「签任意叶子证书」）。设备只要装了这张子 CA 就会信任攻击者的证书。
- **正解**：
  1. 分发目录只放 `export-ca.sh` 的产物（`ca.crt` / `svc-*.crt` / `.der` / `.mobileconfig` / `.json`），
     绝不直接暴露 CA 目录
  2. 部署后自检必须全 404：

     ```bash
     for f in ca.key svc/panel/ca.key server.key; do
       printf "/%s -> %s\n" "$f" "$(curl -s -o /dev/null -w '%{http_code}' http://<IP>:8080/$f)"
     done
     ```

  3. `audit.sh` 会扫分发目录里任何 `*.key`，发现就报错
- **注意**：子 CA 的 `ca.crt`（公钥部分）**本来就是公开的**，被下载不算泄漏，
  这正是「按服务分发」的机制。只有 `.key` 不能出去。
