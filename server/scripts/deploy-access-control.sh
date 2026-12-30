#!/usr/bin/env bash
# 部署「组网访问控制」三件套：面板 + 准入审批 + 访客文件账户
#
# 用法:
#   bash deploy-access-control.sh --public-ip <公网IP> --bind <服务器地址> \
#        [--admit-port 8443] [--join-period 600] [--pending-ttl 600] \
#        [--mesh-cidr 10.x.x.0/24] [--force]
#   --join-period ：访客接入 JSON 的轮换周期（秒），600=10 分钟 / 300=5 分钟
#   --pending-ttl ：申请单等待上限（秒），超时未批准自动作废，需重新发接入信息
#   --mesh-cidr   ：批准时自动分配组网 IP 的网段，留空则从 --bind 推导 /24
#   --keep-local ：保留服务器上已有的面板/准入脚本（默认升级：备份旧文件后覆盖为新版本）
#
# 做四件事：
#   1. 装 et-acl 面板（8899）——端口级放行、保护 IP、访客账户、审计
#   2. 装 et-admit 审批服务（8443，HTTPS）——申请→审批→签发凭据
#   3. 装 et-guest —— SFTP-only 访客账户管理
#   4. 装 et-watch —— 新设备接入告警（读 /etc/et-watch.conf 里的 WEBHOOK=... 推送）
#
# 不碰 EasyTier 配置，不重启 easytier。
set -euo pipefail

PUBLIC_IP=""
BIND_IP=""
ADMIN_IPS=""
IFACE="tun0"
PANEL_PORT="8899"
ADMIT_PORT="8443"
JOIN_PERIOD="600"     # 访客接入信息轮换周期（秒）；300 = 每 5 分钟
PENDING_TTL="600"     # 申请单等待上限（秒）；超时未批准即作废
MESH_CIDR=""           # 可分配组网网段，留空则从 --bind 推导 /24
CA_DIR_ARG=""          # 根 CA 目录，留空自动发现（mesh-tls > vaultwarden > /srv/ca）
KEEP_LOCAL=0
TLS_CERT=""
TLS_KEY=""
HERE="$(cd "$(dirname "$0")" && pwd)"

say() { printf '%s\n' "$*"; }
hr() { printf '%s\n' "------------------------------------------------------------"; }


while [ $# -gt 0 ]; do
  case "$1" in
    --public-ip) PUBLIC_IP="$2"; shift 2 ;;
    --bind)      BIND_IP="$2"; shift 2 ;;
    --admin-ips) ADMIN_IPS="$2"; shift 2 ;;
    --iface)     IFACE="$2"; shift 2 ;;
    --panel-port) PANEL_PORT="$2"; shift 2 ;;
    --admit-port) ADMIT_PORT="$2"; shift 2 ;;
    --join-period) JOIN_PERIOD="$2"; shift 2 ;;
    --pending-ttl) PENDING_TTL="$2"; shift 2 ;;
    --mesh-cidr)  MESH_CIDR="$2"; shift 2 ;;
    --ca-dir)     CA_DIR_ARG="$2"; shift 2 ;;
    --keep-local) KEEP_LOCAL=1; shift ;;
    --force)      KEEP_LOCAL=0; shift ;;   # 旧参数名，等价于默认行为
  --tls-cert)  TLS_CERT="$2"; shift 2 ;;
  --tls-key)   TLS_KEY="$2"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" = 0 ] || { echo "✗ 需要 root"; exit 1; }
[ -n "$PUBLIC_IP" ] || { echo "✗ 必须给 --public-ip（审批服务的证书要用）"; exit 1; }

# 没指定 --bind 就自动从网卡上取，避免任何硬编码
if [ -z "$BIND_IP" ]; then
  BIND_IP=$(ip -4 addr show "$IFACE" 2>/dev/null | awk '/inet /{sub(/\/.*/,"",$2); print $2; exit}')
  [ -n "$BIND_IP" ] || { echo "✗ 网卡 $IFACE 上没有 IPv4，请用 --bind 指定"; exit 1; }
  say "自动探测到 $IFACE 地址: $BIND_IP"
fi

# 批准时给访客自动分配组网 IP 的网段；从服务器自身地址推导，不写死任何 IP
if [ -z "$MESH_CIDR" ]; then
  MESH_CIDR="${BIND_IP%.*}.0/24"
  say "组网可分配网段（自动推导）: $MESH_CIDR   网段不是 /24 就用 --mesh-cidr 指定"
fi

# ---- 证书目录自动发现 ----
# 面板与准入服务都要读根 CA 来签子 CA、下发安装脚本。
# 顺序：显式 --ca-dir > mesh-tls > vaultwarden > /srv/ca；都没有就现场生成一套，
# 这样换服务器不需要人工准备目录，也不会因为找不到 CA 让整个证书功能失效。
CA_PUB_DIR=""
if [ -n "${CA_DIR_ARG:-}" ]; then
  CA_PUB_DIR="$CA_DIR_ARG"
else
  for cdir in /opt/mesh-tls /opt/vaultwarden/certs /srv/ca; do
    if [ -f "$cdir/ca.crt" ] && [ -f "$cdir/ca.key" ]; then
      CA_PUB_DIR="$cdir"; break
    fi
  done
fi

if [ -z "$CA_PUB_DIR" ]; then
  CA_PUB_DIR=/srv/ca
  say "没有找到现成的根 CA，在 $CA_PUB_DIR 生成一套（供组网 HTTPS 使用）"
  mkdir -p "$CA_PUB_DIR"
  if [ ! -f "$CA_PUB_DIR/ca.key" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
      -keyout "$CA_PUB_DIR/ca.key" -out "$CA_PUB_DIR/ca.crt" \
      -subj "/O=EasyTier Local/CN=EasyTier Local CA" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    say "  ✓ 根 CA 已生成：$CA_PUB_DIR/ca.crt"
  fi
fi
CA_PUB_DIR="${CA_PUB_DIR%/}"
# 公开证书 644，私钥 600；子 CA 目录由面板按需创建
chmod 644 "$CA_PUB_DIR/ca.crt" 2>/dev/null || true
chmod 600 "$CA_PUB_DIR/ca.key" 2>/dev/null || true
mkdir -p "$CA_PUB_DIR/svc"
chmod 755 "$CA_PUB_DIR" "$CA_PUB_DIR/svc" 2>/dev/null || true
# 兼容旧路径：面板历史代码会读 /srv/ca/ca.der 与 mobileconfig
if [ "$CA_PUB_DIR" != "/srv/ca" ]; then
  mkdir -p /srv/ca
  for f in ca.crt ca.der ca.mobileconfig; do
    [ -f "$CA_PUB_DIR/$f" ] && [ ! -f "/srv/ca/$f" ] && cp -a "$CA_PUB_DIR/$f" "/srv/ca/$f"
  done
fi
if [ ! -f "$CA_PUB_DIR/ca.der" ]; then
  openssl x509 -in "$CA_PUB_DIR/ca.crt" -outform DER -out "$CA_PUB_DIR/ca.der" 2>/dev/null || true
fi
say "证书目录: $CA_PUB_DIR"


hr
say "1/5 安装面板与脚本"
mkdir -p /opt/et-acl /opt/et-admit /etc/et-acl /var/log/et-acl /var/log
# 生产服务器常有本地定制（绑定 IP、网段推导、引导 IP、审批代理等），
# 默认绝不覆盖已有文件；确认差异后再用 --force（覆盖前也会自动备份）。
install_file() {
  local src="$1" dst="$2" mode="$3"
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
    chmod "$mode" "$dst" 2>/dev/null || true
    say "  · $(basename "$dst") 已是最新（与模板一致）"
    return 0
  fi
  local bak=""
  if [ -f "$dst" ]; then
    bak="$dst.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "$dst" "$bak"
    if [ "$KEEP_LOCAL" = "1" ]; then
      say "  ⚠ $(basename "$dst") 与模板不同：已备份到 $(basename "$bak") 并保留现场版本（--keep-local）"
      return 0
    fi
  fi
  install -m "$mode" "$src" "$dst"
  if [ -n "$bak" ]; then
    say "  ✓ $(basename "$dst") 已更新为新版本（旧文件备份：$(basename "$bak")）"
  else
    say "  ✓ $(basename "$dst") 已安装"
  fi
}
install_file "$HERE/acl-panel/app.py"        /opt/et-acl/app.py        644
install_file "$HERE/acl-panel/index.html"    /opt/et-acl/index.html    644
install_file "$HERE/acl-panel/approve.html"  /opt/et-acl/approve.html  644
# 证书分发与一键安装脚本生成模块：app.py 会 import 它，两个服务共用
install_file "$HERE/bootstrap_cert.py"       /opt/et-acl/bootstrap_cert.py 644
install_file "$HERE/et-guest"             /usr/local/bin/et-guest 755
install_file "$HERE/et-watch"             /usr/local/bin/et-watch 755
install_file "$HERE/admit.py"             /opt/et-admit/admit.py 644
# 准入服务也要用它：客户端获批后按批准范围拉证书与脚本
install_file "$HERE/bootstrap_cert.py"       /opt/et-admit/bootstrap_cert.py 644

if [ ! -f /etc/et-acl/cred ]; then
  PW=$(openssl rand -hex 8)
  printf '{"user":"admin","pass":"%s"}\n' "$PW" > /etc/et-acl/cred
  chmod 600 /etc/et-acl/cred
  say "  ✓ 面板账号：admin / $PW   （只显示这一次）"
else
  say "  · 已存在 /etc/et-acl/cred，沿用原密码"
fi

# 访客接入信息的时变票据密钥：8899 面板签发、8443 准入校验，必须同一份
if [ ! -f /etc/et-acl/join.key ]; then
  openssl rand -hex 32 > /etc/et-acl/join.key
  chmod 600 /etc/et-acl/join.key
  say "  ✓ 已生成接入信息轮换密钥 /etc/et-acl/join.key（600）"
else
  say "  · 沿用已有 /etc/et-acl/join.key（不覆盖，避免已发出的接入 JSON 立刻失效）"
fi

hr
say "2/5 审批服务证书"
if [ ! -f /opt/et-admit/cert.pem ]; then
  # 优先复用 mesh-tls 的统一根 CA；没有再回退到旧部署路径
  CA_CRT=""
  CA_KEY=""
  for cdir in /opt/mesh-tls /opt/vaultwarden/certs /srv/ca; do
    if [ -f "$cdir/ca.crt" ] && [ -f "$cdir/ca.key" ]; then
      CA_CRT="$cdir/ca.crt"; CA_KEY="$cdir/ca.key"; break
    fi
  done
  if [ -f "$CA_CRT" ] && [ -f "$CA_KEY" ]; then
    say "  · 复用已有 EasyTier 本地 CA"
    cd /opt/et-admit
    openssl req -newkey rsa:2048 -nodes -keyout key.pem -out req.csr \
      -subj "/O=EasyTier Local/CN=$PUBLIC_IP" 2>/dev/null
    cat > /tmp/admit.ext <<EXT
subjectAltName=IP:$PUBLIC_IP,IP:$BIND_IP,IP:127.0.0.1,DNS:localhost
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
EXT
    openssl x509 -req -in req.csr -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
      -out cert.pem -days 825 -sha256 -extfile /tmp/admit.ext 2>/dev/null
    rm -f req.csr /tmp/admit.ext
  else
    say "  · 没有本地 CA，自签一张"
    cd /opt/et-admit
    openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
      -keyout key.pem -out cert.pem \
      -subj "/O=EasyTier Local/CN=$PUBLIC_IP" \
      -addext "subjectAltName=IP:$PUBLIC_IP,IP:$BIND_IP,IP:127.0.0.1" 2>/dev/null
  fi
  chmod 600 /opt/et-admit/key.pem
  chmod 644 /opt/et-admit/cert.pem
  say "  ✓ 证书已生成（含 IP SAN）"
else
  say "  · 证书已存在，跳过"
fi

hr
say "3/5 systemd 服务"
# 面板地址：准入服务的自检页会把它回给运维，换服务器不用改代码
if [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ]; then PANEL_SCHEME=https; else PANEL_SCHEME=http; fi
PANEL_URL="$PANEL_SCHEME://$BIND_IP:$PANEL_PORT"
cat > /etc/systemd/system/et-acl.service <<UNIT
[Unit]
Description=EasyTier ACL Panel
After=network-online.target easytier.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=/opt/et-acl
Environment=ACL_BIND=$BIND_IP
Environment=ACL_SELF_IP=$BIND_IP
Environment=ACL_IFACE=$IFACE
Environment=ACL_PORT=$PANEL_PORT
Environment=ACL_PUBLIC_IP=$PUBLIC_IP
Environment=ACL_ADMIN_IPS=$ADMIN_IPS
Environment=ACL_ADMIT_PORT=$ADMIT_PORT
Environment=ACL_ADMIT_URL=https://127.0.0.1:$ADMIT_PORT
Environment=ACL_JOIN_KEY=/etc/et-acl/join.key
Environment=ACL_JOIN_PERIOD=$JOIN_PERIOD
Environment=ACL_CA_DIR=$CA_PUB_DIR
Environment=ACL_TLS_CERT=$TLS_CERT
Environment=ACL_TLS_KEY=$TLS_KEY
ExecStart=/usr/bin/python3 /opt/et-acl/app.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/et-admit.service <<UNIT
[Unit]
Description=EasyTier Admission Approval
After=network-online.target easytier.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=/opt/et-admit
Environment=ADMIT_PORT=$ADMIT_PORT
Environment=ADMIT_BIND=0.0.0.0
Environment=ADMIT_JOIN_KEY=/etc/et-acl/join.key
Environment=ADMIT_JOIN_PERIOD=$JOIN_PERIOD
Environment=ADMIT_PENDING_TTL=$PENDING_TTL
Environment=ADMIT_MESH_CIDR=$MESH_CIDR
Environment=ADMIT_SELF_IP=$BIND_IP
Environment=ADMIT_CA_DIR=$CA_PUB_DIR
Environment=ADMIT_PANEL_URL=$PANEL_URL
ExecStart=/usr/bin/python3 /opt/et-admit/admit.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now et-acl >/dev/null 2>&1 || true
systemctl restart et-acl
systemctl enable --now et-admit >/dev/null 2>&1 || true
systemctl restart et-admit
sleep 3
say "  et-acl   : $(systemctl is-active et-acl)"
say "  et-admit : $(systemctl is-active et-admit)"

hr
say "4/5 定时任务"
CRON=/etc/cron.d/et-access-control
cat > "$CRON" <<CRONEOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# 每 3 分钟检查是否有新设备接入组网
*/3 * * * * root /usr/local/bin/et-watch >/dev/null 2>&1
CRONEOF
chmod 644 "$CRON"
say "  ✓ 已写入 $CRON"

hr
say "5/5 自检"
if [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ]; then SCHEME=https; else SCHEME=http; fi
curl -sk -o /dev/null -w "  面板 $SCHEME://$BIND_IP:$PANEL_PORT -> %{http_code}（401=需要密码，正常）\n" \
  --max-time 8 "$SCHEME://$BIND_IP:$PANEL_PORT/" || true
curl -sk -o /dev/null -w "  审批 https://$PUBLIC_IP:$ADMIT_PORT -> %{http_code}（404=服务在响应）\n" \
  --max-time 8 "https://127.0.0.1:$ADMIT_PORT/api/status/probe" || true
say "  et-guest: $(/usr/local/bin/et-guest status --json 2>/dev/null | head -c 120)"

hr
say "面板地址：$SCHEME://$BIND_IP:$PANEL_PORT（组网地址；未配置 --tls-cert/--tls-key 时是 HTTP，不是 HTTPS）"
say "已启用：批准时自动分配组网 IP（网段 $MESH_CIDR）"
say "        访客接入信息每 $((JOIN_PERIOD / 60)) 分钟自动换一次票据"
say "        申请单等待上限 $((PENDING_TTL / 60)) 分钟：超时未批准自动作废，需重新发送接入信息"
say "        已准入设备在勾选服务前，所有端口默认拒绝"
hr
say "完成。还需要你手动做两件事："
say "  1. 云安全组放行 TCP $ADMIT_PORT（准入申请要用）"
say "  2. 在 EasyTier 服务端开启安全模式（否则凭据不生效）："
say "       在 /etc/easytier/easytier.toml 加："
say "         credential_file = \"/var/lib/easytier/credentials.json\"   （顶层）"
say "         [secure_mode]"
say "         enabled = true"
say "         local_private_key = \"<openssl rand -base64 32>\""
say "     注意：所有节点必须同时开启安全模式，否则对端会被拒。"
hr
