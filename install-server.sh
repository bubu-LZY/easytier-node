#!/usr/bin/env bash
# ============================================================================
#  EasyTier 私有节点 v1.0 —— 服务器一键部署
#
#  一条命令把「EasyTier 服务端配置」和「服务器管理端（访问控制面板/准入审批）」
#  绑成一套按顺序装好：
#     第 1 步  deploy.sh             生成 EasyTier 配置 + 写 systemd + 启动内核
#     第 2 步  mesh-tls/init-ca.sh    建组网根 CA（/opt/mesh-tls，幂等复用）
#     第 3 步  安全模式收尾           给 /etc/easytier/easytier.toml 补
#                                    credential_file（顶层）+ [secure_mode]，
#                                    失败自动还原（否则凭据不生效，面板发不出通行证）
#     第 4 步  deploy-access-control.sh  装 8899 面板(et-acl) + 准入批准(et-admit)
#                                    + iptables ET_ACL 链 + 首次管理员密码
#
#  用法（root）：
#    sudo bash install-server.sh --public-ip <公网IP> [--admin-ips <管理端组网IP>] [选项]
#
#  选项：
#    --public-ip  <IP>      必填。云服务器公网 IP（审批证书 / mapped_listeners 要用）
#    --admin-ips  <IP[,IP]> 可选。你自己的固定设备组网 IP（逗号分隔），
#                           直接写进保护名单，全端口放行、不会把自己关在外面
#    --iface      <网卡>    默认 tun0
#    --panel-port <端口>    默认 8899（面板只监听组网地址）
#    --admit-port <端口>    默认 8443（访客申请/审批，公网要放行）
#    --join-period <秒>     访客接入 JSON 轮换周期，默认 600
#    --pending-ttl <秒>     申请单等待上限，默认 600
#    --mesh-cidr  <x.x.x.0/24>  批准时分配组网 IP 的网段，默认按 --bind 推导 /24
#    --skip-easytier        已配好 EasyTier，只装管理端（不碰 easytier.toml、不重启内核）
#    --force                已存在 easytier.toml 时也重新生成（先备份旧配置）
#    --keep-local           管理端文件与模板不同、或与模板一致时，保留服务器上的现场版本
#                           （默认升级时：备份旧文件 → 覆盖为新版本）
#    -h | --help
#
#  前置条件：
#    · Linux（Ubuntu/Debian 系），root，python3、iptables、openssl、curl
#    · /usr/local/bin/easytier-core 与 easytier-cli 已就位（2.7.0 实测配套）
# ============================================================================
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PUBLIC_IP=""; ADMIN_IPS=""; IFACE="tun0"
PANEL_PORT="8899"; ADMIT_PORT="8443"; JOIN_PERIOD="600"; PENDING_TTL="600"; MESH_CIDR=""
SKIP_EASYTIER=0; FORCE=0; KEEP_LOCAL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --public-ip)    PUBLIC_IP="$2"; shift 2 ;;
    --admin-ips)    ADMIN_IPS="$2"; shift 2 ;;
    --iface)        IFACE="$2"; shift 2 ;;
    --panel-port)   PANEL_PORT="$2"; shift 2 ;;
    --admit-port)   ADMIT_PORT="$2"; shift 2 ;;
    --join-period)  JOIN_PERIOD="$2"; shift 2 ;;
    --pending-ttl)  PENDING_TTL="$2"; shift 2 ;;
    --mesh-cidr)    MESH_CIDR="$2"; shift 2 ;;
    --skip-easytier) SKIP_EASYTIER=1; shift ;;
    --force)        FORCE=1; shift ;;
    --keep-local)   KEEP_LOCAL=1; shift ;;
    -h|--help)      sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "未知参数: $1（--help 查看用法）"; exit 2 ;;
  esac
done

say() { printf '\n\033[1;36m[INSTALL]\033[0m %s\n' "$*"; }
die() { printf '\n\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "需要 root（sudo bash install-server.sh ...）"
[ -n "$PUBLIC_IP" ] || die "必须给 --public-ip <公网IP>（--help 看完整用法）"
for c in python3 iptables openssl curl; do
  command -v "$c" >/dev/null 2>&1 || die "缺少命令: $c"
done
TOML=/etc/easytier/easytier.toml
BIND_IP=""

# ---------------------------------------------------------------- 第 1 步
if [ "$SKIP_EASYTIER" = 0 ]; then
  if [ -f "$TOML" ] && [ "$FORCE" = 0 ]; then
    # 二次运行 / 升级：deploy.sh 遇到已有配置会直接退出，这里不再调用它，
    # 保留现场配置（要重新生成请显式加 --force）
    say "1/4 已存在 $TOML，跳过 deploy.sh（保留现场配置；要重新生成请加 --force）"
  else
    if [ -f "$TOML" ] && [ "$FORCE" = 1 ]; then
      FB="$TOML.force-bak.$(date +%s)"
      cp -a "$TOML" "$FB" || die "备份 $TOML 失败"
      say "1/4 --force：已备份旧配置到 $FB，重新生成 EasyTier 配置"
    else
      say "1/4 部署 EasyTier 服务端（deploy.sh）"
    fi
    PUBLIC_IP="$PUBLIC_IP" bash "$HERE/server/scripts/deploy.sh" || die "deploy.sh 失败，已中止（未装管理端）"
  fi
else
  say "1/4 已指定 --skip-easytier，跳过 EasyTier 部署（不改 easytier.toml、不重启内核）"
fi

# ---------------------------------------------------------------- 第 2 步：证书根 CA（mesh-tls）
say "2/4 初始化组网自签证书根 CA（mesh-tls，幂等：已有则复用，绝不重建）"
CA_DIR_ARG="${MESH_TLS_DIR:-/opt/mesh-tls}"
bash "$HERE/server/mesh-tls/scripts/init-ca.sh" --dir "$CA_DIR_ARG" \
  || die "mesh-tls init-ca.sh 失败"
say "根 CA 就绪：$CA_DIR_ARG/ca.crt ；后面 deploy-access-control 会自动认它，"
say "每个服务签的站点证书由面板「签发服务证书」用子 CA 生成，访客端连接后自动安装。"

# ---------------------------------------------------------------- 取组网 IP
say "3/4 读取 EasyTier 组网地址并开启安全模式"
for i in $(seq 1 25); do
  BIND_IP="$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
  [ -n "$BIND_IP" ] && break
  sleep 1
done
[ -n "$BIND_IP" ] || die "网卡 $IFACE 上没有拿到组网 IPv4：看 journalctl -u easytier -n 50"
say "服务器组网地址 $BIND_IP（网卡 $IFACE）"

if [ "$SKIP_EASYTIER" = 0 ] && [ -f "$TOML" ] && ! grep -q '^\[secure_mode\]' "$TOML"; then
  BAK="$TOML.bak.$(date +%s)"
  cp -a "$TOML" "$BAK"
  mkdir -p /var/lib/easytier
  KEY="$(openssl rand -base64 32)"
  # credential_file 必须在第一个 [table] 之前的顶层（写在 [secure_mode] 下不会持久化）
  if ! grep -q '^credential_file' "$TOML"; then
    awk 'BEGIN{d=0} /^\[/{if(!d){print "credential_file = \"/var/lib/easytier/credentials.json\""; d=1}} {print}' \
      "$TOML" > "$TOML.tmp" && mv "$TOML.tmp" "$TOML"
  fi
  printf '\n[secure_mode]\nenabled = true\nlocal_private_key = "%s"\n' "$KEY" >> "$TOML"
  chmod 600 "$TOML"
  systemctl restart easytier
  sleep 4
  if ! systemctl is-active --quiet easytier; then
    echo "[WARN] 开启 secure_mode 后 easytier 未起来，已还原配置并重启"
    cp -a "$BAK" "$TOML"; systemctl restart easytier || true
    die "安全模式写入失败，已回滚到 $BAK"
  fi
  say "已开启 [secure_mode] 并固定 local_private_key；备份: $BAK"
  say "注意：所有要加入组网的设备（含你自己的 QtEasyTier）都必须开安全模式，"
  say "      服务端开完，旧客户端会被拒（same-network peers must use the same secure mode）"
  # 重启内核后 tun0 地址可能短暂消失，重新读一次 BIND_IP 再交给管理端
  for i in $(seq 1 25); do
    NEW_IP="$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
    [ -n "$NEW_IP" ] && { BIND_IP="$NEW_IP"; break; }
    sleep 1
  done
  say "重启后重新读取组网地址：$BIND_IP"
elif [ "$SKIP_EASYTIER" = 0 ]; then
  say "已存在 [secure_mode] 或没有 $TOML，跳过安全模式注入"
else
  say "--skip-easytier：不注入 [secure_mode]、不重启 easytier"
fi

# ---------------------------------------------------------------- 第 3 步
say "4/4 部署服务器管理端（8899 面板 et-acl + 8443 准入 et-admit + ET_ACL 防火墙）"
AC_ARGS=(--public-ip "$PUBLIC_IP" --bind "$BIND_IP" --iface "$IFACE"
         --panel-port "$PANEL_PORT" --admit-port "$ADMIT_PORT"
         --join-period "$JOIN_PERIOD" --pending-ttl "$PENDING_TTL"
         --ca-dir "$CA_DIR_ARG")
[ -n "$ADMIN_IPS" ] && AC_ARGS+=(--admin-ips "$ADMIN_IPS")
[ -n "$MESH_CIDR" ] && AC_ARGS+=(--mesh-cidr "$MESH_CIDR")
[ "$KEEP_LOCAL" = 1 ] && AC_ARGS+=(--keep-local)
bash "$HERE/server/scripts/deploy-access-control.sh" "${AC_ARGS[@]}" \
  || die "deploy-access-control.sh 失败：看上面的输出"

say "全部完成。下一步："
echo "  1) 云安全组 / 云防火墙放行 TCP $ADMIT_PORT 与 TCP 11010（其余端口不要对公网开）"
echo "  2) 浏览器打开  http://$BIND_IP:$PANEL_PORT  （面板默认 HTTP，不是 HTTPS）账号 admin，密码: cat /etc/et-acl/cred"
echo "  3) 面板里登记服务 → 复制访客接入 JSON → 把安装包发给访客"
echo "  4) 你自己那台管理用电脑先开安全模式再连，否则会被服务端拒"
