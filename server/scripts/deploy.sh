#!/usr/bin/env bash
# EasyTier 私有节点 - 部署（二进制 + systemd，无 Docker）
#
# 用法:
#   bash scripts/deploy.sh
#
# 设计原则（与公共节点模板的关键区别）:
#   1. 凭据在【服务器本机】生成，写进 600 权限的 TOML，绝不进 argv / 环境传递
#   2. --console-log-level warn  —— 防止 core 把完整配置(含密钥)打进 journal
#   3. --rpc-portal / --rpc-portal-whitelist 走命令行 —— v2.6.4 的 --config-file
#      会【静默丢弃】TOML 里的这两个字段（见 pitfalls A1）
#   4. 失败自动回滚，绝不留下半配置状态
#
# 可选环境变量:
#   NODE_HOSTNAME   节点名              (默认 easytier-node)
#   PORT            监听端口             (默认 11010)
#   RPC_PORT        RPC 管理端口         (默认 15888，仅 loopback)
#   PUBLIC_IP       公网 IP             (默认自动探测)
#   NO_MAPPED=1     跳过 --mapped-listeners (网卡上直接就是公网 IP 时用)
#   TLD_DNS_ZONE    魔法 DNS 后缀        (默认 et.internal)
#   FORCE=1         允许覆盖已有配置
#   NO_ROLLBACK=1   失败时不回滚(调试用)
#
# 退出码: 0 成功 / 1 运行时失败(已回滚) / 4 参数不满足(未发出任何动作)
set -uo pipefail

NODE_HOSTNAME="${NODE_HOSTNAME:-easytier-node}"
PORT="${PORT:-11010}"
RPC_PORT="${RPC_PORT:-15888}"
TLD_DNS_ZONE="${TLD_DNS_ZONE:-et.internal}"
CONF_DIR=/etc/easytier
CONF="$CONF_DIR/easytier.toml"
UNIT=/etc/systemd/system/easytier.service
BIN=/usr/local/bin/easytier-core

say()  { printf '[ OK ] %s\n' "$*"; }
bad()  { printf '[FAIL] %s\n' "$*" >&2; }
wrn()  { printf '[WARN] %s\n' "$*"; }
tip()  { printf '       %s\n' "$*"; }
die()  { printf '[FAIL] %s\n' "$*" >&2; exit "${2:-1}"; }

[ "$(id -u)" = 0 ] || die "需要 root"

# ---------- 0. 前置检查 ----------
command -v easytier-core >/dev/null 2>&1 || [ -x "$BIN" ] || die \
  "找不到 easytier-core。先装:
   curl -L -o /tmp/easytier.zip '<release zip 地址>'
   unzip -o /tmp/easytier.zip -d /tmp/easytier-pkg
   install -m 0755 /tmp/easytier-pkg/easytier-core /usr/local/bin/
   install -m 0755 /tmp/easytier-pkg/easytier-cli  /usr/local/bin/"

CORE_BIN="$(command -v easytier-core || echo "$BIN")"
say "easytier-core: $("$CORE_BIN" --version 2>&1 | head -1)"

if [ -f "$CONF" ] && [ "${FORCE:-0}" != 1 ]; then
  die "已存在 $CONF。要覆盖请加 FORCE=1（注意: 换密钥需要同步改所有客户端）" 4
fi

# ---------- 1. 公网 IP 与 NAT 判定 ----------
if [ -z "${PUBLIC_IP:-}" ]; then
  PUBLIC_IP=$(curl -fsS -m 8 https://ifconfig.me 2>/dev/null \
    || curl -fsS -m 8 https://ip.sb 2>/dev/null || true)
fi
[ -n "$PUBLIC_IP" ] || die "探测不到公网 IP，请手动指定 PUBLIC_IP=x.x.x.x" 4
say "公网 IP: $PUBLIC_IP"

NEED_MAPPED=1
if [ "${NO_MAPPED:-0}" = 1 ]; then
  NEED_MAPPED=0
elif ip -4 addr 2>/dev/null | grep -q "$PUBLIC_IP/"; then
  NEED_MAPPED=0
  say "公网 IP 直接在网卡上 -> 不需要 --mapped-listeners"
else
  say "网卡上看不到公网 IP（NAT 型云主机）-> 必须加 --mapped-listeners"
fi

# ---------- 2. 本机生成凭据（绝不经过 argv / 聊天工具）----------
umask 077
mkdir -p "$CONF_DIR"; chmod 700 "$CONF_DIR"

NETWORK_NAME="$(tr -dc 'a-z0-9' </dev/urandom | head -c 12)"
NETWORK_SECRET="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)"

# 只报指纹，不报值
FP="$(printf '%s' "$NETWORK_SECRET" | sha256sum | cut -c1-16)"
say "凭据已本机生成 —— 网络名: $NETWORK_NAME (12位) / 密钥: ${#NETWORK_SECRET}位 指纹 $FP"

# ---------- 3. 写 600 权限 TOML ----------
# 注意: peers / rpc_portal / rpc_portal_whitelist 写在这里【无效】(v2.6.4 静默丢弃)
#       这三项一律走命令行，见下面的 systemd unit
{
  printf '# EasyTier 私有节点配置\n'
  printf '# mode 600 —— 含 network_secret，等同凭据文件。\n'
  printf '# 不要 cat、不要贴进任何工单/聊天/日志。\n'
  printf '# 生成于 %s\n\n' "$(date -Is)"
  printf 'instance_name = "%s"\n' "$NODE_HOSTNAME"
  printf 'hostname = "%s"\n' "$NODE_HOSTNAME"
  printf 'dhcp = true   # 自动分配 10.x 叠加网地址(不是 daemon)\n\n'
  printf 'listeners = [\n    "tcp://0.0.0.0:%s",\n    "udp://0.0.0.0:%s",\n]\n\n' "$PORT" "$PORT"
  if [ "$NEED_MAPPED" = 1 ]; then
    printf '# 云主机网卡上是内网 IP，公网由平台 NAT；不写这条会对外公布连不回来的地址\n'
    printf 'mapped_listeners = ["tcp://%s:%s"]\n\n' "$PUBLIC_IP" "$PORT"
  fi
  printf '[network_identity]\n'
  printf 'network_name = "%s"\n' "$NETWORK_NAME"
  printf 'network_secret = "%s"\n\n' "$NETWORK_SECRET"
  printf '[flags]\n'
  printf 'private_mode = true\n'
  # 本机是全网唯一允许承担中转的节点。空值=不转发，客户端才写空值（见 §4b）
  printf 'relay_network_whitelist = "%s"\n' "$NETWORK_NAME"
  printf '# 服务器永远不要开 latency_first：它会把中转从本机改道到设备上\n'
  printf 'tld_dns_zone = "%s"\n' "$TLD_DNS_ZONE"
  printf '# rpc_portal / rpc_portal_whitelist 放这里【无效】，已放命令行\n'
} > "$CONF"
chmod 600 "$CONF"

# 复核: argv 里绝不能有密钥
if grep -q 'network_secret' "$UNIT" 2>/dev/null; then
  bad "旧 unit 里含密钥，将被覆盖"
fi
say "已写入 $CONF (mode 600)"

# ---------- 3b. 客户端中转策略模板（不含密钥，644 可读）----------
# 转发权只留在服务器上；每台客户端必须显式关闭自己的转发。
# 详见 SKILL.md §4b。密钥留占位符，让用户自己在服务器上 grep 后填。
{
  printf '# 每台【客户端】的 [flags] 段要长这样（EasyTier 2.6.4 实测字段名）\n'
  printf '# 转发权只保留在服务器上，任何设备都不许替别人中转\n'
  printf '[flags]\n'
  printf 'relay_network_whitelist = ""   # 空=本机不为任何人转发数据（这是策略，不是笔误）\n'
  printf 'need_p2p = true                # 主动把每一对链路谈成直连，减少对中转的依赖\n'
  printf '# 不要写 latency_first = true（会把流量改道到设备上）\n\n'
  printf '# 客户端另外需要的三段（密钥自己取，别贴进任何聊天/工单）:\n'
  printf '#   network_name = "%s"\n' "$NETWORK_NAME"
  printf '#   network_secret = <sudo grep network_secret %s>\n' "$CONF"
  printf '#   [[peer]] uri = "tcp://%s:%s"\n' "$PUBLIC_IP" "$PORT"
  printf '#   dhcp = true（或写死 ipv4，但要保证全网唯一）\n\n'
  printf '# 改完在这台客户端上审计（期望: 下一跳只有 DIRECT 或服务器的 10.x）:\n'
  printf '#   easytier-cli -o json route\n'
  printf '#   bash relay_check.sh RELAY=<服务器的叠加网地址>\n'
} > /etc/easytier/client-relay-policy.txt
chmod 644 /etc/easytier/client-relay-policy.txt
say "已写客户端中转策略模板: /etc/easytier/client-relay-policy.txt（不含密钥）"

# ---------- 4. systemd unit ----------
{
  printf '[Unit]\n'
  printf 'Description=EasyTier private node (%s)\n' "$NODE_HOSTNAME"
  printf 'After=network-online.target\nWants=network-online.target\n\n'
  printf '[Service]\nType=simple\n'
  # 凭据走 --config-file，绝不写进 ExecStart（ps / systemctl status 会展开）
  printf 'ExecStart=%s --config-file %s \\\n' "$CORE_BIN" "$CONF"
  # 以下三项【必须走命令行】: --config-file 会静默丢弃 TOML 里的对应字段
  printf '  --rpc-portal %s \\\n' "$RPC_PORT"
  printf '  --rpc-portal-whitelist 127.0.0.1/32,127.0.0.0/8,::1/128 \\\n'
  # 防止 core 把完整配置(含 network_secret)打进 journal
  printf '  --console-log-level warn\n'
  printf 'Restart=always\nRestartSec=3\n'
  printf 'LimitNOFILE=1048576\n'
  printf 'NoNewPrivileges=true\n\n'
  printf '[Install]\nWantedBy=multi-user.target\n'
} > "$UNIT"
chmod 644 "$UNIT"

# 自检: argv 里绝不能出现密钥
if grep -qE 'network-secret|network_secret' "$UNIT"; then
  die "单元文件里出现了密钥，中止" 4
fi
say "已写入 $UNIT (密钥不在 argv 中)"

# journald 容量上限
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=200M\n' > /etc/systemd/journald.conf.d/10-cap.conf
systemctl restart systemd-journald 2>/dev/null && say "journald 容量上限 200M"

# ---------- 5. 启动 ----------
rollback() {
  [ "${NO_ROLLBACK:-0}" = 1 ] && { wrn "NO_ROLLBACK=1，跳过回滚"; return; }
  wrn "启动失败，回滚中..."
  systemctl disable --now easytier 2>/dev/null
  if [ -f "${CONF}.bak" ]; then mv -f "${CONF}.bak" "$CONF"; say "配置已还原"; fi
  rm -f "$UNIT"; systemctl daemon-reload
  say "回滚完成"
}
[ -f "$CONF" ] && cp -a "$CONF" "${CONF}.bak"

systemctl daemon-reload || die "daemon-reload 失败"
systemctl enable easytier >/dev/null 2>&1
systemctl restart easytier || { rollback; die "启动失败"; }
say "已 enable + start，等待建链..."

# ---------- 6. 健康检查 ----------
ok=0
for i in $(seq 1 15); do
  sleep 2
  tcp_ok=0; udp_ok=0
  timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT" 2>/dev/null && tcp_ok=1
  ss -lnu 2>/dev/null | awk '{print $5}' | grep -q ":$PORT\$" && udp_ok=1
  if [ "$tcp_ok" = 1 ] && [ "$udp_ok" = 1 ]; then ok=1; break; fi
  printf '\r       等待中... %ds (tcp=%s udp=%s)' "$((i*2))" "$tcp_ok" "$udp_ok"
done
echo

if [ "$ok" != 1 ]; then
  journalctl -u easytier -n 20 --no-pager 2>/dev/null | sed 's/^/       /'
  rollback; die "健康检查未通过"
fi
say "TCP+UDP $PORT 均在监听"

TUN_IP="$(ip -4 -o addr show tun0 2>/dev/null | awk '{print $4}')"
[ -n "$TUN_IP" ] && say "叠加网地址: $TUN_IP (tun0)" \
                || wrn "tun0 还没有地址（dhcp=true 时可能需要几秒，或看 journal）"

[ -x "$(command -v easytier-cli || echo /usr/local/bin/easytier-cli)" ] && {
  easytier-cli --rpc-portal 127.0.0.1:"$RPC_PORT" peer 2>/dev/null | sed 's/^/       /'
}

# ---------- 6b. 中转策略自检（看运行时生效值，不看 TOML）----------
# easytier-cli -o json node 的 .config 是解析后的生效配置，比翻文件可靠
# （TOML 里的 peers/rpc_portal 会被 --config-file 静默丢弃，pitfalls A1）
SIDE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SIDE/relay_check.sh" ]; then
  wrn "以下为本机中转策略审计（这台机器应显示【可转发】，客户端才应显示【空白名单】）"
  RELAY="${TUN_IP%%/*}" bash "$SIDE/relay_check.sh" 2>&1 | sed 's/^/       /'
else
  EFF=""
  if command -v jq >/dev/null 2>&1; then
    EFF="$(easytier-cli --rpc-portal 127.0.0.1:"$RPC_PORT" -o json node 2>/dev/null \
      | jq -r '.config // ""' | sed -n 's/^\s*relay_network_whitelist\s*=\s*\(.*\)$/\1/p')"
  elif command -v python3 >/dev/null 2>&1; then
    EFF="$(easytier-cli --rpc-portal 127.0.0.1:"$RPC_PORT" -o json node 2>/dev/null \
      | python3 -c 'import sys,json;c=json.load(sys.stdin).get("config") or ""
import re
m=re.search(r"^\s*relay_network_whitelist\s*=\s*(.*)$",c,re.M)
print(m.group(1) if m else "")')"
  fi
  case "${EFF:-}" in
    '""')
      die "生效配置里 relay_network_whitelist 是空值 —— 本机不会给任何人中转。
       这台机器是中转枢纽，白名单必须等于网络名；把客户端模板贴到服务器上是常见误操作。" ;;
    '')
      wrn "生效配置里看不到 relay_network_whitelist —— 默认=对所有网络开放转发，跑 relay_check.sh 复核" ;;
    *)
      say "中转策略生效: relay_network_whitelist = $EFF" ;;
  esac
fi

cat <<EOF

✅ 部署完成

  接入点        : tcp://$PUBLIC_IP:$PORT
  $( [ "$NEED_MAPPED" = 1 ] && echo "(家用/办公宽带可再加 udp://$PUBLIC_IP:$PORT)" || echo "" )
  网络名        : $NETWORK_NAME
  密钥所在路径  : $CONF   (mode 600 —— 值不出现在这里)
  本节点叠加地址: ${TUN_IP:-待分配}
  DNS 后缀      : $TLD_DNS_ZONE
  转发策略      : 全网只有本机允许中转（本机白名单=$NETWORK_NAME）
                  每台客户端必须写 relay_network_whitelist = "" —— 设备不做转发方
  客户端模板    : /etc/easytier/client-relay-policy.txt   (不含密钥，可直接抄)

  取密钥(自己跑，不要贴进聊天):
    sudo grep network_secret $CONF

  客户端必须勾 DHCP，否则拿不到 10.x 地址。
  移动端(iOS/Android)【只填 tcp://，UDP 留空】——运营商对称 NAT 会打死 UDP。

  下一步: 跑 verify.sh 做五级验证，然后让客户端真连一次。

EOF
