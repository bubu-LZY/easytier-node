#!/usr/bin/env bash
# EasyTier 私有节点 - 五级连通性验证
#
# 用法: PORT=11010 bash scripts/verify.sh
#
# 可选环境变量:
#   PORT        端口        (默认 11010)
#   PUBLIC_IP   公网 IP     (默认自动探测)
#   RPC_PORT    RPC 端口    (默认 15888)
#   EXTERNAL    1/0 外部探测 (默认 0 —— 私有节点常无公网探测工具)
#   CLIENT_TEST 1/0 真实客户端 (默认 0，需人工在客户端跑)
#
# 退出码: 0 全通过 / 1 有 FAIL / 4 参数错误
set -uo pipefail

PORT="${PORT:-11010}"
RPC_PORT="${RPC_PORT:-15888}"
EXTERNAL="${EXTERNAL:-0}"
CLIENT_TEST="${CLIENT_TEST:-0}"
p=0; f=0; s=0
P(){ printf '  [PASS] %s\n' "$*"; p=$((p+1)); }
F(){ printf '  [FAIL] %s\n' "$*"; f=$((f+1)); }
S(){ printf '  [SKIP] %s\n' "$*"; s=$((s+1)); }

PUB="${PUBLIC_IP:-$(curl -fsS -m 8 https://ifconfig.me 2>/dev/null || curl -fsS -m 8 https://ip.sb 2>/dev/null || true)}"

echo "===== 1. 进程与监听 ====="
if systemctl is-active --quiet easytier 2>/dev/null; then
  P "easytier.service active"
else
  F "easytier.service 未运行"; journalctl -u easytier -n 15 --no-pager 2>/dev/null | sed 's/^/         /'
fi
# ⚠️ 坑（实测踩过两次）: 不要用 awk 猜 ss 的列号。
#    表头 "Local Address:Port" 是【两个词】，导致本机地址在 $5 而不在 $4；
#    而且写 `$5 == ":11010"` 是精确比较，`0.0.0.0:11010` 永远不等于 `:11010`。
#    正确做法：用 ss 自己的过滤语法 + -H 去掉表头，与列号无关。
nlist() { ss -H -lnt "sport = :$1" 2>/dev/null | grep -c .; }
ulist() { ss -H -lnu "sport = :$1" 2>/dev/null | grep -c .; }
listening() { [ "$(nlist "$1")" -gt 0 ] || [ "$(ulist "$1")" -gt 0 ]; }

NT=$(nlist "$PORT"); NU=$(ulist "$PORT")
if [ "$NT" -gt 0 ] && [ "$NU" -gt 0 ]; then
  P "$PORT 在监听（TCP $NT 条 / UDP $NU 条）"
elif [ "$NT" -gt 0 ] || [ "$NU" -gt 0 ]; then
  F "$PORT 只有单边监听（TCP=$NT UDP=$NU）—— UDP 打洞会不可用"
else
  F "$PORT 未监听"
fi
echo "         ^ 窄监听模式: 只开 $PORT。11011-11013 不该有监听"

echo "===== 2. 本机 loopback ====="
timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT" 2>/dev/null \
  && P "loopback TCP 通" || F "loopback TCP 不通"
echo "         ^ 只证明内核监听正常，不代表应用在响应"

echo "===== 3. 公网 IP 回连（带对照）====="
if [ -z "$PUB" ]; then
  S "探测不到公网 IP"
elif timeout 3 bash -c "exec 3<>/dev/tcp/$PUB/$PORT" 2>/dev/null; then
  # 目标端口本身就是最好的对照 —— 它通了就证明 hairpin 可用
  P "公网 $PUB:$PORT 可达（同时证明 hairpin 可用，本级结论可信）"
else
  # 对照端口必须【此刻本机正在监听】。公网 22 可能已被本技能关掉，
  # 拿它当对照会得出假阴性（见 pitfalls C2）。
  h=0
  for ctl in 22 80 443; do
    listening "$ctl" || continue
    if timeout 3 bash -c "exec 3<>/dev/tcp/$PUB/$ctl" 2>/dev/null; then
      h=1; P "hairpin 对照端口 $ctl 通"; break
    fi
  done
  if [ "$h" = 0 ]; then
    S "hairpin 未验证（无可用对照端口）—— 本级结论作废，请用客户端实测"
  else
    F "对照端口 $ctl 通但 $PORT 不通 —— 目标端口确实没放行，回云控制台"
  fi
fi

echo "===== 4. 服务端自证 ====="
if command -v easytier-cli >/dev/null 2>&1; then
  if easytier-cli --rpc-portal 127.0.0.1:"$RPC_PORT" peer >/dev/null 2>&1; then
    P "RPC 可用（loopback）"
    easytier-cli --rpc-portal 127.0.0.1:"$RPC_PORT" peer 2>/dev/null | sed 's/^/         /'
    N=$(easytier-cli --rpc-portal 127.0.0.1:"$RPC_PORT" peer 2>/dev/null | tail -n +4 | grep -c '10\.' || true); N=${N:-0}
    [ "$N" -gt 1 ] && P "已有 $N 个节点在网内（客户端已接入）" \
                  || S "只有本节点 —— 客户端还没连"
  else
    F "RPC 连不上（检查 --rpc-portal 是否在命令行上，TOML 里会被丢弃）"
  fi
else
  S "没装 easytier-cli"
fi
TUN=$(ip -4 -o addr show tun0 2>/dev/null | awk '{print $4}')
[ -n "$TUN" ] && P "tun0 拿到叠加网地址 $TUN" || F "tun0 没有地址"

echo "===== 4b. 中转策略：全网只允许本机转发 ====="
# 判据用【运行时生效配置】(easytier-cli -o json node 的 .config)，不用 TOML 文件——
# TOML 里的字段可能被 --config-file 静默丢弃（pitfalls A1），文件对不代表生效对。
SIDE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE_JSON=""
command -v easytier-cli >/dev/null 2>&1 && \
  NODE_JSON="$(easytier-cli --rpc-portal 127.0.0.1:"$RPC_PORT" -o json node 2>/dev/null)"
if [ -z "$NODE_JSON" ]; then
  S "取不到运行时配置，跳过（RPC 或 easytier-cli 不可用）"
else
  get_flag() {
    if command -v jq >/dev/null 2>&1; then
      printf '%s' "$NODE_JSON" | jq -r '.config // ""' | sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\(.*\)$/\1/p" | head -1
    elif command -v python3 >/dev/null 2>&1; then
      printf '%s' "$NODE_JSON" | python3 -c "
import sys,json,re
c=json.load(sys.stdin).get('config') or ''
m=re.search(r'^\s*$1\s*=\s*(.*)\$',c,re.M)
print(m.group(1) if m else '')"
    fi
  }
  WL="$(get_flag relay_network_whitelist)"
  NETN="$(get_flag network_name | tr -d '"')"
  if [ -z "$WL" ]; then
    F "生效配置里没有 relay_network_whitelist —— 默认对所有网络开放转发，服务器要写死网络名"
  elif [ "$WL" = '""' ] || [ "$WL" = '' ]; then
    F "本机白名单是空值 = 本机不会给任何人中转。中转枢纽必须有值，别把客户端模板贴到服务器上"
  elif [ -n "$NETN" ] && printf '%s' "$WL" | grep -qF "$NETN"; then
    P "本机白名单含自身网络（$NETN）—— 本机保留中转权"
  else
    F "本机白名单=$WL，不含网络名 ${NETN:-未取到} —— 复核写法（通配符也要能罩住自己的网络）"
  fi
  if printf '%s' "$NODE_JSON" | grep -qE 'latency_first[[:space:]]*=[[:space:]]*(true|\\true)'; then
    F "latency_first=true —— 它会把中转从服务器改道到设备上（pitfalls E4），必须关掉"
  else
    P "latency_first 未开启（默认最短路径）"
  fi
  if [ -f "$SIDE/relay_check.sh" ]; then
    RC="$(RELAY="${TUN%%/*}" STRICT=0 bash "$SIDE/relay_check.sh" 2>&1)"
    printf '%s\n' "$RC" | sed -n '/^目标/,/^小结/p' | sed 's/^/         /'
    V=$(printf '%s\n' "$RC" | sed -n 's/.*违规(设备中转) \([0-9]*\).*/\1/p'); V=${V:-0}
    [ "$V" = 0 ] && P "路由审计: 没有设备在承担中转" \
                 || F "路由审计: $V 个目标的下一跳是设备而不是本机 → 有客户端没关转发"
  else
    S "没找到 relay_check.sh —— 每台客户端都要单独跑它审计（服务器只能保证自己不越权）"
  fi
  cat <<'EOF'
         ^ 转发权是【每台节点自己的配置】，服务器改不了别人。客户端 [flags] 要写:
         ^   relay_network_whitelist = ""   （空=不给别人转发）
         ^   need_p2p = true                （尽量直连，压根不走中转）
EOF
fi

echo "===== 5. 真实客户端（人工）====="
if [ "$CLIENT_TEST" = 1 ]; then
  echo "         需在客户端机器上执行，不是在服务器上"
else
  S "人工项 —— 在客户端跑:"
fi
cat <<'EOF'
         # 桌面（双协议）
         easytier-core -d --network-name <名字> --network-secret <24位> \
           -p tcp://<公网IP>:11010 -p udp://<公网IP>:11010 \
           --relay-network-whitelist --need-p2p true
         # 移动端: 只填 tcp://，UDP 留空（运营商对称 NAT 会打死 UDP）
         # 勾上 DHCP，否则没有 10.x 地址
         #
         # --relay-network-whitelist 后面不给值 = 本机不转发，中转只能落回服务器
         #   (GUI 客户端写不进这条时，至少把 need_p2p 打开 + 别开 latency_first)
         #
         # 通过判据:
         #   节点 peer 表多出一行，且 tunnel 列有协议
         #   客户端 ping 节点 10.x 通
         #   easytier-cli -o json route 里 next_hop 只出现 DIRECT 或服务器的 10.x
         #   反之: 握手成功但 pingpong loss too much -> NAT 问题
         #         peer 表有它但没 10.x -> 三处配置不一致(不报错!)
EOF

echo "===== 反向验证：该关的确实关着 ====="
for rp in 15888 15999; do
  if [ -n "$PUB" ] && timeout 3 bash -c "exec 3<>/dev/tcp/$PUB/$rp" 2>/dev/null; then
    F "$PUB:$rp 可达 —— RPC 管理面外泄！必须修"
  else
    P "$rp 从公网不可达"
  fi
done
for xp in 11011 11012 11013; do
  if listening "$xp"; then
    F "$xp 在监听 —— 但按窄监听模式不该有。检查 listeners 配置"
  else
    P "$xp 无监听（安全组里对应的规则也建议删掉）"
  fi
done
echo "         ^ 以上反向检查是'该关的确实关着'。第 4 级通过也可能只是因为你多放了一堆端口"
echo "         ^ 公网 22: 按你的策略。关掉它需要先证明叠加网 SSH 能用（新会话）"
echo "         ^ 已建立的 TCP 连接不受安全组变更影响，老会话还通 ≠ 新连接能进"

echo "===== 凭据卫生 ====="
PID=$(pgrep -x easytier-core | head -1)
if [ -n "$PID" ]; then
  if tr '\0' ' ' < /proc/"$PID"/cmdline 2>/dev/null | grep -qE 'network.secret'; then
    F "密钥出现在 argv 里（ps 和 systemctl status 都能看到）"
  else
    P "argv 不含密钥"
  fi
fi
CJ=$(journalctl -u easytier --no-pager 2>/dev/null | grep -c 'network_secret' || true); CJ=${CJ:-0}
if [ "$CJ" -gt 0 ]; then
  F "journal 里有 $CJ 处 network_secret 明文"
  echo "         加 --console-log-level warn；已泄漏的必须轮换（见 pitfalls A2）"
else
  P "journal 无密钥明文"
fi
CM=$(stat -c %a /etc/easytier/easytier.toml 2>/dev/null || echo 600)
[ "$CM" = 600 ] && P "配置文件 mode 600" || F "配置文件 mode $CM，应为 600"

echo
echo "================================"
printf 'PASS %d  FAIL %d  SKIP %d\n' "$p" "$f" "$s"
[ "$f" -gt 0 ] && { echo "有 FAIL —— 先诊断，不要重启服务试试看"; exit 1; }
echo "下一步: 客户端真连一次（第 5 级），成功后再考虑关公网 22"
