#!/usr/bin/env bash
# EasyTier 私有节点 - 中转策略审计（在本节点上跑，每台都要跑）
#
# 回答两个问题:
#   1. 本节点的生效配置里，到底允不允许自己给别人转发？
#   2. 本节点视角下，每个目标的下一跳是谁 —— 有没有设备在当转发方？
#
# 判据只有两处，都不要猜:
#   easytier-cli -o json node   -> .config 里 relay_network_whitelist 的**实际值**
#   easytier-cli -o json route  -> .next_hop_ipv4:
#        "-"      = 本机        "DIRECT" = 已 P2P 直连（没有中转）
#        "10.x"   = 下一跳是这台设备，它正在当中转方
#
# ⚠️ peer 表里某行显示"中继"≠"这台设备在转发"。见 pitfalls E3。
#
# 用法:
#   bash scripts/relay_check.sh                       # 自动把本机认成允许的中转方
#   RELAY=<服务器地址> bash scripts/relay_check.sh    # 指定唯一合法中转节点(服务器)
#   RPC_PORT=15888 bash scripts/relay_check.sh
#
# 退出码: 0 合规 / 1 违规(有设备承担中转) / 2 取不到数据
set -uo pipefail

RELAY="${RELAY:-}"
RPC_PORT="${RPC_PORT:-15888}"
CLI="${EASYTIER_CLI:-}"
[ -n "$CLI" ] || CLI="$(command -v easytier-cli || command -v easytier-cli.exe || echo /usr/local/bin/easytier-cli)"
[ -x "$CLI" ] || { echo "[FAIL] 找不到 easytier-cli"; exit 2; }

EP=""
for cand in 127.0.0.1:"$RPC_PORT" 127.0.0.1:15999; do
  "$CLI" --rpc-portal "$cand" -o json node >/dev/null 2>&1 && { EP="$cand"; break; }
done
[ -n "$EP" ] || EP="$("$CLI" -o json node >/dev/null 2>&1 && echo default)"
[ -n "$EP" ] || {
  echo "[FAIL] 连不上本机的 easytier RPC。客户端常见三种原因:"
  echo "       - QtEasyTier 不开 RPC 端口（实测本机没有 15888 监听）→ 用 GUI 的路由页看 next_hop"
  echo "       - easytier-core 没带 --rpc-portal（TOML 里的 rpc_portal 会被静默丢弃，pitfalls A1）"
  echo "       - rpc_portal_whitelist 把调用方挡住了"
  exit 2
}
rpc() { if [ "$EP" = default ]; then "$CLI" -o json "$@" 2>/dev/null; else "$CLI" --rpc-portal "$EP" -o json "$@" 2>/dev/null; fi; }

# 解析器: 优先 jq，退到 python3（Windows 客户端用 PowerShell，见 references/clients.md）
if command -v jq >/dev/null 2>&1; then PARSER=jq
elif command -v python3 >/dev/null 2>&1; then PARSER=python3
else echo "[FAIL] 需要 jq 或 python3 之一。Windows 用 ConvertFrom-Json"; exit 2; fi

NODE_JSON="$(rpc node)"; ROUTE_JSON="$(rpc route)"
[ -n "$NODE_JSON" ] && [ -n "$ROUTE_JSON" ] || { echo "[FAIL] node/route 有一个取不到"; exit 2; }

if [ "$PARSER" = jq ]; then
  SELF_IPV4="$(printf '%s' "$NODE_JSON" | jq -r '.ipv4_addr // ""' | cut -d/ -f1)"
  CFG="$(printf '%s' "$NODE_JSON" | jq -r '.config // ""')"
  ROWS="$(printf '%s' "$ROUTE_JSON" | jq -r '.[] | [.ipv4, .hostname, .next_hop_ipv4, (.path_len|tostring), .next_hop_ipv4_lat_first] | @tsv')"
else
  SELF_IPV4="$(printf '%s' "$NODE_JSON" | python3 -c 'import sys,json;d=json.load(sys.stdin);print((d.get("ipv4_addr") or "").split("/")[0])')"
  CFG="$(printf '%s' "$NODE_JSON" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("config") or "")')"
  ROWS="$(printf '%s' "$ROUTE_JSON" | python3 -c '
import sys,json
for r in json.load(sys.stdin):
    print("\t".join(str(r.get(k,"")) for k in ("ipv4","hostname","next_hop_ipv4","path_len","next_hop_ipv4_lat_first")))')"
fi

# ---------- 1. 本节点的转发权限 ----------
WL="$(printf '%s\n' "$CFG" | sed -n 's/^[[:space:]]*relay_network_whitelist[[:space:]]*=[[:space:]]*\(.*\)$/\1/p' | head -1)"
LATF="$(printf '%s\n' "$CFG" | sed -n 's/^[[:space:]]*latency_first[[:space:]]*=[[:space:]]*\(.*\)$/\1/p' | head -1)"
NET="$(printf '%s\n' "$CFG" | sed -n 's/^[[:space:]]*network_name[[:space:]]*=[[:space:]]*"\{0,1\}\([^"]*\)"\{0,1\}[[:space:]]*$/\1/p' | head -1)"
echo "本机叠加地址: ${SELF_IPV4:-未知}   网络名: ${NET:-未取到}"
echo "生效配置 relay_network_whitelist = ${WL:-<未出现，等于不限制=会给任何人转发>}"

FORWARD_OK=1
if [ -z "$WL" ]; then
  echo "[WARN] 生效配置里没有这一项 → 默认对所有网络开放转发"
  FORWARD_OK=0
elif [ "$WL" = '""' ] || [ "$WL" = '' ]; then
  echo "[INFO] 本机已关闭转发（空白名单）→ 本机不会给任何人中转"
  SELF_IS_RELAY=0
else
  echo "[INFO] 本机可转发，白名单=$WL"
  SELF_IS_RELAY=1
fi
if printf '%s\n' "$CFG" | grep -qE '^[[:space:]]*latency_first[[:space:]]*=[[:space:]]*true'; then
  echo "[FAIL] latency_first=true —— 它会把中转从服务器改道到设备上，服务器必须关掉"
else
  echo "[ OK ] latency_first 未开启（默认最短路径）"
fi

[ -n "$RELAY" ] || RELAY="$SELF_IPV4"
[ -n "$RELAY" ] || { echo "[WARN] 认不出本机地址，请显式指定 RELAY=<服务器 10.x>"; }
echo "允许承担中转的节点: ${RELAY:-<未指定>}"

# ---------- 2. 每个目标的下一跳 ----------
echo
printf '%-17s %-19s %-19s %-4s %s\n' 目标 目标名 下一跳 跳数 判定
printf '%s\n' "---------------------------------------------------------------------------------"
viol=0; relayed=0; direct=0; alt=0
while IFS=$'\t' read -r dst name hop plen alt_hop; do
  [ -n "${dst:-}" ] || continue
  verdict=""
  case "$hop" in
    -)       verdict="本机" ;;
    DIRECT)  verdict="直连，无中转"; direct=$((direct+1)) ;;
    *)       relayed=$((relayed+1))
             hop_ip="${hop%%/*}"
             if [ -n "$RELAY" ] && [ "$hop_ip" = "$RELAY" ]; then
               verdict="中转，走指定节点 $hop ✅"
             else
               verdict="中转，走 $hop ❌ 该设备在承担转发"
               viol=$((viol+1))
             fi ;;
  esac
  case "${alt_hop:-}" in
    ""|-|DIRECT) : ;;
    *) alt=$((alt+1)); verdict="$verdict [latency_first 会改道 $alt_hop]" ;;
  esac
  printf '%-17s %-19s %-19s %-4s %s\n' "$dst" "$name" "$hop" "$plen" "$verdict"
done <<< "$ROWS"

echo
echo "小结: 直连 $direct / 被中继 $relayed / 违规(设备中转) $viol"
[ "$alt" -gt 0 ] && echo "      $alt 个目标在 latency_first 下会改道到别的节点（别开它）"
echo
echo "策略落点（服务器改不了别人的转发行为，只能逐台客户端设）:"
echo "  客户端 [flags]:  relay_network_whitelist = \"\"   本机不为任何人转发数据"
echo "  客户端 [flags]:  need_p2p = true                 优先把这一对谈成直连"
echo "  服务器 [flags]:  relay_network_whitelist = \"<网络名>\"  只有它保留转发权"

if [ "$viol" -gt 0 ]; then
  echo "[FAIL] 有设备正在承担中转"
  exit 1
fi
echo "[ OK ] 没有设备承担中转（直连或走指定中转节点）"
