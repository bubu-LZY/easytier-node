#!/usr/bin/env bash
# EasyTier 私有节点 - 预检
#
# 用法: PORT=11010 bash scripts/preflight.sh
#
# 可选环境变量:
#   PORT        端口        (默认 11010)
#   PUBLIC_IP   公网 IP     (默认自动探测)
#   MEM_MIN_MB  内存下限 MB (默认 300)
#
# 退出码: 0 可继续 / 1 有 FAIL
set -uo pipefail

PORT="${PORT:-11010}"
MEM_MIN_MB="${MEM_MIN_MB:-300}"
failed=0; warned=0
say() { printf '[ OK ] %s\n' "$*"; }
bad() { printf '[FAIL] %s\n' "$*"; failed=$((failed+1)); }
wrn() { printf '[WARN] %s\n' "$*"; warned=$((warned+1)); }
tip() { printf '       %s\n' "$*"; }

echo "===== 1. 端口占用 ====="
# ⚠️ 坑（实测踩过两次）: 不要用 awk 猜 ss 的列号。表头 "Local Address:Port"
#    是【两个词】，本机地址在 $5；而且 `$5 == ":11010"` 是精确比较，
#    `0.0.0.0:11010` 永远不等于 `:11010` → 一律误报"未监听"。
#    正确做法: ss 自带过滤语法 + -H 去表头，与列号无关。
nlist() { ss -H -lnt "sport = :$1" 2>/dev/null | grep -c .; }
ulist() { ss -H -lnu "sport = :$1" 2>/dev/null | grep -c .; }
listening() { [ "$(nlist "$1")" -gt 0 ] || [ "$(ulist "$1")" -gt 0 ]; }

if listening "$PORT"; then
  # 按【进程名】判断，而不是 grep 整行输出 —— 行里带的是 easytier-core
  if pgrep -x easytier-core >/dev/null 2>&1; then
    say "$PORT 已被 easytier-core 占用（重跑请用 FORCE=1）"
  else
    bad "$PORT 已被其他进程占用"; ss -lntup 2>/dev/null | grep ":$PORT " | sed 's/^/       /'
  fi
else
  say "$PORT 空闲"
fi
for p in 11011 11012 11013 15888 15999; do
  if listening "$p"; then
    wrn "$p 在监听 —— 若不是有意为之，关掉后请删除对应的安全组规则"
  fi
done

echo "===== 2. 公网 IP 与 NAT ====="
PUB="${PUBLIC_IP:-$(curl -fsS -m 8 https://ifconfig.me 2>/dev/null || curl -fsS -m 8 https://ip.sb 2>/dev/null || true)}"
if [ -z "$PUB" ]; then
  bad "探测不到公网 IP"; tip "手动指定: PUBLIC_IP=x.x.x.x bash preflight.sh"
else
  say "公网 IP: $PUB"
  if ip -4 addr 2>/dev/null | grep -q "$PUB/"; then
    say "公网 IP 直接在网卡上 —— 不需要 --mapped-listeners"
  else
    say "网卡上看不到公网 IP（NAT 型云主机）"
    tip "deploy.sh 会自动加 --mapped-listeners tcp://$PUB:$PORT"
  fi
fi

echo "===== 3. hairpin 自回环对照 ====="
if [ -n "$PUB" ]; then
  # ⚠️ 对照端口必须【此刻确实开着】。如果 22 已被本技能关掉，
  #    拿它当对照会得出"hairpin 不可用"的假阴性结论（见 pitfalls C2）。
  if timeout 3 bash -c "exec 3<>/dev/tcp/$PUB/$PORT" 2>/dev/null; then
    say "hairpin 可用（目标端口 $PORT 通）—— 本机自测结论可信"
  else
    h=0
    for ctl in 22 80 443; do
      # 只拿【服务器本机正在监听】的端口当对照
      listening "$ctl" || continue
      if timeout 3 bash -c "exec 3<>/dev/tcp/$PUB/$ctl" 2>/dev/null; then
        say "hairpin 可用（对照端口 $ctl 通）—— 本机自测结论可信"
        h=1; break
      fi
    done
    if [ "$h" = 0 ]; then
      wrn "hairpin 未验证（目标端口 $PORT 还没部署，无可用对照端口）"
      tip "这不影响部署。本机'公网可达'测试可能不可信，验证时靠客户端实测"
    fi
  fi
fi

echo "===== 4. 主机防火墙 ====="
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  if ufw status 2>/dev/null | grep -q "$PORT"; then
    say "ufw 已放行 $PORT"
  else
    wrn "ufw 启用但没放行 $PORT"
    tip "ufw allow $PORT/tcp && ufw allow $PORT/udp"
  fi
else
  say "ufw 未启用"
fi
if command -v iptables >/dev/null 2>&1; then
  pol=$(iptables -L INPUT -n 2>/dev/null | awk '/^Chain INPUT/{print $2}' | head -1)
  if [ "$pol" = "DROP" ] || [ "$pol" = "REJECT" ]; then
    wrn "iptables INPUT 策略是 $pol，需确认已放行 $PORT"
  else
    say "iptables INPUT 策略: ${pol:-未知}"
  fi
else
  say "无 iptables"
fi

echo "===== 5. 资源 ====="
MEM=$(free -m 2>/dev/null | awk '/^Mem:/{print $7}')
if [ -n "$MEM" ] && [ "$MEM" -lt "$MEM_MIN_MB" ]; then
  wrn "可用内存 ${MEM}MB < ${MEM_MIN_MB}MB"
  tip "easytier-core 约占 30-50MB。内存紧张时别同时跑太多东西"
else
  say "可用内存 ${MEM:-?}MB"
fi
df -h / 2>/dev/null | awk 'NR==2{ if ($4+0 < 2048) { printf "" } }'
AVAIL=$(df -m / 2>/dev/null | awk 'NR==2{print $4}')
[ -n "$AVAIL" ] && [ "$AVAIL" -lt 2048 ] && wrn "根分区剩余 ${AVAIL}MB" || say "磁盘剩余 ${AVAIL:-?}MB"

echo "===== 6. 依赖 ====="
for c in easytier-core systemctl journalctl; do
  command -v "$c" >/dev/null 2>&1 || { [ "$c" = easytier-core ] && bad "缺 $c（先装）" || bad "缺 $c"; }
done
command -v easytier-core >/dev/null 2>&1 && say "easytier-core: $(easytier-core --version 2>&1 | head -1)"

echo "===== 7. SSH 基线（比 11010 重要一个数量级）====="
sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|maxauthtries)' | sed 's/^/       /'
if command -v systemctl >/dev/null 2>&1; then
  command -v fail2ban-client >/dev/null 2>&1 && {
    fb=$(fail2ban-client status sshd 2>/dev/null | grep -c 'Currently banned')
    [ "${fb:-0}" -gt 0 ] && say "fail2ban 生效（当前封禁 $fb 个 IP）" || say "fail2ban 运行中（当前 0 封禁）"
  } || wrn "未装 fail2ban —— 22 对公网开放时强烈建议装上"
fi
# 注意: grep -c 在文件不存在时输出 0 但退出码为 1，`|| echo 0` 会追加成 "0\n0"。
# 所以用 `|| true` 兜住退出码，而不是追加默认值。
NKEY=$(wc -l < /root/.ssh/authorized_keys 2>/dev/null || true); NKEY=${NKEY:-0}
say "root 的 authorized_keys: $NKEY 条公钥"
[ "$NKEY" -eq 0 ] && wrn "root 没有任何公钥 —— 一旦关掉密码登录你就进不去了"
FP=$(grep -c 'Failed password' /var/log/auth.log 2>/dev/null || true); FP=${FP:-0}
if [ "$FP" -gt 100 ]; then
  wrn "Failed password 累计 $FP 次 —— 有人在爆破"
  tip "只报计数，不要把带来源 IP 的原始日志贴给任何人"
fi
echo "       ^ 绑定云厂商的 SSH 密钥 ≠ 关闭密码登录，它只是往 authorized_keys 追加公钥"
echo "       ^ 如果平台写入的公钥其私钥不在你手上，两条路会同时断"

echo
echo "================================"
[ "$failed" -gt 0 ] && { printf '[FAIL] %d 项必须先处理\n' "$failed"; exit 1; }
printf '[ OK ] 可以继续部署（WARN %d 项，读完再决定）\n' "$warned"
