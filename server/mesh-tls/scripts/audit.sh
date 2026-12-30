#!/usr/bin/env bash
# 盘点内网证书：谁快过期了、哪个端口证书不是本 CA 签的、链是否配齐
#
# 用法:
#   audit.sh [--dir /opt/mesh-tls] [--ports "<内网IP>:8223,<内网IP>:8899"]
#            [--warn 30] [--pub /srv/ca]
#
# 退出码: 0 全部正常；1 有证书将在 --warn 天内过期，或端口证书与本 CA 不匹配，
#         或子 CA / fullchain 配置有误

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-ca.sh
. "$HERE/lib-ca.sh"

DIR=""
PORTS=""
WARN=30
PUB="${MESH_CA_PUB:-/srv/ca}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)   DIR="$2"; shift 2 ;;
    --ports) PORTS="$2"; shift 2 ;;
    --warn)  WARN="$2"; shift 2 ;;
    --pub)   PUB="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

DIR=$(mesh_ca_dir "$DIR")
[ -f "$DIR/ca.crt" ] || { echo "✗ 找不到 $DIR/ca.crt" >&2; exit 1; }

CA_FP=$(x509_fp "$DIR/ca.crt")
CA_SUBJ=$(x509_subject "$DIR/ca.crt")
RC=0

echo "════ 根 CA ════"
echo "  $CA_SUBJ"
echo "  到期: $(x509_enddate "$DIR/ca.crt")"
echo "  指纹: $CA_FP"
echo

# ---- 根 CA 自身合规 ----
if x509_has "$DIR/ca.crt" "Certificate Sign"; then
  echo "  ✓ 带 keyUsage=keyCertSign"
else
  echo "  ✗ 缺 keyUsage=keyCertSign，Python 3.13+ / Node 会拒绝整条链"; RC=1
  echo "    修：python3 scripts/repair-ca.py --dir $DIR --out $PUB"
fi
echo

# ---- 旧式：根 CA 直签的服务证书 ----
echo "════ 根 CA 直签的服务证书（certs/）════"
shopt -s nullglob
found=0
for f in "$DIR"/certs/*.crt; do
  base=$(basename "$f")
  [ "$base" = "ca.crt" ] && continue
  found=1
  days=$(x509_days_left "$f")
  san=$(openssl x509 -in "$f" -noout -ext subjectAltName 2>/dev/null \
        | tail -1 | sed 's/^ *//;s/IP Address:/IP:/g;s/DNS Name:/DNS:/g' | cut -c1-30)
  flag=""
  if [ "$days" -lt 0 ] 2>/dev/null; then flag="  ✗ 已过期"; RC=1
  elif [ "$days" -lt "$WARN" ] 2>/dev/null; then flag="  ⚠ 即将过期"; RC=1; fi
  printf "  %-24s %-32s %-12s %5s 天%s\n" "$base" "$san" "$(x509_enddate "$f" | cut -c5-16)" "$days" "$flag"
  verify_leaf "$DIR/ca.crt" "$f" || { echo "      ✗ 不是本 CA 签发"; RC=1; }
done
[ "$found" = 0 ] && echo "  （无）"
echo

# ---- 新式：每个服务的子 CA + 站点证书 ----
echo "════ 服务子 CA（svc/，可选择性分发）════"
found=0
for sdir in "$DIR"/svc/*/; do
  sdir="${sdir%/}"
  sid=$(basename "$sdir")
  ca="$sdir/ca.crt"
  [ -f "$ca" ] || continue
  found=1

  cdays=$(x509_days_left "$ca")
  cflag=""
  if [ "$cdays" -lt 0 ] 2>/dev/null; then cflag="  ✗ 子 CA 已过期"; RC=1
  elif [ "$cdays" -lt "$WARN" ] 2>/dev/null; then cflag="  ⚠ 子 CA 即将过期"; RC=1; fi

  echo "  [$sid]"
  printf "    子 CA   %-42s %5s 天%s\n" "$(x509_subject "$ca" | cut -c1-42)" "$cdays" "$cflag"

  # 子 CA 必须被根 CA 签、必须 pathlen:0
  openssl verify -CAfile "$DIR/ca.crt" "$ca" >/dev/null 2>&1 \
    || { echo "    ✗ 子 CA 不是根 CA 签发（根 CA 可能被换过）"; RC=1; }
  x509_pathlen0 "$ca" \
    || { echo "    ✗ 子 CA 缺 pathlen:0 —— 能被拿去签下级，隔离失效"; RC=1; }
  x509_has "$ca" "Certificate Sign" \
    || { echo "    ✗ 子 CA 缺 keyCertSign"; RC=1; }

  leaf="$sdir/server.crt"
  if [ -f "$leaf" ]; then
    ldays=$(x509_days_left "$leaf")
    lflag=""
    if [ "$ldays" -lt 0 ] 2>/dev/null; then lflag="  ✗ 已过期"; RC=1
    elif [ "$ldays" -lt "$WARN" ] 2>/dev/null; then lflag="  ⚠ 即将过期"; RC=1; fi
    san=$(openssl x509 -in "$leaf" -noout -ext subjectAltName 2>/dev/null \
          | tail -1 | sed 's/^ *//;s/IP Address:/IP:/g;s/DNS Name:/DNS:/g' | cut -c1-42)
    printf "    站点证书 %-42s %5s 天%s\n" "$san" "$ldays" "$lflag"
    verify_leaf "$ca" "$leaf" \
      || { echo "    ✗ 站点证书无法被本服务子 CA 验证（文件不配对）"; RC=1; }
    [ "$(x509_issuer "$leaf")" = "$(x509_subject "$ca")" ] \
      || { echo "    ✗ 站点证书 issuer 与子 CA subject 不一致"; RC=1; }

    # ★ 最隐蔽的坑：HTTPS 服务只加载了叶子证书，没带子 CA。
    #   症状是「子 CA 明明装了、浏览器还是报警」，很难想到是服务端少发了一段。
    fc="$sdir/fullchain.pem"
    if [ -f "$fc" ]; then
      n=$(count_pem_certs "$fc")
      if [ "$n" -lt 2 ]; then
        echo "    ✗ fullchain.pem 只有 $n 张证书（应为 2：站点证书 + 子 CA）"; RC=1
      else
        echo "    ✓ fullchain.pem 含 $n 张证书"
      fi
    else
      echo "    · 没有 fullchain.pem（若该服务对外提供 HTTPS，必须生成）"
      echo "      cat $leaf $ca > $fc"
    fi
  else
    echo "    · 还没签站点证书（只有子 CA，可分发但服务未启用）"
  fi
done
[ "$found" = 0 ] && echo "  （无。要按服务隔离请用 issue.sh --subca）"
echo

# ---- 端口实测 ----
if [ -n "$PORTS" ]; then
  echo "════ 端口实际证书 ════"
  IFS=',' read -ra items <<< "$PORTS"
  for hp in "${items[@]}"; do
    hp=$(echo "$hp" | tr -d ' ')
    [ -z "$hp" ] && continue
    out=$(echo | timeout 8 openssl s_client -connect "$hp" -showcerts 2>/dev/null)
    iss=$(printf '%s' "$out" | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer=//')
    sub=$(printf '%s' "$out" | openssl x509 -noout -subject 2>/dev/null | sed 's/^subject=//')
    nchain=$(printf '%s' "$out" | grep -c "BEGIN CERTIFICATE" || true)
    if [ -z "$iss" ]; then
      echo "  $hp  ✗ 不是 TLS / 连不上"; RC=1
      continue
    fi

    # 判定：签发者是根 CA（旧模式）还是某个子 CA（新模式）
    if [ "$iss" = "$CA_SUBJ" ]; then
      echo "  $hp  ✓ 根 CA 直签  ($sub)"
    else
      matched=""
      for sdir in "$DIR"/svc/*/; do
        ca="${sdir%/}/ca.crt"
        [ -f "$ca" ] || continue
        if [ "$iss" = "$(x509_subject "$ca")" ]; then
          matched=$(basename "${sdir%/}")
          break
        fi
      done
      if [ -n "$matched" ]; then
        if [ "$nchain" -ge 2 ]; then
          echo "  $hp  ✓ 服务 [$matched] 子 CA 签发，链已配齐（$nchain 张）"
        else
          # 这是「装了子 CA 还是不生效」的头号原因
          echo "  $hp  ⚠ 服务 [$matched] 子 CA 签发，但只发了 $nchain 张证书（缺中间链）"; RC=1
          echo "      症状：设备装了 svc-$matched.crt 仍显示不安全"
          echo "      修：服务端证书改成 fullchain（站点证书 + 子 CA）后重启服务"
        fi
      else
        echo "  $hp  ✗ 签发者既不是根 CA 也不是任何已知子 CA"; RC=1
        echo "      issuer: $iss"
      fi
    fi
  done
  echo
fi

# ---- 分发目录 ----
echo "════ 分发目录与信任库 ════"
if [ -d "$PUB" ]; then
  if [ -f "$PUB/ca.key" ]; then
    echo "  ✗ 分发目录里居然有私钥 ca.key（严重，等于把 CA 公开）"; RC=1
  else
    echo "  ✓ 分发目录没有根 CA 私钥"
  fi
  # 子 CA 私钥也绝不能出现在分发目录
  leak=$(find "$PUB" -name '*.key' -o -name 'ca.key' 2>/dev/null | head -5)
  if [ -n "$leak" ]; then
    echo "  ✗ 分发目录里有私钥文件："; printf '%s\n' "$leak" | sed 's/^/      /'; RC=1
  fi
  for f in ca.crt ca.der ca.mobileconfig; do
    [ -f "$PUB/$f" ] || { echo "  ⚠ 缺 $f（新设备可能装不上）"; RC=1; }
  done
  if [ -f "$PUB/ca.der" ]; then
    der_fp=$(openssl x509 -inform DER -in "$PUB/ca.der" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
    [ "$der_fp" = "$CA_FP" ] || { echo "  ✗ ca.der 与 ca.crt 不是同一张（重跑 export-ca.sh）"; RC=1; }
  fi
  if [ -f "$PUB/manifest.json" ]; then
    echo "  ✓ manifest.json 存在"
  fi
else
  echo "  · 分发目录 $PUB 不存在（还没跑 export-ca.sh）"
fi

SYS="/usr/local/share/ca-certificates"
if [ -d "$SYS" ]; then
  ok=0
  for f in "$SYS"/*.crt; do
    [ -f "$f" ] || continue
    [ "$(x509_fp "$f")" = "$CA_FP" ] && ok=1
  done
  if [ "$ok" = 1 ]; then
    echo "  ✓ 系统信任库里有当前根 CA"
  else
    echo "  ⚠ 系统信任库里没有当前根 CA（本机 Python/curl 仍会报错）"; RC=1
    echo "    修：cp $PUB/ca.crt $SYS/<名字>.crt && update-ca-certificates --fresh"
  fi
fi
echo

if [ "$RC" = 0 ]; then
  echo "结论：全部正常"
else
  echo "结论：存在过期 / 链不全 / 未使用本 CA 的项，见上"
fi
exit "$RC"
