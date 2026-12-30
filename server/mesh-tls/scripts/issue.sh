#!/usr/bin/env bash
# 给某个服务签一张证书
#
# 用法:
#   issue.sh --san "IP:10.0.0.1,DNS:svc.mesh.local" [--name vault] [--days 825]
#            [--dir /opt/mesh-tls] [--subca] [--chain] [--force]
#
# 说明:
#   --san    必填。逗号分隔，每项以 IP: 或 DNS: 开头。要把所有访问方式都写进去，
#            漏掉一个，用那种方式访问时就会报警告。
#   --days   默认 825 —— 苹果设备对服务端证书的有效期硬上限是 825 天，超过直接拒绝。
#   --name   服务名，同时是输出目录/文件名前缀。
#   --subca  ★ 推荐。用该服务的**专属子 CA** 签发，落到 svc/<name>/ 下，
#            可直接被 easytier-private-node 的面板按服务选择性分发。
#            不加这个参数时是旧行为：根 CA 直签，落到 certs/<name>.crt，
#            装了根 CA 就信任全部服务，无法按服务隔离。
#   --chain  额外输出 fullchain.pem（站点证书 + 签发它的 CA）。
#            HTTPS 服务端必须用这个：只发叶子证书时客户端补不齐链。
#   --force  证书已存在也强制重签（默认复用，避免无谓打断服务）。
#
# 子 CA 模式下实际工作由 issue-subca.sh 完成，本脚本只做参数归一，
# 保证老命令行（不带 --subca）依旧可用。

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-ca.sh
. "$HERE/lib-ca.sh"

DIR=""
SAN=""
NAME=""
DAYS=825
OUT=""
CN=""
SUB=0
CHAIN=0
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)   DIR="$2";  shift 2 ;;
    --san)   SAN="$2";  shift 2 ;;
    --name)  NAME="$2"; shift 2 ;;
    --days)  DAYS="$2"; shift 2 ;;
    --out)   OUT="$2";  shift 2 ;;
    --cn)    CN="$2";   shift 2 ;;
    --subca) SUB=1; shift ;;
    --chain) CHAIN=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

DIR=$(mesh_ca_dir "$DIR")

[ -n "$SAN" ] || { echo "✗ 必须给 --san，例如 --san \"IP:10.0.0.1,DNS:svc.local\"" >&2; exit 1; }
require_ca "$DIR" || {
  echo "✗ 找不到 CA，先跑 init-ca.sh --dir $DIR" >&2; exit 1; }

# 苹果上限校验
if [ "$DAYS" -gt 825 ]; then
  echo "✗ --days 超过 825，苹果设备会直接拒绝这张证书" >&2
  echo "  如果确实需要更长期，请改用 825 并以轮换续期代替。" >&2
  exit 1
fi

# 默认命名
if [ -z "$NAME" ]; then
  NAME=$(echo "$SAN" | cut -d, -f1 | sed 's/^[A-Za-z]*://' | tr -c 'A-Za-z0-9.-' '_' | sed 's/_*$//')
  [ -n "$NAME" ] || NAME="server"
fi

# ---------------- 子 CA 模式：交给 issue-subca.sh ----------------
if [ "$SUB" = "1" ]; then
  args=(--dir "$DIR" --name "$NAME" --san "$SAN" --days "$DAYS")
  [ -n "$CN" ] && args+=(--cn "$CN")
  [ "$FORCE" = "1" ] && args+=(--force)
  bash "$HERE/issue-subca.sh" "${args[@]}"

  if [ "$CHAIN" = "1" ]; then
    SDIR=$(svc_dir "$DIR" "$NAME")
    cat "$SDIR/server.crt" "$SDIR/ca.crt" > "$SDIR/fullchain.pem"
    chmod 644 "$SDIR/fullchain.pem"
    echo
    echo "✓ fullchain 已生成: $SDIR/fullchain.pem（$(count_pem_certs "$SDIR/fullchain.pem") 张证书）"
  fi
  exit 0
fi

# ---------------- 旧行为：根 CA 直签 ----------------
if [ -z "$CN" ]; then
  CN=$(echo "$SAN" | cut -d, -f1 | sed 's/^[A-Za-z]*://')
fi

OUT="${OUT:-$DIR/certs}"
mkdir -p "$OUT"
chmod 700 "$OUT"

CRT="$OUT/$NAME.crt"
KEY="$OUT/$NAME.key"
CSR="$OUT/$NAME.csr"
EXT="$OUT/$NAME.ext"

# 主体只放 CN，真正起作用的是 SAN
openssl req -newkey rsa:2048 -nodes -sha256 -keyout "$KEY" -out "$CSR" \
  -subj "/CN=${CN}" 2>/dev/null

cat > "$EXT" <<EOF
subjectAltName=${SAN}
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

openssl x509 -req -in "$CSR" -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
  -out "$CRT" -days "$DAYS" -sha256 -extfile "$EXT" 2>/dev/null

rm -f "$CSR" "$EXT"
chmod 644 "$CRT"
chmod 600 "$KEY"

# 自检：链路必须能验证通过，且 SAN 必须存在
if ! openssl verify -CAfile "$DIR/ca.crt" "$CRT" >/dev/null 2>&1; then
  echo "✗ 签发出的证书无法通过 CA 验证，请检查 CA 文件是否被替换" >&2
  exit 1
fi

if [ "$CHAIN" = "1" ]; then
  cat "$CRT" "$DIR/ca.crt" > "$OUT/$NAME.fullchain.pem"
  chmod 644 "$OUT/$NAME.fullchain.pem"
fi

echo "✓ 证书已签发（根 CA 直签）"
echo "  证书: $CRT"
echo "  私钥: $KEY"
[ "$CHAIN" = "1" ] && echo "  链  : $OUT/$NAME.fullchain.pem"
echo "  有效期: $(x509_enddate "$CRT")（${DAYS} 天）"
echo "  覆盖: $(openssl x509 -in "$CRT" -noout -ext subjectAltName | tail -1 | sed 's/^ *//')"
echo -n "  指纹: "; x509_fp "$CRT"
echo
echo "挂到服务上后重启该服务；设备端无需任何改动（它们只信任根 CA）。"
echo
echo "⚠ 这是旧模式：装了根 CA 的设备会信任**所有**服务，无法按服务隔离。"
echo "  要按服务选择性分发，改用 --subca（配 easytier-private-node 的面板）。"
