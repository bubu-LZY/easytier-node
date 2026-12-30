#!/usr/bin/env bash
# 给单个服务签发「专属子 CA + 站点证书」，布局与 easytier-private-node 完全一致
#
# 用法:
#   issue-subca.sh --name panel --san "IP:10.10.10.1" [--dir /opt/mesh-tls]
#                  [--sid panel] [--days-ca 3650] [--days 825] [--force]
#
# 为什么不是「根 CA 直接签服务证书」
#   TLS 的信任锚是**签发者 CA**，不是 IP、不是端口。所有服务共用根 CA 时，
#   设备装了根 CA 就信任全部服务，无法表达「批准了 8899、没批准 8223」。
#   一个服务一张子 CA（pathlen:0）之后，只装某服务的子 CA 就只信任那一个服务。
#
# 与服务端的关系
#   产出的 svc/<sid>/{ca.crt,ca.key,server.crt,server.key} 就是
#   bootstrap_cert.py 读的那套文件。谁先签都行，另一方直接复用，不会重签。
#
# 注意: 子 CA 私钥（svc/<sid>/ca.key）**绝不能外发**。设备只需要 ca.crt。

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-ca.sh
. "$HERE/lib-ca.sh"

DIR=""
NAME=""
SID=""
SAN=""
DAYS_CA=3650
DAYS=825
FORCE=0
CN=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)      DIR="$2"; shift 2 ;;
    --name)     NAME="$2"; shift 2 ;;
    --sid)      SID="$2"; shift 2 ;;
    --san)      SAN="$2"; shift 2 ;;
    --cn)       CN="$2"; shift 2 ;;
    --days-ca)  DAYS_CA="$2"; shift 2 ;;
    --days)     DAYS="$2"; shift 2 ;;
    --force)    FORCE=1; shift ;;
    -h|--help)  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

DIR=$(mesh_ca_dir "$DIR")

[ -n "$NAME" ] || { echo "✗ 必须给 --name（服务名，用作 sid）" >&2; exit 1; }
[ -n "$SAN" ]  || { echo "✗ 必须给 --san，例如 --san \"IP:10.10.10.1,DNS:panel.mesh.local\"" >&2; exit 1; }
[ -n "$SID" ] || SID="$NAME"

SID=$(safe_sid "$SID")
[ -n "$SID" ] || { echo "✗ --name / --sid 里没有可用的安全字符（只允许字母数字下划线短横线）" >&2; exit 1; }

command -v openssl >/dev/null 2>&1 || { echo "✗ 需要 openssl" >&2; exit 1; }
require_ca "$DIR" || {
  echo "✗ 找不到根 CA（$DIR/ca.crt + ca.key），先跑 init-ca.sh --dir $DIR" >&2
  exit 1
}

# 苹果对服务端证书有效期硬上限 825 天，超了 iOS / macOS 直接拒绝
if [ "$DAYS" -gt 825 ]; then
  echo "✗ --days 超过 825，苹果设备会直接拒绝这张证书" >&2
  exit 1
fi

SDIR=$(svc_dir "$DIR" "$SID")
CA_CRT="$SDIR/ca.crt"
CA_KEY="$SDIR/ca.key"
LEAF_CRT="$SDIR/server.crt"
LEAF_KEY="$SDIR/server.key"

mkdir -p "$SDIR"
chmod 755 "$SDIR"

# 临时目录只建一次，退出时统一清理。
# 清理必须带 `|| true`：某些环境（只读 /tmp、容器 seccomp、安全软件拦截）
# 删不掉临时文件，而 EXIT trap 的非零返回会污染整个脚本的退出码 ——
# 调用方若开了 set -e，会在「一切正常」的情况下静默中断，极难排查。
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD" 2>/dev/null || true' EXIT

# ---- 1. 子 CA（幂等：已存在就复用，不重签）----
if subca_ready "$DIR" "$SID" && [ "$FORCE" != "1" ]; then
  echo "· 子 CA 已存在，复用（重签会让已装该子 CA 的设备全部失效）"
else
  # CN 只用 ASCII。中文服务名进 openssl -subj 会被按 latin-1 解释，
  # 证书里留下 `EasyTier Svc æ§å¶é¢æ¿` 这种乱码（与 bootstrap_cert._ascii_cn 同策略）。
  if [ -z "$CN" ]; then
    ASCII=$(printf '%s' "$NAME" | tr -c 'A-Za-z0-9 ._-' '\n' | tr -s '\n' ' ' | sed 's/^ *//;s/ *$//' | cut -c1-40)
    if [ -n "$ASCII" ]; then
      CN="EasyTier Svc $SID ($ASCII)"
    else
      CN="EasyTier Svc $SID"
    fi
  fi

  TMPD_LOCAL=$(mktemp -d)
  openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -keyout "$CA_KEY" -out "$TMPD_LOCAL/ca.csr" \
    -subj "/O=EasyTier Local/CN=$CN" 2>/dev/null

  # pathlen:0 是关键：这张子 CA 不能再签下级 CA。
  # 少了它，拿到子 CA 私钥就能自造一条链去冒充别的服务。
  cat > "$TMPD_LOCAL/ca.ext" <<'EXT'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT

  openssl x509 -req -in "$TMPD_LOCAL/ca.csr" \
    -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
    -out "$CA_CRT" -days "$DAYS_CA" -sha256 -extfile "$TMPD_LOCAL/ca.ext" 2>/dev/null

  chmod 600 "$CA_KEY"
  chmod 644 "$CA_CRT"

  # 自检：必须是 CA:TRUE + pathlen:0 + keyCertSign，缺一项都会在客户端翻车
  x509_has "$CA_CRT" "CA:TRUE"          || { echo "✗ 子 CA 缺 CA:TRUE" >&2; exit 1; }
  x509_pathlen0 "$CA_CRT"               || { echo "✗ 子 CA 缺 pathlen:0（会被拿去签下级）" >&2; exit 1; }
  x509_has "$CA_CRT" "Certificate Sign" || { echo "✗ 子 CA 缺 keyUsage=keyCertSign" >&2; exit 1; }
  openssl verify -CAfile "$DIR/ca.crt" "$CA_CRT" >/dev/null 2>&1 \
    || { echo "✗ 子 CA 不是根 CA 签的，检查根 CA 是否被换过" >&2; exit 1; }
  echo "✓ 子 CA 已签发（$DAYS_CA 天，pathlen:0）"
fi

# ---- 2. 站点证书 ----
LEAF_CN=$(printf '%s' "$SAN" | cut -d, -f1 | sed 's/^[A-Za-z]*://')

if [ -f "$LEAF_CRT" ] && [ -f "$LEAF_KEY" ] && [ "$FORCE" != "1" ]; then
  # 已有站点证书：只在「SAN 覆盖范围变了」时重签，避免无谓地打断服务
  OLD_SAN=$(openssl x509 -in "$LEAF_CRT" -noout -ext subjectAltName 2>/dev/null | tail -1 | sed 's/^ *//')
  WANT_SAN=$(printf '%s' "$SAN" | sed 's/IP:/IP Address:/g;s/DNS:/DNS:/g')
  if [ "$(printf '%s' "$OLD_SAN" | tr -d ' ')" = "$(printf '%s' "$WANT_SAN" | tr -d ' ')" ]; then
    echo "· 站点证书已覆盖当前 SAN，跳过重签"
    NEED_LEAF=0
  else
    echo "· SAN 有变化，重签站点证书"
    echo "    旧: $OLD_SAN"
    echo "    新: $WANT_SAN"
    NEED_LEAF=1
  fi
else
  NEED_LEAF=1
fi

if [ "$NEED_LEAF" = "1" ]; then
  openssl req -new -newkey rsa:2048 -nodes -sha256 \
    -keyout "$LEAF_KEY" -out "$TMPD/srv.csr" \
    -subj "/O=EasyTier Local/CN=$LEAF_CN" 2>/dev/null

  cat > "$TMPD/srv.ext" <<EXT
subjectAltName=$SAN
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT

  openssl x509 -req -in "$TMPD/srv.csr" \
    -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
    -out "$LEAF_CRT" -days "$DAYS" -sha256 -extfile "$TMPD/srv.ext" 2>/dev/null

  chmod 600 "$LEAF_KEY"
  chmod 644 "$LEAF_CRT"
  echo "✓ 站点证书已签发（$DAYS 天）"
fi

# 自检：用子 CA 当信任锚验证叶子（--partial-chain 模拟 Windows Root 存储行为）
verify_leaf "$CA_CRT" "$LEAF_CRT" || {
  echo "✗ 站点证书无法被自己的子 CA 验证，请检查 svc/$SID/ 下文件是否配对" >&2
  exit 1
}

# 签发者的 subject 必须与子 CA 的 subject 完全一致，否则链在客户端接不上
[ "$(x509_issuer "$LEAF_CRT")" = "$(x509_subject "$CA_CRT")" ] || {
  echo "✗ 站点证书的 issuer 与子 CA subject 不一致" >&2
  exit 1
}

echo
echo "════ 服务 $SID 证书就绪 ════"
echo "  目录      : $SDIR"
echo "  子 CA     : $CA_CRT   （可公开，设备装这个）"
echo "  子 CA 私钥: $CA_KEY   （600，绝不外发）"
echo "  站点证书  : $LEAF_CRT"
echo "  站点私钥  : $LEAF_KEY"
echo "  覆盖      : $(openssl x509 -in "$LEAF_CRT" -noout -ext subjectAltName | tail -1 | sed 's/^ *//')"
echo "  到期      : $(x509_enddate "$LEAF_CRT")"
echo -n "  子 CA 指纹: "; x509_fp "$CA_CRT"
echo
echo "════ 服务端怎么用（必须发 fullchain）════"
echo "  子 CA 不是自签证书，只发 server.crt 时客户端补不齐链，装了也白装。"
echo "  把下面两段拼起来给服务当证书文件："
echo "    cat $LEAF_CRT $CA_CRT > $SDIR/fullchain.pem"
echo
echo "  面板/准入服务若已部署 easytier-private-node，直接用现成接口："
echo "    curl -k https://<组网IP>:8899/bootstrap/ca/$SID.chain.pem -o fullchain.pem"
echo "  （该接口就是 server.crt + ca.crt 的拼接，内容与上面一致）"
