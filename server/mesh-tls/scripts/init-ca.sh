#!/usr/bin/env bash
# 初始化内网根 CA（幂等：已存在则复用，不会重建）
#
# 用法:
#   init-ca.sh [--dir /opt/mesh-tls] [--cn "My Mesh CA"] [--org "My Org"] [--days 3650]
#
# 为什么幂等：重建 CA 会让所有已发的服务器证书失效，所有设备要重新安装根证书。
# 这是最容易手滑造成大面积故障的操作，所以脚本永远不覆盖已有 CA。

set -euo pipefail

DIR="${MESH_TLS_DIR:-/opt/mesh-tls}"
CN="Mesh Local CA"
ORG="Mesh Local"
DAYS=3650

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)  DIR="$2"; shift 2 ;;
    --cn)   CN="$2";  shift 2 ;;
    --org)  ORG="$2"; shift 2 ;;
    --days) DAYS="$2"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

command -v openssl >/dev/null 2>&1 || { echo "✗ 需要 openssl" >&2; exit 1; }

mkdir -p "$DIR"
chmod 700 "$DIR"

if [ -f "$DIR/ca.crt" ] && [ -f "$DIR/ca.key" ]; then
  echo "✓ 根 CA 已存在，直接复用（不重建，避免已发证书全部失效）"
  echo "  路径: $DIR"
  openssl x509 -in "$DIR/ca.crt" -noout -subject -enddate | sed 's/^/  /'
  echo -n "  SHA256 指纹: "
  openssl x509 -in "$DIR/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2
  # 旧版没有 svc/ 目录，补一个，免得后面签子 CA 时才报错
  [ -d "$DIR/svc" ] || { mkdir -p "$DIR/svc"; chmod 755 "$DIR/svc"; }
  # 旧 CA 常常只写了 CA:TRUE，缺 keyUsage=keyCertSign，Python 3.13+ 会拒绝整条链
  if ! openssl x509 -in "$DIR/ca.crt" -noout -text | grep -q "Certificate Sign"; then
    echo "  ⚠ 这张 CA 缺 keyUsage=keyCertSign，Python 3.13+ 等严格校验客户端会连不上"
    echo "    修复: python3 scripts/repair-ca.py --dir $DIR --out /srv/ca"
    echo "    （同一把私钥补签，设备不用重装，服务不用重启）"
  fi
  exit 0
fi

if [ -f "$DIR/ca.crt" ] || [ -f "$DIR/ca.key" ]; then
  echo "✗ 目录里只有一半的 CA 文件（ca.crt / ca.key 不配对）" >&2
  echo "  请先确认这两个文件的状态，不要直接删除 —— 删除等于作废所有已发证书。" >&2
  exit 1
fi

echo "生成根 CA（RSA 4096 / SHA256 / ${DAYS} 天）..."
openssl req -x509 -newkey rsa:4096 -sha256 -days "$DAYS" -nodes \
  -keyout "$DIR/ca.key" -out "$DIR/ca.crt" \
  -subj "/C=CN/O=${ORG}/CN=${CN}" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

chmod 600 "$DIR/ca.key"
chmod 644 "$DIR/ca.crt"
mkdir -p "$DIR/certs"
chmod 700 "$DIR/certs"
# 服务子 CA 目录。easytier-private-node 的 bootstrap_cert.py 也读写这里，
# 布局不一致会导致两边各自签一套、互相看不见。
mkdir -p "$DIR/svc"
chmod 755 "$DIR/svc"

# 自检：iOS 要求 CA 必须是 CA:TRUE，缺了会导致整条链在苹果设备上不被接受
if ! openssl x509 -in "$DIR/ca.crt" -noout -text | grep -q "CA:TRUE"; then
  echo "✗ 生成失败：证书缺少 CA:TRUE 扩展" >&2
  exit 1
fi

echo
echo "✓ 根 CA 已生成"
echo "  证书: $DIR/ca.crt"
echo "  私钥: $DIR/ca.key  （600，只留在服务器，绝不外发）"
openssl x509 -in "$DIR/ca.crt" -noout -subject -enddate | sed 's/^/  /'
echo -n "  SHA256 指纹: "
openssl x509 -in "$DIR/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2
echo
echo "下一步: issue.sh --san \"IP:<内网IP>\" --name <服务名>"
