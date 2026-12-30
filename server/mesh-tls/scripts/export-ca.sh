#!/usr/bin/env bash
# 导出 CA 给各设备安装：根 CA / 某服务的子 CA，PEM + DER + iOS 描述文件
#
# 用法:
#   export-ca.sh [--dir /opt/mesh-tls] [--out /srv/ca] [--profile-name <显示名>]
#                [--serve-ip <内网IP>] [--svc <sid>] [--all-svc] [--no-root]
#
#   --svc <sid>   只导出该服务的子 CA（选择性信任：设备只信任这一个服务）
#   --all-svc     导出 svc/ 下所有子 CA，并生成清单 manifest.json
#   --no-root     不导出根 CA（配合 --svc 做最小化分发）
#
# 输出文件名:
#   根 CA      ca.crt / ca.der / ca.mobileconfig        （固定名，兼容旧流程）
#   子 CA      svc-<sid>.crt / svc-<sid>.der / svc-<sid>.mobileconfig
#   清单       manifest.json（--all-svc 时）
#
# 注意: 分发点必须走 HTTP。设备此时还不信任任何自签证书，用 HTTPS 会死循环。
#       分发目录里只能有 .crt / .der / .mobileconfig / .json，绝不能有 .key。

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-ca.sh
. "$HERE/lib-ca.sh"

DIR=""
OUT="/srv/ca"
PROFILE_NAME="Mesh Local"
SERVE_IP=""
SVC=""
ALL_SVC=0
NO_ROOT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)   DIR="$2"; shift 2 ;;
    --out)   OUT="$2"; shift 2 ;;
    --profile-name) PROFILE_NAME="$2"; shift 2 ;;
    --serve-ip) SERVE_IP="$2"; shift 2 ;;
    --svc)   SVC="$2"; shift 2 ;;
    --all-svc) ALL_SVC=1; shift ;;
    --no-root) NO_ROOT=1; shift ;;
    -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

DIR=$(mesh_ca_dir "$DIR")
[ -f "$DIR/ca.crt" ] || { echo "✗ 找不到 $DIR/ca.crt，先跑 init-ca.sh" >&2; exit 1; }

mkdir -p "$OUT"
chmod 755 "$OUT"

# iOS 描述文件：必须内嵌 DER 证书、PayloadType=com.apple.security.root、UUID 唯一。
# 子 CA 也用 com.apple.security.root —— 描述文件只支持 root/intermediate 两种，
# 而「装进受信任根」这个效果正是我们要的（Windows 也是装 Root 存储）。
make_mobileconfig() {  # $1=crt  $2=out  $3=显示名
  local crt="$1" out="$2" name="$3"
  if ! command -v python3 >/dev/null 2>&1; then
    echo "  ⚠ 没有 python3，跳过 $(basename "$out")（iOS 需手动转换）" >&2
    return 0
  fi
  python3 - "$crt" "$out" "$name" <<'PY'
import sys, plistlib, subprocess, uuid

crt, out, profile_name = sys.argv[1], sys.argv[2], sys.argv[3]
der = subprocess.run(['openssl', 'x509', '-in', crt, '-outform', 'DER'],
                     capture_output=True, check=True).stdout
subj = subprocess.run(['openssl', 'x509', '-in', crt, '-noout', '-subject'],
                      capture_output=True, text=True).stdout.strip()
cn = subj.split('CN=')[-1].split(',')[0].strip() if 'CN=' in subj else profile_name

payload = {
    'PayloadContent': [{
        'PayloadCertificateFileName': 'ca.crt',
        'PayloadContent': der,
        'PayloadDescription': '安装内网 CA 证书，用于信任内网服务的 HTTPS 证书',
        'PayloadDisplayName': cn,
        'PayloadIdentifier': 'local.%s.%s' % (
            profile_name.lower().replace(' ', '-').replace('(', '').replace(')', ''), uuid.uuid4()),
        'PayloadOrganization': profile_name,
        'PayloadType': 'com.apple.security.root',
        'PayloadUUID': str(uuid.uuid4()).upper(),
        'PayloadVersion': 1,
    }],
    'PayloadDisplayName': cn,
    'PayloadIdentifier': 'local.ca.%s' % uuid.uuid4(),
    'PayloadOrganization': profile_name,
    'PayloadType': 'Configuration',
    'PayloadUUID': str(uuid.uuid4()).upper(),
    'PayloadVersion': 1,
}
with open(out, 'wb') as f:
    plistlib.dump(payload, f)
PY
  chmod 644 "$out"
}

export_one() {  # $1=crt  $2=输出前缀（不含扩展）  $3=显示名
  local crt="$1" prefix="$2" name="$3"
  cp -f "$crt" "$OUT/$prefix.crt"
  chmod 644 "$OUT/$prefix.crt"
  openssl x509 -in "$crt" -outform DER -out "$OUT/$prefix.der" 2>/dev/null
  chmod 644 "$OUT/$prefix.der"
  make_mobileconfig "$crt" "$OUT/$prefix.mobileconfig" "$name"
}

ROOT_FP=""
if [ "$NO_ROOT" != "1" ]; then
  export_one "$DIR/ca.crt" "ca" "$PROFILE_NAME"
  ROOT_FP=$(x509_fp "$DIR/ca.crt")
fi

# ---- 单个子 CA ----
if [ -n "$SVC" ]; then
  sid=$(safe_sid "$SVC")
  [ -n "$sid" ] || { echo "✗ --svc 不合法" >&2; exit 1; }
  sdir=$(svc_dir "$DIR" "$sid")
  [ -f "$sdir/ca.crt" ] || {
    echo "✗ 服务 $sid 还没有子 CA（$sdir/ca.crt 不存在）" >&2
    echo "  先签：issue.sh --subca --name $sid --san \"IP:<组网IP>\"" >&2
    exit 1
  }
  export_one "$sdir/ca.crt" "svc-$sid" "EasyTier $sid"
  echo "✓ 已导出服务 $sid 的子 CA：svc-$sid.crt / .der / .mobileconfig"
fi

# ---- 全部子 CA + 清单 ----
if [ "$ALL_SVC" = "1" ]; then
  shopt -s nullglob
  n=0
  for sdir in "$DIR"/svc/*/; do
    sdir="${sdir%/}"
    sid=$(basename "$sdir")
    [ -f "$sdir/ca.crt" ] || continue
    export_one "$sdir/ca.crt" "svc-$sid" "EasyTier $sid"
    n=$((n + 1))
  done
  shopt -u nullglob
  echo "✓ 已导出 $n 个服务子 CA"

  # 清单：给服务端/客户端读，说明「哪个文件对应哪个服务」。
  # 只写公开信息（sid、文件名、指纹），不含任何路径以外的秘密。
  python3 - "$DIR" "$OUT" "$SERVE_IP" <<'PY'
import json, os, subprocess, sys, time

ca_dir, out, serve_ip = sys.argv[1], sys.argv[2], sys.argv[3]
base = 'http://%s:8080' % (serve_ip or '<内网IP>')

def fp(path):
    r = subprocess.run(['openssl', 'x509', '-in', path, '-noout', '-fingerprint', '-sha256'],
                       capture_output=True, text=True)
    return (r.stdout or '').split('=')[-1].strip()

def subj(path):
    r = subprocess.run(['openssl', 'x509', '-in', path, '-noout', '-subject'],
                       capture_output=True, text=True)
    return (r.stdout or '').replace('subject=', '').strip()

def enddate(path):
    r = subprocess.run(['openssl', 'x509', '-in', path, '-noout', '-enddate'],
                       capture_output=True, text=True)
    return (r.stdout or '').split('=', 1)[-1].strip()

items = []
svc_root = os.path.join(ca_dir, 'svc')
if os.path.isdir(svc_root):
    for sid in sorted(os.listdir(svc_root)):
        crt = os.path.join(svc_root, sid, 'ca.crt')
        if not os.path.isfile(crt):
            continue
        items.append({
            'sid': sid,
            'subject': subj(crt),
            'fingerprint_sha256': fp(crt),
            'expires': enddate(crt),
            'crt': '%s/svc-%s.crt' % (base, sid),
            'der': '%s/svc-%s.der' % (base, sid),
            'mobileconfig': '%s/svc-%s.mobileconfig' % (base, sid),
        })

root_crt = os.path.join(ca_dir, 'ca.crt')
manifest = {
    'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
    'ca_dir': ca_dir,
    'root': {
        'subject': subj(root_crt),
        'fingerprint_sha256': fp(root_crt),
        'expires': enddate(root_crt),
        'crt': '%s/ca.crt' % base,
        'der': '%s/ca.der' % base,
        'mobileconfig': '%s/ca.mobileconfig' % base,
    },
    'services': items,
    'note': ('根 CA = 信任全部服务；svc-<sid>.crt = 只信任该服务。'
             '要按服务选择性下发，装子 CA；要一把梭，装根 CA。'),
}
with open(os.path.join(out, 'manifest.json'), 'w', encoding='utf-8') as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
print('  ✓ manifest.json 已生成（%d 个服务）' % len(items))
PY
fi

FP="${ROOT_FP:-$(x509_fp "$DIR/ca.crt")}"
BASE="http://${SERVE_IP:-<内网IP>}:8080"

echo
echo "════ 已导出到 $OUT ════"
ls -1 "$OUT" | sed 's/^/    /'
echo
echo "  根 CA SHA256 指纹（各设备装完据此核对）:"
echo "    $FP"
echo
echo "════ 起一个只读分发点（必须 HTTP）════"
echo "  cd $OUT && python3 -m http.server 8080 --bind ${SERVE_IP:-<内网IP>}"
echo
echo "════ 安全自检（必须全是 404）════"
echo "  for f in ca.key server.key svc/panel/ca.key; do"
echo "    curl -s -o /dev/null -w \"\$f -> %{http_code}\\n\" $BASE/\$f"
echo "  done"
echo
echo "════ 各设备安装 ════"
echo "  Windows（管理员，导入机器级 Root）:"
echo "    certutil -addstore Root ca.crt          # 全量：信任所有服务"
echo "    certutil -addstore Root svc-panel.crt   # 只信任 panel 这一个服务"
echo "    → 然后完全退出浏览器再打开"
echo
echo "  macOS:"
echo "    双击 .crt → 钥匙串 → 「始终信任」"
echo
echo "  iPhone / iPad（必须用 Safari）:"
echo "    Safari 打开 .mobileconfig → 安装"
echo "    → 设置 → 通用 → 关于本机 → 证书信任设置 → 打开该 CA"
echo
echo "  Android（仅浏览器生效）:"
echo "    设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书 → 选 .crt"
echo "    ⚠ App 不会信任它（Android 7+ 限制），需要 App 场景请改用真证书"
echo
echo "════ 装了哪个、信任哪个（关键区别）════"
echo "  装 ca.crt            → 组网内所有 HTTPS 站点都变安全（范围最大）"
echo "  只装 svc-panel.crt   → 只有面板安全，其他服务照样报警（按服务隔离）"
echo "  子 CA 之间互不通用，装 A 不会让 B 变安全。"
