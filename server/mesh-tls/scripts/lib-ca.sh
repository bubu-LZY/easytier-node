#!/usr/bin/env bash
# 共享函数库：路径、服务 id 规范化、证书校验
#
# ⚠️ 目录布局必须与 easytier-private-node 的 bootstrap_cert.py 逐字节一致，
#    否则「mesh-tls 签出来的子 CA，组网面板看不见」，反之亦然：
#
#      <CA_DIR>/ca.crt  ca.key           根 CA
#      <CA_DIR>/certs/*.crt             根 CA 直接签的服务证书（旧式，仍支持）
#      <CA_DIR>/svc/<sid>/ca.crt ca.key  该服务的专属子 CA
#      <CA_DIR>/svc/<sid>/server.crt key 该服务的站点证书（子 CA 签）
#
#    对应 Python 侧：SVC_DIR = os.path.join(CA_DIR, 'svc')，文件名
#    ca.crt / ca.key / server.crt / server.key。改这里必须同步改那边。

# shellcheck shell=bash

# CA 目录：显式参数 > MESH_TLS_DIR > /opt/mesh-tls
# 不用 ACL_CA_DIR / ADMIT_CA_DIR 兜底 —— 那两个是服务端 systemd 的变量，
# 交互 shell 里通常不存在，拿它们兜底只会造成「有时找得到有时找不到」。
mesh_ca_dir() {
  if [ -n "${1:-}" ]; then printf '%s' "${1%/}"; return; fi
  printf '%s' "${MESH_TLS_DIR:-/opt/mesh-tls}"
}

# 服务 id 会拼进文件路径，只允许安全字符，防目录穿越。
# 与服务端 bootstrap_cert.safe_sid 同规则：保留 [A-Za-z0-9_-]，截断 40 位。
safe_sid() {
  local s
  s=$(printf '%s' "${1:-}" | tr -c 'A-Za-z0-9_-' '\n' | tr -d '\n')
  printf '%s' "${s:0:40}"
}

svc_root() { printf '%s' "$(mesh_ca_dir "${1:-}")/svc"; }

svc_dir() {  # $1=CA_DIR  $2=sid
  local d
  d=$(safe_sid "${2:-}")
  [ -n "$d" ] || return 1
  printf '%s' "$(mesh_ca_dir "${1:-}")/svc/$d"
}

# 根 CA 是否齐全（缺一个都算没有）
require_ca() {
  local dir; dir=$(mesh_ca_dir "${1:-}")
  [ -f "$dir/ca.crt" ] && [ -f "$dir/ca.key" ]
}

# 某服务的子 CA 是否已就绪
subca_ready() {
  local d; d=$(svc_dir "${1:-}" "${2:-}") || return 1
  [ -f "$d/ca.crt" ] && [ -f "$d/ca.key" ]
}

x509_fp() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2
}

x509_subject() {
  openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject=//'
}

x509_issuer() {
  openssl x509 -in "$1" -noout -issuer 2>/dev/null | sed 's/^issuer=//'
}

x509_enddate() {
  openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2
}

# 剩余天数；解析失败输出 -1
x509_days_left() {
  python3 - "$1" <<'PY' 2>/dev/null || echo -1
import sys, subprocess, datetime
out = subprocess.run(['openssl','x509','-in',sys.argv[1],'-noout','-enddate'],
                     capture_output=True, text=True).stdout.strip()
v = out.split('=', 1)[1]
exp = datetime.datetime.strptime(v.strip(), '%b %d %H:%M:%S %Y %Z')
now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
print((exp - now).days)
PY
}

is_ipv4() {
  case "${1:-}" in
    *[!0-9.]*|'') return 1 ;;
  esac
  local IFS='.'; local -a o; read -ra o <<< "$1"
  [ "${#o[@]}" -eq 4 ] || return 1
  local x
  for x in "${o[@]}"; do
    [ -n "$x" ] && [ "$x" -ge 0 ] 2>/dev/null && [ "$x" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}

# 判断一张证书是否带某扩展（如 "Certificate Sign" / "CA:TRUE"）
x509_has() {
  openssl x509 -in "$1" -noout -text 2>/dev/null | grep -q -- "$2"
}

# 子 CA 是否被禁止再签下级（pathlen:0）
# 缺 pathlen 的子 CA 能被拿去签出三级链，等于把「一个服务的信任」放大成「一批服务」
x509_pathlen0() {
  openssl x509 -in "$1" -noout -text 2>/dev/null | grep -q "CA:TRUE, pathlen:0"
}

# 用某张 CA 验证叶子证书。
# --partial-chain：把 CA 自身当作信任锚，模拟 Windows「装进 Root 存储即可信」的行为。
# 不加这个参数，非自签的子 CA 会被 openssl 一路要求往上找到根，验不出真实浏览器结果。
verify_leaf() {  # $1=ca_crt  $2=leaf_crt
  openssl verify -partial_chain -CAfile "$1" "$2" >/dev/null 2>&1
}

# 统计一个 PEM 文件里有几张证书（判断是否 fullchain）
count_pem_certs() {
  grep -c -- "-----BEGIN CERTIFICATE-----" "${1:-}" 2>/dev/null || echo 0
}
