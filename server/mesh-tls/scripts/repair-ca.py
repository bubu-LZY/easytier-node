#!/usr/bin/env python3
"""用同一把 CA 私钥重签根证书，补齐 keyUsage，不换私钥 / 公钥 / 主体名 / SKID。

什么时候需要：
  早期手工生成的 CA 常常只有 basicConstraints=CA:TRUE，缺
  keyUsage=critical,keyCertSign,cRLSign。Python 3.13+ 的默认
  VERIFY_X509_STRICT 会拒绝整条链，报
  "CA cert does not include key usage extension"，
  表现是 curl / 浏览器都正常，但 Python / 某些客户端连不上。

为什么安全：
  私钥、公钥、Subject、SKID 全部不变，旧 CA 仍能验证所有已签发的
  服务器证书 => 已经装过根证书的设备不会被作废，服务证书不用重签，
  Caddy / nginx / ttyd 也不用重启（TLS 握手只发叶子证书）。
  唯一变化是 CA 证书自身的指纹；严格校验的客户端请重新下载分发目录里的新 ca.crt。

用法:
  python3 repair-ca.py --dir /opt/mesh-tls --out /srv/ca
  python3 repair-ca.py --dir /opt/vaultwarden/certs --out /srv/ca --no-export

兼容两种目录布局：
  A) skill 默认：  <dir>/ca.crt, ca.key；服务证书在 <dir>/certs/*.crt
  B) 扁平目录：    <dir>/ca.crt, ca.key, server.crt 都在一起
"""
import argparse
import glob
import os
import plistlib
import re
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

DEFAULT_NAME = "ca.mobileconfig"


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()


def x509_text(path):
    return run(["openssl", "x509", "-in", path, "-noout", "-text"])


def skid(path):
    m = re.search(r"Subject Key Identifier:\s*\n\s*([0-9A-Fa-f:]+)", x509_text(path))
    return m.group(1).strip().upper() if m else ""


def fingerprint(path):
    return run(["openssl", "x509", "-in", path, "-noout", "-fingerprint", "-sha256"]).split("=", 1)[1]


def subject_to_openssl(path):
    """按原证书顺序还原完整 DN，绝不补默认值。

    旧实现会给 /C、/O 补 "CN" / "Mesh Local"，第三方 CA 补签后
    subject 被改写，已签发服务证书的 issuer 对不上，verify 直接失败。
    """
    raw = run(["openssl", "x509", "-in", path, "-noout", "-subject",
               "-nameopt", "sep_multiline"])
    keymap = {
        "C": "C", "countryName": "C",
        "ST": "ST", "stateOrProvinceName": "ST",
        "L": "L", "localityName": "L",
        "O": "O", "organizationName": "O",
        "OU": "OU", "organizationalUnitName": "OU",
        "CN": "CN", "commonName": "CN",
        "emailAddress": "emailAddress",
    }
    parts = []
    for line in raw.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        k, v = [x.strip() for x in line.split("=", 1)]
        short = keymap.get(k)
        if not short:
            raise RuntimeError("无法识别的 DN 字段 %r，拒绝改写主体名" % k)
        parts.append((short, v))
    if not parts:
        raise RuntimeError("没能读出主体名：%s" % path)
    subj = "".join("/%s=%s" % (k, v) for k, v in parts)
    d = dict(parts)
    return subj, d.get("CN", "Mesh Local CA"), d.get("O", "Mesh Local")


def remaining_days(path):
    """沿用原 CA 的到期时间，别把 10 年证书重置成 3650 天。"""
    v = run(["openssl", "x509", "-in", path, "-noout", "-enddate"]).split("=", 1)[1].strip()
    exp = parsedate_to_datetime(v)
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return max(1, (exp - datetime.now(timezone.utc)).days)


def leaf_certs(dir_):
    certs_dir = os.path.join(dir_, "certs")
    folder = certs_dir if os.path.isdir(certs_dir) else dir_
    return [p for p in sorted(glob.glob(os.path.join(folder, "*.crt")))
            if os.path.basename(p).lower() not in ("ca.crt", "ca.repaired.crt")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="/opt/mesh-tls", help="存放 ca.crt / ca.key 的目录")
    ap.add_argument("--out", default="/srv/ca", help="公开分发目录")
    ap.add_argument("--name", default=DEFAULT_NAME, help="iOS 描述文件名")
    ap.add_argument("--days", type=int, default=None, help="默认沿用原 CA 到期时间")
    ap.add_argument("--no-export", action="store_true", help="不写分发目录")
    ap.add_argument("--force", action="store_true", help="CA 本来就合规时也强制重签")
    args = ap.parse_args()

    d = args.dir
    ca_key = os.path.join(d, "ca.key")
    ca_crt = os.path.join(d, "ca.crt")
    for p in (ca_key, ca_crt):
        if not os.path.isfile(p):
            sys.exit(f"✗ 找不到 {p}")

    txt = x509_text(ca_crt)
    if "Certificate Sign" in txt and not args.force:
        print("✓ 这张 CA 已经有 keyUsage=keyCertSign，无需修复")
        print("  指纹: " + fingerprint(ca_crt))
        return

    old_skid = skid(ca_crt)
    old_fp = fingerprint(ca_crt)
    subj, cn, org = subject_to_openssl(ca_crt)
    serial = run(["openssl", "x509", "-in", ca_crt, "-noout", "-serial"]).split("=", 1)[1].strip()
    leaves = leaf_certs(d)
    print("旧 CA 指纹 : " + old_fp)
    print("Subject    : " + subj)
    print("SKID       : " + old_skid)
    print("待验证服务证书: " + (", ".join(os.path.basename(p) for p in leaves) or "(无)"))
    if not leaves:
        print("⚠ 目录里没找到已签发的服务证书，无法自动证明信任链仍成立；")
        print("  请自行用 openssl verify -CAfile <新CA> <旧服务证书> 校验后再分发。")
    days = args.days if args.days else remaining_days(ca_crt)
    print("沿用到期   : %d 天" % days)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = os.path.join(d, "backup-ca-" + stamp)
    os.makedirs(backup, mode=0o700)
    for name in ("ca.crt", "ca.der", args.name):
        src = os.path.join(d, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(backup, name))
    print("备份       : " + backup)

    new_crt = os.path.join(d, "ca.repaired.crt")
    try:
        run(["openssl", "req", "-new", "-x509", "-sha256", "-days", str(days),
             "-key", ca_key, "-out", new_crt, "-subj", subj,
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-addext", "subjectKeyIdentifier=hash",
             "-set_serial", "0x" + serial])
        new_skid = skid(new_crt)
        if old_skid and new_skid != old_skid:
            raise RuntimeError(f"SKID 变了 ({old_skid} -> {new_skid})，会破坏已有信任链")
        if "Certificate Sign" not in x509_text(new_crt):
            raise RuntimeError("新 CA 仍缺 keyCertSign")

        # 旧 CA 与新 CA 都必须能验证每一张已签发的服务证书
        for leaf in leaves:
            run(["openssl", "verify", "-CAfile", os.path.join(backup, "ca.crt"), leaf])
            run(["openssl", "verify", "-CAfile", new_crt, leaf])
        if leaves:
            print("校验       : 旧 CA / 新 CA 都能验证已签发证书 -> 设备不用重装")

        os.replace(new_crt, ca_crt)
        os.chmod(ca_crt, 0o644)
        run(["openssl", "x509", "-in", ca_crt, "-outform", "DER",
             "-out", os.path.join(d, "ca.der")])

        der = open(os.path.join(d, "ca.der"), "rb").read()
        payload = {
            "PayloadContent": [{
                "PayloadCertificateFileName": "ca.crt",
                "PayloadContent": der,
                "PayloadDescription": "安装内网根证书，用于信任内网服务的 HTTPS 证书",
                "PayloadDisplayName": cn,
                "PayloadIdentifier": "local.%s.%s" % (cn.lower().replace(" ", "-"), uuid.uuid4()),
                "PayloadOrganization": org,
                "PayloadType": "com.apple.security.root",
                "PayloadUUID": str(uuid.uuid4()).upper(),
                "PayloadVersion": 1,
            }],
            "PayloadDisplayName": cn,
            "PayloadIdentifier": "local.ca.%s" % uuid.uuid4(),
            "PayloadOrganization": org,
            "PayloadType": "Configuration",
            "PayloadUUID": str(uuid.uuid4()).upper(),
            "PayloadVersion": 1,
        }
        with open(os.path.join(d, args.name), "wb") as f:
            plistlib.dump(payload, f)

        if not args.no_export:
            os.makedirs(args.out, exist_ok=True)
            for name in ("ca.crt", "ca.der", args.name):
                shutil.copy2(os.path.join(d, name), os.path.join(args.out, name))
                os.chmod(os.path.join(args.out, name), 0o644)
            print("分发目录   : " + args.out)
    except Exception:
        if os.path.isfile(new_crt):
            os.remove(new_crt)
        raise

    print("新 CA 指纹 : " + fingerprint(ca_crt))
    print("✓ 完成。服务端只发叶子证书，Caddy / nginx / ttyd 无需重启。")
    print("  但严格校验的客户端（Python 3.13+、Node 等）请重新下载新的 ca.crt 安装一次。")
    print("  ⚠ 服务器本机若导入过旧 CA，必须同步系统信任库（T15）：")
    print("    cp /srv/ca/ca.crt /usr/local/share/ca-certificates/<名字>.crt")
    print("    update-ca-certificates --fresh")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"✗ 失败（原 CA 未改动，备份在 backup-ca-*）：{type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
