#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""证书分发与一键安装脚本生成（服务端共用模块）

被两个服务同时导入：
  · /opt/et-acl/app.py     —— 面板 8899，管理员在这里勾选服务、下载脚本
  · /opt/et-admit/admit.py —— 审批 8443，客户端获批后按批准范围拉取脚本

## 为什么需要「每个服务一套子 CA」

TLS 的信任判定锚点是**签发者 CA**，不是 IP、也不是端口。
所有服务都用同一张根 CA 签证书时，只要装了根 CA，浏览器就信任全部服务 ——
无法表达「批准了 8899，但没批准 8223」。

所以这里给每个被勾选的服务签发一张**专属子 CA**（由根 CA 签名，pathlen:0），
再用该子 CA 签该服务的站点证书。客户端只安装「被勾选服务」的子 CA：
  · 装了子 CA-A  → A 的证书验签通过 → 显示安全
  · 没装子 CA-B  → B 的证书链断在未知 CA → 仍然报警
即使 A、B 在同一台机器同一个 IP 上，因为出示的证书不同、签发者不同，
选择性信任依然成立。这是本模块存在的唯一理由。

另提供「全量模式」：直接装根 CA，信任组网内所有 HTTPS 服务，省事但范围大。

## 通用性约束（换电脑 / 换服务器都能用）

  · 脚本里的服务器地址由**调用时的请求**推导，不写死任何 IP
  · 服务清单、端口、名称全部来自运行时数据
  · 脚本自身不含密钥；只引用公开的 CA 证书
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time

# 公开证书目录（私钥另存，绝不对外）
# 跟随面板/准入服务的 CA 目录变量，避免两边各读一个名字导致「明明有 CA 却报没有」
def _detect_ca_dir():
    return (os.environ.get('BOOTSTRAP_CA_DIR')
            or os.environ.get('ACL_CA_DIR')
            or os.environ.get('ADMIT_CA_DIR')
            or '/srv/ca')


CA_DIR = _detect_ca_dir()


def refresh_paths():
    """重算所有路径。

    模块可能在环境变量就绪前被 import（例如 systemd 的 Environment= 生效顺序、
    或者被当脚本测试时先 import 后设变量），只算一次会永久读错目录。
    两个服务的 main() 都会先调一次，确保用的是运行时真实值。
    """
    global CA_DIR, ROOT_CRT, ROOT_KEY, SVC_DIR
    CA_DIR = _detect_ca_dir()
    ROOT_CRT = os.path.join(CA_DIR, 'ca.crt')
    ROOT_KEY = os.path.join(CA_DIR, 'ca.key')
    SVC_DIR = os.path.join(CA_DIR, 'svc')
    return CA_DIR


ROOT_CRT = os.path.join(CA_DIR, 'ca.crt')
ROOT_KEY = os.path.join(CA_DIR, 'ca.key')
SVC_DIR = os.path.join(CA_DIR, 'svc')
# 服务子 CA 有效期（天）：比根短，便于轮换
SVC_CA_DAYS = 3650
LEAF_DAYS = 825


def _run(args, timeout=30):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        class R:
            returncode = 1
            stdout = ''
            stderr = str(e)
        return R()


def have_root_ca():
    return os.path.isfile(ROOT_CRT) and os.path.isfile(ROOT_KEY)


def safe_sid(sid):
    """服务 id 会拼进文件路径，只允许安全字符，防目录穿越。"""
    s = re.sub(r'[^A-Za-z0-9_-]', '', str(sid or ''))
    return s[:40]


def svc_paths(sid):
    sid = safe_sid(sid)
    d = os.path.join(SVC_DIR, sid)
    return {
        'dir': d,
        'ca_crt': os.path.join(d, 'ca.crt'),
        'ca_key': os.path.join(d, 'ca.key'),
        'leaf_crt': os.path.join(d, 'server.crt'),
        'leaf_key': os.path.join(d, 'server.key'),
    }


def _ext_file(path, lines):
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')


def _ca_ready(sid):
    p = svc_paths(sid)
    return os.path.isfile(p['ca_crt']) and os.path.isfile(p['ca_key'])


def _ascii_cn(label, sid):
    """子 CA 的 CN 只用 ASCII。

    实测坑：把中文服务名直接塞进 openssl -subj 会被按 latin-1 解释，
    证书里留下的是乱码（如 `EasyTier Svc æ§å¶é¢æ¿`）。
    CN 只是给人看的标识，用「sid + 转义后的 ASCII」足够；
    中文名由脚本和面板另行显示，不进证书。
    """
    base = re.sub(r'[^A-Za-z0-9 ._-]', '', str(label or '')).strip()
    base = re.sub(r'\s+', ' ', base)[:40]
    if base:
        return 'EasyTier Svc %s (%s)' % (sid, base)
    return 'EasyTier Svc %s' % sid


def ensure_service_ca(sid, label=''):
    """为某个服务创建专属子 CA（幂等）。返回 (ok, message)。"""
    sid = safe_sid(sid)
    if not sid:
        return False, '服务 id 不合法'
    if not have_root_ca():
        return False, '根 CA 不存在（%s），请先部署 mesh-tls 或生成根 CA' % ROOT_CRT
    p = svc_paths(sid)
    if _ca_ready(sid):
        return True, '已存在'
    os.makedirs(p['dir'], mode=0o755, exist_ok=True)
    cn = _ascii_cn(label, sid)
    csr = os.path.join(p['dir'], 'ca.csr')
    ext = os.path.join(p['dir'], 'ca.ext')
    r = _run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
              '-keyout', p['ca_key'], '-out', csr,
              '-subj', '/O=EasyTier Local/CN=%s' % cn])
    if r.returncode != 0:
        return False, '生成子 CA 私钥失败：%s' % (r.stderr or '')[:160]
    # 子 CA 必须带 CA:TRUE 且 pathlen:0，禁止它再签下级 CA
    _ext_file(ext, ['basicConstraints=critical,CA:TRUE,pathlen:0',
                    'keyUsage=critical,keyCertSign,cRLSign',
                    'subjectKeyIdentifier=hash'])
    r = _run(['openssl', 'x509', '-req', '-in', csr,
              '-CA', ROOT_CRT, '-CAkey', ROOT_KEY, '-CAcreateserial',
              '-out', p['ca_crt'], '-days', str(SVC_CA_DAYS),
              '-sha256', '-extfile', ext])
    for f in (csr, ext):
        try:
            os.remove(f)
        except Exception:
            pass
    if r.returncode != 0:
        return False, '根 CA 签发子 CA 失败：%s' % (r.stderr or '')[:160]
    os.chmod(p['ca_key'], 0o600)
    os.chmod(p['ca_crt'], 0o644)
    return True, '已签发'


def service_chain_pem(sid):
    """站点证书 + 子 CA 的完整链（供 HTTPS 服务端下发）。

    ★ 实测约束：子 CA 不是自签证书，客户端只把它放进 Root 存储时，
      若服务端只发站点证书、不带中间链，Windows 无法把链补全到已安装的子 CA，
      结果仍然「不受信任」。所以服务端必须以 fullchain 形式下发。
      已用 openssl -partial_chain 模拟 Windows 信任锚行为验证：
        只装子CA-A → A 站点 OK / B 站点失败（隔离生效）
        只装子CA-B → B 站点 OK / A 站点失败（隔离生效）
        装根CA     → A、B 均 OK（全量模式）
    """
    p = svc_paths(sid)
    try:
        leaf = open(p['leaf_crt'], 'rb').read()
        ca = open(p['ca_crt'], 'rb').read()
    except Exception:
        return b''
    return leaf.rstrip() + b'\n' + ca.rstrip() + b'\n'


def ensure_service_cert(sid, label='', hosts=None):
    """用该服务的子 CA 签发站点证书（幂等）。hosts 为空时用服务器组网地址。"""
    sid = safe_sid(sid)
    ok, msg = ensure_service_ca(sid, label)
    if not ok:
        return False, msg
    p = svc_paths(sid)
    hosts = [h for h in (hosts or []) if h]
    if not hosts:
        return False, '没有可用的主机地址'
    csr = os.path.join(p['dir'], 'srv.csr')
    ext = os.path.join(p['dir'], 'srv.ext')
    cn = hosts[0]
    r = _run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
              '-keyout', p['leaf_key'], '-out', csr,
              '-subj', '/O=EasyTier Local/CN=%s' % cn])
    if r.returncode != 0:
        return False, '生成站点私钥失败：%s' % (r.stderr or '')[:160]
    sans = []
    for h in hosts:
        try:
            ipaddress.IPv4Address(h)
            sans.append('IP:%s' % h)
        except Exception:
            sans.append('DNS:%s' % h)
    _ext_file(ext, ['subjectAltName=' + ','.join(sans),
                    'keyUsage=critical,digitalSignature,keyEncipherment',
                    'extendedKeyUsage=serverAuth',
                    'basicConstraints=CA:FALSE',
                    'subjectKeyIdentifier=hash'])
    r = _run(['openssl', 'x509', '-req', '-in', csr,
              '-CA', p['ca_crt'], '-CAkey', p['ca_key'], '-CAcreateserial',
              '-out', p['leaf_crt'], '-days', str(LEAF_DAYS),
              '-sha256', '-extfile', ext])
    for f in (csr, ext):
        try:
            os.remove(f)
        except Exception:
            pass
    if r.returncode != 0:
        return False, '子 CA 签发站点证书失败：%s' % (r.stderr or '')[:160]
    os.chmod(p['leaf_key'], 0o600)
    os.chmod(p['leaf_crt'], 0o644)
    return True, '已签发'


def pem_to_der(pem_bytes):
    """Windows 证书存储对 DER 最稳；用 openssl 转，失败就原样返回。"""
    try:
        r = subprocess.run(['openssl', 'x509', '-outform', 'DER'],
                           input=pem_bytes, capture_output=True, timeout=15)
        if r.returncode == 0 and r.stdout:
            return r.stdout
    except Exception:
        pass
    return pem_bytes


def ca_bytes(sid):
    """取某服务的子 CA 证书（PEM）。sid 为空表示根 CA。"""
    if not sid:
        try:
            return open(ROOT_CRT, 'rb').read()
        except Exception:
            return b''
    p = svc_paths(sid)
    try:
        return open(p['ca_crt'], 'rb').read()
    except Exception:
        return b''


def ca_fingerprint(pem_bytes):
    if not pem_bytes:
        return ''
    try:
        r = subprocess.run(['openssl', 'x509', '-noout', '-fingerprint', '-sha256'],
                           input=pem_bytes, capture_output=True, timeout=15)
        s = (r.stdout or b'').decode('utf-8', 'replace')
        m = re.search(r'=([0-9A-Fa-f:]+)', s)
        return m.group(1) if m else ''
    except Exception:
        return ''


# ---------------- 脚本生成 ----------------
_PS_HEADER = r'''#Requires -Version 5.1
<#
    EasyTier 组网证书一键安装
    ------------------------------------------------------------
    由服务端按「管理员勾选的服务」动态生成，不含任何密钥。
    作用：把指定的根 / 子 CA 证书导入「受信任的根证书颁发机构」，
          使组网内的 HTTPS 站点不再显示不安全。
    模式：{mode_text}
    生成时间：{created}
#>
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$TAG       = 'EasyTier-CA-Installer'
$SERVER    = {server}
$PORT      = {port}
$SCHEME    = '{scheme}'
$CERT_ITEMS = @(
{items}
)

# 没有可装的证书时直接失败，绝不偷偷退回「装根 CA」
if ($CERT_ITEMS.Count -eq 0) {{
    Write-Host '    XX  没有可安装的证书：服务端还没有为你获批的服务签发子 CA' -ForegroundColor Red
    Write-Host '        请联系管理员在面板确认服务已签发证书后重试。' -ForegroundColor Yellow
    if (-not $env:ET_CERT_NOPAUSE) {{ Read-Host '按回车退出' | Out-Null }}
    exit 1
}}

function Write-Step($n, $t) {{ Write-Host "[$n] $t" -ForegroundColor Cyan }}
function Write-Ok($t)      {{ Write-Host "    OK  $t" -ForegroundColor Green }}
function Write-Warn2($t)   {{ Write-Host "    !!  $t" -ForegroundColor Yellow }}
function Write-Err($t)     {{ Write-Host "    XX  $t" -ForegroundColor Red }}
function Get-Sha256Hex([byte[]]$b) {{
    $sha = [Security.Cryptography.SHA256]::Create()
    try {{ return ([BitConverter]::ToString($sha.ComputeHash($b)) -replace '-','').ToUpper() }}
    finally {{ $sha.Dispose() }}
}}

# ---- 提权：导入 LocalMachine\Root 必须管理员 ----
$isAdmin = $false
try {{
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}} catch {{ }}

if (-not $isAdmin) {{
    Write-Host ''
    Write-Host '需要管理员权限才能导入受信任的根证书。正在请求提权...' -ForegroundColor Yellow
    $self = $MyInvocation.MyCommand.Path
    if ($self -and (Test-Path $self)) {{
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $self + '"')
        ) | Out-Null
    }} else {{
        Write-Err '无法自动提权：请右键本脚本 -> 以管理员身份运行'
        Read-Host '按回车退出' | Out-Null
    }}
    exit
}}

Write-Host ''
Write-Host '=== EasyTier 组网证书安装 ===' -ForegroundColor White
Write-Host "    服务器: $SCHEME`://$SERVER`:$PORT"
Write-Host ''

# 首次安装时本机还不信任这张 CA，下载阶段必须临时放行
$trustAll = [Net.Security.RemoteCertificateValidationCallback] {{
    param($s, $c, $ch, $e) return $true
}}
[Net.ServicePointManager]::ServerCertificateValidationCallback = $trustAll

$rootStore = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
$rootStore.Open('ReadWrite')
$installed = 0
$failed = 0
$step = 0

try {{
    foreach ($item in $CERT_ITEMS) {{
        $step++
        Write-Step "$step/$($CERT_ITEMS.Count)" $item.label
        $url = "$SCHEME`://$SERVER`:$PORT$($item.path)"
        $tmp = Join-Path $env:TEMP ('etca_' + $item.sid + '.crt')
        try {{
            $wc = New-Object Net.WebClient
            $bytes = $wc.DownloadData($url)
        }} catch {{
            Write-Err "下载失败: $($_.Exception.Message)"
            Write-Warn2 "请确认本机已连上组网，且能访问 $SERVER`:$PORT"
            $failed++
            continue
        }}
        if ($bytes.Length -lt 200) {{
            Write-Err '下载到的内容不是有效证书'
            $failed++
            continue
        }}
        # 指纹固定：脚本由服务端按当前子 CA 现算 SHA-256 写死在这里，
        # 下载阶段即使被中间人替换也装不进去（首次安装还不信任 CA，不能靠 TLS 链校验）
        if ($item.fp) {{
            $got = Get-Sha256Hex $bytes
            $want = ($item.fp -replace '[:\s-]','').ToUpper()
            if ($got -ne $want) {{
                Write-Err '证书指纹不匹配，已拒绝安装（下载内容可能被篡改）'
                $failed++
                continue
            }}
        }}
        [IO.File]::WriteAllBytes($tmp, $bytes)
        try {{
            $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2(,$bytes)
            $fp = $cert.Thumbprint
            $exists = $rootStore.Certificates | Where-Object {{ $_.Thumbprint -eq $fp }}
            if ($exists) {{
                Write-Ok "已存在，跳过  ($($cert.Subject))"
            }} else {{
                $rootStore.Add($cert)
                Write-Ok "已导入  ($($cert.Subject))"
                $installed++
            }}
        }} catch {{
            Write-Err "导入失败: $($_.Exception.Message)"
            $failed++
        }} finally {{
            try {{ Remove-Item $tmp -Force -ErrorAction SilentlyContinue }} catch {{ }}
        }}
    }}
}}
finally {{
    $rootStore.Close()
    [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
}}

Write-Host ''
if ($failed -eq 0) {{
    Write-Host "完成：新增 $installed 张，其余已存在。" -ForegroundColor Green
    Write-Host '请完全退出并重启浏览器（Chrome/Edge 需全部窗口关闭），再访问组网站点。' -ForegroundColor White
}} else {{
    Write-Host "部分失败：成功 $installed 张，失败 $failed 张。" -ForegroundColor Yellow
    Write-Host '请检查组网连接后重新运行本脚本。' -ForegroundColor Yellow
}}
Write-Host ''
if (-not $env:ET_CERT_NOPAUSE) {{ Read-Host '按回车退出' | Out-Null }}
'''


def _ps_literal(s):
    return "'" + str(s).replace("'", "''") + "'"


def build_install_ps1(items, server, port=8899, scheme='https', mode='select',
                      allow_root_fallback=True):
    """生成 PowerShell 安装脚本。

    items: [{'sid','label','path','fp'}]，path 是 CA 下载路径，fp 是证书 SHA-256 指纹
    server/port/scheme：调用方按当前请求推导，绝不写死
    allow_root_fallback=False 用于访客按单分发：没有子 CA 时宁可报错，也不能退回根 CA
    """
    import re as _re
    server = str(server or '').strip()
    if not _re.match(r'^[A-Za-z0-9.:\[\]-]+$', server):
        raise ValueError('server 含非法字符')
    if str(scheme) not in ('http', 'https'):
        raise ValueError('scheme 非法')
    lines = []
    for it in items:
        lines.append('    @{ sid=%s; label=%s; path=%s; fp=%s }' % (
            _ps_literal(it.get('sid') or ''),
            _ps_literal(it.get('label') or '证书'),
            _ps_literal(it.get('path') or ''),
            _ps_literal(it.get('fp') or ''),
        ))
    if not lines and allow_root_fallback:
        fp = ''
        try:
            fp = ca_fingerprint(ca_bytes(''))
        except Exception:
            pass
        lines.append("    @{ sid=''; label='EasyTier 根 CA'; path='/ca.crt'; fp=%s }"
                     % _ps_literal(fp))
    if mode == 'full':
        mode_text = '全量（根 CA，信任组网内所有 HTTPS 站点）'
    else:
        mode_text = '按服务勾选（仅信任已批准的站点）'
    return _PS_HEADER.format(
        mode_text=mode_text,
        created=time.strftime('%Y-%m-%d %H:%M:%S'),
        server=_ps_literal(server),
        port=int(port),
        scheme=str(scheme),
        items=',\n'.join(lines),
    )


def build_install_bat(ps1_name='install-easytier-certs.ps1'):
    """双击启动器：自带提权与执行策略绕过，避免新机器被拦。

    .bat 与 .ps1 必须放在同一目录（下载时提示用户一起保存）。
    用 %~dp0 定位同目录的 ps1，不依赖当前工作目录。
    """
    return (
        '@echo off\r\n'
        'chcp 65001 >nul\r\n'
        'title EasyTier 证书一键安装\r\n'
        'setlocal\r\n'
        'set "PS1=%~dp0' + ps1_name + '"\r\n'
        'if not exist "%PS1%" (\r\n'
        '  echo.\r\n'
        '  echo  [!] 找不到 ' + ps1_name + '\r\n'
        '  echo      请把安装脚本和本启动器放在同一个文件夹里再运行。\r\n'
        '  echo.\r\n'
        '  pause\r\n'
        '  exit /b 1\r\n'
        ')\r\n'
        'powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%"\r\n'
        'if errorlevel 1 (\r\n'
        '  echo.\r\n'
        '  echo  安装过程中出现问题，请查看上面的提示。\r\n'
        '  pause\r\n'
        ')\r\n'
        'endlocal\r\n'
    )


# ---------------- 客户端引导包（获批后拉取） ----------------
def bootstrap_manifest(services, server, panel_port=8899, scheme='https'):
    """构造给客户端的引导清单：只含公开信息与下载路径，不含任何秘密。"""
    items = []
    for s in services:
        sid = safe_sid(s.get('sid') or s.get('id') or '')
        if not sid:
            continue
        items.append({
            'sid': sid,
            'label': str(s.get('name') or s.get('label') or sid)[:40],
            'path': '/bootstrap/ca/%s.crt' % sid,
            'ports': [int(p) for p in (s.get('ports') or []) if str(p).isdigit()],
        })
    return {
        'server': server,
        'port': int(panel_port),
        'scheme': scheme,
        'items': items,
        'ps1_url': '/bootstrap/install.ps1?mode=select',
        'full_ps1_url': '/bootstrap/install.ps1?mode=full',
        'root_ca_url': '/ca.crt',
        'generated_at': time.time(),
    }
