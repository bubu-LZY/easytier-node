#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 Windows 一键安装脚本（.ps1 + .bat），不需要部署组网面板也能用。

为什么需要这个：
  easytier-private-node 的面板会在管理员勾选服务后动态生成安装脚本。
  但很多人只用 mesh-tls（没有面板、没有组网），这时也得能给出「双击就装好」
  的东西 —— 否则又要用户自己去 certutil，一步错就前功尽弃。

生成的脚本与面板版行为一致（同样的提示、同样的导入位置 LocalMachine\\Root），
区别只是证书清单在生成时写死，不做动态勾选。

用法:
  python3 make-installer.py --dir /opt/mesh-tls --server 10.10.10.1 --port 8080
  python3 make-installer.py --dir /opt/mesh-tls --server 10.10.10.1 --svc panel,vault
  python3 make-installer.py --dir /opt/mesh-tls --server 10.10.10.1 --full
  python3 make-installer.py ... --scheme http --out ./dist

  --svc    只下发这几个服务的子 CA（选择性信任）
  --full   只下发根 CA（信任全部服务）
  两个都不给 = 自动：有子 CA 就全部下发，一个都没有就退回根 CA

产物（默认写到 <dir>/installer/）:
  install-easytier-certs.ps1   实际执行体，UTF-8 with BOM
  install-easytier-certs.bat   双击启动器，GBK 编码（否则中文乱码）
  安装证书.txt                 给用户的说明
"""

import argparse
import json
import os
import re
import sys
import time

PS1_NAME = 'install-easytier-certs.ps1'
BAT_NAME = 'install-easytier-certs.bat'


def safe_sid(s):
    return re.sub(r'[^A-Za-z0-9_-]', '', str(s or ''))[:40]


PS_HEADER = r'''#Requires -Version 5.1
<#
    EasyTier 组网证书一键安装
    ------------------------------------------------------------
    由 mesh-tls 生成，不含任何密钥。
    作用：把指定的 CA 证书导入「受信任的根证书颁发机构」（LocalMachine），
          使内网 / 组网内的 HTTPS 站点不再显示「不安全」。
    模式：{mode_text}
    证书来源：{server}:{port}
    生成时间：{created}
#>
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$SERVER    = '{server}'
$PORT      = {port}
$SCHEME    = '{scheme}'
$CERT_ITEMS = @(
{items}
)

function Write-Step($n, $t) {{ Write-Host "[$n] $t" -ForegroundColor Cyan }}
function Write-Ok($t)      {{ Write-Host "    OK  $t" -ForegroundColor Green }}
function Write-Warn2($t)   {{ Write-Host "    !!  $t" -ForegroundColor Yellow }}
function Write-Err($t)     {{ Write-Host "    XX  $t" -ForegroundColor Red }}

# ---- 提权：导入 LocalMachine\Root 必须管理员 ----
# 不装到 CurrentUser：Edge / Chrome / 系统级程序读的是机器存储，
# 装到用户存储时「浏览器好了、别的程序还报错」，非常难查。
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
Write-Host '=== 组网证书安装 ===' -ForegroundColor White
Write-Host "    来源: $SCHEME`://$SERVER`:$PORT"
Write-Host ''

# 首次安装时本机还不信任这张 CA，下载阶段必须临时放行，
# 否则会卡在「底层连接已关闭」这种毫无信息量的错误上。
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
            Write-Warn2 "请确认本机能访问 $SERVER`:$PORT（组网要先连上）"
            $failed++
            continue
        }}
        if ($bytes.Length -lt 200) {{
            Write-Err '下载到的内容不是有效证书'
            $failed++
            continue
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
    Write-Host '请完全退出并重启浏览器（Chrome/Edge 需全部窗口关闭），再访问内网站点。' -ForegroundColor White
}} else {{
    Write-Host "部分失败：成功 $installed 张，失败 $failed 张。" -ForegroundColor Yellow
    Write-Host '请检查网络后重新运行本脚本。' -ForegroundColor Yellow
}}
Write-Host ''
Read-Host '按回车退出' | Out-Null
'''

BAT_TEMPLATE = (
    '@echo off\r\n'
    'chcp 65001 >nul\r\n'
    'title 组网证书一键安装\r\n'
    'setlocal\r\n'
    'set "PS1=%~dp0' + PS1_NAME + '"\r\n'
    'if not exist "%PS1%" (\r\n'
    '  echo.\r\n'
    '  echo  [!] 找不到 ' + PS1_NAME + '\r\n'
    '  echo      请把安装脚本和本启动器放在同一个文件夹里再运行。\r\n'
    '  echo.\r\n'
    '  pause\r\n'
    '  exit /b 1\r\n'
    ')\r\n'
    # -ExecutionPolicy Bypass 必须有：新机器默认 Restricted，双击 ps1 直接被拦
    'powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%"\r\n'
    'if errorlevel 1 (\r\n'
    '  echo.\r\n'
    '  echo  安装过程中出现问题，请查看上面的提示。\r\n'
    '  pause\r\n'
    ')\r\n'
    'endlocal\r\n'
)

README_TEMPLATE = '''组网证书一键安装 —— 使用说明

一、先决条件
   1. 这台电脑要能访问 {server}:{port}
      （组网场景：先连上 EasyTier / WireGuard，再运行本安装包）
   2. Windows 7 及以上，PowerShell 5.1 及以上（系统自带）

二、安装
   双击  {bat}
   → 弹出「用户账户控制」时点「是」（必须给管理员权限）
   → 看到「完成：新增 N 张」就好了
   → 完全关闭浏览器（Chrome / Edge 要把所有窗口都关掉）再重新打开

   如果双击没反应或被安全软件拦，改为：
   右键 install-easytier-certs.ps1 → 使用 PowerShell 运行
   或者：以管理员身份打开 PowerShell，执行
       powershell -ExecutionPolicy Bypass -File .\\{ps1}

三、这次装了什么（共 {n} 项）
{items}

四、怎么确认装好了
   打开 PowerShell 执行：
       Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object {{ $_.Subject -like "*EasyTier*" }}

   能看到刚才的证书就对了。再访问 https://{server}:<端口>，地址栏应该是一把小锁，
   不再是「不安全」。

五、仍然显示不安全？
   按顺序排查：
   1. 浏览器没重启干净 → 任务管理器里结束所有 chrome.exe / msedge.exe 再开
   2. 服务端只发了站点证书、没带中间链 → 服务端证书必须是 fullchain
      （站点证书 + 签发它的 CA 拼在一起），这是最常见的原因
   3. 证书的 SAN 里没有你访问的那个地址 → 用 IP 访问就用 IP 签，别用域名签
   4. 访问的是别的服务、但只装了这一个服务的子 CA → 这是设计如此，
      子 CA 之间不通用，要么装那个服务的子 CA，要么装根 CA

六、怎么卸载
   控制面板 → 管理工具 → 证书管理器 → 受信任的根证书颁发机构 → 证书
   找到名称含 EasyTier 的，右键删除。

   注意：删掉之后所有内网 HTTPS 站点会重新变回「不安全」。
'''

MODE_SELECT = '按服务勾选（仅信任列出的站点，子 CA 之间不通用）'
MODE_FULL = '全量（根 CA，信任内网所有 HTTPS 站点）'


def read_pem(path):
    try:
        with open(path, 'rb') as f:
            return f.read()
    except Exception:
        return b''


def fp_of(pem):
    import subprocess
    try:
        r = subprocess.run(['openssl', 'x509', '-noout', '-fingerprint', '-sha256'],
                           input=pem, capture_output=True, timeout=15)
        s = (r.stdout or b'').decode('utf-8', 'replace')
        m = re.search(r'=([0-9A-Fa-f:]+)', s)
        return m.group(1) if m else ''
    except Exception:
        return ''


def subject_of(pem):
    import subprocess
    try:
        r = subprocess.run(['openssl', 'x509', '-noout', '-subject'],
                           input=pem, capture_output=True, timeout=15)
        s = (r.stdout or b'').decode('utf-8', 'replace')
        return s.replace('subject=', '').strip()
    except Exception:
        return ''


def main():
    ap = argparse.ArgumentParser(description='生成 Windows 一键安装脚本')
    ap.add_argument('--dir', default=os.environ.get('MESH_TLS_DIR', '/opt/mesh-tls'))
    ap.add_argument('--server', required=True, help='设备能访问到的地址（组网 IP，不是 0.0.0.0）')
    ap.add_argument('--port', type=int, default=8080, help='证书分发点端口')
    ap.add_argument('--scheme', default='http', choices=['http', 'https'],
                    help='分发点协议。HTTP 更稳：设备此时还不信任任何自签证书')
    ap.add_argument('--svc', default='', help='逗号分隔的服务 sid，只下发这些子 CA')
    ap.add_argument('--full', action='store_true', help='只下发根 CA')
    ap.add_argument('--out', default='', help='输出目录，默认 <dir>/installer')
    args = ap.parse_args()

    ca_dir = args.dir.rstrip('/')
    root_crt = os.path.join(ca_dir, 'ca.crt')
    svc_root = os.path.join(ca_dir, 'svc')

    if not os.path.isfile(root_crt):
        sys.exit('✗ 找不到 %s，先跑 init-ca.sh' % root_crt)

    server = args.server.strip()
    if server in ('0.0.0.0', '::', ''):
        sys.exit('✗ --server 不能是 0.0.0.0（那是「监听所有网卡」，不是能访问的地址）')

    items = []
    # mode_text 必须在所有分支前初始化：--svc 分支原来漏了赋值，
    # 只在「自动探测」分支里设，导致显式指定服务时 UnboundLocalError。
    mode_text = MODE_SELECT
    if args.full:
        items.append({'sid': '', 'label': 'EasyTier 根 CA（信任内网全部 HTTPS 站点）',
                      'path': '/ca.crt', 'pem': read_pem(root_crt)})
        mode_text = MODE_FULL
    else:
        want = [safe_sid(x) for x in args.svc.split(',') if x.strip()]
        if want:
            missing = []
            for sid in want:
                crt = os.path.join(svc_root, sid, 'ca.crt')
                if not os.path.isfile(crt):
                    missing.append(sid)
                    continue
                items.append({'sid': sid, 'label': '服务 %s 的专属子 CA' % sid,
                              'path': '/svc-%s.crt' % sid, 'pem': read_pem(crt)})
            if missing:
                sys.exit('✗ 这些服务还没有子 CA：%s\n  先签：issue.sh --subca --name <sid> --san "IP:%s"'
                         % (', '.join(missing), server))
        else:
            # 自动：有子 CA 就全发，没有就退回根 CA
            if os.path.isdir(svc_root):
                for sid in sorted(os.listdir(svc_root)):
                    crt = os.path.join(svc_root, sid, 'ca.crt')
                    if not os.path.isfile(crt):
                        continue
                    items.append({'sid': sid, 'label': '服务 %s 的专属子 CA' % sid,
                                  'path': '/svc-%s.crt' % sid, 'pem': read_pem(crt)})
            if not items:
                items.append({'sid': '', 'label': 'EasyTier 根 CA（信任内网全部 HTTPS 站点）',
                              'path': '/ca.crt', 'pem': read_pem(root_crt)})
                mode_text = MODE_FULL
                print('· 没有找到任何服务子 CA，自动改为全量模式（根 CA）')
            else:
                mode_text = MODE_SELECT

    # ---- 生成 ps1 ----
    lines = []
    for it in items:
        lines.append('    @{ sid=%s; label=%s; path=%s }' % (
            "'" + it['sid'].replace("'", "''") + "'",
            "'" + it['label'].replace("'", "''") + "'",
            "'" + it['path'].replace("'", "''") + "'",
        ))
    ps1 = PS_HEADER.format(
        mode_text=mode_text,
        created=time.strftime('%Y-%m-%d %H:%M:%S'),
        server=server,
        port=args.port,
        scheme=args.scheme,
        items=',\n'.join(lines),
    )

    out_dir = args.out or os.path.join(ca_dir, 'installer')
    os.makedirs(out_dir, exist_ok=True)

    # ★ 必须带 BOM。PowerShell 5.1 读无 BOM 的 UTF-8 会按 ANSI 解析，
    #   中文注释里的字节被当成语法，报「意外的标记 }」且指向完全无关的行。
    ps1_path = os.path.join(out_dir, PS1_NAME)
    with open(ps1_path, 'wb') as f:
        f.write(b'\xef\xbb\xbf' + ps1.encode('utf-8'))

    # ★ bat 必须 GBK。cmd.exe 默认按本地代码页读文件，
    #   UTF-8 的中文提示在双击窗口里会变成乱码，用户看不懂就放弃了。
    bat_path = os.path.join(out_dir, BAT_NAME)
    with open(bat_path, 'wb') as f:
        f.write(BAT_TEMPLATE.encode('gbk', 'replace'))

    # ---- 说明文件 ----
    item_lines = []
    for i, it in enumerate(items, 1):
        subj = subject_of(it['pem'])
        fp = fp_of(it['pem'])
        item_lines.append('   %d. %s' % (i, it['label']))
        if subj:
            item_lines.append('      名称: %s' % subj)
        if fp:
            item_lines.append('      指纹: %s' % fp)
    readme = README_TEMPLATE.format(
        server=server, port=args.port,
        bat=BAT_NAME, ps1=PS1_NAME, n=len(items),
        items='\n'.join(item_lines),
    )
    readme_path = os.path.join(out_dir, '安装证书.txt')
    with open(readme_path, 'wb') as f:
        f.write(b'\xef\xbb\xbf' + readme.encode('utf-8'))

    # ---- 分发清单：把这些文件拷到 HTTP 根目录时照这个对应关系放 ----
    dist = {
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
        'server': server, 'port': args.port, 'scheme': args.scheme,
        'mode': 'full' if mode_text == MODE_FULL else 'select',
        'files': [
            {'from': PS1_NAME, 'to': '/%s' % PS1_NAME},
            {'from': BAT_NAME, 'to': '/%s' % BAT_NAME},
        ],
        'certs': [
            {'sid': it['sid'], 'source': (os.path.join(svc_root, it['sid'], 'ca.crt')
                                          if it['sid'] else root_crt),
             'to': it['path']}
            for it in items
        ],
    }
    with open(os.path.join(out_dir, 'dist-manifest.json'), 'w', encoding='utf-8') as f:
        json.dump(dist, f, ensure_ascii=False, indent=2)

    print('✓ 已生成到 %s' % out_dir)
    print('  %s   （双击运行）' % BAT_NAME)
    print('  %s   （实际执行体）' % PS1_NAME)
    print('  安装证书.txt')
    print('  dist-manifest.json')
    print()
    print('  模式: %s' % mode_text)
    print('  包含 %d 项证书:' % len(items))
    for it in items:
        print('    - %s  ->  %s' % (it['label'], it['path']))
    print()
    print('════ 怎么发给用户 ════')
    print('  方式 A（推荐，用户只需点一个链接）：')
    print('    1. 把 ps1 / bat 和证书放到同一个 HTTP 目录，按 dist-manifest.json 的对应关系')
    print('       证书放根目录：ca.crt 或 svc-<sid>.crt')
    print('       脚本放根目录：%s、%s' % (PS1_NAME, BAT_NAME))
    print('    2. cd <目录> && python3 -m http.server %d --bind %s' % (args.port, server))
    print('    3. 让用户在浏览器打开：')
    print('       %s://%s:%d/%s' % (args.scheme, server, args.port, BAT_NAME))
    print('       注意：浏览器直接点 .bat 可能只是「下载」，让用户下载后双击。')
    print()
    print('  方式 B（打包发文件）：')
    print('    把 %s 整个目录压成 zip 发过去，用户解压后双击 %s。' % (out_dir, BAT_NAME))
    print()
    print('  ⚠ 分发目录里绝对不能有 .key 文件。自检：')
    print('    for f in ca.key server.key; do curl -s -o /dev/null -w "$f -> %%{http_code}\\n" '
          '%s://%s:%d/$f; done   # 必须全是 404' % (args.scheme, server, args.port))


if __name__ == '__main__':
    main()
