#!/usr/bin/env python3
"""EasyTier 组网访问控制面板 v3

三层防护中的「本机入口层」：
  · 端口级规则（不只封 IP，还能只放行指定端口）
  · 保护 IP 全放行（管理端永不掉线）
  · 访客账户管理（SFTP-only，无 shell / 无 sudo）
  · 暴露面自检 + 操作审计

v3 的变化（按「批准即进列表、勾选才放行」重做）：
  · 批准准入时不再问端口；服务端自动分配组网 IP，设备自动进入「设备与服务」列表
  · 管理员先维护「我的服务清单」（可从本机监听端口一键生成），
    再对每台设备勾选服务；勾选 = 放行这些端口，不勾 = 所有端口都不可访问
  · 所有已准入设备 IP 在 iptables 里有强制 DROP 兜底，
    与全局黑白名单模式无关；保护 IP 仍排在最前不受影响
只作用于 tun0 上的自定义链，不碰 Docker、不碰 EasyTier 自身配置。
"""
import os, sys, json, time, uuid, base64, subprocess, threading, ipaddress, re
import tempfile, traceback
import hmac, hashlib
import urllib.request, urllib.error, ssl
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# 证书分发与一键安装脚本生成（与本文件同目录，随部署脚本一起装到 /opt/et-acl/）
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import bootstrap_cert as BCA
except Exception:
    BCA = None

# 客户端入网要填的信息，直接从 easytier.toml 读，避免手工维护第二份配置
ET_TOML = os.environ.get('ET_TOML', '/etc/easytier/easytier.toml')

def read_join_cfg():
    out = {'network_name': '', 'peer': '', 'secure_mode': False,
           'mesh_ip': SELF_IP, 'toml_ok': False}
    try:
        s = open(ET_TOML, encoding='utf-8').read()
        m = re.search(r'^\s*network_name\s*=\s*["\']([^"\']+)', s, re.M)
        if m: out['network_name'] = m.group(1)
        m = re.search(r'^\s*mapped_listeners\s*=\s*\[\s*["\']([^"\']+)', s, re.M)
        if m:
            peer = m.group(1)
            out['peer'] = peer if '://' in peer else 'tcp://' + peer
        m = re.search(r'\[secure_mode\][^\[]*?enabled\s*=\s*(true|false)', s, re.S | re.I)
        out['secure_mode'] = bool(m and m.group(1).lower() == 'true')
        out['toml_ok'] = True
    except Exception:
        pass
    if not out['peer'] and PUBLIC_IP:
        out['peer'] = 'tcp://' + PUBLIC_IP + ':11010'
    return out

def read_network_secret():
    try:
        s = open(ET_TOML, encoding='utf-8').read()
        m = re.search(r'^\s*network_secret\s*=\s*["\']([^"\']+)', s, re.M)
        return m.group(1) if m else ''
    except Exception:
        return ''


def set_network_secret(new, restart=False):
    """改主网络密码：备份 → 原子写 → 可选延迟重启。

    绝不在这里同步重启 easytier：面板本身就跑在组网链路上，
    同步重启会把当前 SSH / 页面一起掐断。用 systemd-run 延迟 8 秒脱离当前连接。
    """
    if not isinstance(new, str) or not (8 <= len(new) <= 128):
        return False, '主密码长度需 8~128 位'
    if any(c in new for c in '"\'\n\r\\'):
        return False, '主密码不能包含引号、反斜杠或换行'
    try:
        src = open(ET_TOML, encoding='utf-8').read()
        mode = os.stat(ET_TOML).st_mode & 0o777
    except Exception as e:
        return False, '读不到 %s：%s' % (ET_TOML, e)

    lines = src.splitlines(True)
    hit = -1
    for i, line in enumerate(lines):
        if re.match(r'^\s*network_secret\s*=', line):
            hit = i
            break
    if hit >= 0:
        indent = re.match(r'^(\s*)', lines[hit]).group(1)
        lines[hit] = '%snetwork_secret = "%s"\n' % (indent, new)
    else:
        at = 0
        for i, line in enumerate(lines):
            if re.match(r'^\s*network_name\s*=', line):
                at = i + 1
                break
        lines.insert(at, 'network_secret = "%s"\n' % new)

    bak = ''
    try:
        bak = '%s.bak.%s' % (ET_TOML, time.strftime('%Y%m%d%H%M%S'))
        open(bak, 'w', encoding='utf-8').write(src)
        os.chmod(bak, 0o600)
    except Exception:
        bak = ''
    tmp = ET_TOML + '.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            f.writelines(lines)
        os.chmod(tmp, mode)
        os.replace(tmp, ET_TOML)
    except Exception as e:
        return False, '写入失败（原文件未动）：%s' % e

    if restart:
        r = sh(['systemd-run', '--on-active=8',
                '/bin/systemctl', 'restart', 'easytier'])
        if r.returncode == 0:
            msg = ('已写入并在 8 秒后重启 easytier 生效；连接会短暂中断。'
                   '所有用「网络名+主密码」的固定设备都要改成新密码。')
        else:
            msg = ('已写入配置，但延迟重启没排上；请在云控制台 WebShell 手动执行 '
                   'systemctl restart easytier。')
    else:
        msg = ('已写入配置，尚未生效。确认有带外通道后，在 WebShell 执行 '
               'systemctl restart easytier；或回来点「保存并重启」。')
    if bak:
        msg += ' 原配置备份：%s' % bak
    return True, msg

DATA      = os.environ.get('ACL_DATA', '/opt/et-acl/data.json')
CRED      = os.environ.get('ACL_CRED', '/etc/et-acl/cred')
HTML_PATH = os.environ.get('ACL_HTML', '/opt/et-acl/index.html')
APPROVE_HTML_PATH = os.environ.get('ACL_APPROVE_HTML', '/opt/et-acl/approve.html')
AUDIT     = os.environ.get('ACL_AUDIT', '/var/log/et-acl/audit.log')
GUEST_BIN = os.environ.get('ACL_GUEST_BIN', '/usr/local/bin/et-guest')
PORT      = int(os.environ.get('ACL_PORT', '8899'))
BIND      = os.environ.get('ACL_BIND', '0.0.0.0')
IFACE     = os.environ.get('ACL_IFACE', 'tun0')
CHAIN     = os.environ.get('ACL_CHAIN', 'ET_ACL')
ADMIT_URL = os.environ.get('ACL_ADMIT_URL', 'https://127.0.0.1:8443')
# TLS 配置在模块级也要可见：生成下载链接时要判断 scheme
TLS_CERT  = os.environ.get('ACL_TLS_CERT', '')
TLS_KEY   = os.environ.get('ACL_TLS_KEY', '')
PUBLIC_IP = os.environ.get('ACL_PUBLIC_IP', '')
# 没显式给公网 IP 时回退到面板绑定地址，避免访客 JSON 返回 https://:8443
if not PUBLIC_IP:
    PUBLIC_IP = '' if BIND in ('', '0.0.0.0') else BIND


def detect_mesh_ip():
    """面板自己的组网地址：决定「地址与证书」里所有链接能不能点开。

    坑：服务默认 ACL_BIND=0.0.0.0（监听所有网卡是对的），但 SELF_IP 若直接
    回退成 BIND，页面上每一行都会变成 https://0.0.0.0:8899 —— 那是「未指定
    地址」，浏览器打不开，管理员又偏偏只在组网里访问（10.x），于是整页链接全废。
    取值顺序：显式 ACL_SELF_IP → easytier.toml 的 ipv4 → 组网网卡 tun0。
    """
    cand = (os.environ.get('ACL_SELF_IP') or '').strip()
    if cand and cand not in ('0.0.0.0', '*', '::'):
        return cand
    try:
        s = open(ET_TOML, encoding='utf-8').read()
        m = re.search(r'^\s*ipv4\s*=\s*["\']([0-9.]+)', s, re.M)
        if m:
            return m.group(1)
    except Exception:
        pass
    try:
        out = subprocess.run(['ip', '-4', '-o', 'addr', 'show', IFACE],
                             capture_output=True, text=True, timeout=8).stdout
        m = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+)', out or '')
        if m:
            return m.group(1)
    except Exception:
        pass
    b = (os.environ.get('ACL_BIND') or '').strip()
    return b if b not in ('', '0.0.0.0') else ''


SELF_IP   = detect_mesh_ip()
# 组网网段从服务器自身地址推导，不写死任何 IP
SELF_NET  = '.'.join(SELF_IP.split('.')[:3]) + '.' if SELF_IP.count('.') == 3 else ''

_pubip = {'value': '', 'at': 0.0}


def public_host():
    """换服务器 / 换公网 IP 时不用改配置：显式环境变量优先，否则自动探测一次并缓存。"""
    if PUBLIC_IP:
        return PUBLIC_IP
    if _pubip['at'] and time.time() - _pubip['at'] < 3600:
        return _pubip['value']
    found = ''
    for url in ('http://metadata.tencentyun.com/latest/meta-data/public-ipv4',
                'https://api.ipify.org', 'https://ifconfig.me/ip',
                'https://checkip.amazonaws.com'):
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                cand = (r.read(64).decode() or '').strip()
            ipaddress.IPv4Address(cand)   # 只接受合法 IPv4，别把错误页写进 JSON
            found = cand
            break
        except Exception:
            pass
    _pubip.update({'value': found, 'at': time.time()})
    return found

# 访客接入信息按时轮换：面板和 8443 准入服务读同一个密钥文件。
# 每 JOIN_PERIOD 秒换一次票据，旧接入 JSON 拿去别处重放会直接被 8443 拒绝。
JOIN_KEY_PATH = os.environ.get('ACL_JOIN_KEY', '/etc/et-acl/join.key')
JOIN_PERIOD = max(60, int(os.environ.get('ACL_JOIN_PERIOD', '600')))


def join_secret():
    try:
        return open(JOIN_KEY_PATH, 'rb').read().strip()
    except Exception:
        return b''


def join_ticket(step):
    key = join_secret()
    if not key:
        return ''
    return hmac.new(key, ('easylink-join|%d' % int(step)).encode(),
                    hashlib.sha256).hexdigest()[:16]


def join_ticket_state():
    step = int(time.time() // JOIN_PERIOD)
    return {'ticket': join_ticket(step), 'ttl': JOIN_PERIOD,
            'issued_at': step * JOIN_PERIOD,
            'valid_until': (step + 1) * JOIN_PERIOD,
            'enabled': bool(join_ticket(step))}


# 证书分发：从独立目录读公开文件（私钥不在此目录）
CA_DIR = os.environ.get('ACL_CA_DIR', '/srv/ca')
CA_FILES = {
    '/ca.crt':          ('ca.crt',                   'EasyTier-CA.crt',          'application/x-x509-ca-cert'),
    '/ca.der':          ('ca.der',                   'EasyTier-CA.der',          'application/x-x509-ca-cert'),
    '/ca.mobileconfig': ('ca.mobileconfig',          'EasyTier-CA.mobileconfig', 'application/x-apple-aspen-config'),
}

# ---- 按服务分发证书（子 CA 隔离）----
# 面板地址推导：所有下载链接都用当前请求的 Host，换服务器/换 IP 不用改代码。
_HOST_OK = re.compile(r'^[A-Za-z0-9.-]+$')


def _host_sane(host):
    """Host 头会被写进生成的 PowerShell 脚本 / 下载链接，必须严格白名单。

    只接受 IP 字面量、localhost、或纯主机名（字母数字点横线）；不允许引号、
    空格、$、反引号等任何可注入字符。ACL_ALLOWED_HOSTS 配了的话再收紧到清单。
    """
    if not host or len(host) > 253:
        return False
    bare = host.strip('[]')
    try:
        ipaddress.ip_address(bare)
    except Exception:
        extra = [x.strip().lower() for x in
                 os.environ.get('ACL_ALLOWED_HOSTS', '').split(',') if x.strip()]
        if extra and host.lower() not in extra:
            return False
        if not _HOST_OK.match(host):
            return False
    return True


def req_origin(handler):
    """从请求推导 (scheme, host, port)。反代场景读 X-Forwarded-*，否则用 Host 头。"""
    h = handler.headers
    scheme = 'https' if TLS_CERT else 'http'
    fwd = (h.get('X-Forwarded-Proto') or '').strip().lower()
    if fwd in ('http', 'https'):
        scheme = fwd
    host = (h.get('X-Forwarded-Host') or h.get('Host') or '').strip()
    port = PORT
    if host.startswith('['):
        m = re.match(r'^(\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?$', host)
        if m:
            host = m.group(1)
            if m.group(2) and 1 <= int(m.group(2)) <= 65535:
                port = int(m.group(2))
        else:
            host = ''
    elif host.count(':') == 1:
        host, p = host.rsplit(':', 1)
        if p.isdigit() and 1 <= int(p) <= 65535:
            port = int(p)
        else:
            host = ''
    if not _host_sane(host):
        host = SELF_IP or '127.0.0.1'
    return scheme, host, port


def cert_service_items(mode='select'):
    """当前应下发的证书项。

    select：只包含「已勾选（enabled）且有服务子 CA」的服务，逐个下发子 CA
    full  ：只下发根 CA，一条搞定
    """
    if BCA is None:
        return [{'sid': '', 'label': 'EasyTier 根 CA', 'path': '/ca.crt'}]
    if mode == 'full':
        return [{'sid': '', 'label': 'EasyTier 根 CA（信任组网内全部 HTTPS 站点）',
                 'path': '/ca.crt', 'fp': BCA.ca_fingerprint(BCA.ca_bytes(''))}]
    d = load()
    items = []
    for s in d.get('services') or []:
        if not s.get('enabled', True):
            continue
        sid = BCA.safe_sid(s.get('id'))
        if not sid or not BCA._ca_ready(sid):
            continue
        items.append({
            'sid': sid,
            'label': '%s（端口 %s）' % (s.get('name') or sid,
                                      ','.join(str(p) for p in (s.get('ports') or []))),
            'path': '/bootstrap/ca/%s.crt' % sid,
            'fp': BCA.ca_fingerprint(BCA.ca_bytes(sid)),
        })
    if not items:
        # 还没有任何服务子 CA 时退回根 CA，避免生成一个装不了任何东西的脚本
        # （仅管理员登录后可下载，仅用于给管理员自己的设备装根 CA）
        items = [{'sid': '', 'label': 'EasyTier 根 CA', 'path': '/ca.crt',
                  'fp': BCA.ca_fingerprint(BCA.ca_bytes(''))}]
    return items


# 引导管理员：写死在环境里，防止 data.json 损坏导致把自己锁在外面
BOOT_IPS = [x.strip() for x in
            os.environ.get('ACL_ADMIN_IPS', '').split(',') if x.strip()]

MAX_PORTS = 15          # iptables multiport 上限
AUTO_PROTECT_DAYS = 7   # 登录过面板的 IP 保护多久

# 只是给「高级规则」用的通用快捷预设；真正的服务清单由管理员在面板里维护
# （可从本机监听端口一键生成），不预置任何具体业务系统，换服务器/别人自建网都能复用。
PRESETS = [
    {'key': 'web',   'label': 'Web 服务（HTTP/HTTPS）', 'ports': [80, 443]},
    {'key': 'sftp',  'label': 'SSH / SFTP',             'ports': [22]},
    {'key': 'panel', 'label': '本面板',                 'ports': [PORT]},
]
# 已准入设备的端口默认一律拒绝；只有被勾选的服务端口才 ACCEPT
DEFAULT_DENY_GUESTS = True

_lock = threading.RLock()
_cache = {}


def cached(key, ttl, fn):
    """短缓存：避免每 20 秒轮询都把子进程和 du 跑一遍"""
    now = time.time()
    hit = _cache.get(key)
    if hit and now - hit[0] < ttl:
        return hit[1]
    try:
        val = fn()
    except Exception:
        val = []
    _cache[key] = (now, val)
    return val


def cache_clear():
    _cache.clear()


# ---------------- 数据 ----------------
def default_data():
    # mode 只管「未登记设备（通常是管理员自己的固定设备）」；
    # 已准入的访客设备永远默认拒绝，见 DEFAULT_DENY_GUESTS。
    return {'mode': 'whitelist', 'rules': [], 'protected': [], 'admin_ips': {},
            'services': [], 'grants': {}, 'managed': {}}


def _valid_ip(ip):
    try:
        ipaddress.IPv4Address(str(ip or '').strip())
        return True
    except Exception:
        return False


def norm_rule(r):
    r['ip'] = str(r.get('ip') or '').strip()
    r.setdefault('id', uuid.uuid4().hex[:8])
    r['action'] = r.get('action') if r.get('action') in ('allow', 'deny') else 'deny'
    if 'scope' not in r:
        r['scope'] = 'only' if r.get('ports') else 'all'
    if r['scope'] not in ('all', 'only'):
        r['scope'] = 'all'
    r['ports'] = [int(p) for p in (r.get('ports') or []) if str(p).isdigit()]
    r.setdefault('origin', 'manual')      # manual=高级规则 / grant=勾选服务自动生成
    r.setdefault('note', '')
    r.setdefault('enabled', True)
    r.setdefault('expires_at', None)
    r.setdefault('created_at', time.time())
    return r


# 管理 / 系统类端口：预览里默认不勾，避免一键把救援通道放进可勾清单
RISKY_PORTS = (22, 25, 53, 587, 3306, 6379, 7681, 8443, 8899,
               11010, 15888, 21115, 21116, 21117, 21118, 21119)


def norm_service(s):
    s.setdefault('id', uuid.uuid4().hex[:8])
    s['name'] = str(s.get('name') or '').strip()[:40] or ('服务 ' + s['id'])
    raw = s.get('ports')
    if isinstance(raw, str):
        raw, _ = parse_ports(raw)
    s['ports'] = [int(p) for p in (raw or []) if str(p).isdigit()
                  and 1 <= int(p) <= 65535][:MAX_PORTS]
    s.setdefault('enabled', True)
    s.setdefault('note', '')
    s.setdefault('origin', 'manual')
    # 管理 / 系统类端口标记出来，UI 里给管理员一个明显警告（不禁止，只是提醒）
    s['risky'] = any(p in RISKY_PORTS for p in s['ports'])
    return s


class DataCorrupt(RuntimeError):
    pass


def load():
    """读数据文件。

    文件不存在 = 首次启动，用默认结构；文件存在但解析失败 = 损坏：
    先备份 .corrupt-* 再抛错，绝不静默回退成空数据后又被下一次 save() 覆盖，
    那会把管理员密码、保护名单、服务清单、已准入设备全部抹掉。
    """
    try:
        with open(DATA, encoding='utf-8') as f:
            d = json.load(f)
    except FileNotFoundError:
        d = default_data()
    except Exception as e:
        try:
            if os.path.exists(DATA):
                bak = '%s.corrupt-%d' % (DATA, int(time.time()))
                if not os.path.exists(bak):
                    import shutil
                    shutil.copy2(DATA, bak)
        except Exception:
            pass
        raise DataCorrupt('面板数据文件损坏：%s' % e)
    if not isinstance(d, dict):
        raise DataCorrupt('面板数据文件顶层不是对象')
    base = default_data()
    for k, v in base.items():
        if k not in d or not isinstance(d[k], type(v)):
            d[k] = v
    if not isinstance(d.get('admin_ips'), dict):
        d['admin_ips'] = {}
    d['rules'] = [norm_rule(r) for r in d['rules']
                  if isinstance(r, dict) and _valid_ip(r.get('ip'))]
    d['protected'] = [x for x in d['protected']
                      if isinstance(x, dict) and _valid_ip(x.get('ip'))]
    d['services'] = [norm_service(s) for s in d['services'] if isinstance(s, dict)]
    return d


def managed_ips(d):
    """所有「已准入设备」的地址，它们在防火墙里必须默认拒绝。"""
    return set((d.get('managed') or {}).keys())


def prune_expired(d):
    """通行证到期 / 被吊销后，回收设备、勾选授权和自动规则。不依赖 8443 是否在线。"""
    now = time.time()
    changed = False
    for ip, m in list((d.get('managed') or {}).items()):
        exp = m.get('expires_at')
        if m.get('released') or (exp and exp <= now):
            d['managed'].pop(ip, None)
            d.get('grants', {}).pop(ip, None)
            changed = True
    valid = managed_ips(d)
    before = len(d['rules'])
    d['rules'] = [r for r in d['rules']
                  if not (r.get('origin') == 'grant' and r.get('ip') not in valid)]
    if len(d['rules']) != before:
        changed = True
    return changed


def sync_grant_rules(d, ip):
    """按某台设备勾选的服务，重建它唯一的自动放行规则。没勾选 = 不生成任何放行。"""
    d['rules'] = [r for r in d['rules']
                  if not (r.get('origin') == 'grant' and r.get('ip') == ip)]
    picked = set((d.get('grants', {}).get(ip) or {}).get('services') or [])
    ports = []
    for s in d['services']:
        if s['id'] in picked and s.get('enabled', True):
            ports += s['ports']
    ports = sorted(set(ports))[:MAX_PORTS]
    if ports:
        m = (d.get('managed') or {}).get(ip) or {}
        d['rules'].append(norm_rule({
            'id': uuid.uuid4().hex[:8], 'ip': ip, 'action': 'allow',
            'scope': 'only', 'ports': ports,
            'note': '勾选服务自动放行', 'origin': 'grant',
            'enabled': True, 'expires_at': m.get('expires_at'),
            'created_at': time.time(),
        }))
    return ports


def approved_payload(d, admit, nodes=None):
    """已批准准入的申请单 —— 权限变更的唯一入口数据源。

    坑：批准后申请单就从「待审」列表消失，只剩通行证表格里的「复制/吊销」。
    旧版本批准时若没拿到组网 IP（服务端没读到网段），managed 里也不会有这台
    设备，于是「设备与服务」里同样看不到它 —— 结果就是「批完了，权限再也没法改」。
    这里以准入服务的 approved 单为准（面板自己登记的信息作补充），
    即使 mesh_ip 缺失也照样列出来，让管理员能补分配地址、再勾权限。
    """
    by_rid = {r.get('id'): r for r in ((admit or {}).get('recent') or [])}
    online = {n['ip'] for n in (nodes if nodes is not None else (get_nodes() or []))}
    now = time.time()
    out = []
    for rid, r in by_rid.items():
        if r.get('status') != 'approved':
            continue
        exp = r.get('expires_at')
        if r.get('released') or (exp and exp <= now):
            continue
        ip = str(r.get('mesh_ip') or '')
        m = (d.get('managed') or {}).get(ip) or {}
        out.append({
            'rid': rid,
            'cid': str(r.get('credential_id') or ''),
            'ip': ip,
            'hostname': r.get('hostname') or m.get('hostname') or '未知设备',
            'note': m.get('note') or r.get('note') or '',
            'expires_at': exp,
            'remaining': int(exp - now) if exp and exp > now else None,
            'online': bool(ip) and ip in online,
            'services': ((d.get('grants', {}).get(ip) or {}).get('services') or []) if ip else [],
            'managed': bool(ip) and ip in (d.get('managed') or {}),
        })
    return sorted(out, key=lambda x: -(x.get('expires_at') or 0))


def sync_admit_ports(rid, ports, services=None, names=None):
    """把某张准入单当前放行的端口 + 勾选的服务同步给准入服务，供客户端自查。

    失败不影响授权（防火墙才是真正的执行者），只是客户端看不到最新列表，
    所以这里吞掉异常、只记一条审计。
    """
    if not rid:
        return
    body = {'rid': rid, 'ports': sorted({int(p) for p in (ports or [])})}
    if isinstance(services, list):
        body['services'] = [str(x) for x in services]
        body['service_names'] = {str(k): str(v) for k, v in (names or {}).items()}
    try:
        admit_call('/api/perm', 'POST', body)
    except Exception:
        pass


def devices_payload(d, admit, nodes):
    """设备列表以面板自己登记的 managed 为准（8443 短暂离线时列表不丢）。"""
    by_rid = {r.get('id'): r for r in ((admit or {}).get('recent') or [])}
    online = {n['ip'] for n in (nodes or [])}
    now = time.time()
    out = []
    for ip, m in (d.get('managed') or {}).items():
        src = by_rid.get(m.get('rid'), {})
        exp = m.get('expires_at')
        out.append({
            'ip': ip,
            'rid': m.get('rid', ''),
            'cid': m.get('cid', ''),
            'hostname': src.get('hostname') or m.get('hostname') or '未知设备',
            'note': src.get('note') or m.get('note') or '',
            'expires_at': exp,
            'remaining': int(exp - now) if exp and exp > now else None,
            'expired': bool(exp and exp <= now),
            'online': ip in online,
            'services': (d.get('grants', {}).get(ip) or {}).get('services') or [],
        })
    return sorted(out, key=lambda x: -(x['expires_at'] or 0))


def save(d):
    """原子写 + 进程内互斥。

    固定临时文件名 DATA+'.tmp' 在两个线程同时 save 时会互相写坏 / 覆盖；
    这里用 mkstemp 生成唯一临时文件，fsync 后 os.replace。"""
    with _lock:
        dirn = os.path.dirname(DATA) or '.'
        os.makedirs(dirn, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix='.data-', suffix='.tmp', dir=dirn)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(d, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, DATA)
        except Exception:
            try:
                os.unlink(tmp)
            except Exception:
                pass
            raise


def effective_protected(d):
    """内置 + 手动 + 自动（登录过面板的 IP）三类保护 IP 合并"""
    out = {}
    for ip in [SELF_IP] + BOOT_IPS:
        out[ip] = {'ip': ip, 'source': 'builtin', 'note': '服务器自身 / 引导管理员'}
    now = time.time()
    mset = managed_ips(d)
    for ip, ts in (d.get('admin_ips') or {}).items():
        try:
            if ip in mset:
                # 已准入访客设备绝不能因为「最近登录过面板」被自动升格成全端口放行
                continue
            if now - float(ts) < AUTO_PROTECT_DAYS * 86400:
                out.setdefault(ip, {'ip': ip, 'source': 'auto',
                                    'note': '最近登录过本面板', 'last': float(ts)})
        except Exception:
            pass
    for it in d.get('protected', []):
        ip = (it or {}).get('ip')
        if not ip:
            continue
        prev = out.get(ip, {})
        out[ip] = {'ip': ip, 'source': 'manual' if prev.get('source') != 'builtin' else 'builtin',
                   'note': it.get('note') or prev.get('note', ''),
                   'added': it.get('added')}
    order = {'builtin': 0, 'manual': 1, 'auto': 2}
    return sorted(out.values(), key=lambda x: (order.get(x['source'], 9), x['ip']))


# ---------------- 日志 ----------------
def audit(actor, action, detail=''):
    try:
        os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
        # 超过 1MB 就保留最近 500 行，防止无限增长
        try:
            if os.path.getsize(AUDIT) > 1024 * 1024:
                keep = open(AUDIT, encoding='utf-8').read().strip().splitlines()[-500:]
                open(AUDIT, 'w', encoding='utf-8').write('\n'.join(keep) + '\n')
        except OSError:
            pass
        with open(AUDIT, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'ts': time.strftime('%Y-%m-%d %H:%M:%S'),
                                'ip': actor, 'action': action, 'detail': detail},
                               ensure_ascii=False) + '\n')
    except Exception:
        pass


def recent_audit(n=20):
    try:
        lines = open(AUDIT, encoding='utf-8').read().strip().splitlines()[-n:]
        return [json.loads(x) for x in lines if x.strip()]
    except Exception:
        return []


# ---------------- iptables ----------------
def sh(args, check=False):
    # 所有 iptables 调用带 -w 5：xtables 锁被别的进程（fail2ban/docker/并发请求）
    # 占住时等待而不是立刻失败；不带 -w 会直接报 "Another app is currently
    # holding the xtables lock" 导致规则重建失败。
    if args and args[0] == 'iptables' and '-w' not in args[:3]:
        args = ['iptables', '-w', '5'] + list(args[1:])
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=20)
    except Exception as e:
        class R:
            returncode = 1
            stdout = ''
            stderr = str(e)
        r = R()
    if check and r.returncode != 0:
        raise RuntimeError("%s -> %s" % (' '.join(args), r.stderr.strip()))
    return r


# ---------------- 准入服务代理 ----------------
_admit_ctx = ssl.create_default_context()
_admit_ctx.check_hostname = False
_admit_ctx.verify_mode = ssl.CERT_NONE


def admit_call(path, method='GET', body=None):
    """代理调用本机准入服务（同一套账号密码）"""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ADMIT_URL + path, data=data, method=method)
    req.add_header('Content-Type', 'application/json')
    try:
        cfg = json.load(open(CRED, encoding='utf-8'))
        tok = base64.b64encode(
            ("%s:%s" % (cfg['user'], cfg['pass'])).encode()).decode()
        req.add_header('Authorization', 'Basic ' + tok)
    except Exception:
        pass
    try:
        with urllib.request.urlopen(req, timeout=10, context=_admit_ctx) as r:
            raw = r.read().decode() or '{}'
            return json.loads(raw)
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:
            return {'error': 'HTTP %d' % e.code}
    except Exception as e:
        return {'error': '准入服务不可达：%s' % str(e)[:80], 'offline': True}


def _port_args(ports):
    ps = sorted({int(p) for p in ports if str(p).isdigit() and 1 <= int(p) <= 65535})[:MAX_PORTS]
    if not ps:
        return []
    return ['-p', 'tcp', '-m', 'multiport', '--dports', ','.join(str(p) for p in ps)]


CHAIN_POOL = [CHAIN, CHAIN + '_B']


def _jump_lines():
    r = sh(['iptables', '-S', 'INPUT'])
    return r.stdout.splitlines() if r.returncode == 0 else []


def _detect_active():
    """当前 INPUT 里真正挂着的那条 ET_ACL 链（老版本叫 ET_ACL，新版本 A/B 轮换）。"""
    for line in _jump_lines():
        parts = line.split()
        if '-j' in parts:
            tgt = parts[parts.index('-j') + 1]
            if tgt in CHAIN_POOL:
                return tgt
    return ''


def _ensure_chain(name):
    if sh(['iptables', '-n', '-L', name]).returncode != 0:
        sh(['iptables', '-N', name], check=True)


def active_rules(d, now=None):
    now = now or time.time()
    return [r for r in d['rules']
            if r.get('enabled', True) and (not r.get('expires_at') or r['expires_at'] > now)]


def ensure_chain():
    """兼容旧调用：保证第一条链存在并挂到 INPUT。"""
    _ensure_chain(CHAIN_POOL[0])
    if not _detect_active():
        sh(['iptables', '-I', 'INPUT', '1', '-i', IFACE, '-j', CHAIN_POOL[0]], check=True)


def _activate(dst):
    """把 INPUT 里的跳转切到新链：先挂新链（排最前）→ 摘旧跳转 → 清空旧链。

    全程任何时刻都有一条完整、带默认策略的链在生效，没有
    「先 -F 再逐条 -A」那种半截链（没有默认 DROP）= 短暂全放行的窗口。
    """
    sh(['iptables', '-I', 'INPUT', '1', '-i', IFACE, '-j', dst], check=True)
    for line in _jump_lines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == '-A' and parts[1] == 'INPUT' and '-j' in parts:
            tgt = parts[parts.index('-j') + 1]
            if tgt in CHAIN_POOL and tgt != dst:
                sh(['iptables', '-D', 'INPUT'] + parts[2:])
    for nm in CHAIN_POOL:
        if nm != dst:
            try:
                sh(['iptables', '-F', nm])
            except Exception:
                pass


def _build_chain(name, d):
    """把当前规则完整写进 name（调用方保证 name 此刻没有被 INPUT 引用）。"""
    prot = effective_protected(d)
    sh(['iptables', '-F', name], check=True)
    # 0) 反源地址伪造：tun0 上出现「源 = 服务器自身组网 IP」的包一律丢弃
    if SELF_IP:
        sh(['iptables', '-A', name, '-s', SELF_IP, '-j', 'DROP'], check=True)
    # 1) 保护 IP 全放行，排最前
    for it in prot:
        if it['ip'] == SELF_IP:
            continue
        sh(['iptables', '-A', name, '-s', it['ip'], '-j', 'ACCEPT'], check=True)
    # 2) ICMP echo
    sh(['iptables', '-A', name, '-p', 'icmp', '--icmp-type', 'echo-request',
        '-j', 'ACCEPT'], check=True)

    act = active_rules(d)

    # 3) 拒绝规则优先于放行规则
    for r in act:
        if r['action'] != 'deny':
            continue
        args = ['iptables', '-A', name, '-s', r['ip']]
        if r.get('scope') == 'only':
            pa = _port_args(r.get('ports') or [])
            if not pa:
                continue    # 空/非法端口绝不能退化成整机 DROP
            args += pa
        args += ['-j', 'DROP']
        sh(args, check=True)

    # 4) 放行规则
    for r in act:
        if r['action'] != 'allow':
            continue
        args = ['iptables', '-A', name, '-s', r['ip']]
        if r.get('scope') == 'only':
            pa = _port_args(r.get('ports') or [])
            if not pa:
                continue    # 空端口 = 什么都不放行，绝不能拼成整机 ACCEPT
            args += pa
        args += ['-j', 'ACCEPT']
        sh(args, check=True)

    # 5) 只授权部分端口的 IP：其余端口一律封锁
    only_ips = {r['ip'] for r in act if r['action'] == 'allow' and r.get('scope') == 'only'}
    full_ips = {r['ip'] for r in act if r['action'] == 'allow' and r.get('scope') != 'only'}
    for ip in sorted(only_ips - full_ips):
        sh(['iptables', '-A', name, '-s', ip, '-j', 'DROP'], check=True)

    # 5.5) 所有已准入设备：没被勾选放行的端口全部拒绝
    if DEFAULT_DENY_GUESTS:
        for ip in sorted(managed_ips(d) - full_ips - only_ips):
            sh(['iptables', '-A', name, '-s', ip, '-j', 'DROP'], check=True)

    # 6) 默认策略
    sh(['iptables', '-A', name, '-j',
        'DROP' if d['mode'] == 'whitelist' else 'RETURN'], check=True)


def _build_failclosed(name, prot):
    """首次部署失败时的最小可用链：只放保护 IP，其余全丢。"""
    sh(['iptables', '-F', name], check=True)
    if SELF_IP:
        sh(['iptables', '-A', name, '-s', SELF_IP, '-j', 'DROP'])
    for it in prot:
        if it['ip'] == SELF_IP:
            continue
        sh(['iptables', '-A', name, '-s', it['ip'], '-j', 'ACCEPT'])
    sh(['iptables', '-A', name, '-p', 'icmp', '--icmp-type', 'echo-request',
        '-j', 'ACCEPT'])
    sh(['iptables', '-A', name, '-j', 'DROP'])


def apply_rules():
    """重建 ET_ACL 链。顺序：保护IP → ICMP → 拒绝 → 放行 → 定向封锁 → 默认策略

    采用 A/B 双链 + 先建后切：新链完整建好才挂到 INPUT，旧链在切换后才清空。
    任何一步失败，旧链仍然完整生效（fail-closed），不会出现半截链。
    """
    with _lock:
        d = load()
        cur = _detect_active()
        if cur == CHAIN_POOL[0]:
            dst = CHAIN_POOL[1]
        else:
            dst = CHAIN_POOL[0]
        _ensure_chain(dst)
        try:
            _build_chain(dst, d)
            _activate(dst)
        except Exception as e:
            # 新链是半成品：清空它，绝不能让它被挂到 INPUT
            try:
                sh(['iptables', '-F', dst])
            except Exception:
                pass
            if not cur:
                # 之前没有任何生效链（首次部署失败）：装最小 fail-closed 链
                try:
                    _build_failclosed(dst, effective_protected(d))
                    _activate(dst)
                except Exception:
                    pass
            cache_clear()
            sys.stderr.write('[et-acl] apply_rules failed: %r\n' % (e,))
            raise
        cache_clear()
        return True


def chain_status():
    cur = _detect_active() or CHAIN_POOL[0]
    r = sh(['iptables', '-S', cur])
    return r.stdout.strip().splitlines() if r.returncode == 0 else []


# ---------------- 拓扑 / 暴露面 ----------------
def get_nodes():
    try:
        lines = sh(['/usr/local/bin/easytier-cli', 'peer']).stdout.strip().splitlines()
    except Exception:
        return []
    nodes = []
    for line in lines:
        line = line.strip()
        if not line.startswith('|'):
            continue
        cells = [c.strip() for c in line.strip('|').split('|')]
        if len(cells) < 4 or cells[0] in ('ipv4', '') or '---' in cells[0]:
            continue
        ip = cells[0].split('/')[0]
        if ip.count('.') != 3:
            continue
        try:
            ipaddress.IPv4Address(ip)
        except Exception:
            continue
        nodes.append({'ip': ip, 'hostname': cells[1], 'lat': cells[3],
                      'loss': cells[4] if len(cells) > 4 else '',
                      'local': cells[2] == 'Local'})
    return nodes


def _host_scope(host):
    """绑定范围：any=所有网卡 / specific=某个具体 IP / loopback=只有本机能连。"""
    if host in ('0.0.0.0', '*', '::', ''):
        return 'any'
    if host.startswith('127.') or host in ('::1', 'localhost'):
        return 'loopback'
    return 'specific'


def scan_listeners():
    """本机全部 TCP 监听端口（按端口合并多个绑定地址）。

    早期版本只收 0.0.0.0 / * 和「猜出来的组网网段」，会把 Caddy 绑在
    具体地址上的端口（例如 10.10.10.1:8791）整行漏掉，导致管理员在
    服务清单里找不到自己的业务端口。这里改成全量收集 + 标注绑定范围，
    由界面让管理员自己挑，扫描器不再替管理员做过滤。
    """
    out = {}
    try:
        lines = sh(['ss', '-lntp']).stdout.splitlines()[1:]
    except Exception:
        return []
    rank = {'loopback': 0, 'specific': 1, 'any': 2}
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        host, sep, port = parts[3].rpartition(':')
        if not sep or not port.isdigit():
            continue
        host = host.strip('[]').split('%')[0]
        p = int(port)
        proc = ''
        # 用字符串切分取进程名，避免正则里的多层转义在传参 / 编码时被改写
        if 'users:(("' in line:
            proc = line.split('users:(("', 1)[1].split('"', 1)[0]
        scope = _host_scope(host)
        cur = out.get(p)
        if not cur:
            out[p] = {'port': p, 'host': host, 'proc': proc,
                      'hosts': [host], 'scope': scope}
            continue
        if host not in cur['hosts']:
            cur['hosts'].append(host)
        if not cur['proc'] and proc:
            cur['proc'] = proc
        if rank[scope] > rank[cur['scope']]:
            cur['scope'] = scope
            cur['host'] = host
    for it in out.values():
        it['local_only'] = (it['scope'] == 'loopback')
    return sorted(out.values(), key=lambda x: x['port'])


def service_candidates():
    """「从本机监听端口生成」的预览数据：只描述，不写入服务清单。"""
    d = load()
    have = {p for s in d['services'] for p in s['ports']}
    out = []
    for it in scan_listeners():
        p = it['port']
        out.append({
            'port': p,
            'proc': it.get('proc') or '',
            'host': it.get('host') or '',
            'hosts': it.get('hosts') or [],
            'scope': it.get('scope', 'any'),
            'local_only': bool(it.get('local_only')),
            'known': p in have,
            'risky': p in RISKY_PORTS,
            'suggest': (it.get('proc') or '').strip()[:40] or ('端口 %d' % p),
        })
    return out


# ---------------- 访客账户 ----------------
def guest_status():
    try:
        r = sh([GUEST_BIN, 'status', '--json'])
        for line in r.stdout.strip().splitlines():
            line = line.strip()
            if line.startswith('{'):
                return json.loads(line)
    except Exception as e:
        return {'enabled': False, 'error': str(e)[:120]}
    return {'enabled': False, 'error': '无法解析 et-guest 输出'}


def guest_action(action):
    try:
        r = sh([GUEST_BIN, action], check=False)
    except Exception as e:
        return False, str(e)[:150], ''
    out = (r.stdout or '') + (r.stderr or '')
    pw = ''
    m = re.search(r'^PASS=(\S+)', out, re.M)
    if m:
        pw = m.group(1)
    if r.returncode != 0:
        msg = [l for l in out.splitlines() if l.strip() and not l.startswith('PASS=')]
        return False, (msg[-1] if msg else '执行失败')[:150], ''
    return True, '', pw


# ---------------- HTTP ----------------
class Handler(BaseHTTPRequestHandler):
    server_version = 'et-acl/1.0'
    timeout = 30

    def log_message(self, fmt, *args):
        pass

    # ---- 统一异常兜底：任何未捕获异常都回 500 JSON，不再直接断开连接 ----
    def _dispatch(self, fn):
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as e:
            sys.stderr.write('[et-acl] %s %s -> %r\n%s\n' % (
                getattr(self, 'command', '?'), getattr(self, 'path', '?'), e,
                traceback.format_exc()))
            try:
                self._send(500, {'error': '服务端内部错误：%s' % str(e)[:120]})
            except Exception:
                pass

    def do_HEAD(self):
        self._dispatch(self._h_HEAD)

    def do_GET(self):
        self._dispatch(self._h_GET)

    def do_POST(self):
        self._dispatch(self._h_POST)

    def do_PUT(self):
        self._dispatch(self._h_PUT)

    def do_DELETE(self):
        self._dispatch(self._h_DELETE)

    # ---- 基础 ----
    def _auth_ok(self):
        try:
            with open(CRED, encoding='utf-8') as f:
                cfg = json.load(f)
            want = 'Basic ' + base64.b64encode(
                ("%s:%s" % (cfg['user'], cfg['pass'])).encode()).decode()
            got = self.headers.get('Authorization') or ''
            return hmac.compare_digest(got.encode('utf-8'), want.encode('utf-8'))
        except Exception:
            return False

    def _serve_ca(self, path, head_only=False):
        """强制下载证书/描述文件：带 Content-Disposition，浏览器不会显示成文本"""
        src, download_name, ctype = CA_FILES[path]
        fp = os.path.join(CA_DIR, src)
        try:
            data = open(fp, 'rb').read()
        except Exception:
            self._send(404, {'error': '证书文件不存在'})
            return
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Disposition', 'attachment; filename="%s"' % download_name)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def _serve_bootstrap(self, path):
        """证书与一键安装脚本分发。免登录，只吐公开信息。

        路径：
          /bootstrap/ca/<sid>.crt      某服务的子 CA（PEM）
          /bootstrap/ca/<sid>.der      同上，DER（Windows 双击安装更稳）
          /bootstrap/install.ps1       按当前勾选动态生成（?mode=full 为全量）
          /bootstrap/install.bat       双击启动器
          /bootstrap/info              清单（给页面和客户端读）
        """
        if BCA is None:
            self._send(503, {'error': '证书模块未安装（bootstrap_cert.py 缺失）'})
            return

        if path == '/bootstrap/info':
            scheme, host, port = req_origin(self)
            mode = 'select'
            qs = parse_qs(urlparse(self.path).query or '')
            if (qs.get('mode') or [''])[0] == 'full':
                mode = 'full'
            items = cert_service_items(mode)
            self._send(200, {
                'server': host, 'port': port, 'scheme': scheme, 'mode': mode,
                'root_ca': '/ca.crt',
                'install_ps1': '/bootstrap/install.ps1?mode=' + mode,
                'install_bat': '/bootstrap/install.bat?mode=' + mode,
                'items': items,
                'has_root_ca': BCA.have_root_ca(),
            })
            return

        if path == '/bootstrap/install.ps1' or path == '/bootstrap/install.bat':
            qs = parse_qs(urlparse(self.path).query or '')
            mode = 'full' if (qs.get('mode') or [''])[0] == 'full' else 'select'
            scheme, host, port = req_origin(self)
            items = cert_service_items(mode)
            if path.endswith('.ps1'):
                body = BCA.build_install_ps1(items, host, port, scheme, mode)
                fname = 'install-easytier-certs.ps1'
                ctype = 'text/plain; charset=utf-8'
            else:
                body = BCA.build_install_bat()
                fname = 'install-easytier-certs.bat'
                ctype = 'text/plain; charset=utf-8'
            data = body.encode('utf-8-sig') if path.endswith('.ps1') else body.encode('gbk', 'replace')
            self.send_response(200)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Disposition',
                             'attachment; filename="%s"' % fname)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
            return

        m = re.match(r'^/bootstrap/ca/([A-Za-z0-9_-]{1,40})\.(crt|der|chain\.pem)$', path)
        if m:
            sid, fmt = m.group(1), m.group(2)
            if fmt == 'chain.pem':
                # 站点证书 + 子 CA：给服务端做 fullchain 用
                data = BCA.service_chain_pem(sid)
                ctype, fname = 'application/x-pem-file', '%s-fullchain.pem' % sid
            else:
                pem = BCA.ca_bytes(sid)
                if not pem:
                    self._send(404, {'error': '该服务还没有签发子 CA'})
                    return
                data = BCA.pem_to_der(pem) if fmt == 'der' else pem
                ctype = 'application/x-x509-ca-cert'
                fname = 'EasyTier-CA-%s.%s' % (sid, fmt)
            if not data:
                self._send(404, {'error': '证书不存在'})
                return
            self.send_response(200)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Disposition',
                             'attachment; filename="%s"' % fname)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
            return

        self._send(404, {'error': 'not found'})

    def _send(self, code, body, ctype='application/json; charset=utf-8'):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode('utf-8') if isinstance(body, str) else body
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def _send_401(self):
        data = b'{"error":"unauthorized"}'
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="EasyTier ACL"')
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json_body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except Exception:
            raise ValueError('Content-Length 非法')
        if n < 0 or n > 1024 * 1024:
            raise ValueError('请求体过大或非法')
        if not n:
            return {}
        d = json.loads(self.rfile.read(n).decode('utf-8'))
        if not isinstance(d, dict):
            raise ValueError('请求体必须是 JSON 对象')
        return d

    def _actor(self):
        return self.client_address[0]

    def _touch_admin(self):
        """记录登录过面板的 IP，作为自动保护对象"""
        ip = self._actor()
        try:
            d = load()
            adm = d.setdefault('admin_ips', {})
            prev = float(adm.get(ip) or 0)
            if time.time() - prev > 60:
                adm[ip] = time.time()
                save(d)
        except Exception:
            pass

    def _guard(self, write=False):
        if not self._auth_ok():
            self._send_401()
            return False
        if write:
            # Basic 凭据会被浏览器自动附带：跨站页面伪造一个表单/fetch 就能改规则。
            # 浏览器发起的写请求必须同源（Origin 的 host 等于 Host）；没有 Origin
            # 的非浏览器调用（curl/脚本）必须显式带 application/json。
            origin = (self.headers.get('Origin') or '').strip()
            if origin:
                o = urlparse(origin)
                ph = (self.headers.get('Host') or '').strip().lower()
                if o.scheme not in ('http', 'https') or o.netloc.lower() != ph:
                    self._send(403, {'error': '跨站请求被拒绝（Origin 与 Host 不一致）'})
                    return False
            elif self.command in ('POST', 'PUT', 'PATCH'):
                ct = (self.headers.get('Content-Type') or '').lower()
                if not ct.startswith('application/json'):
                    self._send(403, {'error': '写接口需要 application/json 请求体'})
                    return False
        self._touch_admin()
        return True

    # ---- GET ----
    def _h_HEAD(self):
        path = urlparse(self.path).path
        if not self._guard():
            return
        if path in CA_FILES:
            self._serve_ca(path, head_only=True)
            return
        self.send_response(501)
        self.end_headers()

    def _h_GET(self):
        path = urlparse(self.path).path
        if not self._guard():
            return
        # 证书与引导脚本只给已登录的管理员下载。
        # 旧版本把 /bootstrap/*、/ca.* 放在 _guard() 之前匿名开放：任何能连到 8899
        # 的人都能枚举并下载全部服务的子 CA（甚至根 CA），「只装被批准服务的子 CA」
        # 的隔离形同虚设。访客端走的是 8443 的 /api/bootstrap/<rid>/*（按单、按批准范围签发）。
        if path in CA_FILES:
            self._serve_ca(path)
            return
        if path.startswith('/bootstrap/'):
            self._serve_bootstrap(path)
            return
        if path in ('/', '/index.html'):
            self._send(200, HTML, 'text/html; charset=utf-8')
            return
        if path == '/approve.html':
            # 批准弹窗里的 iframe 页面：同源、同样需要登录凭据
            self._send(200, APPROVE_HTML, 'text/html; charset=utf-8')
            return
        if path == '/api/join/secret':
            # 主网络密码按需返回，不塞进 /api/state，避免页面加载时就带在响应里
            self._send(200, {'network_secret': read_network_secret()})
            return
        if path == '/api/admit/next-ip':
            # 批准弹窗打开时预填一个自动分配的组网 IP（只预览，不占用）
            r = admit_call('/api/next-ip')
            self._send(200, {'ip': r.get('ip', ''), 'cidr': r.get('cidr', ''),
                             'auto': True, 'error': r.get('error', '')})
            return
        if path == '/api/join/guest':
            # 访客接入 JSON：服务端白名单构造，只给三项公共信息。
            # 主密码 / 通行证 / 管理员密码 / 私钥一律不进这份数据，
            # 避免管理员手动拼内容时把敏感项误发给访客。
            j = read_join_cfg()
            port = os.environ.get('ACL_ADMIT_PORT', '8443')
            host = public_host() or ('' if SELF_IP in ('', '0.0.0.0') else SELF_IP)
            t = join_ticket_state()
            self._send(200, {
                'admit_url': ('https://%s:%s' % (host, port)) if host else '',
                'peer': j.get('peer', ''),
                'network_name': j.get('network_name', ''),
                'ticket': t['ticket'],
                'valid_until': t['valid_until'],
            })
            return
        if path == '/api/services/candidates':
            # 「从本机监听端口生成」的预览：只读，不改动服务清单
            self._send(200, {'candidates': service_candidates(),
                             'max_ports': MAX_PORTS})
            return
        if path == '/api/certs/status':
            # 每个服务的子 CA 签发状态；面板据此显示「已签发 / 未签发」
            out = []
            d = load()
            for s in d.get('services') or []:
                sid = BCA.safe_sid(s.get('id')) if BCA else ''
                out.append({
                    'id': s.get('id'), 'name': s.get('name'),
                    'ports': s.get('ports') or [],
                    'enabled': s.get('enabled', True),
                    'sid': sid,
                    'has_ca': bool(BCA and sid and BCA._ca_ready(sid)),
                    'has_leaf': bool(BCA and sid and os.path.isfile(
                        BCA.svc_paths(sid)['leaf_crt'])),
                })
            self._send(200, {
                'has_root_ca': bool(BCA and BCA.have_root_ca()),
                'root_ca_path': BCA.ROOT_CRT if BCA else '',
                'services': out,
            })
            return
        if path == '/api/state':
            d = load()
            if prune_expired(d):
                save(d)
                apply_rules()
                d = load()
            now = time.time()
            for r in d['rules']:
                r['expired'] = bool(r.get('expires_at') and r['expires_at'] <= now)
                r['remaining'] = (int(r['expires_at'] - now)
                                  if r.get('expires_at') and r['expires_at'] > now else None)
            admit = cached('admit', 8, lambda: admit_call('/api/admin/state'))
            nodes = cached('nodes', 8, get_nodes)
            self._send(200, {
                'mode': d['mode'],
                'rules': d['rules'],
                'services': d['services'],
                'grants': d.get('grants', {}),
                'managed': d.get('managed', {}),
                'devices': devices_payload(d, admit, nodes),
                'approved': approved_payload(d, admit, nodes),
                'default_deny_guests': DEFAULT_DENY_GUESTS,
                'join_ticket': join_ticket_state(),
                'max_ports': MAX_PORTS,
                'nodes': nodes,
                'protected': effective_protected(d),
                'presets': PRESETS,
                'exposure': cached('exposure', 10, scan_listeners),
                'guest': cached('guest', 8, guest_status),
                'admit': admit,
                'audit': recent_audit(20),
                'self_ip': SELF_IP,
                'panel_port': PORT,
                'panel_scheme': 'https' if (TLS_CERT and TLS_KEY) else 'http',
                'public_ip': public_host(),
                'iface': IFACE,
                'chain': chain_status(),
                'now': now,
                'join': read_join_cfg(),
            })
            return
        self._send(404, {'error': 'not found'})

    # ---- POST ----
    def _h_POST(self):
        if not self._guard(write=True):
            return
        path = urlparse(self.path).path
        try:
            body = self._json_body()
        except Exception:
            self._send(400, {'error': '请求体不是合法 JSON'}); return

        if path == '/api/rules':
            self._create_rule(body); return
        if path == '/api/certs/issue':
            # 为某个服务签发「专属子 CA + 站点证书」。
            # 子 CA 隔离是本方案的关键：只装被批准服务的子 CA 时，
            # 未批准服务的证书链无法补全，浏览器照样报警。
            if BCA is None:
                self._send(503, {'error': '证书模块未安装'}); return
            if not BCA.have_root_ca():
                self._send(400, {'error': '根 CA 不存在：%s。请先部署 mesh-tls 或生成根 CA。'
                                          % BCA.ROOT_CRT}); return
            d = load()
            sid_in = str(body.get('id') or '')
            svc = next((s for s in d.get('services') or []
                        if str(s.get('id')) == sid_in), None)
            if not svc:
                self._send(404, {'error': '服务不存在'}); return
            sid = BCA.safe_sid(svc.get('id'))
            scheme, host, port = req_origin(self)
            # SAN 同时带组网地址和本机回环，换访问方式也能过
            hosts = []
            for h in (SELF_IP, host, '127.0.0.1'):
                if h and h not in hosts and h != '0.0.0.0':
                    hosts.append(h)
            if not hosts:
                hosts = ['127.0.0.1']
            ok, msg = BCA.ensure_service_cert(sid, svc.get('name') or sid, hosts)
            if not ok:
                self._send(500, {'error': msg}); return
            audit(self._actor(), '签发服务证书',
                  '%s (%s)' % (svc.get('name') or sid, ','.join(hosts)))
            self._send(200, {'ok': True, 'sid': sid, 'message': msg,
                             'hosts': hosts,
                             'ca_pem': '/bootstrap/ca/%s.crt' % sid,
                             'ca_der': '/bootstrap/ca/%s.der' % sid,
                             'fullchain': '/bootstrap/ca/%s.chain.pem' % sid,
                             'key_path': BCA.svc_paths(sid)['leaf_key']})
            return
        if path == '/api/services/discover':
            self._discover_services(body); return
        if path == '/api/services':
            self._save_service(body, None); return
        if path.startswith('/api/services/'):
            self._save_service(body, path.rsplit('/', 1)[-1]); return
        if path == '/api/devices/grant':
            self._grant_device(body); return
        if path == '/api/mode':
            m = body.get('mode')
            if m not in ('blacklist', 'whitelist'):
                self._send(400, {'error': 'mode 无效'}); return
            d = load(); d['mode'] = m; save(d); apply_rules()
            audit(self._actor(), '切换模式', m)
            self._send(200, {'ok': True, 'mode': m}); return
        if path == '/api/password':
            self._change_password(body); return
        if path == '/api/network-secret':
            self._set_network_secret(body); return
        if path == '/api/protected':
            self._add_protected(body); return
        if path == '/api/guest':
            act = body.get('action')
            if act not in ('enable', 'disable', 'passwd'):
                self._send(400, {'error': 'action 无效'}); return
            ok, err, pw = guest_action(act)
            audit(self._actor(), '访客账户', '%s -> %s' % (act, 'ok' if ok else err))
            cache_clear()
            if not ok:
                self._send(500, {'error': err}); return
            self._send(200, {'ok': True, 'password': pw, 'guest': guest_status()}); return
        if path == '/api/rules/reapply':
            apply_rules()
            self._send(200, {'ok': True}); return

        if path == '/api/admit/approve':
            # 一个弹窗里一次配完：勾选的服务 / 有效期 / 常用设置。
            # 没勾选任何服务 = 只发通行证，一个端口都不放行。
            rid = str(body.get('rid') or '')
            if not rid:
                self._send(400, {'error': '缺少申请单号'}); return
            try:
                ttl = int(body.get('ttl') or 86400)
            except Exception:
                self._send(400, {'error': '有效期不合法'}); return
            if ttl < 300 or ttl > 365 * 86400:
                self._send(400, {'error': '有效期需在 5 分钟到 365 天之间'}); return

            picked = body.get('services') or []
            if not isinstance(picked, list):
                picked = []
            starred = bool(body.get('starred'))
            note = str(body.get('note') or '').strip()[:60]
            # 留空 = 让准入服务自动分配；弹窗里改过就用管理员填的
            mesh_ip_override = str(body.get('mesh_ip') or '').strip()

            # 弹窗里手填的临时端口：清单里没有也能直接放行，
            # 同时登记成一个服务，以后批准时可复用、设备列表里也能改勾选。
            extra_raw = str(body.get('extra_ports') or '').strip()
            extra_ports = []
            if extra_raw:
                extra_ports, perr = parse_ports(extra_raw)
                if perr:
                    self._send(400, {'error': '临时端口不合法：' + perr}); return

            d = load()
            prot_now = {x['ip'] for x in effective_protected(d)}
            if mesh_ip_override and mesh_ip_override in prot_now:
                self._send(400, {'error': '组网 IP %s 在保护名单中（管理员设备/服务器自身），'
                                          '保护名单永远全端口放行，不能分配给访客；请换一个 IP 再批准'
                                          % mesh_ip_override}); return
            if extra_ports:
                have = {p for s in d['services'] for p in s['ports']}
                for p in extra_ports:
                    if p in have:
                        hit = next((s for s in d['services'] if p in s['ports']), None)
                        if hit and hit['id'] not in picked:
                            picked.append(hit['id'])
                        continue
                    svc = norm_service({'id': uuid.uuid4().hex[:8],
                                        'name': '端口 %d' % p, 'ports': [p],
                                        'note': '批准时手动填写', 'origin': 'manual'})
                    d['services'].append(svc)
                    have.add(p)
                    picked.append(svc['id'])
                save(d)
                audit(self._actor(), '批准时登记临时端口',
                      ','.join(map(str, extra_ports)))

            by_id = {s['id']: s for s in d['services'] if s.get('enabled', True)}
            picked = [x for x in picked if x in by_id]
            ports = sorted({p for x in picked for p in by_id[x]['ports']})
            if len(ports) > MAX_PORTS:
                self._send(400, {'error': '勾选的服务合计 %d 个端口，超过一次最多 %d 个；'
                                          '请少勾几个服务再批准（凭据尚未签发）'
                                          % (len(ports), MAX_PORTS)}); return

            # 勾选的服务如果还没签过站点证书，这里顺手签好：
            # 否则客户端连上后拉不到子 CA，自动装证书会落空。
            if picked and BCA is not None and BCA.have_root_ca():
                hosts = [h for h in (SELF_IP, public_host(), '127.0.0.1')
                         if h and h != '0.0.0.0']
                for x in picked:
                    try:
                        BCA.ensure_service_cert(BCA.safe_sid(x), by_id[x]['name'], hosts)
                    except Exception:
                        pass

            r = admit_call('/api/approve/' + rid, 'POST',
                           {'ttl': ttl, 'mesh_ip': mesh_ip_override,
                            'granted_ports': ports,
                            # 勾选的服务 id：决定这台设备获批后能装哪些服务的证书
                            'services': picked,
                            # 服务名：客户端安装脚本里显示中文名而不是 id
                            'service_names': {x: by_id[x]['name'] for x in picked
                                              if x in by_id}})
            if not r.get('ok'):
                self._send(400, r); return

            mesh_ip = str(r.get('mesh_ip') or '').strip()
            granted = []
            if mesh_ip:
                d = load()
                # 保护名单是「永远全放行」的救援通道；分到这种地址等于绕过勾选。
                # 旧代码只清空勾选但仍登记 managed，防火墙里保护 ACCEPT 排在最前，
                # 访客实际拿到全端口 —— 这里必须整单拒绝并立即吊销刚签发的凭据。
                if mesh_ip in {x['ip'] for x in effective_protected(d)}:
                    cid_bad = str(r.get('credential_id') or '')
                    if cid_bad:
                        admit_call('/api/revoke/' + cid_bad, 'POST', {})
                    audit(self._actor(), '批准准入（保护名单冲突，已拒绝）',
                          '分配的 %s 在保护名单中，已吊销刚签发的凭据；请换 IP 重新批准' % mesh_ip)
                    cache_clear()
                    self._send(400, {'error': '分配的组网 IP %s 在保护名单中（全端口放行，'
                                              '不能给访客）。已吊销本次凭据，请重新批准并手动指定其他 IP'
                                              % mesh_ip}); return
                req = {}
                for x in ((admit_call('/api/admin/state') or {}).get('recent') or []):
                    if x.get('id') == rid:
                        req = x
                        break
                exp = time.time() + ttl
                d['managed'][mesh_ip] = {
                    'rid': rid, 'cid': str(r.get('credential_id') or ''),
                    'hostname': req.get('hostname') or '',
                    'note': note, 'starred': starred,
                    'expires_at': exp, 'approved_at': time.time(),
                }
                d.setdefault('grants', {})[mesh_ip] = {'services': picked}
                granted = sync_grant_rules(d, mesh_ip)
                save(d)
                sync_admit_ports(rid, granted)
                audit(self._actor(), '批准准入',
                      '%s → %s %s，放行端口 %s，有效期 %s%s'
                      % (rid[:8],
                         '手动指定' if r.get('mesh_ip_manual') else '自动分配',
                         mesh_ip, ','.join(map(str, granted)) or '无',
                         ('%.1f 小时' % (ttl / 3600.0)),
                         '（常用设备）' if starred else ''))
            else:
                sync_admit_ports(rid, [])   # 没分到 IP = 一个端口都不放行，别让客户端显示已放行
                audit(self._actor(), '批准准入（未分配组网 IP）',
                      '单号 %s：服务端没读到组网网段，无法按 IP 授权' % rid[:8])

            apply_rules()
            cache_clear()
            out = dict(r)
            out.update({'mesh_ip': mesh_ip, 'granted_ports': granted,
                        'services': picked,
                        'warning': r.get('warning', '')})
            if not mesh_ip:
                # 没有组网 IP 就没有 managed 记录，设备不会出现在「已准入设备」里，
                # 勾选的权限也就无处可改。这里明确告诉管理员，别让他以为批准成功了。
                out['warning'] = ('服务端没读到组网网段，这台设备拿不到固定组网 IP，'
                                  '「已准入设备」里不会出现它，权限无法勾选。'
                                  '请在部署参数里补 --mesh-cidr 后重新批准。')
            self._send(200, out); return

        if path == '/api/admit/reject':
            rid = str(body.get('rid') or '')
            r = admit_call('/api/reject/' + rid, 'POST',
                           {'reason': str(body.get('reason') or '管理员拒绝')})
            if r.get('ok'):
                audit(self._actor(), '拒绝准入', '单号 %s' % rid[:8])
                cache_clear()
            self._send(200 if r.get('ok') else 400, r); return

        if path == '/api/admit/revoke':
            cid = str(body.get('cid') or '')
            if not cid:
                self._send(400, {'error': '缺少凭据 ID'}); return
            r = admit_call('/api/revoke/' + cid, 'POST', {})
            if r.get('ok'):
                d = load()
                dropped = [ip for ip, m in (d.get('managed') or {}).items()
                           if m.get('cid') == cid]
                for ip in dropped:
                    d['managed'].pop(ip, None)
                    d.get('grants', {}).pop(ip, None)
                if dropped:
                    valid = managed_ips(d)
                    d['rules'] = [x for x in d['rules']
                                  if not (x.get('origin') == 'grant'
                                          and x.get('ip') not in valid)]
                    save(d)
                    apply_rules()
            audit(self._actor(), '吊销通行证', '%s（回收 %d 台设备授权）'
                  % (cid[:8], len(dropped) if r.get('ok') else 0))
            cache_clear()
            self._send(200 if r.get('ok') else 400, r); return

        self._send(404, {'error': 'not found'})

    # ---- PUT ----
    def _h_PUT(self):
        if not self._guard(write=True):
            return
        path = urlparse(self.path).path
        if path.startswith('/api/services/'):
            try:
                body = self._json_body()
            except Exception:
                self._send(400, {'error': '请求体不是合法 JSON'}); return
            self._save_service(body, path.rsplit('/', 1)[-1]); return
        if not path.startswith('/api/rules/'):
            self._send(404, {'error': 'not found'}); return
        rid = path.rsplit('/', 1)[-1]
        try:
            body = self._json_body()
        except Exception:
            self._send(400, {'error': '请求体不是合法 JSON'}); return
        d = load()
        prot = {x['ip'] for x in effective_protected(d)}
        for r in d['rules']:
            if r['id'] != rid:
                continue
            if r.get('origin') == 'grant':
                self._send(400, {'error': '自动授权规则由「设备与服务」里的服务勾选维护，'
                                          '不能在这里直接修改'})
                return
            if r['ip'] in prot and body.get('action') == 'deny':
                self._send(400, {'error': '该 IP 在保护名单中，不能设为禁止'}); return
            if body.get('action') in ('allow', 'deny'):
                r['action'] = body['action']
            if 'scope' in body and body['scope'] in ('all', 'only'):
                r['scope'] = body['scope']
            if 'ports' in body:
                ps, err = parse_ports(body.get('ports'))
                if err:
                    self._send(400, {'error': err}); return
                r['ports'] = ps
            if r['scope'] == 'only' and not r['ports']:
                self._send(400, {'error': '「仅指定端口」至少要填一个端口'}); return
            if 'note' in body:
                r['note'] = str(body['note']).strip()[:60]
            if 'enabled' in body:
                v = body['enabled']
                r['enabled'] = v if isinstance(v, bool) else (
                    str(v).strip().lower() in ('1', 'true', 'yes', 'on'))
            if 'ttl' in body:
                ttl = body['ttl']
                if ttl in (None, ''):
                    r['expires_at'] = None
                else:
                    try:
                        tsec = int(float(ttl))
                    except Exception:
                        self._send(400, {'error': '有效期格式不正确（应为秒数或留空）'}); return
                    if tsec <= 0:
                        self._send(400, {'error': '有效期必须大于 0；想永久有效请留空'}); return
                    r['expires_at'] = time.time() + tsec
            save(d); apply_rules()
            audit(self._actor(), '修改规则', describe(r))
            self._send(200, {'ok': True, 'rule': r}); return
        self._send(404, {'error': '规则不存在'})

    # ---- DELETE ----
    def _h_DELETE(self):
        if not self._guard(write=True):
            return
        path = urlparse(self.path).path
        if path.startswith('/api/admit/ban/'):
            ip = path.rsplit('/', 1)[-1]
            r = admit_call('/api/ban/' + ip, 'DELETE')
            audit(self._actor(), '解除封禁', ip)
            cache_clear()
            self._send(200 if r.get('ok') else 400, r); return
        if path.startswith('/api/services/'):
            self._delete_service(path.rsplit('/', 1)[-1]); return
        if path.startswith('/api/rules/'):
            rid = path.rsplit('/', 1)[-1]
            d = load()
            hit = next((r for r in d['rules'] if r['id'] == rid), None)
            if hit is not None and hit.get('origin') == 'grant':
                self._send(400, {'error': '自动授权规则由「设备与服务」里的服务勾选维护，'
                                          '要收回请取消勾选对应服务'})
                return
            before = len(d['rules'])
            gone = [r for r in d['rules'] if r['id'] == rid]
            d['rules'] = [r for r in d['rules'] if r['id'] != rid]
            if len(d['rules']) == before:
                self._send(404, {'error': '规则不存在'}); return
            save(d); apply_rules()
            audit(self._actor(), '删除规则', describe(gone[0]) if gone else rid)
            self._send(200, {'ok': True}); return
        if path.startswith('/api/protected/'):
            ip = path.rsplit('/', 1)[-1]
            d = load()
            before = len(d['protected'])
            d['protected'] = [x for x in d['protected'] if x.get('ip') != ip]
            if len(d['protected']) == before:
                self._send(404, {'error': '该 IP 不是手动添加的保护项'}); return
            save(d); apply_rules()
            audit(self._actor(), '移出保护', ip)
            self._send(200, {'ok': True}); return
        self._send(404, {'error': 'not found'})

    # ---- 业务：服务清单 ----
    def _save_service(self, body, sid):
        d = load()
        name = str(body.get('name') or '').strip()[:40]
        ps, err = parse_ports(body.get('ports'))
        if err:
            self._send(400, {'error': err}); return
        if not ps:
            self._send(400, {'error': '一个服务至少要有一个端口'}); return
        if not name:
            self._send(400, {'error': '给这个服务起个名字，方便以后勾选'}); return
        if sid:
            hit = next((s for s in d['services'] if s['id'] == sid), None)
            if not hit:
                self._send(404, {'error': '服务不存在'}); return
            hit.update({'name': name, 'ports': ps,
                        'note': str(body.get('note') or '').strip()[:60]})
            if 'enabled' in body:
                hit['enabled'] = bool(body['enabled'])
            norm_service(hit)
            svc = hit
        else:
            svc = norm_service({'id': uuid.uuid4().hex[:8], 'name': name,
                                'ports': ps,
                                'note': str(body.get('note') or '').strip()[:60],
                                'enabled': True})
            d['services'].append(svc)
        save(d)
        if sid:
            # 服务改了端口或被停用：所有勾了它的设备必须立刻重算 ET_ACL 与客户端权限视图，
            # 否则停用的服务端口仍对访客放行。
            d2 = load()
            changed_ips = [ip for ip, g in (d2.get('grants') or {}).items()
                           if sid in (g.get('services') or [])]
            if changed_ips:
                names = {s['id']: s['name'] for s in d2['services']}
                synced = []
                for ip in changed_ips:
                    ps2 = sync_grant_rules(d2, ip)
                    g2 = (d2.get('grants') or {}).get(ip) or {}
                    synced.append((ip, ps2, g2))
                save(d2)
                apply_rules()
                d = d2
                for ip, ps2, g2 in synced:
                    rid2 = ((d2.get('managed') or {}).get(ip) or {}).get('rid')
                    sync_admit_ports(rid2, ps2, g2.get('services'),
                                     {x: names.get(x, x) for x in (g2.get('services') or [])})
                audit(self._actor(), '服务变更联动授权',
                      '%s 影响 %d 台设备的放行端口' % (svc['name'], len(changed_ips)))
        audit(self._actor(), '维护服务清单', '%s → %s' % (svc['name'], svc['ports']))
        cache_clear()
        self._send(200, {'ok': True, 'service': svc, 'services': d['services']})

    def _discover_services(self, body):
        """把管理员在预览里勾选（或手填）的端口加入服务清单。

        不支持空列表全量导入：那样会把 8443 / 11010 / hbbs 等基础设施端口
        一股脑塞进清单，反而把真正要放行的业务端口淹没。
        """
        wanted = body.get('ports') or []
        if isinstance(wanted, str):
            wanted, err = parse_ports(wanted)
            if err:
                self._send(400, {'error': err}); return
        wanted = [int(p) for p in wanted if str(p).isdigit()
                  and 1 <= int(p) <= 65535]
        if not wanted:
            self._send(400, {'error': '先在预览里勾选要加入的端口，或填自定义端口'}); return
        names = body.get('names') or {}
        if not isinstance(names, dict):
            names = {}
        d = load()
        have = {p for s in d['services'] for p in s['ports']}
        added = []
        for p in dict.fromkeys(wanted):          # 去重且保持顺序
            if p in have:
                continue
            name = str(names.get(str(p)) or '').strip()[:40]
            svc = norm_service({'id': uuid.uuid4().hex[:8],
                                'name': name or ('端口 %d' % p), 'ports': [p],
                                'note': '服务清单维护', 'origin': 'discover'})
            d['services'].append(svc)
            have.add(p)
            added.append(svc)
        save(d)
        audit(self._actor(), '维护服务清单',
              '新增 %d 个端口：%s' % (len(added),
                                    ','.join(str(s['ports'][0]) for s in added)))
        self._send(200, {'ok': True, 'added': len(added), 'services': d['services']})

    def _delete_service(self, sid):
        d = load()
        before = len(d['services'])
        gone = [s for s in d['services'] if s['id'] == sid]
        d['services'] = [s for s in d['services'] if s['id'] != sid]
        if len(d['services']) == before:
            self._send(404, {'error': '服务不存在'}); return
        # 从所有设备的勾选里摘掉它，并重算自动放行规则
        for ip, g in (d.get('grants') or {}).items():
            g['services'] = [x for x in (g.get('services') or []) if x != sid]
        affected = []
        names = {s['id']: s['name'] for s in d['services']}
        for ip in list((d.get('grants') or {}).keys()):
            ps2 = sync_grant_rules(d, ip)
            affected.append((ip, ps2, (d.get('grants') or {}).get(ip) or {}))
        save(d); apply_rules()
        for ip, ps2, g2 in affected:
            rid2 = ((d.get('managed') or {}).get(ip) or {}).get('rid')
            sync_admit_ports(rid2, ps2, g2.get('services'),
                             {x: names.get(x, x) for x in (g2.get('services') or [])})
        audit(self._actor(), '删除服务', (gone[0]['name'] if gone else sid))
        cache_clear()
        self._send(200, {'ok': True, 'services': d['services']})

    def _grant_device(self, body):
        """设备列表里改勾选（批准弹窗之后也能随时调整）。"""
        ip = str(body.get('ip') or '').strip()
        picked = body.get('services') or []
        if not isinstance(picked, list):
            picked = []
        try:
            ipaddress.IPv4Address(ip)
        except Exception:
            self._send(400, {'error': 'IP 格式不正确'}); return
        d = load()
        if ip in {x['ip'] for x in effective_protected(d)}:
            self._send(400, {'error': '该地址在保护名单中（本来就全端口放行），'
                                      '请先把它移出保护名单再授权'}); return
        if ip not in (d.get('managed') or {}):
            # 兼容旧版本批准时没拿到组网 IP 的历史单：这类设备从来没有登记进
            # managed，权限一直改不了。允许从准入服务找回它的有效期与凭据，
            # 就地补登记，再走正常授权流程。
            rid = str(body.get('rid') or '').strip()
            adm = cached('admit', 8, lambda: admit_call('/api/admin/state')) or {}
            src = next((x for x in (adm.get('recent') or [])
                        if x.get('id') == rid and x.get('status') == 'approved'), None)
            if not src:
                self._send(400, {'error': '这台设备不在已准入列表里，请先批准申请'}); return
            real_ip = str(src.get('mesh_ip') or '').strip()
            if real_ip != ip:
                # 不校验的话可以把 A 设备的凭据授权登记到 B 地址上，绕过权限边界
                self._send(400, {'error': '单号 %s 对应的组网 IP 是 %s，不是 %s；'
                                          '不能把一台设备的授权登记到另一个地址'
                                          % (rid[:8], real_ip or '（未分配）', ip)})
                return
            d.setdefault('managed', {})[ip] = {
                'rid': rid, 'cid': str(src.get('credential_id') or ''),
                'hostname': src.get('hostname') or '',
                'note': str(body.get('note') or '').strip()[:60],
                'starred': False,
                'expires_at': src.get('expires_at') or (time.time() + 86400),
                'approved_at': time.time(),
            }
            audit(self._actor(), '补登记已准入设备', '%s（单号 %s）' % (ip, rid[:8]))
        by_id = {s['id']: s for s in d['services'] if s.get('enabled', True)}
        picked = [x for x in picked if x in by_id]
        ports = sorted({p for x in picked for p in by_id[x]['ports']})
        if len(ports) > MAX_PORTS:
            self._send(400, {'error': '合计 %d 个端口，超过一次最多 %d 个'
                                      % (len(ports), MAX_PORTS)}); return
        d.setdefault('grants', {})[ip] = {'services': picked}
        sync_grant_rules(d, ip)
        save(d); apply_rules()
        sync_admit_ports((d.get('managed') or {}).get(ip, {}).get('rid'), ports,
                         picked, {x: by_id[x]['name'] for x in picked})
        audit(self._actor(), '调整设备授权',
              '%s → %s' % (ip, ','.join(map(str, ports)) or '全部端口拒绝'))
        self._send(200, {'ok': True, 'granted_ports': ports,
                         'grants': d['grants']})

    # ---- 业务 ----
    def _create_rule(self, body):
        ip = str(body.get('ip') or '').strip()
        try:
            ipaddress.IPv4Address(ip)
        except Exception:
            self._send(400, {'error': 'IP 格式不正确'}); return
        action = body.get('action')
        if action not in ('allow', 'deny'):
            self._send(400, {'error': '动作无效'}); return
        scope = body.get('scope') or ('only' if body.get('ports') else 'all')
        if scope not in ('all', 'only'):
            self._send(400, {'error': '范围无效'}); return
        ps, err = parse_ports(body.get('ports'))
        if err:
            self._send(400, {'error': err}); return
        if scope == 'only' and not ps:
            self._send(400, {'error': '「仅指定端口」至少要填一个端口'}); return

        d = load()
        prot = {x['ip'] for x in effective_protected(d)}
        if action == 'deny' and ip in prot:
            self._send(400, {'error': '该 IP 在保护名单中（管理端 / 服务器自身），'
                                      '封禁它会导致你自己失去访问，已拒绝'}); return
        if (action == 'allow' and scope == 'all' and not body.get('confirm_full')
                and ip in managed_ips(d)):
            # 访客设备「勾选才放行」是硬约束；一键允许全部端口必须显式确认
            self._send(400, {'error': '该 IP 是已准入访客设备，默认只放行「设备与服务」里'
                                      '勾选的服务。确需放行全部端口请显式确认（confirm_full），'
                                      '或改在「设备与服务」里勾选对应服务'}); return
        same = next((r for r in d['rules']
                     if r['ip'] == ip and r['action'] == action and
                     r.get('scope') == scope and sorted(r.get('ports') or []) == sorted(ps)
                     and r.get('enabled', True) and
                     (not r.get('expires_at') or r['expires_at'] > time.time())), None)
        if same:
            # 幂等：重复点同一个按钮不算错误，直接告诉前端“已经是这个状态”
            self._send(200, {'ok': True, 'rule': same, 'unchanged': True}); return

        # 「全部端口允许 / 禁止」是互斥的总开关：允许全部端口时清掉该 IP 旧的禁止规则，
        # 否则 deny 排在 allow 前面，页面上看着“已允许”实际仍然被封；
        # 禁止全部端口时也清掉旧的允许规则，避免删掉封禁后又意外复活旧放行。
        cleared = []
        if scope == 'all':
            keep = []
            for r in d['rules']:
                if r['ip'] == ip and r['action'] != action and r.get('enabled', True) and not (
                        r.get('origin') == 'grant'):
                    cleared.append(r)
                else:
                    keep.append(r)
            d['rules'] = keep

        rule = norm_rule({
            'id': uuid.uuid4().hex[:8], 'ip': ip, 'action': action, 'scope': scope,
            'ports': ps, 'note': str(body.get('note') or '').strip()[:60],
            'enabled': True,
            'expires_at': (time.time() + int(body['ttl'])) if body.get('ttl') else None,
            'created_at': time.time(),
        })
        d['rules'].append(rule)
        save(d); apply_rules()
        audit(self._actor(), '新增规则', describe(rule))
        if cleared:
            audit(self._actor(), '快速' + ('允许' if action == 'allow' else '禁止'),
                  '%s 覆盖了 %d 条相反的旧规则' % (ip, len(cleared)))
        self._send(200, {'ok': True, 'rule': rule, 'unchanged': False,
                         'cleared': len(cleared)})

    def _add_protected(self, body):
        ip = str(body.get('ip') or '').strip()
        try:
            ipaddress.IPv4Address(ip)
        except Exception:
            self._send(400, {'error': 'IP 格式不正确'}); return
        d = load()
        if ip in managed_ips(d):
            self._send(400, {'error': '该地址是已准入访客设备的组网 IP，加入保护名单会让它'
                                      '全端口放行、绕过勾选授权；已拒绝'}); return
        if any(x.get('ip') == ip for x in d['protected']):
            self._send(400, {'error': '已在保护名单'}); return
        d['protected'].append({'ip': ip, 'note': str(body.get('note') or '')[:60],
                               'added': time.time()})
        save(d); apply_rules()
        audit(self._actor(), '加入保护', ip)
        self._send(200, {'ok': True})

    def _set_network_secret(self, body):
        if not body.get('confirm'):
            self._send(400, {'error': '请先确认「所有固定设备都要同步改密码」再提交'}); return
        ok, msg = set_network_secret(str(body.get('secret') or ''),
                                     bool(body.get('restart')))
        if not ok:
            self._send(400, {'error': msg}); return
        audit(self._actor(), '变更网络主密码',
              '重启生效=%s' % ('是' if body.get('restart') else '否'))
        cache_clear()
        self._send(200, {'ok': True, 'message': msg})

    def _change_password(self, body):
        old = str(body.get('old') or '')
        new = str(body.get('new') or '')
        if len(new) < 8:
            self._send(400, {'error': '新密码至少 8 位'}); return
        if new == old:
            self._send(400, {'error': '新旧密码相同'}); return
        try:
            cfg = json.load(open(CRED, encoding='utf-8'))
        except Exception:
            self._send(500, {'error': '凭据文件读取失败'}); return
        if not hmac.compare_digest(str(cfg.get('pass') or '').encode('utf-8'),
                                   old.encode('utf-8')):
            self._send(400, {'error': '当前密码不正确'}); return
        cfg['pass'] = new
        tmp = CRED + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CRED)
        audit(self._actor(), '修改面板密码', '')
        self._send(200, {'ok': True})


def parse_ports(v):
    """接受 '22,8223' / [22, 8223] / '22 8223'，做范围与数量校验"""
    if v is None or v == '':
        return [], None
    if isinstance(v, str):
        raw = re.split(r'[,\s;]+', v.strip())
    elif isinstance(v, (list, tuple)):
        raw = list(v)
    else:
        return [], '端口格式不正确'
    ps = []
    for x in raw:
        x = str(x).strip()
        if not x:
            continue
        if not x.isdigit():
            return [], '端口必须是数字：%s' % x
        n = int(x)
        if not 1 <= n <= 65535:
            return [], '端口超出范围：%d' % n
        ps.append(n)
    ps = sorted(set(ps))
    if len(ps) > MAX_PORTS:
        return [], '一次最多 %d 个端口' % MAX_PORTS
    return ps, None


def describe(r):
    if r.get('scope') == 'only':
        scope = '端口 ' + ','.join(str(p) for p in r.get('ports') or [])
    else:
        scope = '全部端口'
    return '%s %s %s' % (r.get('ip'), '允许' if r.get('action') == 'allow' else '禁止', scope)


try:
    HTML = open(HTML_PATH, encoding='utf-8').read()
except Exception:
    HTML = '<h1>index.html 未找到，请检查 ACL_HTML 环境变量</h1>'
try:
    APPROVE_HTML = open(APPROVE_HTML_PATH, encoding='utf-8').read()
except Exception:
    APPROVE_HTML = '<h1>approve.html 未找到，请重新部署面板</h1>'


_last_exp_sig = {'v': None}


def reconcile_once():
    """回收过期/吊销的授权，并在有规则到期时重建防火墙 —— 不依赖页面刷新。"""
    with _lock:
        d = load()
        changed = prune_expired(d)
        if changed:
            save(d)
        now = time.time()
        exp = tuple(sorted(r['id'] for r in d['rules']
                           if r.get('enabled', True) and r.get('expires_at')
                           and r['expires_at'] <= now))
    if changed or _last_exp_sig['v'] != exp:
        apply_rules()
        _last_exp_sig['v'] = exp
    return changed


def reconcile_loop():
    while True:
        time.sleep(5)
        try:
            reconcile_once()
        except Exception as e:
            sys.stderr.write('[et-acl] reconcile: %r\n' % (e,))


if __name__ == '__main__':
    # 启动时重算证书路径：环境变量可能晚于模块 import 生效
    if BCA is not None:
        BCA.refresh_paths()
    try:
        with _lock:
            d = load()
            now = time.time()
            d['rules'] = [r for r in d['rules']
                          if not (r.get('expires_at') and r['expires_at'] <= now)]
            prune_expired(d)
            save(d)
        apply_rules()
        _last_exp_sig['v'] = ()
    except Exception as e:
        print('初始化失败: %s' % e, file=sys.stderr)
    threading.Thread(target=reconcile_loop, name='et-acl-reconcile',
                     daemon=True).start()
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True
    _cert = os.environ.get('ACL_TLS_CERT', '')
    _key = os.environ.get('ACL_TLS_KEY', '')
    if _cert and _key and os.path.exists(_cert) and os.path.exists(_key):
        import ssl
        _ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        _ctx.load_cert_chain(_cert, _key)
        _ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv.socket = _ctx.wrap_socket(srv.socket, server_side=True,
                                      do_handshake_on_connect=False)
        srv.socket.settimeout(15)
        print('et-acl 监听 https://%s:%d' % (BIND, PORT))
    else:
        print('et-acl 监听 http://%s:%d' % (BIND, PORT))
    srv.serve_forever()
