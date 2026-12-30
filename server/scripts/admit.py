#!/usr/bin/env python3
"""EasyTier 准入审批服务

对外：持有者提交申请 → 管理员审批 → 签发临时凭据 + 自动分配组网 IP → 申请人入网
关键点：
  · 申请人全程拿不到主网络密码，只拿到一张可吊销的短期通行证。
  · 组网 IP 由服务端从自身网段自动分配，管理员和访客都不用手填；
    随通行证一起下发，客户端据此固定自己的虚拟地址，面板按这个地址做端口授权。
  · 批准 ≠ 放行端口。端口一律默认拒绝，由管理员在 8899 面板勾选服务后才放行。
"""
import os
import re
import json
import ssl
import hmac
import hashlib
import time
import uuid
import base64
import subprocess
import tempfile
import threading
import traceback
import ipaddress
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# 证书分发与安装脚本生成：与本文件同目录（部署脚本会装两份）
sys_path = os.path.dirname(os.path.abspath(__file__))
if sys_path not in os.sys.path:
    os.sys.path.insert(0, sys_path)
try:
    import bootstrap_cert as BCA
except Exception:
    BCA = None

DATA = os.environ.get('ADMIT_DATA', '/opt/et-admit/data.json')
CRED = os.environ.get('ADMIT_CRED', '/etc/et-acl/cred')
CERT = os.environ.get('ADMIT_CERT', '/opt/et-admit/cert.pem')
KEY = os.environ.get('ADMIT_KEY', '/opt/et-admit/key.pem')
PORT = int(os.environ.get('ADMIT_PORT', '8443'))
BIND = os.environ.get('ADMIT_BIND', '0.0.0.0')
CLI = '/usr/local/bin/easytier-cli'
ET_TOML = os.environ.get('ADMIT_ET_TOML', '/etc/easytier/easytier.toml')
MESH_IFACE = os.environ.get('ADMIT_MESH_IFACE', 'tun0')
# 可选：服务器没在 toml 里写 ipv4 时，用这个 CIDR 明确指定可分配网段
MESH_CIDR_OVERRIDE = os.environ.get('ADMIT_MESH_CIDR', '').strip()
SELF_IP_OVERRIDE = os.environ.get('ADMIT_SELF_IP', '').strip()
# 访客接入 JSON 里的时变票据：与 8899 面板共用同一个密钥与轮换周期
JOIN_KEY_PATH = os.environ.get('ADMIT_JOIN_KEY', '/etc/et-acl/join.key')
JOIN_PERIOD = max(60, int(os.environ.get('ADMIT_JOIN_PERIOD', '600')))
# 申请单等待上限：管理员一直没点「同意」，这张单子就自动作废。
# 过期后管理员不能补批，必须重新发一份接入信息给对方、由对方重新申请。
PENDING_TTL = max(60, min(7 * 86400,
                          int(os.environ.get('ADMIT_PENDING_TTL', '600'))))

MAX_REQ = 10            # 同一来源 IP 在窗口内最多申请次数
WINDOW = 24 * 3600      # 计数窗口
BAN_SECONDS = 24 * 3600  # 触发后封禁时长
# 只有明确放在反向代理后面时才信任 X-Real-IP / CF-Connecting-IP，
# 否则任何人都能伪造头绕过限流（直连场景必须用 socket 地址）
TRUST_PROXY = os.environ.get('ADMIT_TRUST_PROXY', '0') == '1'

# 证书目录：与面板共用同一套根 CA / 子 CA
CA_DIR = (os.environ.get('ADMIT_CA_DIR')
          or os.environ.get('BOOTSTRAP_CA_DIR')
          or '/srv/ca')
PANEL_URL = os.environ.get('ADMIT_PANEL_URL', '')


def boot_origin(handler):
    """从请求推导 (scheme, host, port)，不写死任何地址。"""
    h = handler.headers
    scheme = 'https'
    fwd = (h.get('X-Forwarded-Proto') or '').strip().lower()
    if fwd in ('http', 'https'):
        scheme = fwd
    host = (h.get('X-Forwarded-Host') or h.get('Host') or '').strip()
    if not host:
        host = SELF_IP_OVERRIDE or '127.0.0.1'
    port = PORT
    if host.count(':') == 1:
        host, p = host.rsplit(':', 1)
        if p.isdigit():
            port = int(p)
    return scheme, host, port


def granted_sids(rec):
    """该申请单获批时勾选的服务 id 列表。

    只有这些服务的子 CA 会下发给这台设备 —— 这就是「按批准范围给证书」。
    granted_services 由面板批准时写入；老数据没有这个字段时退回空，
    表示只给根 CA（或什么都不给，由 mode 决定）。
    """
    raw = rec.get('granted_services')
    out = []
    if isinstance(raw, list):
        for x in raw:
            sid = BCA.safe_sid(x) if BCA else ''
            if sid and sid not in out:
                out.append(sid)
    return out

_lock = threading.RLock()


def now():
    return time.time()


def join_secret():
    try:
        return open(JOIN_KEY_PATH, 'rb').read().strip()
    except Exception:
        return b''


def ticket_valid(ticket):
    """接入信息每 JOIN_PERIOD 秒换一次；容忍上一个窗口，避免刚跨窗口就失效。"""
    key = join_secret()
    if not key:
        # 密钥缺失属于部署异常：fail-closed，不能因为缺文件就放行任意票据
        return False
    if not ticket:
        return False
    step = int(now() // JOIN_PERIOD)
    for s in (step, step - 1):
        want = hmac.new(key, ('easylink-join|%d' % s).encode(),
                        hashlib.sha256).hexdigest()[:16]
        if hmac.compare_digest(str(ticket), want):
            return True
    return False


def default_data():
    return {'requests': {}, 'bans': {}, 'attempts': {}}


class DataCorrupt(RuntimeError):
    pass


def load():
    """读取数据文件。

    文件不存在 = 首次启动，返回默认结构。
    文件存在但解析失败 = 数据损坏：先备份一份 .corrupt-* 再抛错，
    绝不能静默返回空数据 —— 否则下一次 save() 会把全部申请单/封禁记录覆盖掉。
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
        raise DataCorrupt('准入数据文件损坏：%s' % e)
    if not isinstance(d, dict):
        raise DataCorrupt('准入数据文件顶层不是对象')
    for k, v in default_data().items():
        if not isinstance(d.get(k), dict):
            d[k] = v
    return d


def save(d):
    """原子写：同目录唯一临时文件 + fsync + os.replace，避免并发/半截写入。

    调用方必须持有 _lock。"""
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


def expire_pending(d, do_save=True):
    """把超时未处理的申请单标记为 expired（返回是否有改动）。

    只靠客户端本地等 10 分钟是不够的：服务端不设期限的话，管理员隔几天
    回来点「同意」照样能给一张早就没人等的设备签发通行证。这里统一收口，
    /api/status、/api/approve、/api/admin/state 都会先调用它。
    """
    t = now()
    changed = False
    for r in d['requests'].values():
        if r.get('status') != 'pending':
            continue
        until = r.get('pending_until')
        if until is None:
            # 旧版本的历史数据没有截止时间，按创建时间补算，避免永远挂着
            until = float(r.get('created') or t) + PENDING_TTL
            r['pending_until'] = until
            changed = True
        if until <= t:
            r['status'] = 'expired'
            r['expired_reason'] = 'pending_timeout'
            r['expired_at'] = t
            changed = True
    if changed and do_save:
        save(d)
    return changed


def sh(args, timeout=20):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        class R:
            returncode = 1
            stdout = ''
            stderr = str(e)
        return R()


def gen_credential(ttl, groups='guest'):
    """调用 easytier-cli 签发临时凭据"""
    args = [CLI, 'credential', 'generate', '--ttl', str(int(ttl))]
    if groups:
        args += ['--groups', groups]
    r = sh(args)
    if r.returncode != 0:
        return None, (r.stderr or r.stdout or '签发失败').strip()[:200]
    cid = secret = ''
    for line in r.stdout.splitlines():
        s = line.strip()
        if s.startswith('credential_id:'):
            cid = s.split(':', 1)[1].strip()
        elif s.startswith('credential_secret:'):
            secret = s.split(':', 1)[1].strip()
    if not cid or not secret:
        return None, '无法解析签发结果'
    return {'id': cid, 'secret': secret}, None


def revoke_credential(cid):
    r = sh([CLI, 'credential', 'revoke', cid])
    return r.returncode == 0, (r.stderr or r.stdout).strip()[:160]


def list_credentials():
    r = sh([CLI, 'credential', 'list'])
    out = []
    if r.returncode != 0:
        return out
    for line in r.stdout.splitlines():
        if not line.startswith('│'):
            continue
        c = [x.strip() for x in line.strip('│').split('│')]
        if len(c) < 4 or c[0] in ('ID',) or set(c[0]) <= {'─', ' '}:
            continue
        out.append({'id': c[0], 'groups': c[1], 'relay': c[2],
                    'reusable': c[3], 'expiry': c[4] if len(c) > 4 else ''})
    return out


# ---------------- 组网 IP 自动分配 ----------------
def _toml_ipv4():
    """服务器在 easytier.toml 里写死的静态地址，如 10.10.10.1/24。"""
    try:
        for line in open(ET_TOML, encoding='utf-8'):
            m = re.match(r'^\s*ipv4\s*=\s*["\']([^"\']+)', line)
            if m:
                return m.group(1).strip()
    except Exception:
        pass
    return ''


def _iface_cidr():
    """toml 没写静态地址时，从组网网卡实时读（含掩码）。"""
    r = sh(['ip', '-4', '-o', 'addr', 'show', MESH_IFACE], timeout=8)
    m = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+/\d+)', r.stdout or '')
    return m.group(1) if m else ''


def mesh_network():
    """推导可分配网段：显式环境变量 > toml 静态地址 > 组网网卡 > 都不行就返回 None"""
    raw = MESH_CIDR_OVERRIDE or _toml_ipv4() or _iface_cidr()
    if not raw:
        return None, ''
    if '/' not in raw:
        raw += '/24'
    try:
        net = ipaddress.IPv4Network(raw, strict=False)
        if net.prefixlen > 30 or net.num_addresses < 4:
            return None, ''
        self_ip = str(ipaddress.IPv4Address(raw.split('/')[0]))
        return net, self_ip
    except Exception:
        return None, ''


def online_peer_ips():
    """把当前在线节点的地址也排除掉，避免分配出冲突 IP。"""
    r = sh([CLI, 'peer'], timeout=8)
    out = set()
    for x in re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', r.stdout or ''):
        try:
            ipaddress.IPv4Address(x)
            out.add(x)
        except Exception:
            pass
    return out


def _ip_priority(net, n, key):
    """给候选尾号算一个稳定的伪随机优先级（HMAC-SHA256，输出当大整数）。

    · 稳定：同一 net + 尾号 + 密钥，任何时间/进程算出来都一样，
      所以「预览 next-ip」和「真正批准」拿到的是同一个地址，不会漂移。
    · 分散：不同尾号的优先级均匀铺开，分配出来的 IP 在整个网段里跳跃，
      不再 .2/.3/.4 连号；别人拿到一个地址也推不出下一个是多少。
    · 不可预测：密钥是部署时随机生成的 join.key，外部拿不到，
      无法靠枚举算出地址池顺序去扫保护名单。
    """
    msg = ('mesh-ip|%s|%d' % (net.network_address, n)).encode()
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    digest = digest[:8]
    n2 = 0
    for b in digest:
        n2 = (n2 << 8) | b
    return n2


def allocate_mesh_ip(d):
    """从服务器网段里挑一个没被占用的地址，返回 (ip, cidr)。

    排除：服务器自身、在线节点、仍在有效期内的已分配地址、网络号/广播地址。
    凭据过期或被吊销后地址自动回到池子里复用，不会无限膨胀。

    策略：不是顺序找第一个空位，而是按 _ip_priority 的散列序在所有空闲
    尾号里挑优先级最高的那个 —— 尾号分散、非连号，但同一状态结果可复现。
    """
    net, self_ip = mesh_network()
    if not net:
        return '', ''
    used = {str(net.network_address), str(net.broadcast_address)}
    if SELF_IP_OVERRIDE:
        used.add(SELF_IP_OVERRIDE)
    if self_ip:
        used.add(self_ip)
    used |= online_peer_ips()
    t = now()
    for r in d['requests'].values():
        ip = r.get('mesh_ip') or ''
        if not ip or r.get('status') != 'approved':
            continue
        exp = r.get('expires_at')
        if r.get('released') or (exp and exp <= t):
            continue
        used.add(ip)
    lo = int(net.network_address) + 2      # .1 留给服务器自己
    hi = int(net.broadcast_address) - 1
    key = join_secret() or b'easytier-ip-fallback'
    free = [n for n in range(lo, hi + 1)
            if str(ipaddress.IPv4Address(n)) not in used]
    if not free:
        return '', str(net)
    # 散列序里最靠前的空闲尾号；priority 相同时用尾号本身兜底保证全序
    n = min(free, key=lambda x: (_ip_priority(net, x, key), x))
    return str(ipaddress.IPv4Address(n)), '%s/%d' % (net.network_address, net.prefixlen)


def validate_manual_ip(d, ip, net=None, self_ip=''):
    """管理员在批准弹窗里手动改了组网 IP 时，签发凭据前先校验，避免地址撞车。"""
    try:
        addr = ipaddress.IPv4Address(ip)
    except Exception:
        return '组网 IP 格式不对：%s' % ip
    if net:
        if addr not in net:
            return '组网 IP %s 不在服务器网段 %s 内' % (ip, net)
        if addr in (net.network_address, net.broadcast_address):
            return '组网 IP 不能是网络号或广播地址'
    if self_ip and ip == self_ip:
        return '组网 IP 不能和服务器自己相同（%s）' % ip
    if ip in online_peer_ips():
        return '组网 IP %s 已被当前在线节点占用' % ip
    t = now()
    for r in d['requests'].values():
        if (r.get('status') == 'approved' and not r.get('released')
                and r.get('mesh_ip') == ip
                and (not r.get('expires_at') or r['expires_at'] > t)):
            return '组网 IP %s 已分配给另一张有效通行证' % ip
    return ''


def release_credential_ip(d, cid):
    """吊销 / 拒绝时把地址放回池子，同时让面板能据此回收授权规则。"""
    changed = False
    for r in d['requests'].values():
        if r.get('credential_id') != cid:
            continue
        r['released'] = True
        r['expires_at'] = min(r.get('expires_at') or now(), now())
        changed = True
    return changed


class Handler(BaseHTTPRequestHandler):
    server_version = 'et-admit/1.0'
    timeout = 30          # 单连接读写超时，防慢连接长期占用线程

    def log_message(self, fmt, *args):
        pass

    # ---------- 基础 ----------
    def _ip(self):
        if TRUST_PROXY:
            fwd = (self.headers.get('CF-Connecting-IP')
                   or self.headers.get('X-Real-IP'))
            if fwd:
                return fwd.strip()
        return self.client_address[0]

    def _send(self, code, body):
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except Exception:
            return {}
        if not n or n > 8192:
            return {}
        try:
            d = json.loads(self.rfile.read(n).decode('utf-8'))
        except Exception:
            return {}
        return d if isinstance(d, dict) else {}

    def _is_admin(self):
        try:
            with open(CRED, encoding='utf-8') as f:
                cfg = json.load(f)
            want = 'Basic ' + base64.b64encode(
                ('%s:%s' % (cfg['user'], cfg['pass'])).encode()).decode()
            got = self.headers.get('Authorization') or ''
            return hmac.compare_digest(got.encode('utf-8'), want.encode('utf-8'))
        except Exception:
            return False

    def _err500(self, e):
        sys.stderr.write('[et-admit] %s %s -> %r\n%s\n' % (
            getattr(self, 'command', '?'), getattr(self, 'path', '?'), e,
            traceback.format_exc()))
        try:
            self._send(500, {'error': '服务端内部错误：%s' % str(e)[:120]})
        except Exception:
            pass

    # ---------- 限流 ----------
    def _check_limit(self, ip):
        with _lock:
            d = load()
            t = now()
            bans = d['bans']
            b = bans.get(ip)
            if b and b.get('until', 0) > t:
                return False, '该地址已被暂时封禁，%d 分钟后恢复' % int((b['until'] - t) / 60)
            if b and b.get('until', 0) <= t:
                bans.pop(ip, None)

            arr = [x for x in (d['attempts'].get(ip) or []) if t - x < WINDOW]
            if len(arr) >= MAX_REQ:
                bans[ip] = {'until': t + BAN_SECONDS, 'count': len(arr), 'at': t}
                d['attempts'][ip] = arr
                save(d)
                return False, '申请次数超过 %d 次，已封禁 %d 小时' % (MAX_REQ, BAN_SECONDS // 3600)

            arr.append(t)
            d['attempts'][ip] = arr
            save(d)
            return True, ''

    # ---------- 路由 ----------
    def do_POST(self):
        try:
            self._route_post()
        except Exception as e:
            self._err500(e)

    def do_GET(self):
        try:
            self._route_get()
        except Exception as e:
            self._err500(e)

    def do_DELETE(self):
        try:
            self._route_delete()
        except Exception as e:
            self._err500(e)

    def _route_post(self):
        p = urlparse(self.path).path

        if p == '/api/apply':
            self._apply(); return

        if not self._is_admin():
            self._send(401, {'error': 'unauthorized'}); return

        if p.startswith('/api/approve/'):
            self._approve(p.rsplit('/', 1)[-1]); return
        if p.startswith('/api/reject/'):
            self._reject(p.rsplit('/', 1)[-1]); return
        if p == '/api/perm':
            # 面板把「这台设备当前被放行的端口」同步过来，供客户端自查。
            # 只是权限快照，不含任何服务名 / 备注 / 其他人的信息。
            body = self._body()
            rid = str(body.get('rid') or '')
            ports = body.get('ports') or []
            if not isinstance(ports, list):
                ports = []
            ports = sorted({int(x) for x in ports
                            if str(x).isdigit() and 1 <= int(x) <= 65535})[:32]
            svcs = body.get('services')
            svcs_out = None
            names_out = None
            if isinstance(svcs, list):
                svcs_out = [str(x) for x in svcs if str(x).strip()][:32]
                nm = body.get('service_names') or {}
                if not isinstance(nm, dict):
                    nm = {}
                names_out = {str(k): str(v)[:40] for k, v in nm.items()
                             if str(k) in svcs_out}
            with _lock:
                d = load()
                r = d['requests'].get(rid)
                if not r:
                    self._send(404, {'error': '申请不存在'}); return
                # 未分配组网 IP（没读到网段）时不保留端口快照，避免客户端按
                # 一个不存在的授权去访问
                r['granted_ports'] = ports if r.get('mesh_ip') else []
                if svcs_out is not None:
                    r['granted_services'] = svcs_out
                    r['granted_service_names'] = names_out or {}
                save(d)
            self._send(200, {'ok': True, 'ports': r['granted_ports'],
                             'services': granted_sids(r)}); return
        if p.startswith('/api/revoke/'):
            cid = p.rsplit('/', 1)[-1]
            ok, msg = revoke_credential(cid)
            if ok:
                with _lock:
                    d = load()
                    if release_credential_ip(d, cid):
                        save(d)
            self._send(200 if ok else 500, {'ok': ok, 'message': msg}); return
        self._send(404, {'error': 'not found'})

    def _route_get(self):
        p = urlparse(self.path).path

        # 获批后自助拉证书与安装脚本：凭 rid 访问，不要求管理员密码。
        # 只吐公开信息（CA 证书、脚本），且严格限定在该单获批的服务范围内。
        if p.startswith('/api/bootstrap/'):
            self._bootstrap(p); return

        # 本服务只有 API、没有网页界面；给浏览器 / 监控一个免认证的自检页，
        # 否则直接打开 https://<IP>:8443/ 会看到 401，被误判成「服务挂了」。
        if p in ('/', '/health'):
            self._send(200, {
                'service': 'et-admit',
                'status': 'ok',
                'note': '这是准入申请 API，不是网页；审批请在访问控制面板操作',
                'admin_ui': PANEL_URL or 'http://<服务器地址>:8899',
                'pending_ttl': PENDING_TTL,
                'endpoints': ['POST /api/apply', 'GET /api/status/<rid>',
                              'GET /api/bootstrap/<rid>',
                              'GET /api/admin/state (需管理员认证)'],
            })
            return

        if p.startswith('/api/status/'):
            self._status(p.rsplit('/', 1)[-1]); return

        if not self._is_admin():
            self._send(401, {'error': 'unauthorized'}); return

        if p == '/api/next-ip':
            # 只预览、不占用：批准弹窗打开时先填好建议 IP，管理员可改
            with _lock:
                ip, cidr = allocate_mesh_ip(load())
            self._send(200, {'ip': ip, 'cidr': cidr, 'auto': True})
            return
        if p == '/api/admin/state':
            with _lock:
                d = load()
                t = now()
                changed = expire_pending(d, False)
                # 清理历史：超过 7 天且已不再有效的单子只保留最近 200 条
                HOLD = 7 * 86400
                dead = []
                for rid_, r_ in d['requests'].items():
                    if r_.get('status') not in ('pending', 'approved'):
                        dead.append((r_.get('created') or 0, rid_))
                    elif r_.get('status') == 'approved' and (
                            r_.get('released') or
                            (r_.get('expires_at') and r_['expires_at'] <= t)):
                        dead.append((r_.get('created') or 0, rid_))
                dead.sort(reverse=True)
                for c_, rid_ in dead[200:]:
                    if t - c_ > HOLD:
                        d['requests'].pop(rid_, None)
                        changed = True
                if changed:
                    save(d)
                pending = [r for r in d['requests'].values() if r['status'] == 'pending']
                expired_pending = sorted(
                    [{'id': r['id'], 'ip': r.get('ip', ''),
                      'hostname': r.get('hostname', ''),
                      'created': r.get('created'),
                      'expired_at': r.get('expired_at')}
                     for r in d['requests'].values()
                     if r.get('status') == 'expired'
                     and r.get('expired_reason') == 'pending_timeout'],
                    key=lambda x: -(x.get('expired_at') or 0))[:5]
                recent = sorted(d['requests'].values(),
                                key=lambda x: -x['created'])[:30]
                active_approved = sorted(
                    [r for r in d['requests'].values()
                     if r.get('status') == 'approved' and not r.get('released')
                     and (not r.get('expires_at') or r['expires_at'] > t)],
                    key=lambda x: -(x.get('approved_at') or x.get('created') or 0))
                bans = [{'ip': k, 'until': v['until'], 'count': v.get('count', 0)}
                        for k, v in d['bans'].items() if v.get('until', 0) > t]
            self._send(200, {
                'pending': sorted(pending, key=lambda x: -x['created']),
                'expired_pending': expired_pending,
                'pending_ttl': PENDING_TTL,
                'recent': recent,
                'active_approved': active_approved,
                'bans': bans,
                'credentials': list_credentials(),
                'max_req': MAX_REQ,
                'window_hours': WINDOW // 3600,
            })
            return
        self._send(404, {'error': 'not found'})

    def _route_delete(self):
        if not self._is_admin():
            self._send(401, {'error': 'unauthorized'}); return
        p = urlparse(self.path).path
        if p.startswith('/api/ban/'):
            ip = p.rsplit('/', 1)[-1]
            with _lock:
                d = load()
                d['bans'].pop(ip, None)
                d['attempts'].pop(ip, None)
                save(d)
            self._send(200, {'ok': True}); return
        self._send(404, {'error': 'not found'})

    # ---------- 业务 ----------
    def _apply(self):
        ip = self._ip()
        body = self._body()

        if not join_secret():
            self._send(503, {'error': '服务端未完成初始化（缺少 join.key），'
                                      '请联系管理员检查部署'})
            return
        # 时变票据：过期的接入 JSON 拿去别处重放，连申请单都建不了
        if not ticket_valid(str(body.get('ticket') or '')):
            self._send(403, {'error': '接入信息已过期（每 %d 分钟更换一次），'
                                      '请让管理员在面板重新点「复制访客接入 JSON」'
                                      % (JOIN_PERIOD // 60)})
            return

        ok, err = self._check_limit(ip)
        if not ok:
            self._send(429, {'error': err}); return

        host = str(body.get('hostname') or '').strip()[:64]
        machine = str(body.get('machine_id') or '').strip()[:64]
        note = str(body.get('note') or '').strip()[:100]

        with _lock:
            d = load()
            # 先把超时未处理的单子收掉，别把一张已经作废的单号返回给访客
            if expire_pending(d, False):
                save(d)
            # 同一 IP + 同一机器已有待审申请，直接返回原单，避免重复排队
            for r in d['requests'].values():
                if r['status'] == 'pending' and r['ip'] == ip and r['machine_id'] == machine:
                    self._send(200, {'rid': r['id'], 'status': 'pending',
                                     'pending_ttl': PENDING_TTL,
                                     'pending_until': r.get('pending_until'),
                                     'message': '已有待审申请'}); return

            rid = uuid.uuid4().hex
            puntil = now() + PENDING_TTL
            d['requests'][rid] = {
                'id': rid, 'ip': ip, 'hostname': host or '未知设备',
                'machine_id': machine, 'note': note,
                'created': now(), 'status': 'pending',
                'pending_until': puntil, 'pending_ttl': PENDING_TTL,
                'credential': None, 'credential_id': None,
                'ttl': 0, 'expires_at': None,
            }
            save(d)
        self._send(200, {'rid': rid, 'status': 'pending',
                         'pending_ttl': PENDING_TTL,
                         'pending_until': puntil})


    def _bootstrap(self, p):
        """客户端自助拉取证书与安装脚本。

        鉴权用 rid：申请单号是 32 位随机 hex，只有申请方和服务器知道。
        不要求管理员密码，否则访客拿不到证书就永远看到「不安全」。
        范围严格限定在该单获批的服务 —— 未批准的服务证书一律不吐。
        """
        if BCA is None:
            self._send(503, {'error': '证书模块未安装'}); return

        rest = p[len('/api/bootstrap/'):].strip('/')
        parts = rest.split('/') if rest else []
        rid = parts[0] if parts else ''
        what = parts[1] if len(parts) > 1 else 'info'

        with _lock:
            d = load()
            if expire_pending(d, False):
                save(d)
            r = dict(d['requests'].get(rid) or {})
        if not r:
            self._send(404, {'error': '申请不存在'}); return
        if r.get('status') != 'approved':
            self._send(403, {'error': '这张申请还没被批准，无法获取证书'}); return
        if r.get('released') or (r.get('expires_at') and r['expires_at'] <= now()):
            self._send(403, {'error': '通行证已过期或被吊销，请重新申请'}); return

        scheme, host, port = boot_origin(self)
        sids = granted_sids(r)
        # 服务中文名由面板在批准时一并写入，这里直接用于脚本里的可读标签
        names = r.get('granted_service_names') or {}
        if not isinstance(names, dict):
            names = {}
        items = []
        for sid in sids:
            if not BCA._ca_ready(sid):
                continue
            items.append({'sid': sid,
                          'label': str(names.get(sid) or sid)[:40],
                          'path': '/api/bootstrap/%s/ca/%s.crt' % (rid, sid),
                          # 证书 SHA-256 指纹：脚本下载后先校指纹再入根存储
                          'fp': BCA.ca_fingerprint(BCA.ca_bytes(sid))})

        if what == 'info':
            self._send(200, {
                'rid': rid, 'server': host, 'port': port, 'scheme': scheme,
                'items': items,
                'install_ps1': '/api/bootstrap/%s/install.ps1' % rid,
                'install_bat': '/api/bootstrap/%s/install.bat' % rid,
                'root_ca': '/api/bootstrap/%s/root.crt' % rid,
                'mesh_ip': r.get('mesh_ip', ''),
                'expires_at': r.get('expires_at'),
            })
            return

        if what == 'install.ps1' or what == 'install.bat':
            if what == 'install.ps1':
                # 访客脚本：没子 CA 就报错，绝不退回根 CA（否则绕过子 CA 隔离）
                body = BCA.build_install_ps1(items, host, port, scheme, 'select',
                                             allow_root_fallback=False)
                fname, data = 'install-easytier-certs.ps1', body.encode('utf-8-sig')
            else:
                body = BCA.build_install_bat()
                fname, data = 'install-easytier-certs.bat', body.encode('gbk', 'replace')
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Content-Disposition',
                             'attachment; filename="%s"' % fname)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
            return

        if what == 'root.crt':
            pem = BCA.ca_bytes('')
            if not pem:
                self._send(404, {'error': '根 CA 不存在'}); return
            self._send_file(pem, 'EasyTier-CA.crt')
            return

        # /api/bootstrap/<rid>/ca/<sid>.crt|der
        # 注意 parts 形如 ['<rid>','ca','web1.crt']，长度是 3
        if len(parts) >= 3 and parts[1] == 'ca':
            fn = parts[2]
            sid = BCA.safe_sid(fn.rsplit('.', 1)[0])
            fmt = fn.rsplit('.', 1)[1].lower() if '.' in fn else 'crt'
            if sid not in sids:
                # 关键：不在批准范围内就拒绝，杜绝「装了不该装的证书」
                self._send(403, {'error': '该服务不在你的批准范围内'}); return
            pem = BCA.ca_bytes(sid)
            if not pem:
                self._send(404, {'error': '该服务的证书还没签发'}); return
            data = BCA.pem_to_der(pem) if fmt == 'der' else pem
            self._send_file(data, 'EasyTier-CA-%s.%s' % (sid, fmt))
            return

        self._send(404, {'error': 'not found'})

    def _send_file(self, data, fname, ctype='application/x-x509-ca-cert'):
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Disposition',
                         'attachment; filename="%s"' % fname)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def _status(self, rid):
        with _lock:
            d = load()
            if expire_pending(d, False):
                save(d)
        r = d['requests'].get(rid)
        if not r:
            self._send(404, {'error': '申请不存在'}); return
        if r.get('released') or (r.get('expires_at') and r['expires_at'] <= now()):
            self._send(200, {'rid': rid, 'status': 'expired',
                             'expired_reason': 'credential_expired',
                             'reason': '通行证已过期或被吊销，请重新申请'})
            return
        out = {'rid': rid, 'status': r['status']}
        if r['status'] == 'pending':
            out['pending_until'] = r.get('pending_until')
            out['pending_ttl'] = PENDING_TTL
        elif r['status'] == 'expired':
            out['expired_reason'] = r.get('expired_reason') or 'pending_timeout'
            out['reason'] = (
                '申请超过 %d 分钟没有处理，已自动作废。请让管理员在面板重新点'
                '「复制访客接入 JSON」发给你，粘贴新信息后再点「请求准入」。'
                % (PENDING_TTL // 60))
        elif r['status'] == 'approved':
            out['credential'] = r['credential']
            out['expires_at'] = r['expires_at']
            out['network_name'] = r.get('network_name', '')
            # 只回「这台设备被放行的端口号」，不含服务名/备注/别人的授权
            out['granted_ports'] = r.get('granted_ports') or []
            # 组网 IP 由服务端自动分配，客户端据此固定地址，管理员据此授权端口
            out['mesh_ip'] = r.get('mesh_ip', '')
            out['mesh_cidr'] = r.get('mesh_cidr', '')
            # 已批准的服务：客户端据此知道能装哪些服务的证书
            out['granted_services'] = granted_sids(r)
            if r.get('granted_services'):
                out['bootstrap'] = '/api/bootstrap/%s/info' % rid
        elif r['status'] == 'rejected':
            out['reason'] = r.get('reason', '管理员已拒绝')
        self._send(200, out)


    def _approve(self, rid):
        body = self._body()
        ttl = int(body.get('ttl') or 86400)
        if ttl < 300 or ttl > 365 * 86400:
            self._send(400, {'error': '有效期需在 5 分钟到 365 天之间'}); return
        # 留空 = 服务端自动分配；管理员在弹窗里手改过就用他的值
        manual_ip = str(body.get('mesh_ip') or '').strip()

        with _lock:
            d = load()
            if expire_pending(d, False):
                save(d)
            r = d['requests'].get(rid)
            if not r:
                self._send(404, {'error': '申请不存在'}); return
            if r['status'] == 'expired':
                self._send(400, {
                    'error': '这张申请已超时作废，不能再批准（凭据尚未签发）。'
                             '请在面板重新点「复制访客接入 JSON」发给对方，'
                             '对方粘贴后重新点「请求准入」。'}); return
            if r['status'] == 'rejected':
                self._send(400, {'error': '这张申请已被拒绝，请让对方重新申请'}); return
            if r['status'] == 'approved' and not r.get('released'):
                self._send(400, {'error': '已经批准过了'}); return

            net, self_ip = mesh_network()
            if manual_ip:
                err = validate_manual_ip(d, manual_ip, net, self_ip)
                if err:
                    self._send(400, {'error': err + '（凭据尚未签发，可改个 IP 再点同意）'})
                    return
                mesh_ip = manual_ip
                mesh_cidr = ('%s/%d' % (net.network_address, net.prefixlen)
                             if net else '')
            else:
                mesh_ip, mesh_cidr = allocate_mesh_ip(d)

            # 地址确定后才签发凭据：IP 冲突时不会留下孤儿通行证
            cred, err = gen_credential(ttl)
            if not cred:
                self._send(500, {'error': '签发凭据失败：%s（确认服务端已开启 secure mode）' % err})
                return

            net_name = ''
            try:
                for line in open(ET_TOML, encoding='utf-8'):
                    m = re.match(r'^\s*network_name\s*=\s*["\']([^"\']+)', line)
                    if m:
                        net_name = m.group(1)
                        break
            except Exception:
                pass

            granted = body.get('granted_ports') or []
            if not isinstance(granted, list):
                granted = []
            # 勾选了哪些服务：决定客户端能拿到哪些服务的子 CA
            svcs = body.get('services') or []
            if not isinstance(svcs, list):
                svcs = []
            svcs = [str(x) for x in svcs if str(x).strip()][:32]
            # 服务名：让客户端脚本里显示「控制面板」而不是一串 id
            svc_names = body.get('service_names') or {}
            if not isinstance(svc_names, dict):
                svc_names = {}
            svc_names = {str(k): str(v)[:40] for k, v in svc_names.items()
                         if str(k) in svcs}
            r.update({'status': 'approved', 'credential': cred['secret'],
                      'credential_id': cred['id'], 'ttl': ttl,
                      'granted_ports': sorted({int(x) for x in granted
                                               if str(x).isdigit()})[:32],
                      'granted_services': svcs,
                      'granted_service_names': svc_names,
                      'expires_at': now() + ttl, 'network_name': net_name,
                      'mesh_ip': mesh_ip, 'mesh_cidr': mesh_cidr,
                      'mesh_ip_manual': bool(manual_ip),
                      'released': False, 'approved_at': now()})
            save(d)

        self._send(200, {'ok': True, 'credential_id': cred['id'],
                         'expires_at': r['expires_at'],
                         'mesh_ip': mesh_ip, 'mesh_cidr': mesh_cidr,
                         'mesh_ip_manual': bool(manual_ip),
                         'warning': '' if mesh_ip else
                         '没读到组网网段，客户端将退回自动获取地址；请在部署时传 --mesh-cidr'})


    def _reject(self, rid):
        body = self._body()
        with _lock:
            d = load()
            r = d['requests'].get(rid)
            if not r:
                self._send(404, {'error': '申请不存在'}); return
            if r.get('credential_id'):
                ok, msg = revoke_credential(r['credential_id'])
                if not ok:
                    # 凭据没吊销成功就标成 rejected 会留下「已拒绝但仍可用」的通行证
                    self._send(502, {'error': '吊销凭据失败，未拒绝：%s' % msg})
                    return
                release_credential_ip(d, r['credential_id'])
            r['status'] = 'rejected'
            r['reason'] = str(body.get('reason') or '管理员已拒绝')[:80]
            save(d)
        self._send(200, {'ok': True})


def main():
    # 环境变量在 systemd 里可能晚于 import 生效，启动时重算一次证书路径
    if BCA is not None:
        BCA.refresh_paths()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        pass
    ctx.load_cert_chain(CERT, KEY)
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True
    # 握手放到各连接线程里做（do_handshake_on_connect=False），避免慢连接
    # 卡住整个 accept 循环；超时后由线程自行退出
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True,
                                 do_handshake_on_connect=False)
    try:
        srv.socket.settimeout(15)
    except Exception:
        pass
    print('et-admit 监听 https://%s:%d' % (BIND, PORT))
    srv.serve_forever()


if __name__ == '__main__':
    main()
