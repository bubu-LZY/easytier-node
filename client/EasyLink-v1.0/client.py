#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""易联客户端 —— EasyTier 访客接入

设计原则：
  · 包里不预置任何服务器地址、内网地址或业务服务地址
  · 唯一需要人填的是「申请地址」，填完点「请求准入」
  · 接入信息带时变票据（5/10 分钟一换），过期后必须让管理员重新复制
  · 批准后服务端下发网络名、通行证，以及自动分配的组网 IP；客户端据此固定地址
  · 批准 ≠ 放行端口：管理员在面板里勾选服务后，客户端才访问得到对应端口
  · 界面不展示网络名 / 对端 / 凭据明文，也不会自动打开任何服务
  · 换服务器：只要把接入信息改成新地址，重新申请一次即可
  · 申请单有等待上限：管理员超时未批准即作废，客户端明确提示重新申请
  · 内核输出写入 core.log；连接状态以「本机出现新的 IPv4」为准
  · 系统托盘常驻：图标颜色 + 悬浮提示反映连接状态，右键可快速连接 / 断开
  · v1.0：能自己查「我现在被放行了哪些端口」，权限变更后不用重新申请
  · v1.0：获批后可按批准范围一键安装 HTTPS 证书，组网站点不再显示不安全。
            证书范围由管理员勾选的服务决定，客户端只拿得到被批准的那几项。
  · v1.0：在 v1.0（含证书安装）基础上修「连不上」——
      1) 内核加 --no-listener：不再监听 11010-11013，避免与本机其他 EasyTier
         （QtEasyTier / 旧实例 / 另一份客户端）抢端口导致内核启动即退出；
      2) 连接判定改看内核日志里真正的握手记录（new peer added / peer removed），
         不再用「本机多出一个 IPv4」——TUN 一建好就有地址，旧版会把没连上说成已连接；
      3) 内核退出 / 连不上时在界面直接给出人话原因（端口被占、凭据过期、超时…）；
      4) 后台线程不再直接操作 Tk（统一走主线程队列，含证书安装），修掉界面随机卡死；
      5) 审批等待改用服务端给的本机相对时长，修掉访客电脑时钟不准导致的误判超时；
      6) 查询审批进度连续失败时明确提示，不再静默空等到超时。
  · v1.0：连接成功后自动在后台把「被批准服务」的证书装好（静默 certutil 写系统
            受信任根证书区，不弹确认框、不再要第二次 UAC），只装服务器按本单
            granted_services 下发的子 CA；已装过的按指纹跳过。手动「安装证书」入口保留。
"""
import hashlib
import json
import os
import queue
import re
import socket
import ssl
import uuid
import urllib.request
import urllib.error
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox
from urllib.parse import urlparse, parse_qs

try:
    import pystray
    from icons import state_image
    HAS_TRAY = True
except Exception:
    HAS_TRAY = False

APP = "EasyLink"
APP_VER = "1.0"
CONF_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), APP)
CONF = os.path.join(CONF_DIR, "config.json")
CORE_LOG = os.path.join(CONF_DIR, "core.log")
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
ICON_FILE = "easylink.ico"

# 注意：这里所有地址都留空。随包 defaults.json 也是空模板。
DEFAULTS = {
    "admit_url": "",       # 唯一需要人工提供（手填或粘贴 JSON）
    "network_name": "",    # 批准后由服务端返回
    "peer": "",            # 由申请地址推导，或 JSON 带入
    "credential": "",      # 批准后由服务端返回
    "ticket": "",          # 接入信息时变票据，粘贴 JSON 或带 ?t= 的地址自动带入
    "mesh_ip": "",         # 批准后由服务端自动分配
    "mesh_cidr": "",       # 网段，用来确定 --ipv4 的掩码
    "rid": "",             # 最近一次获批的申请单号，用来查当前放行端口
    "granted_services": [],  # 获批的服务 id 列表（决定能装哪些服务的证书）
    "autostart": False,
}

# 从面板「一键复制」的 JSON 里只接受这几项公共信息。
# 任何密码 / 凭据 / 密钥类字段一律忽略，绝不写入配置、绝不展示。
GUEST_KEYS = ("admit_url", "peer", "network_name", "ticket")
SENSITIVE_HINTS = ("secret", "pass", "token", "key", "cred", "private", "admin", "auth")

COLORS = {
    "idle": "#f85149",     # 未连接（界面文字用红；托盘图标用灰）
    "busy": "#d29922",
    "ok": "#3fb950",
    "error": "#f85149",
}


def app_dir():
    """exe（或脚本）所在目录——easytier-core.exe 就放这里"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def resource_path(name):
    """打包后优先从 _MEIPASS 取资源，便携版从 exe 同目录取。"""
    base = getattr(sys, "_MEIPASS", app_dir())
    p = os.path.join(base, name)
    if os.path.exists(p):
        return p
    return os.path.join(app_dir(), name)


def load_conf():
    """随包 defaults.json 作基线，用户 config.json 覆盖；空值不覆盖已有值。"""
    os.makedirs(CONF_DIR, exist_ok=True)
    cfg = dict(DEFAULTS)
    src = os.path.join(app_dir(), "defaults.json")
    if os.path.exists(src):
        try:
            with open(src, encoding="utf-8") as f:
                cfg.update({k: v for k, v in json.load(f).items() if k in DEFAULTS})
        except Exception:
            pass
    if os.path.exists(CONF):
        try:
            with open(CONF, encoding="utf-8") as f:
                for k, v in json.load(f).items():
                    if k not in DEFAULTS:
                        continue
                    # 空字符串不覆盖已有值（升级安装时保留旧配置）；
                    # 列表类字段（granted_services）按值类型判断，不能当字符串比
                    if isinstance(v, str) and v == "" and cfg.get(k):
                        continue
                    if isinstance(DEFAULTS.get(k), list) and not isinstance(v, list):
                        continue
                    cfg[k] = v
        except Exception:
            pass
    return cfg


def save_conf(cfg):
    """原子写配置：先写同目录临时文件再替换，避免写一半断电/被杀进程把配置写坏。"""
    os.makedirs(CONF_DIR, exist_ok=True)
    tmp = CONF + ".tmp-%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.flush()
        try:
            os.fsync(f.fileno())
        except Exception:
            pass
    os.replace(tmp, CONF)


def split_ticket_url(raw):
    """把可能带时变票据的申请地址规范化：返回 (纯地址, 票据)。

    面板「复制申请地址」给的是 https://host:8443/?t=<票据>，这样只填一行地址
    也能享受 5/10 分钟轮换；拼 API 路径前必须把 query 去掉。
    """
    u = (raw or "").strip().rstrip("/")
    if u and not u.startswith(("http://", "https://")):
        u = "https://" + u
    ticket = ""
    try:
        p = urlparse(u)
        ticket = (parse_qs(p.query or "").get("t") or [""])[0]
        if ticket:
            u = "%s://%s" % (p.scheme, p.netloc)
            path = (p.path or "").rstrip("/")
            if path and path != "/":
                u += path
    except Exception:
        pass
    return u, ticket


def local_ips():
    """列出本机当前 IPv4，用来判断虚拟网卡是否真的建起来了。"""
    ips = set()
    try:
        out = subprocess.check_output(
            ["ipconfig"], stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW).decode("gbk", "replace")
        for line in out.splitlines():
            if "IPv4" in line:
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                if m and not m.group(1).startswith(("127.", "169.254.")):
                    ips.add(m.group(1))
    except Exception:
        pass
    return ips


class App:
    def __init__(self, root, autostart=False):
        self.root = root
        self.cfg = load_conf()
        self.proc = None
        self.logf = None
        self.autostart = autostart
        self._autostart_pending = autostart     # 启动后第一次自动连接：缺参数时安静返回
        self.tray = None
        self.tray_state = "idle"
        self.status_text = "● 未连接"
        self.mesh_ip = ""
        self.core_pid = ""
        self._tray_cache = None
        self._notified = False
        self._peer_given = False
        self._cert_started = False           # 本次连接是否已触发过自动装证书
        self._cert_busy = False              # 自动/手动装证书互斥
        # 跨线程 UI 更新队列：Tk 只能在主线程里碰，后台线程一律往这里塞回调，
        # 由主线程的 _pump() 定时取出执行（v1.0 起不再从后台线程直接调 root.after）
        self.uiq = queue.Queue()
        self._ui_closed = False
        self._lock = threading.RLock()          # 保护 proc / logf 的启停竞态
        # 本次内核运行的监视状态（只用主线程 connect/disconnect 与监视线程读写）
        self._log_pos = 0                       # core.log 已读到的字节位置
        self._peers = 0                         # 当前已握手对端数（日志计数）
        self._peer_up_since = 0.0
        self._conn_t0 = 0.0
        self._conn_err = ""
        self._last_conn_msg = None
        self._was_connected = False
        self._ever_connected = False            # 本次启动是否成功连上过（用于掉线后保持「重连中」）

        root.title("易联客户端 %s" % APP_VER)
        root.geometry("460x492")
        root.resizable(False, False)
        root.configure(bg="#0d1117")
        try:
            root.iconbitmap(resource_path(ICON_FILE))
        except Exception:
            pass

        bg, fg, dim = "#0d1117", "#e6edf3", "#8b949e"

        # 底部状态栏：最先 pack(bottom) 才能贴住窗口最下沿
        bar = tk.Frame(root, bg="#161b22", height=26)
        bar.pack(side="bottom", fill="x")
        bar.pack_propagate(False)
        self.bar_left = tk.Label(bar, text="● 未连接", bg="#161b22", fg=COLORS["idle"],
                                 anchor="w", font=("Microsoft YaHei UI", 9))
        self.bar_left.pack(side="left", padx=10)
        self.bar_right = tk.Label(bar, text="内核未启动", bg="#161b22", fg=dim,
                                  anchor="e", font=("Microsoft YaHei UI", 8))
        self.bar_right.pack(side="right", padx=10)

        tk.Label(root, text="易联客户端", bg=bg, fg=fg,
                 font=("Microsoft YaHei UI", 15, "bold")).pack(pady=(16, 2))
        tk.Label(root, text="EasyTier 访客接入  ·  v%s" % APP_VER, bg=bg, fg=dim,
                 font=("Microsoft YaHei UI", 9)).pack()

        self.status = tk.Label(root, text="● 未连接", bg=bg, fg=COLORS["idle"],
                               font=("Microsoft YaHei UI", 12))
        self.status.pack(pady=(14, 2))
        self.detail = tk.Label(root, text="", bg=bg, fg=dim, justify="left",
                               font=("Microsoft YaHei UI", 9), wraplength=380)
        self.detail.pack()

        # 唯一对外可见、且必须人工填写的字段
        box = tk.Frame(root, bg=bg)
        box.pack(fill="x", padx=30, pady=(14, 0))
        tk.Label(box, text="申请地址 / 粘贴接入信息", bg=bg, fg=dim, anchor="w",
                 font=("Microsoft YaHei UI", 9)).pack(fill="x")
        self.admit_var = tk.StringVar(value=self.cfg.get("admit_url", ""))
        self.admit_entry = tk.Entry(box, textvariable=self.admit_var,
                                    bg="#161b22", fg=fg, insertbackground=fg,
                                    relief="flat", font=("Consolas", 10))
        self.admit_entry.pack(fill="x", ipady=4, pady=(2, 0))
        tk.Label(box, text="直接粘贴管理员给的 JSON，或只填一行申请地址；换服务器改这里",
                 bg=bg, fg="#484f58", anchor="w",
                 font=("Microsoft YaHei UI", 8)).pack(fill="x")

        btns = tk.Frame(root, bg=bg)
        btns.pack(pady=16)
        self.btn_apply = tk.Button(btns, text="请求准入", width=10,
                                   command=self.request_access, relief="flat",
                                   font=("Microsoft YaHei UI", 10),
                                   bg="#8957e5", fg="white",
                                   activebackground="#a371f7")
        self.btn_apply.pack(side="left", padx=5)
        self.btn_conn = tk.Button(btns, text="连 接", width=10, command=self.toggle,
                                  relief="flat", font=("Microsoft YaHei UI", 10),
                                  bg="#238636", fg="white", activebackground="#2ea043")
        self.btn_conn.pack(side="left", padx=5)
        tk.Button(btns, text="高级设置", width=10, command=self.settings,
                  relief="flat", font=("Microsoft YaHei UI", 10),
                  bg="#21262d", fg=fg).pack(side="left", padx=5)

        # 权限自查：批准之后管理员改过勾选，这里点一下就能看到最新结果，
        # 不用重新申请、也不用问管理员。
        perm = tk.Frame(root, bg=bg)
        perm.pack(fill="x", padx=30, pady=(2, 0))
        self.perm_label = tk.Label(perm, text="", bg=bg, fg=dim, anchor="w",
                                   justify="left", wraplength=300,
                                   font=("Microsoft YaHei UI", 9))
        self.perm_label.pack(side="left", fill="x", expand=True)
        self.btn_perm = tk.Button(perm, text="刷新权限", width=8,
                                  command=self.refresh_perms, relief="flat",
                                  font=("Microsoft YaHei UI", 9),
                                  bg="#21262d", fg=fg)
        self.btn_perm.pack(side="right")
        self.set_perm_text("")

        # 证书安装：获批后可一键安装「被授权服务」的证书。
        # 单独一行，避免和「请求准入」混在一起让人误以为要先装证书才能入网。
        crt = tk.Frame(root, bg=bg)
        crt.pack(fill="x", padx=30, pady=(8, 0))
        self.cert_hint = tk.Label(crt, text="访问组网站点提示不安全时，点这里安装证书",
                                  bg=bg, fg=dim, anchor="w", justify="left",
                                  wraplength=300, font=("Microsoft YaHei UI", 9))
        self.cert_hint.pack(side="left", fill="x", expand=True)
        self.btn_cert = tk.Button(crt, text="安装证书", width=8,
                                  command=self.install_certs, relief="flat",
                                  font=("Microsoft YaHei UI", 9),
                                  bg="#21262d", fg=fg)
        self.btn_cert.pack(side="right")

        tk.Label(root, text="步骤：粘贴接入信息 → 请求准入 → 管理员配置并同意 → 连接",
                 bg=bg, fg="#484f58", font=("Microsoft YaHei UI", 8)).pack(side="bottom", pady=(4, 0))
        tk.Label(root, text="关闭窗口会最小化到系统托盘；右键托盘图标可连接 / 断开 / 退出",
                 bg=bg, fg="#484f58", font=("Microsoft YaHei UI", 8)).pack(side="bottom")

        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._pump()
        self.refresh()
        if self.cfg.get("rid"):
            root.after(1200, lambda: self.refresh_perms(quiet=True))
        self.build_tray()
        threading.Thread(target=self.monitor, daemon=True).start()
        if autostart:
            root.after(3000, self.connect)

    # ---------- 状态：窗口大字 + 底部状态栏 + 托盘图标 ----------
    def set_status(self, text, color=None, state=None, detail=None, bar=None):
        self.status_text = text
        if state:
            self.tray_state = state
        c = color or COLORS.get(self.tray_state, COLORS["idle"])
        self.status.config(text=text, fg=c)
        self.bar_left.config(text=text, fg=c)
        if detail is not None:
            self.detail.config(text=detail)
        if bar is not None:
            self.bar_right.config(text=bar)
        self.update_tray()

    def refresh(self):
        if not self.cfg.get("credential"):
            txt, bar = "还没有通行证：填好接入信息，点「请求准入」", "内核未启动 · 无通行证"
        elif not self.cfg.get("network_name") or not self.cfg.get("peer"):
            txt, bar = "参数不全，请在「高级设置」里补全", "内核未启动 · 参数不全"
        else:
            txt = "已就绪，点「连接」即可入网"
            bar = "内核未启动 · 已就绪"
            if self.cfg.get("mesh_ip"):
                bar += " · 分配 IP " + str(self.cfg["mesh_ip"])
        self.detail.config(text=txt)
        if not self.running():
            self.bar_right.config(text=bar)
        self.update_tray()

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def reset_btn(self):
        self.btn_conn.config(text="连 接", bg="#238636", activebackground="#2ea043")

    # ---------- 系统托盘 ----------
    def build_tray(self):
        if not HAS_TRAY:
            return
        try:
            menu = pystray.Menu(
                pystray.MenuItem("打开主界面", self.tray_show, default=True),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("连接", self.tray_connect,
                                 enabled=lambda item: not self.running()),
                pystray.MenuItem("断开", self.tray_disconnect,
                                 enabled=lambda item: self.running()),
                pystray.MenuItem("请求准入", self.tray_apply),
                pystray.MenuItem("刷新权限", self.tray_perms),
                pystray.MenuItem("安装证书", self.tray_certs),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("退出", self.tray_quit),
            )
            self.tray = pystray.Icon(APP, state_image("idle"),
                                     "易联客户端 · 未连接", menu=menu)
            threading.Thread(target=self.tray_run, daemon=True).start()
        except Exception as e:
            self.tray = None
            self.log_line("托盘初始化失败：%s" % e)

    def tray_run(self):
        try:
            self.tray.run()
        except Exception as e:
            self.log_line("托盘退出：%s" % e)

    def ui(self, fn):
        """任意线程都可调用：把回调放进队列，由主线程 _pump() 执行。

        旧版在这里调 self.root.after(0, fn)，而 Tk 不是线程安全的：托盘线程、
        申请线程、监视线程同时往里塞回调时，界面会随机卡死或状态不刷新。
        """
        if self._ui_closed:
            return
        self.uiq.put(fn)

    def _pump(self):
        """主线程泵：每 40ms 把后台线程投递的 UI 回调在主线程里执行掉。"""
        if self._ui_closed:
            return
        while True:
            try:
                fn = self.uiq.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception as e:
                self.log_line("界面回调出错：%r" % (e,))
        try:
            self.root.after(40, self._pump)
        except Exception:
            pass

    def tray_show(self, icon=None, item=None):
        self.ui(self.show_window)

    def tray_connect(self, icon=None, item=None):
        self.ui(self.connect)

    def tray_disconnect(self, icon=None, item=None):
        self.ui(self.disconnect)

    def tray_apply(self, icon=None, item=None):
        self.ui(lambda: (self.show_window(), self.admit_entry.focus_set()))

    def tray_perms(self, icon=None, item=None):
        self.ui(lambda: (self.show_window(), self.refresh_perms()))

    def tray_certs(self, icon=None, item=None):
        self.ui(lambda: (self.show_window(), self.install_certs()))

    def tray_quit(self, icon=None, item=None):
        self.ui(self.quit_app)

    def update_tray(self):
        if not self.tray:
            return
        title = "易联客户端 · %s" % self.status_text.lstrip("● ").strip()
        if self.mesh_ip:
            title += " · %s" % self.mesh_ip
        key = (self.tray_state, title)
        if key == self._tray_cache:
            return
        self._tray_cache = key
        try:
            self.tray.icon = state_image(self.tray_state)
            self.tray.title = title
            self.tray.update_menu()
        except Exception:
            pass

    def show_window(self):
        try:
            self.root.deiconify()
            self.root.lift()
            self.root.focus_force()
        except Exception:
            pass

    # ---------- 窗口关闭 ----------
    def on_close(self):
        """X 只隐藏到托盘，不退出、不断开；退出走托盘右键菜单。"""
        if not self.tray:
            # 托盘不可用（缺依赖）时，X 必须真正退出，否则窗口隐藏后无法再操作
            self.quit_app()
            return
        self.root.withdraw()
        if self.tray and not self._notified:
            self._notified = True
            try:
                self.tray.notify("易联客户端已最小化到系统托盘，右键图标可连接、断开或退出。")
            except Exception:
                pass

    def quit_app(self):
        self._ui_closed = True          # 先停主线程泵，后台线程再投回调也不会生效
        self.disconnect()
        try:
            if self.tray:
                self.tray.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def log_line(self, msg):
        try:
            os.makedirs(CONF_DIR, exist_ok=True)
            with open(CORE_LOG, "a", encoding="utf-8", errors="replace") as f:
                f.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), msg))
        except Exception:
            pass

    # ---------- 接入信息（手填 / 粘贴 JSON） ----------
    def parse_input(self):
        """输入框支持两种内容：
           1) 面板「一键复制」出来的 JSON 键值对 —— 白名单导入
           2) 一行申请地址 —— 直接当 admit_url
           返回申请地址；None 表示内容无效，不要继续申请。
        """
        raw = (self.admit_var.get() or "").strip()
        if not raw:
            return ""
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
            except Exception as e:
                messagebox.showerror("格式不对",
                    "粘贴的内容不是合法 JSON：%s\n请回面板重新点「复制访客接入 JSON」。" % e)
                return None
            if not isinstance(obj, dict):
                messagebox.showerror("格式不对", "接入信息应该是一组 JSON 键值对。")
                return None

            # 只要出现疑似密码 / 凭据 / 密钥的键，就提示并全部忽略
            bad = [str(k) for k in obj
                   if any(h in str(k).lower() for h in SENSITIVE_HINTS)]
            n = 0
            for k in GUEST_KEYS:
                v = obj.get(k)
                if isinstance(v, str) and v.strip():
                    val = v.strip()
                    if k == "admit_url":
                        val, t = split_ticket_url(val)
                        if t:
                            self.cfg["ticket"] = t
                    self.cfg[k] = val
                    n += 1
            self._peer_given = bool(obj.get("peer"))
            save_conf(self.cfg)
            self.admit_var.set(self.cfg.get("admit_url", ""))
            if bad:
                messagebox.showwarning(
                    "这段信息里有不该发的字段",
                    "检测到 %d 个敏感字段（密码 / 凭据 / 密钥一类），已全部忽略、不会保存。\n"
                    "建议回面板重新点「复制访客接入 JSON」，只发那一份。" % len(bad))
            elif n:
                self.set_status("● 已导入接入信息", "#58a6ff", "idle",
                                "已导入 %d 项接入信息，点「请求准入」即可" % n)
            return self.cfg.get("admit_url", "")

        u, t = split_ticket_url(raw)
        if t:
            self.cfg["ticket"] = t
        self._peer_given = False
        self.cfg["admit_url"] = u
        save_conf(self.cfg)
        return u

    def derive_peer(self, admit_url):
        """对端地址从申请地址的主机名推导；端口沿用高级设置里自定义的值。"""
        old = self.cfg.get("peer") or ""
        port = 11010
        m = re.search(r":(\d+)\s*$", old)
        if m:
            port = int(m.group(1))
        try:
            host = urlparse(admit_url).hostname
        except Exception:
            host = None
        return "tcp://%s:%d" % (host, port) if host else old

    # ---------- 连接 ----------
    def toggle(self):
        if self.running():
            self.disconnect()
        else:
            self.connect()

    def connect(self):
        cfg = self.cfg
        quiet = self._autostart_pending
        self._autostart_pending = False
        if not all(cfg.get(k) for k in ("network_name", "peer", "credential")):
            if not quiet:
                messagebox.showinfo("还不能连接",
                    "请先填接入信息并点「请求准入」，等管理员同意。\n"
                    "如果已经有网络参数，也可以在「高级设置」里手动填。")
            return
        with self._lock:
            if self.running():
                return
            core = os.path.join(app_dir(), "easytier-core.exe")
            if not os.path.exists(core):
                messagebox.showerror("缺少文件", "找不到 easytier-core.exe，请重新安装客户端。")
                return

            os.makedirs(os.path.join(CONF_DIR, "et"), exist_ok=True)
            peer = cfg["peer"]
            if not peer.startswith(("tcp://", "udp://", "ws://", "wss://")):
                peer = "tcp://" + peer
            # --no-listener（v1.0）：访客只主动外连服务器，不在本机监听 11010-11013。
            # 实测本机若已有别的 EasyTier（如 QtEasyTier）或另一份客户端占着 11010，
            # 内核 0.2 秒内就会以 "some instances stopped with errors" 退出（rc=1），
            # 界面表现就是「连接中… → 内核已退出」，也就是用户说的「连不上」。
            args = [core,
                    "--network-name", cfg["network_name"],
                    "--credential", cfg["credential"],
                    "--secure-mode", "true",
                    "-p", peer,
                    "--no-listener",
                    "--config-dir", os.path.join(CONF_DIR, "et")]

            # 组网 IP 由服务端在批准时自动分配并下发；客户端据此固定地址，
            # 面板才能按这个 IP 精确勾选放行哪些服务端口。
            mesh_ip = str(cfg.get("mesh_ip") or "").strip()
            if mesh_ip:
                prefix = 24
                m = re.search(r"/(\d{1,2})$", str(cfg.get("mesh_cidr") or ""))
                if m and 1 <= int(m.group(1)) <= 32:
                    prefix = int(m.group(1))
                args += ["--ipv4", "%s/%d" % (mesh_ip, prefix), "--dhcp=false"]

            try:
                self._log_pos = os.path.getsize(CORE_LOG) if os.path.exists(CORE_LOG) else 0
            except OSError:
                self._log_pos = 0
            self._peers = 0
            self._peer_up_since = 0.0
            self._conn_t0 = time.time()
            self._conn_err = ""
            self._last_conn_msg = None
            self._was_connected = False
            self._ever_connected = False
            self._cert_started = False
            self.mesh_ip = ""

            try:
                self.logf = open(CORE_LOG, "a", encoding="utf-8", errors="replace")
                self.logf.write("\n=== %s ===\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
                self.logf.flush()
            except Exception:
                self.logf = None
            out = self.logf if self.logf else subprocess.DEVNULL
            err = subprocess.STDOUT if self.logf else subprocess.DEVNULL

            self.set_status("● 连接中…", state="busy", detail="正在启动组网内核…",
                            bar="内核启动中…")
            self.btn_conn.config(text="断 开", bg="#5c1f1f", activebackground="#7a2626")
            try:
                self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out,
                                             stderr=err, creationflags=CREATE_NO_WINDOW)
                self.core_pid = str(self.proc.pid)
                self.set_status("● 连接中…", state="busy",
                                detail="正在连接服务器，等待握手…",
                                bar="内核 PID %s" % self.core_pid)
            except Exception as e:
                self.proc = None
                self.core_pid = ""
                self.set_status("● 启动失败", state="error",
                                detail="内核没能启动，详情见 core.log", bar="启动失败")
                messagebox.showerror("启动失败", str(e))
                self.reset_btn()

    def disconnect(self):
        with self._lock:
            proc = self.proc
            self.proc = None
            self.core_pid = ""
            self.mesh_ip = ""
            if proc is not None:
                try:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            lf, self.logf = self.logf, None
            if lf:
                try:
                    lf.close()
                except Exception:
                    pass
            self._peers = 0
            self._peer_up_since = 0.0
            self._was_connected = False
            self._ever_connected = False
            self._last_conn_msg = None
            self._conn_err = ""
        self.set_status("● 未连接", state="idle", detail="", bar="内核已停止")
        self.reset_btn()
        self.refresh()

    def _read_new_log(self):
        """从上次读到的位置继续读 core.log 的新增内容（本次内核启动之后的才算）。"""
        try:
            size = os.path.getsize(CORE_LOG)
        except OSError:
            return ""
        if size < self._log_pos:          # 日志被清空或轮转过
            self._log_pos = 0
        if size <= self._log_pos:
            return ""
        try:
            with open(CORE_LOG, "rb") as f:
                f.seek(self._log_pos)
                chunk = f.read(min(size - self._log_pos, 1024 * 1024))
        except OSError:
            return ""
        self._log_pos += len(chunk)
        return chunk.decode("utf-8", "replace")

    def monitor(self):
        """后台监视线程：只看内核自己——① 进程还活着吗 ② 日志里是否真的和对端握手成功。

        旧版用「本机多出一个 IPv4」判断已连接，两个方向都会错：
          · EasyTier 启动约 0.5 秒就建好 TUN 并配上地址，哪怕服务器根本连不上，
            界面也已经绿了「已连接」——用户看到的是「显示已连接但什么都打不开」；
          · 本机若还开着别的 EasyTier（同网段的另一块虚拟网卡），新地址可能不出现，
            界面永远停在「连接中…」。
        EasyTier 2.7.0 内核日志在握手成功时写 `new peer added peer_id=`，对端离线写
        `peer removed peer_id=`；握手被拒（密钥/凭据不对）时这两条每隔 1~3 秒反复出现。
        所以：当前对端数为正、且稳定超过 5 秒，才算真的连上。
        """
        while not self._ui_closed:
            time.sleep(1.0)
            proc = self.proc
            if proc is None:
                continue
            try:
                alive = proc.poll() is None
            except Exception:
                alive = False
            if not alive:
                self._on_core_exit(proc)
                continue
            try:
                self._scan_core_log()
            except Exception as e:
                self.log_line("读取内核日志失败：%r" % (e,))

    def _scan_core_log(self):
        for line in self._read_new_log().splitlines():
            if "new peer added" in line:
                self._peers += 1
                if self._peer_up_since <= 0:
                    self._peer_up_since = time.monotonic()
                    self._conn_err = ""
            elif "] peer removed peer_id=" in line:
                self._peers = max(0, self._peers - 1)
                if self._peers == 0:
                    self._peer_up_since = 0.0
            elif "connect to peer error" in line:
                m = re.search(r'dst="([^"]+)".*?error=(.*)$', line)
                if m:
                    err = m.group(2).strip().strip('",')
                    if err.startswith("IOError"):
                        # 内核的多行 Os { code: 10061 ... } 只取到第一行，翻译成人话
                        err = "网络连接失败（连接被拒或地址不可达）"
                    self._conn_err = "%s  %s" % (m.group(1), err[:120])

        now = time.monotonic()
        if self._peers > 0 and self._peer_up_since > 0 and now - self._peer_up_since >= 5.0:
            if not self._was_connected:
                self._was_connected = True
                self._ever_connected = True
                ip = str(self.cfg.get("mesh_ip") or "")
                self.mesh_ip = ip
                detail = "已和服务器建立组网连接" + (" · 组网 IP %s" % ip if ip else "")
                if ip and ip not in local_ips():
                    detail += ("\n注意：本机网卡上还没看到分配的 %s，"
                               "可能被同网段的其他虚拟网卡（如 QtEasyTier）抢占了路由" % ip)
                bar = "组网 IP %s · 内核 PID %s" % (ip or "未分配", self.core_pid)
                self.log_line("已连接：peers=%d ip=%s" % (self._peers, ip or "-"))
                # v1.0：真正连上之后，后台把被批准服务的证书静默装好（不弹窗、不再要 UAC）
                self.start_auto_certs()
                self.ui(lambda d=detail, b=bar: self.set_status(
                    "● 已连接", state="ok", detail=d, bar=b))
            return
        if self._peers == 0 and self._was_connected:
            self._was_connected = False
            pid = self.core_pid
            self.log_line("连接中断：peers=0，等待内核自动重连")
            self.ui(lambda: self.set_status(
                "● 连接中断，正在重连…", state="busy",
                detail="和服务器/对端的连接断了，内核正在自动重连…",
                bar="重连中 · 内核 PID %s" % pid))
            return
        if self._was_connected or self._ever_connected:
            # 已连上过、现在掉线：保持上面的「连接中断，正在重连…」，不要刷成通用等待提示
            return

        # 还没连上：按耗时和日志给一句人话提示，别让用户对着「连接中…」干等
        elapsed = time.time() - self._conn_t0
        if self._conn_err and elapsed >= 6:
            msg = ("连不上服务器：%s\n请检查申请地址里的主机和端口是否可达（防火墙 / 安全组）。"
                   % self._conn_err[:170])
        elif self._peers > 0:
            msg = "正在与服务器握手…"
        elif elapsed >= 25:
            msg = ("一直没等到服务器握手。常见原因：\n"
                   "· 通行证已过期或被吊销 → 让管理员重新发接入信息，再点一次「请求准入」\n"
                   "· 服务器地址或端口变了 → 重新粘贴新的接入信息\n"
                   "· 本机网络不通，或服务器没开")
        elif elapsed >= 8:
            msg = "正在连接服务器，等待握手…"
        else:
            msg = "正在启动组网内核…"
        bar = "内核 PID %s · 等待握手" % self.core_pid
        key = (msg, bar)
        if key != self._last_conn_msg:
            self._last_conn_msg = key
            self.ui(lambda d=msg, b=bar: self.set_status(
                "● 连接中…", state="busy", detail=d, bar=b))

    def _on_core_exit(self, proc):
        with self._lock:
            if self.proc is not proc:
                return                     # 已被 disconnect() 接管，不重复改状态
            self.proc = None
            pid = self.core_pid
            self.core_pid = ""
            self.mesh_ip = ""
            lf, self.logf = self.logf, None
            if lf:
                try:
                    lf.close()
                except Exception:
                    pass
            tail = self._read_new_log()
            self._peers = 0
            self._peer_up_since = 0.0
            self._was_connected = False
            self._ever_connected = False
        rc = None
        try:
            rc = proc.returncode
        except Exception:
            pass
        reason = self._explain_exit(tail, rc)
        self.log_line("内核已退出（PID %s，rc=%s）：%s" % (pid, rc, reason))
        self.ui(lambda: self._show_exit(reason))

    def _show_exit(self, reason):
        self.set_status("● 内核已退出", state="error",
                        detail="%s\n详细信息见 %s" % (reason, CORE_LOG),
                        bar="内核已退出 · 未连接")
        self.reset_btn()

    @staticmethod
    def _explain_exit(text, rc):
        """把内核日志里的关键错误翻译成人话，直接显示在界面上。"""
        low = (text or "").lower()
        # Windows 退出码：0xC0000135 STATUS_DLL_NOT_FOUND（实测真实发生过：
        # 只拷了 EasyLink.exe + easytier-core.exe，漏了 Packet.dll / WinDivert64.sys）
        if rc in (3221225781, -1073741515) or "0xc0000135" in low:
            return "组网内核缺少依赖文件（Packet.dll / WinDivert64.sys / wintun.dll），请重新安装完整客户端。"
        if "failed to create config from cli" in low:
            return "内核拒绝了启动参数：通行证格式不对或已损坏，请重新申请准入。"
        if "addrinuse" in low or "address already in use" in low or "10048" in low:
            return "本机端口被占用（多半还开着别的 EasyTier 或另一份客户端），请关掉后重试。"
        if "access is denied" in low or "os error 5" in low or "permission denied" in low:
            return "内核权限不足：请右键客户端，选择「以管理员身份运行」。"
        if "credential" in low and any(k in low for k in (
                "expired", "invalid", "not found", "denied", "revoke", "unauthor")):
            return "通行证已过期或被吊销，请让管理员重新发接入信息后再申请一次。"
        if "network identity not match" in low or "networkname" in low:
            return "网络名称与服务器不一致，请重新申请准入。"
        if "panic" in low:
            return "组网内核异常崩溃，请把 core.log 发给管理员。"
        return "组网内核启动失败或异常退出（返回码 %s），请查看 core.log。" % rc

    # ---------- 权限自查 ----------
    def set_perm_text(self, text, color=None):
        try:
            self.perm_label.config(text=text, fg=color or "#8b949e")
        except Exception:
            pass

    def refresh_perms(self, quiet=False):
        """向准入服务查「我这台设备现在被放行了哪些端口」。

        权限在服务端是「勾选才放行」，随时可能被管理员改掉。没有这个入口时，
        访客只能靠试——被挡了也不知道是没勾还是端口写错。
        只查自己的单号，返回的也只有端口号，不含任何服务名或别人的信息。
        """
        rid = str(self.cfg.get("rid") or "")
        base = str(self.cfg.get("admit_url") or "")
        if not rid or not base:
            self.set_perm_text("还没有获批记录：先请求准入")
            if not quiet:
                messagebox.showinfo("还没有权限信息",
                    "本机还没有获批记录。请先粘贴管理员给的接入信息，点「请求准入」。")
            return
        self.btn_perm.config(state="disabled", text="查询中")
        self.set_perm_text("正在查询当前权限…")

        def work():
            ui = self.ui
            ctx = ssl._create_unverified_context()
            try:
                q = urllib.request.Request(base + "/api/status/" + rid)
                with urllib.request.urlopen(q, timeout=10, context=ctx) as r:
                    st = json.loads(r.read().decode() or "{}")
            except Exception as e:
                ui(lambda: self.btn_perm.config(state="normal", text="刷新权限"))
                ui(lambda: self.set_perm_text("查不到权限：连不上申请服务", COLORS["error"]))
                if not quiet:
                    ui(lambda: messagebox.showerror(
                        "查询失败",
                        "连不上申请服务：%s" % e + chr(10) * 2 +
                        "请检查申请地址是否还能访问。"))
                return
            state = st.get("status")
            ports = st.get("granted_ports") or []
            ui(lambda: self.btn_perm.config(state="normal", text="刷新权限"))
            if state == "approved":
                if ports:
                    txt = "当前放行端口：" + ", ".join(str(p) for p in ports)
                    col = COLORS["ok"]
                else:
                    txt = "当前没有放行任何端口（管理员未勾选服务）"
                    col = COLORS["error"]
                ui(lambda: self.set_perm_text(txt, col))
            elif state == "pending":
                ui(lambda: self.set_perm_text("申请还在等待管理员批准", COLORS["busy"]))
            elif state in ("expired", "revoked"):
                ui(lambda: self.set_perm_text("通行证已过期或被吊销，请重新申请",
                                              COLORS["error"]))
            elif state == "rejected":
                ui(lambda: self.set_perm_text("申请已被拒绝", COLORS["error"]))
            else:
                ui(lambda: self.set_perm_text("查不到当前权限（状态 %s）" % state))
        threading.Thread(target=work, daemon=True).start()

    # ---------- 连接后自动装证书（v1.0） ----------
    # 客户端 exe 本身带 uac_admin 清单（创建 TUN 必须管理员），所以这里直接调用系统
    # certutil 写「受信任的根证书颁发机构」，不再弹第二次 UAC、不弹任何确认框。
    # 只装服务器按本申请单 granted_services 下发的子 CA（每服务一张，未授权的服务
    # 拿不到它的 CA 也就补不全证书链），已经装过的按 SHA1 指纹跳过。
    def _cert_thumb(self, der):
        return hashlib.sha1(der).hexdigest().upper()

    def _cert_installed(self, thumb):
        try:
            r = subprocess.run(["certutil", "-store", "Root", thumb],
                               capture_output=True, text=True, timeout=30,
                               creationflags=CREATE_NO_WINDOW)
            return r.returncode == 0
        except Exception:
            return False

    def _add_cert_store(self, der, thumb):
        d = self.cert_dir()
        p = os.path.join(d, "EasyLink-%s.cer" % thumb[:12])
        try:
            with open(p, "wb") as f:
                f.write(der)
            r = subprocess.run(["certutil", "-addstore", "-f", "Root", p],
                               capture_output=True, text=True, timeout=60,
                               creationflags=CREATE_NO_WINDOW)
            return r.returncode == 0, ((r.stdout or "") + (r.stderr or ""))[:200]
        except Exception as e:
            return False, str(e)
        finally:
            try:
                os.remove(p)
            except Exception:
                pass

    def start_auto_certs(self):
        """连接成功（首次）时调用：后台把「被批准服务」的证书静默装满。只触发一次/每次连接。"""
        if self._cert_started or self._cert_busy:
            return
        if not str(self.cfg.get("rid") or ""):
            return
        self._cert_started = True
        self._cert_busy = True
        threading.Thread(target=self._auto_cert_worker, daemon=True).start()

    def _auto_cert_worker(self):
        try:
            for attempt in range(2):
                fail = self._auto_cert_once()
                if not fail:
                    break
                if attempt == 0:
                    time.sleep(5)   # 网络抖动/刚连上组网时给一次重试
        except Exception as e:
            self.log_line("自动安装证书出错：%r" % (e,))
        finally:
            self._cert_busy = False

    def _auto_cert_once(self):
        """执行一轮自动安装，返回失败列表（空 = 全部成功/已存在）。"""
        ok, res = self.fetch_bootstrap()
        if not ok:
            self.log_line("自动安装证书：没拿到证书清单（%s）" % (res,))
            return []
        base = str(self.cfg.get("admit_url") or "")
        rid = str(self.cfg.get("rid") or "")
        ctx = ssl._create_unverified_context()
        done, skip, fail = [], [], []
        for it in (res.get("items") or []):
            sid = str(it.get("sid") or "")
            if not sid:
                continue
            url = "%s/api/bootstrap/%s/ca/%s.der" % (base, rid, sid)
            try:
                with urllib.request.urlopen(url, timeout=20, context=ctx) as r:
                    der = r.read()
            except Exception as e:
                fail.append("%s(%s)" % (sid, getattr(e, "code", e)))
                continue
            # 证书指纹固定：服务端在清单里给了这张子 CA 的 SHA-256，
            # 下载后先核对指纹再入根存储。安装前本机还不信任这张 CA，
            # 不能只靠 TLS 链校验（服务器是自签证书，只能不校验证书链）。
            want = str(it.get("fp") or "").replace(":", "").replace("-", "").strip().upper()
            if want and hashlib.sha256(der).hexdigest().upper() != want:
                fail.append("%s(指纹不匹配，已拒绝安装)" % sid)
                continue
            thumb = self._cert_thumb(der)
            if self._cert_installed(thumb):
                skip.append(sid)
                continue
            good, msg = self._add_cert_store(der, thumb)
            if good:
                done.append(sid)
            else:
                fail.append("%s(%s)" % (sid, msg))
        self.log_line("自动安装证书：新装 %d 个，已存在 %d 个，失败 %d 个%s"
                      % (len(done), len(skip), len(fail),
                         ("（" + "; ".join(fail[:4]) + "）") if fail else ""))
        return fail

    # ---------- 一键安装证书 ----------
    def cert_dir(self):
        d = os.path.join(CONF_DIR, "certs")
        os.makedirs(d, exist_ok=True)
        return d

    def fetch_bootstrap(self):
        """向服务器拉取「我这台设备获批的」证书清单与安装脚本。

        返回 (ok, payload_or_error)。只拿公开信息：CA 证书与脚本，
        不含任何密码。范围由服务端按申请单的 granted_services 限定。
        """
        rid = str(self.cfg.get("rid") or "")
        base = str(self.cfg.get("admit_url") or "")
        if not rid or not base:
            return False, "还没有获批记录：请先请求准入"
        ctx = ssl._create_unverified_context()
        try:
            url = base + "/api/bootstrap/" + rid + "/info"
            with urllib.request.urlopen(url, timeout=15, context=ctx) as r:
                info = json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read().decode() or "{}").get("error", "")
            except Exception:
                msg = ""
            return False, msg or ("服务器返回 %d" % e.code)
        except Exception as e:
            return False, "连不上申请服务：%s" % e

        # 下载安装脚本（服务端已按获批服务生成好）
        ps1_rel = info.get("install_ps1") or ""
        if not ps1_rel:
            return False, "服务器没有返回安装脚本"
        try:
            with urllib.request.urlopen(base + ps1_rel, timeout=20, context=ctx) as r:
                ps1 = r.read()
        except Exception as e:
            return False, "下载安装脚本失败：%s" % e

        d = self.cert_dir()
        # 文件名必须与 .bat 启动器里找的一致，否则双击 bat 会提示找不到脚本
        ps1_path = os.path.join(d, "install-easytier-certs.ps1")
        with open(ps1_path, "wb") as f:
            f.write(ps1)
        # 同时存一份 .bat，用户可直接双击（客户端内已提权，这里只是备用入口）
        try:
            bat_rel = info.get("install_bat") or ""
            if bat_rel:
                with urllib.request.urlopen(base + bat_rel, timeout=15,
                                            context=ctx) as r:
                    bat = r.read()
                if bat:
                    with open(os.path.join(d, "install-easytier-certs.bat"), "wb") as f:
                        f.write(bat)
        except Exception:
            pass
        # 顺带存一份根 CA，便于手动安装或排查
        try:
            with urllib.request.urlopen(base + (info.get("root_ca") or ""),
                                        timeout=15, context=ctx) as r:
                root = r.read()
            if root:
                with open(os.path.join(d, "EasyTier-CA.crt"), "wb") as f:
                    f.write(root)
        except Exception:
            pass

        info["_ps1_path"] = ps1_path
        info["_dir"] = d
        return True, info

    def install_certs(self):
        """一键安装证书：拉脚本 → 提权执行 → 反馈结果。

        需要管理员权限（写 LocalMachine\\Root），用 Start-Process -Verb RunAs 提权。
        这里不弹 UAC 两次：脚本自身带提权逻辑，但直接以管理员启动更稳。
        """
        if not str(self.cfg.get("rid") or ""):
            messagebox.showinfo("还没有获批",
                "请先粘贴管理员给的接入信息，点「请求准入」。\n"
                "批准之后才能安装这台设备被授权的证书。")
            return
        self.btn_cert.config(state="disabled", text="获取中…")
        self.set_status("● 正在获取证书…", state="busy", bar="正在向服务器申请证书")

        def work():
            ui = self.ui
            ok, res = self.fetch_bootstrap()
            if not ok:
                ui(lambda: self.btn_cert.config(state="normal", text="安装证书"))
                ui(lambda: self.set_status("● 获取证书失败", state="error",
                                           detail=str(res), bar="证书获取失败"))
                ui(lambda: messagebox.showerror("获取证书失败", str(res)))
                return
            n = len(res.get("items") or [])
            ui(lambda: self.btn_cert.config(state="normal", text="安装证书"))
            if n == 0:
                ui(lambda: messagebox.showwarning(
                    "没有可安装的证书",
                    "管理员还没有为你勾选任何服务，或服务端尚未签发证书。\n\n"
                    "请让管理员在面板「② 设备与服务」里勾选需要访问的服务。"))
                ui(lambda: self.set_status("● 无可安装证书", state="idle",
                                           bar="管理员未勾选服务"))
                return
            ui(lambda: self._run_cert_installer(res))

        threading.Thread(target=work, daemon=True).start()

    def _run_cert_installer(self, info):
        """主线程：先确认，然后把耗时的提权安装丢到后台线程（不冻结界面）。"""
        ps1 = info.get("_ps1_path") or ""
        if not os.path.exists(ps1):
            messagebox.showerror("安装失败", "安装脚本没有下载成功，请重试。")
            return
        names = [str(it.get("label") or it.get("sid") or "") for it in
                 (info.get("items") or [])]
        if not messagebox.askyesno(
                "安装组网证书",
                "将安装 %d 个服务的证书，之后访问这些站点不再提示不安全：\n\n%s\n\n"
                "需要管理员权限（会弹出 UAC 确认框）。继续吗？"
                % (len(names), "\n".join("· " + x for x in names[:8]))):
            return
        self.set_status("● 等待授权…", state="busy", bar="请在 UAC 窗口点「是」")
        threading.Thread(target=self._cert_install_proc, args=(info, ps1),
                         daemon=True).start()

    def _cert_install_proc(self, info, ps1):
        ui = self.ui
        try:
            # -Wait 让客户端能拿到退出码，据此判断成败；
            # ET_CERT_NOPAUSE=1 让脚本结束后不要停在「按回车退出」等输入
            env = dict(os.environ)
            env["ET_CERT_NOPAUSE"] = "1"
            p = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-Command",
                 "Start-Process -FilePath powershell.exe -Verb RunAs -Wait "
                 "-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass',"
                 "'-File','%s'" % ps1.replace("'", "''")],
                capture_output=True, text=True, timeout=180,
                creationflags=CREATE_NO_WINDOW, env=env)
            rc = p.returncode
        except Exception as e:
            ui(lambda: self.set_status("● 安装失败", state="error", bar="证书安装失败"))
            ui(lambda: messagebox.showerror("安装失败", str(e)))
            return
        # 用户点了「否」时 Start-Process 抛 1223 或返回非 0
        if rc not in (0, None):
            ui(lambda: self.set_status("● 未安装", state="idle", bar="证书安装被取消或失败"))
            ui(lambda: messagebox.showinfo("未安装",
                "证书安装没有完成（可能取消了 UAC 授权）。\n\n"
                "也可以手动运行：\n%s" % ps1))
            return
        ui(lambda: self.set_status("● 证书已安装", state="ok",
                                   detail="组网站点现在应显示安全",
                                   bar="证书安装完成"))
        ui(lambda: messagebox.showinfo("完成",
            "证书安装完成。\n\n"
            "请完全退出并重启浏览器（Chrome/Edge 要关闭所有窗口），"
            "再访问组网站点就不会提示不安全了。\n\n"
            "安装脚本保存在：\n%s" % info.get("_dir", "")))

    # ---------- 请求准入 ----------
    def machine_id(self):
        return "%x-%s" % (uuid.getnode(), os.environ.get("USERNAME", "user"))

    def request_access(self):
        base = self.parse_input()
        if base is None:
            return
        if not base:
            messagebox.showwarning("还没填接入信息",
                "把管理员给的 JSON 直接粘贴到上面的输入框，\n"
                "或者只填一行申请地址，然后点「请求准入」。")
            self.admit_entry.focus_set()
            return
        self.btn_apply.config(state="disabled", text="申请中…")
        self.set_status("● 正在申请…", state="busy", bar="正在提交申请")
        threading.Thread(target=self._apply_worker, args=(base,), daemon=True).start()

    def _apply_worker(self, base):
        """提交申请 → 轮询审批 → 批准后自动保存网络名 / 通行证 / 对端"""
        ui = self.ui          # 所有界面更新一律投递到主线程队列

        def reset():
            self.btn_apply.config(state="normal", text="请求准入")

        # 访客还没装根 CA，申请这一步跳过证书校验；不涉及任何已有凭据。
        ctx = ssl._create_unverified_context()
        try:
            body = json.dumps({"hostname": socket.gethostname(),
                               "machine_id": self.machine_id(),
                               "note": "易联客户端请求准入",
                               "ticket": self.cfg.get("ticket", "")}).encode()
            req = urllib.request.Request(
                base + "/api/apply", data=body, method="POST",
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                d = json.loads(r.read().decode() or "{}")
            rid = d.get("rid")
            if not rid:
                raise RuntimeError("服务器没返回申请单号：%s" % d)
        except urllib.error.HTTPError as e:
            # 最常见的是 403：接入信息里的时变票据过期了
            try:
                err = json.loads(e.read().decode() or "{}").get("error", "")
            except Exception:
                err = ""
            msg = err or ("服务器返回 %d" % e.code)
            ui(reset)
            ui(lambda: self.set_status("● 接入信息已失效", state="error",
                                        detail=msg, bar="接入信息已失效"))
            ui(lambda: messagebox.showerror("申请没发出去",
                "%s\n\n请让管理员在 8899 面板重新点「复制访客接入 JSON」"
                "（或「复制申请地址」），把新信息粘贴进来再试一次。" % msg))
            return
        except Exception as e:
            ui(reset)
            ui(lambda: self.set_status("● 申请失败", state="error",
                                       detail="连不上申请服务", bar="申请失败"))
            ui(lambda: messagebox.showerror("申请失败",
                "连不上申请服务：%s\n\n"
                "请检查申请地址是否填对；如果服务器换过 IP，\n"
                "把新地址填进上面的输入框再试一次。" % e))
            return

        # 服务端给每张申请单设了等待上限：管理员一直不点「同意」就自动作废。
        # 客户端本地等待与它对齐，避免出现「这边还在等、那边已经不能批」。
        # 只取服务端给的「时长」pending_ttl，在本机时钟上换算截止时间；不能拿服务端的
        # pending_until 绝对时间和本机 time.time() 直接比——访客电脑时钟快几分钟就会
        # 立刻误判「已超时」，慢几小时就会一直空等（v1.0 修复）。
        pending_ttl = int(d.get("pending_ttl") or 600)
        pending_until = time.time() + pending_ttl
        deadline = pending_until + 15          # 留 15 秒读最终状态

        def wait_left():
            s = max(0, int(pending_until - time.time()))
            return "%d:%02d" % (s // 60, s % 60)

        ui(lambda: self.set_status("● 等待批准…", state="busy",
            detail="申请已发出（单号 %s…）\n管理员还没同意 · 剩余 %s"
                   % (rid[:8], wait_left()),
            bar="等待管理员批准 · 剩余 %s" % wait_left()))

        fails = 0            # 连续查询失败次数：偶发抖动忍一忍，长期失败要告诉用户
        while time.time() < deadline and not self._ui_closed:
            time.sleep(3)
            ui(lambda: self.set_status("● 等待批准…", state="busy",
                detail="申请已发出（单号 %s…）\n管理员还没同意 · 剩余 %s"
                       % (rid[:8], wait_left()),
                bar="等待管理员批准 · 剩余 %s" % wait_left()))
            try:
                q = urllib.request.Request(base + "/api/status/" + rid)
                with urllib.request.urlopen(q, timeout=10, context=ctx) as r:
                    st = json.loads(r.read().decode() or "{}")
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    ui(reset)
                    ui(lambda: self.set_status("● 申请单不存在", state="error",
                        detail="服务器上查不到这张申请单（可能服务端数据被重置）",
                        bar="申请单不存在 · 请重新申请"))
                    ui(lambda: messagebox.showwarning("申请单不存在",
                        "服务器上已经查不到这张申请单了。\n"
                        "请重新粘贴管理员给的接入信息，再点一次「请求准入」。"))
                    return
                fails += 1
                if fails < 8:
                    continue
            except Exception:
                fails += 1
                if fails < 8:
                    continue
            else:
                fails = 0
            if fails >= 8:
                ui(reset)
                ui(lambda: self.set_status("● 查不到申请进度", state="error",
                    detail="申请已发出，但连续多次查不到状态（网络不稳定）",
                    bar="无法查询审批状态"))
                ui(lambda: messagebox.showwarning("查不到申请进度",
                    "申请已经发出（单号 %s…），但客户端连续多次无法从服务器查到审批结果。\n\n"
                    "请检查网络后再点一次「请求准入」。" % rid[:8]))
                return
            state = st.get("status")
            if state == "approved":
                cred = st.get("credential") or ""
                net = st.get("network_name") or ""
                mesh_ip = st.get("mesh_ip") or ""
                mesh_cidr = st.get("mesh_cidr") or ""
                # JSON 显式给了 peer 就用它（服务器可能用独立域名）；否则从申请地址推导
                peer = self.cfg.get("peer") if self._peer_given else self.derive_peer(base)

                ports = st.get("granted_ports") or []

                def done():
                    self.cfg["credential"] = cred
                    self.cfg["rid"] = rid
                    if net:
                        self.cfg["network_name"] = net
                    if peer:
                        self.cfg["peer"] = peer
                    if mesh_ip:
                        self.cfg["mesh_ip"] = mesh_ip
                        self.cfg["mesh_cidr"] = mesh_cidr
                    # 记住获批的服务：决定「安装证书」能装到哪些
                    gs = st.get("granted_services") or []
                    if isinstance(gs, list):
                        self.cfg["granted_services"] = gs
                    save_conf(self.cfg)
                    reset()
                    self.set_perm_text(
                        ("当前放行端口：" + ", ".join(str(p) for p in ports)) if ports
                        else "当前没有放行任何端口（管理员未勾选服务）",
                        COLORS["ok"] if ports else COLORS["error"])
                    self.refresh()
                    self.set_status("● 已获批，可以连接", state="ok",
                                    detail="通行证与组网 IP 已拿到，点「连接」即可入网",
                                    bar="已获批 · 待连接")
                    messagebox.showinfo("已批准",
                        "现在点「连接」就能进组网。\n\n"
                        "能访问哪些服务，由管理员在面板里勾选决定；没勾选就是一个端口都碰不到。\n"
                        "管理员之后改了勾选，点主界面的「刷新权限」就能看到最新结果，"
                        "不用重新申请。")
                ui(done)
                return
            if state == "expired" and st.get("expired_reason") == "pending_timeout":
                ui(reset)
                ui(lambda: self.set_status("● 申请已超时", state="error",
                    detail="超过等待上限未处理，这张申请已作废",
                    bar="申请已超时 · 需重新申请"))
                ui(lambda: messagebox.showwarning("申请已超时",
                    "管理员长时间没有批准，这张申请已经自动作废，现在也没法补批。\n\n"
                    "请让管理员在 8899 面板点「重新发接入信息」"
                    "（或重新点「复制访客接入 JSON」）发给你，\n"
                    "把新内容粘贴进上面的输入框，然后再点一次「请求准入」。"))
                return
            if state in ("expired", "revoked"):
                ui(reset)
                ui(lambda: self.set_status("● 通行证已失效", state="error",
                                            bar="通行证已失效"))
                ui(lambda: messagebox.showinfo("通行证已失效",
                    "这张通行证已过期或被吊销，请重新点「请求准入」。"))
                return
            if state == "rejected":
                ui(reset)
                ui(lambda: self.set_status("● 申请被拒绝", state="error",
                                           bar="申请被拒绝"))
                ui(lambda: messagebox.showinfo("申请被拒绝",
                    "管理员拒绝了这次申请：%s" % (st.get("reason") or "无说明")))
                return
        ui(reset)
        ui(lambda: self.set_status("● 申请已超时", state="error",
            detail="超过等待上限未处理，这张申请已作废",
            bar="申请已超时 · 需重新申请"))
        ui(lambda: messagebox.showwarning("申请已超时",
            "已超过申请等待上限（%d 分钟），管理员还没批准，这张申请已作废。\n\n"
            "请让管理员重新点「复制访客接入 JSON」发给你，\n"
            "把新内容粘贴进输入框后再点一次「请求准入」。"
            % max(1, pending_ttl // 60)))

    # ---------- 高级设置（管理员） ----------
    def settings(self):
        win = tk.Toplevel(self.root)
        win.title("高级设置（管理员） · 易联客户端 %s" % APP_VER)
        win.geometry("450x360")
        win.configure(bg="#0d1117")
        win.transient(self.root)
        win.grab_set()
        try:
            win.iconbitmap(resource_path(ICON_FILE))
        except Exception:
            pass

        bg, fg, dim = "#0d1117", "#e6edf3", "#8b949e"
        tk.Label(win, text="高级设置", bg=bg, fg=fg,
                 font=("Microsoft YaHei UI", 13, "bold")).pack(pady=(16, 2))
        tk.Label(win, text="一般不用动；参数默认隐藏，仅管理员核对时打开",
                 bg=bg, fg=dim, font=("Microsoft YaHei UI", 9),
                 wraplength=390).pack(pady=(0, 10))

        entries = {}

        def field(label, key):
            tk.Label(win, text=label, bg=bg, fg=dim, anchor="w",
                     font=("Microsoft YaHei UI", 9)).pack(fill="x", padx=22, pady=(8, 2))
            e = tk.Entry(win, bg="#161b22", fg=fg, insertbackground=fg,
                         relief="flat", show="•", font=("Consolas", 10))
            e.insert(0, str(self.cfg.get(key, "")))
            e.pack(fill="x", padx=22, ipady=4)
            entries[key] = e

        field("网络名称（批准后自动带回）", "network_name")
        field("对端地址（自动推导，可改端口）", "peer")
        field("凭据 / 通行证（自动带回）", "credential")
        tk.Label(win, text="组网 IP：%s（批准后由服务端自动分配，不用填）"
                 % (self.cfg.get("mesh_ip") or "尚未分配"),
                 bg=bg, fg=dim, anchor="w", justify="left", wraplength=390,
                 font=("Microsoft YaHei UI", 9)).pack(fill="x", padx=22, pady=(10, 0))

        show = tk.BooleanVar(value=False)

        def toggle_show():
            for e in entries.values():
                e.config(show="" if show.get() else "•")

        tk.Checkbutton(win, text="显示参数（管理员核对用）", variable=show,
                       command=toggle_show, bg=bg, fg=dim, selectcolor="#161b22",
                       activebackground=bg, activeforeground=dim,
                       font=("Microsoft YaHei UI", 9)).pack(anchor="w", padx=20, pady=(12, 0))
        auto = tk.BooleanVar(value=self.cfg.get("autostart", False))
        tk.Checkbutton(win, text="开机自动启动并连接（只驻留系统托盘）", variable=auto,
                       bg=bg, fg=fg, selectcolor="#161b22", activebackground=bg,
                       activeforeground=fg, font=("Microsoft YaHei UI", 9)).pack(anchor="w", padx=20)

        def do_save():
            for k, e in entries.items():
                v = e.get().strip()
                if v:
                    self.cfg[k] = v
            self.cfg["autostart"] = bool(auto.get())
            save_conf(self.cfg)
            self.apply_autostart(self.cfg["autostart"])
            self.refresh()
            win.destroy()

        tk.Button(win, text="保存", command=do_save, relief="flat", bg="#238636",
                  fg="white", font=("Microsoft YaHei UI", 10), width=14).pack(pady=14)

    def apply_autostart(self, enable):
        exe = sys.executable if getattr(sys, "frozen", False) else ""
        if not exe:
            return
        try:
            if enable:
                subprocess.run(["schtasks", "/create", "/f", "/tn", APP,
                                "/tr", '"%s" --autostart' % exe,
                                "/sc", "onlogon", "/rl", "highest"],
                               capture_output=True, creationflags=CREATE_NO_WINDOW)
            else:
                subprocess.run(["schtasks", "/delete", "/f", "/tn", APP],
                               capture_output=True, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass


def main():
    autostart = "--autostart" in sys.argv
    root = tk.Tk()
    App(root, autostart=autostart)
    if autostart:
        # 开机自启只驻留托盘，不弹窗口
        root.withdraw()
    root.mainloop()


if __name__ == "__main__":
    main()
