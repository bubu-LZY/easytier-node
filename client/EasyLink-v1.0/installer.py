#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""易联客户端 安装程序

把随包附带的 payload 复制到安装目录，创建快捷方式、卸载入口，可选开机自启。
文件写入当前用户目录；exe 带 uac_admin 清单，运行时会弹 UAC（创建虚拟网卡需要）。

v1.2.0：
  · 配套客户端支持时变接入票据、服务端自动分配组网 IP
  · 程序 / 窗口图标、版本信息
  · 安装前自动识别并关闭占用安装目录的旧客户端（避免 Permission denied）
  · 覆盖正在运行的文件时用「先改名再复制」兜底
  · 只覆盖程序文件，绝不改动 %APPDATA%/EasyLink/config.json（接入配置保留）

v1.0：
  · 客户端新增「安装证书」：获批后按批准范围自动装 HTTPS 证书

v1.0：
  · 客户端内核加 --no-listener，不再与本机其它 EasyTier 抢 11010-11013
  · 连接状态改看内核真实握手日志；内核退出 / 连不上直接给出原因
  · 修界面线程安全、审批等待的时钟偏差

v1.0：
  · 连接成功后自动在后台装好被批准服务的证书（静默，无需人工确认）
"""
import os
import shutil
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, messagebox

APP_NAME = "易联客户端"
APP_ID = "EasyLink"
APP_VER = "1.0"
ICON_FILE = "easylink.ico"
DEFAULT_DIR = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                           "Programs", "EasyLink")
NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def here():
    return getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))


def resource_path(name):
    p = os.path.join(here(), "payload", name)
    if os.path.exists(p):
        return p
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "payload", name)


def payload_dir():
    return os.path.join(here(), "payload")


def run(cmd):
    try:
        subprocess.run(cmd, capture_output=True, creationflags=NO_WINDOW, timeout=30)
    except Exception:
        pass


def make_shortcut(lnk_path, target, workdir):
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$s = $ws.CreateShortcut('%s'); "
        "$s.TargetPath = '%s'; $s.WorkingDirectory = '%s'; "
        "$s.IconLocation = '%s'; $s.Save()"
        % (lnk_path, target, workdir, target)
    )
    run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])


def occupied_filter(target):
    """只匹配安装目录里的本程序进程，绝不误杀系统里其它 EasyTier 进程。"""
    t = target.replace("'", "''")
    return ("$_.Name -in @('EasyLink.exe','easytier-core.exe') -and "
            "$_.ExecutablePath -and "
            "$_.ExecutablePath.StartsWith('%s', "
            "[System.StringComparison]::OrdinalIgnoreCase)" % t)


def running_count(target):
    ps = "@(Get-CimInstance Win32_Process | Where-Object { %s }).Count" % occupied_filter(target)
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, timeout=20,
                           creationflags=NO_WINDOW)
        return int((r.stdout or "0").strip() or 0)
    except Exception:
        return 0


def stop_running(target):
    ps = ("Get-CimInstance Win32_Process | Where-Object { %s } | "
          "ForEach-Object { Stop-Process -Id $_.ProcessId -Force "
          "-ErrorAction SilentlyContinue }" % occupied_filter(target))
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                       capture_output=True, timeout=20, creationflags=NO_WINDOW)
    except Exception:
        pass


def safe_copy(src, dst):
    """Windows 允许重命名正在执行的 exe，但不允许覆盖；用改名兜底。"""
    try:
        shutil.copy2(src, dst)
        return
    except (PermissionError, OSError):
        pass
    bak = dst + ".old"
    try:
        if os.path.exists(bak):
            os.remove(bak)
    except Exception:
        pass
    os.replace(dst, bak)
    shutil.copy2(src, dst)
    try:
        os.remove(bak)
    except Exception:
        pass    # 旧句柄未释放也无妨，重启后自动消失


class Installer:
    def __init__(self, root):
        self.root = root
        root.title("%s %s · 安装程序" % (APP_NAME, APP_VER))
        root.geometry("540x400")
        root.resizable(False, False)
        try:
            root.iconbitmap(resource_path(ICON_FILE))
        except Exception:
            pass

        bg, fg, dim = "#0d1117", "#e6edf3", "#8b949e"
        root.configure(bg=bg)

        tk.Label(root, text="安装 " + APP_NAME, bg=bg, fg=fg,
                 font=("Microsoft YaHei UI", 15, "bold")).pack(pady=(18, 2))
        tk.Label(root, text="EasyTier 访客接入  ·  v%s" % APP_VER,
                 bg=bg, fg=dim, font=("Microsoft YaHei UI", 9)).pack()

        box = tk.Frame(root, bg=bg)
        box.pack(fill="x", padx=28, pady=(16, 0))
        tk.Label(box, text="安装到", bg=bg, fg=dim, anchor="w",
                 font=("Microsoft YaHei UI", 9)).pack(fill="x")

        row = tk.Frame(box, bg=bg)
        row.pack(fill="x", pady=4)
        self.dir_var = tk.StringVar(value=DEFAULT_DIR)
        tk.Entry(row, textvariable=self.dir_var, bg="#161b22", fg=fg,
                 insertbackground=fg, relief="flat",
                 font=("Consolas", 9)).pack(side="left", fill="x", expand=True, ipady=4)
        tk.Button(row, text="浏览", command=self.browse, relief="flat",
                  bg="#21262d", fg=fg).pack(side="left", padx=(6, 0))

        self.v_desktop = tk.BooleanVar(value=True)
        self.v_start = tk.BooleanVar(value=True)
        self.v_auto = tk.BooleanVar(value=False)
        for text, var in (("创建桌面快捷方式", self.v_desktop),
                          ("添加到开始菜单", self.v_start),
                          ("开机自动启动（驻留系统托盘）", self.v_auto)):
            tk.Checkbutton(box, text=text, variable=var, bg=bg, fg=fg,
                           selectcolor="#161b22", activebackground=bg,
                           activeforeground=fg,
                           font=("Microsoft YaHei UI", 9)).pack(anchor="w")

        tk.Label(box, text="升级安装会保留你的接入配置；如旧客户端正在运行，会自动关闭。",
                 bg=bg, fg="#484f58", justify="left", wraplength=470,
                 font=("Microsoft YaHei UI", 8)).pack(anchor="w", pady=(10, 0))

        self.log = tk.Label(root, text="", bg=bg, fg=dim,
                            font=("Microsoft YaHei UI", 9), wraplength=470)
        self.log.pack(pady=(12, 0))

        tk.Button(root, text="开始安装", command=self.install, relief="flat",
                  bg="#238636", fg="white", width=18,
                  font=("Microsoft YaHei UI", 11)).pack(pady=14)
        tk.Label(root, text="安装完成后可在系统托盘右键快速连接 / 断开",
                 bg=bg, fg="#484f58", font=("Microsoft YaHei UI", 8)).pack(side="bottom", pady=6)

    def browse(self):
        p = filedialog.askdirectory(initialdir=self.dir_var.get() or DEFAULT_DIR)
        if p:
            self.dir_var.set(os.path.join(p, "EasyLink"))

    def say(self, text):
        self.log.config(text=text)
        self.root.update_idletasks()

    def install(self):
        target = self.dir_var.get().strip()
        if not target:
            messagebox.showwarning("提示", "请选择安装目录")
            return
        src = payload_dir()
        if not os.path.isdir(src):
            messagebox.showerror("安装包损坏", "找不到内置文件，请重新下载。")
            return

        try:
            n = running_count(target)
            if n:
                if not messagebox.askyesno(
                        "检测到旧版正在运行",
                        "有 %d 个易联客户端进程正在运行，安装需要先关闭它们。\n"
                        "只会关闭本安装目录里的程序，不会影响其它组网程序。\n\n"
                        "现在关闭并继续安装吗？" % n):
                    self.say("已取消，请先关闭旧客户端再重试")
                    return
                self.say("正在关闭旧客户端…")
                stop_running(target)

            self.say("正在复制文件…")
            os.makedirs(target, exist_ok=True)
            for name in os.listdir(src):
                s = os.path.join(src, name)
                d = os.path.join(target, name)
                if os.path.isdir(s):
                    shutil.copytree(s, d, dirs_exist_ok=True)
                else:
                    safe_copy(s, d)

            exe = os.path.join(target, "EasyLink.exe")
            if not os.path.exists(exe):
                raise RuntimeError("复制后找不到 EasyLink.exe")

            q = lambda p: p.replace("'", "''")

            if self.v_desktop.get():
                self.say("创建桌面快捷方式…")
                desk = os.path.join(os.path.expanduser("~"), "Desktop")
                make_shortcut(os.path.join(desk, APP_NAME + ".lnk"), q(exe), q(target))

            if self.v_start.get():
                self.say("添加到开始菜单…")
                sm = os.path.join(os.environ.get("APPDATA", ""),
                                  "Microsoft", "Windows", "Start Menu", "Programs")
                make_shortcut(os.path.join(sm, APP_NAME + ".lnk"), q(exe), q(target))

            self.say("注册卸载入口…")
            uninst = os.path.join(target, "卸载.cmd")
            with open(uninst, "w", encoding="gbk") as f:
                f.write("@echo off\r\n"
                        "taskkill /f /im EasyLink.exe >nul 2>&1\r\n"
                        "schtasks /delete /f /tn EasyLink >nul 2>&1\r\n"
                        'reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\'
                        'Uninstall\\' + APP_ID + '" /f >nul 2>&1\r\n'
                        "cd /d \"%TEMP%\"\r\n"
                        'rmdir /s /q "' + target + '"\r\n')
            reg = (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall"
                   + "\\" + APP_ID)
            for k, t, v in (("DisplayName", "REG_SZ", APP_NAME),
                            ("DisplayVersion", "REG_SZ", APP_VER),
                            ("InstallLocation", "REG_SZ", target),
                            ("UninstallString", "REG_SZ", '"%s"' % uninst)):
                run(["reg", "add", reg, "/v", k, "/t", t, "/d", v, "/f"])

            if self.v_auto.get():
                self.say("注册开机自启…")
                run(["schtasks", "/create", "/f", "/tn", APP_ID,
                     "/tr", '"%s" --autostart' % exe, "/sc", "onlogon", "/rl", "highest"])

            self.say("安装完成 · v%s" % APP_VER)
            if messagebox.askyesno("安装完成",
                                   "已安装到：\n%s\n\n现在启动吗？" % target):
                os.startfile(exe)
            self.root.destroy()
        except PermissionError as e:
            messagebox.showerror("安装失败：文件被占用",
                "有程序仍在占用安装目录里的文件：\n%s\n\n"
                "请关闭旧客户端后重新运行本安装程序。" % e)
            self.say("安装失败：文件被占用")
        except Exception as e:
            messagebox.showerror("安装失败", str(e))
            self.say("安装失败：" + str(e))


if __name__ == "__main__":
    root = tk.Tk()
    Installer(root)
    root.mainloop()
