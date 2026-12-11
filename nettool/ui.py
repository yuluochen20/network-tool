# -*- coding: utf-8 -*-
"""Tkinter 界面：悬浮提示、长 Ping 窗口、主应用（批量 Ping / 设备发现 / 海康 / 大华）。"""
import csv
import queue
import re
import select
import socket
import struct
import subprocess
import threading
import time
import webbrowser
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import ttk, filedialog, messagebox

from . import core, protocols
from .constants import (
    COLOR_ONLINE, COLOR_OFFLINE, COLOR_IDLE, PROBE_PORTS,
    CREATE_NO_WINDOW, DEVICE_POOL_WORKERS, PROBE_POOL_WORKERS,
    UI_BG, UI_CARD, UI_BORDER, UI_PRIMARY, UI_PRIMARY_HOVER,
    UI_PRIMARY_LIGHT, UI_TEXT, UI_TEXT_SUB, UI_TEXT_MUTED, UI_HEAD_BG,
    UI_HEAD_FG, UI_ZEBRA, UI_SELECT, UI_SUCCESS, UI_DANGER,
    UI_INPUT_BORDER, UI_TIP,
)


class Tooltip:
    """简易悬浮提示"""

    def __init__(self, widget):
        self.widget = widget
        self.tip = None

    def show(self, text, event):
        self.hide()
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        # 深色小字提示框，93% 不透明度，尽量少挡住格子
        tk.Label(
            self.tip, text=text, justify="left", background="#2B2F36",
            fg="#E8EAED", font=("Microsoft YaHei", 8), padx=8, pady=4,
        ).pack()
        try:
            self.tip.attributes("-alpha", 0.93)
        except Exception:
            pass
        self.tip.update_idletasks()
        w, h = self.tip.winfo_width(), self.tip.winfo_height()
        # 默认显示在鼠标上方，不挡下方格子；贴顶时改到下方，贴右时往左收
        x = event.x_root + 14
        y = event.y_root - h - 10
        if y < 36:
            y = event.y_root + 16
        if x + w > self.tip.winfo_screenwidth() - 10:
            x = event.x_root - w - 14
        self.tip.wm_geometry(f"+{x}+{y}")

    def hide(self):
        if self.tip:
            self.tip.destroy()
            self.tip = None


class LongPingWindow:
    """长 ping（持续 ping）窗口"""

    def __init__(self, master, ip):
        self.ip = ip
        self.proc = None
        self.running = False
        self.sent = self.recv = self.lost = 0

        self.win = tk.Toplevel(master)
        self.win.title(f"长Ping - {ip}")
        self.win.geometry("660x440")
        self.win.minsize(420, 260)
        self.win.protocol("WM_DELETE_WINDOW", self.on_close)

        top = ttk.Frame(self.win, padding=6)
        top.pack(fill="x")
        self.btn_toggle = ttk.Button(top, text="停止", command=self.toggle)
        self.btn_toggle.pack(side="left")
        ttk.Button(top, text="保存记录", command=self.save_log).pack(side="left", padx=6)
        self.lbl_stat = ttk.Label(top, text="已发 0 / 收到 0 / 丢失 0 (0.0%)")
        self.lbl_stat.pack(side="right")

        self.txt = tk.Text(self.win, font=("Consolas", 10), state="disabled",
                           bg="#1E1E1E", fg="#D4D4D4", wrap="none")
        self.txt.pack(fill="both", expand=True, padx=6, pady=(0, 2))
        ttk.Sizegrip(self.win).pack(side="right", anchor="se", padx=2, pady=1)
        self.win.after(150, self.start)

    def toggle(self):
        if self.running:
            self.stop()
            self.log("—— 已手动停止 ——", "#FFA500")
        else:
            self.start()

    def start(self):
        if self.running:
            return
        self.running = True
        self.btn_toggle.config(text="停止")
        self.proc = subprocess.Popen(
            ["ping", "-t", self.ip], stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, creationflags=CREATE_NO_WINDOW,
        )
        threading.Thread(target=self.reader, daemon=True).start()

    def reader(self):
        proc = self.proc
        try:
            for raw in iter(proc.stdout.readline, b""):
                line = raw.decode("gbk", errors="ignore").strip()
                if not line:
                    continue
                ts = time.strftime("%H:%M:%S")
                low = line.lower()
                if "ttl=" in low:
                    self.sent += 1
                    self.recv += 1
                    m = re.search(r"[=<]\s*(\d+)\s*ms", line)
                    lat = m.group(1) + "ms" if m else "-"
                    self.win.after(0, self.log,
                                   f"[{ts}] 回复  时间={lat:>6}  {line}", "#4EC94E")
                elif "超时" in line or "timed out" in low or "无法访问" in line \
                        or "unreachable" in low:
                    self.sent += 1
                    self.lost += 1
                    self.win.after(0, self.log, f"[{ts}] {line}", "#FF6B6B")
                elif "中断" in line or "abort" in low:
                    self.win.after(0, self.log, f"[{ts}] {line}", "#FFA500")
                else:
                    self.win.after(0, self.log, f"[{ts}] {line}", "#9CDCFE")
                self.win.after(0, self.update_stat)
        except Exception:
            pass
        finally:
            self.win.after(0, self._stopped)

    def _stopped(self):
        self.running = False
        self.btn_toggle.config(text="开始")

    def update_stat(self):
        total = self.recv + self.lost
        pct = (self.lost / total * 100) if total else 0.0
        self.lbl_stat.config(
            text=f"已发 {self.sent} / 收到 {self.recv} / 丢失 {self.lost} ({pct:.1f}%)"
        )

    def log(self, text, color=None):
        self.txt.config(state="normal")
        if color:
            tag = "c" + color[1:]
            self.txt.tag_configure(tag, foreground=color)
            self.txt.insert("end", text + "\n", tag)
        else:
            self.txt.insert("end", text + "\n")
        self.txt.see("end")
        self.txt.config(state="disabled")

    def save_log(self):
        path = filedialog.asksaveasfilename(
            title="保存长Ping记录", defaultextension=".txt",
            initialfile=f"长Ping_{self.ip.replace('.', '_')}.txt",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.txt.get("1.0", "end"))
            messagebox.showinfo("提示", "记录已保存", parent=self.win)
        except Exception as e:
            messagebox.showerror("错误", f"保存失败：{e}", parent=self.win)

    def stop(self):
        if self.proc:
            try:
                self.proc.terminate()
            except Exception:
                pass
            self.proc = None

    def on_close(self):
        self.stop()
        self.win.destroy()


class App:
    APP_NAME = "网络工具"
    APP_VERSION = "v1.2"
    APP_AUTHOR = "ysl"
    APP_EMAIL = "328357351@qq.com"

    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.gen = 0
        self.scanning = False
        self.results = {}           # octet -> (online, latency, ts)
        self.cells = []
        self.base = "192.168.0"
        self._font_size = 9
        self._resize_job = None
        self._pending_size = None

        # 设备发现在跑的状态
        self.dev_scanning = False
        self.dev_gen = 0
        self.devices = []           # [{ip, mac, vendor, dtype, ports, banner}]
        self._sort_state = {        # {页签: {col, desc, user}} 表头点击排序状态
            "dev": {"col": "ip", "desc": False},     # 默认就按 IP 数值升序
            "hik": {"col": "ip", "desc": False},
            "dahua": {"col": "ip", "desc": False},
        }
        self._hik_rows = []         # 海康页待插入队列（逐行出现）
        self._passive_seen = {}     # 常驻监听去重 {ip: 时间}
        self._history = core.load_history()
        self._nets = core.get_local_nets()   # [{ip, mask, bcast, name}]
        self.hik_ifaces = None          # 本次海康搜索使用的网卡
        self._tip_labels = []           # 底部说明文字（随窗口宽度自动换行）

        root.title("网络工具")
        root.geometry("960x720")
        root.minsize(760, 640)
        root.resizable(True, True)
        root.configure(bg=UI_BG)
        self._setup_theme()

        self.nb = ttk.Notebook(root)
        self.nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_ping = ttk.Frame(self.nb)
        self.tab_dev = ttk.Frame(self.nb)
        self.tab_hik = ttk.Frame(self.nb)
        self.tab_dahua = ttk.Frame(self.nb)
        self.nb.add(self.tab_ping, text="  批量Ping  ")
        self.nb.add(self.tab_dev, text="  设备发现  ")
        self.nb.add(self.tab_hik, text="  海康设备(SADP)  ")
        self.nb.add(self.tab_dahua, text="  大华设备  ")

        self._build_ping_tab()
        self._build_dev_tab()
        self._build_hik_tab()
        self._build_dahua_tab()
        # 建完表先按 IP 数值排一次（历史记录也一起排好）
        for w in ("dev", "hik", "dahua"):
            try:
                self._apply_sort(w)
            except Exception:
                pass

        bar = ttk.Frame(root)
        bar.pack(fill="x", side="bottom")
        ttk.Sizegrip(bar).pack(side="right", padx=(0, 2))
        ttk.Button(bar, text="关于", width=4,
                   command=self.show_about).pack(side="left", padx=(6, 4), pady=2)
        self.status = ttk.Label(
            bar, text="就绪",
            padding=(10, 4), relief="sunken", anchor="w")
        self.status.pack(side="left", fill="x", expand=True)
        ttk.Label(bar, text="网卡:").pack(side="right", pady=3)
        self.cb_iface = ttk.Combobox(bar, state="readonly", width=26,
                                     font=("Microsoft YaHei", 9))
        self.cb_iface.pack(side="right", padx=(4, 8), pady=3)
        self.cb_iface.bind("<<ComboboxSelected>>", self.on_iface_change)
        ttk.Button(bar, text="刷新", width=5,
                   command=self._load_ifaces).pack(side="right", padx=(4, 0))
        self._load_ifaces()

        root.bind("<Configure>", self._apply_tip_wrap)
        self.nb.bind("<<NotebookTabChanged>>", self._apply_tip_wrap)
        root.after(300, self._apply_tip_wrap)   # 初次布局后按实际宽度换行
        root.after(80, self.poll_queue)
        root.after(600, self._start_passive)

    # ==================== 主题 ====================
    def _setup_theme(self):
        """浅色现代卡片风：基于 clam 主题深度自定义配色与控件质感。"""
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        base_font = ("Microsoft YaHei", 9)
        self._base_font = base_font

        style.configure(".", font=base_font, background=UI_BG,
                        foreground=UI_TEXT, bordercolor=UI_BORDER,
                        focuscolor=UI_PRIMARY, highlightthickness=0)
        style.configure("TFrame", background=UI_BG)
        style.configure("TLabel", background=UI_BG, foreground=UI_TEXT)
        style.configure("TButton", background=UI_CARD, foreground=UI_TEXT,
                        bordercolor=UI_INPUT_BORDER, padding=(12, 6),
                        font=base_font)
        style.map("TButton",
                  background=[("hover", "#F1F5F9"), ("active", "#E9EEF4")],
                  bordercolor=[("hover", UI_PRIMARY)],
                  foreground=[("disabled", UI_TEXT_MUTED)])
        # 主按钮（强调色）
        style.configure("Primary.TButton", background=UI_PRIMARY,
                        foreground="#FFFFFF", bordercolor=UI_PRIMARY,
                        padding=(12, 6), font=base_font)
        style.map("Primary.TButton",
                  background=[("hover", UI_PRIMARY_HOVER),
                              ("active", UI_PRIMARY_HOVER)],
                  bordercolor=[("hover", UI_PRIMARY_HOVER)])
        style.configure("TEntry", fieldbackground=UI_CARD,
                        bordercolor=UI_INPUT_BORDER, padding=(6, 5))
        style.configure("TCombobox", fieldbackground=UI_CARD,
                        bordercolor=UI_INPUT_BORDER, padding=(6, 5))
        style.configure("TProgressbar", thickness=6,
                        background=UI_PRIMARY, troughcolor=UI_BORDER)
        # 表格
        style.configure("Treeview", background=UI_CARD, fieldbackground=UI_CARD,
                        foreground=UI_TEXT, rowheight=26, bordercolor=UI_BORDER,
                        font=base_font)
        style.map("Treeview",
                  background=[("selected", UI_SELECT)],
                  foreground=[("selected", UI_TEXT)])
        style.configure("Treeview.Heading", background=UI_HEAD_BG,
                        foreground=UI_HEAD_FG, font=("Microsoft YaHei", 9, "bold"),
                        padding=(8, 7), bordercolor=UI_BORDER)
        # 标签页
        style.configure("TNotebook", background=UI_BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(16, 8), background=UI_BG,
                        foreground=UI_TEXT_SUB, font=base_font)
        style.map("TNotebook.Tab",
                  background=[("selected", UI_CARD)],
                  foreground=[("selected", UI_PRIMARY)])
        # 滚动条
        style.configure("Vertical.Scrollbar", background=UI_CARD,
                        troughcolor=UI_BG, arrowcolor=UI_TEXT_SUB,
                        bordercolor=UI_BORDER, width=10)
        style.configure("Horizontal.Scrollbar", background=UI_CARD,
                        troughcolor=UI_BG, arrowcolor=UI_TEXT_SUB,
                        bordercolor=UI_BORDER, height=10)
        # 白色卡片容器
        style.configure("Card.TFrame", background=UI_CARD)
        style.configure("Card.TLabel", background=UI_CARD, foreground=UI_TEXT)
        style.configure("Card.TCheckbutton", background=UI_CARD)

    # ==================== 关于 ====================
    def show_about(self):
        messagebox.showinfo(
            "关于",
            f"{self.APP_NAME} {self.APP_VERSION}\n"
            f"批量Ping / 局域网设备发现（海康SADP、ONVIF、大华ConfigTool协议）\n\n"
            f"开发者：{self.APP_AUTHOR}\n"
            f"邮箱：{self.APP_EMAIL}\n"
            f"© 2026 {self.APP_AUTHOR}. 保留所有权利.")

    # ==================== 常驻监听（ConfigTool 同款）====================
    def _start_passive(self):
        self._passive_stop = threading.Event()
        ifaces = self.sel_ifaces() or [n["ip"] for n in self._nets]
        threading.Thread(target=self._passive_loop,
                         args=(self._passive_stop, ifaces), daemon=True).start()

    def _restart_passive(self):
        """切换网卡后重启常驻监听，让组播按新网卡加入"""
        if getattr(self, "_passive_stop", None):
            self._passive_stop.set()
        self._passive_seen.clear()
        self.root.after(400, self._start_passive)

    def _passive_loop(self, stop_evt=None, ifaces=None):
        """程序一启动就一直在听：设备主动上报/心跳/应答，随时收进来。
        ConfigTool 之所以"ping 不通也能搜到"，很大程度就是它常驻监听。"""
        socks = []
        ok_ports = []
        ifaces = ifaces or [n["ip"] for n in self._nets]

        def add(port, group=None):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("", port))
                if group:
                    for ip in ifaces:
                        try:
                            s.setsockopt(
                                socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                struct.pack("4s4s", socket.inet_aton(group),
                                            socket.inet_aton(ip)))
                        except OSError:
                            pass
                s.setblocking(False)
                socks.append(s)
                ok_ports.append(port)
            except OSError:
                pass

        add(37810, "239.255.255.251")    # 新固件 DHIP 通知
        add(5050)                        # 老固件上报
        add(30000, "239.255.255.250")    # 设备心跳
        if not socks:
            return
        self.q.put(("passive_info", list(ok_ports)))
        while not (stop_evt and stop_evt.is_set()):
            try:
                r, _, _ = select.select(socks, [], [], 1.5)
            except Exception:
                break
            if stop_evt and stop_evt.is_set():
                break
            for s in r:
                try:
                    data, addr = s.recvfrom(65535)
                except Exception:
                    continue
                dev = protocols._parse_dahua_packet(data, addr)
                if not dev:
                    dev = protocols._parse_dahua_hb(data, addr)   # 30000 心跳/主动上报
                if not dev:
                    continue
                ip = dev["ip"]
                now = time.time()
                if now - self._passive_seen.get(ip, 0) < 300:
                    continue          # 5 分钟内同一台不重复入表
                self._passive_seen[ip] = now
                dev["source"] = "被动监听"
                self.q.put(("dahua_add", ip, dev))
        for s in socks:
            try:
                s.close()
            except Exception:
                pass

    # ==================== 说明文字自动换行 ====================
    def _add_tip(self, tab, text, row):
        """页面底部的灰色说明文字：小字号、随窗口宽度自动换行、尽量省地方"""
        lbl = ttk.Label(tab, padding=(10, 1, 10, 2), foreground=UI_TIP,
                        font=("Microsoft YaHei", 8), text=text,
                        wraplength=820, justify="left")
        lbl.grid(row=row, column=0, sticky="ew")
        self._tip_labels.append(lbl)
        return lbl

    def _apply_tip_wrap(self, event=None):
        if event is not None and event.widget is not self.root:
            return                      # 只响应主窗口尺寸变化
        rw = self.root.winfo_width()
        for lbl in self._tip_labels:
            w = lbl.master.winfo_width()
            if w <= 80:                 # 页签还没显示过 → 按主窗口宽度估算
                w = rw - 40
            if w > 80:
                try:
                    lbl.config(wraplength=max(300, w - 28))
                except Exception:
                    pass

    # ==================== 网卡选择 ====================
    def _load_ifaces(self):
        """刷新网卡下拉框（多网卡/插拔网线后点“刷新网卡”）"""
        try:
            self._nets = core.get_local_nets()
        except Exception:
            self._nets = []
        items = ["全部网卡（自动）"]
        for n in self._nets:
            items.append(f"{n['ip']} · {n.get('name') or '网卡'}")
        try:
            self.cb_iface["values"] = items
            if self.cb_iface.get() not in items:
                self.cb_iface.current(0)
        except Exception:
            pass

    def sel_ifaces(self):
        """当前选中的网卡 IP 列表；None = 全部网卡（自动）"""
        try:
            txt = (self.cb_iface.get() or "").strip()
        except Exception:
            return None
        if not txt or txt.startswith("全部"):
            return None
        ip = txt.split("·")[0].strip()
        return [ip] if ip else None

    def iface_label(self, ip):
        for n in self._nets:
            if n["ip"] == ip:
                return f"{ip}({n.get('name') or '网卡'})"
        return ip

    def on_iface_change(self, event=None):
        ips = self.sel_ifaces()
        self._passive_seen.clear()
        self._restart_passive()
        self.status.config(
            text=f"已切换网卡：{ips[0] if ips else '全部网卡（自动）'}"
                 f" —— 常驻监听已重启，后续搜索都用这块网卡")

    def _history_nets(self):
        """历史记录里出现过、但本机网卡没覆盖的网段（最多 2 个 C 段）"""
        local = {n["ip"].rsplit(".", 1)[0] for n in self._nets}
        pre_list = []
        for key in ("dahua", "hik"):
            for r in self._history.get(key) or []:
                ip = (r or {}).get("ip") or ""
                if ip.count(".") != 3:
                    continue
                pre = ip.rsplit(".", 1)[0]
                if pre not in local and pre not in pre_list:
                    pre_list.append(pre)
        out = []
        for pre in pre_list[:2]:
            out += [f"{pre}.{i}" for i in range(1, 255)]
        return out

    # ==================== 批量Ping 页 ====================
    def _build_ping_tab(self):
        tab = self.tab_ping
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        top = ttk.Frame(tab, padding=(8, 8, 8, 4))
        top.grid(row=0, column=0, sticky="ew")
        ttk.Label(top, text="起始网段:").pack(side="left")
        self.entry = ttk.Entry(top, width=20, font=("Consolas", 11))
        self.entry.insert(0, "192.168.0.0")
        self.entry.pack(side="left", padx=6)
        self.entry.bind("<Return>", lambda e: self.start_scan())
        self.btn_scan = ttk.Button(top, text="批量Ping", style="Primary.TButton",
                                   command=self.start_scan)
        self.btn_scan.pack(side="left", padx=(0, 6))
        self.btn_export = ttk.Button(top, text="导出报表", command=self.export_report,
                                     state="disabled")
        self.btn_export.pack(side="left")

        # 网格容器：随窗口拉伸，单元格均分；白底卡片 + 细分隔线
        holder = tk.Frame(tab, bg=UI_BORDER)
        holder.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.grid_holder = holder
        self.grid_frame = tk.Frame(holder, bg=UI_CARD)
        self.grid_frame.pack(fill="both", expand=True, padx=1, pady=1)
        for r in range(16):
            self.grid_frame.rowconfigure(r, weight=1, uniform="cell")
            self.grid_frame.columnconfigure(r, weight=1, uniform="cell")

        for i in range(256):
            row, col = divmod(i, 16)
            cell = tk.Label(self.grid_frame, text=str(i), relief="flat", bd=0,
                            bg=UI_CARD, fg=UI_TEXT_MUTED,
                            font=("Segoe UI", self._font_size, "bold"))
            cell.grid(row=row, column=col, sticky="nsew", padx=1, pady=1)
            tip = Tooltip(cell)
            cell.bind("<Enter>", lambda e, idx=i, t=tip: self.on_enter(e, idx, t))
            cell.bind("<Leave>", lambda e, t=tip: t.hide())
            cell.bind("<Button-1>", lambda e, idx=i: self.open_long_ping(idx))
            cell.bind("<Button-3>", lambda e, idx=i: self.cell_menu(e, idx))
            self.cells.append(cell)
        self.grid_frame.bind("<Configure>", self.on_grid_configure)

    def on_grid_configure(self, event):
        if event.width < 80 or event.height < 80:
            return
        self._pending_size = (event.width, event.height)
        if self._resize_job:
            self.root.after_cancel(self._resize_job)
        self._resize_job = self.root.after(120, self._apply_grid_font)

    def _apply_grid_font(self):
        self._resize_job = None
        if not self._pending_size:
            return
        w, h = self._pending_size
        cell = min(w, h) / 16.0
        # 字号随格子缩放，但限制在 6-9pt，接近参考工具的小数字风格
        size = int(cell * 0.24)
        size = max(6, min(9, size))
        if size != self._font_size:
            self._font_size = size
            f = ("Segoe UI", size, "bold")
            for c in self.cells:
                c.config(font=f)

    def parse_base(self):
        m = re.match(r"^\s*(\d{1,3})\.(\d{1,3})\.(\d{1,3})", self.entry.get().strip())
        if not m:
            return None
        parts = [int(g) for g in m.groups()]
        if any(p > 255 for p in parts):
            return None
        return ".".join(str(p) for p in parts)

    def start_scan(self):
        base = self.parse_base()
        if not base:
            messagebox.showerror("错误", "请输入正确的网段，例如 192.168.0.0")
            return
        if self.scanning:
            return
        self.scanning = True
        self.gen += 1
        gen = self.gen
        self.base = base
        self.results.clear()
        self.btn_scan.config(state="disabled")
        self.btn_export.config(state="disabled")
        for i, cell in enumerate(self.cells):
            cell.config(bg=UI_CARD, fg=UI_TEXT_MUTED, text=str(i))
        self.status.config(text=f"正在扫描 {base}.0 - {base}.255 ...")
        pool = ThreadPoolExecutor(max_workers=100)
        for i in range(256):
            pool.submit(self._ping_worker, i, f"{base}.{i}", gen)
        self._pool = pool

    def _ping_worker(self, idx, ip, gen):
        online, lat = core.ping_once(ip)
        self.q.put(("ping", gen, idx, ip, online, lat, time.strftime("%H:%M:%S")))

    def _hik_add_one(self, ip, dev, mac):
        new = {"model": dev.get("model") or "-",
               "serial": dev.get("serial") or "-",
               "version": dev.get("version") or "-",
               "init": dev.get("init") or "-",
               "http": dev.get("http_port") or "-",
               "mac": mac}
        exist = next((r for r in self.hik_records if r["ip"] == ip), None)
        if exist is not None:      # 命中上次记录 → 升级为在线
            changed = exist.pop("hist", None) is not None
            for k, v in new.items():
                if v not in ("", None, "-") and exist.get(k) in ("", None, "-"):
                    exist[k] = v
                    changed = True
            if changed:
                self._apply_sort("hik")
            return
        rec = dict(new, ip=ip)
        self.hik_records.append(rec)
        if self._can_append_tail("hik", rec):
            self._fill_hik_row(rec)        # 正好排末尾 → 直接追加，避免整表重绘闪烁
        elif self._sort_state.get("hik", {}).get("col"):
            self._apply_sort("hik")
        else:
            self._fill_hik_row(rec)
        self.lbl_hik.config(text=f"共 {len(self.hik_records)} 台")

    def _can_append_tail(self, which, rec):
        """当前按某列排序时，判断新记录是否正好排在有序列表的最后。
        是的话直接 append 一行即可，不必删表重插（设备多时整表重绘会闪）。"""
        st = self._sort_state.get(which) or {}
        col = st.get("col")
        if not col:
            return False
        recs = {"hik": self.hik_records, "dahua": self.dahua_records,
                "dev": self.devices}.get(which)
        if not recs or len(recs) < 2:
            return False
        key = core._col_sort_key(col, rec)
        desc = bool(st.get("desc"))
        for r in recs[:-1]:
            k = core._col_sort_key(col, r)
            if (k < key) if desc else (k > key):
                return False
        return True

    def _flush_hik_row(self):
        """每次 poll 只放一行，让设备像 ConfigTool 那样逐条出现"""
        if not self._hik_rows:
            return
        item = self._hik_rows.pop(0)
        if item[0] == "add":
            self._hik_add_one(item[1], item[2], item[3])
            return
        _, count = item
        self.hik_running = False
        self.btn_hik.config(state="normal")
        self.btn_hik_stop.config(state="disabled")
        self.hik_bar.stop()
        self._save_hist()
        self.status.config(
            text=f"海康设备搜索完成 — 共 {count} 台")

    def poll_queue(self):
        try:
            self._flush_hik_row()
            try:
                while True:
                    msg = self.q.get_nowait()
                    if msg[0] == "ping":
                        _, gen, idx, ip, online, lat, ts = msg
                        if gen != self.gen:
                            continue
                        self.results[idx] = (online, lat, ts)
                        self.cells[idx].config(
                            bg=COLOR_ONLINE if online else COLOR_OFFLINE, fg="white")
                    elif msg[0] == "dev_progress":
                        _, gen, text = msg
                        if gen == self.dev_gen:
                            self.status.config(text=text)
                    elif msg[0] == "dev_add":
                        _, gen, dev = msg
                        if gen == self.dev_gen:
                            self._add_device_row(dev)
                    elif msg[0] == "dev_done":
                        _, gen, count = msg
                        if gen == self.dev_gen:
                            self.dev_scanning = False
                            self.btn_dev.config(state="normal")
                            self.btn_dev_export.config(state="normal")
                            self.dev_bar.stop()
                            self.status.config(
                                text=f"设备发现完成 — 共发现 {count} 台设备")
                    elif msg[0] == "hik_add":
                        _, ip, dev, mac = msg
                        # 排队逐行出现（SADP 一轮会同时回十几台，一起插入会"一下全跳出来"）
                        self._hik_rows.append(("add", ip, dev, mac))
                    elif msg[0] == "hik_done":
                        _, count = msg
                        self._hik_rows.append(("done", count))
                    elif msg[0] == "passive_info":
                        if not (self.dahua_running or self.scanning
                                or self.dev_scanning or self.hik_running):
                            self.status.config(text="就绪")
                    elif msg[0] == "dahua_add":
                        _, ip, dev = msg
                        exist = next((r for r in self.dahua_records
                                      if r["ip"] == ip), None)
                        if exist is not None:
                            changed = exist.pop("hist", None) is not None
                            for k, v in dev.items():
                                if v not in ("", None, "-") and \
                                        exist.get(k) in ("", None, "-"):
                                    exist[k] = v
                                    changed = True
                            if changed:
                                if not exist.get("source") or exist["source"] == "上次记录":
                                    exist["source"] = dev.get("source") or "ConfigTool协议"
                                self._apply_sort("dahua")
                            continue
                        rec = {"ip": ip, "mac": dev.get("mac") or "-",
                               "model": dev.get("model") or "-",
                               "version": dev.get("version") or "-",
                               "serial": dev.get("serial") or "-",
                               "source": dev.get("source", "ConfigTool协议")}
                        self.dahua_records.append(rec)
                        if self._can_append_tail("dahua", rec):
                            self._fill_dahua_row(rec)
                        elif self._sort_state.get("dahua", {}).get("col"):
                            self._apply_sort("dahua")
                        else:
                            self._fill_dahua_row(rec)
                        self.lbl_dahua.config(text=f"共 {len(self.dahua_records)} 台")
                    elif msg[0] == "dahua_done":
                        _, n, pkts, matched, no5050 = msg
                        self.dahua_running = False
                        self.btn_dahua.config(state="normal")
                        self.btn_dahua_stop.config(state="disabled")
                        self.dahua_bar.stop()
                        if pkts == 0:
                            tip = ("未收到任何应答 — 本机防火墙可能拦了入站 UDP"
                                   "（5050/37810/30000），或设备关闭了发现/自动注册；"
                                   "可先用上面的起止 IP 扫描")
                        elif matched == 0:
                            tip = (f"收到 {pkts} 个 UDP 包但未识别 — "
                                   f"可能不是大华协议报文，请改用范围扫描")
                        else:
                            tip = f"收到 {pkts} 个应答包，识别 {n} 台"
                        if no5050 and not getattr(self, "dahua_unicast", False):
                            tip += ("；注意：UDP 5050 被系统服务(CDPSvc)占用，"
                                    "回固定 5050 的老固件可能漏发现")
                        self.status.config(
                            text=f"大华搜索结束 — {tip}")
                        self._save_hist()

                    elif msg[0] == "dahua_scan_done":
                        _, count = msg
                        self.dahua_running = False
                        self.btn_dahua.config(state="normal")
                        self.btn_dahua_scan.config(state="normal")
                        self.dahua_bar.stop()
                        self._save_hist()
                        self.status.config(
                            text=f"大华扫描完成 — 发现 {count} 台")
            except queue.Empty:
                pass

            if self.scanning:
                total = len(self.results)
                online_cnt = sum(1 for v in self.results.values() if v[0])
                self.status.config(
                    text=f"正在扫描 {self.base}.0 - {self.base}.255 ...  "
                         f"已响应 {total}/256，其中在线 {online_cnt} 台")
                if total >= 256:
                    self.scanning = False
                    self._pool.shutdown(wait=False)
                    self.btn_scan.config(state="normal")
                    self.btn_export.config(state="normal")
                    self.status.config(
                        text=f"扫描完成 — 在线 {online_cnt} 台 / 共 256 个地址")
        except Exception:
            pass          # 任何 UI 更新异常都不能让消息泵停摆
        finally:
            self.root.after(80, self.poll_queue)

    # ---------- 单元格交互 ----------
    def on_enter(self, event, idx, tip):
        ip = f"{self.base}.{idx}"
        r = self.results.get(idx)
        if r is None:
            text = f"IP: {ip}\n状态: 未扫描"
        else:
            online, lat, ts = r
            text = (f"IP: {ip}\n状态: {'在线' if online else '超时/不在线'}\n"
                    f"延迟: {lat if lat is not None else '-'} ms\n"
                    f"扫描时间: {ts}")
        tip.show(text, event)

    def open_long_ping(self, idx):
        LongPingWindow(self.root, f"{self.base}.{idx}")

    def copy_ip(self, idx):
        self.copy_text(f"{self.base}.{idx}")

    # ---------- 右键菜单 / 打开网页 ----------
    def copy_text(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.config(text=f"已复制: {text[:70]}")

    def open_web(self, ip, scheme="http", port=None):
        tail = f":{port}" if port else ""
        url = f"{scheme}://{ip}{tail}"
        try:
            webbrowser.open(url)
            self.status.config(text=f"已在浏览器打开 {url}")
        except Exception as e:
            self.status.config(text=f"打开 {url} 失败：{e}")

    def cell_menu(self, event, idx):
        ip = f"{self.base}.{idx}"
        menu = tk.Menu(self.root, tearoff=0)
        menu.add_command(label=f"打开网页  http://{ip}",
                         command=lambda: self.open_web(ip, "http"))
        menu.add_command(label=f"打开网页  https://{ip}",
                         command=lambda: self.open_web(ip, "https"))
        menu.add_separator()
        menu.add_command(label="长Ping", command=lambda: LongPingWindow(self.root, ip))
        menu.add_command(label="复制IP", command=lambda: self.copy_text(ip))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _dev_record(self, ip):
        return next((d for d in self.devices if d["ip"] == ip), None)

    def export_report(self):
        if not self.results:
            messagebox.showinfo("提示", "请先执行批量Ping")
            return
        path = filedialog.asksaveasfilename(
            title="导出报表", defaultextension=".csv",
            initialfile=f"Ping报表_{self.base.replace('.', '_')}"
                        f"_{time.strftime('%Y%m%d_%H%M%S')}.csv",
            filetypes=[("CSV 文件", "*.csv")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.writer(f)
                w.writerow(["序号", "IP地址", "状态", "延迟(ms)", "扫描时间"])
                online_cnt = 0
                for i in range(256):
                    r = self.results.get(i)
                    ip = f"{self.base}.{i}"
                    if r is None:
                        w.writerow([i, ip, "未扫描", "", ""])
                    else:
                        online, lat, ts = r
                        online_cnt += 1 if online else 0
                        w.writerow([i, ip, "在线" if online else "不在线",
                                    lat if lat is not None else "", ts])
                w.writerow([])
                w.writerow(["汇总", f"网段 {self.base}.0/24",
                            f"在线 {online_cnt} 台 / 共 256 地址",
                            f"导出时间 {time.strftime('%Y-%m-%d %H:%M:%S')}", ""])
            messagebox.showinfo("提示", f"报表已导出:\n{path}")
        except Exception as e:
            messagebox.showerror("错误", f"导出失败：{e}")

    # ==================== 局域网设备页 ====================
    def _build_dev_tab(self):
        tab = self.tab_dev
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(3, weight=1)

        bar = ttk.Frame(tab, padding=(8, 8, 8, 2))
        bar.grid(row=0, column=0, sticky="ew")
        ttk.Label(bar, text="起始IP:").pack(side="left")
        self.dev_start = ttk.Entry(bar, width=15, font=("Consolas", 10))
        self.dev_start.insert(0, "192.168.0.1")
        self.dev_start.pack(side="left", padx=(4, 8))
        ttk.Label(bar, text="结束IP:").pack(side="left")
        self.dev_end = ttk.Entry(bar, width=15, font=("Consolas", 10))
        self.dev_end.insert(0, "192.168.0.254")
        self.dev_end.pack(side="left", padx=(4, 8))
        self.btn_local = ttk.Button(bar, text="本机网段", command=self.fill_local_subnet)
        self.btn_local.pack(side="left")

        bar2 = ttk.Frame(tab, padding=(8, 2, 8, 2))
        bar2.grid(row=1, column=0, sticky="ew")
        self.btn_dev = ttk.Button(bar2, text="发现设备", style="Primary.TButton",
                                  command=self.start_device_scan)
        self.btn_dev.pack(side="left")
        self.btn_dev_export = ttk.Button(bar2, text="导出设备清单",
                                         command=self.export_devices, state="disabled")
        self.btn_dev_export.pack(side="left", padx=6)
        ttk.Label(bar2, text="（支持跨网段：填不同网段的起止 IP 即可）",
                  foreground=UI_TEXT_SUB).pack(side="left")
        self.lbl_dev = ttk.Label(bar2, text="共 0 台 / 视频设备 0 台", foreground=UI_TEXT)
        self.lbl_dev.pack(side="right")

        self.dev_bar = ttk.Progressbar(tab, mode="indeterminate")
        self.dev_bar.grid(row=2, column=0, sticky="ew", padx=8)

        cols = ("no", "ip", "dtype", "vendor", "model", "version", "serial",
                "mac", "status", "ports")
        heads = {"no": ("NO.", 45), "ip": ("IP地址", 110), "dtype": ("类型", 110),
                 "vendor": ("厂商", 90), "model": ("型号", 140),
                 "version": ("版本号", 115), "serial": ("序列号", 110),
                 "mac": ("MAC地址", 115), "status": ("状态", 65),
                 "ports": ("开放端口", 110)}
        wrap = ttk.Frame(tab)
        wrap.grid(row=3, column=0, sticky="nsew", padx=8, pady=8)
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        self._heads_dev = heads
        for c in cols:
            self.tree.column(c, width=heads[c][1], anchor="w", stretch=True)
        self._sortable_heading(self.tree, cols, heads, "dev")
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        self.tree.tag_configure("cam", background="#EAF7EF")
        self.tree.tag_configure("other", background=UI_CARD)
        self.tree.bind("<Double-1>", self.on_device_double_click)
        self.tree.bind("<Button-3>", self.on_device_right_click)

    # ==================== 海康 / 大华 独立页 ====================
    def _sort_tree(self, which, col):
        """点击表头排序：同列再点切换 升/降"""
        st = self._sort_state.setdefault(which, {"col": None, "desc": False})
        if st["col"] == col:
            st["desc"] = not st["desc"]        # 已在按该列排 → 反转
        else:
            st["col"], st["desc"] = col, False
        self._apply_sort(which)

    def _apply_sort(self, which):
        if which == "dev":
            recs, tree, heads = self.devices, self.tree, self._heads_dev
        elif which == "hik":
            recs, tree, heads = self.hik_records, self.hik_tree, self._heads_hik
        else:
            recs, tree, heads = self.dahua_records, self.dahua_tree, self._heads_dahua
        st = self._sort_state.setdefault(which, {"col": None, "desc": False})
        col, desc = st["col"], st["desc"]
        if col:
            try:
                recs.sort(key=lambda r: core._col_sort_key(col, r), reverse=desc)
            except Exception:
                pass
        tree.delete(*tree.get_children())
        if which == "dev":
            self._refill_dev_tree()
        elif which == "hik":
            for i, r in enumerate(recs, 1):
                self._fill_hik_row(r, i)
        else:
            for i, r in enumerate(recs, 1):
                self._fill_dahua_row(r, i)
        for c, spec in heads.items():
            base = spec[0]
            if c == col:
                tree.heading(c, text=base + ("  ▼" if desc else "  ▲"))
            else:
                tree.heading(c, text=base)

    def _sortable_heading(self, tree, cols, heads, which):
        """给除 NO. 以外的列挂上点击排序"""
        for c in cols:
            if c == "no":
                tree.heading(c, text=heads[c][0])
            else:
                tree.heading(c, text=heads[c][0],
                             command=lambda c=c, w=which: self._sort_tree(w, c))

    def _make_tree(self, parent, cols, heads, row, which):
        wrap = ttk.Frame(parent)
        wrap.grid(row=row, column=0, sticky="nsew", padx=8, pady=8)
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)
        tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        for c in cols:
            tree.column(c, width=heads[c][1], anchor="w", stretch=True)
        if which == "hik":
            self._heads_hik = heads
        else:
            self._heads_dahua = heads
        self._sortable_heading(tree, cols, heads, which)
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(wrap, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tree.tag_configure("cam", background="#EAF7EF")
        tree.tag_configure("hist", background=UI_ZEBRA, foreground=UI_TEXT_MUTED)
        tree.bind("<Double-1>", lambda e, t=tree: self._tree_long_ping(t))
        tree.bind("<Button-3>",
                  lambda e, t=tree, w=which: self._tree_menu(e, t, w))
        return tree

    def _tree_long_ping(self, tree):
        sel = tree.selection()
        if not sel:
            return
        LongPingWindow(self.root, tree.item(sel[0], "values")[1])

    def _rec_by_ip(self, which, ip):
        recs = (self.hik_records if which == "hik" else self.dahua_records)
        return next((r for r in recs if r["ip"] == ip), None)

    def _device_web_target(self, which, rec):
        """返回 (scheme, port) 用于打开设备 Web 管理页。"""
        if not rec:
            return "http", None
        port = rec.get("http") or rec.get("http_port") or ""
        if port and str(port).isdigit():
            return "http", int(port)
        return "http", None

    def _tree_menu(self, event, tree, which):
        row = tree.identify_row(event.y)
        if not row:
            return
        tree.selection_set(row)
        vals = tree.item(row, "values")
        ip = vals[1]
        rec = self._rec_by_ip(which, ip)
        menu = tk.Menu(self.root, tearoff=0)

        act = tk.Menu(menu, tearoff=0)
        # 激活：海康未初始化设备才可用；大华未上报激活状态，先占位
        init = (rec or {}).get("init") or ""
        can_activate = which == "hik" and "未初始化" in init
        act.add_command(label="激活设备", state=("normal" if can_activate else "disabled"),
                         command=lambda: self._open_action(which, rec, "activate"))
        act.add_command(label="网络参数（IP/掩码/网关）",
                        command=lambda: self._open_action(which, rec, "network"))
        act.add_command(label="修改密码",
                        command=lambda: self._open_action(which, rec, "password"))
        menu.add_cascade(label="设备操作", menu=act)
        menu.add_separator()

        scheme, port = self._device_web_target(which, rec)
        menu.add_command(label=f"打开 Web 管理页  http://{ip}" + (f":{port}" if port else ""),
                         command=lambda: self.open_web(ip, scheme, port))
        menu.add_command(label=f"打开网页  https://{ip}",
                         command=lambda: self.open_web(ip, "https"))
        menu.add_separator()
        menu.add_command(label="长Ping", command=lambda: LongPingWindow(self.root, ip))
        menu.add_command(label="复制IP", command=lambda: self.copy_text(ip))
        menu.add_command(label="复制本行信息",
                         command=lambda: self.copy_text(" | ".join(vals)))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    # ---------- 设备操作对话框（激活 / 网络参数 / 修改密码）----------
    def _open_action(self, which, rec, action):
        if not rec:
            messagebox.showinfo("提示", "未选中设备")
            return
        titles = {"activate": "激活设备", "network": "网络参数", "password": "修改密码"}
        notes = {
            "activate": "激活需向未激活设备下发厂商私有激活报文（密码按厂商规则加密）。"
                        "当前版本暂未实现本地协议下发，可先通过设备 Web 管理页完成激活。",
            "network": "修改 IP / 掩码 / 网关需设备已激活并通过认证。"
                       "当前版本暂未实现本地协议下发，可在 Web 管理页「网络配置」中修改。",
            "password": "修改密码需通过设备认证后再下发。"
                        "当前版本暂未实现，可在 Web 管理页「用户 / 密码」中修改。",
        }
        win = tk.Toplevel(self.root)
        win.transient(self.root)
        win.resizable(False, False)
        win.title(titles[action])
        pad = ttk.Frame(win, padding=16)
        pad.pack(fill="both", expand=True)

        info = (f"型号：{rec.get('model', '-')}    序列号：{rec.get('serial', '-')}\n"
                f"IP：{rec['ip']}    MAC：{rec.get('mac', '-')}")
        ttk.Label(pad, text=info, justify="left").pack(anchor="w")

        form = ttk.Frame(pad)
        form.pack(fill="x", pady=(12, 8))
        form.columnconfigure(1, weight=1)
        entries = {}
        row = 0

        def add_row(label, key, show=None):
            nonlocal row
            ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=4)
            e = ttk.Entry(form, show=show, width=28)
            e.grid(row=row, column=1, sticky="ew", pady=4, padx=(10, 0))
            entries[key] = e
            row += 1

        if action == "activate":
            add_row("激活密码：", "pwd", "*")
            add_row("确认密码：", "pwd2", "*")
        elif action == "network":
            add_row("IP 地址：", "ip")
            add_row("子网掩码：", "mask")
            add_row("网关：", "gw")
        else:
            add_row("旧密码：", "old", "*")
            add_row("新密码：", "pwd", "*")
            add_row("确认新密码：", "pwd2", "*")

        ttk.Label(pad, text=notes[action], foreground=UI_TEXT_SUB,
                  wraplength=380, justify="left").pack(anchor="w", pady=(4, 12))

        scheme, port = self._device_web_target(which, rec)
        btns = ttk.Frame(pad)
        btns.pack(fill="x")
        ttk.Button(btns, text=titles[action], style="Primary.TButton", state="disabled",
                   command=lambda: messagebox.showinfo(
                       "暂未支持", "该配置项待厂商私有协议支持，可先通过 Web 管理页操作。")
                   ).pack(side="left")
        ttk.Button(btns, text="打开 Web 管理页",
                   command=lambda: self.open_web(rec["ip"], scheme, port)
                   ).pack(side="left", padx=8)
        ttk.Button(btns, text="关闭", command=win.destroy).pack(side="right")

    def _clear_tree(self, which):
        if which == "hik":
            self.hik_records.clear()
            tree, lbl = self.hik_tree, self.lbl_hik
        else:
            self.dahua_records.clear()
            tree, lbl = self.dahua_tree, self.lbl_dahua
        for item in tree.get_children():
            tree.delete(item)
        lbl.config(text="共 0 台")
        if which == "hik":
            self._hik_rows.clear()
        # 清空同时清掉历史缓存，避免下次启动又冒出来
        self._history[which] = []
        core.save_history(self._history)

    # ---------- 搜索历史（只用于补扫网段，启动不入表）----------
    def _save_hist(self):
        keys = ("ip", "mac", "model", "version", "serial")

        def merge(recs, old):
            """本次结果 + 缓存里本次没搜到的（保历史不丢）"""
            out = [{k: r.get(k) for k in keys} for r in recs]
            ips = {r.get("ip") for r in out}
            for o in old or []:
                if isinstance(o, dict) and o.get("ip") and o["ip"] not in ips:
                    out.append({k: o.get(k) for k in keys})
            return out

        self._history = {
            "hik": merge(self.hik_records, self._history.get("hik")),
            "dahua": merge(self.dahua_records, self._history.get("dahua")),
        }
        core.save_history(self._history)

    # ---------- 海康 SADP 页 ----------
    def _build_hik_tab(self):
        self.hik_records = []
        self.hik_running = False
        tab = self.tab_hik
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(2, weight=1)

        bar = ttk.Frame(tab, padding=(8, 8, 8, 2))
        bar.grid(row=0, column=0, sticky="ew")
        self.btn_hik = ttk.Button(bar, text="搜索海康设备", style="Primary.TButton",
                                   command=self.start_hik_search)
        self.btn_hik.pack(side="left")
        self.btn_hik_stop = ttk.Button(bar, text="停止", state="disabled",
                                       command=self.stop_hik_search)
        self.btn_hik_stop.pack(side="left", padx=6)
        ttk.Button(bar, text="清空", command=lambda: self._clear_tree("hik")).pack(side="left")
        ttk.Button(bar, text="导出清单",
                   command=lambda: self.export_table("hik")).pack(side="left", padx=6)
        self.lbl_hik = ttk.Label(bar, text="共 0 台", foreground=UI_TEXT)
        self.lbl_hik.pack(side="right")

        self.hik_bar = ttk.Progressbar(tab, mode="indeterminate")
        self.hik_bar.grid(row=1, column=0, sticky="ew", padx=8)

        cols = ("no", "ip", "model", "serial", "version", "init", "http", "mac")
        heads = {"no": ("NO.", 45), "ip": ("IP地址", 115), "model": ("型号", 160),
                 "serial": ("序列号", 190), "version": ("版本号", 155),
                 "init": ("初始化状态", 95), "http": ("HTTP端口", 80),
                 "mac": ("MAC地址", 125)}
        self.hik_tree = self._make_tree(tab, cols, heads, 2, "hik")
        self._add_tip(tab, "右键设备行可激活未初始化设备、查看网络参数 / 修改密码，或打开 Web 管理页；"
                           "激活与改配的私有协议下发待后续版本支持。", 3)

    def _fill_hik_row(self, r, idx=None):
        self.hik_tree.insert("", "end", values=(
            idx or len(self.hik_records), r["ip"], r["model"], r["serial"],
            r["version"], r["init"], r["http"], r["mac"]),
            tags=("hist" if r.get("hist") else "cam",))

    def start_hik_search(self):
        if self.hik_running:
            return
        self.hik_running = True
        self.hik_stop_evt = threading.Event()
        self.btn_hik.config(state="disabled")
        self.btn_hik_stop.config(state="normal")
        self.hik_bar.start(12)
        # 点击搜索自动刷新
        self._refresh_tree("hik")
        self.nb.select(self.tab_hik)
        self.hik_ifaces = self.sel_ifaces()
        names = "、".join(self.iface_label(i) for i in
                          (self.hik_ifaces or [n["ip"] for n in self._nets]))
        self.status.config(text=f"正在发送 SADP 组播探测（网卡：{names}），"
                                f"没新设备后自动停止 ...")
        threading.Thread(target=self._hik_worker, daemon=True).start()

    def _hik_worker(self):
        """SADP 搜索：最少跑 MIN_RUN 秒，之后连续 IDLE_STOP 秒没有新设备就自动停。
        与大华页行为一致，不会一直转圈。"""
        seen = set()
        mac_table = {}
        MIN_RUN, IDLE_STOP, HARD_MAX = 12.0, 8.0, 60.0
        start = time.time()
        last_new = start
        try:
            while not self.hik_stop_evt.is_set():
                now = time.time()
                if now - start >= HARD_MAX:
                    break
                if now - start >= MIN_RUN and now - last_new >= IDLE_STOP:
                    break
                if not mac_table:
                    mac_table = core.read_arp()
                res = protocols.sadp_discover(2.5, ifaces=self.hik_ifaces)
                for ip, d in res.items():
                    if ip in seen:
                        continue
                    seen.add(ip)
                    last_new = time.time()
                    self.q.put(("hik_add", ip, d, mac_table.get(ip, "-")))
                time.sleep(0.3)
        finally:
            self.q.put(("hik_done", len(seen)))

    def stop_hik_search(self):
        if getattr(self, "hik_stop_evt", None):
            self.hik_stop_evt.set()
            self.btn_hik_stop.config(state="disabled")
            self.status.config(text="正在停止搜索 ...")

    # ---------- 大华页 ----------
    def _build_dahua_tab(self):
        self.dahua_records = []
        self.dahua_running = False
        self.dahua_targets = []
        self.dahua_ifaces = None
        self.dahua_unicast = False
        self.dahua_listen_sec = None   # None = 自适应：搜完自动停止
        tab = self.tab_dahua
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(3, weight=1)
        _base = ".".join(core.get_local_ips()[0].split(".")[:3])

        r0 = ttk.Frame(tab, padding=(8, 8, 8, 2))
        r0.grid(row=0, column=0, sticky="ew")
        ttk.Label(r0, text="起始IP:").pack(side="left")
        self.dahua_start = ttk.Entry(r0, width=15, font=("Consolas", 10))
        self.dahua_start.insert(0, f"{_base}.1")
        self.dahua_start.pack(side="left", padx=(4, 8))
        ttk.Label(r0, text="结束IP:").pack(side="left")
        self.dahua_end = ttk.Entry(r0, width=15, font=("Consolas", 10))
        self.dahua_end.insert(0, f"{_base}.254")
        self.dahua_end.pack(side="left", padx=(4, 8))
        self.btn_dahua_scan = ttk.Button(r0, text="扫描该范围(37777)",
                                         command=self.dahua_quick_scan)
        self.btn_dahua_scan.pack(side="left")
        self.lbl_dahua = ttk.Label(r0, text="共 0 台", foreground=UI_TEXT)
        self.lbl_dahua.pack(side="right")

        r1 = ttk.Frame(tab, padding=(8, 2, 8, 2))
        r1.grid(row=1, column=0, sticky="ew")
        self.btn_dahua = ttk.Button(r1, text="搜索大华设备", style="Primary.TButton",
                                    command=self.start_dahua_listen)
        self.btn_dahua.pack(side="left")
        self.btn_dahua_stop = ttk.Button(r1, text="停止", state="disabled",
                                         command=self.stop_dahua_listen)
        self.btn_dahua_stop.pack(side="left", padx=6)
        ttk.Label(r1, text="指定IP:").pack(side="left", padx=(10, 2))
        self.dahua_ip = ttk.Entry(r1, width=18, font=("Consolas", 10))
        self.dahua_ip.pack(side="left")
        self.btn_dahua_uni = ttk.Button(r1, text="单播探测",
                                        command=self.dahua_unicast_probe)
        self.btn_dahua_uni.pack(side="left", padx=(4, 10))
        ttk.Button(r1, text="清空",
                   command=lambda: self._clear_tree("dahua")).pack(side="left")
        ttk.Button(r1, text="导出清单",
                   command=lambda: self.export_table("dahua")).pack(side="left", padx=6)

        self.dahua_bar = ttk.Progressbar(tab, mode="indeterminate")
        self.dahua_bar.grid(row=2, column=0, sticky="ew", padx=8)

        cols = ("no", "ip", "mac", "model", "version", "serial", "source")
        heads = {"no": ("NO.", 45), "ip": ("IP地址", 125), "mac": ("MAC地址", 135),
                 "model": ("型号", 165), "version": ("版本号", 145),
                 "serial": ("序列号", 170), "source": ("来源", 120)}
        self.dahua_tree = self._make_tree(tab, cols, heads, 3, "dahua")
        self._add_tip(tab, "右键设备行可查看网络参数 / 修改密码，或打开 Web 管理页；"
                           "激活与改配的私有协议下发待后续版本支持。", 4)

    def _fill_dahua_row(self, r, idx=None):
        self.dahua_tree.insert("", "end", values=(
            idx or len(self.dahua_records), r["ip"], r.get("mac", "-"), r["model"],
            r["version"], r["serial"], r["source"]),
            tags=("hist" if r.get("hist") else "cam",))

    def start_dahua_listen(self, sec=None, targets=None, unicast=False):
        if self.dahua_running:
            return
        self.dahua_running = True
        self.dahua_stop = threading.Event()
        self.dahua_listen_sec = sec
        self.dahua_targets = list(targets or [])
        self.dahua_unicast = unicast   # True=只对 targets 单播，不发广播/组播
        # 完整搜索时，自动补扫历史记录里出现过的其它网段（跨网段只能靠单播）
        auto_ips = []
        if not sec and not self.dahua_targets:
            auto_ips = self._history_nets()
            if auto_ips:
                self.dahua_targets = auto_ips
        self.btn_dahua.config(state="disabled")
        self.btn_dahua_stop.config(state="normal")
        self.dahua_bar.start(12)
        # 点击搜索自动刷新：清掉在线行重新来，灰色"上次记录"保留
        self._refresh_tree("dahua")
        self.nb.select(self.tab_dahua)
        self.dahua_ifaces = self.sel_ifaces()
        ips = self.dahua_ifaces or [n["ip"] for n in self._nets]
        if auto_ips:
            pre = ", ".join(sorted({i.rsplit(".", 1)[0] for i in auto_ips}))
            extra = f"  自动补扫历史网段 {pre}.0/24"
        elif self.dahua_targets:
            extra = f"  单播目标 {len(self.dahua_targets)} 个"
        else:
            extra = ""
        mode = (f"{sec} 秒" if sec else
                "搜完自动停止（连续 8 秒无新设备即结束）")
        if unicast:
            self.status.config(
                text=f"正在单播探测 {len(self.dahua_targets)} 个指定 IP"
                     f"（只问它们，不发广播；{mode}）...")
        else:
            self.status.config(
                text=f"正在搜索大华设备（ConfigTool协议 v1/v2 组播+定向广播{extra}，"
                     f"{mode}）  网卡：{', '.join(ips)}")
        threading.Thread(target=self._dahua_worker, daemon=True).start()

    def _refresh_tree(self, which):
        """点击搜索时自动刷新：清空列表重新来"""
        recs = self.hik_records if which == "hik" else self.dahua_records
        recs.clear()
        if which == "hik":
            self._hik_rows.clear()   # 丢掉上一轮还没播完的行
        self._apply_sort(which)
        (self.lbl_hik if which == "hik" else self.lbl_dahua).config(
            text=f"共 {len(recs)} 台")

    @staticmethod
    def _parse_targets(raw):
        """解析目标：单个 IP / 多个(逗号) / 整段 192.168.1.1-254 / 192.168.1.0/24"""
        raw = (raw or "").replace("，", ",").replace("；", ",").replace(" ", ",")
        out = []
        for tok in re.split(r"[,;]+", raw):
            tok = tok.strip()
            if not tok:
                continue
            if "/" in tok:                       # 192.168.1.0/24
                base, _, bits = tok.partition("/")
                try:
                    socket.inet_aton(base)
                    n = int(bits)
                except (OSError, ValueError):
                    return [], f"网段写法不对：{tok}"
                if n != 24:
                    return [], "暂只支持 /24 网段，例如 192.168.1.0/24"
                pre = base.rsplit(".", 1)[0]
                out += [f"{pre}.{i}" for i in range(1, 255)]
                continue
            if "-" in tok:                       # 192.168.1.1-254
                a, _, b = tok.partition("-")
                a, b = a.strip(), b.strip()
                try:
                    socket.inet_aton(a)
                except OSError:
                    return [], f"起始 IP 不合法：{a}"
                pre = a.rsplit(".", 1)[0]
                try:
                    start = int(a.rsplit(".", 1)[1])
                except ValueError:
                    return [], f"起始 IP 不合法：{a}"
                if b.isdigit():
                    end = int(b)
                else:
                    try:
                        socket.inet_aton(b)
                    except OSError:
                        return [], f"结束 IP 不合法：{b}"
                    if b.rsplit(".", 1)[0] != pre:
                        return [], f"范围两端必须同一网段：{tok}"
                    end = int(b.rsplit(".", 1)[1])
                if end < start:
                    return [], f"范围写反了：{tok}"
                out += [f"{pre}.{i}" for i in range(start, end + 1)]
                continue
            try:
                socket.inet_aton(tok)
            except OSError:
                return [], f"不是合法 IP：{tok}"
            out.append(tok)
        seen, uniq = set(), []
        for ip in out:
            if ip not in seen:
                seen.add(ip)
                uniq.append(ip)
        if len(uniq) > 254:
            return [], "一次最多 254 个目标，请缩小范围"
        return uniq, None

    def dahua_unicast_probe(self):
        """对指定 IP（或整段）做单播探测 —— 跨网段、广播到不了时用这个"""
        ips, err = self._parse_targets(self.dahua_ip.get())
        if err:
            messagebox.showerror("格式错误", err)
            return
        if not ips:
            messagebox.showinfo(
                "提示",
                "请先在“指定IP”里填目标，支持三种写法：\n"
                "  单个：192.168.1.108\n"
                "  多个：192.168.1.108, 192.168.1.64\n"
                "  整段：192.168.1.1-254  或  192.168.1.0/24")
            return
        self.start_dahua_listen(sec=15, targets=ips, unicast=True)

    def _dahua_worker(self):
        stats = {}

        def on_dev(ip, dev):
            self.q.put(("dahua_add", ip, dev))

        uni = getattr(self, "dahua_unicast", False)

        def search_thread():
            try:
                protocols.dahua_search(self.dahua_listen_sec, self.dahua_stop,
                             on_dev, stats, targets=self.dahua_targets,
                             ifaces=self.dahua_ifaces, unicast_only=uni)
            except Exception:
                pass
            finally:
                # 搜索结束（自适应/超时/手动）→ 心跳监听一起收工
                self.dahua_stop.set()

        t = threading.Thread(target=search_thread, daemon=True)
        t.start()
        if not uni:      # 单播探测不开心跳：心跳会把全网设备都带进来
            try:
                # 心跳监听跟搜索同生命周期；上限拉长，实际由 stop_event 控制
                protocols.dahua_heartbeat_listen(180.0, self.dahua_stop, on_dev, stats,
                                       ifaces=self.dahua_ifaces)
            except Exception:
                pass
        t.join(timeout=5)
        self.q.put(("dahua_done", len(self.dahua_records),
                    stats.get("packets", 0), stats.get("matched", 0),
                    stats.get("no5050", False)))

    def stop_dahua_listen(self):
        if getattr(self, "dahua_stop", None):
            self.dahua_stop.set()
        self.dahua_running = False
        self.btn_dahua.config(state="normal")
        self.btn_dahua_stop.config(state="disabled")
        self.dahua_bar.stop()
        self.status.config(text=f"已停止搜索 — 共收到 {len(self.dahua_records)} 台大华设备")

    def dahua_quick_scan(self):
        """扫描指定范围：先协议单播（拿型号/MAC/序列号），再端口探测兜底"""
        if self.dahua_running:
            return
        ips, err = core.build_ip_range(self.dahua_start.get(), self.dahua_end.get(),
                                  limit=2048)
        if err:
            messagebox.showerror("错误", err)
            return
        self.dahua_running = True
        self.dahua_stop = threading.Event()
        self.dahua_ifaces = self.sel_ifaces()
        self.dahua_scan_desc = f"{ips[0]} - {ips[-1]}"
        self.btn_dahua.config(state="disabled")
        self.btn_dahua_stop.config(state="normal")
        self.btn_dahua_scan.config(state="disabled")
        self.dahua_bar.start(12)
        # 点击扫描自动刷新：清掉在线行，保留灰色「上次记录」行
        self._refresh_tree("dahua")
        self.nb.select(self.tab_dahua)
        self.status.config(
            text=f"正在扫描 {ips[0]} - {ips[-1]}（共 {len(ips)} 个地址）："
                 f"协议单播 + 端口探测 ...")
        threading.Thread(target=self._dahua_scan_worker, args=(ips,),
                         daemon=True).start()

    def _dahua_scan_worker(self, ips):
        found = []
        try:
            # 第一步：ConfigTool 协议单播（跨网段可达，能拿到型号/MAC/序列号）
            try:
                protocols.dahua_search(timeout=min(20.0, 8.0 + len(ips) * 0.05),
                             stop_event=self.dahua_stop,
                             on_device=lambda ip, d: self.q.put(
                                 ("dahua_add", ip, dict(d))),
                             targets=ips[:254], ifaces=self.dahua_ifaces,
                             unicast_only=True)
            except Exception:
                pass
            if self.dahua_stop.is_set():
                return
            # 第二步：端口探测兜底（只判大华系，型号显示"-"）
            def chk(ip):
                if core.tcp_open(ip, 37777, 0.3) or \
                        (core.tcp_open(ip, 80, 0.3) and core.tcp_open(ip, 554, 0.3)):
                    found.append(ip)
                    self.q.put(("dahua_add", ip, {
                        "source": "端口扫描(37777)", "model": "-",
                        "version": "-", "serial": "-"}))
            with ThreadPoolExecutor(max_workers=128) as ex:
                list(ex.map(chk, ips))
        finally:
            self.dahua_stop.set()
            self.btn_dahua_stop.config(state="disabled")
            self.q.put(("dahua_scan_done", len(found)))

    # ---------- 独立清单导出 ----------
    def export_table(self, which):
        recs = self.hik_records if which == "hik" else self.dahua_records
        if not recs:
            messagebox.showinfo("提示", "列表为空，请先执行搜索/监听")
            return
        if which == "hik":
            fields = [("ip", "IP地址"), ("model", "型号"), ("serial", "序列号"),
                      ("version", "版本号"), ("init", "初始化状态"),
                      ("http", "HTTP端口"), ("mac", "MAC地址")]
            default = f"海康设备清单_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        else:
            fields = [("ip", "IP地址"), ("model", "型号"), ("version", "版本号"),
                      ("serial", "序列号"), ("source", "来源")]
            default = f"大华设备清单_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        path = filedialog.asksaveasfilename(
            title="导出清单", defaultextension=".csv", initialfile=default,
            filetypes=[("CSV 文件", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.writer(f)
                w.writerow(["序号"] + [n for _, n in fields])
                for i, r in enumerate(recs, 1):
                    w.writerow([i] + [r.get(k, "") for k, _ in fields])
                w.writerow([])
                w.writerow(["合计", f"{len(recs)} 台",
                            f"导出时间 {time.strftime('%Y-%m-%d %H:%M:%S')}"])
            messagebox.showinfo("提示", f"已导出:\n{path}")
        except Exception as e:
            messagebox.showerror("错误", f"导出失败：{e}")

    def fill_local_subnet(self):
        ip = core.get_local_ip()
        base = ".".join(ip.split(".")[:3])
        for entry, tail in ((self.dev_start, "1"), (self.dev_end, "254")):
            entry.delete(0, "end")
            entry.insert(0, f"{base}.{tail}")
        self.status.config(text=f"本机 IP: {ip}（已填入本机网段）")

    def start_device_scan(self):
        ips, err = core.build_ip_range(self.dev_start.get(), self.dev_end.get())
        if err:
            messagebox.showerror("错误", err)
            return
        if self.dev_scanning:
            return
        self.dev_scanning = True
        self.dev_gen += 1
        gen = self.dev_gen
        self.dev_range_desc = f"{ips[0]}-{ips[-1]}"
        self.devices.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.btn_dev.config(state="disabled")
        self.btn_dev_export.config(state="disabled")
        self.lbl_dev.config(text="共 0 台 / 视频设备 0 台")
        self.dev_bar.start(12)
        self.status.config(
            text=f"正在发现 {ips[0]} - {ips[-1]} 的设备（共 {len(ips)} 个地址）...")
        ifaces = self.sel_ifaces()      # 主线程取，子线程不碰 Tk
        threading.Thread(target=self._device_scan_worker, args=(ips, gen, ifaces),
                         daemon=True).start()

    def _device_scan_worker(self, ips, gen, ifaces=None):
        try:
            ipset = set(ips)
            total = len(ips)
            alive = {}
            tcp_open_ips = {}
            lock = threading.Lock()

            def do_ping(ip):
                ok, lat = core.ping_once(ip, 700)
                if ok:
                    with lock:
                        alive[ip] = lat

            self.q.put(("dev_progress", gen,
                        f"第 1 步：正在 Ping 扫描 {total} 个地址 ..."))
            with ThreadPoolExecutor(max_workers=DEVICE_POOL_WORKERS) as ex:
                list(ex.map(do_ping, ips))

            self.q.put(("dev_progress", gen, "第 2 步：TCP 端口预扫描（发现禁 Ping 的设备）..."))
            pre_ports = (80, 443, 554, 8000, 37777)

            def pre(ip):
                found = [p for p in pre_ports if core.tcp_open(ip, p, 0.25)]
                if found:
                    with lock:
                        tcp_open_ips[ip] = found

            with ThreadPoolExecutor(max_workers=DEVICE_POOL_WORKERS) as ex:
                list(ex.map(pre, ips))

            self.q.put(("dev_progress", gen, "第 3 步：读取 ARP 表获取 MAC ..."))
            arp = core.read_arp()

            self.q.put(("dev_progress", gen,
                        "第 4 步：组播发现（海康SADP / ONVIF / 大华心跳）..."))
            discovered = protocols.broadcast_discover(6.0, ifaces=ifaces)

            # 范围内候选 + 组播发现的跨网段设备（对标 ConfigTool）
            cand_set = {ip for ip in list(alive) + list(arp) + list(tcp_open_ips)
                        if ip in ipset}
            cand_set |= set(discovered)
            candidates = sorted(cand_set, key=core.ip_to_int)

            self_ip = core.get_local_ip()

            def probe(ip):
                mac = arp.get(ip, "")
                ports = core.scan_ports(ip)
                banners = {}
                if 80 in ports:
                    banners["http"] = core.http_probe(ip, 80)
                    # 海康 ISAPI / 大华 RPC2 认证挑战，用于厂商指纹
                    banners["isapi"] = core.http_probe(ip, 80, path="/ISAPI/System/deviceInfo")
                    banners["rpc2"] = core.http_probe(ip, 80, path="/RPC2_Login")
                if 443 in ports:
                    banners["https"] = core.https_probe(ip, 443)
                if 554 in ports:
                    banners["rtsp"] = core.rtsp_probe(ip, 554)
                vendor, dtype = core.classify(ip, mac, ports, banners)
                banner = core.short_banner(banners)

                disc = discovered.get(ip)
                model = version = serial = init = ""
                if disc:
                    hint = disc.get("dtype") or disc.get("kind")
                    if hint == "nvr":
                        dtype = "录像机(NVR/DVR)"
                    elif hint == "camera":
                        dtype = "摄像机(IPC)"
                    if disc.get("vendor"):
                        vendor = disc["vendor"]
                    elif not vendor or vendor == "未识别":
                        vendor = f'{disc.get("source", "组播")}设备'
                    model = disc.get("model", "")
                    version = disc.get("version", "")
                    serial = disc.get("serial", "")
                    init = disc.get("init", "")
                    if model:
                        banner = f"型号 {model}" + (f" | {banner}" if banner else "")
                else:
                    # 从网页指纹中提取型号
                    m = re.search(r"\b((?:DS|DH|IPC)-[A-Z0-9\-]{4,})\b", banner, re.I)
                    if m:
                        model = m.group(1).upper()

                is_self = ip == self_ip
                if is_self:
                    mac = mac or "(本机)"
                    vendor = "本机"
                return {
                    "ip": ip, "mac": mac or "-",
                    "vendor": vendor or "未识别",
                    "dtype": dtype,
                    "model": model or "-",
                    "version": version or "-",
                    "serial": serial or "-",
                    "init": init or "-",
                    "status": "本机" if is_self else ("在线" if ip in alive else "未响应ICMP"),
                    "ports": ", ".join(
                        f"{p}({PROBE_PORTS.get(p, '')})" for p in ports) or "-",
                    "banner": banner or "-",
                    "alive": ip in alive or bool(disc),
                }

            self.q.put(("dev_progress", gen,
                        f"第 5 步：正在识别 {len(candidates)} 台设备的类型 ..."))
            count = 0
            with ThreadPoolExecutor(max_workers=PROBE_POOL_WORKERS) as ex:
                for dev in ex.map(probe, candidates):
                    # 过滤 ARP 残留：既 ping 不通、又没有开放端口的条目不是有效设备
                    if not dev["alive"] and dev["ports"] == "-":
                        continue
                    count += 1
                    self.q.put(("dev_progress", gen,
                                f"正在识别设备：{dev['ip']}  已确认 {count} 台"))
                    # 边识别边出结果（表格按当前排序规则保持有序）
                    self.q.put(("dev_add", gen, dev))
            self.q.put(("dev_done", gen, count))
        except Exception as e:
            self.q.put(("dev_progress", gen, f"设备发现出错：{e}"))
            self.q.put(("dev_done", gen, len(self.devices)))

    def _refill_dev_tree(self):
        tree = self.tree
        tree.delete(*tree.get_children())
        for i, dev in enumerate(self.devices, 1):
            tag = ("cam" if dev["dtype"].startswith(("视频", "摄像机", "录像机"))
                   else "other")
            tree.insert("", "end", values=(
                i, dev["ip"], dev["dtype"], dev["vendor"], dev["model"],
                dev["version"], dev["serial"], dev["mac"],
                dev["status"], dev["ports"]), tags=(tag,))

    def _add_device_row(self, dev):
        self.devices.append(dev)
        if self._can_append_tail("dev", dev):
            tag = ("cam" if dev["dtype"].startswith(("视频", "摄像机", "录像机"))
                   else "other")
            self.tree.insert("", "end", values=(
                len(self.devices), dev["ip"], dev["dtype"], dev["vendor"],
                dev["model"], dev["version"], dev["serial"], dev["mac"],
                dev["status"], dev["ports"]), tags=(tag,))
        elif self._sort_state.get("dev", {}).get("col"):
            self._apply_sort("dev")       # 已排序状态下随时保持有序
        else:
            tag = ("cam" if dev["dtype"].startswith(("视频", "摄像机", "录像机"))
                   else "other")
            self.tree.insert("", "end", values=(
                len(self.devices), dev["ip"], dev["dtype"], dev["vendor"],
                dev["model"], dev["version"], dev["serial"], dev["mac"],
                dev["status"], dev["ports"]), tags=(tag,))
        cam = sum(1 for d in self.devices
                  if d["dtype"].startswith(("视频", "摄像机", "录像机")))
        self.lbl_dev.config(text=f"共 {len(self.devices)} 台 / 视频设备 {cam} 台")
        # 同步到海康/大华独立页（按 IP 去重）
        vendor = dev.get("vendor") or ""
        if "大华" in vendor:
            if not any(r["ip"] == dev["ip"] for r in self.dahua_records):
                self.q.put(("dahua_add", dev["ip"], {
                    "source": "设备发现", "mac": dev.get("mac") or "-",
                    "model": dev.get("model") or "-",
                    "version": dev.get("version") or "-",
                    "serial": dev.get("serial") or "-"}))
        elif "海康" in vendor:
            if not any(r["ip"] == dev["ip"] for r in self.hik_records):
                rec = {"ip": dev["ip"], "model": dev.get("model") or "-",
                       "serial": dev.get("serial") or "-",
                       "version": dev.get("version") or "-",
                       "init": dev.get("init") or "-",
                       "http": "-", "mac": dev.get("mac") or "-"}
                self.hik_records.append(rec)
                if self._sort_state.get("hik", {}).get("col"):
                    self._apply_sort("hik")
                else:
                    self._fill_hik_row(rec)
                self.lbl_hik.config(text=f"共 {len(self.hik_records)} 台")

    def _selected_ip(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return self.tree.item(sel[0], "values")[1]

    def on_device_double_click(self, event):
        ip = self._selected_ip()
        if ip:
            LongPingWindow(self.root, ip)

    def on_device_right_click(self, event):
        row = self.tree.identify_row(event.y)
        if not row:
            return
        self.tree.selection_set(row)
        vals = self.tree.item(row, "values")
        ip = vals[1]
        dev = self._dev_record(ip)
        menu = tk.Menu(self.root, tearoff=0)
        menu.add_command(label=f"打开网页  http://{ip}",
                         command=lambda: self.open_web(ip, "http"))
        menu.add_command(label=f"打开网页  https://{ip}",
                         command=lambda: self.open_web(ip, "https"))
        if dev and "8080" in dev["ports"]:
            menu.add_command(label="打开网页  http://%s:8080" % ip,
                             command=lambda: self.open_web(ip, "http", 8080))
        menu.add_separator()
        menu.add_command(label="长Ping", command=lambda: LongPingWindow(self.root, ip))
        menu.add_command(label="复制IP", command=lambda: self.copy_text(ip))
        menu.add_command(label="复制本行信息",
                         command=lambda: self.copy_text(" | ".join(vals)))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def export_devices(self):
        if not self.devices:
            messagebox.showinfo("提示", "请先执行“发现设备”")
            return
        path = filedialog.asksaveasfilename(
            title="导出设备清单", defaultextension=".csv",
            initialfile=f"设备清单_{self.dev_range_desc.replace('.', '_').replace('-', '_')}"
                        f"_{time.strftime('%Y%m%d_%H%M%S')}.csv",
            filetypes=[("CSV 文件", "*.csv")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as f:
                w = csv.writer(f)
                w.writerow(["序号", "IP地址", "类型", "厂商", "型号", "版本号",
                            "序列号", "初始化状态", "MAC地址", "状态", "开放端口",
                            "标识信息"])
                for i, d in enumerate(self.devices, 1):
                    w.writerow([i, d["ip"], d["dtype"], d["vendor"], d["model"],
                                d["version"], d["serial"], d["init"], d["mac"],
                                d["status"], d["ports"], d["banner"]])
                cam = sum(1 for d in self.devices
                          if d["dtype"].startswith(("视频", "摄像机", "录像机")))
                w.writerow([])
                w.writerow(["汇总", f"扫描范围 {self.dev_range_desc}",
                            f"设备总数 {len(self.devices)} 台",
                            f"其中视频监控设备 {cam} 台",
                            f"导出时间 {time.strftime('%Y-%m-%d %H:%M:%S')}"])
            messagebox.showinfo("提示", f"设备清单已导出:\n{path}")
        except Exception as e:
            messagebox.showerror("错误", f"导出失败：{e}")
