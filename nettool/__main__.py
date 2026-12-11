# -*- coding: utf-8 -*-
"""程序入口：高分屏适配、图标加载并启动主应用。"""
import os
import sys
import tkinter as tk

from .ui import App


def _app_icon_path():
    """图标文件路径：打包后从 _MEIPASS 取，开发时从脚本目录/上一级取。"""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    for cand in (os.path.join(base, "app_icon.ico"),
                 os.path.join(os.path.dirname(base), "app_icon.ico")):
        if os.path.exists(cand):
            return cand
    return None


def main():
    # 高分屏清晰化：不声明 DPI 感知会被系统拉伸导致字体发虚
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", root.winfo_fpixels("1i") / 72.0)
    except Exception:
        pass
    icon = _app_icon_path()
    if icon:
        try:
            root.iconbitmap(icon)      # 窗口标题栏 + 任务栏图标
        except Exception:
            pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
