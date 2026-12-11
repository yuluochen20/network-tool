# -*- coding: utf-8 -*-
"""向后兼容入口。

源码已拆分为 ``nettool`` 包（core / protocols / ui / constants），
本文件仅保留启动入口，以兼容原有构建命令：
    pyinstaller --onefile --windowed --name 网络工具 ping_tool.py
"""
from nettool.__main__ import main

if __name__ == "__main__":
    main()
