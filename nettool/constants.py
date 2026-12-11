# -*- coding: utf-8 -*-
"""全局常量：配色、厂商 OUI 前缀库、探测端口、并发与超时配置。"""
import os

# 隐藏子进程（ping/arp/ipconfig）的控制台窗口
CREATE_NO_WINDOW = 0x08000000

# 上次发现过的设备缓存路径（重启后仍能看到上次的设备，灰色＝未验证在线）
HIST_PATH = os.path.join(
    os.environ.get("APPDATA") or os.path.expanduser("~"),
    "BatchPing", "devices.json",
)

# 网格状态配色
COLOR_ONLINE = "#00A000"
COLOR_OFFLINE = "#CC0000"
COLOR_IDLE = "#9E9E9E"

# ---------------------------------------------------------------------------
# MAC OUI 前缀库（仅作辅助判断，最终以 RTSP / HTTP 指纹为准）
# ---------------------------------------------------------------------------
OUI_HIK = {
    "4C:BD:8F", "44:19:B6", "A4:14:37", "BC:AD:28", "C0:56:E3", "18:68:CB",
    "28:57:BE", "34:2F:6C", "48:EA:63", "58:03:FB", "68:8D:B6", "7C:C0:6C",
    "94:E1:AC", "AC:B9:2F", "B4:A3:82", "D4:EA:0D", "E0:CA:3C", "C4:2F:90",
    "44:47:CC", "08:A1:89", "24:0F:9B", "54:C4:15", "64:DB:8B", "70:E2:4C",
    "88:36:12", "A0:09:ED", "B8:3B:CC", "C8:02:8F", "DC:D2:FC", "F0:1B:6C",
}
OUI_DAHUA = {
    "3C:EF:8C", "4C:11:BF", "90:02:A9", "A0:BD:1D", "BC:32:5F", "E0:50:8B",
    "00:1C:27", "08:ED:ED", "14:A7:8B", "24:DA:9B", "38:AF:29", "40:4D:7F",
    "68:3E:34", "84:9D:C5", "9C:14:63", "B4:4C:3B", "C4:6A:B7", "D0:52:0F",
    "E4:24:6C", "F4:4D:30", "D4:43:A8", "08:57:00",
}
OUI_OTHER = {
    "00:E0:FC": "华为", "48:46:FB": "华为", "00:18:82": "华为", "3C:CD:5D": "华为",
    "00:1A:8C": "华三/H3C", "70:F9:6D": "华三/H3C",
    "50:FA:84": "TP-Link", "A4:2B:B0": "TP-Link", "C0:25:E9": "TP-Link",
    "8C:53:C3": "小米", "64:09:80": "小米", "F0:B4:29": "小米",
    "00:0C:29": "VMware虚拟机", "00:50:56": "VMware虚拟机",
    "B8:27:EB": "树莓派", "DC:A6:32": "树莓派",
}

# 探测端口：端口 -> 含义
PROBE_PORTS = {
    80: "HTTP",
    443: "HTTPS",
    554: "RTSP",
    8000: "媒体流/SDK",
    37777: "大华SDK",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    34567: "P2P/私有",
    8899: "ONVIF/私有",
}

# ---- 并发与超时 ----
PING_TIMEOUT_MS = 1000          # 单次 ping 超时（毫秒）
TCP_TIMEOUT = 0.30              # 单端口 TCP 连通判断超时（秒）
HTTP_TIMEOUT = 0.8             # HTTP 探测超时（秒）
HTTPS_TIMEOUT = 1.2           # HTTPS 探测超时（秒）
RTSP_TIMEOUT = 0.8            # RTSP 探测超时（秒）
PING_POOL_WORKERS = 100        # 批量 ping 线程数
DEVICE_POOL_WORKERS = 128      # 设备发现 ping / TCP 预扫描线程数
PROBE_POOL_WORKERS = 32        # 设备指纹识别线程数
PORT_SCAN_WORKERS = 10         # 单主机端口并行探测线程数

# 本机网卡信息缓存有效期（秒），避免一次扫描内反复跑 ipconfig
NET_CACHE_TTL = 30.0
