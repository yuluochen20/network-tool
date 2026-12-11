# -*- coding: utf-8 -*-
"""核心网络工具：历史读写、IP/网卡/ARP、TCP/HTTP/RTSP 探测与设备指纹识别。"""
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import constants as C


# ---------------------------------------------------------------------------
# 历史记录缓存
# ---------------------------------------------------------------------------
def load_history():
    try:
        with open(C.HIST_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_history(data):
    try:
        os.makedirs(os.path.dirname(C.HIST_PATH), exist_ok=True)
        tmp = C.HIST_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, C.HIST_PATH)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Ping
# ---------------------------------------------------------------------------
def ping_once(ip, timeout_ms=C.PING_TIMEOUT_MS):
    """对单个 IP 执行一次 ping，返回 (是否在线, 延迟ms 或 None)。"""
    try:
        r = subprocess.run(
            ["ping", "-n", "1", "-w", str(timeout_ms), ip],
            capture_output=True,
            timeout=timeout_ms / 1000.0 + 3,
            creationflags=C.CREATE_NO_WINDOW,
        )
        out = r.stdout.decode("gbk", errors="ignore")
        if "TTL=" in out.upper():
            m = re.search(r"[=<]\s*(\d+)\s*ms", out)
            return True, (int(m.group(1)) if m else None)
        return False, None
    except Exception:
        return False, None


# ---------------------------------------------------------------------------
# IP 工具
# ---------------------------------------------------------------------------
def get_local_ip():
    """获取本机出口 IP（不实际发包）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "192.168.1.1"
    finally:
        s.close()


def ip_to_int(ip):
    """IPv4 字符串转整数（非法格式抛 OSError）。"""
    return int.from_bytes(socket.inet_aton(ip.strip()), "big")


def int_to_ip(n):
    return socket.inet_ntoa(n.to_bytes(4, "big"))


def build_ip_range(start, end, limit=8192):
    """生成 IP 范围列表，返回 (ips, 错误信息)。"""
    try:
        s, e = ip_to_int(start), ip_to_int(end)
    except OSError:
        return None, "IP 格式不正确，请填写完整地址，如 192.168.0.1"
    if e < s:
        return None, "结束 IP 不能小于起始 IP"
    count = e - s + 1
    if count > limit:
        return None, f"单次最多扫描 {limit} 个地址（当前 {count} 个），请缩小范围或分段扫描"
    return [int_to_ip(i) for i in range(s, e + 1)], None


def read_arp():
    """读取系统 ARP 表，返回 {ip: mac}。"""
    table = {}
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True,
                             creationflags=C.CREATE_NO_WINDOW, timeout=8)
        text = out.stdout.decode("gbk", errors="ignore")
        for m in re.finditer(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})",
            text,
        ):
            ip, mac = m.group(1), m.group(2).replace("-", ":").upper()
            if mac == "00:00:00:00:00:00":
                continue
            if mac.startswith(("FF:FF:FF", "01:00:5E", "33:33")):
                continue
            table[ip] = mac
    except Exception:
        pass
    return table


# ---------------------------------------------------------------------------
# 端口 / 服务探测
# ---------------------------------------------------------------------------
def tcp_open(ip, port, timeout=C.TCP_TIMEOUT):
    """单端口连通性快速判断。"""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def scan_ports(ip, ports=None, timeout=C.TCP_TIMEOUT):
    """TCP 端口并行扫描，返回按原端口顺序排列的开放端口列表。"""
    ports = list(ports or C.PROBE_PORTS.keys())
    opened = set()
    lock = threading.Lock()

    def _check(p):
        if tcp_open(ip, p, timeout):
            with lock:
                opened.add(p)

    with ThreadPoolExecutor(
            max_workers=min(len(ports), C.PORT_SCAN_WORKERS) or 1) as ex:
        list(ex.map(_check, ports))
    return [p for p in ports if p in opened]


def decode_web(data):
    """网页内容解码：优先 UTF-8，失败回退 GBK（国产设备多为 GBK）。"""
    if not data:
        return ""
    try:
        text = data.decode("utf-8")
        if "\ufffd" not in text:
            return text
    except Exception:
        pass
    try:
        return data.decode("gbk", errors="ignore")
    except Exception:
        return data.decode("utf-8", errors="ignore")


def _read_until_closed(s, cap=8192):
    data = b""
    while len(data) < cap:
        chunk = s.recv(2048)
        if not chunk:
            break
        data += chunk
    return data


def http_probe(ip, port=80, timeout=C.HTTP_TIMEOUT, path="/"):
    """抓取 HTTP 响应头 + 页面片段，用于厂商指纹。"""
    s = None
    try:
        s = socket.create_connection((ip, port), timeout)
        s.settimeout(timeout)
        s.sendall(
            f"GET {path} HTTP/1.0\r\nHost: {ip}\r\n"
            f"User-Agent: Mozilla/5.0\r\n\r\n".encode()
        )
        return decode_web(_read_until_closed(s))
    except Exception:
        return ""
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def https_probe(ip, port=443, timeout=C.HTTPS_TIMEOUT):
    """HTTPS 探测（忽略证书校验），避免把 TLS 握手包当网页解析。"""
    import ssl
    raw = None
    s = None
    try:
        ctx = ssl._create_unverified_context()
        raw = socket.create_connection((ip, port), timeout)
        s = ctx.wrap_socket(raw, server_hostname=ip)
        s.settimeout(timeout)
        s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        return decode_web(_read_until_closed(s))
    except Exception:
        return ""
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
        elif raw is not None:
            try:
                raw.close()
            except Exception:
                pass


def rtsp_probe(ip, port=554, timeout=C.RTSP_TIMEOUT):
    """RTSP OPTIONS 探测，返回 Server 头等指纹。"""
    s = None
    try:
        s = socket.create_connection((ip, port), timeout)
        s.settimeout(timeout)
        s.sendall(
            f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n"
            f"User-Agent: Probe\r\n\r\n".encode()
        )
        return s.recv(1024).decode("utf-8", errors="ignore")
    except Exception:
        return ""
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 本机网卡枚举
# ---------------------------------------------------------------------------
def get_local_ips():
    """枚举本机所有 IPv4 地址（多网卡场景必须逐网卡收发组播）。"""
    ips, seen = [], set()

    def add(ip):
        if not ip:
            return
        if ip.startswith(("127.", "0.", "255.", "169.254.")):
            return
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(info[4][0])
    except Exception:
        pass
    try:
        out = subprocess.run(["ipconfig"], capture_output=True,
                             creationflags=C.CREATE_NO_WINDOW, timeout=8)
        text = out.stdout.decode("gbk", errors="ignore")
        found = re.findall(r"IPv4[^:\r\n]*[:：]\s*(\d{1,3}(?:\.\d{1,3}){3})", text, re.I)
        if not found:
            found = re.findall(r"(\d{1,3}(?:\.\d{1,3}){3})", text)
        for ip in found:
            add(ip)
    except Exception:
        pass
    try:
        add(get_local_ip())
    except Exception:
        pass
    return ips


def _bcast_of(ip, mask):
    """由 IP + 掩码算出该子网的定向广播地址。"""
    try:
        i = struct.unpack("!I", socket.inet_aton(ip))[0]
        m = struct.unpack("!I", socket.inet_aton(mask))[0]
        return socket.inet_ntoa(struct.pack("!I", (i & m) | (~m & 0xFFFFFFFF)))
    except Exception:
        return ip.rsplit(".", 1)[0] + ".255"


# 网卡信息缓存（带 TTL），避免一次扫描内反复解析 ipconfig
_net_cache = {"at": 0.0, "nets": None}


def get_local_nets():
    """枚举本机每个 IPv4 网卡（IP、掩码、定向广播地址、网卡名）。"""
    now = time.time()
    if _net_cache["nets"] is not None and now - _net_cache["at"] < C.NET_CACHE_TTL:
        return _net_cache["nets"]

    nets, seen = [], set()
    try:
        out = subprocess.run(["ipconfig"], capture_output=True,
                             creationflags=C.CREATE_NO_WINDOW, timeout=8)
        text = out.stdout.decode("gbk", errors="ignore")
    except Exception:
        text = ""
    cur = None
    cur_name = ""
    ADAPTER = re.compile(
        r"^\s*(?:以太网适配器|无线局域网适配器|隧道适配器|未知适配器|"
        r"Ethernet adapter|Wireless LAN adapter|Tunnel adapter|"
        r"Unknown adapter)\s*(.+?)\s*[:：]?\s*$", re.I)
    for line in text.splitlines():
        m = ADAPTER.match(line)
        if m:
            cur_name = m.group(1).strip(" :：")
            cur = None
            continue
        m = re.search(r"IPv4[^:：]*[:：]\s*(\d{1,3}(?:\.\d{1,3}){3})", line, re.I)
        if m:
            cur = m.group(1)
            continue
        m = re.search(r"(?:Subnet\s*Mask|子网掩码|掩码)[^:：]*[:：]"
                      r"\s*(\d{1,3}(?:\.\d{1,3}){3})", line, re.I)
        if m and cur:
            ip, mask = cur, m.group(1)
            cur = None
            if ip.startswith(("127.", "0.", "169.254.", "255.")) or ip in seen:
                continue
            seen.add(ip)
            nets.append({"ip": ip, "mask": mask, "bcast": _bcast_of(ip, mask),
                         "name": cur_name or "网卡"})
    for ip in get_local_ips():          # 兜底：解析不到掩码的按 /24 处理
        if ip not in seen:
            seen.add(ip)
            nets.append({"ip": ip, "mask": "255.255.255.0",
                         "bcast": _bcast_of(ip, "255.255.255.0"),
                         "name": "网卡"})

    _net_cache["at"] = now
    _net_cache["nets"] = nets
    return nets


# ---------------------------------------------------------------------------
# 排序键
# ---------------------------------------------------------------------------
def _ip_key(v):
    """IP 自然排序：192.168.1.9 < 192.168.1.10。"""
    s = str(v or "")
    s = "".join(ch for ch in s if ch.isprintable()).strip()
    s = re.sub(r"[:/].*$", "", s).strip()
    parts = s.split(".")
    if len(parts) == 4:
        try:
            nums = tuple(int(p) for p in parts)
        except ValueError:
            nums = None
        if nums is not None and all(0 <= n <= 255 for n in nums):
            return (0, nums, "")
    return (1, (999, 999, 999, 999), s)


def _col_sort_key(col, rec):
    v = rec.get(col, "")
    if col == "ip" or "IP" in str(col):
        return _ip_key(v)
    if col == "mac":
        s = str(v or "").replace("-", ":").upper()
        return (s in ("", "-", "N/A"), s)
    if col == "no":
        return _ip_key(rec.get("ip"))
    s = str(v or "")
    return (s in ("", "-", "N/A"), s.lower())


# ---------------------------------------------------------------------------
# 厂商 / 设备类型识别
# ---------------------------------------------------------------------------
def oui_vendor(mac):
    if not mac:
        return ""
    prefix = mac[:8].upper()
    if prefix in C.OUI_HIK:
        return "海康威视"
    if prefix in C.OUI_DAHUA:
        return "大华"
    if prefix in C.OUI_OTHER:
        return C.OUI_OTHER[prefix]
    # 第二字节最低位为 1 表示本地管理地址，通常是手机/终端的随机 MAC
    try:
        if int(mac[:2], 16) & 0x02:
            return "随机MAC(手机/终端)"
    except Exception:
        pass
    return ""


def classify(ip, mac, ports, banners):
    """根据 OUI / 开放端口 / 指纹给出厂商与设备类型（严格指纹，避免误判）。"""
    fp = " ".join(banners.values()).lower()
    ov = oui_vendor(mac)
    vendor, note = "", ""

    # 海康：仅认可靠的固件特征，不要用 "isapi" 之类的路径回显
    hik = any(k in fp for k in (
        "hikvision", "dvrdvs", "substatuscode", 'realm="ip camera"',
        "ds-2cd", "ds-2de", "ds-76", "ds-78", "ds-96"))
    dah = any(k in fp for k in (
        "dahua", "dh-ipc", "dh-nvr", "dh-sd", "dahua rtsp"))

    if hik:
        vendor = "海康威视"
    elif dah:
        vendor = "大华"
    elif ov == "海康威视":
        vendor, note = "海康威视", "(MAC疑似)"
    elif ov == "大华":
        vendor, note = "大华", "(MAC疑似)"
    elif 37777 in ports:
        vendor, note = "大华系", "(端口疑似)"
    elif 34567 in ports:
        vendor, note = "私有协议设备", "(疑似DVR/摄像机)"
    elif ov:
        vendor = ov

    # 视频类判定：必须有 RTSP / 大华私有端口 / 明确的品牌指纹
    is_video = (hik or dah or 554 in ports or 37777 in ports or 34567 in ports
                or (8000 in ports and ov == "海康威视"))
    # 录像机（NVR/DVR）特征：页面/固件里带 nvr、dvr、硬盘录像等字样
    nvr_kw = any(k in fp for k in (
        "nvr", "dvr", "network video recorder", "digital video recorder",
        "硬盘录像", "录像机", "network_video_storage"))
    if nvr_kw and (is_video or 80 in ports or 8000 in ports or 37777 in ports):
        is_video = True
        dtype = "录像机(NVR/DVR)"
    elif is_video:
        dtype = "摄像机/录像机(RTSP)" if 554 in ports else "视频监控设备"
    elif 8000 in ports and not any(
            k in fp for k in ("microsoft-iis", "nginx", "apache", "lexmark")):
        # 只开 8000（媒体/SDK 口）且网页不像通用 Web 服务，多半是监控类设备
        dtype = "疑似监控设备(开放8000)"
    elif any(p in ports for p in (80, 8080, 443, 8000)):
        dtype = "网络设备/主机"
    else:
        dtype = "未知设备"
    return vendor + note, dtype


def short_banner(banners):
    """把指纹压缩成一行可读信息。"""
    parts = []
    for key in ("rtsp", "http", "https", "isapi", "rpc2"):
        b = banners.get(key, "")
        if not b:
            continue
        m = re.search(r"Server:\s*([^\r\n]+)", b, re.I)
        if m:
            parts.append(m.group(1).strip()[:28])
        m = re.search(r"<title>([^<]*)</title>", b, re.I)
        if m:
            parts.append(m.group(1).strip()[:24])
        if not m:
            m = re.search(r'Digest realm="([^"]+)"', b, re.I)
            if m:
                parts.append("需认证:" + m.group(1).strip()[:20])
        m = re.search(r"HTTP/1\.[01]\s+(\d{3})", b)
        if m and not parts:
            parts.append(f"HTTP {m.group(1)}")
    txt = " / ".join(dict.fromkeys(parts))
    return txt[:60]
