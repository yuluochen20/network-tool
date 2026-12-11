# -*- coding: utf-8 -*-
"""设备发现协议：ONVIF WS-Discovery、海康 SADP、大华 ConfigTool 心跳/搜索。"""
import json
import re
import select
import socket
import struct
import threading
import time
import uuid as _uuid

from . import core
from . import constants as C


def make_probe_sockets(group, port, probe=None, ifaces=None, listen=True):
    """按网卡分别加入组播组并发送探测报文。
    Windows 下 IP_ADD_MEMBERSHIP 用 INADDR_ANY 只会绑定默认网卡，
    因此必须逐个网卡地址加入组播，否则多网卡/跨网段场景收不到设备应答。
    ifaces=None 表示用全部网卡；传 IP 列表则只在这些网卡上收发。"""
    all_nets = core.get_local_nets()
    if ifaces:
        by_ip = {n["ip"]: n for n in all_nets}
        ips = [i for i in ifaces if i]
        nets = [by_ip.get(ip) or {"ip": ip, "mask": "255.255.255.0",
                                  "bcast": core._bcast_of(ip, "255.255.255.0"),
                                  "name": "网卡"} for ip in ips]
    else:
        ips = [n["ip"] for n in all_nets]
        nets = all_nets
    if not ips:
        ips = core.get_local_ips()
        nets = [{"ip": i, "mask": "255.255.255.0",
                 "bcast": core._bcast_of(i, "255.255.255.0"), "name": "网卡"}
                for i in ips]
    socks = []
    if listen:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", port))
            joined = 0
            for ip in ips:
                try:
                    s.setsockopt(
                        socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                        struct.pack("4s4s", socket.inet_aton(group),
                                    socket.inet_aton(ip)))
                    joined += 1
                except OSError:
                    continue
            if joined == 0:
                try:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                 struct.pack("4s4s", socket.inet_aton(group),
                                             socket.inet_aton("0.0.0.0")))
                except OSError:
                    pass
            socks.append(s)
        except OSError:
            pass

    for net in nets:
        ip = net["ip"]
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((ip, 0))
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                             socket.inet_aton(ip))
            except OSError:
                pass
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            if probe:
                for dst in ((group, port), ("255.255.255.255", port),
                            (net["bcast"], port)):
                    try:
                        s.sendto(probe, dst)
                    except OSError:
                        pass
            socks.append(s)
        except OSError:
            continue
    return socks


def onvif_discover(timeout=3.0, ifaces=None):
    """ONVIF WS-Discovery 组播探测，返回 {ip: {vendor, model, xaddr, kind}}。"""
    result = {}
    probe = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        '<e:Header>'
        f'<w:MessageID>uuid:{_uuid.uuid4()}</w:MessageID>'
        '<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action e:mustUnderstand="true">'
        'http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
        '</e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types>'
        '</d:Probe></e:Body></e:Envelope>'
    ).encode()
    socks = make_probe_sockets("239.255.255.250", 3702, probe,
                               ifaces=ifaces, listen=True)
    deadline = time.time() + timeout
    try:
        while socks and time.time() < deadline:
            r, _, _ = select.select(socks, [], [], 0.4)
            for s in r:
                try:
                    data, addr = s.recvfrom(65535)
                except Exception:
                    continue
                text = data.decode("utf-8", errors="ignore")
                if "ProbeMatch" not in text:
                    continue
                ip = addr[0]
                low = text.lower()
                model = ""
                m = re.search(r"onvif://www\.onvif\.org/hardware/([^<\s\"']+)", text)
                if m:
                    model = m.group(1)
                else:
                    m = re.search(r"onvif://www\.onvif\.org/name/([^<\s\"']+)", text)
                    if m:
                        model = m.group(1)
                xaddr = ""
                m = re.search(r"<[^>]*XAddrs[^>]*>([^<]+)<", text, re.I)
                if m:
                    xaddr = m.group(1).strip().split()[0]
                vendor = ""
                if "hikvision" in low or model.upper().startswith("DS-"):
                    vendor = "海康威视"
                elif "dahua" in low or model.upper().startswith("DH-"):
                    vendor = "大华"
                result[ip] = {
                    "source": "ONVIF",
                    "vendor": vendor, "model": model, "xaddr": xaddr,
                    "kind": "nvr" if ("networkvideostorage" in low
                                      or "recorder" in low) else "camera",
                }
    except Exception:
        pass
    finally:
        for s in socks:
            s.close()
    return result


def _xml_fields(text):
    """把 XML 报文拍平成 {小写tag: 文本}。"""
    import xml.etree.ElementTree as ET
    d = {}
    try:
        root = ET.fromstring(text.strip())
        for el in root.iter():
            d[el.tag.lower()] = (el.text or "").strip()
    except Exception:
        pass
    return d


def _model_is_nvr(model, channels=None, disks=None):
    """根据型号/通道数/盘数判断是否录像机。"""
    m = (model or "").upper()
    if re.search(r"NVR|DVR|XVR|混合|HCVR|EVR|HSR", m):
        return True
    # 海康录像机型号系列：DS-71/72/73/76/77/78/79/81/86/88/96xx
    if re.match(r"DS-(7[1-9]\d{2}|8[168]\d{2}|9\d{3})", m):
        return True
    try:
        if channels is not None and disks is not None \
                and int(channels) >= 4 and int(disks) >= 1:
            return True
    except (TypeError, ValueError):
        pass
    return False


def sadp_discover(timeout=8.0, ifaces=None):
    """海康 SADP/HiDiscover 组播发现（239.255.255.250:37020）。
    同一二层内无论设备 IP 属于哪个网段都会应答，
    可拿到型号/序列号/固件版本/是否激活，对标海康 SADP 工具。"""
    results = {}
    probe = (f'<Probe><Uuid>{str(_uuid.uuid4()).upper()}</Uuid>'
             f'<Types>inquiry</Types></Probe>').encode()
    socks = make_probe_sockets("239.255.255.250", 37020, probe,
                               ifaces=ifaces)
    deadline = time.time() + timeout
    try:
        while socks and time.time() < deadline:
            r, _, _ = select.select(socks, [], [], 0.4)
            for s in r:
                try:
                    data, addr = s.recvfrom(65535)
                except Exception:
                    continue
                if b"ProbeMatch" not in data:
                    continue
                f = _xml_fields(data.decode("utf-8", errors="ignore"))
                if "ipv4address" not in f:
                    continue
                ip = f["ipv4address"] or addr[0]
                model = f.get("devicedescription", "")
                results[ip] = {
                    "source": "SADP",
                    "vendor": "海康威视",
                    "model": model,
                    "version": f.get("softwareversion", ""),
                    "serial": f.get("devicesn", ""),
                    "init": ("已初始化" if f.get("activated", "true").lower()
                             in ("true", "1") else "未初始化"),
                    "dtype": ("nvr" if _model_is_nvr(
                        model, f.get("digitalchannelnum"),
                        f.get("disknumber")) else "camera"),
                    "http_port": f.get("httpport", ""),
                    "serial_ip": addr[0],
                }
    except Exception:
        pass
    finally:
        for s in socks:
            s.close()
    return results


def _decode_hb(data):
    """心跳报文解码：去掉 \x00，必要时按 UTF-16LE 解（部分固件字段是宽字符）。"""
    text = data.decode("utf-8", errors="ignore")
    if text.count("\x00") > len(text) * 0.25:
        try:
            wide = data.decode("utf-16-le", errors="ignore")
            if wide.count("\x00") < text.count("\x00"):
                text = wide
        except Exception:
            pass
    return text.replace("\x00", "")


def dahua_heartbeat_listen(timeout=6.0, stop_event=None, on_device=None,
                           stats=None, ifaces=None):
    """大华设备心跳监听（组播 239.255.255.250:30000，约 30 秒一轮）。
    报文为私有二进制，但型号/版本以 ASCII 串存在，可正则提取。
    timeout=None 时持续监听，直到 stop_event 置位。"""
    results = {}
    if stats is None:
        stats = {}
    stats.setdefault("packets", 0)
    stats.setdefault("matched", 0)
    socks = make_probe_sockets("239.255.255.250", 30000, None,
                               ifaces=ifaces, listen=True)
    if not socks:
        stats["error"] = "无法绑定 30000 端口"
        return results
    deadline = None if timeout is None else time.time() + timeout
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if deadline is not None and time.time() >= deadline:
                break
            try:
                r, _, _ = select.select(socks, [], [], 0.5)
            except Exception:
                break
            for s in r:
                try:
                    data, addr = s.recvfrom(65535)
                except Exception:
                    continue
                stats["packets"] += 1
                text = _decode_hb(data)
                # 大华型号：DH-IPC-HDBW3441R-ZS / IPC-HFW2431T-AS / NVR5216-16P-4KS2E
                m = re.search(
                    r"\b((?:DH-)?IPC-[A-Z0-9][A-Z0-9\-]{3,}"
                    r"|(?:DH-|DHI-)?(?:NVR|DVR|XVR|HCVR|EVR|HSR)[A-Z0-9\-]{2,})",
                    text)
                v = re.search(r"\b(V\d+\.\d{2,3}\.\d{3,}[\w.]*)", text)
                sn = re.search(r"\b([0-9A-Z]{16,24})\b", text)
                if not (m or v):
                    continue
                stats["matched"] += 1
                model = m.group(1) if m else ""
                # 二进制报文里型号后常紧跟 8 位生产日期，去掉
                model = re.sub(r"(19|20)\d{6}$", "", model)
                dev = {
                    "source": "大华心跳",
                    "vendor": "大华",
                    "model": model,
                    "version": v.group(1) if v else "",
                    "serial": sn.group(1) if sn else "",
                    "init": "",
                    "dtype": ("nvr" if _model_is_nvr(model) else "camera"),
                }
                if addr[0] not in results:
                    results[addr[0]] = dev
                    if on_device:
                        try:
                            on_device(addr[0], dev)
                        except Exception:
                            pass
    except Exception:
        pass
    finally:
        for s in socks:
            s.close()
    return results


def _parse_dahua_packet(data, addr):
    """解析大华 v1(0xb3 老协议) / v2(DHIP+DHDiscover 新协议) 应答。"""
    try:
        # v2：32 字节 DHIP 头，magic 在偏移 4
        if len(data) >= 36 and data[4:8] == b"DHIP" and \
                struct.unpack("<I", data[0:4])[0] == 32:
            pkt_len = struct.unpack("<I", data[16:20])[0]
            body = data[32:32 + pkt_len]
            j = json.loads(body.decode("utf-8", errors="ignore"))
            if j.get("method") != "client.notifyDevInfo":
                return None
            prm = j.get("params") or {}
            model = (prm.get("DeviceType") or "").strip()
            ip4 = ((prm.get("IPv4Address") or {}).get("IPAddress") or "").strip()
            mac = (prm.get("mac") or "").strip()
            serial = (prm.get("SerialNo") or mac or "").strip()
            return {
                "source": "ConfigTool协议", "vendor": "大华",
                "model": model or "大华设备",
                "version": "", "serial": serial, "mac": mac or "-",
                "init": "",
                "dtype": "nvr" if _model_is_nvr(model) else "camera",
                "ip": ip4 or addr[0],
            }
        # v1：老协议，0xb3 开头，0x78 字节定长头
        if len(data) >= 0x78 and data[0] == 0xB3:
            model = data[0x28:0x38].split(b"\x00")[0].decode("utf-8", "ignore").strip()
            ip_int = struct.unpack("<I", data[0x38:0x3C])[0]
            ip = socket.inet_ntoa(struct.pack("<I", ip_int)) if ip_int else addr[0]
            s2len = data[2]
            s3len = struct.unpack("<H", data[0x14:0x16])[0]
            mac_len = min(17, s2len)
            mac = data[0x78:0x78 + mac_len].decode("ascii", "ignore").strip("\x00 ")
            serial = ""
            if s2len > 17 and len(data) >= 0x78 + s2len:
                t2 = data[0x78 + 17:0x78 + s2len].decode("utf-8", "ignore")
                t2 = t2.replace("\x00", "").strip()
                if t2:
                    model = t2
            if s3len and len(data) >= 0x78 + s2len + s3len:
                s3 = data[0x78 + s2len:0x78 + s2len + s3len]
                for line in s3.decode("utf-8", "ignore").splitlines():
                    if line.lower().startswith("serialno:"):
                        serial = line.split(":", 1)[1].strip()
            if not model:
                return None
            return {
                "source": "Dahua广播v1", "vendor": "大华",
                "model": model, "version": "", "serial": serial,
                "mac": mac or "-", "init": "",
                "dtype": "nvr" if _model_is_nvr(model) else "camera",
                "ip": ip,
            }
    except Exception:
        return None
    return None


def _parse_dahua_hb(data, addr):
    """解析设备主动上报的心跳/通告（30000 端口的二进制文本）。"""
    try:
        text = _decode_hb(data)
        m = re.search(
            r"\b((?:DH-)?IPC-[A-Z0-9][A-Z0-9\-]{3,}"
            r"|(?:DH-|DHI-)?(?:NVR|DVR|XVR|HCVR|EVR|HSR|TPC)[A-Z0-9\-]{2,})",
            text)
        v = re.search(r"\b(V\d+\.\d{2,3}\.\d{3,}[\w.]*)", text)
        if not (m or v):
            return None
        model = m.group(1) if m else ""
        model = re.sub(r"(19|20)\d{6}$", "", model)
        return {"source": "设备心跳", "vendor": "大华", "model": model or "大华设备",
                "version": v.group(1) if v else "", "serial": "",
                "mac": "-", "init": "",
                "dtype": "nvr" if _model_is_nvr(model) else "camera",
                "ip": addr[0]}
    except Exception:
        return None


def dahua_search(timeout=None, stop_event=None, on_device=None, stats=None,
                 targets=None, ifaces=None, unicast_only=False):
    """大华主动搜索（对标 ConfigTool）：
    v1：UDP 5050 广播（老固件）；v2：UDP 37810 组播239.255.251+广播（新固件）。
    每 2 秒重发探测；timeout=None 时自适应停止 —— 连续 8 秒没有新设备自动结束。
    targets 里的 IP 会额外做单播探测（跨网段/跨路由时唯一有效的办法）。
    返回 {ip: dev}"""
    results = {}
    if stats is None:
        stats = {}
    stats.setdefault("packets", 0)
    stats.setdefault("matched", 0)
    targets = [t for t in (targets or []) if t]
    v1_port, v2_port = 5050, 37810
    v2_group = "239.255.255.251"
    all_nets = core.get_local_nets()
    if ifaces:                          # 用户指定了网卡 → 只用它们
        by_ip = {n["ip"]: n for n in all_nets}
        nets = [by_ip.get(ip) or {"ip": ip, "mask": "255.255.255.0",
                                  "bcast": core._bcast_of(ip, "255.255.255.0"),
                                  "name": "网卡"} for ip in ifaces]
    else:
        nets = all_nets
    iface_ips = [n["ip"] for n in nets]

    socks = []
    # v2 组播监听（逐网卡加入组播组）
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", v2_port))
        for ip in iface_ips:
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                             struct.pack("4s4s", socket.inet_aton(v2_group),
                                         socket.inet_aton(ip)))
            except OSError:
                pass
        socks.append(s)
    except OSError:
        pass
    # v1 监听
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", v1_port))
        socks.append(s)
    except OSError:
        # 5050 常被 Windows「连接设备平台服务(CDPSvc)」独占：
        # 此时只能靠设备把应答回给我们的源端口，回固定 5050 的老固件会漏
        stats["no5050"] = True
    # 逐网卡发送套接字（带上该网卡的定向广播地址）
    senders = []
    # 单播专用：不绑定具体网卡，交给路由表选出口（跨网段/走 VPN 时才正确）
    uni_sock = None
    if targets:
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u.bind(("", 0))
            uni_sock = u
            socks.append(u)
        except OSError:
            uni_sock = None
    for net in nets:
        ip = net["ip"]
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((ip, 0))
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                             socket.inet_aton(ip))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            except OSError:
                pass
            senders.append((s, net["bcast"]))
            socks.append(s)
        except OSError:
            continue

    v1_req = bytes([
        0xa3, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ])
    v2_body = b'{"method":"DHDiscover.search","params":{"mac":"","uni":0}}\n'
    # DHIP 头 32 字节：magic=32 + 'DHIP' + u0 + u0 + bodyLen + u0 + u0 + u0
    # bodyLen 必须落在偏移 16（与设备应答一致），否则设备不认这条请求
    v2_req = (struct.pack("<I", 32) + b"DHIP" +
              struct.pack("IIIIII", 0, 0, len(v2_body), 0, 0, 0) +
              v2_body)

    def send_probes():
        if not unicast_only:      # 单播探测模式：不发广播/组播，只问 targets
            for s, bcast in senders:
                for dst in ((bcast, v1_port), ("255.255.255.255", v1_port)):
                    try:
                        s.sendto(v1_req, dst)
                    except OSError:
                        pass
                for dst in ((v2_group, v2_port), (bcast, v2_port),
                            ("255.255.255.255", v2_port)):
                    try:
                        s.sendto(v2_req, dst)
                    except OSError:
                        pass
        # 指定 IP：单播直投（跨路由时广播到不了，只有单播能过去）
        if targets and uni_sock is not None:
            for ip in targets:
                for pkt, port in ((v1_req, v1_port), (v2_req, v2_port)):
                    try:
                        uni_sock.sendto(pkt, (ip, port))
                    except OSError:
                        pass

    send_probes()
    start_t = time.time()
    last_send = start_t
    last_new = start_t          # 最近一次发现"新设备"的时间
    # timeout=None → 自适应（像 ConfigTool）：先保证跑够 MIN_RUN，
    # 之后连续 IDLE_STOP 秒没有新设备就自动结束；硬上限 MAX_RUN 防止卡死
    MIN_RUN, IDLE_STOP, MAX_RUN = 12.0, 8.0, 180.0
    if timeout:
        hard_deadline = start_t + timeout
    else:
        hard_deadline = start_t + MAX_RUN
    try:
        while True:
            now = time.time()
            if stop_event is not None and stop_event.is_set():
                break
            if now >= hard_deadline:
                break
            if (timeout is None and now - start_t >= MIN_RUN
                    and now - last_new >= IDLE_STOP):
                break
            if now - last_send >= 2.0:
                send_probes()
                last_send = now
            try:
                r, _, _ = select.select(socks, [], [], 0.4)
            except Exception:
                break
            for s in r:
                try:
                    data, addr = s.recvfrom(65535)
                except Exception:
                    continue
                stats["packets"] += 1
                dev = _parse_dahua_packet(data, addr)
                if not dev:
                    # 老固件/心跳格式应答：再按心跳报文解析一次（对齐被动监听）
                    dev = _parse_dahua_hb(data, addr)
                if not dev:
                    continue
                stats["matched"] += 1
                ip = dev["ip"]
                if ip in results:
                    # 用信息更全的应答补齐
                    for k, v in dev.items():
                        if v not in ("", None, "-") and not results[ip].get(k):
                            results[ip][k] = v
                    continue
                results[ip] = dev
                last_new = time.time()
                if on_device:
                    try:
                        on_device(ip, dev)
                    except Exception:
                        pass
    except Exception:
        pass
    finally:
        for s in socks:
            s.close()
    return results


def broadcast_discover(timeout=6.0, ifaces=None):
    """并行执行 SADP / ONVIF / 大华心跳 三路组播发现并合并。
    ifaces 指定只用哪些网卡（None=全部）。
    返回 {ip: {vendor, model, version, serial, init, dtype, source}}"""
    merged = {}
    lock = threading.Lock()

    def merge(src):
        with lock:
            for ip, d in src.items():
                cur = merged.setdefault(ip, {})
                for k, v in d.items():
                    if v not in ("", None) and not cur.get(k):
                        cur[k] = v

    t1 = threading.Thread(
        target=lambda: merge(sadp_discover(max(4.0, timeout), ifaces=ifaces)),
        daemon=True)
    t2 = threading.Thread(
        target=lambda: merge(onvif_discover(max(3.0, timeout - 2), ifaces=ifaces)),
        daemon=True)
    t3 = threading.Thread(
        target=lambda: merge(dahua_heartbeat_listen(timeout, ifaces=ifaces)),
        daemon=True)
    for t in (t1, t2, t3):
        t.start()
    for t in (t1, t2, t3):
        t.join()
    return merged
