#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Aktif Ağ Keşfi Modülü (Yalnızca Laboratuvar AP Alt Ağı: 192.168.50.0/24)
- mDNS / Bonjour (UDP 5353): PTR, SRV, TXT (model, rpMd, md, fn) çözümleme
- SSDP / UPnP (UDP 1900): M-SEARCH + yerel UPnP XML cihaz bilgisi çekme
- Aktif Yerel Port & Banner Kontrolü + ICMP Ping (RTT ms)
"""

import re
import socket
import struct
import subprocess
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353
SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900

MDNS_SERVICE_QUERIES = [
    "_services._dns-sd._udp.local",
    "_companion-link._tcp.local",
    "_apple-mobdev2._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_androidtvremote2._tcp.local",
    "_adb-tls-connect._tcp.local",
    "_http._tcp.local",
    "_ssh._tcp.local",
    "_smb._tcp.local",
    "_ipp._tcp.local",
]

FRIENDLY_MDNS_NAMES = {
    "_companion-link._tcp.local": "Apple Companion",
    "_apple-mobdev2._tcp.local": "iPhone WiFi Sync",
    "_airplay._tcp.local": "AirPlay",
    "_raop._tcp.local": "AirTunes",
    "_googlecast._tcp.local": "Google Cast",
    "_androidtvremote2._tcp.local": "Android TV",
    "_adb-tls-connect._tcp.local": "Android ADB-TLS",
    "_http._tcp.local": "HTTP",
    "_ssh._tcp.local": "SSH",
    "_smb._tcp.local": "SMB",
    "_ipp._tcp.local": "Yazıcı (IPP)",
}

COMMON_LOCAL_PORTS = [
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (53, "DNS"),
    (80, "HTTP"),
    (139, "NetBIOS"),
    (443, "HTTPS"),
    (445, "SMB"),
    (548, "AFP"),
    (554, "RTSP"),
    (631, "IPP"),
    (3000, "Web-3000"),
    (3389, "RDP"),
    (5000, "HTTP/AirPlay"),
    (5555, "Android ADB"),
    (5900, "VNC"),
    (7000, "AirPlay"),
    (8000, "HTTP-8000"),
    (8008, "GoogleCast"),
    (8009, "Cast-TLS"),
    (8080, "HTTP-8080"),
    (8443, "HTTPS-8443"),
    (8888, "HTTP-8888"),
    (9100, "Printer-RAW"),
    (62078, "Apple-Sync"),
]


def build_dns_ptr_query(qname):
    labels = b"".join(bytes([len(p)]) + p.encode("utf-8") for p in qname.strip(".").split(".") if p)
    # Transaction ID 0, Standard Query, QDCOUNT=1, QTYPE=PTR(12), QCLASS=IN(1)
    return struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 12, 1)


def _decode_dns_name(pkt, offset):
    labels = []
    jumped = False
    orig_next = offset
    seen = set()
    while offset < len(pkt) and offset not in seen:
        seen.add(offset)
        length = pkt[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(pkt):
                break
            ptr = ((length & 0x3F) << 8) | pkt[offset + 1]
            if not jumped:
                orig_next = offset + 2
            jumped = True
            offset = ptr
        else:
            offset += 1
            if offset + length > len(pkt):
                break
            labels.append(pkt[offset:offset + length].decode("utf-8", errors="replace"))
            offset += length
    return ".".join(labels), orig_next


def parse_mdns_packet(data):
    """mDNS cevabından hostname, servis adları ve TXT model anahtarlarını çıkarır."""
    if len(data) < 12:
        return None
    flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHH", data[2:12])
    if (flags & 0x8000) == 0:
        return None

    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(data, pos)
        pos += 4

    hostnames = set()
    services = set()
    txt_kv = {}
    ips = set()

    total_rr = ancount + nscount + arcount
    for _ in range(min(total_rr, 64)):
        if pos >= len(data):
            break
        rr_name, pos = _decode_dns_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        if pos + rdlen > len(data):
            break
        rdata = data[pos:pos + rdlen]

        if rtype == 1 and rdlen == 4:  # A record
            ips.add(socket.inet_ntoa(rdata))
            if rr_name.endswith(".local"):
                hostnames.add(rr_name[:-6])
        elif rtype == 12:  # PTR
            target, _ = _decode_dns_name(data, pos)
            for svc_suffix, friendly in FRIENDLY_MDNS_NAMES.items():
                if svc_suffix in rr_name or svc_suffix in target:
                    services.add(friendly)
        elif rtype == 33 and rdlen >= 6:  # SRV
            target, _ = _decode_dns_name(data, pos + 6)
            if target.endswith(".local"):
                hostnames.add(target[:-6])
        elif rtype == 16:  # TXT
            tp = 0
            while tp < len(rdata):
                slen = rdata[tp]
                tp += 1
                if tp + slen > len(rdata):
                    break
                kv = rdata[tp:tp + slen].decode("utf-8", errors="ignore")
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    txt_kv[k.strip()] = v.strip()
                tp += slen

        pos += rdlen

    return {
        "hostnames": sorted(hostnames),
        "services": sorted(services),
        "txt": txt_kv,
        "ips": sorted(ips),
    }


def parse_ssdp_response(text):
    headers = {}
    for line in text.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().upper()] = v.strip()
    return {
        "server": headers.get("SERVER", ""),
        "st": headers.get("ST", ""),
        "location": headers.get("LOCATION", ""),
        "usn": headers.get("USN", ""),
    }


def fetch_upnp_xml_info(location_url, expected_ip):
    """Yalnızca bağlı cihazın kendi yerel IP'sindeki UPnP XML açıklamasını okur."""
    if not location_url.startswith(f"http://{expected_ip}:") and not location_url.startswith(f"http://{expected_ip}/"):
        return {}
    try:
        req = urllib.request.Request(location_url, headers={"User-Agent": "LabAP-Discovery/1.0"})
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            raw = resp.read(32768)
        root = ET.fromstring(raw)
        info = {}
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if tag in ("friendlyName", "manufacturer", "modelName", "modelNumber") and elem.text:
                info[tag] = elem.text.strip()
        return info
    except Exception:
        return {}


def grab_port_banner(ip, port, default_name, timeout=0.35):
    """Tek bir yerel TCP portunu kontrol eder ve açık ise hafif servis banner'ı okur."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((ip, port)) != 0:
            return None
        banner = ""
        try:
            if port in (80, 3000, 5000, 8000, 8008, 8080, 8888):
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                data = s.recv(512).decode("utf-8", errors="ignore")
                m_srv = re.search(r"^Server:\s*(.+)$", data, re.I | re.M)
                if m_srv:
                    banner = m_srv.group(1).strip()[:28]
                elif data.startswith("HTTP/"):
                    banner = data.splitlines()[0][:24]
            elif port in (21, 22, 23, 554):
                data = s.recv(256).decode("utf-8", errors="ignore").strip()
                if data:
                    banner = data.splitlines()[0][:30]
        except Exception:
            pass
        return (port, default_name, banner)
    except Exception:
        return None
    finally:
        s.close()


def measure_ping_rtt(ip):
    try:
        res = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip],
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        m = re.search(r"time=([0-9.]+)\s*ms", res.stdout)
        if m:
            return f"{float(m.group(1)):.1f} ms"
    except Exception:
        pass
    return None


class ActiveDiscoveryManager:
    """Bağlı AP istemcileri için mDNS, SSDP ve Yerel Port/Servis keşif yöneticisi."""

    def __init__(self, gateway_ip="192.168.50.1", subnet_prefix="192.168.50.", log_path=None):
        self.gateway_ip = gateway_ip
        self.subnet_prefix = subnet_prefix
        self.log_path = log_path
        self.lock = threading.Lock()
        self.clients_data = {}   # ip -> dict
        self.known_ips = set()
        self.last_scan_ts = {}   # ip -> monotonic
        self._stop = threading.Event()
        self._threads = []
        self._mdns_sock = None
        self._ssdp_sock = None

    def start(self):
        self._stop.clear()
        for target in (self._mdns_listener, self._ssdp_listener, self._periodic_worker):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self):
        self._stop.set()
        for s in (self._mdns_sock, self._ssdp_sock):
            if s:
                try:
                    s.close()
                except Exception:
                    pass

    def update_active_ips(self, ips):
        valid = {ip for ip in ips if ip.startswith(self.subnet_prefix) and ip != self.gateway_ip}
        new_ips = set()
        with self.lock:
            new_ips = valid - self.known_ips
            self.known_ips = valid
        for ip in new_ips:
            threading.Thread(target=self.scan_client, args=(ip,), daemon=True).start()

    def _log_discovery(self, ip, msg):
        if not self.log_path:
            return
        try:
            now = datetime.now().strftime("%H:%M:%S")
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"[{now}] {ip} | {msg}\n")
        except Exception:
            pass

    def _ensure_client(self, ip):
        if ip not in self.clients_data:
            self.clients_data[ip] = {
                "mdns_names": set(),
                "services": set(),
                "model_hint": None,
                "ssdp_server": None,
                "upnp_info": {},
                "ports": [],       # list of (port, name, banner)
                "rtt": None,
                "last_scan": "-",
            }
        return self.clients_data[ip]

    def _apply_mdns(self, src_ip, parsed):
        if not parsed:
            return
        target_ips = [ip for ip in parsed["ips"] if ip.startswith(self.subnet_prefix)]
        if not target_ips and src_ip.startswith(self.subnet_prefix):
            target_ips = [src_ip]
        if not target_ips:
            return

        txt = parsed["txt"]
        model_hint = txt.get("model") or txt.get("rpMd") or txt.get("md") or txt.get("fn")

        with self.lock:
            for ip in target_ips:
                c = self._ensure_client(ip)
                c["mdns_names"].update(parsed["hostnames"])
                c["services"].update(parsed["services"])
                if model_hint:
                    c["model_hint"] = model_hint
                if parsed["services"]:
                    self._log_discovery(ip, f"mDNS: {', '.join(parsed['services'])} | Model: {model_hint or '-'}")

    def _apply_ssdp(self, src_ip, ssdp_data):
        if not src_ip.startswith(self.subnet_prefix) or src_ip == self.gateway_ip:
            return
        with self.lock:
            c = self._ensure_client(src_ip)
            if ssdp_data.get("server"):
                c["ssdp_server"] = ssdp_data["server"]
            if ssdp_data.get("st"):
                st_short = ssdp_data["st"].split(":")[-1] if ":" in ssdp_data["st"] else ssdp_data["st"]
                if st_short and st_short not in ("all", "rootdevice"):
                    c["services"].add(f"UPnP:{st_short[:14]}")

        loc = ssdp_data.get("location")
        if loc:
            xml_info = fetch_upnp_xml_info(loc, src_ip)
            if xml_info:
                with self.lock:
                    c = self._ensure_client(src_ip)
                    c["upnp_info"] = xml_info
                    mfg = xml_info.get("manufacturer", "")
                    mdl = xml_info.get("modelName") or xml_info.get("friendlyName", "")
                    if mfg or mdl:
                        c["model_hint"] = f"{mfg} {mdl}".strip()
                        self._log_discovery(src_ip, f"UPnP XML: {c['model_hint']}")

    def _mdns_listener(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", MDNS_PORT))
            mreq = socket.inet_aton(MDNS_ADDR) + socket.inet_aton(self.gateway_ip)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.gateway_ip))
            sock.settimeout(1.0)
            self._mdns_sock = sock
        except Exception:
            return

        while not self._stop.is_set():
            try:
                data, (src_ip, _) = sock.recvfrom(8192)
                if src_ip == self.gateway_ip:
                    continue
                parsed = parse_mdns_packet(data)
                if parsed:
                    self._apply_mdns(src_ip, parsed)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception:
                continue

    def _ssdp_listener(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.gateway_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.gateway_ip))
            sock.settimeout(1.0)
            self._ssdp_sock = sock
        except Exception:
            return

        while not self._stop.is_set():
            try:
                data, (src_ip, _) = sock.recvfrom(8192)
                text = data.decode("utf-8", errors="ignore")
                if text.startswith("HTTP/1.1 200") or "NOTIFY" in text[:20]:
                    parsed = parse_ssdp_response(text)
                    self._apply_ssdp(src_ip, parsed)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception:
                continue

    def send_active_probes(self, target_ip=None):
        """mDNS multicast (+ opsiyonel unicast) ve SSDP M-SEARCH sorguları yollar."""
        if self._mdns_sock:
            for qname in MDNS_SERVICE_QUERIES:
                pkt = build_dns_ptr_query(qname)
                try:
                    self._mdns_sock.sendto(pkt, (MDNS_ADDR, MDNS_PORT))
                    if target_ip:
                        self._mdns_sock.sendto(pkt, (target_ip, MDNS_PORT))
                except Exception:
                    pass

        if self._ssdp_sock:
            for st in ("ssdp:all", "upnp:rootdevice"):
                msg = (
                    f"M-SEARCH * HTTP/1.1\r\n"
                    f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
                    f"MAN: \"ssdp:discover\"\r\n"
                    f"MX: 2\r\n"
                    f"ST: {st}\r\n\r\n"
                ).encode("utf-8")
                try:
                    self._ssdp_sock.sendto(msg, (SSDP_ADDR, SSDP_PORT))
                    if target_ip:
                        self._ssdp_sock.sendto(msg, (target_ip, SSDP_PORT))
                except Exception:
                    pass

    def scan_client(self, ip):
        """Tek bir bağlı istemci için aktif mDNS/SSDP sorgusu, RTT ping ve yerel port kontrolü yapar."""
        if not ip.startswith(self.subnet_prefix) or ip == self.gateway_ip:
            return
        with self.lock:
            last = self.last_scan_ts.get(ip, 0)
            if time.monotonic() - last < 15.0:
                return
            self.last_scan_ts[ip] = time.monotonic()

        self.send_active_probes(target_ip=ip)
        rtt = measure_ping_rtt(ip)

        open_ports = []
        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(grab_port_banner, ip, port, name) for port, name in COMMON_LOCAL_PORTS]
            for f in futs:
                res = f.result()
                if res:
                    open_ports.append(res)

        open_ports.sort(key=lambda x: x[0])
        now = datetime.now().strftime("%H:%M:%S")

        with self.lock:
            c = self._ensure_client(ip)
            c["ports"] = open_ports
            if rtt:
                c["rtt"] = rtt
            c["last_scan"] = now

        if open_ports:
            p_str = ", ".join(f"{p}({n}{':' + b if b else ''})" for p, n, b in open_ports)
            self._log_discovery(ip, f"Açık Portlar: {p_str} | Ping: {rtt or '-'}")

    def _periodic_worker(self):
        time.sleep(2.0)
        while not self._stop.is_set():
            with self.lock:
                ips = list(self.known_ips)
            if ips:
                self.send_active_probes()
                for ip in ips:
                    if self._stop.is_set():
                        break
                    self.scan_client(ip)
            for _ in range(20):
                if self._stop.is_set():
                    break
                time.sleep(1.0)

    def get_client_info(self, ip):
        with self.lock:
            c = self.clients_data.get(ip)
            if not c:
                return None
            return {
                "mdns_names": sorted(c["mdns_names"]),
                "services": sorted(c["services"]),
                "model_hint": c["model_hint"],
                "ssdp_server": c["ssdp_server"],
                "upnp_info": dict(c["upnp_info"]),
                "ports": list(c["ports"]),
                "rtt": c["rtt"],
                "last_scan": c["last_scan"],
            }

    def get_all_snapshot(self):
        with self.lock:
            out = {}
            for ip, c in self.clients_data.items():
                if ip in self.known_ips:
                    out[ip] = {
                        "mdns_names": sorted(c["mdns_names"]),
                        "services": sorted(c["services"]),
                        "model_hint": c["model_hint"],
                        "ssdp_server": c["ssdp_server"],
                        "ports": list(c["ports"]),
                        "rtt": c["rtt"],
                        "last_scan": c["last_scan"],
                    }
            return out
