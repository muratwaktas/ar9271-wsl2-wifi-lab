#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pasif Ağ Trafiği ve TLS SNI / QUIC / HTTP / DNS Analiz Modülü
Laboratuvar AP (wlan0) üzerinden geçen bağlantıların hedef alan adlarını,
TLS sürümünü, ALPN bilgisini ve şifresiz HTTP GET/POST verilerini pasif olarak çözümler.
"""

import hmac
import socket
import struct
import threading
import time
from collections import OrderedDict
from datetime import datetime
from urllib.parse import unquote_plus
from device_fingerprint import parse_user_agent_model

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")


def _hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, "sha256").digest()


def _hkdf_expand_label(secret, label, length):
    full_label = b"tls13 " + label
    hkdf_label = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=hkdf_label).derive(secret)


def _decode_varint(buf, pos):
    if pos >= len(buf):
        return None, pos
    first = buf[pos]
    length = 1 << (first >> 6)
    if pos + length > len(buf):
        return None, pos
    val = first & 0x3F
    for i in range(1, length):
        val = (val << 8) | buf[pos + i]
    return val, pos + length


def _sanitize_text(raw_bytes, max_len=160):
    text = raw_bytes.decode("utf-8", errors="replace")
    cleaned = "".join(ch if (ch.isprintable() and ch not in "\r\n\t") else " " for ch in text).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


def _format_http_body(body_bytes, content_type):
    if not body_bytes:
        return ""
    ct = (content_type or "").lower()
    if "application/x-www-form-urlencoded" in ct:
        decoded = unquote_plus(body_bytes.decode("utf-8", errors="replace"))
        return _sanitize_text(decoded.encode("utf-8"), max_len=180)
    if any(t in ct for t in ("json", "text/", "xml", "javascript")) or ct == "":
        printable_ratio = sum(1 for b in body_bytes[:200] if 32 <= b <= 126 or b in (9, 10, 13)) / max(1, min(len(body_bytes), 200))
        if printable_ratio >= 0.75:
            return _sanitize_text(body_bytes, max_len=180)
    return f"<ikili veri: {len(body_bytes)} bayt ({content_type or 'bilinmeyen'})>"


def parse_tls_handshake_body(hs):
    """TLS ClientHello mesaj gövdesinden SNI, TLS sürümü, ALPN ve ECH bilgisini çıkarır."""
    if len(hs) < 38 or hs[0] != 0x01:
        return None

    legacy_ver = struct.unpack("!H", hs[4:6])[0]
    pos = 38
    if pos >= len(hs):
        return None

    sid_len = hs[pos]
    pos += 1 + sid_len
    if pos + 2 > len(hs):
        return None

    cipher_len = struct.unpack("!H", hs[pos:pos + 2])[0]
    pos += 2 + cipher_len
    if pos >= len(hs):
        return None

    comp_len = hs[pos]
    pos += 1 + comp_len
    if pos + 2 > len(hs):
        return None

    ext_total = struct.unpack("!H", hs[pos:pos + 2])[0]
    pos += 2
    end_pos = min(pos + ext_total, len(hs))

    sni = None
    alpn = []
    tls_ver = {
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1",
        0x0303: "TLS 1.2",
        0x0304: "TLS 1.3",
    }.get(legacy_ver, f"0x{legacy_ver:04x}")
    has_ech = False

    while pos + 4 <= end_pos:
        ext_type, ext_len = struct.unpack("!HH", hs[pos:pos + 4])
        pos += 4
        if pos + ext_len > end_pos:
            break
        ext_data = hs[pos:pos + ext_len]

        if ext_type == 0x0000 and len(ext_data) >= 5:
            list_len = struct.unpack("!H", ext_data[0:2])[0]
            ep = 2
            while ep + 3 <= min(2 + list_len, len(ext_data)):
                name_type = ext_data[ep]
                name_len = struct.unpack("!H", ext_data[ep + 1:ep + 3])[0]
                ep += 3
                if ep + name_len > len(ext_data):
                    break
                if name_type == 0:
                    sni = ext_data[ep:ep + name_len].decode("utf-8", errors="ignore").strip(".")
                    break
                ep += name_len

        elif ext_type == 0x0010 and len(ext_data) >= 3:
            alpn_len = struct.unpack("!H", ext_data[0:2])[0]
            ap = 2
            while ap < min(2 + alpn_len, len(ext_data)):
                plen = ext_data[ap]
                ap += 1
                if ap + plen > len(ext_data):
                    break
                alpn.append(ext_data[ap:ap + plen].decode("ascii", errors="ignore"))
                ap += plen

        elif ext_type == 0x002B and len(ext_data) >= 3:
            vlen = ext_data[0]
            for vp in range(1, min(1 + vlen, len(ext_data) - 1), 2):
                v = struct.unpack("!H", ext_data[vp:vp + 2])[0]
                if v == 0x0304:
                    tls_ver = "TLS 1.3"
                    break

        elif ext_type == 0xFE0D:
            has_ech = True

        pos += ext_len

    if not sni:
        return None

    return {
        "sni": sni,
        "version": tls_ver,
        "alpn": ",".join(alpn[:2]) if alpn else "-",
        "ech": has_ech,
    }


def parse_tls_record(payload):
    if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    rec_len = struct.unpack("!H", payload[3:5])[0]
    hs = payload[5:5 + rec_len]
    return parse_tls_handshake_body(hs)


def parse_quic_initial(payload):
    """RFC 9001 QUIC v1 Initial paketindeki CRYPTO çerçevesinden TLS ClientHello/SNI okur."""
    if len(payload) < 20:
        return None

    first_byte = payload[0]
    if (first_byte & 0x80) == 0 or ((first_byte & 0x30) >> 4) != 0:
        return None

    version = struct.unpack("!I", payload[1:5])[0]
    if version != 1:
        return None

    pos = 5
    if pos >= len(payload):
        return None
    dcid_len = payload[pos]
    pos += 1
    if pos + dcid_len > len(payload) or dcid_len == 0 or dcid_len > 20:
        return None
    dcid = payload[pos:pos + dcid_len]
    pos += dcid_len

    if pos >= len(payload):
        return None
    scid_len = payload[pos]
    pos += 1 + scid_len

    token_len, pos = _decode_varint(payload, pos)
    if token_len is None or pos + token_len > len(payload):
        return None
    pos += token_len

    pkt_len, pos = _decode_varint(payload, pos)
    if pkt_len is None or pos + 4 > len(payload):
        return None

    pn_offset = pos
    if pn_offset + 20 > len(payload):
        return None

    try:
        initial_secret = _hkdf_extract(QUIC_V1_SALT, dcid)
        client_secret = _hkdf_expand_label(initial_secret, b"client in", 32)
        key = _hkdf_expand_label(client_secret, b"quic key", 16)
        iv = _hkdf_expand_label(client_secret, b"quic iv", 12)
        hp_key = _hkdf_expand_label(client_secret, b"quic hp", 16)

        sample = payload[pn_offset + 4:pn_offset + 20]
        encryptor = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
        mask = encryptor.update(sample) + encryptor.finalize()

        unmasked_first = first_byte ^ (mask[0] & 0x0F)
        pn_len = (unmasked_first & 0x03) + 1
        if pn_offset + pn_len > len(payload):
            return None

        pn_bytes = bytes(payload[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
        pn = int.from_bytes(pn_bytes, "big")

        aad = bytes([unmasked_first]) + payload[1:pn_offset] + pn_bytes
        nonce = bytearray(iv)
        pn_padded = pn.to_bytes(12, "big")
        for i in range(12):
            nonce[i] ^= pn_padded[i]

        ciphertext_end = min(pn_offset + pkt_len, len(payload))
        ciphertext = payload[pn_offset + pn_len:ciphertext_end]
        plaintext = AESGCM(key).decrypt(bytes(nonce), ciphertext, aad)
    except Exception:
        return None

    crypto_chunks = {}
    fp = 0
    while fp < len(plaintext):
        ftype = plaintext[fp]
        fp += 1
        if ftype in (0x00, 0x01):
            continue
        elif ftype == 0x06:
            offset, fp = _decode_varint(plaintext, fp)
            clen, fp = _decode_varint(plaintext, fp)
            if offset is None or clen is None or fp + clen > len(plaintext):
                break
            crypto_chunks[offset] = plaintext[fp:fp + clen]
            fp += clen
        else:
            break

    if not crypto_chunks:
        return None

    assembled = b"".join(crypto_chunks[k] for k in sorted(crypto_chunks))
    res = parse_tls_handshake_body(assembled)
    if res:
        res["version"] = "QUIC/TLS 1.3"
    return res


def parse_http_request(payload):
    """Şifresiz HTTP isteklerinden Host, URL/Query ve varsa gövdeyi çıkarır."""
    if not any(payload.startswith(m) for m in HTTP_METHODS):
        return None
    try:
        sep = payload.find(b"\r\n\r\n")
        if sep == -1:
            hdr_bytes = payload[:2048]
            body_bytes = b""
        else:
            hdr_bytes = payload[:sep]
            body_bytes = payload[sep + 4:]

        lines = hdr_bytes.decode("utf-8", errors="ignore").split("\r\n")
        req_parts = lines[0].split()
        method = req_parts[0] if len(req_parts) >= 1 else "HTTP"
        raw_target = req_parts[1] if len(req_parts) >= 2 else "/"
        decoded_target = unquote_plus(raw_target)
        if len(decoded_target) > 90:
            decoded_target = decoded_target[:90] + "..."

        host = None
        content_type = ""
        content_length = 0
        user_agent = ""
        for line in lines[1:]:
            low = line.lower()
            if low.startswith("host:"):
                host = line.split(":", 1)[1].strip()
            elif low.startswith("content-type:"):
                content_type = line.split(":", 1)[1].strip()
            elif low.startswith("user-agent:"):
                user_agent = line.split(":", 1)[1].strip()
            elif low.startswith("content-length:"):
                try:
                    content_length = int(line.split(":", 1)[1].strip())
                except ValueError:
                    content_length = 0

        if not host:
            return None

        return {
            "host": host,
            "method": method,
            "target": decoded_target,
            "req": f"{method} {decoded_target}",
            "content_type": content_type,
            "content_length": content_length,
            "user_agent": user_agent,
            "body_bytes": body_bytes,
            "body_text": _format_http_body(body_bytes, content_type),
        }
    except Exception:
        return None


def _parse_dns_name(pkt, offset):
    labels = []
    jumped = False
    orig_next = offset
    depth = 0
    while offset < len(pkt) and depth < 20:
        depth += 1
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
            labels.append(pkt[offset:offset + length].decode("utf-8", errors="ignore"))
            offset += length
    return ".".join(labels), orig_next


def parse_dns_response(payload):
    if len(payload) < 12:
        return []
    flags = struct.unpack("!H", payload[2:4])[0]
    if (flags & 0x8000) == 0:
        return []
    qdcount, ancount = struct.unpack("!HH", payload[4:8])
    pos = 12
    qname = ""
    for _ in range(qdcount):
        qname, pos = _parse_dns_name(payload, pos)
        pos += 4

    mappings = []
    for _ in range(ancount):
        if pos >= len(payload):
            break
        name, pos = _parse_dns_name(payload, pos)
        if pos + 10 > len(payload):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", payload[pos:pos + 10])
        pos += 10
        if pos + rdlen > len(payload):
            break
        if rtype == 1 and rdlen == 4:
            ip_str = socket.inet_ntoa(payload[pos:pos + 4])
            mappings.append((ip_str, name or qname))
        pos += rdlen
    return mappings


class PassiveTrafficInspector:
    """wlan0 üzerinde pasif TLS SNI / QUIC / HTTP (GET+POST gövde) / DNS analizörü."""

    def __init__(self, iface="wlan0", subnet_prefix="192.168.50.", gateway_ip="192.168.50.1",
                 log_path=None, http_log_path=None):
        self.iface = iface
        self.subnet_prefix = subnet_prefix
        self.gateway_ip = gateway_ip
        self.log_path = log_path
        self.http_log_path = http_log_path
        self.lock = threading.Lock()
        self.ip_domain_cache = {}
        self.visited_sites = OrderedDict()
        self.client_domains = {}
        self.client_ua_models = {}
        self.http_captures = []
        self.pending_http = OrderedDict()  # 4-tuple -> dict (bölünmüş POST gövdelerini birleştirir)
        self.live_events = []
        self._stop = threading.Event()
        self._thread = None
        self._sock = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    def _record_visit(self, client_ip, domain, proto, detail):
        if not domain:
            return
        now = datetime.now().strftime("%H:%M:%S")
        key = (client_ip, domain)
        with self.lock:
            dom_set = self.client_domains.setdefault(client_ip, set())
            if len(dom_set) < 100:
                dom_set.add(domain)
            is_new = key not in self.visited_sites
            prev = self.visited_sites.get(key, {"hits": 0})
            self.visited_sites[key] = {
                "client_ip": client_ip,
                "domain": domain,
                "proto": proto,
                "detail": detail,
                "hits": prev["hits"] + 1,
                "last_seen": now,
            }
            self.visited_sites.move_to_end(key)
            if len(self.visited_sites) > 200:
                self.visited_sites.popitem(last=False)

            should_log_event = is_new or (prev.get("proto") != proto)
            if should_log_event:
                self.live_events.append((now, proto, f"{client_ip} -> {domain} ({detail})"))
                if len(self.live_events) > 50:
                    self.live_events = self.live_events[-50:]

        if should_log_event and self.log_path:
            try:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(f"[{now}] {client_ip} | {proto} | {domain} | {detail}\n")
            except Exception:
                pass

    def _emit_http_capture(self, client_ip, host, method, target, body_text):
        now = datetime.now().strftime("%H:%M:%S")
        preview = body_text if body_text else ("(URL parametreli)" if "?" in target else "(gövdesiz)")
        detail = f"{method} {target[:32]}" + (f" | Veri: {body_text[:45]}" if body_text else "")
        self._record_visit(client_ip, host, "[bold yellow]HTTP[/bold yellow]", detail)

        entry = {
            "time": now,
            "client_ip": client_ip,
            "host": host,
            "method": method,
            "target": target,
            "body": preview,
        }
        with self.lock:
            self.http_captures.append(entry)
            if len(self.http_captures) > 50:
                self.http_captures = self.http_captures[-50:]

        if self.http_log_path:
            try:
                with open(self.http_log_path, "a", encoding="utf-8") as f:
                    f.write(f"[{now}] {client_ip} -> http://{host}{target}\n")
                    if body_text:
                        f.write(f"    GÖVDE: {body_text}\n")
            except Exception:
                pass

    def _flush_expired_http(self):
        now = time.monotonic()
        expired = []
        with self.lock:
            for k, v in list(self.pending_http.items()):
                if now - v["ts"] > 2.0:
                    expired.append(self.pending_http.pop(k))
        for item in expired:
            body_text = _format_http_body(item["body_buf"], item["content_type"])
            self._emit_http_capture(item["client_ip"], item["host"], item["method"], item["target"], body_text)

    def process_ip_packet(self, eth_payload):
        """Ethernet (14B) + IPv4 paketini çözümler."""
        if len(eth_payload) < 34:
            return
        eth_proto = struct.unpack("!H", eth_payload[12:14])[0]
        if eth_proto != 0x0800:
            return

        ip_hdr = eth_payload[14:]
        ihl = (ip_hdr[0] & 0x0F) * 4
        if len(ip_hdr) < ihl + 8:
            return

        proto = ip_hdr[9]
        total_len = struct.unpack("!H", ip_hdr[2:4])[0]
        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])
        l4 = ip_hdr[ihl:min(total_len, len(ip_hdr))]

        if proto == 6 and len(l4) >= 20:  # TCP
            src_port, dst_port = struct.unpack("!HH", l4[0:4])
            data_offset = (l4[12] >> 4) * 4
            if data_offset < 20 or len(l4) <= data_offset:
                return
            payload = l4[data_offset:]
            if not (src_ip.startswith(self.subnet_prefix) and src_ip != self.gateway_ip):
                return

            flow_key = (src_ip, src_port, dst_ip, dst_port)

            # Önce bekleyen parçalı HTTP POST gövdesi var mı kontrol et
            completed_item = None
            with self.lock:
                if flow_key in self.pending_http:
                    pend = self.pending_http[flow_key]
                    need = min(pend["expected_len"], 2048) - len(pend["body_buf"])
                    if need > 0:
                        pend["body_buf"] += payload[:need]
                    if len(pend["body_buf"]) >= min(pend["expected_len"], 2048):
                        completed_item = self.pending_http.pop(flow_key)
                    if completed_item is None:
                        return
            if completed_item is not None:
                body_text = _format_http_body(completed_item["body_buf"], completed_item["content_type"])
                self._emit_http_capture(
                    completed_item["client_ip"],
                    completed_item["host"],
                    completed_item["method"],
                    completed_item["target"],
                    body_text,
                )
                return

            tls = parse_tls_record(payload)
            if tls:
                ver = tls["version"]
                detail = f"{ver} | ALPN: {tls['alpn']}"
                if tls["ech"]:
                    detail += " | ECH"
                self._record_visit(src_ip, tls["sni"], f"[cyan]{ver}[/cyan]", detail)
                with self.lock:
                    self.ip_domain_cache[dst_ip] = tls["sni"]
                return

            http = parse_http_request(payload)
            if http:
                if http.get("user_agent"):
                    ua_model = parse_user_agent_model(http["user_agent"])
                    if ua_model:
                        with self.lock:
                            self.client_ua_models[src_ip] = ua_model
                clen = http["content_length"]
                body_so_far = http["body_bytes"]
                if clen > 0 and len(body_so_far) < min(clen, 2048):
                    with self.lock:
                        self.pending_http[flow_key] = {
                            "client_ip": src_ip,
                            "host": http["host"],
                            "method": http["method"],
                            "target": http["target"],
                            "content_type": http["content_type"],
                            "expected_len": clen,
                            "body_buf": body_so_far[:2048],
                            "ts": time.monotonic(),
                        }
                        if len(self.pending_http) > 64:
                            self.pending_http.popitem(last=False)
                else:
                    self._emit_http_capture(src_ip, http["host"], http["method"], http["target"], http["body_text"])
                return

        elif proto == 17 and len(l4) >= 8:  # UDP
            src_port, dst_port = struct.unpack("!HH", l4[0:4])
            payload = l4[8:]

            if src_port == 53 and dst_ip.startswith(self.subnet_prefix):
                for ip_str, dom in parse_dns_response(payload):
                    if dom:
                        with self.lock:
                            self.ip_domain_cache[ip_str] = dom
                return

            if src_ip.startswith(self.subnet_prefix) and src_ip != self.gateway_ip and dst_port == 443:
                quic = parse_quic_initial(payload)
                if quic:
                    detail = f"QUIC/HTTP3 | ALPN: {quic['alpn']}"
                    self._record_visit(src_ip, quic["sni"], "[bold blue]QUIC/TLS1.3[/bold blue]", detail)
                    with self.lock:
                        self.ip_domain_cache[dst_ip] = quic["sni"]
                else:
                    with self.lock:
                        cached = self.ip_domain_cache.get(dst_ip)
                    if cached:
                        self._record_visit(src_ip, cached, "[blue]QUIC[/blue]", f"UDP:443 ({dst_ip})")

    def _run(self):
        try:
            self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            self._sock.bind((self.iface, 0))
            self._sock.settimeout(0.5)
        except Exception:
            return

        while not self._stop.is_set():
            try:
                raw, _ = self._sock.recvfrom(65535)
                self.process_ip_packet(raw)
            except socket.timeout:
                self._flush_expired_http()
                continue
            except OSError:
                break
            except Exception:
                continue

    def get_client_hints(self, client_ip):
        with self.lock:
            return self.client_ua_models.get(client_ip), list(self.client_domains.get(client_ip, ()))

    def get_snapshot(self, limit=12):
        self._flush_expired_http()
        with self.lock:
            sites = list(self.visited_sites.values())[-limit:]
            sites.reverse()
            events = list(self.live_events[-limit:])
            http_list = list(self.http_captures[-limit:])
            http_list.reverse()
            return sites, events, http_list
