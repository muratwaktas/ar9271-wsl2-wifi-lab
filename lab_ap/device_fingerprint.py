#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Çok Katmanlı Cihaz Marka & Model Tespit Motoru (Device Fingerprinting)
1. 3 Katmanlı IEEE OUI (36-bit MA-S, 28-bit MA-M, 24-bit MA-L, IAB)
2. Rastgele MAC (U/L Biti) Koruması (Sahte MAC'lerde yanlış OUI eşleşmesini önler)
3. DHCP Hostname & Option-60 Vendor Class Çözümleme
4. HTTP User-Agent & Trafik Alan Adı (SNI/DNS) Parmak İzi
"""

import csv
import os
import re

IEEE_DIR = "/usr/share/ieee-data"

LEGAL_SUFFIXES = (
    ", Inc.", " Inc.", " Co., Ltd.", " Co.,Ltd.", " Co., Ltd", " Co.,Ltd",
    " Ltd.", " Ltd", " Corporation", " Corp.", " Technologies", " Technology",
    " Communications", " Electronic", " Electronics", " Systems", " Holding",
    " Pte. Ltd.", " GmbH", " S.A.", " B.V.", " Co.",
)

# Yaygın alan adlarından pasif marka/OS tahmini
DOMAIN_BRAND_HINTS = (
    (("miui.com", "xiaomi.com", "xiaomi.net", "intl.xiaomi"), "Xiaomi / MIUI"),
    (("icloud.com", "apple.com", "mzstatic.com", "cdn-apple.com", "push.apple.com"), "Apple (iOS/macOS)"),
    (("samsungcloud", "samsungapps.com", "samsung.com", "ospserver.net", "samsungelectronics"), "Samsung"),
    (("hicloud.com", "dbankcloud.com", "huawei.com", "honor.com"), "Huawei / Honor"),
    (("heytap.com", "oppo.com", "coloros.com", "realme.com", "oneplus.com"), "OPPO / Realme / OnePlus"),
    (("msftconnecttest.com", "windowsupdate.com", "microsoft.com", "live.com"), "Windows / Microsoft"),
    (("play.googleapis.com", "connectivitycheck.gstatic.com", "android.googleapis.com"), "Android"),
)

# Hostname desenlerinden Marka & Model tespiti
HOSTNAME_PATTERNS = (
    (re.compile(r"^(POCO[-_ ].+)$", re.I), "Xiaomi", True),
    (re.compile(r"^(Redmi[-_ ].+)$", re.I), "Xiaomi", True),
    (re.compile(r"^(Xiaomi[-_ ].+|Mi[-_ ].+)$", re.I), "Xiaomi", True),
    (re.compile(r"^(Galaxy[-_ ].+|SM-[A-Z0-9]+.*)$", re.I), "Samsung", True),
    (re.compile(r"^(iPhone.*|iPad.*|MacBook.*|iMac.*|Apple-Watch.*)$", re.I), "Apple", True),
    (re.compile(r"^(Pixel[-_ ].*)$", re.I), "Google", True),
    (re.compile(r"^(HONOR[-_ ].*)$", re.I), "Honor", True),
    (re.compile(r"^(HUAWEI[-_ ].*)$", re.I), "Huawei", True),
    (re.compile(r"^(OnePlus[-_ ].*)$", re.I), "OnePlus", True),
    (re.compile(r"^(OPPO[-_ ].*|CPH[0-9]+.*)$", re.I), "OPPO", True),
    (re.compile(r"^(realme[-_ ].*|RMX[0-9]+.*)$", re.I), "Realme", True),
    (re.compile(r"^(vivo[-_ ].*)$", re.I), "Vivo", True),
    (re.compile(r"^(DESKTOP-[A-Z0-9]+|LAPTOP-[A-Z0-9]+)$", re.I), "Windows PC", False),
)


def clean_vendor_name(name):
    v = name.strip().strip('"')
    for suf in LEGAL_SUFFIXES:
        v = v.replace(suf, "")
    v = re.sub(r"\s+", " ", v).strip(" ,.-")
    return v or name.strip()


def is_randomized_mac(mac):
    try:
        first_byte = int(mac.replace("-", ":").split(":")[0], 16)
        return (first_byte & 0x02) != 0
    except Exception:
        return False


class OuiDatabase:
    """MA-S (36-bit), MA-M (28-bit), IAB (36-bit) ve MA-L (24-bit) IEEE OUI veritabanı."""

    def __init__(self, ieee_dir=IEEE_DIR):
        self.db_36 = {}  # 9 hex karakter
        self.db_28 = {}  # 7 hex karakter
        self.db_24 = {}  # 6 hex karakter
        self._load_all(ieee_dir)

    def _load_csv(self, path, expected_len, target_dict):
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8", errors="ignore", newline="") as f:
                reader = csv.reader(f)
                next(reader, None)  # başlık satırı
                for row in reader:
                    if len(row) >= 3:
                        pfx = re.sub(r"[^0-9A-Fa-f]", "", row[1]).upper()
                        if len(pfx) == expected_len:
                            org = clean_vendor_name(row[2])
                            if org.lower() != "private":
                                target_dict[pfx] = org
        except Exception:
            pass

    def _load_oui_txt(self, path):
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if "(hex)" in line:
                        parts = line.split("(hex)", 1)
                        pfx = parts[0].strip().replace("-", "").upper()
                        if len(pfx) == 6:
                            org = clean_vendor_name(parts[1])
                            if org.lower() != "private":
                                self.db_24[pfx] = org
        except Exception:
            pass

    def _load_all(self, ieee_dir):
        self._load_oui_txt(os.path.join(ieee_dir, "oui.txt"))
        self._load_csv(os.path.join(ieee_dir, "mam.csv"), 7, self.db_28)
        self._load_csv(os.path.join(ieee_dir, "oui36.csv"), 9, self.db_36)
        self._load_csv(os.path.join(ieee_dir, "iab.csv"), 9, self.db_36)

    def lookup(self, mac, allow_random=False):
        if not mac:
            return None
        if not allow_random and is_randomized_mac(mac):
            return None
        hex_mac = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
        if len(hex_mac) < 6:
            return None
        if len(hex_mac) >= 9 and hex_mac[:9] in self.db_36:
            return self.db_36[hex_mac[:9]]
        if len(hex_mac) >= 7 and hex_mac[:7] in self.db_28:
            return self.db_28[hex_mac[:7]]
        return self.db_24.get(hex_mac[:6])


def classify_hostname(hostname):
    if not hostname or hostname in ("*", "?", "Bilinmiyor", "unknown"):
        return None, None
    h = hostname.strip()
    for pattern, brand, has_model in HOSTNAME_PATTERNS:
        m = pattern.match(h)
        if m:
            model = h.replace("-", " ").replace("_", " ").strip() if has_model else None
            if model and brand.lower() in model.lower():
                return brand, model
            return brand, f"{brand} {model}" if model else brand
    return None, None


def parse_dhcp_fingerprints(dnsmasq_log_path):
    """dnsmasq.log içinden MAC -> vendor_class (Option 60) bilgisini çıkarır."""
    mac_to_vclass = {}
    if not os.path.exists(dnsmasq_log_path):
        return mac_to_vclass
    try:
        pending_vclass = {}
        with open(dnsmasq_log_path, "r", errors="ignore") as f:
            for line in f:
                m_vc = re.search(r"dnsmasq-dhcp:\s+(\d+)\s+vendor class:\s+(.+)", line)
                if m_vc:
                    pending_vclass[m_vc.group(1)] = m_vc.group(2).strip()
                    continue
                m_req = re.search(r"dnsmasq-dhcp:\s+(\d+)\s+(?:DHCPREQUEST|DHCPACK)\([^)]+\)\s+\S+\s+([0-9a-fA-F:]{17})", line)
                if m_req:
                    txid, mac = m_req.group(1), m_req.group(2).lower()
                    if txid in pending_vclass:
                        mac_to_vclass[mac] = pending_vclass[txid]
    except Exception:
        pass
    return mac_to_vclass


def parse_user_agent_model(ua_str):
    """HTTP User-Agent başlığından işletim sistemi ve telefon modelini çıkarır."""
    if not ua_str:
        return None
    m_and = re.search(r"Android\s+([0-9.]+);\s*([^;)]+?)(?:\s+Build/|\))", ua_str)
    if m_and:
        ver, model = m_and.group(1), m_and.group(2).strip()
        if model and model.lower() not in ("k", "wv"):
            return f"{model} (Android {ver})"
        return f"Android {ver}"
    if "iPhone" in ua_str:
        m_ios = re.search(r"OS\s+([0-9_]+)", ua_str)
        ver = m_ios.group(1).replace("_", ".") if m_ios else ""
        return f"Apple iPhone (iOS {ver})".strip()
    if "iPad" in ua_str:
        return "Apple iPad"
    if "Windows NT 10.0" in ua_str:
        return "Windows 10/11"
    if "Macintosh" in ua_str:
        return "Apple Mac"
    return None


def infer_brand_from_domains(domains):
    scores = {}
    for dom in domains:
        d = dom.lower()
        for needles, label in DOMAIN_BRAND_HINTS:
            if any(n in d for n in needles):
                scores[label] = scores.get(label, 0) + 1
    if not scores:
        return None
    # Android tek başına genel olduğundan daha spesifik marka (Xiaomi/Samsung/Apple) varsa onu seç
    specific = {k: v for k, v in scores.items() if k != "Android"}
    if specific:
        return max(specific, key=specific.get)
    return max(scores, key=scores.get)


def _infer_from_active(active_info):
    """mDNS, SSDP ve açık yerel portlardan cihaz marka/model/OS ipucu çıkarır."""
    if not active_info:
        return None
    if active_info.get("model_hint"):
        return active_info["model_hint"]

    for mname in active_info.get("mdns_names", []):
        _, model = classify_hostname(mname)
        if model:
            return model

    ports = {p for p, _, _ in active_info.get("ports", [])}
    banners = " ".join(b for _, _, b in active_info.get("ports", [])).lower()
    svcs = " ".join(active_info.get("services", [])).lower()

    if 62078 in ports or "iphone wifi sync" in svcs or "apple companion" in svcs:
        return "Apple iPhone / iPad"
    if "windows" in banners or (3389 in ports and 445 in ports):
        return "Windows PC"
    if 5555 in ports or "android adb" in svcs:
        return "Android (ADB Açık)"
    if "google cast" in svcs:
        return "Google Cast / Android TV"
    if active_info.get("ssdp_server"):
        srv = active_info["ssdp_server"]
        if "Windows" in srv:
            return "Windows PC"
        if "Linux" in srv:
            return "Linux / Android"
    return None


def identify_device(mac, hostname, oui_db, dhcp_vclass=None, ua_model=None, domains=None, active_info=None):
    """
    Cihaz için en güvenilir Marka / Model bilgisini üretir.
    Öncelik: Aktif Keşif (mDNS/UPnP/Port) > HTTP User-Agent > Hostname > IEEE OUI > Trafik/DHCP İpucu
    """
    rand_mac = is_randomized_mac(mac)
    _, host_model = classify_hostname(hostname)
    active_model = _infer_from_active(active_info)
    oui_vendor = oui_db.lookup(mac, allow_random=False) if oui_db else None
    dom_hint = infer_brand_from_domains(domains or [])

    os_hint = None
    if dhcp_vclass:
        vc = dhcp_vclass.lower()
        if "android-dhcp-" in vc:
            os_hint = "Android " + vc.split("android-dhcp-", 1)[1].split()[0]
        elif "msft" in vc:
            os_hint = "Windows"

    # En açıklayıcı etiketi birleştir
    if active_model and host_model and active_model.lower() not in host_model.lower() and host_model.lower() not in active_model.lower():
        label = f"{host_model} ({active_model})"
    elif active_model:
        label = active_model
    elif host_model:
        label = host_model
    elif ua_model:
        label = ua_model
    elif oui_vendor and dom_hint and dom_hint.split()[0].lower() not in oui_vendor.lower():
        label = f"{dom_hint} ({oui_vendor[:12]})"
    elif oui_vendor:
        label = oui_vendor
    elif dom_hint:
        label = f"{dom_hint}"
    elif os_hint:
        label = f"{os_hint} Cihaz"
    else:
        label = "Tanımlanamadı"

    if os_hint and os_hint.lower() not in label.lower():
        label = f"{label} ({os_hint})"

    if rand_mac:
        return f"{label} [Rastgele MAC]"
    return label
