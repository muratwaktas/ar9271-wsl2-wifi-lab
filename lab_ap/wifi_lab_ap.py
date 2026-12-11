#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""

"""

import os
import sys
import time
import signal
import subprocess
import re
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.live import Live
from active_discovery import ActiveDiscoveryManager
from device_fingerprint import OuiDatabase, identify_device, parse_dhcp_fingerprints
from traffic_inspector import PassiveTrafficInspector

console = Console()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RUNTIME_DIR = os.path.join(BASE_DIR, "runtime")
os.makedirs(RUNTIME_DIR, exist_ok=True)

HOSTAPD_CONF = os.path.join(RUNTIME_DIR, "hostapd.conf")
DNSMASQ_CONF = os.path.join(RUNTIME_DIR, "dnsmasq.conf")
HOSTAPD_LOG = os.path.join(RUNTIME_DIR, "hostapd.log")
DNSMASQ_LOG = os.path.join(RUNTIME_DIR, "dnsmasq.log")
DNSMASQ_LEASES = os.path.join(RUNTIME_DIR, "dnsmasq.leases")
SITES_LOG = os.path.join(RUNTIME_DIR, "sites_visited.log")
HTTP_LOG = os.path.join(RUNTIME_DIR, "http_cleartext.log")
DISCOVERY_LOG = os.path.join(RUNTIME_DIR, "discovery.log")
OUI_FILE = "/usr/share/ieee-data/oui.txt"

uplink_interface = None
oui_db = None
active_proc_hostapd = None
active_proc_dnsmasq = None
traffic_inspector = None
active_discovery = None

def load_oui():
    global oui_db
    oui_db = OuiDatabase()

def get_vendor(mac, hostname="*", ip=None, dhcp_vclasses=None, active_info=None):
    ua_model, domains = (None, [])
    if traffic_inspector and ip and ip != "Atanıyor...":
        ua_model, domains = traffic_inspector.get_client_hints(ip)
    vclass = (dhcp_vclasses or {}).get(mac.lower())
    return identify_device(
        mac=mac,
        hostname=hostname,
        oui_db=oui_db,
        dhcp_vclass=vclass,
        ua_model=ua_model,
        domains=domains,
        active_info=active_info,
    )

def run_cmd(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

def find_uplink():
    res = run_cmd("ip route show default | awk '{print $5}' | head -n 1")
    uplink = res.stdout.strip()
    return uplink if uplink else "eth3"

def cleanup(*args):
    console.print("\n[bold yellow]kapatılıyor, kaynaklar temizleniyor...[/bold yellow]")
    global active_proc_hostapd, active_proc_dnsmasq, traffic_inspector, active_discovery
    if active_discovery:
        active_discovery.stop()
    if traffic_inspector:
        traffic_inspector.stop()
    if active_proc_hostapd:
        try:
            active_proc_hostapd.terminate()
            active_proc_hostapd.wait(timeout=2)
        except Exception:
            active_proc_hostapd.kill()
    if active_proc_dnsmasq:
        try:
            active_proc_dnsmasq.terminate()
            active_proc_dnsmasq.wait(timeout=2)
        except Exception:
            active_proc_dnsmasq.kill()

    run_cmd("pkill -9 -f hostapd")
    run_cmd("pkill -9 -f dnsmasq")

    # IPTables temizliği
    global uplink_interface
    if uplink_interface:
        run_cmd(f"iptables -t nat -D POSTROUTING -o {uplink_interface} -j MASQUERADE 2>/dev/null")
        run_cmd(f"iptables -D FORWARD -i wlan0 -o {uplink_interface} -j ACCEPT 2>/dev/null")
        run_cmd(f"iptables -D FORWARD -i {uplink_interface} -o wlan0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null")
        run_cmd("iptables -D INPUT -i wlan0 -p udp --dport 67:68 --sport 67:68 -j ACCEPT 2>/dev/null")
        run_cmd("iptables -D INPUT -i wlan0 -p udp --dport 53 -j ACCEPT 2>/dev/null")
        run_cmd("iptables -D INPUT -i wlan0 -p udp --dport 5353 -j ACCEPT 2>/dev/null")
        run_cmd("iptables -D INPUT -i wlan0 -p udp --dport 1900 -j ACCEPT 2>/dev/null")

    # wlan0 temizliği
    run_cmd("ip link set wlan0 down 2>/dev/null")
    run_cmd("ip addr flush dev wlan0 2>/dev/null")
    run_cmd("ip link set wlan0 up 2>/dev/null")
    console.print("[bold green]Temizlik tamamlandı. Güvenle çıkıldı.[/bold green]")
    sys.exit(0)

signal.signal(signal.SIGINT, cleanup)
signal.signal(signal.SIGTERM, cleanup)

def setup_networking(ssid, channel, password):
    global uplink_interface
    console.print("[cyan][*] Çekirdek kripto modülleri kontrol ediliyor (CCM, CMAC, ARC4)...[/cyan]")
    run_cmd("modprobe ccm cmac arc4 2>/dev/null")

    console.print("[cyan][*] Çakışan eski servisler sonlandırılıyor...[/cyan]")
    run_cmd("pkill -9 -f hostapd ; pkill -9 -f dnsmasq")

    console.print("[cyan][*] wlan0 arayüzü yapılandırılıyor (192.168.50.1/24)...[/cyan]")
    run_cmd("ip link set wlan0 down")
    run_cmd("iw dev wlan0 set type managed")
    run_cmd("ip addr flush dev wlan0")
    run_cmd("ip addr add 192.168.50.1/24 dev wlan0")
    run_cmd("ip link set wlan0 up")

    uplink_interface = find_uplink()
    console.print(f"[cyan][*] İnternet çıkış arayüzü tespit edildi: [bold green]{uplink_interface}[/bold green][/cyan]")
    run_cmd("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1")
    run_cmd("sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1")
    run_cmd("sysctl -w net.ipv4.conf.wlan0.rp_filter=0 >/dev/null 2>&1")

    # IPTables kuralları
    run_cmd(f"iptables -t nat -A POSTROUTING -o {uplink_interface} -j MASQUERADE")
    run_cmd(f"iptables -A FORWARD -i wlan0 -o {uplink_interface} -j ACCEPT")
    run_cmd(f"iptables -A FORWARD -i {uplink_interface} -o wlan0 -m state --state RELATED,ESTABLISHED -j ACCEPT")
    run_cmd("iptables -I INPUT -i wlan0 -p udp --dport 67:68 --sport 67:68 -j ACCEPT")
    run_cmd("iptables -I INPUT -i wlan0 -p udp --dport 53 -j ACCEPT")
    run_cmd("iptables -I INPUT -i wlan0 -p udp --dport 5353 -j ACCEPT")
    run_cmd("iptables -I INPUT -i wlan0 -p udp --dport 1900 -j ACCEPT")

    # hostapd.conf hazırla
    if password and password.lower() != "none":
        sec_block = f"""wpa=2
wpa_passphrase={password}
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP"""
    else:
        sec_block = ""

    hostapd_content = f"""interface=wlan0
driver=nl80211
ctrl_interface=/var/run/hostapd
ctrl_interface_group=0
ssid={ssid}
hw_mode=g
channel={channel}
ieee80211n=1
wmm_enabled=1
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
{sec_block}
"""
    with open(HOSTAPD_CONF, "w") as f:
        f.write(hostapd_content.strip() + "\n")

    # dnsmasq.conf dinamik oluştur (çakışmaları engellemek için except-interface=lo şart)
    dnsmasq_content = f"""interface=wlan0
except-interface=lo
bind-interfaces
listen-address=192.168.50.1
dhcp-range=192.168.50.10,192.168.50.50,255.255.255.0,12h
dhcp-option=3,192.168.50.1
dhcp-option=6,1.1.1.1,8.8.8.8
server=1.1.1.1
server=8.8.8.8
log-queries
log-dhcp
dhcp-leasefile={DNSMASQ_LEASES}
"""
    with open(DNSMASQ_CONF, "w") as f:
        f.write(dnsmasq_content.strip() + "\n")

    # dnsmasq log ve lease dosyalarını sıfırla
    for p in [HOSTAPD_LOG, DNSMASQ_LOG, DNSMASQ_LEASES, SITES_LOG, HTTP_LOG, DISCOVERY_LOG]:
        if os.path.exists(p):
            try:
                os.remove(p)
            except Exception:
                pass
        with open(p, "w") as f:
            f.write("")

def start_services():
    global active_proc_hostapd, active_proc_dnsmasq, traffic_inspector, active_discovery
    console.print("[cyan][*] DHCP ve DNS sunucusu (dnsmasq) başlatılıyor...[/cyan]")
    f_dns = open(DNSMASQ_LOG, "w")
    active_proc_dnsmasq = subprocess.Popen(
        ["dnsmasq", "-C", DNSMASQ_CONF, "-d", "--log-queries=extra"],
        stdout=f_dns,
        stderr=subprocess.STDOUT
    )

    console.print("[cyan][*] Wi-Fi Erişim Noktası (hostapd) başlatılıyor...[/cyan]")
    f_host = open(HOSTAPD_LOG, "w")
    active_proc_hostapd = subprocess.Popen(
        ["hostapd", HOSTAPD_CONF],
        stdout=f_host,
        stderr=subprocess.STDOUT
    )
    time.sleep(2)

    # Süreçleri denetle (erken çökme kontrolü)
    if active_proc_dnsmasq.poll() is not None:
        console.print("[bold red]HATA: dnsmasq başlatılamadı! Log:[/bold red]")
        with open(DNSMASQ_LOG, "r") as f:
            console.print(f.read())
        cleanup()

    if active_proc_hostapd.poll() is not None:
        console.print("[bold red]HATA: hostapd başlatılamadı! Log:[/bold red]")
        with open(HOSTAPD_LOG, "r") as f:
            console.print(f.read())
        cleanup()

    console.print("[cyan][*] Pasif TLS SNI / QUIC / HTTP trafik analizörü başlatılıyor...[/cyan]")
    traffic_inspector = PassiveTrafficInspector(
        iface="wlan0",
        subnet_prefix="192.168.50.",
        gateway_ip="192.168.50.1",
        log_path=SITES_LOG,
        http_log_path=HTTP_LOG,
    )
    traffic_inspector.start()

    console.print("[cyan][*] Aktif mDNS / SSDP / Yerel Port Keşif Motoru başlatılıyor...[/cyan]")
    active_discovery = ActiveDiscoveryManager(
        gateway_ip="192.168.50.1",
        subnet_prefix="192.168.50.",
        log_path=DISCOVERY_LOG,
    )
    active_discovery.start()

def get_stations():
    stations = {}
    leases = {}
    if os.path.exists(DNSMASQ_LEASES):
        with open(DNSMASQ_LEASES, "r") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 4:
                    mac = parts[1].lower()
                    ip = parts[2]
                    hostname = parts[3]
                    leases[mac] = (ip, hostname)

    dhcp_vclasses = parse_dhcp_fingerprints(DNSMASQ_LOG)
    res = run_cmd("iw dev wlan0 station dump")
    active_ips = []
    current_mac = None
    for line in res.stdout.splitlines():
        line = line.strip()
        if line.startswith("Station"):
            m = re.search(r"Station\s+([0-9a-fA-F:]{17})", line)
            if m:
                current_mac = m.group(1).lower()
                ip, hostname = leases.get(current_mac, ("Atanıyor...", "Bilinmiyor"))
                if ip.startswith("192.168.50."):
                    active_ips.append(ip)
                ainfo = active_discovery.get_client_info(ip) if (active_discovery and ip != "Atanıyor...") else None
                stations[current_mac] = {
                    "signal": "- dBm",
                    "rtt": (ainfo or {}).get("rtt") or "-",
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "ip": ip,
                    "hostname": hostname,
                    "vendor": get_vendor(
                        current_mac,
                        hostname=hostname,
                        ip=ip,
                        dhcp_vclasses=dhcp_vclasses,
                        active_info=ainfo,
                    )
                }
        elif current_mac and current_mac in stations:
            if line.startswith("signal:"):
                stations[current_mac]["signal"] = line.split("signal:")[1].strip()
            elif line.startswith("rx bytes:"):
                try:
                    stations[current_mac]["rx_bytes"] = int(line.split("rx bytes:")[1].strip())
                except Exception:
                    pass
            elif line.startswith("tx bytes:"):
                try:
                    stations[current_mac]["tx_bytes"] = int(line.split("tx bytes:")[1].strip())
                except Exception:
                    pass

    if active_discovery:
        active_discovery.update_active_ips(active_ips)
    return stations

def format_bytes(b):
    if b < 1024:
        return f"{b} B"
    elif b < 1024 * 1024:
        return f"{b/1024:.1f} KB"
    else:
        return f"{b/(1024*1024):.2f} MB"

def parse_logs():
    events = []
    if os.path.exists(HOSTAPD_LOG):
        try:
            with open(HOSTAPD_LOG, "r", errors="ignore") as f:
                lines = f.readlines()[-20:]
                for l in lines:
                    l = l.strip()
                    if "AP-STA-CONNECTED" in l:
                        mac = l.split("AP-STA-CONNECTED")[1].strip()
                        events.append((datetime.now().strftime("%H:%M:%S"), "[green]BAĞLANDI[/green]", f"{mac} ağa katıldı"))
                    elif "AP-STA-DISCONNECTED" in l:
                        mac = l.split("AP-STA-DISCONNECTED")[1].strip()
                        events.append((datetime.now().strftime("%H:%M:%S"), "[red]AYRILDI[/red]", f"{mac} ağdan ayrıldı"))
                    elif "pairwise key handshake completed" in l:
                        events.append((datetime.now().strftime("%H:%M:%S"), "[cyan]WPA2 EL SIKIŞMASI[/cyan]", "4-Way Handshake başarıyla doğrulandı"))
        except Exception:
            pass

    if os.path.exists(DNSMASQ_LOG):
        try:
            with open(DNSMASQ_LOG, "r", errors="ignore") as f:
                lines = f.readlines()[-30:]
                for l in lines:
                    l = l.strip()
                    if "DHCPACK" in l:
                        parts = l.split("DHCPACK(wlan0)")[1].strip().split()
                        if len(parts) >= 2:
                            events.append((datetime.now().strftime("%H:%M:%S"), "[bold green]DHCP IP ATANDI[/bold green]", f"{parts[1]} -> IP: {parts[0]} ({parts[2] if len(parts)>2 else ''})"))
                    elif "query[" in l and " from " in l:
                        m = re.search(r"query\[\w+\]\s+([^\s]+)\s+from\s+([^\s]+)", l)
                        if m:
                            domain = m.group(1)
                            src_ip = m.group(2)
                            events.append((datetime.now().strftime("%H:%M:%S"), "[magenta]DNS SORGUSU[/magenta]", f"{src_ip} -> [bold]{domain}[/bold]"))
        except Exception:
            pass

    return events[-8:]

def build_layout(ssid, channel, password, bssid):
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=4),
        Layout(name="stations", size=6),
        Layout(name="middle", size=9),
        Layout(name="bottom", size=8),
    )
    layout["middle"].split_row(
        Layout(name="discovery", ratio=1),
        Layout(name="sites", ratio=1),
    )
    layout["bottom"].split_row(
        Layout(name="http_clear", ratio=3),
        Layout(name="events", ratio=2),
    )

    sec_str = f"WPA2-PSK (Şifre: [bold yellow]{password}[/bold yellow])" if password and password.lower() != "none" else "[red]AÇIK (Şifresiz)[/red]"
    header_text = (
        f" [bold cyan]SSID:[/bold cyan] [bold white on blue] {ssid} [/bold white on blue]   "
        f"[bold cyan]Kanal:[/bold cyan] [bold yellow]{channel}[/bold yellow]   "
        f"[bold cyan]BSSID:[/bold cyan] [green]{bssid}[/green]   "
        f"[bold cyan]Güvenlik:[/bold cyan] {sec_str}\n"
        f" [bold cyan]Ağ Geçidi:[/bold cyan] [bold green]192.168.50.1/24[/bold green]   "
        f"[bold cyan]NAT:[/bold cyan] [bold green]{uplink_interface}[/bold green]   "
        f"[bold cyan]Keşif & İzleme:[/bold cyan] [bold green]SNI/QUIC + HTTP + mDNS/SSDP + Port[/bold green]"
    )
    layout["header"].update(Panel(header_text, title="[bold green]🛰️ WI-FI LABORATUVAR ERİŞİM NOKTASI[/bold green]", border_style="cyan"))

    stations = get_stations()
    table = Table(expand=True, box=None)
    table.add_column("MAC Adresi", style="yellow", width=18)
    table.add_column("Atanan IP", style="cyan", width=14)
    table.add_column("Cihaz Adı", style="green", width=16)
    table.add_column("Marka / Model (Parmak İzi)", style="bright_cyan", ratio=2)
    table.add_column("Sinyal", style="magenta", width=9)
    table.add_column("Ping", style="green", width=8)
    table.add_column("RX / TX", style="blue", width=16)

    if not stations:
        table.add_row("[dim]Henüz bağlı cihaz yok...[/dim]", "-", "-", "-", "-", "-", "-")
    else:
        for mac, info in stations.items():
            rx_tx = f"{format_bytes(info['rx_bytes'])} / {format_bytes(info['tx_bytes'])}"
            table.add_row(
                mac,
                info["ip"],
                info["hostname"][:16],
                info["vendor"],
                info["signal"],
                info["rtt"],
                rx_tx,
            )
    layout["stations"].update(Panel(table, title=f"[bold green]BAĞLI CİHAZLAR ({len(stations)})[/bold green]", border_style="green"))

    # Aktif Keşif Paneli (mDNS / SSDP & Açık Yerel Portlar)
    disc_snap = active_discovery.get_all_snapshot() if active_discovery else {}
    disc_table = Table(expand=True, box=None)
    disc_table.add_column("Cihaz IP", style="cyan", width=14)
    disc_table.add_column("mDNS / SSDP / Servisler", style="green", ratio=1)
    disc_table.add_column("Açık Yerel Portlar & Banner", style="yellow", ratio=1)

    if not disc_snap:
        disc_table.add_row("[dim]-[/dim]", "[dim]mDNS/SSDP keşfi bekleniyor...[/dim]", "[dim]-[/dim]")
    else:
        for ip, dinfo in disc_snap.items():
            svc_parts = []
            if dinfo["mdns_names"]:
                svc_parts.append(",".join(dinfo["mdns_names"][:2]) + ".local")
            if dinfo["services"]:
                svc_parts.append(", ".join(dinfo["services"][:3]))
            if dinfo["ssdp_server"]:
                svc_parts.append(f"SSDP:{dinfo['ssdp_server'][:22]}")
            svc_str = " | ".join(svc_parts) if svc_parts else "[dim]Yanıt yok[/dim]"

            if dinfo["ports"]:
                p_str = ", ".join(
                    f"{p}/{n}" + (f"({b[:14]})" if b else "")
                    for p, n, b in dinfo["ports"][:5]
                )
            else:
                p_str = "[dim]Açık port yok[/dim]"
            disc_table.add_row(ip, svc_str, p_str)

    layout["discovery"].update(Panel(disc_table, title="[bold cyan]🔎 AKTİF KEŞİF (mDNS / SSDP & PORTLAR)[/bold cyan]", border_style="cyan"))

    # Ziyaret edilen siteler (TLS SNI + QUIC + HTTP)
    if traffic_inspector:
        sites, sniffer_events, http_captures = traffic_inspector.get_snapshot(limit=6)
    else:
        sites, sniffer_events, http_captures = ([], [], [])

    site_table = Table(expand=True, box=None)
    site_table.add_column("Saat", style="dim", width=8)
    site_table.add_column("IP", style="cyan", width=13)
    site_table.add_column("Protokol", width=13)
    site_table.add_column("Site (SNI / Host)", style="bold white", ratio=2)
    site_table.add_column("Hits", justify="right", style="yellow", width=4)

    if not sites:
        site_table.add_row("-", "[dim]Trafik bekleniyor...[/dim]", "-", "-", "-")
    else:
        for s in sites:
            site_table.add_row(
                s["last_seen"],
                s["client_ip"],
                s["proto"],
                s["domain"],
                str(s["hits"]),
            )
    layout["sites"].update(Panel(site_table, title="[bold blue]🌐 SİTELER (TLS SNI / QUIC)[/bold blue]", border_style="blue"))

    # Açık HTTP GET/POST parametre & gövde tablosu
    http_table = Table(expand=True, box=None)
    http_table.add_column("Saat", style="dim", width=8)
    http_table.add_column("IP", style="cyan", width=13)
    http_table.add_column("Metot", style="bold yellow", width=5)
    http_table.add_column("URL", style="white", ratio=1)
    http_table.add_column("Gönderilen Veri / Gövde", style="bright_red", ratio=1)

    if not http_captures:
        http_table.add_row("-", "[dim]Henüz şifresiz HTTP isteği yok...[/dim]", "-", "-", "-")
    else:
        for h in http_captures:
            http_table.add_row(
                h["time"],
                h["client_ip"],
                h["method"],
                f"{h['host']}{h['target']}",
                h["body"],
            )
    layout["http_clear"].update(Panel(http_table, title="[bold yellow]🔓 ŞİFRESİZ HTTP (GET / POST)[/bold yellow]", border_style="yellow"))

    events = parse_logs()
    combined_events = (events + sniffer_events)[-4:]
    event_table = Table(expand=True, box=None)
    event_table.add_column("Saat", style="dim", width=8)
    event_table.add_column("Olay", width=18)
    event_table.add_column("Detay", style="white")

    if not combined_events:
        event_table.add_row(datetime.now().strftime("%H:%M:%S"), "[dim]BEKLENİYOR[/dim]", f"{ssid} bekleniyor...")
    else:
        for t, ev_type, det in combined_events:
            event_table.add_row(t, ev_type, det)

    layout["events"].update(Panel(event_table, title="[bold magenta]⚡ ETKİNLİK & DNS[/bold magenta]", border_style="magenta"))

    return layout

def main():
    if os.geteuid() != 0:
        console.print("[bold red]HATA: Bu program 'sudo' yetkisi ile çalıştırılmalıdır![/bold red]")
        sys.exit(1)

    ssid = sys.argv[1] if len(sys.argv) > 1 else "WiFi_Lab_AP"
    channel = sys.argv[2] if len(sys.argv) > 2 else "7"
    password = sys.argv[3] if len(sys.argv) > 3 else "laboratuvar123"

    console.print(f"[bold green]===  BAŞLATILIYOR ===[/bold green]")
    console.print(f"SSID: [bold]{ssid}[/bold] | Kanal: [bold]{channel}[/bold] | Şifre: [bold]{password}[/bold]")

    load_oui()
    setup_networking(ssid, channel, password)
    start_services()

    res = run_cmd("cat /sys/class/net/wlan0/address")
    bssid = res.stdout.strip().upper()

    console.print("[bold green]Tüm servisler hazır. Canlı arayüze geçiliyor...[/bold green]\n")
    time.sleep(1)

    with Live(build_layout(ssid, channel, password, bssid), refresh_per_second=2, screen=True) as live:
        while True:
            live.update(build_layout(ssid, channel, password, bssid))
            time.sleep(0.5)

if __name__ == "__main__":
    main()
