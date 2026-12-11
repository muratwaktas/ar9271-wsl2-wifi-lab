#!/usr/bin/env python3
import sys
import os
import time
import threading
from collections import defaultdict, deque
from scapy.all import sniff, Dot11, Dot11ProbeReq, Dot11Beacon, Dot11ProbeResp, Dot11AssoReq, Dot11ReassoReq, EAPOL, RadioTap, wrpcap
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.live import Live
from rich.text import Text

# ==========================================
# SETTINGS AND CONFIGURATION
# ==========================================
IFACE = "wlan0"
DEFAULT_CHANNELS = [1, 6, 11]
OUI_FILE = "/usr/share/ieee-data/oui.txt"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HANDSHAKE_DIR = os.path.join(BASE_DIR, "handshakes")
os.makedirs(HANDSHAKE_DIR, exist_ok=True)

if len(sys.argv) >= 2:
    IFACE = sys.argv[1]

TARGET_CHANNEL = None
if len(sys.argv) >= 3:
    try:
        TARGET_CHANNEL = int(sys.argv[2])
    except ValueError:
        TARGET_CHANNEL = None

sys.path.insert(0, os.path.abspath(os.path.join(BASE_DIR, "..", "lab_ap")))
from device_fingerprint import OuiDatabase, is_randomized_mac

# ==========================================
# LOAD IEEE OUI DATABASE (MA-L + MA-M + MA-S + IAB)
# ==========================================
_oui_engine = OuiDatabase()

def get_vendor(mac):
    if is_randomized_mac(mac):
        return "Randomized MAC"
    return _oui_engine.lookup(mac, allow_random=False) or "Unknown Vendor"

def is_random_mac(mac):
    return is_randomized_mac(mac)

def format_signal(dbm):
    if dbm is None:
        return "[dim]N/A[/dim]"
    if dbm >= -48:
        return f"[bold green]█████ {dbm:>3} dBm (Very Close)[/bold green]"
    elif dbm >= -62:
        return f"[cyan]████░ {dbm:>3} dBm (Same Room)[/cyan]"
    elif dbm >= -72:
        return f"[yellow]███░░ {dbm:>3} dBm (Next Room)[/yellow]"
    elif dbm >= -82:
        return f"[orange3]██░░░ {dbm:>3} dBm (Through Wall)[/orange3]"
    else:
        return f"[red]█░░░░ {dbm:>3} dBm (Very Far)[/red]"

def format_speed(bps):
    if bps >= 1024 * 1024:
        return f"[bold red]{bps / 1048576:6.2f} MB/s[/bold red]"
    elif bps >= 1024:
        return f"[bold yellow]{bps / 1024:6.1f} KB/s[/bold yellow]"
    else:
        return f"[dim]{bps:4.0f} B/s[/dim]"

# ==========================================
# DATA STORAGE AND LOCKS
# ==========================================
lock = threading.Lock()
current_channel = TARGET_CHANNEL if TARGET_CHANNEL else 1
running = True

# Traffic and Devices
traffic_history = defaultdict(lambda: deque(maxlen=200))
mac_total_bytes = defaultdict(int)
mac_packet_count = defaultdict(int)
total_packets_captured = 0
total_data_packets = 0
total_mgmt_packets = 0
total_ctrl_packets = 0

discovered_devices = {}
known_aps = {}        # bssid -> ssid
ap_beacons = {}       # bssid -> beacon packet
hidden_aps = set()    # set of bssids
revealed_ssids = {}   # bssid -> revealed_ssid

# Evil Twin Detection: ssid -> dict(bssid -> vendor)
ssid_to_bssids = defaultdict(dict)

# Handshake Storage: (bssid, client) -> list of packets
handshake_buffers = defaultdict(list)
captured_handshakes = set()

# Alert Queue (Recent alerts)
alerts_log = deque(maxlen=4)

# ==========================================
# CHANNEL HOPPER
# ==========================================
def channel_hopper():
    global current_channel
    if TARGET_CHANNEL is not None:
        os.system(f"iw dev {IFACE} set channel {TARGET_CHANNEL} 2>/dev/null")
        current_channel = TARGET_CHANNEL
        return

    while running:
        for ch in DEFAULT_CHANNELS:
            if not running:
                break
            current_channel = ch
            os.system(f"iw dev {IFACE} set channel {ch} 2>/dev/null")
            time.sleep(1.2)

# ==========================================
# PACKET CAPTURE AND ANALYSIS ENGINE
# ==========================================
def packet_handler(pkt):
    global total_packets_captured, total_data_packets, total_mgmt_packets, total_ctrl_packets

    if not pkt.haslayer(Dot11):
        return

    now = time.time()
    pkt_len = len(pkt)

    dbm = None
    if pkt.haslayer(RadioTap):
        try:
            dbm = pkt[RadioTap].dBm_AntSignal
        except:
            pass

    fc_type = pkt.type

    with lock:
        total_packets_captured += 1

        # ---------------------------------------------
        # 1. PASSIVE HANDSHAKE & PMKID HUNTER ENGINE
        # ---------------------------------------------
        if pkt.haslayer(EAPOL):
            bssid = pkt.addr3
            client_mac = pkt.addr2 if pkt.addr1 == bssid else pkt.addr1
            key = (bssid, client_mac)

            if key not in captured_handshakes and bssid and client_mac:
                handshake_buffers[key].append(pkt)

                # Save when 2 or more handshake packets are captured
                if len(handshake_buffers[key]) >= 2:
                    captured_handshakes.add(key)
                    clean_bssid = bssid.replace(":", "")
                    filename = f"{HANDSHAKE_DIR}/handshake_{clean_bssid}_{int(now)}.pcap"
                    
                    # Include Beacon frame if available (required by Aircrack/Hashcat for SSID detection)
                    save_packets = []
                    if bssid in ap_beacons:
                        save_packets.append(ap_beacons[bssid])
                    save_packets.extend(handshake_buffers[key])

                    try:
                        wrpcap(filename, save_packets)
                        ap_name = known_aps.get(bssid, revealed_ssids.get(bssid, "Unknown"))
                        alerts_log.appendleft(
                            f"[bold yellow]⚡ WPA HANDSHAKE CAPTURED![/bold yellow] "
                            f"Network: [bold white]'{ap_name}'[/bold white] ({bssid}) -> "
                            f"Client: {client_mac} [cyan]({os.path.basename(filename)})[/cyan]"
                        )
                    except Exception as e:
                        pass

        # ---------------------------------------------
        # 2. MANAGEMENT FRAMES (PROBE, BEACON, ASSOC)
        # ---------------------------------------------
        if fc_type == 0:
            total_mgmt_packets += 1

            # Beacon (AP Announcements)
            if pkt.haslayer(Dot11Beacon):
                bssid = pkt.addr3
                if bssid:
                    ap_beacons[bssid] = pkt
                    ap_name = ""
                    try:
                        raw_ssid = pkt.info
                        if len(raw_ssid) == 0 or raw_ssid == b"\x00" * len(raw_ssid):
                            hidden_aps.add(bssid)
                            ap_name = "[dim]<HIDDEN SSID>[/dim]"
                        else:
                            ap_name = raw_ssid.decode("utf-8", errors="ignore")
                    except:
                        pass

                    if ap_name and bssid not in known_aps:
                        known_aps[bssid] = ap_name

                        # EVIL TWIN / CLONE AP DETECTION
                        if ap_name and not ap_name.startswith("[dim]"):
                            vendor = get_vendor(bssid)
                            existing_bssids = ssid_to_bssids[ap_name]
                            if existing_bssids and bssid not in existing_bssids:
                                # Another MAC address appeared with the same SSID!
                                other_bssid, other_vendor = list(existing_bssids.items())[0]
                                alerts_log.appendleft(
                                    f"[bold red]🚨 EVIL TWIN / CLONE ALERT![/bold red] "
                                    f"'{ap_name}' is broadcasting from 2 different MACs! "
                                    f"({bssid} [{vendor}] vs {other_bssid} [{other_vendor}])"
                                )
                            ssid_to_bssids[ap_name][bssid] = vendor

            # Hidden SSID De-Cloaking (Association Request and Probe Response)
            if pkt.haslayer(Dot11AssoReq) or pkt.haslayer(Dot11ReassoReq) or pkt.haslayer(Dot11ProbeResp):
                bssid = pkt.addr1 if (pkt.haslayer(Dot11AssoReq) or pkt.haslayer(Dot11ReassoReq)) else pkt.addr3
                if bssid and (bssid in hidden_aps or bssid not in known_aps):
                    try:
                        revealed = pkt.info.decode("utf-8", errors="ignore")
                        if revealed and revealed != bssid and bssid not in revealed_ssids:
                            revealed_ssids[bssid] = revealed
                            known_aps[bssid] = f"[bold green]{revealed}[/bold green]"
                            alerts_log.appendleft(
                                f"[bold green]🔓 HIDDEN SSID REVEALED![/bold green] "
                                f"BSSID: {bssid} -> Real Name: [bold white]'{revealed}'[/bold white]"
                            )
                    except:
                        pass

            # Probe Request (Client device probes)
            if pkt.haslayer(Dot11ProbeReq):
                client_mac = pkt.addr2
                if client_mac and client_mac != "ff:ff:ff:ff:ff:ff":
                    ssid = ""
                    try:
                        ssid = pkt.info.decode("utf-8", errors="ignore")
                    except:
                        pass

                    if client_mac not in discovered_devices:
                        discovered_devices[client_mac] = {
                            "vendor": get_vendor(client_mac),
                            "is_random": is_random_mac(client_mac),
                            "signal": dbm,
                            "probes": set(),
                            "last_seen": now
                        }

                    dev = discovered_devices[client_mac]
                    dev["last_seen"] = now
                    if dbm is not None:
                        dev["signal"] = dbm
                    if ssid:
                        dev["probes"].add(ssid)

        # ---------------------------------------------
        # 3. CONTROL FRAMES (RTS, CTS, ACK)
        # ---------------------------------------------
        elif fc_type == 1:
            total_ctrl_packets += 1

        # ---------------------------------------------
        # 4. DATA TRAFFIC (WPA2 DATA)
        # ---------------------------------------------
        elif fc_type == 2:
            total_data_packets += 1
            src_mac = pkt.addr2
            dst_mac = pkt.addr1

            active_mac = src_mac if (src_mac and src_mac != "ff:ff:ff:ff:ff:ff") else dst_mac
            if active_mac and active_mac != "ff:ff:ff:ff:ff:ff":
                traffic_history[active_mac].append((now, pkt_len))
                mac_total_bytes[active_mac] += pkt_len
                mac_packet_count[active_mac] += 1

                if active_mac not in discovered_devices:
                    discovered_devices[active_mac] = {
                        "vendor": get_vendor(active_mac),
                        "is_random": is_random_mac(active_mac),
                        "signal": dbm,
                        "probes": set(),
                        "last_seen": now
                    }
                else:
                    discovered_devices[active_mac]["last_seen"] = now
                    if dbm is not None:
                        discovered_devices[active_mac]["signal"] = dbm

def sniffer_thread():
    sniff(iface=IFACE, prn=packet_handler, store=0)

# ==========================================
# LIVE DASHBOARD UI
# ==========================================
def generate_dashboard(start_time):
    now = time.time()
    uptime = int(now - start_time)
    mins, secs = divmod(uptime, 60)

    with lock:
        active_speeds = {}
        for mac, history in list(traffic_history.items()):
            recent_bytes = sum(b for t, b in history if now - t <= 2.0)
            bps = recent_bytes / 2.0
            if bps > 0 or mac_total_bytes[mac] > 0:
                active_speeds[mac] = bps

        sorted_traffic = sorted(active_speeds.items(), key=lambda x: x[1], reverse=True)[:5]
        sorted_devices = sorted(discovered_devices.items(), key=lambda x: x[1]["last_seen"], reverse=True)[:8]

        tot_pkt = total_packets_captured
        d_pkt = total_data_packets
        curr_ch = current_channel
        current_alerts = list(alerts_log)
        hs_count = len(captured_handshakes)
        hidden_count = len(revealed_ssids)

    # 1. ALERT PANEL
    alerts_text = ""
    if current_alerts:
        alerts_text = "\n".join(current_alerts)
    else:
        alerts_text = "[dim]⚡ Handshake Hunter Active  |  🔓 Hidden SSID Decloaker Ready  |  🚨 Evil Twin Defense Armed[/dim]"

    panel_alerts = Panel(
        alerts_text,
        title=f"[bold red]🔔 SECURITY & INTELLIGENCE RADAR[/bold red] [dim](Handshakes: {hs_count} | Revealed Hidden SSIDs: {hidden_count})[/dim]",
        border_style="red"
    )

    # 2. TABLE: RADAR 1 - DATA & TRAFFIC FLOW
    table_traffic = Table(expand=True, box=None, padding=(0, 1))
    table_traffic.add_column("DEVICE / MAC", style="bold white", width=20)
    table_traffic.add_column("VENDOR / TYPE", style="cyan", width=18)
    table_traffic.add_column("LIVE SPEED (Last 2s)", justify="right", width=16)
    table_traffic.add_column("TOTAL DATA", justify="right", width=13)
    table_traffic.add_column("TRAFFIC STATUS", width=25)

    if sorted_traffic:
        for mac, bps in sorted_traffic:
            vendor = get_vendor(mac)
            if mac in known_aps:
                vendor = f"[bold magenta]AP: {known_aps[mac][:10]}[/bold magenta]"

            tot_b = mac_total_bytes[mac]
            tot_str = f"{tot_b / 1048576:.1f} MB" if tot_b >= 1048576 else f"{tot_b / 1024:.0f} KB"

            if bps >= 200 * 1024:
                status = "[bold red]🔴 HIGH (Video/Download)[/bold red]"
            elif bps >= 20 * 1024:
                status = "[bold yellow]🟡 MEDIUM (Browsing/Audio)[/bold yellow]"
            elif bps > 0:
                status = "[green]🟢 LOW (Messaging)[/green]"
            else:
                status = "[dim]⚪ Idle (Connected)[/dim]"

            table_traffic.add_row(mac, vendor[:17], format_speed(bps), tot_str, status)
    else:
        table_traffic.add_row("[dim]Waiting for traffic...[/dim]", "-", "-", "-", "[dim]No data flow captured over the air yet[/dim]")

    panel_traffic = Panel(
        table_traffic,
        title=f"[bold green]📡 LIVE TRAFFIC & DATA ANALYSIS[/bold green] [dim]({d_pkt} Data Packets Analyzed)[/dim]",
        border_style="green"
    )

    # 3. TABLE: RADAR 2 - SMART DEVICE & PROBE DETECTOR
    table_dev = Table(expand=True, box=None, padding=(0, 1))
    table_dev.add_column("VENDOR (MANUFACTURER)", style="bold cyan", width=17)
    table_dev.add_column("MAC ADDRESS", style="white", width=18)
    table_dev.add_column("PRIVACY (U/L)", width=14)
    table_dev.add_column("SIGNAL / PROXIMITY", width=28)
    table_dev.add_column("PROBED NETWORKS (SSIDs)", style="italic green")

    if sorted_devices:
        for mac, info in sorted_devices:
            vendor = info["vendor"][:16]
            is_rand = "[yellow]Randomized (Temp)[/yellow]" if info["is_random"] else "[bold green]Real Hardware[/bold green]"
            sig = format_signal(info["signal"])
            probes = ", ".join(list(info["probes"])[:2])
            if not probes:
                probes = "[dim](Broadcast Probe)[/dim]"
            table_dev.add_row(vendor, mac, is_rand, sig, probes)
    else:
        table_dev.add_row("[dim]Scanning for devices...[/dim]", "-", "-", "-", "[dim]No probe requests captured yet[/dim]")

    panel_dev = Panel(
        table_dev,
        title=f"[bold cyan]🎯 DEVICE & PROBE DETECTOR[/bold cyan] [dim]({len(discovered_devices)} Devices Discovered)[/dim]",
        border_style="cyan"
    )

    # MAIN LAYOUT
    mode_text = f"Fixed Channel {TARGET_CHANNEL}" if TARGET_CHANNEL else "Channel Hopping (1, 6, 11)"
    header_text = Text.from_markup(
        f"[bold white]🛰️  WI-FI CYBER RADAR v2.0 (INTELLIGENCE & DEFENSE)[/bold white]  |  "
        f"[bold yellow]Interface:[/bold yellow] {IFACE}  |  "
        f"[bold green]Channel:[/bold green] CH {curr_ch} ({mode_text})  |  "
        f"[bold cyan]Total Packets:[/bold cyan] {tot_pkt:,}  |  "
        f"[bold magenta]Uptime:[/bold magenta] {mins:02d}:{secs:02d}  |  "
        f"[red]Exit: Ctrl + C[/red]"
    )

    layout = Layout()
    layout.split_column(
        Layout(Panel(header_text, style="on grey15", border_style="dim"), size=3),
        Layout(panel_alerts, size=6),
        Layout(panel_traffic, size=9),
        Layout(panel_dev)
    )

    return layout

# ==========================================
# MAIN ENTRYPOINT
# ==========================================
def main():
    global running
    print(f"[*] Interface: {IFACE}")
    print("[*] Starting Advanced Security & Intelligence Radar...")

    t_hop = threading.Thread(target=channel_hopper, daemon=True)
    t_hop.start()

    t_sniff = threading.Thread(target=sniffer_thread, daemon=True)
    t_sniff.start()

    start_time = time.time()
    console = Console()

    try:
        with Live(generate_dashboard(start_time), console=console, screen=True, refresh_per_second=2) as live:
            while running:
                live.update(generate_dashboard(start_time))
                time.sleep(0.5)
    except KeyboardInterrupt:
        running = False
        print("\n[!] Wi-Fi Cyber Radar stopped.")

if __name__ == "__main__":
    main()
