#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
802.11 Beacon & RSN / Vendor Specific IE (Tag 221) Inspector
- Decodes Beacon frames from a live interface (monitor mode) or a .pcap file.
- Analyzes RSN (Tag 48) security profiles (OPEN, WEP, WPA2, WPA3-SAE, PMF).
- Reads custom payloads and optional XOR-encrypted messages inside Tag 221 (Vendor Specific).
"""

import argparse
import os
import signal
import sys
import threading
import time
from collections import OrderedDict

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap, rdpcap, sniff

OUI_FILE = "/usr/share/ieee-data/oui.txt"
console = Console()
stop_event = threading.Event()


def load_oui_db():
    db = {}
    if not os.path.exists(OUI_FILE):
        return db
    try:
        with open(OUI_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "(hex)" in line:
                    parts = line.split("(hex)")
                    prefix = parts[0].strip().replace("-", ":").upper()
                    db[prefix] = parts[1].strip()
    except Exception:
        pass
    return db


def lookup_vendor(oui_db, mac):
    prefix = mac.upper()[:8]
    if prefix in oui_db:
        return oui_db[prefix][:18]
    try:
        first_byte = int(mac.split(":")[0], 16)
        if first_byte & 0x02:
            return "Local / Randomized"
    except Exception:
        pass
    return "Unknown"


def parse_rsn_ie(info_bytes):
    """Parse Tag 48 (RSN Information) data."""
    if len(info_bytes) < 2:
        return "WPA2?", "-"

    idx = 2  # version (2 bytes)
    if len(info_bytes) < idx + 4:
        return "RSN (Short)", "-"
    idx += 4  # group cipher (4 bytes)

    if len(info_bytes) < idx + 2:
        return "RSN", "-"
    pw_count = int.from_bytes(info_bytes[idx:idx + 2], "little")
    idx += 2 + (pw_count * 4)

    akms = []
    if len(info_bytes) >= idx + 2:
        akm_count = int.from_bytes(info_bytes[idx:idx + 2], "little")
        idx += 2
        for _ in range(akm_count):
            if len(info_bytes) < idx + 4:
                break
            akm_type = info_bytes[idx + 3]
            if akm_type == 1:
                akms.append("802.1X")
            elif akm_type == 2:
                akms.append("PSK")
            elif akm_type == 6:
                akms.append("PSK-SHA256")
            elif akm_type == 8:
                akms.append("SAE")
            else:
                akms.append(f"AKM-{akm_type}")
            idx += 4

    pmf_str = "None"
    if len(info_bytes) >= idx + 2:
        caps = int.from_bytes(info_bytes[idx:idx + 2], "little")
        mfpr = bool(caps & 0x0040)
        mfpc = bool(caps & 0x0080)
        if mfpr:
            pmf_str = "[bold green]Required[/bold green]"
        elif mfpc:
            pmf_str = "[cyan]Capable[/cyan]"

    if "SAE" in akms and "PSK" in akms:
        sec = "[bold magenta]WPA2/WPA3 Mixed[/bold magenta]"
    elif "SAE" in akms:
        sec = "[bold green]WPA3-SAE[/bold green]"
    elif akms:
        sec = f"[yellow]WPA2-{'/'.join(akms)}[/yellow]"
    else:
        sec = "[yellow]WPA2[/yellow]"

    return sec, pmf_str


def decode_vendor_payload(info_bytes, xor_key):
    """Decode the Tag 221 (Vendor Specific) OUI + Type + Payload field."""
    if len(info_bytes) < 3:
        return "-", ""
    oui = ":".join(f"{b:02X}" for b in info_bytes[:3])
    rest = info_bytes[3:]
    if not rest:
        return oui, "(empty)"

    vtype = rest[0]
    if vtype in (0x01, 0x02) and len(rest) > 1:
        payload = rest[1:]
        is_xor = (vtype == 0x02)
    else:
        payload = rest
        is_xor = bool(xor_key)

    if is_xor and xor_key:
        key_bytes = xor_key.encode("utf-8")
        decoded = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(payload))
        prefix = "[XOR✓] "
    elif is_xor and not xor_key:
        return oui, f"[XOR Encrypted - {len(payload)}B] {payload[:12].hex()}..."
    else:
        decoded = payload
        prefix = ""

    text = decoded.decode("utf-8", errors="replace")
    printable = "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)
    return oui, prefix + printable


def inspect_packet(pkt, state, oui_db, target_oui, xor_key):
    if not pkt.haslayer(Dot11Beacon):
        return

    dot11 = pkt[Dot11]
    bssid = (dot11.addr3 or dot11.addr2 or "00:00:00:00:00:00").upper()
    cap = pkt[Dot11Beacon].cap
    privacy = bool(int(cap) & 0x0010)

    rssi = "-"
    if pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], "dBm_AntSignal"):
        val = pkt[RadioTap].dBm_AntSignal
        if val is not None:
            rssi = f"{val} dBm"

    ssid = "<Hidden SSID>"
    channel = "-"
    rsn_sec = None
    pmf = "-"
    vendor_entries = []

    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        eid = elt.ID
        info = bytes(elt.info)
        if eid == 0:
            raw_ssid = info.decode("utf-8", errors="replace")
            ssid = raw_ssid if raw_ssid else "<Hidden SSID>"
        elif eid == 3 and len(info) >= 1:
            channel = str(info[0])
        elif eid == 48:
            rsn_sec, pmf = parse_rsn_ie(info)
        elif eid == 221:
            v_oui, v_msg = decode_vendor_payload(info, xor_key)
            if not target_oui or v_oui == target_oui:
                vendor_entries.append((v_oui, v_msg))
        elt = elt.payload.getlayer(Dot11Elt)

    if rsn_sec:
        sec_label = rsn_sec
    elif privacy:
        sec_label = "[red]WEP / Legacy[/red]"
    else:
        sec_label = "[dim white]OPEN[/dim white]"

    seq = (dot11.SC >> 4) if dot11.SC is not None else 0

    entry = state.get(bssid, {"count": 0})
    entry.update({
        "bssid": bssid,
        "vendor": lookup_vendor(oui_db, bssid),
        "ssid": ssid,
        "channel": channel,
        "rssi": rssi,
        "sec": sec_label,
        "pmf": pmf,
        "seq": seq,
        "tag221": vendor_entries,
        "count": entry["count"] + 1,
    })
    state[bssid] = entry


def build_table(state, source_label, filter_oui):
    table = Table(expand=True, title=f"[bold cyan]802.11 Beacon & Tag 221 Inspector ({source_label})[/bold cyan]")
    table.add_column("SSID", style="bold white", max_width=16)
    table.add_column("BSSID / Vendor", style="yellow", max_width=22)
    table.add_column("Ch", justify="center", width=3)
    table.add_column("Security & PMF", max_width=22)
    table.add_column("Tag 221 (Vendor Specific)", style="bright_green", ratio=2)

    rows = list(state.values())
    if filter_oui:
        rows = [r for r in rows if r["tag221"]]

    if not rows:
        table.add_row("[dim]Waiting for packets...[/dim]", "-", "-", "-", "-")
        return table

    for r in rows[-30:]:
        if r["tag221"]:
            v_str = "\n".join(f"[{oui}] {msg}" for oui, msg in r["tag221"])
        else:
            v_str = "[dim]-[/dim]"

        bssid_col = f"{r['bssid']}\n[dim white]{r['vendor'][:18]}[/dim white]"
        sec_col = r["sec"] if r["pmf"] == "-" else f"{r['sec']} [dim](PMF:{r['pmf']})[/dim]"
        table.add_row(
            r["ssid"][:16],
            bssid_col,
            r["channel"],
            sec_col,
            v_str,
        )

    return Panel(table, border_style="cyan", subtitle=f"Total APs: {len(state)} | Shown: {len(rows)}")


def main():
    parser = argparse.ArgumentParser(description="802.11 RSN & Vendor Tag 221 Beacon Inspector")
    parser.add_argument("iface", nargs="?", default="wlan0", help="Monitor mode interface (default: wlan0)")
    parser.add_argument("-r", "--pcap", help="Analyze a .pcap file instead of live capture")
    parser.add_argument("-o", "--oui", help="Filter only a specific Tag 221 OUI (e.g., AA:BB:CC)")
    parser.add_argument("-k", "--key", help="Key to decrypt Tag 221 XOR payload")
    args = parser.parse_args()

    target_oui = args.oui.upper().replace("-", ":") if args.oui else None
    oui_db = load_oui_db()
    state = OrderedDict()

    if args.pcap:
        if not os.path.exists(args.pcap):
            console.print(f"[bold red]ERROR: PCAP not found: {args.pcap}[/bold red]")
            sys.exit(1)
        pkts = rdpcap(args.pcap)
        for pkt in pkts:
            inspect_packet(pkt, state, oui_db, target_oui, args.key)
        console.print(build_table(state, f"PCAP: {args.pcap}", bool(target_oui)))
        return

    if os.geteuid() != 0:
        console.print("[bold red]ERROR: 'sudo' is required for live capture (or read a pcap with -r).[/bold red]")
        sys.exit(1)

    signal.signal(signal.SIGINT, lambda *_: stop_event.set())

    def sniffer_thread():
        sniff(
            iface=args.iface,
            prn=lambda p: inspect_packet(p, state, oui_db, target_oui, args.key),
            store=False,
            stop_filter=lambda _: stop_event.is_set(),
        )

    t = threading.Thread(target=sniffer_thread, daemon=True)
    t.start()

    with Live(build_table(state, f"Live: {args.iface}", bool(target_oui)), refresh_per_second=2, screen=True) as live:
        while not stop_event.is_set():
            live.update(build_table(state, f"Live: {args.iface}", bool(target_oui)))
            time.sleep(0.5)


if __name__ == "__main__":
    main()
