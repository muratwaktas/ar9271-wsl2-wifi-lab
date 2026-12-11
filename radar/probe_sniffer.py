#!/usr/bin/env python3
"""Lightweight 802.11 Probe Request sniffer with channel hopping (1, 6, 11)."""

import os
import sys
import threading
import time
from scapy.all import Dot11ProbeReq, RadioTap, sniff

IFACE = sys.argv[1] if len(sys.argv) >= 2 else "wlan0"
CHANNELS = [1, 6, 11]


def channel_hopper():
    while True:
        for ch in CHANNELS:
            os.system(f"iw dev {IFACE} set channel {ch} 2>/dev/null")
            time.sleep(0.5)


def main():
    print("=" * 72)
    print("[*] 802.11 Probe Request Sniffer")
    print(f"[*] Interface: {IFACE} (hopping channels 1, 6, 11)")
    print("[*] Listening for client probe requests... Press Ctrl+C to stop.")
    print("=" * 72)
    print(f"{'TYPE':<10} | {'CLIENT MAC':<18} | {'SIGNAL':<9} | {'REQUESTED SSID'}")
    print("-" * 72)

    threading.Thread(target=channel_hopper, daemon=True).start()
    seen = set()

    def packet_handler(pkt):
        if not pkt.haslayer(Dot11ProbeReq):
            return
        client_mac = pkt.addr2
        try:
            ssid = pkt.info.decode("utf-8", errors="ignore")
        except Exception:
            ssid = ""

        signal = "N/A"
        if pkt.haslayer(RadioTap):
            sig = getattr(pkt[RadioTap], "dBm_AntSignal", None)
            if sig is not None:
                signal = f"{sig} dBm"

        key = (client_mac, ssid)
        if key not in seen:
            seen.add(key)
            if ssid:
                print(f"{'DIRECTED':<10} | {client_mac:<18} | {signal:<9} | '{ssid}'")
            else:
                print(f"{'BROADCAST':<10} | {client_mac:<18} | {signal:<9} | (wildcard scan)")

    try:
        sniff(iface=IFACE, prn=packet_handler, store=0)
    except KeyboardInterrupt:
        print("\n[!] Sniffer stopped.")


if __name__ == "__main__":
    main()
