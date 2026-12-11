#!/usr/bin/env python3
import time
import threading
import os
import sys
from scapy.all import sniff, Dot11, Dot11ProbeReq, RadioTap

IFACE = "wlan0"
CHANNELS = [1, 6, 11]

# Arka planda kanallari gezen (channel hopper) thread
def channel_hopper():
    while True:
        for ch in CHANNELS:
            os.system(f"iw dev {IFACE} set channel {ch} 2>/dev/null")
            time.sleep(0.5)

print("=" * 70)
print(f"[*] CIHAZ VE FISILTI DEDEKTIFI (PROBE REQUEST SNIFFER)")
print(f"[*] Arayuz: {IFACE} (Kanal 1, 6 ve 11 otomatik taranıyor)")
print("[*] Telefonlarin ve bilgisayarlarin aradigi aglar havadan yakalaniyor...")
print("[*] Durdurmak icin: Ctrl + C")
print("=" * 70)
print(f"{'DURUM':<8} | {'CIHAZ MAC':<18} | {'SINYAL':<9} | {'ARANAN WI-FI AGI'}")
print("-" * 70)

# Channel hopper baslat
t = threading.Thread(target=channel_hopper, daemon=True)
t.start()

seen_requests = set()

def packet_handler(pkt):
    if pkt.haslayer(Dot11ProbeReq):
        client_mac = pkt.addr2
        
        try:
            ssid = pkt.info.decode("utf-8", errors="ignore")
        except:
            ssid = ""
            
        signal = "N/A"
        if pkt.haslayer(RadioTap):
            try:
                sig = pkt[RadioTap].dBm_AntSignal
                if sig is not None:
                    signal = f"{sig} dBm"
            except:
                pass
                
        key = (client_mac, ssid)
        if key not in seen_requests:
            seen_requests.add(key)
            if ssid:
                print(f"{'HEDEF':<8} | {client_mac:<18} | {signal:<9} | [★] '{ssid}'")
            else:
                print(f"{'GENEL':<8} | {client_mac:<18} | {signal:<9} | (Tum aglari ariyor)")

try:
    sniff(iface=IFACE, prn=packet_handler, store=0)
except KeyboardInterrupt:
    print("\n[!] Dinleme durduruldu.")
