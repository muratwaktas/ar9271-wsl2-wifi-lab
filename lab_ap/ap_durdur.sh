#!/usr/bin/env bash
# Temizleme ve Kapatma
echo "[*] servisler durduruluyor..."
sudo pkill -9 -f wifi_lab_ap.py
sudo pkill -9 -f hostapd
sudo pkill -9 -f dnsmasq

# Default route ve iptables temizliği
UPLINK=$(ip route show default | awk '{print $5}' | head -n 1)
if [ -n "$UPLINK" ]; then
    sudo iptables -t nat -D POSTROUTING -o "$UPLINK" -j MASQUERADE 2>/dev/null
    sudo iptables -D FORWARD -i wlan0 -o "$UPLINK" -j ACCEPT 2>/dev/null
    sudo iptables -D FORWARD -i "$UPLINK" -o wlan0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
fi

sudo ip link set wlan0 down 2>/dev/null
sudo ip addr flush dev wlan0 2>/dev/null
sudo ip link set wlan0 up 2>/dev/null

echo "[✓] Tüm servisler kapatıldı ve wlan0 temizlendi."
