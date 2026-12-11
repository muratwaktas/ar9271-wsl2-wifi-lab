#!/usr/bin/env bash
# Stop Lab AP services and clean up NAT/firewall rules

echo "[*] Stopping Lab AP services..."
sudo pkill -9 -f wifi_lab_ap.py 2>/dev/null || true
sudo pkill -9 -f hostapd 2>/dev/null || true
sudo pkill -9 -f dnsmasq 2>/dev/null || true

UPLINK=$(ip route show default | awk '{print $5}' | head -n 1)
if [ -n "$UPLINK" ]; then
    sudo iptables -t nat -D POSTROUTING -o "$UPLINK" -j MASQUERADE 2>/dev/null || true
    sudo iptables -D FORWARD -i wlan0 -o "$UPLINK" -j ACCEPT 2>/dev/null || true
    sudo iptables -D FORWARD -i "$UPLINK" -o wlan0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    sudo iptables -D INPUT -i wlan0 -p udp --dport 67:68 --sport 67:68 -j ACCEPT 2>/dev/null || true
    sudo iptables -D INPUT -i wlan0 -p udp --dport 53 -j ACCEPT 2>/dev/null || true
    sudo iptables -D INPUT -i wlan0 -p udp --dport 5353 -j ACCEPT 2>/dev/null || true
    sudo iptables -D INPUT -i wlan0 -p udp --dport 1900 -j ACCEPT 2>/dev/null || true
fi

sudo ip link set wlan0 down 2>/dev/null || true
sudo ip addr flush dev wlan0 2>/dev/null || true
sudo ip link set wlan0 up 2>/dev/null || true

echo "[+] Services stopped and wlan0 reset."
