#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-wlan0}"

if ! ip link show "$IFACE" >/dev/null 2>&1; then
    echo "[-] Error: interface '$IFACE' not found."
    echo "[!] Make sure the USB Wi-Fi adapter is attached to WSL2."
    echo "[*] Run in Windows PowerShell:"
    echo "    usbipd list"
    echo "    usbipd attach --wsl kali-linux --busid <BUSID>"
    exit 1
fi

sudo ip link set "$IFACE" down
sudo iw dev "$IFACE" set type monitor
sudo ip link set "$IFACE" up
echo "[+] $IFACE switched to monitor mode."
iw dev "$IFACE" info
