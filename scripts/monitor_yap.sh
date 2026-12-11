#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-wlan0}"

if ! ip link show "$IFACE" >/dev/null 2>&1; then
    echo "[-] HATA: '$IFACE' arayuzu bulunamadi!"
    echo "[!] USB Wi-Fi adaptoru WSL2'ye baglanmamis olabilir."
    echo "[*] Windows PowerShell'de kontrol edin:"
    echo "    usbipd list"
    echo "    usbipd attach --wsl kali-linux --busid <BUSID>"
    exit 1
fi

sudo ip link set "$IFACE" down
sudo iw dev "$IFACE" set type monitor
sudo ip link set "$IFACE" up
echo "[+] $IFACE monitor moda alindi."
iw dev "$IFACE" info
