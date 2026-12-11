# AR9271 WSL2 Wi-Fi Lab

Wireless protocol analysis, 802.11 frame/IE crafting, and lab Access Point toolkit for Atheros AR9271 (`ath9k_htc`, e.g., Philips PTA-01 / Alpha WUS-N11) USB Wi-Fi adapters running on **Windows 11 + WSL2 (Kali Linux)**.

> **Legal & Ethical Notice:** This repository is strictly intended for educational research, protocol analysis, and authorized testing on your own devices and isolated lab networks. Do not use these tools against networks you do not own or have explicit permission to test.

---

## Components

| Module | Path | Description |
| :--- | :--- | :--- |
| **Lab AP & Live Dashboard** | `lab_ap/wifi_lab_ap.py` | 2.4 GHz Access Point (`hostapd` + `dnsmasq` + `iptables` NAT) with a real-time Rich TUI monitor. |
| **Passive Traffic Inspector** | `lab_ap/traffic_inspector.py` | `AF_PACKET` analyzer extracting TLS ClientHello SNI, ALPN, RFC 9001 QUIC v1 Initial SNI, DNS correlation, and cleartext HTTP GET/POST streams. |
| **Device Fingerprinting Engine** | `lab_ap/device_fingerprint.py` | 3-tier IEEE OUI lookup (MA-L 24-bit, MA-M 28-bit, MA-S/IAB 36-bit), randomized MAC (U/L bit) guard, DHCP hostname/Option-60, and HTTP `User-Agent` correlation. |
| **Active Local Discovery** | `lab_ap/active_discovery.py` | Asynchronous mDNS/Bonjour, SSDP/UPnP XML, common local port/banner checks, and ICMP Ping (RTT) scoped to connected AP clients (`192.168.50.0/24`). |
| **802.11 Beacon & IE Crafter** | `beacon/super_beacon.c` | Raw-socket (`AF_PACKET`) C generator supporting `OPEN`, `WEP`, `WPA2-PSK`, `WPA3-SAE`, `Mixed` RSN IEs, custom Vendor Specific Tag 221 (`0xDD`) + XOR payload, dynamic sequence/TSF counters, and offline `.pcap` export. |
| **Beacon & Tag 221 Inspector** | `beacon/beacon_inspector.py` | Live monitor-mode or offline `.pcap` analyzer decoding RSN security profiles, PMF (802.11w) flags, and Tag 221 payloads. |
| **Wireless Radar (WIDS)** | `radar/wifi_cyber_radar.py` | 3-panel live traffic rate, probe request, and anomaly/handshake monitor. |
| **Probe Request Sniffer** | `radar/probe_sniffer.py` | Lightweight Scapy probe request sniffer hopping channels 1, 6, and 11. |

---

## Requirements

### Hardware & WSL2
* USB Wi-Fi adapter based on the Atheros AR9271 chipset (`ath9k_htc`)
* `usbipd-win` on Windows and a custom WSL2 kernel built with `CONFIG_ATH9K_HTC` and embedded firmware (see [docs/WSL2_KERNEL_GUIDE.md](docs/WSL2_KERNEL_GUIDE.md))

### Kali / Debian Packages
```bash
sudo apt update
sudo apt install -y build-essential iw hostapd dnsmasq ieee-data tshark usbutils python3-pip
pip3 install -r requirements.txt
```

---

## Build

```bash
git clone https://github.com/muratwaktas/ar9271-wsl2-wifi-lab.git
cd ar9271-wsl2-wifi-lab
make
```

`make` compiles `beacon/super_beacon.c` with `-O2 -Wall -Wextra -Werror` into `beacon/super_beacon`.

---

## Usage

### 1. Attach the USB Adapter to WSL2 (Administrator PowerShell)
```powershell
usbipd list
usbipd attach --wsl kali-linux --busid <BUSID>
```

### 2. Lab Access Point & Live Traffic Dashboard
```bash
./scripts/start_lab_ap.sh [SSID] [Channel] [Passphrase]
# Example:
./scripts/start_lab_ap.sh WiFi_Lab_AP 7 labpassword123
```
Generated runtime configs and logs are stored in `lab_ap/runtime/`. Press `Ctrl + C` to exit cleanly (or run `./lab_ap/stop_ap.sh` for manual cleanup).

### 3. 802.11 Beacon & Vendor Tag 221 Lab
```bash
# Put interface in monitor mode
./scripts/enable_monitor.sh wlan0

# Broadcast WPA3 beacons with XOR-masked Vendor Tag 221 payload
sudo ./beacon/super_beacon -i wlan0 -c 10 -p LabNet -n 11 -r 50 -s wpa3 -v "LabTest2026" -o AA:BB:CC -k mykey

# Offline .pcap generation and inspection (no adapter required)
./beacon/super_beacon -c 3 -p TestNet -s mixed -v "Sample Payload" -k mykey -w /tmp/test.pcap
python3 ./beacon/beacon_inspector.py -r /tmp/test.pcap -k mykey
```

### 4. Wireless Radar & Probe Sniffer
```bash
sudo python3 ./radar/wifi_cyber_radar.py wlan0 11
sudo python3 ./radar/probe_sniffer.py wlan0
```

---

## Known Limitations
* **2.4 GHz Only:** The Atheros AR9271 hardware supports 802.11b/g/n (2.4 GHz, 1T1R) only and does not support 5 GHz bands.
* **WSL2 USB/IP Throughput:** Packet injection is stable around `50–150 pps`; unrestricted rates or rapid channel hopping can saturate the `usbipd` TCP tunnel and cause `urb->status -104` resets.
* **HTTPS Privacy:** `traffic_inspector.py` operates passively without breaking TLS encryption; for HTTPS/QUIC traffic it reads handshake metadata only (SNI, TLS/QUIC version, ALPN).

## Contributors

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/muratwaktas">
        <img src="https://github.com/muratwaktas.png?size=80" width="80" alt="muratwaktas"/><br />
        <sub><b>muratwaktas</b></sub>
      </a>
    </td>
  </tr>
</table>

## License
Released under the [MIT License](LICENSE).
