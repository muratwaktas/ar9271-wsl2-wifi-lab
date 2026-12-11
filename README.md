# AR9271 WSL2 Wi-Fi Lab

Atheros AR9271 (`ath9k_htc`, örn. Philips PTA-01 / Alpha WUS-N11) USB Wi-Fi adaptörünü **Windows 11 + WSL2 (Kali Linux)** üzerinde çalıştırmak için geliştirilmiş kablosuz protokol analizi, 802.11 çerçeve üretimi ve laboratuvar Erişim Noktası (AP) araç seti.

> **Yasal ve Etik Uyarı:** Bu depo yalnızca kendi cihazlarınız ve yetkili laboratuvar ortamlarınızda eğitim, ağ protokolü analizi ve savunma araştırmaları için hazırlanmıştır. İzinsiz ağlara müdahale etmek amacıyla kullanılamaz.

---

## Bileşenler

| Modül | Konum | Açıklama |
| :--- | :--- | :--- |
| **Laboratuvar AP & Trafik İzleyici** | `lab_ap/wifi_lab_ap.py` | `hostapd` + `dnsmasq` + `iptables` NAT ile tam çalışan 2.4 GHz AP ve canlı Rich TUI kontrol paneli. |
| **Pasif Trafik Analizörü** | `lab_ap/traffic_inspector.py` | `AF_PACKET` üzerinden TLS ClientHello SNI, ALPN, RFC 9001 QUIC v1 Initial SNI, DNS korelasyonu ve şifresiz HTTP GET/POST akışı analizi. |
| **Cihaz Parmak İzi Motoru** | `lab_ap/device_fingerprint.py` | 3 katmanlı IEEE OUI (MA-L 24-bit, MA-M 28-bit, MA-S/IAB 36-bit), Rastgele MAC (U/L biti) koruması, DHCP Hostname/Option-60 ve HTTP `User-Agent` eşleştirme. |
| **Aktif Yerel Ağ Keşfi** | `lab_ap/active_discovery.py` | Bağlı AP istemcileri (`192.168.50.0/24`) için mDNS/Bonjour, SSDP/UPnP XML, 25 yaygın yerel port/banner ve ICMP Ping (RTT) kontrolü. |
| **802.11 Beacon & IE Üreticisi** | `beacon/super_beacon.c` | Raw socket (`AF_PACKET`) tabanlı C aracı: `OPEN`, `WEP`, `WPA2-PSK`, `WPA3-SAE`, `Mixed` RSN IE, özel Tag 221 (`0xDD`) + XOR veri gömme, dinamik Sequence/TSF ve `.pcap` çıktısı. |
| **Beacon & Tag 221 Çözücüsü** | `beacon/beacon_inspector.py` | Canlı arayüzden veya `.pcap` dosyasından RSN güvenlik profilini, PMF (802.11w) durumunu ve Tag 221 verisini çözen analizör. |
| **Kablosuz Radar (WIDS)** | `radar/wifi_cyber_radar.py` | 3 panelli canlı trafik hızı, Probe Request ve anomali/handshake takip paneli. |

---

## Gereksinimler

### Donanım & WSL2
* Atheros AR9271 yongalı USB Wi-Fi adaptörü (`ath9k_htc`)
* Windows tarafında `usbipd-win` ve WSL2 için `CONFIG_ATH9K_HTC` + gömülü firmware ile derlenmiş özel çekirdek (adım adım rehber: [docs/WSL2_KERNEL_GUIDE.md](docs/WSL2_KERNEL_GUIDE.md))

### Kali / Debian Paketleri
```bash
sudo apt update
sudo apt install -y build-essential iw hostapd dnsmasq ieee-data tshark usbutils python3-pip
pip3 install -r requirements.txt
```

---

## Kurulum ve Derleme

```bash
git clone https://github.com/muratwaktas/ar9271-wsl2-wifi-lab.git
cd ar9271-wsl2-wifi-lab
make
```

`make` komutu `beacon/super_beacon.c` dosyasını `-O2 -Wall -Wextra -Werror` bayraklarıyla `beacon/super_beacon` olarak derler.

---

## Kullanım

### 1. USB Adaptörü WSL2'ye Bağlama (Windows PowerShell - Yönetici)
```powershell
usbipd list
usbipd attach --wsl kali-linux --busid <BUSID>
```

### 2. Laboratuvar Erişim Noktası (AP) ve Canlı İzleme
```bash
./scripts/lab_ap_baslat.sh [SSID] [Kanal] [Şifre]
# Örnek:
./scripts/lab_ap_baslat.sh WiFi_Lab_AP 7 laboratuvar123
```
Çalışma sırasında oluşan geçici yapılandırma ve loglar `lab_ap/runtime/` altına yazılır. Çıkmak için `Ctrl + C` (veya acil temizlik için `./lab_ap/ap_durdur.sh`) kullanılır.

### 3. 802.11 Beacon & Tag 221 Testleri
```bash
# Arayüzü monitor moda al
./scripts/monitor_yap.sh wlan0

# WPA3 + Tag 221 (XOR maskeli) canlı yayın
sudo ./beacon/super_beacon -i wlan0 -c 10 -p LabNet -n 11 -r 50 -s wpa3 -v "LabTest2026" -o AA:BB:CC -k anahtar

# Çevrimdışı .pcap üretme ve doğrulama (adaptör gerekmez)
./beacon/super_beacon -c 3 -p TestAg -s mixed -v "Test Verisi" -k anahtar -w /tmp/test.pcap
python3 ./beacon/beacon_inspector.py -r /tmp/test.pcap -k anahtar
```

### 4. Kablosuz Radar
```bash
sudo python3 ./radar/wifi_cyber_radar.py wlan0 11
```

---

## Bilinen Sınırlar
* **2.4 GHz Donanım Sınırı:** Atheros AR9271 yalnızca 802.11b/g/n (2.4 GHz, 1T1R) destekler; 5 GHz ağları görmez.
* **WSL2 USB/IP Tüneli:** Paket enjeksiyonunda `50–150 pkt/sn` aralığı kararlıdır; çok yüksek hızlar veya milisaniyelik kanal atlamaları `usbipd` TCP tünelinde `urb->status -104` kopmasına yol açabilir.
* **HTTPS Gizliliği:** `traffic_inspector.py` pasif çalışır; HTTPS trafiğinde şifreyi kırmaz, yalnızca açık el sıkışma üst verilerini (SNI, TLS/QUIC sürümü, ALPN) okur.

## Lisans
Bu proje [MIT Lisansı](LICENSE) ile lisanslanmıştır.
