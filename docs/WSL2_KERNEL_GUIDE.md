# WSL2 Üzerinde Atheros AR9271 (`ath9k_htc`) Özel Çekirdek Rehberi

Standart Microsoft WSL2 çekirdeğinde `CONFIG_ATH9K_HTC` sürücüsü ve USB/IP kablosuz yığını kapalı gelir. Harici modül derlemeye çalışıldığında çekirdek yapısı uyuşmazlığı (`Exec format error`), modül çekirdeğe eklendiğinde ise WSL2'nin `initns` bağlama alanı izolasyonu nedeniyle firmware yükleme hatası (`Direct firmware load for ath9k_htc/htc_9271-1.4.0.fw failed with error -2`) alınır.

Bu rehber, her iki sorunu da kalıcı olarak çözen **gömülü firmware'li özel WSL2 çekirdeği** derleme adımlarını özetler.

---

## 1. Windows Tarafında `usbipd-win` Kurulumu

Yönetici PowerShell üzerinden:

```powershell
winget install --exact dorssel.usbipd-win
usbipd list
usbipd bind --busid <BUSID>
```

---

## 2. Gerekli Derleme Araçları ve Firmware (WSL2 Kali)

```bash
sudo apt update
sudo apt install -y build-essential flex bison libssl-dev libelf-dev bc dwarves pahole cpio firmware-atheros wireless-regdb
```

Firmware dosyalarını çekirdeğe gömmek için tek bir klasörde toplayın:

```bash
mkdir -p ~/firmware/ath9k_htc
cp /lib/firmware/ath9k_htc/htc_9271-1.4.0.fw ~/firmware/ath9k_htc/
cp /lib/firmware/ath9k_htc/htc_7010-1.4.0.fw ~/firmware/ath9k_htc/
cp /lib/firmware/regulatory.db /lib/firmware/regulatory.db.p7s ~/firmware/
```

---

## 3. WSL2 Çekirdek Kaynağını Yapılandırma ve Derleme

Microsoft'un `WSL2-Linux-Kernel` kaynağını indirip `Microsoft/config-wsl` dosyasını `.config` olarak kopyaladıktan sonra aşağıdaki seçenekleri etkinleştirin:

```ini
CONFIG_CFG80211=y
CONFIG_MAC80211=y
CONFIG_ATH_CARDS=y
CONFIG_ATH9K_HTC=y
CONFIG_USBIP_CORE=y
CONFIG_USBIP_VHCI_HCD=y
CONFIG_CRYPTO_CCM=m
CONFIG_CRYPTO_CMAC=m
CONFIG_CRYPTO_ARC4=m
CONFIG_EXTRA_FIRMWARE="ath9k_htc/htc_9271-1.4.0.fw ath9k_htc/htc_7010-1.4.0.fw regulatory.db regulatory.db.p7s"
CONFIG_EXTRA_FIRMWARE_DIR="/home/<kullanici>/firmware"
```

*(Not: `CONFIG_CRYPTO_CCM`, `CMAC` ve `ARC4` modülleri `hostapd` ile WPA2-CCMP AP çalıştırabilmek için gereklidir.)*

Ardından çekirdeği ve modülleri derleyin:

```bash
make -j$(nproc)
sudo make INSTALL_MOD_STRIP=1 modules_install
```

---

## 4. Çekirdeği Windows'a Tanıtma (`.wslconfig`)

Derlenen `arch/x86/boot/bzImage` dosyasını Windows kullanıcı dizininize kopyalayın (ör. `C:\Users\<Kullanici>\bzImage-custom-v2`) ve `C:\Users\<Kullanici>\.wslconfig` dosyasına ekleyin:

```ini
[wsl2]
kernel=C:\\Users\\<Kullanici>\\bzImage-custom-v2
```

PowerShell'de WSL2'yi yeniden başlatın ve kartı bağlayın:

```powershell
wsl --shutdown
usbipd attach --wsl kali-linux --busid <BUSID>
```

WSL2 içinde `lsusb`, `iw dev` ve `sudo aireplay-ng --test wlan0` komutlarıyla donanımın ve paket enjeksiyonunun çalıştığını doğrulayabilirsiniz.
