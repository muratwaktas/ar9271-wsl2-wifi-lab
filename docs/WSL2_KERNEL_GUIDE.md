# Custom WSL2 Kernel Guide for Atheros AR9271 (`ath9k_htc`)

The default Microsoft WSL2 kernel does not enable `CONFIG_ATH9K_HTC` or the wireless USB/IP stack. Building an out-of-tree module fails with `Exec format error` due to `struct module` layout mismatches, and even after compiling `ath9k_htc` into the kernel, WSL2's `initns` mount namespace isolation causes firmware loading from `/lib/firmware` to fail (`Direct firmware load for ath9k_htc/htc_9271-1.4.0.fw failed with error -2`).

Embedding the Atheros firmware directly into the custom kernel image (`CONFIG_EXTRA_FIRMWARE`) resolves both issues cleanly.

---

## 1. Install `usbipd-win` on Windows

In an Administrator PowerShell window:

```powershell
winget install --exact dorssel.usbipd-win
usbipd list
usbipd bind --busid <BUSID>
```

---

## 2. Install Build Dependencies & Stage Firmware (WSL2 Kali)

```bash
sudo apt update
sudo apt install -y build-essential flex bison libssl-dev libelf-dev bc dwarves pahole cpio firmware-atheros wireless-regdb
```

Stage the required firmware files in a local directory:

```bash
mkdir -p ~/firmware/ath9k_htc
cp /lib/firmware/ath9k_htc/htc_9271-1.4.0.fw ~/firmware/ath9k_htc/
cp /lib/firmware/ath9k_htc/htc_7010-1.4.0.fw ~/firmware/ath9k_htc/
cp /lib/firmware/regulatory.db /lib/firmware/regulatory.db.p7s ~/firmware/
```

---

## 3. Configure and Compile the WSL2 Kernel

Download the matching Microsoft `WSL2-Linux-Kernel` release, copy `Microsoft/config-wsl` to `.config`, and enable the following options:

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
CONFIG_EXTRA_FIRMWARE_DIR="/home/<user>/firmware"
```

*(Note: `CONFIG_CRYPTO_CCM`, `CMAC`, and `ARC4` are required by `hostapd` for WPA2-CCMP Access Point mode.)*

Compile the kernel and install modules:

```bash
make -j$(nproc)
sudo make INSTALL_MOD_STRIP=1 modules_install
```

---

## 4. Load the Custom Kernel via `.wslconfig`

Copy `arch/x86/boot/bzImage` to your Windows user profile (e.g. `C:\Users\<User>\bzImage-custom-v2`) and configure `C:\Users\<User>\.wslconfig`:

```ini
[wsl2]
kernel=C:\\Users\\<User>\\bzImage-custom-v2
```

Restart WSL2 and attach the adapter from PowerShell:

```powershell
wsl --shutdown
usbipd attach --wsl kali-linux --busid <BUSID>
```

Verify inside WSL2 using `lsusb`, `iw dev`, and `sudo aireplay-ng --test wlan0`.
