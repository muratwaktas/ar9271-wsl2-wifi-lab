#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_BEACONS 500
#define MAX_PKT_LEN 512
#define MAX_SSID_LEN 32
#define MAX_VENDOR_PAYLOAD 251
#define DEFAULT_COUNT 20
#define DEFAULT_CHANNEL 11
#define DEFAULT_PPS 50

#define RADIOTAP_LEN 8
#define SEQ_CTRL_OFFSET (RADIOTAP_LEN + 22)
#define TSF_OFFSET (RADIOTAP_LEN + 24)

typedef enum {
    SEC_OPEN = 0,
    SEC_WEP,
    SEC_WPA2,
    SEC_WPA3,
    SEC_MIXED
} sec_mode_t;

typedef enum {
    BSSID_LOCAL = 0,
    BSSID_VENDORS
} bssid_mode_t;

typedef struct {
    const char *iface;
    int count;
    const char *prefix;
    const char *ssid_file;
    int channel;
    int target_pps;
    sec_mode_t sec_mode;
    bssid_mode_t bssid_mode;
    const char *vendor_msg;
    unsigned char vendor_oui[3];
    const char *xor_key;
    const char *pcap_path;
    int pcap_limit;
    int dynamic_headers;
} config_t;

static volatile int keep_running = 1;

static void int_handler(int dummy) {
    (void)dummy;
    keep_running = 0;
}

static const unsigned char REAL_OUIS[][3] = {
    {0xFC, 0xEC, 0xDA}, // Ubiquiti Networks
    {0x50, 0xC7, 0xBF}, // TP-Link
    {0x04, 0xD4, 0xC4}, // ASUSTek
    {0x00, 0x1A, 0x2B}, // Ayecom / Cisco-style
    {0x24, 0x0A, 0xC4}, // Espressif
    {0x3C, 0x22, 0xFB}, // Apple
    {0xB8, 0x27, 0xEB}, // Raspberry Pi
    {0x74, 0x4D, 0x28}  // MikroTik (Routerboard)
};
#define NUM_REAL_OUIS (sizeof(REAL_OUIS) / sizeof(REAL_OUIS[0]))

static uint64_t get_tsf_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

static const char *sec_mode_name(sec_mode_t m) {
    switch (m) {
        case SEC_OPEN:  return "OPEN (Sifresiz)";
        case SEC_WEP:   return "WEP (Legacy Privacy)";
        case SEC_WPA2:  return "WPA2-PSK (AES-CCMP)";
        case SEC_WPA3:  return "WPA3-SAE (PMF Zorunlu)";
        case SEC_MIXED: return "WPA2/WPA3 Transition";
        default:        return "Bilinmeyen";
    }
}

static int parse_sec_mode(const char *s, sec_mode_t *out) {
    if (strcasecmp(s, "open") == 0)       { *out = SEC_OPEN;  return 0; }
    if (strcasecmp(s, "wep") == 0)        { *out = SEC_WEP;   return 0; }
    if (strcasecmp(s, "wpa2") == 0)       { *out = SEC_WPA2;  return 0; }
    if (strcasecmp(s, "wpa3") == 0)       { *out = SEC_WPA3;  return 0; }
    if (strcasecmp(s, "mixed") == 0)      { *out = SEC_MIXED; return 0; }
    return -1;
}

static int parse_oui(const char *s, unsigned char out[3]) {
    unsigned int b0, b1, b2;
    if (sscanf(s, "%2x:%2x:%2x", &b0, &b1, &b2) == 3 ||
        sscanf(s, "%2x-%2x-%2x", &b0, &b1, &b2) == 3) {
        out[0] = (unsigned char)b0;
        out[1] = (unsigned char)b1;
        out[2] = (unsigned char)b2;
        return 0;
    }
    return -1;
}

static int append_rsn_ie(unsigned char *buf, int offset, sec_mode_t mode) {
    if (mode != SEC_WPA2 && mode != SEC_WPA3 && mode != SEC_MIXED) {
        return offset;
    }

    // Tag 48 (RSN Information)
    buf[offset++] = 0x30;
    int len_pos = offset++;

    // RSN Version = 1 (little endian)
    buf[offset++] = 0x01;
    buf[offset++] = 0x00;

    // Group Cipher Suite: 00-0F-AC:4 (AES-CCMP)
    buf[offset++] = 0x00; buf[offset++] = 0x0F; buf[offset++] = 0xAC; buf[offset++] = 0x04;

    // Pairwise Cipher Suite Count = 1
    buf[offset++] = 0x01; buf[offset++] = 0x00;
    // Pairwise Cipher Suite: 00-0F-AC:4 (AES-CCMP)
    buf[offset++] = 0x00; buf[offset++] = 0x0F; buf[offset++] = 0xAC; buf[offset++] = 0x04;

    if (mode == SEC_MIXED) {
        // AKM Count = 2 (PSK + SAE)
        buf[offset++] = 0x02; buf[offset++] = 0x00;
        buf[offset++] = 0x00; buf[offset++] = 0x0F; buf[offset++] = 0xAC; buf[offset++] = 0x02; // PSK
        buf[offset++] = 0x00; buf[offset++] = 0x0F; buf[offset++] = 0xAC; buf[offset++] = 0x08; // SAE
        // RSN Capabilities: MFPC=1 (0x0080) + PTKSA 16 replay counters (0x000C) = 0x008C
        buf[offset++] = 0x8C; buf[offset++] = 0x00;
    } else if (mode == SEC_WPA3) {
        // AKM Count = 1 (SAE)
        buf[offset++] = 0x01; buf[offset++] = 0x00;
        buf[offset++] = 0x00; buf[offset++] = 0x0F; buf[offset++] = 0xAC; buf[offset++] = 0x08; // SAE
        // RSN Capabilities: MFPC=1 (0x0080) + MFPR=1 (0x0040) + PTKSA (0x000C) = 0x00CC
        buf[offset++] = 0xCC; buf[offset++] = 0x00;
    } else {
        // WPA2-PSK: AKM Count = 1 (PSK)
        buf[offset++] = 0x01; buf[offset++] = 0x00;
        buf[offset++] = 0x00; buf[offset++] = 0x0F; buf[offset++] = 0xAC; buf[offset++] = 0x02; // PSK
        // RSN Capabilities: PTKSA 16 replay counters (0x000C)
        buf[offset++] = 0x0C; buf[offset++] = 0x00;
    }

    buf[len_pos] = (unsigned char)(offset - len_pos - 1);
    return offset;
}

static int append_vendor_ie(unsigned char *buf, int offset, const config_t *cfg) {
    if (!cfg->vendor_msg || cfg->vendor_msg[0] == '\0') {
        return offset;
    }

    size_t msg_len = strlen(cfg->vendor_msg);
    if (msg_len > MAX_VENDOR_PAYLOAD) {
        msg_len = MAX_VENDOR_PAYLOAD;
    }
    if (offset + 6 + (int)msg_len >= MAX_PKT_LEN) {
        return offset;
    }

    size_t key_len = (cfg->xor_key && cfg->xor_key[0] != '\0') ? strlen(cfg->xor_key) : 0;

    // Tag 221 (0xDD): Vendor Specific IE
    // Format: [0xDD] [Len = 4 + msg_len] [OUI 3B] [Type 1B: 0x01=Plain, 0x02=XOR] [Data...]
    buf[offset++] = 0xDD;
    buf[offset++] = (unsigned char)(4 + msg_len);
    buf[offset++] = cfg->vendor_oui[0];
    buf[offset++] = cfg->vendor_oui[1];
    buf[offset++] = cfg->vendor_oui[2];
    buf[offset++] = (key_len > 0) ? 0x02 : 0x01;

    for (size_t i = 0; i < msg_len; i++) {
        unsigned char b = (unsigned char)cfg->vendor_msg[i];
        if (key_len > 0) {
            b ^= (unsigned char)cfg->xor_key[i % key_len];
        }
        buf[offset++] = b;
    }

    return offset;
}

static int build_beacon(unsigned char *buf, const char *ssid, const unsigned char bssid[6], const config_t *cfg) {
    int offset = 0;

    // 1. Radiotap Header (8 bytes)
    static const unsigned char rtap[RADIOTAP_LEN] = {0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00};
    memcpy(&buf[offset], rtap, RADIOTAP_LEN);
    offset += RADIOTAP_LEN;

    // 2. 802.11 MAC Header (24 bytes)
    buf[offset++] = 0x80; // Type: Management (0), Subtype: Beacon (8)
    buf[offset++] = 0x00; // Flags
    buf[offset++] = 0x00; // Duration
    buf[offset++] = 0x00;

    memset(&buf[offset], 0xFF, 6); // DA: Broadcast
    offset += 6;
    memcpy(&buf[offset], bssid, 6); // SA
    offset += 6;
    memcpy(&buf[offset], bssid, 6); // BSSID
    offset += 6;

    // Sequence Control (updated dynamically before send)
    buf[offset++] = 0x00;
    buf[offset++] = 0x00;

    // 3. Fixed Parameters (12 bytes)
    memset(&buf[offset], 0x00, 8); // TSF Timestamp
    offset += 8;

    buf[offset++] = 0x64; // Beacon Interval = 100 TU (102.4 ms)
    buf[offset++] = 0x00;

    // Capability Info: ESS (0x0001) | Short Preamble (0x0020) | Short Slot (0x0400) = 0x0421
    // Privacy bit (0x0010) eklenir eger sifreliyse
    uint16_t cap = 0x0421;
    if (cfg->sec_mode != SEC_OPEN) {
        cap |= 0x0010;
    }
    buf[offset++] = (unsigned char)(cap & 0xFF);
    buf[offset++] = (unsigned char)((cap >> 8) & 0xFF);

    // 4. Tagged Parameters (Information Elements - Ascending Order)
    // Tag 0: SSID
    size_t ssid_len = strlen(ssid);
    if (ssid_len > MAX_SSID_LEN) ssid_len = MAX_SSID_LEN;
    buf[offset++] = 0x00;
    buf[offset++] = (unsigned char)ssid_len;
    memcpy(&buf[offset], ssid, ssid_len);
    offset += (int)ssid_len;

    // Tag 1: Supported Rates (1, 2, 5.5, 11 basic; 6, 9, 12, 18)
    static const unsigned char rates[] = {0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24};
    memcpy(&buf[offset], rates, sizeof(rates));
    offset += (int)sizeof(rates);

    // Tag 3: DS Parameter Set (Channel)
    buf[offset++] = 0x03;
    buf[offset++] = 0x01;
    buf[offset++] = (unsigned char)cfg->channel;

    // Tag 5: TIM (Traffic Indication Map)
    static const unsigned char tim[] = {0x05, 0x04, 0x00, 0x01, 0x00, 0x00};
    memcpy(&buf[offset], tim, sizeof(tim));
    offset += (int)sizeof(tim);

    // Tag 42 (0x2A): ERP Information (802.11g)
    static const unsigned char erp[] = {0x2A, 0x01, 0x04};
    memcpy(&buf[offset], erp, sizeof(erp));
    offset += (int)sizeof(erp);

    // Tag 48 (0x30): RSN Information (WPA2 / WPA3 / Mixed)
    offset = append_rsn_ie(buf, offset, cfg->sec_mode);

    // Tag 50 (0x32): Extended Supported Rates (24, 36, 48, 54 Mbps)
    static const unsigned char ext_rates[] = {0x32, 0x04, 0x30, 0x48, 0x60, 0x6C};
    memcpy(&buf[offset], ext_rates, sizeof(ext_rates));
    offset += (int)sizeof(ext_rates);

    // Tag 221 (0xDD): Custom Vendor Specific IE (Steganografi / Ozel Veri)
    offset = append_vendor_ie(buf, offset, cfg);

    return offset;
}

static void update_dynamic_fields(unsigned char *pkt, uint16_t seq_num) {
    uint16_t seq_ctrl = (uint16_t)((seq_num & 0x0FFF) << 4);
    pkt[SEQ_CTRL_OFFSET]     = (unsigned char)(seq_ctrl & 0xFF);
    pkt[SEQ_CTRL_OFFSET + 1] = (unsigned char)((seq_ctrl >> 8) & 0xFF);

    uint64_t tsf = get_tsf_us();
    for (int b = 0; b < 8; b++) {
        pkt[TSF_OFFSET + b] = (unsigned char)((tsf >> (b * 8)) & 0xFF);
    }
}

static int load_ssids_from_file(const char *path, char ssids[MAX_BEACONS][MAX_SSID_LEN + 1], int max_count) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror("[-] SSID dosyasi acilamadi");
        return -1;
    }

    char line[256];
    int loaded = 0;
    while (loaded < max_count && fgets(line, sizeof(line), fp)) {
        size_t len = strcspn(line, "\r\n");
        line[len] = '\0';
        if (len == 0) continue;
        if (len > MAX_SSID_LEN) len = MAX_SSID_LEN;
        memcpy(ssids[loaded], line, len);
        ssids[loaded][len] = '\0';
        loaded++;
    }
    fclose(fp);
    return loaded;
}

static void assign_bssid(unsigned char bssid[6], int idx, bssid_mode_t mode) {
    if (mode == BSSID_VENDORS) {
        const unsigned char *oui = REAL_OUIS[idx % NUM_REAL_OUIS];
        bssid[0] = oui[0];
        bssid[1] = oui[1];
        bssid[2] = oui[2];
    } else {
        // Locally administered unicast MAC: bit 1 = 1, bit 0 = 0 (0x02)
        bssid[0] = 0x02;
        bssid[1] = 0xAA;
        bssid[2] = 0xBB;
    }
    bssid[3] = (unsigned char)((idx >> 16) & 0xFF);
    bssid[4] = (unsigned char)(((idx >> 8) & 0xFF) ^ 0x5A);
    bssid[5] = (unsigned char)((idx & 0xFF) + 1);
}

static FILE *open_pcap(const char *path) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        perror("[-] PCAP dosyasi olusturulamadi");
        return NULL;
    }
    // Standard Libpcap Global Header (24 bytes), LinkType = 127 (IEEE 802.11 Radiotap)
    struct __attribute__((packed)) {
        uint32_t magic_number;
        uint16_t version_major;
        uint16_t version_minor;
        int32_t  thiszone;
        uint32_t sigfigs;
        uint32_t snaplen;
        uint32_t network;
    } ghdr = {0xA1B2C3D4, 2, 4, 0, 0, 65535, 127};

    fwrite(&ghdr, sizeof(ghdr), 1, fp);
    return fp;
}

static void write_pcap_pkt(FILE *fp, const unsigned char *pkt, int len) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct __attribute__((packed)) {
        uint32_t ts_sec;
        uint32_t ts_usec;
        uint32_t incl_len;
        uint32_t orig_len;
    } phdr = {(uint32_t)tv.tv_sec, (uint32_t)tv.tv_usec, (uint32_t)len, (uint32_t)len};

    fwrite(&phdr, sizeof(phdr), 1, fp);
    fwrite(pkt, (size_t)len, 1, fp);
}

static void print_usage(const char *prog) {
    printf("Kullanim:\n");
    printf("  1) Gelismis Mod (Bayraklarla):\n");
    printf("     sudo %s [secenekler]\n\n", prog);
    printf("  Secenekler:\n");
    printf("    -i, --interface <iface>   Kablosuz arayuz (varsayilan: wlan0)\n");
    printf("    -c, --count <adet>        Ag sayisi 1..500 (varsayilan: 20)\n");
    printf("    -p, --prefix <on_ek>      SSID isim oneki (varsayilan: LabNet)\n");
    printf("    -f, --file <dosya.txt>    SSID isimlerini dosyadan oku (satir satir)\n");
    printf("    -n, --channel <1..14>     Wi-Fi kanali (varsayilan: 11)\n");
    printf("    -r, --rate <pps>          Saniyedeki paket hizi (varsayilan: 50)\n");
    printf("    -s, --security <mod>      open | wep | wpa2 | wpa3 | mixed (varsayilan: wpa2)\n");
    printf("    -b, --bssid <mod>         local | vendors (gercek uretici OUI'leri)\n");
    printf("    -v, --vendor <mesaj>      Tag 221 (0xDD) icine gomulecek ozel veri\n");
    printf("    -o, --oui <XX:YY:ZZ>      Tag 221 OUI adresi (varsayilan: AA:BB:CC)\n");
    printf("    -k, --key <anahtar>       Tag 221 verisi icin XOR gizleme anahtari\n");
    printf("    -w, --pcap <dosya.pcap>   Havaya basmak yerine .pcap dosyasina kaydet\n");
    printf("    -h, --help                Bu yardim menusunu goster\n\n");
    printf("  2) Klasik Hizli Mod (Geriye Uyumlu):\n");
    printf("     sudo %s <iface> <adet> <on_ek> <kanal> <pps>\n", prog);
}

int main(int argc, char *argv[]) {
    config_t cfg = {
        .iface = "wlan0",
        .count = DEFAULT_COUNT,
        .prefix = "LabNet",
        .ssid_file = NULL,
        .channel = DEFAULT_CHANNEL,
        .target_pps = DEFAULT_PPS,
        .sec_mode = SEC_WPA2,
        .bssid_mode = BSSID_VENDORS,
        .vendor_msg = NULL,
        .vendor_oui = {0xAA, 0xBB, 0xCC},
        .xor_key = NULL,
        .pcap_path = NULL,
        .pcap_limit = 0,
        .dynamic_headers = 1
    };

    if (argc > 1 && argv[1][0] != '-') {
        // Klasik pozisyonel arguman destegi
        cfg.iface = argv[1];
        if (argc >= 3) cfg.count = atoi(argv[2]);
        if (argc >= 4) cfg.prefix = argv[3];
        if (argc >= 5) cfg.channel = atoi(argv[4]);
        if (argc >= 6) cfg.target_pps = atoi(argv[5]);
        if (argc >= 7) parse_sec_mode(argv[6], &cfg.sec_mode);
        if (argc >= 8) cfg.vendor_msg = argv[7];
    } else {
        static struct option long_opts[] = {
            {"interface", required_argument, 0, 'i'},
            {"count",     required_argument, 0, 'c'},
            {"prefix",    required_argument, 0, 'p'},
            {"file",      required_argument, 0, 'f'},
            {"channel",   required_argument, 0, 'n'},
            {"rate",      required_argument, 0, 'r'},
            {"security",  required_argument, 0, 's'},
            {"bssid",     required_argument, 0, 'b'},
            {"vendor",    required_argument, 0, 'v'},
            {"oui",       required_argument, 0, 'o'},
            {"key",       required_argument, 0, 'k'},
            {"pcap",      required_argument, 0, 'w'},
            {"help",      no_argument,       0, 'h'},
            {0, 0, 0, 0}
        };

        int opt;
        while ((opt = getopt_long(argc, argv, "i:c:p:f:n:r:s:b:v:o:k:w:h", long_opts, NULL)) != -1) {
            switch (opt) {
                case 'i': cfg.iface = optarg; break;
                case 'c': cfg.count = atoi(optarg); break;
                case 'p': cfg.prefix = optarg; break;
                case 'f': cfg.ssid_file = optarg; break;
                case 'n': cfg.channel = atoi(optarg); break;
                case 'r': cfg.target_pps = atoi(optarg); break;
                case 's':
                    if (parse_sec_mode(optarg, &cfg.sec_mode) < 0) {
                        fprintf(stderr, "[-] Gecersiz guvenlik modu: %s (open|wep|wpa2|wpa3|mixed)\n", optarg);
                        return 1;
                    }
                    break;
                case 'b':
                    cfg.bssid_mode = (strcasecmp(optarg, "local") == 0) ? BSSID_LOCAL : BSSID_VENDORS;
                    break;
                case 'v': cfg.vendor_msg = optarg; break;
                case 'o':
                    if (parse_oui(optarg, cfg.vendor_oui) < 0) {
                        fprintf(stderr, "[-] Gecersiz OUI formati (Ornek: AA:BB:CC)\n");
                        return 1;
                    }
                    break;
                case 'k': cfg.xor_key = optarg; break;
                case 'w': cfg.pcap_path = optarg; break;
                case 'h': print_usage(argv[0]); return 0;
                default:  print_usage(argv[0]); return 1;
            }
        }
    }

    if (cfg.count < 1) cfg.count = 1;
    if (cfg.count > MAX_BEACONS) cfg.count = MAX_BEACONS;
    if (cfg.channel < 1 || cfg.channel > 14) cfg.channel = DEFAULT_CHANNEL;
    if (cfg.target_pps < 1) cfg.target_pps = 1;

    static char ssids[MAX_BEACONS][MAX_SSID_LEN + 1];
    int active_count = cfg.count;

    if (cfg.ssid_file) {
        int loaded = load_ssids_from_file(cfg.ssid_file, ssids, MAX_BEACONS);
        if (loaded <= 0) {
            fprintf(stderr, "[-] Dosyadan gecerli SSID yuklenemedi.\n");
            return 1;
        }
        active_count = loaded;
    } else {
        for (int i = 0; i < active_count; i++) {
            snprintf(ssids[i], MAX_SSID_LEN + 1, "%s_%03d", cfg.prefix, i + 1);
        }
    }

    static unsigned char packets[MAX_BEACONS][MAX_PKT_LEN];
    static int packet_lens[MAX_BEACONS];
    static uint16_t seq_nums[MAX_BEACONS];

    for (int i = 0; i < active_count; i++) {
        unsigned char bssid[6];
        assign_bssid(bssid, i, cfg.bssid_mode);
        packet_lens[i] = build_beacon(packets[i], ssids[i], bssid, &cfg);
        seq_nums[i] = (uint16_t)(i * 13);
    }

    signal(SIGINT, int_handler);
    signal(SIGTERM, int_handler);

    printf("====================================================================\n");
    printf("[*] SUPER BEACON v2.0 - 802.11 CERCEVE & IE URETICISI\n");
    printf("[*] Hedef        : %s\n", cfg.pcap_path ? cfg.pcap_path : cfg.iface);
    printf("[*] Ag Sayisi    : %d adet (%s)\n", active_count, cfg.ssid_file ? cfg.ssid_file : cfg.prefix);
    printf("[*] Kanal        : %d | Hiz: %d pkt/sn\n", cfg.channel, cfg.target_pps);
    printf("[*] Guvenlik     : %s\n", sec_mode_name(cfg.sec_mode));
    printf("[*] BSSID Modu   : %s\n", cfg.bssid_mode == BSSID_VENDORS ? "Gercek Uretici OUI" : "Lokal Rastgele");
    if (cfg.vendor_msg) {
        printf("[*] Tag 221 Veri : \"%s\" (OUI: %02X:%02X:%02X, XOR: %s)\n",
               cfg.vendor_msg, cfg.vendor_oui[0], cfg.vendor_oui[1], cfg.vendor_oui[2],
               cfg.xor_key ? "AKTIF" : "YOK");
    }
    printf("====================================================================\n");

    // Offline PCAP uretim modu
    if (cfg.pcap_path) {
        FILE *pcap = open_pcap(cfg.pcap_path);
        if (!pcap) return 1;
        for (int i = 0; i < active_count; i++) {
            update_dynamic_fields(packets[i], seq_nums[i]++);
            write_pcap_pkt(pcap, packets[i], packet_lens[i]);
        }
        fclose(pcap);
        printf("[+] %d adet IEEE 802.11 cercevesi '%s' dosyasina yazildi.\n", active_count, cfg.pcap_path);
        return 0;
    }

    if (cfg.target_pps > 300) {
        printf("[!] UYARI: WSL2 USB/IP uzerinde 300+ pkt/sn tuneli zorlayabilir. Onerilen: 50-150.\n");
    }

    // Kanali ayarla
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "iw dev %s set channel %d 2>/dev/null", cfg.iface, cfg.channel);
    int rc = system(cmd);
    (void)rc;

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("[-] HATA: Raw socket acilamadi (sudo ile calistirin)");
        return 1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, cfg.iface, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        perror("[-] HATA: Arayuz bulunamadi");
        close(sock);
        return 1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);

    useconds_t sleep_us = 1000000U / (unsigned int)cfg.target_pps;
    long long total_sent = 0;
    long long send_errors = 0;
    int cycle = 0;
    time_t start_time = time(NULL);

    printf("[+] YAYIN BASLIYOR! Durdurmak icin: Ctrl + C\n\n");

    while (keep_running) {
        for (int i = 0; i < active_count && keep_running; i++) {
            update_dynamic_fields(packets[i], seq_nums[i]++);
            ssize_t sent = sendto(sock, packets[i], (size_t)packet_lens[i], 0,
                                  (struct sockaddr *)&sll, sizeof(sll));
            if (sent < 0) {
                send_errors++;
                if (errno == ENODEV || errno == ENETDOWN) {
                    fprintf(stderr, "\n[-] Arayuz dustu veya USB baglantisi koptu!\n");
                    keep_running = 0;
                    break;
                }
            } else {
                total_sent++;
            }
            if (sleep_us > 0) usleep(sleep_us);
        }

        cycle++;
        time_t now = time(NULL);
        double elapsed = difftime(now, start_time);
        double pps = (elapsed > 0) ? ((double)total_sent / elapsed) : (double)total_sent;
        printf("\r[*] Ag: %d | Paket: %lld | Hata: %lld | Tur: %d | Hiz: %.1f pkt/sn   ",
               active_count, total_sent, send_errors, cycle, pps);
        fflush(stdout);
    }

    printf("\n\n[!] Yayin durduruldu. Toplam %lld paket gonderildi (Hata: %lld).\n",
           total_sent, send_errors);
    close(sock);
    return 0;
}
