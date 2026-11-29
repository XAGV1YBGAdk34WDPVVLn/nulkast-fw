# GEEKOM iX12 — Verified Hardware & Port Map (`nulkast-fw`)

> **Unit:** GEEKOM IX12 (Fanless Aluminum Chassis, BIOS `0.30` 03/26/2026)
> **OS:** Stock Minimal Debian 13 (Trixie, Linux `6.12.118+deb13-amd64`)
> **Verified On Physical Hardware:** 2026-11-28

---

## 1. Physical Port Map (Left-to-Right Verified via Live 2.5GbE Cable Test)

| Chassis Label | Pinned Linux Name | PCI Bus Slot | Driver / FW | Verified MAC Address | Role & Subnet |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **LAN 1** | **`wan0`** | `0000:20:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:01` | **ISP Modem** (DHCPv4 client, RouteMetric 10) |
| **LAN 2** | **`lan0`** | `0000:21:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:02` | **Wired LAN / Switch** (bridged into `br0`, `10.100.0.1/24`) |
| **LAN 3** | **`lan1`** | `0000:22:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:03` | **Wi-Fi AP / Mesh Primary** (bridged into `br0`, `10.100.0.1/24`) |
| **LAN 4** | **`mgmt0`** | `0000:23:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:04` | **Dedicated Rescue / Admin Port** (static `192.168.99.1/24`, always allowed in `nftables`) |

- All 4 ports are **Intel I226-V 2.5GbE** (`8086:125c` rev 04), 4.0 Gb/s PCIe x1 each, **4 combined RSS queues** (1:1 matched to the 4 Intel N95 cores), **EEE disabled**.
- Persistent MAC pinning lives in `/etc/systemd/network/10-wan0.link` through `13-mgmt0.link`.

---

## 2. Network Topology

```text
[Spectrum DOCSIS 3.1 Modem]
            │
            ▼ (LAN 1 = wan0, DHCPv4 public IP)
┌──────────────────────────────────────────────────────┐
│              GEEKOM iX12 (nulkast-fw)                │
│  br0 = lan0 + lan1 (10.100.0.1/24, DHCP .50-.200)    │
│  Web UI / API : http://10.100.0.1:8265               │
│  SSH (key-only): ssh nulkast@10.100.0.1              │
└───────┬───────────────────────┬──────────────────────┘
        │                       │                    │
  (LAN 2 = lan0)          (LAN 3 = lan1)       (LAN 4 = mgmt0)
        │                       │               192.168.99.1/24
        ▼                       ▼               (Direct Rescue)
 [Wired Switch / LAN]    [Wi-Fi AP / Mesh]
  10.100.0.x             (10.100.0.x or AP subnet)
```

---

## 3. Onboard Hardware, Wireless & Console Inventory

| Subsystem | Hardware Model / PCI-USB ID | Linux Device / Driver | Notes |
| :--- | :--- | :--- | :--- |
| **CPU** | Intel Processor N95 (4c/4t, AES-NI, SHA-NI, VT-x) | `intel_pstate` (`powersave`) | Microcode updated `0x1c` → **`0x21`** (`intel-microcode`) |
| **Memory** | 8 GB DDR5 (`7.5 GiB` usable) | — | ~480 MiB used at idle (>7.0 GiB free) |
| **Primary SSD** | Lexar NM100 256 GB M.2 2280 **SATA** SSD | `/dev/sda` (`ahci`) | `sda1` 976M EFI, `sda2` 229.7G `/` ext4, `sda3` 7.8G swap; `fstrim.timer` enabled; SMART PASSED |
| **Onboard eMMC** | 58.3 GB eMMC | `/dev/mmcblk0` (`sdhci-pci`) | Untouched / available for local backups |
| **Wi-Fi 6E / BT** | MediaTek MT7921E / AzureWave (`14c3:7920` / `1a3b:6471`) | `wlp1s0` (`mt7921e`) | Needs `firmware-mediatek`; optional backup SSH via `nulkast-wifi.service` (`RouteMetric=500`) |
| **iGPU** | Intel Alder Lake-N UHD Graphics (`8086:46d2`) | `i915` | Uses `firmware-intel-graphics` + `firmware-intel-misc` |
| **USB-C Console** | **Fintek F81232** USB-to-UART (`USB\VID_1934&PID_0706`) | `ttyS0` (`0x3f8` IRQ 4, `115200 8N1`) | **Must use USB-A → USB-C cable** from laptop (onboard port omits 5.1 kΩ CC pulldowns). Windows needs Fintek `fusb2com.inf`; native Linux has `f81232`. |
| **Watchdog** | Intel PCH TCO Watchdog v6 | `/dev/watchdog0` (`iTCO_wdt`) | `RuntimeWatchdogSec=30s`, `RebootWatchdogSec=2min` |

---

## 4. Gold-Standard OS & Firmware Footprint
- **Firmware packages (minimal exact set):** `intel-microcode`, `firmware-mediatek`, `firmware-intel-graphics`, `firmware-intel-misc` (~330 MB of unused Nvidia/Intel-WiFi/Atheros/Realtek/SOF firmware purged).
- **Journald SSD cap:** `SystemMaxUse=128M`, `MaxRetentionSec=14day` (`/etc/systemd/journald.conf.d/99-nulkast-fw.conf`).
- **Boot reliability:** `systemd-networkd-wait-online --any --timeout=15` so unplugged NICs never stall boot.
- **Dev diagnostics:** `sudo nulkast-hw-diag` (strip cleanly when dev is complete via `sudo /opt/nulkast-fw/scripts/install.sh --strip-diagnostics`).
