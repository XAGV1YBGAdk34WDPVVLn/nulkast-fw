# GEEKOM iX12 — Verified Hardware & Port Map (`nulkast-fw`)

> **Unit:** GEEKOM IX12 (Fanless Aluminum Chassis, BIOS `0.30` 03/26/2026)
> **OS:** Stock Minimal Debian 13 (Trixie, Linux `6.12.118+deb13-amd64`)
> **Verified On Physical Hardware:** 2026-11-28

---

## 1. Physical Port Map (Left-to-Right Verified via Live 2.5GbE Cable Test)

| Chassis Label | Pinned Linux Name | PCI Bus Slot | Driver / FW | Verified MAC Address | Role & Subnet |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **LAN 1** | **`wan0`** | `0000:20:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:01` | **ISP Modem** (DHCPv4 client, RouteMetric 10) |
| **LAN 2** | **`lan0`** | `0000:21:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:02` | **Primary 2.5GbE LAN / AP Trunk** (bridged into `br0` `10.100.0.1/24` + tagged `br0.20` IoT VLAN `10.100.20.1/24`) |
| **LAN 3** | **`lan1`** | `0000:22:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:03` | **Secondary 2.5GbE LAN / AP Trunk** (bridged into `br0` + `br0.20`) |
| **LAN 4** | **`mgmt0`** | `0000:23:00.0` | `igc` (`2029:88b6`) | `xx:xx:xx:xx:xx:04` | **Dedicated Rescue / Admin Port** (static `192.168.99.1/24`, always allowed in `nftables`) |

- All 4 ports are **Intel I226-V 2.5GbE** (`8086:125c` rev 04), 4.0 Gb/s PCIe x1 each, **4 combined RSS queues** (1:1 matched to the 4 Intel N95 cores), **EEE disabled**.
- Persistent MAC pinning lives in `/etc/systemd/network/10-wan0.link` through `13-mgmt0.link`; VLAN 20 (`br0.20`, `10.100.20.1/24`) lives in `25-br0.20.{netdev,network}`.

---

## 2. Network Topology

```text
[ISP DOCSIS 3.1 Modem]
            │
            ▼ (LAN 1 = wan0, DHCPv4 public IP, tc CAKE DOCSIS SQM)
┌────────────────────────────────────────────────────────────────┐
│                  GEEKOM iX12 (nulkast-fw)                      │
│  br0    = lan0 + lan1 (10.100.0.1/24, DHCP .50-.200, Main LAN) │
│  br0.20 = VLAN 20 IoT (10.100.20.1/24, DHCP .50-.200, Isolated)│
│  DNS    = dnsmasq (:53) -> unbound (127.0.0.53 DoT @853)       │
│  Web UI : http://10.100.0.1:8265 (fw.lan:8265)                 │
│  SSH    : ssh nulkast@10.100.0.1 (key-only)                    │
└───────┬───────────────────────┬────────────────────────┬───────┘
        │                       │                        │
  (LAN 2 = lan0, 2.5GbE)  (LAN 3 = lan1)           (LAN 4 = mgmt0)
        │                       │                   192.168.99.1/24
        ▼                       ▼                   (Direct Rescue)
 [GL.iNet Flint 2 AP]    [Spare 2.5GbE LAN]
  nulkast-router (10.100.0.2 / router.lan)
  Pure L2 Dumb AP + 6-Port 2.5GbE Switch
  - Untagged br-lan -> Main Wi-Fi 6 (WPA2/WPA3)
  - Tagged eth1.20  -> Isolated 2.4 GHz IoT SSID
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
