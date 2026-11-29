# NulKast-FW — GEEKOM iX12 Hardware Setup & Spectrum 2-Box Cutover Runbook

> **Target Hardware:** GEEKOM iX12 (Intel N95, 8 GB DDR5, 4× Intel I226-V 2.5GbE, USB-C UART console)
> **OS:** Stock Minimal Debian 13 (Trixie, Linux 6.12 kernel)
> **Web UI & API:** `http://10.100.0.1:8265` (or `http://fw.lan:8265`, LAN/mgmt only)

---

## Stage 1 — Headless Unattended Debian Install (While Current Router Is Still Online)

1. Flash `dist/nulkast-fw-debian13-unattended-amd64.iso` onto a 2 GB+ USB flash drive using our safe PowerShell flasher (`.\scripts\win-flash-usb.ps1 -DiskNumber <N> -IsoPath ...`) or Rufus (**DD image mode**) / `balenaEtcher`.
2. **Network for unattended install:** Either let it connect over **Wi-Fi** (staging SSID/PSK baked into the ISO + full Intel/MediaTek/Realtek/Atheros firmware) **or** plug one Ethernet cable from your current router into any of the 4 ports (wired DHCP automatically takes priority over Wi-Fi if plugged in).
3. Plug the USB flash drive into a USB port on the GEEKOM iX12 and power it on.
   - *Note:* If the internal M.2 SSD already has Windows preinstalled and UEFI boots Windows instead of USB, either press **F7** once at boot to select the USB drive or set USB first in BIOS once.
   - If you also attach the USB-C UART serial console (115200 8N1), you can watch the live install progress and see the boot IP banner.
4. Wait ~5–7 minutes for Debian 13 to auto-install and reboot.
5. Connect over SSH from your laptop (no password needed — your `ed25519` key is preinstalled):
   ```bash
   ssh nulkast@nulkast-fw.local
   ```
   *(If mDNS doesn't resolve on Windows, check your router's DHCP lease list for hostname `nulkast-fw` and SSH to `ssh nulkast@<ip>`.)*
6. Inspect the full automatic bring-up hardware diagnostics report (CPU/thermals, SSD SMART, 4× I226-V NICs, Wi-Fi chipset/signal, UART ports, kernel modules):
   ```bash
   sudo nulkast-hw-diag
   # Also saved at /var/log/nulkast-diag/hw-report-latest.txt and /boot/efi/NULKAST-DIAG-REPORT.txt
   ```

---

## Stage 2 — Identify the 4 Physical I226-V Ports, Activate & Strip Dev Diagnostics

While still connected over Wi-Fi or your current router (zero house internet downtime):

1. Inspect all 4 Intel I226-V NICs sorted by PCI bus address:
   ```bash
   sudo /opt/nulkast-fw/scripts/install.sh --show-nics
   ```
2. Move an Ethernet cable port-by-port from left to right (re-running `--show-nics` each time) to confirm which MAC corresponds to each physical port on the chassis (`LINK = UP`), and label them:
   - **Port 1 → `wan0`** (Spectrum DOCSIS 3.1 Modem)
   - **Port 2 → `lan0`** (Wired LAN / Switch → bridged into `br0`)
   - **Port 3 → `lan1`** (Nest WiFi → bridged into `br0`)
   - **Port 4 → `mgmt0`** (Dedicated rescue/admin port, static `192.168.99.1/24`)
3. Preview, then activate the hardware layout (disables staging Wi-Fi by default unless `--keep-wifi` is passed):
   ```bash
   sudo /opt/nulkast-fw/scripts/install.sh --activate --dry-run
   sudo /opt/nulkast-fw/scripts/install.sh --activate
   # Or with explicit MACs (add --keep-wifi during development if desired):
   # sudo /opt/nulkast-fw/scripts/install.sh --activate \
   #   --wan-mac aa:bb:cc:dd:ee:01 --lan0-mac aa:bb:cc:dd:ee:02 \
   #   --lan1-mac aa:bb:cc:dd:ee:03 --mgmt-mac aa:bb:cc:dd:ee:04
   ```
4. **When development & bring-up are complete**, strip all dev diagnostics back to a lean production firewall in one command:
   ```bash
   sudo /opt/nulkast-fw/scripts/install.sh --strip-diagnostics
   ```
5. Shut down cleanly before rewiring:
   ```bash
   sudo poweroff
   ```

---

## Stage 3 — Spectrum 2-Box Physical Cutover (~3 Minutes Downtime)

> **Why power-cycle the Spectrum modem?** Spectrum DOCSIS 3.1 cable modems lock onto the first router MAC address they see after boot. Powering the modem off for 30 seconds clears that MAC lock so `wan0` receives a public DHCP lease cleanly.

1. **Unplug power** from the **Spectrum DOCSIS 3.1 modem** and disconnect the old Spectrum router completely.
2. Wire the **GEEKOM iX12** while powered off:
   - `wan0` (Port 1) → **Spectrum DOCSIS 3.1 Modem** Ethernet port
   - `lan0` (Port 2) → **Wired LAN / Desktop Switch**
   - `lan1` (Port 3) → **Nest WiFi primary puck** WAN port *(recommended: set Nest WiFi to Bridge mode once online to avoid double-NAT, or keep it routing if using mesh — note Google/Nest mesh requires its primary router to manage mesh satellites)*
   - `mgmt0` (Port 4) → Leave unplugged (reserved for direct laptop rescue)
3. **Wait 30 full seconds**, then plug power back into the **Spectrum modem**. Wait until the modem's Online LED turns solid (~60–90s).
4. **Power on the GEEKOM iX12.**

---

## Stage 4 — Post-Cutover Verification Checklist

From a wired laptop (or via `mgmt0` at `192.168.99.1`):

```bash
ssh nulkast@10.100.0.1
```

Run these checks:
```bash
# 1. Confirm persistent MAC-pinned interfaces & WAN IP
ip -br addr show wan0 br0 lan0 lan1 mgmt0

# 2. Confirm nulkast-fw daemon, nftables, and managed dnsmasq are healthy
sudo systemctl status nulkast-fw --no-pager
sudo nulkast-fw status
sudo nft list table inet nulkast_fw | head -n 40

# 3. Confirm DOCSIS CAKE SQM is active on wan0 + ifb-dl
sudo nulkast-fw sqm status

# 4. Confirm outbound internet + DNS sinkhole resolution
ping -c 2 1.1.1.1
dig +short @10.100.0.1 fw.lan
```

Open the live Web UI from any LAN device:
- **`http://10.100.0.1:8265`** (or **`http://fw.lan:8265`**)
- Verify devices appear in the dashboard, IDS starts in `ALERT` mode, and test bufferbloat (e.g., Waveform Bufferbloat Test — tune `download_mbps` / `upload_mbps` in the SQM panel to ~90–95% of your measured Spectrum speeds for an A+ grade).

---

## Emergency Rescue & Rollback Procedures

1. **Dead-man rollback (misconfigured rule):** If you apply a rule with rollback armed and lose SSH, wait **60 seconds** — `nulkast-fw` automatically reverts to `last_good.toml`.
2. **Dedicated Rescue Port (`mgmt0`, Port 4):**
   - Plug your laptop directly into **Port 4 (`mgmt0`)**.
   - Set your laptop's Ethernet IPv4 manually to **`192.168.99.2` / `255.255.255.0`** (no gateway needed).
   - Connect via `ssh nulkast@192.168.99.1` — `mgmt0` is permanently whitelisted in `nftables` input chain.
3. **USB-C UART Serial Console (Fintek F81232, `VID_1934&PID_0706`):**
   - Use a **USB-A (laptop) → USB-C (iX12 `console` port)** data cable *(USB-C → USB-C cables will not enumerate due to missing 5.1 kΩ CC pulldown resistors on the onboard port)*.
   - **Windows:** Install the **Fintek F81232 VCP driver** (`fusb2com.inf`, from [fintek.com.tw](https://www.fintek.com.tw) or Windows Optional Driver Updates), then connect at **115200 8N1**.
   - **Linux (native):** Supported out of the box via the mainline `f81232` kernel module (`/dev/ttyUSB0`, `115200 8N1`).
   - Log in locally with user `nulkast` and your console recovery password.
4. **Instant physical fallback:** Power off the iX12, power-cycle the Spectrum modem for 30s, and plug the old Spectrum router back in.
