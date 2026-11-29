#!/usr/bin/env bash
# NulKast-FW Dev/Bring-Up Full Hardware & Network Diagnostics Probe (GEEKOM iX12)
# Stripped cleanly before production cutover via: sudo /opt/nulkast-fw/scripts/install.sh --strip-diagnostics
set -uo pipefail

OUT_DIR="/var/log/nulkast-diag"
REPORT_TXT="${OUT_DIR}/hw-report-latest.txt"
REPORT_JSON="${OUT_DIR}/hw-report-latest.json"
EFI_COPY="/boot/efi/NULKAST-DIAG-REPORT.txt"
JSON_ONLY=0
BOOT_MODE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) JSON_ONLY=1; shift ;;
    --boot) BOOT_MODE=1; shift ;;
    -h|--help)
      echo "Usage: sudo nulkast-hw-diag [--json] [--boot]"
      exit 0
      ;;
    *) shift ;;
  esac
done

mkdir -p "$OUT_DIR"

TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
HOST="$(hostname 2>/dev/null || echo unknown)"
KERNEL="$(uname -r)"

generate_text_report() {
  echo "========================================================================"
  echo " NulKast-FW Hardware & Network Diagnostics Report"
  echo " Timestamp : ${TS}"
  echo " Hostname  : ${HOST}"
  echo " Kernel    : $(uname -a)"
  echo " OS        : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
  echo " Cmdline   : $(cat /proc/cmdline 2>/dev/null || true)"
  echo " Uptime    : $(uptime 2>/dev/null || true)"
  echo "========================================================================"

  echo ""
  echo "--- [1] SYSTEM / CPU / MEMORY / DMI ---"
  lscpu 2>/dev/null | grep -E 'Model name|CPU\(s\):|Thread|Core|MHz|Flags' | head -n 10 || true
  free -h 2>/dev/null || true
  if command -v dmidecode >/dev/null 2>&1 && [[ "$(id -u)" -eq 0 ]]; then
    echo "Product : $(dmidecode -s system-product-name 2>/dev/null || echo n/a)"
    echo "Vendor  : $(dmidecode -s system-manufacturer 2>/dev/null || echo n/a)"
    echo "BIOS    : $(dmidecode -s bios-version 2>/dev/null || echo n/a) ($(dmidecode -s bios-release-date 2>/dev/null || echo n/a))"
  fi

  echo ""
  echo "--- [2] THERMALS & SENSORS ---"
  if command -v sensors >/dev/null 2>&1; then
    sensors 2>/dev/null || true
  fi
  for tz in /sys/class/thermal/thermal_zone*; do
    [[ -e "$tz" ]] || continue
    tname="$(cat "$tz/type" 2>/dev/null || basename "$tz")"
    ttemp="$(cat "$tz/temp" 2>/dev/null || echo 0)"
    printf '  %-24s : %s.%s C\n' "$tname" "$((ttemp / 1000))" "$(((ttemp % 1000) / 100))"
  done

  echo ""
  echo "--- [3] STORAGE & SMART ---"
  lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,TRAN,MODEL 2>/dev/null || true
  if command -v smartctl >/dev/null 2>&1 && [[ "$(id -u)" -eq 0 ]]; then
    for blk in /dev/sd? /dev/nvme?n?; do
      [[ -b "$blk" ]] || continue
      echo "SMART (${blk}): $(smartctl -H "$blk" 2>/dev/null | grep -iE 'result|health|SMART' | tr '\n' ' ')"
    done
  fi

  echo ""
  echo "--- [4] PHYSICAL ETHERNET NICs (PCI / DRIVER / MAC / LINK / SPEED) ---"
  if [[ -x /opt/nulkast-fw/scripts/install.sh ]]; then
    /opt/nulkast-fw/scripts/install.sh --show-nics 2>/dev/null || true
  fi
  echo ""
  ip -br addr 2>/dev/null || true
  echo ""
  ip -br route 2>/dev/null || ip route 2>/dev/null || true
  for devpath in /sys/class/net/*; do
    [[ -e "$devpath/device" ]] || continue
    iface="$(basename "$devpath")"
    [[ ! -d "$devpath/wireless" ]] || continue
    echo "ethtool -i ${iface}:"
    ethtool -i "$iface" 2>/dev/null | grep -E 'driver|version|firmware-version|bus-info' | sed 's/^/  /' || true
  done

  echo ""
  echo "--- [5] WI-FI & BLUETOOTH DIAGNOSTICS ---"
  lspci -nnk 2>/dev/null | grep -iA3 -E 'network|wireless|ethernet' || true
  echo ""
  rfkill list 2>/dev/null || true
  if command -v iw >/dev/null 2>&1; then
    iw dev 2>/dev/null || true
    for d in /sys/class/net/*; do
      [[ -d "$d/wireless" ]] || continue
      wif="$(basename "$d")"
      echo "iw link (${wif}):"
      iw dev "$wif" link 2>/dev/null | sed 's/^/  /' || true
    done
  fi
  systemctl status nulkast-wifi.service --no-pager -n 10 2>/dev/null || true

  echo ""
  echo "--- [6] SERIAL / UART & USB INVENTORY ---"
  ls -la /dev/ttyS* /dev/ttyUSB* /dev/ttyACM* 2>/dev/null || true
  dmesg 2>/dev/null | grep -iE 'ttyS|ttyUSB|ttyACM|serial|uart|ch34|cp210|ftdi|pl2303' | tail -n 25 || true
  lsusb 2>/dev/null || true
  systemctl is-active serial-getty@ttyS0.service 2>/dev/null || true

  echo ""
  echo "--- [7] KERNEL MODULES, FIRMWARE & FIREWALL READINESS ---"
  lsmod 2>/dev/null | grep -E '^(igc|sch_cake|ifb|act_mirred|nfnetlink_queue|nf_conntrack|nf_tables|tcp_bbr|iwlwifi|mt7|rtw|ath)' || true
  echo "nulkast-fw : $(/usr/local/bin/nulkast-fw --version 2>/dev/null || echo missing)"
  echo "nft        : $(nft --version 2>/dev/null || echo missing)"
  echo "dnsmasq    : $(dnsmasq --version 2>/dev/null | head -n1 || echo missing)"
  echo "tc         : $(tc -V 2>/dev/null || echo missing)"
  echo "services   :"
  for svc in ssh systemd-networkd avahi-daemon nulkast-wifi nulkast-fw dnsmasq; do
    printf '  %-20s enabled=%-10s active=%s\n' \
      "$svc" \
      "$(systemctl is-enabled "$svc" 2>/dev/null || echo none)" \
      "$(systemctl is-active "$svc" 2>/dev/null || echo inactive)"
  done

  echo ""
  echo "--- [8] REACHABILITY & DNS ---"
  GW="$(ip route show default 2>/dev/null | awk '{print $3; exit}')"
  echo "Default GW : ${GW:-none}"
  if [[ -n "${GW:-}" ]]; then
    ping -c 1 -W 2 "$GW" >/dev/null 2>&1 && echo "Ping GW    : OK" || echo "Ping GW    : FAIL"
  fi
  ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1 && echo "Ping 1.1.1.1 : OK" || echo "Ping 1.1.1.1 : FAIL"
  dig +short +time=2 +tries=1 deb.debian.org 2>/dev/null | head -n 2 | sed 's/^/DNS deb.debian.org: /' || true

  echo ""
  echo "--- [9] DMESG WARNINGS / FIRMWARE / NIC EVENTS ---"
  dmesg 2>/dev/null | grep -iE 'firmware|error|fail|igc|iwlwifi|mt76|mt79|rtw8|ath1' | tail -n 35 || true
}

generate_json_summary() {
  python3 - "$TS" "$HOST" "$KERNEL" <<'PY'
import json, os, glob, subprocess, sys
ts, host, kernel = sys.argv[1:4]
def run(cmd):
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return ""
nics = []
for p in sorted(glob.glob("/sys/class/net/*")):
    if not os.path.exists(os.path.join(p, "device")):
        continue
    name = os.path.basename(p)
    is_wifi = os.path.isdir(os.path.join(p, "wireless"))
    mac = open(os.path.join(p, "address")).read().strip() if os.path.exists(os.path.join(p, "address")) else ""
    carrier = open(os.path.join(p, "carrier")).read().strip() if os.path.exists(os.path.join(p, "carrier")) else "0"
    driver = os.path.basename(os.path.realpath(os.path.join(p, "device/driver"))) if os.path.exists(os.path.join(p, "device/driver")) else "unknown"
    pci = os.path.basename(os.path.realpath(os.path.join(p, "device")))
    ips = run(["ip", "-4", "-o", "addr", "show", "dev", name]).splitlines()
    ipv4s = [l.split()[3] for l in ips if len(l.split()) >= 4]
    nics.append({"name": name, "type": "wifi" if is_wifi else "ether", "pci": pci, "driver": driver, "mac": mac, "carrier": carrier == "1", "ipv4": ipv4s})
doc = {
    "timestamp": ts,
    "hostname": host,
    "kernel": kernel,
    "nulkast_fw_version": run(["/usr/local/bin/nulkast-fw", "--version"]),
    "nics": nics,
    "default_route": run(["ip", "route", "show", "default"]),
    "wifi_link": run(["iw", "dev"]),
}
print(json.dumps(doc, indent=2))
PY
}

generate_text_report > "$REPORT_TXT"
generate_json_summary > "$REPORT_JSON"

# Mirror latest diagnostics report to FAT32 EFI partition for offline forensics if mounted
if [[ -d /boot/efi && -w /boot/efi ]]; then
  cp -f "$REPORT_TXT" "$EFI_COPY" 2>/dev/null || true
fi

if [[ "$BOOT_MODE" -eq 1 ]]; then
  # Announce IP addresses on console/serial so headless bring-up shows exact SSH target immediately
  IPS="$(ip -4 -br addr show scope global 2>/dev/null | awk '{print $1"="$3}' | tr '\n' ' ')"
  printf '\n[nulkast-diag] Boot ready | host=%s.local | IPs: %s\n[nulkast-diag] Full report: %s\n\n' \
    "$HOST" "${IPS:-none-yet}" "$REPORT_TXT" > /dev/console 2>/dev/null || true
  exit 0
fi

if [[ "$JSON_ONLY" -eq 1 ]]; then
  cat "$REPORT_JSON"
else
  cat "$REPORT_TXT"
fi
