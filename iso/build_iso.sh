#!/usr/bin/env bash
# Remaster official Debian 13 amd64 netinst ISO into a headless, unattended,
# UEFI+BIOS hybrid NulKast-FW installer ISO (runs inside Docker iso/Dockerfile.isobuilder).
set -euo pipefail

ORIG_ISO="${1:?usage: build_iso.sh <orig_debian_netinst.iso> <nulkast_fw_bin> <ssh_pubkeys_file> <output_iso>}"
NULKAST_BIN="${2:?missing nulkast-fw release binary}"
SSH_PUBKEYS_FILE="${3:?missing ssh pubkeys file}"
OUT_ISO="${4:?missing output iso path}"
CONSOLE_PASSWORD="${CONSOLE_PASSWORD:-nulkast-console}"
WIFI_SSID="${WIFI_SSID:-}"
WIFI_PSK="${WIFI_PSK:-}"

WORK="/tmp/nulkast-iso-work"
rm -rf "$WORK"
mkdir -p "$WORK/initrd" "$WORK/patch/boot/grub" "$WORK/patch/isolinux" "$WORK/patch/nulkast-fw/scripts"

echo "[iso-build] Verifying inputs..."
test -f "$ORIG_ISO"
test -x "$NULKAST_BIN"
test -s "$SSH_PUBKEYS_FILE"

echo "[iso-build] Generating SHA-512 console fallback password hash..."
PW_HASH="$(mkpasswd -m sha-512 "$CONSOLE_PASSWORD")"

echo "[iso-build] Rendering preseed.cfg (wifi=${WIFI_SSID:+enabled}${WIFI_SSID:-disabled})..."
python3 - "$SSH_PUBKEYS_FILE" "$PW_HASH" "/src/iso/preseed.cfg.tmpl" "$WORK/preseed.cfg" "$WIFI_SSID" "$WIFI_PSK" "$WORK/patch/nulkast-fw/wpa_supplicant.conf" <<'PY'
import sys, pathlib
pubkeys_raw = pathlib.Path(sys.argv[1]).read_text().strip()
pubkeys_lines = [l.strip() for l in pubkeys_raw.splitlines() if l.strip() and not l.strip().startswith("#")]
if not pubkeys_lines:
    raise SystemExit("No SSH public keys found in " + sys.argv[1])
escaped = "\\n".join(pubkeys_lines).replace("'", "'\\''")
wifi_ssid = sys.argv[5].strip()
wifi_psk = sys.argv[6].strip()
wifi_block = ""
if wifi_ssid and wifi_psk:
    wifi_block = (
        f"d-i netcfg/wireless_essid string {wifi_ssid}\n"
        f"d-i netcfg/wireless_security_type select wpa\n"
        f"d-i netcfg/wireless_wpa string {wifi_psk}"
    )
    ssid_q = wifi_ssid.replace("\\", "\\\\").replace('"', '\\"')
    psk_q = wifi_psk.replace("\\", "\\\\").replace('"', '\\"')
    wpa_conf = (
        "ctrl_interface=DIR=/run/wpa_supplicant GROUP=netdev\n"
        "update_config=1\n"
        "country=US\n\n"
        "network={\n"
        f'    ssid="{ssid_q}"\n'
        f'    psk="{psk_q}"\n'
        "    scan_ssid=1\n"
        "    key_mgmt=WPA-PSK SAE\n"
        "    ieee80211w=1\n"
        "}\n"
    )
    pathlib.Path(sys.argv[7]).write_text(wpa_conf)
    print(f"[iso-build] Configured staging Wi-Fi SSID '{wifi_ssid}' (preseed + post-boot wpa_supplicant)")

tmpl = pathlib.Path(sys.argv[3]).read_text()
rendered = (
    tmpl.replace("__CONSOLE_PW_HASH__", sys.argv[2])
        .replace("__SSH_PUBKEYS_ESCAPED__", escaped)
        .replace("__WIFI_PRESEED_BLOCK__", wifi_block)
)
pathlib.Path(sys.argv[4]).write_text(rendered)
print(f"[iso-build] Embedded {len(pubkeys_lines)} SSH public key(s) into preseed.cfg")
PY

echo "[iso-build] Extracting install.amd/initrd.gz from official Debian ISO..."
xorriso -osirrox on -indev "$ORIG_ISO" -extract /install.amd/initrd.gz "$WORK/orig_initrd.gz"

echo "[iso-build] Injecting /preseed.cfg into initrd.gz..."
(
  cd "$WORK/initrd"
  gzip -dc "$WORK/orig_initrd.gz" | cpio -id --no-absolute-filenames --quiet
  cp "$WORK/preseed.cfg" ./preseed.cfg
  find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/new_initrd.gz"
)

echo "[iso-build] Writing headless auto-boot UEFI grub.cfg + BIOS isolinux configs..."
cat > "$WORK/patch/boot/grub/grub.cfg" <<'EOF'
serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1
terminal_input console serial
terminal_output console serial
set default=0
set timeout=3

menuentry "NulKast-FW Unattended Debian 13 Install (Headless + Serial)" {
    linux /install.amd/vmlinuz auto=true priority=critical preseed/file=/preseed.cfg debian-installer/locale=en_US.UTF-8 keyboard-configuration/xkb-keymap=us interface=auto DEBIAN_FRONTEND=text console=tty0 console=ttyS0,115200n8 --- console=tty0 console=ttyS0,115200n8
    initrd /install.amd/initrd.gz
}

menuentry "Debian 13 Interactive Expert Install (Rescue)" {
    linux /install.amd/vmlinuz priority=low console=tty0 console=ttyS0,115200n8 --- console=tty0 console=ttyS0,115200n8
    initrd /install.amd/initrd.gz
}
EOF

cat > "$WORK/patch/isolinux/isolinux.cfg" <<'EOF'
serial 0 115200
console 0
prompt 0
timeout 30
default nulkast_auto

label nulkast_auto
    menu label ^NulKast-FW Unattended Debian 13 Install
    kernel /install.amd/vmlinuz
    append initrd=/install.amd/initrd.gz auto=true priority=critical preseed/file=/preseed.cfg debian-installer/locale=en_US.UTF-8 keyboard-configuration/xkb-keymap=us interface=auto DEBIAN_FRONTEND=text console=tty0 console=ttyS0,115200n8 --- console=tty0 console=ttyS0,115200n8
EOF

echo "[iso-build] Staging NulKast-FW payload onto ISO (/nulkast-fw/)..."
cp "$NULKAST_BIN" "$WORK/patch/nulkast-fw/nulkast-fw"
chmod 755 "$WORK/patch/nulkast-fw/nulkast-fw"
cp /src/scripts/install.sh "$WORK/patch/nulkast-fw/scripts/install.sh"
chmod 755 "$WORK/patch/nulkast-fw/scripts/install.sh"
cp /src/scripts/nulkast-hw-diag.sh "$WORK/patch/nulkast-fw/scripts/nulkast-hw-diag.sh"
chmod 755 "$WORK/patch/nulkast-fw/scripts/nulkast-hw-diag.sh"
cp /src/scripts/cutover-runbook.md "$WORK/patch/nulkast-fw/scripts/cutover-runbook.md"
cp /src/PLAN.md "$WORK/patch/nulkast-fw/PLAN.md"

echo "[iso-build] Repacking hybrid UEFI+BIOS ISO with xorriso (-boot_image any replay)..."
mkdir -p "$(dirname "$OUT_ISO")"
rm -f "$OUT_ISO"
xorriso \
  -indev "$ORIG_ISO" \
  -outdev "$OUT_ISO" \
  -volid "NULKAST_FW_DEB13" \
  -boot_image any replay \
  -map "$WORK/new_initrd.gz" /install.amd/initrd.gz \
  -map "$WORK/preseed.cfg" /preseed.cfg \
  -map "$WORK/patch/boot/grub/grub.cfg" /boot/grub/grub.cfg \
  -map "$WORK/patch/isolinux/isolinux.cfg" /isolinux/isolinux.cfg \
  -map "$WORK/patch/nulkast-fw" /nulkast-fw

sha256sum "$OUT_ISO" | tee "${OUT_ISO}.sha256"
ls -lh "$OUT_ISO"
echo "[iso-build] SUCCESS: built $OUT_ISO"
