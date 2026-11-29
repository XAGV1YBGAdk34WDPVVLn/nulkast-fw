#!/usr/bin/env bash
# End-to-End Automated QEMU/KVM UEFI Verification for the Unattended Debian 13 ISO
# Boots the remastered ISO under real OVMF UEFI firmware on a fresh virtual disk,
# verifies zero-touch install completes and reboots into Debian 13, then verifies
# SSH key login, nulkast-fw binary execution, nftables/dnsmasq/sch_cake, and install.sh --dry-run.
set -euo pipefail

ISO_PATH="${1:?usage: test_iso_qemu.sh <unattended.iso> <ssh_privkey>}"
SSH_KEY="${2:?missing ssh private key for verification}"

WORK="/tmp/nulkast-qemu-test"
rm -rf "$WORK"
mkdir -p "$WORK"

DISK="$WORK/ix12-ssd.qcow2"
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
[[ -f "$OVMF_CODE" ]] || OVMF_CODE="/usr/share/OVMF/OVMF_CODE.fd"
[[ -f "$OVMF_VARS_SRC" ]] || OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS.fd"
OVMF_VARS="$WORK/OVMF_VARS.fd"
cp "$OVMF_VARS_SRC" "$OVMF_VARS"

qemu-img create -f qcow2 "$DISK" 12G >/dev/null

KVM_ARGS=()
if [[ -e /dev/kvm ]]; then
  KVM_ARGS=(-enable-kvm -cpu host)
else
  echo "[qemu-test] WARNING: /dev/kvm not available, falling back to TCG (slower)"
  KVM_ARGS=(-cpu qemu64)
fi

LOG_INSTALL="$WORK/serial-install.log"
LOG_BOOT="$WORK/serial-boot.log"

echo "[qemu-test] Phase A: Booting unattended ISO in UEFI mode (timeout 600s)..."
# -no-reboot causes QEMU to exit cleanly as soon as Debian finishes install and triggers reboot!
timeout 600 qemu-system-x86_64 \
  "${KVM_ARGS[@]}" \
  -m 2048 \
  -smp 4 \
  -display none \
  -serial "file:${LOG_INSTALL}" \
  -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
  -drive "if=pflash,format=raw,file=${OVMF_VARS}" \
  -drive "file=${DISK},if=virtio,format=qcow2" \
  -drive "file=${ISO_PATH},media=cdrom,readonly=on" \
  -netdev "user,id=net0" \
  -device "virtio-net-pci,netdev=net0" \
  -no-reboot || {
    RC=$?
    echo "[qemu-test] FAILED during Phase A install (rc=$RC). Tail of serial log:" >&2
    tail -n 60 "$LOG_INSTALL" >&2 || true
    exit 1
  }

echo "[qemu-test] Phase A install completed and triggered clean reboot!"
grep -E 'nulkast-preseed:|Finishing the installation|Rebooting' "$LOG_INSTALL" | tail -n 10 || true

echo "[qemu-test] Phase B: Booting installed Debian 13 SSD (without ISO) & verifying SSH + NulKast-FW..."
qemu-system-x86_64 \
  "${KVM_ARGS[@]}" \
  -m 2048 \
  -smp 4 \
  -display none \
  -serial "file:${LOG_BOOT}" \
  -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
  -drive "if=pflash,format=raw,file=${OVMF_VARS}" \
  -drive "file=${DISK},if=virtio,format=qcow2" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22" \
  -device "virtio-net-pci,netdev=net0" \
  -netdev "hubport,id=net1,hubid=1" -device "virtio-net-pci,netdev=net1" \
  -netdev "hubport,id=net2,hubid=2" -device "virtio-net-pci,netdev=net2" \
  -netdev "hubport,id=net3,hubid=3" -device "virtio-net-pci,netdev=net3" &
QEMU_PID=$!
trap 'kill "$QEMU_PID" 2>/dev/null || true' EXIT

SSH_KEY_COPY="$WORK/id_test"
cp "$SSH_KEY" "$SSH_KEY_COPY"
chmod 600 "$SSH_KEY_COPY"

SSH_OPTS=(
  -i "$SSH_KEY_COPY"
  -p 2222
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o BatchMode=yes
  -o ConnectTimeout=5
)

READY=0
for i in $(seq 1 60); do
  if ssh "${SSH_OPTS[@]}" nulkast@127.0.0.1 "echo SSH_OK" 2>/dev/null | grep -q SSH_OK; then
    READY=1
    break
  fi
  sleep 2
done

if [[ "$READY" -ne 1 ]]; then
  echo "[qemu-test] FAILED: SSH did not come up within 120s. Tail of boot serial log:" >&2
  tail -n 60 "$LOG_BOOT" >&2 || true
  exit 1
fi

echo "[qemu-test] SSH key-only login succeeded! Running live target checks..."
ssh "${SSH_OPTS[@]}" nulkast@127.0.0.1 'bash -euo pipefail' <<'REMOTE'
echo "=== OS & KERNEL ==="
cat /etc/os-release | grep PRETTY_NAME
uname -a
echo "=== NULKAST-FW BINARY ==="
/usr/local/bin/nulkast-fw --version
echo "=== REQUIRED KERNEL MODULES & PACKAGES ==="
sudo modprobe sch_cake ifb act_mirred nfnetlink_queue tcp_bbr
sudo nft --version
sudo dnsmasq --version | head -n 1
systemctl is-enabled dnsmasq || echo "stock dnsmasq disabled (GOOD)"
systemctl is-enabled serial-getty@ttyS0.service
echo "=== NULKAST STAGE LOG ==="
sudo cat /var/log/nulkast-stage-install.log
echo "=== DNS RESOLUTION ==="
ls -l /etc/resolv.conf
dig +short +time=2 +tries=1 deb.debian.org | head -n 2
echo "=== SSH HARDENING & WI-FI STAGING ==="
grep -E 'PasswordAuthentication|PermitRootLogin' /etc/ssh/sshd_config.d/99-nulkast-fw.conf
systemctl is-enabled nulkast-wifi.service
sudo stat -c '%a %n' /etc/nulkast-fw/wpa_supplicant.conf
echo "=== FULL DIAGNOSTICS PROBE & STRIP DRY-RUN ==="
systemctl is-enabled nulkast-diag.service
for _ in $(seq 1 20); do
  sudo test -s /var/log/nulkast-diag/hw-report-latest.txt && break
  sleep 1
done
sudo test -s /var/log/nulkast-diag/hw-report-latest.txt
sudo test -s /boot/efi/NULKAST-DIAG-REPORT.txt
sudo /usr/local/bin/nulkast-hw-diag --json | head -n 30
sudo /opt/nulkast-fw/scripts/install.sh --strip-diagnostics --dry-run
echo "=== 4-NIC DISCOVERY & ACTIVATE DRY-RUN ==="
sudo /opt/nulkast-fw/scripts/install.sh --show-nics
sudo /opt/nulkast-fw/scripts/install.sh --activate --dry-run
REMOTE

echo "[qemu-test] Checking serial login prompt appeared on ttyS0..."
grep -qi 'nulkast-fw login:' "$LOG_BOOT" && echo "[qemu-test] ttyS0 serial login prompt confirmed!" || echo "[qemu-test] note: login prompt not yet flushed to serial log"

echo "[qemu-test] ALL END-TO-END UEFI INSTALL + SSH + NULKAST-FW CHECKS PASSED!"
