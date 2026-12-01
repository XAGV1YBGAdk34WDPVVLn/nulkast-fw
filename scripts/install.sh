#!/usr/bin/env bash
# NulKast-FW Phase 5 — Idempotent GEEKOM iX12 Stock Debian Installer & Hardware Cutover Script
#
# Modes:
#   --show-nics        List physical Ethernet NICs (PCI slot, driver, MAC, link state)
#   --dry-run          Preview all files & commands without modifying the system
#   --stage            Safe staging install (binary, sysctl, serial console, SSH hardening,
#                      unattended-upgrades, disables stock dnsmasq; does NOT touch LAN DHCP)
#   --activate         Full hardware cutover: MAC-pins wan0/lan0/lan1/mgmt0 + br0 bridge,
#                      generates /etc/nulkast-fw/config.toml (if missing), enables nulkast-fw.service
#
# Optional interface MAC/name overrides for --activate:
#   --wan-mac <mac> --lan0-mac <mac> --lan1-mac <mac> --mgmt-mac <mac>
#   --lan-cidr 10.100.0.1/24 --mgmt-cidr 192.168.99.1/24
#   --dl-mbps 950 --ul-mbps 35

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_SRC="${BIN_SRC:-${ROOT_DIR}/nulkast-fw}"
BIN_DST="/usr/local/bin/nulkast-fw"
CONFIG_PATH="/etc/nulkast-fw/config.toml"
STATE_DIR="/var/lib/nulkast-fw"

MODE="stage"
DRY_RUN=0
WAN_MAC=""
LAN0_MAC=""
LAN1_MAC=""
MGMT_MAC=""
LAN_CIDR="10.100.0.1/24"
DHCP_START="10.100.0.50"
DHCP_END="10.100.0.200"
MGMT_CIDR="192.168.99.1/24"
DL_MBPS="950"
UL_MBPS="35"
ENABLE_SQM="true"
WIFI_SSID=""
WIFI_PSK=""
KEEP_WIFI=0

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install.sh [MODE] [OPTIONS]

Modes:
  --show-nics            Print physical NIC table (PCI bus, name, driver, MAC, link)
  --stage                Install binary, sysctl, modules, serial console, SSH hardening & dev diagnostics (default)
  --activate             Stage + pin 4x I226-V NICs (wan0/lan0/lan1/mgmt0 + br0) + enable firewall
  --strip-diagnostics    Remove all dev/bring-up diagnostic packages, probe & reports for lean production
  --dry-run              Preview actions without writing files or restarting services

Options (for --activate):
  --wan-mac <aa:bb:...>  Explicit MAC for wan0 (Spectrum modem)
  --lan0-mac <mac>       Explicit MAC for lan0 (Wired LAN switch, bridged into br0)
  --lan1-mac <mac>       Explicit MAC for lan1 (Wi-Fi AP trunk / secondary LAN, bridged into br0)
  --mgmt-mac <mac>       Explicit MAC for mgmt0 (Dedicated rescue port)
  --lan-cidr <cidr>      LAN bridge IP/prefix (default: 10.100.0.1/24)
  --dhcp-start <ip>      DHCP pool start (default: 10.100.0.50)
  --dhcp-end <ip>        DHCP pool end (default: 10.100.0.200)
  --mgmt-cidr <cidr>     Rescue port IP/prefix (default: 192.168.99.1/24)
  --dl-mbps <n>          DOCSIS CAKE download Mbps (default: 950)
  --ul-mbps <n>          DOCSIS CAKE upload Mbps (default: 35)
  --no-sqm               Keep sqm.enabled = false in initial config.toml
  --wifi-ssid <ssid>     Configure staging Wi-Fi client SSID (with --wifi-psk)
  --wifi-psk <psk>       Configure staging Wi-Fi client WPA2/WPA3 passphrase
  --keep-wifi            Keep staging Wi-Fi active after --activate cutover
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --show-nics) MODE="show-nics"; shift ;;
    --stage) MODE="stage"; shift ;;
    --activate) MODE="activate"; shift ;;
    --strip-diagnostics) MODE="strip-diagnostics"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --wan-mac) WAN_MAC="${2,,}"; shift 2 ;;
    --lan0-mac) LAN0_MAC="${2,,}"; shift 2 ;;
    --lan1-mac) LAN1_MAC="${2,,}"; shift 2 ;;
    --mgmt-mac) MGMT_MAC="${2,,}"; shift 2 ;;
    --lan-cidr) LAN_CIDR="$2"; shift 2 ;;
    --dhcp-start) DHCP_START="$2"; shift 2 ;;
    --dhcp-end) DHCP_END="$2"; shift 2 ;;
    --mgmt-cidr) MGMT_CIDR="$2"; shift 2 ;;
    --dl-mbps) DL_MBPS="$2"; shift 2 ;;
    --ul-mbps) UL_MBPS="$2"; shift 2 ;;
    --no-sqm) ENABLE_SQM="false"; shift ;;
    --wifi-ssid) WIFI_SSID="$2"; shift 2 ;;
    --wifi-psk) WIFI_PSK="$2"; shift 2 ;;
    --keep-wifi) KEEP_WIFI=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

log() { printf '[nulkast-fw] %s\n' "$*"; }

# Discover physical PCI Ethernet NICs sorted deterministically by PCI bus address
discover_physical_nics() {
  local entries=()
  for devpath in /sys/class/net/*; do
    [[ -e "$devpath" ]] || continue
    local ifname
    ifname="$(basename "$devpath")"
    [[ -e "$devpath/device" ]] || continue
    local devtype
    devtype="$(cat "$devpath/type" 2>/dev/null || echo 0)"
    [[ "$devtype" == "1" ]] || continue # ARPHRD_ETHER only
    [[ ! -d "$devpath/wireless" ]] || continue

    local pci driver mac carrier speed
    pci="$(basename "$(readlink -f "$devpath/device")")"
    driver="$(basename "$(readlink -f "$devpath/device/driver" 2>/dev/null || echo unknown)")"
    mac="$(tr '[:upper:]' '[:lower:]' < "$devpath/address" 2>/dev/null || echo unknown)"
    carrier="$(cat "$devpath/carrier" 2>/dev/null || echo 0)"
    speed="$(cat "$devpath/speed" 2>/dev/null || echo -1)"
    [[ "$carrier" == "1" ]] && carrier="UP" || carrier="DOWN"
    [[ "$speed" == "-1" ]] && speed="-" || speed="${speed}Mb/s"
    entries+=("${pci}|${ifname}|${driver}|${mac}|${carrier}|${speed}")
  done
  if [[ ${#entries[@]} -gt 0 ]]; then
    printf '%s\n' "${entries[@]}" | sort
  fi
}

show_nics() {
  printf '%-14s %-12s %-10s %-19s %-7s %s\n' "PCI_SLOT" "IFACE" "DRIVER" "MAC" "LINK" "SPEED"
  printf '%-14s %-12s %-10s %-19s %-7s %s\n' "--------" "-----" "------" "---" "----" "-----"
  local line
  while IFS='|' read -r pci ifname driver mac carrier speed; do
    [[ -n "$pci" ]] || continue
    printf '%-14s %-12s %-10s %-19s %-7s %s\n' "$pci" "$ifname" "$driver" "$mac" "$carrier" "$speed"
  done < <(discover_physical_nics)
}

if [[ "$MODE" == "show-nics" ]]; then
  show_nics
  exit 0
fi

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "error: run as root (sudo $0 $*)" >&2
  exit 1
fi

write_managed_file() {
  local target="$1"
  local mode="$2"
  local content="$3"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] would write ${target} (mode ${mode})"
    return 0
  fi
  mkdir -p "$(dirname "$target")"
  local tmp="${target}.nulkast.tmp"
  printf '%s' "$content" > "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$target"
  log "wrote ${target}"
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] would run: $*"
    return 0
  fi
  "$@"
}

is_live_systemd() {
  [[ -d /run/systemd/system ]]
}

systemctl_enable() {
  run_cmd systemctl enable "$@" >/dev/null 2>&1 || true
}

systemctl_disable_now() {
  if is_live_systemd; then
    run_cmd systemctl disable --now "$@" >/dev/null 2>&1 || true
  else
    run_cmd systemctl disable "$@" >/dev/null 2>&1 || true
  fi
}

systemctl_daemon_reload() {
  if is_live_systemd; then
    run_cmd systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

# 1. Install nulkast-fw binary if staged alongside scripts/
install_binary() {
  if [[ -x "$BIN_SRC" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      log "[dry-run] would install ${BIN_SRC} -> ${BIN_DST}"
    else
      install -m 0755 "$BIN_SRC" "$BIN_DST"
      log "installed ${BIN_DST}"
    fi
  elif [[ -x "$BIN_DST" ]]; then
    log "keeping existing ${BIN_DST}"
  else
    log "WARNING: nulkast-fw binary not found at ${BIN_SRC} or ${BIN_DST}"
  fi
}

# 2. Kernel modules & sysctl router tuning (GEEKOM iX12, 4c N95, 8GB DDR5, 2.5GbE I226-V)
configure_kernel() {
  write_managed_file "/etc/modules-load.d/nulkast-fw.conf" "0644" "# Managed by nulkast-fw
nf_conntrack
nfnetlink_queue
ifb
sch_cake
act_mirred
tcp_bbr
"

  write_managed_file "/etc/sysctl.d/99-nulkast-fw.conf" "0644" "# Managed by nulkast-fw — GEEKOM iX12 router & SQM tuning
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.core.default_qdisc = fq_codel
net.ipv4.tcp_congestion_control = bbr
net.netfilter.nf_conntrack_max = 262144
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.netdev_max_backlog = 4096
vm.swappiness = 10
"

  if [[ "$DRY_RUN" -eq 0 ]] && is_live_systemd; then
    for mod in nf_conntrack nfnetlink_queue ifb sch_cake act_mirred tcp_bbr; do
      modprobe "$mod" 2>/dev/null || true
    done
    sysctl --system >/dev/null || true
    log "applied kernel modules and sysctl tuning"
  elif [[ "$DRY_RUN" -eq 0 ]]; then
    log "chroot detected; kernel modules and sysctl will apply automatically on next boot"
  fi
}

# 3. USB-C UART serial console (GRUB + systemd serial-getty@ttyS0)
configure_serial_console() {
  local grub_file="/etc/default/grub"
  if [[ -f "$grub_file" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      log "[dry-run] would ensure console=tty0 console=ttyS0,115200n8 in ${grub_file} and run update-grub"
    else
      if ! grep -q 'console=ttyS0,115200n8' "$grub_file"; then
        sed -i 's|^GRUB_CMDLINE_LINUX=.*|GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200n8"|' "$grub_file"
      fi
      grep -q '^GRUB_TERMINAL=' "$grub_file" \
        && sed -i 's|^GRUB_TERMINAL=.*|GRUB_TERMINAL="console serial"|' "$grub_file" \
        || printf 'GRUB_TERMINAL="console serial"\n' >> "$grub_file"
      grep -q '^GRUB_SERIAL_COMMAND=' "$grub_file" \
        && sed -i 's|^GRUB_SERIAL_COMMAND=.*|GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"|' "$grub_file" \
        || printf 'GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"\n' >> "$grub_file"
      command -v update-grub >/dev/null 2>&1 && update-grub >/dev/null 2>&1 || true
      log "updated GRUB for dual HDMI + ttyS0 (115200n8) serial console"
    fi
  fi
  systemctl_enable serial-getty@ttyS0.service
}

# 4. SSH key-only hardening (only applied if at least one authorized_keys exists!)
configure_ssh_hardening() {
  local has_key=0
  for kf in /home/*/.ssh/authorized_keys /root/.ssh/authorized_keys; do
    if [[ -s "$kf" ]]; then
      has_key=1
      break
    fi
  done
  if [[ "$has_key" -eq 0 ]]; then
    log "WARNING: no authorized_keys found; skipping PasswordAuthentication=no to avoid lockout"
    return 0
  fi

  write_managed_file "/etc/ssh/sshd_config.d/99-nulkast-fw.conf" "0644" "# Managed by nulkast-fw — SSH key-only hardening
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
MaxAuthTries 4
X11Forwarding no
"
  if [[ "$DRY_RUN" -eq 0 ]] && command -v sshd >/dev/null 2>&1; then
    mkdir -p /run/sshd
    sshd -t
    if is_live_systemd; then
      systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    fi
    log "validated hardened sshd config"
  fi
}

# 5. Unattended security updates (no automatic surprise reboots)
configure_unattended_upgrades() {
  write_managed_file "/etc/apt/apt.conf.d/20auto-upgrades" "0644" 'APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
'
  write_managed_file "/etc/apt/apt.conf.d/51nulkast-unattended" "0644" 'Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
'
}

# 6. Disable stock dnsmasq, stubby & systemd-resolved stub so nulkast-fw + unbound own port 53 cleanly
disable_conflicting_services() {
  systemctl_disable_now dnsmasq.service
  systemctl_disable_now stubby.service
  write_managed_file "/etc/systemd/resolved.conf.d/99-nulkast-fw.conf" "0644" "[Resolve]
DNS=1.1.1.1 9.9.9.9
FallbackDNS=8.8.8.8
DNSStubListener=no
"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
    if is_live_systemd; then
      systemctl try-restart systemd-resolved.service >/dev/null 2>&1 || true
    fi
  else
    log "[dry-run] would symlink /etc/resolv.conf -> /run/systemd/resolve/resolv.conf"
  fi
}

# 6b. Configure Unbound as strict DNS-over-TLS forwarder on 127.0.0.53:53
# (Replaces stubby 0.3.0, which lacks RFC 1035 wire compression and truncates large Akamai/Epic/Microsoft CNAME chains)
configure_unbound_dot() {
  write_managed_file "/etc/unbound/unbound.conf.d/nulkast-dot.conf" "0644" "# Managed by nulkast-fw — Strict DNS-over-TLS upstream forwarder
server:
    interface: 127.0.0.53
    port: 53
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    access-control: 127.0.0.0/8 allow
    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
    edns-buffer-size: 1232
    msg-cache-size: 8m
    rrset-cache-size: 16m
    num-threads: 2
    prefetch: yes
    qname-minimisation: yes
    hide-identity: yes
    hide-version: yes
    so-reuseport: yes

forward-zone:
    name: \".\"
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    forward-addr: 9.9.9.9@853#dns.quad9.net
"
  if [[ "$DRY_RUN" -eq 0 ]] && command -v unbound-checkconf >/dev/null 2>&1; then
    unbound-checkconf >/dev/null
    systemctl_enable unbound.service
    if is_live_systemd; then
      systemctl reset-failed unbound.service >/dev/null 2>&1 || true
      systemctl restart unbound.service >/dev/null 2>&1 || true
    fi
    log "validated and enabled Unbound strict DoT on 127.0.0.53:53"
  elif [[ "$DRY_RUN" -eq 0 ]]; then
    log "WARNING: unbound not installed yet (install via: apt-get install -y unbound)"
  fi
}

# 7. Install nulkast-fw systemd unit
install_systemd_unit() {
  write_managed_file "/etc/systemd/system/nulkast-fw.service" "0644" "[Unit]
Description=NulKast-FW Rust Firewall, IDS/IPS & DOCSIS SQM Daemon
Documentation=file:///opt/nulkast-fw/PLAN.md
After=network-online.target systemd-networkd.service unbound.service
Wants=network-online.target unbound.service

[Service]
Type=simple
StateDirectory=nulkast-fw
ConfigurationDirectory=nulkast-fw
ExecStartPre=${BIN_DST} --config ${CONFIG_PATH} --state-dir ${STATE_DIR} apply --no-rollback
ExecStartPre=-${BIN_DST} --config ${CONFIG_PATH} --state-dir ${STATE_DIR} sqm apply
ExecStart=${BIN_DST} --config ${CONFIG_PATH} --state-dir ${STATE_DIR} serve --bind 0.0.0.0:8265 --retention-days 5
ExecReload=${BIN_DST} --config ${CONFIG_PATH} --state-dir ${STATE_DIR} apply --no-rollback
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
MemoryHigh=384M
MemoryMax=512M

[Install]
WantedBy=multi-user.target
"
  systemctl_daemon_reload
}

# 7a. Ensure systemd-networkd-wait-online never blocks boot on unplugged NICs (e.g., mgmt0 / unused ports)
configure_networkd_wait_online() {
  write_managed_file "/etc/systemd/system/systemd-networkd-wait-online.service.d/99-nulkast-fw.conf" "0644" "[Service]
ExecStart=
ExecStart=/usr/lib/systemd/systemd-networkd-wait-online --any --timeout=15
"
  # Enable Intel PCH hardware watchdog (/dev/watchdog0) for headless 24/7 self-recovery
  write_managed_file "/etc/systemd/system.conf.d/99-nulkast-fw.conf" "0644" "[Manager]
RuntimeWatchdogSec=30s
RebootWatchdogSec=2min
"
  # Cap systemd-journald disk usage for M.2 SATA SSD longevity
  write_managed_file "/etc/systemd/journald.conf.d/99-nulkast-fw.conf" "0644" "[Journal]
SystemMaxUse=128M
MaxRetentionSec=14day
"
  # Cap systemd-coredump storage so crash loops cannot fill the SSD
  write_managed_file "/etc/systemd/coredump.conf.d/99-nulkast-fw.conf" "0644" "[Coredump]
MaxUse=64M
ProcessSizeMax=64M
"
  # Rotate dnsmasq query log & diagnostic logs cleanly (SIGUSR2 reopens dnsmasq log)
  write_managed_file "/etc/logrotate.d/nulkast-fw" "0644" "/var/lib/nulkast-fw/dnsmasq.log {
    daily
    maxsize 10M
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    create 0640 nobody root
    postrotate
        if [ -f /var/lib/nulkast-fw/dnsmasq.pid ]; then
            kill -USR2 \"\$(cat /var/lib/nulkast-fw/dnsmasq.pid)\" 2>/dev/null || true
        fi
    endscript
}

/var/log/nulkast-diag/*.log {
    weekly
    maxsize 10M
    rotate 3
    compress
    delaycompress
    missingok
    notifempty
}
"
  # Hourly timer ensures maxsize 10M triggers promptly during heavy telemetry/sinkhole storms
  write_managed_file "/etc/systemd/system/nulkast-logrotate.service" "0644" "[Unit]
Description=Rotate NulKast-FW logs when oversized

[Service]
Type=oneshot
ExecStart=/usr/sbin/logrotate /etc/logrotate.d/nulkast-fw
"
  write_managed_file "/etc/systemd/system/nulkast-logrotate.timer" "0644" "[Unit]
Description=Hourly NulKast-FW logrotate check

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
"
  systemctl_daemon_reload
  systemctl_enable nulkast-logrotate.timer
}

# 7b. Optional Wi-Fi client helper (for headless staging & optional backup admin access)
configure_wifi_staging() {
  local staged_wpa="${ROOT_DIR}/wpa_supplicant.conf"
  local dst_wpa="/etc/nulkast-fw/wpa_supplicant.conf"

  if [[ -n "$WIFI_SSID" && -n "$WIFI_PSK" ]]; then
    write_managed_file "$dst_wpa" "0600" "ctrl_interface=DIR=/run/wpa_supplicant GROUP=netdev
update_config=1
country=US

network={
    ssid=\"${WIFI_SSID}\"
    psk=\"${WIFI_PSK}\"
    scan_ssid=1
    key_mgmt=WPA-PSK SAE
    ieee80211w=1
}
"
  elif [[ -f "$staged_wpa" && ! -f "$dst_wpa" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      log "[dry-run] would install ${staged_wpa} -> ${dst_wpa} (mode 0600)"
    else
      mkdir -p "$(dirname "$dst_wpa")"
      install -m 0600 "$staged_wpa" "$dst_wpa"
      chmod 0600 "$staged_wpa" 2>/dev/null || true
      log "installed staging Wi-Fi config at ${dst_wpa}"
    fi
  fi

  if [[ -f "$dst_wpa" || ( "$DRY_RUN" -eq 1 && ( -n "$WIFI_SSID" || -f "$staged_wpa" ) ) ]]; then
    write_managed_file "/usr/local/bin/nulkast-wifi-connect" "0755" '#!/usr/bin/env bash
set -euo pipefail
CONF="/etc/nulkast-fw/wpa_supplicant.conf"
[[ -f "$CONF" ]] || exit 0
rfkill unblock wifi 2>/dev/null || true
WIF=""
for _ in $(seq 1 15); do
  for d in /sys/class/net/*; do
    if [[ -d "$d/wireless" ]]; then
      WIF="$(basename "$d")"
      break
    fi
  done
  [[ -n "$WIF" ]] && break
  sleep 1
done
if [[ -z "$WIF" ]]; then
  echo "[nulkast-wifi] No wireless interface found; exiting cleanly."
  exit 0
fi
ip link set "$WIF" up || true
exec /sbin/wpa_supplicant -i "$WIF" -c "$CONF"
'
    write_managed_file "/etc/systemd/system/nulkast-wifi.service" "0644" "[Unit]
Description=NulKast-FW Staging Wi-Fi Client (wpa_supplicant)
After=systemd-udevd.service systemd-networkd.service
Wants=systemd-networkd.service

[Service]
Type=simple
ExecStart=/usr/local/bin/nulkast-wifi-connect
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
"
    write_managed_file "/etc/systemd/network/91-staging-wifi.network" "0644" "[Match]
Type=wlan

[Network]
DHCP=ipv4
MulticastDNS=yes

[DHCPv4]
RouteMetric=500
"
    systemctl_disable_now wpa_supplicant.service
    systemctl_daemon_reload
    systemctl_enable nulkast-wifi.service
  fi
}

# 7c. Full Dev/Bring-Up Diagnostics Probe (cleanly removable via --strip-diagnostics)
DIAG_PACKAGES=(
  iperf3 mtr-tiny nmap arping bridge-utils lm-sensors nvme-cli
  smartmontools lshw dmidecode htop sysstat jq minicom
  tcpdump pciutils usbutils
)

install_diagnostics_suite() {
  local diag_src="${SCRIPT_DIR}/nulkast-hw-diag.sh"
  local diag_dst="/usr/local/bin/nulkast-hw-diag"
  if [[ -f "$diag_src" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      log "[dry-run] would install ${diag_src} -> ${diag_dst} and enable nulkast-diag.service"
    else
      install -m 0755 "$diag_src" "$diag_dst"
      log "installed ${diag_dst}"
    fi
  fi
  if [[ -x "$diag_dst" || ( "$DRY_RUN" -eq 1 && -f "$diag_src" ) ]]; then
    write_managed_file "/etc/systemd/system/nulkast-diag.service" "0644" "[Unit]
Description=NulKast-FW Dev/Bring-Up Hardware & Network Diagnostics Snapshot
After=network-online.target systemd-networkd.service nulkast-wifi.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${diag_dst} --boot
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"
    systemctl_daemon_reload
    systemctl_enable nulkast-diag.service
  fi
}

strip_diagnostics_suite() {
  log "Stripping all dev/bring-up diagnostics back to lean production footprint..."
  systemctl_disable_now nulkast-diag.service
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] would remove /etc/systemd/system/nulkast-diag.service, /usr/local/bin/nulkast-hw-diag, /var/log/nulkast-diag, /boot/efi/NULKAST-DIAG-REPORT.txt"
    log "[dry-run] would purge dev diagnostic packages: ${DIAG_PACKAGES[*]}"
    return 0
  fi
  rm -f /etc/systemd/system/nulkast-diag.service /usr/local/bin/nulkast-hw-diag /boot/efi/NULKAST-DIAG-REPORT.txt
  rm -rf /var/log/nulkast-diag
  systemctl_daemon_reload
  DEBIAN_FRONTEND=noninteractive apt-get purge -y "${DIAG_PACKAGES[@]}" >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y >/dev/null 2>&1 || true
  log "Diagnostics stripped cleanly! Production firewall footprint verified."
}

# 8. Pin 4x I226-V NICs by MAC + configure systemd-networkd (wan0, br0=lan0+lan1, mgmt0)
configure_hardware_network() {
  local macs=()
  while IFS='|' read -r pci ifname driver mac carrier speed; do
    [[ -n "$mac" && "$mac" != "unknown" ]] && macs+=("$mac")
  done < <(discover_physical_nics)

  if [[ -z "$WAN_MAC" && ${#macs[@]} -ge 1 ]]; then WAN_MAC="${macs[0]}"; fi
  if [[ -z "$LAN0_MAC" && ${#macs[@]} -ge 2 ]]; then LAN0_MAC="${macs[1]}"; fi
  if [[ -z "$LAN1_MAC" && ${#macs[@]} -ge 3 ]]; then LAN1_MAC="${macs[2]}"; fi
  if [[ -z "$MGMT_MAC" && ${#macs[@]} -ge 4 ]]; then MGMT_MAC="${macs[3]}"; fi

  if [[ -z "$WAN_MAC" || -z "$LAN0_MAC" ]]; then
    echo "error: need at least 2 physical Ethernet NICs (or pass --wan-mac/--lan0-mac)" >&2
    show_nics >&2
    exit 1
  fi

  log "MAC-to-port pinning:"
  log "  wan0  -> ${WAN_MAC}"
  log "  lan0  -> ${LAN0_MAC} (bridged into br0)"
  [[ -n "$LAN1_MAC" ]] && log "  lan1  -> ${LAN1_MAC} (bridged into br0)"
  [[ -n "$MGMT_MAC" ]] && log "  mgmt0 -> ${MGMT_MAC} (${MGMT_CIDR} rescue)"

  # Remove temporary staging DHCP catch-all if present
  if [[ "$DRY_RUN" -eq 0 ]]; then
    rm -f /etc/systemd/network/90-staging-dhcp.network
  else
    log "[dry-run] would remove /etc/systemd/network/90-staging-dhcp.network"
  fi

  # Persistent systemd.link MAC pinning (survives kernel/PCI renumbering)
  write_managed_file "/etc/systemd/network/10-wan0.link" "0644" "[Match]
PermanentMACAddress=${WAN_MAC}

[Link]
Name=wan0
Description=Spectrum DOCSIS 3.1 WAN
"
  write_managed_file "/etc/systemd/network/11-lan0.link" "0644" "[Match]
PermanentMACAddress=${LAN0_MAC}

[Link]
Name=lan0
Description=Wired LAN Switch Port
"
  if [[ -n "$LAN1_MAC" ]]; then
    write_managed_file "/etc/systemd/network/12-lan1.link" "0644" "[Match]
PermanentMACAddress=${LAN1_MAC}

[Link]
Name=lan1
Description=Wi-Fi AP Trunk / Secondary LAN Port
"
  fi
  if [[ -n "$MGMT_MAC" ]]; then
    write_managed_file "/etc/systemd/network/13-mgmt0.link" "0644" "[Match]
PermanentMACAddress=${MGMT_MAC}

[Link]
Name=mgmt0
Description=Dedicated Rescue Management Port
"
  fi

  # Bridge br0 (unified L2 home LAN across lan0 + lan1)
  write_managed_file "/etc/systemd/network/20-br0.netdev" "0644" "[NetDev]
Name=br0
Kind=bridge
"
  write_managed_file "/etc/systemd/network/21-br0.network" "0644" "[Match]
Name=br0

[Network]
Address=${LAN_CIDR}
ConfigureWithoutCarrier=yes
"
  write_managed_file "/etc/systemd/network/22-lan-bridge-members.network" "0644" "[Match]
Name=lan0 lan1

[Network]
Bridge=br0
"
  write_managed_file "/etc/systemd/network/20-wan0.network" "0644" "[Match]
Name=wan0

[Network]
DHCP=ipv4
IPv6AcceptRA=no

[DHCPv4]
UseDNS=no
UseDomains=no
RouteMetric=10
"
  if [[ -n "$MGMT_MAC" ]]; then
    write_managed_file "/etc/systemd/network/23-mgmt0.network" "0644" "[Match]
Name=mgmt0

[Network]
Address=${MGMT_CIDR}
ConfigureWithoutCarrier=yes
"
  fi

  # Disable legacy /etc/network/interfaces management of physical NICs if present
  if [[ "$DRY_RUN" -eq 0 && -f /etc/network/interfaces ]]; then
    if ! grep -q 'nulkast-fw managed' /etc/network/interfaces; then
      cp /etc/network/interfaces /etc/network/interfaces.pre-nulkast.bak
      write_managed_file "/etc/network/interfaces" "0644" "# nulkast-fw managed: networking delegated to systemd-networkd
source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback
"
    fi
  fi

  run_cmd systemctl enable systemd-networkd.service >/dev/null 2>&1 || true

  # Seed /etc/nulkast-fw/config.toml only if it doesn't already exist
  if [[ ! -f "$CONFIG_PATH" ]]; then
    local mgmt_line=""
    [[ -n "$MGMT_MAC" ]] && mgmt_line='mgmt = "mgmt0"'
    local lan_ip="${LAN_CIDR%%/*}"
    write_managed_file "$CONFIG_PATH" "0640" "blocked_ips = []
blocked_domains = []
paused_macs = []
allowed_ports = []
static_leases = []
local_hosts = [[\"fw.lan\", \"${lan_ip}\"]]

[interfaces]
wan = \"wan0\"
lan = [\"br0\"]
${mgmt_line}

[dhcp]
enabled = true
range_start = \"${DHCP_START}\"
range_end = \"${DHCP_END}\"
lease_time = \"12h\"
upstream_dns = [\"127.0.0.53\"]
local_domain = \"lan\"

[ids]
enabled = true
mode = \"alert\"
queues = 4
detect_dns_bypass = true
port_scan_threshold = 12

[sqm]
enabled = ${ENABLE_SQM}
download_mbps = ${DL_MBPS}
upload_mbps = ${UL_MBPS}
overhead = \"docsis\"
ifb_dev = \"ifb-dl\"
"
  else
    log "keeping existing ${CONFIG_PATH}"
  fi

  run_cmd systemctl enable nulkast-fw.service >/dev/null 2>&1 || true
  if [[ "$DRY_RUN" -eq 0 && -x "$BIN_DST" ]]; then
    "$BIN_DST" --config "$CONFIG_PATH" --state-dir "$STATE_DIR" render >/dev/null
    "$BIN_DST" --config "$CONFIG_PATH" --state-dir "$STATE_DIR" render --dns >/dev/null
    log "validated rendered nftables and dnsmasq configs successfully"
  fi
}

if [[ "$MODE" == "strip-diagnostics" ]]; then
  strip_diagnostics_suite
  exit 0
fi

log "Starting NulKast-FW installer (mode=${MODE}, dry_run=${DRY_RUN})"
install_binary
configure_kernel
configure_serial_console
configure_ssh_hardening
configure_unattended_upgrades
disable_conflicting_services
configure_unbound_dot
install_systemd_unit
configure_networkd_wait_online
configure_wifi_staging
install_diagnostics_suite

if [[ "$MODE" == "activate" ]]; then
  if [[ "$KEEP_WIFI" -eq 0 ]]; then
    # Disable for next boot without --now so an active staging Wi-Fi SSH session is never dropped mid-script
    run_cmd systemctl disable nulkast-wifi.service >/dev/null 2>&1 || true
    if [[ "$DRY_RUN" -eq 0 ]]; then
      rm -f /etc/systemd/network/91-staging-wifi.network
    else
      log "[dry-run] would disable nulkast-wifi.service and remove 91-staging-wifi.network (use --keep-wifi to retain)"
    fi
  else
    log "keeping staging Wi-Fi active (--keep-wifi)"
  fi
  configure_hardware_network
  log "Activation staged! Reboot the GEEKOM iX12 to apply persistent MAC-pinned interface names (wan0/lan0/lan1/mgmt0 + br0) and start nulkast-fw.service."
  log "Next step: follow /opt/nulkast-fw/scripts/cutover-runbook.md for the Spectrum 2-box cutover."
else
  log "Safe staging complete! Existing LAN networking was NOT altered."
  log "When ready to map ports and cut over, run:"
  log "  sudo /opt/nulkast-fw/scripts/install.sh --show-nics"
  log "  sudo /opt/nulkast-fw/scripts/install.sh --activate"
fi
