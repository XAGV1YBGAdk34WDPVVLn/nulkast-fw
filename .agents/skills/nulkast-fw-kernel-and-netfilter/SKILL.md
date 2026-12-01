---
name: nulkast-fw-kernel-and-netfilter
description: >-
  Use this skill when designing, modifying, or debugging NulKast-FW Linux networking in
  /home/user/code/nulkast/nulkast-fw — including atomic nftables generation (delete table + recreate),
  60s dead-man rollback, dnsmasq DHCP/DNS sinkholing, multi-queue NFQUEUE bypass + ct mark flowtable
  fast-path, tc sch_cake DOCSIS SQM with IFB ingress, and GEEKOM iX12 Debian 6.x hardware tuning.
---

# NulKast-FW Kernel, Netfilter & SQM Skill

## Core Invariants
1. **Atomic `nftables` Replacement:** Always emit `table <fam> <name>` + `delete table <fam> <name>` before recreating `inet nulkast_fw` and `ip nulkast_nat`. Never rely on `flush table`, which leaves named set elements (`blocked_ips`, `paused_macs`) stale.
2. **Pre-Validation & Rollback:** Always run `nft -c -f` before `nft -f`, and arm the detached rollback watchdog (`nulkast-fw apply --rollback-secs 60`) on live changes so unconfirmed lockouts self-revert.
3. **`dnsmasq` Ordering & Upstream DoT Resolver:** Always validate with `dnsmasq --test -C <conf>` and include `sinkhole.conf` *after* `local_hosts` so blocked domains (`0.0.0.0`) always take precedence. NEVER use Debian `stubby 0.3.0` (`libgetdns`) on `127.0.0.53:53` — `stubby` emits uncompressed DNS wire responses (~986 bytes for Epic/Akamai/Microsoft CNAME chains), causing `TC=1` (`answers=0`) truncation on non-EDNS UDP queries + intermittent `SERVFAIL` that breaks Fortnite/Xbox login. Always use `unbound` (`1.26+`, `/etc/unbound/unbound.conf.d/nulkast-dot.conf`) with strict `forward-tls-upstream: yes` (`1.1.1.1@853`, `1.0.0.1@853`, `9.9.9.9@853`) and proper RFC 1035 wire compression.
4. **NFQUEUE + Flowtable Fast-Path (Phase 3):** Use `queue num 0-3 bypass` (4 cores on Intel N95, fail-open). Assign `ct mark` on initial handshake (`ct state new` / unmarked) and only offload to `flowtable` after inspection completes.
5. **DOCSIS SQM (`tc sch_cake`, Phase 4):**
   - Egress: `tc qdisc replace dev $WAN root cake bandwidth ${UL}mbit docsis dual-srchost nat diffserv4`
   - Ingress (via `ifb-dl`): `tc qdisc replace dev ifb-dl root cake bandwidth ${DL}mbit docsis dual-dsthost ingress diffserv4`
6. **GEEKOM iX12 Hardware Target:** Stock minimal Debian 13 (never custom kernel), 4× Intel I226-V (`igc`: `wan0`, `lan0` GL.iNet Flint 2 `nulkast-router` 2.5GbE trunk for `br0` + VLAN 20 `br0.20`, `lan1` spare 2.5GbE LAN, `mgmt0` rescue), USB-C UART serial console enabled.
