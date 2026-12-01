# NulKast-FW

A lean, modular, self-built Debian Linux home firewall, IDS/IPS, and SQM traffic shaper written in **Rust** (single binary, zero GC pauses, ~20 MB RSS), designed for the **GEEKOM iX12** (Intel N95, 8 GB DDR5, 4× Intel I226-V 2.5GbE) and paired with [**`nulkast-router`**](https://github.com/XAGV1YBGAdk34WDPVVLn/nulkast-router) (GL.iNet Flint 2 / `GL-MT6000` OpenWrt Dumb AP).

- **Status:** **Production Live** — Phases 0–5 + IoT VLAN 20 (`br0.20`) + Unbound DoT + Offline MAC OUI & Per-Device Inspector + Fail-Open AP Telemetry + `nulkast-fw-analytics` Parquet export
- **Architecture & Roadmap:** See [PLAN.md](./PLAN.md) & [HARDWARE_MAP.md](./HARDWARE_MAP.md)
- **Stack:** Stock Minimal Debian 13 · Rust (`nulkast-fw`) · `nftables` · `dnsmasq` + `unbound` (DoT) · `NFQUEUE` SNI/JA4 inspector · `tc CAKE` DOCSIS SQM · SQLite WAL
