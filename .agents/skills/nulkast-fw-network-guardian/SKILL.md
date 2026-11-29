---
name: nulkast-fw-network-guardian
description: >-
  Self-learning residential network baseline & anomaly guardian for NulKast-FW
  (http://10.100.0.1:8265). Compares live flows, outside peers, DNS queries, and
  NFQUEUE IDS/IPS alerts against the learned home baseline (baseline.json),
  surfaces real anomalies and new trackers, proposes evidence-backed allow/block/Suricata
  rules, and persists user-confirmed decisions over time.
---

# NulKast-FW Network Guardian Skill

## Core Principles (Human-in-the-Loop Safety)
1. **Never blindly block unknown home traffic:** Only auto-block verified public threat feeds (Spamhaus DROP, Abuse.ch Feodo C2) when explicitly requested. For any new IP, port, or domain seen on the home network, investigate first (RDAP/PTR/TLS cert/DNS context) and **ask the user** before blocking.
2. **Learn & persist every decision:** Whenever the user confirms a service is legitimate (e.g., work VPN, WireGuard tunnel, gaming, TikTok) or malicious/unwanted (e.g., Smart TV ACR, ad tracker), update `baseline.json` in this skill folder so future audits never nag about known-good services.
3. **Protect critical household services:** Always check `baseline.json` (`allowlisted_peers`, `allowlisted_domains`, `protected_protocols`) before recommending any IP/domain block or Suricata `drop` rule.

## Routine Audit Workflow
1. Run the deterministic baseline-diff audit script in compact mode first (pure Python stdlib, ~5-10 lines output, hits REST API `http://10.100.0.1:8265` with zero LLM token waste):
   ```bash
   python3 /home/user/code/nulkast/nulkast-fw/.agents/skills/nulkast-fw-network-guardian/scripts/guardian_audit.py --compact
   ```
   *(Drop `--compact` only when drilling into full details.)*
2. For any **flagged unknown external peer** (high upload, rare port, or inbound):
   - Check reverse DNS (`getent hosts <ip>`), ARIN RDAP (`https://rdap.arin.net/registry/ip/<ip>`), and TLS certificate subject/issuer if applicable before reporting.
3. Present a concise, prioritized digest:
   - **Critical (Immediate Review):** Any `inbound` external peer, >1 `wan0` L2 neighbor, or non-`dns_bypass` IDS/IPS alert (`ja4_malware`, `suricata_port`, `suricata_tls`, `port_scan`).
   - **Anomalies (Needs Confirmation):** New high-upload or non-standard-port outside peers not in `baseline.json`.
   - **Tracker Hygiene:** Newly observed ad/telemetry/ACR domains not yet in `blocked_domains`.
4. After the user approves:
   - Apply approved blocks via `POST http://10.100.0.1:8265/api/v1/feeds/import` or `POST /api/v1/ids/custom-rules`.
   - Record approved allowlists or blocks into `baseline.json` with a short `reason` and `learned_on` date.
