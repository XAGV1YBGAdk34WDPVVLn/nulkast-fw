#!/usr/bin/env python3
"""Deterministic home-network baseline & anomaly audit for NulKast-FW."""

import ipaddress
import json
import os
import sys
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
BASELINE_PATH = BASE_DIR / "baseline.json"


def fetch_json(base_url: str, path: str):
    with urllib.request.urlopen(f"{base_url}{path}", timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def ip_in_allowlist(ip_str: str, allowlisted_peers: list) -> dict | None:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    for entry in allowlisted_peers:
        try:
            net = ipaddress.ip_network(entry["cidr"], strict=False)
            if addr in net:
                return entry
        except ValueError:
            continue
    return None


def domain_in_set(domain: str, blocked_set: set[str]) -> bool:
    d = domain.lower().strip(".")
    if d in blocked_set:
        return True
    parts = d.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in blocked_set:
            return True
    return False


def domain_in_allowlist(domain: str, allowlisted_domains: list) -> bool:
    d = domain.lower().strip(".")
    for entry in allowlisted_domains:
        suf = entry["suffix"].lower().strip(".")
        if d == suf or d.endswith("." + suf):
            return True
    return False


def fmt_bytes(n: int) -> str:
    if n >= 1073741824:
        return f"{n / 1073741824:.2f} GB"
    if n >= 1048576:
        return f"{n / 1048576:.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def main() -> int:
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    api_url = os.environ.get("NULKAST_FW_API", baseline["firewall"]["api_url"])

    status = fetch_json(api_url, "/api/v1/status")
    peers = fetch_json(api_url, "/api/v1/network/peers")
    ids = fetch_json(api_url, "/api/v1/ids/status")
    rules = fetch_json(api_url, "/api/v1/rules")
    alerts = fetch_json(api_url, "/api/v1/alerts?limit=200")
    dns_q = fetch_json(api_url, "/api/v1/dns/queries?limit=500")

    allow_ports = set(baseline.get("allowlisted_ports", []))
    allow_peers = baseline.get("allowlisted_peers", [])
    allow_doms = baseline.get("allowlisted_domains", [])
    tracker_kws = [k.lower() for k in baseline.get("tracker_keywords", [])]
    high_tx = int(baseline.get("thresholds", {}).get("high_upload_bytes", 10_485_760))
    blocked_domains = {d.lower() for d in rules.get("blocked_domains", [])}

    compact = "--compact" in sys.argv
    if not compact:
        print("=== NULKAST-FW NETWORK GUARDIAN AUDIT ===")
        print(
            f"Mode: IDS={ids['mode'].upper()} | Suricata={ids['suricata_rules']} | JA4={ids['ja4_rules']} | "
            f"Blocked IPs={status['blocked_ips']} | Blocked Domains={status['blocked_domains']}"
        )
        print(
            f"Inside Devices: {len(peers['inside'])} | Outside Peers: {len(peers['outside_peers'])} | "
            f"WAN Drops: {peers['wan_drops']['wan_input_packets']} pkts ({fmt_bytes(peers['wan_drops']['wan_input_bytes'])})"
        )

    # 1. Critical checks
    inbound = [p for p in peers["outside_peers"] if p["direction"] == "inbound"]
    wan_neighs = peers.get("wan_neighbors", [])
    non_bypass_alerts = [a for a in alerts if a.get("category") != "dns_bypass"]

    if not compact:
        print("\n--- [1] CRITICAL CHECKS ---")
        if inbound:
            print(f"  [!] INBOUND EXTERNAL PEERS DETECTED: {len(inbound)}")
            for p in inbound[:10]:
                print(f"      {p['ip']} ports={p['ports']} flows={p['active_flows']}")
        else:
            print("  [OK] 0 inbound external peers")

        if len(wan_neighs) > 1:
            print(f"  [!] MULTIPLE WAN L2 NEIGHBORS: {wan_neighs}")
        else:
            print(f"  [OK] WAN L2 neighbors: {len(wan_neighs)} ({wan_neighs[0]['ip'] if wan_neighs else 'none'})")

        if non_bypass_alerts:
            print(f"  [!] RECENT IDS/IPS ALERTS (non-dns_bypass): {len(non_bypass_alerts)}")
            for a in non_bypass_alerts[:10]:
                print(f"      [{a['category']}/{a['action']}] {a['src_ip']} -> {a['dst_ip']}:{a['dst_port']} {a['indicator']} ({a['detail']})")
        else:
            print("  [OK] 0 malware/port-scan/Suricata IDS alerts in last 200 events")

    # 2. Unknown outside peers (rare ports or high upload, excluding learned baseline)
    flagged = []
    for p in peers["outside_peers"]:
        if ip_in_allowlist(p["ip"], allow_peers):
            continue
        rare_ports = [pt for pt in p.get("ports", []) if pt not in allow_ports]
        is_high_tx = int(p.get("bytes_tx", 0)) >= high_tx
        if rare_ports or is_high_tx:
            flagged.append((p, rare_ports, is_high_tx))

    if not compact:
        print("\n--- [2] ANOMALOUS / UNCLASSIFIED OUTSIDE PEERS ---")
        if not flagged:
            print("  [OK] No unclassified high-upload or rare-port peers")
        else:
            for p, rare, htx in flagged[:15]:
                reasons = []
                if htx:
                    reasons.append(f"high_upload={fmt_bytes(p['bytes_tx'])}")
                if rare:
                    reasons.append(f"rare_ports={rare}")
                print(
                    f"  [?] {p['ip']} proto={p['protocols']} ports={p['ports']} "
                    f"flows={p['active_flows']} tx={fmt_bytes(p['bytes_tx'])} rx={fmt_bytes(p['bytes_rx'])} ({', '.join(reasons)})"
                )

    # 3. Newly observed tracker/telemetry domains not yet blocked
    cand_counts: dict[str, int] = {}
    for q in dns_q:
        dom = str(q.get("domain", "")).lower()
        if not dom or domain_in_set(dom, blocked_domains) or domain_in_allowlist(dom, allow_doms):
            continue
        if any(kw in dom for kw in tracker_kws):
            cand_counts[dom] = cand_counts.get(dom, 0) + 1

    if "--compact" in sys.argv:
        # Ultra-low-token output for LLM/scheduled runs: only emit deltas.
        print(
            f"GUARDIAN | IDS={ids['mode'].upper()} rules={ids['suricata_rules']}/{ids['ja4_rules']} "
            f"blocked={status['blocked_ips']}ip/{status['blocked_domains']}dom "
            f"peers={len(peers['outside_peers'])} inbound={len(inbound)} wan_drops={peers['wan_drops']['wan_input_packets']}"
        )
        if inbound:
            print("INBOUND:", ", ".join(f"{p['ip']}:{p['ports']}" for p in inbound[:5]))
        if len(wan_neighs) > 1:
            print("WAN_NEIGH_WARN:", len(wan_neighs))
        if non_bypass_alerts:
            # Deduplicate by (category, indicator)
            seen = {}
            for a in non_bypass_alerts:
                k = f"{a['category']}:{a['indicator']}"
                seen[k] = seen.get(k, 0) + 1
            top = ", ".join(f"{k}({v})" for k, v in sorted(seen.items(), key=lambda x: -x[1])[:5])
            print("IDS_ALERTS:", top)
        if flagged:
            top_p = ", ".join(
                f"{p['ip']}({p['ports']},tx={fmt_bytes(p['bytes_tx'])})" for p, _, _ in flagged[:8]
            )
            print("ANOMALOUS_PEERS:", top_p)
        if cand_counts:
            top_d = ", ".join(f"{d}({c})" for d, c in sorted(cand_counts.items(), key=lambda x: -x[1])[:8])
            print("NEW_TRACKERS:", top_d)
        if not inbound and len(wan_neighs) <= 1 and not flagged and not cand_counts:
            print("STATUS: ALL CLEAR (0 anomalies, 0 new trackers)")
        return 0

    print("\n--- [3] CANDIDATE TRACKER / TELEMETRY DOMAINS (NOT YET BLOCKED) ---")
    if not cand_counts:
        print("  [OK] No new unblocked tracker/telemetry domains in recent 500 queries")
    else:
        for dom, cnt in sorted(cand_counts.items(), key=lambda x: -x[1])[:15]:
            print(f"  [+] {dom} ({cnt} queries)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
