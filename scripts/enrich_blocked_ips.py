#!/usr/bin/env python3
"""
Bulk-enrich NulKast-FW blocked IPs/CIDRs with ASN, Country, Registry, Org Name,
and Threat Feed Source using Team Cymru's bulk WHOIS service (whois.cymru.com:43).

Zero third-party dependencies (Python 3 stdlib only). Resolves 1,700+ CIDRs in ~2s.
"""

import json
import os
import socket
import sys
import urllib.request

API_URL = os.environ.get("NULKAST_FW_API", "http://10.100.0.1:8265")
SPAMHAUS_URL = "https://www.spamhaus.org/drop/drop.txt"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"


def fetch_text(url: str, timeout: int = 12) -> str:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "nulkast-fw-enricher/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_feed_set(text: str) -> set[str]:
    out = set()
    for raw in text.splitlines():
        line = raw.split("#")[0].split(";")[0].strip()
        if not line:
            continue
        tok = line.split()[0]
        if tok:
            out.add(tok)
    return out


def cymru_bulk_lookup(cidrs: list[str]) -> dict[str, dict]:
    # Map base IP (strip /prefix) -> list of original CIDRs
    ip_to_cidrs: dict[str, list[str]] = {}
    for c in cidrs:
        base_ip = c.split("/")[0].strip()
        ip_to_cidrs.setdefault(base_ip, []).append(c)

    ips = list(ip_to_cidrs.keys())
    results: dict[str, dict] = {}

    # Query in chunks of 500 to stay super fast and reliable
    for i in range(0, len(ips), 500):
        batch = ips[i : i + 500]
        payload = "begin\nverbose\n" + "\n".join(batch) + "\nend\n"
        with socket.create_connection(("whois.cymru.com", 43), timeout=20) as sock:
            sock.sendall(payload.encode("ascii"))
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        text = b"".join(chunks).decode("utf-8", errors="replace")
        for line in text.splitlines():
            if "|" not in line or line.startswith("AS "):
                continue
            cols = [c.strip() for c in line.split("|")]
            if len(cols) < 7:
                continue
            asn, ip, _bgp, cc, registry, allocated, as_name = cols[:7]
            meta = {
                "asn": f"AS{asn}" if asn and asn != "NA" else "",
                "country": cc if cc and cc != "NA" else "",
                "registry": registry.upper() if registry and registry != "NA" else "",
                "allocated": allocated if allocated and allocated != "NA" else "",
                "org": as_name if as_name and as_name != "NA" else "Unannounced / Hijacked Space",
            }
            for orig in ip_to_cidrs.get(ip, []):
                results[orig] = dict(meta)
    return results


def main() -> int:
    with urllib.request.urlopen(f"{API_URL}/api/v1/rules", timeout=10) as resp:
        rules = json.loads(resp.read().decode("utf-8"))
    blocked_ips = rules.get("blocked_ips", [])
    if not blocked_ips:
        print("No blocked IPs to enrich.")
        return 0

    print(f"Enriching {len(blocked_ips)} blocked IPs/CIDRs via Team Cymru bulk WHOIS...")
    spamhaus = parse_feed_set(fetch_text(SPAMHAUS_URL))
    feodo = parse_feed_set(fetch_text(FEODO_URL))
    enriched = cymru_bulk_lookup(blocked_ips)

    payload: dict[str, dict] = {}
    countries: dict[str, int] = {}
    orgs: dict[str, int] = {}
    for cidr in blocked_ips:
        info = enriched.get(cidr, {"asn": "", "country": "", "registry": "", "allocated": "", "org": "Unknown"})
        if cidr in feodo:
            info["source"] = "Feodo C2"
        elif cidr in spamhaus:
            info["source"] = "Spamhaus DROP"
        else:
            info["source"] = "Manual"
        payload[cidr] = info
        cc = info["country"] or "??"
        countries[cc] = countries.get(cc, 0) + 1
        org = info["org"] or "Unknown"
        orgs[org] = orgs.get(org, 0) + 1

    if "--dry-run" not in sys.argv:
        req = urllib.request.Request(
            f"{API_URL}/api/v1/rules/ip-metadata",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        print(f"Saved metadata to NulKast-FW: {res}")

    top_cc = ", ".join(f"{k}:{v}" for k, v in sorted(countries.items(), key=lambda x: -x[1])[:10])
    print(f"Top countries: {top_cc}")
    print("Top organizations:")
    for org, cnt in sorted(orgs.items(), key=lambda x: -x[1])[:10]:
        print(f"  {cnt:4d}  {org}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
