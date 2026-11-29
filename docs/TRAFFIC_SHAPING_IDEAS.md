# NulKast-FW — Traffic Shaping & Gaming Priority Ideas

> **Status:** Idea / Future Design Note (not enabled beyond baseline CAKE SQM)
> **Hardware Target:** GEEKOM iX12 (`wan0` Spectrum DOCSIS 3.1 — `950 Mbps` down / `35 Mbps` up)

---

## 1. What You Already Have Running Today
`nulkast-fw` **already runs `tc sch_cake` with `diffserv4` + `docsis` overhead compensation** on both egress (`wan0`, `35 Mbps`) and ingress (`ifb-dl`, `950 Mbps`).

Even without custom rules, CAKE already gives you two huge wins automatically:
1. **Anti-Bufferbloat:** Keeps ping flat under load instead of spiking to 200–500 ms during big downloads/uploads.
2. **Sparse-Flow Boost:** Small, frequent packets (online games, Discord voice, SSH, DNS) naturally jump ahead of giant bulk transfers (Steam downloads, torrents, cloud backups).

---

## 2. How Explicit Gaming / App Prioritization Would Work (Zero Bloat)
CAKE's `diffserv4` mode already has **4 built-in priority lanes ("tins")** waiting to be used:

| CAKE Tin | DSCP Mark | Intended Traffic | Behavior Under Congestion |
| :--- | :--- | :--- | :--- |
| **Voice (Highest)** | `ef` (`46`) / `cs5` | Online gaming UDP/TCP, Discord voice, Wi-Fi Calling (`UDP 4500`), SSH | Ultra-low latency, jumps to front of queue (up to 25% of link) |
| **Video (High)** | `af41` (`34`) / `cs4` | Zoom, Teams, FaceTime, game streaming | High priority, smooth jitter (up to 50% of link) |
| **Best Effort (Default)** | `cs0` (`0`) | Normal web browsing, YouTube, TikTok, Work VPN | Standard fair-share |
| **Bulk (Lowest)** | `cs1` (`8`) / `le` | Torrent VPN (`UDP 51820`), Ring/Nest cloud uploads, long transfers (`ct bytes > 50 MB`) | Uses 100% of link when idle, **instantly yields** the moment a game or call starts |

### Why It's Zero Overhead
Instead of running a heavy DPI/QoS daemon, `nftables` simply stamps a 6-bit DSCP tag on matching packets in the kernel before they reach CAKE:
- **Demote bulk traffic (biggest real-world win on a 35 Mbps upload):**
  - Tag `<wireguard-peer>:51820/udp` (WireGuard/torrent tunnel) → `ip dscp set cs1` (Bulk)
  - Tag Ring / Nest Doorbell cloud uploads → `ip dscp set cs1` (Bulk)
  - Optional: Auto-demote any single TCP upload flow after `50 MB` (`ct bytes > 52428800`) → `cs1` (Bulk), so big uploads never choke gaming or voice chat!
- **Promote real-time gaming & voice:**
  - Tag known game/voice ports (e.g., Epic/Valorant/CoD/Discord voice UDP ranges, Wi-Fi Calling `UDP 4500`, `TCP 22` SSH) → `ip dscp set ef` (Voice)
  - *Note:* Destination/port-based DSCP marking works **even for Wi-Fi devices behind Google WiFi NAT** (`10.100.0.71`). Per-device gaming priority (by IP/MAC) works directly for any gaming PC/console plugged into `lan0`.

---

## 3. When Is It Actually Worth Turning On?
- **Skip it for now if:** Your gaming ping and Discord voice already feel rock-solid while others stream, download, or torrent (CAKE's built-in sparse-flow boost is often 90% of the benefit by itself!).
- **Turn it on if:** Your **35 Mbps Spectrum upload** gets saturated by torrenting, Ring/Nest camera uploads, or large cloud backups and you feel latency spikes or rubber-banding in games.

---

## 4. Simple Future UI Concept (On `/sqm`)
If we ever implement this, keep it dead simple — **no complex QoS tables**:
- **3 Simple Toggle Switches on `/sqm`:**
  1. `Gaming & Voice Fast-Lane` *(promotes gaming UDP + Discord voice + Wi-Fi Calling to Voice tin)*
  2. `Background Bulk Demotion` *(demotes WireGuard/torrent + >50 MB uploads to Bulk tin — full speed when idle, yields immediately to games)*
  3. `Priority Devices` *(optional MAC/IP picker for wired gaming PC/console on `lan0`)*
- Live per-tin stats (`Voice / Video / Best Effort / Bulk` packet counts & drops) parsed right from `tc -s qdisc show dev wan0` so you can *see* it working in plain English.
