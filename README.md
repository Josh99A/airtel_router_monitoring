# Airtel Wi-Fi Manager (ZLT X17U Edition)

A lightweight, single-binary Rust web application for managing a time-limited Wi-Fi business on an **Airtel Smart Connect Home & Office ODU (`ZLT X17U`, firmware `4.2.12`)** with zero additional hardware.

## Features
- **Customers & Expiry Queue:** Track 4h, 12h, Weekly (7d), and Monthly (30d) packages with live expiry countdowns, automatic `Remarks` labels (`M-John-28Jan`, `4h-Ali-4:30pm`), and one-click WhatsApp renewal links.
- **32-Slot MAC Whitelist Budget:** Distinguishes repeat **Regulars** (keep slot & toggle OFF on expiry) from short-term **Walk-ins** (delete slot on expiry) so you never hit the ZLT X17U's 32-entry cap unexpectedly.
- **Read-Only ZLT X17U Sync:** Connects to `http://192.168.1.1/cgi-bin/http.cgi` (strictly read-only—logs in, reads, and logs out cleanly) to:
  - Pull `Primary APN` cumulative byte counters (`wan_rx_bytes` / `wan_tx_bytes`).
  - Pull live 2.4 GHz & 5 GHz connected devices (`dhcp_list_info`, `wlan24g_wifi_info`, `wlan5g_wifi_info`).
  - Audit the live 32-slot `MAC Filters` whitelist against your customer database to flag expired-but-enabled devices, paid-but-missing devices, and unknown router slots.
- **Profit & 1.1 TB Bandwidth Pace:** Tracks gross sales by package, non-Airtel operating expenses, true net profit, and daily GB burn vs. the conservative 85% (`935 GB`) monthly target.
- **100% Pure-Rust Stack:** `axum` + `tokio` + `redb` (single-file ACID database) + `reqwest` + offline-ready embedded web UI. Compiles cleanly on Windows using the lightweight `stable-x86_64-pc-windows-gnu` toolchain with **no Visual Studio Build Tools** required.

## Quick Start
1. Copy `.env.example` to `.env` and fill in `ROUTER_USER` / `ROUTER_PASS` if you want router sync enabled.
2. Run in development or build a standalone `.exe`:
   ```powershell
   cargo run --release
   ```
3. Open `http://127.0.0.1:3000` in your browser.
