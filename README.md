# Airtel Router Monitoring (`airtel-wifi-manager`)

A lightweight, single-binary Rust web application for managing a time-limited Wi-Fi business on an **Airtel Smart Connect Home & Office ODU (`ZLT X17U`, firmware `4.2.12`)** with zero additional hardware.

## Features
- **Customers & Live Expiry Queue:** Track 4h, 12h, Weekly (7d), and Monthly (30d) packages with live ticking countdowns, automatic router `Remarks` tags (`M-John-28Jan`, `4h-Ali-1630`), custom expiry overrides, and one-click WhatsApp renewal links.
- **32-Slot MAC Whitelist Budget:** Distinguishes repeat **Regulars** (keep slot & toggle `Enable` OFF on expiry) from short-session **Walk-ins** (delete slot on expiry) so you never hit the ZLT X17U's 32-entry cap unexpectedly.
- **Strictly Read-Only ZLT X17U Sync:** Connects to `http://192.168.1.1/cgi-bin/http.cgi` (logs in, reads, and logs out cleanly—never modifies router settings) to:
  - Pull `Primary APN` cumulative byte counters (`wan_rx_bytes` / `wan_tx_bytes`).
  - Pull live 2.4 GHz & 5 GHz connected devices with signal strength indicators.
  - Audit the live 32-slot `MAC Filters` whitelist against your customer register and 1-click import existing router slots into your database.
- **Real-Time Multi-Device Sync (SSE):** Server-Sent Events (`/api/events`) push instant updates across your PC and phone browsers, paired with an in-UI **Auto-sync** interval selector (`Off`, `1m`, `3m`, `5m`, `10m`).
- **Dashboard Password / PIN Lock:** Optional `DASHBOARD_PASS` authentication (`HttpOnly` session cookie + brute-force cooldown) so you can safely access the dashboard from your phone over shared Wi-Fi.
- **Profit & 1.1 TB Bandwidth Pace:** Tracks gross sales by package, non-Airtel operating expenses, net profit waterfall, CSV/JSON backups, and daily GB burn vs. the conservative 85% (`935 GB`) monthly pace target.
- **100% Pure-Rust Stack:** `axum` + `tokio` + `redb` (single-file embedded ACID database) + `reqwest` + offline-ready embedded UI. No C SQLite or OpenSSL build dependencies.

---

## Quick Start (Windows)

1. Copy `.env.example` to `.env` and fill in your local settings (never commit `.env`):
   ```env
   BIND_ADDR=127.0.0.1:3000
   DASHBOARD_PASS=
   DB_PATH=wifi_manager.redb
   ROUTER_URL=http://192.168.1.1
   ROUTER_USER=admin
   ROUTER_PASS=your-router-password
   ROUTER_SYNC_INTERVAL_SECS=0
   ```
   *(If a password contains `#` or spaces, wrap it in single quotes: `ROUTER_PASS='my#pass'`.)*

2. Build and run:
   ```powershell
   cargo build --release
   .\target\release\airtel-wifi-manager.exe
   ```
3. Open **http://127.0.0.1:3000** in your browser.
4. **Stopping / Restarting cleanly:** Press **`Ctrl + C`** in PowerShell so `wifi_manager.redb` flushes cleanly before exiting.
5. **Auto-Start on Windows Login (Optional):**
   ```powershell
   .\scripts\install-autostart.ps1
   ```
   *(Remove anytime with `.\scripts\remove-autostart.ps1`.)*

### Intermittent-PC Safeguards (When Your PC Isn't On 24/7)
- **Wake-Up Catch-Up Sync:** Whenever your PC boots or wakes after being offline for 15+ minutes, the app runs one safe read-only router sync and displays a Catch-Up banner listing expired packages and any manual router edits made while away.
- **External-Change Conflict Guard:** If you manually re-enable a customer or update their `Remark` on `192.168.1.1` from your phone while the PC is off, the app detects the edit on wake and **shields that MAC from auto-disable/delete** until you renew them in the DB or dismiss the conflict.
- **5-Minute Freshness Lock:** Snapshots older than 5 minutes are flagged as stale, and **Apply Selected** automatically re-syncs the router first (aborting if unexpected external edits are detected).

### Running on Another Windows PC
The release build compiles to a single standalone `.exe` (~3.2 MB) with no runtime dependencies. Copy just three files into a folder on the other PC:
1. `airtel-wifi-manager.exe`
2. `.env`
3. `wifi_manager.redb` *(or restore/migrate data using **Backup JSON**)*

---

## Access from Your Phone (Over Wi-Fi)

Because the ZLT X17U has no Guest Wi-Fi / client isolation, your customers share the same `192.168.1.x` network. **Always set `DASHBOARD_PASS` before binding to `0.0.0.0`:**

1. Update `.env`:
   ```env
   BIND_ADDR=0.0.0.0:3000
   DASHBOARD_PASS=choose-a-strong-pin-or-password
   ```
2. Restart `airtel-wifi-manager.exe` and allow **Private networks** if Windows Firewall prompts (or allow TCP port `3000` on Private profile).
3. Find your PC's Wi-Fi IPv4 address using `ipconfig` (e.g. `192.168.1.105`) and open `http://192.168.1.105:3000` on your phone.
4. Tap **Add to Home Screen** in your phone browser for an app-like experience.
5. *(Optional)* In the ZLT X17U under `Firewall -> IP MAC Binding`, bind your PC's MAC to a fixed IP so your phone bookmark never changes.

---

## Running Without a Laptop (Android via Termux)

To run the full app—including live `http://192.168.1.1` router sync—directly on an Android phone (or a spare Android phone plugged in near the router):

1. Install **Termux** (from F-Droid or GitHub Releases).
2. Run:
   ```bash
   pkg update && pkg install git rust
   git clone https://github.com/Josh99A/airtel_router_monitoring.git
   cd airtel_router_monitoring
   cp .env.example .env
   nano .env
   cargo build --release
   ./target/release/airtel-wifi-manager
   ```
3. Open **http://127.0.0.1:3000** in Chrome on that phone while connected to your Airtel Wi-Fi.

---

## Keyboard Shortcuts & Router Notes
- **Shortcuts:** `N` = New Sale · `/` = Search customers · `R` = Sync Router · `Esc` = Close drawer
- **Single Admin Session:** The ZLT X17U allows only one admin login at a time. Sign out of `http://192.168.1.1` in your browser before clicking **Sync Router** (and switch **Auto-sync** to `Off` while editing MAC filters manually).
- **Phone Randomized MACs:** Ask weekly/monthly customers to set their phone's Wi-Fi privacy setting for your network to **Phone/Device MAC** so they don't consume multiple whitelist slots.
