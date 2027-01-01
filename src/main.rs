mod alerts;
mod api;
mod audit;
mod auth;
mod db;
mod models;
mod planner;
mod router_zlt;

use alerts::{evaluate_alerts_tick, run_auto_expiry_sweep, TelegramConfig};
use api::{build_router, check_wakeup_catchup, run_router_sync, AppState};
use auth::AuthManager;
use db::Store;
use router_zlt::RouterConfig;
use std::env;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex};
use tracing::{error, info, warn};

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "airtel_wifi_manager=info".to_string()),
        )
        .init();

    let bind_addr: SocketAddr = env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:3000".to_string())
        .parse()
        .expect("Invalid BIND_ADDR (expected host:port, e.g. 127.0.0.1:3000)");

    let lan_exposed = !bind_addr.ip().is_loopback();
    let dashboard_pass = env::var("DASHBOARD_PASS").unwrap_or_default();
    let auth = AuthManager::new(dashboard_pass, lan_exposed);

    if lan_exposed && !auth.is_enabled() {
        warn!(
            "SECURITY WARNING: BIND_ADDR={} exposes the dashboard to your Wi-Fi LAN without DASHBOARD_PASS set in .env!",
            bind_addr
        );
    }

    let db_path = env::var("DB_PATH").unwrap_or_else(|_| "wifi_manager.redb".to_string());
    let store = Store::open(&db_path).expect("Failed to open embedded redb database");

    let router_cfg = RouterConfig {
        url: env::var("ROUTER_URL").unwrap_or_else(|_| "http://192.168.1.1".to_string()),
        username: env::var("ROUTER_USER").unwrap_or_else(|_| "admin".to_string()),
        password: env::var("ROUTER_PASS").unwrap_or_default(),
    };

    let telegram_cfg = TelegramConfig {
        bot_token: env::var("TELEGRAM_BOT_TOKEN").unwrap_or_default(),
        chat_id: env::var("TELEGRAM_CHAT_ID").unwrap_or_default(),
    };

    let sync_interval_secs: u64 = env::var("ROUTER_SYNC_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let (events_tx, _) = broadcast::channel::<String>(64);
    let auto_sync_secs = Arc::new(AtomicU64::new(sync_interval_secs));

    let state = AppState {
        store,
        router_cfg: router_cfg.clone(),
        telegram_cfg: telegram_cfg.clone(),
        auth,
        sync_lock: Arc::new(Mutex::new(())),
        events_tx,
        auto_sync_secs: auto_sync_secs.clone(),
    };

    // 1. Dynamic background read-only ZLT X17U sync loop
    {
        let bg_state = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            let mut last_run = Instant::now();
            loop {
                ticker.tick().await;
                let interval = bg_state.auto_sync_secs.load(Ordering::Relaxed);
                if interval == 0 || !bg_state.router_cfg.is_configured() {
                    continue;
                }
                if last_run.elapsed() >= Duration::from_secs(interval) {
                    last_run = Instant::now();
                    match run_router_sync(&bg_state).await {
                        Ok(snap) if snap.ok => info!(
                            "Auto-sync ok: {} clients online, {}/32 whitelist, {:.2} GB APN total",
                            snap.connected_devices.len(),
                            snap.whitelist_count,
                            snap.apn_total_gb
                        ),
                        Ok(snap) => warn!("Auto-sync reported error: {:?}", snap.error),
                        Err(e) => error!("Auto-sync failed: {}", e),
                    }
                }
            }
        });
    }

    // 2. Wake-up Catch-Up, Alerts & Batched Auto-Expiry background loop (checks every 60s)
    {
        let alert_state = state.clone();
        tokio::spawn(async move {
            // Check immediately on boot if PC was offline >= 15 mins (runs 1 safe read-only sync)
            let woke_on_boot = check_wakeup_catchup(&alert_state).await;
            if woke_on_boot {
                info!("Startup catch-up check completed after offline period");
            }

            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            let mut last_expiry_sweep = Instant::now();
            loop {
                ticker.tick().await;

                // Also detect sleep/hibernate gaps while process stayed open
                if check_wakeup_catchup(&alert_state).await {
                    info!("Wake-from-sleep catch-up sync completed — delaying auto-expiry one full cycle");
                    last_expiry_sweep = Instant::now();
                    continue;
                }

                evaluate_alerts_tick(&alert_state).await;

                if let Ok(settings) = alert_state.store.get_settings() {
                    if settings.auto_expiry_enabled {
                        let interval_secs = settings.auto_expiry_interval_mins.max(5) * 60;
                        if last_expiry_sweep.elapsed() >= Duration::from_secs(interval_secs) {
                            last_expiry_sweep = Instant::now();
                            run_auto_expiry_sweep(&alert_state).await;
                        }
                    }
                }
            }
        });
    }

    let app = build_router(state);
    info!("Airtel Wi-Fi Manager running at http://{}", bind_addr);
    info!("Database file: {}", db_path);
    if telegram_cfg.is_configured() {
        info!("Telegram push alerts configured");
    }
    if lan_exposed {
        info!(
            "LAN access enabled (open http://<this-PC-IP>:{} on your phone)",
            bind_addr.port()
        );
    }

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("Failed to bind TCP listener");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("Server error");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("Shutting down Airtel Wi-Fi Manager...");
}
