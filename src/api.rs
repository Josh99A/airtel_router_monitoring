use crate::alerts::{dispatch_alert, TelegramConfig};
use crate::audit::compute_whitelist_audit;
use crate::auth::{
    require_auth_middleware, session_clear_cookie_header, session_set_cookie_header, AuthManager,
};
use crate::db::Store;
use crate::models::{
    normalize_mac, AlertRecord, BandwidthLog, BusinessSettings, CatchUpSummary, Customer,
    CustomerType, Expense, ExternalConflict, RouterSnapshot, RouterWriteAction,
    RouterWriteActionKind, RouterWriteLogEntry, RouterWritePlan, Sale, WhitelistAudit,
};
use crate::planner::{build_router_write_plan, detect_external_router_changes};
use crate::router_zlt::{RouterConfig, ZltClient};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Json, Router,
};
use chrono::{Datelike, Duration, Local, Utc};
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;
use tokio::sync::{broadcast, Mutex};
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("ui/index.html");

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub router_cfg: RouterConfig,
    pub telegram_cfg: TelegramConfig,
    pub auth: AuthManager,
    pub sync_lock: Arc<Mutex<()>>,
    pub events_tx: broadcast::Sender<String>,
    pub auto_sync_secs: Arc<AtomicU64>,
}

impl AppState {
    pub fn notify(&self, kind: &str) {
        let _ = self.events_tx.send(kind.to_string());
    }
}

pub fn build_router(state: AppState) -> Router {
    let auth_state = state.auth.clone();
    Router::new()
        .route("/", get(serve_index))
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/events", get(sse_events))
        .route("/api/dashboard", get(get_dashboard))
        .route("/api/customers", get(list_customers).post(create_customer))
        .route(
            "/api/customers/:id",
            put(update_customer).delete(delete_customer),
        )
        .route("/api/sales", get(list_sales).post(record_sale))
        .route("/api/expenses", get(list_expenses).post(create_expense))
        .route("/api/expenses/:id", delete(delete_expense))
        .route(
            "/api/bandwidth",
            get(list_bandwidth).post(create_bandwidth_log),
        )
        .route("/api/settings", get(get_settings).put(update_settings))
        .route(
            "/api/settings/protected-macs/toggle",
            post(toggle_protected_mac),
        )
        .route("/api/router/sync", post(trigger_router_sync))
        .route("/api/router/apply", post(apply_router_plan))
        .route("/api/router/mac-action", post(direct_mac_action))
        .route("/api/router/auto-sync", put(set_auto_sync))
        .route("/api/router/conflicts/dismiss", post(dismiss_conflict))
        .route("/api/catchup/dismiss", post(dismiss_catchup))
        .route("/api/alerts/test", post(send_test_alert))
        .route("/api/admin/reset-db", post(reset_database))
        .route("/api/export/json", get(export_json))
        .route("/api/export/sales.csv", get(export_sales_csv))
        .layer(middleware::from_fn_with_state(
            auth_state,
            require_auth_middleware,
        ))
        .with_state(state)
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

/* ---------- Auth Endpoints ---------- */

async fn auth_status(State(state): State<AppState>, headers: HeaderMap) -> Json<serde_json::Value> {
    let authenticated = state.auth.is_request_authenticated(&headers).await;
    Json(serde_json::json!({
        "auth_enabled": state.auth.is_enabled(),
        "authenticated": authenticated,
        "lan_exposed": state.auth.lan_exposed
    }))
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

async fn auth_login(State(state): State<AppState>, Json(req): Json<LoginReq>) -> Response {
    match state.auth.verify_and_create_session(&req.password).await {
        Ok(token) => {
            if token.is_empty() {
                Json(serde_json::json!({ "ok": true })).into_response()
            } else {
                (
                    [(header::SET_COOKIE, session_set_cookie_header(&token))],
                    Json(serde_json::json!({ "ok": true })),
                )
                    .into_response()
            }
        }
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn auth_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    state.auth.revoke_from_headers(&headers).await;
    (
        [(header::SET_COOKIE, session_clear_cookie_header())],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

/* ---------- Server-Sent Events (Real-Time Push) ---------- */

async fn sse_events(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    let ev = if let Some(json_payload) = msg.strip_prefix("alert:") {
                        Event::default().event("alert").data(json_payload.to_string())
                    } else {
                        Event::default().event("update").data(msg)
                    };
                    return Some((Ok(ev), rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let ev = Event::default().event("update").data("refresh");
                    return Some((Ok(ev), rx));
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(StdDuration::from_secs(20))
            .text("ping"),
    )
}

/* ---------- Helpers ---------- */

fn internal_err(msg: String) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": msg })),
    )
}

fn bad_request(msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
}

#[derive(Serialize)]
struct CustomerView {
    #[serde(flatten)]
    customer: Customer,
    status: String,
    suggested_remark: String,
    minutes_remaining: Option<i64>,
    whatsapp_url: Option<String>,
    /// "enabled" | "disabled" | "missing" | "unknown"
    router_state: String,
    router_remark: Option<String>,
    online_now: bool,
    online_band: Option<String>,
}

#[derive(Serialize)]
struct PackageSummary {
    code: String,
    label: String,
    count: usize,
    total_ugx: i64,
}

#[derive(Serialize)]
struct DashboardResponse {
    now_utc: chrono::DateTime<Utc>,
    settings: BusinessSettings,
    router_configured: bool,
    telegram_configured: bool,
    auth_enabled: bool,
    lan_exposed: bool,
    auto_sync_secs: u64,
    kpis: DashboardKpis,
    customers: Vec<CustomerView>,
    recent_sales: Vec<Sale>,
    package_breakdown: Vec<PackageSummary>,
    expenses: Vec<Expense>,
    bandwidth_logs: Vec<BandwidthLog>,
    router_snapshot: Option<RouterSnapshot>,
    snapshot_age_secs: Option<i64>,
    snapshot_is_stale: bool,
    whitelist_audit: Option<WhitelistAudit>,
    write_plan: Option<RouterWritePlan>,
    write_logs: Vec<RouterWriteLogEntry>,
    alerts: Vec<AlertRecord>,
    catchup: Option<CatchUpSummary>,
    external_conflicts: Vec<ExternalConflict>,
}

#[derive(Serialize)]
struct DashboardKpis {
    active_customers: usize,
    expiring_soon: usize,
    expired_customers: usize,
    regular_count: usize,
    walkin_count: usize,
    db_tracked_slots: usize,
    router_slots_used: Option<usize>,
    whitelist_slot_limit: usize,
    month_gross_sales_ugx: i64,
    month_other_expenses_ugx: i64,
    month_airtel_cost_ugx: i64,
    month_net_profit_ugx: i64,
    revenue_target_ugx: i64,
    target_budget_gb: f64,
    day_of_month: u32,
    expected_pace_gb: f64,
    latest_recorded_gb: Option<f64>,
}

fn format_whatsapp_url(phone: &str, country_code: &str, name: &str) -> Option<String> {
    let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 9 {
        return None;
    }
    let intl = if digits.starts_with(country_code) {
        digits
    } else if let Some(stripped) = digits.strip_prefix('0') {
        format!("{country_code}{stripped}")
    } else {
        format!("{country_code}{digits}")
    };
    let msg = format!(
        "Hello {}, your Wi-Fi package is expiring soon. Reply to renew your connection!",
        name.trim()
    );
    let encoded: String = msg
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b' ' => "%20".to_string(),
            _ => format!("%{:02X}", b),
        })
        .collect();
    Some(format!("https://wa.me/{intl}?text={encoded}"))
}

async fn get_dashboard(
    State(state): State<AppState>,
) -> Result<Json<DashboardResponse>, (StatusCode, Json<serde_json::Value>)> {
    let now = Utc::now();
    let local_now = Local::now();
    let cur_year = local_now.year();
    let cur_month = local_now.month();

    let settings = state.store.get_settings().map_err(internal_err)?;
    let customers = state.store.list_customers().map_err(internal_err)?;
    let sales = state.store.list_sales().map_err(internal_err)?;
    let expenses = state.store.list_expenses().map_err(internal_err)?;
    let bandwidth_logs = state.store.list_bandwidth_logs().map_err(internal_err)?;
    let router_snapshot = state.store.get_router_snapshot().map_err(internal_err)?;
    let write_logs = state.store.list_write_logs().map_err(internal_err)?;
    let alerts = state.store.list_alerts().map_err(internal_err)?;
    let catchup = state
        .store
        .get_catchup()
        .map_err(internal_err)?
        .filter(|c| !c.dismissed);
    let conflict_map = state.store.get_external_conflicts().map_err(internal_err)?;
    let mut external_conflicts: Vec<ExternalConflict> = conflict_map.values().cloned().collect();
    external_conflicts.sort_by(|a, b| b.detected_at.cmp(&a.detected_at));

    let mut active_customers = 0usize;
    let mut expiring_soon = 0usize;
    let mut expired_customers = 0usize;
    let mut regular_count = 0usize;
    let mut walkin_count = 0usize;

    let mut router_rule_by_mac: HashMap<String, (bool, String)> = HashMap::new();
    let mut online_by_mac: HashMap<String, String> = HashMap::new();
    let has_valid_snap = router_snapshot.as_ref().map(|s| s.ok).unwrap_or(false);
    if let Some(snap) = router_snapshot.as_ref().filter(|s| s.ok) {
        for r in &snap.whitelist_rules {
            router_rule_by_mac.insert(normalize_mac(&r.mac), (r.enable_rule, r.remark.clone()));
        }
        for d in &snap.connected_devices {
            online_by_mac.insert(normalize_mac(&d.mac), d.band.clone());
        }
    }

    let customer_views: Vec<CustomerView> = customers
        .iter()
        .map(|c| {
            match c.customer_type {
                CustomerType::Regular => regular_count += 1,
                CustomerType::WalkIn => walkin_count += 1,
            }
            let (status, mins_left) = match c.expires_at {
                Some(exp) if exp > now => {
                    active_customers += 1;
                    let mins = (exp - now).num_minutes();
                    if c.is_expiring_soon_at(now) {
                        expiring_soon += 1;
                        ("expiring_soon".to_string(), Some(mins))
                    } else {
                        ("active".to_string(), Some(mins))
                    }
                }
                Some(exp) => {
                    expired_customers += 1;
                    ("expired".to_string(), Some((exp - now).num_minutes()))
                }
                None => ("unpaid".to_string(), None),
            };
            let norm_mac = normalize_mac(&c.mac);
            let (router_state, router_remark) = if !has_valid_snap {
                ("unknown".to_string(), None)
            } else if let Some((en, rem)) = router_rule_by_mac.get(&norm_mac) {
                (
                    if *en { "enabled" } else { "disabled" }.to_string(),
                    Some(rem.clone()),
                )
            } else {
                ("missing".to_string(), None)
            };
            let online_band = online_by_mac.get(&norm_mac).cloned();
            let online_now = online_band.is_some();

            CustomerView {
                suggested_remark: c.suggested_remark(),
                whatsapp_url: format_whatsapp_url(
                    &c.phone,
                    &settings.whatsapp_country_code,
                    &c.name,
                ),
                customer: c.clone(),
                status,
                minutes_remaining: mins_left,
                router_state,
                router_remark,
                online_now,
                online_band,
            }
        })
        .collect();

    let mut month_gross_sales_ugx = 0i64;
    let mut pkg_map: HashMap<String, PackageSummary> = HashMap::new();
    for s in &sales {
        let local_paid = s.paid_at.with_timezone(&Local);
        if local_paid.year() == cur_year && local_paid.month() == cur_month {
            month_gross_sales_ugx += s.amount_ugx;
            let entry = pkg_map
                .entry(s.package_code.clone())
                .or_insert_with(|| PackageSummary {
                    code: s.package_code.clone(),
                    label: s.package_label.clone(),
                    count: 0,
                    total_ugx: 0,
                });
            entry.count += 1;
            entry.total_ugx += s.amount_ugx;
        }
    }
    let mut package_breakdown: Vec<PackageSummary> = pkg_map.into_values().collect();
    package_breakdown.sort_by(|a, b| b.total_ugx.cmp(&a.total_ugx));

    let month_other_expenses_ugx: i64 = expenses
        .iter()
        .filter(|e| {
            let d = e.incurred_at.with_timezone(&Local);
            d.year() == cur_year && d.month() == cur_month
        })
        .map(|e| e.amount_ugx)
        .sum();

    let month_net_profit_ugx =
        month_gross_sales_ugx - settings.airtel_monthly_cost_ugx - month_other_expenses_ugx;

    let target_budget_gb = settings.monthly_allowance_gb * (settings.target_usage_pct / 100.0);
    let day_of_month = local_now.day().min(30);
    let expected_pace_gb = (target_budget_gb / 30.0) * (day_of_month as f64);
    let latest_recorded_gb = bandwidth_logs.first().map(|b| b.total_gb);

    let whitelist_audit = router_snapshot
        .as_ref()
        .filter(|s| s.ok)
        .map(|s| compute_whitelist_audit(&customers, s, now));

    let write_plan = router_snapshot
        .as_ref()
        .map(|s| build_router_write_plan(&customers, s, &settings, &conflict_map, now, false));

    let snapshot_age_secs = router_snapshot
        .as_ref()
        .filter(|s| s.ok)
        .map(|s| (now - s.synced_at).num_seconds().max(0));
    let snapshot_is_stale = snapshot_age_secs.map(|s| s > 300).unwrap_or(false);

    let router_slots_used = router_snapshot
        .as_ref()
        .filter(|s| s.ok)
        .map(|s| s.whitelist_count);

    let kpis = DashboardKpis {
        active_customers,
        expiring_soon,
        expired_customers,
        regular_count,
        walkin_count,
        db_tracked_slots: customers.len(),
        router_slots_used,
        whitelist_slot_limit: settings.whitelist_slot_limit,
        month_gross_sales_ugx,
        month_other_expenses_ugx,
        month_airtel_cost_ugx: settings.airtel_monthly_cost_ugx,
        month_net_profit_ugx,
        revenue_target_ugx: settings.monthly_revenue_target_ugx,
        target_budget_gb,
        day_of_month,
        expected_pace_gb,
        latest_recorded_gb,
    };

    Ok(Json(DashboardResponse {
        now_utc: now,
        settings,
        router_configured: state.router_cfg.is_configured(),
        telegram_configured: state.telegram_cfg.is_configured(),
        auth_enabled: state.auth.is_enabled(),
        lan_exposed: state.auth.lan_exposed,
        auto_sync_secs: state.auto_sync_secs.load(Ordering::Relaxed),
        kpis,
        customers: customer_views,
        recent_sales: sales.into_iter().take(50).collect(),
        package_breakdown,
        expenses,
        bandwidth_logs: bandwidth_logs.into_iter().take(60).collect(),
        router_snapshot,
        snapshot_age_secs,
        snapshot_is_stale,
        whitelist_audit,
        write_plan,
        write_logs: write_logs.into_iter().take(30).collect(),
        alerts: alerts.into_iter().take(30).collect(),
        catchup,
        external_conflicts,
    }))
}

async fn list_customers(
    State(state): State<AppState>,
) -> Result<Json<Vec<Customer>>, (StatusCode, Json<serde_json::Value>)> {
    state
        .store
        .list_customers()
        .map(Json)
        .map_err(internal_err)
}

#[derive(Deserialize)]
struct UpsertCustomerReq {
    name: String,
    #[serde(default)]
    phone: String,
    mac: String,
    #[serde(default)]
    customer_type: CustomerType,
    #[serde(default)]
    notes: String,
    package_code: Option<String>,
    payment_method: Option<String>,
    custom_amount_ugx: Option<i64>,
    expires_at: Option<chrono::DateTime<Utc>>,
    #[serde(default)]
    push_to_router: bool,
}

async fn create_customer(
    State(state): State<AppState>,
    Json(req): Json<UpsertCustomerReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if req.name.trim().is_empty() {
        return Err(bad_request("Customer name is required"));
    }
    let mac = normalize_mac(&req.mac);
    if mac.is_empty() {
        return Err(bad_request("MAC address is required"));
    }

    let now = Utc::now();
    let mut customer = Customer {
        id: Uuid::new_v4().to_string(),
        name: req.name.trim().to_string(),
        phone: req.phone.trim().to_string(),
        mac,
        customer_type: req.customer_type,
        current_package_code: None,
        current_package_label: None,
        activated_at: None,
        expires_at: None,
        notes: req.notes.trim().to_string(),
        created_at: now,
    };

    if let Some(exp) = req.expires_at {
        customer.expires_at = Some(exp);
        customer.activated_at = Some(now);
    }

    if let Some(pkg_code) = req.package_code.filter(|s| !s.trim().is_empty()) {
        let settings = state.store.get_settings().map_err(internal_err)?;
        let pkg = settings
            .packages
            .iter()
            .find(|p| p.code == pkg_code)
            .ok_or_else(|| bad_request("Unknown package code"))?;
        let exp = now + Duration::hours(pkg.duration_hours);
        customer.current_package_code = Some(pkg.code.clone());
        customer.current_package_label = Some(pkg.label.clone());
        customer.activated_at = Some(now);
        customer.expires_at = Some(exp);

        let sale = Sale {
            id: Uuid::new_v4().to_string(),
            customer_id: customer.id.clone(),
            customer_name: customer.name.clone(),
            customer_mac: customer.mac.clone(),
            package_code: pkg.code.clone(),
            package_label: pkg.label.clone(),
            amount_ugx: req.custom_amount_ugx.unwrap_or(pkg.price_ugx),
            duration_hours: pkg.duration_hours,
            payment_method: req.payment_method.unwrap_or_else(|| "Cash".to_string()),
            paid_at: now,
            expires_at: exp,
        };
        state.store.add_sale(&sale).map_err(internal_err)?;
    }

    state.store.upsert_customer(&customer).map_err(internal_err)?;
    clear_conflict_for_mac(&state.store, &customer.mac);
    state.notify("customers");

    let (router_pushed, router_error) = if req.push_to_router
        && state.router_cfg.is_configured()
        && customer.is_active_at(Utc::now())
    {
        match push_customer_access_now(&state, &customer).await {
            Ok(_) => (true, None),
            Err(err) => (false, Some(err)),
        }
    } else {
        (false, None)
    };

    Ok(Json(serde_json::json!({
        "customer": customer,
        "router_pushed": router_pushed,
        "router_error": router_error
    })))
}

async fn update_customer(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UpsertCustomerReq>,
) -> Result<Json<Customer>, (StatusCode, Json<serde_json::Value>)> {
    let mut existing = state
        .store
        .get_customer(&id)
        .map_err(internal_err)?
        .ok_or_else(|| bad_request("Customer not found"))?;
    if !req.name.trim().is_empty() {
        existing.name = req.name.trim().to_string();
    }
    existing.phone = req.phone.trim().to_string();
    if !req.mac.trim().is_empty() {
        existing.mac = normalize_mac(&req.mac);
    }
    existing.customer_type = req.customer_type;
    existing.notes = req.notes.trim().to_string();
    if let Some(exp) = req.expires_at {
        existing.expires_at = Some(exp);
    }
    state.store.upsert_customer(&existing).map_err(internal_err)?;
    clear_conflict_for_mac(&state.store, &existing.mac);
    state.notify("customers");
    Ok(Json(existing))
}

async fn delete_customer(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let deleted = state.store.delete_customer(&id).map_err(internal_err)?;
    state.notify("customers");
    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

async fn list_sales(
    State(state): State<AppState>,
) -> Result<Json<Vec<Sale>>, (StatusCode, Json<serde_json::Value>)> {
    state.store.list_sales().map(Json).map_err(internal_err)
}

#[derive(Deserialize)]
struct RecordSaleReq {
    customer_id: String,
    package_code: String,
    #[serde(default = "default_payment_method")]
    payment_method: String,
    custom_amount_ugx: Option<i64>,
    #[serde(default)]
    extend_existing: bool,
    #[serde(default)]
    push_to_router: bool,
}

fn default_payment_method() -> String {
    "Cash".to_string()
}

async fn record_sale(
    State(state): State<AppState>,
    Json(req): Json<RecordSaleReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let settings = state.store.get_settings().map_err(internal_err)?;
    let pkg = settings
        .packages
        .iter()
        .find(|p| p.code == req.package_code)
        .ok_or_else(|| bad_request("Unknown package code"))?;

    let mut customer = state
        .store
        .get_customer(&req.customer_id)
        .map_err(internal_err)?
        .ok_or_else(|| bad_request("Customer not found"))?;

    let now = Utc::now();
    let base_time = if req.extend_existing {
        customer.expires_at.filter(|&e| e > now).unwrap_or(now)
    } else {
        now
    };
    let expires_at = base_time + Duration::hours(pkg.duration_hours);

    customer.current_package_code = Some(pkg.code.clone());
    customer.current_package_label = Some(pkg.label.clone());
    customer.activated_at = Some(now);
    customer.expires_at = Some(expires_at);
    if matches!(pkg.code.as_str(), "weekly" | "monthly") {
        customer.customer_type = CustomerType::Regular;
    }

    let sale = Sale {
        id: Uuid::new_v4().to_string(),
        customer_id: customer.id.clone(),
        customer_name: customer.name.clone(),
        customer_mac: customer.mac.clone(),
        package_code: pkg.code.clone(),
        package_label: pkg.label.clone(),
        amount_ugx: req.custom_amount_ugx.unwrap_or(pkg.price_ugx),
        duration_hours: pkg.duration_hours,
        payment_method: req.payment_method,
        paid_at: now,
        expires_at,
    };

    state.store.upsert_customer(&customer).map_err(internal_err)?;
    state.store.add_sale(&sale).map_err(internal_err)?;
    clear_conflict_for_mac(&state.store, &customer.mac);
    state.notify("sales");

    let (router_pushed, router_error) = if req.push_to_router && state.router_cfg.is_configured() {
        match push_customer_access_now(&state, &customer).await {
            Ok(_) => (true, None),
            Err(err) => (false, Some(err)),
        }
    } else {
        (false, None)
    };

    Ok(Json(serde_json::json!({
        "sale": sale,
        "router_pushed": router_pushed,
        "router_error": router_error
    })))
}

async fn list_expenses(
    State(state): State<AppState>,
) -> Result<Json<Vec<Expense>>, (StatusCode, Json<serde_json::Value>)> {
    state.store.list_expenses().map(Json).map_err(internal_err)
}

#[derive(Deserialize)]
struct CreateExpenseReq {
    category: String,
    description: String,
    amount_ugx: i64,
}

async fn create_expense(
    State(state): State<AppState>,
    Json(req): Json<CreateExpenseReq>,
) -> Result<Json<Expense>, (StatusCode, Json<serde_json::Value>)> {
    if req.amount_ugx <= 0 {
        return Err(bad_request("Amount must be positive"));
    }
    let expense = Expense {
        id: Uuid::new_v4().to_string(),
        category: req.category.trim().to_string(),
        description: req.description.trim().to_string(),
        amount_ugx: req.amount_ugx,
        incurred_at: Utc::now(),
    };
    state.store.add_expense(&expense).map_err(internal_err)?;
    state.notify("expenses");
    Ok(Json(expense))
}

async fn delete_expense(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let deleted = state.store.delete_expense(&id).map_err(internal_err)?;
    state.notify("expenses");
    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

async fn list_bandwidth(
    State(state): State<AppState>,
) -> Result<Json<Vec<BandwidthLog>>, (StatusCode, Json<serde_json::Value>)> {
    state
        .store
        .list_bandwidth_logs()
        .map(Json)
        .map_err(internal_err)
}

#[derive(Deserialize)]
struct CreateBandwidthReq {
    total_gb: f64,
    #[serde(default)]
    note: String,
}

async fn create_bandwidth_log(
    State(state): State<AppState>,
    Json(req): Json<CreateBandwidthReq>,
) -> Result<Json<BandwidthLog>, (StatusCode, Json<serde_json::Value>)> {
    if req.total_gb < 0.0 {
        return Err(bad_request("GB value cannot be negative"));
    }
    let log = BandwidthLog {
        id: Uuid::new_v4().to_string(),
        recorded_at: Utc::now(),
        source: "my_airtel_manual".to_string(),
        rx_bytes: 0,
        tx_bytes: 0,
        total_gb: req.total_gb,
        note: req.note.trim().to_string(),
    };
    state.store.add_bandwidth_log(&log).map_err(internal_err)?;
    state.notify("bandwidth");
    Ok(Json(log))
}

async fn get_settings(
    State(state): State<AppState>,
) -> Result<Json<BusinessSettings>, (StatusCode, Json<serde_json::Value>)> {
    state.store.get_settings().map(Json).map_err(internal_err)
}

async fn update_settings(
    State(state): State<AppState>,
    Json(mut settings): Json<BusinessSettings>,
) -> Result<Json<BusinessSettings>, (StatusCode, Json<serde_json::Value>)> {
    // Normalize and deduplicate protected MACs
    let mut seen = HashSet::new();
    settings.protected_macs = settings
        .protected_macs
        .into_iter()
        .map(|m| normalize_mac(&m))
        .filter(|m| !m.is_empty() && seen.insert(m.clone()))
        .collect();
    settings.auto_expiry_interval_mins = settings.auto_expiry_interval_mins.max(5);
    settings.expiry_grace_minutes = settings.expiry_grace_minutes.max(0);
    settings.daily_summary_hour = settings.daily_summary_hour.min(23);

    state.store.save_settings(&settings).map_err(internal_err)?;
    state.notify("settings");
    Ok(Json(settings))
}

#[derive(Deserialize)]
struct ToggleProtectedReq {
    mac: String,
}

async fn toggle_protected_mac(
    State(state): State<AppState>,
    Json(req): Json<ToggleProtectedReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mac = normalize_mac(&req.mac);
    if mac.is_empty() {
        return Err(bad_request("Valid MAC address required"));
    }
    let mut settings = state.store.get_settings().map_err(internal_err)?;
    let existed = settings
        .protected_macs
        .iter()
        .any(|m| normalize_mac(m) == mac);
    if existed {
        settings
            .protected_macs
            .retain(|m| normalize_mac(m) != mac);
    } else {
        settings.protected_macs.push(mac.clone());
    }
    state.store.save_settings(&settings).map_err(internal_err)?;
    state.notify("settings");
    Ok(Json(serde_json::json!({
        "mac": mac,
        "protected": !existed
    })))
}

#[derive(Deserialize)]
struct AutoSyncReq {
    interval_secs: u64,
}

async fn set_auto_sync(
    State(state): State<AppState>,
    Json(req): Json<AutoSyncReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if req.interval_secs != 0 && req.interval_secs < 60 {
        return Err(bad_request("Auto-sync interval must be 0 (off) or at least 60 seconds"));
    }
    state
        .auto_sync_secs
        .store(req.interval_secs, Ordering::Relaxed);
    state.notify("auto_sync");
    Ok(Json(serde_json::json!({ "interval_secs": req.interval_secs })))
}

fn clear_conflict_for_mac(store: &Store, mac: &str) {
    let norm = normalize_mac(mac);
    if norm.is_empty() {
        return;
    }
    if let Ok(mut map) = store.get_external_conflicts() {
        if map.remove(&norm).is_some() {
            let _ = store.save_external_conflicts(&map);
        }
    }
}

pub async fn run_router_sync_with_changes(
    state: &AppState,
) -> Result<(RouterSnapshot, Vec<ExternalConflict>), String> {
    let _guard = state.sync_lock.lock().await;
    let prev_snap = state.store.get_router_snapshot().ok().flatten();
    let customers = state.store.list_customers().unwrap_or_default();

    let client = ZltClient::new(state.router_cfg.clone())?;
    let snap = client.fetch_read_only_snapshot().await;

    let mut detected_changes = Vec::new();
    if snap.ok {
        if let Some(prev) = prev_snap.as_ref().filter(|p| p.ok) {
            detected_changes = detect_external_router_changes(prev, &snap, &customers, snap.synced_at);
            if !detected_changes.is_empty() {
                let mut conflicts = state.store.get_external_conflicts().unwrap_or_default();
                for ch in &detected_changes {
                    // Only block writes on MACs that were re-enabled, remark-edited, or added externally
                    if ch.change_kind != "removed_externally" {
                        conflicts.insert(ch.mac.clone(), ch.clone());
                    }
                }
                let _ = state.store.save_external_conflicts(&conflicts);
            }
        }
    }

    state.store.save_router_snapshot(&snap)?;

    if snap.ok && snap.apn_total_gb > 0.0 {
        let log = BandwidthLog {
            id: Uuid::new_v4().to_string(),
            recorded_at: snap.synced_at,
            source: "router_apn".to_string(),
            rx_bytes: snap.apn_rx_bytes,
            tx_bytes: snap.apn_tx_bytes,
            total_gb: (snap.apn_total_gb * 100.0).round() / 100.0,
            note: format!(
                "Auto APN sync ({} clients online, {}/32 whitelist)",
                snap.connected_devices.len(),
                snap.whitelist_count
            ),
        };
        let _ = state.store.add_bandwidth_log(&log);
    }

    state.notify("router");
    Ok((snap, detected_changes))
}

pub async fn run_router_sync(state: &AppState) -> Result<RouterSnapshot, String> {
    let (snap, _) = run_router_sync_with_changes(state).await?;
    Ok(snap)
}

/// Detects PC shutdown or sleep gaps (>= 15 minutes), performs one safe read-only router sync,
/// and prepares a Catch-Up banner summarizing expiries and external router changes while away.
pub async fn check_wakeup_catchup(state: &AppState) -> bool {
    let now = Utc::now();
    let prev_hb = state.store.get_last_heartbeat().ok().flatten();
    let _ = state.store.save_last_heartbeat(now);

    let Some(last_seen) = prev_hb else {
        return false;
    };
    let offline_mins = (now - last_seen).num_minutes();
    if offline_mins < 15 {
        return false;
    }

    let customers = state.store.list_customers().unwrap_or_default();
    let expired_while_away: Vec<String> = customers
        .iter()
        .filter(|c| {
            c.expires_at
                .map(|e| e > last_seen && e <= now)
                .unwrap_or(false)
        })
        .map(|c| format!("{} ({})", c.name, c.mac))
        .collect();

    let external_changes = if state.router_cfg.is_configured() {
        match run_router_sync_with_changes(state).await {
            Ok((_, changes)) => changes,
            Err(_) => vec![],
        }
    } else {
        vec![]
    };

    if !expired_while_away.is_empty() || !external_changes.is_empty() || offline_mins >= 30 {
        let summary = CatchUpSummary {
            woke_at: now,
            last_seen_at: last_seen,
            offline_minutes: offline_mins,
            expired_while_away,
            external_changes,
            dismissed: false,
        };
        let _ = state.store.save_catchup(&summary);
        state.notify("catchup");
    }
    true
}

#[derive(Deserialize)]
struct DismissConflictReq {
    mac: String,
}

async fn dismiss_conflict(
    State(state): State<AppState>,
    Json(req): Json<DismissConflictReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mut map = state.store.get_external_conflicts().map_err(internal_err)?;
    if req.mac.trim() == "*" {
        map.clear();
    } else {
        map.remove(&normalize_mac(&req.mac));
    }
    state
        .store
        .save_external_conflicts(&map)
        .map_err(internal_err)?;
    state.notify("router");
    Ok(Json(serde_json::json!({ "ok": true, "remaining": map.len() })))
}

async fn dismiss_catchup(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Some(mut c) = state.store.get_catchup().map_err(internal_err)? {
        c.dismissed = true;
        state.store.save_catchup(&c).map_err(internal_err)?;
    }
    state.notify("catchup");
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn trigger_router_sync(
    State(state): State<AppState>,
) -> Result<Json<RouterSnapshot>, (StatusCode, Json<serde_json::Value>)> {
    run_router_sync(&state)
        .await
        .map(Json)
        .map_err(internal_err)
}

/// Shared guarded execution path for both manual 1-Click Apply and scheduled Auto-Expiry.
pub async fn execute_router_actions(
    state: &AppState,
    actions: Vec<RouterWriteAction>,
    trigger: &str,
) -> Result<(RouterSnapshot, RouterWriteLogEntry), String> {
    let _guard = state.sync_lock.lock().await;
    let settings = state.store.get_settings()?;
    let client = ZltClient::new(state.router_cfg.clone())?;

    let action_lines: Vec<String> = actions
        .iter()
        .map(|a| format!("{:?} {} ({})", a.kind, a.customer_name, a.mac))
        .collect();

    let res = client
        .apply_mac_whitelist_actions(
            &actions,
            &settings.protected_macs,
            settings.whitelist_slot_limit,
        )
        .await;

    match res {
        Ok(snap) => {
            state.store.save_router_snapshot(&snap)?;
            let log = RouterWriteLogEntry {
                id: Uuid::new_v4().to_string(),
                executed_at: Utc::now(),
                trigger: trigger.to_string(),
                ok: true,
                summary: format!(
                    "Applied {} action(s) · router now at {}/{} slots",
                    actions.len(),
                    snap.whitelist_count,
                    settings.whitelist_slot_limit
                ),
                error: None,
                actions_count: actions.len(),
                actions: action_lines,
            };
            state.store.add_write_log(&log)?;
            state.notify("router");
            Ok((snap, log))
        }
        Err(err) => {
            let log = RouterWriteLogEntry {
                id: Uuid::new_v4().to_string(),
                executed_at: Utc::now(),
                trigger: trigger.to_string(),
                ok: false,
                summary: format!("Failed applying {} action(s)", actions.len()),
                error: Some(err.clone()),
                actions_count: actions.len(),
                actions: action_lines,
            };
            let _ = state.store.add_write_log(&log);
            state.notify("router");
            Err(err)
        }
    }
}

#[derive(Deserialize)]
struct ApplyRouterPlanReq {
    action_ids: Vec<String>,
}

async fn apply_router_plan(
    State(state): State<AppState>,
    Json(req): Json<ApplyRouterPlanReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if req.action_ids.is_empty() {
        return Err(bad_request("Select at least one action to apply."));
    }
    let settings = state.store.get_settings().map_err(internal_err)?;
    let customers = state.store.list_customers().map_err(internal_err)?;
    let mut snap = state
        .store
        .get_router_snapshot()
        .map_err(internal_err)?
        .ok_or_else(|| bad_request("Sync the router first before applying writes."))?;

    // Freshness Lock: if cached snapshot is > 5 minutes old, re-sync live first so we never apply a stale plan!
    let age_secs = (Utc::now() - snap.synced_at).num_seconds();
    if !snap.ok || age_secs > 300 {
        let (fresh_snap, new_changes) = run_router_sync_with_changes(&state)
            .await
            .map_err(internal_err)?;
        if !fresh_snap.ok {
            return Err(bad_request(
                fresh_snap
                    .error
                    .as_deref()
                    .unwrap_or("Fresh pre-write sync failed"),
            ));
        }
        if !new_changes.is_empty() {
            return Err((
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": format!(
                        "Router changed externally while your snapshot was stale ({} change(s) detected). Review the refreshed Dry-Run Plan before applying.",
                        new_changes.len()
                    )
                })),
            ));
        }
        snap = fresh_snap;
    }

    let conflicts = state.store.get_external_conflicts().map_err(internal_err)?;
    let plan = build_router_write_plan(&customers, &snap, &settings, &conflicts, Utc::now(), false);
    if !plan.can_apply {
        return Err(bad_request(
            plan.block_reason
                .as_deref()
                .unwrap_or("Router write plan cannot be applied"),
        ));
    }

    let wanted: HashSet<&str> = req.action_ids.iter().map(|s| s.as_str()).collect();
    let selected: Vec<RouterWriteAction> = plan
        .actions
        .into_iter()
        .filter(|a| wanted.contains(a.id.as_str()))
        .collect();

    if selected.is_empty() {
        return Err(bad_request(
            "None of the selected actions are still pending. Refresh and try again.",
        ));
    }

    let (new_snap, log) = execute_router_actions(&state, selected, "manual_apply")
        .await
        .map_err(internal_err)?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "snapshot": new_snap,
        "write_log": log
    })))
}

/// Immediately adds or enables a single customer's MAC on the ZLT X17U (reclaiming the oldest
/// expired Walk-in if at 32/32 slots and `auto_reclaim_walkin` is ON).
async fn push_customer_access_now(
    state: &AppState,
    customer: &Customer,
) -> Result<(RouterSnapshot, RouterWriteLogEntry), String> {
    let settings = state.store.get_settings()?;
    let customers = state.store.list_customers()?;
    let conflicts = state.store.get_external_conflicts().unwrap_or_default();
    let mac = normalize_mac(&customer.mac);
    if mac.is_empty() {
        return Err("Customer has no valid MAC address".into());
    }

    // Check latest snapshot (or sync fresh if missing/stale) to decide if slot reclamation is needed
    let snap = match state.store.get_router_snapshot()? {
        Some(s) if s.ok && (Utc::now() - s.synced_at).num_seconds() <= 180 => s,
        _ => {
            let s = run_router_sync(state).await?;
            if !s.ok {
                return Err(s.error.unwrap_or_else(|| "Router sync failed".into()));
            }
            s
        }
    };

    let already_in_router = snap
        .whitelist_rules
        .iter()
        .any(|r| normalize_mac(&r.mac) == mac);

    let mut actions = Vec::new();
    if !already_in_router
        && snap.whitelist_count >= settings.whitelist_slot_limit
        && settings.auto_reclaim_walkin
    {
        let now = Utc::now();
        let protected: HashSet<String> = settings
            .protected_macs
            .iter()
            .map(|m| normalize_mac(m))
            .collect();
        let router_macs: HashSet<String> = snap
            .whitelist_rules
            .iter()
            .map(|r| normalize_mac(&r.mac))
            .collect();

        let mut victims: Vec<&Customer> = customers
            .iter()
            .filter(|c| {
                let m = normalize_mac(&c.mac);
                c.customer_type == CustomerType::WalkIn
                    && c.expires_at.map(|e| e <= now).unwrap_or(false)
                    && !m.is_empty()
                    && m != mac
                    && !protected.contains(&m)
                    && !conflicts.contains_key(&m)
                    && router_macs.contains(&m)
            })
            .collect();
        victims.sort_by_key(|c| c.expires_at);

        if let Some(v) = victims.first() {
            let vmac = normalize_mac(&v.mac);
            actions.push(RouterWriteAction {
                id: format!("reclaim:{vmac}"),
                kind: RouterWriteActionKind::ReclaimDelete,
                mac: vmac,
                customer_id: Some(v.id.clone()),
                customer_name: v.name.clone(),
                customer_type: CustomerType::WalkIn,
                target_remark: String::new(),
                reason: format!("Reclaimed expired walk-in slot for {}", customer.name),
            });
        }
    }

    actions.push(RouterWriteAction {
        id: format!("push:{mac}"),
        kind: if already_in_router {
            RouterWriteActionKind::Enable
        } else {
            RouterWriteActionKind::Add
        },
        mac,
        customer_id: Some(customer.id.clone()),
        customer_name: customer.name.clone(),
        customer_type: customer.customer_type.clone(),
        target_remark: customer.suggested_remark(),
        reason: "Direct activation on save/renewal".into(),
    });

    execute_router_actions(state, actions, "direct_push").await
}

#[derive(Deserialize)]
struct DirectMacActionReq {
    mac: String,
    /// "enable" | "disable" | "delete" | "add_or_enable"
    action: String,
    #[serde(default)]
    remark: String,
    #[serde(default)]
    customer_name: String,
}

async fn direct_mac_action(
    State(state): State<AppState>,
    Json(req): Json<DirectMacActionReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mac = normalize_mac(&req.mac);
    if mac.is_empty() {
        return Err(bad_request("Valid MAC address required"));
    }

    // If adding/enabling a known customer, reuse smart reclamation + remark logic
    if req.action == "add_or_enable" {
        if let Ok(customers) = state.store.list_customers() {
            if let Some(c) = customers.into_iter().find(|c| normalize_mac(&c.mac) == mac) {
                let (snap, log) = push_customer_access_now(&state, &c)
                    .await
                    .map_err(internal_err)?;
                clear_conflict_for_mac(&state.store, &mac);
                return Ok(Json(serde_json::json!({
                    "ok": true,
                    "snapshot": snap,
                    "write_log": log
                })));
            }
        }
    }

    let kind = match req.action.as_str() {
        "enable" => RouterWriteActionKind::Enable,
        "add_or_enable" => RouterWriteActionKind::Add,
        "disable" => RouterWriteActionKind::Disable,
        "delete" => RouterWriteActionKind::Delete,
        _ => return Err(bad_request("Invalid action (enable, disable, delete, add_or_enable)")),
    };

    let name = if req.customer_name.trim().is_empty() {
        mac.clone()
    } else {
        req.customer_name.trim().to_string()
    };

    let act = RouterWriteAction {
        id: format!("direct:{}:{mac}", req.action),
        kind,
        mac: mac.clone(),
        customer_id: None,
        customer_name: name,
        customer_type: CustomerType::Regular,
        target_remark: req.remark.trim().to_string(),
        reason: format!("Direct {} from dashboard", req.action),
    };

    let (snap, log) = execute_router_actions(&state, vec![act], "direct_action")
        .await
        .map_err(internal_err)?;
    clear_conflict_for_mac(&state.store, &mac);

    Ok(Json(serde_json::json!({
        "ok": true,
        "snapshot": snap,
        "write_log": log
    })))
}

async fn send_test_alert(
    State(state): State<AppState>,
) -> Result<Json<AlertRecord>, (StatusCode, Json<serde_json::Value>)> {
    let rec = dispatch_alert(
        &state,
        "test",
        "Wi-Fi Desk Test Alert",
        "Notifications are connected! You will receive deduplicated expiry alerts (after your grace period) and the daily summary.",
        true,
    )
    .await;
    Ok(Json(rec))
}

#[derive(Deserialize)]
struct ResetDbReq {
    /// "data_only" (keep BusinessSettings & Protected MACs) or "full" (wipe everything)
    scope: String,
    confirm: String,
}

async fn reset_database(
    State(state): State<AppState>,
    Json(req): Json<ResetDbReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if !req.confirm.trim().eq_ignore_ascii_case("RESET") {
        return Err(bad_request("Type RESET to confirm database reset."));
    }
    let include_settings = match req.scope.as_str() {
        "data_only" => false,
        "full" => true,
        _ => return Err(bad_request("Invalid scope (expected 'data_only' or 'full').")),
    };
    state
        .store
        .reset_database(include_settings)
        .map_err(internal_err)?;
    state.notify("reset");
    Ok(Json(serde_json::json!({
        "ok": true,
        "scope": req.scope,
        "settings_cleared": include_settings
    })))
}

async fn export_json(
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let payload = serde_json::json!({
        "exported_at": Utc::now(),
        "settings": state.store.get_settings().map_err(internal_err)?,
        "customers": state.store.list_customers().map_err(internal_err)?,
        "sales": state.store.list_sales().map_err(internal_err)?,
        "expenses": state.store.list_expenses().map_err(internal_err)?,
        "bandwidth_logs": state.store.list_bandwidth_logs().map_err(internal_err)?,
        "write_logs": state.store.list_write_logs().map_err(internal_err)?,
    });
    let body = serde_json::to_string_pretty(&payload).map_err(|e| internal_err(e.to_string()))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"airtel-wifi-backup.json\"",
            ),
        ],
        body,
    )
        .into_response())
}

async fn export_sales_csv(
    State(state): State<AppState>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let sales = state.store.list_sales().map_err(internal_err)?;
    let mut csv = String::from(
        "paid_at_utc,expires_at_utc,customer_name,customer_mac,package_code,package_label,amount_ugx,payment_method\n",
    );
    for s in sales {
        let name = s.customer_name.replace('"', "\"\"");
        let label = s.package_label.replace('"', "\"\"");
        let pm = s.payment_method.replace('"', "\"\"");
        csv.push_str(&format!(
            "{},{},\"{}\",{},{},\"{}\",{},\"{}\"\n",
            s.paid_at.to_rfc3339(),
            s.expires_at.to_rfc3339(),
            name,
            s.customer_mac,
            s.package_code,
            label,
            s.amount_ugx,
            pm
        ));
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"airtel-wifi-sales.csv\"",
            ),
        ],
        csv,
    )
        .into_response())
}
