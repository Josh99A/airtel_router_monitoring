use chrono::{DateTime, Duration, Local, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustomerType {
    /// Weekly/Monthly repeat customers: keep their MAC slot and toggle Enable OFF on expiry.
    Regular,
    /// 4h/12h short-session users: delete their MAC slot on expiry to protect the 32-slot cap.
    WalkIn,
}

impl Default for CustomerType {
    fn default() -> Self {
        Self::WalkIn
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageDef {
    pub code: String,
    pub label: String,
    pub price_ugx: i64,
    pub duration_hours: i64,
    pub default_customer_type: CustomerType,
}

fn default_grace_mins() -> i64 {
    10
}
fn default_auto_expiry_interval_mins() -> u64 {
    15
}
fn default_true() -> bool {
    true
}
fn default_summary_hour() -> u32 {
    21
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusinessSettings {
    pub airtel_monthly_cost_ugx: i64,
    pub monthly_allowance_gb: f64,
    pub target_usage_pct: f64,
    pub monthly_revenue_target_ugx: i64,
    pub whitelist_slot_limit: usize,
    pub packages: Vec<PackageDef>,
    pub whatsapp_country_code: String,

    // v2: Router write guardrails & automation settings (all backwards-compatible with v1 DB!)
    #[serde(default)]
    pub protected_macs: Vec<String>,
    #[serde(default = "default_grace_mins")]
    pub expiry_grace_minutes: i64,
    #[serde(default)]
    pub auto_expiry_enabled: bool,
    #[serde(default = "default_auto_expiry_interval_mins")]
    pub auto_expiry_interval_mins: u64,
    #[serde(default = "default_true")]
    pub auto_reclaim_walkin: bool,

    // v2: Alert preferences
    #[serde(default = "default_summary_hour")]
    pub daily_summary_hour: u32,
    #[serde(default = "default_true")]
    pub telegram_expiry_alerts: bool,
    #[serde(default = "default_true")]
    pub telegram_daily_summary: bool,
    #[serde(default = "default_true")]
    pub browser_notifications: bool,
}

impl Default for BusinessSettings {
    fn default() -> Self {
        Self {
            airtel_monthly_cost_ugx: 100_000,
            monthly_allowance_gb: 1100.0,
            target_usage_pct: 85.0,
            monthly_revenue_target_ugx: 250_000,
            whitelist_slot_limit: 32,
            whatsapp_country_code: "256".to_string(),
            packages: vec![
                PackageDef {
                    code: "4h".into(),
                    label: "Short Session (4 hrs)".into(),
                    price_ugx: 500,
                    duration_hours: 4,
                    default_customer_type: CustomerType::WalkIn,
                },
                PackageDef {
                    code: "12h".into(),
                    label: "Extended Session (12 hrs)".into(),
                    price_ugx: 1_000,
                    duration_hours: 12,
                    default_customer_type: CustomerType::WalkIn,
                },
                PackageDef {
                    code: "weekly".into(),
                    label: "Weekly (7 days)".into(),
                    price_ugx: 5_000,
                    duration_hours: 168,
                    default_customer_type: CustomerType::Regular,
                },
                PackageDef {
                    code: "monthly".into(),
                    label: "Monthly (30 days)".into(),
                    price_ugx: 20_000,
                    duration_hours: 720,
                    default_customer_type: CustomerType::Regular,
                },
            ],
            protected_macs: vec![],
            expiry_grace_minutes: default_grace_mins(),
            auto_expiry_enabled: false,
            auto_expiry_interval_mins: default_auto_expiry_interval_mins(),
            auto_reclaim_walkin: true,
            daily_summary_hour: default_summary_hour(),
            telegram_expiry_alerts: true,
            telegram_daily_summary: true,
            browser_notifications: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Customer {
    pub id: String,
    pub name: String,
    pub phone: String,
    pub mac: String,
    pub customer_type: CustomerType,
    pub current_package_code: Option<String>,
    pub current_package_label: Option<String>,
    pub activated_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub notes: String,
    pub created_at: DateTime<Utc>,
}

impl Customer {
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.map(|exp| exp > now).unwrap_or(false)
    }

    pub fn is_expiring_soon_at(&self, now: DateTime<Utc>) -> bool {
        match self.expires_at {
            Some(exp) if exp > now => exp - now <= Duration::hours(24),
            _ => false,
        }
    }

    /// True when the customer has expired AND passed the configured grace period.
    pub fn is_past_grace_at(&self, now: DateTime<Utc>, grace_minutes: i64) -> bool {
        match self.expires_at {
            Some(exp) => now >= exp + Duration::minutes(grace_minutes.max(0)),
            None => false,
        }
    }

    /// Generates a concise router `Remarks` tag like `M-John-28Jan` or `4h-Ali-0430pm`.
    pub fn suggested_remark(&self) -> String {
        let prefix = match self.current_package_code.as_deref() {
            Some("monthly") => "M",
            Some("weekly") => "W",
            Some("12h") => "12h",
            Some("4h") => "4h",
            Some(other) if !other.is_empty() => other,
            _ => match self.customer_type {
                CustomerType::Regular => "REG",
                CustomerType::WalkIn => "WK",
            },
        };
        let short_name: String = self
            .name
            .split_whitespace()
            .next()
            .unwrap_or("User")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(10)
            .collect();
        let short_name = if short_name.is_empty() {
            "User".to_string()
        } else {
            short_name
        };

        let exp_str = match self.expires_at {
            Some(exp) => {
                let local = exp.with_timezone(&Local);
                if matches!(self.current_package_code.as_deref(), Some("4h") | Some("12h")) {
                    local.format("%d%b-%H%M").to_string()
                } else {
                    local.format("%d%b").to_string()
                }
            }
            None => "NoExp".to_string(),
        };

        format!("{prefix}-{short_name}-{exp_str}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sale {
    pub id: String,
    pub customer_id: String,
    pub customer_name: String,
    pub customer_mac: String,
    pub package_code: String,
    pub package_label: String,
    pub amount_ugx: i64,
    pub duration_hours: i64,
    pub payment_method: String,
    pub paid_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Expense {
    pub id: String,
    pub category: String,
    pub description: String,
    pub amount_ugx: i64,
    pub incurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BandwidthLog {
    pub id: String,
    pub recorded_at: DateTime<Utc>,
    /// "router_apn" or "my_airtel_manual"
    pub source: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_gb: f64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZltMacRule {
    pub mac: String,
    pub enable_rule: bool,
    #[serde(default = "default_true")]
    pub enable_link: bool,
    pub ippro: String,
    pub remark: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZltConnectedDevice {
    pub hostname: String,
    pub ip: String,
    pub mac: String,
    pub band: String,
    pub ssid: String,
    pub txrate: String,
    pub rxrate: String,
    pub rssi: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditItem {
    pub mac: String,
    pub customer_id: Option<String>,
    pub customer_name: Option<String>,
    pub customer_type: Option<CustomerType>,
    pub router_remark: Option<String>,
    pub router_enabled: Option<bool>,
    pub expires_at: Option<DateTime<Utc>>,
    pub suggested_action: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhitelistAudit {
    pub expired_but_enabled: Vec<AuditItem>,
    pub walkin_expired_occupying_slot: Vec<AuditItem>,
    pub active_but_not_enabled: Vec<AuditItem>,
    pub unknown_router_slots: Vec<AuditItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterSnapshot {
    pub synced_at: DateTime<Utc>,
    pub ok: bool,
    pub error: Option<String>,
    pub apn_name: String,
    pub apn_rx_bytes: u64,
    pub apn_tx_bytes: u64,
    pub apn_total_gb: f64,
    pub whitelist_mode: String,
    pub whitelist_count: usize,
    pub whitelist_rules: Vec<ZltMacRule>,
    pub connected_devices: Vec<ZltConnectedDevice>,
}

/* ---------- v2 Router Write Plan & Logs ---------- */

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouterWriteActionKind {
    Add,
    Enable,
    Disable,
    Delete,
    ReclaimDelete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterWriteAction {
    pub id: String,
    pub kind: RouterWriteActionKind,
    pub mac: String,
    pub customer_id: Option<String>,
    pub customer_name: String,
    pub customer_type: CustomerType,
    pub target_remark: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterWritePlan {
    pub generated_at: DateTime<Utc>,
    pub whitelist_mode: String,
    pub can_apply: bool,
    pub block_reason: Option<String>,
    pub current_slots: usize,
    pub projected_slots: usize,
    pub slot_limit: usize,
    pub blocked_by_slot_cap: Vec<String>,
    pub skipped_protected: Vec<String>,
    #[serde(default)]
    pub skipped_conflicts: Vec<String>,
    pub actions: Vec<RouterWriteAction>,
}

/* ---------- v2.1 Intermittent-PC Safeguards (Conflicts & Catch-Up) ---------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalConflict {
    pub mac: String,
    pub customer_id: Option<String>,
    pub customer_name: Option<String>,
    pub change_kind: String, // "re_enabled", "remark_changed", "added_externally", "removed_externally"
    pub previous_summary: String,
    pub current_summary: String,
    pub detected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatchUpSummary {
    pub woke_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub offline_minutes: i64,
    pub expired_while_away: Vec<String>,
    pub external_changes: Vec<ExternalConflict>,
    pub dismissed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterWriteLogEntry {
    pub id: String,
    pub executed_at: DateTime<Utc>,
    pub trigger: String,
    pub ok: bool,
    pub summary: String,
    pub error: Option<String>,
    pub actions_count: usize,
    pub actions: Vec<String>,
}

/* ---------- v2 Alerts & Deduplication ---------- */

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertState {
    /// customer_id -> expires_at already alerted so each expiry alerts strictly once
    #[serde(default)]
    pub notified_expiries: HashMap<String, DateTime<Utc>>,
    /// Local YYYY-MM-DD of the last sent daily summary
    #[serde(default)]
    pub last_daily_summary_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub telegram_sent: bool,
    pub telegram_error: Option<String>,
}

/// Normalize MAC address to uppercase colon-separated `AA:BB:CC:DD:EE:FF`.
pub fn normalize_mac(raw: &str) -> String {
    let hex_only: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex_only.len() == 12 {
        let mut out = String::with_capacity(17);
        for i in (0..12).step_by(2) {
            if i > 0 {
                out.push(':');
            }
            out.push_str(&hex_only[i..i + 2]);
        }
        out
    } else {
        raw.trim().to_ascii_uppercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_mac_formats() {
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("aabb.ccdd.eeff"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac(" AA:bb:11:22:33:44 "), "AA:BB:11:22:33:44");
    }

    #[test]
    fn respects_grace_period() {
        let now = Utc::now();
        let mut c = Customer {
            id: "1".into(),
            name: "Alice".into(),
            phone: String::new(),
            mac: "AA:BB:CC:DD:EE:01".into(),
            customer_type: CustomerType::WalkIn,
            current_package_code: Some("4h".into()),
            current_package_label: None,
            activated_at: None,
            expires_at: Some(now - Duration::minutes(5)),
            notes: String::new(),
            created_at: now,
        };
        assert!(!c.is_active_at(now));
        assert!(!c.is_past_grace_at(now, 10));
        c.expires_at = Some(now - Duration::minutes(11));
        assert!(c.is_past_grace_at(now, 10));
    }
}
