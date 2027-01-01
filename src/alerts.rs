use crate::api::{execute_router_actions, run_router_sync, AppState};
use crate::models::{AlertRecord, CustomerType, RouterWriteActionKind};
use crate::planner::build_router_write_plan;
use chrono::{Datelike, Duration, Local, Timelike, Utc};
use reqwest::Client;
use serde_json::json;
use std::time::Duration as StdDuration;
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub chat_id: String,
}

impl TelegramConfig {
    pub fn is_configured(&self) -> bool {
        !self.bot_token.trim().is_empty() && !self.chat_id.trim().is_empty()
    }
}

pub async fn send_telegram(cfg: &TelegramConfig, text: &str) -> Result<(), String> {
    if !cfg.is_configured() {
        return Err("Telegram not configured in .env".to_string());
    }
    let client = Client::builder()
        .timeout(StdDuration::from_secs(12))
        .build()
        .map_err(|e| format!("failed to build Telegram client: {e}"))?;
    let url = format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token.trim());
    let resp = client
        .post(url)
        .json(&json!({
            "chat_id": cfg.chat_id.trim(),
            "text": text,
            "disable_web_page_preview": true
        }))
        .send()
        .await
        .map_err(|e| format!("Telegram request failed: {e}"))?;

    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Telegram HTTP {code}: {body}"));
    }
    Ok(())
}

pub async fn dispatch_alert(
    state: &AppState,
    kind: &str,
    title: &str,
    body: &str,
    allow_telegram: bool,
) -> AlertRecord {
    let (telegram_sent, telegram_error) = if allow_telegram && state.telegram_cfg.is_configured() {
        let msg = format!("{title}\n\n{body}");
        match send_telegram(&state.telegram_cfg, &msg).await {
            Ok(()) => (true, None),
            Err(err) => {
                warn!("Telegram alert failed: {}", err);
                (false, Some(err))
            }
        }
    } else {
        (false, None)
    };

    let record = AlertRecord {
        id: Uuid::new_v4().to_string(),
        created_at: Utc::now(),
        kind: kind.to_string(),
        title: title.to_string(),
        body: body.to_string(),
        telegram_sent,
        telegram_error,
    };

    let _ = state.store.add_alert(&record);
    // Push live alert payload over SSE so open browsers can show desktop notification + chime
    if let Ok(payload) = serde_json::to_string(&record) {
        let _ = state.events_tx.send(format!("alert:{payload}"));
    } else {
        state.notify("alerts");
    }
    record
}

/// Runs periodic expiry checks (with 10-min grace + deduplication) and daily 9:00 PM summary.
pub async fn evaluate_alerts_tick(state: &AppState) {
    let now = Utc::now();
    let local_now = Local::now();

    let Ok(settings) = state.store.get_settings() else {
        return;
    };
    let Ok(customers) = state.store.list_customers() else {
        return;
    };
    let Ok(mut alert_state) = state.store.get_alert_state() else {
        return;
    };

    // 1. Check newly expired customers past grace period (deduplicated per expires_at)
    let mut newly_expired = Vec::new();
    for c in &customers {
        if let Some(exp) = c.expires_at {
            if c.is_past_grace_at(now, settings.expiry_grace_minutes) {
                if alert_state.notified_expiries.get(&c.id) != Some(&exp) {
                    newly_expired.push((c.clone(), exp));
                }
            }
        }
    }

    if !newly_expired.is_empty() {
        for (c, exp) in &newly_expired {
            alert_state.notified_expiries.insert(c.id.clone(), *exp);
        }
        let _ = state.store.save_alert_state(&alert_state);

        // When Auto-Expiry is OFF, immediately notify the owner which customers need toggling/deleting.
        // (When Auto-Expiry is ON, the batched auto-expiry runner also sends a concrete summary of router actions.)
        if !settings.auto_expiry_enabled {
            let lines: Vec<String> = newly_expired
                .iter()
                .map(|(c, _)| {
                    let action = match c.customer_type {
                        CustomerType::Regular => "Regular: Toggle OFF",
                        CustomerType::WalkIn => "Walk-in: Delete slot",
                    };
                    format!("• {} ({}) — {}", c.name, c.mac, action)
                })
                .collect();
            let title = if newly_expired.len() == 1 {
                format!("Wi-Fi Expired: {}", newly_expired[0].0.name)
            } else {
                format!("{} Wi-Fi Packages Expired", newly_expired.len())
            };
            let body = format!(
                "Past {}m grace period:\n{}",
                settings.expiry_grace_minutes,
                lines.join("\n")
            );
            dispatch_alert(
                state,
                "expiry",
                &title,
                &body,
                settings.telegram_expiry_alerts,
            )
            .await;
        }
    }

    // 2. Daily summary (default 21:00 / 9:00 PM local time, strictly once per local calendar day)
    let today_ymd = local_now.format("%Y-%m-%d").to_string();
    if local_now.hour() >= settings.daily_summary_hour
        && alert_state.last_daily_summary_date.as_deref() != Some(today_ymd.as_str())
    {
        alert_state.last_daily_summary_date = Some(today_ymd.clone());
        let _ = state.store.save_alert_state(&alert_state);

        let sales = state.store.list_sales().unwrap_or_default();
        let expenses = state.store.list_expenses().unwrap_or_default();
        let bw_logs = state.store.list_bandwidth_logs().unwrap_or_default();
        let snap = state.store.get_router_snapshot().ok().flatten();

        let (today_count, today_ugx): (usize, i64) = sales
            .iter()
            .filter(|s| s.paid_at.with_timezone(&Local).format("%Y-%m-%d").to_string() == today_ymd)
            .fold((0, 0), |(cnt, sum), s| (cnt + 1, sum + s.amount_ugx));

        let cur_year = local_now.year();
        let cur_month = local_now.month();
        let month_gross: i64 = sales
            .iter()
            .filter(|s| {
                let d = s.paid_at.with_timezone(&Local);
                d.year() == cur_year && d.month() == cur_month
            })
            .map(|s| s.amount_ugx)
            .sum();
        let month_other_exp: i64 = expenses
            .iter()
            .filter(|e| {
                let d = e.incurred_at.with_timezone(&Local);
                d.year() == cur_year && d.month() == cur_month
            })
            .map(|e| e.amount_ugx)
            .sum();
        let month_net = month_gross - settings.airtel_monthly_cost_ugx - month_other_exp;

        let active_count = customers.iter().filter(|c| c.is_active_at(now)).count();
        let due_tomorrow = customers
            .iter()
            .filter(|c| {
                c.expires_at
                    .map(|e| e > now && e <= now + Duration::hours(24))
                    .unwrap_or(false)
            })
            .count();

        let slots_txt = snap
            .as_ref()
            .filter(|s| s.ok)
            .map(|s| format!("{}/{} (router)", s.whitelist_count, settings.whitelist_slot_limit))
            .unwrap_or_else(|| format!("{}/{} (DB)", customers.len(), settings.whitelist_slot_limit));

        let target_gb = settings.monthly_allowance_gb * (settings.target_usage_pct / 100.0);
        let pace_gb = (target_gb / 30.0) * (local_now.day().min(30) as f64);
        let gb_txt = bw_logs
            .first()
            .map(|b| format!("{:.1} GB (pace {:.0} GB)", b.total_gb, pace_gb))
            .unwrap_or_else(|| format!("No reading (pace {:.0} GB)", pace_gb));

        let title = format!("Daily Wi-Fi Summary ({today_ymd})");
        let body = format!(
            "Today's sales: UGX {} ({} transactions)\nMonth net profit: UGX {} (gross UGX {})\nActive users: {} · Expiring <24h: {}\nWhitelist slots: {}\nData burn: {}",
            fmt_ugx(today_ugx),
            today_count,
            fmt_ugx(month_net),
            fmt_ugx(month_gross),
            active_count,
            due_tomorrow,
            slots_txt,
            gb_txt
        );

        dispatch_alert(
            state,
            "daily_summary",
            &title,
            &body,
            settings.telegram_daily_summary,
        )
        .await;
    }
}

/// Runs one batched Auto-Expiry cycle against the ZLT X17U when `settings.auto_expiry_enabled` is ON.
pub async fn run_auto_expiry_sweep(state: &AppState) {
    let Ok(settings) = state.store.get_settings() else {
        return;
    };
    if !settings.auto_expiry_enabled || !state.router_cfg.is_configured() {
        return;
    }

    // Refresh live router state first so our diff is 100% accurate
    let snap = match run_router_sync(state).await {
        Ok(s) if s.ok => s,
        Ok(s) => {
            warn!("Auto-expiry skipped: router sync failed: {:?}", s.error);
            return;
        }
        Err(e) => {
            warn!("Auto-expiry skipped: {}", e);
            return;
        }
    };

    let Ok(customers) = state.store.list_customers() else {
        return;
    };
    let conflicts = state.store.get_external_conflicts().unwrap_or_default();
    let plan = build_router_write_plan(&customers, &snap, &settings, &conflicts, Utc::now(), true);
    if !plan.can_apply || plan.actions.is_empty() {
        return;
    }

    let disabled_cnt = plan
        .actions
        .iter()
        .filter(|a| a.kind == RouterWriteActionKind::Disable)
        .count();
    let deleted_cnt = plan
        .actions
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                RouterWriteActionKind::Delete | RouterWriteActionKind::ReclaimDelete
            )
        })
        .count();

    match execute_router_actions(state, plan.actions.clone(), "auto_expiry").await {
        Ok((new_snap, _log)) => {
            info!(
                "Auto-expiry sweep succeeded: disabled {}, deleted {} ({}/32 slots)",
                disabled_cnt, deleted_cnt, new_snap.whitelist_count
            );
            let lines: Vec<String> = plan
                .actions
                .iter()
                .map(|a| format!("• {:?}: {} ({})", a.kind, a.customer_name, a.mac))
                .collect();
            let title = format!(
                "Auto-Expiry Applied ({} disabled, {} deleted)",
                disabled_cnt, deleted_cnt
            );
            let body = format!(
                "ZLT X17U updated cleanly ({}/{} slots used):\n{}",
                new_snap.whitelist_count,
                settings.whitelist_slot_limit,
                lines.join("\n")
            );
            dispatch_alert(
                state,
                "auto_expiry",
                &title,
                &body,
                settings.telegram_expiry_alerts,
            )
            .await;
        }
        Err(err) => {
            warn!("Auto-expiry sweep failed: {}", err);
            dispatch_alert(
                state,
                "auto_expiry_error",
                "Auto-Expiry Failed on ZLT X17U",
                &err,
                settings.telegram_expiry_alerts,
            )
            .await;
        }
    }
}

fn fmt_ugx(n: i64) -> String {
    let neg = n < 0;
    let s = n.abs().to_string();
    let mut out = String::new();
    for (idx, ch) in s.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    let formatted: String = out.chars().rev().collect();
    if neg {
        format!("-{formatted}")
    } else {
        formatted
    }
}
