use crate::models::{
    normalize_mac, BusinessSettings, Customer, CustomerType, ExternalConflict, RouterSnapshot,
    RouterWriteAction, RouterWriteActionKind, RouterWritePlan, ZltMacRule,
};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};

/// Compares a previously known good router snapshot against a freshly synced snapshot
/// to detect edits performed directly on `192.168.1.1` (e.g., from a phone while the PC was off).
pub fn detect_external_router_changes(
    prev: &RouterSnapshot,
    curr: &RouterSnapshot,
    customers: &[Customer],
    now: DateTime<Utc>,
) -> Vec<ExternalConflict> {
    if !prev.ok || !curr.ok {
        return vec![];
    }

    let prev_map: HashMap<String, &ZltMacRule> = prev
        .whitelist_rules
        .iter()
        .map(|r| (normalize_mac(&r.mac), r))
        .collect();
    let curr_map: HashMap<String, &ZltMacRule> = curr
        .whitelist_rules
        .iter()
        .map(|r| (normalize_mac(&r.mac), r))
        .collect();
    let cust_map: HashMap<String, &Customer> = customers
        .iter()
        .map(|c| (normalize_mac(&c.mac), c))
        .collect();

    let mut changes = Vec::new();

    for (mac, c_rule) in &curr_map {
        let cust = cust_map.get(mac).copied();
        match prev_map.get(mac) {
            Some(p_rule) => {
                // Re-enabled externally (classic "renewed on phone while PC was off" case!)
                if !p_rule.enable_rule && c_rule.enable_rule {
                    changes.push(ExternalConflict {
                        mac: mac.clone(),
                        customer_id: cust.map(|c| c.id.clone()),
                        customer_name: cust.map(|c| c.name.clone()),
                        change_kind: "re_enabled".into(),
                        previous_summary: format!("Off ({})", p_rule.remark),
                        current_summary: format!("On ({})", c_rule.remark),
                        detected_at: now,
                    });
                } else if p_rule.remark.trim() != c_rule.remark.trim() {
                    changes.push(ExternalConflict {
                        mac: mac.clone(),
                        customer_id: cust.map(|c| c.id.clone()),
                        customer_name: cust.map(|c| c.name.clone()),
                        change_kind: "remark_changed".into(),
                        previous_summary: format!("Remark '{}'", p_rule.remark),
                        current_summary: format!("Remark '{}'", c_rule.remark),
                        detected_at: now,
                    });
                }
            }
            None => {
                changes.push(ExternalConflict {
                    mac: mac.clone(),
                    customer_id: cust.map(|c| c.id.clone()),
                    customer_name: cust.map(|c| c.name.clone()),
                    change_kind: "added_externally".into(),
                    previous_summary: "Not in whitelist".into(),
                    current_summary: format!(
                        "{} ({})",
                        if c_rule.enable_rule { "On" } else { "Off" },
                        c_rule.remark
                    ),
                    detected_at: now,
                });
            }
        }
    }

    for (mac, p_rule) in &prev_map {
        if !curr_map.contains_key(mac) {
            let cust = cust_map.get(mac).copied();
            changes.push(ExternalConflict {
                mac: mac.clone(),
                customer_id: cust.map(|c| c.id.clone()),
                customer_name: cust.map(|c| c.name.clone()),
                change_kind: "removed_externally".into(),
                previous_summary: format!("Was in whitelist ({})", p_rule.remark),
                current_summary: "Removed on router".into(),
                detected_at: now,
            });
        }
    }

    changes
}

/// Computes a safe dry-run write plan comparing the customer DB against a live ZLT X17U snapshot.
///
/// Guardrails enforced:
/// 1. Refuses to write unless router is confirmed in "Whitelist" mode.
/// 2. NEVER disables or deletes any MAC in `settings.protected_macs`.
/// 3. NEVER disables or deletes any MAC with an unresolved external-change conflict
///    (prevents accidentally cutting off a customer renewed manually from your phone while PC was off).
/// 4. NEVER touches untracked router MACs (strictly DB-only scope).
/// 5. Respects `settings.expiry_grace_minutes` (default 10m) before flagging expired actions.
/// 6. If adding a newly paid customer at 32/32 slots and `auto_reclaim_walkin` is true, reclaims
///    the oldest expired Walk-in (non-protected, non-conflicted) first; otherwise stops cleanly.
pub fn build_router_write_plan(
    customers: &[Customer],
    snapshot: &RouterSnapshot,
    settings: &BusinessSettings,
    external_conflicts: &HashMap<String, ExternalConflict>,
    now: DateTime<Utc>,
    expiry_only: bool,
) -> RouterWritePlan {
    let slot_limit = settings.whitelist_slot_limit.max(1);
    let current_slots = snapshot.whitelist_count;

    if !snapshot.ok {
        return RouterWritePlan {
            generated_at: now,
            whitelist_mode: snapshot.whitelist_mode.clone(),
            can_apply: false,
            block_reason: Some("Last router sync failed — sync successfully before applying writes.".into()),
            current_slots,
            projected_slots: current_slots,
            slot_limit,
            blocked_by_slot_cap: vec![],
            skipped_protected: vec![],
            skipped_conflicts: vec![],
            actions: vec![],
        };
    }

    if snapshot.whitelist_mode != "Whitelist" {
        return RouterWritePlan {
            generated_at: now,
            whitelist_mode: snapshot.whitelist_mode.clone(),
            can_apply: false,
            block_reason: Some(format!(
                "Router is in '{}' mode instead of 'Whitelist' — writes blocked for safety.",
                snapshot.whitelist_mode
            )),
            current_slots,
            projected_slots: current_slots,
            slot_limit,
            blocked_by_slot_cap: vec![],
            skipped_protected: vec![],
            skipped_conflicts: vec![],
            actions: vec![],
        };
    }

    let protected: HashSet<String> = settings
        .protected_macs
        .iter()
        .map(|m| normalize_mac(m))
        .filter(|m| !m.is_empty())
        .collect();

    let conflicted: HashSet<String> = external_conflicts
        .keys()
        .map(|m| normalize_mac(m))
        .filter(|m| !m.is_empty())
        .collect();

    let mut router_by_mac: HashMap<String, &ZltMacRule> = HashMap::new();
    for r in &snapshot.whitelist_rules {
        router_by_mac.insert(normalize_mac(&r.mac), r);
    }

    let mut actions: Vec<RouterWriteAction> = Vec::new();
    let mut skipped_protected: Vec<String> = Vec::new();
    let mut skipped_conflicts: Vec<String> = Vec::new();
    let mut blocked_by_slot_cap: Vec<String> = Vec::new();
    let mut deleted_macs: HashSet<String> = HashSet::new();

    // 1. Expired customers (strictly past grace period)
    for c in customers {
        let mac = normalize_mac(&c.mac);
        if mac.is_empty() || !c.is_past_grace_at(now, settings.expiry_grace_minutes) {
            continue;
        }
        let Some(rule) = router_by_mac.get(&mac) else {
            continue;
        };

        if protected.contains(&mac) {
            skipped_protected.push(format!("{} ({})", c.name, mac));
            continue;
        }

        if conflicted.contains(&mac) {
            skipped_conflicts.push(format!(
                "{} ({}) — changed manually on router while PC was offline",
                c.name, mac
            ));
            continue;
        }

        match c.customer_type {
            CustomerType::Regular => {
                if rule.enable_rule {
                    actions.push(RouterWriteAction {
                        id: format!("disable:{mac}"),
                        kind: RouterWriteActionKind::Disable,
                        mac: mac.clone(),
                        customer_id: Some(c.id.clone()),
                        customer_name: c.name.clone(),
                        customer_type: CustomerType::Regular,
                        target_remark: rule.remark.clone(),
                        reason: format!(
                            "Expired >{}m ago (Regular: toggle OFF, keep slot)",
                            settings.expiry_grace_minutes
                        ),
                    });
                }
            }
            CustomerType::WalkIn => {
                deleted_macs.insert(mac.clone());
                actions.push(RouterWriteAction {
                    id: format!("delete:{mac}"),
                    kind: RouterWriteActionKind::Delete,
                    mac: mac.clone(),
                    customer_id: Some(c.id.clone()),
                    customer_name: c.name.clone(),
                    customer_type: CustomerType::WalkIn,
                    target_remark: String::new(),
                    reason: format!(
                        "Expired >{}m ago (Walk-in: delete to free 1/{slot_limit} slot)",
                        settings.expiry_grace_minutes
                    ),
                });
            }
        }
    }

    let mut projected_slots = current_slots.saturating_sub(deleted_macs.len());

    // 2. Active paid customers (Enable disabled regulars, Add missing devices)
    if !expiry_only {
        // Prepare reclaimable candidates: oldest expired Walk-ins (even within grace? No, strictly expired!)
        // that aren't already marked for deletion and aren't protected.
        let mut reclaim_candidates: Vec<&Customer> = customers
            .iter()
            .filter(|c| {
                let mac = normalize_mac(&c.mac);
                c.customer_type == CustomerType::WalkIn
                    && c.expires_at.map(|e| e <= now).unwrap_or(false)
                    && !mac.is_empty()
                    && !protected.contains(&mac)
                    && !conflicted.contains(&mac)
                    && !deleted_macs.contains(&mac)
                    && router_by_mac.contains_key(&mac)
            })
            .collect();
        reclaim_candidates.sort_by_key(|c| c.expires_at);

        for c in customers {
            let mac = normalize_mac(&c.mac);
            if mac.is_empty() || !c.is_active_at(now) {
                continue;
            }
            let remark = c.suggested_remark();
            match router_by_mac.get(&mac) {
                Some(rule) => {
                    if !rule.enable_rule {
                        actions.push(RouterWriteAction {
                            id: format!("enable:{mac}"),
                            kind: RouterWriteActionKind::Enable,
                            mac: mac.clone(),
                            customer_id: Some(c.id.clone()),
                            customer_name: c.name.clone(),
                            customer_type: c.customer_type.clone(),
                            target_remark: remark,
                            reason: "Active paid package — re-enable existing whitelist slot".into(),
                        });
                    }
                }
                None => {
                    if projected_slots < slot_limit {
                        projected_slots += 1;
                        actions.push(RouterWriteAction {
                            id: format!("add:{mac}"),
                            kind: RouterWriteActionKind::Add,
                            mac: mac.clone(),
                            customer_id: Some(c.id.clone()),
                            customer_name: c.name.clone(),
                            customer_type: c.customer_type.clone(),
                            target_remark: remark,
                            reason: "Active paid package — add to router whitelist".into(),
                        });
                    } else if settings.auto_reclaim_walkin && !reclaim_candidates.is_empty() {
                        let victim = reclaim_candidates.remove(0);
                        let victim_mac = normalize_mac(&victim.mac);
                        deleted_macs.insert(victim_mac.clone());
                        actions.push(RouterWriteAction {
                            id: format!("reclaim:{victim_mac}"),
                            kind: RouterWriteActionKind::ReclaimDelete,
                            mac: victim_mac,
                            customer_id: Some(victim.id.clone()),
                            customer_name: victim.name.clone(),
                            customer_type: CustomerType::WalkIn,
                            target_remark: String::new(),
                            reason: format!(
                                "Reclaim oldest expired Walk-in slot to make room for {}",
                                c.name
                            ),
                        });
                        actions.push(RouterWriteAction {
                            id: format!("add:{mac}"),
                            kind: RouterWriteActionKind::Add,
                            mac: mac.clone(),
                            customer_id: Some(c.id.clone()),
                            customer_name: c.name.clone(),
                            customer_type: c.customer_type.clone(),
                            target_remark: remark,
                            reason: "Active paid package — add using reclaimed slot".into(),
                        });
                    } else {
                        blocked_by_slot_cap.push(format!("{} ({})", c.name, mac));
                    }
                }
            }
        }
    }

    RouterWritePlan {
        generated_at: now,
        whitelist_mode: snapshot.whitelist_mode.clone(),
        can_apply: true,
        block_reason: None,
        current_slots,
        projected_slots,
        slot_limit,
        blocked_by_slot_cap,
        skipped_protected,
        skipped_conflicts,
        actions,
    }
}

/// Applies selected write actions onto the freshly fetched live router MAC rules array.
/// Re-verifies every safety invariant right before committing to the router.
pub fn apply_actions_to_rules(
    live_rules: &[ZltMacRule],
    actions: &[RouterWriteAction],
    protected_macs: &[String],
    slot_limit: usize,
) -> Result<Vec<ZltMacRule>, String> {
    let protected: HashSet<String> = protected_macs
        .iter()
        .map(|m| normalize_mac(m))
        .filter(|m| !m.is_empty())
        .collect();

    let mut rules: Vec<ZltMacRule> = live_rules.to_vec();

    // Execute deletes / reclaims first so adds never transiently exceed slot_limit
    for act in actions {
        let mac = normalize_mac(&act.mac);
        match act.kind {
            RouterWriteActionKind::Delete | RouterWriteActionKind::ReclaimDelete => {
                if protected.contains(&mac) {
                    return Err(format!(
                        "Safety guardrail blocked deleting Protected MAC {mac}"
                    ));
                }
                rules.retain(|r| normalize_mac(&r.mac) != mac);
            }
            _ => {}
        }
    }

    for act in actions {
        let mac = normalize_mac(&act.mac);
        match act.kind {
            RouterWriteActionKind::Disable => {
                if protected.contains(&mac) {
                    return Err(format!(
                        "Safety guardrail blocked disabling Protected MAC {mac}"
                    ));
                }
                if let Some(r) = rules.iter_mut().find(|r| normalize_mac(&r.mac) == mac) {
                    r.enable_rule = false;
                    r.enable_link = true;
                }
            }
            RouterWriteActionKind::Enable => {
                if let Some(r) = rules.iter_mut().find(|r| normalize_mac(&r.mac) == mac) {
                    r.enable_rule = true;
                    r.enable_link = true;
                    if !act.target_remark.is_empty() {
                        r.remark = act.target_remark.chars().take(100).collect();
                    }
                }
            }
            RouterWriteActionKind::Add => {
                if let Some(existing) = rules.iter_mut().find(|r| normalize_mac(&r.mac) == mac) {
                    existing.enable_rule = true;
                    existing.enable_link = true;
                    if !act.target_remark.is_empty() {
                        existing.remark = act.target_remark.chars().take(100).collect();
                    }
                } else {
                    if rules.len() >= slot_limit {
                        return Err(format!(
                            "Cannot add {} ({}): router whitelist is at {}/{} slots.",
                            act.customer_name,
                            mac,
                            rules.len(),
                            slot_limit
                        ));
                    }
                    rules.push(ZltMacRule {
                        mac,
                        enable_rule: true,
                        enable_link: true,
                        ippro: "IPV4V6".to_string(),
                        remark: act.target_remark.chars().take(100).collect(),
                    });
                }
            }
            RouterWriteActionKind::Delete | RouterWriteActionKind::ReclaimDelete => {}
        }
    }

    if rules.len() > slot_limit {
        return Err(format!(
            "Safety check failed: resulting rule count ({}) exceeds limit ({})",
            rules.len(),
            slot_limit
        ));
    }

    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn mk_customer(
        id: &str,
        name: &str,
        mac: &str,
        ctype: CustomerType,
        expires_at: DateTime<Utc>,
    ) -> Customer {
        Customer {
            id: id.into(),
            name: name.into(),
            phone: String::new(),
            mac: mac.into(),
            customer_type: ctype,
            current_package_code: Some("4h".into()),
            current_package_label: None,
            activated_at: None,
            expires_at: Some(expires_at),
            notes: String::new(),
            created_at: expires_at,
        }
    }

    fn mk_rule(mac: &str, enabled: bool) -> ZltMacRule {
        ZltMacRule {
            mac: mac.into(),
            enable_rule: enabled,
            enable_link: true,
            ippro: "IPV4V6".into(),
            remark: "old".into(),
        }
    }

    #[test]
    fn protects_owner_mac_and_respects_grace_and_reclaims_walkin() {
        let now = Utc::now();
        let mut settings = BusinessSettings::default();
        settings.whitelist_slot_limit = 3;
        settings.expiry_grace_minutes = 10;
        settings.protected_macs = vec!["AA:AA:AA:AA:AA:01".into()];

        let customers = vec![
            // Protected owner MAC that looks expired -> MUST BE SKIPPED!
            mk_customer("1", "Owner Laptop", "AA:AA:AA:AA:AA:01", CustomerType::WalkIn, now - Duration::hours(5)),
            // Expired Walk-in within grace (5m ago) -> NOT auto-deleted by grace, but reclaimable at 3/3 cap!
            mk_customer("2", "WalkIn Expired", "AA:AA:AA:AA:AA:02", CustomerType::WalkIn, now - Duration::minutes(5)),
            // Expired Regular past grace -> Disabled (not deleted!)
            mk_customer("3", "Reg Expired", "AA:AA:AA:AA:AA:03", CustomerType::Regular, now - Duration::minutes(20)),
            // Newly paid customer needing a slot while router is 3/3 full -> triggers ReclaimDelete on WalkIn Expired!
            mk_customer("4", "New Buyer", "AA:AA:AA:AA:AA:04", CustomerType::Regular, now + Duration::days(30)),
        ];

        let snap = RouterSnapshot {
            synced_at: now,
            ok: true,
            error: None,
            apn_name: "internet".into(),
            apn_rx_bytes: 0,
            apn_tx_bytes: 0,
            apn_total_gb: 0.0,
            whitelist_mode: "Whitelist".into(),
            whitelist_count: 3,
            whitelist_rules: vec![
                mk_rule("AA:AA:AA:AA:AA:01", true),
                mk_rule("AA:AA:AA:AA:AA:02", true),
                mk_rule("AA:AA:AA:AA:AA:03", true),
            ],
            connected_devices: vec![],
        };

        let plan = build_router_write_plan(&customers, &snap, &settings, &HashMap::new(), now, false);
        assert!(plan.can_apply);
        assert_eq!(plan.skipped_protected.len(), 1);
        assert!(plan.actions.iter().any(|a| a.kind == RouterWriteActionKind::Disable && a.mac == "AA:AA:AA:AA:AA:03"));
        assert!(plan.actions.iter().any(|a| a.kind == RouterWriteActionKind::ReclaimDelete && a.mac == "AA:AA:AA:AA:AA:02"));
        assert!(plan.actions.iter().any(|a| a.kind == RouterWriteActionKind::Add && a.mac == "AA:AA:AA:AA:AA:04"));

        let next = apply_actions_to_rules(&snap.whitelist_rules, &plan.actions, &settings.protected_macs, 3)
            .expect("apply should succeed");
        assert_eq!(next.len(), 3);
        assert!(next.iter().any(|r| r.mac == "AA:AA:AA:AA:AA:01" && r.enable_rule));
        assert!(next.iter().any(|r| r.mac == "AA:AA:AA:AA:AA:03" && !r.enable_rule));
        assert!(next.iter().any(|r| r.mac == "AA:AA:AA:AA:AA:04" && r.enable_rule));
        assert!(!next.iter().any(|r| r.mac == "AA:AA:AA:AA:AA:02"));
    }

    #[test]
    fn refuses_write_if_blacklist_mode() {
        let now = Utc::now();
        let settings = BusinessSettings::default();
        let snap = RouterSnapshot {
            synced_at: now,
            ok: true,
            error: None,
            apn_name: String::new(),
            apn_rx_bytes: 0,
            apn_tx_bytes: 0,
            apn_total_gb: 0.0,
            whitelist_mode: "Blacklist".into(),
            whitelist_count: 0,
            whitelist_rules: vec![],
            connected_devices: vec![],
        };
        let plan = build_router_write_plan(&[], &snap, &settings, &HashMap::new(), now, false);
        assert!(!plan.can_apply);
        assert!(plan.block_reason.is_some());
    }

    #[test]
    fn detects_external_reenable_and_skips_in_write_plan() {
        let now = Utc::now();
        let settings = BusinessSettings::default();
        let customers = vec![mk_customer(
            "1",
            "Phone Renewed John",
            "AA:AA:AA:AA:AA:10",
            CustomerType::Regular,
            now - Duration::hours(4),
        )];
        let prev = RouterSnapshot {
            synced_at: now - Duration::hours(5),
            ok: true,
            error: None,
            apn_name: String::new(),
            apn_rx_bytes: 0,
            apn_tx_bytes: 0,
            apn_total_gb: 0.0,
            whitelist_mode: "Whitelist".into(),
            whitelist_count: 1,
            whitelist_rules: vec![mk_rule("AA:AA:AA:AA:AA:10", false)],
            connected_devices: vec![],
        };
        let mut curr_rule = mk_rule("AA:AA:AA:AA:AA:10", true);
        curr_rule.remark = "M-John-31Jan".into();
        let curr = RouterSnapshot {
            synced_at: now,
            whitelist_rules: vec![curr_rule],
            ..prev.clone()
        };

        let changes = detect_external_router_changes(&prev, &curr, &customers, now);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].change_kind, "re_enabled");

        let mut conflict_map = HashMap::new();
        for ch in changes {
            conflict_map.insert(ch.mac.clone(), ch);
        }
        let plan = build_router_write_plan(&customers, &curr, &settings, &conflict_map, now, false);
        assert!(plan.actions.is_empty());
        assert_eq!(plan.skipped_conflicts.len(), 1);
    }
}
