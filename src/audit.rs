use crate::models::{
    normalize_mac, AuditItem, Customer, CustomerType, RouterSnapshot, WhitelistAudit, ZltMacRule,
};
use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// Cross-checks the live ZLT X17U MAC whitelist against the local customer database.
pub fn compute_whitelist_audit(
    customers: &[Customer],
    snapshot: &RouterSnapshot,
    now: DateTime<Utc>,
) -> WhitelistAudit {
    let mut audit = WhitelistAudit::default();

    let mut router_by_mac: HashMap<String, &ZltMacRule> = HashMap::new();
    for rule in &snapshot.whitelist_rules {
        router_by_mac.insert(normalize_mac(&rule.mac), rule);
    }

    let mut customer_by_mac: HashMap<String, &Customer> = HashMap::new();
    for c in customers {
        let mac = normalize_mac(&c.mac);
        if !mac.is_empty() {
            customer_by_mac.insert(mac, c);
        }
    }

    // 1. Inspect every customer in DB against router whitelist
    for c in customers {
        let mac = normalize_mac(&c.mac);
        if mac.is_empty() {
            continue;
        }
        let active = c.is_active_at(now);
        match router_by_mac.get(&mac) {
            Some(rule) => {
                if !active && rule.enable_rule {
                    let action = match c.customer_type {
                        CustomerType::Regular => {
                            "Toggle Enable OFF in router (keep slot for renewal)".to_string()
                        }
                        CustomerType::WalkIn => {
                            "DELETE from router whitelist (free 1 of 32 slots)".to_string()
                        }
                    };
                    audit.expired_but_enabled.push(AuditItem {
                        mac: mac.clone(),
                        customer_id: Some(c.id.clone()),
                        customer_name: Some(c.name.clone()),
                        customer_type: Some(c.customer_type.clone()),
                        router_remark: Some(rule.remark.clone()),
                        router_enabled: Some(rule.enable_rule),
                        expires_at: c.expires_at,
                        suggested_action: action,
                    });
                } else if !active && !rule.enable_rule && c.customer_type == CustomerType::WalkIn {
                    audit.walkin_expired_occupying_slot.push(AuditItem {
                        mac: mac.clone(),
                        customer_id: Some(c.id.clone()),
                        customer_name: Some(c.name.clone()),
                        customer_type: Some(c.customer_type.clone()),
                        router_remark: Some(rule.remark.clone()),
                        router_enabled: Some(false),
                        expires_at: c.expires_at,
                        suggested_action:
                            "DELETE expired walk-in entry to reclaim whitelist slot".to_string(),
                    });
                } else if active && !rule.enable_rule {
                    audit.active_but_not_enabled.push(AuditItem {
                        mac: mac.clone(),
                        customer_id: Some(c.id.clone()),
                        customer_name: Some(c.name.clone()),
                        customer_type: Some(c.customer_type.clone()),
                        router_remark: Some(rule.remark.clone()),
                        router_enabled: Some(false),
                        expires_at: c.expires_at,
                        suggested_action: format!(
                            "Toggle Enable ON & set Remark to '{}'",
                            c.suggested_remark()
                        ),
                    });
                }
            }
            None => {
                if active {
                    audit.active_but_not_enabled.push(AuditItem {
                        mac: mac.clone(),
                        customer_id: Some(c.id.clone()),
                        customer_name: Some(c.name.clone()),
                        customer_type: Some(c.customer_type.clone()),
                        router_remark: None,
                        router_enabled: None,
                        expires_at: c.expires_at,
                        suggested_action: format!(
                            "ADD MAC to router whitelist with Remark '{}'",
                            c.suggested_remark()
                        ),
                    });
                }
            }
        }
    }

    // 2. Inspect router whitelist slots not present in our DB
    for rule in &snapshot.whitelist_rules {
        let mac = normalize_mac(&rule.mac);
        if !customer_by_mac.contains_key(&mac) {
            audit.unknown_router_slots.push(AuditItem {
                mac,
                customer_id: None,
                customer_name: None,
                customer_type: None,
                router_remark: Some(rule.remark.clone()),
                router_enabled: Some(rule.enable_rule),
                expires_at: None,
                suggested_action:
                    "Import into customer register or DELETE from router to free slot".to_string(),
            });
        }
    }

    audit
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn flags_all_whitelist_mismatch_categories() {
        let now = Utc::now();
        let customers = vec![
            Customer {
                id: "1".into(),
                name: "Expired Regular".into(),
                phone: String::new(),
                mac: "AA:AA:AA:AA:AA:01".into(),
                customer_type: CustomerType::Regular,
                current_package_code: Some("monthly".into()),
                current_package_label: None,
                activated_at: None,
                expires_at: Some(now - Duration::hours(2)),
                notes: String::new(),
                created_at: now,
            },
            Customer {
                id: "2".into(),
                name: "Expired WalkIn".into(),
                phone: String::new(),
                mac: "AA:AA:AA:AA:AA:02".into(),
                customer_type: CustomerType::WalkIn,
                current_package_code: Some("4h".into()),
                current_package_label: None,
                activated_at: None,
                expires_at: Some(now - Duration::hours(1)),
                notes: String::new(),
                created_at: now,
            },
            Customer {
                id: "3".into(),
                name: "Paid Active".into(),
                phone: String::new(),
                mac: "AA:AA:AA:AA:AA:03".into(),
                customer_type: CustomerType::Regular,
                current_package_code: Some("weekly".into()),
                current_package_label: None,
                activated_at: None,
                expires_at: Some(now + Duration::days(3)),
                notes: String::new(),
                created_at: now,
            },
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
                ZltMacRule {
                    mac: "AA:AA:AA:AA:AA:01".into(),
                    enable_rule: true,
                    enable_link: true,
                    ippro: "IPV4V6".into(),
                    remark: "M-Exp".into(),
                },
                ZltMacRule {
                    mac: "AA:AA:AA:AA:AA:02".into(),
                    enable_rule: false,
                    enable_link: true,
                    ippro: "IPV4V6".into(),
                    remark: "4h-Walk".into(),
                },
                ZltMacRule {
                    mac: "BB:BB:BB:BB:BB:99".into(),
                    enable_rule: true,
                    enable_link: true,
                    ippro: "IPV4V6".into(),
                    remark: "Unknown".into(),
                },
            ],
            connected_devices: vec![],
        };

        let audit = compute_whitelist_audit(&customers, &snap, now);
        assert_eq!(audit.expired_but_enabled.len(), 1);
        assert_eq!(audit.walkin_expired_occupying_slot.len(), 1);
        assert_eq!(audit.active_but_not_enabled.len(), 1);
        assert_eq!(audit.unknown_router_slots.len(), 1);
    }
}

