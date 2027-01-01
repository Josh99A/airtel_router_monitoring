use crate::models::{
    AlertRecord, AlertState, BandwidthLog, BusinessSettings, CatchUpSummary, Customer, Expense,
    ExternalConflict, RouterSnapshot, RouterWriteLogEntry, Sale,
};
use chrono::{DateTime, Utc};
use redb::{Database, ReadableTable, TableDefinition};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

const SETTINGS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("settings");
const CUSTOMERS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("customers");
const SALES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("sales");
const EXPENSES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("expenses");
const BANDWIDTH_TABLE: TableDefinition<&str, &str> = TableDefinition::new("bandwidth_logs");
const SNAPSHOT_TABLE: TableDefinition<&str, &str> = TableDefinition::new("router_snapshot");
const WRITE_LOGS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("router_write_logs");
const ALERT_STATE_TABLE: TableDefinition<&str, &str> = TableDefinition::new("alert_state");
const ALERTS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("alerts_history");
const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("runtime_meta");

#[derive(Clone)]
pub struct Store {
    db: Arc<Database>,
}

impl Store {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let db = Database::create(path).map_err(|e| format!("failed to open db: {e}"))?;
        let write_txn = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = write_txn.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(CUSTOMERS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(SALES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(EXPENSES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(BANDWIDTH_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(SNAPSHOT_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(WRITE_LOGS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(ALERT_STATE_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(ALERTS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;

        Ok(Self { db: Arc::new(db) })
    }

    pub fn get_settings(&self) -> Result<BusinessSettings, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        match table.get("default").map_err(|e| e.to_string())? {
            Some(val) => serde_json::from_str(val.value()).map_err(|e| e.to_string()),
            None => Ok(BusinessSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &BusinessSettings) -> Result<(), String> {
        let json = serde_json::to_string(settings).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table.insert("default", json.as_str()).map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_customers(&self) -> Result<Vec<Customer>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(CUSTOMERS_TABLE).map_err(|e| e.to_string())?;
        let mut items = Vec::new();
        for entry in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let c: Customer = serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            items.push(c);
        }
        items.sort_by(|a, b| a.expires_at.cmp(&b.expires_at).then_with(|| b.created_at.cmp(&a.created_at)));
        Ok(items)
    }

    pub fn get_customer(&self, id: &str) -> Result<Option<Customer>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(CUSTOMERS_TABLE).map_err(|e| e.to_string())?;
        match table.get(id).map_err(|e| e.to_string())? {
            Some(val) => Ok(Some(serde_json::from_str(val.value()).map_err(|e| e.to_string())?)),
            None => Ok(None),
        }
    }

    pub fn upsert_customer(&self, customer: &Customer) -> Result<(), String> {
        let json = serde_json::to_string(customer).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(CUSTOMERS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(customer.id.as_str(), json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_customer(&self, id: &str) -> Result<bool, String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let removed = {
            let mut table = write_txn.open_table(CUSTOMERS_TABLE).map_err(|e| e.to_string())?;
            let found = table.remove(id).map_err(|e| e.to_string())?.is_some();
            found
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    pub fn list_sales(&self) -> Result<Vec<Sale>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(SALES_TABLE).map_err(|e| e.to_string())?;
        let mut items = Vec::new();
        for entry in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let s: Sale = serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            items.push(s);
        }
        items.sort_by(|a, b| b.paid_at.cmp(&a.paid_at));
        Ok(items)
    }

    pub fn add_sale(&self, sale: &Sale) -> Result<(), String> {
        let json = serde_json::to_string(sale).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(SALES_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(sale.id.as_str(), json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_expenses(&self) -> Result<Vec<Expense>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(EXPENSES_TABLE).map_err(|e| e.to_string())?;
        let mut items = Vec::new();
        for entry in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let e_item: Expense = serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            items.push(e_item);
        }
        items.sort_by(|a, b| b.incurred_at.cmp(&a.incurred_at));
        Ok(items)
    }

    pub fn add_expense(&self, expense: &Expense) -> Result<(), String> {
        let json = serde_json::to_string(expense).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(EXPENSES_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(expense.id.as_str(), json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_expense(&self, id: &str) -> Result<bool, String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let removed = {
            let mut table = write_txn.open_table(EXPENSES_TABLE).map_err(|e| e.to_string())?;
            let found = table.remove(id).map_err(|e| e.to_string())?.is_some();
            found
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    pub fn list_bandwidth_logs(&self) -> Result<Vec<BandwidthLog>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(BANDWIDTH_TABLE).map_err(|e| e.to_string())?;
        let mut items = Vec::new();
        for entry in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let b: BandwidthLog = serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            items.push(b);
        }
        items.sort_by(|a, b| b.recorded_at.cmp(&a.recorded_at));
        Ok(items)
    }

    pub fn add_bandwidth_log(&self, log: &BandwidthLog) -> Result<(), String> {
        let json = serde_json::to_string(log).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(BANDWIDTH_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(log.id.as_str(), json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn save_router_snapshot(&self, snap: &RouterSnapshot) -> Result<(), String> {
        let json = serde_json::to_string(snap).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(SNAPSHOT_TABLE).map_err(|e| e.to_string())?;
            table.insert("latest", json.as_str()).map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_router_snapshot(&self) -> Result<Option<RouterSnapshot>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(SNAPSHOT_TABLE).map_err(|e| e.to_string())?;
        match table.get("latest").map_err(|e| e.to_string())? {
            Some(val) => Ok(Some(serde_json::from_str(val.value()).map_err(|e| e.to_string())?)),
            None => Ok(None),
        }
    }

    /* ---------- v2 Write Logs ---------- */

    pub fn add_write_log(&self, entry: &RouterWriteLogEntry) -> Result<(), String> {
        let json = serde_json::to_string(entry).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(WRITE_LOGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(entry.id.as_str(), json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_write_logs(&self) -> Result<Vec<RouterWriteLogEntry>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(WRITE_LOGS_TABLE).map_err(|e| e.to_string())?;
        let mut items = Vec::new();
        for entry in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let log: RouterWriteLogEntry =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            items.push(log);
        }
        items.sort_by(|a, b| b.executed_at.cmp(&a.executed_at));
        Ok(items)
    }

    /* ---------- v2 Alert State & History ---------- */

    pub fn get_alert_state(&self) -> Result<AlertState, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(ALERT_STATE_TABLE).map_err(|e| e.to_string())?;
        match table.get("default").map_err(|e| e.to_string())? {
            Some(val) => serde_json::from_str(val.value()).map_err(|e| e.to_string()),
            None => Ok(AlertState::default()),
        }
    }

    pub fn save_alert_state(&self, state: &AlertState) -> Result<(), String> {
        let json = serde_json::to_string(state).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(ALERT_STATE_TABLE).map_err(|e| e.to_string())?;
            table.insert("default", json.as_str()).map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn add_alert(&self, alert: &AlertRecord) -> Result<(), String> {
        let json = serde_json::to_string(alert).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(ALERTS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(alert.id.as_str(), json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_alerts(&self) -> Result<Vec<AlertRecord>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(ALERTS_TABLE).map_err(|e| e.to_string())?;
        let mut items = Vec::new();
        for entry in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            let a: AlertRecord = serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            items.push(a);
        }
        items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(items)
    }

    /* ---------- v2.1 Heartbeat, Catch-Up & External Conflicts ---------- */

    pub fn get_last_heartbeat(&self) -> Result<Option<DateTime<Utc>>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        match table.get("last_heartbeat").map_err(|e| e.to_string())? {
            Some(val) => Ok(serde_json::from_str(val.value()).ok()),
            None => Ok(None),
        }
    }

    pub fn save_last_heartbeat(&self, ts: DateTime<Utc>) -> Result<(), String> {
        let json = serde_json::to_string(&ts).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("last_heartbeat", json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_catchup(&self) -> Result<Option<CatchUpSummary>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        match table.get("catchup").map_err(|e| e.to_string())? {
            Some(val) => Ok(Some(serde_json::from_str(val.value()).map_err(|e| e.to_string())?)),
            None => Ok(None),
        }
    }

    pub fn save_catchup(&self, summary: &CatchUpSummary) -> Result<(), String> {
        let json = serde_json::to_string(summary).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("catchup", json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_external_conflicts(&self) -> Result<HashMap<String, ExternalConflict>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        match table.get("external_conflicts").map_err(|e| e.to_string())? {
            Some(val) => serde_json::from_str(val.value()).map_err(|e| e.to_string()),
            None => Ok(HashMap::new()),
        }
    }

    pub fn save_external_conflicts(
        &self,
        conflicts: &HashMap<String, ExternalConflict>,
    ) -> Result<(), String> {
        let json = serde_json::to_string(conflicts).map_err(|e| e.to_string())?;
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("external_conflicts", json.as_str())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Atomically clears database tables inside a single ACID transaction.
    /// When `include_settings` is false, preserves `BusinessSettings` (package prices, targets, Protected MACs).
    pub fn reset_database(&self, include_settings: bool) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = write_txn.delete_table(CUSTOMERS_TABLE);
            let _ = write_txn.delete_table(SALES_TABLE);
            let _ = write_txn.delete_table(EXPENSES_TABLE);
            let _ = write_txn.delete_table(BANDWIDTH_TABLE);
            let _ = write_txn.delete_table(SNAPSHOT_TABLE);
            let _ = write_txn.delete_table(WRITE_LOGS_TABLE);
            let _ = write_txn.delete_table(ALERT_STATE_TABLE);
            let _ = write_txn.delete_table(ALERTS_TABLE);
            let _ = write_txn.delete_table(META_TABLE);
            if include_settings {
                let _ = write_txn.delete_table(SETTINGS_TABLE);
            }

            // Re-open all tables so subsequent reads always succeed cleanly
            let _ = write_txn.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(CUSTOMERS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(SALES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(EXPENSES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(BANDWIDTH_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(SNAPSHOT_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(WRITE_LOGS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(ALERT_STATE_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(ALERTS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::CustomerType;
    use uuid::Uuid;

    #[test]
    fn reset_database_respects_scope() {
        let path = std::env::temp_dir().join(format!("wifi_reset_test_{}.redb", Uuid::new_v4()));
        let store = Store::open(&path).expect("open temp db");

        let mut settings = BusinessSettings::default();
        settings.airtel_monthly_cost_ugx = 123_456;
        settings.protected_macs = vec!["AA:BB:CC:DD:EE:FF".into()];
        store.save_settings(&settings).unwrap();

        let cust = Customer {
            id: "c1".into(),
            name: "Demo".into(),
            phone: String::new(),
            mac: "11:22:33:44:55:66".into(),
            customer_type: CustomerType::Regular,
            current_package_code: None,
            current_package_label: None,
            activated_at: None,
            expires_at: None,
            notes: String::new(),
            created_at: Utc::now(),
        };
        store.upsert_customer(&cust).unwrap();
        assert_eq!(store.list_customers().unwrap().len(), 1);

        // 1. Data-only reset keeps settings & protected MACs
        store.reset_database(false).unwrap();
        assert!(store.list_customers().unwrap().is_empty());
        let kept = store.get_settings().unwrap();
        assert_eq!(kept.airtel_monthly_cost_ugx, 123_456);
        assert_eq!(kept.protected_macs.len(), 1);

        // 2. Full reset restores default settings
        store.reset_database(true).unwrap();
        let defaults = store.get_settings().unwrap();
        assert_eq!(defaults.airtel_monthly_cost_ugx, 100_000);
        assert!(defaults.protected_macs.is_empty());

        let _ = std::fs::remove_file(path);
    }
}
