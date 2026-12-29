use crate::models::{
    BandwidthLog, BusinessSettings, Customer, Expense, RouterSnapshot, Sale,
};
use redb::{Database, ReadableTable, TableDefinition};
use std::path::Path;
use std::sync::Arc;

const SETTINGS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("settings");
const CUSTOMERS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("customers");
const SALES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("sales");
const EXPENSES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("expenses");
const BANDWIDTH_TABLE: TableDefinition<&str, &str> = TableDefinition::new("bandwidth_logs");
const SNAPSHOT_TABLE: TableDefinition<&str, &str> = TableDefinition::new("router_snapshot");

#[derive(Clone)]
pub struct Store {
    db: Arc<Database>,
}

impl Store {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let db = Database::create(path).map_err(|e| format!("failed to open db: {e}"))?;
        // Ensure all tables exist on startup
        let write_txn = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = write_txn.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(CUSTOMERS_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(SALES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(EXPENSES_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(BANDWIDTH_TABLE).map_err(|e| e.to_string())?;
            let _ = write_txn.open_table(SNAPSHOT_TABLE).map_err(|e| e.to_string())?;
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
        // Sort: expired first, then soonest expiry, then newest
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
}
