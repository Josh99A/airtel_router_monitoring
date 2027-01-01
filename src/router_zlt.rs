use crate::models::{
    normalize_mac, RouterSnapshot, RouterWriteAction, ZltConnectedDevice, ZltMacRule,
};
use crate::planner::apply_actions_to_rules;
use chrono::Utc;
use md5::{Digest, Md5};
use reqwest::Client;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub url: String,
    pub username: String,
    pub password: String,
}

impl RouterConfig {
    pub fn is_configured(&self) -> bool {
        !self.url.trim().is_empty()
            && !self.username.trim().is_empty()
            && !self.password.is_empty()
    }
}

/// Client for the Airtel Smart Connect ZLT X17U (firmware 4.2.12).
/// Supports read-only sync AND guarded atomic MAC whitelist writes (never touches ODU/WAN/Wi-Fi/reboot).
pub struct ZltClient {
    http: Client,
    cfg: RouterConfig,
}

impl ZltClient {
    pub fn new(cfg: RouterConfig) -> Result<Self, String> {
        let http = Client::builder()
            .http1_only()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))?;
        Ok(Self { http, cfg })
    }

    fn endpoint(&self) -> String {
        format!("{}/cgi-bin/http.cgi", self.cfg.url.trim_end_matches('/'))
    }

    async fn post_cgi(&self, step: &str, body: Value) -> Result<Value, String> {
        let resp = self
            .http
            .post(self.endpoint())
            .header("Content-Type", "application/json;charset=UTF-8")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("[{step}] router request failed: {e}"))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| format!("[{step}] failed reading router body: {e}"))?;

        if !status.is_success() {
            return Err(format!("[{step}] router HTTP {status}"));
        }

        let start = text
            .find('{')
            .ok_or_else(|| format!("[{step}] router returned non-JSON response"))?;
        let val: Value = serde_json::from_str(&text[start..])
            .map_err(|e| format!("[{step}] invalid JSON from router: {e}"))?;

        if let Some(msg) = val.get("message").and_then(|v| v.as_str()) {
            if msg == "NO_AUTH" || msg == "LOGIN_TIMEOUT" {
                return Err(format!("[{step}] router auth error: {msg}"));
            }
        }
        Ok(val)
    }

    async fn get_csrf_token(&self, step: &str, session_id: &str) -> Result<String, String> {
        let res = self
            .post_cgi(
                step,
                json!({
                    "cmd": "f3b70f2f-8721-48c4-87ec-22d8c92dd3c9",
                    "method": "GET",
                    "sessionId": session_id
                }),
            )
            .await?;
        res.get("token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("[{step}] missing CSRF token from router"))
    }

    async fn login(&self) -> Result<String, String> {
        let challenge = self
            .post_cgi(
                "login_challenge",
                json!({
                    "cmd": "3830c61a-620d-47da-ae47-33d8401401c4",
                    "method": "GET",
                    "sessionId": ""
                }),
            )
            .await?;
        let login_token = challenge
            .get("token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "[login_challenge] missing login challenge token".to_string())?;

        let temp_session_id = generate_temp_session_id();

        let post_token = match self.get_csrf_token("csrf_pre_login", &temp_session_id).await {
            Ok(tok) => tok,
            Err(_) => login_token.to_string(),
        };

        let mut hasher = Sha256::new();
        hasher.update(login_token.as_bytes());
        hasher.update(self.cfg.password.as_bytes());
        let passwd_hex = hex::encode(hasher.finalize());

        let login_res = self
            .post_cgi(
                "login_post",
                json!({
                    "cmd": "d2aa9843-494b-4947-9621-a46ec652ecd9",
                    "method": "POST",
                    "username": self.cfg.username,
                    "passwd": passwd_hex,
                    "sessionId": temp_session_id,
                    "token": post_token
                }),
            )
            .await?;

        let ok = login_res
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !ok {
            let msg = login_res
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("login rejected");
            if msg == "alreadyLogin" {
                return Err(
                    "Router reports 'alreadyLogin': another admin session is open in your browser. Sign out of 192.168.1.1 and try again."
                        .to_string(),
                );
            }
            return Err(format!("[login_post] router login failed: {msg}"));
        }

        let active_session = login_res
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or(temp_session_id);

        Ok(active_session)
    }

    async fn logout(&self, session_id: &str) {
        if let Ok(csrf) = self.get_csrf_token("csrf_logout", session_id).await {
            let _ = self
                .post_cgi(
                    "logout",
                    json!({
                        "cmd": "677d89ca-2e5c-4481-81e3-cb6965ae77da",
                        "method": "POST",
                        "sessionId": session_id,
                        "token": csrf
                    }),
                )
                .await;
        }
    }

    /// Logs in, reads APN counters + connected devices + MAC whitelist mode & rules, then logs out cleanly.
    pub async fn fetch_read_only_snapshot(&self) -> RouterSnapshot {
        let now = Utc::now();
        if !self.cfg.is_configured() {
            return RouterSnapshot {
                synced_at: now,
                ok: false,
                error: Some(
                    "Router credentials not configured. Copy .env.example to .env and set ROUTER_USER and ROUTER_PASS."
                        .to_string(),
                ),
                apn_name: String::new(),
                apn_rx_bytes: 0,
                apn_tx_bytes: 0,
                apn_total_gb: 0.0,
                whitelist_mode: "Unknown".to_string(),
                whitelist_count: 0,
                whitelist_rules: vec![],
                connected_devices: vec![],
            };
        }

        let session_id = match self.login().await {
            Ok(id) => id,
            Err(err) => {
                return RouterSnapshot {
                    synced_at: now,
                    ok: false,
                    error: Some(err),
                    apn_name: String::new(),
                    apn_rx_bytes: 0,
                    apn_tx_bytes: 0,
                    apn_total_gb: 0.0,
                    whitelist_mode: "Unknown".to_string(),
                    whitelist_count: 0,
                    whitelist_rules: vec![],
                    connected_devices: vec![],
                };
            }
        };

        let result = self.read_all_authenticated(&session_id).await;
        self.logout(&session_id).await;

        match result {
            Ok(mut snap) => {
                snap.synced_at = Utc::now();
                snap
            }
            Err(err) => RouterSnapshot {
                synced_at: Utc::now(),
                ok: false,
                error: Some(err),
                apn_name: String::new(),
                apn_rx_bytes: 0,
                apn_tx_bytes: 0,
                apn_total_gb: 0.0,
                whitelist_mode: "Unknown".to_string(),
                whitelist_count: 0,
                whitelist_rules: vec![],
                connected_devices: vec![],
            },
        }
    }

    /// Atomically reads the live MAC whitelist, verifies Whitelist mode & Protected MAC guardrails,
    /// writes the updated MAC filter table (`POST cmd: 23`), invokes `u_apply`, re-reads state, and logs out cleanly.
    pub async fn apply_mac_whitelist_actions(
        &self,
        actions: &[RouterWriteAction],
        protected_macs: &[String],
        slot_limit: usize,
    ) -> Result<RouterSnapshot, String> {
        if !self.cfg.is_configured() {
            return Err("Router credentials not configured in .env".to_string());
        }
        if actions.is_empty() {
            return Err("No router actions selected to apply".to_string());
        }

        let session_id = self.login().await?;
        let outcome = self
            .write_and_apply_authenticated(&session_id, actions, protected_macs, slot_limit)
            .await;
        self.logout(&session_id).await;
        outcome
    }

    async fn write_and_apply_authenticated(
        &self,
        session_id: &str,
        actions: &[RouterWriteAction],
        protected_macs: &[String],
        slot_limit: usize,
    ) -> Result<RouterSnapshot, String> {
        // 1. Re-verify Whitelist mode live before touching anything
        let mode_val = self
            .post_cgi(
                "verify_mac_mode",
                json!({
                    "cmd": 28,
                    "method": "GET",
                    "sessionId": session_id
                }),
            )
            .await?;
        let mode = parse_filter_mode(&mode_val);
        if mode != "Whitelist" {
            return Err(format!(
                "Aborted write: router is in '{mode}' mode instead of 'Whitelist'"
            ));
        }

        // 2. Fetch live MAC rules array so we never clobber untracked entries
        let rules_val = self
            .post_cgi(
                "read_live_mac_rules",
                json!({
                    "cmd": 23,
                    "method": "GET",
                    "getfun": true,
                    "sessionId": session_id
                }),
            )
            .await?;
        let live_rules = parse_mac_rules(&rules_val);

        // 3. Apply guarded diff onto live array
        let next_rules = apply_actions_to_rules(&live_rules, actions, protected_macs, slot_limit)?;

        // 4. Serialize in exact ZLT X17U filteringRules format
        let datas: Vec<Value> = next_rules
            .iter()
            .map(|r| {
                json!({
                    "enableRule": r.enable_rule,
                    "enableLink": true,
                    "ippro": if r.ippro.is_empty() { "IPV4V6" } else { r.ippro.as_str() },
                    "mac": normalize_mac(&r.mac),
                    "remark": r.remark
                })
            })
            .collect();

        // 5. Fetch fresh CSRF token and POST cmd: 23 (save MAC filter rules)
        let csrf_save = self.get_csrf_token("csrf_mac_save", session_id).await?;
        let save_res = self
            .post_cgi(
                "save_mac_rules",
                json!({
                    "cmd": 23,
                    "method": "POST",
                    "sessionId": session_id,
                    "token": csrf_save,
                    "success": true,
                    "datas": datas
                }),
            )
            .await?;
        if !save_res
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Err(format!(
                "[save_mac_rules] router rejected MAC whitelist save: {}",
                save_res
            ));
        }

        // 6. Refresh CSRF token and invoke u_apply ("06df6e71-3091-4fd3-98c4-759127d0f366")
        let csrf_apply = self.get_csrf_token("csrf_mac_apply", session_id).await?;
        let apply_res = self
            .post_cgi(
                "apply_firewall",
                json!({
                    "cmd": "06df6e71-3091-4fd3-98c4-759127d0f366",
                    "method": "POST",
                    "sessionId": session_id,
                    "token": csrf_apply
                }),
            )
            .await?;
        if !apply_res
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Err(format!(
                "[apply_firewall] MAC rules saved, but firewall apply failed: {}",
                apply_res
            ));
        }

        // 7. Re-read fresh snapshot so dashboard reflects live post-apply state
        self.read_all_authenticated(session_id).await
    }

    async fn read_all_authenticated(&self, session_id: &str) -> Result<RouterSnapshot, String> {
        let apn = self
            .post_cgi(
                "apn_info",
                json!({
                    "cmd": "89af35c9-b448-4fc7-a477-828a3e9467f8",
                    "method": "GET",
                    "sessionId": session_id
                }),
            )
            .await?;
        let apn_name = json_str(&apn, "apn_name");
        let apn_rx_bytes = json_u64(&apn, "wan_rx_bytes");
        let apn_tx_bytes = json_u64(&apn, "wan_tx_bytes");
        let apn_total_gb = (apn_rx_bytes.saturating_add(apn_tx_bytes) as f64) / 1_073_741_824.0;

        let clients_val = self
            .post_cgi(
                "connected_devices",
                json!({
                    "cmd": "5332f5ee-5be9-4843-b85f-1b251aa5f4ff",
                    "method": "GET",
                    "sessionId": session_id
                }),
            )
            .await?;
        let connected_devices = parse_connected_devices(&clients_val);

        let mode_val = self
            .post_cgi(
                "mac_filter_mode",
                json!({
                    "cmd": 28,
                    "method": "GET",
                    "sessionId": session_id
                }),
            )
            .await?;
        let whitelist_mode = parse_filter_mode(&mode_val);

        let rules_val = self
            .post_cgi(
                "mac_filter_rules",
                json!({
                    "cmd": 23,
                    "method": "GET",
                    "getfun": true,
                    "sessionId": session_id
                }),
            )
            .await?;
        let whitelist_rules = parse_mac_rules(&rules_val);

        Ok(RouterSnapshot {
            synced_at: Utc::now(),
            ok: true,
            error: None,
            apn_name,
            apn_rx_bytes,
            apn_tx_bytes,
            apn_total_gb,
            whitelist_mode,
            whitelist_count: whitelist_rules.len(),
            whitelist_rules,
            connected_devices,
        })
    }
}

fn generate_temp_session_id() -> String {
    let mut h1 = Md5::new();
    h1.update(Uuid::new_v4().as_bytes());
    let mut h2 = Md5::new();
    h2.update(Uuid::new_v4().as_bytes());
    format!("{}{}", hex::encode(h1.finalize()), hex::encode(h2.finalize()))
}

fn json_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn json_u64(v: &Value, key: &str) -> u64 {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn parse_filter_mode(val: &Value) -> String {
    let accept_all = val
        .get("datas")
        .and_then(|d| d.as_array())
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("acceptAll"))
        .and_then(|b| b.as_bool());

    match accept_all {
        Some(false) => "Whitelist".to_string(),
        Some(true) => "Blacklist".to_string(),
        None => "Unknown".to_string(),
    }
}

fn parse_mac_rules(val: &Value) -> Vec<ZltMacRule> {
    let Some(arr) = val.get("datas").and_then(|d| d.as_array()) else {
        return vec![];
    };
    arr.iter()
        .filter_map(|item| {
            let mac = normalize_mac(&json_str(item, "mac"));
            if mac.is_empty() {
                return None;
            }
            let enable_rule = item
                .get("enableRule")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let enable_link = item
                .get("enableLink")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            let ippro = json_str(item, "ippro");
            let remark = json_str(item, "remark");
            Some(ZltMacRule {
                mac,
                enable_rule,
                enable_link,
                ippro,
                remark,
            })
        })
        .collect()
}

fn parse_connected_devices(val: &Value) -> Vec<ZltConnectedDevice> {
    let product_class = json_str(val, "sys_product_class");
    let idu_mac = normalize_mac(&json_str(val, "idu_mac_address"));
    let filter_idu = (product_class == "IDU" || product_class == "ODU") && !idu_mac.is_empty();

    let mut by_mac: HashMap<String, ZltConnectedDevice> = HashMap::new();

    if let Some(arr) = val.get("dhcp_list_info").and_then(|d| d.as_array()) {
        for item in arr {
            let mac = normalize_mac(&json_str(item, "mac"));
            if mac.is_empty() || (filter_idu && mac == idu_mac) {
                continue;
            }
            by_mac.insert(
                mac.clone(),
                ZltConnectedDevice {
                    hostname: json_str(item, "hostname"),
                    ip: json_str(item, "ip"),
                    mac,
                    band: "LAN/DHCP".to_string(),
                    ssid: String::new(),
                    txrate: String::new(),
                    rxrate: String::new(),
                    rssi: String::new(),
                },
            );
        }
    }

    for (field, band_label) in [
        ("wlan24g_wifi_info", "2.4 GHz"),
        ("wlan5g_wifi_info", "5 GHz"),
    ] {
        if let Some(arr) = val.get(field).and_then(|d| d.as_array()) {
            for item in arr {
                let mac = normalize_mac(&json_str(item, "mac"));
                if mac.is_empty() || (filter_idu && mac == idu_mac) {
                    continue;
                }
                let entry = by_mac
                    .entry(mac.clone())
                    .or_insert_with(|| ZltConnectedDevice {
                        hostname: json_str(item, "user"),
                        ip: json_str(item, "ip"),
                        mac,
                        band: band_label.to_string(),
                        ssid: String::new(),
                        txrate: String::new(),
                        rxrate: String::new(),
                        rssi: String::new(),
                    });
                if entry.hostname.is_empty() {
                    entry.hostname = json_str(item, "user");
                }
                if entry.ip.is_empty() {
                    entry.ip = json_str(item, "ip");
                }
                entry.band = band_label.to_string();
                entry.ssid = json_str(item, "ssid");
                entry.txrate = json_str(item, "txrate");
                entry.rxrate = json_str(item, "rxrate");
                entry.rssi = json_str(item, "rssi");
            }
        }
    }

    let mut list: Vec<ZltConnectedDevice> = by_mac.into_values().collect();
    list.sort_by(|a, b| a.band.cmp(&b.band).then_with(|| a.hostname.cmp(&b.hostname)));
    list
}
