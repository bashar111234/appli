use crate::config::{decrypt_secret, encrypt_secret, validate_ipv4, validate_port, AppConfig};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

pub struct Db {
    conn: Mutex<Connection>,
    enc_key: [u8; 32],
    db_path: String,
    storage_ptr: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceRow {
    pub ip: String,
    pub status: String,
    pub hostname: String,
    pub custom_name: String,
    pub model: String,
    pub board_name: String,
    pub kernel: String,
    pub release_desc: String,
    pub model_group: String,
    pub fw_subgroup: String,
    pub is_switch: i64,
    pub has_dropbear: i64,
    pub has_snmpd: i64,
    pub has_stats: i64,
    pub can_backup: i64,
    pub can_upload: i64,
    pub ssh_open: i64,
    pub was_ssh_open: i64,
    pub patch_name: String,
    pub patch_file: String,
    pub patch_exists: i64,
    pub family: String,
    pub distribution: String,
    pub fw_version: String,
    pub target: String,
    pub strategy_used: String,
    pub auth_status: String,
    pub http_info: String,
    pub tplink_compliant: Option<i64>,
    pub tplink_compliance_note: String,
    pub snmp_raw: String,
    pub health: String,
    pub last_note: String,
    pub last_seen: String,
    pub last_audit_json: String,
    pub ping_ms: Option<f64>,
    pub overlay_free_kb: Option<i64>,
    pub mac: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LbRouter {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default)]
    pub api_user: String,
    #[serde(default)]
    pub api_pass: String,
    #[serde(default)]
    pub selected_wans: Vec<String>,
}

fn default_api_port() -> u16 {
    8728
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredGroup {
    pub username: String,
    pub passwords: Vec<String>,
}

impl Db {
    pub fn open(cfg: &AppConfig) -> Result<Self, String> {
        let conn = Connection::open(&cfg.db_path)
            .map_err(|e| format!("Failed to open SQLite {:?}: {}", cfg.db_path, e))?;
        let _ = conn.busy_timeout(std::time::Duration::from_secs(10));
        let _ = conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;",
        );
        let db = Self {
            conn: Mutex::new(conn),
            enc_key: cfg.cred_enc_key,
            db_path: cfg.db_path.to_string_lossy().to_string(),
            storage_ptr: cfg.storage_ptr.to_string_lossy().to_string(),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn db_path(&self) -> &str {
        &self.db_path
    }

    pub fn init_schema(&self) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS devices (
                ip TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'unknown',
                hostname TEXT DEFAULT '',
                model TEXT DEFAULT '',
                board_name TEXT DEFAULT '',
                kernel TEXT DEFAULT '',
                release_desc TEXT DEFAULT '',
                patch_name TEXT DEFAULT '',
                patch_exists INTEGER DEFAULT 0,
                has_dropbear INTEGER DEFAULT 0,
                has_snmpd INTEGER DEFAULT 0,
                has_stats INTEGER DEFAULT 0,
                can_backup INTEGER DEFAULT 0,
                can_upload INTEGER DEFAULT 0,
                ssh_open INTEGER DEFAULT 0,
                http_info TEXT DEFAULT '',
                auth_status TEXT DEFAULT '',
                snmp_raw TEXT DEFAULT '',
                health TEXT DEFAULT '',
                last_note TEXT DEFAULT '',
                last_seen TEXT DEFAULT '',
                last_audit_json TEXT DEFAULT '',
                model_group TEXT DEFAULT '',
                fw_subgroup TEXT DEFAULT '',
                is_switch INTEGER DEFAULT 0,
                ping_ms REAL,
                family TEXT DEFAULT '',
                patch_file TEXT DEFAULT '',
                updated_at TEXT DEFAULT '',
                distribution TEXT DEFAULT '',
                fw_version TEXT DEFAULT '',
                target TEXT DEFAULT '',
                overlay_free_kb INTEGER,
                strategy_used TEXT DEFAULT '',
                tplink_compliant INTEGER,
                tplink_compliance_note TEXT DEFAULT '',
                was_ssh_open INTEGER DEFAULT 0,
                custom_name TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS snmp_state (
                ip TEXT PRIMARY KEY,
                last_ts TEXT DEFAULT '',
                online INTEGER DEFAULT 0,
                fail_streak INTEGER DEFAULT 0,
                down_since TEXT DEFAULT '',
                last_uptime_sec INTEGER,
                last_note TEXT DEFAULT '',
                last_sample_json TEXT DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS snmp_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                ip TEXT NOT NULL,
                online INTEGER NOT NULL DEFAULT 0,
                ping_ms REAL,
                snmp_ok INTEGER NOT NULL DEFAULT 0,
                uptime_sec INTEGER,
                load1 REAL,
                mem_pct INTEGER,
                w2_ch INTEGER, w2_tx INTEGER, w2_noise INTEGER, w2_busy INTEGER, w2_clients INTEGER,
                w5_ch INTEGER, w5_tx INTEGER, w5_noise INTEGER, w5_busy INTEGER, w5_clients INTEGER,
                raw_stats TEXT DEFAULT '',
                note TEXT DEFAULT '',
                cpu_pct INTEGER,
                ram_total_mb REAL,
                ram_avail_mb REAL,
                ram_used_pct INTEGER,
                flash_pct INTEGER,
                rx_mbps REAL,
                tx_mbps REAL,
                eth_speed_mbps INTEGER,
                eth_errors INTEGER,
                rx_bytes_total INTEGER,
                tx_bytes_total INTEGER,
                severity TEXT DEFAULT 'ok'
            );
            CREATE INDEX IF NOT EXISTS idx_snmp_samples_ip_ts ON snmp_samples(ip, ts);
            CREATE TABLE IF NOT EXISTS snmp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                ip TEXT NOT NULL,
                hostname TEXT DEFAULT '',
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'info',
                message TEXT NOT NULL,
                duration_sec INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS mikrotik_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                role TEXT NOT NULL,
                ip TEXT NOT NULL,
                online INTEGER NOT NULL DEFAULT 0,
                uptime_sec INTEGER,
                cpu_pct INTEGER,
                ram_used_pct INTEGER,
                ram_total_mb REAL,
                temp_c REAL,
                voltage REAL,
                dl_mbps REAL DEFAULT 0,
                ul_mbps REAL DEFAULT 0,
                delta_dl_bytes INTEGER DEFAULT 0,
                delta_ul_bytes INTEGER DEFAULT 0,
                active_users INTEGER DEFAULT 0,
                unauth_hosts INTEGER DEFAULT 0,
                vlan_dl_mbps REAL DEFAULT 0,
                vlan_ul_mbps REAL DEFAULT 0,
                vlan_delta_dl_bytes INTEGER DEFAULT 0,
                vlan_delta_ul_bytes INTEGER DEFAULT 0,
                estiraha_dl_mbps REAL DEFAULT 0,
                estiraha_ul_mbps REAL DEFAULT 0,
                estiraha_delta_dl_bytes INTEGER DEFAULT 0,
                estiraha_delta_ul_bytes INTEGER DEFAULT 0,
                wan_up INTEGER DEFAULT 0,
                wan_total INTEGER DEFAULT 0,
                loss_mbps REAL DEFAULT 0,
                loss_pct REAL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                title TEXT NOT NULL,
                device_count INTEGER DEFAULT 0,
                ok_count INTEGER DEFAULT 0,
                warn_count INTEGER DEFAULT 0,
                crit_count INTEGER DEFAULT 0,
                json_file TEXT NOT NULL DEFAULT '',
                pdf_file TEXT DEFAULT '',
                html_file TEXT DEFAULT '',
                report_type TEXT DEFAULT 'audit',
                scope_label TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS remediations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                ip TEXT NOT NULL,
                wave TEXT DEFAULT '',
                status TEXT NOT NULL,
                summary TEXT DEFAULT '',
                backup_file TEXT DEFAULT '',
                commands_json TEXT DEFAULT '[]',
                verify_json TEXT DEFAULT '{}',
                rolled_back INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS device_backups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_ip TEXT NOT NULL,
                filename TEXT NOT NULL UNIQUE,
                is_initial_baseline INTEGER NOT NULL DEFAULT 0,
                source TEXT DEFAULT '',
                created_at TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS captured_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                board_name TEXT DEFAULT '',
                model TEXT DEFAULT '',
                distribution TEXT DEFAULT '',
                fw_version TEXT DEFAULT '',
                kernel TEXT DEFAULT '',
                target TEXT DEFAULT '',
                strategy_used TEXT DEFAULT '',
                overlay_free_kb INTEGER,
                dts_info_json TEXT DEFAULT '{}',
                captured_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS temp_ssh_sessions (
                ip TEXT PRIMARY KEY,
                opened_by_us INTEGER NOT NULL DEFAULT 1,
                strategy_used TEXT DEFAULT '',
                mode TEXT DEFAULT 'audit_only',
                backup_file TEXT DEFAULT '',
                opened_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
            );"
        ).map_err(|e| format!("init_schema error: {}", e))?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str, default: &str) -> String {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM app_settings WHERE key=?1",
            params![key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_else(|| default.to_string())
    }

    pub fn set_setting(&self, key: &str, val: &str) {
        let ts = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO app_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            params![key, val, ts],
        );
    }

    pub fn encrypt_value(&self, plain: &str) -> String {
        let p = plain.trim();
        if p.is_empty() {
            String::new()
        } else {
            encrypt_secret(&self.enc_key, p)
        }
    }

    pub fn decrypt_value(&self, val: &str) -> String {
        let v = val.trim();
        if v.is_empty() {
            String::new()
        } else {
            decrypt_secret(&self.enc_key, v)
        }
    }

    pub fn get_telegram_token(&self) -> String {
        let raw = self.get_setting("telegram_bot_token", "");
        decrypt_secret(&self.enc_key, raw.trim()).trim().to_string()
    }

    pub fn set_telegram_token(&self, plain: &str) {
        let p = plain.trim();
        if p.is_empty() {
            self.set_setting("telegram_bot_token", "");
        } else {
            let enc = encrypt_secret(&self.enc_key, p);
            self.set_setting("telegram_bot_token", &enc);
        }
    }

    pub fn get_brand_settings(&self) -> Value {
        let tz = self.get_setting("brand_timezone", crate::config::DEFAULT_TIMEZONE);
        let theme = self.get_setting("brand_default_theme", "dark");
        serde_json::json!({
            "network_name": self.get_setting("brand_network_name", ""),
            "support_phone": self.get_setting("brand_support_phone", ""),
            "logo_url": self.get_setting("brand_logo_url", ""),
            "bg_url": self.get_setting("brand_bg_url", ""),
            "default_theme": if theme == "light" { "light" } else { "dark" },
            "timezone": if tz.trim().is_empty() { crate::config::DEFAULT_TIMEZONE.to_string() } else { tz },
            "report_footer": crate::config::FIXED_REPORT_FOOTER
        })
    }

    pub fn get_monitor_community(&self, fallback: &str) -> String {
        let v = self.get_setting("snmp_community", "");
        if !v.trim().is_empty() {
            return v.trim().to_string();
        }
        fallback.to_string()
    }

    pub fn get_estiraha_vlans(&self) -> Vec<String> {
        let raw = self.get_setting("estiraha_vlan_names", "");
        if let Ok(v) = serde_json::from_str::<Vec<String>>(&raw) {
            let out: Vec<String> = v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            if !out.is_empty() {
                return out;
            }
        }
        let legacy = self.get_setting("setup_estiraha_vlans", "");
        if let Ok(v) = serde_json::from_str::<Vec<String>>(&legacy) {
            return v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        Vec::new()
    }

    pub fn set_estiraha_vlans(&self, vlans: &[String]) -> Vec<String> {
        let mut clean = Vec::new();
        for v in vlans {
            let t = v.trim().to_string();
            if !t.is_empty() && !clean.contains(&t) {
                clean.push(t);
            }
        }
        let j = serde_json::to_string(&clean).unwrap_or_else(|_| "[]".to_string());
        self.set_setting("estiraha_vlan_names", &j);
        self.set_setting("setup_estiraha_vlans", &j);
        clean
    }

    pub fn get_lb_routers(&self, decrypt: bool) -> Vec<LbRouter> {
        let raw = self.get_setting("lb_routers_enc", "");
        if let Ok(mut list) = serde_json::from_str::<Vec<LbRouter>>(&raw) {
            for r in &mut list {
                if decrypt {
                    r.api_pass = decrypt_secret(&self.enc_key, &r.api_pass);
                } else {
                    r.api_pass = if r.api_pass.is_empty() { String::new() } else { "••••••".to_string() };
                }
            }
            return list;
        }
        Vec::new()
    }

    pub fn set_lb_routers(&self, routers: Vec<LbRouter>) -> Vec<LbRouter> {
        let prev_raw = self.get_setting("lb_routers_enc", "");
        let prev_list: Vec<LbRouter> = serde_json::from_str(&prev_raw).unwrap_or_default();
        let mut saved = Vec::new();
        for (i, mut r) in routers.into_iter().enumerate() {
            r.ip = r.ip.trim().to_string();
            if r.ip.is_empty() || !validate_ipv4(&r.ip) {
                continue;
            }
            if r.id.trim().is_empty() {
                r.id = format!("lb{}", i + 1);
            }
            if r.name.trim().is_empty() {
                r.name = format!("راوتر دمج {}", i + 1);
            }
            r.api_port = validate_port(Some(r.api_port as i64), 8728);
            let prev_match = prev_list
                .iter()
                .find(|p| (!r.id.is_empty() && p.id == r.id) || p.ip == r.ip);
            if r.api_pass.is_empty() || r.api_pass.starts_with("••") {
                r.api_pass = prev_match
                    .map(|p| p.api_pass.clone())
                    .unwrap_or_default();
            } else {
                r.api_pass = encrypt_secret(&self.enc_key, &r.api_pass);
            }
            if r.selected_wans.is_empty() {
                if let Some(pm) = prev_match {
                    if !pm.selected_wans.is_empty() {
                        r.selected_wans = pm.selected_wans.clone();
                    }
                }
            }
            saved.push(r);
        }
        if let Ok(j) = serde_json::to_string(&saved) {
            self.set_setting("lb_routers_enc", &j);
        }
        saved
    }

    pub fn get_ap_credentials(&self, decrypt: bool) -> Vec<CredGroup> {
        let raw = self.get_setting("ap_credentials_enc", "");
        if let Ok(mut list) = serde_json::from_str::<Vec<CredGroup>>(&raw) {
            for g in &mut list {
                if decrypt {
                    g.passwords = g.passwords.iter().map(|p| decrypt_secret(&self.enc_key, p)).filter(|p| !p.is_empty()).collect();
                } else {
                    g.passwords = g.passwords.iter().map(|_| "••••••••".to_string()).collect();
                }
            }
            return list;
        }
        Vec::new()
    }

    pub fn set_ap_credentials(&self, groups: Vec<CredGroup>) {
        let mut out = Vec::new();
        for g in groups {
            let u = g.username.trim();
            let user = if u.is_empty() { "root" } else { u };
            let pws: Vec<String> = g
                .passwords
                .into_iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty() && !p.starts_with("••"))
                .map(|p| encrypt_secret(&self.enc_key, &p))
                .collect();
            if !pws.is_empty() {
                out.push(CredGroup {
                    username: user.to_string(),
                    passwords: pws,
                });
            }
        }
        if let Ok(j) = serde_json::to_string(&out) {
            self.set_setting("ap_credentials_enc", &j);
        }
    }

    pub fn merge_ap_credentials(&self, groups: Vec<CredGroup>) {
        let raw = self.get_setting("ap_credentials_enc", "");
        let mut existing: Vec<CredGroup> = serde_json::from_str(&raw).unwrap_or_default();
        for g in groups {
            let u_raw = g.username.trim();
            let user = if u_raw.is_empty() { "root" } else { u_raw };
            let incoming: Vec<String> = g
                .passwords
                .into_iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty() && !p.starts_with("••"))
                .collect();
            if incoming.is_empty() {
                continue;
            }
            if let Some(pos) = existing.iter().position(|e| e.username.eq_ignore_ascii_case(user)) {
                let mut seen: std::collections::HashSet<String> = existing[pos]
                    .passwords
                    .iter()
                    .map(|ep| decrypt_secret(&self.enc_key, ep))
                    .collect();
                for pw in incoming {
                    if seen.insert(pw.clone()) {
                        existing[pos].passwords.push(encrypt_secret(&self.enc_key, &pw));
                    }
                }
            } else {
                let mut seen = std::collections::HashSet::new();
                let mut enc_pws = Vec::new();
                for pw in incoming {
                    if seen.insert(pw.clone()) {
                        enc_pws.push(encrypt_secret(&self.enc_key, &pw));
                    }
                }
                if !enc_pws.is_empty() {
                    existing.push(CredGroup {
                        username: user.to_string(),
                        passwords: enc_pws,
                    });
                }
            }
        }
        if let Ok(j) = serde_json::to_string(&existing) {
            self.set_setting("ap_credentials_enc", &j);
        }
    }

    pub fn upsert_device_basic(
        &self,
        ip: &str,
        status: &str,
        hostname: &str,
        model: &str,
        has_snmpd: i64,
        ping_ms: Option<f64>,
        note: &str,
        ts: &str,
    ) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO devices (ip, status, hostname, model, has_snmpd, ping_ms, last_note, last_seen, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(ip) DO UPDATE SET
               status=CASE WHEN excluded.status != '' THEN excluded.status ELSE devices.status END,
               hostname=CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
               model=CASE WHEN excluded.model != '' THEN excluded.model ELSE devices.model END,
               has_snmpd=MAX(devices.has_snmpd, excluded.has_snmpd),
               ping_ms=COALESCE(excluded.ping_ms, devices.ping_ms),
               last_note=CASE WHEN excluded.last_note != '' THEN excluded.last_note ELSE devices.last_note END,
               last_seen=excluded.last_seen,
               updated_at=excluded.updated_at",
            params![ip, status, hostname, model, has_snmpd, ping_ms, note, ts],
        );
    }

    pub fn set_device_custom_name(&self, ip: &str, name: &str) -> String {
        let clean = name.trim().chars().take(60).collect::<String>();
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE devices SET custom_name=?1 WHERE ip=?2",
            params![clean, ip],
        );
        clean
    }

    pub fn list_devices(&self) -> Vec<DeviceRow> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT ip, COALESCE(status,''), COALESCE(hostname,''), COALESCE(custom_name,''),
                    COALESCE(model,''), COALESCE(board_name,''), COALESCE(kernel,''),
                    COALESCE(release_desc,''), COALESCE(model_group,''), COALESCE(fw_subgroup,''),
                    COALESCE(is_switch,0), COALESCE(has_dropbear,0), COALESCE(has_snmpd,0), COALESCE(has_stats,0),
                    COALESCE(can_backup,0), COALESCE(can_upload,0), COALESCE(ssh_open,0), COALESCE(was_ssh_open,0),
                    COALESCE(patch_name,''), COALESCE(patch_file,''), COALESCE(patch_exists,0),
                    COALESCE(family,''), COALESCE(distribution,''), COALESCE(fw_version,''), COALESCE(target,''),
                    COALESCE(strategy_used,''), COALESCE(auth_status,''), COALESCE(http_info,''),
                    tplink_compliant, COALESCE(tplink_compliance_note,''),
                    COALESCE(snmp_raw,''), COALESCE(health,''), COALESCE(last_note,''),
                    COALESCE(last_seen,''), COALESCE(last_audit_json,''), ping_ms, overlay_free_kb
             FROM devices ORDER BY ip ASC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt
            .query_map([], |r| {
                Ok(DeviceRow {
                    ip: r.get(0)?,
                    status: r.get(1)?,
                    hostname: r.get(2)?,
                    custom_name: r.get(3)?,
                    model: r.get(4)?,
                    board_name: r.get(5)?,
                    kernel: r.get(6)?,
                    release_desc: r.get(7)?,
                    model_group: r.get(8)?,
                    fw_subgroup: r.get(9)?,
                    is_switch: r.get(10)?,
                    has_dropbear: r.get(11)?,
                    has_snmpd: r.get(12)?,
                    has_stats: r.get(13)?,
                    can_backup: r.get(14)?,
                    can_upload: r.get(15)?,
                    ssh_open: r.get(16)?,
                    was_ssh_open: r.get(17)?,
                    patch_name: r.get(18)?,
                    patch_file: r.get(19)?,
                    patch_exists: r.get(20)?,
                    family: r.get(21)?,
                    distribution: r.get(22)?,
                    fw_version: r.get(23)?,
                    target: r.get(24)?,
                    strategy_used: r.get(25)?,
                    auth_status: r.get(26)?,
                    http_info: r.get(27)?,
                    tplink_compliant: r.get(28)?,
                    tplink_compliance_note: r.get(29)?,
                    snmp_raw: r.get(30)?,
                    health: r.get(31)?,
                    last_note: r.get(32)?,
                    last_seen: r.get(33)?,
                    last_audit_json: r.get(34)?,
                    ping_ms: r.get(35)?,
                    overlay_free_kb: r.get(36)?,
                    mac: String::new(),
                })
            })
            .ok();
        match rows {
            Some(iter) => iter.flatten().collect(),
            None => Vec::new(),
        }
    }

    pub fn upsert_device_map(&self, ip: &str, fields: &serde_json::Map<String, Value>, ts: &str) {
        const ALLOWED: &[&str] = &[
            "status", "hostname", "model", "board_name", "kernel", "release_desc",
            "patch_name", "patch_exists", "has_dropbear", "has_snmpd", "has_stats",
            "can_backup", "can_upload", "ssh_open", "http_info", "auth_status",
            "snmp_raw", "health", "last_note", "last_seen", "last_audit_json",
            "model_group", "fw_subgroup", "is_switch", "ping_ms", "family",
            "patch_file", "distribution", "fw_version", "target", "overlay_free_kb",
            "strategy_used", "tplink_compliant", "tplink_compliance_note", "was_ssh_open",
        ];
        let mut cols = Vec::<String>::new();
        let mut vals = Vec::<rusqlite::types::Value>::new();
        for (k, v) in fields {
            if k == "ip" || !ALLOWED.contains(&k.as_str()) {
                continue;
            }
            let sv = match v {
                Value::Null => rusqlite::types::Value::Null,
                Value::Bool(b) => rusqlite::types::Value::Integer(if *b { 1 } else { 0 }),
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        rusqlite::types::Value::Integer(i)
                    } else if let Some(f) = n.as_f64() {
                        rusqlite::types::Value::Real(f)
                    } else {
                        rusqlite::types::Value::Null
                    }
                }
                Value::String(s) => rusqlite::types::Value::Text(s.clone()),
                other => rusqlite::types::Value::Text(other.to_string()),
            };
            cols.push(k.clone());
            vals.push(sv);
        }
        cols.push("updated_at".to_string());
        vals.push(rusqlite::types::Value::Text(ts.to_string()));
        if !cols.iter().any(|c| c == "last_seen") {
            cols.push("last_seen".to_string());
            vals.push(rusqlite::types::Value::Text(ts.to_string()));
        }

        let conn = self.conn.lock().unwrap();
        let exists: bool = conn
            .query_row("SELECT 1 FROM devices WHERE ip=?1", params![ip], |_| Ok(true))
            .optional()
            .ok()
            .flatten()
            .unwrap_or(false);

        if exists {
            let set_clause = cols
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{}=?{}", c, i + 1))
                .collect::<Vec<_>>()
                .join(", ");
            let mut all_vals = vals;
            all_vals.push(rusqlite::types::Value::Text(ip.to_string()));
            let sql = format!("UPDATE devices SET {} WHERE ip=?{}", set_clause, all_vals.len());
            let _ = conn.execute(&sql, rusqlite::params_from_iter(all_vals));
        } else {
            let mut all_cols = vec!["ip".to_string()];
            all_cols.extend(cols);
            let mut all_vals = vec![rusqlite::types::Value::Text(ip.to_string())];
            all_vals.extend(vals);
            let placeholders = (1..=all_vals.len())
                .map(|i| format!("?{}", i))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "INSERT INTO devices ({}) VALUES ({})",
                all_cols.join(", "),
                placeholders
            );
            let _ = conn.execute(&sql, rusqlite::params_from_iter(all_vals));
        }
    }

    pub fn get_device(&self, ip: &str) -> Option<DeviceRow> {
        self.list_devices().into_iter().find(|d| d.ip == ip)
    }

    pub fn count_active_devices(&self) -> usize {
        self.list_devices()
            .iter()
            .filter(|d| d.status != "empty")
            .count()
    }

    pub fn get_snmp_state_map(&self) -> HashMap<String, (String, i64, i64, String, String, Value)> {
        let mut map = HashMap::new();
        let conn = self.conn.lock().unwrap();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, COALESCE(last_ts,''), COALESCE(online,0), COALESCE(fail_streak,0),
                    COALESCE(down_since,''), COALESCE(last_note,''), COALESCE(last_sample_json,'{}')
             FROM snmp_state",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let ip: String = r.get(0)?;
                let last_ts: String = r.get(1)?;
                let online: i64 = r.get(2)?;
                let fail_streak: i64 = r.get(3)?;
                let down_since: String = r.get(4)?;
                let last_note: String = r.get(5)?;
                let jstr: String = r.get(6)?;
                let jval: Value = serde_json::from_str(&jstr).unwrap_or_else(|_| serde_json::json!({}));
                Ok((ip, (last_ts, online, fail_streak, down_since, last_note, jval)))
            }) {
                for item in rows.flatten() {
                    map.insert(item.0, item.1);
                }
            }
        }
        map
    }

    pub fn save_snmp_sample(&self, sample: &Value, down_since: &str, fail_streak: i64, max_rows: i64) {
        let ip = sample.get("ip").and_then(|v| v.as_str()).unwrap_or("");
        let ts = sample.get("ts").and_then(|v| v.as_str()).unwrap_or("");
        let online = sample.get("online").and_then(|v| v.as_i64()).unwrap_or(0);
        let snmp_ok = sample.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0);
        let note = sample.get("note").and_then(|v| v.as_str()).unwrap_or("");
        let uptime_sec = sample.get("uptime_sec").and_then(|v| v.as_i64());
        let jstr = serde_json::to_string(sample).unwrap_or_else(|_| "{}".to_string());

        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO snmp_state (ip, last_ts, online, fail_streak, down_since, last_uptime_sec, last_note, last_sample_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(ip) DO UPDATE SET
               last_ts=excluded.last_ts, online=excluded.online, fail_streak=excluded.fail_streak,
               down_since=excluded.down_since, last_uptime_sec=COALESCE(excluded.last_uptime_sec, snmp_state.last_uptime_sec),
               last_note=excluded.last_note, last_sample_json=excluded.last_sample_json",
            params![ip, ts, online, fail_streak, down_since, uptime_sec, note, jstr],
        );
        let _ = conn.execute(
            "INSERT INTO snmp_samples (
                ts, ip, online, ping_ms, snmp_ok, uptime_sec, load1, mem_pct,
                w2_ch, w2_tx, w2_noise, w2_busy, w2_clients,
                w5_ch, w5_tx, w5_noise, w5_busy, w5_clients,
                raw_stats, note, cpu_pct, ram_total_mb, ram_avail_mb, ram_used_pct,
                flash_pct, rx_mbps, tx_mbps, eth_speed_mbps, eth_errors,
                rx_bytes_total, tx_bytes_total, severity
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23, ?24,
                ?25, ?26, ?27, ?28, ?29,
                ?30, ?31, ?32
             )",
            params![
                ts,
                ip,
                online,
                sample.get("ping_ms").and_then(|v| v.as_f64()),
                snmp_ok,
                uptime_sec,
                sample.get("load1").and_then(|v| v.as_f64()),
                sample.get("mem_pct").and_then(|v| v.as_i64()),
                sample.get("w2_ch").and_then(|v| v.as_i64()),
                sample.get("w2_tx").and_then(|v| v.as_i64()),
                sample.get("w2_noise").and_then(|v| v.as_i64()),
                sample.get("w2_busy").and_then(|v| v.as_i64()),
                sample.get("w2_clients").and_then(|v| v.as_i64()),
                sample.get("w5_ch").and_then(|v| v.as_i64()),
                sample.get("w5_tx").and_then(|v| v.as_i64()),
                sample.get("w5_noise").and_then(|v| v.as_i64()),
                sample.get("w5_busy").and_then(|v| v.as_i64()),
                sample.get("w5_clients").and_then(|v| v.as_i64()),
                sample.get("raw_stats").and_then(|v| v.as_str()).unwrap_or(""),
                note,
                sample.get("cpu_pct").and_then(|v| v.as_i64()),
                sample.get("ram_total_mb").and_then(|v| v.as_f64()),
                sample.get("ram_avail_mb").and_then(|v| v.as_f64()),
                sample.get("ram_used_pct").and_then(|v| v.as_i64()),
                sample.get("flash_pct").and_then(|v| v.as_i64()),
                sample.get("rx_mbps").and_then(|v| v.as_f64()),
                sample.get("tx_mbps").and_then(|v| v.as_f64()),
                sample.get("eth_speed_mbps").and_then(|v| v.as_i64()),
                sample.get("eth_errors").and_then(|v| v.as_i64()),
                sample.get("rx_bytes_total").and_then(|v| v.as_i64()),
                sample.get("tx_bytes_total").and_then(|v| v.as_i64()),
                sample.get("severity").and_then(|v| v.as_str()).unwrap_or("ok"),
            ],
        );
        // Protect NAND/RAM flash from unbounded growth
        if max_rows > 0 {
            let _ = conn.execute(
                "DELETE FROM snmp_samples WHERE id NOT IN (SELECT id FROM snmp_samples ORDER BY id DESC LIMIT ?1)",
                params![max_rows],
            );
        }
    }

    pub fn add_snmp_event(&self, ts: &str, ip: &str, hostname: &str, ev_type: &str, severity: &str, msg: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO snmp_events (ts, ip, hostname, event_type, severity, message, duration_sec)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![ts, ip, hostname, ev_type, severity, msg],
        );
        let _ = conn.execute(
            "DELETE FROM snmp_events WHERE id NOT IN (SELECT id FROM snmp_events ORDER BY id DESC LIMIT 400)",
            [],
        );
    }

    pub fn list_snmp_events(&self, limit: i64, ip_filter: Option<&str>) -> Vec<Value> {
        let conn = self.conn.lock().unwrap();
        let (sql, bind_ip): (&str, Option<String>) = if let Some(ip) = ip_filter {
            ("SELECT id, ts, ip, COALESCE(hostname,''), event_type, severity, message, duration_sec FROM snmp_events WHERE ip=?1 ORDER BY id DESC LIMIT ?2", Some(ip.to_string()))
        } else {
            ("SELECT id, ts, ip, COALESCE(hostname,''), event_type, severity, message, duration_sec FROM snmp_events ORDER BY id DESC LIMIT ?1", None)
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(sql) {
            let mapper = |r: &rusqlite::Row| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "ts": r.get::<_, String>(1)?,
                    "ip": r.get::<_, String>(2)?,
                    "hostname": r.get::<_, String>(3)?,
                    "event_type": r.get::<_, String>(4)?,
                    "severity": r.get::<_, String>(5)?,
                    "message": r.get::<_, String>(6)?,
                    "duration_sec": r.get::<_, i64>(7)?,
                }))
            };
            let res = if let Some(ip) = bind_ip {
                stmt.query_map(params![ip, limit], mapper)
            } else {
                stmt.query_map(params![limit], mapper)
            };
            if let Ok(iter) = res {
                out = iter.flatten().collect();
            }
        }
        out
    }

    pub fn recent_snmp_samples_for_ip(&self, ip: &str, limit: i64) -> Vec<Value> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ts, online, ping_ms, cpu_pct, ram_used_pct, rx_mbps, tx_mbps, w2_clients, w5_clients, w2_busy, w5_busy
             FROM snmp_samples WHERE ip=?1 ORDER BY id DESC LIMIT ?2",
        ) {
            if let Ok(rows) = stmt.query_map(params![ip, limit], |r| {
                Ok(serde_json::json!({
                    "ts": r.get::<_, String>(0)?,
                    "online": r.get::<_, i64>(1)?,
                    "ping_ms": r.get::<_, Option<f64>>(2)?,
                    "cpu_pct": r.get::<_, Option<i64>>(3)?,
                    "ram_used_pct": r.get::<_, Option<i64>>(4)?,
                    "rx_mbps": r.get::<_, Option<f64>>(5)?,
                    "tx_mbps": r.get::<_, Option<f64>>(6)?,
                    "w2_clients": r.get::<_, Option<i64>>(7)?,
                    "w5_clients": r.get::<_, Option<i64>>(8)?,
                    "w2_busy": r.get::<_, Option<i64>>(9)?,
                    "w5_busy": r.get::<_, Option<i64>>(10)?,
                }))
            }) {
                out = rows.flatten().collect();
            }
        }
        out
    }

    pub fn add_mikrotik_sample(
        &self,
        ts: &str,
        role: &str,
        ip: &str,
        cpu_pct: Option<i64>,
        ram_pct: Option<i64>,
        uptime_sec: Option<i64>,
        temp_c: Option<f64>,
        voltage: Option<f64>,
        dl_mbps: f64,
        ul_mbps: f64,
        delta_dl: i64,
        delta_ul: i64,
        active_users: i64,
        unauth_hosts: i64,
        est_dl_mbps: f64,
        est_ul_mbps: f64,
        est_delta_dl: i64,
        est_delta_ul: i64,
        wan_up: i64,
        wan_total: i64,
    ) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO mikrotik_samples (
                ts, role, ip, online, uptime_sec, cpu_pct, ram_used_pct, temp_c, voltage,
                dl_mbps, ul_mbps, delta_dl_bytes, delta_ul_bytes, active_users, unauth_hosts,
                estiraha_dl_mbps, estiraha_ul_mbps, estiraha_delta_dl_bytes, estiraha_delta_ul_bytes,
                wan_up, wan_total
             ) VALUES (?1,?2,?3,1,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
            params![
                ts, role, ip, uptime_sec, cpu_pct, ram_pct, temp_c, voltage,
                dl_mbps, ul_mbps, delta_dl, delta_ul, active_users, unauth_hosts,
                est_dl_mbps, est_ul_mbps, est_delta_dl, est_delta_ul, wan_up, wan_total
            ],
        );
        let _ = conn.execute(
            "DELETE FROM mikrotik_samples WHERE id NOT IN (SELECT id FROM mikrotik_samples ORDER BY id DESC LIMIT 4000)",
            [],
        );
    }

    pub fn mikrotik_period_summary(&self, start_ts: &str, end_ts: &str) -> Value {
        let conn = self.conn.lock().unwrap();
        let (lb_dl, lb_ul): (f64, f64) = conn
            .query_row(
                "SELECT COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0)
                 FROM mikrotik_samples WHERE role='loadbalancer' AND ts BETWEEN ?1 AND ?2",
                params![start_ts, end_ts],
                |r| Ok((r.get::<_, i64>(0)? as f64, r.get::<_, i64>(1)? as f64)),
            )
            .unwrap_or((0.0, 0.0));
        let (dist_dl, dist_ul, est_dl, est_ul): (f64, f64, f64, f64) = conn
            .query_row(
                "SELECT COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0),
                        COALESCE(SUM(estiraha_delta_dl_bytes),0), COALESCE(SUM(estiraha_delta_ul_bytes),0)
                 FROM mikrotik_samples WHERE role='distribution' AND ts BETWEEN ?1 AND ?2",
                params![start_ts, end_ts],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as f64,
                        r.get::<_, i64>(1)? as f64,
                        r.get::<_, i64>(2)? as f64,
                        r.get::<_, i64>(3)? as f64,
                    ))
                },
            )
            .unwrap_or((0.0, 0.0, 0.0, 0.0));
        let to_gb = |b: f64| ((b / (1024.0 * 1024.0 * 1024.0)) * 100.0).round() / 100.0;
        serde_json::json!({
            "lb_dl_gb": to_gb(lb_dl),
            "lb_ul_gb": to_gb(lb_ul),
            "lb_total_gb": to_gb(lb_dl + lb_ul),
            "dist_dl_gb": to_gb(dist_dl),
            "dist_ul_gb": to_gb(dist_ul),
            "estiraha_gb": to_gb(est_dl + est_ul),
            "net_dist_gb": to_gb((dist_dl + dist_ul - est_dl - est_ul).max(0.0)),
            "start_ts": start_ts,
            "end_ts": end_ts,
        })
    }

    pub fn add_report(&self, ts: &str, title: &str, dev_cnt: i64, ok_cnt: i64, warn_cnt: i64, crit_cnt: i64, rtype: &str) -> i64 {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO reports (created_at, title, device_count, ok_count, warn_count, crit_count, json_file, report_type, scope_label)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', ?7, 'rust_lab')",
            params![ts, title, dev_cnt, ok_cnt, warn_cnt, crit_cnt, rtype],
        );
        conn.last_insert_rowid()
    }

    pub fn list_reports(&self, limit: i64) -> Vec<Value> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, created_at, title, device_count, ok_count, warn_count, crit_count, COALESCE(report_type,'audit')
             FROM reports ORDER BY id DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![limit], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "created_at": r.get::<_, String>(1)?,
                    "title": r.get::<_, String>(2)?,
                    "device_count": r.get::<_, i64>(3)?,
                    "ok_count": r.get::<_, i64>(4)?,
                    "warn_count": r.get::<_, i64>(5)?,
                    "crit_count": r.get::<_, i64>(6)?,
                    "report_type": r.get::<_, String>(7)?,
                }))
            }) {
                out = rows.flatten().collect();
            }
        }
        out
    }

    pub fn add_remediation(
        &self,
        ts: &str,
        ip: &str,
        wave: &str,
        status: &str,
        summary: &str,
        backup_file: &str,
        commands: &Value,
        verify: &Value,
        rolled_back: i64,
    ) {
        let conn = self.conn.lock().unwrap();
        let cmd_s = serde_json::to_string(commands).unwrap_or_else(|_| "[]".to_string());
        let ver_s = serde_json::to_string(verify).unwrap_or_else(|_| "{}".to_string());
        let _ = conn.execute(
            "INSERT INTO remediations (created_at, ip, wave, status, summary, backup_file, commands_json, verify_json, rolled_back)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![ts, ip, wave, status, summary, backup_file, cmd_s, ver_s, rolled_back],
        );
    }

    pub fn list_remediations(&self, limit: i64) -> Vec<Value> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, created_at, ip, wave, status, summary, backup_file, rolled_back
             FROM remediations ORDER BY id DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![limit], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "created_at": r.get::<_, String>(1)?,
                    "ip": r.get::<_, String>(2)?,
                    "wave": r.get::<_, String>(3)?,
                    "status": r.get::<_, String>(4)?,
                    "summary": r.get::<_, String>(5)?,
                    "backup_file": r.get::<_, String>(6)?,
                    "rolled_back": r.get::<_, i64>(7)?,
                }))
            }) {
                out = rows.flatten().collect();
            }
        }
        out
    }

    pub fn register_device_backup(
        &self,
        device_ip: &str,
        filename: &str,
        is_initial_baseline: Option<bool>,
        source: &str,
        ts: &str,
    ) {
        let fname = Path::new(filename)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if device_ip.trim().is_empty() || fname.is_empty() {
            return;
        }
        let conn = self.conn.lock().unwrap();
        let flag = match is_initial_baseline {
            Some(true) => 1i64,
            Some(false) => 0i64,
            None => {
                let has_base: bool = conn
                    .query_row(
                        "SELECT 1 FROM device_backups WHERE device_ip=?1 AND is_initial_baseline=1 LIMIT 1",
                        params![device_ip],
                        |_| Ok(true),
                    )
                    .optional()
                    .ok()
                    .flatten()
                    .unwrap_or(false);
                if has_base { 0 } else { 1 }
            }
        };
        let _ = conn.execute(
            "INSERT OR IGNORE INTO device_backups (device_ip, filename, is_initial_baseline, source, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![device_ip, fname, flag, source, ts],
        );
    }

    pub fn list_device_backups(&self, is_root_user: bool, limit: i64) -> Vec<Value> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        let sql = if is_root_user {
            "SELECT id, device_ip, filename, is_initial_baseline, source, created_at
             FROM device_backups ORDER BY id DESC LIMIT ?1"
        } else {
            "SELECT id, device_ip, filename, is_initial_baseline, source, created_at
             FROM device_backups WHERE is_initial_baseline=1 ORDER BY id DESC LIMIT ?1"
        };
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(rows) = stmt.query_map(params![limit], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "device_ip": r.get::<_, String>(1)?,
                    "filename": r.get::<_, String>(2)?,
                    "is_initial_baseline": r.get::<_, i64>(3)? == 1,
                    "source": r.get::<_, String>(4)?,
                    "created_at": r.get::<_, String>(5)?,
                }))
            }) {
                out = rows.flatten().collect();
            }
        }
        out
    }

    pub fn is_baseline_backup(&self, filename: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT is_initial_baseline FROM device_backups WHERE filename=?1 LIMIT 1",
            params![filename],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|v| v == 1)
        .unwrap_or(false)
    }

    pub fn upsert_captured_profile(
        &self,
        ip: &str,
        board_name: &str,
        model: &str,
        distribution: &str,
        fw_version: &str,
        kernel: &str,
        target: &str,
        strategy_used: &str,
        overlay_free_kb: Option<i64>,
        dts_info: &Value,
        ts: &str,
    ) {
        let dts_str = serde_json::to_string(dts_info).unwrap_or_else(|_| "{}".to_string());
        let conn = self.conn.lock().unwrap();
        let existing: Option<i64> = conn
            .query_row(
                "SELECT id FROM captured_profiles WHERE ip=?1 ORDER BY id DESC LIMIT 1",
                params![ip],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if let Some(id) = existing {
            let _ = conn.execute(
                "UPDATE captured_profiles
                 SET board_name=?1, model=?2, distribution=?3, fw_version=?4, kernel=?5,
                     target=?6, strategy_used=?7, overlay_free_kb=?8, dts_info_json=?9, captured_at=?10
                 WHERE id=?11",
                params![
                    board_name, model, distribution, fw_version, kernel,
                    target, strategy_used, overlay_free_kb, dts_str, ts, id
                ],
            );
        } else {
            let _ = conn.execute(
                "INSERT INTO captured_profiles
                 (ip, board_name, model, distribution, fw_version, kernel, target, strategy_used, overlay_free_kb, dts_info_json, captured_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    ip, board_name, model, distribution, fw_version, kernel,
                    target, strategy_used, overlay_free_kb, dts_str, ts
                ],
            );
        }
    }

    pub fn list_captured_profiles(&self, limit: i64) -> Vec<Value> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, ip, COALESCE(board_name,''), COALESCE(model,''), COALESCE(distribution,''),
                    COALESCE(fw_version,''), COALESCE(kernel,''), COALESCE(target,''),
                    COALESCE(strategy_used,''), overlay_free_kb, captured_at
             FROM captured_profiles ORDER BY id DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![limit], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "ip": r.get::<_, String>(1)?,
                    "board_name": r.get::<_, String>(2)?,
                    "model": r.get::<_, String>(3)?,
                    "distribution": r.get::<_, String>(4)?,
                    "fw_version": r.get::<_, String>(5)?,
                    "kernel": r.get::<_, String>(6)?,
                    "target": r.get::<_, String>(7)?,
                    "strategy_used": r.get::<_, String>(8)?,
                    "overlay_free_kb": r.get::<_, Option<i64>>(9)?,
                    "captured_at": r.get::<_, String>(10)?,
                }))
            }) {
                out = rows.flatten().collect();
            }
        }
        out
    }

    pub fn get_captured_profile(&self, id: i64) -> Option<Value> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, ip, COALESCE(board_name,''), COALESCE(model,''), COALESCE(distribution,''),
                    COALESCE(fw_version,''), COALESCE(kernel,''), COALESCE(target,''),
                    COALESCE(strategy_used,''), overlay_free_kb, COALESCE(dts_info_json,'{}'), captured_at
             FROM captured_profiles WHERE id=?1",
            params![id],
            |r| {
                let dts_str: String = r.get(10)?;
                let dts: Value = serde_json::from_str(&dts_str).unwrap_or_else(|_| serde_json::json!({}));
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "ip": r.get::<_, String>(1)?,
                    "board_name": r.get::<_, String>(2)?,
                    "model": r.get::<_, String>(3)?,
                    "distribution": r.get::<_, String>(4)?,
                    "fw_version": r.get::<_, String>(5)?,
                    "kernel": r.get::<_, String>(6)?,
                    "target": r.get::<_, String>(7)?,
                    "strategy_used": r.get::<_, String>(8)?,
                    "overlay_free_kb": r.get::<_, Option<i64>>(9)?,
                    "dts_info": dts,
                    "captured_at": r.get::<_, String>(11)?,
                }))
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn record_temp_ssh(
        &self,
        ip: &str,
        opened_by_us: bool,
        strategy_used: &str,
        mode: &str,
        backup_file: &str,
        opened_at: &str,
        expires_at: &str,
    ) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO temp_ssh_sessions (ip, opened_by_us, strategy_used, mode, backup_file, opened_at, expires_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open')
             ON CONFLICT(ip) DO UPDATE SET
               opened_by_us=excluded.opened_by_us,
               strategy_used=excluded.strategy_used,
               mode=excluded.mode,
               backup_file=excluded.backup_file,
               opened_at=excluded.opened_at,
               expires_at=excluded.expires_at,
               status='open'",
            params![ip, if opened_by_us { 1 } else { 0 }, strategy_used, mode, backup_file, opened_at, expires_at],
        );
    }

    pub fn mark_temp_ssh_closed(&self, ip: &str, status: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE temp_ssh_sessions SET status=?1 WHERE ip=?2",
            params![status, ip],
        );
    }

    pub fn list_open_temp_ssh(&self) -> Vec<Value> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, opened_by_us, strategy_used, mode, backup_file, opened_at, expires_at, status
             FROM temp_ssh_sessions WHERE status='open' ORDER BY opened_at DESC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(serde_json::json!({
                    "ip": r.get::<_, String>(0)?,
                    "opened_by_us": r.get::<_, i64>(1)? == 1,
                    "strategy_used": r.get::<_, String>(2)?,
                    "mode": r.get::<_, String>(3)?,
                    "backup_file": r.get::<_, String>(4)?,
                    "opened_at": r.get::<_, String>(5)?,
                    "expires_at": r.get::<_, String>(6)?,
                    "status": r.get::<_, String>(7)?,
                }))
            }) {
                out = rows.flatten().collect();
            }
        }
        out
    }

    pub fn list_expired_open_temp_ssh(&self, now_ts: &str) -> Vec<(String, String, String)> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, COALESCE(strategy_used,''), COALESCE(mode,'audit_only')
             FROM temp_ssh_sessions
             WHERE status='open' AND opened_by_us=1 AND expires_at <= ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![now_ts], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
            }) {
                out = rows.flatten().collect();
            }
        }
        out
    }

    pub fn reset_telemetry_baseline(&self) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute_batch(
            "DELETE FROM snmp_samples;
             DELETE FROM snmp_events;
             DELETE FROM mikrotik_samples;",
        );
    }

    pub fn migrate_to_usb(&self, usb_mount: &str) -> Result<String, String> {
        let target_dir = Path::new(usb_mount).join("alqanas_data");
        std::fs::create_dir_all(&target_dir)
            .map_err(|e| format!("تعذر إنشاء مجلد التخزين على الفلاشة: {}", e))?;
        let target_db = target_dir.join("fleet.db");
        let target_str = target_db.to_string_lossy().to_string();
        if target_str != self.db_path && !target_db.exists() {
            let conn = self.conn.lock().unwrap();
            let esc_path = target_str.replace('\'', "''");
            conn.execute_batch(&format!("VACUUM INTO '{}'", esc_path))
                .map_err(|e| format!("تعذر نسخ قاعدة البيانات إلى USB: {}", e))?;
        }
        std::fs::write(&self.storage_ptr, &target_str)
            .map_err(|e| format!("تعذر حفظ مؤشر التخزين: {}", e))?;
        self.set_setting("db_on_usb", "1");
        self.set_setting("usb_mount_path", usb_mount);
        Ok(target_str)
    }

    pub fn switch_to_internal(&self) -> Result<(), String> {
        let ptr = Path::new(&self.storage_ptr);
        if ptr.exists() {
            let _ = std::fs::remove_file(ptr);
        }
        self.set_setting("db_on_usb", "0");
        self.set_setting("usb_mount_path", "");
        Ok(())
    }
}
