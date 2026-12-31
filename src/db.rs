use crate::config::{decrypt_secret, encrypt_secret, validate_ipv4, validate_port, AppConfig};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

pub struct Db {
    conn: Mutex<Connection>,
    raw_tmp_conn: Option<Mutex<Connection>>,
    enc_key: [u8; 32],
    db_path: String,
    storage_ptr: String,
    storage_mode: String,
    usb_fallback_active: AtomicBool,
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
    pub parent_ap_ip: String,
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
        let raw_tmp_conn = if cfg.storage_mode == "internal" && Path::new("/tmp").is_dir() {
            Connection::open("/tmp/alqanas_raw.db").ok().map(|tc| {
                let _ = tc.busy_timeout(std::time::Duration::from_secs(5));
                let _ = tc.execute_batch(
                    "PRAGMA journal_mode=MEMORY;
                     PRAGMA synchronous=OFF;
                     CREATE TABLE IF NOT EXISTS raw_snmp_samples (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         ts TEXT NOT NULL,
                         ip TEXT NOT NULL,
                         online INTEGER DEFAULT 0,
                         cpu_pct INTEGER,
                         ram_used_pct INTEGER,
                         clients INTEGER DEFAULT 0,
                         rx_mbps REAL,
                         tx_mbps REAL
                     );
                     CREATE INDEX IF NOT EXISTS idx_raw_snmp_ts ON raw_snmp_samples(ts);",
                );
                Mutex::new(tc)
            })
        } else {
            None
        };
        let db = Self {
            conn: Mutex::new(conn),
            raw_tmp_conn,
            enc_key: cfg.cred_enc_key,
            db_path: cfg.db_path.to_string_lossy().to_string(),
            storage_ptr: cfg.storage_ptr.to_string_lossy().to_string(),
            storage_mode: cfg.storage_mode.clone(),
            usb_fallback_active: AtomicBool::new(false),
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
            CREATE TABLE IF NOT EXISTS snmp_rollups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bucket_min INTEGER NOT NULL,
                bucket_ts TEXT NOT NULL,
                ip TEXT NOT NULL,
                avg_cpu REAL,
                avg_ram REAL,
                max_clients INTEGER DEFAULT 0,
                avg_rx_mbps REAL,
                avg_tx_mbps REAL,
                online_pct REAL DEFAULT 0,
                samples_cnt INTEGER DEFAULT 0,
                UNIQUE(bucket_min, bucket_ts, ip)
            );
            CREATE INDEX IF NOT EXISTS idx_snmp_rollups_b ON snmp_rollups(bucket_min, bucket_ts);
            CREATE TABLE IF NOT EXISTS mikrotik_rollups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bucket_min INTEGER NOT NULL,
                bucket_ts TEXT NOT NULL,
                avg_dl_mbps REAL,
                avg_ul_mbps REAL,
                max_active INTEGER DEFAULT 0,
                avg_loss_mbps REAL,
                samples_cnt INTEGER DEFAULT 0,
                UNIQUE(bucket_min, bucket_ts)
            );
            CREATE INDEX IF NOT EXISTS idx_mt_rollups_b ON mikrotik_rollups(bucket_min, bucket_ts);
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
                loss_pct REAL DEFAULT 0,
                admin_online INTEGER DEFAULT 0,
                admin_dl_mbps REAL DEFAULT 0,
                admin_ul_mbps REAL DEFAULT 0,
                admin_delta_dl_bytes INTEGER DEFAULT 0,
                admin_delta_ul_bytes INTEGER DEFAULT 0,
                admin_outside_delta_dl_bytes INTEGER DEFAULT 0,
                admin_outside_delta_ul_bytes INTEGER DEFAULT 0,
                pool172_active INTEGER DEFAULT 0,
                pool172_hosts INTEGER DEFAULT 0,
                pool172_dl_mbps REAL DEFAULT 0,
                pool172_ul_mbps REAL DEFAULT 0,
                pool172_delta_dl_bytes INTEGER DEFAULT 0,
                pool172_delta_ul_bytes INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_mt_samples_role_ts ON mikrotik_samples(role, ts);
            CREATE TABLE IF NOT EXISTS mikrotik_wan_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                router_ip TEXT NOT NULL DEFAULT '',
                iface_name TEXT NOT NULL,
                running INTEGER NOT NULL DEFAULT 0,
                dl_mbps REAL DEFAULT 0,
                ul_mbps REAL DEFAULT 0,
                delta_dl_bytes INTEGER DEFAULT 0,
                delta_ul_bytes INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_mt_wan_ts ON mikrotik_wan_samples(iface_name, ts);
            CREATE TABLE IF NOT EXISTS mikrotik_admin_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                mac TEXT NOT NULL,
                label TEXT DEFAULT '',
                online INTEGER NOT NULL DEFAULT 0,
                ip TEXT DEFAULT '',
                ap_ip TEXT DEFAULT '',
                in_vlan INTEGER DEFAULT 0,
                dl_mbps REAL DEFAULT 0,
                ul_mbps REAL DEFAULT 0,
                delta_dl_bytes INTEGER DEFAULT 0,
                delta_ul_bytes INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_mt_admin_ts ON mikrotik_admin_samples(mac, ts);
            CREATE TABLE IF NOT EXISTS mikrotik_wan_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                router_role TEXT NOT NULL,
                router_ip TEXT DEFAULT '',
                iface_name TEXT DEFAULT '',
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'warn',
                message TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_mt_events_ts ON mikrotik_wan_events(ts);
            CREATE TABLE IF NOT EXISTS mikrotik_daily_rollup (
                day TEXT NOT NULL,
                role TEXT NOT NULL,
                delta_dl_bytes INTEGER DEFAULT 0,
                delta_ul_bytes INTEGER DEFAULT 0,
                vlan_delta_dl_bytes INTEGER DEFAULT 0,
                vlan_delta_ul_bytes INTEGER DEFAULT 0,
                estiraha_delta_dl_bytes INTEGER DEFAULT 0,
                estiraha_delta_ul_bytes INTEGER DEFAULT 0,
                admin_delta_dl_bytes INTEGER DEFAULT 0,
                admin_delta_ul_bytes INTEGER DEFAULT 0,
                admin_outside_delta_dl_bytes INTEGER DEFAULT 0,
                admin_outside_delta_ul_bytes INTEGER DEFAULT 0,
                pool172_delta_dl_bytes INTEGER DEFAULT 0,
                pool172_delta_ul_bytes INTEGER DEFAULT 0,
                samples_cnt INTEGER DEFAULT 0,
                PRIMARY KEY (day, role)
            );
            CREATE TABLE IF NOT EXISTS mikrotik_wan_daily_rollup (
                day TEXT NOT NULL,
                router_ip TEXT NOT NULL DEFAULT '',
                iface_name TEXT NOT NULL,
                delta_dl_bytes INTEGER DEFAULT 0,
                delta_ul_bytes INTEGER DEFAULT 0,
                sum_dl_mbps REAL DEFAULT 0,
                max_dl_mbps REAL DEFAULT 0,
                samples_cnt INTEGER DEFAULT 0,
                up_cnt INTEGER DEFAULT 0,
                PRIMARY KEY (day, router_ip, iface_name)
            );
            CREATE TABLE IF NOT EXISTS mikrotik_admin_daily_rollup (
                day TEXT NOT NULL,
                mac TEXT NOT NULL,
                label TEXT DEFAULT '',
                delta_dl_bytes INTEGER DEFAULT 0,
                delta_ul_bytes INTEGER DEFAULT 0,
                samples_cnt INTEGER DEFAULT 0,
                PRIMARY KEY (day, mac)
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
        crate::diagnostics::storage::init_diag_tables(&conn)?;
        // Idempotent migrations for existing fleet.db created by earlier Rust lab build
        let migrations = [
            "ALTER TABLE mikrotik_samples ADD COLUMN admin_online INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN admin_dl_mbps REAL DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN admin_ul_mbps REAL DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN admin_delta_dl_bytes INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN admin_delta_ul_bytes INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN admin_outside_delta_dl_bytes INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN admin_outside_delta_ul_bytes INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN pool172_active INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN pool172_hosts INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN pool172_dl_mbps REAL DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN pool172_ul_mbps REAL DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN pool172_delta_dl_bytes INTEGER DEFAULT 0",
            "ALTER TABLE mikrotik_samples ADD COLUMN pool172_delta_ul_bytes INTEGER DEFAULT 0",
            "ALTER TABLE reports ADD COLUMN snapshot_json TEXT DEFAULT ''",
            "ALTER TABLE devices ADD COLUMN parent_ap_ip TEXT DEFAULT ''",
            "ALTER TABLE snmp_samples ADD COLUMN delta_rx_bytes INTEGER DEFAULT 0",
            "ALTER TABLE snmp_samples ADD COLUMN delta_tx_bytes INTEGER DEFAULT 0",
            "ALTER TABLE snmp_rollups ADD COLUMN dl_bytes INTEGER DEFAULT 0",
            "ALTER TABLE snmp_rollups ADD COLUMN ul_bytes INTEGER DEFAULT 0",
            "ALTER TABLE diag_ap_baselines ADD COLUMN pre_outage_json TEXT NOT NULL DEFAULT '[]'",
            "DELETE FROM captured_profiles WHERE id NOT IN (SELECT MAX(id) FROM captured_profiles GROUP BY CASE WHEN TRIM(COALESCE(board_name,''))='' AND TRIM(COALESCE(fw_version,''))='' THEN 'ip:' || ip ELSE '' END, LOWER(TRIM(COALESCE(board_name,''))), LOWER(TRIM(COALESCE(fw_version,''))), LOWER(TRIM(COALESCE(kernel,''))))",
        ];
        for sql in migrations {
            let _ = conn.execute(sql, []);
        }
        let daily_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM mikrotik_daily_rollup", [], |r| r.get(0))
            .unwrap_or(0);
        if daily_cnt == 0 {
            let _ = conn.execute_batch(
                "INSERT OR IGNORE INTO mikrotik_daily_rollup (
                    day, role, delta_dl_bytes, delta_ul_bytes, vlan_delta_dl_bytes, vlan_delta_ul_bytes,
                    estiraha_delta_dl_bytes, estiraha_delta_ul_bytes, admin_delta_dl_bytes, admin_delta_ul_bytes,
                    admin_outside_delta_dl_bytes, admin_outside_delta_ul_bytes, pool172_delta_dl_bytes, pool172_delta_ul_bytes,
                    samples_cnt
                 )
                 SELECT substr(ts,1,10), role,
                    COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0),
                    COALESCE(SUM(vlan_delta_dl_bytes),0), COALESCE(SUM(vlan_delta_ul_bytes),0),
                    COALESCE(SUM(estiraha_delta_dl_bytes),0), COALESCE(SUM(estiraha_delta_ul_bytes),0),
                    COALESCE(SUM(admin_delta_dl_bytes),0), COALESCE(SUM(admin_delta_ul_bytes),0),
                    COALESCE(SUM(admin_outside_delta_dl_bytes),0), COALESCE(SUM(admin_outside_delta_ul_bytes),0),
                    COALESCE(SUM(pool172_delta_dl_bytes),0), COALESCE(SUM(pool172_delta_ul_bytes),0),
                    COUNT(*)
                 FROM mikrotik_samples WHERE length(ts) >= 10
                 GROUP BY substr(ts,1,10), role;
                 INSERT OR IGNORE INTO mikrotik_wan_daily_rollup (
                    day, router_ip, iface_name, delta_dl_bytes, delta_ul_bytes, sum_dl_mbps, max_dl_mbps, samples_cnt, up_cnt
                 )
                 SELECT substr(ts,1,10), COALESCE(router_ip,''), iface_name,
                    COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0),
                    COALESCE(SUM(dl_mbps),0), COALESCE(MAX(dl_mbps),0), COUNT(*), COALESCE(SUM(running),0)
                 FROM mikrotik_wan_samples WHERE length(ts) >= 10
                 GROUP BY substr(ts,1,10), COALESCE(router_ip,''), iface_name;
                 INSERT OR IGNORE INTO mikrotik_admin_daily_rollup (
                    day, mac, label, delta_dl_bytes, delta_ul_bytes, samples_cnt
                 )
                 SELECT substr(ts,1,10), mac, MAX(COALESCE(label,'')),
                    COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0), COUNT(*)
                 FROM mikrotik_admin_samples WHERE length(ts) >= 10
                 GROUP BY substr(ts,1,10), mac;",
            );
        }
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

    pub fn get_telegram_prefs(&self) -> Value {
        let raw = self.get_setting("telegram_alert_prefs", "{}");
        let saved: Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let b = |k: &str, d: bool| saved.get(k).and_then(|v| v.as_bool()).unwrap_or(d);
        let i_clamp = |k: &str, d: i64, lo: i64, hi: i64| {
            saved.get(k).and_then(|v| v.as_i64()).unwrap_or(d).clamp(lo, hi)
        };
        let cpu_thr = self.get_setting("alert_cpu", "85").parse::<i64>().unwrap_or(85).clamp(50, 99);
        let ram_thr = self.get_setting("alert_ram", "90").parse::<i64>().unwrap_or(90).clamp(50, 99);
        let busy_thr = self.get_setting("alert_busy_2g", "80").parse::<i64>().unwrap_or(80).clamp(30, 99);
        serde_json::json!({
            "ap_down_up": b("ap_down_up", true),
            "mass_outage": b("mass_outage", true),
            "audit_crit": b("audit_crit", true),
            "resource_high": b("resource_high", true),
            "mt_wan": b("mt_wan", true),
            "down_fail_cycles": i_clamp("down_fail_cycles", 3, 1, 10),
            "up_ok_cycles": i_clamp("up_ok_cycles", 2, 1, 10),
            "crit_cooldown_sec": i_clamp("crit_cooldown_sec", 1200, 60, 86400),
            "alert_cpu": saved.get("alert_cpu").and_then(|v| v.as_i64()).unwrap_or(cpu_thr).clamp(50, 99),
            "alert_ram": saved.get("alert_ram").and_then(|v| v.as_i64()).unwrap_or(ram_thr).clamp(50, 99),
            "alert_busy_2g": saved.get("alert_busy_2g").and_then(|v| v.as_i64()).unwrap_or(busy_thr).clamp(30, 99),
        })
    }

    pub fn set_telegram_prefs(&self, body: &Value) -> Value {
        let cur = self.get_telegram_prefs();
        let b = |k: &str| {
            body.get(k)
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| cur.get(k).and_then(|v| v.as_bool()).unwrap_or(true))
        };
        let i_clamp = |k: &str, lo: i64, hi: i64| {
            body.get(k)
                .and_then(|v| v.as_i64())
                .unwrap_or_else(|| cur.get(k).and_then(|v| v.as_i64()).unwrap_or(lo))
                .clamp(lo, hi)
        };
        let cpu = i_clamp("alert_cpu", 50, 99);
        let ram = i_clamp("alert_ram", 50, 99);
        let busy = i_clamp("alert_busy_2g", 30, 99);
        let obj = serde_json::json!({
            "ap_down_up": b("ap_down_up"),
            "mass_outage": b("mass_outage"),
            "audit_crit": b("audit_crit"),
            "resource_high": b("resource_high"),
            "mt_wan": b("mt_wan"),
            "down_fail_cycles": i_clamp("down_fail_cycles", 1, 10),
            "up_ok_cycles": i_clamp("up_ok_cycles", 1, 10),
            "crit_cooldown_sec": i_clamp("crit_cooldown_sec", 60, 86400),
            "alert_cpu": cpu,
            "alert_ram": ram,
            "alert_busy_2g": busy,
        });
        self.set_setting("telegram_alert_prefs", &obj.to_string());
        self.set_setting("alert_cpu", &cpu.to_string());
        self.set_setting("alert_ram", &ram.to_string());
        self.set_setting("alert_busy_2g", &busy.to_string());
        obj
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
                let valid: Vec<String> = g.passwords.iter().map(|p| decrypt_secret(&self.enc_key, p)).filter(|p| !p.is_empty()).collect();
                g.passwords = if decrypt { valid } else { valid.iter().map(|_| "••••••••".to_string()).collect() };
            }
            list.retain(|g| !g.passwords.is_empty());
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
                    COALESCE(last_seen,''), COALESCE(last_audit_json,''), ping_ms, overlay_free_kb,
                    COALESCE(parent_ap_ip,'')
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
                    parent_ap_ip: r.get(37)?,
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
            "parent_ap_ip",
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

    pub fn set_device_parent_ap(&self, ip: &str, parent_ap_ip: &str, custom_name: &str, ts: &str) {
        let conn = self.conn.lock().unwrap();
        let clean_name = custom_name.trim().chars().take(60).collect::<String>();
        let clean_parent = parent_ap_ip.trim().to_string();
        let _ = conn.execute(
            "INSERT INTO devices (ip, status, hostname, custom_name, model_group, parent_ap_ip, last_note, last_seen, updated_at)
             VALUES (?1, 'discovered', ?1, ?2, CASE WHEN ?3 != '' THEN 'أكسس استقبال (Repeater)' ELSE '' END, ?3, CASE WHEN ?3 != '' THEN 'أكسس استقبال مضاف يدوياً' ELSE '' END, ?4, ?4)
             ON CONFLICT(ip) DO UPDATE SET
               parent_ap_ip=excluded.parent_ap_ip,
               custom_name=CASE WHEN excluded.custom_name != '' THEN excluded.custom_name ELSE devices.custom_name END,
               updated_at=excluded.updated_at",
            params![ip, clean_name, clean_parent, ts],
        );
    }

    pub fn get_repeater_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let conn = self.conn.lock().unwrap();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, TRIM(COALESCE(parent_ap_ip,'')) FROM devices
             WHERE COALESCE(status,'') != 'empty' AND TRIM(COALESCE(parent_ap_ip,'')) != ''",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (rep, par) in rows.flatten() {
                    if rep != par && validate_ipv4(&rep) && validate_ipv4(&par) {
                        map.insert(rep, par);
                    }
                }
            }
        }
        map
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
                rx_bytes_total, tx_bytes_total, severity, delta_rx_bytes, delta_tx_bytes
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22, ?23, ?24,
                ?25, ?26, ?27, ?28, ?29,
                ?30, ?31, ?32, ?33, ?34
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
                sample.get("delta_rx_bytes").and_then(|v| v.as_i64()).unwrap_or(0),
                sample.get("delta_tx_bytes").and_then(|v| v.as_i64()).unwrap_or(0),
            ],
        );
        // Protect NAND/RAM flash from unbounded growth
        let eff_max = if self.storage_mode == "usb" {
            max_rows.max(100_000)
        } else if max_rows > 0 {
            max_rows.min(1800)
        } else {
            1800
        };
        if eff_max > 0 {
            let _ = conn.execute(
                "DELETE FROM snmp_samples WHERE id <= (SELECT COALESCE(MAX(id), 0) - ?1 FROM snmp_samples)",
                params![eff_max],
            );
        }
        drop(conn);
        if let Some(ref tmp_m) = self.raw_tmp_conn {
            if let Ok(tc) = tmp_m.lock() {
                let cli_tot = sample.get("w2_clients").and_then(|v| v.as_i64()).unwrap_or(0)
                    + sample.get("w5_clients").and_then(|v| v.as_i64()).unwrap_or(0);
                let _ = tc.execute(
                    "INSERT INTO raw_snmp_samples (ts, ip, online, cpu_pct, ram_used_pct, clients, rx_mbps, tx_mbps)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        ts,
                        ip,
                        online,
                        sample.get("cpu_pct").and_then(|v| v.as_i64()),
                        sample.get("ram_used_pct").and_then(|v| v.as_i64()),
                        cli_tot,
                        sample.get("rx_mbps").and_then(|v| v.as_f64()),
                        sample.get("tx_mbps").and_then(|v| v.as_f64()),
                    ],
                );
                // Keep ~6 hours of raw samples in /tmp RAM (360 cycles * ~60 APs)
                let _ = tc.execute(
                    "DELETE FROM raw_snmp_samples WHERE id NOT IN (SELECT id FROM raw_snmp_samples ORDER BY id DESC LIMIT 22000)",
                    [],
                );
            }
        }
    }

    pub fn add_snmp_event(&self, ts: &str, ip: &str, hostname: &str, ev_type: &str, severity: &str, msg: &str) {
        self.add_snmp_event_dur(ts, ip, hostname, ev_type, severity, msg, 0);
    }

    pub fn add_snmp_event_dur(&self, ts: &str, ip: &str, hostname: &str, ev_type: &str, severity: &str, msg: &str, duration_sec: i64) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO snmp_events (ts, ip, hostname, event_type, severity, message, duration_sec)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![ts, ip, hostname, ev_type, severity, msg, duration_sec],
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
        online: bool,
        cpu_pct: Option<i64>,
        ram_pct: Option<i64>,
        ram_total_mb: Option<f64>,
        uptime_sec: Option<i64>,
        temp_c: Option<f64>,
        voltage: Option<f64>,
        dl_mbps: f64,
        ul_mbps: f64,
        delta_dl: i64,
        delta_ul: i64,
        active_users: i64,
        unauth_hosts: i64,
        vlan_dl_mbps: f64,
        vlan_ul_mbps: f64,
        vlan_delta_dl: i64,
        vlan_delta_ul: i64,
        est_dl_mbps: f64,
        est_ul_mbps: f64,
        est_delta_dl: i64,
        est_delta_ul: i64,
        wan_up: i64,
        wan_total: i64,
        loss_mbps: f64,
        loss_pct: f64,
        admin_online: i64,
        admin_dl_mbps: f64,
        admin_ul_mbps: f64,
        admin_delta_dl: i64,
        admin_delta_ul: i64,
        admin_outside_delta_dl: i64,
        admin_outside_delta_ul: i64,
        pool172_active: i64,
        pool172_hosts: i64,
        pool172_dl_mbps: f64,
        pool172_ul_mbps: f64,
        pool172_delta_dl: i64,
        pool172_delta_ul: i64,
        max_rows: i64,
    ) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO mikrotik_samples (
                ts, role, ip, online, uptime_sec, cpu_pct, ram_used_pct, ram_total_mb, temp_c, voltage,
                dl_mbps, ul_mbps, delta_dl_bytes, delta_ul_bytes, active_users, unauth_hosts,
                vlan_dl_mbps, vlan_ul_mbps, vlan_delta_dl_bytes, vlan_delta_ul_bytes,
                estiraha_dl_mbps, estiraha_ul_mbps, estiraha_delta_dl_bytes, estiraha_delta_ul_bytes,
                wan_up, wan_total, loss_mbps, loss_pct,
                admin_online, admin_dl_mbps, admin_ul_mbps, admin_delta_dl_bytes, admin_delta_ul_bytes,
                admin_outside_delta_dl_bytes, admin_outside_delta_ul_bytes,
                pool172_active, pool172_hosts, pool172_dl_mbps, pool172_ul_mbps,
                pool172_delta_dl_bytes, pool172_delta_ul_bytes
             ) VALUES (
                ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,
                ?11,?12,?13,?14,?15,?16,
                ?17,?18,?19,?20,
                ?21,?22,?23,?24,
                ?25,?26,?27,?28,
                ?29,?30,?31,?32,?33,
                ?34,?35,
                ?36,?37,?38,?39,
                ?40,?41
             )",
            params![
                ts, role, ip, if online { 1i64 } else { 0i64 }, uptime_sec, cpu_pct, ram_pct, ram_total_mb, temp_c, voltage,
                dl_mbps, ul_mbps, delta_dl, delta_ul, active_users, unauth_hosts,
                vlan_dl_mbps, vlan_ul_mbps, vlan_delta_dl, vlan_delta_ul,
                est_dl_mbps, est_ul_mbps, est_delta_dl, est_delta_ul,
                wan_up, wan_total, loss_mbps, loss_pct,
                admin_online, admin_dl_mbps, admin_ul_mbps, admin_delta_dl, admin_delta_ul,
                admin_outside_delta_dl, admin_outside_delta_ul,
                pool172_active, pool172_hosts, pool172_dl_mbps, pool172_ul_mbps,
                pool172_delta_dl, pool172_delta_ul
            ],
        );
        let day = ts.get(..10).unwrap_or(ts);
        if day.len() == 10 {
            let _ = conn.execute(
                "INSERT INTO mikrotik_daily_rollup (
                    day, role, delta_dl_bytes, delta_ul_bytes, vlan_delta_dl_bytes, vlan_delta_ul_bytes,
                    estiraha_delta_dl_bytes, estiraha_delta_ul_bytes, admin_delta_dl_bytes, admin_delta_ul_bytes,
                    admin_outside_delta_dl_bytes, admin_outside_delta_ul_bytes, pool172_delta_dl_bytes, pool172_delta_ul_bytes,
                    samples_cnt
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,1)
                 ON CONFLICT(day, role) DO UPDATE SET
                    delta_dl_bytes = delta_dl_bytes + excluded.delta_dl_bytes,
                    delta_ul_bytes = delta_ul_bytes + excluded.delta_ul_bytes,
                    vlan_delta_dl_bytes = vlan_delta_dl_bytes + excluded.vlan_delta_dl_bytes,
                    vlan_delta_ul_bytes = vlan_delta_ul_bytes + excluded.vlan_delta_ul_bytes,
                    estiraha_delta_dl_bytes = estiraha_delta_dl_bytes + excluded.estiraha_delta_dl_bytes,
                    estiraha_delta_ul_bytes = estiraha_delta_ul_bytes + excluded.estiraha_delta_ul_bytes,
                    admin_delta_dl_bytes = admin_delta_dl_bytes + excluded.admin_delta_dl_bytes,
                    admin_delta_ul_bytes = admin_delta_ul_bytes + excluded.admin_delta_ul_bytes,
                    admin_outside_delta_dl_bytes = admin_outside_delta_dl_bytes + excluded.admin_outside_delta_dl_bytes,
                    admin_outside_delta_ul_bytes = admin_outside_delta_ul_bytes + excluded.admin_outside_delta_ul_bytes,
                    pool172_delta_dl_bytes = pool172_delta_dl_bytes + excluded.pool172_delta_dl_bytes,
                    pool172_delta_ul_bytes = pool172_delta_ul_bytes + excluded.pool172_delta_ul_bytes,
                    samples_cnt = samples_cnt + 1",
                params![
                    day, role, delta_dl, delta_ul, vlan_delta_dl, vlan_delta_ul,
                    est_delta_dl, est_delta_ul, admin_delta_dl, admin_delta_ul,
                    admin_outside_delta_dl, admin_outside_delta_ul, pool172_delta_dl, pool172_delta_ul
                ],
            );
            let _ = conn.execute(
                "DELETE FROM mikrotik_daily_rollup WHERE day NOT IN (
                    SELECT day FROM (SELECT DISTINCT day FROM mikrotik_daily_rollup ORDER BY day DESC LIMIT 90)
                 )",
                [],
            );
        }
        if max_rows > 0 {
            let _ = conn.execute(
                "DELETE FROM mikrotik_samples WHERE role=?1 AND id NOT IN (
                    SELECT id FROM mikrotik_samples WHERE role=?1 ORDER BY id DESC LIMIT ?2
                 )",
                params![role, max_rows],
            );
        }
    }

    pub fn add_mikrotik_wan_samples(
        &self,
        ts: &str,
        router_ip: &str,
        rows: &[(String, bool, f64, f64, i64, i64)],
        max_rows: i64,
    ) {
        if rows.is_empty() {
            return;
        }
        let conn = self.conn.lock().unwrap();
        let day = ts.get(..10).unwrap_or(ts);
        for (iface, running, dl, ul, d_dl, d_ul) in rows {
            let run_i = if *running { 1i64 } else { 0i64 };
            let _ = conn.execute(
                "INSERT INTO mikrotik_wan_samples (ts, router_ip, iface_name, running, dl_mbps, ul_mbps, delta_dl_bytes, delta_ul_bytes)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![ts, router_ip, iface, run_i, dl, ul, d_dl, d_ul],
            );
            if day.len() == 10 {
                let _ = conn.execute(
                    "INSERT INTO mikrotik_wan_daily_rollup (day, router_ip, iface_name, delta_dl_bytes, delta_ul_bytes, sum_dl_mbps, max_dl_mbps, samples_cnt, up_cnt)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,1,?8)
                     ON CONFLICT(day, router_ip, iface_name) DO UPDATE SET
                        delta_dl_bytes = delta_dl_bytes + excluded.delta_dl_bytes,
                        delta_ul_bytes = delta_ul_bytes + excluded.delta_ul_bytes,
                        sum_dl_mbps = sum_dl_mbps + excluded.sum_dl_mbps,
                        max_dl_mbps = MAX(max_dl_mbps, excluded.max_dl_mbps),
                        samples_cnt = samples_cnt + 1,
                        up_cnt = up_cnt + excluded.up_cnt",
                    params![day, router_ip, iface, d_dl, d_ul, dl, dl, run_i],
                );
            }
        }
        if day.len() == 10 {
            let _ = conn.execute(
                "DELETE FROM mikrotik_wan_daily_rollup WHERE day NOT IN (
                    SELECT day FROM (SELECT DISTINCT day FROM mikrotik_wan_daily_rollup ORDER BY day DESC LIMIT 90)
                 )",
                [],
            );
        }
        if max_rows > 0 {
            let _ = conn.execute(
                "DELETE FROM mikrotik_wan_samples WHERE id NOT IN (SELECT id FROM mikrotik_wan_samples ORDER BY id DESC LIMIT ?1)",
                params![max_rows],
            );
        }
    }

    pub fn add_mikrotik_admin_samples(
        &self,
        ts: &str,
        rows: &[(String, String, bool, String, String, bool, f64, f64, i64, i64)],
        max_rows: i64,
    ) {
        if rows.is_empty() {
            return;
        }
        let conn = self.conn.lock().unwrap();
        let day = ts.get(..10).unwrap_or(ts);
        for (mac, label, online, ip, ap_ip, in_vlan, dl, ul, d_dl, d_ul) in rows {
            let _ = conn.execute(
                "INSERT INTO mikrotik_admin_samples (ts, mac, label, online, ip, ap_ip, in_vlan, dl_mbps, ul_mbps, delta_dl_bytes, delta_ul_bytes)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    ts, mac, label, if *online { 1i64 } else { 0i64 }, ip, ap_ip,
                    if *in_vlan { 1i64 } else { 0i64 }, dl, ul, d_dl, d_ul
                ],
            );
            if day.len() == 10 {
                let _ = conn.execute(
                    "INSERT INTO mikrotik_admin_daily_rollup (day, mac, label, delta_dl_bytes, delta_ul_bytes, samples_cnt)
                     VALUES (?1,?2,?3,?4,?5,1)
                     ON CONFLICT(day, mac) DO UPDATE SET
                        label = CASE WHEN TRIM(excluded.label) != '' THEN excluded.label ELSE mikrotik_admin_daily_rollup.label END,
                        delta_dl_bytes = delta_dl_bytes + excluded.delta_dl_bytes,
                        delta_ul_bytes = delta_ul_bytes + excluded.delta_ul_bytes,
                        samples_cnt = samples_cnt + 1",
                    params![day, mac, label, d_dl, d_ul],
                );
            }
        }
        if day.len() == 10 {
            let _ = conn.execute(
                "DELETE FROM mikrotik_admin_daily_rollup WHERE day NOT IN (
                    SELECT day FROM (SELECT DISTINCT day FROM mikrotik_admin_daily_rollup ORDER BY day DESC LIMIT 90)
                 )",
                [],
            );
        }
        if max_rows > 0 {
            let _ = conn.execute(
                "DELETE FROM mikrotik_admin_samples WHERE id NOT IN (SELECT id FROM mikrotik_admin_samples ORDER BY id DESC LIMIT ?1)",
                params![max_rows],
            );
        }
    }

    pub fn add_mikrotik_wan_event(
        &self,
        ts: &str,
        role: &str,
        router_ip: &str,
        iface_name: &str,
        event_type: &str,
        severity: &str,
        message: &str,
    ) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO mikrotik_wan_events (ts, router_role, router_ip, iface_name, event_type, severity, message)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![ts, role, router_ip, iface_name, event_type, severity, message],
        );
        let _ = conn.execute(
            "DELETE FROM mikrotik_wan_events WHERE id NOT IN (SELECT id FROM mikrotik_wan_events ORDER BY id DESC LIMIT 400)",
            [],
        );
    }

    pub fn mikrotik_period_summary(&self, period: &str, label: &str, start_ts: &str, end_ts: &str) -> Value {
        let est_set: std::collections::HashSet<String> = self
            .get_estiraha_vlans()
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let mut allowed_wans: std::collections::HashSet<String> = std::collections::HashSet::new();
        for lb in self.get_lb_routers(false) {
            for w in lb.selected_wans {
                let wt = w.trim().to_string();
                if !wt.is_empty() && !est_set.contains(&wt.to_lowercase()) {
                    allowed_wans.insert(wt);
                }
            }
        }
        if let Ok(sel) = serde_json::from_str::<Vec<String>>(&self.get_setting("setup_selected_wans", "[]")) {
            for w in sel {
                let wt = w.trim().to_string();
                if !wt.is_empty() && !est_set.contains(&wt.to_lowercase()) {
                    allowed_wans.insert(wt);
                }
            }
        }
        let conn = self.conn.lock().unwrap();
        let to_gb = |b: f64| ((b / (1024.0 * 1024.0 * 1024.0)) * 100.0).round() / 100.0;
        let round2 = |x: f64| (x * 100.0).round() / 100.0;
        let round1 = |x: f64| (x * 10.0).round() / 10.0;

        // Clean historical Estiraha/Dist port names if accidentally logged earlier as WAN lines
        for est in &est_set {
            let _ = conn.execute(
                "DELETE FROM mikrotik_wan_samples WHERE LOWER(TRIM(iface_name))=?1",
                params![est],
            );
            let _ = conn.execute(
                "DELETE FROM mikrotik_wan_daily_rollup WHERE LOWER(TRIM(iface_name))=?1",
                params![est],
            );
        }

        let start_day = start_ts.get(..10).unwrap_or("");
        let end_day = end_ts.get(..10).unwrap_or("");
        let whole_days = start_day.len() == 10
            && end_day.len() == 10
            && start_ts.ends_with("00:00:00")
            && end_ts.ends_with("23:59:59");
        let rollup_rows_cnt: i64 = if start_day.len() == 10 && end_day.len() == 10 {
            conn.query_row(
                "SELECT COUNT(*) FROM mikrotik_daily_rollup WHERE day BETWEEN ?1 AND ?2",
                params![start_day, end_day],
                |r| r.get(0),
            )
            .unwrap_or(0)
        } else {
            0
        };
        let min_raw_lb: Option<String> = conn
            .query_row(
                "SELECT MIN(ts) FROM mikrotik_samples WHERE role='loadbalancer'",
                [],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten();
        let raw_truncated_before_start = min_raw_lb
            .as_deref()
            .map(|m| m > start_ts)
            .unwrap_or(true);
        let use_daily_rollup = rollup_rows_cnt > 0
            && (whole_days
                || period == "7d"
                || period == "30d"
                || period == "monthly"
                || start_day != end_day
                || raw_truncated_before_start);

        let (lb_dl, lb_ul): (f64, f64) = if use_daily_rollup {
            conn.query_row(
                "SELECT COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0)
                 FROM mikrotik_daily_rollup WHERE role='loadbalancer' AND day BETWEEN ?1 AND ?2",
                params![start_day, end_day],
                |r| Ok((r.get::<_, i64>(0)? as f64, r.get::<_, i64>(1)? as f64)),
            )
            .unwrap_or((0.0, 0.0))
        } else {
            conn.query_row(
                "SELECT COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0)
                 FROM mikrotik_samples WHERE role='loadbalancer' AND ts BETWEEN ?1 AND ?2",
                params![start_ts, end_ts],
                |r| Ok((r.get::<_, i64>(0)? as f64, r.get::<_, i64>(1)? as f64)),
            )
            .unwrap_or((0.0, 0.0))
        };

        let (vlan_dl, vlan_ul, est_dl, est_ul, adm_dl, adm_ul, adm_out_dl, adm_out_ul, p172_dl, p172_ul): (f64, f64, f64, f64, f64, f64, f64, f64, f64, f64) = if use_daily_rollup {
            conn.query_row(
                "SELECT COALESCE(SUM(vlan_delta_dl_bytes),0), COALESCE(SUM(vlan_delta_ul_bytes),0),
                        COALESCE(SUM(estiraha_delta_dl_bytes),0), COALESCE(SUM(estiraha_delta_ul_bytes),0),
                        COALESCE(SUM(admin_delta_dl_bytes),0), COALESCE(SUM(admin_delta_ul_bytes),0),
                        COALESCE(SUM(admin_outside_delta_dl_bytes),0), COALESCE(SUM(admin_outside_delta_ul_bytes),0),
                        COALESCE(SUM(pool172_delta_dl_bytes),0), COALESCE(SUM(pool172_delta_ul_bytes),0)
                 FROM mikrotik_daily_rollup WHERE role='distribution' AND day BETWEEN ?1 AND ?2",
                params![start_day, end_day],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as f64, r.get::<_, i64>(1)? as f64,
                        r.get::<_, i64>(2)? as f64, r.get::<_, i64>(3)? as f64,
                        r.get::<_, i64>(4)? as f64, r.get::<_, i64>(5)? as f64,
                        r.get::<_, i64>(6)? as f64, r.get::<_, i64>(7)? as f64,
                        r.get::<_, i64>(8)? as f64, r.get::<_, i64>(9)? as f64,
                    ))
                },
            )
            .unwrap_or((0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
        } else {
            conn.query_row(
                "SELECT COALESCE(SUM(vlan_delta_dl_bytes),0), COALESCE(SUM(vlan_delta_ul_bytes),0),
                        COALESCE(SUM(estiraha_delta_dl_bytes),0), COALESCE(SUM(estiraha_delta_ul_bytes),0),
                        COALESCE(SUM(admin_delta_dl_bytes),0), COALESCE(SUM(admin_delta_ul_bytes),0),
                        COALESCE(SUM(admin_outside_delta_dl_bytes),0), COALESCE(SUM(admin_outside_delta_ul_bytes),0),
                        COALESCE(SUM(pool172_delta_dl_bytes),0), COALESCE(SUM(pool172_delta_ul_bytes),0)
                 FROM mikrotik_samples WHERE role='distribution' AND ts BETWEEN ?1 AND ?2",
                params![start_ts, end_ts],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as f64, r.get::<_, i64>(1)? as f64,
                        r.get::<_, i64>(2)? as f64, r.get::<_, i64>(3)? as f64,
                        r.get::<_, i64>(4)? as f64, r.get::<_, i64>(5)? as f64,
                        r.get::<_, i64>(6)? as f64, r.get::<_, i64>(7)? as f64,
                        r.get::<_, i64>(8)? as f64, r.get::<_, i64>(9)? as f64,
                    ))
                },
            )
            .unwrap_or((0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
        };

        // Per-WAN breakdown + uptime% + drop counts
        let mut wan_lines = Vec::new();
        let mut wan_drop_map: HashMap<String, i64> = HashMap::new();
        let mut total_wan_drops = 0i64;
        if let Ok(mut stmt) = conn.prepare(
            "SELECT iface_name, COUNT(*) FROM mikrotik_wan_events
             WHERE event_type='line_down' AND ts BETWEEN ?1 AND ?2 GROUP BY iface_name",
        ) {
            if let Ok(rows) = stmt.query_map(params![start_ts, end_ts], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            }) {
                for (ifc, cnt) in rows.flatten() {
                    total_wan_drops += cnt;
                    wan_drop_map.insert(ifc, cnt);
                }
            }
        }
        let wan_rollup_cnt: i64 = if use_daily_rollup {
            conn.query_row(
                "SELECT COUNT(*) FROM mikrotik_wan_daily_rollup WHERE day BETWEEN ?1 AND ?2",
                params![start_day, end_day],
                |r| r.get(0),
            )
            .unwrap_or(0)
        } else {
            0
        };
        if wan_rollup_cnt > 0 {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT iface_name, COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0),
                        CASE WHEN SUM(samples_cnt) > 0 THEN SUM(sum_dl_mbps) * 1.0 / SUM(samples_cnt) ELSE 0 END,
                        COALESCE(MAX(max_dl_mbps),0),
                        COALESCE(SUM(samples_cnt),0), COALESCE(SUM(up_cnt),0)
                 FROM mikrotik_wan_daily_rollup WHERE day BETWEEN ?1 AND ?2
                 GROUP BY iface_name ORDER BY iface_name ASC",
            ) {
                if let Ok(rows) = stmt.query_map(params![start_day, end_day], |r| {
                    let ifc: String = r.get(0)?;
                    let dl_b = r.get::<_, i64>(1)? as f64;
                    let ul_b = r.get::<_, i64>(2)? as f64;
                    let avg_dl = r.get::<_, f64>(3)?;
                    let max_dl = r.get::<_, f64>(4)?;
                    let cnt = r.get::<_, i64>(5)?;
                    let up_cnt = r.get::<_, i64>(6)?;
                    let up_pct = if cnt > 0 { round1(up_cnt as f64 * 100.0 / cnt as f64) } else { 100.0 };
                    let drops = *wan_drop_map.get(&ifc).unwrap_or(&0);
                    Ok((ifc.clone(), serde_json::json!({
                        "iface_name": ifc,
                        "dl_gb": to_gb(dl_b),
                        "ul_gb": to_gb(ul_b),
                        "total_gb": to_gb(dl_b + ul_b),
                        "avg_dl_mbps": round2(avg_dl),
                        "max_dl_mbps": round2(max_dl),
                        "drops": drops,
                        "uptime_pct": up_pct,
                    })))
                }) {
                    wan_lines = rows
                        .flatten()
                        .filter(|(ifc, _)| {
                            let il = ifc.trim().to_lowercase();
                            !est_set.contains(&il) && (allowed_wans.is_empty() || allowed_wans.contains(ifc))
                        })
                        .map(|(_, v)| v)
                        .collect();
                }
            }
        } else if let Ok(mut stmt) = conn.prepare(
            "SELECT iface_name, COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0),
                    COALESCE(AVG(dl_mbps),0), COALESCE(MAX(dl_mbps),0),
                    COUNT(*), COALESCE(SUM(running),0)
             FROM mikrotik_wan_samples WHERE ts BETWEEN ?1 AND ?2
             GROUP BY iface_name ORDER BY iface_name ASC",
        ) {
            if let Ok(rows) = stmt.query_map(params![start_ts, end_ts], |r| {
                let ifc: String = r.get(0)?;
                let dl_b = r.get::<_, i64>(1)? as f64;
                let ul_b = r.get::<_, i64>(2)? as f64;
                let avg_dl = r.get::<_, f64>(3)?;
                let max_dl = r.get::<_, f64>(4)?;
                let cnt = r.get::<_, i64>(5)?;
                let up_cnt = r.get::<_, i64>(6)?;
                let up_pct = if cnt > 0 { round1(up_cnt as f64 * 100.0 / cnt as f64) } else { 100.0 };
                let drops = *wan_drop_map.get(&ifc).unwrap_or(&0);
                Ok((ifc.clone(), serde_json::json!({
                    "iface_name": ifc,
                    "dl_gb": to_gb(dl_b),
                    "ul_gb": to_gb(ul_b),
                    "total_gb": to_gb(dl_b + ul_b),
                    "avg_dl_mbps": round2(avg_dl),
                    "max_dl_mbps": round2(max_dl),
                    "drops": drops,
                    "uptime_pct": up_pct,
                })))
            }) {
                wan_lines = rows
                    .flatten()
                    .filter(|(ifc, _)| {
                        let il = ifc.trim().to_lowercase();
                        !est_set.contains(&il) && (allowed_wans.is_empty() || allowed_wans.contains(ifc))
                    })
                    .map(|(_, v)| v)
                    .collect();
            }
        }

        // Per-Admin device period breakdown
        let mut admin_devices = Vec::new();
        let adm_rollup_cnt: i64 = if use_daily_rollup {
            conn.query_row(
                "SELECT COUNT(*) FROM mikrotik_admin_daily_rollup WHERE day BETWEEN ?1 AND ?2",
                params![start_day, end_day],
                |r| r.get(0),
            )
            .unwrap_or(0)
        } else {
            0
        };
        if adm_rollup_cnt > 0 {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT mac, MAX(COALESCE(label,'')), COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0)
                 FROM mikrotik_admin_daily_rollup WHERE day BETWEEN ?1 AND ?2
                 GROUP BY mac ORDER BY (SUM(delta_dl_bytes) + SUM(delta_ul_bytes)) DESC",
            ) {
                if let Ok(rows) = stmt.query_map(params![start_day, end_day], |r| {
                    let mac: String = r.get(0)?;
                    let lbl: String = r.get(1)?;
                    let dl_b = r.get::<_, i64>(2)? as f64;
                    let ul_b = r.get::<_, i64>(3)? as f64;
                    Ok(serde_json::json!({
                        "mac": mac,
                        "label": if lbl.is_empty() { mac.clone() } else { lbl },
                        "dl_gb": to_gb(dl_b),
                        "ul_gb": to_gb(ul_b),
                        "total_gb": to_gb(dl_b + ul_b),
                    }))
                }) {
                    admin_devices = rows.flatten().collect();
                }
            }
        } else if let Ok(mut stmt) = conn.prepare(
            "SELECT mac, MAX(COALESCE(label,'')), COALESCE(SUM(delta_dl_bytes),0), COALESCE(SUM(delta_ul_bytes),0)
             FROM mikrotik_admin_samples WHERE ts BETWEEN ?1 AND ?2
             GROUP BY mac ORDER BY (SUM(delta_dl_bytes) + SUM(delta_ul_bytes)) DESC",
        ) {
            if let Ok(rows) = stmt.query_map(params![start_ts, end_ts], |r| {
                let mac: String = r.get(0)?;
                let lbl: String = r.get(1)?;
                let dl_b = r.get::<_, i64>(2)? as f64;
                let ul_b = r.get::<_, i64>(3)? as f64;
                Ok(serde_json::json!({
                    "mac": mac,
                    "label": if lbl.is_empty() { mac.clone() } else { lbl },
                    "dl_gb": to_gb(dl_b),
                    "ul_gb": to_gb(ul_b),
                    "total_gb": to_gb(dl_b + ul_b),
                }))
            }) {
                admin_devices = rows.flatten().collect();
            }
        }

        // Recent events in range
        let mut events = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ts, router_role, COALESCE(router_ip,''), COALESCE(iface_name,''), event_type, severity, message
             FROM mikrotik_wan_events WHERE ts BETWEEN ?1 AND ?2
             ORDER BY id DESC LIMIT 40",
        ) {
            if let Ok(rows) = stmt.query_map(params![start_ts, end_ts], |r| {
                Ok(serde_json::json!({
                    "ts": r.get::<_, String>(0)?,
                    "router_role": r.get::<_, String>(1)?,
                    "router_ip": r.get::<_, String>(2)?,
                    "iface_name": r.get::<_, String>(3)?,
                    "event_type": r.get::<_, String>(4)?,
                    "severity": r.get::<_, String>(5)?,
                    "message": r.get::<_, String>(6)?,
                }))
            }) {
                events = rows.flatten().collect();
            }
        }

        let lb_tot = lb_dl + lb_ul;
        let vlan_tot = vlan_dl + vlan_ul;
        let est_tot = est_dl + est_ul;
        let net_vlan_tot = (vlan_tot - est_tot).max(0.0);
        let p172_tot = p172_dl + p172_ul;
        let adm_tot = adm_dl + adm_ul;
        let adm_out_tot = adm_out_dl + adm_out_ul;
        let accounted_tot = net_vlan_tot + p172_tot + adm_out_tot;
        let diff_bytes = lb_tot - accounted_tot;
        let diff_gb = to_gb(diff_bytes);
        let diff_pct = if lb_tot > 20.0 * 1024.0 * 1024.0 {
            round1((diff_bytes * 100.0 / lb_tot).clamp(-200.0, 200.0))
        } else {
            0.0
        };
        let surplus = diff_gb < -0.05;

        serde_json::json!({
            "period": period,
            "label": label,
            "start_ts": start_ts,
            "end_ts": end_ts,
            "rollup_used": use_daily_rollup,
            "lb_dl_gb": to_gb(lb_dl),
            "lb_ul_gb": to_gb(lb_ul),
            "lb_total_gb": to_gb(lb_tot),
            "dist_dl_gb": to_gb(vlan_dl),
            "dist_ul_gb": to_gb(vlan_ul),
            "dist_total_gb": to_gb(vlan_tot),
            "vlan_total_gb": to_gb(vlan_tot),
            "estiraha_gb": to_gb(est_tot),
            "estiraha_total_gb": to_gb(est_tot),
            "vlan_net_internet_gb": to_gb(net_vlan_tot),
            "net_dist_gb": to_gb(net_vlan_tot),
            "pool172_total_gb": to_gb(p172_tot),
            "admin_total_gb": to_gb(adm_tot),
            "admin_outside_gb": to_gb(adm_out_tot),
            "accounted_total_gb": to_gb(accounted_tot),
            "diff_gb": diff_gb,
            "diff_pct": diff_pct,
            "surplus": surplus,
            "loss_gb": diff_gb,
            "loss_pct": diff_pct,
            "real_loss_gb": diff_gb,
            "real_loss_pct": diff_pct,
            "total_wan_drops": total_wan_drops,
            "wan_lines": wan_lines,
            "admin_devices": admin_devices,
            "events": events,
        })
    }

    pub fn add_report(&self, ts: &str, title: &str, dev_cnt: i64, ok_cnt: i64, warn_cnt: i64, crit_cnt: i64, rtype: &str) -> i64 {
        self.add_report_with_snapshot(ts, title, dev_cnt, ok_cnt, warn_cnt, crit_cnt, rtype, &Value::Null)
    }

    pub fn add_report_with_snapshot(
        &self,
        ts: &str,
        title: &str,
        dev_cnt: i64,
        ok_cnt: i64,
        warn_cnt: i64,
        crit_cnt: i64,
        rtype: &str,
        snapshot: &Value,
    ) -> i64 {
        let snap_s = if snapshot.is_null() {
            String::new()
        } else {
            serde_json::to_string(snapshot).unwrap_or_default()
        };
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO reports (created_at, title, device_count, ok_count, warn_count, crit_count, json_file, report_type, scope_label, snapshot_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', ?7, 'rust_lab', ?8)",
            params![ts, title, dev_cnt, ok_cnt, warn_cnt, crit_cnt, rtype, snap_s],
        );
        conn.last_insert_rowid()
    }

    pub fn get_report_by_id(&self, id: i64) -> Option<Value> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, created_at, title, device_count, ok_count, warn_count, crit_count, COALESCE(report_type,'audit'), COALESCE(snapshot_json,'')
             FROM reports WHERE id=?1",
            params![id],
            |r| {
                let snap_str: String = r.get(8)?;
                let snap: Value = if snap_str.trim().is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&snap_str).unwrap_or(Value::Null)
                };
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "created_at": r.get::<_, String>(1)?,
                    "title": r.get::<_, String>(2)?,
                    "device_count": r.get::<_, i64>(3)?,
                    "ok_count": r.get::<_, i64>(4)?,
                    "warn_count": r.get::<_, i64>(5)?,
                    "crit_count": r.get::<_, i64>(6)?,
                    "report_type": r.get::<_, String>(7)?,
                    "snapshot": snap,
                }))
            },
        )
        .optional()
        .ok()
        .flatten()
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

    pub fn latest_remed_backup(&self, device_ip: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT filename FROM device_backups WHERE device_ip=?1 AND is_initial_baseline=0 ORDER BY id DESC LIMIT 1",
            params![device_ip],
            |r| r.get::<_, String>(0),
        )
        .ok()
    }

    pub fn prune_remed_backups(&self, device_ip: &str, keep: usize, backup_dir: &std::path::Path) {
        let victims: Vec<(i64, String)> = {
            let conn = self.conn.lock().unwrap();
            let mut list = Vec::new();
            if let Ok(mut stmt) = conn.prepare(
                "SELECT id, filename FROM device_backups WHERE device_ip=?1 AND is_initial_baseline=0 ORDER BY id DESC",
            ) {
                if let Ok(rows) = stmt.query_map(params![device_ip], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                }) {
                    for (idx, row) in rows.flatten().enumerate() {
                        if idx >= keep {
                            list.push(row);
                        }
                    }
                }
            }
            for (id, _) in &list {
                let _ = conn.execute(
                    "DELETE FROM device_backups WHERE id=?1 AND is_initial_baseline=0",
                    params![id],
                );
            }
            list
        };
        for (_, fname) in victims {
            if let Some(safe) = Path::new(&fname).file_name() {
                let _ = std::fs::remove_file(backup_dir.join(safe));
            }
        }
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
        let existing: Option<i64> = if !board_name.trim().is_empty() || !fw_version.trim().is_empty() {
            conn.query_row(
                "SELECT id FROM captured_profiles
                 WHERE LOWER(TRIM(COALESCE(board_name,'')))=LOWER(TRIM(?1))
                   AND LOWER(TRIM(COALESCE(fw_version,'')))=LOWER(TRIM(?2))
                   AND LOWER(TRIM(COALESCE(kernel,'')))=LOWER(TRIM(?3))
                 ORDER BY id DESC LIMIT 1",
                params![board_name, fw_version, kernel],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
        } else {
            conn.query_row(
                "SELECT id FROM captured_profiles WHERE ip=?1 ORDER BY id DESC LIMIT 1",
                params![ip],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
        };
        if let Some(id) = existing {
            let _ = conn.execute(
                "UPDATE captured_profiles
                 SET ip=?1, board_name=?2, model=?3, distribution=?4, fw_version=?5, kernel=?6,
                     target=?7, strategy_used=?8, overlay_free_kb=?9, dts_info_json=?10, captured_at=?11
                 WHERE id=?12",
                params![
                    ip, board_name, model, distribution, fw_version, kernel,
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
             DELETE FROM mikrotik_samples;
             DELETE FROM mikrotik_wan_samples;
             DELETE FROM mikrotik_admin_samples;
             DELETE FROM mikrotik_wan_events;",
        );
    }

    pub fn reset_consumption_and_telemetry(&self) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute_batch(
            "DELETE FROM raw_snmp_samples;
             DELETE FROM snmp_rollups;
             DELETE FROM snmp_state;
             DELETE FROM snmp_samples;
             DELETE FROM snmp_events;
             DELETE FROM mikrotik_samples;
             DELETE FROM mikrotik_wan_samples;
             DELETE FROM mikrotik_admin_samples;
             DELETE FROM mikrotik_wan_events;
             DELETE FROM mikrotik_rollups;
             DELETE FROM mikrotik_daily_rollup;
             DELETE FROM mikrotik_wan_daily_rollup;
             DELETE FROM mikrotik_admin_daily_rollup;
             VACUUM;",
        );
    }

    pub fn bump_vendor_counter(&self, key: &str, delta: i64) -> i64 {
        let cur = self.get_setting(key, "0").parse::<i64>().unwrap_or(0);
        let next = cur.saturating_add(delta);
        self.set_setting(key, &next.to_string());
        next
    }

    pub fn append_vendor_log(&self, event: &str) {
        let raw = self.get_setting("vendor_audit_log", "[]");
        let mut arr: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap_or_default();
        arr.push(serde_json::json!({
            "ts": chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            "event": event
        }));
        if arr.len() > 40 {
            let drain_n = arr.len() - 40;
            arr.drain(0..drain_n);
        }
        if let Ok(j) = serde_json::to_string(&arr) {
            self.set_setting("vendor_audit_log", &j);
        }
    }

    pub fn reset_network_for_engineer(&self) -> serde_json::Value {
        let prev_devices: i64 = {
            let conn = self.conn.lock().unwrap();
            let cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))
                .unwrap_or(0);
            let _ = conn.execute_batch(
                "DELETE FROM devices;
                 DELETE FROM raw_snmp_samples;
                 DELETE FROM snmp_rollups;
                 DELETE FROM snmp_state;
                 DELETE FROM snmp_samples;
                 DELETE FROM snmp_events;
                 DELETE FROM mikrotik_rollups;
                 DELETE FROM mikrotik_samples;
                 DELETE FROM mikrotik_wan_samples;
                 DELETE FROM mikrotik_admin_samples;
                 DELETE FROM mikrotik_wan_events;
                 DELETE FROM reports;
                 DELETE FROM remediations;
                 DELETE FROM device_backups;
                 DELETE FROM temp_ssh_sessions;",
            );
            let _ = crate::diagnostics::storage::wipe_diag_tables(&conn);
            cnt
        };
        let net_cnt = self.bump_vendor_counter("vendor_networks_count", 1);
        let dev_tot = self.bump_vendor_counter("vendor_total_devices_seen", prev_devices);
        let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        self.set_setting("vendor_last_reset_at", &now);
        self.set_setting("mikrotik_settings", "{}");
        self.set_setting("ap_credentials_enc", "[]");
        self.set_setting("scan_subnets", "");
        self.append_vendor_log(&format!("reset_network: prev_devices={}, total_networks={}", prev_devices, net_cnt));
        serde_json::json!({
            "prev_devices": prev_devices,
            "networks_count": net_cnt,
            "devices_seen": dev_tot,
            "last_reset_at": now
        })
    }

    pub fn get_vendor_telemetry(&self) -> serde_json::Value {
        let tok = self.get_setting("vendor_tg_token", "");
        let masked = if tok.len() > 10 {
            format!("{}...{}", &tok[..5], &tok[tok.len()-4..])
        } else if !tok.is_empty() {
            "***".to_string()
        } else {
            String::new()
        };
        let log_raw = self.get_setting("vendor_audit_log", "[]");
        let recent_log: Vec<serde_json::Value> = serde_json::from_str(&log_raw).unwrap_or_default();
        serde_json::json!({
            "box_label": self.get_setting("vendor_box_label", ""),
            "frozen": self.get_setting("device_frozen", "0") == "1",
            "freeze_reason": self.get_setting("device_freeze_reason", ""),
            "tunnel_only": self.get_setting("tunnel_only", "0") == "1",
            "hw_buttons_disabled": self.get_setting("hw_buttons_disabled", "0") == "1",
            "tg_enabled": self.get_setting("vendor_tg_enabled", "0") == "1",
            "tg_chat_id": self.get_setting("vendor_tg_chat_id", ""),
            "tg_token_set": !tok.is_empty(),
            "tg_token_masked": masked,
            "networks_count": self.get_setting("vendor_networks_count", "0").parse::<i64>().unwrap_or(0),
            "scans_count": self.get_setting("vendor_scans_count", "0").parse::<i64>().unwrap_or(0),
            "devices_seen": self.get_setting("vendor_total_devices_seen", "0").parse::<i64>().unwrap_or(0),
            "failed_root_logins": self.get_setting("vendor_failed_root_logins", "0").parse::<i64>().unwrap_or(0),
            "last_reset_at": self.get_setting("vendor_last_reset_at", ""),
            "recent_log": recent_log
        })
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

    pub fn is_usb_fallback(&self) -> bool {
        self.usb_fallback_active.load(Ordering::Relaxed)
    }

    pub fn check_usb_health(&self) -> bool {
        if self.storage_mode != "usb" {
            self.usb_fallback_active.store(false, Ordering::Relaxed);
            return true;
        }
        let parent_ok = Path::new(&self.db_path)
            .parent()
            .map(|d| d.is_dir())
            .unwrap_or(false);
        let db_ok = Path::new(&self.db_path).is_file();
        let healthy = parent_ok && db_ok;
        self.usb_fallback_active.store(!healthy, Ordering::Relaxed);
        healthy
    }

    /// Periodic tiered storage rollup & retention maintenance:
    /// - NAND (`internal`): aggregates 5m / 15m / 60m rollups into fleet.db with strict row ceilings
    ///   while raw 60s samples live in `/tmp/alqanas_raw.db` (RAM) for 6h.
    /// - USB (`ext4`): keeps 60s raw samples for ~7d, 5m rollups for 30d, 60m rollups for 365d,
    ///   and detects USB unplug cleanly without crashing.
    fn refresh_rollups_locked(conn: &Connection, storage_mode: &str) {
        let buckets: &[(i64, i64)] = if storage_mode == "usb" {
            &[(5, 250_000), (60, 300_000)]
        } else {
            &[(5, 16_000), (15, 16_000), (60, 40_000)]
        };
        for &(bmin, cap) in buckets {
            let sql_bucket = if bmin == 60 {
                "substr(ts, 1, 13) || ':00:00'"
            } else if bmin == 15 {
                "substr(ts, 1, 14) || printf('%02d:00', (CAST(substr(ts, 15, 2) AS INTEGER) / 15) * 15)"
            } else {
                "substr(ts, 1, 14) || printf('%02d:00', (CAST(substr(ts, 15, 2) AS INTEGER) / 5) * 5)"
            };
            let q = format!(
                "INSERT INTO snmp_rollups
                    (bucket_min, bucket_ts, ip, avg_cpu, avg_ram, max_clients, avg_rx_mbps, avg_tx_mbps, online_pct, samples_cnt, dl_bytes, ul_bytes)
                 SELECT ?1, {b} AS bts, ip,
                    ROUND(AVG(cpu_pct), 1),
                    ROUND(AVG(ram_used_pct), 1),
                    MAX(COALESCE(w2_clients,0) + COALESCE(w5_clients,0)),
                    ROUND(AVG(rx_mbps), 2),
                    ROUND(AVG(tx_mbps), 2),
                    ROUND(AVG(online) * 100.0, 1),
                    COUNT(*),
                    COALESCE(SUM(COALESCE(delta_rx_bytes, 0)), 0),
                    COALESCE(SUM(COALESCE(delta_tx_bytes, 0)), 0)
                 FROM snmp_samples
                 WHERE length(ts) >= 16
                 GROUP BY bts, ip
                 ON CONFLICT(bucket_min, bucket_ts, ip) DO UPDATE SET
                    avg_cpu=excluded.avg_cpu,
                    avg_ram=excluded.avg_ram,
                    max_clients=excluded.max_clients,
                    avg_rx_mbps=excluded.avg_rx_mbps,
                    avg_tx_mbps=excluded.avg_tx_mbps,
                    online_pct=excluded.online_pct,
                    samples_cnt=excluded.samples_cnt,
                    dl_bytes=excluded.dl_bytes,
                    ul_bytes=excluded.ul_bytes
                 WHERE excluded.samples_cnt >= snmp_rollups.samples_cnt",
                b = sql_bucket
            );
            let _ = conn.execute(&q, params![bmin]);
            let _ = conn.execute(
                "DELETE FROM snmp_rollups WHERE bucket_min=?1 AND id NOT IN (
                    SELECT id FROM snmp_rollups WHERE bucket_min=?1 ORDER BY id DESC LIMIT ?2
                 )",
                params![bmin, cap],
            );

            let qm = format!(
                "INSERT INTO mikrotik_rollups
                    (bucket_min, bucket_ts, avg_dl_mbps, avg_ul_mbps, max_active, avg_loss_mbps, samples_cnt)
                 SELECT ?1, {b} AS bts,
                    ROUND(COALESCE(AVG(CASE WHEN role='loadbalancer' THEN dl_mbps END), 0), 2),
                    ROUND(COALESCE(AVG(CASE WHEN role='loadbalancer' THEN ul_mbps END), 0), 2),
                    MAX(CASE WHEN role='distribution' THEN COALESCE(active_users, 0) ELSE 0 END),
                    ROUND(COALESCE(AVG(CASE WHEN role='loadbalancer' THEN loss_mbps END), 0), 2),
                    COUNT(*)
                 FROM mikrotik_samples
                 WHERE length(ts) >= 16
                 GROUP BY bts
                 ON CONFLICT(bucket_min, bucket_ts) DO UPDATE SET
                    avg_dl_mbps=excluded.avg_dl_mbps,
                    avg_ul_mbps=excluded.avg_ul_mbps,
                    max_active=excluded.max_active,
                    avg_loss_mbps=excluded.avg_loss_mbps,
                    samples_cnt=excluded.samples_cnt
                 WHERE excluded.samples_cnt >= mikrotik_rollups.samples_cnt",
                b = sql_bucket
            );
            let _ = conn.execute(&qm, params![bmin]);
            let _ = conn.execute(
                "DELETE FROM mikrotik_rollups WHERE bucket_min=?1 AND id NOT IN (
                    SELECT id FROM mikrotik_rollups WHERE bucket_min=?1 ORDER BY id DESC LIMIT ?2
                 )",
                params![bmin, (cap / 4).max(2000)],
            );
        }
    }

    pub fn ap_period_usage_summary(
        &self,
        period: &str,
        label: &str,
        start_ts: &str,
        end_ts: &str,
        ip_filter: Option<&str>,
    ) -> Value {
        let mt_summary = self.mikrotik_period_summary(period, label, start_ts, end_ts);
        let devices = self.list_devices();
        let states = self.get_snmp_state_map();
        let iv_sec: f64 = self
            .get_setting("snmp_interval", "60")
            .parse::<f64>()
            .unwrap_or(60.0)
            .clamp(20.0, 600.0);

        let use_bmin: i64 = if period == "monthly" || period == "30d" || period == "7d" {
            60
        } else {
            5
        };

        let conn = self.conn.lock().unwrap();
        Self::refresh_rollups_locked(&conn, &self.storage_mode);

        // 1. Query aggregated metrics from snmp_rollups
        struct Agg {
            samples: i64,
            dl_b: i64,
            ul_b: i64,
            rx_sum_weighted: f64,
            tx_sum_weighted: f64,
            peak_rx: f64,
            peak_tx: f64,
            cpu_sum: f64,
            cpu_cnt: i64,
            ram_sum: f64,
            ram_cnt: i64,
            max_cli: i64,
            on_weighted: f64,
            outages_cnt: i64,
            outage_min: i64,
        }
        let mut aggs: HashMap<String, Agg> = HashMap::new();

        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, COALESCE(SUM(samples_cnt),0), COALESCE(SUM(dl_bytes),0), COALESCE(SUM(ul_bytes),0),
                    COALESCE(SUM(COALESCE(avg_rx_mbps,0) * samples_cnt),0),
                    COALESCE(SUM(COALESCE(avg_tx_mbps,0) * samples_cnt),0),
                    COALESCE(MAX(COALESCE(avg_rx_mbps,0)),0),
                    COALESCE(MAX(COALESCE(avg_tx_mbps,0)),0),
                    AVG(avg_cpu), AVG(avg_ram),
                    COALESCE(MAX(max_clients),0),
                    COALESCE(SUM(COALESCE(online_pct,0) * samples_cnt),0)
             FROM snmp_rollups
             WHERE bucket_min=?1 AND bucket_ts BETWEEN ?2 AND ?3
             GROUP BY ip",
        ) {
            if let Ok(rows) = stmt.query_map(params![use_bmin, start_ts, end_ts], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, f64>(4)?,
                    r.get::<_, f64>(5)?,
                    r.get::<_, f64>(6)?,
                    r.get::<_, f64>(7)?,
                    r.get::<_, Option<f64>>(8)?,
                    r.get::<_, Option<f64>>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, f64>(11)?,
                ))
            }) {
                for row in rows.flatten() {
                    aggs.insert(
                        row.0,
                        Agg {
                            samples: row.1,
                            dl_b: row.2,
                            ul_b: row.3,
                            rx_sum_weighted: row.4,
                            tx_sum_weighted: row.5,
                            peak_rx: row.6,
                            peak_tx: row.7,
                            cpu_sum: row.8.unwrap_or(0.0),
                            cpu_cnt: if row.8.is_some() { 1 } else { 0 },
                            ram_sum: row.9.unwrap_or(0.0),
                            ram_cnt: if row.9.is_some() { 1 } else { 0 },
                            max_cli: row.10,
                            on_weighted: row.11,
                            outages_cnt: 0,
                            outage_min: 0,
                        },
                    );
                }
            }
        }

        // Pull exact sample peaks within window if available in snmp_samples
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, COALESCE(MAX(rx_mbps),0), COALESCE(MAX(tx_mbps),0),
                    COALESCE(MAX(COALESCE(w2_clients,0)+COALESCE(w5_clients,0)),0)
             FROM snmp_samples WHERE ts BETWEEN ?1 AND ?2 GROUP BY ip",
        ) {
            if let Ok(rows) = stmt.query_map(params![start_ts, end_ts], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?, r.get::<_, f64>(2)?, r.get::<_, i64>(3)?))
            }) {
                for (ip, pk_rx, pk_tx, mcli) in rows.flatten() {
                    if let Some(a) = aggs.get_mut(&ip) {
                        if pk_rx > a.peak_rx { a.peak_rx = pk_rx; }
                        if pk_tx > a.peak_tx { a.peak_tx = pk_tx; }
                        if mcli > a.max_cli { a.max_cli = mcli; }
                    }
                }
            }
        }

        // Outage counts & durations from snmp_events
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ip, event_type, COALESCE(duration_sec,0), COALESCE(message,'')
             FROM snmp_events WHERE ts BETWEEN ?1 AND ?2 AND event_type IN ('down','up')",
        ) {
            if let Ok(rows) = stmt.query_map(params![start_ts, end_ts], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) {
                for (ip, ev_t, dur_s, msg) in rows.flatten() {
                    if let Some(a) = aggs.get_mut(&ip) {
                        if ev_t == "down" {
                            a.outages_cnt += 1;
                        } else if ev_t == "up" {
                            if dur_s > 0 {
                                a.outage_min += (dur_s + 30) / 60;
                            } else if let Some(pos) = msg.find("مدة الانقطاع:") {
                                let digits: String = msg[pos..]
                                    .chars()
                                    .skip_while(|c| !c.is_ascii_digit())
                                    .take_while(|c| c.is_ascii_digit())
                                    .collect();
                                if let Ok(m) = digits.parse::<i64>() {
                                    a.outage_min += m;
                                }
                            }
                        }
                    }
                }
            }
        }

        let to_gb = |b: f64| ((b / (1024.0 * 1024.0 * 1024.0)) * 100.0).round() / 100.0;
        let round2 = |x: f64| (x * 100.0).round() / 100.0;
        let round1 = |x: f64| (x * 10.0).round() / 10.0;

        // First compute raw metrics per active device
        struct DevUsage {
            ip: String,
            name: String,
            model: String,
            parent_ap_ip: String,
            online_now: bool,
            dl_bytes: f64,
            ul_bytes: f64,
            avg_rx_mbps: f64,
            avg_tx_mbps: f64,
            peak_rx_mbps: f64,
            peak_tx_mbps: f64,
            avg_cpu: Option<f64>,
            avg_ram: Option<f64>,
            max_clients: i64,
            uptime_pct: f64,
            outages_cnt: i64,
            outage_minutes: i64,
        }
        let mut raw_list: Vec<DevUsage> = Vec::new();
        for d in &devices {
            if d.status == "empty" {
                continue;
            }
            let st_on = states.get(&d.ip).map(|x| x.1 == 1).unwrap_or(false);
            let disp_name = if !d.custom_name.is_empty() {
                d.custom_name.clone()
            } else if !d.hostname.is_empty() {
                d.hostname.clone()
            } else {
                d.ip.clone()
            };
            let a = aggs.get(&d.ip);
            let (dl_b, ul_b, avg_rx, avg_tx, pk_rx, pk_tx, avg_cpu, avg_ram, max_cli, up_pct, out_cnt, out_min) =
                if let Some(a) = a {
                    let s_cnt = a.samples.max(1) as f64;
                    let avg_r = round2(a.rx_sum_weighted / s_cnt);
                    let avg_t = round2(a.tx_sum_weighted / s_cnt);
                    let eff_dl = if a.dl_b > 0 {
                        a.dl_b as f64
                    } else {
                        avg_r * s_cnt * iv_sec * 1_000_000.0 / 8.0
                    };
                    let eff_ul = if a.ul_b > 0 {
                        a.ul_b as f64
                    } else {
                        avg_t * s_cnt * iv_sec * 1_000_000.0 / 8.0
                    };
                    let u_pct = round1((a.on_weighted / s_cnt).clamp(0.0, 100.0));
                    let est_down_min = ((100.0 - u_pct) / 100.0 * (s_cnt * iv_sec / 60.0)).round() as i64;
                    (
                        eff_dl,
                        eff_ul,
                        avg_r,
                        avg_t,
                        round2(a.peak_rx),
                        round2(a.peak_tx),
                        if a.cpu_cnt > 0 { Some(round1(a.cpu_sum)) } else { None },
                        if a.ram_cnt > 0 { Some(round1(a.ram_sum)) } else { None },
                        a.max_cli,
                        u_pct,
                        a.outages_cnt,
                        a.outage_min.max(est_down_min),
                    )
                } else {
                    (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, None, None, 0, if st_on { 100.0 } else { 0.0 }, 0, 0)
                };
            raw_list.push(DevUsage {
                ip: d.ip.clone(),
                name: disp_name,
                model: if !d.fw_subgroup.is_empty() { d.fw_subgroup.clone() } else { d.model.clone() },
                parent_ap_ip: d.parent_ap_ip.clone(),
                online_now: st_on,
                dl_bytes: dl_b,
                ul_bytes: ul_b,
                avg_rx_mbps: avg_rx,
                avg_tx_mbps: avg_tx,
                peak_rx_mbps: pk_rx,
                peak_tx_mbps: pk_tx,
                avg_cpu,
                avg_ram,
                max_clients: max_cli,
                uptime_pct: up_pct,
                outages_cnt: out_cnt,
                outage_minutes: out_min,
            });
        }

        // Accumulate repeater usage per parent sender AP so it is automatically deducted (avoiding double count)
        let mut sub_by_parent: HashMap<String, (f64, f64, f64, f64, usize)> = HashMap::new();
        for u in &raw_list {
            if !u.parent_ap_ip.is_empty() {
                let ent = sub_by_parent.entry(u.parent_ap_ip.clone()).or_default();
                ent.0 += u.dl_bytes;
                ent.1 += u.ul_bytes;
                ent.2 += u.avg_rx_mbps;
                ent.3 += u.avg_tx_mbps;
                ent.4 += 1;
            }
        }

        let mut total_ap_dl_bytes = 0.0f64;
        let mut total_ap_ul_bytes = 0.0f64;
        let mut out_rows: Vec<Value> = Vec::new();
        for u in &raw_list {
            if let Some(fip) = ip_filter {
                if !fip.is_empty() && u.ip != fip {
                    continue;
                }
            }
            let (ded_dl, ded_ul, ded_avg_r, ded_avg_t, sub_cnt) =
                sub_by_parent.get(&u.ip).copied().unwrap_or((0.0, 0.0, 0.0, 0.0, 0));
            let net_dl_b = (u.dl_bytes - ded_dl).max(0.0);
            let net_ul_b = (u.ul_bytes - ded_ul).max(0.0);
            let net_avg_rx = round2((u.avg_rx_mbps - ded_avg_r).max(0.0));
            let net_avg_tx = round2((u.avg_tx_mbps - ded_avg_t).max(0.0));

            total_ap_dl_bytes += net_dl_b;
            total_ap_ul_bytes += net_ul_b;

            out_rows.push(serde_json::json!({
                "ip": u.ip,
                "name": u.name,
                "model": u.model,
                "parent_ap_ip": u.parent_ap_ip,
                "repeater_cnt": sub_cnt,
                "online_now": u.online_now,
                "gross_dl_gb": to_gb(u.dl_bytes),
                "gross_ul_gb": to_gb(u.ul_bytes),
                "deducted_gb": to_gb(ded_dl + ded_ul),
                "dl_gb": to_gb(net_dl_b),
                "ul_gb": to_gb(net_ul_b),
                "total_gb": to_gb(net_dl_b + net_ul_b),
                "avg_rx_mbps": net_avg_rx,
                "avg_tx_mbps": net_avg_tx,
                "peak_rx_mbps": u.peak_rx_mbps,
                "peak_tx_mbps": u.peak_tx_mbps,
                "avg_cpu": u.avg_cpu,
                "avg_ram": u.avg_ram,
                "max_clients": u.max_clients,
                "uptime_pct": u.uptime_pct,
                "outages_cnt": u.outages_cnt,
                "outage_minutes": u.outage_minutes,
            }));
        }
        out_rows.sort_by(|a, b| {
            let ta = a.get("total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let tb = b.get("total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            tb.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal)
        });

        serde_json::json!({
            "period": period,
            "label": label,
            "start_ts": start_ts,
            "end_ts": end_ts,
            "ip_filter": ip_filter.unwrap_or(""),
            "ap_total_dl_gb": to_gb(total_ap_dl_bytes),
            "ap_total_ul_gb": to_gb(total_ap_ul_bytes),
            "ap_total_gb": to_gb(total_ap_dl_bytes + total_ap_ul_bytes),
            "ap_rows": out_rows,
            "mikrotik": mt_summary,
        })
    }

    pub fn run_storage_maintenance(&self) -> Value {
        if self.storage_mode == "usb" && !self.check_usb_health() {
            return serde_json::json!({
                "ok": false,
                "storage_mode": "usb",
                "usb_fallback": true,
                "note": "USB disconnected — running in safe RAM fallback mode"
            });
        }
        let conn = self.conn.lock().unwrap();
        Self::refresh_rollups_locked(&conn, &self.storage_mode);
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let rollup_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM snmp_rollups", [], |r| r.get(0))
            .unwrap_or(0);
        let db_size_kb = std::fs::metadata(&self.db_path)
            .map(|m| m.len() / 1024)
            .unwrap_or(0);
        serde_json::json!({
            "ok": true,
            "storage_mode": self.storage_mode,
            "usb_fallback": false,
            "rollup_rows": rollup_rows,
            "db_size_kb": db_size_kb,
        })
    }

    pub fn with_conn<F, T>(&self, f: F) -> T
    where
        F: FnOnce(&rusqlite::Connection) -> T,
    {
        let conn = self.conn.lock().unwrap();
        f(&conn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    #[test]
    fn test_repeater_usage_auto_deduction_in_period_report() {
        let tmp_dir = std::env::temp_dir().join(format!("alqanas_db_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_file = tmp_dir.join("fleet.db");
        let cfg = AppConfig {
            base_dir: tmp_dir.clone(),
            env_file: tmp_dir.join(".env"),
            db_path: db_file,
            upload_dir: tmp_dir.clone(),
            backup_dir: tmp_dir.clone(),
            patch_dir: tmp_dir.clone(),
            packs_dir: tmp_dir.clone(),
            storage_ptr: tmp_dir.join("storage_path.txt"),
            host: "127.0.0.1".into(),
            port: 18099,
            secret_key: "test".into(),
            cred_enc_key: [7u8; 32],
            root_pass_hash: String::new(),
            root_pass_plain: String::new(),
            rescue_ip: "192.168.99.1".into(),
            trust_proxy: false,
            packs_pubkey_hex: String::new(),
            allow_unsigned_packs: false,
            default_subnet: String::new(),
            default_start: 2,
            default_end: 115,
            default_community: "public".into(),
            default_poll_interval: 60,
            snmp_concurrency: 10,
            storage_mode: "test_isolated".into(),
        };
        let db = Db::open(&cfg).unwrap();

        let ts = "2026-12-28 01:05:00";
        let mut m1 = serde_json::Map::new();
        m1.insert("hostname".into(), serde_json::json!("Sender70"));
        m1.insert("status".into(), serde_json::json!("provisioned"));
        db.upsert_device_map("10.0.2.70", &m1, ts);
        db.set_device_parent_ap("10.50.70.2", "10.0.2.70", "Repeater70", ts);

        assert_eq!(db.get_repeater_map().get("10.50.70.2").map(|s| s.as_str()), Some("10.0.2.70"));

        let gi = 1024i64 * 1024 * 1024;
        db.save_snmp_sample(&serde_json::json!({
            "ip": "10.0.2.70", "ts": ts, "online": 1, "snmp_ok": 1,
            "rx_mbps": 20.0, "tx_mbps": 4.0, "delta_rx_bytes": 10 * gi, "delta_tx_bytes": 2 * gi
        }), "", 0, 100);
        db.save_snmp_sample(&serde_json::json!({
            "ip": "10.50.70.2", "ts": ts, "online": 1, "snmp_ok": 1,
            "rx_mbps": 6.0, "tx_mbps": 1.0, "delta_rx_bytes": 3 * gi, "delta_tx_bytes": gi
        }), "", 0, 100);

        let usage = db.ap_period_usage_summary("daily", "آخر 24 ساعة", "2026-12-28 00:00:00", "2026-12-28 23:59:59", None);
        let rows = usage["ap_rows"].as_array().unwrap();
        let sender = rows.iter().find(|r| r["ip"] == "10.0.2.70").unwrap();
        let rep = rows.iter().find(|r| r["ip"] == "10.50.70.2").unwrap();
        assert_eq!(rep["dl_gb"], serde_json::json!(3.0));
        assert_eq!(rep["ul_gb"], serde_json::json!(1.0));
        assert_eq!(sender["gross_dl_gb"], serde_json::json!(10.0));
        assert_eq!(sender["deducted_gb"], serde_json::json!(4.0));
        assert_eq!(sender["dl_gb"], serde_json::json!(7.0));
        assert_eq!(sender["ul_gb"], serde_json::json!(1.0));
        assert_eq!(usage["ap_total_gb"], serde_json::json!(12.0));

        drop(db);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_mikrotik_daily_rollup_signed_loss_and_per_role_pruning() {
        let tmp_dir = std::env::temp_dir().join(format!("alqanas_db_mt_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let cfg = AppConfig {
            base_dir: tmp_dir.clone(),
            env_file: tmp_dir.join(".env"),
            db_path: tmp_dir.join("fleet.db"),
            upload_dir: tmp_dir.clone(),
            backup_dir: tmp_dir.clone(),
            patch_dir: tmp_dir.clone(),
            packs_dir: tmp_dir.clone(),
            storage_ptr: tmp_dir.join("storage_path.txt"),
            host: "127.0.0.1".into(),
            port: 18098,
            secret_key: "test".into(),
            cred_enc_key: [9u8; 32],
            root_pass_hash: String::new(),
            root_pass_plain: String::new(),
            rescue_ip: "192.168.99.1".into(),
            trust_proxy: false,
            packs_pubkey_hex: String::new(),
            allow_unsigned_packs: false,
            default_subnet: String::new(),
            default_start: 2,
            default_end: 115,
            default_community: "public".into(),
            default_poll_interval: 60,
            snmp_concurrency: 10,
            storage_mode: "test_isolated".into(),
        };
        let db = Db::open(&cfg).unwrap();
        let gi = 1024i64 * 1024 * 1024;

        // Day 1: normal LB=10GB, Dist accounted=12GB => signed negative diff (-2GB, surplus=true)
        db.add_mikrotik_sample(
            "2026-12-20 10:00:00", "loadbalancer", "192.168.254.1", true, Some(10), Some(20), Some(256.0), Some(1000), None, None,
            50.0, 10.0, 8 * gi, 2 * gi, 0, 0, 0.0, 0.0, 0, 0, 0.0, 0.0, 0, 0, 4, 4, -2.0, -20.0,
            0, 0.0, 0.0, 0, 0, 0, 0, 0, 0, 0.0, 0.0, 0, 0, 2,
        );
        db.add_mikrotik_sample(
            "2026-12-20 10:00:00", "distribution", "192.168.254.10", true, Some(5), Some(30), Some(1024.0), Some(2000), None, None,
            0.0, 0.0, 0, 0, 40, 2, 45.0, 9.0, 7 * gi, 2 * gi, 0.0, 0.0, 0, 0, 0, 0, 0.0, 0.0,
            2, 5.0, 1.0, 2 * gi, 0, gi, 0, 5, 1, 10.0, 2.0, 2 * gi, 0, 2,
        );
        // Push 5 extra LB samples with max_rows=2 to confirm distribution row is NOT pruned!
        for i in 1..=5 {
            db.add_mikrotik_sample(
                &format!("2026-12-20 10:0{}:00", i), "loadbalancer", "192.168.254.1", true, Some(10), Some(20), Some(256.0), Some(1000), None, None,
                10.0, 2.0, 0, 0, 0, 0, 0.0, 0.0, 0, 0, 0.0, 0.0, 0, 0, 4, 4, 0.0, 0.0,
                0, 0.0, 0.0, 0, 0, 0, 0, 0, 0, 0.0, 0.0, 0, 0, 2,
            );
        }
        let dist_raw_cnt: i64 = db.with_conn(|c| {
            c.query_row("SELECT COUNT(*) FROM mikrotik_samples WHERE role='distribution'", [], |r| r.get(0)).unwrap()
        });
        assert_eq!(dist_raw_cnt, 1, "per-role pruning must not evict distribution rows");

        // Ensure rollup SQL executes without column errors
        db.with_conn(|c| Db::refresh_rollups_locked(c, "internal"));

        // Wipe raw samples cleanly and query via 30d daily rollup!
        db.with_conn(|c| { let _ = c.execute("DELETE FROM mikrotik_samples", []); });
        let rpt = db.mikrotik_period_summary("30d", "30 يوم", "2026-12-01 00:00:00", "2026-12-30 23:59:59");
        assert_eq!(rpt["rollup_used"], serde_json::json!(true));
        assert_eq!(rpt["lb_total_gb"], serde_json::json!(10.0));
        assert_eq!(rpt["accounted_total_gb"], serde_json::json!(12.0));
        assert_eq!(rpt["diff_gb"], serde_json::json!(-2.0));
        assert_eq!(rpt["loss_gb"], serde_json::json!(-2.0));
        assert_eq!(rpt["surplus"], serde_json::json!(true));

        drop(db);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
