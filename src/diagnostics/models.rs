use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoxNode {
    pub id: String,
    pub name: String,
    pub location_note: String,
    pub line_name: String,
    pub bridge_port: String,
    pub parent_box_id: Option<String>,
    pub maintenance_until: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlackboxSample {
    pub uptime: i64,
    pub eth_carrier: i32,
    pub gw_ping: i32,
    pub peer_ping: i32,
    pub iface: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiClientSample {
    pub mac: String,
    pub connected_sec: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_retries: u64,
    pub signal_dbm: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RfBandSample {
    pub band: String, // "2.4G" or "5G"
    pub channel: i32,
    pub width_mhz: i32,
    pub busy_pct: f64,
    pub self_tx_pct: f64,
    pub noise_dbm: i32,
    pub ap_mbps: f64,
    pub tx_retry_pct: f64,
    pub clients: usize,
    pub dfs_radar_event: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ApDiagState {
    pub ip: String,
    pub tier: String, // "A", "B", "C", "UNKNOWN"
    pub model: String,
    pub mac: Option<String>,
    pub bridge_port: Option<String>,
    pub alive: bool,
    pub ping_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub offline_since_sec: Option<i64>,
    pub uptime_sec: Option<f64>,
    pub last_uptime_sec: Option<f64>,
    pub eth_carrier: Option<i32>,
    pub eth_speed: Option<i32>,
    pub baseline_eth_speed: Option<i32>,
    pub eth_rx_errors: u64,
    pub prev_eth_rx_errors: u64,
    pub wifi_err_count: usize,
    pub wifi_err_history: Vec<i64>,
    pub bridge_ok: Option<bool>,
    pub bridge_stp_event: bool,
    pub dhcp_server_active: bool,
    pub cfg_hash: Option<String>,
    pub baseline_cfg_hash: Option<String>,
    pub scheduled_reboot_info: String,
    pub wifi_clients: Vec<WifiClientSample>,
    pub prev_client_bytes: HashMap<String, u64>,
    pub last_client_count: usize,
    pub avg_client_count: f64,
    pub rf_bands: HashMap<String, RfBandSample>,
    pub rf_ext_hits: HashMap<String, u32>,
    pub rf_load_hits: HashMap<String, u32>,
    pub blackbox_replay: Vec<BlackboxSample>,
    pub power_reboots_24h: Vec<(i64, bool, bool, bool)>, // (ts, high_load, dropped_10m, wifi_stress)
}

#[derive(Debug, Clone, Default)]
pub struct MtSnapshot {
    pub ok: bool,
    pub uptime_sec: Option<i64>,
    pub cpu_load: Option<i32>,
    pub rx_broadcast_by_iface: HashMap<String, u64>,
    pub loop_protect_triggered_ifaces: Vec<String>,
    pub arp: Vec<HashMap<String, String>>,
    pub bridge_host: Vec<HashMap<String, String>>,
    pub dhcp_lease: Vec<HashMap<String, String>>,
    pub dhcp_alert: Vec<HashMap<String, String>>,
    pub pool: Vec<HashMap<String, String>>,
    pub pool_used: Vec<HashMap<String, String>>,
    pub hotspot_host: Vec<HashMap<String, String>>,
    pub hotspot_binding: Vec<HashMap<String, String>>,
    pub neighbor: Vec<HashMap<String, String>>,
    pub log_lines: Vec<String>,
    pub local_carrier: i32,
    pub local_rx_pps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub fault_code: String,
    pub module_id: String,
    pub severity: String, // "CRITICAL", "WARNING", "INFO"
    pub scope: String,    // "MIKROTIK", "POWER_LINE", "SWITCH", "AP", "CLIENT", "RF"
    pub target_id: String,
    pub confidence: i32,
    pub evidence: Value,
    pub action: String,
    pub branch: Option<String>,
    pub box_id: Option<String>,
    pub dashboard_only: bool,
    pub suppressed_by: Option<String>,
}

impl Verdict {
    pub fn key(&self) -> String {
        format!("{}:{}:{}", self.module_id, self.fault_code, self.target_id)
    }

    pub fn level(&self) -> u8 {
        match self.fault_code.as_str() {
            "LOOP_MT_FROZEN_STORM"
            | "LOOP_BROADCAST_STORM"
            | "LOOP_PROTECT_TRIGGERED"
            | "MONITOR_OR_MT_UNREACHABLE" => 0,
            "PWR_LINE_CHAIN_DROP"
            | "SW_POWER_OR_DEAD"
            | "SW_FROZEN"
            | "SW_UPLINK_CUT"
            | "SW_FROZEN_OR_UPLINK"
            | "CHAIN_OUTAGE_PENDING"
            | "AP_OFFLINE_PWR_FAIL" => 1,
            "AP_FACTORY_RESET_ROGUE_DHCP"
            | "AP_CONFIG_TAMPERED"
            | "AP_BRIDGE_BROKEN"
            | "DHCP_POOL_EXHAUSTED"
            | "AP_DHCP_GHOST_CLIENTS"
            | "DUP_MAC_AP"
            | "DUP_MAC_BYPASS_SPOOF"
            | "DUP_MAC_REPEATER"
            | "AP_LINK_DROP_ONLY"
            | "AP_OFFLINE_CLEAN"
            | "PWR_CHARGER_WEAK"
            | "PWR_BROWNOUT_SILENT"
            | "LINK_CRIMP_DEGRADED" => 2,
            _ => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictDelta {
    pub event: String, // "OPEN_ACTIVE", "OPEN_SUPPRESSED", "RESOLVED"
    pub verdict: Verdict,
    pub ts_utc: String,
}

#[derive(Debug, Clone, Default)]
pub struct TopologyInput {
    pub boxes: Vec<BoxNode>,
    pub ap_to_box: HashMap<String, String>,
    pub whitelist_macs: HashSet<String>,
}
