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
    pub ap_bcast_pps: f64,
    pub dfs_radar_event: bool,
    pub ssh_host_key_hash: Option<String>,
    pub baseline_ssh_host_key_hash: Option<String>,
    pub agent_ver: i64,
    pub ram_agent_mode: bool,
    pub consecutive_ghost_hits: u32,
    pub wifi_clients: Vec<WifiClientSample>,
    pub prev_client_bytes: HashMap<String, u64>,
    pub client_dup_first_seen: HashMap<String, i64>,
    pub last_client_count: usize,
    pub avg_client_count: f64,
    pub client_count_samples: u64,
    pub rf_bands: HashMap<String, RfBandSample>,
    pub rf_ext_hits: HashMap<String, u32>,
    pub rf_load_hits: HashMap<String, u32>,
    pub rf_noise_hits: HashMap<String, u32>,
    pub rf_self_hits: HashMap<String, u32>,
    pub rf_drag_hits: HashMap<String, u32>,
    pub rf_hw_hits: HashMap<String, u32>,
    pub blackbox_replay: Vec<BlackboxSample>,
    pub power_reboots_24h: Vec<(i64, bool, bool, bool)>, // (ts, high_load, dropped_10m, wifi_stress)
    pub pre_outage_issues: Vec<(i64, String)>,           // (ts, persistent fault clue saved before power cut)
    pub parent_ap_ip: Option<String>,                    // Optional parent sender AP if wireless repeater
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MtVlanMap {
    pub name: String,
    pub vlan_id: u16,
    pub parent_iface: String,
    pub physical_ports: Vec<String>,
    pub tagged_ports: Vec<String>,
    pub untagged_ports: Vec<String>,
    pub subnets: Vec<String>,
    pub service_type: String,
    pub running: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MtPortBranch {
    pub port_name: String,
    pub port_type: String,
    pub bridge: String,
    pub pvid: Option<u16>,
    pub horizon: String,
    pub hw_offload: bool,
    pub trusted: bool,
    pub vlan_ids: Vec<u16>,
    pub subnets: Vec<String>,
    pub ap_ips: Vec<String>,
    pub running: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MtTopologyProfile {
    pub router_identity: String,
    pub router_version: String,
    pub board_name: String,
    pub service_mode: String, // "hotspot" | "pppoe" | "dhcp" | "mixed" | "unknown"
    pub has_hotspot: bool,
    pub has_pppoe: bool,
    pub has_dhcp_server: bool,
    pub has_dhcp_alert: bool,
    pub vlan_filtering: bool,
    pub dhcp_snooping: bool,
    pub isolation_mode: String, // "vlan_filtering" | "bridge_horizon" | "switch_chip" | "bridge_filter" | "pppoe" | "flat_unisolated" | "unknown"
    pub isolation_details: Vec<String>,
    pub ports: Vec<MtPortBranch>,
    pub vlans: Vec<MtVlanMap>,
    pub ap_to_port: HashMap<String, String>,
    pub ap_mac_to_port: HashMap<String, String>,
    pub discovered_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct MtSnapshot {
    pub ok: bool,
    pub uptime_sec: Option<i64>,
    pub cpu_load: Option<i32>,
    pub rx_broadcast_by_iface: HashMap<String, u64>,
    pub tx_broadcast_by_iface: HashMap<String, u64>,
    pub link_downs_by_iface: HashMap<String, u64>,
    pub loop_protect_triggered_ifaces: Vec<String>,
    pub arp: Vec<HashMap<String, String>>,
    pub bridge_host: Vec<HashMap<String, String>>,
    pub dhcp_lease: Vec<HashMap<String, String>>,
    pub dhcp_alert: Vec<HashMap<String, String>>,
    pub pool: Vec<HashMap<String, String>>,
    pub pool_used: Vec<HashMap<String, String>>,
    pub hotspot_host: Vec<HashMap<String, String>>,
    pub hotspot_binding: Vec<HashMap<String, String>>,
    pub ppp_active: Vec<HashMap<String, String>>,
    pub neighbor: Vec<HashMap<String, String>>,
    pub log_lines: Vec<String>,
    pub ap_mac_to_port: HashMap<String, String>,
    pub service_mode: String,
    pub isolation_mode: String,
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
            | "LOOP_MT_PROTECT"
            | "MONITOR_OR_MT_UNREACHABLE"
            | "PWR_SITE_OUTAGE"
            | "MT_REBOOT_ONLY"
            | "MT_DHCP_POOL_OR_FAIL"
            | "DHCP_POOL_EXHAUSTED" => 0,
            "PWR_LINE_CHAIN_DROP"
            | "SW_POWER_OR_DEAD"
            | "SW_FROZEN"
            | "SW_UPLINK_CUT"
            | "SW_FROZEN_OR_UPLINK"
            | "CHAIN_OUTAGE_PENDING"
            | "SW_DHCP_BLOCKED"
            | "AP_OFFLINE_PWR_FAIL" => 1,
            "AP_FACTORY_RESET_ROGUE_DHCP"
            | "AP_RESET_ROGUE_DHCP"
            | "AP_RESET_NEIGHBOR"
            | "AP_RESET_SILENT"
            | "ROGUE_DHCP_UNKNOWN"
            | "AP_DHCP_ENABLED_ON_INSTALL"
            | "AP_CONFIG_TAMPERED"
            | "AP_BRIDGE_BROKEN"
            | "AP_DHCP_GHOST_CLIENTS"
            | "DUP_MAC_AP"
            | "DUP_MAC_CLIENT_SPOOF"
            | "DUP_MAC_BYPASS_SPOOF"
            | "DUP_MAC_REPEATER"
            | "AP_LINK_DROP_ONLY"
            | "AP_OFFLINE_CLEAN"
            | "PWR_CHARGER_WEAK"
            | "PWR_BROWNOUT_SILENT"
            | "LINK_CRIMP_DEGRADED"
            | "LOOP_STP_EVENT"
            | "LOOP_AP_STP_EVENT" => 2,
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
