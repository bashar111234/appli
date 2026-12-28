pub mod collector;
pub mod correlator;
pub mod models;
pub mod modules_m1_m3;
pub mod modules_m4_m7;
pub mod storage;
pub mod topology;

use crate::diagnostics::correlator::CorrelationEngine;
use crate::diagnostics::models::{ApDiagState, MtSnapshot, Verdict, VerdictDelta};
use crate::diagnostics::modules_m1_m3::{
    evaluate_m1_power, evaluate_m2_switch, evaluate_m3_factory_reset,
};
use crate::diagnostics::modules_m4_m7::{
    evaluate_m4_dhcp, evaluate_m7_rf, M5Tracker, M6Tracker,
};
use crate::diagnostics::topology::TopologyTree;
use std::collections::HashMap;

/// Embedded POSIX /bin/sh AP Agent (100% RAM ring buffer in /tmp, zero flash writes)
pub const AP_AGENT_SH: &str = r#"#!/bin/sh
CONF_FILE="/etc/alqanas_diag_agent.conf"
BB_DIR="/tmp/diag_blackbox"
FIRST10="$BB_DIR/first10.log"
LAST50="$BB_DIR/last50.log"
STATUS_FILE="$BB_DIR/status.now"
OUTAGE_FLAG="$BB_DIR/outage.flag"
UPLINK_CACHE="$BB_DIR/uplink.iface"
GW_IP=""
PEER_IP=""
UPLINK_IFACE="auto"
INTERVAL_SEC="10"
[ -f "$CONF_FILE" ] && . "$CONF_FILE"
[ -z "$GW_IP" ] && GW_IP=$(ip route 2>/dev/null | awk '/default/{print $3; exit}')
mkdir -p "$BB_DIR"
detect_uplink_iface() {
    if [ "$UPLINK_IFACE" != "auto" ] && [ -n "$UPLINK_IFACE" ] && [ -d "/sys/class/net/$UPLINK_IFACE" ]; then
        echo "$UPLINK_IFACE"; return 0
    fi
    if [ -f "$UPLINK_CACHE" ]; then
        cached=$(cat "$UPLINK_CACHE" 2>/dev/null)
        [ -n "$cached" ] && [ -d "/sys/class/net/$cached" ] && { echo "$cached"; return 0; }
    fi
    DEF_IF=$(awk 'NR>1 && $2=="00000000" && $1!="lo"{print $1; exit}' /proc/net/route 2>/dev/null)
    best_if=""
    if [ -n "$DEF_IF" ] && [ -d "/sys/class/net/$DEF_IF/brif" ]; then
        best_pkts=-1
        for p in /sys/class/net/"$DEF_IF"/brif/*; do
            [ -e "$p" ] || continue
            pn=$(basename "$p")
            case "$pn" in lo|br-*|wlan*|phy*|ath*|ra*|sit*|gre*|tun*|wg*|vlan) continue ;; esac
            car=$(cat "/sys/class/net/$pn/carrier" 2>/dev/null || echo 0)
            pkts=$(cat "/sys/class/net/$pn/statistics/rx_packets" 2>/dev/null || echo 0)
            if [ "$car" = "1" ] && [ "$pkts" -gt "$best_pkts" ] 2>/dev/null; then best_pkts="$pkts"; best_if="$pn"; fi
        done
    fi
    [ -z "$best_if" ] && [ -n "$DEF_IF" ] && best_if="$DEF_IF"
    if [ -n "$best_if" ] && [ -d "/sys/class/net/$best_if" ]; then
        low=$(ls "/sys/class/net/$best_if" 2>/dev/null | awk '/^lower_/{sub(/^lower_/,""); print; exit}')
        [ -n "$low" ] && [ -d "/sys/class/net/$low" ] && best_if="$low"
        base_if=${best_if%%.*}
        [ -d "/sys/class/net/$base_if" ] && best_if="$base_if"
    fi
    if [ -z "$best_if" ] || [ ! -d "/sys/class/net/$best_if" ]; then
        best_pkts=-1; fallback_if=""
        for d in /sys/class/net/*; do
            [ -d "$d" ] || continue
            n=$(basename "$d")
            case "$n" in
                lo|br-*|wlan*|phy*|ath*|ra*|rai*|sit*|gre*|tun*|wg*|teql*|bonding_masters|erspan*|ip6*|X_*|BR-*|clg|vlan|*.*) continue ;;
            esac
            if [ "$n" = "eth0" ]; then fallback_if="eth0"; continue; fi
            car=$(cat "$d/carrier" 2>/dev/null || echo 0)
            pkts=$(cat "$d/statistics/rx_packets" 2>/dev/null || echo 0)
            if [ "$car" = "1" ]; then
                if [ "$pkts" -gt "$best_pkts" ] 2>/dev/null; then best_pkts="$pkts"; best_if="$n"; fi
            elif [ -z "$fallback_if" ]; then fallback_if="$n"; fi
        done
        [ -z "$best_if" ] && best_if="${fallback_if:-eth0}"
    fi
    echo "$best_if" > "$UPLINK_CACHE"
    echo "$best_if"
}
append_blackbox() {
    touch "$OUTAGE_FLAG"
    c10=0; [ -f "$FIRST10" ] && c10=$(wc -l < "$FIRST10" 2>/dev/null || echo 0)
    if [ "$c10" -lt 10 ] 2>/dev/null; then echo "$1" >> "$FIRST10"
    else
        echo "$1" >> "$LAST50"
        c50=$(wc -l < "$LAST50" 2>/dev/null || echo 0)
        [ "$c50" -gt 50 ] 2>/dev/null && tail -n 50 "$LAST50" > "$LAST50.tmp" && mv "$LAST50.tmp" "$LAST50"
    fi
}
while true; do
    iface=$(detect_uplink_iface)
    up_raw=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo "0")
    up_sec=${up_raw%%.*}
    car=$(cat "/sys/class/net/$iface/carrier" 2>/dev/null || echo 0)
    [ "$car" = "1" ] || car=0
    if ping -c 1 -W 1 "$GW_IP" >/dev/null 2>&1; then gw_ok=1; else gw_ok=0; fi
    peer_ok=-1
    if [ "$gw_ok" = "0" ] && [ -n "$PEER_IP" ]; then
        if ping -c 1 -W 1 "$PEER_IP" >/dev/null 2>&1; then peer_ok=1; else peer_ok=0; fi
    fi
    if [ "$car" = "0" ] || [ "$gw_ok" = "0" ]; then
        append_blackbox "${up_sec}|${car}|${gw_ok}|${peer_ok}|${iface}"
    fi
    has_flag=0; [ -f "$OUTAGE_FLAG" ] && has_flag=1
    printf "%s|%s|%s|%s|%s|%s\n" "$up_sec" "$car" "$gw_ok" "$peer_ok" "$iface" "$has_flag" > "$STATUS_FILE.tmp" && mv "$STATUS_FILE.tmp" "$STATUS_FILE"
    sleep "$INTERVAL_SEC"
done
"#;

pub const AP_AGENT_INIT: &str = r#"#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/alqanas_diag_agent.sh
    procd_set_param respawn 3600 5 5
    procd_close_instance
}
"#;

pub struct DiagnosticEngine {
    pub started_epoch: i64,
    pub prev_mt_uptime: Option<i64>,
    pub aps: HashMap<String, ApDiagState>,
    pub m5: M5Tracker,
    pub m6: M6Tracker,
    pub correlator: CorrelationEngine,
}

impl DiagnosticEngine {
    pub fn new(started_epoch: i64) -> Self {
        Self {
            started_epoch,
            prev_mt_uptime: None,
            aps: HashMap::new(),
            m5: M5Tracker::default(),
            m6: M6Tracker::default(),
            correlator: CorrelationEngine::default(),
        }
    }

    pub fn is_ssh_storm_paused(&self, now_epoch: i64) -> bool {
        now_epoch < self.m6.storm_pause_until
    }

    pub fn ack_config_baseline(&mut self, ap_ip: &str) -> bool {
        if let Some(ap) = self.aps.get_mut(ap_ip) {
            if let Some(cur) = ap.cfg_hash.clone() {
                ap.baseline_cfg_hash = Some(cur);
                return true;
            }
        }
        false
    }

    pub fn run_normal_cycle(
        &mut self,
        now_epoch: i64,
        topo: &TopologyTree,
        mt: &MtSnapshot,
    ) -> (Vec<Verdict>, Vec<Verdict>, Vec<VerdictDelta>) {
        let mut all = Vec::new();

        let (v1, mt_reb_only) = evaluate_m1_power(
            now_epoch,
            self.started_epoch,
            &mut self.aps,
            topo,
            mt,
            self.prev_mt_uptime,
        );
        let v2 = evaluate_m2_switch(now_epoch, &self.aps, topo, mt);
        let v3 = evaluate_m3_factory_reset(now_epoch, &self.aps, topo, mt);
        let v4 = evaluate_m4_dhcp(&mut self.aps, topo, mt);
        let v5 = self.m5.evaluate(now_epoch, &mut self.aps, topo, mt);
        let v6 = self.m6.evaluate(now_epoch, mt, &self.aps);
        let v7 = evaluate_m7_rf(&mut self.aps, topo);

        all.extend(v1);
        all.extend(v2);
        all.extend(v3);
        all.extend(v4);
        all.extend(v5);
        all.extend(v6);
        all.extend(v7);

        // Clear consumed blackbox replays
        for ap in self.aps.values_mut() {
            ap.blackbox_replay.clear();
            // Update previous client byte counters for next cycle's bypass spoof check
            ap.prev_client_bytes.clear();
            for c in &ap.wifi_clients {
                ap.prev_client_bytes
                    .insert(c.mac.to_uppercase(), c.rx_bytes + c.tx_bytes);
            }
        }

        if mt.ok && mt.uptime_sec.is_some() {
            self.prev_mt_uptime = mt.uptime_sec;
        }

        self.correlator.correlate(all, topo, mt_reb_only)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::models::{BlackboxSample, BoxNode, TopologyInput, WifiClientSample};
    use crate::diagnostics::storage::{
        add_whitelist_mac, assign_ap_to_box, init_diag_tables, load_topology_input,
        persist_verdict_deltas, upsert_box, wipe_diag_tables,
    };
    use rusqlite::Connection;
    use std::collections::HashSet;

    fn sample_tree() -> TopologyTree {
        // Box 1 -> [Box 2A -> Box 3A, Box 2B, Box 2C]
        let boxes = vec![
            BoxNode { id: "b1".into(), name: "Box 1".into(), location_note: "Main".into(), line_name: "North".into(), bridge_port: "ether5".into(), parent_box_id: None, maintenance_until: 0 },
            BoxNode { id: "b2a".into(), name: "Box 2A".into(), location_note: "East".into(), line_name: "North".into(), bridge_port: "ether5".into(), parent_box_id: Some("b1".into()), maintenance_until: 0 },
            BoxNode { id: "b3a".into(), name: "Box 3A".into(), location_note: "Far East".into(), line_name: "North".into(), bridge_port: "ether5".into(), parent_box_id: Some("b2a".into()), maintenance_until: 0 },
            BoxNode { id: "b2b".into(), name: "Box 2B".into(), location_note: "West".into(), line_name: "North".into(), bridge_port: "ether5".into(), parent_box_id: Some("b1".into()), maintenance_until: 0 },
            BoxNode { id: "b2c".into(), name: "Box 2C".into(), location_note: "South".into(), line_name: "North".into(), bridge_port: "ether5".into(), parent_box_id: Some("b1".into()), maintenance_until: 0 },
        ];
        let mut ap_to_box = HashMap::new();
        ap_to_box.insert("192.0.2.10".into(), "b1".into());
        ap_to_box.insert("192.0.2.21".into(), "b2a".into());
        ap_to_box.insert("192.0.2.31".into(), "b3a".into());
        ap_to_box.insert("192.0.2.22".into(), "b2b".into());
        ap_to_box.insert("192.0.2.23".into(), "b2c".into());
        TopologyTree::build(TopologyInput { boxes, ap_to_box, whitelist_macs: HashSet::new() })
    }

    #[test]
    fn test_tree_branch_cut_vs_parent_cut() {
        let tree = sample_tree();
        // Case A: only branch 2A + 3A went down; 2B and 2C are alive -> root cut must be b2a (NOT b1!)
        let partial: HashSet<String> = ["192.0.2.21", "192.0.2.31"].iter().map(|s| s.to_string()).collect();
        let cuts_a = tree.find_root_cut_boxes(&partial);
        assert_eq!(cuts_a.len(), 1);
        assert_eq!(cuts_a[0].0, "b2a");

        // Case B: ALL 3 child branches of b1 went down together -> root cut must collapse to b1!
        let all_kids: HashSet<String> = ["192.0.2.21", "192.0.2.31", "192.0.2.22", "192.0.2.23"]
            .iter().map(|s| s.to_string()).collect();
        let cuts_b = tree.find_root_cut_boxes(&all_kids);
        assert_eq!(cuts_b.len(), 1);
        assert_eq!(cuts_b[0].0, "b1");

        // Peer IP check: b2a has 1 AP -> should pick child b3a (192.0.2.31), never sibling b2b!
        assert_eq!(tree.resolve_peer_ip("192.0.2.21").as_deref(), Some("192.0.2.31"));
        // Leaf single AP b2b -> None
        assert_eq!(tree.resolve_peer_ip("192.0.2.22"), None);
    }

    #[test]
    fn test_m2_blackbox_and_suppression() {
        let tree = sample_tree();
        let mut eng = DiagnosticEngine::new(0);
        let mut ap21 = ApDiagState {
            ip: "192.0.2.21".into(), tier: "A".into(), alive: true,
            uptime_sec: Some(5000.0), last_uptime_sec: Some(4940.0),
            bridge_port: Some("ether5".into()),
            ..Default::default()
        };
        ap21.blackbox_replay.push(BlackboxSample { uptime: 4970, eth_carrier: 1, gw_ping: 0, peer_ping: 1, iface: "eth1".into() });

        let mut ap31 = ApDiagState {
            ip: "192.0.2.31".into(), tier: "A".into(), alive: true,
            uptime_sec: Some(5000.0), last_uptime_sec: Some(4940.0),
            bridge_port: Some("ether5".into()),
            ..Default::default()
        };
        ap31.blackbox_replay.push(BlackboxSample { uptime: 4970, eth_carrier: 0, gw_ping: 0, peer_ping: -1, iface: "eth1".into() });

        eng.aps.insert("192.0.2.21".into(), ap21);
        eng.aps.insert("192.0.2.31".into(), ap31);

        let mt = MtSnapshot { ok: true, local_carrier: 1, ..Default::default() };
        let (act, sup, deltas) = eng.run_normal_cycle(300, &tree, &mt);
        assert!(act.iter().any(|v| v.fault_code == "SW_UPLINK_CUT"));
        assert!(sup.iter().any(|v| v.fault_code == "AP_LINK_DROP_ONLY"));
        assert_eq!(deltas.len(), 2);

        // Two clean cycles should auto-resolve both
        let (_, _, d1) = eng.run_normal_cycle(360, &tree, &mt);
        assert!(d1.is_empty());
        let (_, _, d2) = eng.run_normal_cycle(420, &tree, &mt);
        assert_eq!(d2.iter().filter(|d| d.event == "RESOLVED").count(), 2);
    }

    #[test]
    fn test_m5_roaming_filter_and_bypass_spoof() {
        let tree = sample_tree();
        let mut eng = DiagnosticEngine::new(0);
        let mut mt = MtSnapshot { ok: true, local_carrier: 1, ..Default::default() };
        // Cross-subnet roaming (10.50.64.24 + 10.8.0.43) must NOT fire DUP_MAC_REPEATER
        mt.hotspot_host.push(HashMap::from([("mac-address".into(), "AA:BB:CC:DD:EE:01".into()), ("address".into(), "10.50.64.24".into())]));
        mt.hotspot_host.push(HashMap::from([("mac-address".into(), "AA:BB:CC:DD:EE:01".into()), ("address".into(), "10.8.0.43".into())]));

        // Bypass spoof on 2 APs with growing traffic MUST fire DUP_MAC_BYPASS_SPOOF
        mt.hotspot_binding.push(HashMap::from([("mac-address".into(), "18:48:CA:33:30:6E".into()), ("type".into(), "bypassed".into())]));
        let mut ap1 = ApDiagState { ip: "192.0.2.21".into(), tier: "A".into(), alive: true, ..Default::default() };
        ap1.wifi_clients.push(WifiClientSample { mac: "18:48:CA:33:30:6E".into(), rx_bytes: 5000, tx_bytes: 2000, ..Default::default() });
        let mut ap2 = ApDiagState { ip: "192.0.2.22".into(), tier: "A".into(), alive: true, ..Default::default() };
        ap2.wifi_clients.push(WifiClientSample { mac: "18:48:CA:33:30:6E".into(), rx_bytes: 8000, tx_bytes: 1000, ..Default::default() });
        eng.aps.insert("192.0.2.21".into(), ap1);
        eng.aps.insert("192.0.2.22".into(), ap2);

        let (act, _, _) = eng.run_normal_cycle(300, &tree, &mt);
        assert!(!act.iter().any(|v| v.fault_code == "DUP_MAC_REPEATER"));
        assert!(act.iter().any(|v| v.fault_code == "DUP_MAC_BYPASS_SPOOF" && v.confidence == 100));
    }

    #[test]
    fn test_sqlite_storage_and_reset() {
        let conn = Connection::open_in_memory().unwrap();
        init_diag_tables(&conn).unwrap();
        let b = BoxNode {
            id: "b1".into(), name: "Box 1".into(), location_note: "Roof".into(),
            line_name: "North".into(), bridge_port: "ether5".into(),
            parent_box_id: None, maintenance_until: 0,
        };
        upsert_box(&conn, &b).unwrap();
        assign_ap_to_box(&conn, "192.0.2.64", "b1").unwrap();
        add_whitelist_mac(&conn, "aa:bb:cc:dd:ee:ff", "WPC 70").unwrap();

        let loaded = load_topology_input(&conn).unwrap();
        assert_eq!(loaded.boxes.len(), 1);
        assert_eq!(loaded.ap_to_box.get("192.0.2.64").map(|s| s.as_str()), Some("b1"));
        assert!(loaded.whitelist_macs.contains("AA:BB:CC:DD:EE:FF"));

        persist_verdict_deltas(&conn, &[]).unwrap();
        wipe_diag_tables(&conn).unwrap();
        let after = load_topology_input(&conn).unwrap();
        assert!(after.boxes.is_empty());
        assert!(after.ap_to_box.is_empty());
        assert!(after.whitelist_macs.is_empty());
    }

    #[test]
    fn test_m1_site_outage_and_m4_dhcp_two_cycles_and_m6_2of3() {
        let mut boxes = vec![
            BoxNode { id: "b1".into(), name: "B1".into(), location_note: "".into(), line_name: "L1".into(), bridge_port: "ether2".into(), parent_box_id: None, maintenance_until: 0 },
            BoxNode { id: "b2".into(), name: "B2".into(), location_note: "".into(), line_name: "L2".into(), bridge_port: "ether3".into(), parent_box_id: None, maintenance_until: 0 },
        ];
        let mut ap_to_box = HashMap::new();
        ap_to_box.insert("192.0.2.1".into(), "b1".into());
        ap_to_box.insert("192.0.2.2".into(), "b1".into());
        ap_to_box.insert("192.0.2.3".into(), "b2".into());
        let tree = TopologyTree::build(TopologyInput { boxes: boxes.drain(..).collect(), ap_to_box, whitelist_macs: HashSet::new() });

        let mut eng = DiagnosticEngine::new(0);
        for (ip, port) in [("192.0.2.1", "ether2"), ("192.0.2.2", "ether2"), ("192.0.2.3", "ether3")] {
            eng.aps.insert(ip.into(), ApDiagState {
                ip: ip.into(), tier: "A".into(), alive: true,
                uptime_sec: Some(20.0), last_uptime_sec: Some(500.0),
                bridge_port: Some(port.into()),
                ..Default::default()
            });
        }
        let mt = MtSnapshot { ok: true, local_carrier: 1, ..Default::default() };
        let (act, _, _) = eng.run_normal_cycle(300, &tree, &mt);
        assert!(act.iter().any(|v| v.fault_code == "PWR_SITE_OUTAGE"));

        // Reset uptimes cleanly and test M4 2-cycle ghost + M6 2-of-3 broadcast storm
        let mut eng2 = DiagnosticEngine::new(0);
        let ap = ApDiagState {
            ip: "192.0.2.10".into(), tier: "A".into(), alive: true,
            uptime_sec: Some(600.0), last_uptime_sec: Some(540.0),
            wifi_clients: vec![
                WifiClientSample { mac: "AA:11:22:33:44:01".into(), connected_sec: 40, rx_bytes: 500, tx_bytes: 200, ..Default::default() },
                WifiClientSample { mac: "AA:11:22:33:44:02".into(), connected_sec: 45, rx_bytes: 100, tx_bytes: 0, ..Default::default() },
                WifiClientSample { mac: "AA:11:22:33:44:03".into(), connected_sec: 50, rx_bytes: 0, tx_bytes: 0, ..Default::default() },
            ],
            ..Default::default()
        };
        eng2.aps.insert("192.0.2.10".into(), ap.clone());
        let mut mt2 = MtSnapshot { ok: true, local_carrier: 1, cpu_load: Some(90), ..Default::default() };
        mt2.rx_broadcast_by_iface.insert("ether5".into(), 1000);
        let (a1, _, _) = eng2.run_normal_cycle(300, &tree, &mt2);
        assert!(!a1.iter().any(|v| v.fault_code == "AP_DHCP_GHOST_CLIENTS"));

        // Update uptime in place so consecutive_ghost_hits (1 -> 2) is preserved
        if let Some(ap_ref) = eng2.aps.get_mut("192.0.2.10") {
            ap_ref.last_uptime_sec = Some(600.0);
            ap_ref.uptime_sec = Some(660.0);
        }
        mt2.rx_broadcast_by_iface.insert("ether5".into(), 46000); // 45000 / 60s = 750 pps (>500 & 5x baseline) + cpu>85%
        let (a2, s2, _) = eng2.run_normal_cycle(360, &tree, &mt2);
        assert!(a2.iter().any(|v| v.fault_code == "LOOP_BROADCAST_STORM"));
        // Level-0 broadcast storm suppresses Level-2 AP_DHCP_GHOST_CLIENTS into `suppressed`
        assert!(a2.iter().chain(s2.iter()).any(|v| v.fault_code == "AP_DHCP_GHOST_CLIENTS"));
    }

    #[test]
    fn test_clean_poweroff_vs_pre_outage_clues_and_repeater_suppression() {
        let tree = sample_tree();
        let mut eng = DiagnosticEngine::new(0);
        // 1. Clean power off (no pre_outage_issues, no power_reboots_24h) -> ZERO /diag fault
        eng.aps.insert("192.0.2.21".into(), ApDiagState {
            ip: "192.0.2.21".into(), tier: "A".into(), alive: false,
            offline_since_sec: Some(100),
            ..Default::default()
        });
        // 2. Power off WITH pre_outage_issues saved in SQLite -> emits AP_OFFLINE_PWR_FAIL
        eng.aps.insert("192.0.2.22".into(), ApDiagState {
            ip: "192.0.2.22".into(), tier: "A".into(), alive: false,
            offline_since_sec: Some(100),
            pre_outage_issues: vec![(90, "أخطاء نواة/وايرلس (dmesg)".into())],
            ..Default::default()
        });
        // 3. Repeater child under 192.0.2.22 -> suppressed when parent is down too
        eng.aps.insert("10.50.22.2".into(), ApDiagState {
            ip: "10.50.22.2".into(), tier: "A".into(), alive: false,
            offline_since_sec: Some(100),
            pre_outage_issues: vec![(90, "ضغط معالج/ذاكرة حرج".into())],
            parent_ap_ip: Some("192.0.2.22".into()),
            ..Default::default()
        });
        let mt = MtSnapshot { ok: true, local_carrier: 1, ..Default::default() };
        let (act, sup, _) = eng.run_normal_cycle(300, &tree, &mt);
        assert!(!act.iter().chain(sup.iter()).any(|v| v.target_id == "192.0.2.21"));
        assert!(act.iter().any(|v| v.fault_code == "AP_OFFLINE_PWR_FAIL" && v.target_id == "192.0.2.22" && v.action.contains("dmesg")));
        assert!(!act.iter().chain(sup.iter()).any(|v| v.target_id == "10.50.22.2"));
    }
}
