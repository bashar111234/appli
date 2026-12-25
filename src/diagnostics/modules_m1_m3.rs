use crate::diagnostics::models::{ApDiagState, MtSnapshot, Verdict};
use crate::diagnostics::topology::TopologyTree;
use serde_json::json;
use std::collections::{HashMap, HashSet};

const SNMP_32BIT_WRAP_SEC: f64 = 42_900_000.0;
const WARMUP_SEC: i64 = 180;

fn is_scheduled_reboot(ap: &ApDiagState) -> bool {
    let info = ap.scheduled_reboot_info.to_lowercase();
    if info.contains("watchcat") && info.contains("periodic_reboot") {
        return true;
    }
    if info.contains("reboot") && (info.contains('*') || info.contains("cron")) {
        return true;
    }
    false
}

/// M1_POWER v2: Tree cascading power cut + 24h charger scoring + silent brownout + crimp check
pub fn evaluate_m1_power(
    now_epoch: i64,
    engine_start_epoch: i64,
    aps: &mut HashMap<String, ApDiagState>,
    topo: &TopologyTree,
    mt: &MtSnapshot,
    prev_mt_uptime: Option<i64>,
) -> (Vec<Verdict>, bool) {
    let mut verdicts = Vec::new();
    if (now_epoch - engine_start_epoch) < WARMUP_SEC {
        return (verdicts, false);
    }

    let mut rebooted_ips: HashSet<String> = HashSet::new();
    let mut mt_rebooted_only = false;

    if let (Some(cur_mt), Some(prev_mt)) = (mt.uptime_sec, prev_mt_uptime) {
        if cur_mt < prev_mt {
            mt_rebooted_only = true;
        }
    }

    for ap in aps.values_mut() {
        let in_maint = topo.is_in_maintenance(&ap.ip, now_epoch);

        // Offline classification (after 60s offline)
        if !ap.alive {
            if let Some(off_ts) = ap.offline_since_sec {
                let off_sec = now_epoch - off_ts;
                if off_sec >= 60 && !in_maint {
                    ap.power_reboots_24h.retain(|(ts, _, _, _)| now_epoch - *ts <= 86400);
                    let pe_cnt = ap.power_reboots_24h.len();
                    let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
                    let bid = topo.ap_to_box.get(&ap.ip).cloned();
                    if pe_cnt >= 1 {
                        verdicts.push(Verdict {
                            fault_code: "AP_OFFLINE_PWR_FAIL".into(),
                            module_id: "M1_POWER".into(),
                            severity: "CRITICAL".into(),
                            scope: "AP".into(),
                            target_id: ap.ip.clone(),
                            confidence: 85,
                            evidence: json!({"power_events_24h": pe_cnt, "offline_sec": off_sec}),
                            action: "AP went offline after prior power instability; inspect charger and box power.".into(),
                            branch: Some(br),
                            box_id: bid,
                            dashboard_only: false,
                            suppressed_by: None,
                        });
                    } else {
                        verdicts.push(Verdict {
                            fault_code: "AP_OFFLINE_CLEAN".into(),
                            module_id: "M1_POWER".into(),
                            severity: "WARNING".into(),
                            scope: "AP".into(),
                            target_id: ap.ip.clone(),
                            confidence: 75,
                            evidence: json!({"offline_sec": off_sec}),
                            action: "AP is offline; verify power or cable if outage persists.".into(),
                            branch: Some(br),
                            box_id: bid,
                            dashboard_only: false,
                            suppressed_by: None,
                        });
                    }
                }
            }
            continue;
        }

        // Unplanned reboot check
        if let (Some(u_now), Some(u_prev)) = (ap.uptime_sec, ap.last_uptime_sec) {
            if u_now < u_prev {
                let is_wrap = ap.tier == "B" && u_prev >= SNMP_32BIT_WRAP_SEC;
                if !is_wrap && !in_maint && !is_scheduled_reboot(ap) {
                    rebooted_ips.insert(ap.ip.clone());
                }
            }
        }

        // Silent brownout & degraded crimp on Tier A
        if ap.tier == "A" && !in_maint {
            let dropped_10 = matches!((ap.baseline_eth_speed, ap.eth_speed), (Some(b), Some(10)) if b >= 100);
            ap.wifi_err_history.retain(|ts| now_epoch - *ts <= 1800);
            let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
            let bid = topo.ap_to_box.get(&ap.ip).cloned();

            if dropped_10 && ap.wifi_err_history.len() > 3 {
                verdicts.push(Verdict {
                    fault_code: "PWR_BROWNOUT_SILENT".into(),
                    module_id: "M1_POWER".into(),
                    severity: "WARNING".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 80,
                    evidence: json!({
                        "eth_speed": ap.eth_speed,
                        "baseline_eth_speed": ap.baseline_eth_speed,
                        "wifi_errors_30m": ap.wifi_err_history.len()
                    }),
                    action: "Suspected low voltage brownout on AP; inspect charger and power splitter.".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }

            let rx_err_delta = ap.eth_rx_errors.saturating_sub(ap.prev_eth_rx_errors);
            let high_ping = ap.ping_ms.map(|p| p >= 35.0).unwrap_or(false);
            if high_ping && ap.packet_loss_pct >= 10.0 && (rx_err_delta > 0 || dropped_10) && !rebooted_ips.contains(&ap.ip) {
                verdicts.push(Verdict {
                    fault_code: "LINK_CRIMP_DEGRADED".into(),
                    module_id: "M1_POWER".into(),
                    severity: "WARNING".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 85,
                    evidence: json!({
                        "ping_ms": ap.ping_ms,
                        "packet_loss_pct": ap.packet_loss_pct,
                        "rx_err_delta": rx_err_delta,
                        "eth_speed": ap.eth_speed
                    }),
                    action: "Data cable or RJ45 crimp degraded; re-crimp or replace cable.".into(),
                    branch: Some(br),
                    box_id: bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }
    }

    if !rebooted_ips.is_empty() {
        mt_rebooted_only = false;
    }

    // Tree cascading power cut detection
    let mut tree_handled: HashSet<String> = HashSet::new();
    for (cut_box_id, affected) in topo.find_root_cut_boxes(&rebooted_ips) {
        for ip in &affected {
            tree_handled.insert(ip.clone());
        }
        let bname = topo
            .boxes
            .get(&cut_box_id)
            .map(|b| b.name.clone())
            .unwrap_or_else(|| cut_box_id.clone());
        let line = topo
            .boxes
            .get(&cut_box_id)
            .map(|b| b.line_name.clone())
            .unwrap_or_default();
        verdicts.push(Verdict {
            fault_code: "PWR_LINE_CHAIN_DROP".into(),
            module_id: "M1_POWER".into(),
            severity: "CRITICAL".into(),
            scope: "POWER_LINE".into(),
            target_id: cut_box_id.clone(),
            confidence: 95,
            evidence: json!({"box_id": cut_box_id, "box_name": bname, "line_name": line, "affected_ips": affected}),
            action: format!("Cascading power drop starting at box {} ({}); inspect splitter and feeder cable.", bname, line),
            branch: if line.is_empty() { None } else { Some(line) },
            box_id: Some(cut_box_id),
            dashboard_only: false,
            suppressed_by: None,
        });
    }

    // Individual unplanned reboots -> PWR_CHARGER_WEAK scoring
    for ip in rebooted_ips {
        if tree_handled.contains(&ip) {
            continue;
        }
        if let Some(ap) = aps.get_mut(&ip) {
            let high_load = ap.last_client_count >= 8
                || (ap.avg_client_count > 0.0 && (ap.last_client_count as f64) >= ap.avg_client_count * 1.4);
            let dropped_10 = matches!((ap.baseline_eth_speed, ap.eth_speed), (Some(b), Some(10)) if b >= 100);
            let wifi_stress = ap.wifi_err_count > 0;

            ap.power_reboots_24h.push((now_epoch, high_load, dropped_10, wifi_stress));
            ap.power_reboots_24h.retain(|(ts, _, _, _)| now_epoch - *ts <= 86400);

            let cnt = ap.power_reboots_24h.len();
            let mut score: i32 = match cnt {
                1 => 30,
                2 => 65,
                _ => 85,
            };
            let sev = if cnt >= 4 {
                "CRITICAL"
            } else if cnt >= 2 {
                "WARNING"
            } else {
                "INFO"
            };
            let hl_hits = ap.power_reboots_24h.iter().filter(|e| e.1).count();
            if hl_hits >= 2 {
                score += 15;
            }
            if ap.power_reboots_24h.iter().any(|e| e.2) {
                score += 15;
            }
            if ap.power_reboots_24h.iter().any(|e| e.3) {
                score += 10;
            }
            score = score.min(100);

            let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
            let bid = topo.ap_to_box.get(&ap.ip).cloned();
            verdicts.push(Verdict {
                fault_code: "PWR_CHARGER_WEAK".into(),
                module_id: "M1_POWER".into(),
                severity: sev.into(),
                scope: "AP".into(),
                target_id: ap.ip.clone(),
                confidence: score,
                evidence: json!({
                    "reboots_24h": cnt,
                    "high_load_hits": hl_hits,
                    "dropped_to_10m": dropped_10,
                    "wifi_stress": wifi_stress
                }),
                action: "Inspect or replace AP charger and DC power connector in box.".into(),
                branch: Some(br),
                box_id: bid,
                dashboard_only: false,
                suppressed_by: None,
            });
        }
    }

    (verdicts, mt_rebooted_only)
}

/// M2_SWITCH: Tree chain outage + RAM Black Box forensic replay resolver
pub fn evaluate_m2_switch(
    now_epoch: i64,
    aps: &HashMap<String, ApDiagState>,
    topo: &TopologyTree,
    mt: &MtSnapshot,
) -> Vec<Verdict> {
    let mut verdicts = Vec::new();

    // 1. Monitor or MikroTik unreachable
    let all_offline = !aps.is_empty() && aps.values().all(|a| !a.alive);
    if (!mt.ok && all_offline) || mt.local_carrier == 0 {
        verdicts.push(Verdict {
            fault_code: "MONITOR_OR_MT_UNREACHABLE".into(),
            module_id: "M2_SWITCH".into(),
            severity: "CRITICAL".into(),
            scope: "MIKROTIK".into(),
            target_id: "MIKROTIK".into(),
            confidence: 100,
            evidence: json!({"mt_ok": mt.ok, "local_carrier": mt.local_carrier}),
            action: "Check monitor uplink cable or MikroTik power/status; suppressing downstream alerts.".into(),
            branch: None,
            box_id: None,
            dashboard_only: false,
            suppressed_by: None,
        });
        return verdicts;
    }

    // 2. Tree-based chain outage pending (45s cooldown)
    let offline_45: HashSet<String> = aps
        .values()
        .filter(|a| {
            !a.alive
                && !topo.is_in_maintenance(&a.ip, now_epoch)
                && a.offline_since_sec
                    .map(|ts| (now_epoch - ts) >= 45)
                    .unwrap_or(false)
        })
        .map(|a| a.ip.clone())
        .collect();

    for (cut_box_id, affected) in topo.find_root_cut_boxes(&offline_45) {
        let bname = topo
            .boxes
            .get(&cut_box_id)
            .map(|b| b.name.clone())
            .unwrap_or_else(|| cut_box_id.clone());
        let line = topo
            .boxes
            .get(&cut_box_id)
            .map(|b| b.line_name.clone())
            .unwrap_or_default();
        verdicts.push(Verdict {
            fault_code: "CHAIN_OUTAGE_PENDING".into(),
            module_id: "M2_SWITCH".into(),
            severity: "CRITICAL".into(),
            scope: "SWITCH".into(),
            target_id: cut_box_id.clone(),
            confidence: 85,
            evidence: json!({"box_id": cut_box_id, "box_name": bname, "offline_ips": affected}),
            action: format!("Branch outage starting at box {}; inspect switch, power, and uplink cable.", bname),
            branch: if line.is_empty() { None } else { Some(line) },
            box_id: Some(cut_box_id),
            dashboard_only: false,
            suppressed_by: None,
        });
    }

    // 3. Forensic Black Box resolution upon AP recovery
    let mut carrier_down_by_group: HashMap<String, Vec<String>> = HashMap::new();
    for ap in aps.values() {
        if ap.alive && !ap.blackbox_replay.is_empty() {
            if ap.blackbox_replay.iter().any(|s| s.eth_carrier == 0) {
                let gkey = topo
                    .ap_to_box
                    .get(&ap.ip)
                    .cloned()
                    .unwrap_or_else(|| topo.branch_of(&ap.ip, ap.bridge_port.as_deref()));
                carrier_down_by_group.entry(gkey).or_default().push(ap.ip.clone());
            }
        }
    }

    for ap in aps.values() {
        if !ap.alive || ap.blackbox_replay.is_empty() {
            continue;
        }
        let uptime_preserved = match (ap.uptime_sec, ap.last_uptime_sec) {
            (Some(u), Some(prev)) => u >= prev,
            (Some(_), None) => true,
            _ => false,
        };
        if !uptime_preserved {
            continue;
        }

        let samples = &ap.blackbox_replay;
        let had_carrier_down = samples.iter().any(|s| s.eth_carrier == 0);
        let had_gw_fail = samples.iter().any(|s| s.gw_ping == 0);
        let peer_ok = samples.iter().any(|s| s.peer_ping == 1);
        let peer_fail = samples.iter().any(|s| s.peer_ping == 0);
        let has_peer = peer_ok || peer_fail || topo.resolve_peer_ip(&ap.ip).is_some();
        let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
        let bid = topo.ap_to_box.get(&ap.ip).cloned();
        let gkey = bid.clone().unwrap_or_else(|| br.clone());
        let first_up = samples.first().map(|s| s.uptime).unwrap_or(0);
        let last_up = samples.last().map(|s| s.uptime).unwrap_or(0);

        if had_carrier_down {
            let group_drops = carrier_down_by_group.get(&gkey).cloned().unwrap_or_default();
            if group_drops.len() >= 2 {
                verdicts.push(Verdict {
                    fault_code: "SW_POWER_OR_DEAD".into(),
                    module_id: "M2_SWITCH".into(),
                    severity: "CRITICAL".into(),
                    scope: "SWITCH".into(),
                    target_id: gkey.clone(),
                    confidence: 95,
                    evidence: json!({
                        "affected_aps": group_drops,
                        "uptime_preserved": true,
                        "eth_carrier": 0,
                        "samples": samples.len(),
                        "uptime_span": [first_up, last_up]
                    }),
                    action: "Box switch lost power or failed while AP power stayed intact.".into(),
                    branch: Some(br),
                    box_id: bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            } else {
                verdicts.push(Verdict {
                    fault_code: "AP_LINK_DROP_ONLY".into(),
                    module_id: "M2_SWITCH".into(),
                    severity: "WARNING".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 95,
                    evidence: json!({
                        "uptime_preserved": true,
                        "eth_carrier": 0,
                        "samples": samples.len(),
                        "uptime_span": [first_up, last_up],
                        "iface": samples.first().map(|s| s.iface.clone()).unwrap_or_default()
                    }),
                    action: "AP did not lose power; inspect RJ45 data cable or switch port for this AP.".into(),
                    branch: Some(br),
                    box_id: bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        } else if had_gw_fail {
            if has_peer && peer_ok {
                verdicts.push(Verdict {
                    fault_code: "SW_UPLINK_CUT".into(),
                    module_id: "M2_SWITCH".into(),
                    severity: "CRITICAL".into(),
                    scope: "SWITCH".into(),
                    target_id: format!("{}:{}", gkey, ap.ip),
                    confidence: 95,
                    evidence: json!({
                        "ap_ip": ap.ip,
                        "eth_carrier": 1,
                        "gw_ping": 0,
                        "peer_ping": 1,
                        "samples": samples.len(),
                        "uptime_span": [first_up, last_up]
                    }),
                    action: "Box switch is healthy; inspect uplink data cable from parent box.".into(),
                    branch: Some(br),
                    box_id: bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            } else if has_peer && peer_fail {
                verdicts.push(Verdict {
                    fault_code: "SW_FROZEN".into(),
                    module_id: "M2_SWITCH".into(),
                    severity: "CRITICAL".into(),
                    scope: "SWITCH".into(),
                    target_id: format!("{}:{}", gkey, ap.ip),
                    confidence: 90,
                    evidence: json!({
                        "ap_ip": ap.ip,
                        "eth_carrier": 1,
                        "gw_ping": 0,
                        "peer_ping": 0,
                        "samples": samples.len(),
                        "uptime_span": [first_up, last_up]
                    }),
                    action: "Switch freeze detected; power-cycle or replace box switch.".into(),
                    branch: Some(br),
                    box_id: bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            } else {
                verdicts.push(Verdict {
                    fault_code: "SW_FROZEN_OR_UPLINK".into(),
                    module_id: "M2_SWITCH".into(),
                    severity: "WARNING".into(),
                    scope: "SWITCH".into(),
                    target_id: format!("{}:{}", gkey, ap.ip),
                    confidence: 75,
                    evidence: json!({
                        "ap_ip": ap.ip,
                        "eth_carrier": 1,
                        "gw_ping": 0,
                        "has_peer": false,
                        "samples": samples.len(),
                        "uptime_span": [first_up, last_up]
                    }),
                    action: "Suspected switch freeze or uplink data cut (no peer configured).".into(),
                    branch: Some(br),
                    box_id: bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }
    }

    verdicts
}

/// M3_FACTORY_RESET v2: 100% silent rogue DHCP + config tamper detection
pub fn evaluate_m3_factory_reset(
    aps: &HashMap<String, ApDiagState>,
    topo: &TopologyTree,
    mt: &MtSnapshot,
) -> Vec<Verdict> {
    let mut verdicts = Vec::new();

    // 1. MikroTik DHCP Alert table (rogue DHCP server on LAN)
    for alert in &mt.dhcp_alert {
        if let Some(unknown) = alert.get("unknown-server") {
            if !unknown.is_empty() {
                verdicts.push(Verdict {
                    fault_code: "AP_FACTORY_RESET_ROGUE_DHCP".into(),
                    module_id: "M3_FACTORY_RESET".into(),
                    severity: "CRITICAL".into(),
                    scope: "AP".into(),
                    target_id: unknown.clone(),
                    confidence: 100,
                    evidence: json!({
                        "source": "mikrotik_dhcp_alert",
                        "interface": alert.get("interface").cloned().unwrap_or_default(),
                        "unknown_server": unknown
                    }),
                    action: "Rogue DHCP server detected on network (likely factory-reset AP); locate and isolate immediately.".into(),
                    branch: alert.get("interface").cloned(),
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }
    }

    // 2. OpenWrt Tier A direct checks
    for ap in aps.values() {
        if !ap.alive || ap.tier != "A" {
            continue;
        }
        let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
        let bid = topo.ap_to_box.get(&ap.ip).cloned();

        if ap.dhcp_server_active {
            verdicts.push(Verdict {
                fault_code: "AP_FACTORY_RESET_ROGUE_DHCP".into(),
                module_id: "M3_FACTORY_RESET".into(),
                severity: "CRITICAL".into(),
                scope: "AP".into(),
                target_id: ap.ip.clone(),
                confidence: 100,
                evidence: json!({"dhcp_server_active": true}),
                action: "Active DHCP server detected on AP; disable dnsmasq/DHCP immediately.".into(),
                branch: Some(br.clone()),
                box_id: bid.clone(),
                dashboard_only: false,
                suppressed_by: None,
            });
        } else if let (Some(base), Some(cur)) = (&ap.baseline_cfg_hash, &ap.cfg_hash) {
            if base != cur {
                verdicts.push(Verdict {
                    fault_code: "AP_CONFIG_TAMPERED".into(),
                    module_id: "M3_FACTORY_RESET".into(),
                    severity: "WARNING".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 95,
                    evidence: json!({
                        "dhcp_server_active": false,
                        "baseline_cfg_hash": base,
                        "current_cfg_hash": cur
                    }),
                    action: "AP config changed since baseline; verify changes or click Acknowledge Baseline.".into(),
                    branch: Some(br),
                    box_id: bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }
    }

    verdicts
}
