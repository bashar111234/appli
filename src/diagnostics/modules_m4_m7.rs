use crate::diagnostics::models::{ApDiagState, MtSnapshot, Verdict};
use crate::diagnostics::topology::TopologyTree;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

fn pool_range_size(ranges: &str) -> u64 {
    let mut total = 0u64;
    for part in ranges.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(ip_a), Ok(ip_b)) = (a.trim().parse::<Ipv4Addr>(), b.trim().parse::<Ipv4Addr>()) {
                let ua = u32::from(ip_a);
                let ub = u32::from(ip_b);
                if ub >= ua {
                    total += (ub - ua) as u64 + 1;
                }
            }
        } else {
            total += 1;
        }
    }
    total
}

/// M4_DHCP_NO_IP
pub fn evaluate_m4_dhcp(
    aps: &HashMap<String, ApDiagState>,
    topo: &TopologyTree,
    mt: &MtSnapshot,
) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    let mut valid_macs: HashSet<String> = HashSet::new();

    for r in &mt.dhcp_lease {
        if r.get("status").map(|s| s == "bound").unwrap_or(false) {
            if let Some(m) = r.get("mac-address") {
                valid_macs.insert(m.to_uppercase());
            }
        }
    }
    for r in &mt.arp {
        if let Some(m) = r.get("mac-address") {
            valid_macs.insert(m.to_uppercase());
        }
    }
    for r in &mt.hotspot_host {
        if let Some(m) = r.get("mac-address") {
            valid_macs.insert(m.to_uppercase());
        }
    }

    // Pool exhaustion check (skip dummy pools < 10 IPs)
    let mut used_by_pool: HashMap<String, u64> = HashMap::new();
    for u in &mt.pool_used {
        if let Some(p) = u.get("pool") {
            *used_by_pool.entry(p.clone()).or_insert(0) += 1;
        }
    }
    for p in &mt.pool {
        let pname = p.get("name").cloned().unwrap_or_default();
        let size = pool_range_size(p.get("ranges").map(|s| s.as_str()).unwrap_or(""));
        if size < 10 {
            continue;
        }
        let used = *used_by_pool.get(&pname).unwrap_or(&0);
        let pct = (used as f64 / size as f64) * 100.0;
        if pct >= 98.0 {
            verdicts.push(Verdict {
                fault_code: "DHCP_POOL_EXHAUSTED".into(),
                module_id: "M4_DHCP_NO_IP".into(),
                severity: "CRITICAL".into(),
                scope: "MIKROTIK".into(),
                target_id: pname.clone(),
                confidence: 100,
                evidence: json!({"pool": pname, "used": used, "size": size, "pct": (pct * 10.0).round() / 10.0}),
                action: "DHCP IP pool exhausted (>=98%); expand range or reduce lease time.".into(),
                branch: None,
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
        }
    }

    for ap in aps.values() {
        if !ap.alive || ap.tier != "A" {
            continue;
        }
        let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
        let bid = topo.ap_to_box.get(&ap.ip).cloned();

        if ap.bridge_ok == Some(false) {
            verdicts.push(Verdict {
                fault_code: "AP_BRIDGE_BROKEN".into(),
                module_id: "M4_DHCP_NO_IP".into(),
                severity: "CRITICAL".into(),
                scope: "AP".into(),
                target_id: ap.ip.clone(),
                confidence: 100,
                evidence: json!({"bridge_ok": false}),
                action: "Wi-Fi interface detached from active bridge/VLAN; reboot AP or inspect bridge config.".into(),
                branch: Some(br.clone()),
                box_id: bid.clone(),
                dashboard_only: false,
                suppressed_by: None,
            });
        }

        let ghosts: Vec<String> = ap
            .wifi_clients
            .iter()
            .filter(|c| c.connected_sec > 20 && !valid_macs.contains(&c.mac.to_uppercase()))
            .map(|c| c.mac.clone())
            .collect();

        if ghosts.len() >= 3 {
            verdicts.push(Verdict {
                fault_code: "AP_DHCP_GHOST_CLIENTS".into(),
                module_id: "M4_DHCP_NO_IP".into(),
                severity: "WARNING".into(),
                scope: "AP".into(),
                target_id: ap.ip.clone(),
                confidence: 90,
                evidence: json!({"ghost_count": ghosts.len(), "sample_macs": ghosts.iter().take(5).collect::<Vec<_>>()}),
                action: "Clients connected to Wi-Fi without receiving IP; check VLAN tagging or DHCP path.".into(),
                branch: Some(br),
                box_id: bid,
                dashboard_only: false,
                suppressed_by: None,
            });
        }
    }

    verdicts
}

/// M5_DUPLICATE_MAC (with verified roaming filter + bypass spoof 100% detection)
#[derive(Debug, Default)]
pub struct M5Tracker {
    pub hs_multi_hits: HashMap<String, u32>,
}

impl M5Tracker {
    pub fn evaluate(
        &mut self,
        aps: &HashMap<String, ApDiagState>,
        topo: &TopologyTree,
        mt: &MtSnapshot,
    ) -> Vec<Verdict> {
        let mut verdicts = Vec::new();

        // 1. DUP_MAC_AP
        let mut ap_mac_owners: HashMap<String, Vec<String>> = HashMap::new();
        for ap in aps.values() {
            if ap.alive {
                if let Some(m) = &ap.mac {
                    ap_mac_owners.entry(m.to_uppercase()).or_default().push(ap.ip.clone());
                }
            }
        }
        for (mac, mut ips) in ap_mac_owners {
            if ips.len() >= 2 {
                ips.sort();
                verdicts.push(Verdict {
                    fault_code: "DUP_MAC_AP".into(),
                    module_id: "M5_DUPLICATE_MAC".into(),
                    severity: "CRITICAL".into(),
                    scope: "AP".into(),
                    target_id: ips.join(","),
                    confidence: 100,
                    evidence: json!({"mac": mac, "ap_ips": ips}),
                    action: format!("Duplicate AP MAC {} on {:?}; change MAC on one AP.", mac, ips),
                    branch: None,
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }

        // 2. DUP_MAC_REPEATER (same /24 subnet filter + 4 consecutive cycles for 2 IPs, immediate for >=3)
        let mut hs_ips_by_mac: HashMap<String, HashSet<String>> = HashMap::new();
        for r in &mt.hotspot_host {
            if let (Some(m), Some(ip)) = (r.get("mac-address"), r.get("address")) {
                hs_ips_by_mac.entry(m.to_uppercase()).or_default().insert(ip.clone());
            }
        }

        let mut seen_multi: HashSet<String> = HashSet::new();
        for (mac, ips) in &hs_ips_by_mac {
            if topo.whitelist_macs.contains(mac) {
                continue;
            }
            let mut by_sub: HashMap<String, HashSet<String>> = HashMap::new();
            for ip in ips {
                let prefix = ip.split('.').take(3).collect::<Vec<_>>().join(".");
                by_sub.entry(prefix).or_default().insert(ip.clone());
            }
            let max_sub = by_sub
                .into_values()
                .max_by_key(|s| s.len())
                .unwrap_or_default();

            if max_sub.len() >= 2 {
                seen_multi.insert(mac.clone());
                let hits = self.hs_multi_hits.entry(mac.clone()).or_insert(0);
                *hits += 1;
                if max_sub.len() >= 3 || *hits >= 4 {
                    let mut sorted_ips: Vec<String> = max_sub.into_iter().collect();
                    sorted_ips.sort();
                    verdicts.push(Verdict {
                        fault_code: "DUP_MAC_REPEATER".into(),
                        module_id: "M5_DUPLICATE_MAC".into(),
                        severity: "WARNING".into(),
                        scope: "CLIENT".into(),
                        target_id: mac.clone(),
                        confidence: 95,
                        evidence: json!({"hotspot_ips": sorted_ips, "consecutive_cycles": *hits}),
                        action: format!("Repeater/NAT device combining {} IPs behind MAC {}.", sorted_ips.len(), mac),
                        branch: None,
                        box_id: None,
                        dashboard_only: false,
                        suppressed_by: None,
                    });
                }
            }
        }
        self.hs_multi_hits.retain(|m, _| seen_multi.contains(m));

        // 3. DUP_MAC_BYPASS_SPOOF (Bypassed MAC with growing traffic on >=2 APs simultaneously)
        let bypassed_macs: HashSet<String> = mt
            .hotspot_binding
            .iter()
            .filter(|r| r.get("type").map(|t| t == "bypassed").unwrap_or(false))
            .filter_map(|r| r.get("mac-address").map(|m| m.to_uppercase()))
            .collect();

        let mut bypass_active_aps: HashMap<String, Vec<String>> = HashMap::new();
        for ap in aps.values() {
            if !ap.alive || ap.tier != "A" {
                continue;
            }
            for c in &ap.wifi_clients {
                let cmac = c.mac.to_uppercase();
                if bypassed_macs.contains(&cmac) && !topo.whitelist_macs.contains(&cmac) {
                    let total_b = c.rx_bytes + c.tx_bytes;
                    let prev_b = ap.prev_client_bytes.get(&cmac).copied().unwrap_or(0);
                    if total_b > prev_b {
                        bypass_active_aps.entry(cmac).or_default().push(ap.ip.clone());
                    }
                }
            }
        }
        for (mac, mut ap_list) in bypass_active_aps {
            if ap_list.len() >= 2 {
                ap_list.sort();
                ap_list.dedup();
                if ap_list.len() >= 2 {
                    verdicts.push(Verdict {
                        fault_code: "DUP_MAC_BYPASS_SPOOF".into(),
                        module_id: "M5_DUPLICATE_MAC".into(),
                        severity: "CRITICAL".into(),
                        scope: "CLIENT".into(),
                        target_id: mac.clone(),
                        confidence: 100,
                        evidence: json!({"active_aps_with_growing_traffic": ap_list}),
                        action: format!("Bypassed MAC {} active simultaneously on {:?}; suspected MAC spoofing.", mac, ap_list),
                        branch: None,
                        box_id: None,
                        dashboard_only: false,
                        suppressed_by: None,
                    });
                }
            }
        }

        verdicts
    }
}

/// M6_LOOPS v2 (with 120s SSH storm shield)
#[derive(Debug, Default)]
pub struct M6Tracker {
    pub prev_mt_bcast: HashMap<String, (i64, u64)>,
    pub storm_pause_until: i64,
}

impl M6Tracker {
    pub fn evaluate(&mut self, now_epoch: i64, mt: &MtSnapshot, aps: &HashMap<String, ApDiagState>) -> Vec<Verdict> {
        let mut verdicts = Vec::new();

        // 1. Local storm sensor when MikroTik is frozen/unreachable
        if !mt.ok && mt.local_rx_pps >= 1500.0 {
            self.storm_pause_until = now_epoch + 120;
            verdicts.push(Verdict {
                fault_code: "LOOP_MT_FROZEN_STORM".into(),
                module_id: "M6_LOOPS".into(),
                severity: "CRITICAL".into(),
                scope: "MIKROTIK".into(),
                target_id: "MIKROTIK".into(),
                confidence: 95,
                evidence: json!({"local_rx_pps": mt.local_rx_pps, "mt_ok": false}),
                action: "Broadcast storm freezing MikroTik; disconnect suspect distribution ports one by one.".into(),
                branch: None,
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
            return verdicts;
        }

        // 2. MikroTik Loop Protect triggered interfaces
        for iface in &mt.loop_protect_triggered_ifaces {
            self.storm_pause_until = now_epoch + 120;
            verdicts.push(Verdict {
                fault_code: "LOOP_PROTECT_TRIGGERED".into(),
                module_id: "M6_LOOPS".into(),
                severity: "CRITICAL".into(),
                scope: "SWITCH".into(),
                target_id: iface.clone(),
                confidence: 100,
                evidence: json!({"interface": iface}),
                action: format!("MikroTik Loop Protect triggered on {}; isolate loop on this branch.", iface),
                branch: Some(iface.clone()),
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
        }

        // 3. Per-interface broadcast pps spike
        for (iface, &cur_bcast) in &mt.rx_broadcast_by_iface {
            if let Some(&(prev_ts, prev_val)) = self.prev_mt_bcast.get(iface) {
                let dt = (now_epoch - prev_ts).max(1) as f64;
                if cur_bcast >= prev_val {
                    let pps = (cur_bcast - prev_val) as f64 / dt;
                    if pps >= 1200.0 {
                        self.storm_pause_until = now_epoch + 120;
                        verdicts.push(Verdict {
                            fault_code: "LOOP_BROADCAST_STORM".into(),
                            module_id: "M6_LOOPS".into(),
                            severity: "CRITICAL".into(),
                            scope: "SWITCH".into(),
                            target_id: iface.clone(),
                            confidence: 95,
                            evidence: json!({"interface": iface, "rx_bcast_pps": pps.round()}),
                            action: format!("Broadcast storm ({:.0} pps) on {}; disconnect branch to stop loop.", pps, iface),
                            branch: Some(iface.clone()),
                            box_id: None,
                            dashboard_only: false,
                            suppressed_by: None,
                        });
                    }
                }
            }
            self.prev_mt_bcast.insert(iface.clone(), (now_epoch, cur_bcast));
        }

        // 4. AP Bridge STP topology change
        for ap in aps.values() {
            if ap.alive && ap.bridge_stp_event {
                verdicts.push(Verdict {
                    fault_code: "LOOP_STP_EVENT".into(),
                    module_id: "M6_LOOPS".into(),
                    severity: "WARNING".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 80,
                    evidence: json!({"bridge_stp_event": true}),
                    action: "STP topology change detected on AP bridge; verify cabling on this branch.".into(),
                    branch: ap.bridge_port.clone(),
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }

        verdicts
    }
}

/// M7_RF_INTERFERENCE (dashboard_only = true so it never spams Telegram)
pub fn evaluate_m7_rf(aps: &mut HashMap<String, ApDiagState>, topo: &TopologyTree) -> Vec<Verdict> {
    let mut verdicts = Vec::new();

    for ap in aps.values_mut() {
        if !ap.alive || ap.tier != "A" {
            continue;
        }
        let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
        let bid = topo.ap_to_box.get(&ap.ip).cloned();
        let bands: Vec<(String, _)> = ap.rf_bands.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

        for (band, rf) in bands {
            if rf.dfs_radar_event {
                verdicts.push(Verdict {
                    fault_code: "RF_DFS_RADAR_EVENT".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap.ip, band),
                    confidence: 100,
                    evidence: json!({"band": band, "channel": rf.channel, "dfs_radar": true}),
                    action: "DFS radar event detected; move 5GHz AP to non-DFS channel.".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            }

            let ext_busy_thr = if band == "2.4G" { 65.0 } else { 55.0 };
            let is_ext = rf.busy_pct >= ext_busy_thr && rf.self_tx_pct < 25.0;
            let is_clean_load = rf.busy_pct >= 75.0 && rf.self_tx_pct >= 50.0 && rf.tx_retry_pct < 15.0;

            let ext_hits = ap.rf_ext_hits.entry(band.clone()).or_insert(0);
            if is_ext {
                *ext_hits += 1;
            } else {
                *ext_hits = 0;
            }

            let load_hits = ap.rf_load_hits.entry(band.clone()).or_insert(0);
            if is_clean_load {
                *load_hits += 1;
            } else {
                *load_hits = 0;
            }

            if *ext_hits >= 3 {
                verdicts.push(Verdict {
                    fault_code: "RF_EXTERNAL_CONGESTION".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap.ip, band),
                    confidence: 95,
                    evidence: json!({
                        "band": band,
                        "channel": rf.channel,
                        "busy_pct": (rf.busy_pct * 10.0).round() / 10.0,
                        "self_tx_pct": (rf.self_tx_pct * 10.0).round() / 10.0,
                        "ap_mbps": (rf.ap_mbps * 100.0).round() / 100.0
                    }),
                    action: format!("External congestion on {} ch {}; change channel during quiet hours.", band, rf.channel),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            } else if *load_hits >= 3 {
                verdicts.push(Verdict {
                    fault_code: "RF_HIGH_LOAD_CLEAN".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "INFO".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap.ip, band),
                    confidence: 90,
                    evidence: json!({
                        "band": band,
                        "busy_pct": (rf.busy_pct * 10.0).round() / 10.0,
                        "self_tx_pct": (rf.self_tx_pct * 10.0).round() / 10.0,
                        "tx_retry_pct": (rf.tx_retry_pct * 10.0).round() / 10.0
                    }),
                    action: "Channel is clean but client load reached peak; consider adding a helper AP.".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            }
        }
    }

    verdicts
}
