use crate::diagnostics::models::{ApDiagState, MtSnapshot, Verdict};
use crate::diagnostics::topology::TopologyTree;
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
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

/// M4_DHCP_NO_IP: Supports Hotspot, PPPoE, and DHCP-only networks cleanly.
pub fn evaluate_m4_dhcp(
    aps: &mut HashMap<String, ApDiagState>,
    topo: &TopologyTree,
    mt: &MtSnapshot,
) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    let mut valid_macs: HashSet<String> = HashSet::new();

    for r in &mt.dhcp_lease {
        if r.get("status").map(|s| s == "bound").unwrap_or(false) {
            if let Some(m) = r.get("mac-address") {
                valid_macs.insert(m.trim().to_uppercase());
            }
        }
    }
    for r in &mt.arp {
        if let Some(m) = r.get("mac-address") {
            valid_macs.insert(m.trim().to_uppercase());
        }
    }
    for r in &mt.hotspot_host {
        if let Some(m) = r.get("mac-address") {
            valid_macs.insert(m.trim().to_uppercase());
        }
    }
    for r in &mt.ppp_active {
        if let Some(m) = r.get("caller-id") {
            let mu = m.trim().to_uppercase();
            if mu.len() == 17 && mu.contains(':') {
                valid_macs.insert(mu);
            }
        }
    }

    // 1. Pool exhaustion check + MikroTik log "no more free addresses"
    let mut pool_exhausted = false;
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
            pool_exhausted = true;
            verdicts.push(Verdict {
                fault_code: "DHCP_POOL_EXHAUSTED".into(),
                module_id: "M4_DHCP_NO_IP".into(),
                severity: "CRITICAL".into(),
                scope: "MIKROTIK".into(),
                target_id: pname.clone(),
                confidence: 100,
                evidence: json!({"pool": pname, "used": used, "size": size, "pct": (pct * 10.0).round() / 10.0}),
                action: format!("حوض عناوين DHCP ({}) ممتلئ ({:.1}%) — وسّع النطاق أو قلّل مدة الإيجار.", pname, pct),
                branch: None,
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
        }
    }

    let log_no_addr = mt
        .log_lines
        .iter()
        .any(|l| l.to_lowercase().contains("no more free address"));
    if log_no_addr && !pool_exhausted {
        verdicts.push(Verdict {
            fault_code: "MT_DHCP_POOL_OR_FAIL".into(),
            module_id: "M4_DHCP_NO_IP".into(),
            severity: "CRITICAL".into(),
            scope: "MIKROTIK".into(),
            target_id: "DHCP_SERVER".into(),
            confidence: 98,
            evidence: json!({"log_no_free_addresses": true}),
            action: "امتلاء حوض عناوين DHCP في المايكروتيك (رسالة no more free addresses في السجل) — وسّع النطاق.".into(),
            branch: None,
            box_id: None,
            dashboard_only: false,
            suppressed_by: None,
        });
    }

    // 2. Per-AP Bridge & Ghost client check (<15KB bytes, >20s, 2 consecutive cycles)
    let mut confirmed_ghost_aps: Vec<(String, String, Option<String>, Vec<String>)> = Vec::new();
    let mut alive_with_clients = 0usize;

    for ap in aps.values_mut() {
        if !ap.alive {
            ap.consecutive_ghost_hits = 0;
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
                action: "انفصال واجهة الواي فاي عن الجسر (Bridge) — أعد تشغيل الأكسس أو راجع ربط الشبكة.".into(),
                branch: Some(br.clone()),
                box_id: bid.clone(),
                dashboard_only: false,
                suppressed_by: None,
            });
        }

        if ap.wifi_clients.is_empty() {
            ap.consecutive_ghost_hits = 0;
            continue;
        }
        alive_with_clients += 1;

        let total_cli = ap.wifi_clients.len();
        let ghosts: Vec<String> = ap
            .wifi_clients
            .iter()
            .filter(|c| {
                c.connected_sec > 20
                    && (c.rx_bytes + c.tx_bytes) < 15_360
                    && !valid_macs.contains(&c.mac.trim().to_uppercase())
            })
            .map(|c| c.mac.clone())
            .collect();

        let is_ghost_hit = ghosts.len() >= 3
            || (total_cli >= 2 && ghosts.len() >= 2 && ghosts.len() * 100 >= total_cli * 60);

        if is_ghost_hit {
            ap.consecutive_ghost_hits = ap.consecutive_ghost_hits.saturating_add(1);
        } else {
            ap.consecutive_ghost_hits = 0;
        }

        if ap.consecutive_ghost_hits >= 2 {
            confirmed_ghost_aps.push((ap.ip.clone(), br, bid, ghosts));
        }
    }

    // Check network-wide (>40% APs) vs branch/switch (>=2 APs on same switch/branch) vs single AP
    if !confirmed_ghost_aps.is_empty() {
        if alive_with_clients >= 3 && confirmed_ghost_aps.len() * 100 >= alive_with_clients * 40 {
            verdicts.push(Verdict {
                fault_code: "MT_DHCP_POOL_OR_FAIL".into(),
                module_id: "M4_DHCP_NO_IP".into(),
                severity: "CRITICAL".into(),
                scope: "MIKROTIK".into(),
                target_id: "DHCP_GLOBAL".into(),
                confidence: 98,
                evidence: json!({
                    "affected_aps": confirmed_ghost_aps.iter().map(|x| &x.0).collect::<Vec<_>>(),
                    "alive_with_clients": alive_with_clients
                }),
                action: "الزبائن في أكثر من 40% من الأكسسات لا يحصلون على IP — افحص سيرفر DHCP وحوض العناوين في المايكروتيك.".into(),
                branch: None,
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
            return verdicts;
        }

        let mut by_group: HashMap<String, Vec<(String, String, Option<String>, Vec<String>)>> = HashMap::new();
        for item in confirmed_ghost_aps {
            let gkey = item
                .2
                .clone()
                .filter(|b| !b.is_empty())
                .unwrap_or_else(|| item.1.clone());
            by_group.entry(gkey).or_default().push(item);
        }

        for (gkey, list) in by_group {
            if list.len() >= 2 && gkey != "UNKNOWN" {
                let first_br = list[0].1.clone();
                let first_bid = list[0].2.clone();
                verdicts.push(Verdict {
                    fault_code: "SW_DHCP_BLOCKED".into(),
                    module_id: "M4_DHCP_NO_IP".into(),
                    severity: "WARNING".into(),
                    scope: "SWITCH".into(),
                    target_id: gkey.clone(),
                    confidence: 90,
                    evidence: json!({
                        "affected_aps": list.iter().map(|x| &x.0).collect::<Vec<_>>()
                    }),
                    action: format!("تعذّر حصول الزبائن على IP في الفرع/السويتش {} — افحص السويتش أو ابحث عن راوتر دخيل.", gkey),
                    branch: Some(first_br),
                    box_id: first_bid,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            } else {
                for (ip, br, bid, ghosts) in list {
                    verdicts.push(Verdict {
                        fault_code: "AP_DHCP_GHOST_CLIENTS".into(),
                        module_id: "M4_DHCP_NO_IP".into(),
                        severity: "WARNING".into(),
                        scope: "AP".into(),
                        target_id: ip,
                        confidence: 90,
                        evidence: json!({
                            "ghost_count": ghosts.len(),
                            "sample_macs": ghosts.iter().take(5).collect::<Vec<_>>()
                        }),
                        action: "الأكسس شغال لكن الزبائن متصلون بالواي فاي بدون أخذ IP — أعد تشغيل الأكسس أو افحص تمرير الـ VLAN في بورت السويتش.".into(),
                        branch: Some(br),
                        box_id: bid,
                        dashboard_only: false,
                        suppressed_by: None,
                    });
                }
            }
        }
    }

    verdicts
}

/// M5_DUPLICATE_MAC: Duplicate AP MAC, Repeater NAT (Hotspot + DHCP hostnames), Client Spoof, Bypass Spoof.
#[derive(Debug, Default)]
pub struct M5Tracker {
    pub hs_multi_hits: HashMap<String, u32>,
    pub dhcp_hosts_30m: HashMap<String, HashMap<String, i64>>, // client_mac -> { hostname -> last_seen_epoch }
    pub bridge_jumps: HashMap<String, VecDeque<(i64, String)>>, // client_mac -> recent (epoch, port)
}

impl M5Tracker {
    pub fn evaluate(
        &mut self,
        now_epoch: i64,
        aps: &mut HashMap<String, ApDiagState>,
        topo: &TopologyTree,
        mt: &MtSnapshot,
    ) -> Vec<Verdict> {
        let mut verdicts = Vec::new();

        // 1. DUP_MAC_AP (two alive APs sharing same MAC, or ARP MAC conflict on an AP IP)
        let mut ap_mac_owners: HashMap<String, Vec<String>> = HashMap::new();
        for ap in aps.values() {
            if ap.alive {
                if let Some(m) = &ap.mac {
                    ap_mac_owners.entry(m.trim().to_uppercase()).or_default().push(ap.ip.clone());
                }
            }
        }
        for (mac, mut ips) in ap_mac_owners {
            ips.sort();
            ips.dedup();
            if ips.len() >= 2 {
                verdicts.push(Verdict {
                    fault_code: "DUP_MAC_AP".into(),
                    module_id: "M5_DUPLICATE_MAC".into(),
                    severity: "CRITICAL".into(),
                    scope: "AP".into(),
                    target_id: ips.join(","),
                    confidence: 100,
                    evidence: json!({"mac": mac, "ap_ips": ips}),
                    action: format!("ماك أكسس مكرر ({}) بين الأجهزة {:?} (غالباً بسبب تفليش نفس الباك أب) — غيّر الماك لأحد الأكسسين.", mac, ips),
                    branch: None,
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }

        // 2. DUP_MAC_REPEATER:
        //    Path A: Hotspot host table (>=2 IPs in same /24 subnet; 4 cycles for 2 IPs, immediate for >=3)
        //    Path B: DHCP Lease >=3 distinct host-names behind same MAC within 30m (works on PPPoE/DHCP-only networks!)
        let mut hs_ips_by_mac: HashMap<String, HashSet<String>> = HashMap::new();
        for r in &mt.hotspot_host {
            if let (Some(m), Some(ip)) = (r.get("mac-address"), r.get("address")) {
                hs_ips_by_mac.entry(m.trim().to_uppercase()).or_default().insert(ip.trim().to_string());
            }
        }

        let mut repeater_reported: HashSet<String> = HashSet::new();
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
            let max_sub = by_sub.into_values().max_by_key(|s| s.len()).unwrap_or_default();

            if max_sub.len() >= 2 {
                seen_multi.insert(mac.clone());
                let hits = self.hs_multi_hits.entry(mac.clone()).or_insert(0);
                *hits += 1;
                if max_sub.len() >= 3 || *hits >= 4 {
                    let mut sorted_ips: Vec<String> = max_sub.into_iter().collect();
                    sorted_ips.sort();
                    repeater_reported.insert(mac.clone());
                    verdicts.push(Verdict {
                        fault_code: "DUP_MAC_REPEATER".into(),
                        module_id: "M5_DUPLICATE_MAC".into(),
                        severity: "WARNING".into(),
                        scope: "CLIENT".into(),
                        target_id: mac.clone(),
                        confidence: 95,
                        evidence: json!({"hotspot_ips": sorted_ips, "consecutive_cycles": *hits}),
                        action: format!("مقوّي/ريبيتر يدمج {} عناوين IP خلف الماك {} — راجعه أو أضفه للاستثناءات إن كان مصرّحاً به.", sorted_ips.len(), mac),
                        branch: None,
                        box_id: None,
                        dashboard_only: false,
                        suppressed_by: None,
                    });
                }
            }
        }
        self.hs_multi_hits.retain(|m, _| seen_multi.contains(m));

        for l in &mt.dhcp_lease {
            let mac = l.get("mac-address").map(|m| m.trim().to_uppercase()).unwrap_or_default();
            let hn = l.get("host-name").map(|s| s.trim().to_string()).unwrap_or_default();
            if mac.len() != 17 || hn.is_empty() || topo.whitelist_macs.contains(&mac) {
                continue;
            }
            let hmap = self.dhcp_hosts_30m.entry(mac.clone()).or_default();
            hmap.insert(hn, now_epoch);
            hmap.retain(|_, ts| now_epoch - *ts <= 1800);
        }
        self.dhcp_hosts_30m.retain(|_, hmap| !hmap.is_empty());
        for (mac, hmap) in &self.dhcp_hosts_30m {
            if hmap.len() >= 3 && !repeater_reported.contains(mac) {
                let names: Vec<String> = hmap.keys().take(5).cloned().collect();
                verdicts.push(Verdict {
                    fault_code: "DUP_MAC_REPEATER".into(),
                    module_id: "M5_DUPLICATE_MAC".into(),
                    severity: "WARNING".into(),
                    scope: "CLIENT".into(),
                    target_id: mac.clone(),
                    confidence: 95,
                    evidence: json!({"dhcp_hostnames_30m": names, "count": hmap.len()}),
                    action: format!("مقوّي/راوتر مشترك يسحب {} أسماء أجهزة مختلفة خلف الماك {} خلال 30 دقيقة.", hmap.len(), mac),
                    branch: None,
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }

        // 3. DUP_MAC_BYPASS_SPOOF & DUP_MAC_CLIENT_SPOOF (simultaneous >=30s with growing traffic on >=2 APs)
        let bypassed_macs: HashSet<String> = mt
            .hotspot_binding
            .iter()
            .filter(|r| r.get("type").map(|t| t == "bypassed").unwrap_or(false))
            .filter_map(|r| r.get("mac-address").map(|m| m.trim().to_uppercase()))
            .collect();

        let mut bypass_active_aps: HashMap<String, Vec<String>> = HashMap::new();
        let mut client_active_aps: HashMap<String, Vec<String>> = HashMap::new();
        let mut seen_mac_pairs: HashSet<(String, String)> = HashSet::new();

        for ap in aps.values_mut() {
            if !ap.alive {
                continue;
            }
            for c in &ap.wifi_clients {
                let cmac = c.mac.trim().to_uppercase();
                if cmac.len() != 17 || topo.whitelist_macs.contains(&cmac) {
                    continue;
                }
                seen_mac_pairs.insert((ap.ip.clone(), cmac.clone()));
                let total_b = c.rx_bytes + c.tx_bytes;
                let prev_b = ap.prev_client_bytes.get(&cmac).copied().unwrap_or(0);
                let growing = total_b > prev_b;

                if bypassed_macs.contains(&cmac) {
                    if growing {
                        bypass_active_aps.entry(cmac).or_default().push(ap.ip.clone());
                    }
                } else if c.connected_sec > 30 && growing {
                    client_active_aps.entry(cmac).or_default().push(ap.ip.clone());
                }
            }
        }

        for (mac, mut ap_list) in bypass_active_aps {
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
                    action: format!("تنبيه أمني: انتحال ماك جهاز Bypass ({}) يعمل في نفس اللحظة على {:?} — افحص الأكسس فوراً.", mac, ap_list),
                    branch: None,
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }

        let mut spoofed_macs: HashSet<String> = HashSet::new();
        for (mac, mut ap_list) in client_active_aps {
            ap_list.sort();
            ap_list.dedup();
            if ap_list.len() >= 2 {
                spoofed_macs.insert(mac.clone());
                verdicts.push(Verdict {
                    fault_code: "DUP_MAC_CLIENT_SPOOF".into(),
                    module_id: "M5_DUPLICATE_MAC".into(),
                    severity: "CRITICAL".into(),
                    scope: "CLIENT".into(),
                    target_id: mac.clone(),
                    confidence: 100,
                    evidence: json!({"active_aps_over_30s_growing": ap_list}),
                    action: format!("انتحال أو نسخ ماك زبون ({}) يعمل حالياً (>30ث بحركة بيانات) على الأكسسين {:?}.", mac, ap_list),
                    branch: None,
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }

        // 4. Bridge Host port flapping fallback (>4 jumps within 60s for a single MAC = client spoof / SNMP fallback)
        for bh in &mt.bridge_host {
            let mac = bh.get("mac-address").map(|s| s.trim().to_uppercase()).unwrap_or_default();
            let port = bh
                .get("on-interface")
                .or_else(|| bh.get("interface"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if mac.len() != 17 || port.is_empty() || topo.whitelist_macs.contains(&mac) {
                continue;
            }
            let dq = self.bridge_jumps.entry(mac.clone()).or_default();
            let port_changed = dq.back().map(|(_, p)| p != &port).unwrap_or(true);
            if port_changed {
                dq.push_back((now_epoch, port));
            }
            while let Some((ts, _)) = dq.front() {
                if now_epoch - *ts > 60 {
                    dq.pop_front();
                } else {
                    break;
                }
            }
        }
        self.bridge_jumps.retain(|_, dq| !dq.is_empty());
        for (mac, dq) in &self.bridge_jumps {
            if dq.len() >= 5 && !spoofed_macs.contains(mac) {
                let ports: Vec<String> = dq.iter().map(|(_, p)| p.clone()).collect();
                verdicts.push(Verdict {
                    fault_code: "DUP_MAC_CLIENT_SPOOF".into(),
                    module_id: "M5_DUPLICATE_MAC".into(),
                    severity: "WARNING".into(),
                    scope: "CLIENT".into(),
                    target_id: mac.clone(),
                    confidence: 85,
                    evidence: json!({"bridge_port_jumps_60s": dq.len(), "ports": ports}),
                    action: format!("قفز الماك {} أكثر من 4 مرات خلال دقيقة بين منافذ المايكروتيك — اشتباه انتحال MAC.", mac),
                    branch: None,
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }

        verdicts
    }
}

/// M6_LOOPS v2: Dynamic 1h baseline, 2-of-3 storm check, MAC Flapping >=3, Log Loop Protect, Local Freeze Storm, 120s SSH shield.
#[derive(Debug, Default)]
pub struct M6Tracker {
    pub prev_mt_bcast: HashMap<String, (i64, u64)>,
    pub bcast_pps_history: HashMap<String, VecDeque<(i64, f64)>>,
    pub local_pps_history: VecDeque<(i64, f64)>,
    pub last_mac_port: HashMap<String, (String, i64)>,
    pub recent_port_moves: VecDeque<(i64, String, String, String)>, // (ts, mac, from_port, to_port)
    pub storm_pause_until: i64,
}

impl M6Tracker {
    pub fn evaluate(&mut self, now_epoch: i64, mt: &MtSnapshot, aps: &HashMap<String, ApDiagState>) -> Vec<Verdict> {
        let mut verdicts = Vec::new();

        // Update local PPS 1h baseline
        let local_baseline = if !self.local_pps_history.is_empty() {
            let sum: f64 = self.local_pps_history.iter().map(|x| x.1).sum();
            sum / (self.local_pps_history.len() as f64)
        } else {
            50.0
        };
        if mt.ok && mt.local_rx_pps > 0.0 {
            self.local_pps_history.push_back((now_epoch, mt.local_rx_pps));
            while let Some((ts, _)) = self.local_pps_history.front() {
                if now_epoch - *ts > 3600 { self.local_pps_history.pop_front(); } else { break; }
            }
        }

        // 1. Local emergency storm sensor when MikroTik is frozen/unreachable
        if !mt.ok && (mt.local_rx_pps >= 1000.0 || (local_baseline > 20.0 && mt.local_rx_pps >= 5.0 * local_baseline)) {
            self.storm_pause_until = now_epoch + 120;
            verdicts.push(Verdict {
                fault_code: "LOOP_MT_FROZEN_STORM".into(),
                module_id: "M6_LOOPS".into(),
                severity: "CRITICAL".into(),
                scope: "MIKROTIK".into(),
                target_id: "MIKROTIK".into(),
                confidence: 90,
                evidence: json!({"local_rx_pps": mt.local_rx_pps, "baseline_pps": local_baseline.round(), "mt_ok": false}),
                action: "عاصفة لوب شديدة جمّدت المايكروتيك — افصل منافذ التوزيع بالتدريج لعزل اللوب.".into(),
                branch: None,
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
            return verdicts;
        }

        // 2. MikroTik Loop Protect (Ethernet status + /log "loop detected" / "probably a loop")
        let mut lp_ifaces: HashSet<String> = mt.loop_protect_triggered_ifaces.iter().cloned().collect();
        let mut lp_logs: Vec<String> = Vec::new();
        for line in &mt.log_lines {
            let low = line.to_lowercase();
            if low.contains("loop detected") || low.contains("probably a loop") {
                lp_logs.push(line.clone());
            }
        }
        for iface in &lp_ifaces {
            self.storm_pause_until = now_epoch + 120;
            verdicts.push(Verdict {
                fault_code: "LOOP_MT_PROTECT".into(),
                module_id: "M6_LOOPS".into(),
                severity: "CRITICAL".into(),
                scope: "SWITCH".into(),
                target_id: iface.clone(),
                confidence: 100,
                evidence: json!({"interface": iface, "loop_protect_status": true}),
                action: format!("رصد المايكروتيك لوب على المنفذ {} — افحص السويتشات والوصلات في هذا الفرع.", iface),
                branch: Some(iface.clone()),
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
        }
        if !lp_logs.is_empty() && lp_ifaces.is_empty() {
            self.storm_pause_until = now_epoch + 120;
            verdicts.push(Verdict {
                fault_code: "LOOP_MT_PROTECT".into(),
                module_id: "M6_LOOPS".into(),
                severity: "CRITICAL".into(),
                scope: "SWITCH".into(),
                target_id: "LOG_LOOP".into(),
                confidence: 100,
                evidence: json!({"log_matches": lp_logs.iter().take(3).collect::<Vec<_>>()}),
                action: format!("ظهرت رسالة Loop في سجل المايكروتيك: {} — افحص السويتشات والوصلات فوراً.", lp_logs.last().cloned().unwrap_or_default()),
                branch: None,
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
        }

        // 3. Mass MAC Flapping detector (>=3 distinct MACs moving between same port pair in <=30s)
        for bh in &mt.bridge_host {
            let mac = bh.get("mac-address").map(|s| s.trim().to_uppercase()).unwrap_or_default();
            let port = bh
                .get("on-interface")
                .or_else(|| bh.get("interface"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if mac.len() != 17 || port.is_empty() {
                continue;
            }
            if let Some((prev_p, prev_t)) = self.last_mac_port.get(&mac) {
                if prev_p != &port && (now_epoch - *prev_t) <= 60 {
                    self.recent_port_moves.push_back((now_epoch, mac.clone(), prev_p.clone(), port.clone()));
                }
            }
            self.last_mac_port.insert(mac, (port, now_epoch));
        }
        while let Some((ts, _, _, _)) = self.recent_port_moves.front() {
            if now_epoch - *ts > 30 {
                self.recent_port_moves.pop_front();
            } else {
                break;
            }
        }
        let mut pair_macs: HashMap<(String, String), HashSet<String>> = HashMap::new();
        for (_, mac, a, b) in &self.recent_port_moves {
            let key = if a <= b { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
            pair_macs.entry(key).or_default().insert(mac.clone());
        }
        let flapping_ports: HashSet<String> = pair_macs
            .into_iter()
            .filter(|(_, macs)| macs.len() >= 3)
            .flat_map(|((a, b), _)| vec![a, b])
            .collect();

        // 4. 2-of-3 Broadcast Storm Check with Dynamic 1h Baseline + suspect AP locator by ap_bcast_pps
        let cpu_high = mt.cpu_load.map(|c| c > 85).unwrap_or(false);
        let top_bcast_ap = aps
            .values()
            .filter(|a| a.alive && a.ap_bcast_pps > 0.0)
            .max_by(|a, b| a.ap_bcast_pps.partial_cmp(&b.ap_bcast_pps).unwrap_or(std::cmp::Ordering::Equal))
            .map(|a| (a.ip.clone(), a.ap_bcast_pps));

        for (iface, &cur_bcast) in &mt.rx_broadcast_by_iface {
            if let Some(&(prev_ts, prev_val)) = self.prev_mt_bcast.get(iface) {
                let dt = (now_epoch - prev_ts).max(1) as f64;
                if cur_bcast >= prev_val {
                    let pps = (cur_bcast - prev_val) as f64 / dt;
                    let hist = self.bcast_pps_history.entry(iface.clone()).or_default();
                    let baseline = if !hist.is_empty() {
                        hist.iter().map(|x| x.1).sum::<f64>() / (hist.len() as f64)
                    } else {
                        50.0
                    };
                    let bcast_spike = pps > 500.0 && pps >= (baseline * 5.0).max(500.0);
                    let flap_hit = flapping_ports.contains(iface);
                    let score = (if bcast_spike { 1 } else { 0 })
                        + (if cpu_high { 1 } else { 0 })
                        + (if flap_hit { 1 } else { 0 });

                    if !bcast_spike {
                        hist.push_back((now_epoch, pps));
                        while let Some((ts, _)) = hist.front() {
                            if now_epoch - *ts > 3600 { hist.pop_front(); } else { break; }
                        }
                    }

                    if score >= 2 || pps >= 2500.0 {
                        self.storm_pause_until = now_epoch + 120;
                        lp_ifaces.insert(iface.clone());
                        let suspect_hint = top_bcast_ap
                            .as_ref()
                            .map(|(ip, ap_pps)| format!(" — أقرب أكسس مشتبه به: {} ({:.0} pps)", ip, ap_pps))
                            .unwrap_or_default();
                        verdicts.push(Verdict {
                            fault_code: "LOOP_BROADCAST_STORM".into(),
                            module_id: "M6_LOOPS".into(),
                            severity: "CRITICAL".into(),
                            scope: "SWITCH".into(),
                            target_id: iface.clone(),
                            confidence: 95,
                            evidence: json!({
                                "interface": iface,
                                "rx_bcast_pps": pps.round(),
                                "baseline_pps": baseline.round(),
                                "cpu_load": mt.cpu_load,
                                "mac_flapping": flap_hit,
                                "top_ap_bcast": top_bcast_ap
                            }),
                            action: format!("عاصفة لوب نشطة ({:.0} حزمة/ث) على المنفذ {}{} — افصل الفرع لعزل اللوب.", pps, iface, suspect_hint),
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

        // 5. AP Bridge STP topology change
        for ap in aps.values() {
            if ap.alive && ap.bridge_stp_event {
                verdicts.push(Verdict {
                    fault_code: "LOOP_AP_STP_EVENT".into(),
                    module_id: "M6_LOOPS".into(),
                    severity: "WARNING".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 95,
                    evidence: json!({"bridge_stp_event": true}),
                    action: format!("رصد الأكسس {} تغيّر طوبولوجيا STP/لوب على جسره — افحص منافذه والسويتش المربوط به.", ap.ip),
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

/// M7_RF_INTERFERENCE: Complete 7-fault passive RF diagnostic engine (3 consecutive cycles, dashboard_only = true)
pub fn evaluate_m7_rf(aps: &mut HashMap<String, ApDiagState>, topo: &TopologyTree) -> Vec<Verdict> {
    let mut verdicts = Vec::new();

    // Index channel usage per box for adjacent-box self-interference checks
    let mut box_channels: HashMap<(String, String), HashMap<i32, Vec<String>>> = HashMap::new();
    for ap in aps.values() {
        if !ap.alive {
            continue;
        }
        if let Some(bid) = topo.ap_to_box.get(&ap.ip) {
            for (band, rf) in &ap.rf_bands {
                if rf.channel > 0 {
                    box_channels
                        .entry((bid.clone(), band.clone()))
                        .or_default()
                        .entry(rf.channel)
                        .or_default()
                        .push(ap.ip.clone());
                }
            }
        }
    }

    let ap_ips: Vec<String> = aps.keys().cloned().collect();
    for ap_ip in ap_ips {
        let (alive, br, bid, dfs_ap, bands, wifi_clients) = {
            let ap = &aps[&ap_ip];
            if !ap.alive || (ap.tier != "A" && ap.agent_ver == 0) {
                continue;
            }
            (
                ap.alive,
                topo.branch_of(&ap.ip, ap.bridge_port.as_deref()),
                topo.ap_to_box.get(&ap.ip).cloned(),
                ap.dfs_radar_event,
                ap.rf_bands.iter().map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>(),
                ap.wifi_clients.clone(),
            )
        };
        if !alive {
            continue;
        }

        for (band, rf) in bands {
            // 1. Immediate DFS radar check (strictly 5GHz — 2.4GHz does not operate on DFS channels)
            if band == "5G" && (rf.dfs_radar_event || dfs_ap) {
                verdicts.push(Verdict {
                    fault_code: "RF_5G_DFS_RADAR_HIT".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap_ip, band),
                    confidence: 100,
                    evidence: json!({"band": band, "channel": rf.channel, "dfs_radar": true}),
                    action: "ضربة رادار DFS أوقفت بث 5GHz مؤقتاً — انقل التردد لقناة غير DFS (36–48 أو 149–161).".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            }

            let ext_mbps_thr = if band == "2.4G" { 5.0 } else { 15.0 };
            let is_ext = rf.busy_pct >= 70.0 && rf.self_tx_pct < 25.0 && rf.ap_mbps < ext_mbps_thr;
            let is_high_noise = rf.noise_dbm != 0 && rf.noise_dbm > -82 && rf.tx_retry_pct >= 25.0;
            let is_clean_load = rf.busy_pct >= 75.0 && rf.self_tx_pct >= 40.0 && rf.tx_retry_pct < 15.0;

            // Self-interference: 40MHz on 2.4G OR parent/child/same-box AP sharing identical channel with high busy/retry
            let mut conflict_peers: Vec<String> = Vec::new();
            if rf.channel > 0 {
                if let Some(ref b) = bid {
                    if let Some(box_node) = topo.boxes.get(b) {
                        if let Some(ref pid) = box_node.parent_box_id {
                            if let Some(ch_map) = box_channels.get(&(pid.clone(), band.clone())) {
                                if let Some(peers) = ch_map.get(&rf.channel) {
                                    for p in peers {
                                        if p != &ap_ip && !conflict_peers.contains(p) {
                                            conflict_peers.push(p.clone());
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(ch_map) = box_channels.get(&(b.clone(), band.clone())) {
                            if let Some(peers) = ch_map.get(&rf.channel) {
                                for p in peers {
                                    if p != &ap_ip && !conflict_peers.contains(p) {
                                        conflict_peers.push(p.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let adj_conflict = !conflict_peers.is_empty();
            let is_40mhz_2g = band == "2.4G" && rf.width_mhz >= 40;
            let is_self_int = (is_40mhz_2g && (rf.busy_pct >= 60.0 || rf.tx_retry_pct >= 25.0))
                || (adj_conflict && (rf.busy_pct >= 60.0 || rf.tx_retry_pct >= 25.0));

            // Bad client drag: clean air + high busy/retry + 1-2 weak clients (<= -82dBm) causing >=50% retries
            let tot_retries: u64 = wifi_clients.iter().map(|c| c.tx_retries).sum();
            let weak_drag: Vec<&crate::diagnostics::models::WifiClientSample> = wifi_clients
                .iter()
                .filter(|c| c.signal_dbm != 0 && c.signal_dbm <= -82)
                .collect();
            let weak_retries: u64 = weak_drag.iter().map(|c| c.tx_retries).sum();
            let is_bad_client = rf.noise_dbm <= -88
                && (rf.busy_pct >= 55.0 || rf.tx_retry_pct >= 25.0)
                && !weak_drag.is_empty()
                && weak_drag.len() <= 2
                && (tot_retries > 50 && weak_retries * 2 >= tot_retries);

            // RF hardware/antenna issue: clean air (<45% busy, <= -88 noise) + strong clients (avg >= -62dBm) + retries >= 35%
            let sig_vals: Vec<i32> = wifi_clients.iter().filter(|c| c.signal_dbm != 0).map(|c| c.signal_dbm).collect();
            let avg_sig = if !sig_vals.is_empty() {
                Some(sig_vals.iter().sum::<i32>() as f64 / sig_vals.len() as f64)
            } else {
                None
            };
            let is_hw_ant = rf.busy_pct < 45.0
                && rf.noise_dbm <= -88
                && rf.tx_retry_pct >= 35.0
                && avg_sig.map(|s| s >= -62.0).unwrap_or(false);

            let ap = aps.get_mut(&ap_ip).unwrap();
            let bump = |map: &mut HashMap<String, u32>, cond: bool| -> u32 {
                let e = map.entry(band.clone()).or_insert(0);
                if cond { *e += 1; } else { *e = 0; }
                *e
            };
            let ext_hits = bump(&mut ap.rf_ext_hits, is_ext);
            let noise_hits = bump(&mut ap.rf_noise_hits, is_high_noise);
            let self_hits = bump(&mut ap.rf_self_hits, is_self_int);
            let drag_hits = bump(&mut ap.rf_drag_hits, is_bad_client);
            let hw_hits = bump(&mut ap.rf_hw_hits, is_hw_ant);
            let load_hits = bump(&mut ap.rf_load_hits, is_clean_load);

            if ext_hits >= 3 {
                verdicts.push(Verdict {
                    fault_code: "RF_EXTERNAL_CONGESTION".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap_ip, band),
                    confidence: 95,
                    evidence: json!({"band": band, "channel": rf.channel, "busy_pct": rf.busy_pct.round(), "self_tx_pct": rf.self_tx_pct.round(), "ap_mbps": rf.ap_mbps}),
                    action: format!("تشويش/ازدحام خارجي على {} القناة {} — غيّر القناة أو نفّذ فحص القنوات وقت الهدوء.", band, rf.channel),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            } else if noise_hits >= 3 {
                verdicts.push(Verdict {
                    fault_code: "RF_HIGH_NOISE_LOW_SNR".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap_ip, band),
                    confidence: 92,
                    evidence: json!({"band": band, "channel": rf.channel, "noise_dbm": rf.noise_dbm, "tx_retry_pct": rf.tx_retry_pct.round()}),
                    action: format!("ضوضاء عالية ({} dBm) على {} القناة {} — راجع القنوات المحيطة ومصادر التشويش القريبة.", rf.noise_dbm, band, rf.channel),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            } else if self_hits >= 3 {
                let peers_str = conflict_peers.join("، ");
                let exact_action = if is_40mhz_2g && adj_conflict {
                    format!(
                        "عرض القناة 40MHz على 2.4G مع تطابق القناة {} مع ({}) — حوّل لـ 20MHz ووزّع القنوات (1 / 6 / 11).",
                        rf.channel, peers_str
                    )
                } else if is_40mhz_2g {
                    format!(
                        "عرض القناة الحالي {}MHz على 2.4GHz (القناة {}) يسبب تداخلاً ذاتياً (إشغال {:.0}% / إعادة إرسال {:.0}%) — حوّل العرض إلى 20MHz.",
                        rf.width_mhz, rf.channel, rf.busy_pct, rf.tx_retry_pct
                    )
                } else {
                    format!(
                        "نفس القناة {} ({}MHz) مستخدمة بالتزامن في أكسس مجاور ({}) — بدّل قناة أحدهما ({}) وخفّض TX Power عند الحاجة.",
                        rf.channel,
                        rf.width_mhz,
                        peers_str,
                        if band == "2.4G" { "وزّع 1 / 6 / 11" } else { "اختر قناة غير متداخلة" }
                    )
                };
                verdicts.push(Verdict {
                    fault_code: "RF_SELF_INTERFERENCE".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap_ip, band),
                    confidence: 95,
                    evidence: json!({
                        "band": band,
                        "channel": rf.channel,
                        "width_mhz": rf.width_mhz,
                        "busy_pct": rf.busy_pct.round(),
                        "tx_retry_pct": rf.tx_retry_pct.round(),
                        "width_40mhz": is_40mhz_2g,
                        "same_channel_conflict": adj_conflict,
                        "conflict_peers": conflict_peers,
                    }),
                    action: exact_action,
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            } else if drag_hits >= 3 {
                let drag_macs: Vec<String> = weak_drag.iter().map(|c| c.mac.clone()).collect();
                verdicts.push(Verdict {
                    fault_code: "RF_BAD_CLIENT_DRAG".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "CLIENT".into(),
                    target_id: format!("{}:{}", ap_ip, band),
                    confidence: 90,
                    evidence: json!({"band": band, "weak_client_macs": drag_macs, "noise_dbm": rf.noise_dbm}),
                    action: format!("زبون ضعيف الإشارة ({:?}) يخنق وقت الهواء للأكسس — فعّل حد الإشارة أو راجع التغطية.", drag_macs),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            } else if hw_hits >= 3 {
                verdicts.push(Verdict {
                    fault_code: "RF_RADIO_HW_OR_ANTENNA".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "WARNING".into(),
                    scope: "AP".into(),
                    target_id: format!("{}:{}", ap_ip, band),
                    confidence: 85,
                    evidence: json!({"band": band, "busy_pct": rf.busy_pct.round(), "tx_retry_pct": rf.tx_retry_pct.round(), "avg_signal": avg_sig}),
                    action: "اشتباه عطل أنتينا/بيجتيل أو مضخم إشارة (الهواء نظيف وإشارة الزبائن قوية لكن إعادة الإرسال مرتفعة جداً).".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: true,
                    suppressed_by: None,
                });
            } else if load_hits >= 3 {
                verdicts.push(Verdict {
                    fault_code: "RF_HIGH_LOAD_CLEAN".into(),
                    module_id: "M7_RF_INTERFERENCE".into(),
                    severity: "INFO".into(),
                    scope: "RF".into(),
                    target_id: format!("{}:{}", ap_ip, band),
                    confidence: 90,
                    evidence: json!({"band": band, "busy_pct": rf.busy_pct.round(), "self_tx_pct": rf.self_tx_pct.round(), "tx_retry_pct": rf.tx_retry_pct.round()}),
                    action: "القناة نظيفة لكن ضغط الزبائن وصل للذروة — يُنصح بإضافة أكسس مساند بالمنطقة.".into(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::models::{ApDiagState, BoxNode, RfBandSample, TopologyInput};

    #[test]
    fn test_m7_self_interference_exact_cause_and_peers() {
        let mut topo_in = TopologyInput::default();
        topo_in.boxes.push(BoxNode {
            id: "box1".into(),
            name: "صندوق التجربة".into(),
            location_note: String::new(),
            line_name: "L1".into(),
            bridge_port: "ether2".into(),
            parent_box_id: None,
            maintenance_until: 0,
        });
        topo_in.ap_to_box.insert("10.0.2.69".into(), "box1".into());
        topo_in.ap_to_box.insert("10.0.2.70".into(), "box1".into());
        let topo = TopologyTree::build(topo_in);

        let mut ap1 = ApDiagState {
            ip: "10.0.2.69".into(),
            alive: true,
            tier: "A".into(),
            ..Default::default()
        };
        ap1.rf_bands.insert(
            "2.4G".into(),
            RfBandSample {
                channel: 6,
                width_mhz: 20,
                busy_pct: 68.0,
                noise_dbm: -92,
                tx_retry_pct: 30.0,
                ..Default::default()
            },
        );
        let mut ap2 = ApDiagState {
            ip: "10.0.2.70".into(),
            alive: true,
            tier: "A".into(),
            ..Default::default()
        };
        ap2.rf_bands.insert(
            "2.4G".into(),
            RfBandSample {
                channel: 6,
                width_mhz: 20,
                busy_pct: 55.0,
                noise_dbm: -92,
                tx_retry_pct: 18.0,
                ..Default::default()
            },
        );

        let mut aps = HashMap::new();
        aps.insert("10.0.2.69".into(), ap1);
        aps.insert("10.0.2.70".into(), ap2);

        let mut out = Vec::new();
        for _ in 0..3 {
            out = evaluate_m7_rf(&mut aps, &topo);
        }
        let v = out
            .iter()
            .find(|x| x.fault_code == "RF_SELF_INTERFERENCE" && x.target_id == "10.0.2.69:2.4G")
            .expect("should emit RF_SELF_INTERFERENCE");
        assert_eq!(v.evidence["width_40mhz"], json!(false));
        assert_eq!(v.evidence["same_channel_conflict"], json!(true));
        assert_eq!(v.evidence["conflict_peers"], json!(["10.0.2.70"]));
        assert!(v.action.contains("10.0.2.70"));
        assert!(!v.action.contains("40MHz"));
    }

    #[test]
    fn test_m7_dfs_only_emitted_on_5g_band() {
        let topo = TopologyTree::build(TopologyInput::default());
        let mut ap = ApDiagState {
            ip: "10.0.2.99".into(),
            alive: true,
            tier: "A".into(),
            dfs_radar_event: true,
            ..Default::default()
        };
        ap.rf_bands.insert(
            "2.4G".into(),
            RfBandSample {
                channel: 6,
                width_mhz: 20,
                dfs_radar_event: true,
                ..Default::default()
            },
        );
        let mut aps = HashMap::new();
        aps.insert("10.0.2.99".into(), ap);
        let out_2g = evaluate_m7_rf(&mut aps, &topo);
        assert!(
            out_2g.iter().all(|v| v.fault_code != "RF_5G_DFS_RADAR_HIT"),
            "2.4G band must never emit RF_5G_DFS_RADAR_HIT"
        );

        aps.get_mut("10.0.2.99").unwrap().rf_bands.insert(
            "5G".into(),
            RfBandSample {
                channel: 52,
                width_mhz: 40,
                dfs_radar_event: true,
                ..Default::default()
            },
        );
        let out_5g = evaluate_m7_rf(&mut aps, &topo);
        assert!(out_5g.iter().any(|v| v.fault_code == "RF_5G_DFS_RADAR_HIT" && v.target_id == "10.0.2.99:5G"));
    }
}
