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
    if info.contains("reboot") && (info.contains('*') || info.contains("cron") || info.contains("watchcat")) {
        return true;
    }
    false
}

/// M1_POWER v2: Site blackout + Tree cascading power cut + 24h charger scoring + silent brownout + crimp check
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
        if cur_mt + 10 < prev_mt {
            mt_rebooted_only = true;
        }
    }

    let offline_ips: HashSet<String> = aps
        .iter()
        .filter(|(_, a)| !a.alive)
        .map(|(ip, _)| ip.clone())
        .collect();

    for ap in aps.values_mut() {
        let in_maint = topo.is_in_maintenance(&ap.ip, now_epoch);

        // Offline classification: ONLY emit diagnostic fault if saved pre-outage clues exist!
        // Clean power-offs stay visible as offline in /noc + Telegram alerts without cluttering /diag faults.
        if !ap.alive {
            if let Some(ref par) = ap.parent_ap_ip {
                if offline_ips.contains(par) {
                    continue;
                }
            }
            if let Some(off_ts) = ap.offline_since_sec {
                let off_sec = now_epoch - off_ts;
                if off_sec >= 120 && !in_maint {
                    ap.power_reboots_24h.retain(|(ts, _, _, _)| now_epoch - *ts <= 86400);
                    ap.pre_outage_issues.retain(|(ts, _)| now_epoch - *ts <= 2700);
                    let pe_cnt = ap.power_reboots_24h.len();
                    let mut clues: Vec<String> = Vec::new();
                    for (_, rsn) in &ap.pre_outage_issues {
                        if !clues.contains(rsn) {
                            clues.push(rsn.clone());
                        }
                    }
                    if pe_cnt >= 1 && !clues.iter().any(|c| c.contains("شاحن") || c.contains("رستر")) {
                        clues.push(format!("تكرر الانقطاع/الرسترة ({} مرات/24س)", pe_cnt));
                    }
                    if !clues.is_empty() {
                        let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
                        let bid = topo.ap_to_box.get(&ap.ip).cloned();
                        let clue_txt = clues.join(" + ");
                        verdicts.push(Verdict {
                            fault_code: "AP_OFFLINE_PWR_FAIL".into(),
                            module_id: "M1_POWER".into(),
                            severity: "CRITICAL".into(),
                            scope: "AP".into(),
                            target_id: ap.ip.clone(),
                            confidence: 90,
                            evidence: json!({
                                "power_events_24h": pe_cnt,
                                "pre_outage_clues": clues,
                                "offline_sec": off_sec
                            }),
                            action: format!(
                                "انطفأ الأكسس بعد رصد مؤشرات مسبقة ({}) — افحص الشاحن/الكهرباء أو وصلة التغذية.",
                                clue_txt
                            ),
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
            if u_now + 5.0 < u_prev {
                let is_wrap = ap.tier == "B" && u_prev >= SNMP_32BIT_WRAP_SEC;
                if !is_wrap && !in_maint && !is_scheduled_reboot(ap) {
                    rebooted_ips.insert(ap.ip.clone());
                }
            }
        }

        // Silent brownout & degraded crimp
        if !in_maint {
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
                    action: "اشتباه هبوط جهد الكهرباء الواصل للأكسس (بدون ريستارت) — افحص الشاحن والمقسم.".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }

            let rx_err_delta = ap.eth_rx_errors.saturating_sub(ap.prev_eth_rx_errors);
            let high_ping = ap.ping_ms.map(|p| p >= 35.0).unwrap_or(false);
            if high_ping && (ap.packet_loss_pct >= 10.0 || rx_err_delta > 0) && (rx_err_delta > 0 || dropped_10) && !rebooted_ips.contains(&ap.ip) {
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
                    action: "مشكلة تكنيش (RJ45) أو تداخل في سلك الداتا — أعد تكنيش السلك أو استبدله.".into(),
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

    if mt_rebooted_only {
        verdicts.push(Verdict {
            fault_code: "MT_REBOOT_ONLY".into(),
            module_id: "M1_POWER".into(),
            severity: "INFO".into(),
            scope: "MIKROTIK".into(),
            target_id: "MIKROTIK".into(),
            confidence: 95,
            evidence: json!({"mt_uptime_sec": mt.uptime_sec, "prev_mt_uptime": prev_mt_uptime}),
            action: "أُعيد تشغيل راوتر التوزيع (المايكروتيك) وحده بينما بقيت الأكسسات مستقرة (تم كتم تنبيهات الأكسسات).".into(),
            branch: None,
            box_id: None,
            dashboard_only: false,
            suppressed_by: None,
        });
        return (verdicts, true);
    }

    // Site-wide outage (>70% of APs across >=2 distinct branches rebooted together)
    let tracked_cnt = aps.len();
    if tracked_cnt >= 3 && rebooted_ips.len() * 100 >= tracked_cnt * 70 {
        let mut reb_branches: HashSet<String> = HashSet::new();
        for ip in &rebooted_ips {
            let bp = aps.get(ip).and_then(|a| a.bridge_port.as_deref());
            reb_branches.insert(topo.branch_of(ip, bp));
        }
        if reb_branches.len() >= 2 {
            verdicts.push(Verdict {
                fault_code: "PWR_SITE_OUTAGE".into(),
                module_id: "M1_POWER".into(),
                severity: "CRITICAL".into(),
                scope: "SITE".into(),
                target_id: "SITE".into(),
                confidence: 95,
                evidence: json!({
                    "rebooted_count": rebooted_ips.len(),
                    "total_aps": tracked_cnt,
                    "branches": reb_branches.into_iter().collect::<Vec<_>>()
                }),
                action: "انقطاع/تذبذب كهرباء عام عن الموقع — تصفّرت أكثر من 70% من الأكسسات عبر فروع متعددة (تم كتم التنبيهات الفرعية).".into(),
                branch: None,
                box_id: None,
                dashboard_only: false,
                suppressed_by: None,
            });
            return (verdicts, false);
        }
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
            action: format!("هبوط أو انقطاع كهرباء متسلسل بدءاً من الصندوق {} ({}) — افحص المقسم وسلك الكهرباء الرئيسي.", bname, line),
            branch: if line.is_empty() { None } else { Some(line) },
            box_id: Some(cut_box_id),
            dashboard_only: false,
            suppressed_by: None,
        });
    }

    // Fallback branch-level cascading power drop when TopologyTree isn't drawn yet
    if tree_handled.is_empty() && rebooted_ips.len() >= 2 {
        let mut by_branch: HashMap<String, Vec<String>> = HashMap::new();
        for ip in &rebooted_ips {
            if let Some(ap) = aps.get(ip) {
                if let Some(ref bp) = ap.bridge_port {
                    if !bp.is_empty() && bp != "UNKNOWN" {
                        by_branch.entry(bp.clone()).or_default().push(ip.clone());
                    }
                }
            }
        }
        for (br, ips) in by_branch {
            if ips.len() >= 2 && ips.len() < tracked_cnt {
                for ip in &ips {
                    tree_handled.insert(ip.clone());
                }
                verdicts.push(Verdict {
                    fault_code: "PWR_LINE_CHAIN_DROP".into(),
                    module_id: "M1_POWER".into(),
                    severity: "CRITICAL".into(),
                    scope: "POWER_LINE".into(),
                    target_id: br.clone(),
                    confidence: 85,
                    evidence: json!({"bridge_port": br, "affected_ips": ips}),
                    action: format!("انقطاع كهرباء متزامن لعدة أكسسات على فرع {} — افحص خط التغذية والمقسم لهذا الفرع.", br),
                    branch: Some(br),
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }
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
            let long_outage_note = ap
                .offline_since_sec
                .map(|off| (now_epoch - off) >= 900)
                .unwrap_or(false);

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
            let act = if long_outage_note {
                "تصفّر وقت التشغيل بعد انقطاع طويل (>15 دقيقة) — قد يكون فصل كهرباء صيانة؛ راقب استقرار الشاحن."
            } else {
                "رسترة غير مجدولة — افحص أو استبدل شاحن الأكسس (PoE) أو وصلة التغذية داخل الصندوق."
            };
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
                action: act.into(),
                branch: Some(br),
                box_id: bid,
                dashboard_only: false,
                suppressed_by: None,
            });
        }
    }

    (verdicts, false)
}

/// M2_SWITCH: Tree chain outage + RAM Black Box forensic replay + SNMP recovery fallback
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
            action: "افحص كابل جهاز المراقبة أو حالة المايكروتيك (تم كتم تنبيهات السويتشات المتفرعة).".into(),
            branch: None,
            box_id: None,
            dashboard_only: false,
            suppressed_by: None,
        });
        return verdicts;
    }

    // 2. Tree-based chain outage pending (45s cooldown, ignoring permanent legacy dead inventory & catch-all port_Bridge)
    let offline_45: HashSet<String> = aps
        .values()
        .filter(|a| {
            !a.alive
                && !topo.is_in_maintenance(&a.ip, now_epoch)
                && a.offline_since_sec
                    .map(|ts| {
                        let d = now_epoch - ts;
                        d >= 45 && d <= 7200
                    })
                    .unwrap_or(false)
        })
        .map(|a| a.ip.clone())
        .collect();

    for (cut_box_id, affected) in topo.find_root_cut_boxes(&offline_45) {
        if cut_box_id == "port_Bridge" {
            continue;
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
            fault_code: "CHAIN_OUTAGE_PENDING".into(),
            module_id: "M2_SWITCH".into(),
            severity: "CRITICAL".into(),
            scope: "SWITCH".into(),
            target_id: cut_box_id.clone(),
            confidence: 85,
            evidence: json!({"box_id": cut_box_id, "box_name": bname, "offline_ips": affected}),
            action: format!("انقطاع سلسلة صناديق بدءاً من {} — افحص سويتش وكهرباء الصندوق وكابل الربط.", bname),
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
        if !ap.alive {
            continue;
        }
        let uptime_preserved = match (ap.uptime_sec, ap.last_uptime_sec) {
            (Some(u), Some(prev)) => u >= prev,
            (Some(_), None) => true,
            _ => false,
        };

        // Tier B / no-blackbox recovery fallback (SNMP sysUpTime proved AP did not reboot during outage)
        if ap.blackbox_replay.is_empty() {
            if ap.tier != "A" && ap.agent_ver == 0 && uptime_preserved {
                if let Some(off_ts) = ap.offline_since_sec {
                    if (now_epoch - off_ts) >= 45 {
                        let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
                        let bid = topo.ap_to_box.get(&ap.ip).cloned();
                        let gkey = bid.clone().unwrap_or_else(|| br.clone());
                        verdicts.push(Verdict {
                            fault_code: "SW_FROZEN_OR_UPLINK".into(),
                            module_id: "M2_SWITCH".into(),
                            severity: "WARNING".into(),
                            scope: "SWITCH".into(),
                            target_id: format!("{}:{}", gkey, ap.ip),
                            confidence: 75,
                            evidence: json!({"source": "snmp_uptime_fallback", "uptime_preserved": true}),
                            action: "عاد الأكسس للاتصال دون إعادة تشغيل (ثبت بـ sysUpTime) — افحص السويتش أو سلك الداتا.".into(),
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
                    action: "سويتش الصندوق طفى أو تلف شاحنه بينما بقيت كهرباء الأكسسات سليمة — افحص محول السويتش.".into(),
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
                    action: "الأكسس لم يطفَ — افحص كابل الداتا (RJ45) أو منفذ السويتش الخاص بهذا الأكسس.".into(),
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
                    action: "سويتش الصندوق سليم — افحص كابل الداتا الرئيسي (Uplink) القادم من الصندوق الأعلى.".into(),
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
                    action: "تجمّد السويتش في هذا الصندوق (Switch Freeze) — أعد تشغيل السويتش أو استبدله.".into(),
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
                    action: "اشتباه تجمّد سويتش الصندوق أو قطع كابل الـ Uplink القادم إليه.".into(),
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

/// M3_FACTORY_RESET v2: Rogue DHCP + Neighbor default-identity + Silent bridge_host/ssh_key + Config Tamper
pub fn evaluate_m3_factory_reset(
    now_epoch: i64,
    aps: &HashMap<String, ApDiagState>,
    topo: &TopologyTree,
    mt: &MtSnapshot,
) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    let mut mac_to_ap_ip: HashMap<String, String> = HashMap::new();
    for ap in aps.values() {
        if let Some(ref m) = ap.mac {
            mac_to_ap_ip.insert(m.to_uppercase(), ap.ip.clone());
        }
    }

    // 1. MikroTik DHCP Alert table -> differentiate known AP (AP_FACTORY_RESET_ROGUE_DHCP) vs unknown external router (ROGUE_DHCP_UNKNOWN)
    for alert in &mt.dhcp_alert {
        if let Some(unknown) = alert.get("unknown-server") {
            let u_up = unknown.trim().to_uppercase();
            if u_up.is_empty() {
                continue;
            }
            let iface = alert.get("interface").cloned().unwrap_or_default();
            if let Some(ap_ip) = mac_to_ap_ip.get(&u_up) {
                verdicts.push(Verdict {
                    fault_code: "AP_FACTORY_RESET_ROGUE_DHCP".into(),
                    module_id: "M3_FACTORY_RESET".into(),
                    severity: "CRITICAL".into(),
                    scope: "AP".into(),
                    target_id: ap_ip.clone(),
                    confidence: 100,
                    evidence: json!({
                        "source": "mikrotik_dhcp_alert",
                        "interface": iface,
                        "unknown_server": unknown,
                        "matched_ap_ip": ap_ip
                    }),
                    action: format!("تفرمت الأكسس ({}) وبدأ يوزع IP وهمي على الفرع {} — افصل بورته وأعد برمجته فوراً.", ap_ip, iface),
                    branch: Some(iface),
                    box_id: topo.ap_to_box.get(ap_ip).cloned(),
                    dashboard_only: false,
                    suppressed_by: None,
                });
            } else {
                verdicts.push(Verdict {
                    fault_code: "ROGUE_DHCP_UNKNOWN".into(),
                    module_id: "M3_FACTORY_RESET".into(),
                    severity: "CRITICAL".into(),
                    scope: "SWITCH".into(),
                    target_id: unknown.clone(),
                    confidence: 95,
                    evidence: json!({
                        "source": "mikrotik_dhcp_alert",
                        "interface": iface,
                        "unknown_server": unknown
                    }),
                    action: format!("جهاز خارجي غير مسجل ({}) يوزع IP وهمي على الفرع {} (غالباً راوتر مشترك مشبوك خطأ).", unknown, iface),
                    branch: if iface.is_empty() { None } else { Some(iface) },
                    box_id: None,
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        }
    }

    // 2. Check offline APs for Neighbor factory identity or Silent MAC aging / SSH host-key change
    let mut bhost_macs: HashSet<String> = HashSet::new();
    for bh in &mt.bridge_host {
        if let Some(m) = bh.get("mac-address") {
            bhost_macs.insert(m.trim().to_uppercase());
        }
    }

    for ap in aps.values() {
        let br = topo.branch_of(&ap.ip, ap.bridge_port.as_deref());
        let bid = topo.ap_to_box.get(&ap.ip).cloned();

        if !ap.alive {
            let off_sec = ap.offline_since_sec.map(|t| now_epoch - t).unwrap_or(0);
            if let Some(ref ap_mac) = ap.mac {
                let ap_mac_up = ap_mac.to_uppercase();
                // 2a. Neighbor factory reset detection (Layer 2 LLDP/MNDP)
                if let Some(nb) = mt.neighbor.iter().find(|n| {
                    n.get("mac-address").map(|m| m.trim().to_uppercase()) == Some(ap_mac_up.clone())
                }) {
                    let nb_ip = nb.get("address").map(|s| s.as_str()).unwrap_or("");
                    let nb_id = nb.get("identity").map(|s| s.as_str()).unwrap_or("");
                    let id_low = nb_id.to_lowercase();
                    if nb_ip == "192.168.1.1"
                        || nb_ip == "192.168.88.1"
                        || nb_ip != ap.ip
                        || id_low.contains("openwrt")
                        || id_low.contains("x-wrt")
                    {
                        verdicts.push(Verdict {
                            fault_code: "AP_RESET_NEIGHBOR".into(),
                            module_id: "M3_FACTORY_RESET".into(),
                            severity: "CRITICAL".into(),
                            scope: "AP".into(),
                            target_id: ap.ip.clone(),
                            confidence: 98,
                            evidence: json!({
                                "neighbor_ip": nb_ip,
                                "neighbor_identity": nb_id,
                                "mac": ap_mac_up
                            }),
                            action: format!("ظهر الأكسس في جيران الشبكة (Neighbor) بإعدادات المصنع ({} / {}) — أعد برمجته.", nb_ip, nb_id),
                            branch: Some(br.clone()),
                            box_id: bid.clone(),
                            dashboard_only: false,
                            suppressed_by: None,
                        });
                        continue;
                    }
                }

                // 2b. Silent factory reset (>180s offline while MAC stays alive in bridge_host)
                if off_sec >= 180 && bhost_macs.contains(&ap_mac_up) {
                    verdicts.push(Verdict {
                        fault_code: "AP_RESET_SILENT".into(),
                        module_id: "M3_FACTORY_RESET".into(),
                        severity: "WARNING".into(),
                        scope: "AP".into(),
                        target_id: ap.ip.clone(),
                        confidence: 90,
                        evidence: json!({
                            "offline_sec": off_sec,
                            "mac_alive_in_bridge_host": true,
                            "mac": ap_mac_up
                        }),
                        action: "انقطع IP الأكسس منذ >3 دقائق بينما ما زال الـ MAC الخاص به حياً في السويتش — اشتباه قوي بفرمتة صامتة.".into(),
                        branch: Some(br.clone()),
                        box_id: bid.clone(),
                        dashboard_only: false,
                        suppressed_by: None,
                    });
                }
            }
            continue;
        }

        // 3. Online AP direct checks (DHCP active, SSH host-key drift, config hash tamper)
        if ap.dhcp_server_active {
            if ap.baseline_cfg_hash.is_none() {
                verdicts.push(Verdict {
                    fault_code: "AP_DHCP_ENABLED_ON_INSTALL".into(),
                    module_id: "M3_FACTORY_RESET".into(),
                    severity: "CRITICAL".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 100,
                    evidence: json!({"dhcp_server_active": true, "baseline_rejected": true}),
                    action: "خطأ إعداد: سيرفر DHCP مفعّل على هذا الأكسس — أغلقه قبل اعتماده كمرجع سليم.".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: false,
                    suppressed_by: None,
                });
            } else {
                verdicts.push(Verdict {
                    fault_code: "AP_FACTORY_RESET_ROGUE_DHCP".into(),
                    module_id: "M3_FACTORY_RESET".into(),
                    severity: "CRITICAL".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 100,
                    evidence: json!({"dhcp_server_active": true}),
                    action: "سيرفر DHCP نشط داخل الأكسس — أوقف dnsmasq DHCP على هذا الأكسس فوراً.".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
        } else if let (Some(base_sk), Some(cur_sk)) = (&ap.baseline_ssh_host_key_hash, &ap.ssh_host_key_hash) {
            if base_sk != cur_sk {
                verdicts.push(Verdict {
                    fault_code: "AP_RESET_SILENT".into(),
                    module_id: "M3_FACTORY_RESET".into(),
                    severity: "CRITICAL".into(),
                    scope: "AP".into(),
                    target_id: ap.ip.clone(),
                    confidence: 92,
                    evidence: json!({"ssh_host_key_changed": true}),
                    action: "تغيّر مفتاح هوية الأكسس (SSH Host Key) مقارنة بالمرجع — الأكسس تفرمت أو استُبدل.".into(),
                    branch: Some(br.clone()),
                    box_id: bid.clone(),
                    dashboard_only: false,
                    suppressed_by: None,
                });
            }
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
                    action: "تغيّرت إعدادات الأكسس عن البصمة المرجعية — راجع الإعدادات أو اضغط «اعتماد المرجع».".into(),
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
