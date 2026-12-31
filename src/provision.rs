use crate::config::AppConfig;
use crate::db::{CredGroup, Db};
use crate::packs::{classify_device_group, match_platform};
use crate::snmp;
use crate::ssh::{
    build_universal_ssh_patch_tgz_ex, generate_ephemeral_ed25519, match_shadow_in_backup,
    EphemeralSshKey, SshConn, EPHEM_KEY_MARKER,
};
use crate::ubus;
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub fn parse_sections(raw_out: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut cur: Option<String> = None;
    let mut buf: Vec<String> = Vec::new();
    for line in raw_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("===SEC:") && trimmed.ends_with("===") {
            if let Some(prev) = cur.take() {
                map.insert(prev, buf.join("\n"));
            }
            let name = trimmed
                .trim_start_matches("===SEC:")
                .trim_end_matches("===")
                .trim()
                .to_string();
            cur = Some(name);
            buf.clear();
        } else if cur.is_some() {
            buf.push(line.to_string());
        }
    }
    if let Some(prev) = cur {
        map.insert(prev, buf.join("\n"));
    }
    map
}

pub fn grab_kv(text: &str, key: &str) -> String {
    let prefix = format!("{}=", key);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            return rest.trim().to_string();
        }
    }
    String::new()
}

pub fn sanitize_secrets(text: &str) -> String {
    let re = Regex::new(r"(?i)(\.(?:key|password|secret|preshared_key|auth_secret|acct_secret|dae_secret|dpass|pass|token)\s*=\s*)(.+)$").ok();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(ref r) = re {
            if let Some(caps) = r.captures(line) {
                out.push(format!("{}'***'", &caps[1]));
                continue;
            }
        }
        out.push(line.to_string());
    }
    out.join("\n")
}

pub fn parse_iwinfo_blocks(text: &str) -> Vec<Value> {
    let mut blocks = Vec::new();
    let mut cur: Option<serde_json::Map<String, Value>> = None;

    let push_cur = |blocks: &mut Vec<Value>, cur: &mut Option<serde_json::Map<String, Value>>| {
        if let Some(m) = cur.take() {
            blocks.push(Value::Object(m));
        }
    };

    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if !raw.starts_with(' ') && !raw.starts_with('\t') && line.contains("ESSID:") {
            push_cur(&mut blocks, &mut cur);
            let mut m = serde_json::Map::new();
            let iface = line.split_whitespace().next().unwrap_or("").to_string();
            let essid = line
                .split("ESSID:")
                .nth(1)
                .map(|s| s.trim().trim_matches('"').to_string())
                .unwrap_or_default();
            m.insert("iface".into(), json!(iface));
            m.insert("essid".into(), json!(essid));
            cur = Some(m);
        } else if let Some(ref mut m) = cur {
            let t = line.trim();
            if let Some(rest) = t.split("Mode:").nth(1) {
                let mode = rest.split_whitespace().next().unwrap_or("").to_string();
                m.insert("mode".into(), json!(mode));
            }
            if let Some(rest) = t.split("Channel:").nth(1) {
                let ch = rest.split_whitespace().next().unwrap_or("");
                if let Ok(n) = ch.parse::<i64>() {
                    m.insert("channel".into(), json!(n));
                } else {
                    m.insert("channel".into(), json!(ch));
                }
            }
            if let Some(rest) = t.split('(').nth(1) {
                if rest.contains("GHz") {
                    let freq = rest.split(')').next().unwrap_or("").trim().to_string();
                    m.insert("freq".into(), json!(freq));
                }
            }
            if let Some(rest) = t.split("Tx-Power:").nth(1) {
                let tx = rest.split_whitespace().next().unwrap_or("");
                if let Ok(n) = tx.parse::<i64>() {
                    m.insert("txpower".into(), json!(n));
                }
            }
            if let Some(rest) = t.split("Noise:").nth(1) {
                let ns = rest.split_whitespace().next().unwrap_or("");
                if let Ok(n) = ns.parse::<i64>() {
                    m.insert("noise".into(), json!(n));
                }
            }
            if let Some(rest) = t.split("HT Mode:").nth(1) {
                let ht = rest.split_whitespace().next().unwrap_or("").to_string();
                m.insert("htmode".into(), json!(ht));
            }
            if let Some(rest) = t.split("Access Point:").nth(1) {
                let bssid = rest.split_whitespace().next().unwrap_or("").to_string();
                m.insert("bssid".into(), json!(bssid));
            }
        }
    }
    push_cur(&mut blocks, &mut cur);
    blocks
}

pub fn parse_survey_and_stations(text: &str) -> HashMap<String, Value> {
    let mut result = HashMap::new();
    let mut cur_if = String::new();
    let mut in_sta = false;

    let mut active_ms = 0f64;
    let mut busy_ms = 0f64;
    let mut cli_count = 0i64;
    let mut signals: Vec<i64> = Vec::new();
    let mut tx_retries = 0i64;
    let mut tx_failed = 0i64;
    let mut rx_drop = 0i64;

    let flush = |res: &mut HashMap<String, Value>,
                 iface: &str,
                 act: f64,
                 bsy: f64,
                 cnt: i64,
                 sigs: &[i64],
                 ret: i64,
                 fail: i64,
                 rxd: i64| {
        if iface.is_empty() {
            return;
        }
        let busy_pct = if act > 0.0 {
            Some(((bsy * 100.0) / act * 10.0).round() / 10.0)
        } else {
            None
        };
        let avg_sig = if !sigs.is_empty() {
            Some(sigs.iter().sum::<i64>() / sigs.len() as i64)
        } else {
            None
        };
        let worst_sig = sigs.iter().copied().min();
        res.insert(
            iface.to_string(),
            json!({
                "busy_pct": busy_pct,
                "clients": cnt,
                "avg_signal": avg_sig,
                "worst_signal": worst_sig,
                "tx_retries": ret,
                "tx_failed": fail,
                "rx_drop_misc": rxd,
            }),
        );
    };

    for raw in text.lines() {
        let t = raw.trim();
        if t.starts_with("---IF:") && t.ends_with("---") {
            flush(
                &mut result,
                &cur_if,
                active_ms,
                busy_ms,
                cli_count,
                &signals,
                tx_retries,
                tx_failed,
                rx_drop,
            );
            cur_if = t.trim_start_matches("---IF:").trim_end_matches("---").to_string();
            in_sta = false;
            active_ms = 0.0;
            busy_ms = 0.0;
            cli_count = 0;
            signals.clear();
            tx_retries = 0;
            tx_failed = 0;
            rx_drop = 0;
        } else if t.starts_with("---STA:") && t.ends_with("---") {
            in_sta = true;
        } else if !in_sta {
            if t.contains("active time:") {
                if let Some(n) = t.split_whitespace().rev().nth(1).and_then(|s| s.parse::<f64>().ok()) {
                    active_ms = n;
                }
            } else if t.contains("busy time:") {
                if let Some(n) = t.split_whitespace().rev().nth(1).and_then(|s| s.parse::<f64>().ok()) {
                    busy_ms = n;
                }
            }
        } else if t.starts_with("Station ") {
            cli_count += 1;
        } else if t.starts_with("signal:") || t.starts_with("signal avg:") {
            if let Some(n) = t.split(':').nth(1).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse::<i64>().ok()) {
                signals.push(n);
            }
        } else if t.starts_with("tx retries:") {
            if let Some(n) = t.split(':').nth(1).and_then(|s| s.trim().parse::<i64>().ok()) {
                tx_retries += n;
            }
        } else if t.starts_with("tx failed:") {
            if let Some(n) = t.split(':').nth(1).and_then(|s| s.trim().parse::<i64>().ok()) {
                tx_failed += n;
            }
        } else if t.starts_with("rx drop misc:") {
            if let Some(n) = t.split(':').nth(1).and_then(|s| s.trim().parse::<i64>().ok()) {
                rx_drop += n;
            }
        }
    }
    flush(
        &mut result,
        &cur_if,
        active_ms,
        busy_ms,
        cli_count,
        &signals,
        tx_retries,
        tx_failed,
        rx_drop,
    );
    result
}

fn freq_to_channel(freq_mhz: i64) -> Option<i64> {
    if (2412..=2472).contains(&freq_mhz) {
        Some((freq_mhz - 2407) / 5)
    } else if freq_mhz == 2484 {
        Some(14)
    } else if (5180..=5885).contains(&freq_mhz) {
        Some((freq_mhz - 5000) / 5)
    } else {
        None
    }
}

pub fn parse_scan_and_all_survey(scan_text: &str) -> (Vec<Value>, HashMap<i64, Value>) {
    let mut neighbors = Vec::new();
    let mut survey_by_ch: HashMap<i64, Value> = HashMap::new();
    let mut mode = "";
    let mut cur_freq = 0i64;
    let mut cur_noise: Option<i64> = None;
    let mut cur_act = 0f64;
    let mut cur_bsy = 0f64;

    let flush_sv = |map: &mut HashMap<i64, Value>, f: i64, n: Option<i64>, a: f64, b: f64| {
        if let Some(ch) = freq_to_channel(f) {
            if a > 0.0 || n.is_some() {
                let busy = if a > 0.0 {
                    Some(((b * 100.0) / a * 10.0).round() / 10.0)
                } else {
                    None
                };
                map.insert(ch, json!({"channel": ch, "noise": n, "busy_pct": busy}));
            }
        }
    };

    for raw in scan_text.lines() {
        let t = raw.trim();
        if t.starts_with("---SCAN:") {
            flush_sv(&mut survey_by_ch, cur_freq, cur_noise, cur_act, cur_bsy);
            mode = "scan";
            cur_freq = 0;
            continue;
        } else if t.starts_with("---ALLSURVEY:") {
            flush_sv(&mut survey_by_ch, cur_freq, cur_noise, cur_act, cur_bsy);
            mode = "survey";
            cur_freq = 0;
            cur_noise = None;
            cur_act = 0.0;
            cur_bsy = 0.0;
            continue;
        }
        if mode == "scan" {
            let pts: Vec<&str> = t.splitn(4, '|').collect();
            if pts.len() >= 3 {
                if let Ok(ch) = pts[0].trim().parse::<i64>() {
                    let sig = pts[1].trim().parse::<i64>().unwrap_or(-90);
                    let wid = pts[2].trim();
                    let ess = pts.get(3).copied().unwrap_or("").trim();
                    neighbors.push(json!({"channel": ch, "signal": sig, "width": wid, "essid": ess}));
                }
            }
        } else if mode == "survey" {
            if t.starts_with("frequency:") {
                flush_sv(&mut survey_by_ch, cur_freq, cur_noise, cur_act, cur_bsy);
                cur_freq = t.split(':').nth(1).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse().ok()).unwrap_or(0);
                cur_noise = None;
                cur_act = 0.0;
                cur_bsy = 0.0;
            } else if t.starts_with("noise:") {
                cur_noise = t.split(':').nth(1).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse().ok());
            } else if t.contains("active time:") {
                cur_act = t.split_whitespace().rev().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
            } else if t.contains("busy time:") {
                cur_bsy = t.split_whitespace().rev().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
            }
        }
    }
    flush_sv(&mut survey_by_ch, cur_freq, cur_noise, cur_act, cur_bsy);
    (neighbors, survey_by_ch)
}

pub fn score_rf_channels(
    neighbors: &[Value],
    all_survey: &HashMap<i64, Value>,
    family_key: &str,
) -> Value {
    if neighbors.is_empty() && all_survey.is_empty() {
        return json!({"has_scan": false});
    }

    let mut scores_2g = Vec::new();
    for ch in [1i64, 6, 11] {
        let mut ap_cnt = 0i64;
        let mut penalty = 0.0f64;
        for nb in neighbors {
            let nch = nb.get("channel").and_then(|v| v.as_i64()).unwrap_or(0);
            if !(1..=14).contains(&nch) {
                continue;
            }
            let diff = (nch - ch).abs();
            let sig = nb.get("signal").and_then(|v| v.as_i64()).unwrap_or(-90);
            if diff == 0 {
                ap_cnt += 1;
                penalty += ((sig + 95).max(5)) as f64 * 1.4;
            } else if diff <= 3 {
                penalty += ((sig + 95).max(3)) as f64 * 0.7;
            }
        }
        let sv = all_survey.get(&ch);
        let busy = sv.and_then(|v| v.get("busy_pct")).and_then(|v| v.as_f64());
        let noise = sv.and_then(|v| v.get("noise")).and_then(|v| v.as_i64());
        if let Some(b) = busy {
            penalty += b * 1.5;
        }
        if let Some(n) = noise {
            if n > -95 {
                penalty += ((n + 95) as f64) * 2.0;
            }
        }
        let q = (100.0 - (penalty / 2.2).min(95.0)).round() as i64;
        scores_2g.push(json!({
            "channel": ch,
            "ap_count": ap_cnt,
            "busy_pct": busy,
            "noise": noise,
            "quality_pct": q,
            "penalty": (penalty * 10.0).round() / 10.0,
        }));
    }
    scores_2g.sort_by(|a, b| {
        b.get("quality_pct").and_then(|v| v.as_i64()).unwrap_or(0)
            .cmp(&a.get("quality_pct").and_then(|v| v.as_i64()).unwrap_or(0))
    });

    let ch5_pool: Vec<(i64, &str)> = if family_key == "kt_malaki" {
        vec![(149, "149+153 (30dBm)"), (157, "157+161 (30dBm)")]
    } else {
        vec![
            (36, "36+40"),
            (44, "44+48"),
            (149, "149+153"),
            (157, "157+161"),
        ]
    };
    let mut scores_5g = Vec::new();
    for (ch, pair_lbl) in ch5_pool {
        let mut ap_cnt = 0i64;
        let mut penalty = 0.0f64;
        for nb in neighbors {
            let nch = nb.get("channel").and_then(|v| v.as_i64()).unwrap_or(0);
            if nch <= 14 {
                continue;
            }
            if (nch - ch).abs() <= 4 {
                ap_cnt += 1;
                let sig = nb.get("signal").and_then(|v| v.as_i64()).unwrap_or(-90);
                penalty += ((sig + 95).max(5)) as f64 * 1.2;
            }
        }
        let busy = all_survey.get(&ch).and_then(|v| v.get("busy_pct")).and_then(|v| v.as_f64());
        if let Some(b) = busy {
            penalty += b * 1.5;
        }
        let q = (100.0 - (penalty / 2.0).min(95.0)).round() as i64;
        scores_5g.push(json!({
            "channel": ch,
            "pair": pair_lbl,
            "ap_count": ap_cnt,
            "busy_pct": busy,
            "quality_pct": q,
            "penalty": (penalty * 10.0).round() / 10.0,
        }));
    }
    scores_5g.sort_by(|a, b| {
        b.get("quality_pct").and_then(|v| v.as_i64()).unwrap_or(0)
            .cmp(&a.get("quality_pct").and_then(|v| v.as_i64()).unwrap_or(0))
    });

    let best_2g = scores_2g.first().and_then(|x| x.get("channel")).and_then(|v| v.as_i64());
    let best_5g = scores_5g.first().and_then(|x| x.get("channel")).and_then(|v| v.as_i64());
    json!({
        "has_scan": true,
        "best_2g": best_2g,
        "best_5g": best_5g,
        "scores_2g": scores_2g,
        "scores_5g": scores_5g,
    })
}

async fn read_board_via_ssh(
    ip: &str,
    creds: &[CredGroup],
    ephem: Option<&EphemeralSshKey>,
) -> Option<(Value, String)> {
    let conn = SshConn::connect(ip, creds, 8, false, true, ephem).await.ok()?;
    let lbl = conn.auth_label.clone();
    let script = r#"
ubus call system board 2>/dev/null || true
echo "===OVL==="
df -k /overlay 2>/dev/null | tail -n 1
echo "===BINS==="
[ -x /usr/sbin/dropbear ] && echo "DB=1" || echo "DB=0"
[ -x /usr/sbin/snmpd ] && echo "SNMPD=1" || echo "SNMPD=0"
[ -x /usr/bin/alqanas_stats.sh ] && echo "STATS=1" || echo "STATS=0"
"#;
    let res = conn.exec_script(script, 12).await;
    conn.close().await;
    let (_, out, _) = res.ok()?;
    let board_part = out.split("===OVL===").next().unwrap_or("").trim();
    let board: Value = serde_json::from_str(board_part).ok()?;
    let ovl_part = out
        .split("===OVL===")
        .nth(1)
        .and_then(|s| s.split("===BINS===").next())
        .unwrap_or("");
    let ovl_kb = ovl_part
        .split_whitespace()
        .nth(3)
        .and_then(|s| s.parse::<i64>().ok());
    let bins = out.split("===BINS===").nth(1).unwrap_or("");
    Some((
        json!({
            "board": board,
            "overlay_free_kb": ovl_kb,
            "has_dropbear": if bins.contains("DB=1") { 1 } else { 0 },
            "has_snmpd": if bins.contains("SNMPD=1") { 1 } else { 0 },
            "has_stats": if bins.contains("STATS=1") { 1 } else { 0 },
        }),
        format!("ssh({})", lbl),
    ))
}

/// Stage 1A: Read-only discovery & 8-platform classification + TP-Link MIB-II/Stock probe.
pub async fn inspect_single_ap(
    cfg: &AppConfig,
    ip: &str,
    creds: &[CredGroup],
    community: &str,
    wake_timeout: u64,
    stop_flag: Option<&AtomicBool>,
) -> Option<Value> {
    let (alive, rtt, tries) = snmp::wake_host(ip, wake_timeout, stop_flag).await;
    if stop_flag.map(|f| f.load(std::sync::atomic::Ordering::SeqCst)).unwrap_or(false) {
        return None;
    }
    if !alive {
        return Some(json!({"ip": ip, "status": "empty", "last_note": "لا يوجد رد على الـ Ping"}));
    }

    let ssh_banner = ubus::check_ssh_banner(ip, 3000, 1).await;
    let ssh_open = if !ssh_banner.is_empty() { 1 } else { 0 };
    let http_open = ubus::tcp_open(ip, 80, 3500, 2).await;

    let mut sid: Option<String> = None;
    let mut auth_label = String::new();
    let mut is_openwrt = false;
    let mut info: Option<Value> = None;
    let mut overlay_free_kb: Option<i64> = None;
    let mut has_dropbear = 0i64;
    let mut has_snmpd = 0i64;
    let mut has_stats = 0i64;
    let mut can_bkp = 0i64;
    let mut can_upl = 0i64;
    let mut strategy_used = String::new();

    if http_open {
        let (s_opt, a_lbl, ow) = ubus::login_ubus(ip, creds, false).await;
        sid = s_opt;
        auth_label = a_lbl;
        is_openwrt = ow;
        if let Some(ref s) = sid {
            if let Ok(br) = ubus::ubus_call(ip, s, "system", "board", json!({}), 5000).await {
                if br.get(0).and_then(|v| v.as_i64()) == Some(0) {
                    info = br.get(1).cloned();
                    strategy_used = "ubus".to_string();
                    for (path, dst) in [
                        ("/usr/sbin/dropbear", &mut has_dropbear),
                        ("/usr/sbin/snmpd", &mut has_snmpd),
                        ("/usr/bin/alqanas_stats.sh", &mut has_stats),
                    ] {
                        if let Ok(r) = ubus::ubus_call(ip, s, "file", "stat", json!({"path": path}), 3500).await {
                            *dst = if r.get(0).and_then(|v| v.as_i64()) == Some(0) { 1 } else { 0 };
                        }
                    }
                    if let Ok(r) = ubus::ubus_call(ip, s, "session", "access", json!({"scope": "cgi-io", "object": "backup", "function": "read"}), 3500).await {
                        if r.get(0).and_then(|v| v.as_i64()) == Some(0) && r.get(1).and_then(|v| v.get("access")).and_then(|v| v.as_bool()) == Some(true) {
                            can_bkp = 1;
                        }
                    }
                    if let Ok(r) = ubus::ubus_call(ip, s, "session", "access", json!({"scope": "cgi-io", "object": "upload", "function": "write"}), 3500).await {
                        if r.get(0).and_then(|v| v.as_i64()) == Some(0) && r.get(1).and_then(|v| v.get("access")).and_then(|v| v.as_bool()) == Some(true) {
                            can_upl = 1;
                        }
                    }
                    if let Ok(df_r) = ubus::ubus_call(ip, s, "file", "exec", json!({"command": "/bin/df", "params": ["-k", "/overlay"]}), 4500).await {
                        if let Some(out) = df_r.get(1).and_then(|v| v.get("stdout")).and_then(|v| v.as_str()) {
                            for ln in out.lines() {
                                if ln.contains("/overlay") {
                                    overlay_free_kb = ln.split_whitespace().nth(3).and_then(|x| x.parse::<i64>().ok());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if info.is_none() && ssh_open == 1 {
        if let Some((probe, slbl)) = read_board_via_ssh(ip, creds, None).await {
            info = probe.get("board").cloned();
            overlay_free_kb = probe.get("overlay_free_kb").and_then(|v| v.as_i64());
            has_dropbear = probe.get("has_dropbear").and_then(|v| v.as_i64()).unwrap_or(1);
            has_snmpd = probe.get("has_snmpd").and_then(|v| v.as_i64()).unwrap_or(0);
            has_stats = probe.get("has_stats").and_then(|v| v.as_i64()).unwrap_or(0);
            if auth_label.is_empty() {
                auth_label = slbl;
            }
            is_openwrt = true;
            strategy_used = "ssh_direct".to_string();
        }
    }

    if info.is_none() {
        let sysd = snmp::check_snmp_sysdescr(ip, community).await;
        let wa801 = if http_open {
            ubus::check_tplink_wa801n_http(ip).await
        } else {
            json!({"matched": false})
        };
        let is_wa801 = wa801.get("matched").and_then(|v| v.as_bool()) == Some(true)
            || sysd.to_lowercase().contains("wa801n")
            || (sysd.to_lowercase().contains("build 200116")
                && !sysd.to_lowercase().contains("linux")
                && !sysd.to_lowercase().contains("openwrt"));

        if is_wa801 {
            let grp = classify_device_group("TP-Link TL-WA801N", "", &sysd, "", "TL-WA801N", "");
            let (comp_flag, comp_note, hn, note) = if !sysd.is_empty() {
                let comp = ubus::check_tplink_compliance(ip, community, &sysd).await;
                let ok_c = comp.get("compliant").and_then(|v| v.as_bool()) == Some(true);
                let mm = comp
                    .get("mismatches")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" | "))
                    .unwrap_or_default();
                let sn = comp
                    .get("values")
                    .and_then(|v| v.get("sysName"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                (
                    if ok_c { 1 } else { 0 },
                    mm,
                    sn,
                    "متصل ومُراقب ✓".to_string(),
                )
            } else {
                (
                    0,
                    "SNMP غير مفعّل — فعّله يدوياً من System Tools > SNMP Settings".to_string(),
                    String::new(),
                    "TP-Link TL-WA801N (سوفت الوكالة) — SNMP غير مفعّل".to_string(),
                )
            };
            return Some(json!({
                "ip": ip,
                "status": "other_device",
                "hostname": hn,
                "model": "TP-Link TL-WA801N",
                "release_desc": if sysd.is_empty() { "Stock Firmware" } else { &sysd },
                "family": "TP-Link TL-WA801N",
                "model_group": grp.model_group,
                "fw_subgroup": grp.fw_subgroup,
                "ssh_open": 0,
                "has_snmpd": if !sysd.is_empty() { 1 } else { 0 },
                "ping_ms": rtt,
                "snmp_raw": sysd,
                "http_info": "TP-Link TL-WA801N Stock",
                "auth_status": if !sysd.is_empty() { "snmp_mib2" } else { "manual_snmp_needed" },
                "strategy_used": "stock_mib2",
                "tplink_compliant": comp_flag,
                "tplink_compliance_note": comp_note,
                "last_note": note,
            }));
        }

        if !http_open {
            let ag_probe = snmp::poll_alqanas_agent(ip, community, 550).await;
            let snmp_raw = if let Some(ref ag) = ag_probe {
                format!("alqanas_agent_v{}", ag.get("agent_ver").and_then(|v| v.as_i64()).unwrap_or(2))
            } else if ssh_open == 1 || !sysd.is_empty() {
                snmp::check_snmp_alqanas(ip, community).await
            } else {
                String::new()
            };
            let note = format!(
                "Ping={:.1}ms ({}s) | HTTP مغلق{}{}",
                rtt.unwrap_or(0.0),
                tries,
                if ssh_open == 1 { format!(" | SSH ({})", ssh_banner) } else { String::new() },
                if !sysd.is_empty() { format!(" | SNMP: {}", sysd) } else if ag_probe.is_some() { " | وكيل مراقبة UDP نشط".to_string() } else { String::new() }
            );
            return Some(json!({
                "ip": ip,
                "status": "other_device",
                "ssh_open": ssh_open,
                "ping_ms": rtt,
                "has_snmpd": if ag_probe.is_some() || !snmp_raw.is_empty() || !sysd.is_empty() { 1 } else { 0 },
                "agent_ver": ag_probe.as_ref().and_then(|a| a.get("agent_ver")).and_then(|v| v.as_i64()).unwrap_or(0),
                "snmp_raw": if snmp_raw.is_empty() { &sysd } else { &snmp_raw },
                "http_info": if sysd.is_empty() { "HTTP:80 closed" } else { &sysd },
                "last_note": note,
            }));
        }

        let fp = ubus::probe_http_fingerprint(ip).await;
        let vendor = fp.get("vendor").and_then(|v| v.as_str()).unwrap_or("");
        let title = fp.get("title").and_then(|v| v.as_str()).unwrap_or("");
        let srv = fp.get("server").and_then(|v| v.as_str()).unwrap_or("");
        let fp_is_ow = fp.get("is_openwrt").and_then(|v| v.as_bool()) == Some(true);
        let fp_str = [vendor, title, srv]
            .iter()
            .filter(|s| !s.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" | ");
        let fp_str = if fp_str.is_empty() {
            format!("HTTP {}", fp.get("status").and_then(|v| v.as_i64()).unwrap_or(0))
        } else {
            fp_str
        };

        let (status, note) = if is_openwrt || fp_is_ow {
            (
                "auth_failed",
                format!("جهاز OpenWrt لم تطابق معه كلمات المرور — متروك دون لمس ({})", fp_str),
            )
        } else {
            (
                "other_device",
                format!("جهاز غير OpenWrt — قراءة فقط دون لمس ({})", fp_str),
            )
        };
        let ag_probe = snmp::poll_alqanas_agent(ip, community, 550).await;
        let ag_ver = ag_probe.as_ref().and_then(|a| a.get("agent_ver")).and_then(|v| v.as_i64()).unwrap_or(0);
        let has_mon = if ag_probe.is_some() || !sysd.is_empty() { 1 } else { 0 };
        let grp = classify_device_group(vendor, "", "", "", &fp_str, "");
        return Some(json!({
            "ip": ip,
            "status": status,
            "model": vendor,
            "model_group": grp.model_group,
            "fw_subgroup": grp.fw_subgroup,
            "ssh_open": ssh_open,
            "ping_ms": rtt,
            "snmp_raw": if ag_ver > 0 { format!("alqanas_agent_v{}", ag_ver) } else { sysd },
            "has_snmpd": has_mon,
            "agent_ver": ag_ver,
            "http_info": fp_str,
            "auth_status": if status == "auth_failed" { "failed" } else { "readonly_probe" },
            "last_note": note,
        }));
    }

    // OpenWrt device identified via ubus or SSH
    let bobj = info.unwrap_or_else(|| json!({}));
    let rel = bobj.get("release").cloned().unwrap_or_else(|| json!({}));
    let hostname = bobj.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
    let model = bobj.get("model").and_then(|v| v.as_str()).unwrap_or("");
    let board_name = bobj.get("board_name").and_then(|v| v.as_str()).unwrap_or("");
    let kernel = bobj.get("kernel").and_then(|v| v.as_str()).unwrap_or("");
    let desc = rel.get("description").and_then(|v| v.as_str()).unwrap_or("");
    let distribution = rel.get("distribution").and_then(|v| v.as_str()).unwrap_or("");
    let fw_version = rel.get("version").and_then(|v| v.as_str()).unwrap_or("");
    let target = rel.get("target").and_then(|v| v.as_str()).unwrap_or("");

    let (patch_opt, family_opt, spec_opt) =
        match_platform(cfg, board_name, kernel, distribution, fw_version, target, "ssh_snmp");
    let patch_name = patch_opt.unwrap_or_default();
    let patch_exists = if !patch_name.is_empty() && cfg.resolve_patch_path(&patch_name).is_some() {
        1i64
    } else {
        0i64
    };
    let family = family_opt.unwrap_or_default();

    let ag_probe = snmp::poll_alqanas_agent(ip, community, 650).await;
    let ag_ver = ag_probe
        .as_ref()
        .and_then(|a| a.get("agent_ver"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let snmp_raw = if ag_probe.is_some() {
        has_snmpd = 1;
        format!("alqanas_agent_v{}", ag_ver.max(2))
    } else if has_snmpd == 1 || has_stats == 1 {
        snmp::check_snmp_alqanas(ip, community).await
    } else {
        String::new()
    };

    let grp = classify_device_group(model, board_name, desc, kernel, "", distribution);
    let snmp_blocked = spec_opt.as_ref().map(|s| s.snmp_blocked).unwrap_or(false);
    let zero_reb_tar = spec_opt.as_ref().map(|s| s.supports_zero_reboot_ssh_tar).unwrap_or(false);

    let (status, note) = if snmp_blocked {
        if ssh_open == 1 {
            ("provisioned", format!("{} — SSH مفتوح ✓ (SNMP محجوب لضيق الفلاش — مراقبة ubus)", family))
        } else {
            ("ready_to_patch", format!("{} — جاهز لفتح SSH فورياً بدون ريستارت", family))
        }
    } else if patch_name.is_empty() {
        if ag_probe.is_some() {
            ("provisioned", format!("{} — وكيل المراقبة المدمج نشط ✓", if family.is_empty() { board_name } else { &family }))
        } else if ssh_open == 1 {
            ("provisioned", format!("جهاز OpenWrt مرن ({} / {}) — SSH مفتوح وجاهز للفحص واستخراج الشجرة", board_name, kernel))
        } else if sid.is_some() && (has_dropbear == 1 || (can_bkp == 1 && can_upl == 1)) {
            ("ready_to_patch", format!("موديل جديد ({} / {}) — جاهز للفتح المرن واستخراج العتاد", board_name, kernel))
        } else {
            ("unmatched", format!("موديل جديد ({} / {}) — يدعم الفحص المرن عبر ubus", board_name, kernel))
        }
    } else if has_dropbear == 1 && has_snmpd == 1 && (has_stats == 1 || ag_probe.is_some()) {
        ("provisioned", format!("{} — SSH + المراقبة مفعّلان ✓", family))
    } else if ag_probe.is_some() {
        ("provisioned", format!("{} — وكيل المراقبة المدمج نشط ✓", family))
    } else if ssh_open == 1 && zero_reb_tar && patch_exists == 1 {
        ("ready_to_patch", format!("{} — SSH مفتوح وجاهز لتفعيل SNMP بدون ريستارت", family))
    } else if can_bkp == 1 && can_upl == 1 && (patch_exists == 1 || has_dropbear == 1) {
        ("ready_to_patch", format!("{} — جاهز للنسخ الاحتياطي والتفعيل الآمن", family))
    } else {
        ("unmatched", format!("{} — ينقصه صلاحية cgi أو الباتش (bkp={}, upl={}, file={})", family, can_bkp, can_upl, patch_exists))
    };

    Some(json!({
        "ip": ip,
        "status": status,
        "hostname": hostname,
        "model": model,
        "board_name": board_name,
        "kernel": kernel,
        "release_desc": desc,
        "distribution": distribution,
        "fw_version": fw_version,
        "target": target,
        "family": family,
        "patch_name": patch_name,
        "patch_file": patch_name,
        "patch_exists": patch_exists,
        "has_dropbear": has_dropbear,
        "has_snmpd": has_snmpd,
        "agent_ver": ag_ver,
        "has_stats": has_stats,
        "can_backup": can_bkp,
        "can_upload": can_upl,
        "ssh_open": ssh_open,
        "was_ssh_open": ssh_open,
        "overlay_free_kb": overlay_free_kb,
        "strategy_used": strategy_used,
        "auth_status": auth_label,
        "snmp_raw": snmp_raw,
        "ping_ms": rtt,
        "last_note": note,
        "model_group": grp.model_group,
        "fw_subgroup": grp.fw_subgroup,
    }))
}

fn find_static_dropbear_for_target(cfg: &AppConfig, target: &str) -> Option<Vec<u8>> {
    let t = target.to_lowercase();
    let arch_key = if t.contains("ipq") || t.contains("arm") {
        "armv7"
    } else if t.contains("mt7620") || t.contains("mt7621") || t.contains("mipsel") {
        "mipsel"
    } else if t.contains("aarch64") || t.contains("mt79") || t.contains("filogic") {
        "aarch64"
    } else if t.contains("ath79") || t.contains("ar71xx") || t.contains("mips") {
        "mips"
    } else {
        return None;
    };
    let candidate = cfg.patch_dir.join(format!("dropbear-{}", arch_key));
    fs::read(candidate).ok()
}

fn load_agent_by_arch(cfg: &AppConfig, arch_key: &str) -> Option<(String, Vec<u8>)> {
    let name = format!("alqanas-agent-{}", arch_key);
    let candidate = cfg.patch_dir.join(&name);
    fs::read(candidate).ok().map(|b| (name, b))
}

pub fn find_static_agent_for_target(cfg: &AppConfig, target: &str) -> Option<(String, Vec<u8>)> {
    let t = target.to_lowercase();
    let arch_key = if t.contains("ipq") || t.contains("arm") || t.contains("kt9200") {
        "armv7"
    } else if t.contains("mt7620") || t.contains("mt7621") || t.contains("mipsel") {
        "mipsel"
    } else if t.contains("aarch64") || t.contains("mt79") || t.contains("filogic") {
        "aarch64"
    } else if t.contains("ath79") || t.contains("ar71xx") || t.contains("mips") {
        "mips"
    } else {
        return None;
    };
    load_agent_by_arch(cfg, arch_key)
}

type IpkEntryList = Vec<(String, u32, Option<String>, Vec<u8>)>;

/// Extracts `data.tar.gz` entries from an OpenWrt `.ipk` package (`tar.gz`) purely in memory.
fn extract_ipk_data_entries(ipk_bytes: &[u8]) -> Result<IpkEntryList, String> {
    let mut dec = flate2::read::GzDecoder::new(std::io::Cursor::new(ipk_bytes));
    let mut outer = tar::Archive::new(&mut dec);
    let mut data_tgz = Vec::new();
    for ent in outer.entries().map_err(|e| format!("فشل قراءة ipk tar: {}", e))? {
        let Ok(mut e) = ent else { continue };
        let path_s = e.path().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
        if path_s.ends_with("data.tar.gz") {
            e.read_to_end(&mut data_tgz)
                .map_err(|er| format!("فشل قراءة data.tar.gz: {}", er))?;
            break;
        }
    }
    if data_tgz.is_empty() {
        return Err("الحزمة .ipk لا تحتوي على data.tar.gz (تنسيق غير مدعوم)".into());
    }
    let mut dec2 = flate2::read::GzDecoder::new(std::io::Cursor::new(&data_tgz));
    let mut inner = tar::Archive::new(&mut dec2);
    let mut out: IpkEntryList = Vec::new();
    for ent in inner.entries().map_err(|e| format!("فشل قراءة data.tar.gz: {}", e))? {
        let Ok(mut e) = ent else { continue };
        let path_s = e
            .path()
            .map(|p| p.to_string_lossy().trim_start_matches("./").trim_start_matches('/').to_string())
            .unwrap_or_default();
        if path_s.is_empty()
            || path_s == "etc/config/dropbear"
            || path_s == "etc/rc.local"
            || path_s == "etc/dropbear/authorized_keys"
        {
            continue;
        }
        let etype = e.header().entry_type();
        let raw_mode = e.header().mode().unwrap_or(0o644);
        let mode = if path_s == "usr/sbin/dropbear" || path_s == "etc/init.d/dropbear" {
            0o755
        } else {
            raw_mode
        };
        if etype.is_symlink() {
            if let Ok(Some(l)) = e.link_name() {
                out.push((path_s, 0o777, Some(l.to_string_lossy().to_string()), Vec::new()));
            }
        } else if etype.is_file() {
            let mut buf = Vec::new();
            if e.read_to_end(&mut buf).is_ok() {
                out.push((path_s, mode, None, buf));
            }
        }
    }
    if out.is_empty() {
        return Err("لم يتم العثور على ملفات dropbear داخل الحزمة".into());
    }
    Ok(out)
}

/// Strategy L5 OpenWrt `dropbear_*.ipk` fetcher (local cache first, then official OpenWrt feeds + SHA256 verification).
async fn fetch_and_extract_dropbear_ipk(
    cfg: &AppConfig,
    owrt_ver: &str,
    arch: &str,
    real_target: &str,
) -> Result<(IpkEntryList, String), String> {
    let cache_dir = cfg.patch_dir.join("ipk_cache");
    let _ = fs::create_dir_all(&cache_dir);
    let cached_path = cache_dir.join(format!("dropbear_{}_{}.ipk", owrt_ver, arch));
    if let Ok(bytes) = fs::read(&cached_path) {
        if bytes.len() > 10_000 {
            if let Ok(entries) = extract_ipk_data_entries(&bytes) {
                return Ok((entries, format!("cache:{}", cached_path.file_name().unwrap_or_default().to_string_lossy())));
            }
        }
    }

    let ver_s = owrt_ver.to_string();
    let arch_s = arch.to_string();
    let tgt_s = real_target.to_string();
    let dl_res = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, String), String> {
        let mut feeds = Vec::new();
        if !tgt_s.is_empty() {
            feeds.push(format!("https://downloads.openwrt.org/releases/{}/targets/{}/packages", ver_s, tgt_s));
        }
        feeds.push(format!("https://downloads.openwrt.org/releases/{}/packages/{}/base", ver_s, arch_s));

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(6))
            .timeout_read(Duration::from_secs(20))
            .build();
        let mut ipk_url = String::new();
        let mut ipk_file = String::new();
        let mut exp_sha = String::new();
        let mut last_err = String::new();

        for base_url in &feeds {
            let idx_url = format!("{}/Packages.gz", base_url);
            let resp = match agent.get(&idx_url).call() {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("{}: {}", idx_url, e);
                    continue;
                }
            };
            let mut gz_raw = Vec::new();
            if resp.into_reader().take(4 * 1024 * 1024).read_to_end(&mut gz_raw).is_err() {
                continue;
            }
            let mut txt = String::new();
            if flate2::read::GzDecoder::new(std::io::Cursor::new(&gz_raw))
                .read_to_string(&mut txt)
                .is_err()
            {
                continue;
            }
            for block in txt.split("\n\n") {
                let mut pkg = "";
                let mut fname = "";
                let mut sha = "";
                for line in block.lines() {
                    if let Some((k, v)) = line.split_once(": ") {
                        match k.trim() {
                            "Package" => pkg = v.trim(),
                            "Filename" => fname = v.trim(),
                            "SHA256sum" => sha = v.trim(),
                            _ => {}
                        }
                    }
                }
                if pkg == "dropbear" && !fname.is_empty() {
                    ipk_file = fname.to_string();
                    ipk_url = format!("{}/{}", base_url, fname);
                    exp_sha = sha.to_string();
                    break;
                }
            }
            if !ipk_url.is_empty() {
                break;
            }
        }
        if ipk_url.is_empty() {
            return Err(format!("لم يُعثر على dropbear في مستودع OpenWrt ({}/{}; {})", ver_s, arch_s, last_err));
        }
        let resp = agent
            .get(&ipk_url)
            .call()
            .map_err(|e| format!("فشل تنزيل {}: {}", ipk_url, e))?;
        let mut ipk_bytes = Vec::new();
        resp.into_reader()
            .take(4 * 1024 * 1024)
            .read_to_end(&mut ipk_bytes)
            .map_err(|e| format!("خطأ قراءة حزمة {}: {}", ipk_file, e))?;
        if !exp_sha.is_empty() {
            let mut h = Sha256::new();
            h.update(&ipk_bytes);
            let actual = hex::encode(h.finalize());
            if !actual.eq_ignore_ascii_case(&exp_sha) {
                return Err(format!("فشل تطابق SHA256 لحزمة {} ({} != {})", ipk_file, &actual[..12], &exp_sha[..12.min(exp_sha.len())]));
            }
        }
        Ok((ipk_bytes, format!("downloaded:{}", ipk_file)))
    })
    .await
    .map_err(|e| format!("ipk task err: {}", e))??;

    let (ipk_bytes, src_lbl) = dl_res;
    let _ = fs::write(&cached_path, &ipk_bytes);
    let entries = extract_ipk_data_entries(&ipk_bytes)?;
    Ok((entries, src_lbl))
}

fn gzip_bytes_fast(raw: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(raw).ok()?;
    enc.finish().ok()
}

async fn upload_binary_via_printf_octal(
    conn: &SshConn,
    remote_tmp_path: &str,
    raw_bytes: &[u8],
    stop_flag: Option<&AtomicBool>,
    abort_msg: &str,
) -> Result<(), String> {
    let _ = conn.exec_script(&format!("rm -f {}", remote_tmp_path), 10).await;
    let mut line_cmds: Vec<String> = Vec::new();
    for chunk in raw_bytes.chunks(600) {
        let mut s = String::with_capacity(chunk.len() * 3 + 20);
        s.push_str("printf '%b' '");
        for &b in chunk {
            if (0x20..=0x7e).contains(&b) && b != b'\\' && b != b'\'' {
                s.push(b as char);
            } else {
                use std::fmt::Write;
                let _ = write!(s, "\\0{:03o}", b);
            }
        }
        s.push('\'');
        line_cmds.push(s);
    }

    let mut batch = String::with_capacity(8192);
    let mut count_in_batch = 0usize;
    for lcmd in line_cmds {
        if stop_flag.map(|f| f.load(std::sync::atomic::Ordering::SeqCst)).unwrap_or(false) {
            return Err(abort_msg.into());
        }
        if batch.is_empty() {
            batch.push_str("{\n");
        }
        batch.push_str(&lcmd);
        batch.push('\n');
        count_in_batch += 1;
        if batch.len() >= 6000 || count_in_batch >= 3 {
            batch.push_str(&format!("}} >> {}", remote_tmp_path));
            let (code, _, serr) = conn.exec_script(&batch, 25).await?;
            if code != 0 {
                return Err(format!("فشل رفع دفعة ({}): {}", remote_tmp_path, serr));
            }
            batch.clear();
            count_in_batch = 0;
        }
    }
    if !batch.is_empty() {
        batch.push_str(&format!("}} >> {}", remote_tmp_path));
        let (code, _, serr) = conn.exec_script(&batch, 25).await?;
        if code != 0 {
            return Err(format!("فشل رفع دفعة ({}): {}", remote_tmp_path, serr));
        }
    }
    Ok(())
}

async fn upload_and_start_agent_on_conn(
    conn: &SshConn,
    ip: &str,
    agent_bytes: &[u8],
    community: &str,
    gw_ip: &str,
    peer_ip: Option<&str>,
    stop_flag: Option<&AtomicBool>,
    log: &mut (dyn FnMut(&str) + Send),
) -> Result<bool, String> {
    let mut ram_mode = false;
    let mut has_gunzip = false;
    if let Ok((_, probe_out, _)) = conn
        .exec_script(
            "df -k /overlay 2>/dev/null | tail -n 1; (command -v gunzip || command -v zcat) >/dev/null 2>&1 && echo HAS_GUNZIP",
            10,
        )
        .await
    {
        has_gunzip = probe_out.contains("HAS_GUNZIP");
        if let Some(first_line) = probe_out.lines().next() {
            if let Some(free_kb) = first_line.split_whitespace().nth(3).and_then(|s| s.parse::<i64>().ok()) {
                let need_kb = ((agent_bytes.len() as i64) / 1024) + 24;
                if free_kb < need_kb {
                    ram_mode = true;
                    log(&format!("  [{}] مساحة الفلاش ضيقة ({} KB < {} KB) — التحويل للتشغيل في الرام (/tmp)", ip, free_kb, need_kb));
                }
            }
        }
    }

    let bin_dest = if ram_mode { "/tmp/alqanas-agent" } else { "/usr/sbin/alqanas-agent" };
    log(&format!(
        "  [{}] رفع وكيل alqanas-agent الخفيف ({} KB إلى {})...",
        ip,
        agent_bytes.len() / 1024,
        if ram_mode { "الرام /tmp" } else { "الفلاش" }
    ));

    let _ = conn.exec_script("killall awk 2>/dev/null || true; rm -f /tmp/alqanas_agent.b64 /tmp/alqanas_b64.awk /tmp/alqanas_ag.tmp.gz /tmp/alqanas_ag.bin", 10).await;

    let gz_opt = if has_gunzip { gzip_bytes_fast(agent_bytes).filter(|g| g.len() + 256 < agent_bytes.len()) } else { None };
    let used_gz = gz_opt.is_some();
    if let Some(ref gz_bytes) = gz_opt {
        upload_binary_via_printf_octal(
            conn,
            "/tmp/alqanas_ag.tmp.gz",
            gz_bytes,
            stop_flag,
            "تم الإيقاف أثناء رفع alqanas-agent",
        ).await?;
    } else {
        upload_binary_via_printf_octal(
            conn,
            "/tmp/alqanas_ag.bin",
            agent_bytes,
            stop_flag,
            "تم الإيقاف أثناء رفع alqanas-agent",
        ).await?;
    }

    let prep_bin = if used_gz {
        "gunzip -c /tmp/alqanas_ag.tmp.gz > /tmp/alqanas_ag.bin 2>/dev/null || zcat /tmp/alqanas_ag.tmp.gz > /tmp/alqanas_ag.bin\nDEC_RC=$?\nrm -f /tmp/alqanas_ag.tmp.gz"
    } else {
        "DEC_RC=0"
    };

    let expected_len = agent_bytes.len();
    let safe_key = community.replace('\'', "");
    let safe_gw = gw_ip.trim().replace('"', "");
    let safe_peer = peer_ip.unwrap_or("").trim().replace('"', "");
    let move_bin = if ram_mode {
        format!("mv -f /tmp/alqanas_ag.bin {bin} && chmod +x {bin}", bin = bin_dest)
    } else {
        format!("cp -f /tmp/alqanas_ag.bin {bin} && rm -f /tmp/alqanas_ag.bin && chmod +x {bin}", bin = bin_dest)
    };
    let apply_cmd = format!(
        r#"/etc/init.d/alqanas-diag-agent stop 2>/dev/null || true
/etc/init.d/alqanas-diag-agent disable 2>/dev/null || true
killall alqanas-agent alqanas_diag_agent.sh 2>/dev/null || true
rm -f /tmp/alqanas_ag_chk.json /tmp/alqanas_ag_err
{prep_bin}
SZ=$(wc -c < /tmp/alqanas_ag.bin 2>/dev/null || echo 0)
if [ "$DEC_RC" -ne 0 ] || [ "$SZ" != "{expected_len}" ]; then
  rm -f /tmp/alqanas_ag.bin
  echo "ERR_DECODE:rc=$DEC_RC:size=$SZ:expected={expected_len}"
  exit 1
fi
chmod +x /tmp/alqanas_ag.bin
/tmp/alqanas_ag.bin --once > /tmp/alqanas_ag_chk.json 2> /tmp/alqanas_ag_err
CHK_RC=$?
if [ "$CHK_RC" -ne 0 ] || ! grep -q '"v":2' /tmp/alqanas_ag_chk.json 2>/dev/null; then
  ERR_MSG="$(head -c 140 /tmp/alqanas_ag_err 2>/dev/null)"
  ARCH_STR="$(uname -m 2>/dev/null)"
  rm -f /tmp/alqanas_ag_chk.json /tmp/alqanas_ag_err /tmp/alqanas_ag.bin
  echo "ERR_EXEC:rc=$CHK_RC:arch=$ARCH_STR:$ERR_MSG"
  exit 1
fi
HEAD_JSON="$(head -c 160 /tmp/alqanas_ag_chk.json 2>/dev/null)"
rm -f /tmp/alqanas_ag_chk.json /tmp/alqanas_ag_err
{move_bin}
printf '%s\n' '{key}' > /etc/alqanas_agent.key && chmod 600 /etc/alqanas_agent.key
cat << 'EOF_DCONF' > /etc/alqanas_diag_agent.conf
GW_IP="{gw}"
PEER_IP="{peer}"
UPLINK_IFACE="auto"
EOF_DCONF
cat << 'EOF_INIT' > /etc/init.d/alqanas-agent
#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1
start_service() {{
    [ -x {bin} ] || return 0
    procd_open_instance
    procd_set_param command {bin}
    procd_set_param respawn
    procd_close_instance
}}
EOF_INIT
chmod +x /etc/init.d/alqanas-agent
/etc/init.d/alqanas-agent enable 2>/dev/null || true
/etc/init.d/alqanas-agent restart 2>/dev/null || true
sleep 1
if ! grep -ql 'alqanas-agent' /proc/[0-9]*/cmdline 2>/dev/null && ! pidof alqanas-agent >/dev/null 2>&1; then
  {bin} >/dev/null 2>&1 </dev/null &
  sleep 1
fi
# Retire legacy dual shell agents once unified C agent is confirmed active
rm -f /etc/init.d/alqanas-diag-agent /etc/rc.d/*alqanas-diag-agent* /usr/bin/alqanas_diag_agent.sh /usr/bin/alqanas_stats.sh 2>/dev/null || true
echo "$HEAD_JSON"
echo AGENT_DEPLOY_OK"#,
        prep_bin = prep_bin,
        expected_len = expected_len,
        move_bin = move_bin,
        bin = bin_dest,
        key = safe_key,
        gw = safe_gw,
        peer = safe_peer,
    );
    let (code, out, err) = conn.exec_script(&apply_cmd, 45).await?;
    if out.contains("AGENT_DEPLOY_OK") {
        log(&format!("  [{}] تم تثبيت وتشغيل alqanas-agent بنجاح ✓", ip));
        Ok(ram_mode)
    } else {
        let mut brief = out.lines().chain(err.lines()).filter(|l| !l.trim().is_empty()).take(3).collect::<Vec<_>>().join(" | ");
        if brief.is_empty() {
            brief = format!("exit={}", code);
        }
        Err(format!("فشل تفعيل alqanas-agent: {}", brief))
    }
}

#[allow(dead_code)]
async fn deploy_alqanas_agent_over_ssh(
    ip: &str,
    creds: &[CredGroup],
    ephem: Option<&EphemeralSshKey>,
    agent_bytes: &[u8],
    community: &str,
    stop_flag: Option<&AtomicBool>,
    log: &mut (dyn FnMut(&str) + Send),
) -> Result<String, String> {
    let conn = SshConn::connect(ip, creds, 10, true, false, ephem).await?;
    let ssh_lbl = conn.auth_label.clone();
    let res = upload_and_start_agent_on_conn(&conn, ip, agent_bytes, community, "", None, stop_flag, log).await;
    conn.close().await;
    res.map(|_| ssh_lbl)
}

/// Unified smart agent deployment for diagnostics & tight-flash APs:
/// detects architecture dynamically over SSH (`uname -m` + cpuinfo + ld + ELF endianness via dd/awk)
/// when target_hint is unknown, writes gateway/peer config, deploys binary to flash or `/tmp` RAM when flash is tight.
pub async fn deploy_unified_agent_smart(
    cfg: &AppConfig,
    ip: &str,
    creds: &[CredGroup],
    community: &str,
    gw_ip: &str,
    peer_ip: Option<&str>,
    target_hint: &str,
) -> Result<(String, bool, String), String> {
    deploy_unified_agent_with_key(cfg, ip, creds, None, community, gw_ip, peer_ip, target_hint).await
}

pub async fn deploy_unified_agent_with_key(
    cfg: &AppConfig,
    ip: &str,
    creds: &[CredGroup],
    ephem: Option<&EphemeralSshKey>,
    community: &str,
    gw_ip: &str,
    peer_ip: Option<&str>,
    target_hint: &str,
) -> Result<(String, bool, String), String> {
    let conn = SshConn::connect(ip, creds, 8, false, true, ephem).await?;
    let ssh_lbl = conn.auth_label.clone();

    let picked = if let Some(hit) = find_static_agent_for_target(cfg, target_hint) {
        Some(hit)
    } else {
        let (_, arch_out, _) = conn
            .exec_script("uname -m; head -n 8 /proc/cpuinfo 2>/dev/null; ls /lib/ld-* 2>/dev/null; grep -i target /etc/openwrt_release 2>/dev/null; dd if=/bin/busybox bs=1 count=6 2>/dev/null | awk 'BEGIN{for(i=0;i<256;i++)o[sprintf(\"%c\",i)]=i}{for(i=1;i<=length($0);i++)printf \"%02x \",o[substr($0,i,1)];print \"\"}'", 10)
            .await
            .unwrap_or_default();
        let low = arch_out.to_lowercase();
        let arch_key = if low.contains("aarch64") || low.contains("arm64") {
            "aarch64"
        } else if low.contains("armv7") || low.contains("armv8l") || low.contains("ipq") || low.contains("arm") {
            "armv7"
        } else if low.contains("mips") {
            if low.contains("mipsel")
                || low.contains("mt7620")
                || low.contains("mt7621")
                || low.contains("mt7628")
                || low.contains("ramips")
                || low.contains("ralink")
                || low.contains("7f 45 4c 46 01 01")
            {
                "mipsel"
            } else {
                "mips"
            }
        } else {
            ""
        };
        if arch_key.is_empty() { None } else { load_agent_by_arch(cfg, arch_key) }
    };

    let Some((ag_name, ag_bytes)) = picked else {
        conn.close().await;
        return Err("no_matching_agent_binary".to_string());
    };

    let mut noop = |_s: &str| {};
    let res = upload_and_start_agent_on_conn(&conn, ip, &ag_bytes, community, gw_ip, peer_ip, None, &mut noop).await;
    conn.close().await;
    res.map(|ram_mode| (ssh_lbl, ram_mode, ag_name))
}

#[allow(dead_code)]
async fn deploy_tar_over_ssh_zero_reboot(
    ip: &str,
    creds: &[CredGroup],
    ephem: Option<&EphemeralSshKey>,
    patch_bytes: &[u8],
    min_overlay_kb: i64,
    stop_flag: Option<&AtomicBool>,
    log: &mut (dyn FnMut(&str) + Send),
) -> Result<String, String> {
    let conn = SshConn::connect(ip, creds, 10, true, false, ephem).await?;
    let ssh_lbl = conn.auth_label.clone();

    if min_overlay_kb > 0 {
        if let Ok((_, ovl_out, _)) = conn.exec_script("df -k /overlay 2>/dev/null | tail -n 1", 10).await {
            if let Some(free_kb) = ovl_out.split_whitespace().nth(3).and_then(|s| s.parse::<i64>().ok()) {
                if free_kb < min_overlay_kb {
                    conn.close().await;
                    return Err(format!("توقف أمان: المساحة في /overlay هي {} KB (الحد الأدنى {} KB)", free_kb, min_overlay_kb));
                }
            }
        }
    }

    let _ = conn.exec_script("rm -f /tmp/alqanas_patch.tar.gz", 10).await;
    if let Err(e) = upload_binary_via_printf_octal(
        &conn,
        "/tmp/alqanas_patch.tar.gz",
        patch_bytes,
        stop_flag,
        "تم الإيقاف أثناء رفع الباتش",
    ).await {
        conn.close().await;
        return Err(e);
    }

    let expected_len = patch_bytes.len();
    let apply_cmd = format!(
        r#"SZ=$(wc -c < /tmp/alqanas_patch.tar.gz 2>/dev/null || echo 0)
if [ "$SZ" != "{expected_len}" ]; then
  rm -f /tmp/alqanas_patch.tar.gz
  echo "ERR_PATCH_SIZE:size=$SZ:expected={expected_len}"
  exit 1
fi
tar -xzf /tmp/alqanas_patch.tar.gz -C / && \
rm -f /tmp/alqanas_patch.tar.gz && \
chmod +x /usr/bin/alqanas_stats.sh /etc/init.d/snmpd 2>/dev/null || true
/etc/init.d/snmpd enable 2>/dev/null || true
/etc/init.d/snmpd restart 2>/dev/null || true
echo DEPLOY_OK"#,
        expected_len = expected_len,
    );
    let res = conn.exec_script(&apply_cmd, 40).await;
    conn.close().await;
    let (_, out, _) = res?;
    if !out.contains("DEPLOY_OK") {
        return Err(format!("فشل استخراج الباتش عبر SSH: {}", out.chars().take(180).collect::<String>()));
    }
    log(&format!("[{}] تم نشر الباتش وتفعيل SNMP بدون إعادة تشغيل (Zero-Reboot)", ip));
    Ok(ssh_lbl)
}

fn save_backup_to_disk(cfg: &AppConfig, db: &Db, ip: &str, hostname: &str, bytes: &[u8], source: &str, ts: &str) -> String {
    let _ = fs::create_dir_all(&cfg.backup_dir);
    let safe_host: String = if hostname.is_empty() {
        "ap".into()
    } else {
        hostname
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect()
    };
    let stamp = ts.replace([' ', ':'], "_").replace('-', "");
    let fname = format!("backup_{}_{}_{}.tar.gz", ip, if safe_host.is_empty() { "ap" } else { &safe_host }, stamp);
    let path = cfg.backup_dir.join(&fname);
    if fs::write(&path, bytes).is_ok() {
        db.register_device_backup(ip, &fname, None, source, ts);
        return fname;
    }
    String::new()
}

/// Adaptive Waterfall Provisioning (Phase 2):
/// 1. SSH already open -> reuse (+ optional zero-reboot SNMP tar deploy)
/// 2. Zero-Reboot Live ubus unlock (with prefer_admin support + optional SNMP tar deploy)
/// 3. Download baseline backup & match `etc/shadow` against customer's configured passwords
/// 4. Verified Strategy Pack OR Universal Merged Backup + Ephemeral Ed25519 Key (works on X-WRT & unknown OpenWrt!)
pub async fn provision_single_ap(
    cfg: &AppConfig,
    db: &Db,
    ip: &str,
    creds: &[CredGroup],
    community: &str,
    wake_timeout: u64,
    mode: &str,
    stop_flag: Option<&AtomicBool>,
    log: &mut (dyn FnMut(&str) + Send),
) -> (Result<Value, String>, Option<EphemeralSshKey>) {
    let (alive, _, _) = snmp::wake_host(ip, wake_timeout, stop_flag).await;
    if !alive {
        return (Err("الجهاز لا يستجيب للـ Ping".into()), None);
    }

    let initial_banner = ubus::check_ssh_banner(ip, 3000, 1).await;
    let was_ssh_open = !initial_banner.is_empty();

    let mut sid: Option<String> = None;
    let mut auth_label = String::new();
    let mut info: Option<Value> = None;

    if ubus::tcp_open(ip, 80, 4000, 2).await {
        // Try standard order first (covers both root and admin!)
        let (s_opt, a_lbl, _) = ubus::login_ubus(ip, creds, false).await;
        sid = s_opt;
        auth_label = a_lbl;
        if let Some(ref s) = sid {
            if let Ok(br) = ubus::ubus_call(ip, s, "system", "board", json!({}), 5000).await {
                if br.get(0).and_then(|v| v.as_i64()) == Some(0) {
                    info = br.get(1).cloned();
                }
            }
        }
    }

    if info.is_none() && was_ssh_open {
        if let Some((probe, slbl)) = read_board_via_ssh(ip, creds, None).await {
            info = probe.get("board").cloned();
            if auth_label.is_empty() {
                auth_label = slbl;
            }
        }
    }

    if info.is_none() {
        if was_ssh_open {
            let snmp_raw = if mode == "ssh_snmp" {
                snmp::check_snmp_alqanas(ip, community).await
            } else {
                String::new()
            };
            return (
                Ok(json!({
                    "ssh_banner": initial_banner,
                    "snmp_raw": snmp_raw,
                    "backup_file": "",
                    "family": "OpenWrt (SSH مباشر)",
                    "auth_status": if auth_label.is_empty() { "ssh_direct" } else { &auth_label },
                    "was_ssh_open": true,
                    "opened_by_us": false,
                    "strategy_used": "ssh_already_open",
                })),
                None,
            );
        }
        return (Err("فشل تسجيل الدخول عبر ubus ومنفذ SSH مغلق".into()), None);
    }

    let bobj = info.unwrap_or_else(|| json!({}));
    let rel = bobj.get("release").cloned().unwrap_or_else(|| json!({}));
    let hostname = bobj.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let board_name = bobj.get("board_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let board_system = bobj.get("system").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let kernel = bobj.get("kernel").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let distribution = rel.get("distribution").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let fw_version = rel.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let target = rel.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string();

    let (patch_opt, family_opt, spec_opt) =
        match_platform(cfg, &board_name, &kernel, &distribution, &fw_version, &target, mode);
    let snmp_blocked = spec_opt.as_ref().map(|s| s.snmp_blocked).unwrap_or(false);
    let min_overlay_kb = spec_opt.as_ref().map(|s| s.min_overlay_kb).unwrap_or(0);
    let reboot_wait = spec_opt.as_ref().map(|s| s.reboot_wait_sec).unwrap_or(60);
    let allow_none = spec_opt.as_ref().map(|s| s.auth_none_hint).unwrap_or(false);
    let family = family_opt.unwrap_or_else(|| format!("OpenWrt ({})", board_name));
    let _patch_path = patch_opt.as_deref().and_then(|p| cfg.resolve_patch_path(p));
    let _spec_meta = (spec_opt, min_overlay_kb);

    let ts = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();

    // Case A: SSH already open — always deploy single unified C alqanas-agent (UDP 16161)
    if was_ssh_open {
        if mode == "ssh_only" {
            return (
                Ok(json!({
                    "ssh_banner": initial_banner,
                    "snmp_raw": "",
                    "backup_file": "",
                    "family": family,
                    "auth_status": auth_label,
                    "was_ssh_open": true,
                    "opened_by_us": false,
                    "snmp_blocked": snmp_blocked,
                    "strategy_used": "ssh_already_open",
                })),
                None,
            );
        }
        if snmp::poll_alqanas_agent(ip, community, 700).await.is_some() {
            log(&format!("[{}] ({}) SSH + alqanas-agent يعملان بالفعل ✓", ip, family));
            return (
                Ok(json!({
                    "ssh_banner": initial_banner,
                    "snmp_raw": "alqanas_agent_v2",
                    "backup_file": "",
                    "family": family,
                    "auth_status": auth_label,
                    "was_ssh_open": true,
                    "opened_by_us": false,
                    "strategy_used": "already_ready_agent",
                })),
                None,
            );
        }
        let gw_auto = crate::diagnostics::collector::infer_gateway_for_ip(ip, None);
        if let Ok((ssh_lbl, ram_mode, ag_name)) = deploy_unified_agent_with_key(
            cfg, ip, creds, None, community, &gw_auto, None, &target,
        ).await {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let ok_ag = snmp::poll_alqanas_agent(ip, community, 1200).await.is_some();
            if ok_ag {
                return (
                    Ok(json!({
                        "ssh_banner": initial_banner,
                        "snmp_raw": "alqanas_agent_v2",
                        "backup_file": "",
                        "family": family,
                        "auth_status": ssh_lbl,
                        "was_ssh_open": true,
                        "opened_by_us": false,
                        "snmp_blocked": false,
                        "strategy_used": format!("alqanas_agent_unified ({}{})", ag_name, if ram_mode { "/ram" } else { "" }),
                    })),
                    None,
                );
            }
        }
        let cur_snmp = snmp::check_snmp_alqanas(ip, community).await;
        return (
            Ok(json!({
                "ssh_banner": initial_banner,
                "snmp_raw": cur_snmp,
                "backup_file": "",
                "family": family,
                "auth_status": auth_label,
                "was_ssh_open": true,
                "opened_by_us": false,
                "strategy_used": "ssh_already_open",
            })),
            None,
        );
    }

    // Case B: SSH is CLOSED — save baseline backup first if sid available
    let Some(ref active_sid) = sid else {
        return (Err("فشل تسجيل الدخول عبر ubus لفتح المنفذ".into()), None);
    };

    let mut bkp_bytes_opt: Option<Vec<u8>> = None;
    let mut bkp_file = String::new();
    match ubus::download_backup_bytes(ip, active_sid).await {
        Ok(b) => {
            bkp_file = save_backup_to_disk(cfg, db, ip, &hostname, &b, "initial_backup", &ts);
            log(&format!("[{}] تم سحب النسخة الاحتياطية الأولية: {} ({} بايت)", ip, bkp_file, b.len()));
            bkp_bytes_opt = Some(b);
        }
        Err(e) => {
            log(&format!("[{}] تنبيه: تعذر سحب النسخة الاحتياطية الأولية: {}", ip, e));
        }
    }

    // Tier 2.5 (X-WRT & custom password safety): inspect `etc/shadow` inside backup against customer's passwords
    let mut effective_creds: Vec<CredGroup> = creds.to_vec();
    if let Some(ref bbytes) = bkp_bytes_opt {
        if let Some((sh_user, sh_pw)) = match_shadow_in_backup(bbytes, creds) {
            log(&format!("[{}] ✓ مطابقة كلمة مرور '{}' من ملف shadow داخل الباك أب", ip, sh_user));
            effective_creds.insert(
                0,
                CredGroup {
                    username: sh_user,
                    passwords: vec![sh_pw],
                },
            );
        }
    }

    // Prepare session ephemeral Ed25519 key (v2.1 pubkey entry without knowing root password, Policy A1 auto-cleanup)
    let ephem = match generate_ephemeral_ed25519() {
        Ok(k) => k,
        Err(e) => return (Err(e), None),
    };
    let gw_auto = crate::diagnostics::collector::infer_gateway_for_ip(ip, None);

    // Inspect /usr/sbin/dropbear availability in /rom
    let has_dropbear_rom = match ubus::ubus_call(ip, active_sid, "file", "stat", json!({"path": "/usr/sbin/dropbear"}), 3500).await {
        Ok(r) => r.get(0).and_then(|v| v.as_i64()) == Some(0),
        Err(_) => false,
    };

    // Waterfall L1 -> L2 -> L3 (Zero-Reboot strategies when /usr/sbin/dropbear exists)
    if has_dropbear_rom {
        // L1: Direct ubus file.write of ephemeral Ed25519 pubkey into authorized_keys (works even without root password!)
        if let Ok(banner_l1) = ubus::unlock_ssh_l1_pubkey_ubus(ip, active_sid, &ephem.pub_openssh).await {
            if SshConn::connect(ip, &effective_creds, 6, true, allow_none, Some(&ephem)).await.is_ok() {
                log(&format!("[{}] [L1] تم فتح SSH بمفتاح الجلسة عبر ubus بدون ريبوت ({})", ip, banner_l1));
                let mut snmp_out = String::new();
                let mut strat = "L1_ubus_pubkey_noreboot".to_string();
                if mode == "ssh_snmp" {
                    if let Ok((_, ram_mode, ag_name)) = deploy_unified_agent_with_key(
                        cfg, ip, &effective_creds, Some(&ephem), community, &gw_auto, None, &target,
                    ).await {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        if snmp::poll_alqanas_agent(ip, community, 1200).await.is_some() {
                            snmp_out = "alqanas_agent_v2".to_string();
                            strat = format!("L1_pubkey+agent({}{})", ag_name, if ram_mode { "/ram" } else { "" });
                        }
                    }
                }
                return (
                    Ok(json!({
                        "ssh_banner": banner_l1,
                        "snmp_raw": snmp_out,
                        "backup_file": bkp_file,
                        "family": family,
                        "auth_status": "ephemeral_ed25519_key",
                        "was_ssh_open": false,
                        "opened_by_us": true,
                        "snmp_blocked": false,
                        "strategy_used": strat,
                    })),
                    Some(ephem),
                );
            }
        }

        // L2: uci.set + uci.apply(rollback=false) password auth unlock (Zero-Reboot)
        if let Ok(live_banner) = ubus::unlock_ssh_live_ubus(ip, active_sid).await {
            log(&format!("[{}] [L2] تم فتح SSH عبر uci.apply بدون ريبوت ({})", ip, live_banner));
            if SshConn::connect(ip, &effective_creds, 6, false, allow_none, Some(&ephem)).await.is_ok() {
                let mut snmp_out = String::new();
                let mut strat = "L2_ubus_uci_apply_noreboot".to_string();
                if mode == "ssh_snmp" {
                    if let Ok((_, ram_mode, ag_name)) = deploy_unified_agent_with_key(
                        cfg, ip, &effective_creds, Some(&ephem), community, &gw_auto, None, &target,
                    ).await {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        if snmp::poll_alqanas_agent(ip, community, 1200).await.is_some() {
                            snmp_out = "alqanas_agent_v2".to_string();
                            strat = format!("L2_uci+agent({}{})", ag_name, if ram_mode { "/ram" } else { "" });
                        }
                    }
                }
                return (
                    Ok(json!({
                        "ssh_banner": live_banner,
                        "snmp_raw": snmp_out,
                        "backup_file": bkp_file,
                        "family": family,
                        "auth_status": auth_label,
                        "was_ssh_open": false,
                        "opened_by_us": true,
                        "snmp_blocked": false,
                        "strategy_used": strat,
                    })),
                    Some(ephem),
                );
            }
        }

        // L3: ubus file.exec /etc/init.d/dropbear enable + restart (Zero-Reboot)
        if let Ok(banner_l3) = ubus::unlock_ssh_l3_file_exec(ip, active_sid).await {
            if SshConn::connect(ip, &effective_creds, 6, true, allow_none, Some(&ephem)).await.is_ok() {
                log(&format!("[{}] [L3] تم تشغيل SSH عبر file.exec بدون ريبوت ({})", ip, banner_l3));
                let mut snmp_out = String::new();
                let mut strat = "L3_ubus_file_exec_noreboot".to_string();
                if mode == "ssh_snmp" {
                    if let Ok((_, ram_mode, ag_name)) = deploy_unified_agent_with_key(
                        cfg, ip, &effective_creds, Some(&ephem), community, &gw_auto, None, &target,
                    ).await {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        if snmp::poll_alqanas_agent(ip, community, 1200).await.is_some() {
                            snmp_out = "alqanas_agent_v2".to_string();
                            strat = format!("L3_exec+agent({}{})", ag_name, if ram_mode { "/ram" } else { "" });
                        }
                    }
                }
                return (
                    Ok(json!({
                        "ssh_banner": banner_l3,
                        "snmp_raw": snmp_out,
                        "backup_file": bkp_file,
                        "family": family,
                        "auth_status": auth_label,
                        "was_ssh_open": false,
                        "opened_by_us": true,
                        "snmp_blocked": false,
                        "strategy_used": strat,
                    })),
                    Some(ephem),
                );
            }
        }
        log(&format!("[{}] تعذر الفتح بدون ريبوت (L1/L2/L3) — الانتقال إلى L4 Restore...", ip));
    }

    // Waterfall L4 / L5: Mandatory Backup-Safe Restore + Reboot (with 3-tier reboot + real OpenWrt ipk cache)
    let mut static_db_bytes: Option<Vec<u8>> = None;
    let mut extra_ipk_files: IpkEntryList = Vec::new();
    let mut strat_id = "L4_restore_config_ephem_key".to_string();

    if !has_dropbear_rom {
        if let Some(free_kb) = ubus::get_overlay_free_kb_ubus(ip, active_sid).await {
            if free_kb < 350 {
                return (
                    Err(format!("توقف أمان [L5]: مساحة /overlay المتاحة ({} KB) أقل من الحد الأدنى (350 KB) لحقن dropbear", free_kb)),
                    None,
                );
            }
        }
        if let Some(b) = find_static_dropbear_for_target(cfg, &target) {
            log(&format!("[{}] [L5] استخدام ثنائي dropbear المحلي لمعمارية {} ({} بايت)", ip, target, b.len()));
            static_db_bytes = Some(b);
            strat_id = format!("L5_static_dropbear({})", target);
        } else {
            let (ver_opt, arch_opt, real_target) = ubus::resolve_openwrt_ver_arch_ubus(
                ip, active_sid, &target, &fw_version, &kernel, &board_system,
            ).await;
            let Some(owrt_ver) = ver_opt else {
                return (Err(format!("تعذر تحديد إصدار OpenWrt الحقيقي لحقن dropbear (target={}, kernel={})", target, kernel)), None);
            };
            let Some(arch) = arch_opt else {
                return (Err(format!("تعذر تحديد معمارية المعالج لحقن dropbear (system={}, target={})", board_system, target)), None);
            };
            log(&format!("[{}] [L5] الكشف الحقيقي: OpenWrt {} / {} ({}) — جلب dropbear...", ip, owrt_ver, arch, real_target));
            match fetch_and_extract_dropbear_ipk(cfg, &owrt_ver, &arch, &real_target).await {
                Ok((entries, src_msg)) => {
                    log(&format!("[{}] [L5] تجهيز حزمة dropbear بنجاح ({} ملفات — {})", ip, entries.len(), src_msg));
                    extra_ipk_files = entries;
                    strat_id = format!("L5_ipk({}/{})", owrt_ver, arch);
                }
                Err(e) => {
                    return (Err(format!("فشل مسار L5 في تجهيز dropbear ({}/{}): {}", owrt_ver, arch, e)), None);
                }
            }
        }
    }

    let merged_tgz = match build_universal_ssh_patch_tgz_ex(
        bkp_bytes_opt.as_deref(),
        Some(&ephem.pub_openssh),
        static_db_bytes.as_deref(),
        &extra_ipk_files,
    ) {
        Ok(t) => t,
        Err(e) => return (Err(e), None),
    };

    log(&format!("[{}] رفع أرشيف الفتح الموحّد ({} بايت) وتطبيقه بأمان...", ip, merged_tgz.len()));
    if let Err(e) = ubus::upload_patch_bytes(ip, active_sid, merged_tgz).await {
        return (Err(e), None);
    }

    let res = ubus::ubus_call(
        ip, active_sid, "file", "exec",
        json!({"command": "/sbin/sysupgrade", "params": ["--restore-backup", "/tmp/backup.tar.gz"]}),
        35000,
    )
    .await;
    let ok_sys = res
        .as_ref()
        .map(|v| v.get(0).and_then(|x| x.as_i64()) == Some(0) && v.get(1).and_then(|x| x.get("code")).and_then(|x| x.as_i64()) == Some(0))
        .unwrap_or(false);
    if !ok_sys {
        let res2 = ubus::ubus_call(ip, active_sid, "luci", "restoreBackup", json!({}), 30000).await;
        let ok_luci = res2.as_ref().map(|v| v.get(0).and_then(|x| x.as_i64()) == Some(0)).unwrap_or(false);
        if !ok_luci {
            return (Err(format!("فشل restore-backup ({:?} / {:?})", res, res2)), None);
        }
    }

    match ubus::ubus_reboot_3tier(ip, active_sid).await {
        Ok(meth) => log(&format!("[{}] إعادة التشغيل ({}) وانتظار عودة SSH بمفتاح الجلسة حتى {}ث...", ip, meth, reboot_wait + 45)),
        Err(e) => return (Err(e), None),
    }

    tokio::time::sleep(Duration::from_secs(18)).await;
    let mut banner = String::new();
    let steps = ((reboot_wait + 45) / 5).max(16);
    for _ in 0..steps {
        if stop_flag.map(|f| f.load(std::sync::atomic::Ordering::SeqCst)).unwrap_or(false) {
            return (Err("تم الإيقاف أثناء انتظار عودة الجهاز".into()), None);
        }
        let _ = snmp::wake_host(ip, 2, stop_flag).await;
        banner = ubus::check_ssh_banner(ip, 3000, 1).await;
        if !banner.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    if banner.is_empty() {
        return (Err("لم يستجب منفذ SSH بعد تفعيل المفتاح المؤقت والريبوت".into()), None);
    }

    tokio::time::sleep(Duration::from_secs(3)).await;
    let verified_auth = match SshConn::connect(ip, &effective_creds, 8, true, true, Some(&ephem)).await {
        Ok(c) => {
            let lbl = c.auth_label.clone();
            c.close().await;
            lbl
        }
        Err(e) => format!("port_open_verify_warn({})", e),
    };

    let mut snmp_out = String::new();
    if mode == "ssh_snmp" {
        if let Ok((_, ram_mode, ag_name)) = deploy_unified_agent_with_key(
            cfg, ip, &effective_creds, Some(&ephem), community, &gw_auto, None, &target,
        ).await {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if snmp::poll_alqanas_agent(ip, community, 1200).await.is_some() {
                snmp_out = "alqanas_agent_v2".to_string();
                strat_id = format!("{}+agent({}{})", strat_id, ag_name, if ram_mode { "/ram" } else { "" });
            }
        }
    }

    (
        Ok(json!({
            "ssh_banner": banner,
            "snmp_raw": snmp_out,
            "backup_file": bkp_file,
            "family": family,
            "auth_status": verified_auth,
            "was_ssh_open": false,
            "opened_by_us": true,
            "snmp_blocked": false,
            "strategy_used": strat_id,
        })),
        Some(ephem),
    )
}

/// Policy A1 Clean Rollback: Remove any ephemeral key added by us, and stop/disable Dropbear cleanly.
pub async fn close_temporary_ssh(
    ip: &str,
    creds: &[CredGroup],
    strategy_used: &str,
    mode: &str,
    ephem: Option<&EphemeralSshKey>,
    log: &mut (dyn FnMut(&str) + Send),
) -> Result<String, String> {
    if strategy_used.contains("ubus_live") && ephem.is_none() {
        let (sid_opt, _, _) = ubus::login_ubus(ip, creds, true).await;
        if let Some(ref sid) = sid_opt {
            if ubus::close_ssh_live_ubus(ip, sid).await {
                log(&format!("[{}] تم إغلاق SSH المؤقت وإرجاع dropbear عبر ubus (بدون ريستارت)", ip));
                return Ok("تم إغلاق SSH المؤقت بنجاح".into());
            }
        }
    }

    match SshConn::connect(ip, creds, 8, true, true, ephem).await {
        Ok(conn) => {
            let extra = if mode == "audit_only" {
                "uci -q set dropbear.@dropbear[0].PasswordAuth='off'; uci -q set dropbear.@dropbear[0].RootPasswordAuth='off'; uci -q commit dropbear; "
            } else {
                ""
            };
            let cmd = format!(
                "({extra}\
                [ -f /etc/dropbear/authorized_keys ] && grep -v '{marker}' /etc/dropbear/authorized_keys > /tmp/ak.tmp 2>/dev/null && mv /tmp/ak.tmp /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys || true; \
                sleep 2; \
                /etc/init.d/dropbear disable 2>/dev/null || true; \
                rm -f /etc/rc.d/S*dropbear 2>/dev/null || true; \
                /etc/init.d/dropbear stop 2>/dev/null || killall dropbear 2>/dev/null || true) >/dev/null 2>&1 & echo CLOSING_SSH",
                extra = extra,
                marker = EPHEM_KEY_MARKER
            );
            let _ = conn.exec_script(&cmd, 10).await;
            conn.close().await;
            tokio::time::sleep(Duration::from_secs(3)).await;
            if ubus::check_ssh_banner(ip, 2000, 1).await.is_empty() {
                log(&format!("[{}] تم حذف المفتاح المؤقت وإغلاق SSH وإرجاع الجهاز لحالته الأصلية ✓", ip));
                return Ok("تم إغلاق SSH بنجاح".into());
            }
            Err("لا يزال منفذ SSH يستجيب بعد محاولة الإغلاق".into())
        }
        Err(e) => {
            if ubus::check_ssh_banner(ip, 2000, 1).await.is_empty() {
                Ok("منفذ SSH مغلق بالفعل".into())
            } else {
                Err(format!("تعذر الدخول لإغلاق SSH: {}", e))
            }
        }
    }
}

/// Capture full Hardware / MTD / DTS / UBI / FDT(.dtb) / Packages tree into root-only archive.
pub async fn capture_hardware_tree(
    ip: &str,
    creds: &[CredGroup],
    ephem: Option<&EphemeralSshKey>,
    strategy_used: &str,
) -> Result<Value, String> {
    let conn = SshConn::connect(ip, creds, 10, true, true, ephem).await?;
    let script = r#"
echo "===BOARD==="
ubus call system board 2>/dev/null || true
echo "===BOARD_JSON==="
cat /etc/board.json 2>/dev/null | head -c 16000 || true
echo "===UNAME_CMD==="
uname -a 2>/dev/null || true
cat /proc/cmdline 2>/dev/null || true
echo "===MTD==="
cat /proc/mtd 2>/dev/null || true
echo "===UBI==="
command -v ubinfo >/dev/null 2>&1 && ubinfo -a 2>/dev/null | head -c 8000 || true
echo "===CPU==="
cat /proc/cpuinfo 2>/dev/null | head -n 45 || true
echo "===OVERLAY==="
df -k / /overlay /tmp 2>/dev/null || true
echo "===DTS==="
tr '\0' ',' < /sys/firmware/devicetree/base/compatible 2>/dev/null || true
echo ""
echo "===DT_PATHS==="
find /sys/firmware/devicetree/base -maxdepth 3 2>/dev/null | head -n 120 || true
echo "===RELEASE==="
cat /etc/openwrt_release 2>/dev/null || true
echo "===LINKS==="
ip -br link 2>/dev/null || ip link 2>/dev/null | head -n 40 || true
echo "===LSMOD==="
lsmod 2>/dev/null | head -n 80 || true
echo "===OPKG==="
if command -v opkg >/dev/null 2>&1 && [ -s /usr/lib/opkg/status -o -d /usr/lib/opkg/info ]; then
  opkg list-installed 2>/dev/null | head -n 600 || true
fi
if command -v apk >/dev/null 2>&1; then
  apk info -v 2>/dev/null | head -n 600 || true
fi
echo "===PCI==="
lspci 2>/dev/null || (head -n 20 /sys/bus/pci/devices/*/uevent 2>/dev/null) || true
echo "===LEDS==="
ls -la /sys/class/leds 2>/dev/null || true
echo "===GPIO==="
cat /sys/kernel/debug/gpio 2>/dev/null | head -n 120 || true
echo "===BOOTLOADER==="
command -v fw_printenv >/dev/null 2>&1 && fw_printenv 2>/dev/null | head -n 80 || true
for m in /dev/mtd0 /dev/mtd6 /dev/mtd5; do
  [ -r "$m" ] && echo "---$m---" && tr -cd '\40-\176\n' < "$m" 2>/dev/null | grep -iE "u-boot|openwrt|bootcmd|baudrate|ipq|ath|qca|mt7|rt28|board" | head -n 20 || true
done
echo "===DMESG==="
dmesg 2>/dev/null | head -n 120 || true
echo "===FDT_RAW==="
if [ -r /sys/firmware/fdt ]; then
  sz=$(wc -c < /sys/firmware/fdt 2>/dev/null || echo 0)
  if [ "$sz" -gt 0 ] && [ "$sz" -le 131072 ]; then
    if command -v base64 >/dev/null 2>&1; then
      echo -n "B64:"
      base64 /sys/firmware/fdt 2>/dev/null | tr -d '\n' || true
    elif command -v hexdump >/dev/null 2>&1; then
      echo -n "HEX:"
      hexdump -v -e '1/1 "%02x"' /sys/firmware/fdt 2>/dev/null || true
    fi
  fi
fi
echo ""
"#;
    let res = conn.exec_script(script, 35).await;
    conn.close().await;
    let (_, out, _) = res?;

    let mut secs: HashMap<String, Vec<String>> = HashMap::new();
    let mut cur: Option<String> = None;
    for line in out.lines() {
        let t = line.trim();
        if t.starts_with("===") && t.ends_with("===") && t.len() > 6 {
            cur = Some(t.trim_matches('=').to_string());
        } else if let Some(ref k) = cur {
            secs.entry(k.clone()).or_default().push(line.to_string());
        }
    }
    let sec_str = |k: &str| secs.get(k).map(|v| v.join("\n").trim().to_string()).unwrap_or_default();

    let fdt_raw = sec_str("FDT_RAW");
    let fdt_b64 = if let Some(b) = fdt_raw.strip_prefix("B64:") {
        b.trim().to_string()
    } else if let Some(hx) = fdt_raw.strip_prefix("HEX:") {
        let clean_hx: String = hx.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        match hex::decode(&clean_hx) {
            Ok(bytes) if !bytes.is_empty() => B64_STD.encode(&bytes),
            _ => String::new(),
        }
    } else {
        String::new()
    };

    let board: Value = serde_json::from_str(&sec_str("BOARD")).unwrap_or_else(|_| json!({}));
    let rel = board.get("release").cloned().unwrap_or_else(|| json!({}));
    let ovl_free = sec_str("OVERLAY")
        .lines()
        .find(|l| l.contains("/overlay"))
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(|s| s.parse::<i64>().ok());

    Ok(json!({
        "ip": ip,
        "board_name": board.get("board_name").and_then(|v| v.as_str()).unwrap_or(""),
        "model": board.get("model").and_then(|v| v.as_str()).unwrap_or(""),
        "distribution": rel.get("distribution").and_then(|v| v.as_str()).unwrap_or(""),
        "fw_version": rel.get("version").and_then(|v| v.as_str()).unwrap_or(""),
        "kernel": board.get("kernel").and_then(|v| v.as_str()).unwrap_or(""),
        "target": rel.get("target").and_then(|v| v.as_str()).unwrap_or(""),
        "strategy_used": strategy_used,
        "overlay_free_kb": ovl_free,
        "dts_info": {
            "compatible": sec_str("DTS"),
            "dt_paths": sec_str("DT_PATHS"),
            "uname_cmdline": sec_str("UNAME_CMD"),
            "mtd": sec_str("MTD"),
            "ubi": sec_str("UBI"),
            "cpuinfo": sec_str("CPU"),
            "overlay_df": sec_str("OVERLAY"),
            "openwrt_release": sec_str("RELEASE"),
            "links": sec_str("LINKS"),
            "lsmod": sec_str("LSMOD"),
            "opkg_installed": sec_str("OPKG"),
            "pci_devices": sec_str("PCI"),
            "leds": sec_str("LEDS"),
            "gpio": sec_str("GPIO"),
            "bootloader": sec_str("BOOTLOADER"),
            "dmesg": sec_str("DMESG"),
            "board_json": sec_str("BOARD_JSON"),
            "fdt_dtb_base64": fdt_b64,
        }
    }))
}

pub const AUDIT_REMOTE_SCRIPT: &str = r#"
echo "===SEC:SYS==="
ubus call system board 2>/dev/null || true
echo "---UNAME---"
uname -a
echo "KERN=$(uname -r 2>/dev/null)"
echo "HOST=$(uci -q get system.@system[0].hostname)"
echo "DESC=$(uci -q get system.@system[0].description)"
cat /tmp/sysinfo/model 2>/dev/null | sed 's/^/MODEL=/'
cat /tmp/sysinfo/board_name 2>/dev/null | sed 's/^/BOARD=/'
cat /etc/openwrt_release 2>/dev/null
uptime
cat /proc/loadavg
awk '{print "UPSEC=" int($1)}' /proc/uptime 2>/dev/null

echo "===SEC:HW==="
grep -m1 -E 'model name|system type|Hardware|cpu model' /proc/cpuinfo 2>/dev/null
grep -c '^processor' /proc/cpuinfo 2>/dev/null | sed 's/^/CORES=/'
grep -E 'MemTotal|MemFree|MemAvailable|Buffers|Cached' /proc/meminfo
df -h / /overlay /tmp 2>/dev/null
cat /proc/mtd 2>/dev/null
command -v ubinfo >/dev/null 2>&1 && ubinfo -a 2>/dev/null | grep -E 'UBI version|Amount of logical|Number of bad|Maximum erase|Name:|Size:' || true

echo "===SEC:ETH==="
for d in /sys/class/net/*; do
  ifn=$(basename "$d")
  case "$ifn" in eth*|lan*|wan*)
    st=$(cat "$d/operstate" 2>/dev/null)
    sp=$(cat "$d/speed" 2>/dev/null)
    dp=$(cat "$d/duplex" 2>/dev/null)
    rxe=$(cat "$d/statistics/rx_errors" 2>/dev/null)
    txe=$(cat "$d/statistics/tx_errors" 2>/dev/null)
    rxd=$(cat "$d/statistics/rx_dropped" 2>/dev/null)
    txd=$(cat "$d/statistics/tx_dropped" 2>/dev/null)
    echo "IF=$ifn|state=$st|speed=$sp|duplex=$dp|rx_err=$rxe|tx_err=$txe|rx_drp=$rxd|tx_drp=$txd"
  ;; esac
done

echo "===SEC:SERVICES==="
for s in dropbear snmpd wizard tipro mesh11sd dnsmasq odhcpd firewall mwan3 softethervpnclient xl2tpd banip ttyd lldpd uhttpd wpad; do
  ex=0; en=0; run=0
  [ -x "/etc/init.d/$s" ] && ex=1
  ls /etc/rc.d/S*"$s" >/dev/null 2>&1 && en=1
  ps w 2>/dev/null | grep -v grep | grep -q "$s" && run=1
  [ "$ex" = 1 -o "$run" = 1 ] && echo "SVC=$s|exists=$ex|enabled=$en|running=$run"
done

echo "===SEC:NETSTAT==="
netstat -tulnp 2>/dev/null | head -n 40

echo "===SEC:REG==="
iw reg get 2>/dev/null || true

echo "===SEC:HOSTAPD==="
for hf in /var/run/hostapd-phy*.conf; do
  [ -f "$hf" ] || continue
  echo "---HCONF:$(basename "$hf")---"
  grep -E "^(interface|bss|country_code|hw_mode|channel|noscan|ht_coex|ieee80211n|ieee80211ac|ieee80211ax|disassoc_low_ack|ap_isolate|ssid)=" "$hf" 2>/dev/null
done

echo "===SEC:UCI_NET==="
uci show network 2>/dev/null | grep -vE "\.(key|password|secret|preshared_key)="

echo "===SEC:UCI_WIFI==="
uci show wireless 2>/dev/null | grep -vE "\.(key|password|secret|auth_secret|acct_secret|dae_secret|nasid|priv_key_pwd)="

echo "===SEC:UCI_DHCP_FW==="
uci show dhcp 2>/dev/null | head -n 60
uci show firewall 2>/dev/null | head -n 60

echo "===SEC:IWINFO==="
iwinfo 2>/dev/null

echo "===SEC:SURVEY==="
for w in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
  echo "---IF:$w---"
  iw dev "$w" survey dump 2>/dev/null | awk '/in use/{f=1; print; next} f && (/Survey data/ || /frequency:/){exit} f{print}'
  echo "---STA:$w---"
  iw dev "$w" station dump 2>/dev/null | grep -E 'Station |signal:|signal avg:|rx drop misc:|tx retries:|tx failed:' | head -n 180
done

echo "===SEC:STATS==="
[ -x /usr/bin/alqanas_stats.sh ] && /usr/bin/alqanas_stats.sh 2>/dev/null || true

echo "===SEC:DMESG==="
dmesg 2>/dev/null | grep -iE 'error|fail|bad block|ecc|oom|hung|ath10k|mt7915|link is|reset|panic|bug' | tail -n 30

echo "===SEC:SCAN==="
if [ "__DO_SCAN__" = "1" ]; then
  SEEN_PHYS=""
  for w in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
    phy=$(iwinfo "$w" info 2>/dev/null | awk '/PHY name:/{print $NF; exit}')
    case " $SEEN_PHYS " in *" $phy "*) continue ;; esac
    SEEN_PHYS="$SEEN_PHYS $phy"
    echo "---SCAN:$w($phy)---"
    iwinfo "$w" scan 2>/dev/null | awk '
      /Cell / {if(ch!=""){print ch"|"sig"|"wid"|"essid}; ch=""; sig=""; wid="20"; essid=""}
      /ESSID:/ {sub(/.*ESSID: /,""); essid=$0}
      /Channel:/ {for(i=1;i<=NF;i++) if($i=="Channel:") ch=$(i+1)}
      /Signal:/ {for(i=1;i<=NF;i++) if($i=="Signal:") sig=$(i+1)}
      /Channel Width:/ {if($0 ~ /80/) wid="80"; else if($0 ~ /40/) wid="40"}
      END {if(ch!=""){print ch"|"sig"|"wid"|"essid}}
    '
    echo "---ALLSURVEY:$w($phy)---"
    iw dev "$w" survey dump 2>/dev/null | grep -E "frequency:|noise:|active time:|busy time:"
  done
fi
echo "===SEC:END==="
"#;

pub async fn ssh_deep_audit(
    ip: &str,
    creds: &[CredGroup],
    community: &str,
    ephem: Option<&EphemeralSshKey>,
    do_scan: bool,
    include_reboot_checks: bool,
    wake_timeout: u64,
    known_switch_ips: &HashSet<String>,
    stop_flag: Option<&AtomicBool>,
    log: &mut (dyn FnMut(&str) + Send),
) -> Result<Value, String> {
    let ts_now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let (alive, rtt, _) = snmp::wake_host(ip, wake_timeout, stop_flag).await;
    if !alive {
        return Err("الجهاز غير متصل بالشبكة".into());
    }

    if ubus::check_ssh_banner(ip, 3500, 1).await.is_empty() {
        return ubus::ubus_deep_audit(ip, creds, rtt, &ts_now).await;
    }

    let conn = match SshConn::connect(ip, creds, 10, false, true, ephem).await {
        Ok(c) => c,
        Err(e) => {
            if let Ok(ub) = ubus::ubus_deep_audit(ip, creds, rtt, &ts_now).await {
                return Ok(ub);
            }
            return Err(format!("فشل تسجيل دخول SSH: {}", e));
        }
    };

    let auth_lbl = conn.auth_label.clone();
    let mode_txt = if do_scan {
        "عميق مع مسح الجيران والقنوات الحي"
    } else {
        "شامل آمن بدون أي انقطاع للواي فاي"
    };
    log(&format!("[{}] دخول SSH ناجح ({}) — فحص {}...", ip, auth_lbl, mode_txt));

    let script = AUDIT_REMOTE_SCRIPT.replace("__DO_SCAN__", if do_scan { "1" } else { "0" });
    let exec_res = conn.exec_script(&script, if do_scan { 60 } else { 45 }).await;
    conn.close().await;
    let (_, out, _) = exec_res?;

    let secs = parse_sections(&out);
    let sys_s = secs.get("SYS").map(|s| s.as_str()).unwrap_or("");
    let hw_s = secs.get("HW").map(|s| s.as_str()).unwrap_or("");

    let ubus_board: Value = sys_s
        .split("---UNAME---")
        .next()
        .and_then(|j| serde_json::from_str(j.trim()).ok())
        .unwrap_or_else(|| json!({}));

    let hostname = {
        let h = grab_kv(sys_s, "HOST");
        if h.is_empty() { ubus_board.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_string() } else { h }
    };
    let desc = grab_kv(sys_s, "DESC");
    let model = {
        let m = grab_kv(sys_s, "MODEL");
        if m.is_empty() { ubus_board.get("model").and_then(|v| v.as_str()).unwrap_or("").to_string() } else { m }
    };
    let board_name = {
        let b = grab_kv(sys_s, "BOARD");
        if b.is_empty() { ubus_board.get("board_name").and_then(|v| v.as_str()).unwrap_or("").to_string() } else { b }
    };
    let kernel = {
        let k = grab_kv(sys_s, "KERN");
        if k.is_empty() { ubus_board.get("kernel").and_then(|v| v.as_str()).unwrap_or("").to_string() } else { k }
    };
    let release_desc = Regex::new(r"DISTRIB_DESCRIPTION='([^']+)'")
        .ok()
        .and_then(|re| re.captures(sys_s))
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| ubus_board.get("release").and_then(|r| r.get("description")).and_then(|v| v.as_str()).unwrap_or("").to_string());
    let uptime_sec = grab_kv(sys_s, "UPSEC").parse::<i64>().ok();

    let kb_to_mb = |pat: &str| -> Option<f64> {
        Regex::new(pat).ok()?.captures(hw_s)?.get(1)?.as_str().parse::<f64>().ok().map(|kb| (kb / 1024.0 * 10.0).round() / 10.0)
    };
    let mem_total_mb = kb_to_mb(r"MemTotal:\s+(\d+)\s+kB");
    let mem_avail_mb = kb_to_mb(r"MemAvailable:\s+(\d+)\s+kB").or_else(|| kb_to_mb(r"MemFree:\s+(\d+)\s+kB"));

    let mut overlay_pct: Option<i64> = None;
    let mut overlay_free = String::new();
    for line in hw_s.lines() {
        if line.ends_with("/overlay") || line.contains(" /overlay") {
            let pts: Vec<&str> = line.split_whitespace().collect();
            for p in &pts {
                if let Some(pct_s) = p.strip_suffix('%') {
                    if let Ok(n) = pct_s.parse::<i64>() {
                        overlay_pct = Some(n);
                    }
                }
            }
            if pts.len() >= 4 {
                overlay_free = pts[3].to_string();
            }
        }
    }

    let mut eths = Vec::new();
    for line in secs.get("ETH").map(|s| s.as_str()).unwrap_or("").lines() {
        if !line.starts_with("IF=") {
            continue;
        }
        let mut kv = HashMap::new();
        for p in line.split('|') {
            if let Some((k, v)) = p.split_once('=') {
                kv.insert(k, v);
            }
        }
        eths.push(json!({
            "iface": kv.get("IF").copied().unwrap_or(""),
            "state": kv.get("state").copied().unwrap_or(""),
            "speed": kv.get("speed").and_then(|s| s.parse::<i64>().ok()),
            "duplex": kv.get("duplex").copied().unwrap_or(""),
            "rx_err": kv.get("rx_err").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
            "tx_err": kv.get("tx_err").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
        }));
    }

    let mut svcs: HashMap<String, (bool, bool, bool)> = HashMap::new();
    for line in secs.get("SERVICES").map(|s| s.as_str()).unwrap_or("").lines() {
        if !line.starts_with("SVC=") {
            continue;
        }
        let mut kv = HashMap::new();
        for p in line.split('|') {
            if let Some((k, v)) = p.split_once('=') {
                kv.insert(k, v);
            }
        }
        if let Some(name) = kv.get("SVC") {
            svcs.insert(
                name.to_string(),
                (
                    kv.get("exists").copied() == Some("1"),
                    kv.get("enabled").copied() == Some("1"),
                    kv.get("running").copied() == Some("1"),
                ),
            );
        }
    }

    let mut radios = parse_iwinfo_blocks(secs.get("IWINFO").map(|s| s.as_str()).unwrap_or(""));
    let surveys = parse_survey_and_stations(secs.get("SURVEY").map(|s| s.as_str()).unwrap_or(""));
    for r in &mut radios {
        let iface = r.get("iface").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(s) = surveys.get(iface) {
            if let Some(obj) = r.as_object_mut() {
                if let Some(so) = s.as_object() {
                    for (k, v) in so {
                        obj.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }

    let (neighbors, all_survey) = parse_scan_and_all_survey(secs.get("SCAN").map(|s| s.as_str()).unwrap_or(""));
    let grp = classify_device_group(&model, &board_name, &release_desc, &kernel, "", "");
    let fkey = grp.family_key.clone();
    let rf_rec = score_rf_channels(&neighbors, &all_survey, &fkey);

    let snmp_live = snmp::check_snmp_alqanas(ip, community).await;
    let agent_live = snmp::poll_alqanas_agent(ip, community, 700).await.is_some();
    let stats_local = secs.get("STATS").map(|s| s.trim().to_string()).unwrap_or_default();

    let uci_wifi = secs.get("UCI_WIFI").map(|s| s.as_str()).unwrap_or("");
    let uci_dhcp = secs.get("UCI_DHCP_FW").map(|s| s.as_str()).unwrap_or("");
    let hostapd = secs.get("HOSTAPD").map(|s| s.as_str()).unwrap_or("");

    // Hardware-calibrated analyzer (analyze_audit parity)
    let mut findings: Vec<Value> = Vec::new();
    if let Some(ma) = mem_avail_mb {
        if ma < 35.0 {
            findings.push(json!({"level": "crit", "area": "الهاردوير", "msg": format!("الرام المتاحة منخفضة جداً ({} MB)", ma)}));
        }
    }
    if let Some(op) = overlay_pct {
        if op >= 85 {
            findings.push(json!({"level": "crit", "area": "الفلاش", "msg": format!("ذاكرة /overlay شبه ممتلئة ({}%)", op)}));
        }
    }
    let up_eths: Vec<&Value> = eths
        .iter()
        .filter(|e| e.get("state").and_then(|v| v.as_str()) == Some("up"))
        .collect();
    let is_switch = known_switch_ips.contains(ip) || up_eths.len() >= 2;
    for e in &up_eths {
        let ifn = e.get("iface").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(spd) = e.get("speed").and_then(|v| v.as_i64()) {
            if spd == 100 && ifn != "br-lan" && ifn != "br0" {
                findings.push(json!({"level": "info", "area": "منفذ الإيثرنت", "msg": format!("موصل على سرعة 100Mbps ({} — قياسي لـ PoE)", ifn)}));
            } else if spd > 0 && spd < 100 && ifn != "br-lan" && ifn != "br0" {
                let lvl = if spd <= 10 { "crit" } else { "warn" };
                findings.push(json!({"level": lvl, "area": "الإيثرنت", "msg": format!("المنفذ {} يعمل بسرعة متدنية ({}Mbps) — افحص الكابل/القابس", ifn, spd)}));
            }
        }
        let errs = e.get("rx_err").and_then(|v| v.as_i64()).unwrap_or(0)
            + e.get("tx_err").and_then(|v| v.as_i64()).unwrap_or(0);
        if errs > 50 {
            findings.push(json!({"level": "crit", "area": "الإيثرنت", "msg": format!("أخطاء كابل/منفذ على {} ({} خطأ)", ifn, errs)}));
        }
    }

    if svcs.get("dnsmasq").map(|s| s.2).unwrap_or(false) && !uci_dhcp.contains("ignore='1'") {
        findings.push(json!({"level": "crit", "area": "الشبكة", "msg": "خدمة dnsmasq تعمل وقد تسرّب DHCP على الشبكة — يجب التحقق!"}));
    }
    let heavy: Vec<&str> = ["softethervpnclient", "xl2tpd", "odhcpd", "banip", "mwan3", "ttyd"]
        .into_iter()
        .filter(|s| svcs.get(*s).map(|x| x.2).unwrap_or(false))
        .collect();
    if !heavy.is_empty() {
        findings.push(json!({"level": "warn", "area": "الخدمات", "msg": format!("خدمات غير ضرورية تعمل في الخلفية: {}", heavy.join(", "))}));
    }
    if !agent_live && !svcs.get("snmpd").map(|s| s.2).unwrap_or(false) {
        findings.push(json!({"level": "warn", "area": "المراقبة", "msg": "وكيل المراقبة (alqanas-agent / SNMP) غير نشط على الجهاز"}));
    }
    if uci_wifi.contains("noscan='1'") || hostapd.contains("noscan=1") {
        findings.push(json!({"level": "crit", "area": "إعدادات RF (noscan)", "msg": "خيار Force 40MHz mode (noscan=1) مفعّل! يسبب هبوط سرعة 2.4G بشكل حاد — يجب إلغاؤه فوراً"}));
    }

    let mut ap_5g_cnt = 0usize;
    for r in &radios {
        let ch = r.get("channel").and_then(|v| v.as_i64()).unwrap_or(0);
        let freq = r.get("freq").and_then(|v| v.as_str()).unwrap_or("");
        let is_2g = freq.contains("2.4") || (1..=14).contains(&ch);
        let ht = r.get("htmode").and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
        let txp = r.get("txpower").and_then(|v| v.as_i64());
        let noise = r.get("noise").and_then(|v| v.as_i64());
        let busy = r.get("busy_pct").and_then(|v| v.as_f64());
        let ifn = r.get("iface").and_then(|v| v.as_str()).unwrap_or("");
        let mode = r.get("mode").and_then(|v| v.as_str()).unwrap_or("");

        if is_2g {
            if ch >= 12 {
                findings.push(json!({"level": "crit", "area": "الراديو 2.4G", "msg": format!("القناة {} غير مدعومة في كثير من الهواتف (الأفضل 1 أو 6 أو 11)", ch)}));
            } else if ch > 0 && !matches!(ch, 1 | 6 | 11) {
                findings.push(json!({"level": "warn", "area": "الراديو 2.4G", "msg": format!("القناة {} متداخلة وغير قياسية (الأفضل 1 أو 6 أو 11)", ch)}));
            }
            if let Some(n) = noise {
                if n >= -75 {
                    findings.push(json!({"level": "crit", "area": "الراديو 2.4G", "msg": format!("ضوضاء شديدة جداً على 2.4GHz ({} dBm)", n)}));
                } else if n >= -82 {
                    findings.push(json!({"level": "warn", "area": "الراديو 2.4G", "msg": format!("ضوضاء مرتفعة على 2.4GHz ({} dBm)", n)}));
                }
            }
            if matches!(ht.as_str(), "HT40" | "HE40" | "VHT40") {
                findings.push(json!({"level": "warn", "area": "الراديو 2.4G", "msg": format!("عرض القناة {} على 2.4GHz يزيد التداخل (الأفضل 20MHz)", ht)}));
            }
            if txp == Some(0) {
                findings.push(json!({"level": "crit", "area": "الراديو 2.4G", "msg": "قدرة بث 2.4GHz تساوي 0 dBm!"}));
            }
        } else {
            if mode == "Master" {
                ap_5g_cnt += 1;
            }
            if freq.contains("6.") || ht == "NOHT" {
                findings.push(json!({"level": "crit", "area": "الراديو 5G", "msg": format!("خلل في بث الواجهة {} ({} / {}) — يحتاج نقل القناة", ifn, freq, ht)}));
            }
            if (52..=144).contains(&ch) {
                findings.push(json!({"level": "warn", "area": "الراديو 5G", "msg": format!("القناة {} ضمن نطاق DFS وقد تتوقف عند استشعار رادار", ch)}));
            }
            if txp == Some(0) {
                findings.push(json!({"level": "crit", "area": "الراديو 5G", "msg": format!("قدرة بث 5GHz تساوي 0 dBm (القناة {})", ch)}));
            }
            if matches!(ht.as_str(), "VHT80" | "HE80") {
                findings.push(json!({"level": "warn", "area": "الراديو 5G", "msg": format!("عرض القناة {} على {} عريض للـ Hotspot (الأفضل 40MHz)", ht, ifn)}));
            }
            if fkey == "kt_malaki" && (36..=48).contains(&ch) {
                findings.push(json!({"level": "warn", "area": "الراديو 5G (الملكي)", "msg": "سوفت الملكي يقيّد قنوات 36-48 بـ 23 dBm — النقل إلى 149-165 يرفع الطاقة إلى 30 dBm"}));
            }
        }
        if let Some(b) = busy {
            let b_lbl = if is_2g { "2.4GHz" } else { "5GHz" };
            if b >= 60.0 {
                findings.push(json!({"level": "crit", "area": format!("إشغال {}", b_lbl), "msg": format!("إشغال الهواء حرج ({}%) — تداخل عالٍ", b)}));
            } else if b >= 45.0 {
                findings.push(json!({"level": "warn", "area": format!("إشغال {}", b_lbl), "msg": format!("إشغال الهواء مرتفع ({}%)", b)}));
            }
        }
    }
    if ap_5g_cnt > 2 {
        findings.push(json!({"level": "warn", "area": "الراديو 5G", "msg": format!("عدد إشارات 5GHz النشطة ({}) يتجاوز الحد المعتمد (إشارتان فقط)", ap_5g_cnt)}));
    }

    if !agent_live && !snmp_live.contains('=') && (stats_local.contains("Noise:") || stats_local.contains("w2=0,0,0,0,0|w5=0,0,0,0,0")) {
        findings.push(json!({"level": "warn", "area": "المراقبة", "msg": "سكربت alqanas_stats.sh قديم/معطّل ويحتاج ترقية للمراقب الموحّد"}));
    }
    if include_reboot_checks {
        if let Some(up) = uptime_sec {
            if up > 45 * 86400 {
                findings.push(json!({"level": "info", "area": "إعادة التشغيل", "msg": format!("الجهاز يعمل متواصلاً منذ {} يوماً", up / 86400)}));
            }
        }
    }

    let has_crit = findings.iter().any(|f| f.get("level").and_then(|v| v.as_str()) == Some("crit"));
    let has_warn = findings.iter().any(|f| f.get("level").and_then(|v| v.as_str()) == Some("warn"));
    let health = if has_crit { "critical" } else if has_warn { "warning" } else { "healthy" };

    log(&format!("[{}] اكتمل الفحص ({}) — الحالة: {} | ملاحظات: {}", ip, mode_txt, health, findings.len()));
    Ok(json!({
        "ip": ip,
        "audited_at": ts_now,
        "audit_mode": if do_scan { "deep_with_rf_scan" } else { "safe_zero_disconnect" },
        "ping_ms": rtt,
        "auth_method": format!("ssh({})", auth_lbl),
        "is_switch": is_switch,
        "identity": {
            "hostname": hostname,
            "description": desc,
            "model": model,
            "board_name": board_name,
            "family": grp.model_group,
            "model_group": grp.model_group,
            "fw_subgroup": grp.fw_subgroup,
            "family_key": fkey,
            "kernel": kernel,
            "release": release_desc,
            "uptime_sec": uptime_sec,
        },
        "hardware": {
            "mem_total_mb": mem_total_mb,
            "mem_avail_mb": mem_avail_mb,
            "overlay_use_pct": overlay_pct,
            "overlay_free": overlay_free,
        },
        "ethernet": eths,
        "radios": radios,
        "neighbors": neighbors,
        "rf_recommendations": rf_rec,
        "snmp": {
            "live_from_debian": snmp_live,
            "local_stats_script": stats_local,
        },
        "findings": findings,
        "health": health,
        "raw": {
            "UCI_NET": sanitize_secrets(secs.get("UCI_NET").map(|s| s.as_str()).unwrap_or("")),
            "UCI_WIFI": sanitize_secrets(uci_wifi),
            "UCI_DHCP_FW": sanitize_secrets(uci_dhcp),
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use tar::{Builder, Header};

    #[test]
    fn test_extract_ipk_and_merge_patch() {
        // Build inner data.tar.gz mimicking OpenWrt dropbear.ipk payload
        let inner_buf = {
            let enc = GzEncoder::new(Vec::new(), Compression::default());
            let mut b = Builder::new(enc);
            let mut h1 = Header::new_ustar();
            h1.set_mode(0o755);
            let bin = b"#!/bin/sh\necho dropbear\n";
            h1.set_size(bin.len() as u64);
            h1.set_cksum();
            b.append_data(&mut h1, "./usr/sbin/dropbear", &bin[..]).unwrap();

            let mut h2 = Header::new_ustar();
            h2.set_mode(0o600);
            let orig_cfg = b"should_be_skipped";
            h2.set_size(orig_cfg.len() as u64);
            h2.set_cksum();
            b.append_data(&mut h2, "./etc/config/dropbear", &orig_cfg[..]).unwrap();
            b.into_inner().unwrap().finish().unwrap()
        };

        // Wrap inner data.tar.gz inside outer ipk tar.gz
        let ipk_bytes = {
            let enc = GzEncoder::new(Vec::new(), Compression::default());
            let mut b = Builder::new(enc);
            let mut h = Header::new_ustar();
            h.set_mode(0o644);
            h.set_size(inner_buf.len() as u64);
            h.set_cksum();
            b.append_data(&mut h, "./data.tar.gz", &inner_buf[..]).unwrap();
            b.into_inner().unwrap().finish().unwrap()
        };

        let extracted = extract_ipk_data_entries(&ipk_bytes).expect("extract entries");
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].0, "usr/sbin/dropbear");
        assert_eq!(extracted[0].1, 0o755);

        let merged = build_universal_ssh_patch_tgz_ex(
            None,
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest alqanas-ephem-key"),
            None,
            &extracted,
        )
        .expect("merge patch");
        let dec = flate2::read::GzDecoder::new(std::io::Cursor::new(&merged));
        let mut ar = tar::Archive::new(dec);
        let names: Vec<String> = ar
            .entries()
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.path().ok().map(|p| p.to_string_lossy().to_string()))
            .collect();
        assert!(names.iter().any(|n| n == "usr/sbin/dropbear"));
        assert!(names.iter().any(|n| n == "etc/dropbear/authorized_keys"));
        assert!(names.iter().any(|n| n == "etc/rc.local"));
        assert!(names.iter().any(|n| n == "etc/config/dropbear"));
    }
}
