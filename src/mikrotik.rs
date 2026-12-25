use crate::config::{escape_routeros_str, validate_ipv4};
use crate::db::{Db, LbRouter};
use crate::snmp;
use md5::{Digest as _, Md5};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct RouterOsClient {
    stream: TcpStream,
}

impl RouterOsClient {
    pub async fn connect(host: &str, port: u16, user: &str, pass: &str) -> Result<Self, String> {
        let addr = format!("{}:{}", host.trim(), port);
        let stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("انتهت مهلة الاتصال بالمايكروتك {}", addr))?
            .map_err(|e| format!("تعذر الاتصال بالمايكروتك {}: {}", addr, e))?;
        let mut client = Self { stream };
        client.login(user, pass).await?;
        Ok(client)
    }

    async fn write_len(&mut self, len: usize) -> Result<(), String> {
        let bytes = if len < 0x80 {
            vec![len as u8]
        } else if len < 0x4000 {
            let v = len | 0x8000;
            vec![((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8]
        } else if len < 0x200000 {
            let v = len | 0xC00000;
            vec![((v >> 16) & 0xFF) as u8, ((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8]
        } else {
            let v = len | 0xE0000000;
            vec![
                ((v >> 24) & 0xFF) as u8,
                ((v >> 16) & 0xFF) as u8,
                ((v >> 8) & 0xFF) as u8,
                (v & 0xFF) as u8,
            ]
        };
        self.stream.write_all(&bytes).await.map_err(|e| e.to_string())
    }

    async fn read_len(&mut self) -> Result<usize, String> {
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(6), self.stream.read_exact(&mut b))
            .await
            .map_err(|_| "انتهت مهلة قراءة الرد".to_string())?
            .map_err(|e| e.to_string())?;
        let b0 = b[0] as usize;
        if (b0 & 0x80) == 0 {
            Ok(b0)
        } else if (b0 & 0xC0) == 0x80 {
            let mut r = [0u8; 1];
            self.stream.read_exact(&mut r).await.map_err(|e| e.to_string())?;
            Ok(((b0 & !0xC0) << 8) + r[0] as usize)
        } else if (b0 & 0xE0) == 0xC0 {
            let mut r = [0u8; 2];
            self.stream.read_exact(&mut r).await.map_err(|e| e.to_string())?;
            Ok(((b0 & !0xE0) << 16) + ((r[0] as usize) << 8) + r[1] as usize)
        } else if (b0 & 0xF0) == 0xE0 {
            let mut r = [0u8; 3];
            self.stream.read_exact(&mut r).await.map_err(|e| e.to_string())?;
            Ok(((b0 & !0xF0) << 24) + ((r[0] as usize) << 16) + ((r[1] as usize) << 8) + r[2] as usize)
        } else {
            let mut r = [0u8; 4];
            self.stream.read_exact(&mut r).await.map_err(|e| e.to_string())?;
            Ok(((r[0] as usize) << 24) + ((r[1] as usize) << 16) + ((r[2] as usize) << 8) + r[3] as usize)
        }
    }

    async fn write_sentence(&mut self, words: &[String]) -> Result<(), String> {
        for w in words {
            let b = w.as_bytes();
            self.write_len(b.len()).await?;
            if !b.is_empty() {
                self.stream.write_all(b).await.map_err(|e| e.to_string())?;
            }
        }
        self.write_len(0).await
    }

    async fn read_sentence(&mut self) -> Result<Vec<String>, String> {
        let mut words = Vec::new();
        loop {
            let ln = self.read_len().await?;
            if ln == 0 {
                return Ok(words);
            }
            let mut buf = vec![0u8; ln];
            self.stream.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            words.push(String::from_utf8_lossy(&buf).to_string());
        }
    }

    async fn talk(&mut self, words: &[String]) -> Result<(Vec<HashMap<String, String>>, HashMap<String, String>), String> {
        self.write_sentence(words).await?;
        let mut rows = Vec::new();
        let done_attrs;
        loop {
            let sent = self.read_sentence().await?;
            if sent.is_empty() {
                continue;
            }
            let tag = sent[0].as_str();
            let mut attrs = HashMap::new();
            for w in &sent[1..] {
                if let Some(rest) = w.strip_prefix('=') {
                    if let Some((k, v)) = rest.split_once('=') {
                        attrs.insert(k.to_string(), v.to_string());
                    } else {
                        attrs.insert(rest.to_string(), String::new());
                    }
                }
            }
            if tag == "!re" {
                rows.push(attrs);
            } else if tag == "!done" {
                done_attrs = attrs;
                break;
            } else if tag == "!trap" {
                let msg = attrs.get("message").cloned().unwrap_or_else(|| "RouterOS !trap".to_string());
                while let Ok(s2) = self.read_sentence().await {
                    if s2.first().map(|s| s.as_str()) == Some("!done") {
                        break;
                    }
                }
                return Err(msg);
            } else if tag == "!fatal" {
                return Err("RouterOS !fatal error".to_string());
            }
        }
        Ok((rows, done_attrs))
    }

    async fn login(&mut self, user: &str, pass: &str) -> Result<(), String> {
        let (_, done) = self
            .talk(&[
                "/login".to_string(),
                format!("=name={}", user),
                format!("=password={}", pass),
            ])
            .await?;
        if let Some(ret_hex) = done.get("ret") {
            let chal = hex::decode(ret_hex).map_err(|_| "bad challenge hex".to_string())?;
            let mut h = Md5::new();
            h.update([0u8]);
            h.update(pass.as_bytes());
            h.update(&chal);
            let resp = format!("00{}", hex::encode(h.finalize()));
            self.talk(&[
                "/login".to_string(),
                format!("=name={}", user),
                format!("=response={}", resp),
            ])
            .await?;
        }
        Ok(())
    }

    pub async fn query(&mut self, cmd: &str, proplist: &[&str]) -> Result<Vec<HashMap<String, String>>, String> {
        let mut words = vec![cmd.to_string()];
        if !proplist.is_empty() {
            words.push(format!("=.proplist={}", proplist.join(",")));
        }
        let (rows, _) = tokio::time::timeout(Duration::from_secs(8), self.talk(&words))
            .await
            .map_err(|_| format!("انتهت مهلة قراءة {} من المايكروتيك", cmd))??;
        Ok(rows)
    }
}

async fn extract_bypassed_from_api(api: &mut RouterOsClient, exclude_mac: &str) -> Vec<Value> {
    extract_bypassed_details(api, exclude_mac).await.0
}

async fn extract_bypassed_details(api: &mut RouterOsClient, exclude_mac: &str) -> (Vec<Value>, Vec<Value>, Value) {
    let mut bypassed = Vec::new();
    let mut disabled_bypassed = Vec::new();
    let mut seen_macs = HashSet::new();
    let ex = exclude_mac.trim().to_uppercase();
    let mut total_rows = 0usize;
    let mut subnet_only = 0usize;

    if let Ok(binds) = api.query("/ip/hotspot/ip-binding/print", &["mac-address", "address", "to-address", "type", "comment", "disabled"]).await {
        total_rows = binds.len();
        for b in binds {
            if b.get("type").map(|s| s.to_lowercase()).as_deref() != Some("bypassed") {
                continue;
            }
            let bmac = norm_mac(b.get("mac-address").map(|s| s.as_str()));
            if bmac.len() != 17 {
                subnet_only += 1;
                continue;
            }
            if !ex.is_empty() && bmac == ex {
                continue;
            }
            if !seen_macs.insert(bmac.clone()) {
                continue;
            }
            let is_dis = b.get("disabled").map(|s| s == "true").unwrap_or(false);
            let addr = b.get("address").filter(|s| !s.is_empty()).or_else(|| b.get("to-address").filter(|s| !s.is_empty())).cloned().unwrap_or_default();
            let label = b.get("comment").filter(|s| !s.trim().is_empty())
                .or_else(|| if addr.is_empty() { None } else { Some(&addr) })
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| bmac.clone());
            let obj = json!({"mac": bmac, "address": addr, "label": label, "disabled": is_dis});
            if is_dis {
                disabled_bypassed.push(obj);
            } else {
                bypassed.push(obj);
            }
        }
    }

    let mut live_hosts = Vec::new();
    if let Ok(hosts) = api.query("/ip/hotspot/host/print", &["mac-address", "address", "to-address", "comment", "bypassed", "authorized"]).await {
        for h in hosts {
            let hmac = norm_mac(h.get("mac-address").map(|s| s.as_str()));
            if hmac.len() != 17 || (!ex.is_empty() && hmac == ex) || !seen_macs.insert(hmac.clone()) {
                continue;
            }
            let addr = h.get("to-address").filter(|s| !s.is_empty()).or_else(|| h.get("address").filter(|s| !s.is_empty())).cloned().unwrap_or_default();
            let label = h.get("comment").filter(|s| !s.trim().is_empty()).map(|s| s.trim().to_string()).unwrap_or_else(|| if addr.is_empty() { hmac.clone() } else { addr.clone() });
            live_hosts.push(json!({"mac": hmac, "address": addr, "label": label, "bypassed": h.get("bypassed").map(|s| s == "true").unwrap_or(false)}));
        }
    }

    let counts = json!({
        "total_bindings": total_rows,
        "active_bypassed": bypassed.len(),
        "disabled_bypassed": disabled_bypassed.len(),
        "subnet_only": subnet_only,
        "live_hosts": live_hosts.len(),
    });
    (bypassed, disabled_bypassed, json!({"counts": counts, "hosts": live_hosts}))
}

pub async fn fetch_live_bypass_rich(
    mt_ip: &str,
    port: u16,
    user: &str,
    pass: &str,
    server_mac: &str,
) -> Result<Value, String> {
    let mut api = RouterOsClient::connect(mt_ip, port, user, pass).await?;
    let (bypassed, disabled_bypassed, extra) = extract_bypassed_details(&mut api, server_mac).await;
    Ok(json!({
        "bypassed": bypassed,
        "disabled_bypassed": disabled_bypassed,
        "hosts": extra.get("hosts").cloned().unwrap_or_else(|| json!([])),
        "counts": extra.get("counts").cloned().unwrap_or_else(|| json!({})),
    }))
}

pub async fn fetch_live_bypass(
    mt_ip: &str,
    port: u16,
    user: &str,
    pass: &str,
    server_mac: &str,
) -> Result<Vec<Value>, String> {
    let mut api = RouterOsClient::connect(mt_ip, port, user, pass).await?;
    Ok(extract_bypassed_from_api(&mut api, server_mac).await)
}

pub fn format_duration_ar(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{} ثانية", s)
    } else if s < 3600 {
        format!("{} دقيقة", s / 60)
    } else {
        let h = s / 3600;
        let m = (s % 3600) / 60;
        if m == 0 {
            format!("{} ساعة", h)
        } else {
            format!("{} ساعة و{} دقيقة", h, m)
        }
    }
}

pub async fn verify_and_locate(
    mt_ip: &str,
    api_port: u16,
    api_user: &str,
    api_pass: &str,
    box_mac: &str,
    box_ip_fallback: &str,
    role: &str,
) -> Result<Value, String> {
    if !validate_ipv4(mt_ip) {
        return Err("عنوان IP المايكروتك غير صالح".to_string());
    }
    let mut api = RouterOsClient::connect(mt_ip, api_port, api_user, api_pass).await?;
    let identity = api
        .query("/system/identity/print", &["name"])
        .await
        .ok()
        .and_then(|r| r.into_iter().next())
        .and_then(|m| m.get("name").cloned())
        .unwrap_or_default();

    let mac_target = box_mac.trim().to_uppercase();
    let mut assigned_ip = String::new();
    let mut dhcp_srv = String::new();
    let mut mac_found = false;
    let mut found_in_lease = false;

    if !mac_target.is_empty() && mac_target != "00:00:00:00:00:00" {
        if let Ok(leases) = api.query("/ip/dhcp-server/lease/print", &["address", "mac-address", "server", "dynamic"]).await {
            for row in leases {
                if row.get("mac-address").map(|s| s.trim().to_uppercase()).as_deref() == Some(&mac_target) {
                    assigned_ip = row.get("address").cloned().unwrap_or_default();
                    dhcp_srv = row.get("server").cloned().unwrap_or_default();
                    found_in_lease = true;
                    mac_found = true;
                    break;
                }
            }
        }
        if assigned_ip.is_empty() {
            if let Ok(arps) = api.query("/ip/arp/print", &["address", "mac-address"]).await {
                for row in arps {
                    if row.get("mac-address").map(|s| s.trim().to_uppercase()).as_deref() == Some(&mac_target) {
                        assigned_ip = row.get("address").cloned().unwrap_or_default();
                        mac_found = true;
                        break;
                    }
                }
            }
        }
    }

    let final_ip = if !assigned_ip.is_empty() {
        assigned_ip
    } else if !box_ip_fallback.is_empty() {
        box_ip_fallback.to_string()
    } else {
        "192.168.88.250".to_string()
    };

    let static_script = if !mac_target.is_empty() && mac_target != "00:00:00:00:00:00" {
        if found_in_lease {
            format!(
                "/ip dhcp-server lease make-static [find mac-address={}]\n/ip dhcp-server lease set [find mac-address={}] comment=\"System-Monitor-Static\"",
                mac_target, mac_target
            )
        } else {
            let srv_part = if dhcp_srv.is_empty() {
                String::new()
            } else {
                format!(" server=\"{}\"", escape_routeros_str(&dhcp_srv))
            };
            format!(
                "/ip dhcp-server lease add address={} mac-address={}{} comment=\"System-Monitor-Static\"",
                final_ip, mac_target, srv_part
            )
        }
    } else {
        String::new()
    };

    let is_lb = role == "lb" || role == "loadbalancer";
    let is_dist = role == "distribution";
    let mut wan_ifaces = Vec::new();
    let mut vlans = Vec::new();
    let mut seen_vlan_names = HashSet::new();
    if let Ok(ifaces) = api.query("/interface/print", &["name", "type", "running", "disabled", "comment"]).await {
        for it in ifaces {
            let name = it.get("name").cloned().unwrap_or_default();
            let itype = it.get("type").map(|s| s.to_lowercase()).unwrap_or_default();
            let disabled = it.get("disabled").map(|s| s == "true").unwrap_or(false);
            let running = it.get("running").map(|s| s == "true").unwrap_or(false);
            if name.is_empty() || disabled {
                continue;
            }
            let nl = name.to_lowercase();
            if is_lb {
                let rec = itype == "pppoe-out" || nl.starts_with("pppoe") || nl.starts_with("wan");
                if rec || matches!(itype.as_str(), "ether" | "lte" | "l2tp-out" | "pptp-out") || nl.starts_with("isp") {
                    wan_ifaces.push(json!({"name": name, "type": itype, "running": running, "recommended": rec}));
                }
            } else if is_dist {
                let is_vlan = itype == "vlan" || nl.starts_with("vlan") || nl.contains("vln");
                let is_est_or_port = matches!(itype.as_str(), "bridge" | "ether") && nl != "lo";
                if (is_vlan || is_est_or_port) && seen_vlan_names.insert(name.clone()) {
                    let est_cand = !is_vlan || nl.contains("est") || nl.contains("hest") || nl.contains("rest");
                    vlans.push(json!({"name": name, "type": itype, "running": running, "is_estiraha_cand": est_cand}));
                }
            } else {
                // Single unified router: keep WANs separate from VLANs / bridge ports
                let is_vlan = itype == "vlan" || nl.starts_with("vlan") || nl.contains("vln");
                let is_est_bridge = itype == "bridge" || nl.contains("est") || nl.contains("hest") || nl.contains("rest");
                if is_vlan || is_est_bridge {
                    if seen_vlan_names.insert(name.clone()) {
                        vlans.push(json!({"name": name, "type": itype, "running": running, "is_estiraha_cand": is_est_bridge}));
                    }
                } else {
                    let rec = itype == "pppoe-out" || nl.starts_with("pppoe") || nl.starts_with("wan");
                    if rec || matches!(itype.as_str(), "ether" | "lte" | "l2tp-out" | "pptp-out") || nl.starts_with("isp") {
                        wan_ifaces.push(json!({"name": name, "type": itype, "running": running, "recommended": rec}));
                    }
                }
            }
        }
    }

    let bypassed = if !is_lb {
        extract_bypassed_from_api(&mut api, &mac_target).await
    } else {
        Vec::new()
    };

    Ok(json!({
        "ok": true,
        "identity": identity,
        "role": role,
        "ip": mt_ip,
        "mac_found": mac_found,
        "assigned_ip": final_ip,
        "dhcp_server": dhcp_srv,
        "static_ip_script": static_script,
        "wan_ifaces": wan_ifaces,
        "vlans": vlans,
        "bypassed": bypassed,
    }))
}

// ===================== FULL ACCURATE MIKROTIK ENGINE =====================

#[derive(Default)]
struct RouterRuntime {
    prev_uptime: Option<i64>,
    prev_if: HashMap<String, (u64, u64, f64)>, // iface -> (in_bytes, out_bytes, epoch_sec)
    prev_running: HashMap<String, bool>,
    down_since: HashMap<String, String>,
    known_wans: HashSet<String>,
    prev_host: HashMap<String, (u64, u64, f64)>, // mac -> (bytes_in, bytes_out, epoch_sec)
    prev_online: Option<bool>,
    fail_streak: u32,
    ok_streak: u32,
    confirmed_down: bool,
    down_since_epoch: Option<i64>,
    wan_fail_streak: HashMap<String, u32>,
    wan_ok_streak: HashMap<String, u32>,
    wan_confirmed_down: HashSet<String>,
    wan_down_epoch: HashMap<String, i64>,
}

#[derive(Default)]
pub struct MtRuntime {
    dist: RouterRuntime,
    lbs: HashMap<String, RouterRuntime>,
    ap_enrichment: HashMap<String, Value>,
}

impl MtRuntime {
    pub fn get_ap_enrichment(&self, ip: &str) -> Value {
        self.ap_enrichment.get(ip).cloned().unwrap_or_else(|| json!({}))
    }
}

struct IfaceSnap {
    running: bool,
    in_bytes: Option<u64>,
    out_bytes: Option<u64>,
}

pub struct MtCycleOutput {
    pub payload: Value,
    pub alerts: Vec<(String, String, String, String)>, // (kind, key, severity, message)
}

fn now_epoch_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn norm_mac(raw: Option<&str>) -> String {
    let s = raw.unwrap_or("").trim().to_uppercase().replace('-', ":");
    let hex_only: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex_only.len() == 12 {
        (0..6)
            .map(|i| &hex_only[i * 2..i * 2 + 2])
            .collect::<Vec<_>>()
            .join(":")
    } else {
        String::new()
    }
}

fn norm_prefix(raw: &str, default_p: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return default_p.to_string();
    }
    if s.ends_with('.') {
        s.to_string()
    } else {
        format!("{}.", s)
    }
}

fn safe_delta(cur_b: Option<u64>, prev_b: Option<u64>, dt_sec: f64, max_mbps: f64) -> (i64, f64) {
    let (Some(cur), Some(prev)) = (cur_b, prev_b) else {
        return (0, 0.0);
    };
    if dt_sec < 2.0 || cur < prev {
        return (0, 0.0);
    }
    let delta = cur - prev;
    let mbps = (delta as f64 * 8.0) / (dt_sec * 1_000_000.0);
    if mbps.is_nan() || mbps.is_infinite() || mbps > max_mbps {
        return (0, 0.0);
    }
    (delta as i64, round2(mbps))
}

fn oid_idx(oid: &str) -> Option<&str> {
    oid.rsplit('.').next()
}

fn parse_routeros_temp_or_volt(raw: Option<f64>, is_temp: bool) -> Option<f64> {
    let n = raw?;
    if is_temp {
        if n > 0.0 && n < 1500.0 {
            Some(if n > 120.0 { round1(n / 10.0) } else { round1(n) })
        } else {
            None
        }
    } else if n > 50.0 && n < 700.0 {
        Some(round1(n / 10.0))
    } else {
        None
    }
}

fn vlan_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(?:hs-)?vlan(\d+)$").unwrap())
}

fn parse_admin_devices(mt_cfg: &Value, db: &Db) -> Vec<(String, String)> {
    let from_cfg = mt_cfg.get("admin_bypass_devices").and_then(|v| v.as_array());
    let fallback_val: Value;
    let arr_opt = if let Some(a) = from_cfg {
        Some(a)
    } else {
        let raw = db.get_setting("admin_bypass_devices", "[]");
        fallback_val = serde_json::from_str(&raw).unwrap_or_else(|_| json!([]));
        fallback_val.as_array()
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(arr) = arr_opt {
        for item in arr {
            let mac = norm_mac(item.get("mac").and_then(|v| v.as_str()));
            if mac.len() == 17 && seen.insert(mac.clone()) {
                let label = item
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&mac)
                    .chars()
                    .take(40)
                    .collect::<String>();
                out.push((mac, label));
            }
        }
    }
    out
}

pub async fn poll_router_health_snmp(ip: &str, community: &str) -> Value {
    let (_, ping_ms) = snmp::ping_quick(ip).await;
    let basic = snmp::snmp_get(
        ip,
        community,
        &[
            snmp::OID_SYS_DESCR,
            snmp::OID_SYS_UPTIME,
            snmp::OID_SYS_NAME,
            snmp::OID_MT_TEMP_V6,
            snmp::OID_MT_PROC_TEMP_V6,
            snmp::OID_MT_VOLT_V6,
        ],
        2200,
    )
    .await;
    if basic.is_empty() {
        return json!({"online": false, "ip": ip, "ping_ms": ping_ms});
    }
    let sys_descr = basic.get(snmp::OID_SYS_DESCR).and_then(|v| v.as_string()).unwrap_or_default();
    let sys_name = basic.get(snmp::OID_SYS_NAME).and_then(|v| v.as_string()).unwrap_or_default();
    let uptime_sec = basic.get(snmp::OID_SYS_UPTIME).and_then(|v| v.as_u64()).map(|t| (t / 100) as i64);

    // CPU cores average via hrProcessorLoad
    let loads = snmp::snmp_walk(ip, community, snmp::OID_HR_PROC_LOAD, 32, 1800).await;
    let load_vals: Vec<i64> = loads.iter().filter_map(|(_, v)| v.as_i64()).collect();
    let cpu_cores = load_vals.len();
    let cpu_pct = if load_vals.is_empty() {
        None
    } else {
        Some((load_vals.iter().sum::<i64>() as f64 / load_vals.len() as f64).round() as i64)
    };

    // Storage (RAM, System Disk, Extra SSD/M.2/USB disks)
    let st_descrs = snmp::snmp_walk(ip, community, snmp::OID_HR_STORAGE_DESCR, 32, 1800).await;
    let mut ram_total_mb: Option<f64> = None;
    let mut ram_used_mb: Option<f64> = None;
    let mut ram_used_pct: Option<i64> = None;
    let mut disk_total_mb: Option<f64> = None;
    let mut disk_used_mb: Option<f64> = None;
    let mut disk_used_pct: Option<i64> = None;
    let mut extra_disks: Vec<Value> = Vec::new();
    if !st_descrs.is_empty() {
        let units_map: HashMap<String, f64> = snmp::snmp_walk(ip, community, snmp::OID_HR_STORAGE_UNITS, 32, 1500)
            .await
            .into_iter()
            .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_f64()?)))
            .collect();
        let size_map: HashMap<String, f64> = snmp::snmp_walk(ip, community, snmp::OID_HR_STORAGE_SIZE, 32, 1500)
            .await
            .into_iter()
            .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_f64()?)))
            .collect();
        let used_map: HashMap<String, f64> = snmp::snmp_walk(ip, community, snmp::OID_HR_STORAGE_USED, 32, 1500)
            .await
            .into_iter()
            .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_f64()?)))
            .collect();

        for (oid, val) in st_descrs {
            let Some(idx) = oid_idx(&oid) else { continue };
            let Some(descr) = val.as_string() else { continue };
            let Some(&unit) = units_map.get(idx) else { continue };
            let Some(&sz) = size_map.get(idx) else { continue };
            let Some(&us) = used_map.get(idx) else { continue };
            if sz <= 0.0 || unit <= 0.0 {
                continue;
            }
            let tot_mb = round1((sz * unit) / (1024.0 * 1024.0));
            let used_mb = round1((us * unit) / (1024.0 * 1024.0));
            let pct = ((us * 100.0) / sz).round().clamp(0.0, 100.0) as i64;
            let dl = descr.to_lowercase();
            if dl.contains("main memory") || dl.contains("physical memory") || dl == "memory" {
                ram_total_mb = Some(tot_mb);
                ram_used_mb = Some(used_mb);
                ram_used_pct = Some(pct);
            } else if dl.contains("system disk") || dl == "flash" {
                disk_total_mb = Some(tot_mb);
                disk_used_mb = Some(used_mb);
                disk_used_pct = Some(pct);
            } else if dl.contains("disk") || dl.contains("m.2") || dl.contains("ssd") || dl.contains("usb") {
                extra_disks.push(json!({
                    "name": descr,
                    "used_pct": pct,
                    "used_gb": round2(used_mb / 1024.0),
                    "total_gb": round2(tot_mb / 1024.0),
                }));
            }
        }
    }

    // Temperature & Voltage (RouterOS v6 scalars, fallback to v7 gauge table)
    let mut temp_c = parse_routeros_temp_or_volt(
        basic.get(snmp::OID_MT_TEMP_V6).or_else(|| basic.get(snmp::OID_MT_PROC_TEMP_V6)).and_then(|v| v.as_f64()),
        true,
    );
    let mut voltage = parse_routeros_temp_or_volt(
        basic.get(snmp::OID_MT_VOLT_V6).and_then(|v| v.as_f64()),
        false,
    );
    if temp_c.is_none() || voltage.is_none() {
        let g_names = snmp::snmp_walk(ip, community, snmp::OID_MT_GAUGE_NAME, 32, 1600).await;
        if !g_names.is_empty() {
            let g_vals: HashMap<String, f64> = snmp::snmp_walk(ip, community, snmp::OID_MT_GAUGE_VAL, 32, 1600)
                .await
                .into_iter()
                .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_f64()?)))
                .collect();
            for (oid, val) in g_names {
                let Some(idx) = oid_idx(&oid) else { continue };
                let Some(nm) = val.as_string() else { continue };
                let nml = nm.to_lowercase();
                let Some(&gv) = g_vals.get(idx) else { continue };
                if nml.contains("temp") && temp_c.is_none() {
                    temp_c = parse_routeros_temp_or_volt(Some(gv), true);
                } else if nml.contains("volt") && voltage.is_none() {
                    voltage = parse_routeros_temp_or_volt(Some(gv), false);
                }
            }
        }
    }

    json!({
        "online": true,
        "ip": ip,
        "ping_ms": ping_ms,
        "sys_descr": sys_descr,
        "sys_name": sys_name,
        "uptime_sec": uptime_sec,
        "uptime_str": snmp::format_uptime(uptime_sec),
        "cpu_pct": cpu_pct,
        "cpu_cores": if cpu_cores > 0 { Some(cpu_cores) } else { None },
        "ram_used_pct": ram_used_pct,
        "ram_used_mb": ram_used_mb,
        "ram_total_mb": ram_total_mb,
        "disk_used_pct": disk_used_pct,
        "disk_used_mb": disk_used_mb,
        "disk_total_mb": disk_total_mb,
        "extra_disks": extra_disks,
        "temp_c": temp_c,
        "voltage": voltage,
    })
}

async fn poll_interfaces_snmp(ip: &str, community: &str) -> HashMap<String, IfaceSnap> {
    let mut names = snmp::snmp_walk(ip, community, snmp::OID_IF_NAME_TREE, 4096, 2500).await;
    if names.is_empty() {
        names = snmp::snmp_walk(ip, community, snmp::OID_IF_DESCR_TREE, 4096, 2500).await;
    }
    if names.is_empty() {
        return HashMap::new();
    }
    let opers: HashMap<String, i64> = snmp::snmp_walk(ip, community, snmp::OID_IF_OPER, 4096, 2200)
        .await
        .into_iter()
        .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_i64()?)))
        .collect();
    let hc_in: HashMap<String, u64> = snmp::snmp_walk(ip, community, snmp::OID_IF_HC_IN, 4096, 2200)
        .await
        .into_iter()
        .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_u64()?)))
        .collect();
    let hc_out: HashMap<String, u64> = snmp::snmp_walk(ip, community, snmp::OID_IF_HC_OUT, 4096, 2200)
        .await
        .into_iter()
        .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_u64()?)))
        .collect();
    let in32: HashMap<String, u64> = if hc_in.is_empty() {
        snmp::snmp_walk(ip, community, snmp::OID_IF_IN_32, 4096, 2000)
            .await
            .into_iter()
            .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_u64()?)))
            .collect()
    } else {
        HashMap::new()
    };
    let out32: HashMap<String, u64> = if hc_out.is_empty() {
        snmp::snmp_walk(ip, community, snmp::OID_IF_OUT_32, 4096, 2000)
            .await
            .into_iter()
            .filter_map(|(o, v)| Some((oid_idx(&o)?.to_string(), v.as_u64()?)))
            .collect()
    } else {
        HashMap::new()
    };

    let mut out = HashMap::new();
    for (oid, val) in names {
        let Some(idx) = oid_idx(&oid) else { continue };
        let Some(nm) = val.as_string() else { continue };
        let name = nm.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let running = opers.get(idx).copied() == Some(1);
        let in_b = hc_in.get(idx).or_else(|| in32.get(idx)).copied();
        let out_b = hc_out.get(idx).or_else(|| out32.get(idx)).copied();
        out.insert(
            name,
            IfaceSnap {
                running,
                in_bytes: in_b,
                out_bytes: out_b,
            },
        );
    }
    out
}

pub async fn poll_mikrotik_cycle(
    db: &Db,
    rt_mutex: &std::sync::Mutex<MtRuntime>,
    mt_cfg: &Value,
    lb_routers: &[LbRouter],
    global_comm: &str,
    known_ap_ips: &HashSet<String>,
    ts: &str,
    max_rows: i64,
) -> MtCycleOutput {
    let tg_prefs = db.get_telegram_prefs();
    let down_req = tg_prefs.get("down_fail_cycles").and_then(|v| v.as_i64()).unwrap_or(3).clamp(1, 10) as u32;
    let up_req = tg_prefs.get("up_ok_cycles").and_then(|v| v.as_i64()).unwrap_or(2).clamp(1, 10) as u32;
    let mut alerts: Vec<(String, String, String, String)> = Vec::new();
    let enabled = mt_cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    if !enabled {
        return MtCycleOutput {
            payload: json!({"enabled": false, "waiting": false}),
            alerts,
        };
    }

    let now_epoch = now_epoch_f64();
    let dist_ip = mt_cfg.get("dist_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let cfg_comm = mt_cfg
        .get("snmp_community")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(global_comm);
    let comm = if cfg_comm.is_empty() { "public" } else { cfg_comm };
    let api_port = mt_cfg.get("api_port").and_then(|v| v.as_u64()).unwrap_or(8728).clamp(1, 65535) as u16;
    let api_user = mt_cfg.get("api_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let api_pass = if let Some(enc) = mt_cfg.get("api_pass_enc").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        db.decrypt_value(enc)
    } else {
        mt_cfg.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").to_string()
    };

    let vlan_tracking = mt_cfg.get("vlan_tracking_enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    let vlan_prefix = norm_prefix(mt_cfg.get("vlan_subnet_prefix").and_then(|v| v.as_str()).unwrap_or("10.50."), "10.50.");
    let ap_prefix = norm_prefix(mt_cfg.get("ap_subnet_prefix").and_then(|v| v.as_str()).unwrap_or("10.0.2."), "10.0.2.");
    let noise_floor = mt_cfg
        .get("vlan_noise_floor_mbps")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.05)
        .clamp(0.0, 5.0);
    let admin_cfg = parse_admin_devices(mt_cfg, db);

    let mut est_targets: HashSet<String> = db
        .get_estiraha_vlans()
        .into_iter()
        .map(|s| s.trim().trim_matches(|c| c == '<' || c == '>' || c == ' ').to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if est_targets.is_empty() {
        let single = mt_cfg.get("estiraha_vlan_name").and_then(|v| v.as_str()).unwrap_or("").trim().trim_matches(|c| c == '<' || c == '>' || c == ' ').to_lowercase();
        if !single.is_empty() {
            est_targets.insert(single);
        }
    }

    // Build effective LB list (fallback to mt_cfg.lb_ip if lb_routers table empty)
    let mut eff_lbs: Vec<LbRouter> = lb_routers.iter().filter(|r| validate_ipv4(&r.ip)).cloned().collect();
    if eff_lbs.is_empty() {
        let single_lb = mt_cfg.get("lb_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if validate_ipv4(&single_lb) {
            eff_lbs.push(LbRouter {
                id: "lb1".into(),
                name: "راوتر الدمج الرئيسي".into(),
                ip: single_lb,
                api_port,
                api_user: api_user.clone(),
                api_pass: api_pass.clone(),
                selected_wans: Vec::new(),
            });
        }
    }

    // -------------------- 1) POLL LOAD-BALANCER(S) --------------------
    let mut lb_results: Vec<Value> = Vec::new();
    let mut all_wan_lines: Vec<Value> = Vec::new();
    let mut total_lb_dl = 0.0f64;
    let mut total_lb_ul = 0.0f64;
    let mut total_lb_d_dl = 0i64;
    let mut total_lb_d_ul = 0i64;
    let mut total_wan_up = 0i64;
    let mut total_wan_all = 0i64;
    let mut any_lb_online = false;

    for lb in &eff_lbs {
        let health = poll_router_health_snmp(&lb.ip, comm).await;
        let online = health.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
        let rt_key = if lb.id.is_empty() { lb.ip.clone() } else { lb.id.clone() };

        if !online {
            let mut should_alert_down = false;
            {
                let mut rt = rt_mutex.lock().unwrap();
                let entry = rt.lbs.entry(rt_key.clone()).or_default();
                entry.ok_streak = 0;
                if entry.prev_online.is_some() {
                    entry.fail_streak += 1;
                    if entry.fail_streak >= down_req && !entry.confirmed_down {
                        entry.confirmed_down = true;
                        entry.down_since_epoch = Some(now_epoch as i64);
                        should_alert_down = true;
                    }
                }
                entry.prev_online = Some(false);
            }
            if should_alert_down {
                let msg = format!("انقطع الاتصال براوتر الدمج {} ({})", lb.name, lb.ip);
                db.add_mikrotik_wan_event(ts, "loadbalancer", &lb.ip, "", "router_down", "crit", &msg);
                alerts.push(("mt_down".into(), lb.ip.clone(), "crit".into(), msg));
            }
            let mut obj = health;
            if let Some(m) = obj.as_object_mut() {
                m.insert("id".into(), json!(lb.id));
                m.insert("name".into(), json!(lb.name));
                m.insert("label".into(), json!(lb.name));
                m.insert("dl_mbps".into(), json!(0.0));
                m.insert("ul_mbps".into(), json!(0.0));
                m.insert("wan_up".into(), json!(0));
                m.insert("wan_total".into(), json!(0));
                m.insert("wan_lines".into(), json!([]));
                m.insert("lan_out".into(), Value::Null);
            }
            lb_results.push(obj);
            continue;
        }

        any_lb_online = true;
        let ifaces = poll_interfaces_snmp(&lb.ip, comm).await;
        let cur_up = health.get("uptime_sec").and_then(|v| v.as_i64());

        let (prev_if, prev_run, mut down_since, mut known_wans, mut wan_fail, mut wan_ok, mut wan_conf_down, mut wan_down_ep, rebooted, back_online, down_dur_s) = {
            let mut rt = rt_mutex.lock().unwrap();
            let entry = rt.lbs.entry(rt_key.clone()).or_default();
            entry.fail_streak = 0;
            let mut back = false;
            let mut dur_s = 0i64;
            if entry.confirmed_down {
                entry.ok_streak += 1;
                if entry.ok_streak >= up_req {
                    entry.confirmed_down = false;
                    dur_s = entry.down_since_epoch.map(|e| (now_epoch as i64 - e).max(0)).unwrap_or(0);
                    entry.down_since_epoch = None;
                    back = true;
                }
            }
            entry.prev_online = Some(true);
            let reb = matches!((entry.prev_uptime, cur_up), (Some(pu), Some(cu)) if cu + 10 < pu);
            if reb {
                entry.prev_if.clear();
            }
            entry.prev_uptime = cur_up;
            (
                entry.prev_if.clone(),
                entry.prev_running.clone(),
                entry.down_since.clone(),
                entry.known_wans.clone(),
                entry.wan_fail_streak.clone(),
                entry.wan_ok_streak.clone(),
                entry.wan_confirmed_down.clone(),
                entry.wan_down_epoch.clone(),
                reb,
                back,
                dur_s,
            )
        };

        if back_online {
            let msg = format!("عاد راوتر الدمج {} ({}) للعمل ✓ (مدة الانقطاع: {})", lb.name, lb.ip, format_duration_ar(down_dur_s));
            db.add_mikrotik_wan_event(ts, "loadbalancer", &lb.ip, "", "router_up", "ok", &msg);
            alerts.push(("mt_up".into(), lb.ip.clone(), "ok".into(), msg));
        }
        if rebooted {
            let msg = format!("تم رصد إعادة تشغيل راوتر الدمج {} ({})", lb.name, lb.ip);
            db.add_mikrotik_wan_event(ts, "loadbalancer", &lb.ip, "", "router_rebooted", "warn", &msg);
            alerts.push(("mt_reboot".into(), lb.ip.clone(), "warn".into(), msg));
        }

        let est_set: HashSet<String> = db.get_estiraha_vlans().into_iter().collect();
        let sel_set: HashSet<String> = lb
            .selected_wans
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !est_set.contains(s))
            .collect();
        let mut tracked_wans: HashSet<String> = if !sel_set.is_empty() {
            sel_set.clone()
        } else {
            ifaces
                .keys()
                .filter(|k| k.to_lowercase().starts_with("pppoe-out"))
                .cloned()
                .collect()
        };
        for kw in &known_wans {
            if sel_set.is_empty() && !est_set.contains(kw) {
                tracked_wans.insert(kw.clone());
            }
        }
        let mut sorted_wans: Vec<String> = tracked_wans.into_iter().collect();
        sorted_wans.sort();

        let mut new_prev_if = prev_if.clone();
        let mut new_prev_run = prev_run.clone();
        let mut lb_dl = 0.0f64;
        let mut lb_ul = 0.0f64;
        let mut lb_d_dl = 0i64;
        let mut lb_d_ul = 0i64;
        let mut lb_wan_up = 0i64;
        let mut lb_wan_lines: Vec<Value> = Vec::new();
        let mut db_wan_rows: Vec<(String, bool, f64, f64, i64, i64)> = Vec::new();

        for wname in &sorted_wans {
            let snap = ifaces.get(wname);
            if snap.is_some() {
                known_wans.insert(wname.clone());
            }
            if snap.is_none() && !known_wans.contains(wname) {
                // Skip interfaces never observed on this LB router (e.g., Dist-side Estiraha/VLAN port left over in old DB)
                continue;
            }
            let running = snap.map(|s| s.running).unwrap_or(false);
            let was_running = prev_run.get(wname).copied();
            if !running {
                wan_ok.insert(wname.clone(), 0);
                if was_running.is_some() {
                    let fs = *wan_fail.get(wname).unwrap_or(&0) + 1;
                    wan_fail.insert(wname.clone(), fs);
                    if !down_since.contains_key(wname) {
                        down_since.insert(wname.clone(), ts.to_string());
                    }
                    if fs >= down_req && !wan_conf_down.contains(wname) {
                        wan_conf_down.insert(wname.clone());
                        wan_down_ep.insert(wname.clone(), now_epoch as i64);
                        let msg = format!("انقطع خط {} على {} ({})", wname, lb.name, lb.ip);
                        db.add_mikrotik_wan_event(ts, "loadbalancer", &lb.ip, wname, "line_down", "crit", &msg);
                        alerts.push(("wan_down".into(), format!("{}:{}", lb.ip, wname), "crit".into(), msg));
                    }
                }
            } else {
                wan_fail.insert(wname.clone(), 0);
                if wan_conf_down.contains(wname) {
                    let os = *wan_ok.get(wname).unwrap_or(&0) + 1;
                    wan_ok.insert(wname.clone(), os);
                    if os >= up_req {
                        wan_conf_down.remove(wname);
                        let dur_s = wan_down_ep.remove(wname).map(|e| (now_epoch as i64 - e).max(0)).unwrap_or(0);
                        down_since.remove(wname);
                        wan_ok.insert(wname.clone(), 0);
                        let msg = format!("عاد خط {} للعمل على {} ({}) ✓ (مدة الانقطاع: {})", wname, lb.name, lb.ip, format_duration_ar(dur_s));
                        db.add_mikrotik_wan_event(ts, "loadbalancer", &lb.ip, wname, "line_up", "ok", &msg);
                        alerts.push(("wan_up".into(), format!("{}:{}", lb.ip, wname), "ok".into(), msg));
                    }
                } else {
                    down_since.remove(wname);
                }
            }
            new_prev_run.insert(wname.clone(), running);

            // On WAN interface: InOctets = Download, OutOctets = Upload
            let (d_dl, mb_dl, d_ul, mb_ul) = if let Some(s) = snap {
                let prev = prev_if.get(wname).copied();
                let (ddl, mdl, dul, mul) = if !rebooted {
                    if let Some((pin, pout, pts)) = prev {
                        let dt = now_epoch - pts;
                        let (a, b) = safe_delta(s.in_bytes, Some(pin), dt, 500.0);
                        let (c, d) = safe_delta(s.out_bytes, Some(pout), dt, 500.0);
                        (a, b, c, d)
                    } else {
                        (0, 0.0, 0, 0.0)
                    }
                } else {
                    (0, 0.0, 0, 0.0)
                };
                if let (Some(ib), Some(ob)) = (s.in_bytes, s.out_bytes) {
                    new_prev_if.insert(wname.clone(), (ib, ob, now_epoch));
                }
                (ddl, mdl, dul, mul)
            } else {
                (0, 0.0, 0, 0.0)
            };
            if !running {
                new_prev_if.remove(wname);
            }

            if running {
                lb_wan_up += 1;
            }
            lb_dl += mb_dl;
            lb_ul += mb_ul;
            lb_d_dl += d_dl;
            lb_d_ul += d_ul;

            db_wan_rows.push((wname.clone(), running, mb_dl, mb_ul, d_dl, d_ul));
            let w_obj = json!({
                "iface_name": wname,
                "running": running,
                "dl_mbps": mb_dl,
                "ul_mbps": mb_ul,
                "down_since": down_since.get(wname).cloned().unwrap_or_default(),
                "router_name": lb.name,
                "router_ip": lb.ip,
            });
            lb_wan_lines.push(w_obj.clone());
            all_wan_lines.push(w_obj);
        }

        // Optional LAN Output interface (only if user configured `lb_lan_iface`)
        let mut lan_out_val = Value::Null;
        let cfg_lan_out = mt_cfg.get("lb_lan_iface").and_then(|v| v.as_str()).unwrap_or("").trim();
        if !cfg_lan_out.is_empty() {
            if let Some(s) = ifaces.get(cfg_lan_out) {
                let prev = prev_if.get(cfg_lan_out).copied();
                let (mb_dl, mb_ul) = if !rebooted {
                    if let Some((pin, pout, pts)) = prev {
                        let dt = now_epoch - pts;
                        let (_, b) = safe_delta(s.out_bytes, Some(pout), dt, 2000.0);
                        let (_, d) = safe_delta(s.in_bytes, Some(pin), dt, 2000.0);
                        (b, d)
                    } else {
                        (0.0, 0.0)
                    }
                } else {
                    (0.0, 0.0)
                };
                if let (Some(ib), Some(ob)) = (s.in_bytes, s.out_bytes) {
                    new_prev_if.insert(cfg_lan_out.to_string(), (ib, ob, now_epoch));
                }
                lan_out_val = json!({"name": cfg_lan_out, "dl_mbps": mb_dl, "ul_mbps": mb_ul});
            }
        }

        {
            let mut rt = rt_mutex.lock().unwrap();
            let entry = rt.lbs.entry(rt_key).or_default();
            entry.prev_if = new_prev_if;
            entry.prev_running = new_prev_run;
            entry.down_since = down_since;
            entry.known_wans = known_wans;
            entry.wan_fail_streak = wan_fail;
            entry.wan_ok_streak = wan_ok;
            entry.wan_confirmed_down = wan_conf_down;
            entry.wan_down_epoch = wan_down_ep;
        }

        let lb_dl_r = round2(lb_dl);
        let lb_ul_r = round2(lb_ul);
        let wan_tot = lb_wan_lines.len() as i64;
        db.add_mikrotik_wan_samples(ts, &lb.ip, &db_wan_rows, max_rows.max(12000));
        db.add_mikrotik_sample(
            ts, "loadbalancer", &lb.ip, true,
            health.get("cpu_pct").and_then(|v| v.as_i64()),
            health.get("ram_used_pct").and_then(|v| v.as_i64()),
            health.get("ram_total_mb").and_then(|v| v.as_f64()),
            health.get("uptime_sec").and_then(|v| v.as_i64()),
            health.get("temp_c").and_then(|v| v.as_f64()),
            health.get("voltage").and_then(|v| v.as_f64()),
            lb_dl_r, lb_ul_r, lb_d_dl, lb_d_ul,
            0, 0, 0.0, 0.0, 0, 0, 0.0, 0.0, 0, 0,
            lb_wan_up, wan_tot, 0.0, 0.0,
            0, 0.0, 0.0, 0, 0, 0, 0,
            0, 0, 0.0, 0.0, 0, 0,
            max_rows.max(4000),
        );

        total_lb_dl += lb_dl_r;
        total_lb_ul += lb_ul_r;
        total_lb_d_dl += lb_d_dl;
        total_lb_d_ul += lb_d_ul;
        total_wan_up += lb_wan_up;
        total_wan_all += wan_tot;

        let mut obj = health;
        if let Some(m) = obj.as_object_mut() {
            m.insert("id".into(), json!(lb.id));
            m.insert("name".into(), json!(lb.name));
            m.insert("label".into(), json!(lb.name));
            m.insert("dl_mbps".into(), json!(lb_dl_r));
            m.insert("ul_mbps".into(), json!(lb_ul_r));
            m.insert("wan_up".into(), json!(lb_wan_up));
            m.insert("wan_total".into(), json!(wan_tot));
            m.insert("wan_lines".into(), json!(lb_wan_lines));
            m.insert("lan_out".into(), lan_out_val);
        }
        lb_results.push(obj);
    }

    // Build combined `lb` summary object for top NOC card & single-LB compatibility
    let mut lb_main = lb_results.first().cloned().unwrap_or_else(|| json!({"online": false, "ip": ""}));
    if let Some(m) = lb_main.as_object_mut() {
        m.insert("online".into(), json!(any_lb_online));
        m.insert("dl_mbps".into(), json!(round2(total_lb_dl)));
        m.insert("ul_mbps".into(), json!(round2(total_lb_ul)));
        m.insert("wan_up".into(), json!(total_wan_up));
        m.insert("wan_total".into(), json!(total_wan_all));
        if lb_results.len() > 1 {
            m.insert("wan_lines".into(), json!(all_wan_lines));
        }
    }
    let _ = (total_lb_d_dl, total_lb_d_ul);

    // -------------------- 2) POLL DISTRIBUTION ROUTER --------------------
    let mut ap_enrichment: HashMap<String, Value> = HashMap::new();
    let mut vlan_total_dl = 0.0f64;
    let mut vlan_total_ul = 0.0f64;
    let mut est_dl_mbps = 0.0f64;
    let mut est_ul_mbps = 0.0f64;
    let mut p172_dl_mbps = 0.0f64;
    let mut p172_ul_mbps = 0.0f64;
    let mut adm_dl_mbps = 0.0f64;
    let mut adm_ul_mbps = 0.0f64;
    let mut adm_out_dl_mbps = 0.0f64;
    let mut adm_out_ul_mbps = 0.0f64;

    let dist_payload = if validate_ipv4(&dist_ip) {
        let health = poll_router_health_snmp(&dist_ip, comm).await;
        let online = health.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
        if !online {
            let should_alert = {
                let mut rt = rt_mutex.lock().unwrap();
                rt.dist.ok_streak = 0;
                let mut a = false;
                if rt.dist.prev_online.is_some() {
                    rt.dist.fail_streak += 1;
                    if rt.dist.fail_streak >= down_req && !rt.dist.confirmed_down {
                        rt.dist.confirmed_down = true;
                        rt.dist.down_since_epoch = Some(now_epoch as i64);
                        a = true;
                    }
                }
                rt.dist.prev_online = Some(false);
                a
            };
            if should_alert {
                let msg = format!("انقطع الاتصال براوتر التوزيع ({})", dist_ip);
                db.add_mikrotik_wan_event(ts, "distribution", &dist_ip, "", "router_down", "crit", &msg);
                alerts.push(("mt_down".into(), dist_ip.clone(), "crit".into(), msg));
            }
            let mut obj = health;
            if let Some(m) = obj.as_object_mut() {
                m.insert("api_ok".into(), json!(false));
                m.insert("api_error".into(), json!(""));
                m.insert("active_users".into(), json!(0));
                m.insert("unauth_hosts".into(), json!(0));
                m.insert("vlan_dl_mbps".into(), json!(0.0));
                m.insert("vlan_ul_mbps".into(), json!(0.0));
                m.insert("filtered_idle_vlans".into(), json!(0));
                m.insert("active_vlans".into(), json!([]));
                m.insert("pool172".into(), json!({"active": 0, "unauth": 0, "dl_mbps": 0.0, "ul_mbps": 0.0, "users": []}));
                m.insert("admin_online".into(), json!(0));
                m.insert("admin_total".into(), json!(admin_cfg.len()));
                m.insert("admin_dl_mbps".into(), json!(0.0));
                m.insert("admin_ul_mbps".into(), json!(0.0));
                m.insert("admin_devices".into(), json!([]));
            }
            obj
        } else {
            let cur_up = health.get("uptime_sec").and_then(|v| v.as_i64());
            let (prev_if_copy, prev_host_copy, rebooted, back_online, dist_dur_s) = {
                let mut rt = rt_mutex.lock().unwrap();
                rt.dist.fail_streak = 0;
                let mut back = false;
                let mut dur_s = 0i64;
                if rt.dist.confirmed_down {
                    rt.dist.ok_streak += 1;
                    if rt.dist.ok_streak >= up_req {
                        rt.dist.confirmed_down = false;
                        rt.dist.ok_streak = 0;
                        dur_s = rt.dist.down_since_epoch.map(|e| (now_epoch as i64 - e).max(0)).unwrap_or(0);
                        rt.dist.down_since_epoch = None;
                        back = true;
                    }
                }
                rt.dist.prev_online = Some(true);
                let reb = matches!((rt.dist.prev_uptime, cur_up), (Some(pu), Some(cu)) if cu + 10 < pu);
                if reb {
                    rt.dist.prev_if.clear();
                    rt.dist.prev_host.clear();
                }
                rt.dist.prev_uptime = cur_up;
                (rt.dist.prev_if.clone(), rt.dist.prev_host.clone(), reb, back, dur_s)
            };
            if back_online {
                let msg = format!("عاد راوتر التوزيع ({}) للعمل ✓ (مدة الانقطاع: {})", dist_ip, format_duration_ar(dist_dur_s));
                db.add_mikrotik_wan_event(ts, "distribution", &dist_ip, "", "router_up", "ok", &msg);
                alerts.push(("mt_up".into(), dist_ip.clone(), "ok".into(), msg));
            }
            if rebooted {
                let msg = format!("تم رصد إعادة تشغيل راوتر التوزيع ({})", dist_ip);
                db.add_mikrotik_wan_event(ts, "distribution", &dist_ip, "", "router_rebooted", "warn", &msg);
                alerts.push(("mt_reboot".into(), dist_ip.clone(), "warn".into(), msg));
            }

            let ifaces = poll_interfaces_snmp(&dist_ip, comm).await;

            // Lightweight read-only RouterOS API query (.proplist only)
            let mut api_ok = false;
            let mut api_error = String::new();
            let mut active_rows: Vec<HashMap<String, String>> = Vec::new();
            let mut host_rows: Vec<HashMap<String, String>> = Vec::new();
            if !api_user.is_empty() && !api_pass.is_empty() {
                match RouterOsClient::connect(&dist_ip, api_port, &api_user, &api_pass).await {
                    Ok(mut api) => {
                        let a_res = api
                            .query(
                                "/ip/hotspot/active/print",
                                &["user", "address", "mac-address", "uptime", "bytes-in", "bytes-out"],
                            )
                            .await;
                        let h_res = api
                            .query(
                                "/ip/hotspot/host/print",
                                &["address", "to-address", "mac-address", "authorized", "bypassed", "bytes-in", "bytes-out", "uptime", "comment"],
                            )
                            .await;
                        match (a_res, h_res) {
                            (Ok(a), Ok(h)) => {
                                active_rows = a;
                                host_rows = h;
                                api_ok = true;
                            }
                            (Err(e), _) | (_, Err(e)) => {
                                api_error = e;
                            }
                        }
                    }
                    Err(e) => {
                        api_error = e;
                    }
                }
            } else {
                api_error = "لم يتم حفظ بيانات API (اسم المستخدم أو كلمة المرور)".to_string();
            }

            // Prepare admin live map
            let mut admin_live: HashMap<String, (String, bool, String, String, bool, f64, f64, i64, i64)> = HashMap::new();
            for (mac, lbl) in &admin_cfg {
                admin_live.insert(mac.clone(), (lbl.clone(), false, String::new(), String::new(), false, 0.0, 0.0, 0, 0));
            }

            // Index active hotspot users by IP and MAC
            let mut active_by_ip: HashMap<String, &HashMap<String, String>> = HashMap::new();
            for a in &active_rows {
                if let Some(ip) = a.get("address").filter(|s| !s.is_empty()) {
                    active_by_ip.insert(ip.trim().to_string(), a);
                }
            }

            let sub_re = Regex::new(&format!(r"^{}(\d+)\.(\d+)$", regex::escape(&vlan_prefix))).unwrap();
            let mut new_host_baselines: HashMap<String, (u64, u64, f64)> = HashMap::new();

            #[derive(Default)]
            struct ApBucket {
                mt_active: i64,
                mt_unauth: i64,
                mt_admin_cnt: i64,
                mt_other_bypass: i64,
                mt_users: Vec<Value>,
                mt_unauth_ips: Vec<String>,
                mt_admin_labels: Vec<String>,
                mt_vlan_name: String,
                mt_dl_mbps: f64,
                mt_ul_mbps: f64,
                mt_filtered_idle: bool,
                mt_vlan_anomaly: bool,
                mt_raw_vlan_mbps: f64,
            }
            let mut ap_buckets: HashMap<String, ApBucket> = HashMap::new();
            let mut counted_active_ips: HashSet<String> = HashSet::new();
            let mut total_active = 0i64;
            let mut total_unauth = 0i64;
            let mut p172_active = 0i64;
            let mut p172_unauth = 0i64;
            let mut p172_d_dl = 0i64;
            let mut p172_d_ul = 0i64;
            let mut p172_users: Vec<Value> = Vec::new();

            // 4-way Hotspot host classification
            for h in &host_rows {
                let mac = norm_mac(h.get("mac-address").map(|s| s.as_str()));
                let ip_to = h
                    .get("to-address")
                    .filter(|s| !s.is_empty())
                    .or_else(|| h.get("address").filter(|s| !s.is_empty()))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let auth = h.get("authorized").map(|s| s == "true").unwrap_or(false) || active_by_ip.contains_key(&ip_to);
                let byp = h.get("bypassed").map(|s| s == "true").unwrap_or(false);
                let b_in = h.get("bytes-in").and_then(|s| s.parse::<u64>().ok());
                let b_out = h.get("bytes-out").and_then(|s| s.parse::<u64>().ok());

                let (d_dl, mb_dl, d_ul, mb_ul) = if !mac.is_empty() {
                    let prev = prev_host_copy.get(&mac).copied();
                    let out_tuple = if !rebooted {
                        if let (Some((pin, pout, pts)), Some(ci), Some(co)) = (prev, b_in, b_out) {
                            let dt = now_epoch - pts;
                            let (a, b) = safe_delta(Some(co), Some(pout), dt, 500.0); // bytes-out = DL
                            let (c, d) = safe_delta(Some(ci), Some(pin), dt, 500.0); // bytes-in = UL
                            (a, b, c, d)
                        } else {
                            (0, 0.0, 0, 0.0)
                        }
                    } else {
                        (0, 0.0, 0, 0.0)
                    };
                    if let (Some(ci), Some(co)) = (b_in, b_out) {
                        new_host_baselines.insert(mac.clone(), (ci, co, now_epoch));
                    }
                    out_tuple
                } else {
                    (0, 0.0, 0, 0.0)
                };

                let mut ap_ip = String::new();
                let mut in_vlan = false;
                if let Some(caps) = sub_re.captures(&ip_to) {
                    let x: i64 = caps.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                    let y: i64 = caps.get(2).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                    if x >= 2 && y >= 2 {
                        ap_ip = format!("{}{}", ap_prefix, x);
                        in_vlan = true;
                    }
                }
                let is_pool172 = ip_to.starts_with("172.16.");

                // 1) Admin bypassed device (tracked separately!)
                if let Some(adm) = admin_live.get_mut(&mac) {
                    adm.1 = true;
                    adm.2 = ip_to.clone();
                    adm.3 = if !ap_ip.is_empty() {
                        ap_ip.clone()
                    } else if is_pool172 {
                        "172.16 (مباشر)".to_string()
                    } else {
                        "مباشر".to_string()
                    };
                    adm.4 = in_vlan;
                    adm.5 = round2(adm.5 + mb_dl);
                    adm.6 = round2(adm.6 + mb_ul);
                    adm.7 += d_dl;
                    adm.8 += d_ul;
                    if !ap_ip.is_empty() {
                        let b = ap_buckets.entry(ap_ip).or_default();
                        b.mt_admin_cnt += 1;
                        b.mt_admin_labels.push(adm.0.clone());
                    }
                    continue;
                }

                // 2) Paid active Hotspot subscriber
                if auth {
                    total_active += 1;
                    counted_active_ips.insert(ip_to.clone());
                    let act = active_by_ip.get(&ip_to).copied();
                    let u_name = act
                        .and_then(|a| a.get("user"))
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or_else(|| ip_to.clone());
                    let u_up = act
                        .and_then(|a| a.get("uptime"))
                        .or_else(|| h.get("uptime"))
                        .cloned()
                        .unwrap_or_default();
                    let u_rec = json!({
                        "user": u_name, "ip": ip_to, "mac": mac, "uptime": u_up,
                        "dl_mbps": mb_dl, "ul_mbps": mb_ul
                    });
                    if !ap_ip.is_empty() {
                        let b = ap_buckets.entry(ap_ip).or_default();
                        b.mt_active += 1;
                        b.mt_users.push(u_rec);
                    } else if is_pool172 {
                        p172_active += 1;
                        p172_dl_mbps += mb_dl;
                        p172_ul_mbps += mb_ul;
                        p172_d_dl += d_dl;
                        p172_d_ul += d_ul;
                        p172_users.push(u_rec);
                    }
                    continue;
                }

                // 3) Other bypassed device
                if byp {
                    if !ap_ip.is_empty() {
                        ap_buckets.entry(ap_ip).or_default().mt_other_bypass += 1;
                    }
                    continue;
                }

                // 4) Unauthenticated host
                total_unauth += 1;
                if !ap_ip.is_empty() {
                    let b = ap_buckets.entry(ap_ip).or_default();
                    b.mt_unauth += 1;
                    if b.mt_unauth_ips.len() < 25 {
                        b.mt_unauth_ips.push(ip_to);
                    }
                } else if is_pool172 {
                    p172_unauth += 1;
                }
            }

            // Active users not visible in host table
            for (aip, act) in &active_by_ip {
                if counted_active_ips.contains(aip) {
                    continue;
                }
                let mac = norm_mac(act.get("mac-address").map(|s| s.as_str()));
                if admin_live.contains_key(&mac) {
                    continue;
                }
                total_active += 1;
                let u_rec = json!({
                    "user": act.get("user").cloned().unwrap_or_else(|| aip.clone()),
                    "ip": aip, "mac": mac,
                    "uptime": act.get("uptime").cloned().unwrap_or_default(),
                    "dl_mbps": 0.0, "ul_mbps": 0.0
                });
                if let Some(caps) = sub_re.captures(aip) {
                    let x: i64 = caps.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                    let y: i64 = caps.get(2).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                    if x >= 2 && y >= 2 {
                        let b = ap_buckets.entry(format!("{}{}", ap_prefix, x)).or_default();
                        b.mt_active += 1;
                        b.mt_users.push(u_rec);
                        continue;
                    }
                }
                if aip.starts_with("172.16.") {
                    p172_active += 1;
                    p172_users.push(u_rec);
                }
            }

            // Map 64-bit VLAN SNMP counters -> APs with Idle-VLAN noise filtering
            let mut new_dist_if = prev_if_copy.clone();
            let mut vlan_rows: Vec<Value> = Vec::new();
            let mut vlan_delta_dl = 0i64;
            let mut vlan_delta_ul = 0i64;
            let mut filtered_idle_cnt = 0i64;

            let vre = vlan_re();
            for (nm, info) in &ifaces {
                let Some(caps) = vre.captures(nm) else { continue };
                let x_num: i64 = caps.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                if !vlan_tracking || x_num < 2 {
                    continue;
                }
                let ap_ip = format!("{}{}", ap_prefix, x_num);
                // On VLAN facing subscribers: OutOctets = Download, InOctets = Upload
                let (d_dl, raw_dl, d_ul, raw_ul) = if !rebooted {
                    if let Some((pin, pout, pts)) = prev_if_copy.get(nm).copied() {
                        let dt = now_epoch - pts;
                        let (a, b) = safe_delta(info.out_bytes, Some(pout), dt, 1000.0);
                        let (c, d) = safe_delta(info.in_bytes, Some(pin), dt, 1000.0);
                        (a, b, c, d)
                    } else {
                        (0, 0.0, 0, 0.0)
                    }
                } else {
                    (0, 0.0, 0, 0.0)
                };
                if let (Some(ib), Some(ob)) = (info.in_bytes, info.out_bytes) {
                    new_dist_if.insert(nm.clone(), (ib, ob, now_epoch));
                }

                let has_clients = ap_buckets
                    .get(&ap_ip)
                    .map(|b| b.mt_active > 0 || b.mt_unauth > 0 || b.mt_admin_cnt > 0 || b.mt_other_bypass > 0)
                    .unwrap_or(false);
                let is_known_ap = known_ap_ips.contains(&ap_ip);
                let raw_tot = round3(raw_dl + raw_ul);

                if !has_clients {
                    if raw_tot < noise_floor || (!is_known_ap && raw_tot < 0.5) {
                        filtered_idle_cnt += 1;
                        if is_known_ap {
                            let bk = ap_buckets.entry(ap_ip.clone()).or_default();
                            bk.mt_vlan_name = nm.clone();
                            bk.mt_dl_mbps = 0.0;
                            bk.mt_ul_mbps = 0.0;
                            bk.mt_filtered_idle = true;
                            bk.mt_raw_vlan_mbps = raw_tot;
                        }
                        continue;
                    }
                    let bk = ap_buckets.entry(ap_ip.clone()).or_default();
                    bk.mt_vlan_name = nm.clone();
                    bk.mt_dl_mbps = raw_dl;
                    bk.mt_ul_mbps = raw_ul;
                    bk.mt_raw_vlan_mbps = raw_tot;
                    if raw_tot >= 0.5 {
                        bk.mt_vlan_anomaly = true;
                    }
                    if is_known_ap {
                        vlan_total_dl += raw_dl;
                        vlan_total_ul += raw_ul;
                        vlan_delta_dl += d_dl;
                        vlan_delta_ul += d_ul;
                        vlan_rows.push(json!({
                            "vlan": nm, "ap_ip": ap_ip, "active": 0, "unauth": 0, "admin": 0,
                            "dl_mbps": raw_dl, "ul_mbps": raw_ul, "anomaly": bk.mt_vlan_anomaly,
                        }));
                    }
                    continue;
                }

                let bk = ap_buckets.entry(ap_ip.clone()).or_default();
                bk.mt_vlan_name = nm.clone();
                bk.mt_dl_mbps = raw_dl;
                bk.mt_ul_mbps = raw_ul;
                bk.mt_filtered_idle = false;
                bk.mt_raw_vlan_mbps = raw_tot;
                vlan_total_dl += raw_dl;
                vlan_total_ul += raw_ul;
                vlan_delta_dl += d_dl;
                vlan_delta_ul += d_ul;
                vlan_rows.push(json!({
                    "vlan": nm, "ap_ip": ap_ip,
                    "active": bk.mt_active, "unauth": bk.mt_unauth, "admin": bk.mt_admin_cnt,
                    "dl_mbps": raw_dl, "ul_mbps": raw_ul, "anomaly": false,
                }));
            }
            vlan_rows.sort_by(|a, b| {
                let da = a.get("dl_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let db_v = b.get("dl_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                db_v.partial_cmp(&da).unwrap_or(std::cmp::Ordering::Equal)
            });

            // Estiraha / free-service VLAN subtraction
            let mut est_delta_dl = 0i64;
            let mut est_delta_ul = 0i64;
            let mut est_found_names: Vec<String> = Vec::new();
            if !est_targets.is_empty() {
                for (nm, info) in &ifaces {
                    let clean_nm = nm.trim().trim_matches(|c| c == '<' || c == '>' || c == ' ').to_lowercase();
                    if est_targets.contains(&clean_nm) {
                        est_found_names.push(nm.clone());
                        if !rebooted {
                            if let Some((pin, pout, pts)) = prev_if_copy.get(nm).copied() {
                                let dt = now_epoch - pts;
                                let (a, b) = safe_delta(info.in_bytes, Some(pin), dt, 2000.0);
                                let (c, d) = safe_delta(info.out_bytes, Some(pout), dt, 2000.0);
                                est_delta_dl += a;
                                est_delta_ul += c;
                                est_dl_mbps += b;
                                est_ul_mbps += d;
                            }
                        }
                        if let (Some(ib), Some(ob)) = (info.in_bytes, info.out_bytes) {
                            new_dist_if.insert(nm.clone(), (ib, ob, now_epoch));
                        }
                    }
                }
            }

            {
                let mut rt = rt_mutex.lock().unwrap();
                rt.dist.prev_if = new_dist_if;
                rt.dist.prev_host = new_host_baselines;
            }

            // Admin totals & DB rows
            let mut adm_online_cnt = 0i64;
            let mut adm_d_dl = 0i64;
            let mut adm_d_ul = 0i64;
            let mut adm_out_d_dl = 0i64;
            let mut adm_out_d_ul = 0i64;
            let mut admin_json_list: Vec<Value> = Vec::new();
            let mut db_admin_rows = Vec::new();

            for (mac, _) in &admin_cfg {
                if let Some((lbl, on, ip_s, ap_s, in_v, dl, ul, ddl, dul)) = admin_live.get(mac) {
                    if *on {
                        adm_online_cnt += 1;
                    }
                    adm_dl_mbps += *dl;
                    adm_ul_mbps += *ul;
                    adm_d_dl += *ddl;
                    adm_d_ul += *dul;
                    if !*in_v {
                        adm_out_dl_mbps += *dl;
                        adm_out_ul_mbps += *ul;
                        adm_out_d_dl += *ddl;
                        adm_out_d_ul += *dul;
                    }
                    db_admin_rows.push((mac.clone(), lbl.clone(), *on, ip_s.clone(), ap_s.clone(), *in_v, *dl, *ul, *ddl, *dul));
                    admin_json_list.push(json!({
                        "mac": mac, "label": lbl, "online": *on,
                        "ip": ip_s, "ap_ip": ap_s, "in_vlan": *in_v,
                        "dl_mbps": *dl, "ul_mbps": *ul,
                    }));
                }
            }

            // Build per-AP enrichment map
            for (ap_ip, b) in ap_buckets {
                ap_enrichment.insert(
                    ap_ip,
                    json!({
                        "mt_active": b.mt_active,
                        "mt_unauth": b.mt_unauth,
                        "mt_admin_cnt": b.mt_admin_cnt,
                        "mt_other_bypass": b.mt_other_bypass,
                        "mt_users": b.mt_users,
                        "mt_unauth_ips": b.mt_unauth_ips,
                        "mt_admin_labels": b.mt_admin_labels,
                        "mt_vlan_name": b.mt_vlan_name,
                        "mt_dl_mbps": b.mt_dl_mbps,
                        "mt_ul_mbps": b.mt_ul_mbps,
                        "mt_filtered_idle": b.mt_filtered_idle,
                        "mt_vlan_anomaly": b.mt_vlan_anomaly,
                        "mt_raw_vlan_mbps": b.mt_raw_vlan_mbps,
                    }),
                );
            }

            let v_dl_r = round2(vlan_total_dl);
            let v_ul_r = round2(vlan_total_ul);
            let e_dl_r = round2(est_dl_mbps);
            let e_ul_r = round2(est_ul_mbps);
            let p_dl_r = round2(p172_dl_mbps);
            let p_ul_r = round2(p172_ul_mbps);
            let a_dl_r = round2(adm_dl_mbps);
            let a_ul_r = round2(adm_ul_mbps);

            // Live reconciliation (computed before saving dist sample so loss is persisted accurately)
            let lb_tot_mbps = round2(total_lb_dl + total_lb_ul);
            let net_vlan_mbps = ((v_dl_r + v_ul_r) - (e_dl_r + e_ul_r)).max(0.0);
            let accounted_mbps = round2(net_vlan_mbps + p_dl_r + p_ul_r + adm_out_dl_mbps + adm_out_ul_mbps);
            let diff_mbps = round2(lb_tot_mbps - accounted_mbps);
            let loss_mbps = round2(diff_mbps.max(0.0));
            let loss_pct = if lb_tot_mbps >= 0.25 {
                round1((loss_mbps * 100.0 / lb_tot_mbps).min(100.0))
            } else {
                0.0
            };

            db.add_mikrotik_admin_samples(ts, &db_admin_rows, max_rows.max(12000));
            db.add_mikrotik_sample(
                ts, "distribution", &dist_ip, true,
                health.get("cpu_pct").and_then(|v| v.as_i64()),
                health.get("ram_used_pct").and_then(|v| v.as_i64()),
                health.get("ram_total_mb").and_then(|v| v.as_f64()),
                health.get("uptime_sec").and_then(|v| v.as_i64()),
                health.get("temp_c").and_then(|v| v.as_f64()),
                health.get("voltage").and_then(|v| v.as_f64()),
                v_dl_r, v_ul_r, vlan_delta_dl, vlan_delta_ul,
                total_active, total_unauth,
                v_dl_r, v_ul_r, vlan_delta_dl, vlan_delta_ul,
                e_dl_r, e_ul_r, est_delta_dl, est_delta_ul,
                0, 0, loss_mbps, loss_pct,
                adm_online_cnt, a_dl_r, a_ul_r, adm_d_dl, adm_d_ul, adm_out_d_dl, adm_out_d_ul,
                p172_active, p172_unauth, p_dl_r, p_ul_r, p172_d_dl, p172_d_ul,
                max_rows.max(4000),
            );

            let mut obj = health;
            if let Some(m) = obj.as_object_mut() {
                m.insert("name".into(), json!("راوتر التوزيع الرئيسي"));
                m.insert("api_ok".into(), json!(api_ok));
                m.insert("api_error".into(), json!(api_error));
                m.insert("active_users".into(), json!(total_active));
                m.insert("unauth_hosts".into(), json!(total_unauth));
                m.insert("vlan_dl_mbps".into(), json!(v_dl_r));
                m.insert("vlan_ul_mbps".into(), json!(v_ul_r));
                m.insert("filtered_idle_vlans".into(), json!(filtered_idle_cnt));
                m.insert("active_vlans".into(), json!(vlan_rows));
                m.insert(
                    "pool172".into(),
                    json!({
                        "active": p172_active, "unauth": p172_unauth,
                        "dl_mbps": p_dl_r, "ul_mbps": p_ul_r,
                        "users": p172_users
                    }),
                );
                let est_iface_lbl = if !est_found_names.is_empty() {
                    est_found_names.join(", ")
                } else {
                    db.get_estiraha_vlans().join(", ")
                };
                m.insert("estiraha_iface".into(), json!(est_iface_lbl));
                m.insert("admin_online".into(), json!(adm_online_cnt));
                m.insert("admin_total".into(), json!(admin_cfg.len()));
                m.insert("admin_dl_mbps".into(), json!(a_dl_r));
                m.insert("admin_ul_mbps".into(), json!(a_ul_r));
                m.insert("admin_devices".into(), json!(admin_json_list));
            }
            obj
        }
    } else {
        json!({"online": false, "ip": ""})
    };

    // Save per-AP enrichment snapshot into runtime
    {
        let mut rt = rt_mutex.lock().unwrap();
        rt.ap_enrichment = ap_enrichment;
    }

    // Final live reconciliation object
    let lb_tot_mbps = round2(total_lb_dl + total_lb_ul);
    let vlan_tot_mbps = round2(vlan_total_dl + vlan_total_ul);
    let est_tot_mbps = round2(est_dl_mbps + est_ul_mbps);
    let p172_tot_mbps = round2(p172_dl_mbps + p172_ul_mbps);
    let adm_tot_mbps = round2(adm_dl_mbps + adm_ul_mbps);
    let adm_out_tot_mbps = round2(adm_out_dl_mbps + adm_out_ul_mbps);
    let accounted_mbps = round2((vlan_tot_mbps - est_tot_mbps).max(0.0) + p172_tot_mbps + adm_out_tot_mbps);
    let diff_mbps = round2(lb_tot_mbps - accounted_mbps);
    let loss_mbps = round2(diff_mbps.max(0.0));
    let loss_pct = if lb_tot_mbps >= 0.25 {
        round1((loss_mbps * 100.0 / lb_tot_mbps).min(100.0))
    } else {
        0.0
    };

    MtCycleOutput {
        payload: json!({
            "enabled": true,
            "waiting": false,
            "ts": ts,
            "noise_floor_mbps": noise_floor,
            "dist": dist_payload,
            "lb": lb_main,
            "lbs": lb_results,
            "estiraha_vlans": db.get_estiraha_vlans(),
            "live_reconcile": {
                "lb_dl_mbps": round2(total_lb_dl),
                "lb_ul_mbps": round2(total_lb_ul),
                "lb_total_mbps": lb_tot_mbps,
                "vlan_total_mbps": vlan_tot_mbps,
                "estiraha_total_mbps": est_tot_mbps,
                "pool172_total_mbps": p172_tot_mbps,
                "admin_total_mbps": adm_tot_mbps,
                "admin_outside_mbps": adm_out_tot_mbps,
                "accounted_total_mbps": accounted_mbps,
                "diff_mbps": diff_mbps,
                "loss_mbps": loss_mbps,
                "loss_pct": loss_pct,
            }
        }),
        alerts,
    }
}

/// Fetch RouterBoard serial number + up to 30 interface MAC addresses for strict Network Anchor binding/verification.
pub async fn fetch_router_identity_anchor(
    mt_ip: &str,
    port: u16,
    user: &str,
    pass: &str,
) -> Result<(String, Vec<String>), String> {
    let mut api = RouterOsClient::connect(mt_ip, port, user, pass).await?;
    let mut serial = String::new();
    if let Ok(rows) = api.query("/system/routerboard/print", &["serial-number"]).await {
        if let Some(first) = rows.first() {
            if let Some(sn) = first.get("serial-number") {
                serial = sn.trim().to_uppercase();
            }
        }
    }
    let mut macs = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(ifaces) = api.query("/interface/print", &["mac-address"]).await {
        for r in ifaces {
            let m = norm_mac(r.get("mac-address").map(|x| x.as_str()));
            if m.len() == 17 && m != "00:00:00:00:00:00" && seen.insert(m.clone()) {
                macs.push(m);
                if macs.len() >= 30 {
                    break;
                }
            }
        }
    }
    Ok((serial, macs))
}

pub async fn fetch_diag_mt_snapshot(
    db: &Db,
    mt_any_ok: bool,
    fallback_uptime: Option<i64>,
) -> crate::diagnostics::models::MtSnapshot {
    let mut snap = crate::diagnostics::models::MtSnapshot {
        ok: mt_any_ok,
        uptime_sec: fallback_uptime,
        local_carrier: 1,
        ..Default::default()
    };

    let raw_cfg = db.get_setting("mikrotik_settings", "{}");
    let mt_cfg: Value = serde_json::from_str(&raw_cfg).unwrap_or_else(|_| json!({}));
    let dist_ip = mt_cfg
        .get("dist_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !validate_ipv4(&dist_ip) {
        return snap;
    }

    let api_port = mt_cfg
        .get("api_port")
        .and_then(|v| v.as_u64())
        .unwrap_or(8728)
        .clamp(1, 65535) as u16;
    let api_user = mt_cfg
        .get("api_user")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let api_pass = if let Some(enc) = mt_cfg
        .get("api_pass_enc")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        db.decrypt_value(enc)
    } else {
        mt_cfg
            .get("api_pass")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };

    if api_user.is_empty() {
        return snap;
    }

    let mut api = match RouterOsClient::connect(&dist_ip, api_port, &api_user, &api_pass).await {
        Ok(c) => c,
        Err(_) => return snap,
    };
    snap.ok = true;

    if let Ok(rows) = api
        .query(
            "/ip/dhcp-server/lease/print",
            &["address", "mac-address", "server", "status", "dynamic", "host-name"],
        )
        .await
    {
        snap.dhcp_lease = rows;
    }
    if let Ok(rows) = api
        .query("/ip/arp/print", &["address", "mac-address", "interface", "dynamic", "complete"])
        .await
    {
        snap.arp = rows;
    }
    if let Ok(rows) = api
        .query(
            "/ip/hotspot/host/print",
            &["address", "to-address", "mac-address", "server", "bypassed", "authorized", "comment"],
        )
        .await
    {
        snap.hotspot_host = rows;
    }
    if let Ok(rows) = api
        .query(
            "/ip/hotspot/ip-binding/print",
            &["mac-address", "address", "to-address", "type", "comment", "disabled"],
        )
        .await
    {
        snap.hotspot_binding = rows;
    }
    if let Ok(rows) = api.query("/ip/pool/print", &["name", "ranges"]).await {
        snap.pool = rows;
    }
    if let Ok(rows) = api.query("/ip/pool/used/print", &["pool", "address", "mac-address"]).await {
        snap.pool_used = rows;
    }
    if let Ok(rows) = api
        .query("/ip/dhcp-server/alert/print", &["interface", "unknown-server", "valid-server"])
        .await
    {
        snap.dhcp_alert = rows;
    }
    if let Ok(rows) = api
        .query(
            "/interface/ethernet/print",
            &["name", "rx-broadcast", "loop-protect-status"],
        )
        .await
    {
        for r in rows {
            if let Some(name) = r.get("name") {
                if let Some(bcast) = r.get("rx-broadcast").and_then(|s| s.parse::<u64>().ok()) {
                    snap.rx_broadcast_by_iface.insert(name.clone(), bcast);
                }
                if let Some(lps) = r.get("loop-protect-status") {
                    let low = lps.to_lowercase();
                    if low.contains("loop") || low.contains("trigger") || low.contains("disabled") {
                        snap.loop_protect_triggered_ifaces.push(name.clone());
                    }
                }
            }
        }
    }

    snap
}
