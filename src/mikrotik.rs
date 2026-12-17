use crate::config::{escape_routeros_str, validate_ipv4};
use crate::snmp;
use md5::{Digest as _, Md5};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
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
        let (rows, _) = self.talk(&words).await?;
        Ok(rows)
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

    let mut wan_ifaces = Vec::new();
    let mut vlans = Vec::new();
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
            if itype == "vlan" || nl.starts_with("vlan") || nl.contains("vln") {
                vlans.push(json!({"name": name, "type": itype, "running": running}));
            }
            let rec = itype == "pppoe-out" || nl.starts_with("pppoe") || nl.starts_with("wan");
            if rec || matches!(itype.as_str(), "ether" | "lte" | "l2tp-out" | "pptp-out") || nl.starts_with("isp") {
                wan_ifaces.push(json!({"name": name, "type": itype, "running": running, "recommended": rec}));
            }
        }
    }

    let mut bypassed = Vec::new();
    if let Ok(binds) = api.query("/ip/hotspot/ip-binding/print", &["mac-address", "address", "type", "comment", "disabled"]).await {
        for b in binds {
            if b.get("disabled").map(|s| s == "true").unwrap_or(false) {
                continue;
            }
            if b.get("type").map(|s| s.to_lowercase()).as_deref() != Some("bypassed") {
                continue;
            }
            let bmac = b.get("mac-address").map(|s| s.trim().to_uppercase()).unwrap_or_default();
            if bmac.is_empty() || bmac == mac_target {
                continue;
            }
            let label = b.get("comment").filter(|s| !s.is_empty())
                .or_else(|| b.get("address").filter(|s| !s.is_empty()))
                .cloned()
                .unwrap_or_else(|| bmac.clone());
            bypassed.push(json!({"mac": bmac, "address": b.get("address").cloned().unwrap_or_default(), "label": label}));
        }
    }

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

pub async fn poll_router_health_snmp(ip: &str, community: &str) -> Value {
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
        2000,
    )
    .await;
    if basic.is_empty() {
        return json!({"online": false, "ip": ip});
    }
    let sys_descr = basic.get(snmp::OID_SYS_DESCR).and_then(|v| v.as_string()).unwrap_or_default();
    let sys_name = basic.get(snmp::OID_SYS_NAME).and_then(|v| v.as_string()).unwrap_or_default();
    let uptime_sec = basic.get(snmp::OID_SYS_UPTIME).and_then(|v| v.as_u64()).map(|t| (t / 100) as i64);
    let temp_c = basic
        .get(snmp::OID_MT_TEMP_V6)
        .or_else(|| basic.get(snmp::OID_MT_PROC_TEMP_V6))
        .and_then(|v| v.as_f64())
        .map(|n| (n / 10.0 * 10.0).round() / 10.0);
    let voltage = basic
        .get(snmp::OID_MT_VOLT_V6)
        .and_then(|v| v.as_f64())
        .map(|n| (n / 10.0 * 10.0).round() / 10.0);

    let loads = snmp::snmp_walk(ip, community, snmp::OID_HR_PROC_LOAD, 16, 1500).await;
    let cpu_pct = if loads.is_empty() {
        None
    } else {
        let vals: Vec<i64> = loads.iter().filter_map(|(_, v)| v.as_i64()).collect();
        if vals.is_empty() { None } else { Some(vals.iter().sum::<i64>() / vals.len() as i64) }
    };

    // Walk interface names + 64-bit HC counters for traffic
    let if_names = snmp::snmp_walk(ip, community, snmp::OID_IF_NAME_TREE, 64, 1500).await;
    let mut if_map: Vec<(String, String)> = Vec::new();
    for (oid, val) in if_names {
        if let Some(idx) = oid.rsplit('.').next() {
            if let Some(nm) = val.as_string() {
                if_map.push((idx.to_string(), nm));
            }
        }
    }

    json!({
        "online": true,
        "ip": ip,
        "sys_descr": sys_descr,
        "sys_name": sys_name,
        "uptime_sec": uptime_sec,
        "uptime_str": snmp::format_uptime(uptime_sec),
        "cpu_pct": cpu_pct,
        "temp_c": temp_c,
        "voltage": voltage,
        "if_count": if_map.len(),
        "if_names": if_map.into_iter().map(|(i, n)| json!({"idx": i, "name": n})).collect::<Vec<_>>(),
    })
}
