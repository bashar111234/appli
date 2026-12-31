#![allow(dead_code)]
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::process::Command;

pub const AGENT_UDP_PORT: u16 = 16161;
pub const OID_SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
pub const OID_SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
pub const OID_SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
pub const OID_LOAD1: &str = "1.3.6.1.4.1.2021.10.1.3.1";
pub const OID_CPU_IDLE: &str = "1.3.6.1.4.1.2021.11.11.0";
pub const OID_MEM_TOTAL: &str = "1.3.6.1.4.1.2021.4.5.0";
pub const OID_MEM_AVAIL: &str = "1.3.6.1.4.1.2021.4.6.0";
pub const OID_MEM_BUF: &str = "1.3.6.1.4.1.2021.4.14.0";
pub const OID_MEM_CACHE: &str = "1.3.6.1.4.1.2021.4.15.0";
pub const OID_ALQANAS: &str = "1.3.6.1.4.1.8072.1.3.2.3.1.1.7.97.108.113.97.110.97.115";

pub const OID_IF_DESCR_TREE: &str = "1.3.6.1.2.1.2.2.1.2";
pub const OID_IF_TYPE: &str = "1.3.6.1.2.1.2.2.1.3";
pub const OID_IF_NAME_TREE: &str = "1.3.6.1.2.1.31.1.1.1.1";
pub const OID_IF_SPEED: &str = "1.3.6.1.2.1.2.2.1.5";
pub const OID_IF_OPER: &str = "1.3.6.1.2.1.2.2.1.8";
pub const OID_IF_IN_32: &str = "1.3.6.1.2.1.2.2.1.10";
pub const OID_IF_IN_ERR: &str = "1.3.6.1.2.1.2.2.1.14";
pub const OID_IF_OUT_32: &str = "1.3.6.1.2.1.2.2.1.16";
pub const OID_IF_OUT_ERR: &str = "1.3.6.1.2.1.2.2.1.20";
pub const OID_IF_HC_IN: &str = "1.3.6.1.2.1.31.1.1.1.6";
pub const OID_IF_HC_OUT: &str = "1.3.6.1.2.1.31.1.1.1.10";
pub const OID_HR_PROC_LOAD: &str = "1.3.6.1.2.1.25.3.3.1.2";
pub const OID_HR_STORAGE_DESCR: &str = "1.3.6.1.2.1.25.2.3.1.3";
pub const OID_HR_STORAGE_UNITS: &str = "1.3.6.1.2.1.25.2.3.1.4";
pub const OID_HR_STORAGE_SIZE: &str = "1.3.6.1.2.1.25.2.3.1.5";
pub const OID_HR_STORAGE_USED: &str = "1.3.6.1.2.1.25.2.3.1.6";
pub const OID_MT_VOLT_V6: &str = "1.3.6.1.4.1.14988.1.1.3.8.0";
pub const OID_MT_TEMP_V6: &str = "1.3.6.1.4.1.14988.1.1.3.10.0";
pub const OID_MT_PROC_TEMP_V6: &str = "1.3.6.1.4.1.14988.1.1.3.11.0";
pub const OID_MT_GAUGE_NAME: &str = "1.3.6.1.4.1.14988.1.1.3.100.1.2";
pub const OID_MT_GAUGE_VAL: &str = "1.3.6.1.4.1.14988.1.1.3.100.1.3";

#[derive(Clone, Debug)]
pub enum SnmpValue {
    Int(i64),
    Uint(u64),
    Bytes(Vec<u8>),
    Oid(String),
    Null,
}

impl SnmpValue {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SnmpValue::Int(n) => Some(*n),
            SnmpValue::Uint(u) => Some(*u as i64),
            SnmpValue::Bytes(b) => std::str::from_utf8(b).ok()?.trim().parse::<i64>().ok(),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            SnmpValue::Uint(u) => Some(*u),
            SnmpValue::Int(n) if *n >= 0 => Some(*n as u64),
            SnmpValue::Bytes(b) => std::str::from_utf8(b).ok()?.trim().parse::<u64>().ok(),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            SnmpValue::Int(n) => Some(*n as f64),
            SnmpValue::Uint(u) => Some(*u as f64),
            SnmpValue::Bytes(b) => std::str::from_utf8(b).ok()?.trim().parse::<f64>().ok(),
            _ => None,
        }
    }
    pub fn as_string(&self) -> Option<String> {
        match self {
            SnmpValue::Bytes(b) => Some(String::from_utf8_lossy(b).trim().to_string()),
            SnmpValue::Int(n) => Some(n.to_string()),
            SnmpValue::Uint(u) => Some(u.to_string()),
            SnmpValue::Oid(o) => Some(o.clone()),
            SnmpValue::Null => None,
        }
    }
}

fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn ber_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + val.len());
    out.push(tag);
    out.extend_from_slice(&ber_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn ber_int(v: i32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 3 {
        let cur = bytes[start];
        let next = bytes[start + 1];
        if (cur == 0 && (next & 0x80) == 0) || (cur == 0xFF && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    ber_tlv(0x02, &bytes[start..])
}

fn encode_oid(oid: &str) -> Vec<u8> {
    let nums: Vec<u32> = oid
        .trim_start_matches('.')
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();
    if nums.len() < 2 {
        return ber_tlv(0x06, &[0]);
    }
    let mut body = Vec::new();
    body.push((nums[0] * 40 + nums[1]) as u8);
    for &n in &nums[2..] {
        if n < 0x80 {
            body.push(n as u8);
        } else {
            let mut tmp = vec![(n & 0x7F) as u8];
            let mut v = n >> 7;
            while v > 0 {
                tmp.push(((v & 0x7F) as u8) | 0x80);
                v >>= 7;
            }
            tmp.reverse();
            body.extend_from_slice(&tmp);
        }
    }
    ber_tlv(0x06, &body)
}

fn build_pdu(pdu_tag: u8, req_id: i32, community: &str, oids: &[&str]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = encode_oid(oid);
        vb.extend_from_slice(&[0x05, 0x00]); // NULL
        varbinds.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&ber_int(req_id));
    pdu.extend_from_slice(&ber_int(0)); // error-status
    pdu.extend_from_slice(&ber_int(0)); // error-index
    pdu.extend_from_slice(&ber_tlv(0x30, &varbinds));

    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_int(1)); // SNMP v2c
    msg.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&ber_tlv(pdu_tag, &pdu));
    ber_tlv(0x30, &msg)
}

fn read_tlv(data: &[u8], pos: &mut usize) -> Option<(u8, usize, usize)> {
    if *pos >= data.len() {
        return None;
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return None;
    }
    let b0 = data[*pos];
    *pos += 1;
    let len = if (b0 & 0x80) == 0 {
        b0 as usize
    } else {
        let cnt = (b0 & 0x7F) as usize;
        if cnt == 0 || cnt > 4 || *pos + cnt > data.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..cnt {
            l = (l << 8) | (data[*pos] as usize);
            *pos += 1;
        }
        l
    };
    if *pos + len > data.len() {
        return None;
    }
    let start = *pos;
    let end = start + len;
    *pos = end;
    Some((tag, start, end))
}

fn decode_oid(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let first = bytes[0] as u64;
    let mut parts = vec![first / 40, first % 40];
    let mut val = 0u64;
    for &b in &bytes[1..] {
        val = (val << 7) | ((b & 0x7F) as u64);
        if (b & 0x80) == 0 {
            parts.push(val);
            val = 0;
        }
    }
    parts.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".")
}

fn decode_int_signed(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let neg = (bytes[0] & 0x80) != 0;
    let mut v: i64 = if neg { -1 } else { 0 };
    for &b in bytes {
        v = (v << 8) | (b as i64);
    }
    v
}

fn decode_uint(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | (b as u64);
    }
    v
}

fn parse_response(buf: &[u8], expected_req_id: i32) -> Option<Vec<(String, SnmpValue)>> {
    let mut p = 0;
    let (tag, m_start, m_end) = read_tlv(buf, &mut p)?;
    if tag != 0x30 {
        return None;
    }
    p = m_start;
    let msg = &buf[..m_end];
    // version
    let (_, _, _) = read_tlv(msg, &mut p)?;
    // community
    let (_, _, _) = read_tlv(msg, &mut p)?;
    // pdu (GetResponse = 0xA2)
    let (ptag, p_start, p_end) = read_tlv(msg, &mut p)?;
    if ptag != 0xA2 {
        return None;
    }
    let mut pp = p_start;
    let (_, rid_s, rid_e) = read_tlv(msg, &mut pp)?;
    if decode_int_signed(&msg[rid_s..rid_e]) as i32 != expected_req_id {
        return None;
    }
    // err_status, err_index
    let (_, _, _) = read_tlv(msg, &mut pp)?;
    let (_, _, _) = read_tlv(msg, &mut pp)?;
    // varbind list
    let (vtag, vs, ve) = read_tlv(msg, &mut pp)?;
    if vtag != 0x30 || ve > p_end {
        return None;
    }
    let mut vp = vs;
    let mut out = Vec::new();
    while vp < ve {
        let (it, is, ie) = read_tlv(msg, &mut vp)?;
        if it != 0x30 {
            break;
        }
        let mut ip = is;
        let (ot, os, oe) = read_tlv(msg, &mut ip)?;
        if ot != 0x06 {
            continue;
        }
        let oid = decode_oid(&msg[os..oe]);
        let (vt, v_s, v_e) = read_tlv(msg, &mut ip)?;
        if v_e > ie {
            break;
        }
        let val = match vt {
            0x02 => SnmpValue::Int(decode_int_signed(&msg[v_s..v_e])),
            0x04 => SnmpValue::Bytes(msg[v_s..v_e].to_vec()),
            0x06 => SnmpValue::Oid(decode_oid(&msg[v_s..v_e])),
            0x41 | 0x42 | 0x43 | 0x46 => SnmpValue::Uint(decode_uint(&msg[v_s..v_e])),
            0x05 | 0x80 | 0x81 | 0x82 => SnmpValue::Null,
            _ => SnmpValue::Bytes(msg[v_s..v_e].to_vec()),
        };
        out.push((oid, val));
    }
    Some(out)
}

pub async fn snmp_get(ip: &str, community: &str, oids: &[&str], timeout_ms: u64) -> HashMap<String, SnmpValue> {
    let mut map = HashMap::new();
    let Ok(addr) = format!("{}:161", ip.trim()).parse::<SocketAddr>() else {
        return map;
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return map;
    };
    let req_id: i32 = (rand::random::<u32>() & 0x7FFF_FFFF) as i32;
    let pkt = build_pdu(0xA0, req_id, community, oids);
    let mut buf = [0u8; 8192];

    for _attempt in 0..2 {
        if sock.send_to(&pkt, addr).await.is_err() {
            return map;
        }
        if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(timeout_ms), sock.recv_from(&mut buf)).await {
            if let Some(vbs) = parse_response(&buf[..n], req_id) {
                for (o, v) in vbs {
                    if !matches!(v, SnmpValue::Null) {
                        map.insert(o, v);
                    }
                }
                return map;
            }
        }
    }
    map
}

pub async fn snmp_walk(ip: &str, community: &str, base_oid: &str, max_items: usize, timeout_ms: u64) -> Vec<(String, SnmpValue)> {
    let mut out = Vec::new();
    let Ok(addr) = format!("{}:161", ip.trim()).parse::<SocketAddr>() else {
        return out;
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return out;
    };
    let base = base_oid.trim_start_matches('.').to_string();
    let prefix = format!("{}.", base);
    let mut cur = base.clone();
    let mut buf = [0u8; 8192];

    for step in 0..max_items {
        let req_id: i32 = ((rand::random::<u32>() & 0x7FFF_0000) | (step as u32 & 0xFFFF)) as i32;
        let pkt = build_pdu(0xA1, req_id, community, &[&cur]); // GetNextRequest
        if sock.send_to(&pkt, addr).await.is_err() {
            break;
        }
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(timeout_ms), sock.recv_from(&mut buf)).await else {
            break;
        };
        let Some(vbs) = parse_response(&buf[..n], req_id) else {
            break;
        };
        let Some((next_oid, val)) = vbs.into_iter().next() else {
            break;
        };
        if !next_oid.starts_with(&prefix) || next_oid == cur || matches!(val, SnmpValue::Null) {
            break;
        }
        cur = next_oid.clone();
        out.push((next_oid, val));
    }
    out
}

async fn ping_once_timeout(ip: &str, w_sec: &str) -> (bool, Option<f64>) {
    let start = Instant::now();
    let max_wait = if w_sec == "1" { 2 } else { 3 };
    let out = tokio::time::timeout(
        Duration::from_secs(max_wait),
        Command::new("ping").args(["-c", "1", "-W", w_sec, ip]).output(),
    )
    .await;
    if let Ok(Ok(res)) = out {
        if res.status.success() {
            let txt = String::from_utf8_lossy(&res.stdout);
            if let Some(pos) = txt.find("time=") {
                let after = &txt[pos + 5..];
                let num: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if let Ok(ms) = num.parse::<f64>() {
                    return (true, Some((ms * 10.0).round() / 10.0));
                }
            }
            let ms = (start.elapsed().as_secs_f64() * 10000.0).round() / 10.0;
            return (true, Some(ms));
        }
    }
    (false, None)
}

pub async fn ping_quick(ip: &str) -> (bool, Option<f64>) {
    let (ok, ms) = ping_once_timeout(ip, "1").await;
    if ok {
        return (true, ms);
    }
    // Single retry with 2s timeout avoids false drops on wireless PtP bridges (e.g. PowerBeam)
    tokio::time::sleep(Duration::from_millis(120)).await;
    ping_once_timeout(ip, "2").await
}

pub async fn wake_host(
    ip: &str,
    max_wait_sec: u64,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> (bool, Option<f64>, u64) {
    let deadline = Instant::now() + Duration::from_secs(max_wait_sec.max(1));
    let mut tries = 0u64;
    loop {
        if let Some(sf) = stop {
            if sf.load(std::sync::atomic::Ordering::SeqCst) {
                return (false, None, tries);
            }
        }
        tries += 1;
        let (ok, ms) = ping_quick(ip).await;
        if ok {
            return (true, ms, tries);
        }
        if Instant::now() >= deadline {
            return (false, None, tries);
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
}

pub async fn check_snmp_alqanas(ip: &str, community: &str) -> String {
    let res = snmp_get(ip, community, &[OID_ALQANAS, OID_SYS_UPTIME], 1500).await;
    if let Some(v) = res.get(OID_ALQANAS).and_then(|x| x.as_string()) {
        if !v.is_empty() {
            return v;
        }
    }
    if let Some(u) = res.get(OID_SYS_UPTIME).and_then(|x| x.as_u64()) {
        return format!("sysUpTime={}", u);
    }
    String::new()
}

pub async fn check_snmp_sysdescr(ip: &str, community: &str) -> String {
    let res = snmp_get(ip, community, &[OID_SYS_DESCR], 1500).await;
    res.get(OID_SYS_DESCR)
        .and_then(|x| x.as_string())
        .unwrap_or_default()
}

pub fn format_uptime(sec: Option<i64>) -> String {
    let Some(s) = sec else { return "—".to_string() };
    if s < 0 {
        return "—".to_string();
    }
    let d = s / 86400;
    let h = (s % 86400) / 3600;
    let m = (s % 3600) / 60;
    if d > 0 {
        format!("{}d {}h", d, h)
    } else if h > 0 {
        format!("{}h {}m", h, m)
    } else {
        format!("{}m", m)
    }
}

pub fn parse_alqanas_stats(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if !raw.contains('=') {
        return map;
    }
    for part in raw.split('|') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn parse_band(v: Option<&String>) -> (Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>) {
    let Some(s) = v else { return (None, None, None, None, None) };
    let parts: Vec<&str> = s.split(',').collect();
    let gi = |idx: usize| parts.get(idx).and_then(|x| x.trim().parse::<i64>().ok());
    (gi(0), gi(1), gi(2), gi(3), gi(4))
}

pub async fn poll_alqanas_agent_cmd(
    ip: &str,
    cmd: &str,
    timeout_ms: u64,
) -> Option<serde_json::Value> {
    let target: SocketAddr = format!("{}:{}", ip, AGENT_UDP_PORT).parse().ok()?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(cmd.as_bytes(), target).await.ok()?;
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        sock.recv(&mut buf),
    )
    .await
    .ok()?
    .ok()?;
    if n == 0 {
        return None;
    }
    serde_json::from_slice(&buf[..n]).ok()
}

pub async fn poll_alqanas_agent(
    ip: &str,
    community: &str,
    timeout_ms: u64,
) -> Option<serde_json::Value> {
    let req = format!("ALQ1:{}", community);
    let val = poll_alqanas_agent_cmd(ip, &req, timeout_ms).await?;
    let v = val.get("v").and_then(|x| x.as_i64()).unwrap_or(0);
    if v == 1 || v == 2 {
        Some(val)
    } else {
        None
    }
}

pub async fn poll_alqanas_agent_clients(
    ip: &str,
    community: &str,
    total_chunks: usize,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let cap = total_chunks.min(16);
    for idx in 0..cap {
        let cmd = format!("ALQ2_CLI:{}:{}", community, idx);
        if let Some(v) = poll_alqanas_agent_cmd(ip, &cmd, 550).await {
            if let Some(arr) = v.get("c").and_then(|x| x.as_array()) {
                out.extend(arr.iter().cloned());
            }
        }
        if idx + 1 < cap {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    out
}

pub async fn poll_alqanas_agent_blackbox(
    ip: &str,
    community: &str,
) -> (String, Vec<serde_json::Value>) {
    let mut iface = "eth0".to_string();
    let mut out = Vec::new();
    for idx in 0..8 {
        let cmd = format!("ALQ2_BB:{}:{}", community, idx);
        let Some(v) = poll_alqanas_agent_cmd(ip, &cmd, 650).await else {
            break;
        };
        if idx == 0 {
            if let Some(ifn) = v.get("if").and_then(|x| x.as_str()) {
                if !ifn.is_empty() {
                    iface = ifn.to_string();
                }
            }
        }
        let tot = v.get("tot").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        if let Some(arr) = v.get("b").and_then(|x| x.as_array()) {
            out.extend(arr.iter().cloned());
        }
        if idx + 1 >= tot || tot == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !out.is_empty() {
        let ack = format!("ALQ2_BB_ACK:{}", community);
        let _ = poll_alqanas_agent_cmd(ip, &ack, 450).await;
    }
    (iface, out)
}

pub async fn poll_single_ap(
    ip: &str,
    hostname_hint: &str,
    community: &str,
    prev_rx: Option<i64>,
    prev_tx: Option<i64>,
    elapsed_sec: f64,
    ts: &str,
) -> serde_json::Value {
    let (mut online, ping_ms) = ping_quick(ip).await;
    let mut snmp_ok = 0i64;
    let mut hostname = hostname_hint.to_string();
    let mut uptime_sec: Option<i64> = None;
    let mut load1: Option<f64> = None;
    let mut cpu_pct: Option<i64> = None;
    let mut ram_total_mb: Option<f64> = None;
    let mut ram_avail_mb: Option<f64> = None;
    let mut ram_used_pct: Option<i64> = None;
    let mut flash_pct: Option<i64> = None;
    let mut rx_b: Option<i64> = None;
    let mut tx_b: Option<i64> = None;
    let mut eth_iface = String::new();
    let mut eth_speed: Option<i64> = None;
    let mut eth_errors: Option<i64> = None;
    let mut w_iface = String::new();
    let mut w_rx_b: Option<i64> = None;
    let mut w_tx_b: Option<i64> = None;
    let mut raw_stats = String::new();
    let mut w2 = (None, None, None, None, None);
    let mut w5 = (None, None, None, None, None);
    let mut diag_agent = serde_json::Map::new();
    let mut alerts: Vec<String> = Vec::new();

    // 1. Try ultra-lightweight alqanas-agent (UDP Pull on port 16161) first
    let agent_res = poll_alqanas_agent(ip, community, if online { 650 } else { 450 }).await;
    if let Some(ref ag) = agent_res {
        online = true;
        snmp_ok = 1;
        let aver = ag.get("v").and_then(|v| v.as_i64()).unwrap_or(1);
        raw_stats = format!("alqanas_agent_v{}", aver);
        diag_agent.insert("agent_ver".into(), serde_json::json!(aver));
        if let Some(h) = ag.get("host").and_then(|v| v.as_str()) {
            if !h.is_empty() {
                hostname = h.to_string();
            }
        }
        uptime_sec = ag.get("up").and_then(|v| v.as_i64());
        load1 = ag.get("load").and_then(|v| v.as_f64());
        cpu_pct = ag.get("cpu").and_then(|v| v.as_i64()).filter(|&c| (0..=100).contains(&c));
        ram_total_mb = ag.get("mem_tot").and_then(|v| v.as_f64()).filter(|&x| x > 0.0);
        ram_avail_mb = ag.get("mem_avail").and_then(|v| v.as_f64()).filter(|&x| x >= 0.0);
        ram_used_pct = ag.get("mem_pct").and_then(|v| v.as_i64()).filter(|&c| (0..=100).contains(&c));
        flash_pct = ag.get("flash_pct").and_then(|v| v.as_i64()).filter(|&c| (0..=100).contains(&c));
        if let Some(ifn) = ag.get("eth").and_then(|v| v.as_str()) {
            if ifn != "none" && !ifn.is_empty() {
                eth_iface = ifn.to_string();
            }
        }
        eth_speed = ag.get("eth_spd").and_then(|v| v.as_i64()).filter(|&x| x > 0);
        eth_errors = ag.get("eth_err").and_then(|v| v.as_i64()).filter(|&x| x >= 0);
        rx_b = ag.get("rx_b").and_then(|v| v.as_i64()).filter(|&x| x >= 0);
        tx_b = ag.get("tx_b").and_then(|v| v.as_i64()).filter(|&x| x >= 0);
        if let Some(wif) = ag.get("w_if").and_then(|v| v.as_str()) {
            if !wif.is_empty() {
                w_iface = wif.to_string();
            }
        }
        w_rx_b = ag.get("w_rx_b").and_then(|v| v.as_i64()).filter(|&x| x >= 0);
        w_tx_b = ag.get("w_tx_b").and_then(|v| v.as_i64()).filter(|&x| x >= 0);
        // Auto-fallback for wireless repeater APs with no Ethernet uplink traffic
        let eth_car = ag.get("eth_car").and_then(|v| v.as_i64()).unwrap_or(1);
        if (eth_car == 0 || rx_b.unwrap_or(0) == 0) && w_rx_b.unwrap_or(0) > 0 {
            rx_b = w_rx_b;
            tx_b = w_tx_b;
        }
        let parse_band_arr = |k: &str| -> (Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>) {
            if let Some(arr) = ag.get(k).and_then(|v| v.as_array()) {
                let gi = |idx: usize| -> Option<i64> { arr.get(idx).and_then(|v| v.as_i64()) };
                if gi(0).unwrap_or(0) > 0 || gi(4).unwrap_or(0) > 0 {
                    return (gi(0), gi(1), gi(2), gi(3), gi(4));
                }
            }
            (None, None, None, None, None)
        };
        w2 = parse_band_arr("w2");
        w5 = parse_band_arr("w5");
        for dk in [
            "eth_car", "rx_drop", "bcast_pps", "cfg_h", "dhcp_act",
            "br_ok", "stp_ev", "dfs", "w_err", "sched_reb", "bb_cnt", "cli_chunks", "w2", "w5",
        ] {
            if let Some(v) = ag.get(dk) {
                diag_agent.insert(dk.to_string(), v.clone());
            }
        }
    }

    // 2. Fallback to SNMPv2c if alqanas-agent is not installed on this AP
    let basic = if agent_res.is_some() {
        HashMap::new()
    } else {
        snmp_get(
        ip,
        community,
        &[
            OID_SYS_UPTIME,
            OID_SYS_NAME,
            OID_SYS_DESCR,
            OID_ALQANAS,
            OID_LOAD1,
            OID_CPU_IDLE,
            OID_MEM_TOTAL,
            OID_MEM_AVAIL,
            OID_MEM_BUF,
            OID_MEM_CACHE,
        ],
        if online { 1800 } else { 900 },
        )
        .await
    };

    if !basic.is_empty() {
        online = true;
        snmp_ok = 1;
        if let Some(u) = basic.get(OID_SYS_UPTIME).and_then(|v| v.as_u64()) {
            uptime_sec = Some((u / 100) as i64);
        }
        if let Some(n) = basic.get(OID_SYS_NAME).and_then(|v| v.as_string()) {
            if !n.is_empty() {
                hostname = n;
            }
        }
        if let Some(l) = basic.get(OID_LOAD1).and_then(|v| v.as_f64()) {
            load1 = Some(l);
        }
        if let Some(idle) = basic.get(OID_CPU_IDLE).and_then(|v| v.as_i64()) {
            if (0..=100).contains(&idle) {
                cpu_pct = Some(100 - idle);
            }
        }
        if let (Some(tot), Some(avail)) = (
            basic.get(OID_MEM_TOTAL).and_then(|v| v.as_f64()),
            basic.get(OID_MEM_AVAIL).and_then(|v| v.as_f64()),
        ) {
            if tot > 0.0 {
                let buf = basic.get(OID_MEM_BUF).and_then(|v| v.as_f64()).unwrap_or(0.0);
                let cache = basic.get(OID_MEM_CACHE).and_then(|v| v.as_f64()).unwrap_or(0.0);
                let eff_avail = (avail + buf + cache).min(tot);
                ram_total_mb = Some((tot / 1024.0 * 10.0).round() / 10.0);
                ram_avail_mb = Some((eff_avail / 1024.0 * 10.0).round() / 10.0);
                ram_used_pct = Some((((tot - eff_avail) * 100.0) / tot).round().clamp(0.0, 100.0) as i64);
            }
        }
        if let Some(raw) = basic.get(OID_ALQANAS).and_then(|v| v.as_string()) {
            if !raw.is_empty() {
                raw_stats = raw.clone();
                let parsed = parse_alqanas_stats(&raw);
                if let Some(h) = parsed.get("host") {
                    if !h.is_empty() {
                        hostname = h.clone();
                    }
                }
                if let Some(u) = parsed.get("up").and_then(|s| s.parse::<i64>().ok()) {
                    uptime_sec = Some(u);
                }
                if let Some(l) = parsed.get("load").and_then(|s| s.parse::<f64>().ok()) {
                    load1 = Some(l);
                }
                if let Some(c) = parsed.get("cpu").and_then(|s| s.parse::<i64>().ok()) {
                    if (0..=100).contains(&c) {
                        cpu_pct = Some(c);
                    }
                }
                if ram_used_pct.is_none() {
                    if let Some(rstr) = parsed.get("ram").or_else(|| parsed.get("mem")) {
                        if let Some((a, b)) = rstr.split_once('/') {
                            if let (Ok(used), Ok(tot)) = (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
                                if tot > 0.0 {
                                    ram_total_mb = Some((tot * 10.0).round() / 10.0);
                                    ram_avail_mb = Some(((tot - used).max(0.0) * 10.0).round() / 10.0);
                                    ram_used_pct = Some(((used * 100.0) / tot).round().clamp(0.0, 100.0) as i64);
                                }
                            }
                        } else if let Ok(pct) = rstr.trim().trim_end_matches('%').parse::<i64>() {
                            ram_used_pct = Some(pct.clamp(0, 100));
                        }
                    }
                }
                if let Some(fl) = parsed.get("flash").and_then(|s| s.parse::<i64>().ok()) {
                    if (0..=100).contains(&fl) {
                        flash_pct = Some(fl);
                    }
                }
                if let Some(eth) = parsed.get("eth") {
                    if let Some((iface, spd)) = eth.split_once(':') {
                        eth_iface = iface.trim().to_string();
                        eth_speed = spd.trim().parse::<i64>().ok();
                    }
                }
                if eth_speed.is_none() {
                    eth_speed = parsed.get("eth_spd").and_then(|s| s.parse::<i64>().ok());
                }
                if let Some(err_s) = parsed.get("eth_err") {
                    let sum: i64 = err_s.split('/').filter_map(|p| p.trim().parse::<i64>().ok()).sum();
                    eth_errors = Some(sum);
                }
                rx_b = parsed.get("rx_b").and_then(|s| s.parse::<i64>().ok());
                tx_b = parsed.get("tx_b").and_then(|s| s.parse::<i64>().ok());
                w2 = parse_band(parsed.get("w2"));
                w5 = parse_band(parsed.get("w5"));
                if let Some(dg) = parsed.get("dg") {
                    // dg=car,dhcp,br,cfg8,werr,stp,dfs,sched,bb
                    let ps: Vec<&str> = dg.split(',').collect();
                    let p_i = |i: usize| -> Option<i64> { ps.get(i).and_then(|s| s.trim().parse::<i64>().ok()) };
                    if let Some(v) = p_i(0) { diag_agent.insert("eth_car".into(), serde_json::json!(v)); }
                    if let Some(v) = p_i(1) { diag_agent.insert("dhcp_act".into(), serde_json::json!(v)); }
                    if let Some(v) = p_i(2) { diag_agent.insert("br_ok".into(), serde_json::json!(v)); }
                    if let Some(v) = ps.get(3).filter(|s| !s.is_empty()) { diag_agent.insert("cfg_h".into(), serde_json::json!(*v)); }
                    if let Some(v) = p_i(4) { diag_agent.insert("w_err".into(), serde_json::json!(v)); }
                    if let Some(v) = p_i(5) { diag_agent.insert("stp_ev".into(), serde_json::json!(v)); }
                    if let Some(v) = p_i(6) { diag_agent.insert("dfs".into(), serde_json::json!(v)); }
                    if let Some(v) = p_i(7) { diag_agent.insert("sched_reb".into(), serde_json::json!(v)); }
                    if let Some(v) = p_i(8) { diag_agent.insert("bb_cnt".into(), serde_json::json!(v)); }
                    diag_agent.insert("agent_ver".into(), serde_json::json!(0));
                }
            }
        }
    }

    let mut rx_mbps: Option<f64> = None;
    let mut tx_mbps: Option<f64> = None;
    if elapsed_sec >= 5.0 {
        if let (Some(c), Some(p)) = (rx_b, prev_rx) {
            let d = if c >= p { c - p } else if p < (1i64 << 32) { (1i64 << 32) - p + c } else { -1 };
            if d >= 0 {
                rx_mbps = Some((((d as f64) * 8.0) / (elapsed_sec * 1_000_000.0) * 100.0).round() / 100.0);
            }
        }
        if let (Some(c), Some(p)) = (tx_b, prev_tx) {
            let d = if c >= p { c - p } else if p < (1i64 << 32) { (1i64 << 32) - p + c } else { -1 };
            if d >= 0 {
                tx_mbps = Some((((d as f64) * 8.0) / (elapsed_sec * 1_000_000.0) * 100.0).round() / 100.0);
            }
        }
    }

    let mut severity = "ok";
    let note = if !online {
        severity = "crit";
        alerts.push("الجهاز لا يستجيب للـ Ping".to_string());
        "غير متصل (انقطاع عن الشبكة)".to_string()
    } else if snmp_ok == 0 {
        severity = "warn";
        "متصل بالشبكة لكن خدمة المراقبة لا ترد".to_string()
    } else {
        // Ported live RF & hardware evaluation from 172.16.255.10 (snmp_monitor.py)
        if let Some(b2) = w2.3 {
            if b2 >= 60 {
                alerts.push(format!("إشغال 2.4G حرج ({}%)", b2));
                severity = "crit";
            } else if b2 >= 45 {
                alerts.push(format!("إشغال 2.4G مرتفع ({}%)", b2));
                if severity == "ok" { severity = "warn"; }
            }
        }
        if let Some(b5) = w5.3 {
            if b5 >= 55 {
                alerts.push(format!("إشغال 5G مرتفع ({}%)", b5));
                if severity == "ok" { severity = "warn"; }
            }
        }
        if let Some(n2) = w2.2 {
            if n2 >= -75 {
                alerts.push(format!("ضوضاء 2.4G شديدة ({} dBm)", n2));
                severity = "crit";
            }
        }
        if w5.0.unwrap_or(0) > 0 && w5.1 == Some(0) {
            alerts.push("بث 5G متوقف (0 dBm)".to_string());
            severity = "crit";
        }
        if w2.0.unwrap_or(0) > 0 && w2.1 == Some(0) {
            alerts.push("بث 2.4G متوقف (0 dBm)".to_string());
            severity = "crit";
        }
        if let Some(c) = cpu_pct {
            if c >= 85 {
                alerts.push(format!("ضغط معالج مرتفع ({}%)", c));
                if severity == "ok" { severity = "warn"; }
            }
        }
        if let Some(r) = ram_used_pct {
            if r >= 88 {
                alerts.push(format!("استهلاك الرام مرتفع ({}%)", r));
                severity = "crit";
            }
        }
        if let Some(fl) = flash_pct {
            if fl >= 88 {
                alerts.push(format!("ذاكرة الفلاش شبه ممتلئة ({}%)", fl));
                if severity == "ok" { severity = "warn"; }
            }
        }
        if let Some(ms) = ping_ms {
            if ms >= 80.0 {
                alerts.push(format!("تأخر استجابة شديد في التوصيل ({:.1}ms)", ms));
                severity = "crit";
            } else if ms >= 25.0 {
                alerts.push(format!("تأخر استجابة في التوصيل ({:.1}ms)", ms));
                if severity == "ok" { severity = "warn"; }
            }
        }
        if let Some(err) = eth_errors {
            if err > 0 {
                alerts.push(format!("أخطاء توصيل كيبل ({} خطأ)", err));
                if severity == "ok" { severity = "warn"; }
            }
        }
        // NOTE: 100Mbps is normal for 4-wire Passive PoE — ONLY flag <=10Mbps link drop
        if let Some(spd) = eth_speed {
            if spd <= 10 && eth_iface != "br-lan" && eth_iface != "br0" {
                alerts.push(format!("انهيار سرعة الكيبل ({}Mbps فقط)", spd));
                severity = "crit";
            }
        }
        if alerts.is_empty() {
            "سليم ومستقر ✓".to_string()
        } else {
            alerts.join(" | ")
        }
    };

    let eth_info = match eth_speed {
        Some(100) => "موصل على سرعة 100Mbps (قياسي)".to_string(),
        Some(s) if s >= 1000 => format!("موصل على سرعة {}Mbps ✓", s),
        _ => String::new(),
    };

    serde_json::json!({
        "ts": ts,
        "ip": ip,
        "hostname": hostname,
        "online": if online { 1 } else { 0 },
        "ping_ms": ping_ms,
        "snmp_ok": snmp_ok,
        "uptime_sec": uptime_sec,
        "uptime_str": format_uptime(uptime_sec),
        "load1": load1,
        "cpu_pct": cpu_pct,
        "mem_pct": ram_used_pct,
        "ram_total_mb": ram_total_mb,
        "ram_avail_mb": ram_avail_mb,
        "ram_used_pct": ram_used_pct,
        "flash_pct": flash_pct,
        "rx_mbps": rx_mbps,
        "tx_mbps": tx_mbps,
        "eth_iface": eth_iface,
        "eth_speed_mbps": eth_speed,
        "eth_errors": eth_errors,
        "eth_info": eth_info,
        "rx_bytes_total": rx_b,
        "tx_bytes_total": tx_b,
        "w_iface": w_iface,
        "w_rx_bytes_total": w_rx_b,
        "w_tx_bytes_total": w_tx_b,
        "w2_ch": w2.0, "w2_tx": w2.1, "w2_noise": w2.2, "w2_busy": w2.3.filter(|&v| (0..=100).contains(&v)), "w2_clients": w2.4,
        "w5_ch": w5.0, "w5_tx": w5.1, "w5_noise": w5.2, "w5_busy": w5.3.filter(|&v| (0..=100).contains(&v)), "w5_clients": w5.4,
        "diag_agent": serde_json::Value::Object(diag_agent),
        "raw_stats": raw_stats,
        "alerts": alerts,
        "severity": severity,
        "note": note,
    })
}
