use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

type HmacSha256 = Hmac<Sha256>;

pub const APP_VERSION: &str = "0.1.0-rs-lab";
pub const FIXED_REPORT_FOOTER: &str = "نظام القناص لإدارة الشبكات - للتواصل 772432226";
pub const RESCUE_IP_DEFAULT: &str = "192.168.99.1";
pub const DEFAULT_MONITOR_COMMUNITY: &str = "net_mon_ro";
pub const DEFAULT_TIMEZONE: &str = "Asia/Aden";
pub const DEFAULT_COUNTRY: &str = "PA";

pub const SNMP_ALQANAS_OID: &str = ".1.3.6.1.4.1.8072.1.3.2.3.1.1.7.97.108.113.97.110.97.115";
pub const SNMP_SYSUPTIME_OID: &str = ".1.3.6.1.2.1.1.3.0";

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub base_dir: PathBuf,
    pub env_file: PathBuf,
    pub db_path: PathBuf,
    pub upload_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub patch_dir: PathBuf,
    pub packs_dir: PathBuf,
    pub storage_ptr: PathBuf,
    pub host: String,
    pub port: u16,
    pub secret_key: String,
    pub cred_enc_key: [u8; 32],
    pub root_pass_hash: String,
    pub root_pass_plain: String,
    pub rescue_ip: String,
    pub trust_proxy: bool,
    pub packs_pubkey_hex: String,
    pub allow_unsigned_packs: bool,
    pub default_subnet: String,
    pub default_start: u32,
    pub default_end: u32,
    pub default_community: String,
    pub default_poll_interval: u64,
    pub snmp_concurrency: usize,
    pub storage_mode: String,
}

pub fn load_env_map(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = s.split_once('=') {
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                map.insert(k.trim().to_string(), val);
            }
        }
    }
    map
}

fn ensure_env_secret(env_file: &Path, key_name: &str, bytes_len: usize) -> String {
    let map = load_env_map(env_file);
    if let Some(v) = map.get(key_name).or_else(|| None) {
        if v.len() >= 16 {
            return v.clone();
        }
    }
    if let Ok(v) = std::env::var(key_name) {
        if v.len() >= 16 {
            return v;
        }
    }
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    let new_val = hex::encode(&buf);

    let mut lines = Vec::new();
    let mut replaced = false;
    if let Ok(existing) = fs::read_to_string(env_file) {
        for line in existing.lines() {
            if line.trim().starts_with(&format!("{}=", key_name)) {
                lines.push(format!("{}={}", key_name, new_val));
                replaced = true;
            } else {
                lines.push(line.to_string());
            }
        }
    }
    if !replaced {
        lines.push(format!("{}={}", key_name, new_val));
    }
    if let Some(parent) = env_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(env_file, lines.join("\n") + "\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(env_file, fs::Permissions::from_mode(0o600));
    }
    new_val
}

impl AppConfig {
    pub fn load() -> Self {
        let base_str = std::env::var("ALQANAS_BASE_DIR").unwrap_or_else(|_| {
            if Path::new("/overlay").is_dir() {
                "/overlay/alqanas_rs".to_string()
            } else {
                "/opt/alqanas_rs/data".to_string()
            }
        });
        let base_dir = PathBuf::from(base_str);
        let _ = fs::create_dir_all(&base_dir);
        let env_file = base_dir.join(".env");
        let storage_ptr = base_dir.join("storage_path.txt");
        let upload_dir = base_dir.join("uploads");
        let backup_dir = base_dir.join("backups");
        let patch_dir = base_dir.join("patches");
        let packs_dir = base_dir.join("packs");
        let _ = fs::create_dir_all(&upload_dir);
        let _ = fs::create_dir_all(&backup_dir);
        let _ = fs::create_dir_all(&patch_dir);
        let _ = fs::create_dir_all(&packs_dir);

        let default_db = base_dir.join("fleet.db");
        let mut storage_mode = "internal".to_string();
        let db_path = if let Ok(p) = fs::read_to_string(&storage_ptr) {
            let trimmed = p.trim();
            let pb = PathBuf::from(trimmed);
            if !trimmed.is_empty() && pb.parent().map(|d| d.is_dir()).unwrap_or(false) {
                storage_mode = "usb".to_string();
                pb
            } else {
                default_db
            }
        } else {
            default_db
        };

        let env = load_env_map(&env_file);
        let get = |k: &str| -> Option<String> {
            std::env::var(k).ok().or_else(|| env.get(k).cloned())
        };

        let secret_key = ensure_env_secret(&env_file, "SECRET_KEY", 32);
        let raw_enc_key = ensure_env_secret(&env_file, "CRED_ENC_KEY", 32);
        let mut hasher = Sha256::new();
        hasher.update(raw_enc_key.as_bytes());
        let enc_bytes: [u8; 32] = hasher.finalize().into();

        let host = get("PANEL_HOST").unwrap_or_else(|| "0.0.0.0".to_string());
        let port = get("PANEL_PORT")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p >= 1)
            .unwrap_or(8090);

        let root_pass_hash = get("ROOT_PASS_HASH").unwrap_or_default();
        let root_pass_plain = get("ROOT_PASS").unwrap_or_default();
        let rescue_ip = get("RESCUE_IP").unwrap_or_else(|| RESCUE_IP_DEFAULT.to_string());
        let trust_proxy = get("TRUST_PROXY").map(|v| v.trim() == "1").unwrap_or(false);
        let packs_pubkey_hex = get("PACKS_PUBKEY_HEX").unwrap_or_default();
        let allow_unsigned_packs = get("ALLOW_UNSIGNED_PACKS").map(|v| v.trim() == "1").unwrap_or(false);

        let default_subnet = get("DEFAULT_SUBNET").unwrap_or_default();
        let default_start = get("DEFAULT_START").and_then(|v| v.parse().ok()).unwrap_or(2);
        let default_end = get("DEFAULT_END").and_then(|v| v.parse().ok()).unwrap_or(115);
        let default_community = get("SNMP_COMMUNITY")
            .or_else(|| get("MT_SNMP_COMMUNITY"))
            .or_else(|| get("MONITOR_KEY"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MONITOR_COMMUNITY.to_string());
        let default_poll_interval = get("SNMP_POLL_INTERVAL")
            .and_then(|v| v.parse().ok())
            .map(|n: u64| n.clamp(20, 600))
            .unwrap_or(60);
        let snmp_concurrency = get("SNMP_CONCURRENCY")
            .and_then(|v| v.parse().ok())
            .map(|n: usize| n.clamp(4, 128))
            .unwrap_or(40);

        Self {
            base_dir,
            env_file,
            db_path,
            upload_dir,
            backup_dir,
            patch_dir,
            packs_dir,
            storage_ptr,
            host,
            port,
            secret_key,
            cred_enc_key: enc_bytes,
            root_pass_hash,
            root_pass_plain,
            rescue_ip,
            trust_proxy,
            packs_pubkey_hex,
            allow_unsigned_packs,
            default_subnet,
            default_start,
            default_end,
            default_community,
            default_poll_interval,
            snmp_concurrency,
            storage_mode,
        }
    }

    pub fn resolve_patch_path(&self, filename: &str) -> Option<PathBuf> {
        let clean = Path::new(filename).file_name()?.to_string_lossy().to_string();
        if clean.is_empty() {
            return None;
        }
        let candidates = [
            self.patch_dir.join(&clean),
            self.base_dir.join(&clean),
            PathBuf::from("/overlay/alqanas_rs/patches").join(&clean),
            PathBuf::from("/opt/alqanas_ap/panel/patches").join(&clean),
            PathBuf::from("/opt/alqanas_ap/patches").join(&clean),
        ];
        for p in candidates {
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    pub fn list_available_patches(&self) -> Vec<String> {
        let mut names = std::collections::BTreeSet::new();
        let dirs = [
            self.patch_dir.clone(),
            PathBuf::from("/opt/alqanas_ap/panel/patches"),
        ];
        for d in dirs {
            if let Ok(entries) = fs::read_dir(&d) {
                for ent in entries.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    if fname.ends_with(".tar.gz") && ent.path().is_file() {
                        names.insert(fname);
                    }
                }
            }
        }
        names.into_iter().collect()
    }
}

pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '@')) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn hash_password(plain: &str) -> String {
    if plain.is_empty() {
        return String::new();
    }
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt_hex = hex::encode(salt_bytes);
    let iters = 200_000u32;
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(plain.as_bytes(), salt_hex.as_bytes(), iters, &mut dk);
    format!("pbkdf2_sha256${}${}${}", iters, salt_hex, hex::encode(dk))
}

pub fn verify_password(plain: &str, stored_hash: &str) -> bool {
    if stored_hash.is_empty() {
        return false;
    }
    let parts: Vec<&str> = stored_hash.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    let salt = parts[2];
    let Ok(expected) = hex::decode(parts[3]) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(plain.as_bytes(), salt.as_bytes(), iters, &mut dk);
    constant_time_eq(&dk, &expected)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn sign_session_cookie(secret: &str, payload_b64: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(payload_b64.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn encrypt_secret(key_bytes: &[u8; 32], plaintext: &str) -> String {
    if plaintext.is_empty() || plaintext.starts_with("enc2:") || plaintext.starts_with("enc1:") {
        return plaintext.to_string();
    }
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let pt = plaintext.as_bytes();
    let mut ct = vec![0u8; pt.len()];
    let mut blk_idx: u32 = 0;
    let mut pos = 0usize;
    while pos < pt.len() {
        let mut h = Sha256::new();
        h.update(key_bytes);
        h.update(&nonce);
        h.update(&blk_idx.to_be_bytes());
        let ks = h.finalize();
        let take = std::cmp::min(ks.len(), pt.len() - pos);
        for i in 0..take {
            ct[pos + i] = pt[pos + i] ^ ks[i];
        }
        pos += take;
        blk_idx += 1;
    }
    let mut mac = HmacSha256::new_from_slice(key_bytes).expect("hmac");
    mac.update(&nonce);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    let mut blob = Vec::with_capacity(16 + 32 + ct.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&tag);
    blob.extend_from_slice(&ct);
    format!("enc2:{}", URL_SAFE.encode(blob))
}

pub fn decrypt_secret(key_bytes: &[u8; 32], token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    if let Some(rest) = token.strip_prefix("enc2:") {
        let Ok(raw) = URL_SAFE.decode(rest.as_bytes()) else {
            return String::new();
        };
        if raw.len() < 48 {
            return String::new();
        }
        let (nonce, rest2) = raw.split_at(16);
        let (tag, ct) = rest2.split_at(32);
        let mut mac = HmacSha256::new_from_slice(key_bytes).expect("hmac");
        mac.update(nonce);
        mac.update(ct);
        let expected = mac.finalize().into_bytes();
        if !constant_time_eq(tag, &expected) {
            return String::new();
        }
        let mut pt = vec![0u8; ct.len()];
        let mut blk_idx: u32 = 0;
        let mut pos = 0usize;
        while pos < ct.len() {
            let mut h = Sha256::new();
            h.update(key_bytes);
            h.update(nonce);
            h.update(&blk_idx.to_be_bytes());
            let ks = h.finalize();
            let take = std::cmp::min(ks.len(), ct.len() - pos);
            for i in 0..take {
                pt[pos + i] = ct[pos + i] ^ ks[i];
            }
            pos += take;
            blk_idx += 1;
        }
        return String::from_utf8(pt).unwrap_or_default();
    }
    if token.starts_with("enc1:") {
        // Legacy Fernet token from Python — not decoded in MVP Rust without re-entry
        return String::new();
    }
    token.to_string()
}

pub fn validate_ipv4(ip: &str) -> bool {
    Ipv4Addr::from_str(ip.trim()).is_ok()
}

pub fn validate_port(val: Option<i64>, default: u16) -> u16 {
    match val {
        Some(n) if (1..=65535).contains(&n) => n as u16,
        _ => default,
    }
}

pub fn validate_pct(val: Option<i64>, default: i64) -> i64 {
    match val {
        Some(n) if (1..=100).contains(&n) => n,
        _ => default,
    }
}

pub fn escape_routeros_str(val: &str) -> String {
    let mut s = val.replace('\\', "\\\\");
    s = s.replace('"', "\\\"");
    s = s.replace('$', "\\$");
    s = s.replace('[', "\\[");
    s = s.replace(']', "\\]");
    s.chars().filter(|c| !c.is_control()).collect()
}

pub fn now_tz_str(tz_name: &str) -> String {
    let tz: Tz = tz_name
        .trim()
        .parse()
        .unwrap_or_else(|_| DEFAULT_TIMEZONE.parse().unwrap());
    let now: DateTime<Utc> = Utc::now();
    now.with_timezone(&tz).format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn today_date_tz(tz_name: &str) -> String {
    let tz: Tz = tz_name
        .trim()
        .parse()
        .unwrap_or_else(|_| DEFAULT_TIMEZONE.parse().unwrap());
    let now: DateTime<Utc> = Utc::now();
    now.with_timezone(&tz).format("%Y-%m-%d").to_string()
}

pub fn detect_server_net_info() -> serde_json::Value {
    let mut iface = String::new();
    let mut ip = String::new();
    let mut mac = String::new();

    if let Ok(route) = fs::read_to_string("/proc/net/route") {
        for line in route.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 && cols[1] == "00000000" {
                iface = cols[0].to_string();
                break;
            }
        }
    }
    if iface.is_empty() {
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            let mut names: Vec<String> = entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| {
                    n != "lo"
                        && !n.starts_with("docker")
                        && !n.starts_with("veth")
                        && !n.starts_with("virbr")
                })
                .collect();
            names.sort();
            if let Some(first) = names.into_iter().next() {
                iface = first;
            }
        }
    }
    if !iface.is_empty() {
        if let Ok(out) = Command::new("ip")
            .args(["-o", "-4", "addr", "show", "dev", &iface])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Ok(re) = Regex::new(r"inet\s+(\d+\.\d+\.\d+\.\d+)/") {
                let mut rescue_fallback = String::new();
                for cap in re.captures_iter(&txt) {
                    let cand = cap[1].to_string();
                    if cand.starts_with("127.") {
                        continue;
                    }
                    if cand == RESCUE_IP_DEFAULT {
                        if rescue_fallback.is_empty() {
                            rescue_fallback = cand;
                        }
                        continue;
                    }
                    ip = cand;
                    break;
                }
                if ip.is_empty() && !rescue_fallback.is_empty() {
                    ip = rescue_fallback;
                }
            }
        }
        if let Ok(m) = fs::read_to_string(format!("/sys/class/net/{}/address", iface)) {
            mac = m.trim().to_uppercase();
        }
    }
    if ip.is_empty() {
        if let Ok(out) = Command::new("ip").args(["-o", "-4", "addr", "show"]).output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Ok(re) = Regex::new(r"inet\s+(\d+\.\d+\.\d+\.\d+)/") {
                for cap in re.captures_iter(&txt) {
                    let cand = cap[1].to_string();
                    if !cand.starts_with("127.") && validate_ipv4(&cand) {
                        ip = cand;
                        break;
                    }
                }
            }
        }
    }
    serde_json::json!({
        "ip": if ip.is_empty() { "192.168.88.250" } else { &ip },
        "iface": if iface.is_empty() { "eth0" } else { &iface },
        "mac": if mac.is_empty() { "00:00:00:00:00:00" } else { &mac }
    })
}

pub fn detect_rescue_ip(fallback: &str) -> String {
    // 1) Try OpenWrt UCI network.lan_rescue.ipaddr or network.rescue.ipaddr
    for key in ["network.lan_rescue.ipaddr", "network.rescue.ipaddr"] {
        if let Ok(out) = Command::new("uci").args(["-q", "get", key]).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if validate_ipv4(&s) && !s.starts_with("127.") {
                    return s;
                }
            }
        }
    }
    // 2) Fallback: secondary IPv4 on br-lan (distinct from primary LAN IP)
    let primary_ip = detect_server_net_info()
        .get("ip")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Ok(out) = Command::new("ip")
        .args(["-o", "-4", "addr", "show", "dev", "br-lan"])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Ok(re) = Regex::new(r"inet\s+(\d+\.\d+\.\d+\.\d+)/") {
                let mut candidates = Vec::new();
                for line in txt.lines() {
                    if let Some(cap) = re.captures(line) {
                        let cand = cap[1].to_string();
                        if !cand.starts_with("127.") && validate_ipv4(&cand) {
                            if line.contains("secondary") || (!primary_ip.is_empty() && cand != primary_ip) {
                                return cand;
                            }
                            candidates.push(cand);
                        }
                    }
                }
                if candidates.len() > 1 {
                    return candidates[1].clone();
                }
            }
        }
    }
    if validate_ipv4(fallback) {
        fallback.to_string()
    } else {
        RESCUE_IP_DEFAULT.to_string()
    }
}

pub fn read_process_rss_kb() -> u64 {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(kb) = tok.parse::<u64>() {
                        return kb;
                    }
                }
            }
        }
    }
    0
}

pub fn read_sys_mem_info() -> (u64, u64) {
    let mut total = 0u64;
    let mut avail = 0u64;
    if let Ok(s) = fs::read_to_string("/proc/meminfo") {
        for line in s.lines() {
            if let Some(r) = line.strip_prefix("MemTotal:") {
                total = r.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            } else if let Some(r) = line.strip_prefix("MemAvailable:") {
                avail = r.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            }
        }
    }
    (total, avail)
}
