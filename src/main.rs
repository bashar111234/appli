#![recursion_limit = "256"]

mod config;
mod diagnostics;
mod db;
mod mikrotik;
mod packs;
mod provision;
mod proxy;
mod remediate;
mod reports;
mod sanitize;
mod security;
mod snmp;
mod ssh;
mod telegram;
mod ubus;

use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Multipart, Path, Query, State,
    },
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use config::{
    constant_time_eq, detect_rescue_ip, detect_server_net_info, escape_routeros_str, hash_password,
    now_tz_str, read_process_rss_kb, read_sys_mem_info, sign_session_cookie, today_date_tz,
    validate_ipv4, validate_pct, validate_port, verify_password, AppConfig, APP_VERSION,
    FIXED_REPORT_FOOTER, SNMP_ALQANAS_OID, SNMP_SYSUPTIME_OID,
};
use db::{CredGroup, Db, LbRouter};
use ipnet::Ipv4Net;
use minijinja::{context, Environment};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc, Notify, Semaphore};
use url::Url;

const TPL_LOGIN: &str = include_str!("../assets/templates/login.html");
const TPL_SETUP: &str = include_str!("../assets/templates/setup.html");
const TPL_INDEX: &str = include_str!("../assets/templates/index.html");
const TPL_NOC: &str = include_str!("../assets/templates/noc.html");
const TPL_DIAG: &str = include_str!("../assets/templates/diag.html");
const TPL_WIZARD_MODAL: &str = include_str!("../assets/templates/_wizard_modal.html");
const TPL_SHARED_MODALS: &str = include_str!("../assets/templates/_shared_settings_modals.html");
const STATIC_CSS: &[u8] = include_bytes!("../assets/static/alqanas-theme.css");
const STATIC_JS: &[u8] = include_bytes!("../assets/static/alqanas-theme.js");

const SESSION_COOKIE: &str = "alqanas_rs_sess";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SessionData {
    logged_in: bool,
    username: String,
    role: String,
    csrf: String,
    exp: i64,
}

struct JobState {
    running: bool,
    kind: String,
    mode: String,
    total: usize,
    done: usize,
    current_ip: String,
    started_at: String,
    finished_at: String,
    logs: Vec<String>,
    clean_logs: Vec<String>,
    wizard_items: Vec<Value>,
}

impl Default for JobState {
    fn default() -> Self {
        Self {
            running: false,
            kind: String::new(),
            mode: String::new(),
            total: 0,
            done: 0,
            current_ip: String::new(),
            started_at: String::new(),
            finished_at: String::new(),
            logs: Vec::new(),
            clean_logs: Vec::new(),
            wizard_items: Vec::new(),
        }
    }
}

struct PollMeta {
    enabled: bool,
    interval: u64,
    polling: bool,
    poll_done: usize,
    poll_total: usize,
    last_poll_ts: String,
    last_duration_ms: u64,
    last_poll_instant: Option<Instant>,
    cycle_count: u64,
    last_error: String,
    mt_payload: Value,
}

#[derive(Default)]
struct ApAlertTrack {
    fail_streak: u32,
    ok_streak: u32,
    confirmed_down: bool,
    down_since_epoch: Option<i64>,
    res_high_streak: HashMap<String, u32>,
    last_health_sig: String,
    last_health_epoch: i64,
}

fn normalize_alert_sig(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let is_neg_num = c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit();
        if c.is_ascii_digit() || is_neg_num {
            if is_neg_num { i += 1; }
            while i < chars.len() && (chars[i].is_ascii_digit() || (chars[i] == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())) {
                i += 1;
            }
            out.push('#');
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

#[derive(Default)]
struct AlertRuntime {
    initialized: bool,
    aps: HashMap<String, ApAlertTrack>,
}

struct AppState {
    cfg: AppConfig,
    db: Db,
    jinja: Environment<'static>,
    started_at: Instant,
    login_fails: Mutex<HashMap<String, Vec<Instant>>>,
    job: Mutex<JobState>,
    stop_flag: AtomicBool,
    poll_meta: Mutex<PollMeta>,
    poll_notify: Notify,
    last_plan: Mutex<Value>,
    noc_fix_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    ephem_keys: Mutex<HashMap<String, ssh::EphemeralSshKey>>,
    mt_runtime: Mutex<mikrotik::MtRuntime>,
    alert_runtime: Mutex<AlertRuntime>,
    ram_history: Mutex<VecDeque<Value>>,
    ssh_kill_tx: broadcast::Sender<()>,
    sec: security::SecurityEngine,
    login_sem: Arc<Semaphore>,
    diag_engine: Mutex<diagnostics::DiagnosticEngine>,
    diag_deploy: Mutex<DiagDeployJob>,
}

#[derive(Default, Clone, Serialize)]
struct DiagDeployJob {
    running: bool,
    total: usize,
    done: usize,
    deployed: usize,
    failed: usize,
    started_at: String,
    finished_at: String,
    results: Vec<Value>,
}

impl AppState {
    fn rescue_ip(&self) -> String {
        detect_rescue_ip(&self.cfg.rescue_ip)
    }
    fn exclude_infra_ips(&self, excl: &mut HashSet<String>) {
        if let Some(srv_ip) = detect_server_net_info().get("ip").and_then(|v| v.as_str()) {
            if validate_ipv4(srv_ip) {
                excl.insert(srv_ip.to_string());
            }
        }
        let rip = self.rescue_ip();
        if validate_ipv4(&rip) {
            excl.insert(rip);
        }
        for r in self.db.get_lb_routers(false) {
            if validate_ipv4(&r.ip) {
                excl.insert(r.ip);
            }
        }
        if let Ok(mt) = serde_json::from_str::<Value>(&self.db.get_setting("mikrotik_settings", "{}")) {
            if let Some(dip) = mt.get("dist_ip").and_then(|v| v.as_str()) {
                if validate_ipv4(dip.trim()) {
                    excl.insert(dip.trim().to_string());
                }
            }
            if let Some(lip) = mt.get("lb_ip").and_then(|v| v.as_str()) {
                if validate_ipv4(lip.trim()) {
                    excl.insert(lip.trim().to_string());
                }
            }
        }
    }
    fn is_setup_done(&self) -> bool {
        self.db.get_setting("setup_completed", "0") == "1"
    }
    fn admin_has_pw(&self) -> bool {
        !self.db.get_setting("admin_pass_hash", "").trim().is_empty()
    }
    fn tz(&self) -> String {
        self.db.get_setting("brand_timezone", config::DEFAULT_TIMEZONE)
    }
    fn now_str(&self) -> String {
        now_tz_str(&self.tz())
    }
    fn monitor_key(&self) -> String {
        self.db.get_monitor_community(&self.cfg.default_community)
    }
    fn known_switch_ips(&self) -> HashSet<String> {
        self.db
            .list_devices()
            .into_iter()
            .filter(|d| d.is_switch == 1)
            .map(|d| d.ip)
            .collect()
    }
    fn take_job_logs(&self, mut line: String, is_clean: bool) {
        let mut j = self.job.lock().unwrap();
        if j.logs.len() > 800 {
            j.logs.drain(0..200);
        }
        j.logs.push(line.clone());
        if is_clean {
            if j.clean_logs.len() > 800 {
                j.clean_logs.drain(0..200);
            }
            line = sanitize::sanitize_text(&line);
            j.clean_logs.push(line);
        }
    }
    fn is_proxy_allowed_for_admin(&self) -> bool {
        self.db.get_setting("proxy_allow_admin", "1") != "0"
    }
    fn is_proxy_allowed(&self, sess: &Option<SessionData>) -> bool {
        is_logged_in(sess) && (is_root(sess) || self.is_proxy_allowed_for_admin())
    }
    fn proxy_role_cache() -> &'static std::sync::Mutex<HashMap<String, (Option<&'static str>, std::time::Instant)>> {
        static PROXY_ROLE_CACHE: std::sync::OnceLock<
            std::sync::Mutex<HashMap<String, (Option<&'static str>, std::time::Instant)>>,
        > = std::sync::OnceLock::new();
        PROXY_ROLE_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
    }
    fn clear_fleet_proxy_cache() {
        if let Ok(mut guard) = Self::proxy_role_cache().lock() {
            guard.clear();
        }
    }
    fn find_fleet_proxy_role(&self, ip: &str) -> Option<&'static str> {
        let cache = Self::proxy_role_cache();
        if let Ok(guard) = cache.lock() {
            if let Some((role, ts)) = guard.get(ip) {
                if ts.elapsed() < Duration::from_secs(20) {
                    return *role;
                }
            }
        }
        let resolved = self.resolve_fleet_proxy_role_uncached(ip);
        if let Ok(mut guard) = cache.lock() {
            if guard.len() > 512 {
                guard.clear();
            }
            guard.insert(ip.to_string(), (resolved, std::time::Instant::now()));
        }
        resolved
    }
    fn resolve_fleet_proxy_role_uncached(&self, ip: &str) -> Option<&'static str> {
        let mt_raw = self.db.get_setting("mikrotik_settings", "{}");
        if let Ok(mt_cfg) = serde_json::from_str::<Value>(&mt_raw) {
            if mt_cfg.get("dist_ip").and_then(|v| v.as_str()).unwrap_or("").trim() == ip {
                return Some("dist");
            }
            if mt_cfg.get("lb_ip").and_then(|v| v.as_str()).unwrap_or("").trim() == ip {
                return Some("lb");
            }
        }
        if self.db.get_lb_routers(false).iter().any(|r| r.ip.trim() == ip) {
            return Some("lb");
        }
        if self.db.list_devices().iter().any(|d| d.ip.trim() == ip && d.status != "empty") {
            return Some("ap");
        }
        if let Ok(pm) = self.poll_meta.lock() {
            let has_addr = |arr_opt: Option<&Value>| -> bool {
                arr_opt
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|n| {
                            n.get("address").and_then(|v| v.as_str()).map(|s| s.trim()) == Some(ip)
                        })
                    })
                    .unwrap_or(false)
            };
            if has_addr(pm.mt_payload.get("dist").and_then(|d| d.get("neighbors"))) {
                return Some("neighbor");
            }
            if let Some(lbs) = pm.mt_payload.get("lbs").and_then(|v| v.as_array()) {
                if lbs.iter().any(|lb| has_addr(lb.get("neighbors"))) {
                    return Some("neighbor");
                }
            }
        }
        None
    }
}

fn parse_cookie_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn read_session(state: &AppState, headers: &HeaderMap) -> Option<SessionData> {
    let tok = parse_cookie_header(headers, SESSION_COOKIE)?;
    let (payload_b64, sig_hex) = tok.split_once('.')?;
    let expected = sign_session_cookie(&state.cfg.secret_key, payload_b64);
    if !constant_time_eq(sig_hex.as_bytes(), expected.as_bytes()) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()).ok()?;
    let data: SessionData = serde_json::from_slice(&bytes).ok()?;
    if data.exp < chrono::Utc::now().timestamp() {
        return None;
    }
    Some(data)
}

fn make_session_cookie(state: &AppState, sess: &SessionData) -> HeaderValue {
    let json_bytes = serde_json::to_vec(sess).unwrap_or_default();
    let payload_b64 = URL_SAFE_NO_PAD.encode(json_bytes);
    let sig = sign_session_cookie(&state.cfg.secret_key, &payload_b64);
    let val = format!(
        "{}={}.{}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200",
        SESSION_COOKIE, payload_b64, sig
    );
    HeaderValue::from_str(&val).unwrap()
}

fn clear_session_cookie() -> HeaderValue {
    HeaderValue::from_static("alqanas_rs_sess=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}

fn new_csrf() -> String {
    use rand::RngCore;
    let mut b = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn get_or_csrf(state: &AppState, headers: &HeaderMap) -> (Option<SessionData>, String) {
    if let Some(s) = read_session(state, headers) {
        let c = s.csrf.clone();
        (Some(s), c)
    } else {
        (None, "anon-same-origin".to_string())
    }
}

fn is_root(sess: &Option<SessionData>) -> bool {
    sess.as_ref().map(|s| s.logged_in && s.role == "root").unwrap_or(false)
}

fn is_logged_in(sess: &Option<SessionData>) -> bool {
    sess.as_ref().map(|s| s.logged_in).unwrap_or(false)
}

fn check_csrf(headers: &HeaderMap, sess: &Option<SessionData>) -> bool {
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    let expected_host = host_hdr.clone();

    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).unwrap_or("").trim();
    let referer = headers.get(header::REFERER).and_then(|v| v.to_str().ok()).unwrap_or("").trim();
    let tok_hdr = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("").trim();

    let mut same_origin_ok = false;
    if !origin.is_empty() {
        if let Ok(u) = Url::parse(origin) {
            let h = match u.port() {
                Some(p) => format!("{}:{}", u.host_str().unwrap_or("").to_lowercase(), p),
                None => u.host_str().unwrap_or("").to_lowercase(),
            };
            same_origin_ok = !expected_host.is_empty() && h == expected_host;
        }
    } else if !referer.is_empty() {
        if let Ok(u) = Url::parse(referer) {
            let h = match u.port() {
                Some(p) => format!("{}:{}", u.host_str().unwrap_or("").to_lowercase(), p),
                None => u.host_str().unwrap_or("").to_lowercase(),
            };
            same_origin_ok = !expected_host.is_empty() && h == expected_host;
        }
    }

    let valid_tok = sess
        .as_ref()
        .map(|s| !tok_hdr.is_empty() && constant_time_eq(tok_hdr.as_bytes(), s.csrf.as_bytes()))
        .unwrap_or(false);

    same_origin_ok || valid_tok
}

fn client_ip(state: &AppState, headers: &HeaderMap, addr: Option<SocketAddr>) -> String {
    if state.cfg.trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                let t = first.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
    }
    addr.map(|a| a.ip().to_string()).unwrap_or_else(|| "local".to_string())
}

fn is_rate_limited(state: &AppState, ip: &str) -> bool {
    let mut map = state.login_fails.lock().unwrap();
    let now = Instant::now();
    let arr = map.entry(ip.to_string()).or_default();
    arr.retain(|t| now.duration_since(*t).as_secs() < 3600);
    let cnt = arr.len();
    let Some(last) = arr.last() else {
        return false;
    };
    let since_last = now.duration_since(*last).as_secs();
    if cnt >= 15 {
        since_last < 3600
    } else if cnt >= 10 {
        since_last < 900
    } else if cnt >= 5 {
        since_last < 60
    } else {
        false
    }
}

fn record_fail(state: &AppState, ip: &str) {
    {
        let mut map = state.login_fails.lock().unwrap();
        let now = Instant::now();
        let arr = map.entry(ip.to_string()).or_default();
        arr.retain(|t| now.duration_since(*t).as_secs() < 3600);
        arr.push(now);
    }
    state.sec.record_global_login_fail();
}

fn clear_fails(state: &AppState, ip: &str) {
    state.login_fails.lock().unwrap().remove(ip);
    state.sec.reset_global_login_fails();
}

fn verify_login(state: &AppState, username: &str, password: &str) -> Option<&'static str> {
    let u = username.trim().to_lowercase();
    if u == "root" {
        if !state.cfg.root_pass_plain.is_empty()
            && constant_time_eq(password.as_bytes(), state.cfg.root_pass_plain.as_bytes())
        {
            return Some("root");
        }
        if !state.cfg.root_pass_hash.is_empty() && verify_password(password, &state.cfg.root_pass_hash) {
            return Some("root");
        }
        return None;
    }
    let custom_adm = state.db.get_setting("admin_username", "admin").trim().to_lowercase();
    let custom_adm = if custom_adm.is_empty() { "admin".to_string() } else { custom_adm };
    if u == custom_adm && !password.is_empty() {
        let adm_hash = state.db.get_setting("admin_pass_hash", "");
        if verify_password(password, &adm_hash) {
            return Some("admin");
        }
    }
    None
}

async fn security_headers_mw(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let frame_val = if path.starts_with("/manual/")
        || path.starts_with("/reports/")
        || path.starts_with("/noc/report/")
        || path.starts_with("/export/")
        || path.starts_with("/p/")
        || path.starts_with("/luci-static/")
        || path.starts_with("/cgi-bin/")
        || path == "/webfig"
        || path.starts_with("/webfig/")
        || path.starts_with("/userman")
        || path.starts_with("/um5")
        || path.starts_with("/graphs")
        || path.starts_with("/winbox")
        || path.starts_with("/help")
        || path.starts_with("/files")
        || path.starts_with("/jsproxy")
    {
        "SAMEORIGIN"
    } else {
        "DENY"
    };
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static(frame_val));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    if path.starts_with("/uploads/") {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; img-src 'self'; sandbox"),
        );
    }
    resp
}

fn json_err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"ok": false, "error": msg}))).into_response()
}

fn require_login_api(sess: &Option<SessionData>) -> Result<(), Response> {
    if is_logged_in(sess) {
        Ok(())
    } else {
        Err(json_err(StatusCode::UNAUTHORIZED, "يرجى تسجيل الدخول أولاً"))
    }
}

fn require_setup_api(state: &AppState, sess: &Option<SessionData>) -> Result<(), Response> {
    if state.is_setup_done() && !is_logged_in(sess) {
        Err(json_err(StatusCode::UNAUTHORIZED, "يرجى تسجيل الدخول أولاً"))
    } else {
        Ok(())
    }
}

fn require_root_api(sess: &Option<SessionData>) -> Result<(), Response> {
    if is_root(sess) {
        Ok(())
    } else {
        Err(json_err(StatusCode::FORBIDDEN, "غير مصرح بالوصول"))
    }
}

fn detect_usb_drives() -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return out;
    };
    for line in mounts.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let (dev, mnt, fstype) = (cols[0], cols[1], cols[2]);
        if !dev.starts_with("/dev/") {
            continue;
        }
        if !(mnt.starts_with("/media/")
            || mnt.starts_with("/mnt/")
            || mnt.starts_with("/run/media/")
            || mnt.starts_with("/usb"))
        {
            continue;
        }
        if !seen.insert(mnt.to_string()) || !PathBuf::from(mnt).is_dir() {
            continue;
        }
        let label = PathBuf::from(mnt)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| dev.to_string());
        let (total_gb, free_gb) = match std::process::Command::new("df").args(["-k", mnt]).output() {
            Ok(o) => {
                let t = String::from_utf8_lossy(&o.stdout);
                t.lines()
                    .nth(1)
                    .map(|l| {
                        let p: Vec<&str> = l.split_whitespace().collect();
                        let tot = p.get(1).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) / (1024.0 * 1024.0);
                        let av = p.get(3).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) / (1024.0 * 1024.0);
                        (((tot * 100.0).round() / 100.0), ((av * 100.0).round() / 100.0))
                    })
                    .unwrap_or((0.0, 0.0))
            }
            Err(_) => (0.0, 0.0),
        };
        out.push(json!({
            "device": dev,
            "mount": mnt,
            "fstype": fstype,
            "label": label,
            "total_gb": total_gb,
            "free_gb": free_gb,
            "writable": true
        }));
    }
    out
}

fn check_image_magic(data: &[u8], ext: &str) -> bool {
    if data.len() < 12 {
        return false;
    }
    let head_l = String::from_utf8_lossy(&data[..data.len().min(256)]).trim_start().to_lowercase();
    if head_l.starts_with("<svg")
        || head_l.starts_with("<?xml")
        || head_l.starts_with("<!doctype")
        || head_l.starts_with("<html")
        || head_l.starts_with("<script")
    {
        return false;
    }
    match ext {
        ".png" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
        ".jpg" | ".jpeg" => data.starts_with(&[0xFF, 0xD8, 0xFF]),
        ".webp" => &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP",
        _ => false,
    }
}

fn build_noc_payload(state: &AppState, is_root_user: bool) -> Value {
    let devs = state.db.list_devices();
    let states = state.db.get_snmp_state_map();
    let events = state.db.list_snmp_events(60, None);
    let mut rows = Vec::new();
    let mut on_cnt = 0i64;
    let mut off_cnt = 0i64;
    let mut alert_cnt = 0i64;
    let mut c2_tot = 0i64;
    let mut c5_tot = 0i64;
    let mut rx_tot = 0.0f64;
    let mut tx_tot = 0.0f64;
    let mut cpus = Vec::new();
    let mut rams = Vec::new();

    for d in devs.iter().filter(|d| d.status != "empty") {
        let st = states.get(&d.ip);
        let smp = st.map(|x| x.5.clone()).unwrap_or_else(|| json!({}));
        let is_on = st.map(|x| x.1 == 1);
        match is_on {
            Some(true) => on_cnt += 1,
            Some(false) => off_cnt += 1,
            None => {}
        }
        let mut sev = smp.get("severity").and_then(|v| v.as_str()).unwrap_or(match is_on {
            Some(true) => "ok",
            Some(false) => "crit",
            None => "unknown",
        }).to_string();
        let c2 = smp.get("w2_clients").and_then(|v| v.as_i64()).unwrap_or(0);
        let c5 = smp.get("w5_clients").and_then(|v| v.as_i64()).unwrap_or(0);
        if is_on == Some(true) {
            c2_tot += c2;
            c5_tot += c5;
            if let Some(c) = smp.get("cpu_pct").and_then(|v| v.as_f64()) {
                cpus.push(c);
            }
            if let Some(r) = smp.get("ram_used_pct").and_then(|v| v.as_f64()) {
                rams.push(r);
            }
        }
        let mut note_str = st
            .map(|x| x.4.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "بانتظار أول دورة قراءة...".to_string());
        let mut alerts_vec: Vec<String> = smp
            .get("alerts")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let mt_ap = state.mt_runtime.lock().unwrap().get_ap_enrichment(&d.ip);
        let mt_vlan_name = mt_ap.get("mt_vlan_name").and_then(|v| v.as_str()).unwrap_or("");
        let mt_active = mt_ap.get("mt_active").and_then(|v| v.as_i64()).unwrap_or(0);
        let mt_unauth = mt_ap.get("mt_unauth").and_then(|v| v.as_i64()).unwrap_or(0);
        let mt_admin_cnt = mt_ap.get("mt_admin_cnt").and_then(|v| v.as_i64()).unwrap_or(0);
        let mt_vlan_anomaly = mt_ap.get("mt_vlan_anomaly").and_then(|v| v.as_bool()).unwrap_or(false);
        let mt_raw_vlan_mbps = mt_ap.get("mt_raw_vlan_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
        if mt_vlan_anomaly && !mt_vlan_name.is_empty() {
            alerts_vec.push(format!("حركة غير معتادة على {} بدون متصلين ({:.1} Mbps)", mt_vlan_name, mt_raw_vlan_mbps));
            if sev == "ok" { sev = "warn".to_string(); }
        } else if is_on == Some(true) && !mt_vlan_name.is_empty() && (c2 + c5) >= 3 && mt_active == 0 && mt_unauth == 0 && mt_admin_cnt == 0 {
            alerts_vec.push(format!("واي فاي ({} عملاء) دون ظهورهم بالمايكروتيك — افحص {}/DHCP", c2 + c5, mt_vlan_name));
            if sev == "ok" { sev = "warn".to_string(); }
        } else if is_on == Some(true) && mt_unauth >= 8 && mt_active == 0 {
            alerts_vec.push(format!("تراكم {} أجهزة متصلة بدون كرت فعال على الأكسس", mt_unauth));
            if sev == "ok" { sev = "warn".to_string(); }
        }
        if !alerts_vec.is_empty() && (note_str.contains("سليم ومستقر") || note_str == "بانتظار أول دورة قراءة...") {
            note_str = alerts_vec.join(" | ");
        }
        if sev == "crit" || sev == "warn" {
            alert_cnt += 1;
        }
        let mt_dl = mt_ap.get("mt_dl_mbps").and_then(|v| v.as_f64());
        let mt_ul = mt_ap.get("mt_ul_mbps").and_then(|v| v.as_f64());
        let snmp_rx = smp.get("rx_mbps").and_then(|v| v.as_f64());
        let snmp_tx = smp.get("tx_mbps").and_then(|v| v.as_f64());
        let use_mt_bw = !mt_vlan_name.is_empty()
            && mt_dl.is_some()
            && (snmp_rx.is_none() || (snmp_rx == Some(0.0) && mt_dl.unwrap_or(0.0) > 0.0));
        let eff_rx = if use_mt_bw { json!(mt_dl) } else { smp.get("rx_mbps").cloned().unwrap_or(Value::Null) };
        let eff_tx = if use_mt_bw { json!(mt_ul) } else { smp.get("tx_mbps").cloned().unwrap_or(Value::Null) };
        let bw_source = if use_mt_bw || (!mt_vlan_name.is_empty() && snmp_rx.is_some() && mt_dl.unwrap_or(0.0) > 0.0) {
            "mikrotik_vlan"
        } else {
            let _ = snmp_tx;
            "snmp"
        };
        let mut dev_obj = json!({
            "ip": d.ip,
            "hostname": smp.get("hostname").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(&d.hostname),
            "custom_name": d.custom_name,
            "model": d.model,
            "model_group": d.model_group,
            "fw_subgroup": d.fw_subgroup,
            "is_switch": d.is_switch == 1,
            "online": is_on,
            "snmp_ok": smp.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0) == 1,
            "ping_ms": smp.get("ping_ms"),
            "uptime_sec": smp.get("uptime_sec"),
            "uptime_str": smp.get("uptime_str").and_then(|v| v.as_str()).unwrap_or("—"),
            "load1": smp.get("load1"),
            "cpu_pct": smp.get("cpu_pct"),
            "ram_total_mb": smp.get("ram_total_mb"),
            "ram_avail_mb": smp.get("ram_avail_mb"),
            "ram_used_pct": smp.get("ram_used_pct"),
            "mem_pct": smp.get("ram_used_pct"),
            "flash_pct": smp.get("flash_pct"),
            "rx_mbps": eff_rx,
            "tx_mbps": eff_tx,
            "eth_iface": smp.get("eth_iface").and_then(|v| v.as_str()).unwrap_or(""),
            "eth_speed_mbps": smp.get("eth_speed_mbps"),
            "eth_errors": smp.get("eth_errors"),
            "eth_info": smp.get("eth_info"),
            "w2_ch": smp.get("w2_ch"), "w2_tx": smp.get("w2_tx"), "w2_noise": smp.get("w2_noise"), "w2_busy": smp.get("w2_busy"), "w2_clients": smp.get("w2_clients"),
            "w5_ch": smp.get("w5_ch"), "w5_tx": smp.get("w5_tx"), "w5_noise": smp.get("w5_noise"), "w5_busy": smp.get("w5_busy"), "w5_clients": smp.get("w5_clients"),
            "clients_total": c2 + c5,
            "wifi_clients_total": c2 + c5,
            "severity": sev,
            "alerts": alerts_vec,
            "note": note_str,
            "down_since": st.map(|x| x.3.as_str()).unwrap_or(""),
            "last_ts": st.map(|x| x.0.as_str()).unwrap_or(""),
            "parent_ap_ip": d.parent_ap_ip,
        });
        if let Some(dst) = dev_obj.as_object_mut() {
            dst.insert("bw_source".to_string(), json!(bw_source));
            if let Some(src) = mt_ap.as_object() {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            dst.insert("mikrotik_ap".to_string(), mt_ap);
        }
        rows.push(dev_obj);
    }

    // Automatic repeater attribution & deduction from parent sender AP
    let mut meta_by_ip: HashMap<String, (String, String)> = HashMap::new();
    let mut sub_by_parent: HashMap<String, (f64, f64, Vec<String>)> = HashMap::new();
    for r in &rows {
        let rip = r.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let rname = r.get("custom_name").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
            .or_else(|| r.get("hostname").and_then(|v| v.as_str())).unwrap_or(&rip).to_string();
        let rvlan = r.get("mt_vlan_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        meta_by_ip.insert(rip.clone(), (rname, rvlan));

        let par = r.get("parent_ap_ip").and_then(|v| v.as_str()).unwrap_or("");
        let on = r.get("online").and_then(|v| v.as_bool()) == Some(true);
        if !par.is_empty() && on {
            let rxv = r.get("rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let txv = r.get("tx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let ent = sub_by_parent.entry(par.to_string()).or_default();
            ent.0 += rxv;
            ent.1 += txv;
            ent.2.push(rip);
        }
    }
    let round2_noc = |x: f64| (x * 100.0).round() / 100.0;
    for r in &mut rows {
        let ip = r.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let par = r.get("parent_ap_ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let is_on_row = r.get("online").and_then(|v| v.as_bool()) == Some(true);
        if !par.is_empty() {
            if let Some((pname, pvlan)) = meta_by_ip.get(&par).cloned() {
                if let Some(o) = r.as_object_mut() {
                    o.insert("parent_ap_name".to_string(), json!(pname));
                    if !pvlan.is_empty() {
                        o.insert("parent_vlan_name".to_string(), json!(pvlan));
                    }
                }
            }
        }
        if let Some((sub_dl, sub_ul, kids)) = sub_by_parent.get(&ip) {
            if let Some(o) = r.as_object_mut() {
                let g_rx = o.get("rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let g_tx = o.get("tx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let net_rx = round2_noc((g_rx - *sub_dl).max(0.0));
                let net_tx = round2_noc((g_tx - *sub_ul).max(0.0));
                o.insert("gross_rx_mbps".to_string(), json!(round2_noc(g_rx)));
                o.insert("gross_tx_mbps".to_string(), json!(round2_noc(g_tx)));
                o.insert("repeater_sub_dl_mbps".to_string(), json!(round2_noc(*sub_dl)));
                o.insert("repeater_sub_ul_mbps".to_string(), json!(round2_noc(*sub_ul)));
                o.insert("repeater_children".to_string(), json!(kids));
                o.insert("rx_mbps".to_string(), json!(net_rx));
                o.insert("tx_mbps".to_string(), json!(net_tx));
            }
        }
        if is_on_row {
            rx_tot += r.get("rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            tx_tot += r.get("tx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
        }
    }

    let pm = state.poll_meta.lock().unwrap();
    let total = rows.len() as i64;
    let avg_cpu = if cpus.is_empty() { Value::Null } else { json!((cpus.iter().sum::<f64>() / cpus.len() as f64 * 10.0).round() / 10.0) };
    let avg_ram = if rams.is_empty() { Value::Null } else { json!((rams.iter().sum::<f64>() / rams.len() as f64 * 10.0).round() / 10.0) };

    let mut mt_val = pm.mt_payload.clone();
    let today = today_date_tz(&state.tz());
    let t_sum = state.db.mikrotik_period_summary("today", "اليوم", &format!("{} 00:00:00", today), &format!("{} 23:59:59", today));
    if let Some(obj) = mt_val.as_object_mut() {
        obj.insert("today_summary".to_string(), t_sum);
    }

    let next_in_sec = if pm.enabled {
        match pm.last_poll_instant {
            Some(inst) => pm.interval.saturating_sub(inst.elapsed().as_secs()),
            None => pm.interval,
        }
    } else {
        0
    };
    let last_cycle_dur = ((pm.last_duration_ms as f64) / 1000.0 * 10.0).round() / 10.0;

    let payload = json!({
        "ok": true,
        "meta": {
            "enabled": pm.enabled,
            "interval": pm.interval,
            "polling": pm.polling,
            "poll_done": pm.poll_done,
            "poll_total": pm.poll_total,
            "last_poll_ts": pm.last_poll_ts,
            "last_duration_ms": pm.last_duration_ms,
            "last_cycle_at": pm.last_poll_ts,
            "last_cycle_dur": last_cycle_dur,
            "next_in_sec": next_in_sec,
            "cycle_count": pm.cycle_count,
            "last_error": pm.last_error
        },
        "kpi": {
            "total": total,
            "online": on_cnt,
            "offline": off_cnt,
            "unknown": total - on_cnt - off_cnt,
            "alerts": alert_cnt,
            "clients_2g": c2_tot,
            "clients_5g": c5_tot,
            "clients_total": c2_tot + c5_tot,
            "total_rx_mbps": (rx_tot * 100.0).round() / 100.0,
            "total_tx_mbps": (tx_tot * 100.0).round() / 100.0,
            "avg_cpu_pct": avg_cpu,
            "avg_ram_pct": avg_ram,
        },
        "devices": rows,
        "events": events,
        "mikrotik": mt_val,
    });
    if is_root_user { payload } else { sanitize::sanitize_json(payload) }
}

fn byte_delta_safe(cur: Option<i64>, prev: Option<i64>) -> i64 {
    let (Some(c), Some(p)) = (cur, prev) else { return 0; };
    if c < 0 || p < 0 { return 0; }
    let d = if c >= p {
        c - p
    } else if p < (1i64 << 32) {
        (1i64 << 32) - p + c
    } else {
        0
    };
    if d > 4 * 1024 * 1024 * 1024 { 0 } else { d }
}

async fn run_poll_cycle(state: Arc<AppState>) {
    let devs: Vec<db::DeviceRow> = state.db.list_devices().into_iter().filter(|d| d.status != "empty").collect();
    let known_ap_ips: HashSet<String> = devs.iter().map(|d| d.ip.clone()).collect();
    let rep_map: HashMap<String, String> = devs
        .iter()
        .filter(|d| !d.parent_ap_ip.is_empty() && d.parent_ap_ip != d.ip)
        .map(|d| (d.ip.clone(), d.parent_ap_ip.clone()))
        .collect();
    let comm = state.monitor_key();
    let tz_now = state.now_str();
    let start = Instant::now();
    {
        let mut pm = state.poll_meta.lock().unwrap();
        pm.polling = true;
        pm.poll_done = 0;
        pm.poll_total = devs.len();
    }

    let total_devs = devs.len();
    let prev_states = state.db.get_snmp_state_map();
    let ap_creds = Arc::new(state.db.get_ap_credentials(true));
    let sem = Arc::new(Semaphore::new(state.cfg.snmp_concurrency));
    let mut handles = Vec::new();

    for (dev_idx, dev) in devs.into_iter().enumerate() {
        if total_devs > 8 && dev_idx > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let permit = sem.clone().acquire_owned().await.unwrap();
        let st = state.clone();
        let c = comm.clone();
        let ts = tz_now.clone();
        let creds_arc = ap_creds.clone();
        let prev_entry = prev_states.get(&dev.ip).cloned();
        handles.push(tokio::spawn(async move {
            let _p = permit;
            let (prev_rx, prev_tx, prev_w_rx, prev_w_tx, elapsed) = if let Some((_, _, _, _, _, ref j)) = prev_entry {
                (
                    j.get("rx_bytes_total").and_then(|v| v.as_i64()),
                    j.get("tx_bytes_total").and_then(|v| v.as_i64()),
                    j.get("w_rx_bytes_total").and_then(|v| v.as_i64()),
                    j.get("w_tx_bytes_total").and_then(|v| v.as_i64()),
                    60.0f64,
                )
            } else {
                (None, None, None, None, 0.0)
            };
            let mut sample = snmp::poll_single_ap(&dev.ip, &dev.hostname, &c, prev_rx, prev_tx, elapsed, &ts).await;
            let online_ping = sample.get("online").and_then(|v| v.as_i64()).unwrap_or(0);
            let snmp_ok = sample.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0);
            // Fallback live ubus telemetry for X-WRT / unknown OpenWrt without snmpd
            if online_ping == 1 && snmp_ok == 0 && dev.status != "other_device" {
                let pms = sample.get("ping_ms").and_then(|v| v.as_f64());
                if let Some(ub_smp) = ubus::poll_single_ap_ubus(&dev.ip, &dev.hostname, &creds_arc, pms, &ts).await {
                    sample = ub_smp;
                }
            }
            // If AP is marked as wireless repeater, prefer its wireless uplink/AP counter (immune to MAC roaming)
            let (d_rx_b, d_tx_b) = if !dev.parent_ap_ip.is_empty() {
                let w_rx = sample.get("w_rx_bytes_total").and_then(|v| v.as_i64()).filter(|&x| x > 0);
                let w_tx = sample.get("w_tx_bytes_total").and_then(|v| v.as_i64()).filter(|&x| x >= 0);
                if let Some(wrx) = w_rx {
                    let dr = byte_delta_safe(Some(wrx), prev_w_rx);
                    let dt = byte_delta_safe(w_tx, prev_w_tx);
                    if let Some(o) = sample.as_object_mut() {
                        o.insert("rx_bytes_total".to_string(), json!(wrx));
                        if let Some(wt) = w_tx { o.insert("tx_bytes_total".to_string(), json!(wt)); }
                        if elapsed >= 5.0 && prev_w_rx.is_some() {
                            o.insert("rx_mbps".to_string(), json!((((dr as f64) * 8.0) / (elapsed * 1_000_000.0) * 100.0).round() / 100.0));
                            o.insert("tx_mbps".to_string(), json!((((dt as f64) * 8.0) / (elapsed * 1_000_000.0) * 100.0).round() / 100.0));
                        }
                        if let Some(wif) = o.get("w_iface").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()) {
                            o.insert("eth_iface".to_string(), json!(wif));
                        }
                    }
                    (dr, dt)
                } else {
                    (
                        byte_delta_safe(sample.get("rx_bytes_total").and_then(|v| v.as_i64()), prev_rx),
                        byte_delta_safe(sample.get("tx_bytes_total").and_then(|v| v.as_i64()), prev_tx),
                    )
                }
            } else {
                (
                    byte_delta_safe(sample.get("rx_bytes_total").and_then(|v| v.as_i64()), prev_rx),
                    byte_delta_safe(sample.get("tx_bytes_total").and_then(|v| v.as_i64()), prev_tx),
                )
            };
            if let Some(o) = sample.as_object_mut() {
                o.insert("delta_rx_bytes".to_string(), json!(d_rx_b));
                o.insert("delta_tx_bytes".to_string(), json!(d_tx_b));
            }
            let is_on = sample.get("online").and_then(|v| v.as_i64()).unwrap_or(0);
            let prev_streak = prev_entry.as_ref().map(|x| x.2).unwrap_or(0);
            let prev_down = prev_entry.as_ref().map(|x| x.3.as_str()).unwrap_or("");
            let (streak, down_since) = if is_on == 1 {
                (0, String::new())
            } else {
                let ds = if prev_down.is_empty() { ts.clone() } else { prev_down.to_string() };
                (prev_streak + 1, ds)
            };
            let max_rows = if st.cfg.storage_mode == "usb" { 30000 } else { 3000 };
            st.db.save_snmp_sample(&sample, &down_since, streak, max_rows);

            let ag_ver = sample
                .get("diag_agent")
                .and_then(|v| v.get("agent_ver"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if dev.has_snmpd == 0 && (snmp_ok == 1 || ag_ver >= 2) {
                let mut f = serde_json::Map::new();
                f.insert("has_snmpd".to_string(), json!(1));
                if ag_ver >= 2 {
                    f.insert("snmp_raw".to_string(), json!(format!("alqanas_agent_v{}", ag_ver)));
                }
                st.db.upsert_device_map(&dev.ip, &f, &ts);
            }

            let hn = sample
                .get("hostname")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&dev.ip)
                .to_string();
            let cpu_opt = sample.get("cpu_pct").and_then(|v| v.as_i64());
            let ram_opt = sample.get("ram_used_pct").and_then(|v| v.as_i64());
            let busy_opt = sample.get("w2_busy").and_then(|v| v.as_i64());
            let sev_str = sample.get("severity").and_then(|v| v.as_str()).unwrap_or("ok").to_string();
            let note_str = sample.get("note").and_then(|v| v.as_str()).unwrap_or("").to_string();

            let mut pm = st.poll_meta.lock().unwrap();
            pm.poll_done += 1;
            (
                dev.ip.clone(),
                hn,
                is_on == 1,
                sample.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0) == 1,
                cpu_opt,
                ram_opt,
                busy_opt,
                sev_str,
                note_str,
            )
        }));
    }
    let mut online_cnt = 0usize;
    let mut snmp_ok_cnt = 0usize;
    let mut ap_results: Vec<(String, String, bool, Option<i64>, Option<i64>, Option<i64>, String, String)> = Vec::new();
    for h in handles {
        if let Ok((ip, hn, on, sok, cpu, ram, busy, sev_s, note_s)) = h.await {
            if on { online_cnt += 1; }
            if sok { snmp_ok_cnt += 1; }
            ap_results.push((ip, hn, on, cpu, ram, busy, sev_s, note_s));
        }
    }

    // Smart debounced Telegram alerting (silent startup sync + configurable outage/recovery cycles + mass aggregation + prefs)
    let tg_prefs = state.db.get_telegram_prefs();
    let en_ap_down = tg_prefs.get("ap_down_up").and_then(|v| v.as_bool()).unwrap_or(true);
    let en_mass = tg_prefs.get("mass_outage").and_then(|v| v.as_bool()).unwrap_or(true);
    let en_res = tg_prefs.get("resource_high").and_then(|v| v.as_bool()).unwrap_or(true);
    let en_mt = tg_prefs.get("mt_wan").and_then(|v| v.as_bool()).unwrap_or(true);
    let down_cycles = tg_prefs.get("down_fail_cycles").and_then(|v| v.as_i64()).unwrap_or(3).clamp(1, 10) as u32;
    let up_cycles = tg_prefs.get("up_ok_cycles").and_then(|v| v.as_i64()).unwrap_or(2).clamp(1, 10) as u32;
    let crit_cd = tg_prefs.get("crit_cooldown_sec").and_then(|v| v.as_i64()).unwrap_or(1800).clamp(120, 86400);
    {
        let now_epoch = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let tg_tok = state.db.get_telegram_token();
        let tg_chat = state.db.get_setting("telegram_chat_id", "");
        let brand_name = state.db.get_setting("brand_network_name", "");
        let cpu_thr = tg_prefs.get("alert_cpu").and_then(|v| v.as_i64()).unwrap_or(85).clamp(50, 99);
        let ram_thr = tg_prefs.get("alert_ram").and_then(|v| v.as_i64()).unwrap_or(90).clamp(50, 99);
        let busy_thr = tg_prefs.get("alert_busy_2g").and_then(|v| v.as_i64()).unwrap_or(80).clamp(30, 99);

        let mut newly_down: Vec<(String, String)> = Vec::new();
        let mut newly_up: Vec<(String, String, i64)> = Vec::new();
        let mut res_alerts: Vec<(String, String, String)> = Vec::new();
        let mut crit_health_events: Vec<(String, String, String)> = Vec::new();

        let mut confirmed_down_now: HashSet<String> = HashSet::new();
        {
            let mut art = state.alert_runtime.lock().unwrap();
            if !art.initialized {
                for (ip, _hn, on, _, _, _, _, _) in &ap_results {
                    let tr = art.aps.entry(ip.clone()).or_default();
                    tr.confirmed_down = !*on;
                    if !*on {
                        tr.down_since_epoch = Some(now_epoch);
                    }
                }
                art.initialized = true;
            } else {
                for (ip, hn, on, cpu, ram, busy, sev_s, note_s) in &ap_results {
                    let tr = art.aps.entry(ip.clone()).or_default();
                    if !*on {
                        tr.ok_streak = 0;
                        tr.fail_streak += 1;
                        if tr.fail_streak >= down_cycles && !tr.confirmed_down {
                            tr.confirmed_down = true;
                            tr.down_since_epoch = Some(now_epoch);
                            newly_down.push((ip.clone(), hn.clone()));
                        }
                    } else {
                        tr.fail_streak = 0;
                        if tr.confirmed_down {
                            tr.ok_streak += 1;
                            if tr.ok_streak >= up_cycles {
                                tr.confirmed_down = false;
                                tr.ok_streak = 0;
                                let dur_s = tr.down_since_epoch.take().map(|e| (now_epoch - e).max(0)).unwrap_or(0);
                                newly_up.push((ip.clone(), hn.clone(), dur_s));
                            }
                        }
                        if sev_s == "crit" && !note_s.is_empty() {
                            let sig = normalize_alert_sig(note_s);
                            if sig != tr.last_health_sig || (now_epoch - tr.last_health_epoch) >= crit_cd {
                                tr.last_health_sig = sig;
                                tr.last_health_epoch = now_epoch;
                                crit_health_events.push((ip.clone(), hn.clone(), note_s.clone()));
                            }
                        } else if sev_s == "ok" {
                            tr.last_health_sig.clear();
                        }
                        if en_res && !tg_tok.is_empty() && !tg_chat.is_empty() {
                            for (kind, val_opt, thr, label) in [
                                ("cpu", *cpu, cpu_thr, "ارتفاع المعالج"),
                                ("ram", *ram, ram_thr, "ارتفاع الذاكرة"),
                                ("busy2g", *busy, busy_thr, "إشغال 2.4GHz مرتفع"),
                            ] {
                                let is_high = val_opt.map(|v| v >= thr).unwrap_or(false);
                                if is_high {
                                    let st_c = *tr.res_high_streak.get(kind).unwrap_or(&0) + 1;
                                    tr.res_high_streak.insert(kind.to_string(), st_c);
                                    if st_c >= 2 {
                                        if let Some(v) = val_opt {
                                            res_alerts.push((kind.to_string(), ip.clone(), format!("{} {}% على {} ({})", label, v, hn, ip)));
                                        }
                                    }
                                } else {
                                    tr.res_high_streak.insert(kind.to_string(), 0);
                                }
                            }
                        }
                    }
                }
            }
            for (k, v) in &art.aps {
                if v.confirmed_down {
                    confirmed_down_now.insert(k.clone());
                }
            }
        }

        for (ip, hn, note_s) in crit_health_events {
            state.db.add_snmp_event(&tz_now, &ip, &hn, "health_alert", "crit", &note_s);
        }

        let newly_down_parents: HashSet<String> = newly_down.iter().map(|(ip, _)| ip.clone()).collect();
        let newly_up_parents: HashSet<String> = newly_up.iter().map(|(ip, _, _)| ip.clone()).collect();
        let mut rep_kids_down: HashMap<String, Vec<String>> = HashMap::new();
        let mut filtered_down: Vec<(String, String)> = Vec::new();
        for (ip, hn) in &newly_down {
            if let Some(par) = rep_map.get(ip) {
                if confirmed_down_now.contains(par) || newly_down_parents.contains(par) {
                    rep_kids_down.entry(par.clone()).or_default().push(format!("{} ({})", hn, ip));
                    state.db.add_snmp_event(&tz_now, ip, hn, "down", "crit", &format!("انقطع التابع {} ({}) تبعاً لانقطاع المرسل {}", hn, ip, par));
                    continue;
                }
            }
            filtered_down.push((ip.clone(), hn.clone()));
        }

        if filtered_down.len() > 3 {
            let preview: Vec<String> = filtered_down.iter().take(12).map(|(ip, hn)| format!("• {} ({})", hn, ip)).collect();
            let extra = if filtered_down.len() > 12 { format!("\n... و {} جهاز آخر", filtered_down.len() - 12) } else { String::new() };
            let mass_msg = format!("🚨 إنذار انقطاع جماعي: سقط {} جهاز في نفس الدورة:\n{}{}", filtered_down.len(), preview.join("\n"), extra);
            for (ip, hn) in &filtered_down {
                state.db.add_snmp_event(&tz_now, ip, hn, "down", "crit", &format!("انقطع الجهاز {} ({}) [انقطاع جماعي]", hn, ip));
            }
            if en_mass && !tg_tok.is_empty() && !tg_chat.is_empty() {
                telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand_name, &tz_now, "mass_down", "fleet", &mass_msg, 300);
            }
        } else {
            for (ip, hn) in &filtered_down {
                let kids_note = rep_kids_down.get(ip).filter(|v| !v.is_empty())
                    .map(|v| format!("\n(ومعه أجهزة الاستقبال التابعة: {})", v.join("، "))).unwrap_or_default();
                let msg = format!("🔴 انقطع الجهاز {} ({}) — تأكيد بعد {} دورات فشل{}", hn, ip, down_cycles, kids_note);
                state.db.add_snmp_event(&tz_now, ip, hn, "down", "crit", &msg);
                if en_ap_down && !tg_tok.is_empty() && !tg_chat.is_empty() {
                    telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand_name, &tz_now, "down", ip, &msg, crit_cd as u64);
                }
            }
        }

        let mut rep_kids_up: HashMap<String, Vec<String>> = HashMap::new();
        let mut filtered_up: Vec<(String, String, i64)> = Vec::new();
        for (ip, hn, d) in &newly_up {
            if let Some(par) = rep_map.get(ip) {
                if newly_up_parents.contains(par) {
                    rep_kids_up.entry(par.clone()).or_default().push(format!("{} ({})", hn, ip));
                    let m = format!("🟢 عاد التابع {} ({}) مع المرسل {} ✓ (مدة الانقطاع: {})", hn, ip, par, mikrotik::format_duration_ar(*d));
                    state.db.add_snmp_event_dur(&tz_now, ip, hn, "up", "ok", &m, *d);
                    continue;
                }
            }
            filtered_up.push((ip.clone(), hn.clone(), *d));
        }

        if filtered_up.len() > 3 {
            let avg_s = filtered_up.iter().map(|x| x.2).sum::<i64>() / (filtered_up.len() as i64);
            let preview: Vec<String> = filtered_up.iter().take(12).map(|(ip, hn, d)| format!("• {} ({}) [انقطاع {}]", hn, ip, mikrotik::format_duration_ar(*d))).collect();
            let extra = if filtered_up.len() > 12 { format!("\n... و {} جهاز آخر", filtered_up.len() - 12) } else { String::new() };
            let mass_msg = format!("🟢 عودة جماعية للاتصال: عاد {} جهاز للعمل ✓ (متوسط الانقطاع: {})\n{}{}", filtered_up.len(), mikrotik::format_duration_ar(avg_s), preview.join("\n"), extra);
            for (ip, hn, d) in &filtered_up {
                state.db.add_snmp_event_dur(&tz_now, ip, hn, "up", "ok", &format!("عاد الجهاز {} ({}) للاتصال ✓ (مدة الانقطاع: {})", hn, ip, mikrotik::format_duration_ar(*d)), *d);
            }
            if en_mass && en_ap_down && !tg_tok.is_empty() && !tg_chat.is_empty() {
                telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand_name, &tz_now, "mass_up", "fleet", &mass_msg, 180);
            }
        } else {
            for (ip, hn, d) in &filtered_up {
                let kids_note = rep_kids_up.get(ip).filter(|v| !v.is_empty())
                    .map(|v| format!("\n(ومعه أجهزة الاستقبال التابعة: {})", v.join("، "))).unwrap_or_default();
                let msg = format!("🟢 عاد الجهاز {} ({}) للاتصال ✓ (مدة الانقطاع: {}){}", hn, ip, mikrotik::format_duration_ar(*d), kids_note);
                state.db.add_snmp_event_dur(&tz_now, ip, hn, "up", "ok", &msg, *d);
                if en_ap_down && !tg_tok.is_empty() && !tg_chat.is_empty() {
                    telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand_name, &tz_now, "up", ip, &msg, 300);
                }
            }
        }

        if en_res {
            for (kind, ip, msg) in res_alerts {
                telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand_name, &tz_now, &kind, &ip, &msg, crit_cd as u64);
            }
        }
    }

    // Poll MikroTik dist & multi-LB routers via SNMP + lightweight read-only RouterOS API
    let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
    let mt_cfg: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
    let lbs = state.db.get_lb_routers(true);
    let max_mt_rows = if state.cfg.storage_mode == "usb" { 40000 } else { 4000 };
    let mt_out = mikrotik::poll_mikrotik_cycle(
        &state.db,
        &state.mt_runtime,
        &mt_cfg,
        &lbs,
        &comm,
        &known_ap_ips,
        &tz_now,
        max_mt_rows,
    )
    .await;
    if en_mt && !mt_out.alerts.is_empty() {
        let tg_tok = state.db.get_telegram_token();
        let tg_chat = state.db.get_setting("telegram_chat_id", "");
        let brand_name = state.db.get_setting("brand_network_name", "");
        if !tg_tok.is_empty() && !tg_chat.is_empty() {
            for (kind, key, _sev, msg) in &mt_out.alerts {
                let cd = if kind.ends_with("_up") { 300 } else { 900 };
                telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand_name, &tz_now, kind, key, msg, cd);
            }
        }
    }
    let mt_payload = mt_out.payload;

    // Policy A1 Watchdog: auto-close any temporary SSH opened by us after TTL (15m)
    let utc_now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let expired_ssh = state.db.list_expired_open_temp_ssh(&utc_now);
    for (eip, strat, md) in expired_ssh {
        let ek = state.ephem_keys.lock().unwrap().get(&eip).cloned();
        let mut noop = |_s: &str| {};
        if provision::close_temporary_ssh(&eip, &ap_creds, &strat, &md, ek.as_ref(), &mut noop)
            .await
            .is_ok()
        {
            state.db.mark_temp_ssh_closed(&eip, "auto_closed_watchdog");
            let mut f = serde_json::Map::new();
            f.insert("ssh_open".into(), json!(0));
            state.db.upsert_device_map(&eip, &f, &tz_now);
            state.ephem_keys.lock().unwrap().remove(&eip);
        }
    }

    let mt_any_ok = mt_payload
        .get("dist")
        .and_then(|d| d.get("online"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || mt_payload
            .get("lbs")
            .and_then(|a| a.as_array())
            .map(|arr| arr.iter().any(|r| r.get("online").and_then(|v| v.as_bool()).unwrap_or(false)))
            .unwrap_or(false);
    let dur = start.elapsed().as_millis() as u64;
    if mt_payload.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
        if let Ok(mt_str) = serde_json::to_string(&mt_payload) {
            state.db.set_setting("noc_last_mt_payload", &mt_str);
        }
    }
    state.db.set_setting("noc_last_poll_ts", &tz_now);
    {
        let mut pm = state.poll_meta.lock().unwrap();
        pm.polling = false;
        pm.last_poll_ts = tz_now;
        pm.last_duration_ms = dur;
        pm.last_poll_instant = Some(Instant::now());
        pm.cycle_count += 1;
        if online_cnt > 0 && snmp_ok_cnt == 0 && !mt_any_ok {
            pm.last_error = format!(
                "لا توجد استجابة مراقبة من أي جهاز ({} جهاز متصل بالشبكة) — تأكد من مطابقة مفتاح المراقبة والسماح بعنوان IP لهذا الجهاز في المايكروتيك وأجهزة البث.",
                online_cnt
            );
        } else {
            pm.last_error.clear();
        }
        pm.mt_payload = mt_payload;
    }
    run_diagnostics_cycle_hook(&state, mt_any_ok).await;
}

fn record_ram_snapshot(state: &AppState) {
    let rss_kb = read_process_rss_kb();
    let (mem_tot_kb, mem_avail_kb) = read_sys_mem_info();
    let rss_mb = (rss_kb as f64 / 1024.0 * 10.0).round() / 10.0;
    let tot_mb = (mem_tot_kb as f64 / 1024.0 * 10.0).round() / 10.0;
    let avail_mb = (mem_avail_kb as f64 / 1024.0 * 10.0).round() / 10.0;
    let used_pct = if mem_tot_kb > 0 {
        (((mem_tot_kb.saturating_sub(mem_avail_kb)) as f64 / mem_tot_kb as f64) * 100.0).round()
    } else {
        0.0
    };
    let load1 = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|txt| txt.split_whitespace().next().map(|x| x.to_string()))
        .unwrap_or_else(|| "0.00".to_string());
    let snap = json!({
        "ts": state.now_str(),
        "rss_mb": rss_mb,
        "mem_total_mb": tot_mb,
        "mem_avail_mb": avail_mb,
        "mem_used_pct": used_pct,
        "load1": load1,
    });
    if let Ok(mut hist) = state.ram_history.lock() {
        hist.push_back(snap);
        while hist.len() > 60 {
            hist.pop_front();
        }
    }
}

async fn bg_fast_storm_loop(state: Arc<AppState>) {
    tokio::time::sleep(Duration::from_secs(12)).await;
    loop {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let enabled = {
            let pm = state.poll_meta.lock().unwrap();
            pm.enabled
        };
        if !enabled {
            continue;
        }
        let mt_uptime = {
            let pm = state.poll_meta.lock().unwrap();
            pm.mt_payload.get("dist").and_then(|d| d.get("uptime_sec")).and_then(|v| v.as_i64())
        };
        let fast_mt = mikrotik::fetch_diag_mt_fast_15s(&state.db, mt_uptime).await;
        let now_epoch = chrono::Utc::now().timestamp();
        let deltas = {
            let mut guard = state.diag_engine.lock().unwrap();
            let eng = &mut *guard;
            let v6 = diagnostics::modules_m4_m7::M6Tracker::evaluate(&mut eng.m6, now_epoch, &fast_mt, &eng.aps);
            let mut out = Vec::new();
            let now_utc = chrono::Utc::now().to_rfc3339();
            for v in v6 {
                let k = v.key();
                eng.correlator.clean_cycles.insert(k.clone(), 0);
                if !eng.correlator.open_verdicts.contains_key(&k) {
                    eng.correlator.open_verdicts.insert(k, v.clone());
                    out.push(diagnostics::models::VerdictDelta {
                        event: "OPEN_ACTIVE".into(),
                        verdict: v,
                        ts_utc: now_utc.clone(),
                    });
                } else {
                    eng.correlator.open_verdicts.insert(k, v);
                }
            }
            out
        };
        if !deltas.is_empty() {
            let _ = state.db.with_conn(|c| diagnostics::storage::persist_verdict_deltas(c, &deltas));
        }
    }
}

async fn bg_poller_loop(state: Arc<AppState>) {
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut tick: u64 = 0;
    loop {
        tick = tick.wrapping_add(1);
        record_ram_snapshot(&state);
        let (enabled, interval) = {
            let pm = state.poll_meta.lock().unwrap();
            (pm.enabled, pm.interval)
        };
        if enabled {
            run_poll_cycle(state.clone()).await;
        }
        // Layer 2: Anti-tamper check every 2 cycles (~2 min)
        if tick % 2 == 0 {
            state.sec.run_anti_tamper_check();
        }
        // Layer 3: Strict MikroTik network anchor verification every 3 cycles (~3 min)
        if tick % 3 == 0 && state.sec.read_network_anchor().is_some() {
            verify_network_anchor_live(&state).await;
        }
        // Run tiered storage rollup & USB health check every 5 cycles (~5 min)
        if tick % 5 == 0 {
            let st_clone = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = st_clone.db.run_storage_maintenance();
            })
            .await;
        }
        // Auto-refresh MikroTik structural topology profile every ~30 minutes
        if tick % 30 == 1 {
            let known_ips: Vec<String> = state.db.list_devices().into_iter().filter(|d| d.status != "empty").map(|d| d.ip).collect();
            let _ = mikrotik::refresh_and_save_topology_profile(&state.db, &known_ips).await;
        }
        // Periodic background discovery of newly added APs (~every 15 cycles)
        if tick % 15 == 2 && enabled && state.is_setup_done() {
            auto_discover_new_aps(state.clone()).await;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(interval.max(20))) => {}
            _ = state.poll_notify.notified() => {}
        }
    }
}

/// Discovers newly added APs in the background from MikroTik `/ip/neighbor` and saved `ap_subnets`,
/// strictly filtering by AP fingerprint (alqanas-agent / SNMP / LuCI-OpenWrt / TP-Link / Tenda / Dropbear)
/// so subscriber phones and laptops are never added by mistake.
async fn auto_discover_new_aps(state: Arc<AppState>) {
    let mut excl: HashSet<String> = state
        .db
        .list_devices()
        .into_iter()
        .map(|d| d.ip)
        .collect();
    state.exclude_infra_ips(&mut excl);

    let mut cands: Vec<String> = Vec::new();
    let mut neigh_meta: HashMap<String, (String, String, String)> = HashMap::new();
    for (ip, mac, idn, plat) in mikrotik::fetch_neighbor_ap_candidates(&state.db).await {
        let low_p = plat.to_lowercase();
        if low_p.contains("mikrotik") || low_p.contains("routeros") {
            continue;
        }
        if !excl.contains(&ip) && !ip.ends_with(".1") {
            neigh_meta.insert(ip.clone(), (mac, idn, plat));
            cands.push(ip);
        }
    }

    let mut sub_list: Vec<String> = serde_json::from_str(&state.db.get_setting("setup_ap_subnets", "[]")).unwrap_or_default();
    let raw_subs = state.db.get_setting("ap_subnets", "");
    for ln in raw_subs.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = ln.trim().to_string();
        if !t.is_empty() && !sub_list.contains(&t) {
            sub_list.push(t);
        }
    }
    if !sub_list.is_empty() {
        if let Ok(expanded) = expand_targets(&sub_list, &excl) {
            for ip in expanded.into_iter().take(1024) {
                if !neigh_meta.contains_key(&ip) && cands.len() < 1024 {
                    cands.push(ip);
                }
            }
        }
    }
    if cands.is_empty() {
        return;
    }

    let comm = state.monitor_key();
    let sem = Arc::new(Semaphore::new(24));
    let tz_now = state.now_str();
    let mut handles = Vec::new();
    for ip in cands {
        let permit = sem.clone().acquire_owned().await.unwrap();
        let comm_c = comm.clone();
        let nmeta = neigh_meta.get(&ip).cloned();
        handles.push(tokio::spawn(async move {
            let _p = permit;
            let ag = snmp::poll_alqanas_agent(&ip, &comm_c, 450).await;
            let snmp_ok_res = if ag.is_none() {
                snmp::check_snmp_alqanas(&ip, &comm_c).await
            } else {
                String::new()
            };
            let has_ag = ag.is_some();
            let has_snmp = snmp_ok_res.contains('=');
            let http_open = ubus::tcp_open(&ip, 80, 500, 1).await;
            let fp = if !has_ag && !has_snmp && http_open {
                ubus::probe_http_fingerprint(&ip).await
            } else {
                json!({})
            };
            let is_owrt = fp.get("is_openwrt").and_then(|v| v.as_bool()).unwrap_or(false);
            let vendor = fp.get("vendor").and_then(|v| v.as_str()).unwrap_or("");
            let ssh_banner = if !has_ag && !has_snmp && !is_owrt && vendor.is_empty() {
                ubus::check_ssh_banner(&ip, 1000, 1).await
            } else {
                String::new()
            };
            let is_ap = has_ag
                || has_snmp
                || is_owrt
                || matches!(vendor, "TP-Link" | "Tenda" | "Ubiquiti" | "Mercusys")
                || ssh_banner.to_lowercase().contains("dropbear");
            if !is_ap {
                return None;
            }
            let host = ag
                .as_ref()
                .and_then(|v| v.get("host").and_then(|x| x.as_str()))
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .or_else(|| nmeta.as_ref().map(|x| x.1.clone()).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| ip.clone());
            let model_grp = if !vendor.is_empty() {
                vendor.to_string()
            } else if is_owrt || has_ag || ssh_banner.to_lowercase().contains("dropbear") {
                nmeta.as_ref().map(|x| x.2.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| "OpenWrt (مكتشف تلقائياً)".to_string())
            } else {
                "جهاز شبكة (SNMP)".to_string()
            };
            let status = if has_ag || has_snmp { "provisioned" } else { "discovered" };
            Some((ip, host, model_grp, status.to_string(), has_ag || has_snmp))
        }));
    }

    let mut discovered_list = Vec::new();
    for h in handles {
        if let Ok(Some((ip, host, model_grp, status, has_mon))) = h.await {
            let mut m = serde_json::Map::new();
            m.insert("hostname".into(), json!(host));
            m.insert("model_group".into(), json!(model_grp));
            m.insert("status".into(), json!(status));
            m.insert("has_snmpd".into(), json!(if has_mon { 1 } else { 0 }));
            m.insert("last_note".into(), json!("تم اكتشاف أكسس جديد تلقائياً بالشبكة"));
            state.db.upsert_device_map(&ip, &m, &tz_now);
            state.db.add_snmp_event(
                &tz_now,
                &ip,
                &host,
                "auto_discover",
                "info",
                &format!("تم اكتشاف أكسس جديد تلقائياً ({} — {})", host, model_grp),
            );
            discovered_list.push((ip, host, model_grp));
        }
    }

    if !discovered_list.is_empty() {
        let tg_tok = state.db.get_telegram_token();
        let tg_chat = state.db.get_setting("telegram_chat_id", "");
        let brand = state.db.get_setting("brand_network_name", "");
        if !tg_tok.is_empty() && !tg_chat.is_empty() {
            let summary: Vec<String> = discovered_list
                .iter()
                .take(8)
                .map(|(ip, h, mg)| format!("• {} ({} — {})", ip, h, mg))
                .collect();
            let msg = format!(
                "🔍 تم اكتشاف {} أكسس جديد في الشبكة تلقائياً:\n{}\nافتح لوحة الإدارة لتفعيله وفحصه.",
                discovered_list.len(),
                summary.join("\n")
            );
            let k_key = format!("auto_disc_{}", discovered_list[0].0);
            telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand, &tz_now, "auto_discover", &k_key, &msg, 300);
        }
    }
}

fn expand_targets(subnets: &[String], excluded: &HashSet<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in subnets {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if s.contains('/') {
            let net = Ipv4Net::from_str(s).map_err(|_| format!("نطاق CIDR غير صالح: {}", s))?;
            if net.prefix_len() < 22 || net.prefix_len() > 30 {
                return Err(format!("قناع الشبكة {} يجب أن يكون بين /22 و /30", s));
            }
            for ip in net.hosts() {
                let hs = ip.to_string();
                if hs.ends_with(".1") || excluded.contains(&hs) || !seen.insert(hs.clone()) {
                    continue;
                }
                out.push(hs);
                if out.len() >= 1024 {
                    return Ok(out);
                }
            }
        } else if let Some((left, right)) = s.split_once('-') {
            let l = left.trim();
            let r = right.trim();
            if let Some((prefix, start_s)) = l.rsplit_once('.') {
                let s_n = start_s.parse::<u32>().map_err(|_| format!("نطاق غير صالح: {}", s))?;
                let e_n = if let Some((_, end_s)) = r.rsplit_once('.') {
                    end_s.parse::<u32>()
                } else {
                    r.parse::<u32>()
                }
                .map_err(|_| format!("نطاق غير صالح: {}", s))?;
                let (lo, hi) = if s_n <= e_n { (s_n.max(1), e_n.min(254)) } else { (e_n.max(1), s_n.min(254)) };
                for i in lo..=hi {
                    let hs = format!("{}.{}", prefix, i);
                    if validate_ipv4(&hs) && !hs.ends_with(".1") && !excluded.contains(&hs) && seen.insert(hs.clone()) {
                        out.push(hs);
                        if out.len() >= 1024 {
                            return Ok(out);
                        }
                    }
                }
            }
        } else if validate_ipv4(s) && !excluded.contains(s) && seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

fn init_bg_job(state: &Arc<AppState>, kind: &str, mode: &str, targets: &[String], start_msg: &str) -> Result<(), String> {
    let mut j = state.job.lock().unwrap();
    if j.running {
        return Err("توجد عملية قيد التنفيذ حالياً — انتظر انتهاءها أو اضغط إيقاف".to_string());
    }
    state.stop_flag.store(false, Ordering::SeqCst);
    let items: Vec<Value> = targets
        .iter()
        .map(|ip| json!({"ip": ip, "status": "pending", "label": ip, "note": "في الانتظار"}))
        .collect();
    *j = JobState {
        running: true,
        kind: kind.to_string(),
        mode: mode.to_string(),
        total: targets.len(),
        done: 0,
        current_ip: String::new(),
        started_at: state.now_str(),
        finished_at: String::new(),
        logs: vec![start_msg.to_string()],
        clean_logs: vec![sanitize::sanitize_text(start_msg)],
        wizard_items: items,
    };
    Ok(())
}

fn spawn_discovery_job(state: Arc<AppState>, targets: Vec<String>, kind: &str, mode: &str) -> Result<(), String> {
    init_bg_job(
        &state,
        kind,
        mode,
        &targets,
        &format!("بدء المسح الذكي الشامل (Dry-Run) على {} عنوان...", targets.len()),
    )?;

    tokio::spawn(async move {
        let comm = state.monitor_key();
        let creds = Arc::new(state.db.get_ap_credentials(true));
        let sem = Arc::new(Semaphore::new(12));
        let mut handles = Vec::new();
        let found_cnt = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let ok_cnt = Arc::new(std::sync::atomic::AtomicI64::new(0));

        for ip in targets {
            if state.stop_flag.load(Ordering::SeqCst) {
                break;
            }
            let permit = sem.clone().acquire_owned().await.unwrap();
            let st = state.clone();
            let c = comm.clone();
            let cr = creds.clone();
            let f_arc = found_cnt.clone();
            let o_arc = ok_cnt.clone();
            handles.push(tokio::spawn(async move {
                let _p = permit;
                if st.stop_flag.load(Ordering::SeqCst) {
                    return;
                }
                let ts = st.now_str();
                let res_opt = provision::inspect_single_ap(&st.cfg, &ip, &cr, &c, 6, Some(&st.stop_flag)).await;
                let (item_st, label, note, is_found, is_ok) = if let Some(val) = res_opt {
                    let st_str = val.get("status").and_then(|v| v.as_str()).unwrap_or("empty").to_string();
                    if st_str != "empty" {
                        if let Some(obj) = val.as_object() {
                            st.db.upsert_device_map(&ip, obj, &ts);
                        }
                        let hn = val.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let nt = val.get("last_note").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let snmp_ok = if val.get("has_snmpd").and_then(|v| v.as_i64()).unwrap_or(0) == 1 { 1 } else { 0 };
                        if snmp_ok == 1 {
                            let smp = snmp::poll_single_ap(&ip, &hn, &c, None, None, 0.0, &ts).await;
                            st.db.save_snmp_sample(&smp, "", 0, 3000);
                        }
                        let lbl = if hn.is_empty() { ip.clone() } else { hn };
                        (if st_str == "provisioned" || st_str == "ready_to_patch" { "done" } else { "warn" }, lbl, nt, true, snmp_ok == 1)
                    } else {
                        ("empty", ip.clone(), "غير متصل".to_string(), false, false)
                    }
                } else {
                    ("empty", ip.clone(), "متجاوز".to_string(), false, false)
                };

                if is_found { f_arc.fetch_add(1, Ordering::SeqCst); }
                if is_ok { o_arc.fetch_add(1, Ordering::SeqCst); }

                let mut j = st.job.lock().unwrap();
                j.done += 1;
                j.current_ip = ip.clone();
                if let Some(it) = j.wizard_items.iter_mut().find(|v| v.get("ip").and_then(|x| x.as_str()) == Some(&ip)) {
                    *it = json!({"ip": ip, "status": item_st, "label": label, "note": note});
                }
                if is_found {
                    j.logs.push(format!("[{}] {} — {}", ip, item_st, note));
                    j.clean_logs.push(sanitize::sanitize_text(&format!("تم اكتشاف {} — {}", ip, note)));
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        let f_tot = found_cnt.load(Ordering::SeqCst);
        let o_tot = ok_cnt.load(Ordering::SeqCst);
        if f_tot > 0 {
            let ts = state.now_str();
            state.db.add_report(
                &ts,
                &format!("تقرير عملية المسح ({} جهاز مكتشف) — {}", f_tot, ts),
                f_tot, o_tot, (f_tot - o_tot).max(0), 0, "action_discovery",
            );
        }
        let mut j = state.job.lock().unwrap();
        j.running = false;
        j.current_ip.clear();
        j.finished_at = state.now_str();
        j.clean_logs.push("انتهت عملية الاكتشاف بنجاح ✓".to_string());
        state.poll_notify.notify_one();
    });
    Ok(())
}

// ===================== PAGE ROUTES =====================

async fn page_login(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, csrf) = get_or_csrf(&state, &headers);
    if !state.is_setup_done() && !is_logged_in(&sess) {
        return Redirect::to("/setup").into_response();
    }
    let last_u = state.db.get_setting("admin_username", "admin");
    let tpl = state.jinja.get_template("login.html").unwrap();
    let html = tpl.render(context! {
        brand => state.db.get_brand_settings(),
        csrf_token => csrf,
        is_root => false,
        app_version => APP_VERSION,
        report_footer => FIXED_REPORT_FOOTER,
        last_username => last_u,
        admin_has_password => state.admin_has_pw(),
        error => "",
    }).unwrap_or_default();
    Html(html).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    username: Option<String>,
    password: Option<String>,
}

async fn page_login_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<LoginForm>,
) -> Response {
    let cip = client_ip(&state, &headers, None);
    let last_u = form.username.clone().unwrap_or_else(|| state.db.get_setting("admin_username", "admin"));
    let brand = state.db.get_brand_settings();

    if is_rate_limited(&state, &cip) {
        let tpl = state.jinja.get_template("login.html").unwrap();
        let html = tpl.render(context! {
            brand => brand, csrf_token => "anon", is_root => false, app_version => APP_VERSION,
            report_footer => FIXED_REPORT_FOOTER, last_username => last_u,
            admin_has_password => state.admin_has_pw(),
            error => "تم تجاوز الحد المسموح لمحاولات الدخول — يرجى الانتظار 10 دقائق"
        }).unwrap_or_default();
        return (StatusCode::TOO_MANY_REQUESTS, Html(html)).into_response();
    }

    let u = form.username.unwrap_or_default();
    let p = form.password.unwrap_or_default();
    let _login_permit = state.login_sem.acquire().await;
    if let Some(role) = verify_login(&state, &u, &p) {
        clear_fails(&state, &cip);
        let sess = SessionData {
            logged_in: true,
            username: if role == "root" { "root".to_string() } else { u.trim().to_string() },
            role: role.to_string(),
            csrf: new_csrf(),
            exp: chrono::Utc::now().timestamp() + 43200,
        };
        let target = if role != "root" && !state.is_setup_done() {
            "/setup"
        } else if role != "root" {
            "/noc"
        } else {
            "/"
        };
        let mut resp = Redirect::to(target).into_response();
        resp.headers_mut().insert(header::SET_COOKIE, make_session_cookie(&state, &sess));
        return resp;
    }

    record_fail(&state, &cip);
    if u.trim().eq_ignore_ascii_case("root") {
        let n = state.db.bump_vendor_counter("vendor_failed_root_logins", 1);
        state.db.append_vendor_log(&format!("failed_root_login from {} (count={})", cip, n));
        send_vendor_tg(&state, "تنبيه أمان: محاولة دخول root فاشلة", &format!("IP: {}\nإجمالي المحاولات: {}", cip, n));
    }
    let tpl = state.jinja.get_template("login.html").unwrap();
    let html = tpl.render(context! {
        brand => brand, csrf_token => "anon", is_root => false, app_version => APP_VERSION,
        report_footer => FIXED_REPORT_FOOTER, last_username => last_u,
        admin_has_password => state.admin_has_pw(),
        error => "اسم المستخدم أو كلمة المرور غير صحيحة"
    }).unwrap_or_default();
    Html(html).into_response()
}

async fn page_logout() -> Response {
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut().insert(header::SET_COOKIE, clear_session_cookie());
    resp
}

async fn page_setup(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, csrf) = get_or_csrf(&state, &headers);
    if state.is_setup_done() && !is_logged_in(&sess) {
        return Redirect::to("/login").into_response();
    }
    let tpl = state.jinja.get_template("setup.html").unwrap();
    let html = tpl.render(context! {
        brand => state.db.get_brand_settings(),
        csrf_token => csrf,
        is_root => is_root(&sess),
        rescue_ip => state.rescue_ip(),
        setup_completed => state.is_setup_done(),
        app_version => APP_VERSION,
        report_footer => FIXED_REPORT_FOOTER,
    }).unwrap_or_default();
    Html(html).into_response()
}

async fn page_index(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, csrf) = get_or_csrf(&state, &headers);
    if !state.is_setup_done() && !is_root(&sess) {
        return Redirect::to("/setup").into_response();
    }
    if !is_logged_in(&sess) {
        return Redirect::to("/login").into_response();
    }
    let root = is_root(&sess);
    let saved_subnets = state.db.get_setting("ap_subnets", "");
    let eff_default_subnet = if saved_subnets.trim().is_empty() {
        state.cfg.default_subnet.clone()
    } else {
        saved_subnets.trim().to_string()
    };
    let tpl = state.jinja.get_template("index.html").unwrap();
    let html = tpl.render(context! {
        brand => state.db.get_brand_settings(),
        csrf_token => csrf,
        is_root => root,
        rescue_ip => state.rescue_ip(),
        username => sess.as_ref().map(|s| s.username.as_str()).unwrap_or("admin"),
        setup_completed => state.is_setup_done(),
        admin_has_password => state.admin_has_pw(),
        default_subnet => eff_default_subnet,
        default_start => state.cfg.default_start,
        default_end => state.cfg.default_end,
        default_delay => 0.5,
        target_country => state.db.get_setting("target_country", config::DEFAULT_COUNTRY),
        patches => state.cfg.list_available_patches(),
        proxy_allowed => (root || state.is_proxy_allowed_for_admin()),
        proxy_allow_admin => state.is_proxy_allowed_for_admin(),
        app_version => APP_VERSION,
        report_footer => FIXED_REPORT_FOOTER,
    }).unwrap_or_default();
    Html(html).into_response()
}

async fn page_noc(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, csrf) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) {
        return Redirect::to("/login").into_response();
    }
    let root = is_root(&sess);
    let pm = state.poll_meta.lock().unwrap();
    let iv = pm.interval;
    drop(pm);
    let init_noc = build_noc_payload(&state, root);
    let init_noc_json = serde_json::to_string(&init_noc)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");
    let tpl = state.jinja.get_template("noc.html").unwrap();
    let html = tpl.render(context! {
        brand => state.db.get_brand_settings(),
        csrf_token => csrf,
        is_root => root,
        rescue_ip => state.rescue_ip(),
        username => sess.as_ref().map(|s| s.username.as_str()).unwrap_or("admin"),
        setup_completed => state.is_setup_done(),
        admin_has_password => state.admin_has_pw(),
        default_interval => iv,
        proxy_allowed => (root || state.is_proxy_allowed_for_admin()),
        proxy_allow_admin => state.is_proxy_allowed_for_admin(),
        initial_noc_json => init_noc_json,
        app_version => APP_VERSION,
        report_footer => FIXED_REPORT_FOOTER,
    }).unwrap_or_default();
    Html(html).into_response()
}

async fn serve_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache, must-revalidate"),
        ],
        STATIC_CSS,
    )
        .into_response()
}

async fn serve_js() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache, must-revalidate"),
        ],
        STATIC_JS,
    )
        .into_response()
}

async fn serve_upload(State(state): State<Arc<AppState>>, Path(filename): Path<String>) -> Response {
    let safe = std::path::Path::new(&filename)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let fp = state.cfg.upload_dir.join(&safe);
    let ext = fp.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        _ => return (StatusCode::FORBIDDEN, "forbidden").into_response(),
    };
    match fs::read(&fp) {
        Ok(bytes) => ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

// ===================== HEALTH & DIAGNOSTICS =====================

async fn security_lock_mw(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if !state.sec.is_locked() {
        return next.run(req).await;
    }
    let path = req.uri().path();
    let allowed = path == "/unlock"
        || path == "/api/unlock"
        || path == "/api/health"
        || path.starts_with("/static/");
    if allowed {
        return next.run(req).await;
    }
    if path.starts_with("/api/") {
        let sh = state.sec.lock_state();
        let fp = security::compute_hardware_fingerprint();
        return (
            StatusCode::LOCKED,
            Json(json!({
                "ok": false,
                "locked": true,
                "reason": sh.reason,
                "detail": sh.detail,
                "hw_id": fp.hw_id,
                "challenge_nonce": sh.challenge_nonce,
                "error": format!("الجهاز مقفل أمنياً ({})", sh.reason)
            })),
        )
            .into_response();
    }
    Redirect::to("/unlock").into_response()
}

async fn page_unlock(State(state): State<Arc<AppState>>) -> Response {
    let sh = state.sec.lock_state();
    if !sh.locked {
        return Redirect::to("/login").into_response();
    }
    let fp = security::compute_hardware_fingerprint();
    let html = format!(
        r#"<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>قفل الحماية — ALQANAS</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%230f172a'/%3E%3Ccircle cx='32' cy='32' r='20' fill='none' stroke='%2310b981' stroke-width='5'/%3E%3Ccircle cx='32' cy='32' r='8' fill='%2310b981'/%3E%3Cpath d='M32 6v10M32 48v10M6 32h10M48 32h10' stroke='%2310b981' stroke-width='4' stroke-linecap='round'/%3E%3C/svg%3E">
<style>
body{{font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#020617;color:#f1f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}}
.card{{background:#0f172a;border:1px solid #ef4444;border-radius:16px;padding:26px;max-width:520px;width:100%;box-shadow:0 20px 50px rgba(0,0,0,.5)}}
h1{{margin:0 0 8px;color:#f87171;font-size:22px}}
.code{{background:#020617;border:1px solid #334155;border-radius:10px;padding:12px;font-family:monospace;direction:ltr;text-align:left;margin:10px 0;font-size:14px;color:#38bdf8}}
input{{width:100%;box-sizing:border-box;padding:11px;border-radius:8px;border:1px solid #334155;background:#020617;color:#f8fafc;font-family:monospace;direction:ltr;margin-top:6px}}
button{{width:100%;margin-top:12px;padding:11px;border-radius:8px;border:0;background:#0284c7;color:#fff;font-weight:700;cursor:pointer;font-size:15px}}
.msg{{margin-top:10px;font-size:13px}}
</style></head><body>
<div class="card">
  <h1>🔒 الجهاز مقفل أمنياً ({reason})</h1>
  <p style="color:#cbd5e1;font-size:14px;line-height:1.6">{detail}</p>
  <div style="font-size:13px;color:#94a3b8;margin-top:12px">أرسل المعرّفين التاليين إلى الدعم الفني للحصول على كود فك القفل الأوفلاين (U1 / U2 / U3):</div>
  <div class="code">HW ID:     {hw_id}<br>Challenge: {challenge}</div>
  <label style="font-size:13px;font-weight:700">كود فك القفل (U1:... / U2:... / U3:...):</label>
  <input id="unlockCode" type="text" placeholder="U3:abcdef012345...">
  <button onclick="doUnlock()">🔓 فك القفل والتحقق من التوقيع</button>
  <div class="msg" id="uMsg"></div>
</div>
<script>
async function doUnlock(){{
  const code = document.getElementById('unlockCode').value.trim();
  const m = document.getElementById('uMsg');
  m.textContent = 'جاري التحقق من التوقيع الرقمي...';
  const r = await fetch('/api/unlock', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{code}})}});
  const j = await r.json();
  m.style.color = j.ok ? '#4ade80' : '#f87171';
  m.textContent = j.ok ? j.message : (j.error || 'فشل فك القفل');
  if(j.ok) setTimeout(() => location.href = '/login', 1200);
}}
</script>
</body></html>"#,
        reason = sh.reason,
        detail = sh.detail,
        hw_id = fp.hw_id,
        challenge = sh.challenge_nonce,
    );
    (StatusCode::LOCKED, Html(html)).into_response()
}

async fn api_unlock(State(state): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let code = body.get("code").and_then(|v| v.as_str()).unwrap_or("");
    match state.sec.apply_offline_unlock(code) {
        Ok(msg) => {
            state.login_fails.lock().unwrap().clear();
            Json(json!({"ok": true, "message": msg})).into_response()
        }
        Err(e) => json_err(StatusCode::FORBIDDEN, &e),
    }
}

async fn collect_live_network_anchor(state: &AppState) -> Result<security::NetworkAnchor, String> {
    let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
    let mt_cfg: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
    let dist_ip = mt_cfg.get("dist_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let dist_port = mt_cfg.get("api_port").and_then(|v| v.as_u64()).unwrap_or(8728) as u16;
    let dist_user = mt_cfg.get("api_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let dist_pass = {
        let enc = mt_cfg.get("api_pass_enc").and_then(|v| v.as_str()).unwrap_or("");
        if !enc.is_empty() {
            config::decrypt_secret(&state.cfg.cred_enc_key, enc)
        } else {
            mt_cfg.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").to_string()
        }
    };

    let mut dist_serial = String::new();
    let mut dist_macs = Vec::new();
    if !dist_ip.is_empty() && !dist_user.is_empty() {
        if let Ok((sn, macs)) = mikrotik::fetch_router_identity_anchor(&dist_ip, dist_port, &dist_user, &dist_pass).await {
            dist_serial = sn;
            dist_macs = macs;
        }
    }

    let mut lb_anchors = Vec::new();
    for lb in state.db.get_lb_routers(true) {
        if lb.ip.trim().is_empty() {
            continue;
        }
        let u = if lb.api_user.is_empty() { dist_user.clone() } else { lb.api_user.clone() };
        let pw = if lb.api_pass.is_empty() { dist_pass.clone() } else { lb.api_pass.clone() };
        if let Ok((sn, macs)) = mikrotik::fetch_router_identity_anchor(&lb.ip, lb.api_port, &u, &pw).await {
            lb_anchors.push(security::LbAnchor {
                name: lb.name.clone(),
                ip: lb.ip.clone(),
                serial: sn,
                macs,
            });
        }
    }

    let ap_macs: Vec<String> = state
        .db
        .list_devices()
        .into_iter()
        .filter(|d| !d.mac.trim().is_empty())
        .map(|d| d.mac.trim().to_uppercase())
        .take(20)
        .collect();

    Ok(security::NetworkAnchor {
        bound_at: chrono::Utc::now().timestamp(),
        dist_ip,
        dist_serial,
        dist_macs,
        lb_anchors,
        gateway_mac: String::new(),
        ap_macs,
    })
}

async fn verify_network_anchor_live(state: &AppState) {
    let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
    let mt_cfg: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
    let dist_ip = mt_cfg.get("dist_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let dist_port = mt_cfg.get("api_port").and_then(|v| v.as_u64()).unwrap_or(8728) as u16;
    let dist_user = mt_cfg.get("api_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let dist_pass = {
        let enc = mt_cfg.get("api_pass_enc").and_then(|v| v.as_str()).unwrap_or("");
        if !enc.is_empty() {
            config::decrypt_secret(&state.cfg.cred_enc_key, enc)
        } else {
            mt_cfg.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").to_string()
        }
    };

    let mut live_dist_ser: Option<String> = None;
    let mut live_dist_macs: Vec<String> = Vec::new();
    if !dist_ip.is_empty() && !dist_user.is_empty() {
        if let Ok((sn, macs)) = mikrotik::fetch_router_identity_anchor(&dist_ip, dist_port, &dist_user, &dist_pass).await {
            live_dist_ser = Some(sn);
            live_dist_macs = macs;
        }
    }

    let mut live_lbs = Vec::new();
    for lb in state.db.get_lb_routers(true) {
        if lb.ip.trim().is_empty() {
            continue;
        }
        let u = if lb.api_user.is_empty() { dist_user.clone() } else { lb.api_user.clone() };
        let pw = if lb.api_pass.is_empty() { dist_pass.clone() } else { lb.api_pass.clone() };
        if let Ok((sn, macs)) = mikrotik::fetch_router_identity_anchor(&lb.ip, lb.api_port, &u, &pw).await {
            live_lbs.push((lb.ip.clone(), Some(sn), macs));
        }
    }

    state.sec.check_mikrotik_anchor_strict(
        live_dist_ser.as_deref(),
        &live_dist_macs,
        &live_lbs,
    );
}

async fn api_root_security_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    Json(state.sec.status_json()).into_response()
}

async fn api_root_security_hw_bind(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    match state.sec.bind_hardware() {
        Ok(fp) => Json(json!({
            "ok": true,
            "hw_id": fp.hw_id,
            "message": format!("تم ربط العتاد بنجاح ({}) بـ AES-256-GCM ✓", fp.hw_id)
        })).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_root_security_hw_unbind(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    match state.sec.unbind_hardware() {
        Ok(()) => Json(json!({"ok": true, "message": "تم فك ربط العتاد بنجاح (جاهز للتطوير أو النقل) ✓"})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_root_security_net_bind(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    match collect_live_network_anchor(&state).await {
        Ok(anchor) => match state.sec.bind_network(&anchor) {
            Ok(()) => Json(json!({
                "ok": true,
                "anchor": anchor,
                "message": "تم تفعيل قفل الشبكة الصارم (التوزيع + كل راوترات الدمج) ✓"
            })).into_response(),
            Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
        },
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_root_security_net_unbind(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    match state.sec.unbind_network() {
        Ok(()) => Json(json!({"ok": true, "message": "تم فك ربط الشبكة بنجاح — يمكنك تجربة الجهاز على شبكة أخرى ✓"})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}


fn send_vendor_tg(state: &Arc<AppState>, title: &str, details: &str) {
    if state.db.get_setting("vendor_tg_enabled", "0") != "1" {
        return;
    }
    let tok = state.db.get_setting("vendor_tg_token", "");
    let cid = state.db.get_setting("vendor_tg_chat_id", "");
    if tok.trim().is_empty() || cid.trim().is_empty() {
        return;
    }
    let label = state.db.get_setting("vendor_box_label", "");
    let brand_name = state.db.get_brand_settings().get("network_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let box_tag = if !label.trim().is_empty() { label } else if !brand_name.trim().is_empty() { brand_name } else { "ALQANAS-BOX".to_string() };
    let msg = format!("[ALQANAS NOC v{}] {}\n{}\n{}", APP_VERSION, box_tag, title, details);
    tokio::task::spawn_blocking(move || {
        let _ = telegram::send_raw(&tok, &cid, &msg);
    });
}

async fn vendor_guard_mw(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path().to_string();
    if path.starts_with("/static/") {
        return next.run(req).await;
    }
    let headers = req.headers().clone();

    if state.db.get_setting("tunnel_only", "0") == "1" {
        let via_cf = headers.contains_key("cf-ray") || headers.contains_key("cf-connecting-ip");
        let host_hdr = headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let via_rescue = host_hdr == "192.168.99.1" || host_hdr.starts_with("192.168.99.1:");
        let (sess_chk, _) = get_or_csrf(&state, &headers);
        let root_bypass = is_root(&sess_chk);
        if !via_cf && !via_rescue && !root_bypass {
            let msg = "الدخول المحلي معطّل على هذا الجهاز — يرجى الدخول عبر الرابط السحابي الرسمي فقط.";
            if path.starts_with("/api/") {
                return json_err(StatusCode::FORBIDDEN, msg);
            }
            let html = format!(
                "<!doctype html><html lang='ar' dir='rtl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>ALQANAS</title></head><body style='background:#06070a;color:#e2e8f0;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;text-align:center'><div style='max-width:420px;background:#0f172a;border:1px solid #334155;border-radius:16px;padding:28px'><div style='font-size:38px;margin-bottom:10px'>&#127760;</div><h2 style='margin:0 0 10px;color:#38bdf8'>الدخول عبر الرابط السحابي فقط</h2><p style='color:#94a3b8;line-height:1.7'>{}</p></div></body></html>",
                msg
            );
            return (StatusCode::FORBIDDEN, Html(html)).into_response();
        }
    }

    if state.db.get_setting("device_frozen", "0") == "1" {
        let allow_path = path == "/login" || path == "/logout" || path.starts_with("/api/root/");
        if !allow_path {
            let (sess, _) = get_or_csrf(&state, &headers);
            if !is_root(&sess) {
                let reason = state.db.get_setting("device_freeze_reason", "");
                let msg = if reason.trim().is_empty() {
                    "تم إيقاف هذا الجهاز مؤقتاً من الإدارة — للتواصل مع مكتب القناص: 772432226".to_string()
                } else {
                    format!("تم إيقاف هذا الجهاز مؤقتاً: {} — للتواصل: 772432226", reason.trim())
                };
                if path.starts_with("/api/") {
                    return json_err(StatusCode::FORBIDDEN, &msg);
                }
                let html = format!(
                    "<!doctype html><html lang='ar' dir='rtl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>ALQANAS</title></head><body style='background:#06070a;color:#e2e8f0;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;text-align:center'><div style='max-width:440px;background:#0f172a;border:1px solid #ef4444;border-radius:16px;padding:28px'><div style='font-size:40px;margin-bottom:10px'>&#10052;&#65039;</div><h2 style='margin:0 0 10px;color:#f87171'>الجهاز مجمّد مؤقتاً</h2><p style='color:#cbd5e1;line-height:1.7'>{}</p><a href='/login' style='display:inline-block;margin-top:14px;color:#64748b;font-size:12px;text-decoration:none'>دخول الإدارة</a></div></body></html>",
                    msg
                );
                return (StatusCode::FORBIDDEN, Html(html)).into_response();
            }
        }
    }

    next.run(req).await
}

async fn api_network_reset(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let res = state.db.reset_network_for_engineer();
    let prev = res.get("prev_devices").and_then(|v| v.as_i64()).unwrap_or(0);
    let nets = res.get("networks_count").and_then(|v| v.as_i64()).unwrap_or(0);
    send_vendor_tg(
        &state,
        "تصفير بيانات الشبكة (شبكة جديدة)",
        &format!("الأجهزة السابقة: {}\nإجمالي الشبكات المفحوصة: {}", prev, nets),
    );
    Json(json!({
        "ok": true,
        "message": "تم تصفير بيانات الشبكة بنجاح — الجهاز جاهز الآن لفحص شبكة جديدة ✓",
        "stats": res
    })).into_response()
}

async fn api_root_vendor_control_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    Json(json!({"ok": true, "vendor": state.db.get_vendor_telemetry()})).into_response()
}

async fn api_root_vendor_control_post(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    if let Some(v) = body.get("frozen").and_then(|x| x.as_bool()) {
        state.db.set_setting("device_frozen", if v { "1" } else { "0" });
        state.db.append_vendor_log(if v { "device_frozen_by_root" } else { "device_unfrozen_by_root" });
    }
    if let Some(r) = body.get("freeze_reason").and_then(|x| x.as_str()) {
        state.db.set_setting("device_freeze_reason", r.trim());
    }
    if let Some(v) = body.get("hw_buttons_disabled").and_then(|x| x.as_bool()) {
        state.db.set_setting("hw_buttons_disabled", if v { "1" } else { "0" });
        state.db.append_vendor_log(if v { "hw_buttons_disabled" } else { "hw_buttons_enabled" });
        if std::path::Path::new("/etc/rc.button").exists() {
            let cmd = if v {
                "mkdir -p /etc/alqanas_orig_buttons; for b in reset wps rfkill; do if [ -f /etc/rc.button/$b ] && [ ! -f /etc/alqanas_orig_buttons/$b ]; then cp -a /etc/rc.button/$b /etc/alqanas_orig_buttons/$b; fi; printf '#!/bin/sh\nexit 0\n' > /etc/rc.button/$b; chmod +x /etc/rc.button/$b; done"
            } else {
                "for b in reset wps rfkill; do if [ -f /etc/alqanas_orig_buttons/$b ]; then cp -a /etc/alqanas_orig_buttons/$b /etc/rc.button/$b; chmod +x /etc/rc.button/$b; fi; done"
            };
            let _ = Command::new("sh").args(["-c", cmd]).output();
        }
    }
    if let Some(v) = body.get("tunnel_only").and_then(|x| x.as_bool()) {
        state.db.set_setting("tunnel_only", if v { "1" } else { "0" });
        state.db.append_vendor_log(if v { "tunnel_only_enabled" } else { "tunnel_only_disabled" });
    }
    if let Some(v) = body.get("box_label").and_then(|x| x.as_str()) {
        state.db.set_setting("vendor_box_label", v.trim());
    }
    if let Some(v) = body.get("tg_enabled").and_then(|x| x.as_bool()) {
        state.db.set_setting("vendor_tg_enabled", if v { "1" } else { "0" });
    }
    if let Some(v) = body.get("tg_chat_id").and_then(|x| x.as_str()) {
        state.db.set_setting("vendor_tg_chat_id", v.trim());
    }
    if let Some(v) = body.get("tg_token").and_then(|x| x.as_str()) {
        if !v.trim().is_empty() {
            state.db.set_setting("vendor_tg_token", v.trim());
        }
    }
    let mut test_note = String::new();
    if body.get("send_test").and_then(|x| x.as_bool()) == Some(true) {
        let tok = state.db.get_setting("vendor_tg_token", "");
        let cid = state.db.get_setting("vendor_tg_chat_id", "");
        let lbl = state.db.get_setting("vendor_box_label", "ALQANAS-BOX");
        let msg = format!("[ALQANAS NOC v{}] {}\nرسالة تجريبية — إشعارات المالك تعمل بنجاح ✓", APP_VERSION, lbl);
        let r = tokio::task::spawn_blocking(move || telegram::send_raw(&tok, &cid, &msg)).await;
        match r {
            Ok(Ok(())) => test_note = " + تم إرسال رسالة التجربة بنجاح ✓".to_string(),
            Ok(Err(e)) => return json_err(StatusCode::BAD_REQUEST, &format!("تم الحفظ لكن فشل إرسال التجربة: {}", e)),
            Err(_) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, "تعذر إرسال التجربة"),
        }
    }
    Json(json!({
        "ok": true,
        "message": format!("تم تحديث إعدادات تحكم المالك بنجاح ✓{}", test_note),
        "vendor": state.db.get_vendor_telemetry()
    })).into_response()
}

async fn api_root_security_factory_reset(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let _ = state.sec.unbind_network();
    let _ = state.sec.unbind_hardware();
    state.sec.reset_global_login_fails();
    state.db.reset_telemetry_baseline();
    state.db.set_setting("setup_completed", "0");
    state.db.set_setting("mikrotik_settings", "{}");
    Json(json!({
        "ok": true,
        "message": "تم تنفيذ إعادة ضبط المصنع وفك ربط الشبكة والعتاد بنجاح — جاهز للتسليم لعميل جديد ✓"
    })).into_response()
}

async fn api_root_ota_upload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let mut bin_bytes: Option<Vec<u8>> = None;
    let mut sig_hex = String::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "signature_hex" {
            if let Ok(t) = field.text().await {
                sig_hex = t.trim().to_string();
            }
        } else if name == "binary" {
            if let Ok(b) = field.bytes().await {
                bin_bytes = Some(b.to_vec());
            }
        }
    }
    let Some(bytes) = bin_bytes else {
        return json_err(StatusCode::BAD_REQUEST, "لم يتم إرفاق ملف التحديث التنفيذي");
    };
    if sig_hex.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "التوقيع الرقمي (signature_hex) مطلوب لتحديث OTA");
    }
    if let Err(e) = state.sec.verify_ota_signature(&bytes, &sig_hex) {
        return json_err(StatusCode::FORBIDDEN, &e);
    }
    let cur_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("تعذر تحديد مسار التنفيذي: {}", e)),
    };
    let staging = cur_exe.with_extension("ota_new");
    if let Err(e) = fs::write(&staging, &bytes) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("فشل كتابة ملف التحديث: {}", e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staging, fs::Permissions::from_mode(0o755));
    }
    if let Err(e) = fs::rename(&staging, &cur_exe) {
        let _ = fs::remove_file(&staging);
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("فشل استبدال الملف التنفيذي: {}", e));
    }
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        std::process::exit(0);
    });
    Json(json!({
        "ok": true,
        "restarting": true,
        "size_bytes": bytes.len(),
        "message": "تم التحقق من توقيع Ed25519 وتثبيت التحديث OTA بنجاح ✓ — جاري إعادة تشغيل الخدمة تلقائياً..."
    })).into_response()
}

async fn api_health(State(state): State<Arc<AppState>>) -> Response {
    let rss_kb = read_process_rss_kb();
    let (mem_tot_kb, mem_avail_kb) = read_sys_mem_info();
    let pm = state.poll_meta.lock().unwrap();
    Json(json!({
        "ok": true,
        "engine": "alqanas-rs (Rust Lab MVP)",
        "version": APP_VERSION,
        "arch": std::env::consts::ARCH,
        "os": std::env::consts::OS,
        "uptime_sec": state.started_at.elapsed().as_secs(),
        "process_rss_mb": (rss_kb as f64 / 1024.0 * 10.0).round() / 10.0,
        "sys_mem_total_mb": (mem_tot_kb as f64 / 1024.0 * 10.0).round() / 10.0,
        "sys_mem_avail_mb": (mem_avail_kb as f64 / 1024.0 * 10.0).round() / 10.0,
        "storage_mode": state.cfg.storage_mode,
        "usb_fallback": state.db.is_usb_fallback(),
        "db_path": state.db.db_path(),
        "devices_count": state.db.count_active_devices(),
        "polling": pm.polling,
        "last_poll_ts": pm.last_poll_ts,
        "last_poll_ms": pm.last_duration_ms
    }))
    .into_response()
}

// ===================== SETUP WIZARD APIs =====================

async fn api_setup_state(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
    let mut mt_cfg: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
    if let Some(o) = mt_cfg.as_object_mut() {
        let has_enc = o.get("api_pass_enc").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
        let has_plain = o.get("api_pass").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
        o.insert("has_api_pass".to_string(), json!(has_enc || has_plain));
        o.insert("api_pass".to_string(), json!(""));
        o.remove("api_pass_enc");
    }
    let tg_tok = state.db.get_telegram_token();
    let tg_chars: Vec<char> = tg_tok.chars().collect();
    let tg_masked = if tg_chars.len() > 12 {
        let head: String = tg_chars.iter().take(6).collect();
        let tail: String = tg_chars.iter().skip(tg_chars.len() - 4).collect();
        format!("{}••••{}", head, tail)
    } else if !tg_chars.is_empty() {
        "••••••".to_string()
    } else {
        String::new()
    };
    let ap_subs: Vec<String> = serde_json::from_str(&state.db.get_setting("setup_ap_subnets", "[]")).unwrap_or_default();
    let ap_subs = if ap_subs.is_empty() {
        vec![format!("{}.{}-{}", state.cfg.default_subnet, state.cfg.default_start.max(2), state.cfg.default_end)]
    } else {
        ap_subs
    };
    let sel_wans: Vec<String> = serde_json::from_str(&state.db.get_setting("setup_selected_wans", "[]")).unwrap_or_default();
    let creds = state.db.get_ap_credentials(false);
    let lbs: Vec<Value> = state
        .db
        .get_lb_routers(true)
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id, "name": r.name, "ip": r.ip, "api_port": r.api_port,
                "api_user": r.api_user, "has_api_pass": !r.api_pass.is_empty(), "selected_wans": r.selected_wans
            })
        })
        .collect();
    let cred_cnt: usize = creds.iter().map(|c| c.passwords.len()).sum();
    let cred_users: Vec<Value> = creds
        .iter()
        .map(|c| json!({"username": c.username, "count": c.passwords.len()}))
        .collect();

    Json(json!({
        "ok": true,
        "setup_completed": state.is_setup_done(),
        "rescue_ip": state.rescue_ip(),
        "brand": state.db.get_brand_settings(),
        "admin_username": state.db.get_setting("admin_username", "admin"),
        "admin_has_password": state.admin_has_pw(),
        "server_net": detect_server_net_info(),
        "mikrotik": mt_cfg,
        "lb_routers": lbs,
        "monitor_key": state.monitor_key(),
        "topology": state.db.get_setting("setup_topology", "lb_dist"),
        "selected_wans": sel_wans,
        "estiraha_vlans": state.db.get_estiraha_vlans(),
        "ap_subnets": ap_subs,
        "ap_credentials_masked": creds,
        "ap_credentials_users": cred_users,
        "ap_credentials_count": cred_cnt,
        "usb_drives": detect_usb_drives(),
        "db_on_usb": state.db.get_setting("db_on_usb", "0") == "1",
        "usb_mount_path": state.db.get_setting("usb_mount_path", ""),
        "has_telegram_token": !tg_tok.is_empty(),
        "telegram_bot_token_masked": tg_masked,
        "telegram_chat_id": state.db.get_setting("telegram_chat_id", ""),
        "alert_busy_2g": state.db.get_setting("alert_busy_2g", "80").parse::<i64>().unwrap_or(80),
        "alert_cpu": state.db.get_setting("alert_cpu", "85").parse::<i64>().unwrap_or(85),
        "alert_ram": state.db.get_setting("alert_ram", "90").parse::<i64>().unwrap_or(90),
        "devices_count": state.db.count_active_devices(),
        "report_footer": FIXED_REPORT_FOOTER
    }))
    .into_response()
}

async fn api_setup_brand(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mut mp: Multipart,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let mut name = String::new();
    let mut phone = String::new();
    let mut theme = "dark".to_string();
    let mut tz = config::DEFAULT_TIMEZONE.to_string();

    while let Ok(Some(field)) = mp.next_field().await {
        let fname = field.name().unwrap_or("").to_string();
        match fname.as_str() {
            "network_name" => name = field.text().await.unwrap_or_default().trim().to_string(),
            "support_phone" => phone = field.text().await.unwrap_or_default().trim().to_string(),
            "default_theme" => theme = field.text().await.unwrap_or_else(|_| "dark".into()).trim().to_string(),
            "timezone" => tz = field.text().await.unwrap_or_else(|_| config::DEFAULT_TIMEZONE.into()).trim().to_string(),
            "logo" | "background" => {
                let orig = field.file_name().unwrap_or("").to_string();
                if orig.is_empty() {
                    continue;
                }
                let ext = PathBuf::from(&orig)
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| format!(".{}", s.to_lowercase()))
                    .unwrap_or_default();
                if !matches!(ext.as_str(), ".png" | ".jpg" | ".jpeg" | ".webp") {
                    return json_err(StatusCode::BAD_REQUEST, "يُسمح فقط بصور PNG / JPG / WEBP (يُمنع SVG)");
                }
                let bytes = match field.bytes().await {
                    Ok(b) => b,
                    Err(_) => return json_err(StatusCode::BAD_REQUEST, "تعذرت قراءة الصورة"),
                };
                if !check_image_magic(&bytes, &ext) {
                    return json_err(StatusCode::BAD_REQUEST, "محتوى الملف لا يطابق صورة حقيقية صالحة");
                }
                let prefix = if fname == "logo" { "brand_logo" } else { "brand_bg" };
                let out_name = format!("{}{}", prefix, ext);
                let out_path = state.cfg.upload_dir.join(&out_name);
                if fs::write(&out_path, &bytes).is_ok() {
                    let key = if fname == "logo" { "brand_logo_url" } else { "brand_bg_url" };
                    state.db.set_setting(key, &format!("/uploads/{}", out_name));
                }
            }
            _ => {}
        }
    }
    if name.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "يرجى إدخال اسم الشبكة");
    }
    state.db.set_setting("brand_network_name", &name);
    state.db.set_setting("brand_support_phone", &phone);
    state.db.set_setting("brand_default_theme", if theme == "light" { "light" } else { "dark" });
    state.db.set_setting("brand_timezone", &tz);
    Json(json!({"ok": true, "brand": state.db.get_brand_settings()})).into_response()
}

async fn api_setup_admin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let u = body.get("username").and_then(|v| v.as_str()).unwrap_or("admin").trim();
    let pw = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    let pw2 = body.get("confirm_password").and_then(|v| v.as_str()).unwrap_or("");
    let cur = body.get("current_password").and_then(|v| v.as_str()).unwrap_or("");
    if u.len() < 2 || u.eq_ignore_ascii_case("root") {
        return json_err(StatusCode::BAD_REQUEST, "اسم المستخدم غير متاح أو قصير جداً");
    }
    if pw != pw2 {
        return json_err(StatusCode::BAD_REQUEST, "كلمتا المرور غير متطابقتين");
    }
    if pw.len() < 6 {
        return json_err(StatusCode::BAD_REQUEST, "كلمة المرور يجب أن تكون 6 أحرف على الأقل");
    }
    let was_root = is_root(&sess);
    if state.is_setup_done() && state.admin_has_pw() && !was_root {
        let old = state.db.get_setting("admin_pass_hash", "");
        if cur.is_empty() || !verify_password(cur, &old) {
            return json_err(StatusCode::BAD_REQUEST, "كلمة المرور الحالية غير صحيحة");
        }
    }
    state.db.set_setting("admin_username", u);
    state.db.set_setting("admin_pass_hash", &hash_password(pw));
    let mut resp = Json(json!({"ok": true, "username": u})).into_response();
    if !was_root {
        let new_s = SessionData {
            logged_in: true,
            username: u.to_string(),
            role: "admin".to_string(),
            csrf: new_csrf(),
            exp: chrono::Utc::now().timestamp() + 43200,
        };
        resp.headers_mut().insert(header::SET_COOKIE, make_session_cookie(&state, &new_s));
    }
    resp
}

async fn api_setup_mt_prep(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let net = detect_server_net_info();
    let mac = net.get("mac").and_then(|v| v.as_str()).unwrap_or("AA:BB:CC:DD:EE:FF");
    let u_raw = body.get("api_user").and_then(|v| v.as_str()).unwrap_or("monitor_ro");
    let u: String = u_raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')).collect();
    let u = if u.is_empty() { "monitor_ro" } else { &u };
    let p_raw = body.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").trim();
    let p_esc = escape_routeros_str(if p_raw.is_empty() { "ChangeMe#2026" } else { p_raw });
    let port = validate_port(body.get("api_port").and_then(|v| v.as_i64()), 8728);
    let bypass = format!("/ip hotspot ip-binding add mac-address={} type=bypassed comment=\"System-Monitor-Box\"", mac);
    let user_cmd = format!("/user group add name=monitor_ro_grp policy=read,api,!write,!policy,!reboot,!sensitive\n/user add name={} password=\"{}\" group=monitor_ro_grp comment=\"System-Monitor-RO\"", u, p_esc);
    let api_cmd = format!("/ip service set api disabled=no port={}", port);
    Json(json!({
        "ok": true,
        "server_net": net,
        "scripts": {"combined": format!("{}\n{}\n{}", bypass, user_cmd, api_cmd)}
    }))
    .into_response()
}

async fn api_setup_mt_mon_script(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let net = detect_server_net_info();
    let ip_raw = body.get("box_ip").and_then(|v| v.as_str()).unwrap_or("").trim();
    let fallback_ip = state.rescue_ip();
    let ip = if validate_ipv4(ip_raw) { ip_raw } else { net.get("ip").and_then(|v| v.as_str()).unwrap_or(&fallback_ip) };
    let key_raw = body.get("monitor_key").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()).map(|s| s.to_string()).unwrap_or_else(|| state.monitor_key());
    let key: String = key_raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')).collect();
    let key = if key.is_empty() { "net_mon_ro" } else { &key };
    let script = format!("/snmp set enabled=yes\n/snmp community add name=\"{}\" addresses={}/32 read-access=yes write-access=no", escape_routeros_str(key), ip);
    Json(json!({"ok": true, "script": script})).into_response()
}

async fn api_setup_mt_verify(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let net = detect_server_net_info();
    let ip = body.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
    let port = validate_port(body.get("api_port").and_then(|v| v.as_i64()), 8728);
    let mut user = body.get("api_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let mut pass = body.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let role = body.get("role").and_then(|v| v.as_str()).unwrap_or("distribution");
    if pass.is_empty() || pass.starts_with("••") {
        let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
        let prev_mt: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
        if let Some(lb_match) = state.db.get_lb_routers(true).into_iter().find(|r| r.ip == ip) {
            if !lb_match.api_pass.is_empty() {
                pass = lb_match.api_pass;
            }
            if user.is_empty() && !lb_match.api_user.is_empty() {
                user = lb_match.api_user;
            }
        }
        if pass.is_empty() {
            if let Some(enc) = prev_mt.get("api_pass_enc").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                pass = state.db.decrypt_value(enc);
            } else if let Some(pl) = prev_mt.get("api_pass").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                pass = pl.to_string();
            }
        }
        if user.is_empty() {
            user = prev_mt.get("api_user").and_then(|v| v.as_str()).unwrap_or("").to_string();
        }
    }
    let mac = net.get("mac").and_then(|v| v.as_str()).unwrap_or("");
    let fb = net.get("ip").and_then(|v| v.as_str()).unwrap_or("");
    if user.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "يرجى إدخال اسم المستخدم للمايكروتك");
    }
    match mikrotik::verify_and_locate(ip, port, &user, &pass, mac, fb, role).await {
        Ok(res) => {
            if let Some(tp) = res.get("topology_profile") {
                if !tp.is_null() {
                    state.db.set_setting("mt_topology_profile", &tp.to_string());
                }
            }
            Json(res).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn resolve_dist_bypass_rich(state: &AppState, data: &Value) -> Response {
    let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
    let prev_mt: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
    let ip = data.get("ip").and_then(|v| v.as_str()).map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| prev_mt.get("dist_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string());
    if !validate_ipv4(&ip) {
        return json_err(StatusCode::BAD_REQUEST, "عنوان IP لراوتر التوزيع غير محدد أو غير صالح");
    }
    let port = validate_port(
        data.get("api_port").and_then(|v| v.as_i64()).or_else(|| prev_mt.get("api_port").and_then(|v| v.as_i64())),
        8728,
    );
    let user = data.get("api_user").and_then(|v| v.as_str()).map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| prev_mt.get("api_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_string());
    let mut pass = data.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if pass.is_empty() || pass.starts_with("••") {
        if let Some(enc) = prev_mt.get("api_pass_enc").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            pass = state.db.decrypt_value(enc);
        } else if let Some(pl) = prev_mt.get("api_pass").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            pass = pl.to_string();
        }
    }
    if user.is_empty() || pass.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "يرجى إدخال بيانات دخول API للمايكروتك (المستخدم وكلمة المرور) أولاً");
    }
    let mac = detect_server_net_info().get("mac").and_then(|v| v.as_str()).unwrap_or("").to_string();
    match mikrotik::fetch_live_bypass_rich(&ip, port, &user, &pass, &mac).await {
        Ok(mut res) => {
            if let Some(obj) = res.as_object_mut() {
                obj.insert("ok".to_string(), json!(true));
                obj.insert("ip".to_string(), json!(ip));
                obj.insert("ts".to_string(), json!(state.now_str()));
                obj.insert("saved_admin_devices".to_string(), prev_mt.get("admin_bypass_devices").cloned().unwrap_or_else(|| json!([])));
            }
            Json(res).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_setup_mt_live_bypass(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Option<Json<Value>>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let data = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    resolve_dist_bypass_rich(&state, &data).await
}

async fn api_mt_live_bypass(State(state): State<Arc<AppState>>, headers: HeaderMap, body: Option<Json<Value>>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let data = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    resolve_dist_bypass_rich(&state, &data).await
}

async fn api_mt_admin_devices(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
    let mut mt_cfg: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
    let mut saved: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some(arr) = body.get("admin_bypass_devices").and_then(|v| v.as_array()) {
        for item in arr {
            let mac = item.get("mac").and_then(|v| v.as_str()).unwrap_or("").trim().to_uppercase();
            if mac.is_empty() || seen.contains(&mac) {
                continue;
            }
            seen.insert(mac.clone());
            let label = item.get("label").and_then(|v| v.as_str()).unwrap_or(&mac).trim().to_string();
            let lbl = if label.is_empty() { mac.clone() } else { label };
            let local_only = item.get("local_only").and_then(|v| v.as_bool()).unwrap_or(false);
            saved.push(json!({"mac": mac, "label": lbl, "local_only": local_only}));
        }
    }
    if let Some(obj) = mt_cfg.as_object_mut() {
        obj.insert("admin_bypass_devices".to_string(), json!(saved));
    }
    state.db.set_setting("mikrotik_settings", &mt_cfg.to_string());
    state.poll_notify.notify_one();
    Json(json!({"ok": true, "admin_bypass_devices": saved, "count": saved.len()})).into_response()
}

async fn api_setup_mt_save(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let prev_raw = state.db.get_setting("mikrotik_settings", "{}");
    let prev_mt: Value = serde_json::from_str(&prev_raw).unwrap_or_else(|_| json!({}));

    let topo = body.get("topology").and_then(|v| v.as_str()).unwrap_or("lb_dist");
    state.db.set_setting("setup_topology", topo);
    if topo == "none" {
        let mut disabled_mt = prev_mt.clone();
        if let Some(o) = disabled_mt.as_object_mut() {
            o.insert("enabled".to_string(), json!(false));
        }
        state.db.set_setting("mikrotik_settings", &disabled_mt.to_string());
        return Json(json!({"ok": true, "skipped": true})).into_response();
    }
    let dist_in = body.get("dist_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let dist_ip = if dist_in.is_empty() {
        prev_mt.get("dist_ip").and_then(|v| v.as_str()).unwrap_or("").to_string()
    } else {
        dist_in
    };
    if !dist_ip.is_empty() && !validate_ipv4(&dist_ip) {
        return json_err(StatusCode::BAD_REQUEST, "عنوان IP راوتر التوزيع غير صالح");
    }
    let mon_key_raw = body
        .get("monitor_key")
        .or_else(|| body.get("snmp_community"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mon_key: String = mon_key_raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')).collect();
    if !mon_key.is_empty() {
        state.db.set_setting("snmp_community", &mon_key);
    }

    let vlans_loaded = body
        .get("vlans_loaded")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| body.get("estiraha_vlans").is_some());
    let clean_est = if vlans_loaded {
        let est_in: Vec<String> = body
            .get("estiraha_vlans")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        state.db.set_estiraha_vlans(&est_in)
    } else {
        state.db.get_estiraha_vlans()
    };

    let est_set: HashSet<String> = clean_est.iter().cloned().collect();
    let wans_loaded = body
        .get("wans_loaded")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| body.get("selected_wans").is_some());
    let saved_wans_val: Value = if wans_loaded {
        let filtered: Vec<String> = body
            .get("selected_wans")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty() && !est_set.contains(s))
                    .collect()
            })
            .unwrap_or_default();
        let sel_wans = json!(filtered);
        state.db.set_setting("setup_selected_wans", &serde_json::to_string(&sel_wans).unwrap_or_else(|_| "[]".into()));
        sel_wans
    } else {
        serde_json::from_str(&state.db.get_setting("setup_selected_wans", "[]")).unwrap_or_else(|_| json!([]))
    };

    let bypass_loaded = body
        .get("bypass_loaded")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| body.get("admin_bypass_devices").is_some());
    let saved_bypass: Value = if bypass_loaded {
        let mut clean_bp = Vec::new();
        let mut seen_bp = HashSet::new();
        if let Some(arr) = body.get("admin_bypass_devices").and_then(|v| v.as_array()) {
            for item in arr {
                let mac = item.get("mac").and_then(|v| v.as_str()).unwrap_or("").trim().to_uppercase();
                if mac.is_empty() || !seen_bp.insert(mac.clone()) {
                    continue;
                }
                let lbl = item.get("label").and_then(|v| v.as_str()).unwrap_or(&mac).trim().to_string();
                let local_only = item.get("local_only").and_then(|v| v.as_bool()).unwrap_or(false);
                clean_bp.push(json!({
                    "mac": mac,
                    "label": if lbl.is_empty() { mac } else { lbl },
                    "local_only": local_only
                }));
            }
        }
        json!(clean_bp)
    } else {
        prev_mt.get("admin_bypass_devices").cloned().unwrap_or_else(|| json!([]))
    };

    let api_port = validate_port(
        body.get("api_port").and_then(|v| v.as_i64()).or_else(|| prev_mt.get("api_port").and_then(|v| v.as_i64())),
        8728,
    );
    let api_user_in = body.get("api_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let api_user = if api_user_in.is_empty() {
        prev_mt.get("api_user").and_then(|v| v.as_str()).unwrap_or("").to_string()
    } else {
        api_user_in
    };
    let api_pass_in = body.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let api_pass_enc = if !api_pass_in.is_empty() && !api_pass_in.starts_with("••") {
        state.db.encrypt_value(&api_pass_in)
    } else if let Some(enc) = prev_mt.get("api_pass_enc").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        enc.to_string()
    } else if let Some(pl) = prev_mt.get("api_pass").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        state.db.encrypt_value(pl)
    } else {
        String::new()
    };

    let mut lb_saved = Vec::new();
    if let Some(arr) = body.get("lb_routers").and_then(|v| v.as_array()) {
        let mut parsed = Vec::new();
        for item in arr {
            if let Ok(mut r) = serde_json::from_value::<LbRouter>(item.clone()) {
                if !wans_loaded && r.id == "lb1" {
                    r.selected_wans.clear();
                } else {
                    r.selected_wans.retain(|w| !est_set.contains(w.trim()));
                }
                parsed.push(r);
            }
        }
        if !parsed.is_empty() {
            lb_saved = state.db.set_lb_routers(parsed);
        }
    }
    let lb_ip_in = body.get("lb_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let lb_ip = if lb_ip_in.is_empty() {
        prev_mt.get("lb_ip").and_then(|v| v.as_str()).unwrap_or("").to_string()
    } else {
        lb_ip_in
    };
    if lb_saved.is_empty() && validate_ipv4(&lb_ip) && (topo == "lb_dist" || topo == "multi_lb") {
        lb_saved = state.db.set_lb_routers(vec![LbRouter {
            id: "lb1".into(),
            name: "راوتر الدمج الرئيسي".into(),
            ip: lb_ip.clone(),
            api_port,
            api_user: api_user.clone(),
            api_pass: api_pass_in.clone(),
            selected_wans: Vec::new(),
        }]);
    }
    let existing_lb_count = if lb_saved.is_empty() {
        state.db.get_lb_routers(false).len()
    } else {
        lb_saved.len()
    };
    let mt_enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let vlan_noise = body
        .get("vlan_noise_floor_mbps")
        .and_then(|v| v.as_f64())
        .or_else(|| prev_mt.get("vlan_noise_floor_mbps").and_then(|v| v.as_f64()))
        .unwrap_or(0.05)
        .clamp(0.0, 5.0);
    let vlan_tracking = body
        .get("vlan_tracking_enabled")
        .and_then(|v| v.as_bool())
        .or_else(|| prev_mt.get("vlan_tracking_enabled").and_then(|v| v.as_bool()))
        .unwrap_or(true);
    let vlan_prefix = body
        .get("vlan_subnet_prefix")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| prev_mt.get("vlan_subnet_prefix").and_then(|v| v.as_str()))
        .unwrap_or("10.50.")
        .trim()
        .to_string();
    let ap_prefix = body
        .get("ap_subnet_prefix")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| prev_mt.get("ap_subnet_prefix").and_then(|v| v.as_str()))
        .unwrap_or("10.0.2.")
        .trim()
        .to_string();
    let mt_obj = json!({
        "enabled": mt_enabled,
        "dist_ip": dist_ip,
        "lb_ip": lb_saved.first().map(|r| r.ip.clone()).unwrap_or(lb_ip),
        "snmp_community": state.monitor_key(),
        "api_port": api_port,
        "api_user": api_user,
        "api_pass_enc": api_pass_enc,
        "estiraha_vlan_name": clean_est.first().cloned().unwrap_or_default(),
        "vlan_tracking_enabled": vlan_tracking,
        "vlan_subnet_prefix": vlan_prefix,
        "ap_subnet_prefix": ap_prefix,
        "vlan_noise_floor_mbps": vlan_noise,
        "admin_bypass_devices": saved_bypass,
    });
    state.db.set_setting("mikrotik_settings", &mt_obj.to_string());
    AppState::clear_fleet_proxy_cache();
    state.poll_notify.notify_one();
    Json(json!({
        "ok": true,
        "estiraha_vlans": clean_est,
        "selected_wans": saved_wans_val,
        "admin_bypass_devices": saved_bypass,
        "has_api_pass": !api_pass_enc.is_empty(),
        "lb_count": existing_lb_count
    })).into_response()
}

async fn api_setup_aps_discover(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let subnets: Vec<String> = body
        .get("subnets")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if let Some(arr) = body.get("credentials").and_then(|v| v.as_array()) {
        let mut groups = Vec::new();
        for c in arr {
            let u = c.get("username").and_then(|v| v.as_str()).unwrap_or("root").to_string();
            let pws: Vec<String> = c.get("passwords").and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            if !pws.is_empty() {
                groups.push(CredGroup { username: u, passwords: pws });
            }
        }
        if !groups.is_empty() {
            let replace = body.get("replace_credentials").and_then(|v| v.as_bool()).unwrap_or(false);
            if replace {
                state.db.set_ap_credentials(groups);
            } else {
                state.db.merge_ap_credentials(groups);
            }
        }
    }
    let mut excl = HashSet::new();
    state.exclude_infra_ips(&mut excl);
    let targets = match expand_targets(&subnets, &excl) {
        Ok(t) if !t.is_empty() => t,
        Ok(_) => return json_err(StatusCode::BAD_REQUEST, "يرجى إدخال نطاق عناوين صحيح"),
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
    };
    state.db.set_setting("setup_ap_subnets", &serde_json::to_string(&subnets).unwrap_or_else(|_| "[]".into()));
    let mode = body.get("mode").and_then(|v| v.as_str()).unwrap_or("audit_monitor");
    match spawn_discovery_job(state.clone(), targets.clone(), "wizard_discover", mode) {
        Ok(()) => Json(json!({"ok": true, "message": "started", "count": targets.len()})).into_response(),
        Err(e) => json_err(StatusCode::CONFLICT, &e),
    }
}

async fn api_setup_storage_alerts(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let use_usb = body.get("db_on_usb").and_then(|v| v.as_bool()).unwrap_or(false);
    let usb_mount = body.get("usb_mount_path").and_then(|v| v.as_str()).unwrap_or("").trim();
    let storage_res = if use_usb {
        let drives = detect_usb_drives();
        let allowed: HashSet<String> = drives.iter().filter_map(|d| d.get("mount").and_then(|v| v.as_str()).map(|s| s.to_string())).collect();
        if !allowed.contains(usb_mount) {
            return json_err(StatusCode::BAD_REQUEST, "المسار المحدد ليس فلاشة USB مكتشفة");
        }
        match state.db.migrate_to_usb(usb_mount) {
            Ok(p) => json!({"ok": true, "mode": "usb", "path": p, "restart_required": true, "message": "تم نسخ قاعدة البيانات إلى USB — أعد تشغيل البرنامج لتفعيل المسار الجديد."}),
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e),
        }
    } else {
        let _ = state.db.switch_to_internal();
        json!({"ok": true, "mode": "internal", "restart_required": state.cfg.storage_mode == "usb", "message": "تم اختيار الذاكرة الداخلية."})
    };

    let new_tok = body.get("telegram_bot_token").and_then(|v| v.as_str()).unwrap_or("").trim();
    if !new_tok.is_empty() && !new_tok.starts_with("••") {
        state.db.set_telegram_token(new_tok);
    } else if body.get("clear_telegram_token").and_then(|v| v.as_bool()) == Some(true) {
        state.db.set_telegram_token("");
    }
    state.db.set_setting("telegram_chat_id", body.get("telegram_chat_id").and_then(|v| v.as_str()).unwrap_or("").trim());
    state.db.set_setting("alert_busy_2g", &validate_pct(body.get("alert_busy_2g").and_then(|v| v.as_i64()), 80).to_string());
    state.db.set_setting("alert_cpu", &validate_pct(body.get("alert_cpu").and_then(|v| v.as_i64()), 85).to_string());
    state.db.set_setting("alert_ram", &validate_pct(body.get("alert_ram").and_then(|v| v.as_i64()), 90).to_string());
    Json(json!({"ok": true, "storage": storage_res})).into_response()
}

async fn exec_telegram_test(state: &AppState, body: &Value) -> Response {
    let tok_in = body.get("telegram_bot_token").and_then(|v| v.as_str()).unwrap_or("").trim();
    let tok = if tok_in.is_empty() || tok_in.starts_with("••") {
        state.db.get_telegram_token()
    } else {
        tok_in.to_string()
    };
    let cid_in = body.get("telegram_chat_id").and_then(|v| v.as_str()).unwrap_or("").trim();
    let cid = if cid_in.is_empty() {
        state.db.get_setting("telegram_chat_id", "")
    } else {
        cid_in.to_string()
    };
    let brand = state.db.get_setting("brand_network_name", "مركز مراقبة الشبكة");
    let ts = state.now_str();
    let text = format!("✅ تم ربط تنبيهات {} بنجاح! (Rust Appliance)\n🕒 {}", brand, ts);
    let res = tokio::task::spawn_blocking(move || telegram::send_raw(&tok, &cid, &text)).await;
    match res {
        Ok(Ok(())) => Json(json!({"ok": true, "message": "تم إرسال الرسالة التجريبية إلى تليجرام بنجاح ✓"})).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, &e),
        Err(_) => json_err(StatusCode::INTERNAL_SERVER_ERROR, "خطأ داخلي"),
    }
}

async fn api_setup_telegram_test(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    exec_telegram_test(&state, &body).await
}

async fn api_tg_test(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    exec_telegram_test(&state, &body).await
}

async fn api_tg_settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let has_tok = !state.db.get_telegram_token().is_empty();
    let chat_id = state.db.get_setting("telegram_chat_id", "");
    let prefs = state.db.get_telegram_prefs();
    Json(json!({
        "ok": true,
        "has_token": has_tok,
        "telegram_bot_token": if has_tok { "••••••••" } else { "" },
        "telegram_chat_id": chat_id,
        "prefs": prefs,
    })).into_response()
}

async fn api_tg_settings_post(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    if let Some(tok) = body.get("telegram_bot_token").and_then(|v| v.as_str()) {
        let t = tok.trim();
        if !t.starts_with("••") {
            state.db.set_telegram_token(t);
        }
    }
    if let Some(cid) = body.get("telegram_chat_id").and_then(|v| v.as_str()) {
        state.db.set_setting("telegram_chat_id", cid.trim());
    }
    let prefs_in = body.get("prefs").unwrap_or(&body);
    let saved_prefs = state.db.set_telegram_prefs(prefs_in);
    state.poll_notify.notify_one();
    Json(json!({
        "ok": true,
        "has_token": !state.db.get_telegram_token().is_empty(),
        "telegram_chat_id": state.db.get_setting("telegram_chat_id", ""),
        "prefs": saved_prefs,
        "message": "تم حفظ إعدادات وفلاتر إشعارات تلجرام ✓"
    })).into_response()
}

async fn api_setup_finish(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    if !state.admin_has_pw() {
        return json_err(StatusCode::BAD_REQUEST, "يرجى إنشاء كلمة مرور لمدير الشبكة أولاً");
    }
    let first_time = !state.is_setup_done();
    state.db.set_setting("setup_completed", "1");
    if body.get("reset_baseline").and_then(|v| v.as_bool()) == Some(true) {
        state.db.reset_telemetry_baseline();
    }
    state.poll_notify.notify_one();
    Json(json!({"ok": true, "redirect": if first_time { "/?auto_onboard=1" } else { "/noc" }})).into_response()
}

async fn api_setup_restore(State(state): State<Arc<AppState>>, headers: HeaderMap, mut multipart: Multipart) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_setup_api(&state, &sess) {
        return e;
    }
    let mut file_bytes: Vec<u8> = Vec::new();
    let mut orig_name = String::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        if let Some(fname) = field.file_name().map(|s| s.to_string()) {
            orig_name = fname;
        }
        if let Ok(b) = field.bytes().await {
            if !b.is_empty() {
                file_bytes = b.to_vec();
                break;
            }
        }
    }
    if file_bytes.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "يرجى اختيار ملف نسخة احتياطية صالح (.db أو .tar.gz)");
    }

    // Check SQLite magic header directly or extract fleet.db from tar.gz
    let db_bytes = if file_bytes.starts_with(b"SQLite format 3\0") {
        file_bytes
    } else if orig_name.ends_with(".tar.gz") || orig_name.ends_with(".tgz") || file_bytes.starts_with(&[0x1f, 0x8b]) {
        use flate2::read::GzDecoder;
        use std::io::Read;
        let mut extracted = Vec::new();
        let dec = GzDecoder::new(std::io::Cursor::new(&file_bytes));
        let mut ar = tar::Archive::new(dec);
        if let Ok(entries) = ar.entries() {
            for ent in entries.flatten() {
                if let Ok(p) = ent.path() {
                    if p.file_name().and_then(|s| s.to_str()) == Some("fleet.db") {
                        let mut e = ent;
                        let _ = e.take(32 * 1024 * 1024).read_to_end(&mut extracted);
                        break;
                    }
                }
            }
        }
        if !extracted.starts_with(b"SQLite format 3\0") {
            return json_err(StatusCode::BAD_REQUEST, "الأرشيف لا يحتوي على قاعدة بيانات fleet.db صالحة");
        }
        extracted
    } else {
        return json_err(StatusCode::BAD_REQUEST, "صيغة ملف غير مدعومة (المقبول .db أو .tar.gz)");
    };

    let tmp_path = state.cfg.base_dir.join("restore_incoming.db");
    if let Err(e) = fs::write(&tmp_path, &db_bytes) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("فشل حفظ الملف: {}", e));
    }
    let dst = std::path::PathBuf::from(state.db.db_path());
    let _ = fs::remove_file(format!("{}-wal", dst.display()));
    let _ = fs::remove_file(format!("{}-shm", dst.display()));
    if let Err(e) = fs::copy(&tmp_path, &dst) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("فشل استبدال القاعدة: {}", e));
    }
    let _ = fs::remove_file(&tmp_path);
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        std::process::exit(0);
    });
    Json(json!({"ok": true, "restarting": true, "message": "تمت استعادة النسخة الاحتياطية بنجاح ✓ — جاري إعادة تشغيل الخدمة تلقائياً..."})).into_response()
}



async fn api_get_ap_creds(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let groups = state.db.get_ap_credentials(true);
    let subnets = state.db.get_setting("ap_subnets", "");
    let subnet = state.db.get_setting("ap_subnet", "10.0.2");
    Json(json!({"ok": true, "groups": groups, "subnets": subnets, "subnet": subnet})).into_response()
}

async fn api_save_ap_creds(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    if let Some(arr) = body.get("groups") {
        if let Ok(groups) = serde_json::from_value::<Vec<db::CredGroup>>(arr.clone()) {
            state.db.set_ap_credentials(groups);
        }
    }
    if let Some(sn) = body.get("subnets").and_then(|v| v.as_str()) {
        state.db.set_setting("ap_subnets", sn.trim());
    }
    if let Some(s1) = body.get("subnet").and_then(|v| v.as_str()) {
        if !s1.trim().is_empty() { state.db.set_setting("ap_subnet", s1.trim()); }
    }
    let saved = state.db.get_ap_credentials(true);
    let cnt: usize = saved.iter().map(|g| g.passwords.len()).sum();
    Json(json!({"ok": true, "count": cnt, "groups": saved})).into_response()
}

async fn api_export_fleet_backup(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    if !is_root(&sess) {
        return json_err(StatusCode::FORBIDDEN, "Root access required");
    }
    let tmp_path = std::path::PathBuf::from("/tmp/alqanas_fleet_export_tmp.db");
    let _ = fs::remove_file(&tmp_path);
    let vacuum_ok = state.db.with_conn(|c| {
        let _ = c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        c.execute("VACUUM INTO ?1", rusqlite::params![tmp_path.to_string_lossy().as_ref()]).is_ok()
    });
    let read_res = if vacuum_ok && tmp_path.exists() {
        let r = fs::read(&tmp_path);
        let _ = fs::remove_file(&tmp_path);
        r
    } else {
        let db_path = std::path::PathBuf::from(state.db.db_path());
        fs::read(&db_path)
    };
    match read_res {
        Ok(bytes) => {
            let fname = format!("alqanas-backup-{}.db", chrono::Local::now().format("%Y%m%d-%H%M"));
            let mut resp = bytes.into_response();
            resp.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(cd) = axum::http::HeaderValue::from_str(&format!("attachment; filename=\"{}\"", fname)) {
                resp.headers_mut().insert(axum::http::header::CONTENT_DISPOSITION, cd);
            }
            resp
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Backup read failed: {}", e)),
    }
}

// ===================== CORE PANEL & NOC APIs =====================

async fn api_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let j = state.job.lock().unwrap();
    let logs = if is_root(&sess) { j.logs.clone() } else { j.clean_logs.clone() };
    let lp = state.last_plan.lock().unwrap();
    let lp_cnt = lp.get("rules_summary").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    let lp_ts = lp.get("created_at").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Json(json!({
        "ok": true,
        "job": {
            "running": j.running,
            "kind": j.kind,
            "mode": j.mode,
            "total": j.total,
            "done": j.done,
            "current_ip": j.current_ip,
            "started_at": j.started_at,
            "finished_at": j.finished_at,
            "logs": logs,
            "clean_logs": j.clean_logs,
            "wizard_items": if is_root(&sess) { json!(j.wizard_items) } else { sanitize::sanitize_json(json!(j.wizard_items)) }
        },
        "plan_meta": {"has_plan": lp_cnt > 0, "rules_count": lp_cnt, "created_at": lp_ts}
    }))
    .into_response()
}

async fn api_job_stop(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    state.stop_flag.store(true, Ordering::SeqCst);
    Json(json!({"ok": true})).into_response()
}

async fn api_devices(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let snmp_states = state.db.get_snmp_state_map();
    let devs: Vec<Value> = state
        .db
        .list_devices()
        .into_iter()
        .filter(|d| d.status != "empty")
        .map(|d| {
            let mut val = serde_json::to_value(&d).unwrap_or_default();
            let (ag_ver, snmp_ok_now) = snmp_states
                .get(&d.ip)
                .map(|(_, _, _, _, _, j)| {
                    (
                        j.get("diag_agent")
                            .and_then(|v| v.get("agent_ver"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0),
                        j.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0) == 1,
                    )
                })
                .unwrap_or((0, false));
            if let Some(o) = val.as_object_mut() {
                o.insert("agent_ver".to_string(), json!(ag_ver));
                o.insert("monitored".to_string(), json!(d.has_snmpd == 1 || ag_ver >= 2 || snmp_ok_now));
            }
            val
        })
        .collect();
    let payload = json!({"ok": true, "devices": devs, "groups": []});
    Json(if is_root(&sess) { payload } else { sanitize::sanitize_json(payload) }).into_response()
}

async fn api_device_detail(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(ip): Path<String>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "IP غير صالح"); }
    match state.db.get_device(&ip) {
        Some(d) => {
            let audit: Value = serde_json::from_str(&d.last_audit_json).unwrap_or(Value::Null);
            let payload = json!({"ok": true, "device": d, "audit": audit});
            Json(if is_root(&sess) { payload } else { sanitize::sanitize_json(payload) }).into_response()
        }
        None => json_err(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn api_scan_start(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    { let sc = state.db.bump_vendor_counter("vendor_scans_count", 1); state.db.append_vendor_log(&format!("scan_started (#{})", sc)); send_vendor_tg(&state, "بدء فحص شبكة", &format!("رقم الفحص التراكمي: {}", sc)); }
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let custom = body.get("custom_ips").and_then(|v| v.as_str()).unwrap_or("").trim();
    let inputs: Vec<String> = if !custom.is_empty() {
        custom
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        let sub_raw = body
            .get("subnet")
            .and_then(|v| v.as_str())
            .unwrap_or(&state.cfg.default_subnet)
            .trim();
        let s = body.get("start_ip").and_then(|v| v.as_i64()).unwrap_or(2).clamp(1, 254);
        let e = body.get("end_ip").and_then(|v| v.as_i64()).unwrap_or(115).clamp(1, 254);
        sub_raw
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .filter_map(|tok| {
                let t = tok.trim();
                if t.is_empty() {
                    return None;
                }
                if t.contains('/') || t.contains('-') || validate_ipv4(t) {
                    Some(t.to_string())
                } else {
                    let pfx = t.trim_end_matches('.');
                    Some(format!("{}.{}-{}", pfx, s, e))
                }
            })
            .collect()
    };
    let mut excl = HashSet::new();
    state.exclude_infra_ips(&mut excl);
    match expand_targets(&inputs, &excl) {
        Ok(targets) if !targets.is_empty() => {
            if !inputs.is_empty() {
                let joined = inputs.join(", ");
                state.db.set_setting("ap_subnets", &joined);
                if let Ok(js) = serde_json::to_string(&inputs) {
                    state.db.set_setting("setup_ap_subnets", &js);
                }
            }
            match spawn_discovery_job(state, targets.clone(), "discovery", "discovery") {
                Ok(()) => Json(json!({"ok": true, "message": "started", "count": targets.len()})).into_response(),
                Err(e) => json_err(StatusCode::CONFLICT, &e),
            }
        }
        Ok(_) => json_err(StatusCode::BAD_REQUEST, "يرجى تحديد نطاق آيبيهات صحيح"),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let pm = state.poll_meta.lock().unwrap();
    let mut out = json!({
        "target_country": state.db.get_setting("target_country", config::DEFAULT_COUNTRY),
        "snmp_interval": pm.interval,
        "snmp_retention_days": state.db.get_setting("snmp_retention_days", "90").parse::<i64>().unwrap_or(90),
    });
    if is_root(&sess) {
        out.as_object_mut().unwrap().insert("snmp_community".to_string(), json!(state.monitor_key()));
    }
    Json(json!({"ok": true, "settings": out})).into_response()
}

async fn api_settings_post(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    if let Some(cc) = body.get("target_country").and_then(|v| v.as_str()) {
        state.db.set_setting("target_country", &cc.trim().to_uppercase());
    }
    if let Some(iv) = body.get("snmp_interval").and_then(|v| v.as_i64()) {
        if !(20..=600).contains(&iv) {
            return json_err(StatusCode::BAD_REQUEST, "فاصل المراقبة يجب أن يكون بين 20 و 600 ثانية");
        }
        state.db.set_setting("snmp_interval", &iv.to_string());
        state.poll_meta.lock().unwrap().interval = iv as u64;
    }
    if let Some(ret) = body.get("snmp_retention_days").and_then(|v| v.as_i64()) {
        if (7..=365).contains(&ret) {
            state.db.set_setting("snmp_retention_days", &ret.to_string());
        }
    }
    if is_root(&sess) {
        if let Some(comm) = body.get("snmp_community").and_then(|v| v.as_str()) {
            let clean: String = comm.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')).collect();
            if !clean.is_empty() {
                state.db.set_setting("snmp_community", &clean);
            }
        }
    }
    api_settings_get(State(state), headers).await
}

async fn api_noc_live(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    Json(build_noc_payload(&state, is_root(&sess))).into_response()
}

async fn api_noc_device(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(ip): Path<String>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "IP غير صالح"); }
    let dev = state.db.get_device(&ip);
    let states = state.db.get_snmp_state_map();
    let mut st = states.get(&ip).map(|(ts, on, streak, ds, note, smp)| {
        json!({"last_ts": ts, "online": on, "fail_streak": streak, "down_since": ds, "last_note": note, "last_sample": smp})
    }).unwrap_or_else(|| json!({}));
    let mt_ap = state.mt_runtime.lock().unwrap().get_ap_enrichment(&ip);
    let parent_ip = dev.as_ref().map(|d| d.parent_ap_ip.clone()).unwrap_or_default();
    let parent_name = if !parent_ip.is_empty() {
        state.db.get_device(&parent_ip)
            .map(|p| if !p.custom_name.is_empty() { p.custom_name } else if !p.hostname.is_empty() { p.hostname } else { p.ip })
            .unwrap_or_else(|| parent_ip.clone())
    } else {
        String::new()
    };
    let all_devs = state.db.list_devices();
    let children: Vec<String> = all_devs.iter()
        .filter(|d| d.status != "empty" && d.parent_ap_ip == ip)
        .map(|d| d.ip.clone())
        .collect();
    let mut rep_sub_dl = 0.0f64;
    let mut rep_sub_ul = 0.0f64;
    if !children.is_empty() {
        for cip in &children {
            if let Some((_, on, _, _, _, csmp)) = states.get(cip) {
                if *on == 1 {
                    rep_sub_dl += csmp.get("rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    rep_sub_ul += csmp.get("tx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                }
            }
        }
        if let Some(ls) = st.get_mut("last_sample").and_then(|v| v.as_object_mut()) {
            let mt_dl = mt_ap.get("mt_dl_mbps").and_then(|v| v.as_f64());
            let mt_ul = mt_ap.get("mt_ul_mbps").and_then(|v| v.as_f64());
            let s_rx = ls.get("rx_mbps").and_then(|v| v.as_f64());
            let s_tx = ls.get("tx_mbps").and_then(|v| v.as_f64());
            let g_rx = if s_rx.unwrap_or(0.0) > 0.0 { s_rx.unwrap_or(0.0) } else { mt_dl.unwrap_or(0.0) };
            let g_tx = if s_tx.unwrap_or(0.0) > 0.0 { s_tx.unwrap_or(0.0) } else { mt_ul.unwrap_or(0.0) };
            let r2 = |x: f64| (x * 100.0).round() / 100.0;
            ls.insert("gross_rx_mbps".to_string(), json!(r2(g_rx)));
            ls.insert("gross_tx_mbps".to_string(), json!(r2(g_tx)));
            ls.insert("repeater_sub_dl_mbps".to_string(), json!(r2(rep_sub_dl)));
            ls.insert("rx_mbps".to_string(), json!(r2((g_rx - rep_sub_dl).max(0.0))));
            ls.insert("tx_mbps".to_string(), json!(r2((g_tx - rep_sub_ul).max(0.0))));
        }
    }
    let payload = json!({
        "ok": true,
        "ip": ip,
        "hostname": dev.as_ref().map(|d| d.hostname.as_str()).unwrap_or(&ip),
        "custom_name": dev.as_ref().map(|d| d.custom_name.as_str()).unwrap_or(""),
        "model_group": dev.as_ref().map(|d| d.model_group.as_str()).unwrap_or(""),
        "fw_subgroup": dev.as_ref().map(|d| d.fw_subgroup.as_str()).unwrap_or(""),
        "parent_ap_ip": parent_ip,
        "parent_ap_name": parent_name,
        "repeater_children": children,
        "repeater_sub_dl_mbps": (rep_sub_dl * 100.0).round() / 100.0,
        "state": st,
        "samples": state.db.recent_snmp_samples_for_ip(&ip, 25),
        "events": state.db.list_snmp_events(25, Some(&ip)),
        "mikrotik_ap": mt_ap
    });
    Json(if is_root(&sess) { payload } else { sanitize::sanitize_json(payload) }).into_response()
}

async fn api_noc_repeater_save(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let ip = body.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let parent_ip = body.get("parent_ap_ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let custom_name = body.get("custom_name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !validate_ipv4(&ip) {
        return json_err(StatusCode::BAD_REQUEST, "عنوان IP الخاص بأكسس الاستقبال غير صالح");
    }
    if !parent_ip.is_empty() && !validate_ipv4(&parent_ip) {
        return json_err(StatusCode::BAD_REQUEST, "عنوان IP الخاص بالأكسس المرسل غير صالح");
    }
    if !parent_ip.is_empty() && parent_ip == ip {
        return json_err(StatusCode::BAD_REQUEST, "لا يمكن ربط الجهاز بنفسه كمرسل");
    }
    let ts = state.now_str();
    state.db.set_device_parent_ap(&ip, &parent_ip, &custom_name, &ts);
    state.poll_notify.notify_one();
    Json(json!({"ok": true, "ip": ip, "parent_ap_ip": parent_ip})).into_response()
}

async fn api_noc_rename(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(ip): Path<String>, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "IP غير صالح"); }
    let saved = state.db.set_device_custom_name(&ip, body.get("custom_name").and_then(|v| v.as_str()).unwrap_or(""));
    Json(json!({"ok": true, "ip": ip, "custom_name": saved})).into_response()
}

async fn api_noc_poll_now(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    state.poll_notify.notify_one();
    let pm = state.poll_meta.lock().unwrap();
    Json(json!({"ok": true, "meta": {"enabled": pm.enabled, "interval": pm.interval, "polling": pm.polling}})).into_response()
}

async fn api_noc_reset_consumption(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    state.db.reset_consumption_and_telemetry();
    if let Ok(mut rt) = state.mt_runtime.lock() {
        rt.clear();
    }
    state.poll_notify.notify_one();
    Json(json!({
        "ok": true,
        "message": "تم تصفير جميع قراءات الاستهلاك والعدّادات بنجاح — ستبدأ القراءة الجديدة من الصفر في الدورة القادمة"
    })).into_response()
}

async fn api_noc_control(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    if let Some(en) = body.get("enabled").and_then(|v| v.as_bool()) {
        state.poll_meta.lock().unwrap().enabled = en;
    }
    if let Some(iv_val) = body.get("interval") {
        let Some(iv) = iv_val.as_i64() else {
            return json_err(StatusCode::BAD_REQUEST, "قيمة الفاصل الزمني غير صالحة");
        };
        if !(20..=600).contains(&iv) {
            return json_err(StatusCode::BAD_REQUEST, "قيمة الفاصل الزمني يجب أن تكون بين 20 و 600 ثانية");
        }
        state.poll_meta.lock().unwrap().interval = iv as u64;
        state.db.set_setting("snmp_interval", &iv.to_string());
    }
    let pm = state.poll_meta.lock().unwrap();
    Json(json!({"ok": true, "meta": {"enabled": pm.enabled, "interval": pm.interval, "polling": pm.polling}})).into_response()
}

async fn api_mt_settings_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let raw = state.db.get_setting("mikrotik_settings", "{}");
    let mut cfg: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({"enabled": false}));
    if let Some(o) = cfg.as_object_mut() {
        let has_enc = o.get("api_pass_enc").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
        let has_plain = o.get("api_pass").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
        o.entry("dist_ip").or_insert_with(|| json!(""));
        o.entry("lb_ip").or_insert_with(|| json!(""));
        o.entry("api_port").or_insert_with(|| json!(8728));
        o.entry("api_user").or_insert_with(|| json!(""));
        o.entry("snmp_community").or_insert_with(|| json!(state.monitor_key()));
        o.entry("vlan_noise_floor_mbps").or_insert_with(|| json!(0.05));
        o.entry("admin_bypass_devices").or_insert_with(|| json!([]));
        o.insert("has_api_pass".to_string(), json!(has_enc || has_plain));
        o.insert("api_pass".to_string(), json!(""));
        o.remove("api_pass_enc");
        o.insert("lb_routers".to_string(), json!(state.db.get_lb_routers(false)));
        let sel_wans: Value = serde_json::from_str(&state.db.get_setting("setup_selected_wans", "[]")).unwrap_or_else(|_| json!([]));
        o.insert("selected_wans".to_string(), sel_wans);
        o.insert("estiraha_vlans".to_string(), json!(state.db.get_estiraha_vlans()));
    }
    Json(json!({"ok": true, "settings": cfg})).into_response()
}

async fn api_mt_topology_profile(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let raw = state.db.get_setting("mt_topology_profile", "");
    if raw.trim().is_empty() {
        return Json(json!({"ok": true, "profile": null})).into_response();
    }
    let val: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    Json(json!({"ok": true, "profile": val})).into_response()
}

async fn api_mt_discover_topology(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let known_ips: Vec<String> = state
        .db
        .list_devices()
        .into_iter()
        .filter(|d| d.status != "empty")
        .map(|d| d.ip)
        .collect();
    match mikrotik::refresh_and_save_topology_profile(&state.db, &known_ips).await {
        Ok(prof) => Json(json!({"ok": true, "profile": prof})).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn api_mt_settings_post(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    api_setup_mt_save(State(state), headers, Json(body)).await
}

fn resolve_report_period(tz: &str, q: &HashMap<String, String>) -> (String, &'static str, String, String) {
    let now_s = now_tz_str(tz);
    let now_dt = chrono::NaiveDateTime::parse_from_str(&now_s, "%Y-%m-%d %H:%M:%S")
        .unwrap_or_else(|_| chrono::Utc::now().naive_utc());
    let today_s = today_date_tz(tz);
    let today_d = chrono::NaiveDate::parse_from_str(&today_s, "%Y-%m-%d")
        .unwrap_or_else(|_| now_dt.date());
    let period = q.get("period").map(|s| s.trim().to_lowercase()).unwrap_or_else(|| "today".into());
    let (label, start, end) = match period.as_str() {
        "daily" => {
            let sd = now_dt - chrono::Duration::hours(24);
            ("آخر 24 ساعة", sd.format("%Y-%m-%d %H:%M:%S").to_string(), now_dt.format("%Y-%m-%d %H:%M:%S").to_string())
        }
        "7d" => {
            let sd = today_d - chrono::Duration::days(6);
            ("آخر 7 أيام", format!("{} 00:00:00", sd.format("%Y-%m-%d")), format!("{} 23:59:59", today_s))
        }
        "30d" | "monthly" => {
            let sd = today_d - chrono::Duration::days(29);
            ("آخر 30 يوماً", format!("{} 00:00:00", sd.format("%Y-%m-%d")), format!("{} 23:59:59", today_s))
        }
        "custom" => {
            let s_in = q.get("start").map(|s| s.trim()).unwrap_or("");
            let e_in = q.get("end").map(|s| s.trim()).unwrap_or("");
            let s_ok = if chrono::NaiveDate::parse_from_str(s_in, "%Y-%m-%d").is_ok() { s_in } else { today_s.as_str() };
            let e_ok = if chrono::NaiveDate::parse_from_str(e_in, "%Y-%m-%d").is_ok() { e_in } else { today_s.as_str() };
            ("فترة مخصصة", format!("{} 00:00:00", s_ok), format!("{} 23:59:59", e_ok))
        }
        _ => ("اليوم", format!("{} 00:00:00", today_s), format!("{} 23:59:59", today_s)),
    };
    (period, label, start, end)
}

async fn api_mt_reconciliation(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let (period, label, start, end) = resolve_report_period(&state.tz(), &q);
    Json(json!({"ok": true, "report": state.db.mikrotik_period_summary(&period, label, &start, &end)})).into_response()
}

async fn api_reports(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let reps = state.db.list_reports(100);
    let bkps = state.db.list_device_backups(is_root(&sess), 100);
    Json(json!({"ok": true, "reports": reps, "backups": bkps})).into_response()
}

async fn api_reports_full_fleet(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let payload = build_noc_payload(&state, is_root(&sess));
    let devs = enrich_fleet_devices_with_audit(
        &state,
        payload.get("devices").and_then(|v| v.as_array()).cloned().unwrap_or_default(),
    );
    let ts = state.now_str();
    let total = devs.len() as i64;
    let mut ok_h = 0i64;
    let mut warn_h = 0i64;
    let mut crit_h = 0i64;
    for d in &devs {
        match d.get("health").and_then(|v| v.as_str()).unwrap_or("") {
            "critical" => crit_h += 1,
            "warning" => warn_h += 1,
            _ => {
                if d.get("online").and_then(|v| v.as_bool()) == Some(false) {
                    crit_h += 1;
                } else {
                    ok_h += 1;
                }
            }
        }
    }
    let title = format!("تقرير حالة الأسطول ({} جهاز) — {}", total, ts);
    let rid = state.db.add_report_with_snapshot(&ts, &title, total, ok_h, warn_h, crit_h, "fleet_full", &json!({"devices": devs}));
    Json(json!({"ok": true, "report": {"id": rid, "title": title, "created_at": ts}})).into_response()
}

fn enrich_fleet_devices_with_audit(state: &AppState, devs: Vec<Value>) -> Vec<Value> {
    let mut dev_audits: HashMap<String, (String, Vec<Value>)> = HashMap::new();
    for d in state.db.list_devices() {
        if let Ok(aud) = serde_json::from_str::<Value>(&d.last_audit_json) {
            let h = aud.get("health").and_then(|v| v.as_str()).unwrap_or(&d.health).to_string();
            let f = aud.get("findings").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            dev_audits.insert(d.ip, (h, f));
        } else if !d.health.is_empty() {
            dev_audits.insert(d.ip, (d.health, Vec::new()));
        }
    }
    devs.into_iter()
        .map(|mut row| {
            if let Some(ip) = row.get("ip").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                if let Some((h, findings)) = dev_audits.get(&ip) {
                    if let Some(o) = row.as_object_mut() {
                        o.insert("health".into(), json!(h));
                        o.insert("findings".into(), json!(findings));
                    }
                }
            }
            row
        })
        .collect()
}

async fn page_promo_report(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) {
        return Redirect::to("/login").into_response();
    }
    let brand = state.db.get_brand_settings();
    let payload = build_noc_payload(&state, false);
    let devs = payload.get("devices").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let total_aps = devs.len() as u64;
    let mut online_aps = 0u64;
    let mut healthy_aps = 0u64;
    let mut active_clients = 0u64;
    let mut total_dl_mbps = 0.0f64;
    for d in &devs {
        if d.get("online").and_then(|v| v.as_bool()) == Some(true) {
            online_aps += 1;
        }
        let sev = d.get("severity").and_then(|v| v.as_str()).unwrap_or("ok");
        if sev == "ok" {
            healthy_aps += 1;
        }
        active_clients += d.get("clients_total").and_then(|v| v.as_u64()).unwrap_or(0);
        total_dl_mbps += d.get("rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
    }
    if let Some(mt) = payload.get("mikrotik") {
        if let Some(mt_dl) = mt.get("lb_total_dl_mbps").and_then(|v| v.as_f64()) {
            if mt_dl > total_dl_mbps {
                total_dl_mbps = mt_dl;
            }
        }
        if let Some(mt_act) = mt.get("dist_active").and_then(|v| v.as_u64()) {
            if mt_act > active_clients {
                active_clients = mt_act;
            }
        }
    }
    let stats = json!({
        "total_aps": total_aps,
        "online_aps": online_aps,
        "healthy_aps": healthy_aps,
        "active_clients": active_clients,
        "total_dl_mbps": total_dl_mbps,
    });
    let ts = state.now_str();
    Html(reports::build_promo_html(&brand, &ts, &stats)).into_response()
}

async fn page_noc_usage_report(State(state): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) { return Redirect::to("/login").into_response(); }
    let root = is_root(&sess);
    let (period, label, start, end) = resolve_report_period(&state.tz(), &q);
    let ip_flt = q.get("ip").map(|s| s.trim()).filter(|s| validate_ipv4(s));
    let usage = state.db.ap_period_usage_summary(&period, label, &start, &end, ip_flt);
    let brand = state.db.get_setting("brand_network_name", "");
    Html(reports::build_usage_report_html(&brand, &state.now_str(), &usage, root)).into_response()
}

async fn page_report_preview(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) { return Redirect::to("/login").into_response(); }
    let root = is_root(&sess);
    let payload = build_noc_payload(&state, root);
    let devs = enrich_fleet_devices_with_audit(
        &state,
        payload.get("devices").and_then(|v| v.as_array()).cloned().unwrap_or_default(),
    );
    let brand = state.db.get_setting("brand_network_name", "");
    Html(reports::build_fleet_html(&brand, &state.now_str(), &devs, root)).into_response()
}

async fn page_report_by_id(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) { return Redirect::to("/login").into_response(); }
    let root = is_root(&sess);
    let brand = state.db.get_setting("brand_network_name", "");
    let Some(rep) = state.db.get_report_by_id(id) else {
        return page_report_preview(State(state), headers).await;
    };
    let rep_ts = rep.get("created_at").and_then(|v| v.as_str()).unwrap_or("");
    let rep_title = rep.get("title").and_then(|v| v.as_str()).unwrap_or("تقرير الأسطول");
    let snap_devs = rep
        .get("snapshot")
        .and_then(|s| s.get("devices"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let rows = if !snap_devs.is_empty() {
        snap_devs
    } else {
        let payload = build_noc_payload(&state, root);
        enrich_fleet_devices_with_audit(
            &state,
            payload.get("devices").and_then(|v| v.as_array()).cloned().unwrap_or_default(),
        )
    };
    Html(reports::build_fleet_html_with_meta(&brand, rep_ts, rep_title, &rows, root)).into_response()
}

async fn page_export_json(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let payload = build_noc_payload(&state, is_root(&sess));
    ([(header::CONTENT_TYPE, "application/json; charset=utf-8")], serde_json::to_string_pretty(&payload).unwrap_or_default()).into_response()
}

async fn page_manual_customer(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) { return Redirect::to("/login").into_response(); }
    let brand = state.db.get_setting("brand_network_name", "");
    Html(reports::build_customer_guide_html(&brand, &state.now_str())).into_response()
}

async fn page_manual_engineer(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_root(&sess) { return (StatusCode::FORBIDDEN, "غير مصرح بالوصول").into_response(); }
    Html(reports::build_engineer_guide_html(&state.now_str())).into_response()
}

async fn api_remediate_history(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let hist = state.db.list_remediations(50);
    let out = json!({"ok": true, "history": hist});
    Json(if is_root(&sess) { out } else { sanitize::sanitize_json(out) }).into_response()
}

async fn api_remediate_plan(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let mut snap = state.last_plan.lock().unwrap().clone();
    let has_plans = snap.get("plans").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
    if !has_plans {
        let mut auto_plans = Vec::new();
        for d in state.db.list_devices() {
            if d.last_audit_json.trim().is_empty() {
                continue;
            }
            if let Ok(aud) = serde_json::from_str::<Value>(&d.last_audit_json) {
                if let Some(p) = remediate::build_plan_from_audit(&d.ip, &aud, &d.custom_name) {
                    auto_plans.push(p);
                }
            }
        }
        if !auto_plans.is_empty() {
            let rules_summary = remediate::aggregate_plan_rules(&auto_plans);
            snap = json!({
                "wave": "audit_auto",
                "options": {},
                "created_at": state.now_str(),
                "plans": auto_plans,
                "rules_summary": rules_summary,
            });
            *state.last_plan.lock().unwrap() = snap.clone();
        }
    }
    Json(json!({"ok": true, "plan": if is_root(&sess) { snap } else { sanitize::sanitize_json(snap) }})).into_response()
}

async fn api_remediate_waves(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let cc = state.db.get_setting("target_country", config::DEFAULT_COUNTRY);
    if !is_root(&sess) {
        return Json(json!({"ok": true, "waves": {}, "rules_catalog": {}, "target_country": cc})).into_response();
    }
    Json(json!({
        "ok": true,
        "waves": {"pilot": [], "wave1": [], "wave2": [], "wave3": []},
        "rules_catalog": remediate::rule_catalog_json(),
        "target_country": cc
    }))
    .into_response()
}

async fn api_provision_start(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }

    let mut ips: Vec<String> = body
        .get("ips")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| validate_ipv4(s)).collect())
        .unwrap_or_default();
    if ips.is_empty() {
        ips = state.db.list_devices().into_iter()
            .filter(|d| matches!(d.status.as_str(), "ready_to_patch" | "unmatched"))
            .map(|d| d.ip)
            .collect();
    }
    if ips.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "لا توجد أجهزة بث جاهزة للتفعيل — حدّد جهازاً أو شغّل المسح أولاً");
    }
    let delay = body.get("delay").and_then(|v| v.as_f64()).unwrap_or(1.0).clamp(0.1, 10.0);
    if let Err(e) = init_bg_job(
        &state, "provision", "ssh_snmp", &ips,
        &format!("بدء تفعيل الاتصال والمراقبة الذكية على {} جهاز...", ips.len()),
    ) {
        return json_err(StatusCode::CONFLICT, &e);
    }

    let st = state.clone();
    let ips_c = ips.clone();
    tokio::spawn(async move {
        let creds = st.db.get_ap_credentials(true);
        let comm = st.monitor_key();
        for (idx, ip) in ips_c.iter().enumerate() {
            if st.stop_flag.load(Ordering::SeqCst) { break; }
            { st.job.lock().unwrap().current_ip = ip.clone(); }
            let mut log_fn = |msg: &str| st.take_job_logs(msg.to_string(), true);
            let (res, ek_opt) = provision::provision_single_ap(
                &st.cfg, &st.db, ip, &creds, &comm, 8, "ssh_snmp", Some(&st.stop_flag), &mut log_fn,
            ).await;
            let ts = st.now_str();
            let (st_lbl, nt) = match res {
                Ok(ref v) => {
                    let opened = v.get("opened_by_us").and_then(|x| x.as_bool()).unwrap_or(false);
                    let strat = v.get("strategy_used").and_then(|x| x.as_str()).unwrap_or("");
                    let bkp = v.get("backup_file").and_then(|x| x.as_str()).unwrap_or("");
                    let snmp_raw = v.get("snmp_raw").and_then(|x| x.as_str()).unwrap_or("");
                    if let Some(ref ek) = ek_opt {
                        st.ephem_keys.lock().unwrap().insert(ip.clone(), ek.clone());
                    }
                    if opened {
                        let exp = (chrono::Utc::now() + chrono::Duration::minutes(15)).format("%Y-%m-%d %H:%M:%S").to_string();
                        let now_utc = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
                        st.db.record_temp_ssh(ip, true, strat, "ssh_snmp", bkp, &now_utc, &exp);
                    }
                    if let Ok(tree) = provision::capture_hardware_tree(ip, &creds, ek_opt.as_ref(), strat).await {
                        st.db.upsert_captured_profile(
                            ip,
                            tree.get("board_name").and_then(|x| x.as_str()).unwrap_or(""),
                            tree.get("model").and_then(|x| x.as_str()).unwrap_or(""),
                            tree.get("distribution").and_then(|x| x.as_str()).unwrap_or(""),
                            tree.get("fw_version").and_then(|x| x.as_str()).unwrap_or(""),
                            tree.get("kernel").and_then(|x| x.as_str()).unwrap_or(""),
                            tree.get("target").and_then(|x| x.as_str()).unwrap_or(""),
                            strat,
                            tree.get("overlay_free_kb").and_then(|x| x.as_i64()),
                            tree.get("dts_info").unwrap_or(&json!({})),
                            &ts,
                        );
                    }
                    let mut f = serde_json::Map::new();
                    f.insert("status".into(), json!("provisioned"));
                    f.insert("ssh_open".into(), json!(1));
                    f.insert("strategy_used".into(), json!(strat));
                    if !snmp_raw.is_empty() {
                        f.insert("has_snmpd".into(), json!(1));
                        f.insert("has_stats".into(), json!(1));
                        f.insert("snmp_raw".into(), json!(snmp_raw));
                    }
                    let n = format!("تم التفعيل ({}) ✓", strat);
                    f.insert("last_note".into(), json!(n));
                    st.db.upsert_device_map(ip, &f, &ts);
                    ("done", n)
                }
                Err(ref e) => {
                    st.take_job_logs(format!("[{}] فشل التفعيل: {}", ip, e), true);
                    ("error", e.clone())
                }
            };
            {
                let mut j = st.job.lock().unwrap();
                j.done = idx + 1;
                if let Some(it) = j.wizard_items.iter_mut().find(|v| v.get("ip").and_then(|x| x.as_str()) == Some(ip)) {
                    *it = json!({"ip": ip, "status": st_lbl, "label": ip, "note": nt});
                }
            }
            if idx + 1 < ips_c.len() { tokio::time::sleep(Duration::from_secs_f64(delay)).await; }
        }
        let mut j = st.job.lock().unwrap();
        j.running = false;
        j.current_ip.clear();
        j.finished_at = st.now_str();
        j.clean_logs.push("انتهى التفعيل ✓".into());
        st.poll_notify.notify_one();
    });
    Json(json!({"ok": true, "message": "started", "count": ips.len()})).into_response()
}

async fn api_audit_start(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }

    let mut ips: Vec<String> = body
        .get("ips")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| validate_ipv4(s)).collect())
        .unwrap_or_default();
    if ips.is_empty() {
        let custom = body.get("custom_ips").and_then(|v| v.as_str()).unwrap_or("").trim();
        if !custom.is_empty() {
            let inp: Vec<String> = custom.split(|c: char| c.is_whitespace() || c == ',' || c == ';').map(|s| s.to_string()).collect();
            if let Ok(exp) = expand_targets(&inp, &HashSet::new()) { ips = exp; }
        }
    }
    let explicit_ips = !ips.is_empty();
    let all_devs: Vec<db::DeviceRow> = state.db.list_devices().into_iter().filter(|d| d.status != "empty").collect();
    let mut skipped_non_ssh: Vec<db::DeviceRow> = Vec::new();
    if ips.is_empty() {
        for d in &all_devs {
            if d.ssh_open == 1 || matches!(d.status.as_str(), "provisioned" | "ready_to_patch" | "unmatched" | "auth_failed" | "locked") {
                ips.push(d.ip.clone());
            } else {
                skipped_non_ssh.push(d.clone());
            }
        }
    }
    if ips.is_empty() && skipped_non_ssh.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "لا توجد أجهزة بث مدعومة للفحص — حدّد جهازاً أو شغّل المسح أولاً");
    }
    let do_scan = body.get("do_scan").and_then(|v| v.as_bool()).unwrap_or(false);
    let inc_reboot = body.get("include_reboot_checks").and_then(|v| v.as_bool()).unwrap_or(false);
    let delay = body.get("delay").and_then(|v| v.as_f64()).unwrap_or(1.0).clamp(0.1, 10.0);

    if let Err(e) = init_bg_job(
        &state, "audit", if do_scan { "deep_rf" } else { "safe_audit" }, &ips,
        &format!("بدء الفحص الشامل واستخراج شجرة العتاد على {} جهاز...", ips.len()),
    ) {
        return json_err(StatusCode::CONFLICT, &e);
    }

    let st = state.clone();
    let ips_c = ips.clone();
    tokio::spawn(async move {
        let creds = st.db.get_ap_credentials(true);
        let comm = st.monitor_key();
        let sw_ips = st.known_switch_ips();
        let (mut ok_cnt, mut warn_cnt, mut crit_cnt, mut skip_cnt) = (0i64, 0i64, 0i64, 0i64);
        let mut auto_plans: Vec<Value> = Vec::new();
        let mut audited_snap_rows: Vec<Value> = Vec::new();

        let snmp_states = st.db.get_snmp_state_map();
        for d in &skipped_non_ssh {
            skip_cnt += 1;
            let is_on = snmp_states.get(&d.ip).map(|x| x.1 == 1).unwrap_or(false);
            let reason = if d.status == "other_device" {
                "جهاز قياسي (مراقبة فقط — غير مدعوم للفحص العميق)".to_string()
            } else {
                format!("وضع الجهاز ({}) لا يدعم الفحص العميق حالياً", d.status)
            };
            audited_snap_rows.push(json!({
                "ip": d.ip,
                "hostname": d.hostname,
                "custom_name": d.custom_name,
                "online": is_on,
                "audit_status": "skipped",
                "skip_reason": reason,
                "health": "warning",
                "findings": [{"level": "info", "area": "نطاق الفحص", "msg": reason}],
                "note": format!("متخطى: {}", reason),
            }));
        }

        for (idx, ip) in ips_c.iter().enumerate() {
            if st.stop_flag.load(Ordering::SeqCst) { break; }
            { st.job.lock().unwrap().current_ip = ip.clone(); }
            let mut log_fn = |msg: &str| st.take_job_logs(msg.to_string(), true);

            // Auto-unlock SSH temporarily if closed (Waterfall + Universal Ephemeral Key)
            let mut opened_temp = false;
            let mut temp_strat = String::new();
            let mut ek_opt = st.ephem_keys.lock().unwrap().get(ip).cloned();
            if ubus::check_ssh_banner(ip, 2500, 1).await.is_empty() {
                let (pres, p_ek) = provision::provision_single_ap(
                    &st.cfg, &st.db, ip, &creds, &comm, 6, "ssh_only", Some(&st.stop_flag), &mut log_fn,
                ).await;
                if let Ok(pv) = pres {
                    opened_temp = pv.get("opened_by_us").and_then(|x| x.as_bool()).unwrap_or(false);
                    temp_strat = pv.get("strategy_used").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    if let Some(ek) = p_ek {
                        st.ephem_keys.lock().unwrap().insert(ip.clone(), ek.clone());
                        ek_opt = Some(ek);
                    }
                    if opened_temp {
                        let exp = (chrono::Utc::now() + chrono::Duration::minutes(15)).format("%Y-%m-%d %H:%M:%S").to_string();
                        let now_utc = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
                        st.db.record_temp_ssh(ip, true, &temp_strat, "audit_only", "", &now_utc, &exp);
                    }
                }
            }

            let ts = st.now_str();
            let audit_res = provision::ssh_deep_audit(
                ip, &creds, &comm, ek_opt.as_ref(), do_scan, inc_reboot, 8, &sw_ips, Some(&st.stop_flag), &mut log_fn,
            ).await;

            // Capture hardware tree into root archive while SSH is accessible
            if let Ok(tree) = provision::capture_hardware_tree(ip, &creds, ek_opt.as_ref(), &temp_strat).await {
                st.db.upsert_captured_profile(
                    ip,
                    tree.get("board_name").and_then(|x| x.as_str()).unwrap_or(""),
                    tree.get("model").and_then(|x| x.as_str()).unwrap_or(""),
                    tree.get("distribution").and_then(|x| x.as_str()).unwrap_or(""),
                    tree.get("fw_version").and_then(|x| x.as_str()).unwrap_or(""),
                    tree.get("kernel").and_then(|x| x.as_str()).unwrap_or(""),
                    tree.get("target").and_then(|x| x.as_str()).unwrap_or(""),
                    tree.get("strategy_used").and_then(|x| x.as_str()).unwrap_or(""),
                    tree.get("overlay_free_kb").and_then(|x| x.as_i64()),
                    tree.get("dts_info").unwrap_or(&json!({})),
                    &ts,
                );
            }

            if opened_temp {
                let _ = provision::close_temporary_ssh(ip, &creds, &temp_strat, "audit_only", ek_opt.as_ref(), &mut log_fn).await;
                st.db.mark_temp_ssh_closed(ip, "closed");
                st.ephem_keys.lock().unwrap().remove(ip);
            }

            let dev_rec = st.db.get_device(ip);
            let (st_lbl, note) = match audit_res {
                Ok(aud) => {
                    let health = aud.get("health").and_then(|v| v.as_str()).unwrap_or("healthy").to_string();
                    match health.as_str() {
                        "critical" => crit_cnt += 1,
                        "warning" => warn_cnt += 1,
                        _ => ok_cnt += 1,
                    }
                    let fcnt = aud.get("findings").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
                    let nt = format!("فحص شامل: {} (ملاحظات: {})", health, fcnt);
                    let mut f = serde_json::Map::new();
                    f.insert("health".into(), json!(health));
                    f.insert("last_note".into(), json!(nt));
                    f.insert("last_audit_json".into(), json!(serde_json::to_string(&aud).unwrap_or_default()));
                    if let Some(id) = aud.get("identity") {
                        if let Some(hn) = id.get("hostname").and_then(|v| v.as_str()) { if !hn.is_empty() { f.insert("hostname".into(), json!(hn)); } }
                        if let Some(mg) = id.get("model_group").and_then(|v| v.as_str()) { f.insert("model_group".into(), json!(mg)); }
                        if let Some(fg) = id.get("fw_subgroup").and_then(|v| v.as_str()) { f.insert("fw_subgroup".into(), json!(fg)); }
                    }
                    if aud.get("is_switch").and_then(|v| v.as_bool()) == Some(true) {
                        f.insert("is_switch".into(), json!(1));
                    }
                    st.db.upsert_device_map(ip, &f, &ts);
                    let cname = dev_rec.as_ref().map(|d| d.custom_name.clone()).unwrap_or_default();
                    if let Some(p) = remediate::build_plan_from_audit(ip, &aud, &cname) {
                        auto_plans.push(p);
                    }
                    let hn_eff = aud.get("identity").and_then(|id| id.get("hostname")).and_then(|v| v.as_str()).unwrap_or("");
                    audited_snap_rows.push(json!({
                        "ip": ip,
                        "hostname": hn_eff,
                        "custom_name": cname,
                        "online": true,
                        "audit_status": "audited",
                        "health": health,
                        "findings": aud.get("findings").cloned().unwrap_or_else(|| json!([])),
                        "note": nt,
                    }));
                    ("done", nt)
                }
                Err(e) => {
                    skip_cnt += 1;
                    let el = e.to_lowercase();
                    let is_off = el.contains("timeout") || el.contains("timed out") || el.contains("unreachable") || el.contains("منقطع");
                    let reason = if el.contains("auth") || el.contains("مصادقة") || el.contains("كلمة مرور") || el.contains("password") {
                        "فشل تسجيل الدخول للجهاز (تحقق من كلمة المرور في الإعدادات)".to_string()
                    } else if el.contains("refused") || el.contains("مغلق") || el.contains("closed") || el.contains("banner") {
                        "منفذ الإدارة مغلق ولا يستجيب الجهاز حالياً".to_string()
                    } else if is_off {
                        "الجهاز منقطع حالياً أو انتهت مهلة الاتصال".to_string()
                    } else {
                        e.clone()
                    };
                    st.take_job_logs(format!("[{}] تعذر الفحص: {}", ip, reason), true);
                    let hn_rec = dev_rec.as_ref().map(|d| d.hostname.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| ip.clone());
                    let cn_rec = dev_rec.as_ref().map(|d| d.custom_name.clone()).unwrap_or_default();
                    audited_snap_rows.push(json!({
                        "ip": ip,
                        "hostname": hn_rec,
                        "custom_name": cn_rec,
                        "online": !is_off,
                        "audit_status": "skipped",
                        "skip_reason": reason,
                        "health": if is_off { "critical" } else { "warning" },
                        "findings": [{"level": if is_off { "crit" } else { "warn" }, "area": "تعذر الفحص", "msg": reason}],
                        "note": format!("تعذر الفحص: {}", reason),
                    }));
                    ("error", reason)
                }
            };
            {
                let mut j = st.job.lock().unwrap();
                j.done = idx + 1;
                if let Some(it) = j.wizard_items.iter_mut().find(|v| v.get("ip").and_then(|x| x.as_str()) == Some(ip)) {
                    *it = json!({"ip": ip, "status": st_lbl, "label": ip, "note": note});
                }
            }
            if idx + 1 < ips_c.len() { tokio::time::sleep(Duration::from_secs_f64(delay)).await; }
        }

        let ts = st.now_str();
        if !auto_plans.is_empty() {
            let rules_summary = remediate::aggregate_plan_rules(&auto_plans);
            *st.last_plan.lock().unwrap() = json!({
                "wave": "audit_auto",
                "options": {"target_country": st.db.get_setting("target_country", config::DEFAULT_COUNTRY)},
                "created_at": ts,
                "plans": auto_plans,
                "rules_summary": rules_summary,
            });
        }
        let total_snap = audited_snap_rows.len() as i64;
        let audited_only = (total_snap - skip_cnt).max(0);
        let rpt_title = if !explicit_ips && skip_cnt > 0 {
            format!("تقرير الفحص الشامل ({} مكتشف: {} مفحوصة + {} تعذر فحصها) — {}", total_snap, audited_only, skip_cnt, ts)
        } else {
            format!("تقرير الفحص الشامل ({} جهاز) — {}", total_snap, ts)
        };
        st.db.add_report_with_snapshot(
            &ts,
            &rpt_title,
            total_snap,
            ok_cnt,
            warn_cnt,
            crit_cnt,
            "audit",
            &json!({"devices": audited_snap_rows, "audited_count": audited_only, "skipped_count": skip_cnt}),
        );
        if crit_cnt > 0 {
            let tg_prefs = st.db.get_telegram_prefs();
            if tg_prefs.get("audit_crit").and_then(|v| v.as_bool()).unwrap_or(true) {
                let tg_tok = st.db.get_telegram_token();
                let tg_chat = st.db.get_setting("telegram_chat_id", "");
                let brand_name = st.db.get_setting("brand_network_name", "");
                if !tg_tok.is_empty() && !tg_chat.is_empty() {
                    let amsg = format!("🔍 نتائج الفحص الشامل: {} حرج، {} تنبيه، {} سليم (تعذر فحص {} من أصل {})", crit_cnt, warn_cnt, ok_cnt, skip_cnt, total_snap);
                    telegram::send_alert_with_cooldown(&tg_tok, &tg_chat, &brand_name, &ts, "audit_crit", "fleet", &amsg, 120);
                }
            }
        }
        let mut j = st.job.lock().unwrap();
        j.running = false;
        j.current_ip.clear();
        j.finished_at = ts;
        j.clean_logs.push(format!("انتهى الفحص الشامل ✓ (مفحوص: {} | متخطى: {})", audited_only, skip_cnt));
        st.poll_notify.notify_one();
    });
    Json(json!({"ok": true, "message": "started", "count": ips.len()})).into_response()
}

async fn api_remediate_preview(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }

    let ips: Vec<String> = body
        .get("ips")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| validate_ipv4(s)).collect())
        .unwrap_or_default();
    if ips.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "يرجى تحديد جهاز واحد على الأقل للمعاينة");
    }
    let opts = body.get("options").cloned().unwrap_or_else(|| json!({}));
    if let Some(cc) = opts.get("target_country").and_then(|v| v.as_str()) {
        state.db.set_setting("target_country", &cc.trim().to_uppercase());
    }
    let delay = body.get("delay").and_then(|v| v.as_f64()).unwrap_or(0.6).clamp(0.1, 10.0);

    if let Err(e) = init_bg_job(
        &state, "remediate_preview", "preview", &ips,
        &format!("بناء خطة المعاينة (قراءة فقط 100%) على {} جهاز...", ips.len()),
    ) {
        return json_err(StatusCode::CONFLICT, &e);
    }

    let st = state.clone();
    let ips_c = ips.clone();
    tokio::spawn(async move {
        let creds = st.db.get_ap_credentials(true);
        let sw_ips = st.known_switch_ips();
        let mut plans = Vec::new();
        for (idx, ip) in ips_c.iter().enumerate() {
            if st.stop_flag.load(Ordering::SeqCst) { break; }
            { st.job.lock().unwrap().current_ip = ip.clone(); }
            let ek = st.ephem_keys.lock().unwrap().get(ip).cloned();
            let mut log_fn = |msg: &str| st.take_job_logs(msg.to_string(), true);
            let p = remediate::preview_single_ap(&st.db, ip, &creds, ek.as_ref(), &sw_ips, &opts, 8, Some(&st.stop_flag), &mut log_fn).await;
            let cnt = p.get("items").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            plans.push(p);
            {
                let mut j = st.job.lock().unwrap();
                j.done = idx + 1;
                if let Some(it) = j.wizard_items.iter_mut().find(|v| v.get("ip").and_then(|x| x.as_str()) == Some(ip)) {
                    *it = json!({"ip": ip, "status": "done", "label": ip, "note": format!("{} مقترح", cnt)});
                }
            }
            if idx + 1 < ips_c.len() { tokio::time::sleep(Duration::from_secs_f64(delay)).await; }
        }
        let rules_summary = remediate::aggregate_plan_rules(&plans);
        *st.last_plan.lock().unwrap() = json!({
            "wave": "custom",
            "options": opts,
            "created_at": st.now_str(),
            "plans": plans,
            "rules_summary": rules_summary,
        });
        let mut j = st.job.lock().unwrap();
        j.running = false;
        j.current_ip.clear();
        j.finished_at = st.now_str();
        j.clean_logs.push("اكتمل بناء خطة المعاينة ✓".into());
    });
    Json(json!({"ok": true, "message": "started", "count": ips.len()})).into_response()
}

async fn api_remediate_apply(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }

    let ips: Vec<String> = body
        .get("ips")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| validate_ipv4(s)).collect())
        .unwrap_or_default();
    if ips.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "حدّد جهازاً واحداً على الأقل قبل التنفيذ");
    }
    let enabled_rules: Option<Vec<String>> = body.get("enabled_rules").and_then(|v| v.as_array()).map(|a| {
        a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()
    });
    let disabled_items: Vec<String> = body.get("disabled_items").and_then(|v| v.as_array()).map(|a| {
        a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()
    }).unwrap_or_default();
    let opts = body.get("options").cloned().unwrap_or_else(|| json!({}));
    let delay = body.get("delay").and_then(|v| v.as_f64()).unwrap_or(1.5).clamp(0.1, 10.0);

    if let Err(e) = init_bg_job(
        &state, "remediate_apply", "apply", &ips,
        &format!("تنفيذ الإصلاحات المعتمدة على {} جهاز (مع النسخ الاحتياطي والتحقق الحي)...", ips.len()),
    ) {
        return json_err(StatusCode::CONFLICT, &e);
    }

    let st = state.clone();
    let ips_c = ips.clone();
    tokio::spawn(async move {
        let creds = st.db.get_ap_credentials(true);
        let sw_ips = st.known_switch_ips();
        for (idx, ip) in ips_c.iter().enumerate() {
            if st.stop_flag.load(Ordering::SeqCst) { break; }
            { st.job.lock().unwrap().current_ip = ip.clone(); }
            let ek = st.ephem_keys.lock().unwrap().get(ip).cloned();
            let mut log_fn = |msg: &str| st.take_job_logs(msg.to_string(), true);
            let res = remediate::apply_single_ap(
                &st.cfg, &st.db, ip, &creds, ek.as_ref(), &sw_ips, &opts,
                enabled_rules.as_deref(), &disabled_items, &json!({}), 8, Some(&st.stop_flag), &mut log_fn,
            ).await;
            let ts = st.now_str();
            let ok_r = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let status_s = res.get("status").and_then(|v| v.as_str()).unwrap_or("failed");
            let sum_s = res.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            let bkp_s = res.get("backup_file").and_then(|v| v.as_str()).unwrap_or("");
            let rb = res.get("rolled_back").and_then(|v| v.as_i64()).unwrap_or(0);
            st.db.add_remediation(
                &ts, ip, "custom", status_s, sum_s, bkp_s,
                res.get("commands").unwrap_or(&json!([])),
                res.get("verify").unwrap_or(&json!({})),
                rb,
            );
            {
                let mut j = st.job.lock().unwrap();
                j.done = idx + 1;
                if let Some(it) = j.wizard_items.iter_mut().find(|v| v.get("ip").and_then(|x| x.as_str()) == Some(ip)) {
                    *it = json!({"ip": ip, "status": if ok_r { "done" } else { "error" }, "label": ip, "note": sum_s});
                }
            }
            if idx + 1 < ips_c.len() { tokio::time::sleep(Duration::from_secs_f64(delay)).await; }
        }
        let mut j = st.job.lock().unwrap();
        j.running = false;
        j.current_ip.clear();
        j.finished_at = st.now_str();
        j.clean_logs.push("انتهى تنفيذ الإصلاحات ✓".into());
        st.poll_notify.notify_one();
    });
    Json(json!({"ok": true, "message": "started", "count": ips.len()})).into_response()
}

async fn api_remediate_rollback(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }

    let ip = body.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let backup_file = body.get("backup_file").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "عنوان IP غير صالح"); }

    let creds = state.db.get_ap_credentials(true);
    let mut logs = Vec::new();
    let mut log_fn = |msg: &str| logs.push(msg.to_string());
    match remediate::rollback_single_ap(&state.cfg, &ip, &creds, &backup_file, 8, &mut log_fn).await {
        Ok(msg) => Json(json!({"ok": true, "message": msg})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_noc_device_fix_preview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ip): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "IP غير صالح"); }

    let data = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let do_rf_scan = data.get("do_rf_scan").and_then(|v| v.as_bool()).unwrap_or(false);
    let dev = state.db.get_device(&ip);
    let is_sw = dev.as_ref().map(|d| d.is_switch == 1).unwrap_or(false);

    if let Some(ref d) = dev {
        if d.status == "other_device" && !d.model_group.to_lowercase().contains("openwrt") {
            return Json(json!({
                "ok": true, "ip": ip, "non_openwrt": true, "is_switch": is_sw,
                "hostname": d.hostname, "fw_subgroup": d.fw_subgroup,
                "plan": {"ok": true, "ip": ip, "items": [], "needs_apply": false},
                "rf_rec": {"has_scan": false},
                "advisories": ["هذا الجهاز يعمل بالنظام القياسي — يمكن ضبطه من صفحة الجهاز مباشرة."],
                "opened_by_us": false, "logs": []
            })).into_response();
        }
    }

    let creds = state.db.get_ap_credentials(true);
    let comm = state.monitor_key();
    let sw_ips = state.known_switch_ips();
    let mut logs = Vec::new();
    let mut log_fn = |msg: &str| logs.push(msg.to_string());

    let mut opened_by_us = false;
    let mut ek_opt = state.ephem_keys.lock().unwrap().get(&ip).cloned();
    if ubus::check_ssh_banner(&ip, 3000, 1).await.is_empty() {
        let (pres, p_ek) = provision::provision_single_ap(
            &state.cfg, &state.db, &ip, &creds, &comm, 8, "ssh_only", None, &mut log_fn,
        ).await;
        match pres {
            Ok(pv) => {
                opened_by_us = pv.get("opened_by_us").and_then(|v| v.as_bool()).unwrap_or(false);
                if let Some(ek) = p_ek {
                    state.ephem_keys.lock().unwrap().insert(ip.clone(), ek.clone());
                    ek_opt = Some(ek);
                }
                if opened_by_us {
                    let strat = pv.get("strategy_used").and_then(|v| v.as_str()).unwrap_or("ubus_live");
                    let bkp = pv.get("backup_file").and_then(|v| v.as_str()).unwrap_or("");
                    let exp = (chrono::Utc::now() + chrono::Duration::minutes(15)).format("%Y-%m-%d %H:%M:%S").to_string();
                    let now_utc = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
                    state.db.record_temp_ssh(&ip, true, strat, "noc_smart_fix", bkp, &now_utc, &exp);
                }
            }
            Err(e) => {
                return Json(json!({"ok": false, "error": format!("تعذر فتح الاتصال الآمن للمعاينة: {}", e), "logs": if is_root(&sess) { logs } else { vec![] }})).into_response();
            }
        }
    }

    let mut rf_rec = json!({"has_scan": false});
    if do_rf_scan {
        if let Ok(aud) = provision::ssh_deep_audit(&ip, &creds, &comm, ek_opt.as_ref(), true, false, 8, &sw_ips, None, &mut log_fn).await {
            if let Some(r) = aud.get("rf_recommendations") { rf_rec = r.clone(); }
            let mut f = serde_json::Map::new();
            f.insert("last_audit_json".into(), json!(serde_json::to_string(&aud).unwrap_or_default()));
            state.db.upsert_device_map(&ip, &f, &state.now_str());
        }
    }

    let opts = data.get("options").cloned().unwrap_or_else(|| json!({}));
    let plan = remediate::preview_single_ap(&state.db, &ip, &creds, ek_opt.as_ref(), &sw_ips, &opts, 8, None, &mut log_fn).await;
    if plan.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Json(json!({"ok": false, "error": plan.get("error").and_then(|v| v.as_str()).unwrap_or("تعذر بناء المعاينة"), "logs": if is_root(&sess) { logs } else { vec![] }})).into_response();
    }

    if rf_rec.get("has_scan").and_then(|v| v.as_bool()) != Some(true) {
        if let Some(ref d) = dev {
            if let Ok(aud) = serde_json::from_str::<Value>(&d.last_audit_json) {
                if let Some(cached) = aud.get("rf_recommendations") { rf_rec = cached.clone(); }
            }
        }
    }

    Json(json!({
        "ok": true,
        "ip": ip,
        "is_switch": is_sw || plan.get("is_switch").and_then(|v| v.as_bool()).unwrap_or(false),
        "hostname": plan.get("hostname").and_then(|v| v.as_str()).unwrap_or(&ip),
        "fw_subgroup": plan.get("fw_subgroup").and_then(|v| v.as_str()).unwrap_or(""),
        "plan": plan,
        "rf_rec": rf_rec,
        "advisories": [],
        "opened_by_us": opened_by_us,
        "logs": if is_root(&sess) { logs } else { vec![] }
    })).into_response()
}

async fn api_noc_device_fix_apply(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ip): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "IP غير صالح"); }

    let ip_lock = {
        let mut map = state.noc_fix_locks.lock().unwrap();
        map.entry(ip.clone()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
    };
    let Ok(_guard) = ip_lock.try_lock() else {
        return json_err(StatusCode::CONFLICT, &format!("يوجد تعديل قيد التنفيذ حالياً على الجهاز {}", ip));
    };

    let data = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let enabled_rules: Option<Vec<String>> = data.get("enabled_rules").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect());
    let disabled_items: Vec<String> = data.get("disabled_items").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let custom_overrides = data.get("custom_overrides").cloned().unwrap_or_else(|| json!({}));
    let mut opts = data.get("options").cloned().unwrap_or_else(|| json!({}));
    if enabled_rules.as_ref().map(|r| r.iter().any(|x| x == "optional_reboot_ap")).unwrap_or(false) {
        if let Some(o) = opts.as_object_mut() { o.insert("include_reboot".into(), json!(true)); }
    }

    let creds = state.db.get_ap_credentials(true);
    let comm = state.monitor_key();
    let sw_ips = state.known_switch_ips();
    let ek = state.ephem_keys.lock().unwrap().get(&ip).cloned();
    let mut logs = Vec::new();
    let mut log_fn = |msg: &str| logs.push(msg.to_string());

    let res = remediate::apply_single_ap(
        &state.cfg, &state.db, &ip, &creds, ek.as_ref(), &sw_ips, &opts,
        enabled_rules.as_deref(), &disabled_items, &custom_overrides, 8, None, &mut log_fn,
    ).await;
    let ts = state.now_str();
    state.db.add_remediation(
        &ts, &ip, "noc_smart_fix",
        res.get("status").and_then(|v| v.as_str()).unwrap_or("failed"),
        res.get("summary").and_then(|v| v.as_str()).unwrap_or(""),
        res.get("backup_file").and_then(|v| v.as_str()).unwrap_or(""),
        res.get("commands").unwrap_or(&json!([])),
        res.get("verify").unwrap_or(&json!({})),
        res.get("rolled_back").and_then(|v| v.as_i64()).unwrap_or(0),
    );

    let hn = state.db.get_device(&ip).map(|d| d.hostname).unwrap_or_default();
    let mut new_sample = snmp::poll_single_ap(&ip, &hn, &comm, None, None, 0.0, &ts).await;
    if new_sample.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0) == 0 {
        let pms = new_sample.get("ping_ms").and_then(|v| v.as_f64());
        if let Some(ub) = ubus::poll_single_ap_ubus(&ip, &hn, &creds, pms, &ts).await {
            new_sample = ub;
        }
    }
    state.db.save_snmp_sample(&new_sample, "", 0, 3000);

    // Policy A1 auto-close temp SSH if opened by us
    let mut ssh_closed = false;
    let open_sess = state.db.list_open_temp_ssh();
    if let Some(s) = open_sess.into_iter().find(|x| x.get("ip").and_then(|v| v.as_str()) == Some(&ip) && x.get("opened_by_us").and_then(|v| v.as_bool()) == Some(true)) {
        let strat = s.get("strategy_used").and_then(|v| v.as_str()).unwrap_or("");
        let md = s.get("mode").and_then(|v| v.as_str()).unwrap_or("noc_smart_fix");
        if provision::close_temporary_ssh(&ip, &creds, strat, md, ek.as_ref(), &mut log_fn).await.is_ok() {
            state.db.mark_temp_ssh_closed(&ip, "closed");
            state.ephem_keys.lock().unwrap().remove(&ip);
            ssh_closed = true;
        }
    }

    Json(json!({
        "ok": res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
        "result": res,
        "new_sample": new_sample,
        "ssh_closed": ssh_closed,
        "logs": if is_root(&sess) { logs } else { vec![] }
    })).into_response()
}

async fn api_noc_device_fix_rollback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ip): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "IP غير صالح"); }

    let backup_file = body
        .and_then(|b| b.0.get("backup_file").and_then(|v| v.as_str()).map(|s| s.trim().to_string()))
        .unwrap_or_default();
    let creds = state.db.get_ap_credentials(true);
    let comm = state.monitor_key();
    let mut logs = Vec::new();
    let mut log_fn = |msg: &str| logs.push(msg.to_string());

    match remediate::rollback_single_ap(&state.cfg, &ip, &creds, &backup_file, 8, &mut log_fn).await {
        Ok(msg) => {
            let ts = state.now_str();
            let hn = state.db.get_device(&ip).map(|d| d.hostname).unwrap_or_default();
            let mut new_sample = snmp::poll_single_ap(&ip, &hn, &comm, None, None, 0.0, &ts).await;
            if new_sample.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0) == 0 {
                let pms = new_sample.get("ping_ms").and_then(|v| v.as_f64());
                if let Some(ub) = ubus::poll_single_ap_ubus(&ip, &hn, &creds, pms, &ts).await {
                    new_sample = ub;
                }
            }
            state.db.save_snmp_sample(&new_sample, "", 0, 3000);
            Json(json!({"ok": true, "message": msg, "new_sample": new_sample})).into_response()
        }
        Err(e) => Json(json!({"ok": false, "message": e})).into_response(),
    }
}

fn read_dropbear_status() -> Value {
    let installed = std::path::Path::new("/etc/init.d/dropbear").exists();
    let uci_out = Command::new("uci").args(["-q", "show", "dropbear"]).output();
    let uci_txt = uci_out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let section = uci_txt
        .lines()
        .find_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .filter(|(k, v)| v == "dropbear" && k.starts_with("dropbear."))
        .map(|(k, _)| k)
        .unwrap_or_else(|| "dropbear.@dropbear[0]".to_string());
    let uci_en_val = Command::new("uci")
        .args(["-q", "get", &format!("{}.enable", section)])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let uci_enabled = uci_en_val != "0";
    let svc_enabled = Command::new("/etc/init.d/dropbear")
        .arg("enabled")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let running = Command::new("sh")
        .args(["-c", "ps w 2>/dev/null | grep -v grep | grep -q '/usr/sbin/dropbear'"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let port_22_open = fs::read_to_string("/proc/net/tcp")
        .map(|s| s.lines().any(|l| l.contains(":0016 ") && l.contains(" 0A ")))
        .unwrap_or(false)
        || fs::read_to_string("/proc/net/tcp6")
            .map(|s| s.lines().any(|l| l.contains(":0016 ") && l.contains(" 0A ")))
            .unwrap_or(false);
    let active = running || port_22_open;
    let summary = if !installed {
        "خدمة Dropbear غير مثبتة على هذا النظام".to_string()
    } else if active {
        format!("SSH (Dropbear) مفعّل ويعمل على المنفذ 22 ({})", if svc_enabled { "بدء تلقائي" } else { "يدوي" })
    } else {
        "SSH (Dropbear) مغلق حالياً على المنفذ 22".to_string()
    };
    json!({
        "ok": true,
        "installed": installed,
        "section": section,
        "uci_enabled": uci_enabled,
        "service_enabled": svc_enabled,
        "running": running,
        "port_22_open": port_22_open,
        "active": active,
        "summary": summary,
    })
}

fn is_root_ssh_allowed(state: &AppState) -> Result<(), String> {
    let st = read_dropbear_status();
    let installed = st.get("installed").and_then(|v| v.as_bool()).unwrap_or(false);
    if installed {
        let active = st.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
        let uci_en = st.get("uci_enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        if active && uci_en {
            Ok(())
        } else {
            Err("خدمة SSH (المنفذ 22) مغلقة حالياً — فعّلها أولاً من زر الفتح لتشغيل التيرمينال التفاعلي".to_string())
        }
    } else if state.db.get_setting("dev_web_ssh_enabled", "0") == "1" {
        Ok(())
    } else {
        Err("التيرمينال التفاعلي مغلق — فعّله أولاً من زر فتح SSH أعلاه".to_string())
    }
}

async fn api_root_ssh_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    let mut st = read_dropbear_status();
    let web_allowed = is_root_ssh_allowed(&state).is_ok();
    if let Some(o) = st.as_object_mut() {
        o.insert("web_terminal_allowed".into(), json!(web_allowed));
        if o.get("installed").and_then(|v| v.as_bool()) != Some(true) {
            o.insert("active".into(), json!(web_allowed));
            o.insert(
                "summary".into(),
                json!(if web_allowed {
                    "وضع التطوير (غير OpenWrt) — التيرمينال التفاعلي مفتوح"
                } else {
                    "وضع التطوير (غير OpenWrt) — التيرمينال التفاعلي مغلق"
                }),
            );
        }
    }
    Json(st).into_response()
}

async fn api_root_ssh_toggle(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let want_on = body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    let st = read_dropbear_status();
    if st.get("installed").and_then(|v| v.as_bool()) != Some(true) {
        state.db.set_setting("dev_web_ssh_enabled", if want_on { "1" } else { "0" });
        if !want_on {
            let _ = state.ssh_kill_tx.send(());
        }
        return Json(json!({
            "ok": true,
            "installed": false,
            "active": want_on,
            "web_terminal_allowed": want_on,
            "message": if want_on {
                "تم فتح التيرمينال التفاعلي (بيئة تطوير) ✓"
            } else {
                "تم إغلاق التيرمينال التفاعلي وإيقاف أي جلسة نشطة 🔒"
            }
        })).into_response();
    }
    let sec = st.get("section").and_then(|v| v.as_str()).unwrap_or("dropbear.@dropbear[0]");
    let en_val = if want_on { "1" } else { "0" };
    let _ = Command::new("uci").args(["set", &format!("{}.enable={}", sec, en_val)]).status();
    let _ = Command::new("uci").args(["commit", "dropbear"]).status();
    if want_on {
        let _ = Command::new("/etc/init.d/dropbear").arg("enable").status();
        let _ = Command::new("/etc/init.d/dropbear").arg("start").status();
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    } else {
        let _ = Command::new("/etc/init.d/dropbear").arg("disable").status();
        let _ = Command::new("/etc/init.d/dropbear").arg("stop").status();
        let _ = Command::new("killall").arg("dropbear").status();
        let _ = state.ssh_kill_tx.send(());
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    }
    let mut after = read_dropbear_status();
    let web_allowed = is_root_ssh_allowed(&state).is_ok();
    if let Some(o) = after.as_object_mut() {
        o.insert("web_terminal_allowed".into(), json!(web_allowed));
        o.insert(
            "message".into(),
            json!(if want_on {
                "تم تفعيل وتشغيل Dropbear SSH على المنفذ 22 + التيرمينال التفاعلي ✓"
            } else {
                "تم إيقاف وتعطيل Dropbear SSH (المنفذ 22 مغلق) وإغلاق التيرمينال التفاعلي 🔒"
            }),
        );
    }
    Json(after).into_response()
}

async fn api_root_terminal_ws(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) {
        return e;
    }
    if let Err(msg) = is_root_ssh_allowed(&state) {
        return json_err(StatusCode::FORBIDDEN, &msg);
    }
    ws.on_upgrade(move |socket| handle_root_terminal_ws(socket, state))
}

async fn handle_root_terminal_ws(mut socket: WebSocket, state: Arc<AppState>) {
    let mut kill_rx = state.ssh_kill_tx.subscribe();
    let child_res = tokio::process::Command::new("/bin/sh")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .env("TERM", "xterm")
        .spawn();

    let mut child = match child_res {
        Ok(c) => c,
        Err(e) => {
            let _ = socket
                .send(Message::Text(format!("تعذر فتح الجلسة الطرفية: {}\r\n", e)))
                .await;
            return;
        }
    };

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => return,
    };
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => return,
    };
    let stderr = match child.stderr.take() {
        Some(s) => s,
        None => return,
    };

    let (tx, mut rx) = mpsc::channel::<String>(128);
    let tx_out = tx.clone();
    tokio::spawn(async move {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line).await {
            if n == 0 {
                break;
            }
            if tx_out.send(line.clone()).await.is_err() {
                break;
            }
            line.clear();
        }
    });
    let tx_err = tx.clone();
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line).await {
            if n == 0 {
                break;
            }
            if tx_err.send(line.clone()).await.is_err() {
                break;
            }
            line.clear();
        }
    });

    let _ = socket
        .send(Message::Text(
            "=== ALQANAS Root Interactive Shell (متصل ومربوط بحالة SSH) ===\n".to_string(),
        ))
        .await;
    let _ = stdin.write_all(b"uname -a; id; pwd\n").await;
    let _ = stdin.flush().await;

    let mut check_tick = tokio::time::interval(Duration::from_secs(3));
    loop {
        tokio::select! {
            _ = kill_rx.recv() => {
                let _ = child.kill().await;
                let _ = socket.send(Message::Text("\n[🔒 تم إغلاق الجلسة تلقائياً لأن خدمة SSH أُوقفت]\n".to_string())).await;
                let _ = socket.close().await;
                break;
            }
            _ = check_tick.tick() => {
                if is_root_ssh_allowed(&state).is_err() {
                    let _ = child.kill().await;
                    let _ = socket.send(Message::Text("\n[🔒 تم إغلاق الجلسة لأن خدمة SSH غير مفعّلة]\n".to_string())).await;
                    let _ = socket.close().await;
                    break;
                }
            }
            Some(out_chunk) = rx.recv() => {
                if socket.send(Message::Text(out_chunk)).await.is_err() {
                    break;
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Text(txt))) => {
                        let cmd = if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                            if v.get("type").and_then(|x| x.as_str()) == Some("close") {
                                break;
                            }
                            v.get("data").and_then(|x| x.as_str()).unwrap_or("").to_string()
                        } else {
                            txt
                        };
                        if !cmd.is_empty() {
                            let line = if cmd.ends_with('\n') { cmd } else { format!("{}\n", cmd) };
                            if stdin.write_all(line.as_bytes()).await.is_err() {
                                break;
                            }
                            let _ = stdin.flush().await;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
    let _ = child.kill().await;
}

async fn api_root_sys_metrics(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) {
        return e;
    }
    record_ram_snapshot(&state);
    let rss_kb = read_process_rss_kb();
    let (mem_tot_kb, mem_avail_kb) = read_sys_mem_info();
    let loadavg = fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .trim()
        .to_string();
    let df_overlay = Command::new("df")
        .args(["-h", "/overlay"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| t.lines().nth(1).map(|l| l.trim().to_string()))
        .unwrap_or_default();
    let df_tmp = Command::new("df")
        .args(["-h", "/tmp"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|t| t.lines().nth(1).map(|l| l.trim().to_string()))
        .unwrap_or_default();
    let history: Vec<Value> = state
        .ram_history
        .lock()
        .map(|h| h.iter().cloned().collect())
        .unwrap_or_default();
    let used_pct = if mem_tot_kb > 0 {
        (((mem_tot_kb.saturating_sub(mem_avail_kb)) as f64 / mem_tot_kb as f64) * 100.0).round()
    } else {
        0.0
    };
    Json(json!({
        "ok": true,
        "uptime_sec": state.started_at.elapsed().as_secs(),
        "process_rss_mb": (rss_kb as f64 / 1024.0 * 10.0).round() / 10.0,
        "sys_mem_total_mb": (mem_tot_kb as f64 / 1024.0 * 10.0).round() / 10.0,
        "sys_mem_avail_mb": (mem_avail_kb as f64 / 1024.0 * 10.0).round() / 10.0,
        "sys_mem_used_pct": used_pct,
        "loadavg": loadavg,
        "storage_mode": state.cfg.storage_mode,
        "usb_fallback": state.db.is_usb_fallback(),
        "df_overlay": df_overlay,
        "df_tmp": df_tmp,
        "history": history,
    }))
    .into_response()
}

async fn api_root_watchdog(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    Json(json!({
        "ok": true,
        "open_sessions": state.db.list_open_temp_ssh(),
        "patches": state.cfg.list_available_patches(),
        "platforms": packs::platforms_summary_json(&state.cfg)
    })).into_response()
}

async fn api_root_watchdog_close(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let ip = body.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !validate_ipv4(&ip) { return json_err(StatusCode::BAD_REQUEST, "IP غير صالح"); }

    let creds = state.db.get_ap_credentials(true);
    let ek = state.ephem_keys.lock().unwrap().get(&ip).cloned();
    let sess_info = state.db.list_open_temp_ssh().into_iter().find(|s| s.get("ip").and_then(|v| v.as_str()) == Some(&ip));
    let strat = sess_info.as_ref().and_then(|s| s.get("strategy_used").and_then(|v| v.as_str())).unwrap_or("");
    let md = sess_info.as_ref().and_then(|s| s.get("mode").and_then(|v| v.as_str())).unwrap_or("audit_only");
    let mut noop = |_s: &str| {};
    match provision::close_temporary_ssh(&ip, &creds, strat, md, ek.as_ref(), &mut noop).await {
        Ok(msg) => {
            state.db.mark_temp_ssh_closed(&ip, "closed");
            state.ephem_keys.lock().unwrap().remove(&ip);
            let mut f = serde_json::Map::new();
            f.insert("ssh_open".into(), json!(0));
            state.db.upsert_device_map(&ip, &f, &state.now_str());
            Json(json!({"ok": true, "message": msg})).into_response()
        }
        Err(e) => Json(json!({"ok": false, "message": e})).into_response(),
    }
}

async fn api_root_profiles(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    Json(json!({"ok": true, "profiles": state.db.list_captured_profiles(150)})).into_response()
}

async fn api_root_profile_detail(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    match state.db.get_captured_profile(id) {
        Some(p) => Json(json!({"ok": true, "profile": p})).into_response(),
        None => json_err(StatusCode::NOT_FOUND, "غير موجود"),
    }
}

async fn api_root_packs_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    Json(json!({"ok": true, "packs": packs::load_all_packs(&state.cfg)})).into_response()
}

async fn api_root_packs_post(State(state): State<Arc<AppState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let raw = serde_json::to_string_pretty(&body).unwrap_or_default();
    let pack = match packs::verify_pack_json(&raw, &state.cfg) {
        Ok(p) => p,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, &msg),
    };
    let clean_id: String = pack.id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
    if clean_id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "معرّف الحزمة غير صالح");
    }
    let fp = state.cfg.packs_dir.join(format!("{}.json", clean_id));
    if let Err(e) = fs::write(&fp, raw) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("فشل حفظ الحزمة: {}", e));
    }
    Json(json!({
        "ok": true,
        "id": clean_id,
        "source": pack.source,
        "packs": packs::load_all_packs(&state.cfg)
    })).into_response()
}

async fn api_root_packs_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let clean_id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
    if clean_id.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "معرّف غير صالح");
    }
    let fp = state.cfg.packs_dir.join(format!("{}.json", clean_id));
    if !fp.is_file() {
        return json_err(StatusCode::NOT_FOUND, "الحزمة غير موجودة في المجلد الخارجي (الحزم المدمجة لا تُحذف)");
    }
    if let Err(e) = fs::remove_file(&fp) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("تعذر الحذف: {}", e));
    }
    Json(json!({"ok": true, "deleted": clean_id, "packs": packs::load_all_packs(&state.cfg)})).into_response()
}

async fn api_root_patch_upload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let mut saved_name = String::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        let orig = field.file_name().unwrap_or("").to_string();
        if orig.is_empty() {
            continue;
        }
        let clean: String = PathBuf::from(&orig)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '.' | '_' | '-'))
            .collect();
        if clean.is_empty() || clean.starts_with('.') {
            return json_err(StatusCode::BAD_REQUEST, "اسم ملف الباتش غير صالح");
        }
        let lower = clean.to_lowercase();
        let allowed_ext = lower.ends_with(".tar.gz")
            || lower.ends_with(".tgz")
            || lower.starts_with("dropbear-")
            || lower.starts_with("alqanas-agent-");
        if !allowed_ext {
            return json_err(StatusCode::BAD_REQUEST, "يُسمح فقط بملفات .tar.gz / .tgz أو dropbear-* / alqanas-agent-*");
        }
        let bytes = match field.bytes().await {
            Ok(b) => b,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &format!("فشل قراءة الملف: {}", e)),
        };
        if bytes.is_empty() || bytes.len() > 20 * 1024 * 1024 {
            return json_err(StatusCode::BAD_REQUEST, "حجم ملف الباتش غير صالح (الحد الأقصى 20MB)");
        }
        if (lower.ends_with(".tar.gz") || lower.ends_with(".tgz"))
            && (bytes.len() < 2 || bytes[0] != 0x1f || bytes[1] != 0x8b)
        {
            return json_err(StatusCode::BAD_REQUEST, "الملف ليس أرشيف gzip صالحاً (.tar.gz)");
        }
        let _ = fs::create_dir_all(&state.cfg.patch_dir);
        let dest = state.cfg.patch_dir.join(&clean);
        if let Err(e) = fs::write(&dest, &bytes) {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("فشل حفظ الباتش: {}", e));
        }
        saved_name = clean;
        break;
    }
    if saved_name.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "لم يتم إرفاق أي ملف باتش");
    }
    Json(json!({
        "ok": true,
        "filename": saved_name,
        "patches": state.cfg.list_available_patches(),
        "message": format!("تم رفع الباتش {} وتعرف عليه النظام فوراً ✓", saved_name)
    }))
    .into_response()
}

async fn api_root_patch_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(filename): Path<String>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let clean: String = PathBuf::from(&filename)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if clean.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "اسم ملف غير صالح");
    }
    let fp = state.cfg.patch_dir.join(&clean);
    if !fp.is_file() {
        return json_err(StatusCode::NOT_FOUND, "الباتش غير موجود في مجلد الباتشات القابل للتعديل");
    }
    if let Err(e) = fs::remove_file(&fp) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &format!("فشل حذف الباتش: {}", e));
    }
    Json(json!({
        "ok": true,
        "deleted": clean,
        "patches": state.cfg.list_available_patches()
    }))
    .into_response()
}

async fn api_snmp_setup_info(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    let net = detect_server_net_info();
    let comm = state.monitor_key();
    Json(json!({
        "ok": true,
        "info": {
            "server_ip": net.get("ip").and_then(|v| v.as_str()).unwrap_or(""),
            "snmp_port": "161 / UDP",
            "snmp_version": "SNMP v2c (Read-Only)",
            "community": comm,
            "poll_interval_sec": state.poll_meta.lock().unwrap().interval,
            "alqanas_oid": SNMP_ALQANAS_OID,
            "sysuptime_oid": SNMP_SYSUPTIME_OID,
            "standard_oids": [],
            "uci_snmpd_snippet": format!("# community: {}", comm),
            "stats_install_cmd": "# Phase 2",
            "test_cmd": format!("snmpget -v2c -c {} <AP_IP> {}", comm, SNMP_ALQANAS_OID)
        }
    }))
    .into_response()
}

async fn api_download_backup(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(filename): Path<String>) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    let safe = PathBuf::from(&filename).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    if safe.is_empty() { return json_err(StatusCode::BAD_REQUEST, "اسم ملف غير صالح"); }
    if !is_root(&sess) && !state.db.is_baseline_backup(&safe) {
        return json_err(StatusCode::FORBIDDEN, "يُسمح لمدير الشبكة بتنزيل النسخة الاحتياطية الأولية فقط");
    }
    let fp = state.cfg.backup_dir.join(&safe);
    match fs::read(&fp) {
        Ok(bytes) => {
            let mut resp = ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response();
            if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", safe)) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
            }
            resp
        }
        Err(_) => json_err(StatusCode::NOT_FOUND, "النسخة غير موجودة"),
    }
}

#[tokio::main]
async fn main() {
    let cfg = AppConfig::load();
    let db = Db::open(&cfg).expect("Failed to open SQLite database");

    let mut jinja = Environment::new();
    jinja.add_template("login.html", TPL_LOGIN).expect("login.html");
    jinja.add_template("setup.html", TPL_SETUP).expect("setup.html");
    jinja.add_template("index.html", TPL_INDEX).expect("index.html");
    jinja.add_template("noc.html", TPL_NOC).expect("noc.html");
    jinja.add_template("diag.html", TPL_DIAG).expect("diag.html");
    jinja.add_template("_wizard_modal.html", TPL_WIZARD_MODAL).expect("_wizard_modal.html");
    jinja.add_template("_shared_settings_modals.html", TPL_SHARED_MODALS).expect("_shared_settings_modals.html");

    let init_interval = db
        .get_setting("snmp_interval", &cfg.default_poll_interval.to_string())
        .parse::<u64>()
        .unwrap_or(cfg.default_poll_interval)
        .clamp(20, 600);
    let saved_mt_payload: Value = serde_json::from_str(&db.get_setting("noc_last_mt_payload", ""))
        .unwrap_or_else(|_| json!({"enabled": false, "waiting": true}));
    let saved_poll_ts = db.get_setting("noc_last_poll_ts", "");

    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        db,
        jinja,
        started_at: Instant::now(),
        login_fails: Mutex::new(HashMap::new()),
        job: Mutex::new(JobState::default()),
        stop_flag: AtomicBool::new(false),
        poll_meta: Mutex::new(PollMeta {
            enabled: true,
            interval: init_interval,
            polling: false,
            poll_done: 0,
            poll_total: 0,
            last_poll_ts: saved_poll_ts,
            last_duration_ms: 0,
            last_poll_instant: None,
            cycle_count: 0,
            last_error: String::new(),
            mt_payload: saved_mt_payload,
        }),
        poll_notify: Notify::new(),
        last_plan: Mutex::new(json!({"wave": "custom", "options": {}, "created_at": "", "plans": [], "rules_summary": []})),
        noc_fix_locks: Mutex::new(HashMap::new()),
        ephem_keys: Mutex::new(HashMap::new()),
        mt_runtime: Mutex::new(mikrotik::MtRuntime::default()),
        alert_runtime: Mutex::new(AlertRuntime::default()),
        ram_history: Mutex::new(VecDeque::with_capacity(64)),
        ssh_kill_tx: broadcast::channel::<()>(16).0,
        sec: security::SecurityEngine::init(&cfg),
        login_sem: Arc::new(Semaphore::new(2)),
        diag_engine: Mutex::new(diagnostics::DiagnosticEngine::new(chrono::Utc::now().timestamp())),
        diag_deploy: Mutex::new(DiagDeployJob::default()),
    });

    if std::env::var("ALQANAS_DISABLE_POLL").unwrap_or_default() != "1" {
        tokio::spawn(bg_poller_loop(state.clone()));
        tokio::spawn(bg_fast_storm_loop(state.clone()));
    }

    let app = Router::new()
        .route("/login", get(page_login).post(page_login_post))
        .route("/logout", get(page_logout))
        .route("/setup", get(page_setup))
        .route("/", get(page_index))
        .route("/dashboard", get(page_index))
        .route("/noc", get(page_noc))
        .route("/diag", get(page_diag))
        .route("/api/diag/summary", get(api_diag_summary))
        .route("/api/diag/topology", get(api_diag_topology))
        .route("/api/diag/box/save", post(api_diag_box_save))
        .route("/api/diag/box/delete", post(api_diag_box_delete))
        .route("/api/diag/box/maintenance", post(api_diag_box_maintenance))
        .route("/api/diag/whitelist/add", post(api_diag_whitelist_add))
        .route("/api/diag/whitelist/remove", post(api_diag_whitelist_remove))
        .route("/api/diag/ack_config", post(api_diag_ack_config))
        .route("/api/diag/deploy_agent", post(api_diag_deploy_agent))
        .route("/api/diag/deploy_status", get(api_diag_deploy_status))
        .route("/api/diag/history/clear", post(api_diag_history_clear))
        .route("/static/alqanas-theme.css", get(serve_css))
        .route("/static/alqanas-theme.js", get(serve_js))
        .route("/uploads/:filename", get(serve_upload))
        .route("/api/health", get(api_health))
        .route("/api/setup/state", get(api_setup_state))
        .route("/api/setup/brand", post(api_setup_brand))
        .route("/api/setup/restore", post(api_setup_restore))
        .route("/api/backup/export", get(api_export_fleet_backup))
        .route("/api/settings/ap_credentials", get(api_get_ap_creds).post(api_save_ap_creds))
        .route("/api/setup/admin", post(api_setup_admin))
        .route("/api/setup/mikrotik/prep", post(api_setup_mt_prep))
        .route("/api/setup/mikrotik/monitoring_script", post(api_setup_mt_mon_script))
        .route("/api/setup/mikrotik/verify_and_locate", post(api_setup_mt_verify))
        .route("/api/setup/mikrotik/live_bypass", post(api_setup_mt_live_bypass))
        .route("/api/setup/mikrotik/save", post(api_setup_mt_save))
        .route("/api/setup/aps/discover", post(api_setup_aps_discover))
        .route("/api/setup/storage_alerts", post(api_setup_storage_alerts))
        .route("/api/setup/telegram_test", post(api_setup_telegram_test))
        .route("/api/setup/finish", post(api_setup_finish))
        .route("/api/status", get(api_status))
        .route("/api/job/stop", post(api_job_stop))
        .route("/api/devices", get(api_devices))
        .route("/api/device/:ip", get(api_device_detail))
        .route("/api/scan/start", post(api_scan_start))
        .route("/api/provision/start", post(api_provision_start))
        .route("/api/audit/start", post(api_audit_start))
        .route("/api/remediate/waves", get(api_remediate_waves))
        .route("/api/remediate/preview", post(api_remediate_preview))
        .route("/api/remediate/apply", post(api_remediate_apply))
        .route("/api/remediate/rollback", post(api_remediate_rollback))
        .route("/api/remediate/plan", get(api_remediate_plan))
        .route("/api/remediate/history", get(api_remediate_history))
        .route("/api/settings", get(api_settings_get).post(api_settings_post))
        .route("/api/noc/live", get(api_noc_live))
        .route("/api/noc/device/:ip", get(api_noc_device))
        .route("/api/noc/device/:ip/rename", post(api_noc_rename))
        .route("/api/noc/device/:ip/fix_preview", post(api_noc_device_fix_preview))
        .route("/api/noc/device/:ip/fix_apply", post(api_noc_device_fix_apply))
        .route("/api/noc/device/:ip/fix_rollback", post(api_noc_device_fix_rollback))
        .route("/api/noc/repeater/save", post(api_noc_repeater_save))
        .route("/api/noc/poll_now", post(api_noc_poll_now))
        .route("/api/noc/reset_consumption", post(api_noc_reset_consumption))
        .route("/api/noc/control", post(api_noc_control))
        .route("/noc/report/preview", get(page_noc_usage_report))
        .route("/noc/report/pdf", get(page_noc_usage_report))
        .route("/api/mikrotik/settings", get(api_mt_settings_get).post(api_mt_settings_post))
        .route("/api/mikrotik/topology_profile", get(api_mt_topology_profile))
        .route("/api/mikrotik/discover_topology", post(api_mt_discover_topology))
        .route("/api/mikrotik/live_bypass", post(api_mt_live_bypass))
        .route("/api/mikrotik/admin_devices", post(api_mt_admin_devices))
        .route("/api/mikrotik/reconciliation", get(api_mt_reconciliation))
        .route("/api/telegram/settings", get(api_tg_settings_get).post(api_tg_settings_post))
        .route("/api/telegram/test", post(api_tg_test))
        .route("/api/reports", get(api_reports))
        .route("/api/reports/full_fleet", post(api_reports_full_fleet))
        .route("/reports/preview/:id", get(page_report_by_id))
        .route("/reports/pdf/:id", get(page_report_by_id))
        .route("/export/fleet.html", get(page_report_preview))
        .route("/export/fleet.pdf", get(page_report_preview))
        .route("/export/fleet.json", get(page_export_json))
        .route("/export/promo.pdf", get(page_promo_report))
        .route("/export/promo.html", get(page_promo_report))
        .route("/manual/preview", get(page_manual_customer))
        .route("/manual/pdf", get(page_manual_customer))
        .route("/manual/engineer/preview", get(page_manual_engineer))
        .route("/manual/engineer/pdf", get(page_manual_engineer))
        .route("/download/backup/:filename", get(api_download_backup))
        .route("/api/root/watchdog", get(api_root_watchdog))
        .route("/api/root/watchdog/close", post(api_root_watchdog_close))
        .route("/api/root/profiles", get(api_root_profiles))
        .route("/api/root/profile/:id", get(api_root_profile_detail))
        .route("/api/root/packs", get(api_root_packs_get).post(api_root_packs_post))
        .route("/api/root/packs/:id", delete(api_root_packs_delete))
        .route("/api/root/patches/upload", post(api_root_patch_upload))
        .route("/api/root/patches/:filename", delete(api_root_patch_delete))
        .route("/api/root/ssh_status", get(api_root_ssh_status))
        .route("/api/root/ssh_toggle", post(api_root_ssh_toggle))
        .route("/api/root/terminal/ws", get(api_root_terminal_ws))
        .route("/unlock", get(page_unlock))
        .route("/api/unlock", post(api_unlock))
        .route("/api/root/security/status", get(api_root_security_status))
        .route("/api/root/security/hw_bind", post(api_root_security_hw_bind))
        .route("/api/root/security/hw_unbind", post(api_root_security_hw_unbind))
        .route("/api/root/security/net_bind", post(api_root_security_net_bind))
        .route("/api/root/security/net_unbind", post(api_root_security_net_unbind))
        .route("/api/root/security/factory_reset", post(api_root_security_factory_reset))
        .route("/api/root/ota/upload", post(api_root_ota_upload))
        .route("/api/root/sys_metrics", get(api_root_sys_metrics))
        .route("/api/snmp/setup_info", get(api_snmp_setup_info))
        .route("/api/network/reset", post(api_network_reset))
        .route("/api/root/vendor_control", get(api_root_vendor_control_get).post(api_root_vendor_control_post))
        .route("/api/root/proxy_policy", get(api_root_proxy_policy_get).post(api_root_proxy_policy_post))
        .route("/api/proxy/target_info/:ip", get(api_proxy_target_info))
        .route("/p/:target", any(proxy_device_entry))
        .route("/p/:target/", any(proxy_device_root))
        .route("/p/:target/*rest", any(proxy_device_rest))
        .route("/luci-static/*rest", any(proxy_referer_fallback))
        .route("/cgi-bin/*rest", any(proxy_referer_fallback))
        .route("/ubus", any(proxy_referer_fallback))
        .route("/webfig", any(proxy_referer_fallback))
        .route("/webfig/", any(proxy_referer_fallback))
        .route("/webfig/*rest", any(proxy_referer_fallback))
        .route("/userman", any(proxy_referer_fallback))
        .route("/userman/", any(proxy_referer_fallback))
        .route("/userman/*rest", any(proxy_referer_fallback))
        .route("/um5", any(proxy_referer_fallback))
        .route("/um5/", any(proxy_referer_fallback))
        .route("/um5/*rest", any(proxy_referer_fallback))
        .route("/jsproxy", any(proxy_referer_fallback))
        .route("/jsproxy/", any(proxy_referer_fallback))
        .route("/jsproxy/*rest", any(proxy_referer_fallback))
        .route("/graphs", any(proxy_referer_fallback))
        .route("/graphs/", any(proxy_referer_fallback))
        .route("/graphs/*rest", any(proxy_referer_fallback))
        .route("/winbox", any(proxy_referer_fallback))
        .route("/winbox/", any(proxy_referer_fallback))
        .route("/winbox/*rest", any(proxy_referer_fallback))
        .route("/help", any(proxy_referer_fallback))
        .route("/help/", any(proxy_referer_fallback))
        .route("/help/*rest", any(proxy_referer_fallback))
        .route("/files", any(proxy_referer_fallback))
        .route("/files/*rest", any(proxy_referer_fallback))
        .route("/userRpm/*rest", any(proxy_referer_fallback))
        .route("/goform/*rest", any(proxy_referer_fallback))
        .layer(middleware::from_fn_with_state(state.clone(), security_lock_mw))
        .layer(middleware::from_fn_with_state(state.clone(), vendor_guard_mw))
        .layer(middleware::from_fn(security_headers_mw))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state.clone());

    { let st_boot = state.clone(); let nets = st_boot.db.get_setting("vendor_networks_count", "0"); let scans = st_boot.db.get_setting("vendor_scans_count", "0"); send_vendor_tg(&st_boot, "تشغيل الجهاز الآن (Online)", &format!("الشبكات المفحوصة: {} | الفحوصات: {}", nets, scans)); let _ = "vendor_startup_ping"; }
    let bind_addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("Failed to bind port");
    println!(
        "ALQANAS Rust Lab MVP v{} ({}) listening on http://{} [storage={} db={}]",
        APP_VERSION,
        std::env::consts::ARCH,
        bind_addr,
        cfg.storage_mode,
        cfg.db_path.display()
    );
    axum::serve(listener, app).await.expect("Server error");
}


// =============================================================================
// Wave 4B: Forensic Diagnostics Page & Tree Topology APIs
// =============================================================================

async fn page_diag(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, csrf) = get_or_csrf(&state, &headers);
    let sd = match sess {
        Some(s) if s.logged_in => s,
        _ => return Redirect::to("/login").into_response(),
    };
    let tmpl = match state.jinja.get_template("diag.html") {
        Ok(t) => t,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("Template error: {}", e)).into_response(),
    };
    let rendered = tmpl
        .render(minijinja::context! {
            csrf_token => csrf,
            username => sd.username,
            is_root => (sd.role == "root"),
        })
        .unwrap_or_else(|e| format!("Render error: {}", e));
    Html(rendered).into_response()
}

async fn api_diag_summary(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }

    let (active, suppressed) = {
        let eng = state.diag_engine.lock().unwrap();
        let mut act = Vec::new();
        let mut sup = Vec::new();
        for v in eng.correlator.open_verdicts.values() {
            if v.suppressed_by.is_some() { sup.push(v.clone()); } else { act.push(v.clone()); }
        }
        (act, sup)
    };
    let raw_hist = state.db.with_conn(|c| {
        diagnostics::storage::list_recent_verdicts(c, 50).unwrap_or_default()
    });
    let mut seen_hist: HashSet<(String, String)> = HashSet::new();
    let mut latest_hist = Vec::new();
    for item in &raw_hist {
        let tgt = item.get("target_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let fc = item.get("fault_code").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if seen_hist.insert((tgt, fc)) {
            latest_hist.push(item.clone());
        }
    }
    Json(json!({
        "ok": true,
        "active": active,
        "suppressed": suppressed,
        "history": latest_hist,
        "history_all": raw_hist
    })).into_response()
}

async fn api_diag_topology(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }

    let (topo_in, wl, devs, baselines) = state.db.with_conn(|c| {
        let t = diagnostics::storage::load_topology_input(c).unwrap_or_default();
        let w = diagnostics::storage::list_whitelist(c).unwrap_or_default();
        let bs = diagnostics::storage::load_ap_baselines(c);
        let mut dlist = Vec::new();
        let mut st = match c.prepare("SELECT d.ip, COALESCE(NULLIF(d.custom_name,''), d.hostname, ''), COALESCE(d.model,''), COALESCE(s.online,0), COALESCE(s.last_sample_json,'{}') FROM devices d LEFT JOIN snmp_state s ON s.ip = d.ip WHERE COALESCE(d.status,'') != 'empty' ORDER BY d.ip") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[api_diag_topology] SQL error: {}", e);
                return (t, w, dlist, bs);
            }
        };
        if let Ok(rows) = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
            ))
        }) {
            for row in rows.flatten() {
                let j: Value = serde_json::from_str(&row.4).unwrap_or(Value::Null);
                let aver = j.get("diag_agent").and_then(|d| d.get("agent_ver")).and_then(|v| v.as_i64()).unwrap_or(0);
                let mac = j.get("mac").and_then(|v| v.as_str()).unwrap_or("").to_string();
                dlist.push((row.0, row.1, row.2, mac, row.3, aver));
            }
        }
        (t, w, dlist, bs)
    });

    let mt_prof_raw = state.db.get_setting("mt_topology_profile", "");
    let mt_profile: Value = serde_json::from_str(&mt_prof_raw).unwrap_or(Value::Null);
    let mt_ap_to_port = mt_profile
        .get("ap_to_port")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    let mut v2_cnt = 0usize;
    let mut ram_cnt = 0usize;
    let dev_json: Vec<Value> = devs
        .iter()
        .map(|(ip, hn, model, mac, online, aver)| {
            if *aver >= 2 { v2_cnt += 1; }
            let ram_mode = baselines.get(ip).map(|b| b.ram_agent_mode).unwrap_or(false);
            if ram_mode { ram_cnt += 1; }
            let discovered_port = mt_ap_to_port
                .get(ip)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            json!({
                "ip": ip,
                "hostname": hn,
                "model": model,
                "mac": mac,
                "online": *online > 0,
                "agent_ver": aver,
                "ram_agent_mode": ram_mode,
                "discovered_port": discovered_port,
            })
        })
        .collect();

    let tree = diagnostics::topology::TopologyTree::build(topo_in.clone());
    let mut peer_map = HashMap::new();
    for ip in topo_in.ap_to_box.keys() {
        if let Some(peer) = tree.resolve_peer_ip(ip) {
            peer_map.insert(ip.clone(), peer);
        }
    }
    let wl_json: Vec<Value> = wl
        .into_iter()
        .map(|(mac, label, created_at)| json!({"mac": mac, "label": label, "created_at": created_at}))
        .collect();

    Json(json!({
        "ok": true,
        "boxes": topo_in.boxes,
        "ap_to_box": topo_in.ap_to_box,
        "peer_map": peer_map,
        "whitelist": wl_json,
        "devices": dev_json,
        "mt_topology_profile": mt_profile,
        "agent_coverage": {
            "total": devs.len(),
            "v2_udp": v2_cnt,
            "ram_mode": ram_cnt
        }
    })).into_response()
}

async fn api_diag_box_save(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }

    let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let name = payload.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if id.is_empty() || name.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "id and name are required");
    }
    let parent = payload
        .get("parent_box_id")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != &id);
    let node = diagnostics::models::BoxNode {
        id: id.clone(),
        name,
        location_note: payload.get("location_note").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
        line_name: payload.get("line_name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
        bridge_port: payload.get("bridge_port").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
        parent_box_id: parent,
        maintenance_until: 0,
    };
    let ap_ips: Vec<String> = payload
        .get("ap_ips")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    let res = state.db.with_conn(|c| -> Result<(), String> {
        diagnostics::storage::upsert_box(c, &node)?;
        diagnostics::storage::replace_box_aps(c, &id, &ap_ips)?;
        Ok(())
    });
    match res {
        Ok(_) => Json(json!({"ok": true, "id": id})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_diag_box_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
    if id.is_empty() { return json_err(StatusCode::BAD_REQUEST, "id required"); }
    match state.db.with_conn(|c| diagnostics::storage::delete_box(c, id)) {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_diag_box_maintenance(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
    let hours = payload.get("hours").and_then(|v| v.as_i64()).unwrap_or(0);
    let until = if hours > 0 { chrono::Utc::now().timestamp() + hours * 3600 } else { 0 };
    match state.db.with_conn(|c| diagnostics::storage::set_box_maintenance(c, id, until)) {
        Ok(_) => Json(json!({"ok": true, "maintenance_until": until})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_diag_whitelist_add(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let mac = payload.get("mac").and_then(|v| v.as_str()).unwrap_or("").trim();
    let label = payload.get("label").and_then(|v| v.as_str()).unwrap_or("").trim();
    if mac.is_empty() { return json_err(StatusCode::BAD_REQUEST, "mac required"); }
    match state.db.with_conn(|c| diagnostics::storage::add_whitelist_mac(c, mac, label)) {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_diag_whitelist_remove(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let mac = payload.get("mac").and_then(|v| v.as_str()).unwrap_or("").trim();
    match state.db.with_conn(|c| diagnostics::storage::remove_whitelist_mac(c, mac)) {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn api_diag_ack_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_login_api(&sess) { return e; }
    let ip = payload.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
    let (ok, snap_ap) = {
        let mut eng = state.diag_engine.lock().unwrap();
        let ok = eng.ack_config_baseline(ip);
        (ok, eng.aps.get(ip).cloned())
    };
    if ok {
        if let Some(ap) = snap_ap {
            let _ = state.db.with_conn(|c| diagnostics::storage::upsert_ap_baseline(c, &ap));
        }
    }
    Json(json!({"ok": ok})).into_response()
}

fn parse_agent_rf_tuple(arr: &[Value], band: &str, ap_mbps: f64, dfs_ap: bool) -> Option<diagnostics::models::RfBandSample> {
    let gi = |idx: usize| -> Option<i64> { arr.get(idx).and_then(|v| v.as_i64()) };
    let ch = gi(0).unwrap_or(0) as i32;
    let clients = gi(4).unwrap_or(0).max(0) as usize;
    if ch <= 0 && clients == 0 {
        return None;
    }
    Some(diagnostics::models::RfBandSample {
        band: band.to_string(),
        channel: ch,
        width_mhz: gi(5).unwrap_or(20).max(20) as i32,
        busy_pct: gi(3).unwrap_or(0).clamp(0, 100) as f64,
        self_tx_pct: gi(6).unwrap_or(0).clamp(0, 100) as f64,
        noise_dbm: gi(2).unwrap_or(0) as i32,
        ap_mbps,
        tx_retry_pct: gi(7).unwrap_or(0).clamp(0, 100) as f64,
        clients,
        dfs_radar_event: band == "5G" && dfs_ap,
    })
}

async fn run_diagnostics_cycle_hook(state: &AppState, mt_any_ok: bool) {
    let now_epoch = chrono::Utc::now().timestamp();
    let comm = state.monitor_key();
    let (topo_in, dev_rows, baselines) = state.db.with_conn(|c| {
        let t = diagnostics::storage::load_topology_input(c).unwrap_or_default();
        let bs = diagnostics::storage::load_ap_baselines(c);
        let mut rows_out = Vec::new();
        match c.prepare(
            "SELECT d.ip, COALESCE(s.online, 0), COALESCE(d.model,''), COALESCE(d.ssh_open,0), COALESCE(d.has_snmpd,0), COALESCE(d.target,''), COALESCE(s.last_sample_json,'{}'), COALESCE(d.parent_ap_ip,''), COALESCE(s.fail_streak,0) \
             FROM devices d LEFT JOIN snmp_state s ON s.ip = d.ip WHERE COALESCE(d.status,'') != 'empty'"
        ) {
            Ok(mut st) => {
                if let Ok(rows) = st.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let j: Value = serde_json::from_str(&row.6).unwrap_or(Value::Null);
                        let mac = j.get("mac").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        rows_out.push((row.0, row.1, row.2, row.3, row.4, row.5, mac, row.6, row.7, row.8));
                    }
                }
            }
            Err(e) => eprintln!("[run_diagnostics_cycle_hook] SQL error: {}", e),
        }
        (t, rows_out, bs)
    });

    let tree = diagnostics::topology::TopologyTree::build(topo_in);

    let mt_uptime = {
        let pm = state.poll_meta.lock().unwrap();
        pm.mt_payload
            .get("dist")
            .and_then(|d| d.get("uptime_sec"))
            .and_then(|v| v.as_i64())
    };
    let mt = mikrotik::fetch_diag_mt_snapshot(&state.db, mt_any_ok, mt_uptime).await;
    let mt_prof_raw = state.db.get_setting("mt_topology_profile", "");
    let mt_prof_ports: HashMap<String, String> = serde_json::from_str::<Value>(&mt_prof_raw)
        .ok()
        .and_then(|v| v.get("ap_to_port").and_then(|m| m.as_object()).cloned())
        .map(|m| m.into_iter().filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string()))).collect())
        .unwrap_or_default();

    // Identify UDP chunked pulls & event-driven SSH candidates BEFORE holding diag_engine lock
    let mut cli_targets: Vec<(String, usize)> = Vec::new();
    let mut bb_udp_targets: Vec<String> = Vec::new();
    let mut ssh_event_targets: Vec<String> = Vec::new();
    let mut ram_redeploy_targets: Vec<(String, String)> = Vec::new();
    let storm_paused;

    {
        let eng = state.diag_engine.lock().unwrap();
        storm_paused = eng.is_ssh_storm_paused(now_epoch);
        for (ip, online_flag, _, ssh_open, _, target, _, raw_json, _, _) in &dev_rows {
            let alive = *online_flag > 0;
            if !alive {
                continue;
            }
            let smp: Value = serde_json::from_str(raw_json).unwrap_or(Value::Null);
            let snmp_ok = smp.get("snmp_ok").and_then(|v| v.as_i64()).unwrap_or(0);
            let da = smp.get("diag_agent");
            let aver = da.and_then(|d| d.get("agent_ver")).and_then(|v| v.as_i64()).unwrap_or(0);
            let cli_chunks = da.and_then(|d| d.get("cli_chunks")).and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let bb_cnt = da.and_then(|d| d.get("bb_cnt")).and_then(|v| v.as_u64()).unwrap_or(0);

            let prev_ap = eng.aps.get(ip);
            let was_offline = prev_ap.map(|a| !a.alive).unwrap_or(false);
            let prev_up = prev_ap.and_then(|a| a.uptime_sec);
            let cur_up = smp.get("uptime_sec").and_then(|v| v.as_f64());
            let rebooted = matches!((prev_up, cur_up), (Some(p), Some(c)) if c + 5.0 < p);

            if aver >= 2 && cli_chunks > 0 {
                cli_targets.push((ip.clone(), cli_chunks));
            }
            if aver >= 2 && (bb_cnt > 0 || was_offline) {
                bb_udp_targets.push(ip.clone());
            } else if !storm_paused && *ssh_open > 0 && aver < 2 && (was_offline || rebooted) {
                // Event-driven SSH ONLY upon outage recovery / reboot for APs without UDP v2 blackbox
                ssh_event_targets.push(ip.clone());
            }

            let is_ram_mode = prev_ap.map(|a| a.ram_agent_mode).unwrap_or(false)
                || baselines.get(ip).map(|b| b.ram_agent_mode).unwrap_or(false);
            if !storm_paused && is_ram_mode && snmp_ok == 0 && *ssh_open > 0 {
                ram_redeploy_targets.push((ip.clone(), target.clone()));
            }
        }
    }

    // Staggered UDP client chunk pulls (Zero SSH)
    let mut udp_clients_map: HashMap<String, Vec<diagnostics::models::WifiClientSample>> = HashMap::new();
    for (idx, (ip, chunks)) in cli_targets.into_iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let raw_cli = snmp::poll_alqanas_agent_clients(&ip, &comm, chunks).await;
        let mut parsed = Vec::new();
        for item in raw_cli {
            if let Some(arr) = item.as_array() {
                let mac = arr.first().and_then(|v| v.as_str()).unwrap_or("").trim().to_uppercase();
                if mac.len() == 17 {
                    parsed.push(diagnostics::models::WifiClientSample {
                        mac,
                        connected_sec: arr.get(1).and_then(|v| v.as_i64()).unwrap_or(0),
                        rx_bytes: arr.get(2).and_then(|v| v.as_u64()).unwrap_or(0),
                        tx_bytes: arr.get(3).and_then(|v| v.as_u64()).unwrap_or(0),
                        tx_packets: arr.get(4).and_then(|v| v.as_u64()).unwrap_or(0),
                        tx_retries: arr.get(5).and_then(|v| v.as_u64()).unwrap_or(0),
                        signal_dbm: arr.get(6).and_then(|v| v.as_i64()).unwrap_or(0) as i32,
                    });
                }
            }
        }
        udp_clients_map.insert(ip, parsed);
    }

    // Staggered UDP Black Box drains (Zero SSH)
    let mut udp_bb_map: HashMap<String, Vec<diagnostics::models::BlackboxSample>> = HashMap::new();
    for (idx, ip) in bb_udp_targets.into_iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (iface, rows) = snmp::poll_alqanas_agent_blackbox(&ip, &comm).await;
        if !rows.is_empty() {
            let mut list = Vec::new();
            for r in rows {
                if let Some(arr) = r.as_array() {
                    list.push(diagnostics::models::BlackboxSample {
                        uptime: arr.first().and_then(|v| v.as_i64()).unwrap_or(0),
                        eth_carrier: arr.get(1).and_then(|v| v.as_i64()).unwrap_or(1) as i32,
                        gw_ping: arr.get(2).and_then(|v| v.as_i64()).unwrap_or(0) as i32,
                        peer_ping: arr.get(3).and_then(|v| v.as_i64()).unwrap_or(-1) as i32,
                        iface: iface.clone(),
                    });
                }
            }
            if !list.is_empty() {
                udp_bb_map.insert(ip, list);
            }
        }
    }

    // Event-Driven SSH ONLY (outage recovery on legacy/non-v2 APs + rebooted tight-flash RAM agents)
    let mut creds_cache: Option<Vec<db::CredGroup>> = None;
    let ssh_probes = if !ssh_event_targets.is_empty() {
        let creds = creds_cache.get_or_insert_with(|| state.db.get_ap_credentials(true)).clone();
        diagnostics::collector::probe_tier_a_aps(ssh_event_targets, creds).await
    } else {
        Vec::new()
    };

    if !ram_redeploy_targets.is_empty() {
        let creds = creds_cache.get_or_insert_with(|| state.db.get_ap_credentials(true)).clone();
        for (ip, target) in ram_redeploy_targets.into_iter().take(3) {
            let gw = diagnostics::collector::infer_gateway_for_ip(&ip, None);
            let peer = tree.resolve_peer_ip(&ip);
            let _ = provision::deploy_unified_agent_smart(
                &state.cfg,
                &ip,
                &creds,
                &comm,
                &gw,
                peer.as_deref(),
                &target,
            )
            .await;
        }
    }

    let mut baselines_to_persist: Vec<diagnostics::models::ApDiagState> = Vec::new();
    let (_act, _sup, deltas) = {
        let mut eng = state.diag_engine.lock().unwrap();
        for pr in &ssh_probes {
            let ap = eng.aps.entry(pr.ip.clone()).or_insert_with(|| diagnostics::models::ApDiagState {
                ip: pr.ip.clone(),
                tier: "A".to_string(),
                ..Default::default()
            });
            diagnostics::collector::apply_probe_to_ap_state(ap, pr, now_epoch);
        }

        for (ip, online_flag, model, ssh_open, has_snmpd, _target, db_mac, raw_json, parent_ap_ip_row, fail_streak_row) in dev_rows {
            let alive = online_flag > 0;
            let tier = if ssh_open > 0 { "A" } else if has_snmpd > 0 { "B" } else { "C" };
            let enr = state.mt_runtime.lock().unwrap().get_ap_enrichment(&ip);
            let mac = enr
                .get("mac")
                .and_then(|v| v.as_str())
                .map(|x| x.to_uppercase())
                .or_else(|| if !db_mac.is_empty() { Some(db_mac.to_uppercase()) } else { None });
            let bport = enr
                .get("bridge_port")
                .or_else(|| enr.get("interface"))
                .and_then(|v| v.as_str())
                .map(|x| x.to_string())
                .or_else(|| mac.as_ref().and_then(|m| mt.ap_mac_to_port.get(m).cloned()))
                .or_else(|| mt_prof_ports.get(&ip).cloned());

            let smp: Value = serde_json::from_str(&raw_json).unwrap_or(Value::Null);
            let ap = eng.aps.entry(ip.clone()).or_insert_with(|| {
                let mut a = diagnostics::models::ApDiagState {
                    ip: ip.clone(),
                    tier: tier.to_string(),
                    ..Default::default()
                };
                if let Some(b) = baselines.get(&ip) {
                    a.baseline_eth_speed = b.baseline_eth_speed;
                    a.baseline_cfg_hash = b.baseline_cfg_hash.clone();
                    a.baseline_ssh_host_key_hash = b.baseline_ssh_host_key.clone();
                    a.ram_agent_mode = b.ram_agent_mode;
                    a.avg_client_count = b.avg_client_count;
                    a.client_count_samples = b.client_count_samples;
                    a.power_reboots_24h = b.power_reboots_24h.clone();
                    a.pre_outage_issues = b.pre_outage_issues.clone();
                }
                a
            });
            let prev_b_cfg = ap.baseline_cfg_hash.clone();
            let prev_b_spd = ap.baseline_eth_speed;
            let prev_reb_len = ap.power_reboots_24h.len();
            let prev_pre_len = ap.pre_outage_issues.len();
            ap.parent_ap_ip = if parent_ap_ip_row.is_empty() { None } else { Some(parent_ap_ip_row) };

            ap.tier = tier.to_string();
            if !model.is_empty() { ap.model = model; }
            if mac.is_some() { ap.mac = mac; }
            if bport.is_some() { ap.bridge_port = bport; }
            ap.alive = alive;
            ap.packet_loss_pct = if alive { 0.0 } else { 100.0 };
            ap.ping_ms = smp.get("ping_ms").and_then(|v| v.as_f64());

            if alive {
                ap.offline_since_sec = None;
                if let Some(up) = smp.get("uptime_sec").and_then(|v| v.as_f64()) {
                    if ap.uptime_sec.map(|cur| (cur - up).abs() > 0.5).unwrap_or(true) {
                        ap.last_uptime_sec = ap.uptime_sec;
                        ap.uptime_sec = Some(up);
                    }
                }
                if let Some(spd) = smp.get("eth_speed_mbps").and_then(|v| v.as_i64()) {
                    if spd > 0 {
                        ap.eth_speed = Some(spd as i32);
                        if ap.baseline_eth_speed.is_none() && spd >= 100 {
                            ap.baseline_eth_speed = Some(spd as i32);
                        }
                    }
                }
                if let Some(err) = smp.get("eth_errors").and_then(|v| v.as_u64()) {
                    ap.prev_eth_rx_errors = ap.eth_rx_errors;
                    ap.eth_rx_errors = err;
                }

                let c2 = smp.get("w2_clients").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let c5 = smp.get("w5_clients").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let tot_cli = c2 + c5;
                ap.last_client_count = tot_cli;
                let n_smp = ap.client_count_samples.saturating_add(1);
                ap.avg_client_count = (ap.avg_client_count * (ap.client_count_samples as f64) + (tot_cli as f64)) / (n_smp as f64);
                ap.client_count_samples = n_smp.min(1440);

                if let Some(da) = smp.get("diag_agent").and_then(|v| v.as_object()) {
                    if let Some(av) = da.get("agent_ver").and_then(|v| v.as_i64()) {
                        ap.agent_ver = av;
                    }
                    if let Some(ec) = da.get("eth_car").and_then(|v| v.as_i64()) {
                        ap.eth_carrier = Some(ec as i32);
                    }
                    if let Some(bp) = da.get("bcast_pps").and_then(|v| v.as_f64()) {
                        ap.ap_bcast_pps = bp;
                    }
                    if let Some(dact) = da.get("dhcp_act").and_then(|v| v.as_i64()) {
                        ap.dhcp_server_active = dact == 1;
                    }
                    if let Some(bok) = da.get("br_ok").and_then(|v| v.as_i64()) {
                        ap.bridge_ok = Some(bok == 1);
                    }
                    if let Some(stp) = da.get("stp_ev").and_then(|v| v.as_i64()) {
                        ap.bridge_stp_event = stp == 1;
                    }
                    let dfs_ap = da.get("dfs").and_then(|v| v.as_i64()).unwrap_or(0) == 1;
                    ap.dfs_radar_event = dfs_ap;
                    if let Some(we) = da.get("w_err").and_then(|v| v.as_u64()) {
                        ap.wifi_err_count = we as usize;
                        if we > 0 {
                            ap.wifi_err_history.push(now_epoch);
                            ap.wifi_err_history.retain(|ts| now_epoch - *ts <= 3600);
                        }
                    }
                    if da.get("sched_reb").and_then(|v| v.as_i64()).unwrap_or(0) == 1 {
                        ap.scheduled_reboot_info = "cron:reboot".to_string();
                    }
                    if let Some(cfgh) = da.get("cfg_h").and_then(|v| v.as_str()).filter(|s| s.len() >= 6 && *s != "0") {
                        // M3 Rule #1: NEVER save baseline_cfg_hash if DHCP server is active!
                        if ap.baseline_cfg_hash.is_none() && !ap.dhcp_server_active {
                            ap.baseline_cfg_hash = Some(cfgh.to_string());
                        }
                        ap.cfg_hash = Some(cfgh.to_string());
                    }

                    let ap_mbps = smp.get("rx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0)
                        + smp.get("tx_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    if let Some(arr) = da.get("w2").and_then(|v| v.as_array()) {
                        if let Some(rf) = parse_agent_rf_tuple(arr, "2.4G", ap_mbps, false) {
                            ap.rf_bands.insert("2.4G".to_string(), rf);
                        }
                    }
                    if let Some(arr) = da.get("w5").and_then(|v| v.as_array()) {
                        if let Some(rf) = parse_agent_rf_tuple(arr, "5G", ap_mbps, dfs_ap) {
                            ap.rf_bands.insert("5G".to_string(), rf);
                        }
                    }
                }

                // Record pre-outage fault clues in persistent SQLite BEFORE power cuts
                let mut clues_now: Vec<&str> = Vec::new();
                if ap.wifi_err_count > 0 {
                    clues_now.push("أخطاء نواة/وايرلس (dmesg)");
                }
                if matches!((ap.baseline_eth_speed, ap.eth_speed), (Some(b), Some(10)) if b >= 100) {
                    clues_now.push("هبوط سرعة الكيبل إلى 10Mbps");
                }
                if ap.eth_rx_errors > ap.prev_eth_rx_errors {
                    clues_now.push("أخطاء كابل البيانات");
                }
                let cpu_hi = smp.get("cpu_pct").and_then(|v| v.as_i64()).unwrap_or(0) >= 92;
                let ram_hi = smp.get("ram_used_pct").and_then(|v| v.as_i64()).unwrap_or(0) >= 94;
                let load_hi = smp.get("load1").and_then(|v| v.as_f64()).unwrap_or(0.0) >= 5.0;
                if cpu_hi || ram_hi || load_hi {
                    clues_now.push("ضغط معالج/ذاكرة حرج");
                }
                ap.pre_outage_issues.retain(|(ts, _)| now_epoch - *ts <= 2700);
                for rsn in clues_now {
                    let recently = ap.pre_outage_issues.iter().any(|(ts, s)| s == rsn && now_epoch - *ts <= 300);
                    if !recently {
                        ap.pre_outage_issues.push((now_epoch, rsn.to_string()));
                    }
                }
                if ap.pre_outage_issues.len() > 24 {
                    let drop_n = ap.pre_outage_issues.len() - 24;
                    ap.pre_outage_issues.drain(0..drop_n);
                }

                if let Some(clis) = udp_clients_map.get(&ip) {
                    ap.wifi_clients = clis.clone();
                }
                if let Some(bbs) = udp_bb_map.get(&ip) {
                    ap.blackbox_replay = bbs.clone();
                }
            } else if ap.offline_since_sec.is_none() && fail_streak_row >= 2 {
                ap.offline_since_sec = Some(now_epoch);
            }

            if ap.baseline_cfg_hash != prev_b_cfg || ap.baseline_eth_speed != prev_b_spd || ap.power_reboots_24h.len() != prev_reb_len || ap.pre_outage_issues.len() != prev_pre_len {
                baselines_to_persist.push(ap.clone());
            }
        }

        let (act, sup, deltas) = eng.run_normal_cycle(now_epoch, &tree, &mt);
        // Check again if power_reboots_24h grew during run_normal_cycle
        for ap in eng.aps.values() {
            if let Some(b) = baselines.get(&ap.ip) {
                if ap.power_reboots_24h.len() != b.power_reboots_24h.len()
                    && !baselines_to_persist.iter().any(|x| x.ip == ap.ip)
                {
                    baselines_to_persist.push(ap.clone());
                }
            } else if !ap.power_reboots_24h.is_empty() && !baselines_to_persist.iter().any(|x| x.ip == ap.ip) {
                baselines_to_persist.push(ap.clone());
            }
        }
        (act, sup, deltas)
    };

    if !deltas.is_empty() {
        let _ = state.db.with_conn(|c| diagnostics::storage::persist_verdict_deltas(c, &deltas));
    }
    if !baselines_to_persist.is_empty() {
        let _ = state.db.with_conn(|c| -> Result<(), String> {
            for ap in &baselines_to_persist {
                diagnostics::storage::upsert_ap_baseline(c, ap)?;
            }
            Ok(())
        });
    }
}

async fn run_single_diag_agent_deploy(
    state: Arc<AppState>,
    tree: Arc<diagnostics::topology::TopologyTree>,
    creds: Arc<Vec<db::CredGroup>>,
    comm: Arc<String>,
    ip: String,
    target_hint: String,
    gw_opt: Option<String>,
) -> Value {
    let gw = diagnostics::collector::infer_gateway_for_ip(&ip, gw_opt.as_deref());
    let peer = tree.resolve_peer_ip(&ip);
    let work = async {
        match provision::deploy_unified_agent_smart(&state.cfg, &ip, &creds, &comm, &gw, peer.as_deref(), &target_hint).await {
            Ok((_lbl, ram_mode, ag_name)) => json!({
                "ip": ip,
                "ok": true,
                "mode": if ram_mode { "ram" } else { "flash" },
                "agent": ag_name,
                "gw_ip": gw,
                "peer_ip": peer,
            }),
            Err(ref e) if e == "no_matching_agent_binary" => json!({
                "ip": ip,
                "ok": false,
                "gw_ip": gw,
                "peer_ip": peer,
                "error": "لم يتم العثور على نسخة وكيل alqanas-agent مطابقة لمعمارية الجهاز"
            }),
            Err(e) => json!({
                "ip": ip,
                "ok": false,
                "gw_ip": gw,
                "peer_ip": peer,
                "error": e
            }),
        }
    };
    let v = match tokio::time::timeout(Duration::from_secs(75), work).await {
        Ok(res) => res,
        Err(_) => json!({
            "ip": ip,
            "ok": false,
            "gw_ip": gw,
            "peer_ip": peer,
            "error": "انتهت مهلة التثبيت (75ث)"
        }),
    };
    if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) {
        let ram = v.get("mode").and_then(|x| x.as_str()) == Some("ram");
        let _ = state.db.with_conn(|c| diagnostics::storage::set_ap_ram_agent_mode(c, &ip, ram));
        if let Some(ap) = state.diag_engine.lock().unwrap().aps.get_mut(&ip) {
            ap.ram_agent_mode = ram;
        }
        let mut f = serde_json::Map::new();
        f.insert("has_snmpd".to_string(), json!(1));
        f.insert("snmp_raw".to_string(), json!("alqanas_agent_v2"));
        state.db.upsert_device_map(&ip, &f, &state.now_str());
    }
    v
}

async fn api_diag_deploy_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let snap = state.diag_deploy.lock().unwrap().clone();
    Json(json!({
        "ok": true,
        "running": snap.running,
        "total": snap.total,
        "done": snap.done,
        "deployed": snap.deployed,
        "failed": snap.failed,
        "started_at": snap.started_at,
        "finished_at": snap.finished_at,
        "results": snap.results
    })).into_response()
}

async fn api_diag_deploy_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_login_api(&sess) {
        return e;
    }

    let deploy_all = payload.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
    let single_ip = payload
        .get("ip")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let explicit_gw = payload
        .get("gw_ip")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if deploy_all && single_ip.is_none() {
        let already = state.diag_deploy.lock().unwrap().clone();
        if already.running {
            return Json(json!({
                "ok": true,
                "started": true,
                "running": true,
                "total": already.total,
                "done": already.done,
                "deployed": already.deployed,
                "failed": already.failed,
            })).into_response();
        }
    }

    let (topo_in, targets) = state.db.with_conn(|c| {
        let t = diagnostics::storage::load_topology_input(c).unwrap_or_default();
        let mut list: Vec<(String, String)> = Vec::new();
        if let Some(ref ip) = single_ip {
            let tgt: String = c
                .query_row("SELECT COALESCE(target,'') FROM devices WHERE ip = ?1", rusqlite::params![ip], |r| r.get(0))
                .unwrap_or_default();
            list.push((ip.clone(), tgt));
        } else if deploy_all {
            if let Ok(mut st) = c.prepare(
                "SELECT d.ip, COALESCE(d.target,'') FROM devices d LEFT JOIN snmp_state s ON s.ip = d.ip WHERE COALESCE(d.ssh_open,0) > 0 AND COALESCE(s.online,0) = 1"
            ) {
                if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                    for r in rows.flatten() {
                        list.push(r);
                    }
                }
            }
        }
        (t, list)
    });

    if targets.is_empty() {
        return Json(json!({
            "ok": false,
            "error": "لا توجد أكسسات متصلة بصلاحية SSH جاهزة للنشر",
            "deployed": 0,
            "failed": 0,
            "results": []
        })).into_response();
    }

    let tree = Arc::new(diagnostics::topology::TopologyTree::build(topo_in));
    let creds = Arc::new(state.db.get_ap_credentials(true));
    let comm = Arc::new(state.monitor_key());

    // Single IP fast path remains synchronous (< 45s)
    if single_ip.is_some() {
        let (ip, tgt) = targets.into_iter().next().unwrap();
        let v = run_single_diag_agent_deploy(state.clone(), tree, creds, comm, ip, tgt, explicit_gw).await;
        let ok = v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
        if ok {
            state.poll_notify.notify_one();
        }
        return Json(json!({
            "ok": true,
            "deployed": if ok { 1 } else { 0 },
            "failed": if ok { 0 } else { 1 },
            "total": 1,
            "results": [v]
        })).into_response();
    }

    let total = targets.len();
    {
        let mut dj = state.diag_deploy.lock().unwrap();
        *dj = DiagDeployJob {
            running: true,
            total,
            done: 0,
            deployed: 0,
            failed: 0,
            started_at: state.now_str(),
            finished_at: String::new(),
            results: Vec::with_capacity(total),
        };
    }

    let st_bg = state.clone();
    tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(8));
        let mut handles = Vec::with_capacity(targets.len());
        for (ip, target_hint) in targets {
            let permit = sem.clone().acquire_owned().await.unwrap();
            let st_w = st_bg.clone();
            let tree_c = tree.clone();
            let creds_c = creds.clone();
            let comm_c = comm.clone();
            let gw_opt = explicit_gw.clone();
            handles.push(tokio::spawn(async move {
                let _p = permit;
                let v = run_single_diag_agent_deploy(st_w.clone(), tree_c, creds_c, comm_c, ip, target_hint, gw_opt).await;
                let ok = v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
                let mut dj = st_w.diag_deploy.lock().unwrap();
                dj.done += 1;
                if ok { dj.deployed += 1; } else { dj.failed += 1; }
                dj.results.push(v);
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        let deployed_cnt;
        {
            let mut dj = st_bg.diag_deploy.lock().unwrap();
            dj.running = false;
            dj.finished_at = st_bg.now_str();
            deployed_cnt = dj.deployed;
        }
        if deployed_cnt > 0 {
            st_bg.poll_notify.notify_one();
        }
    });

    Json(json!({
        "ok": true,
        "started": true,
        "running": true,
        "total": total,
        "done": 0,
        "deployed": 0,
        "failed": 0
    })).into_response()
}

async fn api_diag_history_clear(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) {
        return json_err(StatusCode::FORBIDDEN, "CSRF rejected");
    }
    if let Err(e) = require_login_api(&sess) {
        return e;
    }
    let deleted = state.db.with_conn(|c| {
        c.execute("DELETE FROM diag_verdicts", []).unwrap_or(0)
    });
    Json(json!({ "ok": true, "deleted": deleted })).into_response()
}

// =============================================================================
// Wave 5: Authenticated Reverse Web Proxy + Root Admin Access Control
// =============================================================================

async fn api_root_proxy_policy_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_root_api(&sess) { return e; }
    Json(json!({
        "ok": true,
        "allow_admin": state.is_proxy_allowed_for_admin()
    })).into_response()
}

async fn api_root_proxy_policy_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !check_csrf(&headers, &sess) { return json_err(StatusCode::FORBIDDEN, "CSRF rejected"); }
    if let Err(e) = require_root_api(&sess) { return e; }
    let allow = body
        .get("allow_admin")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    state.db.set_setting("proxy_allow_admin", if allow { "1" } else { "0" });
    state.db.append_vendor_log(if allow { "proxy_admin_enabled" } else { "proxy_admin_disabled" });
    Json(json!({
        "ok": true,
        "allow_admin": allow,
        "message": if allow {
            "تم السماح لمدير الشبكة (admin) بفتح واجهات الأجهزة والمايكروتيك ✓"
        } else {
            "تم إخفاء ومنع فتح واجهات الأجهزة والمايكروتيك عن مدير الشبكة (admin) ✓"
        }
    })).into_response()
}

fn mt_creds_for_proxy_ip(state: &AppState, ip: &str, role: &str) -> (u16, String, String) {
    let mt_raw = state.db.get_setting("mikrotik_settings", "{}");
    let mt_cfg: Value = serde_json::from_str(&mt_raw).unwrap_or_else(|_| json!({}));
    let dist_port = mt_cfg.get("api_port").and_then(|v| v.as_u64()).unwrap_or(8728) as u16;
    let dist_user = mt_cfg.get("api_user").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let dist_pass = {
        let enc = mt_cfg.get("api_pass_enc").and_then(|v| v.as_str()).unwrap_or("");
        if !enc.is_empty() {
            config::decrypt_secret(&state.cfg.cred_enc_key, enc)
        } else {
            mt_cfg.get("api_pass").and_then(|v| v.as_str()).unwrap_or("").to_string()
        }
    };
    if role == "dist" {
        return (dist_port, dist_user, dist_pass);
    }
    for lb in state.db.get_lb_routers(false) {
        if lb.ip.trim() == ip {
            let u = if lb.api_user.is_empty() { dist_user } else { lb.api_user };
            let pw = if lb.api_pass.is_empty() { dist_pass } else { lb.api_pass };
            return (lb.api_port, u, pw);
        }
    }
    (dist_port, dist_user, dist_pass)
}

async fn api_proxy_target_info(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(raw_ip): Path<String>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if let Err(e) = require_login_api(&sess) { return e; }
    if !state.is_proxy_allowed(&sess) {
        return json_err(StatusCode::FORBIDDEN, "تم إيقاف فتح واجهات الأجهزة عن حساب الإدارة من قِبل الدعم الفني");
    }
    let Some(tgt) = proxy::parse_proxy_target(&raw_ip) else {
        return json_err(StatusCode::BAD_REQUEST, "عنوان IP غير صالح");
    };
    let Some(role) = state.find_fleet_proxy_role(&tgt.ip) else {
        return json_err(StatusCode::FORBIDDEN, "العنوان المطلوب ليس ضمن أجهزة الشبكة المسجّلة");
    };

    if role == "ap" {
        return Json(json!({
            "ok": true,
            "ip": tgt.ip,
            "role": role,
            "www_enabled": true,
            "www_port": 80,
            "open_url": format!("/p/{}/", tgt.ip),
        })).into_response();
    }

    let (api_port, api_user, api_pass) = mt_creds_for_proxy_ip(&state, &tgt.ip, role);
    if api_user.is_empty() {
        return Json(json!({
            "ok": true,
            "ip": tgt.ip,
            "role": role,
            "www_enabled": true,
            "www_port": 80,
            "is_v7": false,
            "webfig_url": format!("/p/{}/", tgt.ip),
            "userman_url": format!("/p/{}/userman", tgt.ip),
        })).into_response();
    }

    match mikrotik::fetch_mt_web_info(&tgt.ip, api_port, &api_user, &api_pass).await {
        Ok(info) => {
            let prefix = if info.www_port == 80 {
                tgt.ip.clone()
            } else {
                format!("{}--{}", tgt.ip, info.www_port)
            };
            let userman_url = if info.is_v7 {
                format!("/p/{}/um5/", prefix)
            } else {
                format!("/p/{}/userman", prefix)
            };
            Json(json!({
                "ok": true,
                "ip": tgt.ip,
                "role": role,
                "www_enabled": info.www_enabled,
                "www_port": info.www_port,
                "www_ssl_enabled": info.www_ssl_enabled,
                "version": info.version,
                "is_v7": info.is_v7,
                "webfig_url": format!("/p/{}/", prefix),
                "userman_url": userman_url,
                "error_hint": if info.www_enabled {
                    Value::Null
                } else {
                    json!("خدمة الويب (www) معطّلة في IP > Services بالمايكروتيك — فعّلها حتى يفتح WebFig / User Manager عبر النفق.")
                }
            })).into_response()
        }
        Err(_) => Json(json!({
            "ok": true,
            "ip": tgt.ip,
            "role": role,
            "www_enabled": true,
            "www_port": 80,
            "is_v7": false,
            "webfig_url": format!("/p/{}/", tgt.ip),
            "userman_url": format!("/p/{}/userman", tgt.ip),
        })).into_response(),
    }
}

fn proxy_forbidden_html(title: &str, msg: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang='ar' dir='rtl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{}</title></head><body style='background:#0b1120;color:#e2e8f0;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px;text-align:center'><div style='max-width:440px;background:#111827;border:1px solid #334155;border-radius:16px;padding:26px'><h2 style='margin:0 0 10px;color:#38bdf8'>{}</h2><p style='color:#94a3b8;line-height:1.7;margin:0 0 16px'>{}</p><a href='/noc' style='display:inline-block;padding:9px 18px;border-radius:10px;background:#1d4ed8;color:#fff;text-decoration:none;font-weight:700'>العودة للمراقبة</a></div></body></html>",
        title, title, msg
    );
    (StatusCode::FORBIDDEN, Html(html)).into_response()
}

async fn proxy_device_entry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(target): Path<String>,
    req: Request<Body>,
) -> Response {
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) {
        return Redirect::to("/login").into_response();
    }
    if req.method() == axum::http::Method::GET {
        if let Some(tgt) = proxy::parse_proxy_target(&target) {
            if state.find_fleet_proxy_role(&tgt.ip).is_some() && state.is_proxy_allowed(&sess) {
                let q = req.uri().query().map(|s| format!("?{}", s)).unwrap_or_default();
                return Redirect::to(&format!("/p/{}/{}", tgt.raw, q)).into_response();
            }
        }
    }
    proxy_device_inner(state, target, String::new(), req).await
}

async fn proxy_device_root(
    State(state): State<Arc<AppState>>,
    Path(target): Path<String>,
    req: Request<Body>,
) -> Response {
    proxy_device_inner(state, target, String::new(), req).await
}

async fn proxy_device_rest(
    State(state): State<Arc<AppState>>,
    Path((target, rest)): Path<(String, String)>,
    req: Request<Body>,
) -> Response {
    let prefix_with_slash = format!("/p/{}/", target);
    let exact_rest = req
        .uri()
        .path()
        .strip_prefix(&prefix_with_slash)
        .unwrap_or(rest.as_str())
        .to_string();
    proxy_device_inner(state, target, exact_rest, req).await
}

async fn proxy_referer_fallback(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    let referer = req
        .headers()
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let tgt = proxy::extract_target_from_referer(&referer).or_else(|| {
        parse_cookie_header(req.headers(), "alqanas_proxy_last")
            .and_then(|v| proxy::parse_proxy_target(&v))
    });
    let Some(tgt) = tgt else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let orig_path = req.uri().path().to_string();
    let is_doc_fetch = req
        .headers()
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        == Some("document");
    let is_nav_entry = matches!(
        orig_path.as_str(),
        "/webfig"
            | "/webfig/"
            | "/userman"
            | "/userman/"
            | "/um5"
            | "/um5/"
            | "/graphs"
            | "/graphs/"
            | "/winbox"
            | "/winbox/"
            | "/help"
            | "/help/"
    ) || is_doc_fetch;
    if req.method() == axum::http::Method::GET && is_nav_entry {
        let q = req
            .uri()
            .query()
            .filter(|s| !s.is_empty())
            .map(|s| format!("?{}", s))
            .unwrap_or_default();
        return Redirect::temporary(&format!("/p/{}{}{}", tgt.raw, orig_path, q)).into_response();
    }
    let rest = orig_path.trim_start_matches('/').to_string();
    proxy_device_inner(state, tgt.raw, rest, req).await
}

async fn proxy_device_inner(
    state: Arc<AppState>,
    raw_target: String,
    rest: String,
    req: Request<Body>,
) -> Response {
    let headers = req.headers().clone();
    let (sess, _) = get_or_csrf(&state, &headers);
    if !is_logged_in(&sess) {
        if req.method() == axum::http::Method::GET {
            return Redirect::to("/login").into_response();
        }
        return json_err(StatusCode::UNAUTHORIZED, "يرجى تسجيل الدخول أولاً");
    }
    if !state.is_proxy_allowed(&sess) {
        return proxy_forbidden_html(
            "الوصول مقيد من الدعم الفني",
            "تم إخفاء وإيقاف فتح واجهات الأجهزة والمايكروتيك عن حساب الإدارة مؤقتاً من قِبل الدعم الفني.",
        );
    }
    let Some(tgt) = proxy::parse_proxy_target(&raw_target) else {
        return proxy_forbidden_html("عنوان غير صالح", "صيغة عنوان الجهاز غير صالحة أو محظورة أمنياً.");
    };
    let Some(_role) = state.find_fleet_proxy_role(&tgt.ip) else {
        return proxy_forbidden_html(
            "جهاز غير مسجّل",
            "لا يُسمح بفتح هذا العنوان لأنه ليس ضمن قائمة أجهزة الشبكة المعتمدة.",
        );
    };

    let method = req.method().as_str().to_string();
    let is_xhr = headers.get("x-requested-with").is_some()
        || headers
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase().contains("json"))
            .unwrap_or(false)
        || headers
            .get("sec-fetch-mode")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.eq_ignore_ascii_case("cors"))
            .unwrap_or(false);
    let client_accepts_gzip = headers
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);
    let query = req
        .uri()
        .query()
        .filter(|q| !q.is_empty())
        .map(|q| format!("?{}", q))
        .unwrap_or_default();
    let port = tgt.port.unwrap_or(80);
    let port_part = if port == 80 { String::new() } else { format!(":{}", port) };
    let clean_rest = rest.trim_start_matches('/');
    let is_raw_jsproxy = clean_rest == "jsproxy" || clean_rest.starts_with("jsproxy/");
    let low_rest = clean_rest.to_ascii_lowercase();
    let is_static_asset = !is_raw_jsproxy
        && (low_rest.ends_with(".js")
            || low_rest.ends_with(".css")
            || low_rest.ends_with(".png")
            || low_rest.ends_with(".gif")
            || low_rest.ends_with(".jpg")
            || low_rest.ends_with(".jpeg")
            || low_rest.ends_with(".ico")
            || low_rest.ends_with(".svg")
            || low_rest.ends_with(".woff")
            || low_rest.ends_with(".woff2"));
    let upstream_url = format!("http://{}{}/{}{}", tgt.ip, port_part, clean_rest, query);

    let mut fwd_headers: Vec<(String, String)> = Vec::new();
    for (name, val) in headers.iter() {
        let Ok(vstr) = val.to_str() else { continue };
        let low = name.as_str().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "host" | "connection" | "content-length" | "accept-encoding" | "transfer-encoding" | "upgrade"
        ) {
            continue;
        }
        if low.starts_with("cf-") || low.starts_with("x-forwarded-") {
            continue;
        }
        if low == "cookie" {
            let filtered = proxy::filter_upstream_cookies(vstr);
            if !filtered.is_empty() {
                fwd_headers.push(("Cookie".to_string(), filtered));
            }
            continue;
        }
        if low == "referer" {
            let prefix = format!("/p/{}", tgt.raw);
            let mapped = if let Some(idx) = vstr.find(&prefix) {
                let tail = &vstr[idx + prefix.len()..];
                let path_tail = if tail.is_empty() { "/" } else { tail };
                format!("http://{}{}{}", tgt.ip, port_part, path_tail)
            } else {
                format!("http://{}{}/", tgt.ip, port_part)
            };
            fwd_headers.push(("Referer".to_string(), mapped));
            continue;
        }
        if low == "origin" {
            fwd_headers.push(("Origin".to_string(), format!("http://{}{}", tgt.ip, port_part)));
            continue;
        }
        fwd_headers.push((name.as_str().to_string(), vstr.to_string()));
    }

    let req_bytes = match axum::body::to_bytes(req.into_body(), 2 * 1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(_) => return json_err(StatusCode::PAYLOAD_TOO_LARGE, "حجم الطلب كبير جداً"),
    };

    let url_clone = upstream_url.clone();
    let method_for_block = method.clone();
    let up_res = tokio::task::spawn_blocking(move || {
        proxy::execute_upstream_http(&method_for_block, &url_clone, fwd_headers, req_bytes, is_raw_jsproxy)
    })
    .await;

    let up = match up_res {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            if method != "GET" || is_raw_jsproxy || is_xhr {
                let code = if e.to_ascii_lowercase().contains("timed out") || e.to_ascii_lowercase().contains("timeout") {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::BAD_GATEWAY
                };
                return json_err(code, &e);
            }
            return proxy_forbidden_html("تعذر الوصول لواجهة الجهاز", &e);
        }
        Err(e) => {
            if method != "GET" || is_raw_jsproxy || is_xhr {
                return json_err(StatusCode::BAD_GATEWAY, &format!("خطأ داخلي في النفق: {}", e));
            }
            return proxy_forbidden_html("خطأ داخلي في النفق", &format!("{}", e));
        }
    };

    let ctype = up
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();

    let (out_body, body_modified, recompressed_gzip): (Vec<u8>, bool, bool) = if is_raw_jsproxy || up.status == 304 {
        (up.body, false, false)
    } else if ctype.contains("text/html") || ctype.contains("text/css") || ctype.contains("javascript") {
        let s = String::from_utf8_lossy(&up.body);
        let rewritten = if ctype.contains("text/html") {
            proxy::rewrite_html(&s, &tgt).into_bytes()
        } else if ctype.contains("text/css") {
            proxy::rewrite_css(&s, &tgt).into_bytes()
        } else {
            proxy::rewrite_js_paths(&s, &tgt).into_bytes()
        };
        if client_accepts_gzip && rewritten.len() > 2048 {
            if let Some(gz) = proxy::gzip_bytes(&rewritten) {
                (gz, true, true)
            } else {
                (rewritten, true, false)
            }
        } else {
            (rewritten, true, false)
        }
    } else {
        (up.body, false, false)
    };

    let status = StatusCode::from_u16(up.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (k, v) in up.headers {
        let low = k.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "content-length" | "transfer-encoding" | "connection" | "x-frame-options" | "content-security-policy"
        ) {
            continue;
        }
        if low == "content-encoding" && body_modified {
            continue;
        }
        if low == "cache-control" && is_static_asset && up.status == 200 {
            continue;
        }
        if low == "location" {
            let rw = proxy::rewrite_location(&v, &tgt);
            if let Ok(hv) = HeaderValue::from_str(&rw) {
                builder = builder.header(header::LOCATION, hv);
            }
            continue;
        }
        if low == "set-cookie" {
            let rw = proxy::rewrite_set_cookie(&v, &tgt);
            if let Ok(hv) = HeaderValue::from_str(&rw) {
                builder = builder.header(header::SET_COOKIE, hv);
            }
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            axum::http::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    if recompressed_gzip {
        builder = builder
            .header(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"))
            .header(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if is_static_asset && up.status == 200 {
        builder = builder.header(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=3600"));
    }

    if let Ok(p_ck) = HeaderValue::from_str(&format!("alqanas_proxy_last={}; Path=/; SameSite=Lax", tgt.raw)) {
        builder = builder.header(header::SET_COOKIE, p_ck);
    }

    builder
        .body(Body::from(out_body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
