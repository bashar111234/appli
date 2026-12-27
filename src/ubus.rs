use crate::db::CredGroup;
use crate::snmp::{self, format_uptime};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

pub async fn tcp_open(ip: &str, port: u16, timeout_ms: u64, retries: usize) -> bool {
    let addr = format!("{}:{}", ip, port);
    for attempt in 0..retries.max(1) {
        if let Ok(Ok(_)) = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            TcpStream::connect(&addr),
        )
        .await
        {
            return true;
        }
        if attempt + 1 < retries {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    false
}

pub async fn check_ssh_banner(ip: &str, timeout_ms: u64, retries: usize) -> String {
    let addr = format!("{}:22", ip);
    for attempt in 0..retries.max(1) {
        if let Ok(Ok(mut stream)) = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            TcpStream::connect(&addr),
        )
        .await
        {
            let mut buf = [0u8; 256];
            if let Ok(Ok(n)) = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                stream.read(&mut buf),
            )
            .await
            {
                if n > 0 {
                    let s = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                    if s.to_uppercase().contains("SSH-") {
                        return s.lines().next().unwrap_or(&s).trim().to_string();
                    }
                }
            }
            return "SSH-OPEN".to_string();
        }
        if attempt + 1 < retries {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    String::new()
}

pub async fn ubus_call(
    ip: &str,
    sid: &str,
    obj: &str,
    method: &str,
    params: Value,
    timeout_ms: u64,
) -> Result<Value, String> {
    let url = format!("http://{}/ubus", ip);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "call",
        "params": [sid, obj, method, params]
    });
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(timeout_ms.max(1000)))
            .build();
        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .send_json(body)
            .map_err(|e| format!("ubus http error: {}", e))?;
        let val: Value = resp
            .into_json()
            .map_err(|e| format!("ubus json error: {}", e))?;
        if let Some(res) = val.get("result") {
            return Ok(res.clone());
        }
        if let Some(err) = val.get("error") {
            return Err(format!("ubus rpc error: {}", err));
        }
        Err("Not a JSON-RPC ubus endpoint".to_string())
    })
    .await
    .map_err(|e| format!("spawn err: {}", e))?
}

fn build_user_pw_candidates(creds: &[CredGroup], prefer_admin: bool) -> Vec<(String, String, String)> {
    let mut users_order: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen_u = HashSet::new();
    let mut add_user = |uname: &str| {
        let u = uname.trim().to_lowercase();
        if u.is_empty() || !seen_u.insert(u.clone()) {
            return;
        }
        let mut pws = Vec::new();
        for g in creds {
            if g.username.trim().to_lowercase() == u {
                for p in &g.passwords {
                    if !pws.contains(p) {
                        pws.push(p.clone());
                    }
                }
            }
        }
        if !pws.iter().any(|x| x.is_empty()) {
            pws.push(String::new());
        }
        users_order.push((uname.trim().to_string(), pws));
    };

    if prefer_admin {
        add_user("admin");
        add_user("root");
    } else {
        add_user("root");
        add_user("admin");
    }
    for g in creds {
        add_user(&g.username);
    }

    // Collect all passwords across groups so root/admin can also reuse shared passwords
    let mut all_pws = Vec::new();
    for g in creds {
        for p in &g.passwords {
            if !all_pws.contains(p) {
                all_pws.push(p.clone());
            }
        }
    }
    if !all_pws.iter().any(|x| x.is_empty()) {
        all_pws.push(String::new());
    }

    let mut out = Vec::new();
    for (u, own_pws) in users_order {
        let mut merged = own_pws;
        for p in &all_pws {
            if !merged.contains(p) {
                merged.push(p.clone());
            }
        }
        for (idx, pw) in merged.into_iter().enumerate() {
            let lbl = if pw.is_empty() {
                "empty".to_string()
            } else {
                format!("pw#{}", idx + 1)
            };
            out.push((u.clone(), pw, lbl));
        }
    }
    out
}

pub async fn login_ubus(
    ip: &str,
    creds: &[CredGroup],
    prefer_admin: bool,
) -> (Option<String>, String, bool) {
    if !tcp_open(ip, 80, 2500, 1).await {
        return (None, String::new(), false);
    }
    let candidates = build_user_pw_candidates(creds, prefer_admin);
    let mut is_openwrt = false;
    let mut ubus_reachable = true;

    for (user, pw, lbl) in &candidates {
        match ubus_call(
            ip,
            "00000000000000000000000000000000",
            "session",
            "login",
            json!({"username": user, "password": pw}),
            4500,
        )
        .await
        {
            Ok(res) => {
                is_openwrt = true;
                if res.get(0).and_then(|v| v.as_i64()) == Some(0) {
                    if let Some(sid) = res
                        .get(1)
                        .and_then(|v| v.get("ubus_rpc_session"))
                        .and_then(|v| v.as_str())
                    {
                        let u_pref = if user == "root" {
                            String::new()
                        } else {
                            format!("{}/", user)
                        };
                        return (Some(sid.to_string()), format!("ubus({}{})", u_pref, lbl), true);
                    }
                }
            }
            Err(e) => {
                if e.contains("http error") || e.contains("Not a JSON-RPC") {
                    ubus_reachable = false;
                    break;
                }
            }
        }
    }

    if !ubus_reachable {
        // Fallback LuCI form probe
        let ip_c = ip.to_string();
        let cands_c = candidates.clone();
        if let Ok((sid_opt, lbl, owrt)) = tokio::task::spawn_blocking(move || {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_millis(4500))
                .redirects(0)
                .build();
            let mut ow = false;
            let re_cookie = Regex::new(r"sysauth[^=]*=([0-9a-fA-F]+)").ok();
            for (user, pw, lbl) in cands_c.into_iter().take(10) {
                let url = format!("http://{}/cgi-bin/luci/", ip_c);
                let resp = agent
                    .post(&url)
                    .send_form(&[("luci_username", user.as_str()), ("luci_password", pw.as_str())]);
                let (hdrs, body) = match resp {
                    Ok(r) => {
                        let hs: Vec<String> = r
                            .all("Set-Cookie")
                            .into_iter()
                            .map(|s| s.to_string())
                            .collect();
                        let b = r.into_string().unwrap_or_default().to_lowercase();
                        (hs, b)
                    }
                    Err(ureq::Error::Status(_, r)) => {
                        let hs: Vec<String> = r
                            .all("Set-Cookie")
                            .into_iter()
                            .map(|s| s.to_string())
                            .collect();
                        let b = r.into_string().unwrap_or_default().to_lowercase();
                        (hs, b)
                    }
                    Err(_) => break,
                };
                if hdrs.iter().any(|h| h.to_lowercase().contains("sysauth"))
                    || body.contains("luci_username")
                    || body.contains("luci-static")
                {
                    ow = true;
                }
                if let Some(ref re) = re_cookie {
                    for h in &hdrs {
                        if let Some(c) = re.captures(h) {
                            return (Some(c[1].to_string()), format!("luci({})", lbl), true);
                        }
                    }
                }
                if !ow {
                    break;
                }
            }
            (None, String::new(), ow)
        })
        .await
        {
            if owrt {
                is_openwrt = true;
            }
            if sid_opt.is_some() {
                return (sid_opt, lbl, is_openwrt);
            }
        }
    }

    (None, String::new(), is_openwrt)
}

pub async fn download_backup_bytes(ip: &str, sid: &str) -> Result<Vec<u8>, String> {
    let url = format!("http://{}/cgi-bin/cgi-backup", ip);
    let sid_s = sid.to_string();
    tokio::task::spawn_blocking(move || {
        let boundary = "----ALQANAS_RUST_BKP_BOUNDARY";
        let payload = format!(
            "--{0}\r\nContent-Disposition: form-data; name=\"sessionid\"\r\n\r\n{1}\r\n--{0}--\r\n",
            boundary, sid_s
        );
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(25))
            .build();
        let resp = agent
            .post(&url)
            .set(
                "Content-Type",
                &format!("multipart/form-data; boundary={}", boundary),
            )
            .send_bytes(payload.as_bytes())
            .map_err(|e| format!("cgi-backup failed: {}", e))?;
        let mut data = Vec::new();
        resp.into_reader()
            .take(16 * 1024 * 1024)
            .read_to_end(&mut data)
            .map_err(|e| format!("cgi-backup read error: {}", e))?;
        if data.len() < 32 {
            return Err(format!("نسخة احتياطية فارغة/ناقصة ({} بايت)", data.len()));
        }
        Ok(data)
    })
    .await
    .map_err(|e| format!("spawn err: {}", e))?
}

pub async fn upload_patch_bytes(ip: &str, sid: &str, patch_bytes: Vec<u8>) -> Result<usize, String> {
    let url = format!("http://{}/cgi-bin/cgi-upload", ip);
    let sid_s = sid.to_string();
    tokio::task::spawn_blocking(move || {
        let boundary = "----ALQANAS_RUST_UPL_BOUNDARY";
        let mut body = Vec::with_capacity(patch_bytes.len() + 512);
        let _ = write!(
            body,
            "--{0}\r\nContent-Disposition: form-data; name=\"sessionid\"\r\n\r\n{1}\r\n",
            boundary, sid_s
        );
        let _ = write!(
            body,
            "--{0}\r\nContent-Disposition: form-data; name=\"filename\"\r\n\r\n/tmp/backup.tar.gz\r\n",
            boundary
        );
        let _ = write!(
            body,
            "--{0}\r\nContent-Disposition: form-data; name=\"filemode\"\r\n\r\n0600\r\n",
            boundary
        );
        let _ = write!(
            body,
            "--{0}\r\nContent-Disposition: form-data; name=\"filedata\"; filename=\"backup.tar.gz\"\r\nContent-Type: application/gzip\r\n\r\n",
            boundary
        );
        body.extend_from_slice(&patch_bytes);
        let _ = write!(body, "\r\n--{}--\r\n", boundary);

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(45))
            .build();
        let resp = agent
            .post(&url)
            .set(
                "Content-Type",
                &format!("multipart/form-data; boundary={}", boundary),
            )
            .send_bytes(&body)
            .map_err(|e| format!("cgi-upload failed: {}", e))?;
        let text = resp.into_string().unwrap_or_default();
        if text.to_lowercase().contains("error") && !text.contains("size") {
            return Err(format!("cgi-upload rejected: {}", text));
        }
        Ok(patch_bytes.len())
    })
    .await
    .map_err(|e| format!("spawn err: {}", e))?
}

pub async fn unlock_ssh_live_ubus(ip: &str, sid: &str) -> Result<String, String> {
    let res = ubus_call(ip, sid, "uci", "get", json!({"config": "dropbear"}), 6000)
        .await
        .map_err(|_| "تعذر قراءة إعدادات dropbear عبر ubus".to_string())?;
    if res.get(0).and_then(|v| v.as_i64()) != Some(0) {
        return Err("تعذر قراءة إعدادات dropbear عبر ubus".into());
    }
    let vals = res
        .get(1)
        .and_then(|v| v.get("values"))
        .and_then(|v| v.as_object())
        .ok_or_else(|| "لم يُعثر على قسم dropbear في uci".to_string())?;

    let mut sec = String::new();
    for (k, v) in vals {
        if v.get(".type").and_then(|x| x.as_str()) == Some("dropbear") {
            sec = k.clone();
            break;
        }
    }
    if sec.is_empty() {
        return Err("لم يُعثر على قسم dropbear في uci".into());
    }

    let r_set = ubus_call(
        ip,
        sid,
        "uci",
        "set",
        json!({
            "config": "dropbear",
            "section": sec,
            "values": {"PasswordAuth": "on", "RootPasswordAuth": "on"}
        }),
        6000,
    )
    .await?;
    if r_set.get(0).and_then(|v| v.as_i64()) != Some(0) {
        return Err(format!("رفض uci.set: {}", r_set));
    }

    let r_app = ubus_call(
        ip,
        sid,
        "uci",
        "apply",
        json!({"rollback": false}),
        8000,
    )
    .await;
    if r_app
        .as_ref()
        .map(|v| v.get(0).and_then(|x| x.as_i64()) != Some(0))
        .unwrap_or(true)
    {
        let _ = ubus_call(ip, sid, "uci", "commit", json!({"config": "dropbear"}), 6000).await;
    }

    let _ = ubus_call(
        ip,
        sid,
        "luci",
        "setInitAction",
        json!({"name": "dropbear", "action": "enable"}),
        6000,
    )
    .await;
    let _ = ubus_call(
        ip,
        sid,
        "luci",
        "setInitAction",
        json!({"name": "dropbear", "action": "restart"}),
        8000,
    )
    .await;

    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let banner = check_ssh_banner(ip, 3000, 1).await;
        if !banner.is_empty() {
            return Ok(banner);
        }
    }
    Err("لم يستجب منفذ SSH بعد إعادة تشغيل dropbear".into())
}

/// Checks `session.access` ACL for a given object/function via OpenWrt `ubus`.
#[allow(dead_code)]
pub async fn ubus_access(ip: &str, sid: &str, scope: &str, obj: &str, func: &str) -> bool {
    if let Ok(r) = ubus_call(
        ip,
        sid,
        "session",
        "access",
        json!({"scope": scope, "object": obj, "function": func}),
        4000,
    )
    .await
    {
        return r.get(0).and_then(|v| v.as_i64()) == Some(0)
            && r.get(1)
                .and_then(|v| v.get("access"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
    }
    false
}

/// Strategy L1 (Zero-Reboot): writes ephemeral Ed25519 pubkey directly into `/etc/dropbear/authorized_keys`
/// via `ubus file.write` and restarts `dropbear`, allowing root SSH login without knowing root password.
pub async fn unlock_ssh_l1_pubkey_ubus(ip: &str, sid: &str, pub_openssh: &str) -> Result<String, String> {
    let mut existing = String::new();
    if let Ok(r) = ubus_call(
        ip,
        sid,
        "file",
        "read",
        json!({"path": "/etc/dropbear/authorized_keys"}),
        4500,
    )
    .await
    {
        if r.get(0).and_then(|v| v.as_i64()) == Some(0) {
            if let Some(d) = r.get(1).and_then(|v| v.get("data")).and_then(|v| v.as_str()) {
                existing = d.to_string();
            }
        }
    }
    let clean_pub = pub_openssh.trim();
    let mut new_data = existing.clone();
    if !existing.contains(clean_pub) {
        if !new_data.is_empty() && !new_data.ends_with('\n') {
            new_data.push('\n');
        }
        new_data.push_str(clean_pub);
        new_data.push('\n');
    }

    let rw = ubus_call(
        ip,
        sid,
        "file",
        "write",
        json!({"path": "/etc/dropbear/authorized_keys", "data": new_data, "mode": 384}),
        5500,
    )
    .await?;
    if rw.get(0).and_then(|v| v.as_i64()) != Some(0) {
        return Err(format!("رفض ubus file.write على authorized_keys: {}", rw));
    }

    let _ = ubus_call(
        ip,
        sid,
        "luci",
        "setInitAction",
        json!({"name": "dropbear", "action": "enable"}),
        5000,
    )
    .await;
    let _ = ubus_call(
        ip,
        sid,
        "luci",
        "setInitAction",
        json!({"name": "dropbear", "action": "restart"}),
        7000,
    )
    .await;

    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let banner = check_ssh_banner(ip, 2500, 1).await;
        if !banner.is_empty() {
            return Ok(banner);
        }
    }
    Err("تمت كتابة المفتاح عبر L1 لكن منفذ SSH لا يستجيب".into())
}

/// Strategy L3 (Zero-Reboot): triggers `/etc/init.d/dropbear enable` + `restart` directly via `ubus file.exec`.
pub async fn unlock_ssh_l3_file_exec(ip: &str, sid: &str) -> Result<String, String> {
    let _ = ubus_call(
        ip,
        sid,
        "file",
        "exec",
        json!({"command": "/etc/init.d/dropbear", "params": ["enable"]}),
        6000,
    )
    .await;
    let r2 = ubus_call(
        ip,
        sid,
        "file",
        "exec",
        json!({"command": "/etc/init.d/dropbear", "params": ["restart"]}),
        7000,
    )
    .await?;
    if r2.get(0).and_then(|v| v.as_i64()) != Some(0) {
        return Err(format!("رفض ubus file.exec على dropbear: {}", r2));
    }
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let banner = check_ssh_banner(ip, 2500, 1).await;
        if !banner.is_empty() {
            return Ok(banner);
        }
    }
    Err("تم تنفيذ L3 file.exec لكن منفذ SSH مغلق".into())
}

/// Three-tier reboot via `ubus`: `system.reboot` -> `rpc-sys.reboot` -> `file.exec /sbin/reboot`.
pub async fn ubus_reboot_3tier(ip: &str, sid: &str) -> Result<&'static str, String> {
    let mut trace = Vec::new();
    for (obj, meth, params, label) in [
        ("system", "reboot", json!({}), "system.reboot"),
        ("rpc-sys", "reboot", json!({}), "rpc-sys.reboot"),
        ("file", "exec", json!({"command": "/sbin/reboot", "params": []}), "file.exec:/sbin/reboot"),
    ] {
        match ubus_call(ip, sid, obj, meth, params, 8000).await {
            Ok(v) if v.get(0).and_then(|x| x.as_i64()) == Some(0) => return Ok(label),
            Ok(v) => trace.push(format!("{}={}", label, v)),
            Err(e) => trace.push(format!("{}=err({})", label, e)),
        }
    }
    Err(format!("تعذر إعادة التشغيل بكل المسارات ({})", trace.join("; ")))
}

/// Reads `/overlay` available KiB using `df -k /overlay` or `luci.getMountPoints`.
pub async fn get_overlay_free_kb_ubus(ip: &str, sid: &str) -> Option<i64> {
    if let Ok(df_r) = ubus_call(
        ip,
        sid,
        "file",
        "exec",
        json!({"command": "/bin/df", "params": ["-k", "/overlay"]}),
        5000,
    )
    .await
    {
        if let Some(out) = df_r.get(1).and_then(|v| v.get("stdout")).and_then(|v| v.as_str()) {
            for ln in out.lines() {
                if ln.contains("/overlay") {
                    if let Some(kb) = ln.split_whitespace().nth(3).and_then(|s| s.parse::<i64>().ok()) {
                        return Some(kb);
                    }
                }
            }
        }
    }
    if let Ok(mp) = ubus_call(ip, sid, "luci", "getMountPoints", json!({}), 5000).await {
        if let Some(arr) = mp.get(1).and_then(|v| v.get("result")).and_then(|v| v.as_array()) {
            for item in arr {
                if item.get("mount").and_then(|v| v.as_str()) == Some("/overlay") {
                    if let Some(free_b) = item.get("free").and_then(|v| v.as_i64()) {
                        return Some(free_b / 1024);
                    }
                }
            }
        }
    }
    None
}

/// Resolves real OpenWrt version, opkg architecture, and target even on rebranded firmwares
/// using 3 layers: `distfeeds.conf`/`opkg.conf` -> `kernel` -> `board.system`.
pub async fn resolve_openwrt_ver_arch_ubus(
    ip: &str,
    sid: &str,
    raw_target: &str,
    fw_version: &str,
    kernel: &str,
    board_system: &str,
) -> (Option<String>, Option<String>, String) {
    let target_to_arch = |t: &str| -> Option<&'static str> {
        match t.trim() {
            "ramips/mt7621" | "ramips/mt7620" | "ramips/mt76x8" => Some("mipsel_24kc"),
            "ath79/generic" | "ar71xx/generic" => Some("mips_24kc"),
            "mediatek/mt7622" | "mediatek/filogic" => Some("aarch64_cortex-a53"),
            "ipq40xx/generic" => Some("arm_cortex-a7_neon-vfpv4"),
            "ipq806x/generic" => Some("arm_cortex-a15_neon-vfpv4"),
            _ => None,
        }
    };

    let mut real_target = if target_to_arch(raw_target).is_some() {
        raw_target.trim().to_string()
    } else {
        String::new()
    };
    let mut arch: Option<String> = target_to_arch(&real_target).map(|s| s.to_string());
    let mut owrt_ver: Option<String> = Regex::new(r"(\d+\.\d+\.\d+)")
        .ok()
        .and_then(|re| re.captures(fw_version))
        .map(|c| c[1].to_string());

    if arch.is_none() || real_target.is_empty() || owrt_ver.is_none() {
        for path in ["/etc/opkg/distfeeds.conf", "/etc/opkg.conf"] {
            if let Ok(fr) = ubus_call(ip, sid, "file", "read", json!({"path": path}), 4500).await {
                if fr.get(0).and_then(|v| v.as_i64()) == Some(0) {
                    let txt = fr.get(1).and_then(|v| v.get("data")).and_then(|v| v.as_str()).unwrap_or("");
                    if owrt_ver.is_none() {
                        owrt_ver = Regex::new(r"releases/(\d+\.\d+\.\d+)/")
                            .ok()
                            .and_then(|re| re.captures(txt))
                            .map(|c| c[1].to_string());
                    }
                    if real_target.is_empty() {
                        if let Some(m) = Regex::new(r"targets/([a-z0-9_-]+/[a-z0-9_-]+)/packages")
                            .ok()
                            .and_then(|re| re.captures(txt))
                        {
                            real_target = m[1].to_string();
                        }
                    }
                    if arch.is_none() {
                        if let Some(m) = Regex::new(r"packages/([a-z0-9_-]+)/base")
                            .ok()
                            .and_then(|re| re.captures(txt))
                        {
                            arch = Some(m[1].to_string());
                        }
                    }
                    if arch.is_none() {
                        if let Ok(re) = Regex::new(r"(?m)^arch\s+([a-z0-9_-]+)\s+\d+") {
                            for cap in re.captures_iter(txt) {
                                let cand = &cap[1];
                                if cand != "all" && cand != "noarch" {
                                    arch = Some(cand.to_string());
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !real_target.is_empty() && arch.is_none() {
            arch = target_to_arch(&real_target).map(|s| s.to_string());
        }
    }

    if owrt_ver.is_none() {
        owrt_ver = if kernel.starts_with("5.10.") {
            Some("22.03.5".into())
        } else if kernel.starts_with("5.15.") {
            Some("23.05.5".into())
        } else if kernel.starts_with("5.4.") {
            Some("21.02.5".into())
        } else if kernel.starts_with("6.6.") {
            Some("24.10.0".into())
        } else {
            None
        };
    }

    if arch.is_none() {
        let sys_low = board_system.to_lowercase();
        if sys_low.contains("armv7") || sys_low.contains("cortex-a7") {
            arch = Some("arm_cortex-a7_neon-vfpv4".into());
            if real_target.is_empty() {
                real_target = "ipq40xx/generic".into();
            }
        } else if ["mt7621", "mt7620", "mt7628", "mt7688"].iter().any(|k| sys_low.contains(k)) {
            arch = Some("mipsel_24kc".into());
        } else if sys_low.contains("aarch64") || sys_low.contains("armv8") || sys_low.contains("cortex-a53") {
            arch = Some("aarch64_cortex-a53".into());
        } else if ["mips 24kc", "qca9", "ar9"].iter().any(|k| sys_low.contains(k)) {
            arch = Some("mips_24kc".into());
        }
    }

    (owrt_ver, arch, real_target)
}

pub async fn close_ssh_live_ubus(ip: &str, sid: &str) -> bool {
    if let Ok(res) = ubus_call(ip, sid, "uci", "get", json!({"config": "dropbear"}), 6000).await {
        if let Some(vals) = res
            .get(1)
            .and_then(|v| v.get("values"))
            .and_then(|v| v.as_object())
        {
            for (k, v) in vals {
                if v.get(".type").and_then(|x| x.as_str()) == Some("dropbear") {
                    let _ = ubus_call(
                        ip,
                        sid,
                        "uci",
                        "set",
                        json!({
                            "config": "dropbear",
                            "section": k,
                            "values": {"PasswordAuth": "off", "RootPasswordAuth": "off"}
                        }),
                        6000,
                    )
                    .await;
                    break;
                }
            }
        }
        let r_app = ubus_call(ip, sid, "uci", "apply", json!({"rollback": false}), 6000).await;
        if r_app
            .as_ref()
            .map(|v| v.get(0).and_then(|x| x.as_i64()) != Some(0))
            .unwrap_or(true)
        {
            let _ = ubus_call(ip, sid, "uci", "commit", json!({"config": "dropbear"}), 6000).await;
        }
        let _ = ubus_call(
            ip,
            sid,
            "luci",
            "setInitAction",
            json!({"name": "dropbear", "action": "stop"}),
            6000,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        return check_ssh_banner(ip, 2000, 1).await.is_empty();
    }
    false
}

pub async fn check_tplink_wa801n_http(ip: &str) -> Value {
    let url = format!("http://{}/", ip);
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(3500))
            .build();
        let html = match agent.get(&url).call() {
            Ok(r) => r.into_string().unwrap_or_default(),
            Err(ureq::Error::Status(_, r)) => r.into_string().unwrap_or_default(),
            Err(_) => String::new(),
        };
        let low = html.to_lowercase();
        let matched = low.contains("wa801n")
            || (low.contains("tp-link") && (low.contains("include_snmp") || low.contains("tl-wa801")));
        json!({"matched": matched, "snippet": html.chars().take(240).collect::<String>()})
    })
    .await
    .unwrap_or_else(|_| json!({"matched": false}))
}

pub async fn probe_http_fingerprint(ip: &str) -> Value {
    let url = format!("http://{}/", ip);
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(4000))
            .build();
        let (status, server, html) = match agent.get(&url).call() {
            Ok(r) => {
                let st = r.status();
                let srv = r.header("Server").unwrap_or("").to_string();
                let body = r.into_string().unwrap_or_default();
                (st, srv, body)
            }
            Err(ureq::Error::Status(st, r)) => {
                let srv = r.header("Server").unwrap_or("").to_string();
                let body = r.into_string().unwrap_or_default();
                (st, srv, body)
            }
            Err(e) => return json!({"status": 0, "vendor": "", "title": "", "server": "", "is_openwrt": false, "err": e.to_string()}),
        };
        let low = html.to_lowercase();
        let title = Regex::new(r"(?is)<title>(.*?)</title>")
            .ok()
            .and_then(|re| re.captures(&html))
            .map(|c| c[1].trim().chars().take(80).collect::<String>())
            .unwrap_or_default();
        let is_openwrt = low.contains("luci") || low.contains("openwrt") || low.contains("x-wrt") || low.contains("immortalwrt");
        let vendor = if is_openwrt {
            "OpenWrt / LuCI"
        } else if low.contains("tp-link") || low.contains("tplink") || low.contains("wa801") {
            "TP-Link"
        } else if low.contains("tenda") {
            "Tenda"
        } else if low.contains("ubiquiti") || low.contains("airos") || low.contains("ubnt") {
            "Ubiquiti"
        } else if low.contains("mikrotik") || low.contains("routeros") {
            "MikroTik"
        } else if low.contains("mercusys") {
            "Mercusys"
        } else {
            ""
        };
        json!({
            "status": status,
            "vendor": vendor,
            "title": title,
            "server": server,
            "is_openwrt": is_openwrt,
        })
    })
    .await
    .unwrap_or_else(|_| json!({"status": 0, "vendor": "", "title": "", "server": "", "is_openwrt": false}))
}

pub async fn check_tplink_compliance(
    ip: &str,
    community: &str,
    sys_descr: &str,
) -> Value {
    let vals = snmp::snmp_get(
        ip,
        community,
        &["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.6.0", "1.3.6.1.2.1.1.4.0"],
        1500,
    )
    .await;
    let sys_name = vals
        .get("1.3.6.1.2.1.1.5.0")
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let sys_loc = vals
        .get("1.3.6.1.2.1.1.6.0")
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let sys_contact = vals
        .get("1.3.6.1.2.1.1.4.0")
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let mut mismatches = Vec::new();
    if sys_name.is_empty() {
        mismatches.push("sysName فارغ");
    }
    json!({
        "compliant": mismatches.is_empty(),
        "mismatches": mismatches,
        "values": {
            "sysName": sys_name,
            "sysLocation": sys_loc,
            "sysContact": sys_contact,
            "sysDescr": sys_descr,
        }
    })
}

/// Fast, zero-injection live telemetry polling via ubus (fallback when SNMP is unavailable, e.g. X-WRT 104KB overlay).
pub async fn poll_single_ap_ubus(
    ip: &str,
    hostname_hint: &str,
    creds: &[CredGroup],
    ping_ms: Option<f64>,
    ts: &str,
) -> Option<Value> {
    let (sid_opt, _, is_owrt) = login_ubus(ip, creds, true).await;
    let sid = sid_opt?;
    if !is_owrt {
        return None;
    }

    let board = ubus_call(ip, &sid, "system", "board", json!({}), 4000).await.ok()?;
    let info = ubus_call(ip, &sid, "system", "info", json!({}), 4000).await.ok()?;

    let bobj = board.get(1).cloned().unwrap_or_else(|| json!({}));
    let iobj = info.get(1).cloned().unwrap_or_else(|| json!({}));

    let hn = bobj
        .get("hostname")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(hostname_hint)
        .to_string();
    let uptime_sec = iobj.get("uptime").and_then(|v| v.as_i64());
    let load_arr = iobj.get("load").and_then(|v| v.as_array());
    let load1 = load_arr
        .and_then(|a| a.first())
        .and_then(|v| v.as_f64())
        .map(|l| (l / 65536.0 * 100.0).round() / 100.0);
    let cpu_pct = load1.map(|l| ((l * 25.0).round() as i64).clamp(0, 100));

    let mem = iobj.get("memory").cloned().unwrap_or_else(|| json!({}));
    let tot_b = mem.get("total").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let free_b = mem.get("free").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let buf_b = mem.get("buffered").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let cached_b = mem.get("cached").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let avail_b = (free_b + buf_b + cached_b).min(tot_b);
    let (ram_total_mb, ram_avail_mb, ram_used_pct) = if tot_b > 0.0 {
        (
            Some((tot_b / (1024.0 * 1024.0) * 10.0).round() / 10.0),
            Some((avail_b / (1024.0 * 1024.0) * 10.0).round() / 10.0),
            Some((((tot_b - avail_b) * 100.0) / tot_b).round().clamp(0.0, 100.0) as i64),
        )
    } else {
        (None, None, None)
    };

    let root_fs = iobj.get("root").cloned().unwrap_or_else(|| json!({}));
    let fs_tot = root_fs.get("total").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let fs_used = root_fs.get("used").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let flash_pct = if fs_tot > 0.0 {
        Some(((fs_used * 100.0) / fs_tot).round().clamp(0.0, 100.0) as i64)
    } else {
        None
    };

    let mut w2: (Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>) = (None, None, None, None, None);
    let mut w5: (Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>) = (None, None, None, None, None);
    if let Ok(devs_res) = ubus_call(ip, &sid, "iwinfo", "devices", json!({}), 4000).await {
        let devs = devs_res
            .get(1)
            .and_then(|v| v.get("devices"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for d in devs {
            let Some(dev_name) = d.as_str() else { continue };
            let Ok(ir) = ubus_call(ip, &sid, "iwinfo", "info", json!({"device": dev_name}), 3500).await else {
                continue;
            };
            let io = ir.get(1).cloned().unwrap_or_else(|| json!({}));
            let ch = io.get("channel").and_then(|v| v.as_i64());
            let tx = io.get("txpower").and_then(|v| v.as_i64());
            let ns = io.get("noise").and_then(|v| v.as_i64());
            let cli = if let Ok(ar) = ubus_call(ip, &sid, "iwinfo", "assoclist", json!({"device": dev_name}), 3500).await {
                ar.get(1)
                    .and_then(|v| v.get("results"))
                    .and_then(|v| v.as_array())
                    .map(|a| a.len() as i64)
                    .unwrap_or(0)
            } else {
                0
            };
            let is_2g = ch.map(|c| (1..=14).contains(&c)).unwrap_or(false);
            let is_5g = ch.map(|c| c > 14).unwrap_or(false);
            if is_2g {
                w2.0 = w2.0.or(ch);
                w2.1 = w2.1.or(tx);
                w2.2 = w2.2.or(ns);
                w2.4 = Some(w2.4.unwrap_or(0) + cli);
            } else if is_5g {
                w5.0 = w5.0.or(ch);
                w5.1 = w5.1.or(tx);
                w5.2 = w5.2.or(ns);
                w5.4 = Some(w5.4.unwrap_or(0) + cli);
            }
        }
    }

    Some(json!({
        "ts": ts,
        "ip": ip,
        "hostname": hn,
        "online": 1,
        "ping_ms": ping_ms,
        "snmp_ok": 1,
        "uptime_sec": uptime_sec,
        "uptime_str": format_uptime(uptime_sec),
        "load1": load1,
        "cpu_pct": cpu_pct,
        "mem_pct": ram_used_pct,
        "ram_total_mb": ram_total_mb,
        "ram_avail_mb": ram_avail_mb,
        "ram_used_pct": ram_used_pct,
        "flash_pct": flash_pct,
        "rx_mbps": Value::Null,
        "tx_mbps": Value::Null,
        "eth_iface": "ubus",
        "eth_speed_mbps": Value::Null,
        "eth_errors": Value::Null,
        "rx_bytes_total": Value::Null,
        "tx_bytes_total": Value::Null,
        "w2_ch": w2.0, "w2_tx": w2.1, "w2_noise": w2.2, "w2_busy": w2.3, "w2_clients": w2.4,
        "w5_ch": w5.0, "w5_tx": w5.1, "w5_noise": w5.2, "w5_busy": w5.3, "w5_clients": w5.4,
        "raw_stats": "ubus_live_telemetry",
        "alerts": [],
        "severity": "ok",
        "note": "مراقب حي عبر ubus ✓",
    }))
}

pub async fn ubus_deep_audit(
    ip: &str,
    creds: &[CredGroup],
    ping_ms: Option<f64>,
    ts: &str,
) -> Result<Value, String> {
    let (sid_opt, auth_label, is_owrt) = login_ubus(ip, creds, false).await;
    let sid = sid_opt.ok_or_else(|| "تعذر الدخول عبر ubus".to_string())?;
    if !is_owrt {
        return Err("الجهاز لا يستجيب لـ ubus".into());
    }
    let board_r = ubus_call(ip, &sid, "system", "board", json!({}), 6000).await?;
    let sinfo_r = ubus_call(ip, &sid, "system", "info", json!({}), 6000).await?;
    let b = board_r.get(1).cloned().unwrap_or_else(|| json!({}));
    let si = sinfo_r.get(1).cloned().unwrap_or_else(|| json!({}));

    let rel = b.get("release").cloned().unwrap_or_else(|| json!({}));
    let hostname = b.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
    let model = b.get("model").and_then(|v| v.as_str()).unwrap_or("");
    let board_name = b.get("board_name").and_then(|v| v.as_str()).unwrap_or("");
    let kernel = b.get("kernel").and_then(|v| v.as_str()).unwrap_or("");
    let release_desc = rel.get("description").and_then(|v| v.as_str()).unwrap_or("");

    let mem = si.get("memory").cloned().unwrap_or_else(|| json!({}));
    let tot_b = mem.get("total").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let avail_b = (mem.get("free").and_then(|v| v.as_f64()).unwrap_or(0.0)
        + mem.get("buffered").and_then(|v| v.as_f64()).unwrap_or(0.0)
        + mem.get("cached").and_then(|v| v.as_f64()).unwrap_or(0.0))
    .min(tot_b);
    let mem_total_mb = if tot_b > 0.0 { Some((tot_b / 1048576.0 * 10.0).round() / 10.0) } else { None };
    let mem_avail_mb = if tot_b > 0.0 { Some((avail_b / 1048576.0 * 10.0).round() / 10.0) } else { None };

    let mut radios = Vec::new();
    let mut findings = Vec::new();
    if let Ok(devs_res) = ubus_call(ip, &sid, "iwinfo", "devices", json!({}), 5000).await {
        let devs = devs_res
            .get(1)
            .and_then(|v| v.get("devices"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for d in devs {
            let Some(dev) = d.as_str() else { continue };
            if let Ok(ir) = ubus_call(ip, &sid, "iwinfo", "info", json!({"device": dev}), 4000).await {
                let io = ir.get(1).cloned().unwrap_or_else(|| json!({}));
                let ch = io.get("channel").and_then(|v| v.as_i64()).unwrap_or(0);
                let tx = io.get("txpower").and_then(|v| v.as_i64());
                let ns = io.get("noise").and_then(|v| v.as_i64());
                let freq = io.get("frequency").and_then(|v| v.as_i64()).map(|f| format!("{:.3} GHz", f as f64 / 1000.0)).unwrap_or_default();
                let ht = io.get("htmode").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let mode = io.get("mode").and_then(|v| v.as_str()).unwrap_or("Master").to_string();
                let essid = io.get("ssid").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let mut cli_cnt = 0i64;
                if let Ok(ar) = ubus_call(ip, &sid, "iwinfo", "assoclist", json!({"device": dev}), 4000).await {
                    cli_cnt = ar.get(1).and_then(|v| v.get("results")).and_then(|v| v.as_array()).map(|a| a.len() as i64).unwrap_or(0);
                }
                if (52..=144).contains(&ch) {
                    findings.push(json!({"level": "warn", "area": "الراديو 5G", "msg": format!("القناة {} ضمن نطاق DFS — قد تتأثر بالرادار", ch)}));
                }
                if (1..=14).contains(&ch) && ch != 1 && ch != 6 && ch != 11 {
                    findings.push(json!({"level": "warn", "area": "الراديو 2.4G", "msg": format!("القناة {} متداخلة (الأفضل 1 أو 6 أو 11)", ch)}));
                }
                if tx == Some(0) {
                    findings.push(json!({"level": "crit", "area": "الراديو", "msg": format!("قدرة بث {} تساوي 0 dBm!", dev)}));
                }
                radios.push(json!({
                    "iface": dev,
                    "essid": essid,
                    "mode": mode,
                    "channel": ch,
                    "freq": freq,
                    "txpower": tx,
                    "noise": ns,
                    "htmode": ht,
                    "clients": cli_cnt,
                }));
            }
        }
    }

    let uci_wifi = ubus_call(ip, &sid, "uci", "get", json!({"config": "wireless"}), 5000)
        .await
        .ok()
        .map(|v| serde_json::to_string_pretty(&v).unwrap_or_default())
        .unwrap_or_default();
    let uci_net = ubus_call(ip, &sid, "uci", "get", json!({"config": "network"}), 5000)
        .await
        .ok()
        .map(|v| serde_json::to_string_pretty(&v).unwrap_or_default())
        .unwrap_or_default();

    let health = if findings.iter().any(|f| f.get("level").and_then(|v| v.as_str()) == Some("crit")) {
        "critical"
    } else if findings.iter().any(|f| f.get("level").and_then(|v| v.as_str()) == Some("warn")) {
        "warning"
    } else {
        "healthy"
    };

    Ok(json!({
        "ip": ip,
        "audited_at": ts,
        "audit_mode": "ubus_readonly",
        "ping_ms": ping_ms,
        "auth_method": format!("{} (ubus-only)", auth_label),
        "identity": {
            "hostname": hostname,
            "model": model,
            "board_name": board_name,
            "kernel": kernel,
            "release": release_desc,
            "uptime_sec": si.get("uptime").and_then(|v| v.as_i64()),
        },
        "hardware": {
            "cpu": b.get("system").and_then(|v| v.as_str()).unwrap_or(""),
            "mem_total_mb": mem_total_mb,
            "mem_avail_mb": mem_avail_mb,
        },
        "radios": radios,
        "findings": findings,
        "health": health,
        "raw": {
            "UCI_WIFI": uci_wifi,
            "UCI_NET": uci_net,
        }
    }))
}
