use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

struct TgState {
    last_ok: HashMap<String, Instant>,
    last_fail: HashMap<String, Instant>,
}

fn state() -> &'static Mutex<TgState> {
    static ST: OnceLock<Mutex<TgState>> = OnceLock::new();
    ST.get_or_init(|| {
        Mutex::new(TgState {
            last_ok: HashMap::new(),
            last_fail: HashMap::new(),
        })
    })
}

pub fn send_raw(token: &str, chat_id: &str, text: &str) -> Result<(), String> {
    let tok = token.trim();
    let cid = chat_id.trim();
    if tok.is_empty() || cid.is_empty() {
        return Err("يرجى إدخال رمز البوت ومعرّف المحادثة".to_string());
    }
    let url = format!("https://api.telegram.org/bot{}/sendMessage", tok);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(8))
        .build();
    let resp = agent
        .post(&url)
        .send_form(&[("chat_id", cid), ("text", text)])
        .map_err(|e| format!("تعذر الاتصال بتليجرام: {}", e))?;
    let body: serde_json::Value = resp
        .into_json()
        .map_err(|e| format!("استجابة غير صالحة من تليجرام: {}", e))?;
    if body.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        Ok(())
    } else {
        let desc = body
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("رفض تليجرام الإرسال");
        Err(desc.to_string())
    }
}

pub fn send_alert_with_cooldown(
    token: &str,
    chat_id: &str,
    network_name: &str,
    ts_str: &str,
    category: &str,
    dedup_key: &str,
    text: &str,
    cooldown_sec: u64,
) -> bool {
    if token.trim().is_empty() || chat_id.trim().is_empty() || text.trim().is_empty() {
        return false;
    }
    let key = format!("{}::{}", category, dedup_key);
    let now = Instant::now();
    {
        let st = state().lock().unwrap();
        if let Some(t) = st.last_ok.get(&key) {
            if now.duration_since(*t).as_secs() < cooldown_sec {
                return false;
            }
        }
        if let Some(t) = st.last_fail.get(&key) {
            if now.duration_since(*t).as_secs() < 60 {
                return false;
            }
        }
    }
    let header = if network_name.trim().is_empty() {
        "مركز مراقبة الشبكة"
    } else {
        network_name.trim()
    };
    let full = format!("🔔 [{}]\n{}\n🕒 {}", header, text, ts_str);
    let ok = send_raw(token, chat_id, &full).is_ok();
    let mut st = state().lock().unwrap();
    if ok {
        st.last_ok.insert(key.clone(), Instant::now());
        st.last_fail.remove(&key);
    } else {
        st.last_fail.insert(key, Instant::now());
    }
    ok
}
