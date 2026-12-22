//! ALQANAS 7-Layer Commercial Security & IP Protection Engine
//!
//! - Layer 1: Hardware Binding (`ALQ-XXXX-XXXX-XXXX`, AES-256-GCM `.hwbind`) + Ed25519 `.license.sig`
//! - Layer 2: Anti-Tamper (`.lock_shadow` HMAC-SHA256 + periodic `/proc/self/exe` hash check) + Signed OTA
//! - Layer 3: Strict Foreign Network Lock (Distribution + ALL LB MikroTik routers; zero exceptions on router swap,
//!            while remaining `OFFLINE_SAFE` during power outages or unplugged cables)
//! - Layer 4 & 5: Progressive Brute-Force Lockout persisted on internal NAND + Offline Ed25519 Unlock (`U1`/`U2`/`U3`)
//! - Layer 6 & 7: Root Unbind/Re-bind/Factory Reset controls + Login Concurrency Semaphore

use crate::config::AppConfig;
use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

pub const GLOBAL_BRUTE_FORCE_LIMIT: u32 = 45;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HardwareFingerprint {
    pub hw_id: String,
    pub art_sha256: String,
    pub eth0_mac: String,
    pub mtd_sha256: String,
    pub board_sha256: String,
    pub exe_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LockShadow {
    pub locked: bool,
    pub reason: String, // "", "CLONE_DETECTED", "TAMPER_DETECTED", "FOREIGN_NETWORK", "BRUTE_FORCE"
    pub detail: String,
    pub challenge_nonce: String,
    pub global_login_fails: u32,
    pub updated_ts: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SignedShadowFile {
    shadow: LockShadow,
    hmac_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct NetworkAnchor {
    pub bound_at: i64,
    pub dist_ip: String,
    pub dist_serial: String,
    pub dist_macs: Vec<String>,
    pub lb_anchors: Vec<LbAnchor>,
    pub gateway_mac: String,
    pub ap_macs: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LbAnchor {
    pub name: String,
    pub ip: String,
    pub serial: String,
    pub macs: Vec<String>,
}

pub struct SecurityEngine {
    base_dir: PathBuf,
    enc_key: [u8; 32],
    pubkey_hex: String,
    boot_exe_sha256: String,
    shadow: Mutex<LockShadow>,
}

fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn sha256_file(path: &Path) -> String {
    match fs::read(path) {
        Ok(b) => sha256_bytes(&b),
        Err(_) => String::new(),
    }
}

fn read_primary_mac() -> String {
    for cand in ["eth0", "wan", "br-lan", "ens33", "enp0s3"] {
        let p = PathBuf::from(format!("/sys/class/net/{}/address", cand));
        if let Ok(s) = fs::read_to_string(&p) {
            let t = s.trim().to_uppercase();
            if t.len() >= 11 && t != "00:00:00:00:00:00" {
                return t;
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n != "lo")
            .collect();
        names.sort();
        for n in names {
            let p = PathBuf::from(format!("/sys/class/net/{}/address", n));
            if let Ok(s) = fs::read_to_string(&p) {
                let t = s.trim().to_uppercase();
                if t.len() >= 11 && t != "00:00:00:00:00:00" {
                    return t;
                }
            }
        }
    }
    "UNKNOWN_MAC".to_string()
}

pub fn compute_hardware_fingerprint() -> HardwareFingerprint {
    // On kt,kt9200ti OpenWrt: /dev/mtd7 is ART (factory unique radio calibration partition)
    let art_sha = if Path::new("/dev/mtd7").exists() {
        sha256_file(Path::new("/dev/mtd7"))
    } else if Path::new("/etc/machine-id").exists() {
        sha256_file(Path::new("/etc/machine-id"))
    } else {
        sha256_file(Path::new("/sys/class/dmi/id/product_uuid"))
    };
    let eth0_mac = read_primary_mac();
    let mtd_sha = sha256_file(Path::new("/proc/mtd"));
    let board_sha = sha256_file(Path::new("/etc/board.json"));
    let exe_sha = sha256_file(Path::new("/proc/self/exe"));

    let mut h = Sha256::new();
    h.update(b"ALQANAS_HWID_V1|");
    h.update(art_sha.as_bytes());
    h.update(b"|");
    h.update(eth0_mac.as_bytes());
    h.update(b"|");
    h.update(mtd_sha.as_bytes());
    h.update(b"|");
    h.update(board_sha.as_bytes());
    let digest = h.finalize();
    let hx = hex::encode(&digest[..6]).to_uppercase();
    let hw_id = format!("ALQ-{}-{}-{}", &hx[0..4], &hx[4..8], &hx[8..12]);

    HardwareFingerprint {
        hw_id,
        art_sha256: art_sha,
        eth0_mac,
        mtd_sha256: mtd_sha,
        board_sha256: board_sha,
        exe_sha256: exe_sha,
    }
}

fn aes_gcm_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "AES key init failed")?;
    let aead = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| "RNG failed")?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut buf = plaintext.to_vec();
    aead.seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| "AES-GCM seal failed")?;
    let mut out = Vec::with_capacity(12 + buf.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&buf);
    Ok(out)
}

fn aes_gcm_decrypt(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 28 {
        return Err("Encrypted blob too short".into());
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "AES key init failed")?;
    let aead = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&blob[..12]).map_err(|_| "Bad nonce")?;
    let mut buf = blob[12..].to_vec();
    let plain = aead
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| "AES-GCM decrypt failed")?;
    Ok(plain.to_vec())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create tmp: {}", e))?;
        f.write_all(data).map_err(|e| format!("write tmp: {}", e))?;
        let _ = f.sync_all();
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename tmp: {}", e))?;
    Ok(())
}

fn gen_challenge_nonce() -> String {
    let mut b = [0u8; 8];
    let _ = SystemRandom::new().fill(&mut b);
    let h = hex::encode(b).to_uppercase();
    format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

fn hmac_shadow(key: &[u8; 32], sh: &LockShadow) -> String {
    let payload = serde_json::to_string(sh).unwrap_or_default();
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(b"ALQ_LOCK_SHADOW_V1|");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

impl SecurityEngine {
    pub fn init(cfg: &AppConfig) -> Self {
        // Security files ALWAYS stay on internal NAND base_dir (NEVER on USB!)
        let base_dir = cfg.base_dir.clone();
        let boot_exe_sha256 = sha256_file(Path::new("/proc/self/exe"));
        let eng = Self {
            base_dir,
            enc_key: cfg.cred_enc_key,
            pubkey_hex: cfg.packs_pubkey_hex.clone(),
            boot_exe_sha256,
            shadow: Mutex::new(LockShadow::default()),
        };
        eng.load_or_init_shadow();
        eng.verify_hardware_binding_on_boot();
        eng
    }

    fn hwbind_path(&self) -> PathBuf {
        self.base_dir.join(".hwbind")
    }

    fn netbind_path(&self) -> PathBuf {
        self.base_dir.join(".netbind")
    }

    fn shadow_path(&self) -> PathBuf {
        self.base_dir.join(".lock_shadow")
    }

    fn license_path(&self) -> PathBuf {
        self.base_dir.join(".license.sig")
    }

    fn persist_shadow_locked(&self, sh: &LockShadow) {
        let sf = SignedShadowFile {
            shadow: sh.clone(),
            hmac_hex: hmac_shadow(&self.enc_key, sh),
        };
        if let Ok(raw) = serde_json::to_vec_pretty(&sf) {
            let _ = atomic_write(&self.shadow_path(), &raw);
        }
    }

    fn load_or_init_shadow(&self) {
        let p = self.shadow_path();
        let mut guard = self.shadow.lock().unwrap();
        if p.is_file() {
            if let Ok(raw) = fs::read(&p) {
                if let Ok(sf) = serde_json::from_slice::<SignedShadowFile>(&raw) {
                    let expected = hmac_shadow(&self.enc_key, &sf.shadow);
                    if expected == sf.hmac_hex {
                        *guard = sf.shadow;
                        if guard.challenge_nonce.is_empty() {
                            guard.challenge_nonce = gen_challenge_nonce();
                            self.persist_shadow_locked(&guard);
                        }
                        return;
                    }
                }
            }
            // Shadow file exists but HMAC failed -> Tamper detected!
            *guard = LockShadow {
                locked: true,
                reason: "TAMPER_DETECTED".into(),
                detail: "تم رصد تعديل أو تلف في ملف الحماية .lock_shadow".into(),
                challenge_nonce: gen_challenge_nonce(),
                global_login_fails: 0,
                updated_ts: chrono::Utc::now().timestamp(),
            };
            self.persist_shadow_locked(&guard);
            return;
        }
        *guard = LockShadow {
            locked: false,
            reason: String::new(),
            detail: String::new(),
            challenge_nonce: gen_challenge_nonce(),
            global_login_fails: 0,
            updated_ts: chrono::Utc::now().timestamp(),
        };
        self.persist_shadow_locked(&guard);
    }

    pub fn trigger_lock(&self, reason: &str, detail: &str) {
        let mut guard = self.shadow.lock().unwrap();
        if !guard.locked || guard.reason != reason {
            guard.locked = true;
            guard.reason = reason.to_string();
            guard.detail = detail.to_string();
            if guard.challenge_nonce.is_empty() {
                guard.challenge_nonce = gen_challenge_nonce();
            }
            guard.updated_ts = chrono::Utc::now().timestamp();
            self.persist_shadow_locked(&guard);
        }
    }

    pub fn lock_state(&self) -> LockShadow {
        self.shadow.lock().unwrap().clone()
    }

    pub fn is_locked(&self) -> bool {
        self.shadow.lock().unwrap().locked
    }

    /// Record a global failed login on internal NAND; lock with BRUTE_FORCE at threshold
    pub fn record_global_login_fail(&self) -> u32 {
        let mut guard = self.shadow.lock().unwrap();
        guard.global_login_fails = guard.global_login_fails.saturating_add(1);
        guard.updated_ts = chrono::Utc::now().timestamp();
        if guard.global_login_fails >= GLOBAL_BRUTE_FORCE_LIMIT && !guard.locked {
            guard.locked = true;
            guard.reason = "BRUTE_FORCE".into();
            guard.detail = format!(
                "تم قفل الجهاز بعد {} محاولة دخول فاشلة متتالية",
                guard.global_login_fails
            );
        }
        self.persist_shadow_locked(&guard);
        guard.global_login_fails
    }

    pub fn reset_global_login_fails(&self) {
        let mut guard = self.shadow.lock().unwrap();
        if guard.global_login_fails > 0 {
            guard.global_login_fails = 0;
            guard.updated_ts = chrono::Utc::now().timestamp();
            self.persist_shadow_locked(&guard);
        }
    }

    /// Layer 1: Bind current hardware into AES-256-GCM `.hwbind`
    pub fn bind_hardware(&self) -> Result<HardwareFingerprint, String> {
        let fp = compute_hardware_fingerprint();
        let raw = serde_json::to_vec(&fp).map_err(|e| e.to_string())?;
        let enc = aes_gcm_encrypt(&self.enc_key, &raw)?;
        atomic_write(&self.hwbind_path(), &enc)?;
        Ok(fp)
    }

    pub fn unbind_hardware(&self) -> Result<(), String> {
        let p = self.hwbind_path();
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("فشل حذف ربط العتاد: {}", e))?;
        }
        let mut guard = self.shadow.lock().unwrap();
        if guard.reason == "CLONE_DETECTED" {
            guard.locked = false;
            guard.reason.clear();
            guard.detail.clear();
            guard.challenge_nonce = gen_challenge_nonce();
            guard.updated_ts = chrono::Utc::now().timestamp();
            self.persist_shadow_locked(&guard);
        }
        Ok(())
    }

    pub fn read_bound_hardware(&self) -> Option<HardwareFingerprint> {
        let raw = fs::read(self.hwbind_path()).ok()?;
        let plain = aes_gcm_decrypt(&self.enc_key, &raw).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    pub fn verify_hardware_binding_on_boot(&self) {
        let p = self.hwbind_path();
        if !p.exists() {
            if !self.pubkey_hex.is_empty() { let _ = self.bind_hardware(); }
            return;
        }
        let Some(bound) = self.read_bound_hardware() else {
            self.trigger_lock("CLONE_DETECTED", "تعذر فك تشفير ملف ربط العتاد (.hwbind)");
            return;
        };
        let cur = compute_hardware_fingerprint();
        if bound.hw_id != cur.hw_id || bound.eth0_mac != cur.eth0_mac || bound.art_sha256 != cur.art_sha256 {
            self.trigger_lock(
                "CLONE_DETECTED",
                &format!(
                    "عدم تطابق العتاد (المربوط: {} — الحالي: {})",
                    bound.hw_id, cur.hw_id
                ),
            );
        }
    }

    /// Layer 1B: Verify Ed25519 `.license.sig` if present
    pub fn check_license_status(&self) -> Value {
        let p = self.license_path();
        if !p.is_file() {
            return json!({"present": false, "valid": false, "status": "unlicensed_lab"});
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            return json!({"present": true, "valid": false, "status": "read_error"});
        };
        let Ok(mut val) = serde_json::from_str::<Value>(&raw) else {
            return json!({"present": true, "valid": false, "status": "invalid_json"});
        };
        let sig_hex = val
            .get("signature_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let lic_hw = val
            .get("hw_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let customer = val
            .get("customer")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if self.pubkey_hex.is_empty() {
            return json!({"present": true, "valid": false, "hw_id": lic_hw, "customer": customer, "status": "missing_pubkey"});
        }
        let (Ok(pk), Ok(sig)) = (hex::decode(self.pubkey_hex.trim()), hex::decode(sig_hex.trim())) else {
            return json!({"present": true, "valid": false, "status": "bad_hex"});
        };
        if let Some(o) = val.as_object_mut() {
            o.remove("signature_hex");
        }
        let canonical = serde_json::to_string(&val).unwrap_or_default();
        let cur = compute_hardware_fingerprint();
        let sig_ok = UnparsedPublicKey::new(&ED25519, &pk)
            .verify(canonical.as_bytes(), &sig)
            .is_ok();
        let hw_match = lic_hw == cur.hw_id;
        json!({
            "present": true,
            "valid": sig_ok && hw_match,
            "sig_ok": sig_ok,
            "hw_match": hw_match,
            "hw_id": lic_hw,
            "customer": customer,
            "status": if sig_ok && hw_match { "valid" } else { "mismatch" }
        })
    }

    /// Layer 2: Periodic anti-tamper check (every 2 min)
    pub fn run_anti_tamper_check(&self) {
        // 1. Verify /proc/self/exe digest unchanged since boot
        let cur_exe = sha256_file(Path::new("/proc/self/exe"));
        if !self.boot_exe_sha256.is_empty() && !cur_exe.is_empty() && cur_exe != self.boot_exe_sha256 {
            self.trigger_lock(
                "TAMPER_DETECTED",
                "تم رصد تغيير غير مصرح في الملف التنفيذي alqanas-rs أثناء التشغيل",
            );
            return;
        }
        // 2. Verify .lock_shadow file still intact & valid HMAC
        let p = self.shadow_path();
        if !p.is_file() {
            self.trigger_lock("TAMPER_DETECTED", "تم حذف ملف الحماية .lock_shadow");
            return;
        }
        if let Ok(raw) = fs::read(&p) {
            if let Ok(sf) = serde_json::from_slice::<SignedShadowFile>(&raw) {
                if hmac_shadow(&self.enc_key, &sf.shadow) != sf.hmac_hex {
                    self.trigger_lock("TAMPER_DETECTED", "فشل التحقق من توقيع .lock_shadow");
                }
            } else {
                self.trigger_lock("TAMPER_DETECTED", "تلف بنية .lock_shadow");
            }
        }
    }

    /// Layer 2B: Verify Ed25519 signature of an uploaded OTA binary
    pub fn verify_ota_signature(&self, binary_bytes: &[u8], sig_hex: &str) -> Result<(), String> {
        if self.pubkey_hex.is_empty() {
            return Err("المفتاح العام PACKS_PUBKEY_HEX غير مضبوط — لا يمكن قبول تحديث OTA".into());
        }
        if binary_bytes.len() < 64 || &binary_bytes[0..4] != b"\x7fELF" {
            return Err("الملف المرفوع ليس ملفاً تنفيذياً صالحاً (ELF)".into());
        }
        let pk = hex::decode(self.pubkey_hex.trim()).map_err(|_| "PACKS_PUBKEY_HEX غير صالح")?;
        let sig = hex::decode(sig_hex.trim()).map_err(|_| "توقيع OTA (hex) غير صالح")?;
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(binary_bytes, &sig)
            .map_err(|_| "فشل التحقق من توقيع Ed25519 لملف التحديث OTA — تم الرفض".to_string())
    }

    /// Layer 3: Strict Foreign Network Lock (Distribution + ALL LB MikroTik routers)
    pub fn bind_network(&self, anchor: &NetworkAnchor) -> Result<(), String> {
        if anchor.dist_serial.is_empty() && anchor.dist_macs.is_empty() && anchor.lb_anchors.is_empty() {
            return Err("لا توجد بيانات مايكروتيك كافية لربط الشبكة (تأكد من الاتصال براوتر التوزيع/الدمج أولاً)".into());
        }
        let raw = serde_json::to_vec(anchor).map_err(|e| e.to_string())?;
        let enc = aes_gcm_encrypt(&self.enc_key, &raw)?;
        atomic_write(&self.netbind_path(), &enc)?;
        Ok(())
    }

    pub fn unbind_network(&self) -> Result<(), String> {
        let p = self.netbind_path();
        if p.exists() {
            fs::remove_file(&p).map_err(|e| format!("فشل حذف ربط الشبكة: {}", e))?;
        }
        let mut guard = self.shadow.lock().unwrap();
        if guard.reason == "FOREIGN_NETWORK" {
            guard.locked = false;
            guard.reason.clear();
            guard.detail.clear();
            guard.challenge_nonce = gen_challenge_nonce();
            guard.updated_ts = chrono::Utc::now().timestamp();
            self.persist_shadow_locked(&guard);
        }
        Ok(())
    }

    pub fn read_network_anchor(&self) -> Option<NetworkAnchor> {
        let raw = fs::read(self.netbind_path()).ok()?;
        let plain = aes_gcm_decrypt(&self.enc_key, &raw).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    /// Strict MikroTik check:
    /// - If routers are unreachable (power outage / cable unplugged) -> OFFLINE_SAFE (no lock).
    /// - If Distribution OR ANY LB MikroTik responds with a different serial or zero matching MACs
    ///   -> immediate FOREIGN_NETWORK lock (no exceptions even if APs are the same).
    pub fn check_mikrotik_anchor_strict(
        &self,
        live_dist_serial: Option<&str>,
        live_dist_macs: &[String],
        live_lbs: &[(String, Option<String>, Vec<String>)], // (ip, serial, macs)
    ) {
        let Some(anchor) = self.read_network_anchor() else {
            return;
        };
        // Check Distribution router (only when it responded live -> OFFLINE_SAFE if unreachable)
        let dist_responded = live_dist_serial.map(|s| !s.is_empty()).unwrap_or(false) || !live_dist_macs.is_empty();
        if dist_responded {
            let serial_mismatch = !anchor.dist_serial.is_empty()
                && live_dist_serial
                    .map(|s| !s.is_empty() && s != anchor.dist_serial)
                    .unwrap_or(false);
            let mac_overlap = if !anchor.dist_macs.is_empty() && !live_dist_macs.is_empty() {
                let bound_set: HashSet<&str> = anchor.dist_macs.iter().map(|s| s.as_str()).collect();
                live_dist_macs.iter().any(|m| bound_set.contains(m.as_str()))
            } else {
                true
            };
            if serial_mismatch || !mac_overlap {
                self.trigger_lock(
                    "FOREIGN_NETWORK",
                    "تم اكتشاف استبدال أو تغيير راوتر التوزيع (MikroTik Distribution) عن الشبكة المربوطة",
                );
                return;
            }
        }

        // Check every bound Load Balancer router (only when it responded live -> OFFLINE_SAFE if unreachable)
        for lb_bound in &anchor.lb_anchors {
            if let Some((_, live_ser, live_macs)) = live_lbs.iter().find(|(ip, _, _)| ip == &lb_bound.ip) {
                let lb_responded = live_ser.as_deref().map(|s| !s.is_empty()).unwrap_or(false) || !live_macs.is_empty();
                if !lb_responded {
                    continue;
                }
                let ser_mismatch = !lb_bound.serial.is_empty()
                    && live_ser
                        .as_deref()
                        .map(|s| !s.is_empty() && s != lb_bound.serial)
                        .unwrap_or(false);
                let mac_overlap = if !lb_bound.macs.is_empty() && !live_macs.is_empty() {
                    let bset: HashSet<&str> = lb_bound.macs.iter().map(|s| s.as_str()).collect();
                    live_macs.iter().any(|m| bset.contains(m.as_str()))
                } else {
                    true
                };
                if ser_mismatch || !mac_overlap {
                    self.trigger_lock(
                        "FOREIGN_NETWORK",
                        &format!(
                            "تم اكتشاف استبدال أو تغيير راوتر الدمج ({} / {}) عن الشبكة المربوطة",
                            lb_bound.name, lb_bound.ip
                        ),
                    );
                    return;
                }
            }
        }
    }

    /// Layer 5: Offline Ed25519 Unlock (`U1:<sig_hex>`, `U2:<sig_hex>`, `U3:<sig_hex>`)
    pub fn apply_offline_unlock(&self, code: &str) -> Result<String, String> {
        if self.pubkey_hex.is_empty() {
            return Err("المفتاح العام غير مضبوط على الجهاز".into());
        }
        let trimmed = code.trim();
        let Some((level_raw, sig_hex)) = trimmed.split_once(':') else {
            return Err("صيغة كود فك القفل غير صالحة (المطلوب U1:... أو U2:... أو U3:...)".into());
        };
        let level = level_raw.trim().to_uppercase();
        if !matches!(level.as_str(), "U1" | "U2" | "U3") {
            return Err("مستوى فك القفل غير معروف (المسموح: U1 / U2 / U3)".into());
        }
        let pk = hex::decode(self.pubkey_hex.trim()).map_err(|_| "PACKS_PUBKEY_HEX غير صالح")?;
        let sig = hex::decode(sig_hex.trim()).map_err(|_| "توقيع كود فك القفل غير صالح")?;

        let fp = compute_hardware_fingerprint();
        let cur_shadow = self.lock_state();
        let msg = format!("ALQ_UNLOCK:{}:{}:{}", level, fp.hw_id, cur_shadow.challenge_nonce);
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(msg.as_bytes(), &sig)
            .map_err(|_| "كود فك القفل غير صحيح أو لا يطابق هذا الجهاز أو التحدي الحالي".to_string())?;

        match level.as_str() {
            "U1" => {
                let mut guard = self.shadow.lock().unwrap();
                guard.global_login_fails = 0;
                if guard.reason == "BRUTE_FORCE" {
                    guard.locked = false;
                    guard.reason.clear();
                    guard.detail.clear();
                }
                guard.challenge_nonce = gen_challenge_nonce();
                guard.updated_ts = chrono::Utc::now().timestamp();
                self.persist_shadow_locked(&guard);
                Ok("تم فك قفل محاولات الدخول (U1) بنجاح ✓".into())
            }
            "U2" => {
                let _ = self.unbind_network();
                let mut guard = self.shadow.lock().unwrap();
                if guard.reason == "FOREIGN_NETWORK" || guard.reason == "BRUTE_FORCE" {
                    guard.locked = false;
                    guard.reason.clear();
                    guard.detail.clear();
                }
                guard.global_login_fails = 0;
                guard.challenge_nonce = gen_challenge_nonce();
                guard.updated_ts = chrono::Utc::now().timestamp();
                self.persist_shadow_locked(&guard);
                Ok("تم فك قفل الشبكة ومسح مرساة المايكروتيك (U2) بنجاح ✓".into())
            }
            "U3" => {
                let _ = self.unbind_hardware();
                let _ = self.unbind_network();
                let mut guard = self.shadow.lock().unwrap();
                guard.locked = false;
                guard.reason.clear();
                guard.detail.clear();
                guard.global_login_fails = 0;
                guard.challenge_nonce = gen_challenge_nonce();
                guard.updated_ts = chrono::Utc::now().timestamp();
                self.persist_shadow_locked(&guard);
                Ok("تم فك القفل الشامل وتحرير ربط العتاد والشبكة (U3) بنجاح ✓".into())
            }
            _ => Err("مستوى غير مدعوم".into()),
        }
    }

    pub fn status_json(&self) -> Value {
        let fp = compute_hardware_fingerprint();
        let sh = self.lock_state();
        let hw_bound = self.read_bound_hardware();
        let net_bound = self.read_network_anchor();
        let lic = self.check_license_status();
        json!({
            "ok": true,
            "hw_id": fp.hw_id,
            "fingerprint": fp,
            "hw_bound": hw_bound.is_some(),
            "hw_bound_id": hw_bound.map(|h| h.hw_id).unwrap_or_default(),
            "net_bound": net_bound.is_some(),
            "net_anchor": net_bound,
            "license": lic,
            "pubkey_configured": !self.pubkey_hex.is_empty(),
            "lock": sh,
        })
    }
}
