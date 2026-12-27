use crate::config::constant_time_eq;
use crate::db::CredGroup;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use russh::client::{self, AuthResult, Config, Handler};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg};
use russh::ChannelMsg;
use russh::{cipher, kex, mac, Preferred};
use sha2::{Sha256, Sha512};
use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;
use tar::{Archive, Builder, EntryType, Header};

pub const EPHEM_KEY_MARKER: &str = "alqanas-ephem-key";

#[derive(Clone)]
pub struct EphemeralSshKey {
    pub pub_openssh: String,
    pub priv_key: PrivateKey,
}

pub fn generate_ephemeral_ed25519() -> Result<EphemeralSshKey, String> {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let priv_key = PrivateKey::from(kp);
    let pub_raw = priv_key
        .public_key()
        .to_openssh()
        .map_err(|e| format!("Ed25519 pubkey encode err: {}", e))?;
    let pub_openssh = format!("{} {}", pub_raw.trim(), EPHEM_KEY_MARKER);
    Ok(EphemeralSshKey {
        pub_openssh,
        priv_key,
    })
}

struct AcceptAnyHostKey;

impl Handler for AcceptAnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn openwrt_client_config() -> Arc<Config> {
    let kex_list = vec![
        kex::CURVE25519,
        kex::CURVE25519_PRE_RFC_8731,
        kex::DH_G14_SHA256,
        kex::DH_GEX_SHA256,
        kex::DH_G14_SHA1,
        kex::DH_G1_SHA1,
        kex::EXTENSION_SUPPORT_AS_CLIENT,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    ];
    let cipher_list = vec![
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_128_GCM,
        cipher::AES_256_CTR,
        cipher::AES_128_CTR,
        cipher::AES_128_CBC,
        cipher::AES_256_CBC,
    ];
    let mac_list = vec![
        mac::HMAC_SHA256_ETM,
        mac::HMAC_SHA512_ETM,
        mac::HMAC_SHA256,
        mac::HMAC_SHA512,
        mac::HMAC_SHA1,
    ];
    let pref = Preferred {
        kex: Cow::Owned(kex_list),
        cipher: Cow::Owned(cipher_list),
        mac: Cow::Owned(mac_list),
        ..Preferred::DEFAULT
    };
    Arc::new(Config {
        inactivity_timeout: Some(Duration::from_secs(30)),
        preferred: pref,
        nodelay: true,
        ..Default::default()
    })
}

pub struct SshConn {
    handle: client::Handle<AcceptAnyHostKey>,
    pub auth_label: String,
    pub username: String,
}

impl SshConn {
    pub async fn connect(
        ip: &str,
        creds: &[CredGroup],
        timeout_secs: u64,
        root_only: bool,
        allow_none: bool,
        ephem_key: Option<&EphemeralSshKey>,
    ) -> Result<Self, String> {
        let addr = format!("{}:22", ip);
        let cfg = openwrt_client_config();

        // 1. Try Ephemeral Ed25519 key first if provided
        if let Some(ek) = ephem_key {
            if let Ok(Ok(mut handle)) = tokio::time::timeout(
                Duration::from_secs(timeout_secs.max(4)),
                client::connect(cfg.clone(), &addr, AcceptAnyHostKey),
            )
            .await
            {
                let pka = PrivateKeyWithHashAlg::new(Arc::new(ek.priv_key.clone()), None);
                if let Ok(AuthResult::Success) = handle.authenticate_publickey("root", pka).await {
                    return Ok(Self {
                        handle,
                        auth_label: "ephem_ed25519_key".to_string(),
                        username: "root".to_string(),
                    });
                }
                let _ = handle
                    .disconnect(russh::Disconnect::ByApplication, "", "en")
                    .await;
            }
        }

        // 2. Build (username, password, label) pairs without empty passwords unless allow_none
        let mut attempts: Vec<(String, String, String)> = Vec::new();
        let mut seen_pair = HashSet::new();
        let mut push_pair = |u: &str, p: &str, lbl: String| {
            let key = format!("{}\x00{}", u, p);
            if seen_pair.insert(key) {
                attempts.push((u.to_string(), p.to_string(), lbl));
            }
        };

        // root credentials first
        let mut root_pws = Vec::new();
        for g in creds {
            if g.username.trim().eq_ignore_ascii_case("root") {
                for p in &g.passwords {
                    if !p.is_empty() && !root_pws.contains(p) {
                        root_pws.push(p.clone());
                    }
                }
            }
        }
        // also fallback passwords from other groups for root if root_pws empty or additional tries
        for g in creds {
            for p in &g.passwords {
                if !p.is_empty() && !root_pws.contains(p) {
                    root_pws.push(p.clone());
                }
            }
        }
        for (idx, pw) in root_pws.iter().enumerate() {
            push_pair("root", pw, format!("pw#{}", idx + 1));
        }

        if !root_only {
            for g in creds {
                let u = g.username.trim();
                if u.is_empty() || u.eq_ignore_ascii_case("root") {
                    continue;
                }
                for (idx, pw) in g.passwords.iter().enumerate() {
                    if !pw.is_empty() {
                        push_pair(u, pw, format!("{}/pw#{}", u, idx + 1));
                    }
                }
            }
        }

        let mut last_err = if attempts.is_empty() && !allow_none {
            "لا توجد كلمات مرور SSH غير فارغة محفوظة".to_string()
        } else {
            "رفضت كلمات المرور".to_string()
        };

        if allow_none {
            if let Ok(Ok(mut handle)) = tokio::time::timeout(
                Duration::from_secs(timeout_secs.max(4)),
                client::connect(cfg.clone(), &addr, AcceptAnyHostKey),
            )
            .await
            {
                if let Ok(AuthResult::Success) = handle.authenticate_none("root").await {
                    return Ok(Self {
                        handle,
                        auth_label: "none(empty)".to_string(),
                        username: "root".to_string(),
                    });
                }
                if let Ok(AuthResult::Success) = handle.authenticate_password("root", "").await {
                    return Ok(Self {
                        handle,
                        auth_label: "empty".to_string(),
                        username: "root".to_string(),
                    });
                }
                let _ = handle
                    .disconnect(russh::Disconnect::ByApplication, "", "en")
                    .await;
            }
        }

        for (user, pw, lbl) in attempts {
            let conn_res = tokio::time::timeout(
                Duration::from_secs(timeout_secs.max(4)),
                client::connect(cfg.clone(), &addr, AcceptAnyHostKey),
            )
            .await;
            let mut handle = match conn_res {
                Ok(Ok(h)) => h,
                Ok(Err(e)) => {
                    last_err = format!("SSH connect: {}", e);
                    break;
                }
                Err(_) => {
                    last_err = "انتهت مهلة اتصال SSH".to_string();
                    break;
                }
            };
            match tokio::time::timeout(
                Duration::from_secs(8),
                handle.authenticate_password(&user, &pw),
            )
            .await
            {
                Ok(Ok(AuthResult::Success)) => {
                    return Ok(Self {
                        handle,
                        auth_label: lbl,
                        username: user,
                    });
                }
                Ok(Ok(AuthResult::Failure { .. })) => {
                    last_err = "كلمة مرور SSH غير مطابقة".to_string();
                }
                Ok(Err(e)) => {
                    last_err = format!("SSH auth error: {}", e);
                }
                Err(_) => {
                    last_err = "انتهت مهلة المصادقة".to_string();
                }
            }
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        }

        Err(last_err)
    }

    pub async fn exec_script(
        &self,
        script: &str,
        timeout_secs: u64,
    ) -> Result<(i32, String, String), String> {
        let mut ch = tokio::time::timeout(
            Duration::from_secs(8),
            self.handle.channel_open_session(),
        )
        .await
        .map_err(|_| "انتهت مهلة فتح قناة SSH".to_string())?
        .map_err(|e| format!("channel open failed: {}", e))?;

        ch.exec(true, b"sh -s".to_vec())
            .await
            .map_err(|e| format!("exec sh -s failed: {}", e))?;

        let payload = format!("{}\nexit\n", script);
        // Send in safe 16KB chunks to avoid remote flow stalls on constrained routers
        for chunk in payload.as_bytes().chunks(16384) {
            ch.data(chunk)
                .await
                .map_err(|e| format!("channel write err: {}", e))?;
        }
        ch.eof().await.map_err(|e| format!("channel eof err: {}", e))?;

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut exit_code = 0i32;

        let read_fut = async {
            while let Some(msg) = ch.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout_buf.extend_from_slice(&data),
                    ChannelMsg::ExtendedData { data, ext } => {
                        if ext == 1 {
                            stderr_buf.extend_from_slice(&data);
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = exit_status as i32;
                    }
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
        };

        tokio::time::timeout(Duration::from_secs(timeout_secs.max(5)), read_fut)
            .await
            .map_err(|_| "انتهت مهلة تنفيذ أمر SSH".to_string())?;

        Ok((
            exit_code,
            String::from_utf8_lossy(&stdout_buf).to_string(),
            String::from_utf8_lossy(&stderr_buf).to_string(),
        ))
    }

    pub async fn close(self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }
}

// ===================== PURE-RUST TAR.GZ MERGE & SHADOW CRYPT =====================

const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn crypt_to64(mut v: u32, mut n: usize, out: &mut Vec<u8>) {
    while n > 0 {
        out.push(CRYPT_B64[(v & 0x3f) as usize]);
        v >>= 6;
        n -= 1;
    }
}

fn crypt_md5(key: &[u8], salt: &[u8]) -> String {
    let salt = &salt[..salt.len().min(8)];
    let mut ctx = Md5::new();
    ctx.update(key);
    ctx.update(b"$1$");
    ctx.update(salt);

    let mut alt = Md5::new();
    alt.update(key);
    alt.update(salt);
    alt.update(key);
    let alt_res = alt.finalize();

    let mut i = key.len();
    while i > 16 {
        ctx.update(&alt_res);
        i -= 16;
    }
    ctx.update(&alt_res[..i]);

    let mut bit = key.len();
    while bit > 0 {
        if (bit & 1) != 0 {
            ctx.update(&[0u8]);
        } else if !key.is_empty() {
            ctx.update(&key[..1]);
        }
        bit >>= 1;
    }
    let mut final_res = ctx.finalize();

    for round in 0..1000usize {
        let mut c = Md5::new();
        if (round & 1) != 0 {
            c.update(key);
        } else {
            c.update(&final_res);
        }
        if round % 3 != 0 {
            c.update(salt);
        }
        if round % 7 != 0 {
            c.update(key);
        }
        if (round & 1) != 0 {
            c.update(&final_res);
        } else {
            c.update(key);
        }
        final_res = c.finalize();
    }

    let mut b64 = Vec::with_capacity(24);
    let pack = |a: u8, b: u8, c: u8| ((a as u32) << 16) | ((b as u32) << 8) | (c as u32);
    crypt_to64(pack(final_res[0], final_res[6], final_res[12]), 4, &mut b64);
    crypt_to64(pack(final_res[1], final_res[7], final_res[13]), 4, &mut b64);
    crypt_to64(pack(final_res[2], final_res[8], final_res[14]), 4, &mut b64);
    crypt_to64(pack(final_res[3], final_res[9], final_res[15]), 4, &mut b64);
    crypt_to64(pack(final_res[4], final_res[10], final_res[5]), 4, &mut b64);
    crypt_to64(final_res[11] as u32, 2, &mut b64);

    format!(
        "$1${}${}",
        String::from_utf8_lossy(salt),
        String::from_utf8_lossy(&b64)
    )
}

fn crypt_sha256_or_512(key: &[u8], salt_part: &str, is_512: bool) -> Option<String> {
    let mut rounds = 5000usize;
    let mut custom_rounds = false;
    let salt_str = if let Some((r_part, s_rest)) = salt_part.split_once('$') {
        if let Some(num_s) = r_part.strip_prefix("rounds=") {
            rounds = num_s.parse::<usize>().ok()?.clamp(1000, 999_999_999);
            custom_rounds = true;
            s_rest
        } else {
            r_part
        }
    } else {
        salt_part
    };
    let salt = &salt_str.as_bytes()[..salt_str.len().min(16)];
    let digest_len = if is_512 { 64 } else { 32 };

    let digest_slice = |chunks: &[&[u8]]| -> Vec<u8> {
        if is_512 {
            let mut h = Sha512::new();
            for c in chunks {
                h.update(c);
            }
            h.finalize().to_vec()
        } else {
            let mut h = Sha256::new();
            for c in chunks {
                h.update(c);
            }
            h.finalize().to_vec()
        }
    };

    let alt = digest_slice(&[key, salt, key]);
    let mut ctx_buf = Vec::new();
    ctx_buf.extend_from_slice(key);
    ctx_buf.extend_from_slice(salt);
    let mut k_rem = key.len();
    while k_rem > digest_len {
        ctx_buf.extend_from_slice(&alt);
        k_rem -= digest_len;
    }
    ctx_buf.extend_from_slice(&alt[..k_rem]);
    let mut cnt = key.len();
    while cnt > 0 {
        if (cnt & 1) != 0 {
            ctx_buf.extend_from_slice(&alt);
        } else {
            ctx_buf.extend_from_slice(key);
        }
        cnt >>= 1;
    }
    let mut final_res = digest_slice(&[&ctx_buf]);

    let mut dp_buf = Vec::with_capacity(key.len() * digest_len);
    for _ in 0..key.len() {
        dp_buf.extend_from_slice(key);
    }
    let dp = digest_slice(&[&dp_buf]);
    let mut p_seq = Vec::with_capacity(key.len());
    let mut rem = key.len();
    while rem > digest_len {
        p_seq.extend_from_slice(&dp);
        rem -= digest_len;
    }
    p_seq.extend_from_slice(&dp[..rem]);

    let s_reps = 16usize + final_res[0] as usize;
    let mut ds_buf = Vec::with_capacity(s_reps * salt.len());
    for _ in 0..s_reps {
        ds_buf.extend_from_slice(salt);
    }
    let ds = digest_slice(&[&ds_buf]);
    let mut s_seq = Vec::with_capacity(salt.len());
    let mut s_rem = salt.len();
    while s_rem > digest_len {
        s_seq.extend_from_slice(&ds);
        s_rem -= digest_len;
    }
    s_seq.extend_from_slice(&ds[..s_rem]);

    for r in 0..rounds {
        let mut c_in = Vec::with_capacity(digest_len * 2 + p_seq.len() + s_seq.len());
        if (r & 1) != 0 {
            c_in.extend_from_slice(&p_seq);
        } else {
            c_in.extend_from_slice(&final_res);
        }
        if r % 3 != 0 {
            c_in.extend_from_slice(&s_seq);
        }
        if r % 7 != 0 {
            c_in.extend_from_slice(&p_seq);
        }
        if (r & 1) != 0 {
            c_in.extend_from_slice(&final_res);
        } else {
            c_in.extend_from_slice(&p_seq);
        }
        final_res = digest_slice(&[&c_in]);
    }

    let mut b64 = Vec::with_capacity(96);
    let pack = |a: u8, b: u8, c: u8| ((a as u32) << 16) | ((b as u32) << 8) | (c as u32);
    if is_512 {
        let perm = [
            (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26),
            (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32),
            (12, 33, 54), (34, 55, 13), (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38),
            (18, 39, 60), (40, 61, 19), (62, 20, 41),
        ];
        for (a, b, c) in perm {
            crypt_to64(pack(final_res[a], final_res[b], final_res[c]), 4, &mut b64);
        }
        crypt_to64(final_res[63] as u32, 2, &mut b64);
    } else {
        let perm = [
            (0, 10, 20), (21, 1, 11), (12, 22, 2), (3, 13, 23), (24, 4, 14),
            (15, 25, 5), (6, 16, 26), (27, 7, 17), (18, 28, 8), (9, 19, 29),
        ];
        for (a, b, c) in perm {
            crypt_to64(pack(final_res[a], final_res[b], final_res[c]), 4, &mut b64);
        }
        crypt_to64(((final_res[31] as u32) << 8) | (final_res[30] as u32), 3, &mut b64);
    }

    let pref = if is_512 { "$6$" } else { "$5$" };
    let r_hdr = if custom_rounds {
        format!("rounds={}$", rounds)
    } else {
        String::new()
    };
    Some(format!(
        "{}{}{}${}",
        pref,
        r_hdr,
        String::from_utf8_lossy(salt),
        String::from_utf8_lossy(&b64)
    ))
}

pub fn verify_shadow_crypt(password: &str, shadow_hash: &str) -> bool {
    let sh = shadow_hash.trim();
    if sh.is_empty() || sh == "*" || sh == "!" || sh == "!!" || sh == "x" {
        return false;
    }
    if let Some(rest) = sh.strip_prefix("$1$") {
        let Some((salt, _)) = rest.split_once('$') else {
            return false;
        };
        let computed = crypt_md5(password.as_bytes(), salt.as_bytes());
        return constant_time_eq(computed.as_bytes(), sh.as_bytes());
    }
    if let Some(rest) = sh.strip_prefix("$5$") {
        let Some((prefix_and_salt, _)) = rest.rsplit_once('$') else {
            return false;
        };
        if let Some(computed) = crypt_sha256_or_512(password.as_bytes(), prefix_and_salt, false) {
            return constant_time_eq(computed.as_bytes(), sh.as_bytes());
        }
    }
    if let Some(rest) = sh.strip_prefix("$6$") {
        let Some((prefix_and_salt, _)) = rest.rsplit_once('$') else {
            return false;
        };
        if let Some(computed) = crypt_sha256_or_512(password.as_bytes(), prefix_and_salt, true) {
            return constant_time_eq(computed.as_bytes(), sh.as_bytes());
        }
    }
    false
}

/// Inspect downloaded OpenWrt `cgi-backup` tar.gz in memory, check `etc/shadow` hashes against
/// the network operator's configured password groups (zero blind brute-forcing).
pub fn match_shadow_in_backup(backup_tgz: &[u8], creds: &[CredGroup]) -> Option<(String, String)> {
    let dec = GzDecoder::new(Cursor::new(backup_tgz));
    let mut ar = Archive::new(dec);
    let mut shadow_txt = String::new();
    if let Ok(entries) = ar.entries() {
        for entry in entries.flatten() {
            if let Ok(p) = entry.path() {
                let ps = p.to_string_lossy();
                let clean = ps.trim_start_matches("./").trim_start_matches('/');
                if clean == "etc/shadow" {
                    let mut entry = entry;
                    let _ = entry.read_to_string(&mut shadow_txt);
                    break;
                }
            }
        }
    }
    if shadow_txt.is_empty() {
        return None;
    }

    let mut hashes: Vec<(String, String)> = Vec::new();
    for line in shadow_txt.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 2 && (parts[0] == "root" || parts[0] == "admin") {
            let h = parts[1].trim();
            if h.starts_with("$1$") || h.starts_with("$5$") || h.starts_with("$6$") {
                hashes.push((parts[0].to_string(), h.to_string()));
            }
        }
    }
    // Check `root` first
    hashes.sort_by_key(|(u, _)| if u == "root" { 0 } else { 1 });

    let mut pw_pool: Vec<String> = Vec::new();
    for g in creds {
        for p in &g.passwords {
            if !p.is_empty() && !pw_pool.contains(p) {
                pw_pool.push(p.clone());
            }
        }
    }
    for (user, h) in hashes {
        for pw in &pw_pool {
            if verify_shadow_crypt(pw, &h) {
                return Some((user, pw.clone()));
            }
        }
    }
    None
}

/// Build an OpenWrt `sysupgrade --restore-backup` `.tar.gz` safely in memory:
/// - Preserves ALL entries from `baseline_backup_tgz` (if given), so zero customer Wi-Fi/VLAN/IP loss!
/// - Injects `etc/config/dropbear`, `etc/rc.d/S19dropbear`, `etc/dropbear/authorized_keys` (with ephemeral key),
///   and optionally a matching-arch static `usr/sbin/dropbear` binary if missing from `/rom`.
#[allow(dead_code)]
pub fn build_universal_ssh_patch_tgz(
    baseline_backup_tgz: Option<&[u8]>,
    ephem_pub_openssh: Option<&str>,
    static_dropbear_bytes: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    build_universal_ssh_patch_tgz_ex(baseline_backup_tgz, ephem_pub_openssh, static_dropbear_bytes, &[])
}

/// Extended OpenWrt backup-merge archive builder supporting extra `.ipk` extracted files
/// (regular files + symlinks) and `rc.local` SSH key boot starter (L4/L5 compatible).
pub fn build_universal_ssh_patch_tgz_ex(
    baseline_backup_tgz: Option<&[u8]>,
    ephem_pub_openssh: Option<&str>,
    static_dropbear_bytes: Option<&[u8]>,
    extra_files: &[(String, u32, Option<String>, Vec<u8>)],
) -> Result<Vec<u8>, String> {
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(enc);
    let mut existing_auth_keys = String::new();
    let mut existing_rc_local = String::new();
    let extra_names: std::collections::HashSet<String> =
        extra_files.iter().map(|(n, _, _, _)| n.trim_start_matches('/').to_string()).collect();

    if let Some(orig) = baseline_backup_tgz {
        let dec = GzDecoder::new(Cursor::new(orig));
        let mut ar = Archive::new(dec);
        if let Ok(entries) = ar.entries() {
            for entry_res in entries {
                let Ok(mut entry) = entry_res else { continue };
                let Ok(p) = entry.path().map(|x| x.to_path_buf()) else {
                    continue;
                };
                let clean = p
                    .to_string_lossy()
                    .trim_start_matches("./")
                    .trim_start_matches('/')
                    .to_string();
                if clean == "etc/dropbear/authorized_keys" {
                    let _ = entry.read_to_string(&mut existing_auth_keys);
                    continue;
                }
                if clean == "etc/rc.local" {
                    let _ = entry.read_to_string(&mut existing_rc_local);
                    continue;
                }
                if clean == "etc/config/dropbear"
                    || clean == "etc/rc.d/S19dropbear"
                    || extra_names.contains(&clean)
                    || (static_dropbear_bytes.is_some() && clean == "usr/sbin/dropbear")
                {
                    continue;
                }
                let hdr = entry.header().clone();
                if entry.header().entry_type().is_dir() {
                    let mut nh = Header::new_ustar();
                    nh.set_entry_type(EntryType::Directory);
                    nh.set_mode(hdr.mode().unwrap_or(0o755));
                    nh.set_size(0);
                    nh.set_mtime(hdr.mtime().unwrap_or(1_700_000_000));
                    nh.set_cksum();
                    let _ = builder.append_data(&mut nh, &clean, std::io::empty());
                } else if entry.header().entry_type().is_symlink() {
                    if let Ok(Some(link)) = entry.link_name() {
                        let mut nh = Header::new_ustar();
                        nh.set_entry_type(EntryType::Symlink);
                        nh.set_mode(0o777);
                        nh.set_size(0);
                        nh.set_mtime(hdr.mtime().unwrap_or(1_700_000_000));
                        let link_s = link.to_string_lossy().to_string();
                        let _ = builder.append_link(&mut nh, &clean, &link_s);
                    }
                } else if entry.header().entry_type().is_file() {
                    let mut data = Vec::new();
                    if entry.read_to_end(&mut data).is_ok() {
                        let mut nh = Header::new_ustar();
                        nh.set_entry_type(EntryType::Regular);
                        nh.set_mode(hdr.mode().unwrap_or(0o644));
                        nh.set_size(data.len() as u64);
                        nh.set_mtime(hdr.mtime().unwrap_or(1_700_000_000));
                        nh.set_cksum();
                        let _ = builder.append_data(&mut nh, &clean, &data[..]);
                    }
                }
            }
        }
    }

    let append_file = |b: &mut Builder<GzEncoder<Vec<u8>>>, path: &str, mode: u32, data: &[u8]| -> Result<(), String> {
        let mut h = Header::new_ustar();
        h.set_entry_type(EntryType::Regular);
        h.set_mode(mode);
        h.set_size(data.len() as u64);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, path, data)
            .map_err(|e| format!("tar append {}: {}", path, e))
    };

    let dropbear_cfg = b"config dropbear\n\toption PasswordAuth 'on'\n\toption RootPasswordAuth 'on'\n\toption Port '22'\n";
    append_file(&mut builder, "etc/config/dropbear", 0o600, dropbear_cfg)?;

    let mut lh = Header::new_ustar();
    lh.set_entry_type(EntryType::Symlink);
    lh.set_mode(0o777);
    lh.set_size(0);
    lh.set_mtime(1_700_000_000);
    builder
        .append_link(&mut lh, "etc/rc.d/S19dropbear", "../init.d/dropbear")
        .map_err(|e| format!("tar link S19dropbear: {}", e))?;

    if let Some(pub_line) = ephem_pub_openssh {
        let mut dh = Header::new_ustar();
        dh.set_entry_type(EntryType::Directory);
        dh.set_mode(0o700);
        dh.set_size(0);
        dh.set_mtime(1_700_000_000);
        dh.set_cksum();
        let _ = builder.append_data(&mut dh, "etc/dropbear", std::io::empty());

        let mut merged_keys = existing_auth_keys
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.contains(EPHEM_KEY_MARKER))
            .collect::<Vec<_>>()
            .join("\n");
        if !merged_keys.is_empty() {
            merged_keys.push('\n');
        }
        merged_keys.push_str(pub_line.trim());
        merged_keys.push('\n');
        append_file(
            &mut builder,
            "etc/dropbear/authorized_keys",
            0o600,
            merged_keys.as_bytes(),
        )?;
    }

    for (nm, mode, link_opt, data) in extra_files {
        let clean = nm.trim_start_matches("./").trim_start_matches('/');
        if clean.is_empty() {
            continue;
        }
        if let Some(target_link) = link_opt {
            let mut lh = Header::new_ustar();
            lh.set_entry_type(EntryType::Symlink);
            lh.set_mode(*mode);
            lh.set_size(0);
            lh.set_mtime(1_700_000_000);
            let _ = builder.append_link(&mut lh, clean, target_link);
        } else {
            append_file(&mut builder, clean, *mode, data)?;
        }
    }

    if let Some(bin) = static_dropbear_bytes {
        append_file(&mut builder, "usr/sbin/dropbear", 0o755, bin)?;
    }

    // Ensure authorized_keys perms & dropbear startup even when rc.d symlinks are ignored
    let boot_snip = "\n# alqanas-ssh-starter\nchmod 0600 /etc/dropbear/authorized_keys 2>/dev/null\n[ -x /usr/sbin/dropbear ] && chmod +x /usr/sbin/dropbear /etc/init.d/dropbear 2>/dev/null\n/etc/init.d/dropbear enable 2>/dev/null\n/etc/init.d/dropbear restart 2>/dev/null || /etc/init.d/dropbear start 2>/dev/null\n";
    let merged_rc = if existing_rc_local.trim().is_empty() {
        format!("#!/bin/sh\n{}\nexit 0\n", boot_snip.trim())
    } else if existing_rc_local.contains("alqanas-ssh-starter") {
        existing_rc_local
    } else if let Some(pos) = existing_rc_local.rfind("exit 0") {
        format!("{}{}\n{}", &existing_rc_local[..pos], boot_snip, &existing_rc_local[pos..])
    } else {
        format!("{}\n{}\nexit 0\n", existing_rc_local, boot_snip)
    };
    append_file(&mut builder, "etc/rc.local", 0o755, merged_rc.as_bytes())?;

    let enc = builder
        .into_inner()
        .map_err(|e| format!("tar finalize: {}", e))?;
    enc.finish().map_err(|e| format!("gzip finish: {}", e))
}
