//! ALQANAS Offline Signing & Provisioning CLI (`alqanas-sign`)
//!
//! Runs strictly on the vendor/developer machine (NEVER deployed to client boxes).
//! Supports:
//!   - `keygen [out_key_file]`                  Generate Ed25519 PKCS#8 private key + print hex public key
//!   - `pubkey <private.key>`                   Print hex public key (`PACKS_PUBKEY_HEX`)
//!   - `sign-pack <private.key> <pack.json> [out.json]`
//!                                              Sign a Strategy Pack JSON (canonical payload matching packs.rs)
//!   - `verify-pack <pubkey_hex> <pack.json>`   Verify a Strategy Pack signature offline
//!   - `sign-file <private.key> <file> [out.sig]`
//!                                              Sign any file (OTA binary / license payload) -> hex signature
//!   - `verify-file <pubkey_hex> <file> <sig_hex_or_file>`
//!                                              Verify a file signature offline
//!   - `derive-root-pass <private.key> <ALQ-ID>`
//!                                              Deterministically derive unique root password + PBKDF2-SHA256 hash

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde_json::Value;
use sha2::Sha256;
use std::env;
use std::fs;
use std::path::Path;
use std::process;

type HmacSha256 = Hmac<Sha256>;

fn print_usage() {
    eprintln!(
        r#"ALQANAS Offline Signing & Provisioning CLI (alqanas-sign)

Usage:
  alqanas-sign keygen [private.key]
  alqanas-sign pubkey <private.key>
  alqanas-sign sign-pack <private.key> <pack.json> [out.json]
  alqanas-sign verify-pack <pubkey_hex> <pack.json>
  alqanas-sign sign-file <private.key> <file> [out.sig]
  alqanas-sign verify-file <pubkey_hex> <file> <sig_hex_or_file>
  alqanas-sign derive-root-pass <private.key> <ALQ-XXXX-XXXX-XXXX>
  alqanas-sign sign-license <private.key> <ALQ-ID> <customer_name> [out.license.sig]
  alqanas-sign unlock <private.key> <ALQ-ID> <challenge_nonce> <U1|U2|U3>
"#
    );
}

fn load_keypair(key_path: &str) -> Result<(Ed25519KeyPair, Vec<u8>), String> {
    let raw = fs::read(key_path).map_err(|e| format!("Failed to read key '{}': {}", key_path, e))?;
    let pkcs8 = if let Ok(s) = std::str::from_utf8(&raw) {
        let trimmed = s.trim();
        if let Ok(decoded) = hex::decode(trimmed) {
            decoded
        } else {
            raw
        }
    } else {
        raw
    };
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| "Invalid Ed25519 PKCS#8 private key file".to_string())?;
    Ok((kp, pkcs8))
}

fn canonical_pack_payload(v: &Value) -> String {
    let mut cloned = v.clone();
    if let Some(o) = cloned.as_object_mut() {
        o.remove("signature_hex");
        o.remove("source");
    }
    serde_json::to_string(&cloned).unwrap_or_default()
}

fn hash_password_pbkdf2(plain: &str) -> String {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt_hex = hex::encode(salt_bytes);
    let iters = 200_000u32;
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(plain.as_bytes(), salt_hex.as_bytes(), iters, &mut dk);
    format!("pbkdf2_sha256${}${}${}", iters, salt_hex, hex::encode(dk))
}

fn cmd_keygen(out_path: &str) -> Result<(), String> {
    if Path::new(out_path).exists() {
        return Err(format!(
            "Refusing to overwrite existing key file '{}'. Specify a new path.",
            out_path
        ));
    }
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "Failed to generate Ed25519 keypair".to_string())?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| "Failed to parse generated keypair".to_string())?;
    let pk_hex = hex::encode(kp.public_key().as_ref());
    fs::write(out_path, format!("{}\n", hex::encode(pkcs8.as_ref())))
        .map_err(|e| format!("Failed to write '{}': {}", out_path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out_path, fs::Permissions::from_mode(0o600));
    }
    println!("Private key saved to: {} (KEEP SECRET & OFFLINE)", out_path);
    println!("PACKS_PUBKEY_HEX={}", pk_hex);
    Ok(())
}

fn cmd_pubkey(key_path: &str) -> Result<(), String> {
    let (kp, _) = load_keypair(key_path)?;
    println!("PACKS_PUBKEY_HEX={}", hex::encode(kp.public_key().as_ref()));
    Ok(())
}

fn cmd_sign_pack(key_path: &str, pack_path: &str, out_path: Option<&str>) -> Result<(), String> {
    let (kp, _) = load_keypair(key_path)?;
    let raw = fs::read_to_string(pack_path)
        .map_err(|e| format!("Failed to read pack '{}': {}", pack_path, e))?;
    let mut val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid JSON in '{}': {}", pack_path, e))?;
    let canonical = canonical_pack_payload(&val);
    let sig = kp.sign(canonical.as_bytes());
    let sig_hex = hex::encode(sig.as_ref());
    let obj = val
        .as_object_mut()
        .ok_or_else(|| "Strategy Pack root must be a JSON object".to_string())?;
    obj.insert("signature_hex".into(), Value::String(sig_hex.clone()));
    obj.remove("source");
    let pretty = serde_json::to_string_pretty(&val)
        .map_err(|e| format!("Failed to serialize signed pack: {}", e))?;
    let dest = out_path.unwrap_or(pack_path);
    fs::write(dest, format!("{}\n", pretty))
        .map_err(|e| format!("Failed to write '{}': {}", dest, e))?;
    println!("Signed Strategy Pack -> {}", dest);
    println!("signature_hex={}", sig_hex);
    Ok(())
}

fn cmd_verify_pack(pubkey_hex: &str, pack_path: &str) -> Result<(), String> {
    let pk = hex::decode(pubkey_hex.trim()).map_err(|_| "Invalid pubkey hex".to_string())?;
    let raw = fs::read_to_string(pack_path)
        .map_err(|e| format!("Failed to read pack '{}': {}", pack_path, e))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid JSON in '{}': {}", pack_path, e))?;
    let sig_hex = val
        .get("signature_hex")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if sig_hex.is_empty() {
        return Err("Pack has no signature_hex field".to_string());
    }
    let sig = hex::decode(sig_hex).map_err(|_| "Invalid signature_hex".to_string())?;
    let canonical = canonical_pack_payload(&val);
    let verifier = UnparsedPublicKey::new(&ED25519, &pk);
    verifier
        .verify(canonical.as_bytes(), &sig)
        .map_err(|_| "INVALID SIGNATURE".to_string())?;
    println!("VALID SIGNATURE ✓ ({})", pack_path);
    Ok(())
}

fn cmd_sign_file(key_path: &str, file_path: &str, out_sig: Option<&str>) -> Result<(), String> {
    let (kp, _) = load_keypair(key_path)?;
    let data = fs::read(file_path)
        .map_err(|e| format!("Failed to read file '{}': {}", file_path, e))?;
    let sig = kp.sign(&data);
    let sig_hex = hex::encode(sig.as_ref());
    if let Some(dest) = out_sig {
        fs::write(dest, format!("{}\n", sig_hex))
            .map_err(|e| format!("Failed to write '{}': {}", dest, e))?;
        println!("Signature written to: {}", dest);
    }
    println!("signature_hex={}", sig_hex);
    Ok(())
}

fn cmd_verify_file(pubkey_hex: &str, file_path: &str, sig_arg: &str) -> Result<(), String> {
    let pk = hex::decode(pubkey_hex.trim()).map_err(|_| "Invalid pubkey hex".to_string())?;
    let data = fs::read(file_path)
        .map_err(|e| format!("Failed to read file '{}': {}", file_path, e))?;
    let sig_str = if Path::new(sig_arg).is_file() {
        fs::read_to_string(sig_arg)
            .map_err(|e| format!("Failed to read sig file '{}': {}", sig_arg, e))?
    } else {
        sig_arg.to_string()
    };
    let sig = hex::decode(sig_str.trim()).map_err(|_| "Invalid signature hex".to_string())?;
    let verifier = UnparsedPublicKey::new(&ED25519, &pk);
    verifier
        .verify(&data, &sig)
        .map_err(|_| "INVALID SIGNATURE".to_string())?;
    println!("VALID FILE SIGNATURE ✓ ({})", file_path);
    Ok(())
}

fn cmd_derive_root_pass(key_path: &str, hw_id: &str) -> Result<(), String> {
    let (_, pkcs8) = load_keypair(key_path)?;
    let norm_id = hw_id.trim().to_uppercase();
    if norm_id.len() < 6 {
        return Err("Hardware ID is too short (expected e.g. ALQ-XXXX-XXXX-XXXX)".to_string());
    }
    let mut mac = HmacSha256::new_from_slice(&pkcs8).map_err(|_| "HMAC init failed".to_string())?;
    mac.update(format!("ALQANAS_ROOT_PW_V1:{}", norm_id).as_bytes());
    let digest = mac.finalize().into_bytes();
    // 12 bytes -> 16 clean URL-safe ASCII characters
    let pass = URL_SAFE_NO_PAD.encode(&digest[..12]);
    let hash = hash_password_pbkdf2(&pass);
    println!("Hardware ID:    {}", norm_id);
    println!("Root Password:  {}", pass);
    println!("ROOT_PASS_HASH={}", hash);
    Ok(())
}

fn cmd_sign_license(
    key_path: &str,
    hw_id: &str,
    customer: &str,
    out_path: Option<&str>,
) -> Result<(), String> {
    let (kp, _) = load_keypair(key_path)?;
    let norm_id = hw_id.trim().to_uppercase();
    let mut obj = serde_json::json!({
        "hw_id": norm_id,
        "customer": customer.trim(),
        "tier": "commercial",
        "v": 1
    });
    let canonical = serde_json::to_string(&obj).unwrap_or_default();
    let sig = kp.sign(canonical.as_bytes());
    let sig_hex = hex::encode(sig.as_ref());
    if let Some(m) = obj.as_object_mut() {
        m.insert("signature_hex".into(), Value::String(sig_hex));
    }
    let pretty = serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())?;
    let dest = out_path.unwrap_or(".license.sig");
    fs::write(dest, format!("{}\n", pretty))
        .map_err(|e| format!("Failed to write '{}': {}", dest, e))?;
    println!("Signed License -> {} (HW: {}, Customer: {})", dest, norm_id, customer.trim());
    Ok(())
}

fn cmd_unlock(key_path: &str, hw_id: &str, challenge: &str, level: &str) -> Result<(), String> {
    let (kp, _) = load_keypair(key_path)?;
    let norm_id = hw_id.trim().to_uppercase();
    let norm_ch = challenge.trim().to_uppercase();
    let norm_lvl = level.trim().to_uppercase();
    if !matches!(norm_lvl.as_str(), "U1" | "U2" | "U3") {
        return Err("Unlock level must be U1 (Brute-Force), U2 (Network), or U3 (Master)".into());
    }
    let msg = format!("ALQ_UNLOCK:{}:{}:{}", norm_lvl, norm_id, norm_ch);
    let sig = kp.sign(msg.as_bytes());
    let code = format!("{}:{}", norm_lvl, hex::encode(sig.as_ref()));
    println!("Hardware ID:  {}", norm_id);
    println!("Challenge:    {}", norm_ch);
    println!("Level:        {}", norm_lvl);
    println!("UNLOCK_CODE={}", code);
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(1);
    }
    let res = match args[1].as_str() {
        "keygen" => {
            let out = args.get(2).map(|s| s.as_str()).unwrap_or("alqanas_vendor_ed25519.key");
            cmd_keygen(out)
        }
        "pubkey" if args.len() >= 3 => cmd_pubkey(&args[2]),
        "sign-pack" if args.len() >= 4 => {
            cmd_sign_pack(&args[2], &args[3], args.get(4).map(|s| s.as_str()))
        }
        "verify-pack" if args.len() >= 4 => cmd_verify_pack(&args[2], &args[3]),
        "sign-file" if args.len() >= 4 => {
            cmd_sign_file(&args[2], &args[3], args.get(4).map(|s| s.as_str()))
        }
        "verify-file" if args.len() >= 5 => cmd_verify_file(&args[2], &args[3], &args[4]),
        "derive-root-pass" if args.len() >= 4 => cmd_derive_root_pass(&args[2], &args[3]),
        "sign-license" if args.len() >= 5 => {
            cmd_sign_license(&args[2], &args[3], &args[4], args.get(5).map(|s| s.as_str()))
        }
        "unlock" if args.len() >= 6 => cmd_unlock(&args[2], &args[3], &args[4], &args[5]),
        _ => {
            print_usage();
            process::exit(1);
        }
    };
    if let Err(e) = res {
        eprintln!("Error: {}", e);
        process::exit(1);
    }
}
