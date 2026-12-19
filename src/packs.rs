use crate::config::AppConfig;
use ring::signature;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StrategyPack {
    pub id: String,
    pub family: String,
    #[serde(default)]
    pub boards: Vec<String>,
    #[serde(default)]
    pub kernel_prefixes: Vec<String>,
    #[serde(default)]
    pub distribution: String,
    #[serde(default)]
    pub version_prefix: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub patch: String,
    #[serde(default)]
    pub patch_ssh_only: String,
    #[serde(default)]
    pub patch_ssh_snmp: String,
    #[serde(default)]
    pub snmp_blocked: bool,
    #[serde(default)]
    pub snmp_block_reason: String,
    #[serde(default)]
    pub ubus_prefer_admin: bool,
    #[serde(default)]
    pub ssh_root_only: bool,
    #[serde(default)]
    pub auth_none_hint: bool,
    #[serde(default)]
    pub supports_live_ubus_unlock: bool,
    #[serde(default)]
    pub supports_zero_reboot_ssh_tar: bool,
    #[serde(default)]
    pub min_overlay_kb: i64,
    #[serde(default = "default_reboot_wait")]
    pub reboot_wait_sec: u64,
    #[serde(default)]
    pub signature_hex: String,
    #[serde(default)]
    pub source: String,
}

fn default_reboot_wait() -> u64 {
    60
}

pub fn builtin_packs() -> Vec<StrategyPack> {
    vec![
        StrategyPack {
            id: "lg_7500e".into(),
            family: "LG WIFI-7500E".into(),
            boards: vec!["lg,wifi-7500e".into()],
            kernel_prefixes: vec!["5.10.".into()],
            distribution: String::new(),
            version_prefix: String::new(),
            target: String::new(),
            patch: "universal-LG7500E-ssh-snmp-v3.tar.gz".into(),
            patch_ssh_only: "universal-LG7500E-ssh-snmp-v3.tar.gz".into(),
            patch_ssh_snmp: "universal-LG7500E-ssh-snmp-v3.tar.gz".into(),
            snmp_blocked: false,
            snmp_block_reason: String::new(),
            ubus_prefer_admin: false,
            ssh_root_only: true,
            auth_none_hint: false,
            supports_live_ubus_unlock: false,
            supports_zero_reboot_ssh_tar: true,
            min_overlay_kb: 0,
            reboot_wait_sec: 60,
            signature_hex: String::new(),
            source: "builtin".into(),
        },
        StrategyPack {
            id: "kt_hossam".into(),
            family: "KT-9200 (الحسام)".into(),
            boards: vec!["kt,ti04-708u".into(), "kt,ti04-708h".into(), "kt,ith-708w".into()],
            kernel_prefixes: vec!["5.10.".into()],
            distribution: String::new(),
            version_prefix: String::new(),
            target: String::new(),
            patch: "universal-KT9200-Ahosam-ssh-snmp-v2.tar.gz".into(),
            patch_ssh_only: "universal-KT9200-Ahosam-ssh-snmp-v2.tar.gz".into(),
            patch_ssh_snmp: "universal-KT9200-Ahosam-ssh-snmp-v2.tar.gz".into(),
            snmp_blocked: false,
            snmp_block_reason: String::new(),
            ubus_prefer_admin: false,
            ssh_root_only: true,
            auth_none_hint: false,
            supports_live_ubus_unlock: false,
            supports_zero_reboot_ssh_tar: true,
            min_overlay_kb: 0,
            reboot_wait_sec: 60,
            signature_hex: String::new(),
            source: "builtin".into(),
        },
        StrategyPack {
            id: "kt_malaki".into(),
            family: "KT-9200 (الملكي)".into(),
            boards: vec!["kt,kt9200ti".into()],
            kernel_prefixes: vec!["6.6.".into(), "5.15.".into()],
            distribution: String::new(),
            version_prefix: String::new(),
            target: String::new(),
            patch: "universal-KT9200-AlMalaki-ssh-snmp-v2.tar.gz".into(),
            patch_ssh_only: "universal-KT9200-AlMalaki-ssh-snmp-v2.tar.gz".into(),
            patch_ssh_snmp: "universal-KT9200-AlMalaki-ssh-snmp-v2.tar.gz".into(),
            snmp_blocked: false,
            snmp_block_reason: String::new(),
            ubus_prefer_admin: false,
            ssh_root_only: true,
            auth_none_hint: false,
            supports_live_ubus_unlock: false,
            supports_zero_reboot_ssh_tar: true,
            min_overlay_kb: 0,
            reboot_wait_sec: 60,
            signature_hex: String::new(),
            source: "builtin".into(),
        },
        StrategyPack {
            id: "zte_e8822_sakhr".into(),
            family: "ZTE E8822 (صخر / OpenWrt 22.03.5)".into(),
            boards: vec!["zte,e8822".into()],
            kernel_prefixes: vec!["5.10.".into()],
            distribution: "ZTE_E8822".into(),
            version_prefix: String::new(),
            target: String::new(),
            patch: "universal-ZTE-E8822-Sakhr-ssh-snmp-v1.tar.gz".into(),
            patch_ssh_only: "universal-ZTE-E8822-Sakhr-ssh-only-v1.tar.gz".into(),
            patch_ssh_snmp: "universal-ZTE-E8822-Sakhr-ssh-snmp-v1.tar.gz".into(),
            snmp_blocked: false,
            snmp_block_reason: String::new(),
            ubus_prefer_admin: false,
            ssh_root_only: true,
            auth_none_hint: true,
            supports_live_ubus_unlock: false,
            supports_zero_reboot_ssh_tar: true,
            min_overlay_kb: 0,
            reboot_wait_sec: 60,
            signature_hex: String::new(),
            source: "builtin".into(),
        },
        StrategyPack {
            id: "haier_har20s2u1".into(),
            family: "Haier HAR-20S2U1 (OpenWrt 24.10)".into(),
            boards: vec!["haier,har-20s2u1".into()],
            kernel_prefixes: vec!["6.6.".into()],
            distribution: "OpenWrt".into(),
            version_prefix: "24.10.".into(),
            target: "ramips/mt7621".into(),
            patch: "universal-Haier-HAR20S2U1-OWRT2410-ssh-snmp-v1.tar.gz".into(),
            patch_ssh_only: "universal-Haier-HAR20S2U1-OWRT2410-ssh-only-v1.tar.gz".into(),
            patch_ssh_snmp: "universal-Haier-HAR20S2U1-OWRT2410-ssh-snmp-v1.tar.gz".into(),
            snmp_blocked: false,
            snmp_block_reason: String::new(),
            ubus_prefer_admin: false,
            ssh_root_only: true,
            auth_none_hint: false,
            supports_live_ubus_unlock: false,
            supports_zero_reboot_ssh_tar: true,
            min_overlay_kb: 0,
            reboot_wait_sec: 70,
            signature_hex: String::new(),
            source: "builtin".into(),
        },
        StrategyPack {
            id: "phicomm_k2_owrt21".into(),
            family: "Phicomm K2 PSG1218A (OpenWrt 21.02.5)".into(),
            boards: vec!["phicomm,psg1218a".into()],
            kernel_prefixes: vec!["5.4.".into()],
            distribution: "OpenWrt".into(),
            version_prefix: "21.02.".into(),
            target: "ramips/mt7620".into(),
            patch: "universal-Phicomm-K2-PSG1218A-OWRT21025-ssh-snmp-v1.tar.gz".into(),
            patch_ssh_only: "universal-Phicomm-K2-PSG1218A-OWRT21025-ssh-only-v1.tar.gz".into(),
            patch_ssh_snmp: "universal-Phicomm-K2-PSG1218A-OWRT21025-ssh-snmp-v1.tar.gz".into(),
            snmp_blocked: false,
            snmp_block_reason: String::new(),
            ubus_prefer_admin: false,
            ssh_root_only: true,
            auth_none_hint: false,
            supports_live_ubus_unlock: false,
            supports_zero_reboot_ssh_tar: true,
            min_overlay_kb: 900,
            reboot_wait_sec: 65,
            signature_hex: String::new(),
            source: "builtin".into(),
        },
        StrategyPack {
            id: "phicomm_k2_xwrt22".into(),
            family: "Phicomm K2 (X-WRT 22.03.3 — SSH فقط)".into(),
            boards: vec!["phicomm,k2-v22.4".into()],
            kernel_prefixes: vec!["5.15.".into()],
            distribution: "X-WRT".into(),
            version_prefix: "22.03.".into(),
            target: "ramips/mt7620".into(),
            patch: "universal-Phicomm-K2-XWRT22033-ssh-only-v1.tar.gz".into(),
            patch_ssh_only: "universal-Phicomm-K2-XWRT22033-ssh-only-v1.tar.gz".into(),
            patch_ssh_snmp: String::new(),
            snmp_blocked: true,
            snmp_block_reason: "مساحة /overlay محدودة (104 KB) على سوفت X-WRT — تم حجب SNMP لحماية الاستقرار".into(),
            ubus_prefer_admin: true,
            ssh_root_only: true,
            auth_none_hint: false,
            supports_live_ubus_unlock: true,
            supports_zero_reboot_ssh_tar: false,
            min_overlay_kb: 0,
            reboot_wait_sec: 65,
            signature_hex: String::new(),
            source: "builtin".into(),
        },
    ]
}

pub fn verify_pack_json(raw_json: &str, cfg: &AppConfig) -> Result<StrategyPack, String> {
    let mut pack: StrategyPack = serde_json::from_str(raw_json)
        .map_err(|e| format!("بنية Strategy Pack غير صالحة: {}", e))?;
    if pack.id.trim().is_empty() {
        return Err("معرّف الحزمة (id) مطلوب".to_string());
    }
    if !verify_pack_sig(raw_json, cfg, &pack.signature_hex) {
        if cfg.packs_pubkey_hex.is_empty() {
            return Err("التوقيع الرقمي Ed25519 مطلوب — اضبط PACKS_PUBKEY_HEX أو فعّل ALLOW_UNSIGNED_PACKS=1 للمختبر فقط".to_string());
        }
        return Err("توقيع الحزمة الرقمي (Ed25519) غير صالح أو مفقود — تم رفض الحزمة".to_string());
    }
    pack.source = if pack.signature_hex.trim().is_empty() {
        "external_lab".into()
    } else {
        "signed_pack".into()
    };
    Ok(pack)
}

fn verify_pack_sig(raw_json: &str, cfg: &AppConfig, sig_hex: &str) -> bool {
    if !cfg.packs_pubkey_hex.is_empty() {
        let Ok(pk) = hex::decode(cfg.packs_pubkey_hex.trim()) else {
            return false;
        };
        let Ok(sig) = hex::decode(sig_hex.trim()) else {
            return false;
        };
        if let Ok(mut v) = serde_json::from_str::<Value>(raw_json) {
            if let Some(o) = v.as_object_mut() {
                o.remove("signature_hex");
                o.remove("source");
            }
            let canonical = serde_json::to_string(&v).unwrap_or_default();
            let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, &pk);
            return verifier.verify(canonical.as_bytes(), &sig).is_ok();
        }
        return false;
    }
    cfg.allow_unsigned_packs
}

pub fn load_all_packs(cfg: &AppConfig) -> Vec<StrategyPack> {
    let mut all = Vec::new();
    // External Strategy Packs take priority if valid/signed
    if let Ok(entries) = fs::read_dir(&cfg.packs_dir) {
        let mut files: Vec<_> = entries
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
            .collect();
        files.sort_by_key(|e| e.file_name());
        for ent in files {
            if let Ok(txt) = fs::read_to_string(ent.path()) {
                if let Ok(mut p) = serde_json::from_str::<StrategyPack>(&txt) {
                    if verify_pack_sig(&txt, cfg, &p.signature_hex) {
                        p.source = if p.signature_hex.is_empty() {
                            "external_lab".into()
                        } else {
                            "signed_pack".into()
                        };
                        all.push(p);
                    }
                }
            }
        }
    }
    all.extend(builtin_packs());
    all
}

pub fn match_platform(
    cfg: &AppConfig,
    board_name: &str,
    kernel: &str,
    distribution: &str,
    version: &str,
    target: &str,
    mode: &str,
) -> (Option<String>, Option<String>, Option<StrategyPack>) {
    let bn = board_name.trim().to_lowercase();
    let kn = kernel.trim().to_lowercase();
    let dist = distribution.trim().to_lowercase();
    let ver = version.trim().to_lowercase();
    let tgt = target.trim().to_lowercase();

    for item in load_all_packs(cfg) {
        if !item.boards.iter().any(|b| b.to_lowercase() == bn) {
            continue;
        }
        if !item.kernel_prefixes.is_empty()
            && !item.kernel_prefixes.iter().any(|kp| kn.starts_with(&kp.to_lowercase()))
        {
            continue;
        }
        if !item.distribution.is_empty() && !dist.is_empty() && item.distribution.to_lowercase() != dist {
            continue;
        }
        if !item.version_prefix.is_empty() && !ver.is_empty() && !ver.starts_with(&item.version_prefix.to_lowercase()) {
            continue;
        }
        if !item.target.is_empty() && !tgt.is_empty() && item.target.to_lowercase() != tgt {
            continue;
        }
        let patch = if mode == "ssh_only" {
            if !item.patch_ssh_only.is_empty() {
                Some(item.patch_ssh_only.clone())
            } else if !item.patch.is_empty() {
                Some(item.patch.clone())
            } else {
                None
            }
        } else if item.snmp_blocked {
            if !item.patch_ssh_only.is_empty() {
                Some(item.patch_ssh_only.clone())
            } else {
                None
            }
        } else if !item.patch_ssh_snmp.is_empty() {
            Some(item.patch_ssh_snmp.clone())
        } else if !item.patch.is_empty() {
            Some(item.patch.clone())
        } else {
            None
        };
        return (patch, Some(item.family.clone()), Some(item));
    }
    (None, None, None)
}

pub fn platforms_summary_json(cfg: &AppConfig) -> Vec<Value> {
    load_all_packs(cfg)
        .into_iter()
        .map(|x| {
            json!({
                "id": x.id,
                "family": x.family,
                "boards": x.boards,
                "kernel_prefix": x.kernel_prefixes.first().cloned().unwrap_or_default(),
                "snmp_blocked": x.snmp_blocked,
                "min_overlay_kb": x.min_overlay_kb,
                "patch_ssh_only": x.patch_ssh_only,
                "patch_ssh_snmp": x.patch_ssh_snmp,
                "source": x.source,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct DeviceGroup {
    pub model_group: String,
    pub fw_subgroup: String,
    pub family_key: String,
    pub wifi_gen: String,
}

pub fn classify_device_group(
    model: &str,
    board_name: &str,
    release_desc: &str,
    kernel: &str,
    http_info: &str,
    distribution: &str,
) -> DeviceGroup {
    let m = model.to_lowercase();
    let b = board_name.to_lowercase();
    let r = release_desc.to_lowercase();
    let k = kernel.to_lowercase();
    let h = http_info.to_lowercase();
    let d = distribution.to_lowercase();

    if b.contains("kt,kt9200") || m.contains("kt9200") || m.contains("kt-9200") {
        let sub = if r.contains("malaki") || r.contains("prowrt") || k.starts_with("6.6") {
            format!("سوفت الملكي (نواة {})", if k.is_empty() { "6.6" } else { kernel })
        } else {
            format!("سوفت OpenWrt ({})", if kernel.is_empty() { "kt9200" } else { kernel })
        };
        return DeviceGroup {
            model_group: "KT-9200TI (OpenWrt)".into(),
            fw_subgroup: sub,
            family_key: "kt_malaki".into(),
            wifi_gen: "wifi5".into(),
        };
    }
    if b.contains("kt,ti04-708") || b.contains("kt,ith-708") || m.contains("708") {
        return DeviceGroup {
            model_group: "KT-9200 (708 Series)".into(),
            fw_subgroup: format!("سوفت الحسام ({})", if kernel.is_empty() { "5.10" } else { kernel }),
            family_key: "kt_hossam".into(),
            wifi_gen: "wifi5".into(),
        };
    }
    if b.contains("lg,wifi-7500e") || m.contains("7500e") {
        return DeviceGroup {
            model_group: "LG WIFI-7500E (Wi-Fi 6)".into(),
            fw_subgroup: format!("سوفت Engaz-WIFI ({})", if kernel.is_empty() { "5.10" } else { kernel }),
            family_key: "lg_7500e".into(),
            wifi_gen: "wifi6".into(),
        };
    }
    if b.contains("zte,e8822") || d.contains("zte_e8822") || m.contains("e8822") {
        return DeviceGroup {
            model_group: "ZTE E8822 (Wi-Fi 5)".into(),
            fw_subgroup: "OpenWrt 22.03 (صخر)".into(),
            family_key: "zte_e8822".into(),
            wifi_gen: "wifi5".into(),
        };
    }
    if b.contains("haier,har-20s2u1") || m.contains("har-20s2u1") {
        return DeviceGroup {
            model_group: "Haier HAR-20S2U1 (Wi-Fi 6)".into(),
            fw_subgroup: "OpenWrt 24.10".into(),
            family_key: "haier_har20".into(),
            wifi_gen: "wifi6".into(),
        };
    }
    if b.contains("phicomm,k2-v22") || d.contains("x-wrt") || r.contains("x-wrt") {
        return DeviceGroup {
            model_group: "Phicomm K2 (X-WRT)".into(),
            fw_subgroup: format!("X-WRT {}", if kernel.is_empty() { "5.15" } else { kernel }),
            family_key: "phicomm_k2_xwrt22".into(),
            wifi_gen: "wifi5".into(),
        };
    }
    if b.contains("phicomm,psg1218") || m.contains("k2") || m.contains("psg1218") {
        return DeviceGroup {
            model_group: "Phicomm K2 PSG1218A".into(),
            fw_subgroup: format!("OpenWrt ({})", if kernel.is_empty() { "5.4" } else { kernel }),
            family_key: "phicomm_k2_owrt21".into(),
            wifi_gen: "wifi5".into(),
        };
    }
    if m.contains("wa801n") || h.contains("wa801n") || m.contains("tp-link") || h.contains("tp-link") {
        return DeviceGroup {
            model_group: if model.is_empty() { "TP-Link (Stock)".into() } else { model.into() },
            fw_subgroup: "سوفت الوكالة (SNMP/HTTP)".into(),
            family_key: "tplink_stock".into(),
            wifi_gen: "wifi4".into(),
        };
    }
    if m.contains("tenda") || h.contains("tenda") {
        return DeviceGroup {
            model_group: if model.is_empty() { "Tenda (Stock)".into() } else { model.into() },
            fw_subgroup: "سوفت الوكالة (HTTP)".into(),
            family_key: "tenda_stock".into(),
            wifi_gen: "wifi5".into(),
        };
    }
    let gen = if r.contains("wifi 6") || r.contains("ax") || m.contains("ax") { "wifi6" } else { "wifi5" };
    let grp_name = if !model.is_empty() {
        model.to_string()
    } else if !board_name.is_empty() {
        format!("OpenWrt ({})", board_name)
    } else {
        "أجهزة أخرى".to_string()
    };
    DeviceGroup {
        model_group: grp_name,
        fw_subgroup: if !release_desc.is_empty() {
            release_desc.chars().take(48).collect()
        } else if !kernel.is_empty() {
            format!("Kernel {}", kernel)
        } else {
            "—".into()
        },
        family_key: if !b.is_empty() { b } else { "openwrt_generic".into() },
        wifi_gen: gen.into(),
    }
}
