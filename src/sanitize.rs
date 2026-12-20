use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

const HIDDEN_KEYS: &[&str] = &[
    "strategy_used",
    "has_dropbear",
    "ssh_open",
    "was_ssh_open",
    "snmp_raw",
    "patch_file",
    "patch_exists",
    "patches",
    "tplink_compliant",
    "tplink_compliance_note",
    "mib_only",
    "commands",
    "raw_commands",
    "raw_output",
    "uci_diff",
    "RULE_CATALOG",
    "WAVE_TARGETS",
    "temp_ssh_sessions",
    "open_sessions",
    "dts",
    "supported_platforms",
];

const TEXT_KEYS: &[&str] = &[
    "last_note",
    "note",
    "message",
    "fw_subgroup",
    "family",
    "status_label",
    "summary",
    "title",
    "detail",
    "reason",
    "name",
    "description",
    "action",
    "error",
    "warning",
    "label",
];

fn patterns() -> &'static Vec<(Regex, &'static str)> {
    static PATS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            (Regex::new(r"(?i)[^\n]*?SSH\s*\+\s*SNMP\s*مفع[ّ]?لان\s*مسبقاً\s*✓?").unwrap(), "متصل ومُراقب ✓"),
            (Regex::new(r"(?i)[^\n]*?(?:جاهز لفتح SSH|SSH مفتوح|جاهز لتفعيل SNMP|جاهز للنسخ الاحتياطي)[^\n]*").unwrap(), "جاهز للتجهيز والتأمين ✓"),
            (Regex::new(r"(?i)[^\n]*?(?:ينقصه صلاحية cgi|يدعم الفحص المرن|للفتح المرن)[^\n]*").unwrap(), "بحاجة لمراجعة بيانات الدخول"),
            (Regex::new(r"(?i)TP-Link\s*TL-WA801N\s*\(MIB-II[^)]*\)(?:\s*\|.*)?").unwrap(), "متصل ومُراقب ✓"),
            (Regex::new(r"(?i)سليم\s*\(TP-Link\s*MIB-II[^)]*\)\s*✓?").unwrap(), "سليم ومستقر ✓"),
            (Regex::new(r"(?i)سليم\s*\(SNMP\s*قياسي\s*MIB-II\)\s*✓?").unwrap(), "سليم ومستقر ✓"),
            (Regex::new(r"(?i)TP-Link\s*Stock\s*MIB-II\s*\(سوفت\s*الوكالة\)").unwrap(), "سوفت الوكالة"),
            (Regex::new(r"(?i)TP-Link\s*Stock\s*MIB-II").unwrap(), "سوفت الوكالة"),
            (Regex::new(r"(?i)\(Stock\s*MIB-II\)").unwrap(), "(سوفت الوكالة)"),
            (Regex::new(r"متصل\s*[·•\-]\s*متصل\s*✓?").unwrap(), "متصل ✓"),
            (Regex::new(r"(?i)SNMP\s*\+\s*API").unwrap(), "متصل"),
            (Regex::new(r"(?i)SNMP\s*فقط").unwrap(), "متصل"),
            (Regex::new(r"(?i)عبر\s*SNMP").unwrap(), "مباشرة"),
            (Regex::new(r"(?i)SNMP\s*NOC").unwrap(), "المراقبة الحية"),
            (Regex::new(r"(?i)إعدادات\s*SNMP").unwrap(), "إعدادات المراقبة"),
            (Regex::new(r"(?i)خدمة\s*SNMP").unwrap(), "خدمة المراقبة"),
            (Regex::new(r"(?i)منقطع\s*\(SNMP\)").unwrap(), "منقطع"),
            (Regex::new(r"(?i)متصل\s*Ping\s*لكن\s*خدمة\s*SNMP\s*لا\s*ترد").unwrap(), "متصل — بانتظار تفعيل المراقبة"),
            (Regex::new(r"(?i)لوحة\s*المهندس(?:\s*\(root\))?").unwrap(), ""),
            (Regex::new(r"(?i)\b(?:uci|ubus)\b[^\n|]*").unwrap(), "تحديث الإعدادات"),
            (Regex::new(r"(?i)\b(MIB-II|SNMP|SSH|Dropbear|Community|Watchdog|DTS)\b").unwrap(), "النظام"),
            (Regex::new(r"المراقبة(?:\s*(?:[+/|·\-]|و)\s*المراقبة|\s+المراقبة)+").unwrap(), "المراقبة"),
            (Regex::new(r"النظام(?:\s*(?:[+/|·\-]|و)\s*النظام|\s+النظام)+").unwrap(), "النظام"),
        ]
    })
}

pub fn sanitize_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = input.to_string();
    for (re, repl) in patterns() {
        out = re.replace_all(&out, *repl).to_string();
    }
    let re_ws = Regex::new(r"\s{2,}").unwrap();
    out = re_ws.replace_all(&out, " ").to_string();
    out.trim_matches(|c: char| c.is_whitespace() || c == '-' || c == '|' || c == '—' || c == '·')
        .to_string()
}

pub fn sanitize_json(val: Value) -> Value {
    match val {
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if HIDDEN_KEYS.contains(&k.as_str()) {
                    continue;
                }
                if TEXT_KEYS.contains(&k.as_str()) {
                    if let Value::String(s) = v {
                        out.insert(k, Value::String(sanitize_text(&s)));
                        continue;
                    }
                }
                if matches!(k.as_str(), "alerts" | "logs" | "warnings" | "messages") {
                    if let Value::Array(arr) = v {
                        let cleaned: Vec<Value> = arr
                            .into_iter()
                            .map(|item| match item {
                                Value::String(s) => Value::String(sanitize_text(&s)),
                                other => sanitize_json(other),
                            })
                            .collect();
                        out.insert(k, Value::Array(cleaned));
                        continue;
                    }
                }
                out.insert(k, sanitize_json(v));
            }
            Value::Object(out)
        }
        other => other,
    }
}
