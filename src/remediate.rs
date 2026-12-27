use crate::config::{shell_quote, AppConfig, DEFAULT_COUNTRY};
use crate::db::{CredGroup, Db};
use crate::packs::classify_device_group;
use crate::provision::{grab_kv, parse_iwinfo_blocks, parse_sections};
use crate::snmp;
use crate::ssh::{EphemeralSshKey, SshConn};
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub const CLEAN_STATS_SCRIPT: &str = r#"#!/bin/sh
HOST=$(uci -q get system.@system[0].description 2>/dev/null | tr '|=' '  ')
[ -z "$HOST" ] && HOST=$(uci -q get system.@system[0].hostname 2>/dev/null | tr '|=' '  ')
UP=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
LOAD=$(awk '{print $1}' /proc/loadavg 2>/dev/null)

RAM=$(awk '/MemTotal/{t=$2}/MemAvailable/{a=$2}/MemFree/{f=$2}/Buffers/{b=$2}/^Cached:/{c=$2} END{
  if(t<=0){print "0/0"; exit}
  av=(a>0)?a:(f+b+c);
  if(av>t) av=t;
  used=t-av;
  printf "%.0f/%.0f", used/1024, t/1024
}' /proc/meminfo 2>/dev/null)
MEM=$(awk '/MemTotal/{t=$2}/MemAvailable/{a=$2}/MemFree/{f=$2}/Buffers/{b=$2}/^Cached:/{c=$2} END{
  if(t<=0){print 0; exit}
  av=(a>0)?a:(f+b+c);
  if(av>t) av=t;
  printf "%d", ((t-av)*100)/t
}' /proc/meminfo 2>/dev/null)

FLASH=$(df /overlay 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print $5}')
[ -z "$FLASH" ] && FLASH=$(df / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print $5}')
[ -z "$FLASH" ] && FLASH=0

# Generic default-route -> physical uplink detection (handles br-lan/br-*/DSA/swconfig)
DEF_IF=$(awk 'NR>1 && $2=="00000000" && $1!="lo"{print $1; exit}' /proc/net/route 2>/dev/null)
UPLINK=""
if [ -n "$DEF_IF" ] && [ -d "/sys/class/net/$DEF_IF/brif" ]; then
  BEST_P=-1
  for p in /sys/class/net/"$DEF_IF"/brif/*; do
    [ -e "$p" ] || continue
    pn=$(basename "$p")
    case "$pn" in lo|br-*|wlan*|phy*|ath*|ra*|sit*|gre*|tun*|wg*|vlan) continue ;; esac
    c=$(cat "/sys/class/net/$pn/carrier" 2>/dev/null || echo 0)
    rxp=$(cat "/sys/class/net/$pn/statistics/rx_packets" 2>/dev/null || echo 0)
    if [ "$c" = "1" ] && [ "$rxp" -gt "$BEST_P" ] 2>/dev/null; then BEST_P="$rxp"; UPLINK="$pn"; fi
  done
fi
[ -z "$UPLINK" ] && [ -n "$DEF_IF" ] && UPLINK="$DEF_IF"
if [ -n "$UPLINK" ] && [ -d "/sys/class/net/$UPLINK" ]; then
  LOW=$(ls /sys/class/net/"$UPLINK" 2>/dev/null | awk '/^lower_/{sub(/^lower_/,""); print; exit}')
  [ -n "$LOW" ] && [ -d "/sys/class/net/$LOW" ] && UPLINK="$LOW"
  BASE_IF=${UPLINK%%.*}
  [ -d "/sys/class/net/$BASE_IF" ] && UPLINK="$BASE_IF"
fi
if [ -z "$UPLINK" ] || [ ! -d "/sys/class/net/$UPLINK" ]; then
  for d in /sys/class/net/*; do
    [ -d "$d" ] || continue
    iface=$(basename "$d")
    case "$iface" in lo|br-*|wlan*|phy*|ath*|ra*|sit*|gre*|tun*|wg*|*.*|vlan) continue ;; esac
    if [ "$(cat "$d/operstate" 2>/dev/null)" = "up" ]; then UPLINK="$iface"; break; fi
  done
fi
[ -z "$UPLINK" ] && UPLINK="eth0"

CAR=$(cat "/sys/class/net/$UPLINK/carrier" 2>/dev/null || echo 1)
ETH_SPD=$(cat "/sys/class/net/$UPLINK/speed" 2>/dev/null || echo 0)
[ "${ETH_SPD:-0}" -lt 0 ] 2>/dev/null && ETH_SPD=0
RXE=$(cat "/sys/class/net/$UPLINK/statistics/rx_errors" 2>/dev/null || echo 0)
TXE=$(cat "/sys/class/net/$UPLINK/statistics/tx_errors" 2>/dev/null || echo 0)
RXB=$(cat "/sys/class/net/$UPLINK/statistics/rx_bytes" 2>/dev/null || echo 0)
TXB=$(cat "/sys/class/net/$UPLINK/statistics/tx_bytes" 2>/dev/null || echo 0)

# Generic bridge/DHCP/config/dmesg/cron forensic flags (zero assumptions)
BR_NAME=""
for b in /sys/class/net/br-* /sys/class/net/br0; do
  [ -d "$b" ] || continue
  BR_NAME=$(basename "$b")
  break
done
BR_OK=1; STP_EV=0
if [ -n "$BR_NAME" ]; then
  HAS_W=$(ls /sys/class/net 2>/dev/null | grep -cE '^(wlan|phy|ath|ra)')
  IN_BR=$(ls "/sys/class/net/$BR_NAME/brif" 2>/dev/null | grep -cE '^(wlan|phy|ath|ra)')
  [ "${HAS_W:-0}" -gt 0 ] && [ "${IN_BR:-0}" -eq 0 ] && BR_OK=0
  TC1=$(cat "/sys/class/net/$BR_NAME/bridge/topology_change" 2>/dev/null || echo 0)
  TC2=$(cat "/sys/class/net/$BR_NAME/bridge/topology_change_detected" 2>/dev/null || echo 0)
  [ "${TC1:-0}" -gt 0 ] || [ "${TC2:-0}" -gt 0 ] && STP_EV=1
fi
DHCP_ACT=0
if pidof dnsmasq >/dev/null 2>&1; then
  if [ "$(uci -q get dhcp.lan.ignore 2>/dev/null)" != "1" ] || grep -qh '^dhcp-range=' /var/etc/dnsmasq.conf* 2>/dev/null; then
    DHCP_ACT=1
  fi
fi
CFG8=$(cat /etc/config/network /etc/config/wireless /etc/config/dhcp /etc/config/firewall /etc/config/dropbear 2>/dev/null | md5sum 2>/dev/null | cut -c1-12)
DM_TAIL=$(dmesg 2>/dev/null | tail -n 80)
WERR=$(echo "$DM_TAIL" | grep -ciE 'tx.*fail|tx.*timeout|beacon.*stuck|phy.*error|firmware crash|ath.*reset|mt76.*timeout' || echo 0)
DFS=$(echo "$DM_TAIL" | grep -qiE 'dfs.*radar|radar detected' && echo 1 || echo 0)
SCHED=0
grep -qv '^#' /etc/crontabs/root 2>/dev/null | grep -q 'reboot' && SCHED=1
uci -q get watchcat.@watchcat[0].mode 2>/dev/null | grep -qi 'reboot' && SCHED=1

read_band() {
  want="$1"
  ch=0; tx=0; ns=0; busy=0; cli=0; found=0
  for w in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
    info=$(iwinfo "$w" info 2>/dev/null)
    c=$(echo "$info" | awk '/Channel:/{for(i=1;i<=NF;i++) if($i=="Channel:"){print $(i+1); exit}}')
    case "$c" in ''|*[!0-9]*) continue ;; esac
    if [ "$want" = "2g" ] && [ "$c" -gt 14 ]; then continue; fi
    if [ "$want" = "5g" ] && [ "$c" -le 14 ]; then continue; fi
    cnt=$(iw dev "$w" station dump 2>/dev/null | grep -c '^Station ')
    cli=$((cli + cnt))
    if [ "$found" = "0" ]; then
      found=1
      ch="$c"
      tx=$(echo "$info" | awk '/Tx-Power:/{for(i=1;i<=NF;i++) if($i=="Tx-Power:"){print $(i+1); exit}}')
      [ -z "$tx" ] && tx=0
      ns=$(echo "$info" | awk '/Noise:/{for(i=1;i<=NF;i++) if($i=="Noise:"){v=$(i+1); if(v ~ /^-?[0-9]+$/) print v; exit}}')
      [ -z "$ns" ] && ns=0
      busy=$(iw dev "$w" survey dump 2>/dev/null | awk '
        /in use/{f=1; next}
        f && (/Survey data/ || /frequency:/){exit}
        f && /active time:/{a=$(NF-1)}
        f && /busy time:/{b=$(NF-1)}
        END{if(a>0) printf "%d", (b*100)/a; else print 0}
      ')
      [ -z "$busy" ] && busy=0
    fi
  done
  echo "${ch},${tx},${ns},${busy},${cli}"
}

W2=$(read_band 2g)
W5=$(read_band 5g)
echo "host=${HOST}|up=${UP}|load=${LOAD}|mem=${MEM}%|ram=${RAM}|flash=${FLASH}|eth=${UPLINK}:${ETH_SPD}|eth_err=${RXE}/${TXE}|rx_b=${RXB}|tx_b=${TXB}|w2=${W2}|w5=${W5}|dg=${CAR},${DHCP_ACT},${BR_OK},${CFG8:-0},${WERR:-0},${STP_EV},${DFS},${SCHED},0"
"#;

pub const PREFLIGHT_SCRIPT: &str = r#"
echo "===SEC:SYS==="
echo "HOST=$(uci -q get system.@system[0].hostname 2>/dev/null)"
echo "KERN=$(uname -r 2>/dev/null)"
cat /tmp/sysinfo/model 2>/dev/null | sed 's/^/MODEL=/'
cat /tmp/sysinfo/board_name 2>/dev/null | sed 's/^/BOARD=/'
cat /etc/openwrt_release 2>/dev/null
awk '{print "UPSEC=" int($1)}' /proc/uptime 2>/dev/null
TMPLOGS=$(ls /tmp/*.log 2>/dev/null | wc -l)
echo "TMPLOGS=${TMPLOGS:-0}"
echo "===SEC:ETH==="
for d in /sys/class/net/*; do
  ifn=$(basename "$d")
  case "$ifn" in eth*|lan*|wan*)
    st=$(cat "$d/operstate" 2>/dev/null)
    sp=$(cat "$d/speed" 2>/dev/null)
    echo "IF=$ifn|state=$st|speed=$sp"
  ;; esac
done
echo "===SEC:UCI_WIFI==="
uci show wireless 2>/dev/null
echo "===SEC:IWINFO==="
iwinfo 2>/dev/null
echo "===SEC:CLIENTS==="
for w in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
  cnt=$(iw dev "$w" station dump 2>/dev/null | grep -c '^Station ')
  ess=$(iwinfo "$w" info 2>/dev/null | awk -F'ESSID: ' 'NR==1{gsub(/"/,"",$2); print $2}')
  echo "WCLI=$w|$cnt|$ess"
done
echo "===SEC:SVC==="
for s in xl2tpd odhcpd dnsmasq banip softethervpnclient mwan3 ttyd wizard tipro mesh11sd dropbear snmpd; do
  ex=0; en=0; run=0
  [ -x "/etc/init.d/$s" ] && ex=1
  ls /etc/rc.d/S*"$s" >/dev/null 2>&1 && en=1
  ps w 2>/dev/null | grep -v grep | grep -q "$s" && run=1
  echo "SVC=$s|exists=$ex|enabled=$en|running=$run"
done
echo "===SEC:TXLIST==="
for w in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do
  mx=$(iwinfo "$w" txpowerlist 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dBm"){v=$(i-1)+0; if(v>m) m=v}} END{print m+0}')
  echo "TXMAX=$w|${mx:-0}"
done
echo "===SEC:AUTOREBOOT==="
if [ -f /etc/crontabs/root ]; then
  grep -iE 'reboot' /etc/crontabs/root 2>/dev/null | sed 's/^/CRON=/' || true
fi
if [ -x /etc/init.d/watchcat ]; then
  /etc/init.d/watchcat enabled 2>/dev/null && echo "WATCHCAT_EN=1" || echo "WATCHCAT_EN=0"
fi
uci show watchcat 2>/dev/null | sed 's/^/WATCHCAT=/' || true
uci show autoreboot 2>/dev/null | sed 's/^/AUTOREBOOT=/' || true
echo "===SEC:STATS==="
if pidof alqanas-agent >/dev/null 2>&1 || grep -ql alqanas-agent /proc/[0-9]*/cmdline 2>/dev/null; then
  echo "ALQANAS_AGENT_V2"
elif [ -x /usr/bin/alqanas_stats.sh ]; then
  /usr/bin/alqanas_stats.sh 2>/dev/null || echo "NO_STATS"
else
  echo "NO_STATS"
fi
echo "===SEC:END==="
"#;

pub const VERIFY_SCRIPT: &str = r#"
echo "===SEC:ETH==="
for d in /sys/class/net/*; do
  ifn=$(basename "$d")
  case "$ifn" in eth*|lan*|wan*)
    st=$(cat "$d/operstate" 2>/dev/null)
    sp=$(cat "$d/speed" 2>/dev/null)
    echo "IF=$ifn|state=$st|speed=$sp"
  ;; esac
done
echo "===SEC:IWINFO==="
iwinfo 2>/dev/null
echo "===SEC:STATS==="
[ -x /usr/bin/alqanas_stats.sh ] && /usr/bin/alqanas_stats.sh 2>/dev/null || true
echo "===SEC:END==="
"#;

struct RuleMeta {
    id: &'static str,
    title: &'static str,
    category: &'static str,
    impact: &'static str,
    default_enabled: bool,
    why: &'static str,
}

const RULE_LIST: &[RuleMeta] = &[
    RuleMeta { id: "disable_noscan_2g", title: "إلغاء إجبار 40MHz (noscan=0) على 2.4GHz", category: "الراديو 2.4G", impact: "wifi_reload", default_enabled: true, why: "خيار Force 40MHz mode على قناة 20MHz يسبب هبوط سرعة 2.4G بشكل حاد." },
    RuleMeta { id: "disable_noscan_5g", title: "إلغاء إجبار noscan=1 على 5GHz", category: "الراديو 5G", impact: "wifi_reload", default_enabled: true, why: "إزالة التفعيل الإجباري لـ noscan=1 على راديو 5G لتوافق قياسي واستقرار أعلى." },
    RuleMeta { id: "ensure_2g_mode_width", title: "ضبط وضع وعرض 2.4GHz (HE20/HT20)", category: "الراديو 2.4G", impact: "wifi_reload", default_enabled: true, why: "يحافظ على AX لأجهزة Wi-Fi 6 ويضبط العرض على 20MHz لتقليل التداخل." },
    RuleMeta { id: "move_2g_clean_ch", title: "نقل 2.4GHz إلى أنظف قناة قياسية (1 أو 6 أو 11)", category: "الراديو 2.4G", impact: "wifi_reload", default_enabled: true, why: "القنوات غير القياسية تسبب تداخلاً جزئياً أو تختفي في بعض الهواتف." },
    RuleMeta { id: "disable_legacy_rates", title: "تعطيل سرعات 802.11b القديمة (legacy_rates=0)", category: "الراديو 2.4G", impact: "wifi_reload", default_enabled: true, why: "يحرر إشغال الهواء (Airtime) لجميع العملاء." },
    RuleMeta { id: "move_5g_clean_non_dfs", title: "نقل 5GHz من قنوات DFS أو NOHT إلى قناة ثابتة", category: "الراديو 5G", impact: "wifi_reload", default_enabled: true, why: "قنوات DFS (52-144) قد تتوقف فجأة بسبب الرادار." },
    RuleMeta { id: "move_5g_unii3_kt_malaki", title: "ترقية 5GHz لسوفت الملكي إلى 149-165 (30dBm)", category: "الراديو 5G", impact: "wifi_reload", default_enabled: true, why: "قنوات 36-48 مقيّدة بـ 23dBm بينما 149-165 تمنح 30dBm بدون DFS." },
    RuleMeta { id: "ensure_5g_width_40", title: "توحيد عرض 5GHz على 40MHz (HE40/VHT40)", category: "الراديو 5G", impact: "wifi_reload", default_enabled: true, why: "عرض 40MHz في بيئات الهوتسبوت أكثر ثباتاً وأقل عرضة للتداخل." },
    RuleMeta { id: "fix_5g_dead_tx", title: "إعادة تشغيل بث 5GHz الميت (0 dBm)", category: "الراديو 5G", impact: "wifi_reload", default_enabled: true, why: "يرفع الطاقة للأجهزة التي بثها ميت 0 dBm." },
    RuleMeta { id: "set_country_code", title: "ضبط كود الدولة حسب الإعدادات", category: "تنظيم البث", impact: "wifi_reload", default_enabled: true, why: "يطبّق كود الدولة المعتمد على راديو 2.4G و5G." },
    RuleMeta { id: "limit_5g_two_ssids", title: "إبقاء إشارتين فقط لـ 5GHz وتعطيل الزائد", category: "تنظيم الشبكات", impact: "wifi_reload", default_enabled: true, why: "يخفف حمل Beacons ويزيد سرعة الاستجابة بدون حذف." },
    RuleMeta { id: "fix_ssid_typo_76b", title: "تصحيح خطأ تسمية الشبكة (76-B)", category: "تنظيم الشبكات", impact: "wifi_reload", default_enabled: true, why: "يصحح تكرار اسم 76-B إلى رقم الجهاز الصحيح." },
    RuleMeta { id: "enable_disassoc_low_ack", title: "تفعيل طرد العملاء المعلّقين (disassoc_low_ack=1)", category: "استقرار الواي فاي", impact: "wifi_reload", default_enabled: true, why: "يفصل الأجهزة التي تخرج من التغطية وتبطئ الراديو." },
    RuleMeta { id: "enable_client_isolate", title: "تفعيل عزل العملاء (isolate=1)", category: "أمان واستقرار الواي فاي", impact: "wifi_reload", default_enabled: true, why: "يمنع تواصل الزبائن مباشرة ويخفف بث ARP/Broadcast." },
    RuleMeta { id: "enable_wmm_short_gi", title: "تفعيل WMM و Short GI لرفع السرعة", category: "أداء الواي فاي", impact: "wifi_reload", default_enabled: true, why: "ضروري لسرعات Wi-Fi الكاملة وتقليل التأخير." },
    RuleMeta { id: "set_dtim_beacon_opt", title: "ضبط فترات البث (beacon_int=100, dtim_period=2)", category: "أداء الواي فاي", impact: "wifi_reload", default_enabled: true, why: "يقلل إشغال الهواء ويحافظ على استجابة الهواتف." },
    RuleMeta { id: "disable_rogue_dhcp", title: "إيقاف وتعطيل DHCP المحلي (dnsmasq)", category: "خدمات النظام (بدون فصل واي فاي)", impact: "none", default_enabled: true, why: "يمنع تضارب توزيع الآيبيهات مع المايكروتك." },
    RuleMeta { id: "stop_unused_services", title: "إيقاف خدمات الخلفية غير الضرورية", category: "خدمات النظام (بدون فصل واي فاي)", impact: "none", default_enabled: true, why: "يحرر الرام والمعالج بدون فصل الواي فاي." },
    RuleMeta { id: "fix_broken_stats_sh", title: "تثبيت/ترقية سكربت المراقبة alqanas_stats.sh", category: "المراقبة SNMP", impact: "none", default_enabled: true, why: "يصلح قراءات CPU/RAM/Flash/Mbps للوحة الحية." },
    RuleMeta { id: "restart_snmpd_svc", title: "تشغيل وتفعيل خدمة snmpd المتوقفة", category: "المراقبة SNMP", impact: "none", default_enabled: true, why: "يعيد تشغيل خدمة SNMP على الجهاز." },
    RuleMeta { id: "clean_tmp_logs", title: "تنظيف السجلات المؤقتة في /tmp", category: "صيانة النظام", impact: "none", default_enabled: true, why: "يحرر الذاكرة العشوائية." },
    RuleMeta { id: "optional_root_pw", title: "تأمين كلمة مرور root الضعيفة", category: "الأمان", impact: "none", default_enabled: true, why: "يطبّق كلمة المرور القوية المحددة." },
    RuleMeta { id: "optional_reboot_ap", title: "إعادة تشغيل الراوتر بالكامل (Reboot)", category: "إعادة التشغيل", impact: "reboot", default_enabled: false, why: "خيار إعادة تشغيل صريح بموافقتك." },
    RuleMeta { id: "manual_ch_2g", title: "تغيير قناة 2.4GHz يدوياً", category: "راديو 2.4G", impact: "wifi_reload", default_enabled: true, why: "تطبيق القناة المحددة يدوياً." },
    RuleMeta { id: "manual_ch_5g", title: "تغيير قناة 5GHz يدوياً", category: "راديو 5G", impact: "wifi_reload", default_enabled: true, why: "تطبيق القناة المحددة يدوياً." },
    RuleMeta { id: "manual_tx_2g", title: "ضبط قوة بث 2.4GHz يدوياً", category: "راديو 2.4G", impact: "wifi_reload", default_enabled: true, why: "تطبيق قوة البث المحددة يدوياً." },
    RuleMeta { id: "manual_tx_5g", title: "ضبط قوة بث 5GHz يدوياً", category: "راديو 5G", impact: "wifi_reload", default_enabled: true, why: "تطبيق قوة البث المحددة يدوياً." },
    RuleMeta { id: "set_auto_reboot", title: "تعديل / إلغاء إعادة التشغيل المجدول", category: "إعادة التشغيل", impact: "service_only", default_enabled: true, why: "ضبط أو إلغاء Cron/Watchcat." },
];

fn rule_meta(id: &str) -> (&'static str, &'static str, &'static str, bool, &'static str) {
    for r in RULE_LIST {
        if r.id == id {
            return (r.title, r.category, r.impact, r.default_enabled, r.why);
        }
    }
    ("تعديل يدوي", "تعديل يدوي", "wifi_reload", true, "")
}

pub fn rule_catalog_json() -> Value {
    let mut m = serde_json::Map::new();
    for r in RULE_LIST {
        m.insert(
            r.id.to_string(),
            json!({
                "id": r.id,
                "title": r.title,
                "category": r.category,
                "impact": r.impact,
                "default_enabled": r.default_enabled,
                "why": r.why,
            }),
        );
    }
    Value::Object(m)
}

fn uci_set(sec: &str, opt: &str, val: &str) -> String {
    format!("uci set wireless.{}.{}={}", sec, opt, shell_quote(val))
}

fn radio_band(dev_cfg: &HashMap<String, String>) -> &'static str {
    let b = dev_cfg.get("band").map(|s| s.to_lowercase()).unwrap_or_default();
    if b == "2g" || b == "2.4g" {
        return "2g";
    }
    if b == "5g" || b == "5" {
        return "5g";
    }
    let hw = dev_cfg.get("hwmode").map(|s| s.to_lowercase()).unwrap_or_default();
    if hw == "11a" {
        return "5g";
    }
    if hw == "11g" || hw == "11b" {
        return "2g";
    }
    let ht = dev_cfg.get("htmode").map(|s| s.to_uppercase()).unwrap_or_default();
    if ht.starts_with("VHT") || ht == "HE80" {
        return "5g";
    }
    if let Some(ch) = dev_cfg.get("channel").and_then(|s| s.parse::<i64>().ok()) {
        return if ch <= 14 { "2g" } else { "5g" };
    }
    let sec = dev_cfg.get("_section").map(|s| s.to_lowercase()).unwrap_or_default();
    if sec.ends_with('1') { "5g" } else { "2g" }
}

fn parse_uci_wireless(uci_text: &str) -> (HashMap<String, HashMap<String, String>>, HashMap<String, HashMap<String, String>>, Vec<String>, Vec<String>) {
    let mut devices: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut ifaces: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut dev_order = Vec::new();
    let mut if_order = Vec::new();

    for raw in uci_text.lines() {
        let line = raw.trim();
        if !line.starts_with("wireless.") || !line.contains('=') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else { continue };
        let mut val = rhs.trim().to_string();
        if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
            val = val[1..val.len() - 1].to_string();
        }
        let parts: Vec<&str> = lhs.split('.').collect();
        if parts.len() == 2 {
            let sec = parts[1].to_string();
            if val == "wifi-device" {
                if !devices.contains_key(&sec) {
                    let mut m = HashMap::new();
                    m.insert("_section".into(), sec.clone());
                    devices.insert(sec.clone(), m);
                    dev_order.push(sec);
                }
            } else if val == "wifi-iface" && !ifaces.contains_key(&sec) {
                let mut m = HashMap::new();
                m.insert("_section".into(), sec.clone());
                ifaces.insert(sec.clone(), m);
                if_order.push(sec);
            }
        } else if parts.len() >= 3 {
            let sec = parts[1];
            let opt = parts[2..].join(".");
            if let Some(d) = devices.get_mut(sec) {
                d.insert(opt, val);
            } else if let Some(i) = ifaces.get_mut(sec) {
                i.insert(opt, val);
            }
        }
    }
    (devices, ifaces, dev_order, if_order)
}

fn parse_eth_up(eth_text: &str) -> Vec<Value> {
    let mut ups = Vec::new();
    for line in eth_text.lines() {
        if !line.starts_with("IF=") {
            continue;
        }
        let mut kv = HashMap::new();
        for p in line.split('|') {
            if let Some((k, v)) = p.split_once('=') {
                kv.insert(k, v);
            }
        }
        if kv.get("state").copied() == Some("up") {
            ups.push(json!({
                "iface": kv.get("IF").copied().unwrap_or(""),
                "speed": kv.get("speed").copied().unwrap_or(""),
            }));
        }
    }
    ups
}

fn parse_auto_reboot(sec_text: &str) -> Value {
    let mut cron_rules = Vec::new();
    let mut watchcat_lines = Vec::new();
    let mut autoreboot_lines = Vec::new();
    let mut wc_en = true;
    for raw in sec_text.lines() {
        let ln = raw.trim();
        if ln.is_empty() {
            continue;
        }
        if let Some(c) = ln.strip_prefix("CRON=") {
            let ct = c.trim();
            if !ct.is_empty() && !ct.starts_with('#') {
                cron_rules.push(ct.to_string());
            }
        } else if ln == "WATCHCAT_EN=0" {
            wc_en = false;
        } else if let Some(w) = ln.strip_prefix("WATCHCAT=") {
            watchcat_lines.push(w.trim().to_string());
        } else if let Some(a) = ln.strip_prefix("AUTOREBOOT=") {
            autoreboot_lines.push(a.trim().to_string());
        }
    }

    let mut raw_rules = Vec::new();
    let mut source = "none";
    let mut enabled = false;
    let mut preset = "off";
    let mut hour = 4i64;
    let mut minute = 0i64;
    let mut schedule_ar = "معطّل (لا توجد قاعدة إعادة تشغيل تلقائي)".to_string();

    if !cron_rules.is_empty() {
        enabled = true;
        source = "cron";
        raw_rules.extend(cron_rules.clone());
        let parts: Vec<&str> = cron_rules[0].split_whitespace().collect();
        if parts.len() >= 5 {
            minute = parts[0].parse::<i64>().unwrap_or(0);
            hour = parts[1].parse::<i64>().unwrap_or(4);
            let t_str = format!("{:02}:{:02}", hour, minute);
            let (dom, mon, dow) = (parts[2], parts[3], parts[4]);
            if dom == "*" && mon == "*" && dow == "*" {
                if parts[1].starts_with("*/") {
                    preset = "custom";
                    schedule_ar = format!("كل {} ساعات (Cron)", &parts[1][2..]);
                } else {
                    preset = "daily";
                    schedule_ar = format!("يومياً الساعة {} (Cron)", t_str);
                }
            } else if dom == "*/2" && dow == "*" {
                preset = "every_2d";
                schedule_ar = format!("كل يومين الساعة {} (Cron)", t_str);
            } else if dom == "*/3" && dow == "*" {
                preset = "every_3d";
                schedule_ar = format!("كل 3 أيام الساعة {} (Cron)", t_str);
            } else if dow != "*" {
                preset = "weekly";
                schedule_ar = format!("أسبوعياً الساعة {} (Cron)", t_str);
            } else {
                preset = "custom";
                schedule_ar = format!("مجدول (Cron): {}", parts[..5].join(" "));
            }
        }
    }

    let mut ar_kv = HashMap::new();
    for ln in &autoreboot_lines {
        if let Some((k, v)) = ln.split_once('=') {
            ar_kv.insert(
                k.split('.').last().unwrap_or("").to_string(),
                v.trim().trim_matches('\'').trim_matches('"').to_string(),
            );
        }
    }
    if ar_kv.get("enable").map(|s| s.as_str()) == Some("1") {
        enabled = true;
        let h_ar = ar_kv.get("hour").and_then(|s| s.parse().ok()).unwrap_or(4);
        let m_ar = ar_kv.get("minute").and_then(|s| s.parse().ok()).unwrap_or(0);
        raw_rules.push(format!("autoreboot: enable=1 {:02}:{:02}", h_ar, m_ar));
        if source == "none" {
            source = "autoreboot";
            hour = h_ar;
            minute = m_ar;
            preset = "daily";
            schedule_ar = format!("يومياً الساعة {:02}:{:02} (AutoReboot)", h_ar, m_ar);
        }
    }

    let mut wc_mode = String::new();
    let mut wc_period = String::new();
    for ln in &watchcat_lines {
        if ln.contains(".mode=") {
            wc_mode = ln.split('=').nth(1).unwrap_or("").trim().trim_matches('\'').to_string();
        } else if ln.contains(".period=") {
            wc_period = ln.split('=').nth(1).unwrap_or("").trim().trim_matches('\'').to_string();
        }
    }
    if wc_en && matches!(wc_mode.as_str(), "periodic_reboot" | "ping_reboot") && !wc_period.is_empty() {
        enabled = true;
        raw_rules.push(format!("watchcat: mode={} period={}", wc_mode, wc_period));
        if source == "none" {
            source = "watchcat";
            preset = "custom";
            schedule_ar = format!("Watchcat ({} كل {})", wc_mode, wc_period);
        }
    }

    json!({
        "enabled": enabled,
        "source": source,
        "schedule_ar": schedule_ar,
        "preset": preset,
        "hour": hour,
        "minute": minute,
        "raw_rules": raw_rules,
    })
}

fn make_item(
    ip: &str,
    rule_id: &str,
    target: &str,
    current: &str,
    proposed: &str,
    description: &str,
    uci_cmds: Vec<String>,
    svc_cmds: Vec<String>,
    update_stats: bool,
    set_root_pw: bool,
    needs_reboot: bool,
    warning: &str,
) -> Value {
    let (title, cat, imp, def_en, why) = rule_meta(rule_id);
    json!({
        "item_id": format!("{}:{}:{}", ip, rule_id, target),
        "ip": ip,
        "rule_id": rule_id,
        "id": rule_id,
        "rule_title": title,
        "title": title,
        "category": cat,
        "impact": imp,
        "why": why,
        "target": target,
        "current": current,
        "proposed": proposed,
        "description": description,
        "detail": description,
        "warning": warning,
        "uci_cmds": uci_cmds,
        "svc_cmds": svc_cmds,
        "update_stats": update_stats,
        "set_root_pw": set_root_pw,
        "needs_reboot": needs_reboot,
        "default_selected": def_en,
    })
}

pub fn get_active_target_country(db: &Db, opts: &Value) -> String {
    let raw = opts
        .get("target_country")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| db.get_setting("target_country", DEFAULT_COUNTRY).trim().to_uppercase());
    if raw == "KEEP" {
        return "KEEP".into();
    }
    if raw.len() == 2 && raw.chars().all(|c| c.is_ascii_alphanumeric()) {
        raw
    } else {
        DEFAULT_COUNTRY.into()
    }
}

pub fn build_plan_from_preflight(
    db: &Db,
    ip: &str,
    auth_label: &str,
    preflight_out: &str,
    known_switch_ips: &HashSet<String>,
    options: &Value,
) -> Value {
    let include_reboot = options.get("include_reboot").and_then(|v| v.as_bool()).unwrap_or(false);
    let target_country = get_active_target_country(db, options);

    let secs = parse_sections(preflight_out);
    let sys_s = secs.get("SYS").map(|s| s.as_str()).unwrap_or("");
    let hostname = grab_kv(sys_s, "HOST");
    let model = grab_kv(sys_s, "MODEL");
    let board_name = grab_kv(sys_s, "BOARD");
    let kernel = grab_kv(sys_s, "KERN");
    let release_desc = Regex::new(r"DISTRIB_DESCRIPTION='([^']+)'")
        .ok()
        .and_then(|re| re.captures(sys_s))
        .map(|c| c[1].to_string())
        .unwrap_or_default();
    let uptime_sec = grab_kv(sys_s, "UPSEC").parse::<i64>().unwrap_or(0);
    let tmp_logs_cnt = grab_kv(sys_s, "TMPLOGS").parse::<i64>().unwrap_or(0);

    let grp = classify_device_group(&model, &board_name, &release_desc, &kernel, "", "");
    let fkey = grp.family_key.clone();
    let is_wifi6 = grp.wifi_gen == "wifi6";

    let up_eths = parse_eth_up(secs.get("ETH").map(|s| s.as_str()).unwrap_or(""));
    let is_switch = known_switch_ips.contains(ip) || up_eths.len() >= 2;
    let stats_out = secs.get("STATS").map(|s| s.trim().to_string()).unwrap_or_default();
    let live_radios = parse_iwinfo_blocks(secs.get("IWINFO").map(|s| s.as_str()).unwrap_or(""));
    let (devices, ifaces, dev_order, if_order) =
        parse_uci_wireless(secs.get("UCI_WIFI").map(|s| s.as_str()).unwrap_or(""));

    let mut svcs: HashMap<String, (bool, bool, bool)> = HashMap::new();
    for line in secs.get("SVC").map(|s| s.as_str()).unwrap_or("").lines() {
        if !line.starts_with("SVC=") {
            continue;
        }
        let mut kv = HashMap::new();
        for p in line.split('|') {
            if let Some((k, v)) = p.split_once('=') {
                kv.insert(k, v);
            }
        }
        if let Some(n) = kv.get("SVC") {
            svcs.insert(
                n.to_string(),
                (
                    kv.get("exists").copied() == Some("1"),
                    kv.get("enabled").copied() == Some("1"),
                    kv.get("running").copied() == Some("1"),
                ),
            );
        }
    }

    let mut clients_by_ssid: HashMap<String, i64> = HashMap::new();
    for line in secs.get("CLIENTS").map(|s| s.as_str()).unwrap_or("").lines() {
        if let Some(rest) = line.strip_prefix("WCLI=") {
            let pts: Vec<&str> = rest.splitn(3, '|').collect();
            if pts.len() == 3 {
                let cnt = pts[1].trim().parse::<i64>().unwrap_or(0);
                let ess = pts[2].trim().to_string();
                *clients_by_ssid.entry(ess).or_default() += cnt;
            }
        }
    }

    let live_2g: Vec<&Value> = live_radios
        .iter()
        .filter(|r| {
            r.get("freq").and_then(|v| v.as_str()).unwrap_or("").contains("2.4")
                || r.get("channel").and_then(|v| v.as_i64()).map(|c| c <= 14).unwrap_or(false)
        })
        .collect();
    let live_5g: Vec<&Value> = live_radios
        .iter()
        .filter(|r| !live_2g.iter().any(|x| std::ptr::eq(*x, *r)))
        .collect();

    let last_octet = ip.rsplit('.').next().unwrap_or("0");
    let oct_int = last_octet.parse::<usize>().unwrap_or(0);

    // Cached RF recommendation from latest audit
    let rf_rec: Value = db
        .get_device(ip)
        .and_then(|d| serde_json::from_str::<Value>(&d.last_audit_json).ok())
        .and_then(|a| a.get("rf_recommendations").cloned())
        .unwrap_or_else(|| json!({}));
    let has_rf_scan = rf_rec.get("has_scan").and_then(|v| v.as_bool()) == Some(true);

    let mut items: Vec<Value> = Vec::new();
    let mut protected_notes: Vec<String> = Vec::new();
    if is_switch {
        protected_notes.push("جهاز سويتش — لا يتم تعديل /etc/config/network".into());
    }

    let mut radio_band_by_sec = HashMap::new();
    let mut radios_summary = serde_json::Map::new();

    for rsec in &dev_order {
        let rcfg = &devices[rsec];
        if rcfg.get("disabled").map(|s| s.as_str()) == Some("1") {
            continue;
        }
        let band = radio_band(rcfg);
        radio_band_by_sec.insert(rsec.clone(), band);

        let cur_ch = rcfg.get("channel").map(|s| s.trim()).unwrap_or("");
        let cur_ht = rcfg.get("htmode").map(|s| s.trim().to_uppercase()).unwrap_or_default();
        let cur_tx = rcfg.get("txpower").map(|s| s.trim()).unwrap_or("");
        let cur_cc = rcfg.get("country").map(|s| s.trim().to_uppercase()).unwrap_or_default();
        let cur_noscan = rcfg.get("noscan").map(|s| s.trim()).unwrap_or("");
        let cur_leg = rcfg.get("legacy_rates").map(|s| s.trim()).unwrap_or("");
        let cur_bi = rcfg.get("beacon_int").map(|s| s.trim()).unwrap_or("");

        if band == "2g" {
            if cur_noscan == "1" {
                items.push(make_item(
                    ip, "disable_noscan_2g", rsec, "noscan=1", "noscan=0",
                    &format!("2.4G ({}): إلغاء خيار Force 40MHz mode (noscan=0)", rsec),
                    vec![uci_set(rsec, "noscan", "0")], vec![], false, false, false, "",
                ));
            }
            let want_ht = if is_wifi6 { "HE20" } else { "HT20" };
            if (is_wifi6 && matches!(cur_ht.as_str(), "HT20" | "HT40" | "HE40" | "VHT40" | ""))
                || (!is_wifi6 && matches!(cur_ht.as_str(), "HT40" | "HE40" | "VHT40"))
            {
                items.push(make_item(
                    ip, "ensure_2g_mode_width", rsec,
                    if cur_ht.is_empty() { "افتراضي" } else { &cur_ht }, want_ht,
                    &format!("2.4G ({}): ضبط العرض ← {}", rsec, want_ht),
                    vec![uci_set(rsec, "htmode", want_ht)], vec![], false, false, false, "",
                ));
            }
            let rec_2g = rf_rec.get("best_2g").and_then(|v| v.as_i64());
            let ch_num = cur_ch.parse::<i64>().ok();
            let need_2g_move = cur_ch == "auto"
                || ch_num.map(|c| !matches!(c, 1 | 6 | 11)).unwrap_or(false)
                || (has_rf_scan && rec_2g.map(|rc| ch_num != Some(rc)).unwrap_or(false));
            if need_2g_move {
                let fallback_2g = ["1", "6", "11"][oct_int % 3];
                let new_ch = rec_2g
                    .filter(|c| matches!(c, 1 | 6 | 11))
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| fallback_2g.to_string());
                items.push(make_item(
                    ip, "move_2g_clean_ch", rsec,
                    &format!("Ch {}", if cur_ch.is_empty() { "auto" } else { cur_ch }),
                    &format!("Ch {}", new_ch),
                    &format!("2.4G ({}): نقل القناة ← Ch {}", rsec, new_ch),
                    vec![uci_set(rsec, "channel", &new_ch)], vec![], false, false, false, "",
                ));
            }
            if cur_leg != "0" {
                items.push(make_item(
                    ip, "disable_legacy_rates", rsec,
                    &format!("legacy_rates={}", if cur_leg.is_empty() { "1" } else { cur_leg }), "legacy_rates=0",
                    &format!("2.4G ({}): تعطيل 802.11b (legacy_rates=0)", rsec),
                    vec![uci_set(rsec, "legacy_rates", "0")], vec![], false, false, false, "",
                ));
            }
            if target_country != "KEEP" && cur_cc != target_country {
                items.push(make_item(
                    ip, "set_country_code", rsec,
                    if cur_cc.is_empty() { "00" } else { &cur_cc }, &target_country,
                    &format!("2.4G ({}): ضبط الدولة إلى {}", rsec, target_country),
                    vec![uci_set(rsec, "country", &target_country)], vec![], false, false, false, "",
                ));
            }
            if !cur_bi.is_empty() && cur_bi != "100" {
                items.push(make_item(
                    ip, "set_dtim_beacon_opt", &format!("{}_bi", rsec),
                    &format!("beacon_int={}", cur_bi), "beacon_int=100",
                    &format!("2.4G ({}): توحيد beacon_int=100", rsec),
                    vec![uci_set(rsec, "beacon_int", "100")], vec![], false, false, false, "",
                ));
            }
        } else {
            if cur_noscan == "1" {
                items.push(make_item(
                    ip, "disable_noscan_5g", rsec, "noscan=1", "noscan=0",
                    &format!("5G ({}): إلغاء noscan=1", rsec),
                    vec![uci_set(rsec, "noscan", "0")], vec![], false, false, false, "",
                ));
            }
            let live_5g_glitch = live_5g.iter().any(|r| {
                r.get("freq").and_then(|v| v.as_str()).unwrap_or("").contains("6.")
                    || r.get("htmode").and_then(|v| v.as_str()).unwrap_or("").eq_ignore_ascii_case("NOHT")
            });
            let live_5g_dead = cur_tx == "0"
                || live_5g.iter().any(|r| r.get("txpower").and_then(|v| v.as_i64()) == Some(0));
            let ch_i = cur_ch.parse::<i64>().unwrap_or(0);
            let is_dfs = (52..=144).contains(&ch_i);

            if fkey == "kt_malaki" && (36..=48).contains(&ch_i) && !live_5g_glitch {
                let rec_5g = rf_rec.get("best_5g").and_then(|v| v.as_i64());
                let new_ch = rec_5g.filter(|&c| c >= 149).unwrap_or(157).to_string();
                items.push(make_item(
                    ip, "move_5g_unii3_kt_malaki", rsec,
                    &format!("Ch {} (23dBm)", cur_ch), &format!("Ch {} (UNII-3 30dBm)", new_ch),
                    &format!("5G ({}): ترقية سوفت الملكي من Ch {} إلى Ch {}", rsec, cur_ch, new_ch),
                    vec![uci_set(rsec, "channel", &new_ch)], vec![], false, false, false, "",
                ));
            } else if is_dfs || cur_ch == "auto" || live_5g_glitch || (has_rf_scan && rf_rec.get("best_5g").and_then(|v| v.as_i64()).map(|b| ch_i > 0 && b != ch_i).unwrap_or(false)) {
                let rec_5g = rf_rec.get("best_5g").and_then(|v| v.as_i64());
                let fb5 = ["36", "44", "149", "157"][oct_int % 4];
                let mut new_ch = rec_5g
                    .filter(|&c| !(52..=144).contains(&c))
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| fb5.to_string());
                if fkey == "kt_malaki" && new_ch.parse::<i64>().unwrap_or(0) < 149 {
                    new_ch = "157".into();
                }
                items.push(make_item(
                    ip, "move_5g_clean_non_dfs", rsec,
                    &format!("Ch {}", if cur_ch.is_empty() { "auto" } else { cur_ch }), &format!("Ch {}", new_ch),
                    &format!("5G ({}): نقل القناة ← Ch {}", rsec, new_ch),
                    vec![uci_set(rsec, "channel", &new_ch)], vec![], false, false, false, "",
                ));
            }

            if is_wifi6 && matches!(cur_ht.as_str(), "HE80" | "VHT80" | "VHT40" | "HT40" | "") {
                items.push(make_item(
                    ip, "ensure_5g_width_40", rsec,
                    if cur_ht.is_empty() { "افتراضي" } else { &cur_ht }, "HE40",
                    &format!("5G ({}): ضبط العرض ← HE40", rsec),
                    vec![uci_set(rsec, "htmode", "HE40")], vec![], false, false, false, "",
                ));
            } else if !is_wifi6 && matches!(cur_ht.as_str(), "VHT80" | "HE80") {
                items.push(make_item(
                    ip, "ensure_5g_width_40", rsec, &cur_ht, "VHT40",
                    &format!("5G ({}): ضبط العرض ← VHT40", rsec),
                    vec![uci_set(rsec, "htmode", "VHT40")], vec![], false, false, false, "",
                ));
            }
            if live_5g_dead {
                let rev = if matches!(fkey.as_str(), "lg_7500e" | "haier_har20" | "kt_hossam") { "36" } else { "30" };
                items.push(make_item(
                    ip, "fix_5g_dead_tx", rsec, "0 dBm", &format!("{} dBm", rev),
                    &format!("5G ({}): تشغيل البث الميت ← {} dBm", rsec, rev),
                    vec![uci_set(rsec, "txpower", rev)], vec![], false, false, false, "",
                ));
            }
            if target_country != "KEEP" && cur_cc != target_country {
                items.push(make_item(
                    ip, "set_country_code", rsec,
                    if cur_cc.is_empty() { "00" } else { &cur_cc }, &target_country,
                    &format!("5G ({}): ضبط الدولة إلى {}", rsec, target_country),
                    vec![uci_set(rsec, "country", &target_country)], vec![], false, false, false, "",
                ));
            }
            if !cur_bi.is_empty() && cur_bi != "100" {
                items.push(make_item(
                    ip, "set_dtim_beacon_opt", &format!("{}_bi", rsec),
                    &format!("beacon_int={}", cur_bi), "beacon_int=100",
                    &format!("5G ({}): توحيد beacon_int=100", rsec),
                    vec![uci_set(rsec, "beacon_int", "100")], vec![], false, false, false, "",
                ));
            }
        }
    }

    // Parse TXLIST max TX power
    let mut txmax_by_if = HashMap::new();
    for ln in secs.get("TXLIST").map(|s| s.as_str()).unwrap_or("").lines() {
        if let Some(rest) = ln.strip_prefix("TXMAX=") {
            if let Some((ifn, val)) = rest.split_once('|') {
                if let Ok(n) = val.trim().parse::<i64>() {
                    txmax_by_if.insert(ifn.trim().to_string(), n);
                }
            }
        }
    }

    for rsec in &dev_order {
        let rcfg = &devices[rsec];
        let b = radio_band(rcfg);
        let live_list = if b == "2g" { &live_2g } else { &live_5g };
        let cur_tx_live = live_list
            .iter()
            .filter_map(|r| r.get("txpower").and_then(|v| v.as_i64()))
            .next()
            .or_else(|| rcfg.get("txpower").and_then(|s| s.parse::<i64>().ok()));
        let def_max = if matches!(fkey.as_str(), "lg_7500e" | "kt_malaki" | "kt_hossam") {
            36
        } else if fkey == "haier_har20" {
            33
        } else {
            27
        };
        let mut max_tx = live_list
            .iter()
            .filter_map(|r| r.get("iface").and_then(|v| v.as_str()).and_then(|n| txmax_by_if.get(n).copied()))
            .filter(|&v| v > 0)
            .max()
            .unwrap_or(def_max);
        if let Some(c) = cur_tx_live {
            if c > max_tx {
                max_tx = c;
            }
        }
        let (sweet_min, sweet_max, rec_ch) = if b == "2g" {
            let smax = if max_tx >= 30 { (max_tx - 3).min(33) } else { (max_tx - 1).max(18) };
            let smin = (smax - 3).max(20);
            (smin, smax, rf_rec.get("best_2g").and_then(|v| v.as_i64()))
        } else {
            let smax = if max_tx >= 32 { (max_tx - 2).min(34) } else { max_tx };
            let smin = (smax - 2).max(22);
            (smin, smax, rf_rec.get("best_5g").and_then(|v| v.as_i64()))
        };
        let pref_tx = format!("{}–{} dBm", sweet_min, sweet_max);
        let (tx_status, rec_tx, tx_verdict) = match cur_tx_live {
            None => ("unknown", Some(sweet_max), format!("غير مقروءة — المفضّل {}", pref_tx)),
            Some(c) if (sweet_min..=sweet_max).contains(&c) => ("optimal", None, "مثالية ومتوازنة ✓".into()),
            Some(c) if c < sweet_min => ("too_low", Some(sweet_max), format!("أقل من المتوازن — يُنصح بـ {} dBm", sweet_max)),
            Some(_) => ("too_high", Some(sweet_max), format!("مرتفعة عند الحد الأقصى — يُنصح بـ {} dBm", sweet_max)),
        };
        radios_summary.insert(
            b.to_string(),
            json!({
                "section": rsec,
                "cur_channel": rcfg.get("channel").cloned().unwrap_or_default(),
                "rec_channel": rec_ch,
                "cur_txpower": cur_tx_live,
                "uci_txpower": rcfg.get("txpower").cloned().unwrap_or_default(),
                "max_txpower": max_tx,
                "pref_txpower": pref_tx,
                "rec_txpower": rec_tx,
                "tx_status": tx_status,
                "tx_verdict_ar": tx_verdict,
                "htmode": rcfg.get("htmode").cloned().unwrap_or_default(),
                "country": rcfg.get("country").cloned().unwrap_or_default(),
            }),
        );
    }

    // Interface-level checks
    let mut active_2g_ap = Vec::new();
    let mut active_5g_ap = Vec::new();
    for isec in &if_order {
        let icfg = &ifaces[isec];
        let mode = icfg.get("mode").map(|s| s.to_lowercase()).unwrap_or_else(|| "ap".into());
        let wds = icfg.get("wds").map(|s| s.as_str()).unwrap_or("0");
        if matches!(mode.as_str(), "mesh" | "sta" | "adhoc" | "monitor") || wds == "1" {
            protected_notes.push(format!("حماية واجهة {} — بدون لمس", isec));
            continue;
        }
        let dev_name = icfg.get("device").map(|s| s.as_str()).unwrap_or("");
        let band = devices
            .get(dev_name)
            .map(radio_band)
            .unwrap_or_else(|| if dev_name.ends_with('1') { "5g" } else { "2g" });
        let is_disabled = icfg.get("disabled").map(|s| s.as_str()) == Some("1");
        let mut ssid = icfg.get("ssid").cloned().unwrap_or_default();

        if last_octet != "76" && ssid.contains("76-B") {
            let fixed = ssid.replace("76-B", &format!("{}-B", last_octet));
            items.push(make_item(
                ip, "fix_ssid_typo_76b", isec, &ssid, &fixed,
                &format!("تصحيح الاسم ({}): «{}» ← «{}»", isec, ssid, fixed),
                vec![uci_set(isec, "ssid", &fixed)], vec![], false, false, false, "",
            ));
            ssid = fixed;
        }
        if !is_disabled {
            if band == "5g" {
                active_5g_ap.push((isec.clone(), ssid));
            } else {
                active_2g_ap.push((isec.clone(), ssid));
            }
        }
    }

    let mut disabled_5g_set = HashSet::new();
    let mut kept_5g = Vec::new();
    let mut disabled_5g = Vec::new();
    if active_5g_ap.len() > 2 {
        let mut scored: Vec<(i64, i64, isize, String, String)> = active_5g_ap
            .iter()
            .enumerate()
            .map(|(idx, (isec, ssid))| {
                let prim = if isec.starts_with("default_radio") { 1 } else { 0 };
                let cli = clients_by_ssid.get(ssid).copied().unwrap_or(0);
                (prim, cli, -(idx as isize), isec.clone(), ssid.clone())
            })
            .collect();
        scored.sort();
        scored.reverse();
        let keep_set: HashSet<String> = scored.iter().take(2).map(|x| x.3.clone()).collect();
        let mut dis_cmds = Vec::new();
        for (isec, ssid) in &active_5g_ap {
            if keep_set.contains(isec) {
                kept_5g.push(format!("{} ({})", ssid, isec));
            } else {
                disabled_5g_set.insert(isec.clone());
                disabled_5g.push(format!("{} ({})", ssid, isec));
                dis_cmds.push(uci_set(isec, "disabled", "1"));
            }
        }
        items.push(make_item(
            ip, "limit_5g_two_ssids", "radio1_ssids",
            &format!("{} إشارات 5G", active_5g_ap.len()),
            &format!("إبقاء 2 (تعطيل {})", disabled_5g.len()),
            &format!("تعطيل إشارات 5G الإضافية بدون حذف: {}", disabled_5g.join(", ")),
            dis_cmds, vec![], false, false, false, "",
        ));
    }

    let mut live_ap_ifaces = active_2g_ap.clone();
    for x in &active_5g_ap {
        if !disabled_5g_set.contains(&x.0) {
            live_ap_ifaces.push(x.clone());
        }
    }

    let (mut low_ack_cmds, mut low_ack_ifs) = (Vec::new(), Vec::new());
    let (mut iso_cmds, mut iso_ifs) = (Vec::new(), Vec::new());
    let (mut wmm_cmds, mut wmm_ifs) = (Vec::new(), Vec::new());
    let (mut dtim_cmds, mut dtim_ifs) = (Vec::new(), Vec::new());

    for (isec, _) in &live_ap_ifaces {
        let icfg = &ifaces[isec];
        if icfg.get("disassoc_low_ack").map(|s| s.as_str()) != Some("1") {
            low_ack_cmds.push(uci_set(isec, "disassoc_low_ack", "1"));
            low_ack_ifs.push(isec.clone());
        }
        if icfg.get("isolate").map(|s| s.as_str()) != Some("1") {
            iso_cmds.push(uci_set(isec, "isolate", "1"));
            iso_ifs.push(isec.clone());
        }
        if icfg.get("wmm").map(|s| s.as_str()) == Some("0")
            || icfg.get("short_gi_20").map(|s| s.as_str()) == Some("0")
            || icfg.get("short_gi_40").map(|s| s.as_str()) == Some("0")
        {
            wmm_cmds.push(uci_set(isec, "wmm", "1"));
            wmm_cmds.push(uci_set(isec, "short_gi_20", "1"));
            wmm_cmds.push(uci_set(isec, "short_gi_40", "1"));
            wmm_ifs.push(isec.clone());
        }
        if icfg.get("dtim_period").map(|s| s.as_str()) != Some("2") {
            dtim_cmds.push(uci_set(isec, "dtim_period", "2"));
            dtim_ifs.push(isec.clone());
        }
    }

    if !low_ack_cmds.is_empty() {
        items.push(make_item(
            ip, "enable_disassoc_low_ack", "ap_ifaces", "غير مفعّل", "disassoc_low_ack=1",
            &format!("استقرار: تفعيل disassoc_low_ack=1 على ({})", low_ack_ifs.join(", ")),
            low_ack_cmds, vec![], false, false, false, "",
        ));
    }
    if !iso_cmds.is_empty() {
        items.push(make_item(
            ip, "enable_client_isolate", "ap_isolate", "غير مفعّل", "isolate=1",
            &format!("عزل العملاء: تفعيل isolate=1 على ({})", iso_ifs.join(", ")),
            iso_cmds, vec![], false, false, false, "",
        ));
    }
    if !wmm_cmds.is_empty() {
        items.push(make_item(
            ip, "enable_wmm_short_gi", "ap_wmm", "معطّل", "wmm=1 + short_gi=1",
            &format!("أداء: تفعيل WMM و Short GI على ({})", wmm_ifs.join(", ")),
            wmm_cmds, vec![], false, false, false, "",
        ));
    }
    if !dtim_cmds.is_empty() {
        items.push(make_item(
            ip, "set_dtim_beacon_opt", "ap_dtim", "افتراضي", "dtim_period=2",
            &format!("تحسين البث: ضبط dtim_period=2 على ({})", dtim_ifs.join(", ")),
            dtim_cmds, vec![], false, false, false, "",
        ));
    }

    // Services & SNMP zero-disconnect fixes
    if let Some((_, en, run)) = svcs.get("dnsmasq") {
        if *en || *run {
            items.push(make_item(
                ip, "disable_rogue_dhcp", "dnsmasq", "يعمل/مفعّل", "إيقاف وتعطيل dnsmasq",
                "حماية الشبكة: إيقاف وتعطيل dnsmasq لمنع تضارب DHCP",
                vec![], vec!["/etc/init.d/dnsmasq stop 2>/dev/null || true".into(), "/etc/init.d/dnsmasq disable 2>/dev/null || true".into()],
                false, false, false, "",
            ));
        }
    }

    let mut unused_cmds = Vec::new();
    let mut unused_names = Vec::new();
    for svc_name in ["xl2tpd", "odhcpd", "banip", "softethervpnclient", "mwan3", "ttyd"] {
        if let Some((_, en, run)) = svcs.get(svc_name) {
            if *en || *run {
                unused_cmds.push(format!("/etc/init.d/{} stop 2>/dev/null || true", svc_name));
                unused_cmds.push(format!("/etc/init.d/{} disable 2>/dev/null || true", svc_name));
                unused_names.push(svc_name);
            }
        }
    }
    if !unused_cmds.is_empty() {
        items.push(make_item(
            ip, "stop_unused_services", "services",
            &format!("تعمل: {}", unused_names.join(", ")), "إيقاف وتعطيل",
            &format!("خدمات خلفية غير ضرورية: إيقاف {}", unused_names.join(", ")),
            vec![], unused_cmds, false, false, false, "",
        ));
    }

    if !stats_out.contains("ALQANAS_AGENT_V2") {
        if stats_out == "NO_STATS" || stats_out.contains("Noise:") || !stats_out.contains("ram=") || !stats_out.contains("rx_b=") {
            let cur_lbl = if stats_out == "NO_STATS" { "غير مثبت" } else { "إصدار قديم" };
            items.push(make_item(
                ip, "fix_broken_stats_sh", "alqanas_stats",
                cur_lbl, "alqanas_stats.sh v5.3",
                "المراقبة SNMP: تثبيت/ترقية /usr/bin/alqanas_stats.sh",
                vec![], vec![], true, false, false, "",
            ));
        }
        if let Some((ex, _, run)) = svcs.get("snmpd") {
            if *ex && !*run {
                items.push(make_item(
                    ip, "restart_snmpd_svc", "snmpd", "snmpd متوقفة", "تشغيل وتفعيل snmpd",
                    "المراقبة SNMP: تشغيل خدمة snmpd",
                    vec![], vec!["/etc/init.d/snmpd enable 2>/dev/null || true".into(), "/etc/init.d/snmpd restart 2>/dev/null || true".into()],
                    false, false, false, "",
                ));
            }
        }
    }
    if tmp_logs_cnt > 0 {
        items.push(make_item(
            ip, "clean_tmp_logs", "tmp_logs",
            &format!("{} ملف", tmp_logs_cnt), "حذف /tmp/*.log",
            &format!("صيانة: حذف {} ملف سجل مؤقت", tmp_logs_cnt),
            vec![], vec!["rm -f /tmp/*.log 2>/dev/null || true".into()],
            false, false, false, "",
        ));
    }
    if include_reboot {
        items.push(make_item(
            ip, "optional_reboot_ap", "system_reboot",
            &format!("Uptime: {}d", uptime_sec / 86400), "Reboot",
            "إعادة تشغيل الراوتر بالكامل",
            vec![], vec![], false, false, true,
            if is_switch { "⚠️ جهاز سويتش — سيفصل السلكي ~60ث" } else { "" },
        ));
    }

    // Tag band ("2g" | "5g" | "system")
    for it in &mut items {
        let rid = it.get("rule_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let tgt = it.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let base_tgt = tgt.split('_').next().unwrap_or("");
        let band = if let Some(b) = radio_band_by_sec.get(base_tgt) {
            *b
        } else if rid.contains("_2g") || rid == "disable_legacy_rates" {
            "2g"
        } else if rid.contains("_5g") {
            "5g"
        } else {
            "system"
        };
        if let Some(o) = it.as_object_mut() {
            o.insert("band".into(), json!(band));
        }
    }

    let changes: Vec<String> = items
        .iter()
        .filter_map(|x| x.get("description").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let auto_reboot = parse_auto_reboot(secs.get("AUTOREBOOT").map(|s| s.as_str()).unwrap_or(""));

    json!({
        "ip": ip,
        "ok": true,
        "auth_label": auth_label,
        "hostname": hostname,
        "model": model,
        "board_name": board_name,
        "kernel": kernel,
        "release_desc": release_desc,
        "model_group": grp.model_group,
        "fw_subgroup": grp.fw_subgroup,
        "family_key": fkey,
        "is_switch": is_switch,
        "up_eths": up_eths,
        "target_country": target_country,
        "protected_notes": protected_notes,
        "radios_summary": radios_summary,
        "auto_reboot": auto_reboot,
        "items": items,
        "changes": changes,
        "kept_5g_ssids": kept_5g,
        "disabled_5g_ssids": disabled_5g,
        "needs_apply": !changes.is_empty(),
    })
}

pub fn aggregate_plan_rules(plans: &[Value]) -> Vec<Value> {
    let mut grouped: HashMap<String, Value> = HashMap::new();
    for p in plans {
        if p.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }
        let ip = p.get("ip").and_then(|v| v.as_str()).unwrap_or("");
        let is_sw = p.get("is_switch").and_then(|v| v.as_bool()).unwrap_or(false);
        if let Some(items) = p.get("items").and_then(|v| v.as_array()) {
            for it in items {
                let rid = it.get("rule_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let entry = grouped.entry(rid.clone()).or_insert_with(|| {
                    let (t, cat, imp, def_en, why) = rule_meta(&rid);
                    json!({
                        "rule_id": rid,
                        "title": t,
                        "category": cat,
                        "impact": imp,
                        "why": why,
                        "default_enabled": def_en,
                        "ips": [],
                        "switch_ips": [],
                        "item_count": 0,
                        "samples": [],
                    })
                });
                if let Some(o) = entry.as_object_mut() {
                    if let Some(arr) = o.get_mut("ips").and_then(|v| v.as_array_mut()) {
                        if !arr.iter().any(|x| x.as_str() == Some(ip)) {
                            arr.push(json!(ip));
                        }
                    }
                    if is_sw {
                        if let Some(arr) = o.get_mut("switch_ips").and_then(|v| v.as_array_mut()) {
                            if !arr.iter().any(|x| x.as_str() == Some(ip)) {
                                arr.push(json!(ip));
                            }
                        }
                    }
                    let cnt = o.get("item_count").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                    o.insert("item_count".into(), json!(cnt));
                }
            }
        }
    }
    grouped.into_values().collect()
}

pub fn build_plan_from_audit(ip: &str, aud: &Value, custom_name: &str) -> Option<Value> {
    let id_obj = aud.get("identity").cloned().unwrap_or_else(|| json!({}));
    let hn_aud = id_obj.get("hostname").and_then(|v| v.as_str()).unwrap_or("").trim();
    let hostname = if !custom_name.trim().is_empty() {
        custom_name.trim().to_string()
    } else if !hn_aud.is_empty() {
        hn_aud.to_string()
    } else {
        ip.to_string()
    };
    let is_switch = aud.get("is_switch").and_then(|v| v.as_bool()).unwrap_or(false);
    let model = id_obj.get("model").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let board_name = id_obj.get("board_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let model_group = id_obj.get("model_group").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let fw_subgroup = id_obj.get("fw_subgroup").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let rf_rec = aud.get("rf_recommendations").cloned().unwrap_or_else(|| json!({}));
    let best_2g = rf_rec.get("2g_best").and_then(|v| v.get("channel")).and_then(|v| v.as_i64())
        .map(|c| format!("قناة {}", c)).unwrap_or_else(|| "قناة 1 أو 6 أو 11".into());
    let best_5g = rf_rec.get("5g_best").and_then(|v| v.get("channel")).and_then(|v| v.as_i64())
        .map(|c| format!("قناة {}", c)).unwrap_or_else(|| "قناة ثابتة 149-165".into());

    let findings = aud.get("findings").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut items: Vec<Value> = Vec::new();
    let mut manual_notes: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_manual: HashSet<String> = HashSet::new();
    let mut push_unique = |mut it: Value| {
        let iid = it.get("item_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !iid.is_empty() && seen_ids.insert(iid) {
            if let Some(o) = it.as_object_mut() {
                o.insert("fixable".into(), json!(true));
            }
            items.push(it);
        }
    };
    let mut push_manual = |idx: usize, area: &str, cat: &str, lvl: &str, msg: &str, proposed: &str| {
        let key = format!("{}:{}", area, msg);
        if seen_manual.insert(key) {
            manual_notes.push(json!({
                "item_id": format!("{}:manual:{}", ip, idx),
                "ip": ip,
                "fixable": false,
                "level": lvl,
                "title": area,
                "category": cat,
                "current": msg,
                "proposed": proposed,
                "detail": msg,
            }));
        }
    };

    for (idx, f) in findings.iter().enumerate() {
        let lvl = f.get("level").and_then(|v| v.as_str()).unwrap_or("info");
        if lvl != "crit" && lvl != "warn" {
            // 100Mbps Info-only findings or benign notes are intentionally excluded from repair actions
            continue;
        }
        let area = f.get("area").and_then(|v| v.as_str()).unwrap_or("فحص عام");
        let msg = f.get("msg").and_then(|v| v.as_str()).unwrap_or("");
        let al = area.to_lowercase();
        let ml = msg.to_lowercase();

        if al.contains("dhcp") || ml.contains("dnsmasq") {
            push_unique(make_item(ip, "disable_rogue_dhcp", "dhcp.dnsmasq", "مفعّل (تعارض IP)", "معطّل (disabled=1)", msg, vec![], vec![], false, false, false, ""));
        } else if al.contains("الخدمات") || ml.contains("خدمات غير ضرورية") || ml.contains("خدمة ثقيلة") {
            push_unique(make_item(ip, "stop_unused_services", "svc.unused", "خدمات خلفية نشطة", "إيقاف وتعطيل", msg, vec![], vec![], false, false, false, ""));
        } else if ml.contains("alqanas_stats.sh") {
            push_unique(make_item(ip, "fix_broken_stats_sh", "stats.sh", "قديم/معطّل", "ترقية السكربت", msg, vec![], vec![], true, false, false, ""));
        } else if ml.contains("snmp") && (ml.contains("غير شغالة") || ml.contains("لا ترد") || ml.contains("متوقف")) {
            push_unique(make_item(ip, "restart_snmpd_svc", "svc.snmpd", "خدمة snmpd متوقفة", "تشغيل وتفعيل snmpd", msg, vec![], vec![], false, false, false, ""));
        } else if al.contains("noscan") || ml.contains("noscan=1") {
            push_unique(make_item(ip, "disable_noscan_2g", "radio2g.noscan", "noscan=1", "noscan=0", msg, vec![], vec![], false, false, false, ""));
        } else if (area.contains("2.4G") || ml.contains("2.4g")) && (msg.contains("HT40") || msg.contains("HE40") || msg.contains("VHT40")) {
            push_unique(make_item(ip, "ensure_2g_mode_width", "radio2g.width", "40MHz", "20MHz (HE20/HT20)", msg, vec![], vec![], false, false, false, ""));
            push_unique(make_item(ip, "disable_noscan_2g", "radio2g.noscan", "noscan=1", "noscan=0", "إلغاء إجبار عرض 40MHz على 2.4GHz", vec![], vec![], false, false, false, ""));
        } else if area.contains("2.4G") || ml.contains("2.4g") {
            push_unique(make_item(ip, "move_2g_clean_ch", "radio2g.ch", "قناة/ضوضاء/إشغال متداخل", &best_2g, msg, vec![], vec![], false, false, false, ""));
        } else if area.contains("الملكي") || msg.contains("36-48") {
            push_unique(make_item(ip, "move_5g_unii3_kt_malaki", "radio5g.unii3", "قنوات 36-48 (23dBm)", &best_5g, msg, vec![], vec![], false, false, false, ""));
        } else if (area.contains("5G") || ml.contains("5g")) && (msg.contains("DFS") || msg.contains("NOHT") || msg.contains("خلل في بث")) {
            push_unique(make_item(ip, "move_5g_clean_non_dfs", "radio5g.dfs", "DFS / خلل بث", &best_5g, msg, vec![], vec![], false, false, false, ""));
        } else if (area.contains("5G") || ml.contains("5g")) && (msg.contains("VHT80") || msg.contains("HE80")) {
            push_unique(make_item(ip, "ensure_5g_width_40", "radio5g.width", "80MHz", "40MHz (HE40/VHT40)", msg, vec![], vec![], false, false, false, ""));
        } else if (area.contains("5G") || ml.contains("5g")) && msg.contains("0 dBm") {
            push_unique(make_item(ip, "fix_5g_dead_tx", "radio5g.tx", "0 dBm", "تفعيل البث التلقائي", msg, vec![], vec![], false, false, false, ""));
        } else if msg.contains("إشارات 5GHz") {
            push_unique(make_item(ip, "limit_5g_two_ssids", "radio5g.ssids", "> 2 إشارات", "إشارتان فقط", msg, vec![], vec![], false, false, false, ""));
        } else if area.contains("5G") || ml.contains("5g") {
            push_unique(make_item(ip, "move_5g_clean_non_dfs", "radio5g.rf", "إشغال/ضوضاء مرتفعة", &best_5g, msg, vec![], vec![], false, false, false, ""));
        } else if ml.contains("الرام") || al.contains("الهاردوير") {
            push_manual(idx, "نقص الذاكرة المتاحة (RAM)", "مراجعة يدوية — موارد العتاد", lvl, msg, "يُوصى بإغلاق خدمات إضافية أو تقليل عدد الشبكات/السجلات — لا يُصلح بقاعدة تلقائية");
        } else if al.contains("الفلاش") || ml.contains("/overlay") {
            push_unique(make_item(ip, "clean_tmp_logs", "sys.tmp", "سجلات مؤقتة", "تنظيف /tmp", msg, vec![], vec![], false, false, false, ""));
            push_manual(idx, "امتلاء مساحة الفلاش (/overlay)", "مراجعة يدوية — التخزين", lvl, msg, "راجع الحزم والملفات المحفوظة داخل /overlay يدوياً");
        } else if al.contains("الإيثرنت") || ml.contains("mbps") || ml.contains("أخطاء كابل") {
            push_manual(idx, "فحص منفذ الإيثرنت والكابل", "مراجعة يدوية — توصيل فعلي", lvl, msg, "تفقّد سلك الشبكة (UTP)، قابس RJ45، أو منفذ السويتش ميدانياً");
        } else {
            push_manual(idx, area, "مراجعة يدوية", lvl, msg, "تتطلب معاينة يدوية (لا يوجد تعديل برمجي آلي لهذا التنبيه)");
        }
    }

    if items.is_empty() && manual_notes.is_empty() {
        return None;
    }
    let changes: Vec<String> = items
        .iter()
        .filter_map(|x| x.get("description").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    Some(json!({
        "ip": ip,
        "ok": true,
        "source": "cached_audit",
        "hostname": hostname,
        "model": model,
        "board_name": board_name,
        "model_group": model_group,
        "fw_subgroup": fw_subgroup,
        "is_switch": is_switch,
        "items": items,
        "manual_notes": manual_notes,
        "changes": changes,
        "needs_apply": !items.is_empty(),
    }))
}

pub async fn preview_single_ap(
    db: &Db,
    ip: &str,
    creds: &[CredGroup],
    ephem: Option<&EphemeralSshKey>,
    known_switch_ips: &HashSet<String>,
    options: &Value,
    wake_timeout: u64,
    stop_flag: Option<&AtomicBool>,
    log: &mut (dyn FnMut(&str) + Send),
) -> Value {
    let (alive, _, _) = snmp::wake_host(ip, wake_timeout, stop_flag).await;
    if !alive {
        return json!({"ip": ip, "ok": false, "error": "الجهاز لا يستجيب للـ Ping", "items": [], "changes": [], "needs_apply": false});
    }
    let conn = match SshConn::connect(ip, creds, 10, true, true, ephem).await {
        Ok(c) => c,
        Err(e) => {
            log(&format!("[{}] تعذر المعاينة عبر SSH: {}", ip, e));
            return json!({"ip": ip, "ok": false, "error": format!("تعذر دخول SSH: {}", e), "items": [], "changes": [], "needs_apply": false});
        }
    };
    let auth_lbl = conn.auth_label.clone();
    log(&format!("[{}] معاينة حية (قراءة فقط — {})...", ip, auth_lbl));
    let res = conn.exec_script(PREFLIGHT_SCRIPT, 30).await;
    conn.close().await;
    let (_, out, _) = match res {
        Ok(v) => v,
        Err(e) => return json!({"ip": ip, "ok": false, "error": e, "items": [], "changes": [], "needs_apply": false}),
    };
    let plan = build_plan_from_preflight(db, ip, &auth_lbl, &out, known_switch_ips, options);
    let cnt = plan.get("items").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    log(&format!("[{}] ({}) — عدد المقترحات: {}", ip, plan.get("fw_subgroup").and_then(|v| v.as_str()).unwrap_or(""), cnt));
    plan
}

pub async fn apply_single_ap(
    cfg: &AppConfig,
    db: &Db,
    ip: &str,
    creds: &[CredGroup],
    ephem: Option<&EphemeralSshKey>,
    known_switch_ips: &HashSet<String>,
    options: &Value,
    enabled_rules: Option<&[String]>,
    disabled_items: &[String],
    custom_overrides: &Value,
    wake_timeout: u64,
    stop_flag: Option<&AtomicBool>,
    log: &mut (dyn FnMut(&str) + Send),
) -> Value {
    let (alive, _, _) = snmp::wake_host(ip, wake_timeout, stop_flag).await;
    if !alive {
        return json!({"ip": ip, "ok": false, "status": "unreachable", "summary": "الجهاز غير متصل", "backup_file": "", "applied_items": []});
    }
    let conn = match SshConn::connect(ip, creds, 10, true, true, ephem).await {
        Ok(c) => c,
        Err(e) => {
            return json!({"ip": ip, "ok": false, "status": "ssh_failed", "summary": format!("تعذر دخول SSH: {}", e), "backup_file": "", "applied_items": []});
        }
    };
    let auth_lbl = conn.auth_label.clone();
    log(&format!("[{}] خطوة 1/5: فحص ما قبل التعديل ({})...", ip, auth_lbl));
    let pre_res = conn.exec_script(PREFLIGHT_SCRIPT, 30).await;
    let Ok((_, pre_out, _)) = pre_res else {
        conn.close().await;
        return json!({"ip": ip, "ok": false, "status": "preflight_failed", "summary": "فشل فحص ما قبل التعديل", "backup_file": "", "applied_items": []});
    };

    let plan = build_plan_from_preflight(db, ip, &auth_lbl, &pre_out, known_switch_ips, options);
    let inc_reboot = options.get("include_reboot").and_then(|v| v.as_bool()).unwrap_or(false);
    let enabled_set: Option<HashSet<&str>> = enabled_rules.map(|s| s.iter().map(|x| x.as_str()).collect());
    let disabled_set: HashSet<&str> = disabled_items.iter().map(|x| x.as_str()).collect();

    let mut approved: Vec<Value> = Vec::new();
    if let Some(items) = plan.get("items").and_then(|v| v.as_array()) {
        for it in items {
            let iid = it.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
            let rid = it.get("rule_id").and_then(|v| v.as_str()).unwrap_or("");
            let nr = it.get("needs_reboot").and_then(|v| v.as_bool()).unwrap_or(false);
            if disabled_set.contains(iid) {
                continue;
            }
            if let Some(ref es) = enabled_set {
                if !es.contains(rid) {
                    continue;
                }
            }
            if nr && !inc_reboot {
                continue;
            }
            approved.push(it.clone());
        }
    }

    // Manual overrides per band (channel & txpower)
    let rsum = plan.get("radios_summary").cloned().unwrap_or_else(|| json!({}));
    for (bkey, allowed_chs) in [("2g", &["1", "6", "11"][..]), ("5g", &["36", "44", "149", "157"][..])] {
        if let Some(b_ov) = custom_overrides.get(bkey).and_then(|v| v.as_object()) {
            let rinfo = rsum.get(bkey).cloned().unwrap_or_else(|| json!({}));
            let rsec = rinfo.get("section").and_then(|v| v.as_str()).unwrap_or("");
            if !rsec.is_empty() {
                if let Some(ov_ch) = b_ov.get("channel").and_then(|v| v.as_str()).map(|s| s.trim()) {
                    if allowed_chs.contains(&ov_ch) {
                        approved.retain(|x| {
                            !(x.get("band").and_then(|v| v.as_str()) == Some(bkey)
                                && matches!(
                                    x.get("rule_id").and_then(|v| v.as_str()).unwrap_or(""),
                                    "move_2g_clean_ch" | "move_5g_clean_non_dfs" | "move_5g_unii3_kt_malaki"
                                ))
                        });
                        approved.push(make_item(
                            ip, &format!("manual_ch_{}", bkey), rsec,
                            rinfo.get("cur_channel").and_then(|v| v.as_str()).unwrap_or("auto"), ov_ch,
                            &format!("{} ({}): تغيير القناة يدوياً إلى Ch {}", bkey, rsec, ov_ch),
                            vec![uci_set(rsec, "channel", ov_ch)], vec![], false, false, false, "",
                        ));
                    }
                }
                let tx_raw = b_ov
                    .get("txpower")
                    .and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_i64().map(|n| n.to_string())))
                    .unwrap_or_default();
                if let Ok(tx_n) = tx_raw.trim().parse::<i64>() {
                    let mx = rinfo.get("max_txpower").and_then(|v| v.as_i64()).unwrap_or(36).max(36);
                    let clamped = tx_n.clamp(1, mx);
                    approved.push(make_item(
                        ip, &format!("manual_tx_{}", bkey), rsec,
                        "auto", &format!("{} dBm", clamped),
                        &format!("{} ({}): ضبط قوة البث إلى {} dBm", bkey, rsec, clamped),
                        vec![uci_set(rsec, "txpower", &clamped.to_string())], vec![], false, false, false, "",
                    ));
                }
            }
        }
    }

    // Auto-reboot override
    if let Some(ar_ov) = custom_overrides.get("auto_reboot").and_then(|v| v.as_object()) {
        let act = ar_ov.get("action").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(act, "off" | "daily" | "every_2d" | "every_3d" | "weekly") {
            let h = ar_ov.get("hour").and_then(|v| v.as_i64()).unwrap_or(4).clamp(0, 23);
            let m = ar_ov.get("minute").and_then(|v| v.as_i64()).unwrap_or(0).clamp(0, 59);
            let clean_cmd = "mkdir -p /etc/crontabs; touch /etc/crontabs/root; \
                grep -ivE 'reboot' /etc/crontabs/root > /tmp/alqanas_cron.tmp 2>/dev/null || true; \
                mv /tmp/alqanas_cron.tmp /etc/crontabs/root; \
                if uci -q get autoreboot.@main[0].enable >/dev/null 2>&1; then \
                uci set autoreboot.@main[0].enable='0'; uci commit autoreboot; \
                /etc/init.d/autoreboot stop 2>/dev/null || true; /etc/init.d/autoreboot disable 2>/dev/null || true; fi; \
                if [ -x /etc/init.d/watchcat ] || uci -q show watchcat >/dev/null 2>&1; then \
                /etc/init.d/watchcat stop 2>/dev/null || true; /etc/init.d/watchcat disable 2>/dev/null || true; \
                while uci -q delete watchcat.@watchcat[0] >/dev/null 2>&1; do :; done; \
                uci commit watchcat 2>/dev/null || true; fi";
            let mut cmds = vec![clean_cmd.to_string()];
            if act != "off" {
                let expr = match act {
                    "daily" => format!("{} {} * * *", m, h),
                    "every_2d" => format!("{} {} */2 * *", m, h),
                    "every_3d" => format!("{} {} */3 * *", m, h),
                    _ => format!("{} {} * * 5", m, h),
                };
                let cron_ln = format!("{} sleep 70 && touch /etc/banner && reboot", expr);
                cmds.push(format!("echo {} >> /etc/crontabs/root", shell_quote(&cron_ln)));
                cmds.push("/etc/init.d/cron enable 2>/dev/null || true; /etc/init.d/cron restart 2>/dev/null || true".into());
            } else {
                cmds.push("/etc/init.d/cron restart 2>/dev/null || true".into());
            }
            approved.push(make_item(
                ip, "set_auto_reboot", "cron_autoreboot", "—", act,
                &format!("تحديث جدولة إعادة التشغيل التلقائي ({})", act),
                vec![], cmds, false, false, false, "",
            ));
        }
    }

    if let Some(es) = enabled_set {
        if es.contains("optional_reboot_ap") && inc_reboot && !approved.iter().any(|x| x.get("needs_reboot").and_then(|v| v.as_bool()) == Some(true)) {
            approved.push(make_item(ip, "optional_reboot_ap", "system_reboot", "Reboot", "Reboot", "إعادة تشغيل الراوتر بالكامل", vec![], vec![], false, false, true, ""));
        }
    }

    if approved.is_empty() {
        conn.close().await;
        return json!({"ip": ip, "ok": true, "status": "skipped_clean", "summary": "لا توجد تعديلات محددة للتنفيذ", "backup_file": "", "commands": [], "applied_items": [], "verify": {}, "rolled_back": 0});
    }

    let mut uci_cmds: Vec<String> = Vec::new();
    let mut svc_cmds: Vec<String> = Vec::new();
    let mut update_stats = false;
    let mut do_reboot = false;

    for it in &approved {
        if let Some(arr) = it.get("uci_cmds").and_then(|v| v.as_array()) {
            for c in arr {
                if let Some(s) = c.as_str() { uci_cmds.push(s.to_string()); }
            }
        }
        if let Some(arr) = it.get("svc_cmds").and_then(|v| v.as_array()) {
            for c in arr {
                if let Some(s) = c.as_str() { svc_cmds.push(s.to_string()); }
            }
        }
        if it.get("update_stats").and_then(|v| v.as_bool()) == Some(true) { update_stats = true; }
        if it.get("needs_reboot").and_then(|v| v.as_bool()) == Some(true) { do_reboot = true; }
    }

    // Step 2: Mandatory wireless backup when uci_cmds or do_reboot
    let mut bkp_name = String::new();
    let ts_now = chrono::Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let ts_db = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    if !uci_cmds.is_empty() || do_reboot {
        log(&format!("[{}] خطوة 2/5: سحب نسخة احتياطية إجبارية من /etc/config/wireless...", ip));
        let bkp_res = conn.exec_script("cp /etc/config/wireless /tmp/alqanas_rollback_wireless.bak && cat /etc/config/wireless", 15).await;
        match bkp_res {
            Ok((0, raw_cfg, _)) if raw_cfg.contains("config wifi-") && raw_cfg.len() >= 50 => {
                let _ = fs::create_dir_all(&cfg.backup_dir);
                let reused = db
                    .latest_remed_backup(ip)
                    .filter(|prev| {
                        fs::read(cfg.backup_dir.join(prev))
                            .map(|prev_b| prev_b == raw_cfg.as_bytes())
                            .unwrap_or(false)
                    });
                if let Some(prev_name) = reused {
                    bkp_name = prev_name;
                    log(&format!("[{}] الإعدادات مطابقة لآخر نسخة — إعادة استخدام: {}", ip, bkp_name));
                } else {
                    bkp_name = format!("remed_wireless_{}_{}.cfg", ip, ts_now);
                    let _ = fs::write(cfg.backup_dir.join(&bkp_name), raw_cfg.as_bytes());
                    db.register_device_backup(ip, &bkp_name, Some(false), "remediate", &ts_db);
                    db.prune_remed_backups(ip, 4, &cfg.backup_dir);
                    log(&format!("[{}] تم حفظ النسخة الاحتياطية (مع الإبقاء على أحدث 4): {}", ip, bkp_name));
                }
            }
            _ => {
                conn.close().await;
                return json!({"ip": ip, "ok": false, "status": "backup_failed", "summary": "فشل سحب نسخة احتياطية صالحة — تم الإلغاء بأمان", "backup_file": "", "applied_items": []});
            }
        }
    }

    // Step 3: Execute approved commands
    let mut lines = vec!["set -e".to_string()];
    if !uci_cmds.is_empty() {
        lines.extend(uci_cmds.clone());
        lines.push("uci commit wireless".into());
    }
    lines.extend(svc_cmds.clone());
    if update_stats {
        lines.push("[ -f /usr/bin/alqanas_stats.sh ] && cp /usr/bin/alqanas_stats.sh /tmp/alqanas_stats.sh.bak || true".into());
        lines.push(format!("cat << 'ALQANAS_STATS_EOF' > /usr/bin/alqanas_stats.sh\n{}\nALQANAS_STATS_EOF", CLEAN_STATS_SCRIPT.trim_end()));
        lines.push("chmod +x /usr/bin/alqanas_stats.sh".into());
    }
    if do_reboot {
        lines.push("(sleep 2; reboot) >/dev/null 2>&1 &".into());
    } else if !uci_cmds.is_empty() {
        lines.push("wifi reload".into());
    }

    log(&format!("[{}] خطوة 3/5: تنفيذ ({}) تعديل معتمد...", ip, approved.len()));
    let _ = conn.exec_script(&(lines.join("\n") + "\n"), 35).await;
    conn.close().await;

    // Step 4: Wait stabilization
    let wait_sec = if do_reboot { 42 } else if !uci_cmds.is_empty() { 14 } else { 2 };
    log(&format!("[{}] خطوة 4/5: انتظار {} ثانية للاستقرار ثم التحقق الحي...", ip, wait_sec));
    tokio::time::sleep(Duration::from_secs(wait_sec)).await;

    // Step 5: Live post-remediation verify
    let _ = snmp::wake_host(ip, 10, stop_flag).await;
    let v_conn = match SshConn::connect(ip, creds, 14, true, true, ephem).await {
        Ok(c) => c,
        Err(e) => {
            return json!({"ip": ip, "ok": false, "status": "verify_unreachable", "summary": format!("تعذر التحقق بعد التنفيذ ({}) — النسخة: {}", e, bkp_name), "backup_file": bkp_name, "rolled_back": 0});
        }
    };

    let mut verify_failed = Vec::new();
    let mut live_up_cnt = 0usize;
    let pre_eths: HashSet<String> = plan
        .get("up_eths")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.get("iface").and_then(|s| s.as_str()).map(|s| s.to_string())).collect())
        .unwrap_or_default();

    for try_idx in 0..2 {
        verify_failed.clear();
        if let Ok((_, v_out, _)) = v_conn.exec_script(VERIFY_SCRIPT, 25).await {
            let v_secs = parse_sections(&v_out);
            let post_eths = parse_eth_up(v_secs.get("ETH").map(|s| s.as_str()).unwrap_or(""));
            let post_names: HashSet<String> = post_eths
                .iter()
                .filter_map(|e| e.get("iface").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
            let radios = parse_iwinfo_blocks(v_secs.get("IWINFO").map(|s| s.as_str()).unwrap_or(""));
            let masters: Vec<&Value> = radios.iter().filter(|r| r.get("mode").and_then(|v| v.as_str()) == Some("Master")).collect();
            live_up_cnt = masters.len();
            if !uci_cmds.is_empty() {
                if masters.is_empty() {
                    verify_failed.push("لم تعمل أي واجهة واي فاي بعد التعديل".to_string());
                }
                if masters.iter().any(|r| r.get("txpower").and_then(|v| v.as_i64()) == Some(0)) {
                    verify_failed.push("واجهة بقدرة 0 dBm بعد التعديل".to_string());
                }
                if masters.iter().any(|r| r.get("htmode").and_then(|v| v.as_str()).unwrap_or("").eq_ignore_ascii_case("NOHT")) {
                    verify_failed.push("خلل NOHT ما زال قائماً".to_string());
                }
            }
            for pe in &pre_eths {
                if !post_names.contains(pe) {
                    verify_failed.push(format!("انقطاع منفذ {}", pe));
                }
            }
        }
        if verify_failed.is_empty() || try_idx == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_secs(7)).await;
    }

    if !verify_failed.is_empty() && !uci_cmds.is_empty() {
        let reason = verify_failed.join(" | ");
        log(&format!("[{}] [AUTO-ROLLBACK] فشل التحقق ({}) — تراجع تلقائي فوري...", ip, reason));
        let rb_script = if !bkp_name.is_empty() {
            if let Ok(raw_b) = fs::read(cfg.backup_dir.join(&bkp_name)) {
                let b64 = B64_STD.encode(&raw_b);
                format!("printf '%s' '{}' | base64 -d > /etc/config/wireless && uci commit wireless && wifi reload", b64)
            } else {
                "cp /tmp/alqanas_rollback_wireless.bak /etc/config/wireless && uci commit wireless && wifi reload".into()
            }
        } else {
            "cp /tmp/alqanas_rollback_wireless.bak /etc/config/wireless && uci commit wireless && wifi reload".into()
        };
        let _ = v_conn.exec_script(&rb_script, 30).await;
        v_conn.close().await;
        return json!({
            "ip": ip,
            "ok": false,
            "status": "rolled_back",
            "summary": format!("تراجع تلقائي بسبب: {}", reason),
            "backup_file": bkp_name,
            "commands": uci_cmds,
            "applied_items": approved,
            "rolled_back": 1,
        });
    }

    v_conn.close().await;
    let summary = approved
        .iter()
        .take(5)
        .filter_map(|x| x.get("description").and_then(|v| v.as_str()))
        .collect::<Vec<_>>()
        .join(" | ");
    log(&format!("[{}] خطوة 5/5: نجح التنفيذ والتحقق الحي ✓ (واجهات نشطة: {})", ip, live_up_cnt));
    json!({
        "ip": ip,
        "ok": true,
        "status": "applied_verified",
        "summary": summary,
        "backup_file": bkp_name,
        "commands": uci_cmds,
        "applied_items": approved,
        "verify": {"radios_up": live_up_cnt},
        "rolled_back": 0,
    })
}

pub async fn rollback_single_ap(
    cfg: &AppConfig,
    ip: &str,
    creds: &[CredGroup],
    backup_file: &str,
    wake_timeout: u64,
    log: &mut (dyn FnMut(&str) + Send),
) -> Result<String, String> {
    let _ = snmp::wake_host(ip, wake_timeout, None).await;
    let conn = SshConn::connect(ip, creds, 10, true, true, None).await?;
    let safe_name = Path::new(backup_file).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let local_p = cfg.backup_dir.join(&safe_name);

    let script = if !safe_name.is_empty() && local_p.is_file() {
        let bytes = fs::read(&local_p).map_err(|e| format!("فشل قراءة النسخة: {}", e))?;
        let b64 = B64_STD.encode(&bytes);
        log(&format!("[{}] استعادة wireless من نسخة السيرفر {}...", ip, safe_name));
        format!("printf '%s' '{}' | base64 -d > /etc/config/wireless && uci commit wireless && wifi reload", b64)
    } else {
        log(&format!("[{}] استعادة wireless من /tmp/alqanas_rollback_wireless.bak...", ip));
        "[ -f /tmp/alqanas_rollback_wireless.bak ] && cp /tmp/alqanas_rollback_wireless.bak /etc/config/wireless && uci commit wireless && wifi reload".to_string()
    };

    let res = conn.exec_script(&script, 30).await;
    conn.close().await;
    let (code, _, err) = res?;
    if code != 0 {
        return Err(format!("فشل الاستعادة: {}", err));
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    log(&format!("[{}] تمت الاستعادة وإعادة تحميل الواي فاي بنجاح ✓", ip));
    Ok("تمت الاستعادة بنجاح وإعادة تحميل الواي فاي".into())
}
