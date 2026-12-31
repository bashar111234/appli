use crate::db::CredGroup;
use crate::diagnostics::models::{ApDiagState, BlackboxSample, RfBandSample};
use crate::diagnostics::topology::TopologyTree;
use crate::diagnostics::{AP_AGENT_INIT, AP_AGENT_SH};
use crate::ssh::SshConn;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Lightweight POSIX /bin/sh telemetry & RAM Black Box puller.
/// Zero flash writes; clears /tmp/diag_blackbox only after reading outage samples.
pub const AP_DIAG_PROBE_SCRIPT: &str = r#"#!/bin/sh
echo "===UPTIME==="
cat /proc/uptime 2>/dev/null || echo "0 0"

echo "===ETH==="
DEF_IF=$(awk 'NR>1 && $2=="00000000" && $1!="lo"{print $1; exit}' /proc/net/route 2>/dev/null)
UPLINK=""
if [ -f /tmp/diag_blackbox/uplink.iface ]; then
    CACHED=$(cat /tmp/diag_blackbox/uplink.iface 2>/dev/null)
    [ -n "$CACHED" ] && [ -d "/sys/class/net/$CACHED" ] && UPLINK="$CACHED"
fi
if [ -z "$UPLINK" ] && [ -n "$DEF_IF" ] && [ -d "/sys/class/net/$DEF_IF/brif" ]; then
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
    BEST=""
    BEST_P=-1
    for d in /sys/class/net/*; do
        [ -d "$d" ] || continue
        n=$(basename "$d")
        case "$n" in
            lo|br-*|wlan*|phy*|ath*|ra*|rai*|sit*|gre*|tun*|wg*|teql*|bonding_masters|erspan*|ip6*|X_*|BR-*|clg|vlan|*.*) continue ;;
        esac
        c=$(cat "$d/carrier" 2>/dev/null || echo 0)
        p=$(cat "$d/statistics/rx_packets" 2>/dev/null || echo 0)
        if [ "$c" = "1" ] && [ "$p" -gt "$BEST_P" ] 2>/dev/null; then
            BEST_P="$p"
            BEST="$n"
        fi
    done
    UPLINK="${BEST:-eth0}"
fi
CAR=$(cat "/sys/class/net/$UPLINK/carrier" 2>/dev/null || echo -1)
SPD=$(cat "/sys/class/net/$UPLINK/speed" 2>/dev/null || echo -1)
RXE=$(cat "/sys/class/net/$UPLINK/statistics/rx_errors" 2>/dev/null || echo 0)
echo "iface=${UPLINK}|carrier=${CAR}|speed=${SPD}|rx_err=${RXE}"

echo "===CFG==="
HASH=$(cat /etc/config/wireless /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/dropbear 2>/dev/null | md5sum | awk '{print $1}')
DHCP_IGN=$(uci -q get dhcp.lan.ignore 2>/dev/null || echo "")
DNSMASQ_PID=$(pidof dnsmasq 2>/dev/null || echo "")
DHCP_ACT=0
if [ -n "$DNSMASQ_PID" ]; then
    if [ "$DHCP_IGN" != "1" ] || grep -qh '^dhcp-range=' /var/etc/dnsmasq.conf* 2>/dev/null; then
        DHCP_ACT=1
    fi
fi
BR_OK=1
BR_NAME=""
for b in /sys/class/net/br-* /sys/class/net/br0; do
    [ -d "$b" ] || continue
    BR_NAME=$(basename "$b")
    break
done
if [ -n "$BR_NAME" ]; then
    HAS_W=$(ls /sys/class/net 2>/dev/null | grep -cE '^(wlan|phy|ath|ra)')
    IN_BR=$(ls "/sys/class/net/$BR_NAME/brif" 2>/dev/null | grep -cE '^(wlan|phy|ath|ra)')
    [ "${HAS_W:-0}" -gt 0 ] && [ "${IN_BR:-0}" -eq 0 ] && BR_OK=0
fi
CRON_REB=$(grep -v '^#' /etc/crontabs/root 2>/dev/null | grep -i 'reboot' | head -n1 | tr '|' ' ')
WC_MODE=$(uci -q get watchcat.@watchcat[0].mode 2>/dev/null || echo "")
SSHKEY=$(cat /etc/dropbear/dropbear_*_host_key 2>/dev/null | md5sum 2>/dev/null | awk '{print $1}')
echo "hash=${HASH}|dhcp_active=${DHCP_ACT}|bridge_ok=${BR_OK}|cron=${CRON_REB}|watchcat=${WC_MODE}|sshkey=${SSHKEY}"

echo "===DMESG==="
UP_NOW=$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || echo 0)
DM=$(dmesg 2>/dev/null | tail -n 80 | awk -v up="$UP_NOW" 'match($0, /\[[[:space:]]*[0-9]+/) { s = substr($0, RSTART + 1, RLENGTH - 1); gsub(/[^0-9]/, "", s); ts = s + 0; if (up > 60 && ts > 45 && (up - ts) <= 300) print $0; }')
WERR=$(echo "$DM" | grep -ciE "tx.*fail|beacon.*stuck|phy.*error|wlan.*reset|mt76.*timeout|ath9k.*reset" || echo 0)
STP=$(echo "$DM" | grep -ciE "topology change|loop detected" || echo 0)
echo "wifi_err=${WERR}|stp=${STP}"

echo "===RF==="
if command -v iw >/dev/null 2>&1; then
    for w in $(iw dev 2>/dev/null | awk '$1=="Interface"{print $2}'); do
        FREQ=$(iw dev "$w" info 2>/dev/null | awk '/channel/{for(i=1;i<=NF;i++) if($i ~ /^\([0-9]+/){gsub(/[^0-9]/,"",$i); print $i; exit}}')
        CH=$(iw dev "$w" info 2>/dev/null | awk '/channel/{print $2; exit}')
        WD=$(iw dev "$w" info 2>/dev/null | awk '/width:/{for(i=1;i<=NF;i++) if($i=="width:"){print $(i+1); exit}}')
        BAND="2.4G"
        [ -n "$FREQ" ] && [ "$FREQ" -ge 5000 ] 2>/dev/null && BAND="5G"
        SURV=$(iw dev "$w" survey dump 2>/dev/null | awk '
            /\[in use\]/{inuse=1; next}
            /Survey data/{if(inuse) exit}
            inuse && /noise:/{noise=$2}
            inuse && /channel active time:/{act=$4}
            inuse && /channel busy time:/{busy=$4}
            inuse && /channel transmit time:/{tx=$4}
            END{printf "%s|%s|%s|%s", noise+0, act+0, busy+0, tx+0}
        ')
        STAS=$(iw dev "$w" station dump 2>/dev/null | awk '
            /^Station /{cnt++}
            /tx packets:/{tp+=$3}
            /tx retries:/{tr+=$3}
            END{printf "%d|%d|%d", cnt+0, tp+0, tr+0}
        ')
        echo "rf|${BAND}|${CH:-0}|${WD:-20}|${SURV:-0|0|0|0}|${STAS:-0|0|0}"
    done
fi

echo "===AGENT==="
if grep -ql alqanas_diag_agent /proc/[0-9]*/cmdline 2>/dev/null || pidof alqanas-agent >/dev/null 2>&1 || ps w 2>/dev/null | grep -v grep | grep -q "alqanas_diag"; then
    echo "running=1"
else
    echo "running=0"
fi

echo "===BLACKBOX==="
if [ -f /tmp/diag_blackbox/outage.flag ]; then
    [ -f /tmp/diag_blackbox/first10.log ] && cat /tmp/diag_blackbox/first10.log
    [ -f /tmp/diag_blackbox/last50.log ] && cat /tmp/diag_blackbox/last50.log
    rm -f /tmp/diag_blackbox/first10.log /tmp/diag_blackbox/last50.log /tmp/diag_blackbox/outage.flag
fi
echo "===END==="
"#;

#[derive(Debug, Clone, Default)]
pub struct ApProbeResult {
    pub ip: String,
    pub ok: bool,
    pub uptime_sec: Option<f64>,
    pub eth_carrier: Option<i32>,
    pub eth_speed: Option<i32>,
    pub eth_rx_errors: u64,
    pub cfg_hash: Option<String>,
    pub dhcp_server_active: bool,
    pub bridge_ok: Option<bool>,
    pub wifi_err_count: usize,
    pub bridge_stp_event: bool,
    pub rf_bands: HashMap<String, RfBandSample>,
    pub blackbox_samples: Vec<BlackboxSample>,
    pub agent_running: bool,
    pub scheduled_reboot_info: String,
    pub ssh_host_key_hash: Option<String>,
}

fn parse_kv_pipe(line: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for part in line.split('|') {
        if let Some((k, v)) = part.split_once('=') {
            m.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    m
}

pub fn parse_ap_probe_output(ip: &str, stdout: &str) -> ApProbeResult {
    let mut res = ApProbeResult {
        ip: ip.to_string(),
        ok: true,
        ..Default::default()
    };
    let mut section = "";
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("===") && line.ends_with("===") {
            section = line;
            continue;
        }
        match section {
            "===UPTIME===" => {
                if let Some(first) = line.split_whitespace().next() {
                    if let Ok(u) = first.parse::<f64>() {
                        if u > 0.0 {
                            res.uptime_sec = Some(u);
                        }
                    }
                }
            }
            "===ETH===" => {
                let kv = parse_kv_pipe(line);
                if let Some(c) = kv.get("carrier").and_then(|v| v.parse::<i32>().ok()) {
                    if c == 0 || c == 1 {
                        res.eth_carrier = Some(c);
                    }
                }
                if let Some(s) = kv.get("speed").and_then(|v| v.parse::<i32>().ok()) {
                    if s > 0 && s <= 10000 {
                        res.eth_speed = Some(s);
                    }
                }
                if let Some(e) = kv.get("rx_err").and_then(|v| v.parse::<u64>().ok()) {
                    res.eth_rx_errors = e;
                }
            }
            "===CFG===" => {
                let kv = parse_kv_pipe(line);
                if let Some(h) = kv.get("hash") {
                    if h.len() >= 16 {
                        res.cfg_hash = Some(h.clone());
                    }
                }
                if let Some(d) = kv.get("dhcp_active") {
                    res.dhcp_server_active = d == "1";
                }
                if let Some(b) = kv.get("bridge_ok") {
                    res.bridge_ok = Some(b == "1");
                }
                let cron_s = kv.get("cron").map(|s| s.as_str()).unwrap_or("");
                let wc_s = kv.get("watchcat").map(|s| s.as_str()).unwrap_or("");
                if !cron_s.is_empty() || !wc_s.is_empty() {
                    res.scheduled_reboot_info = format!("cron:{} watchcat:{}", cron_s, wc_s);
                }
                if let Some(sk) = kv.get("sshkey").filter(|s| s.len() >= 12) {
                    res.ssh_host_key_hash = Some(sk.clone());
                }
            }
            "===DMESG===" => {
                let kv = parse_kv_pipe(line);
                if let Some(w) = kv.get("wifi_err").and_then(|v| v.parse::<usize>().ok()) {
                    res.wifi_err_count = w;
                }
                if let Some(s) = kv.get("stp").and_then(|v| v.parse::<usize>().ok()) {
                    res.bridge_stp_event = s > 0;
                }
            }
            "===RF===" => {
                // rf|BAND|CH|WD|NOISE|ACT|BUSY|TX|STAS|TP|TR
                let parts: Vec<&str> = line.split('|').collect();
                if parts.len() >= 11 && parts[0] == "rf" {
                    let band = parts[1].to_string();
                    let ch = parts[2].parse::<i32>().unwrap_or(0);
                    let wd = parts[3].parse::<i32>().unwrap_or(20);
                    let noise = parts[4].parse::<i32>().unwrap_or(-95);
                    let act = parts[5].parse::<f64>().unwrap_or(0.0);
                    let busy = parts[6].parse::<f64>().unwrap_or(0.0);
                    let tx = parts[7].parse::<f64>().unwrap_or(0.0);
                    let stas = parts[8].parse::<usize>().unwrap_or(0);
                    let tp = parts[9].parse::<f64>().unwrap_or(0.0);
                    let tr = parts[10].parse::<f64>().unwrap_or(0.0);

                    let busy_pct = if act > 0.0 { (busy / act * 100.0).clamp(0.0, 100.0) } else { 0.0 };
                    let self_tx_pct = if act > 0.0 { (tx / act * 100.0).clamp(0.0, 100.0) } else { 0.0 };
                    let tx_retry_pct = if tp > 0.0 { (tr / tp * 100.0).clamp(0.0, 100.0) } else { 0.0 };

                    let entry = res.rf_bands.entry(band.clone()).or_insert_with(|| RfBandSample {
                        band: band.clone(),
                        channel: ch,
                        width_mhz: wd,
                        busy_pct,
                        self_tx_pct,
                        noise_dbm: noise,
                        ap_mbps: 0.0,
                        tx_retry_pct,
                        clients: stas,
                        dfs_radar_event: false,
                    });
                    if stas > entry.clients {
                        entry.clients = stas;
                    }
                    if busy_pct > entry.busy_pct {
                        entry.busy_pct = busy_pct;
                        entry.self_tx_pct = self_tx_pct;
                    }
                }
            }
            "===AGENT===" => {
                let kv = parse_kv_pipe(line);
                res.agent_running = kv.get("running").map(|v| v == "1").unwrap_or(false);
            }
            "===BLACKBOX===" => {
                // uptime|carrier|gw_ok|peer_ok|iface
                let parts: Vec<&str> = line.split('|').collect();
                if parts.len() >= 5 {
                    if let (Ok(up), Ok(car), Ok(gw), Ok(peer)) = (
                        parts[0].parse::<i64>(),
                        parts[1].parse::<i32>(),
                        parts[2].parse::<i32>(),
                        parts[3].parse::<i32>(),
                    ) {
                        res.blackbox_samples.push(BlackboxSample {
                            uptime: up,
                            eth_carrier: car,
                            gw_ping: gw,
                            peer_ping: peer,
                            iface: parts[4].to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    res
}

pub fn apply_probe_to_ap_state(ap: &mut ApDiagState, res: &ApProbeResult, now_epoch: i64) {
    if !res.ok {
        return;
    }
    if let Some(u) = res.uptime_sec {
        ap.last_uptime_sec = ap.uptime_sec;
        ap.uptime_sec = Some(u);
    }
    if res.eth_carrier.is_some() {
        ap.eth_carrier = res.eth_carrier;
    }
    if let Some(spd) = res.eth_speed {
        ap.eth_speed = Some(spd);
        if ap.baseline_eth_speed.is_none() && spd >= 100 {
            ap.baseline_eth_speed = Some(spd);
        }
    }
    ap.prev_eth_rx_errors = ap.eth_rx_errors;
    ap.eth_rx_errors = res.eth_rx_errors;
    ap.dhcp_server_active = res.dhcp_server_active;
    if res.bridge_ok.is_some() {
        ap.bridge_ok = res.bridge_ok;
    }
    ap.bridge_stp_event = res.bridge_stp_event;
    if let Some(ref h) = res.cfg_hash {
        if ap.baseline_cfg_hash.is_none() && !res.dhcp_server_active {
            ap.baseline_cfg_hash = Some(h.clone());
        }
        ap.cfg_hash = Some(h.clone());
    }
    if !res.scheduled_reboot_info.is_empty() {
        ap.scheduled_reboot_info = res.scheduled_reboot_info.clone();
    }
    if let Some(ref sk) = res.ssh_host_key_hash {
        if ap.baseline_ssh_host_key_hash.is_none() {
            ap.baseline_ssh_host_key_hash = Some(sk.clone());
        }
        ap.ssh_host_key_hash = Some(sk.clone());
    }
    ap.wifi_err_count = res.wifi_err_count;
    if res.wifi_err_count > 0 {
        ap.wifi_err_history.push(now_epoch);
        ap.wifi_err_history.retain(|ts| now_epoch - *ts <= 3600);
    }
    if !res.rf_bands.is_empty() {
        ap.rf_bands = res.rf_bands.clone();
    }
    if !res.blackbox_samples.is_empty() {
        ap.blackbox_replay = res.blackbox_samples.clone();
    } else {
        ap.blackbox_replay.clear();
    }
}

pub async fn probe_tier_a_aps(
    target_ips: Vec<String>,
    creds: Vec<CredGroup>,
) -> Vec<ApProbeResult> {
    if target_ips.is_empty() {
        return Vec::new();
    }
    let sem = Arc::new(Semaphore::new(6));
    let creds_arc = Arc::new(creds);
    let mut handles = Vec::with_capacity(target_ips.len());

    for ip in target_ips {
        let sem_c = sem.clone();
        let creds_c = creds_arc.clone();
        handles.push(tokio::spawn(async move {
            let _permit = match sem_c.acquire().await {
                Ok(p) => p,
                Err(_) => return None,
            };
            let conn = match SshConn::connect(&ip, &creds_c, 7, false, true, None).await {
                Ok(c) => c,
                Err(_) => return None,
            };
            let exec_res = conn.exec_script(AP_DIAG_PROBE_SCRIPT, 10).await;
            conn.close().await;
            match exec_res {
                Ok((_code, stdout, _stderr)) if stdout.contains("===UPTIME===") => {
                    Some(parse_ap_probe_output(&ip, &stdout))
                }
                _ => None,
            }
        }));
    }

    let mut out = Vec::new();
    for h in handles {
        if let Ok(Some(r)) = h.await {
            out.push(r);
        }
    }
    out
}

fn infer_gateway_from_proc_route(ap_ip: &str, route_txt: &str) -> Option<String> {
    let ap_addr: std::net::Ipv4Addr = ap_ip.trim().parse().ok()?;
    let ap_u32 = u32::from(ap_addr);
    let mut best: Option<(u32, String)> = None;
    for line in route_txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[0] == "lo" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else { continue };
        if flags & 0x1 == 0 {
            continue;
        }
        let Ok(dest_raw) = u32::from_str_radix(cols[1], 16) else { continue };
        let Ok(gw_raw) = u32::from_str_radix(cols[2], 16) else { continue };
        let Ok(mask_raw) = u32::from_str_radix(cols[7], 16) else { continue };
        let dest = u32::from(std::net::Ipv4Addr::from(dest_raw.to_ne_bytes()));
        let gw = std::net::Ipv4Addr::from(gw_raw.to_ne_bytes());
        let mask = u32::from(std::net::Ipv4Addr::from(mask_raw.to_ne_bytes()));
        if dest == 0 || mask == 0 {
            continue;
        }
        if (ap_u32 & mask) != (dest & mask) {
            continue;
        }
        let prefix_len = mask.count_ones();
        let candidate = if u32::from(gw) != 0 {
            gw.to_string()
        } else if mask != u32::MAX {
            std::net::Ipv4Addr::from((ap_u32 & mask) | 1).to_string()
        } else {
            continue;
        };
        if best.as_ref().map(|(b, _)| prefix_len > *b).unwrap_or(true) {
            best = Some((prefix_len, candidate));
        }
    }
    best.map(|(_, g)| g)
}

pub fn infer_gateway_for_ip(ap_ip: &str, explicit_gw: Option<&str>) -> String {
    if let Some(g) = explicit_gw {
        let gt = g.trim();
        if !gt.is_empty() {
            return gt.to_string();
        }
    }
    if let Ok(route_txt) = std::fs::read_to_string("/proc/net/route") {
        if let Some(gw) = infer_gateway_from_proc_route(ap_ip, &route_txt) {
            return gw;
        }
    }
    let octs: Vec<&str> = ap_ip.trim().split('.').collect();
    if octs.len() == 4 {
        return format!("{}.{}.{}.1", octs[0], octs[1], octs[2]);
    }
    String::new()
}

pub fn build_deploy_agent_script(gw_ip: &str, peer_ip: Option<&str>) -> String {
    let peer = peer_ip.unwrap_or("").trim();
    format!(
        "#!/bin/sh\n\
cat << 'ALQANAS_AGENT_EOF' > /usr/bin/alqanas_diag_agent.sh\n\
{agent_sh}\n\
ALQANAS_AGENT_EOF\n\
chmod +x /usr/bin/alqanas_diag_agent.sh\n\
cat << 'ALQANAS_INIT_EOF' > /etc/init.d/alqanas-diag-agent\n\
{init_sh}\n\
ALQANAS_INIT_EOF\n\
chmod +x /etc/init.d/alqanas-diag-agent\n\
cat << 'ALQANAS_CONF_EOF' > /etc/alqanas_diag_agent.conf\n\
GW_IP=\"{gw}\"\n\
PEER_IP=\"{peer}\"\n\
UPLINK_IFACE=\"auto\"\n\
INTERVAL_SEC=\"10\"\n\
ALQANAS_CONF_EOF\n\
/etc/init.d/alqanas-diag-agent enable 2>/dev/null || true\n\
/etc/init.d/alqanas-diag-agent restart 2>/dev/null || (/usr/bin/alqanas_diag_agent.sh >/dev/null 2>&1 &)\n\
sleep 1\n\
if grep -ql alqanas_diag_agent /proc/[0-9]*/cmdline 2>/dev/null || pidof alqanas-agent >/dev/null 2>&1 || ps w 2>/dev/null | grep -v grep | grep -q alqanas_diag; then\n\
  echo \"DEPLOY_OK\"\n\
else\n\
  echo \"DEPLOY_WARN_NOT_RUNNING\"\n\
fi\n",
        agent_sh = AP_AGENT_SH.trim(),
        init_sh = AP_AGENT_INIT.trim(),
        gw = gw_ip.trim(),
        peer = peer
    )
}

#[allow(dead_code)]
pub async fn deploy_agent_to_targets(
    target_ips: Vec<String>,
    creds: Vec<CredGroup>,
    tree: &TopologyTree,
    explicit_gw: Option<String>,
) -> Vec<Value> {
    let sem = Arc::new(Semaphore::new(4));
    let creds_arc = Arc::new(creds);
    let mut jobs = Vec::with_capacity(target_ips.len());

    for ip in target_ips {
        let peer_ip = tree.resolve_peer_ip(&ip);
        let gw_ip = infer_gateway_for_ip(&ip, explicit_gw.as_deref());
        let script = build_deploy_agent_script(&gw_ip, peer_ip.as_deref());
        let sem_c = sem.clone();
        let creds_c = creds_arc.clone();

        jobs.push(tokio::spawn(async move {
            let _permit = match sem_c.acquire().await {
                Ok(p) => p,
                Err(_) => {
                    return json!({
                        "ip": ip, "ok": false, "error": "semaphore_closed"
                    });
                }
            };
            let conn = match SshConn::connect(&ip, &creds_c, 8, false, true, None).await {
                Ok(c) => c,
                Err(e) => {
                    return json!({
                        "ip": ip, "ok": false, "gw_ip": gw_ip, "peer_ip": peer_ip, "error": e
                    });
                }
            };
            let res = conn.exec_script(&script, 15).await;
            conn.close().await;
            match res {
                Ok((code, stdout, stderr)) => {
                    let ok = stdout.contains("DEPLOY_OK");
                    json!({
                        "ip": ip,
                        "ok": ok,
                        "exit_code": code,
                        "gw_ip": gw_ip,
                        "peer_ip": peer_ip,
                        "msg": if ok { "deployed" } else { stderr.trim() }
                    })
                }
                Err(e) => json!({
                    "ip": ip, "ok": false, "gw_ip": gw_ip, "peer_ip": peer_ip, "error": e
                }),
            }
        }));
    }

    let mut results = Vec::new();
    for j in jobs {
        if let Ok(v) = j.await {
            results.push(v);
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ap_probe_output_blackbox_rf_cfg() {
        let sample = "\
===UPTIME===
12345.67 23456.78
===ETH===
iface=eth1|carrier=1|speed=100|rx_err=4
===CFG===
hash=0123456789abcdef0123456789abcdef|dhcp_active=0|bridge_ok=1
===DMESG===
wifi_err=2|stp=0
===RF===
rf|2.4G|6|20|-92|1000|820|150|12|500|75
===AGENT===
running=1
===BLACKBOX===
12300|1|0|1|eth1
12310|1|0|1|eth1
===END===
";
        let r = parse_ap_probe_output("192.0.2.10", sample);
        assert!(r.ok);
        assert_eq!(r.eth_carrier, Some(1));
        assert_eq!(r.eth_speed, Some(100));
        assert_eq!(r.eth_rx_errors, 4);
        assert!(!r.dhcp_server_active);
        assert_eq!(r.bridge_ok, Some(true));
        assert_eq!(r.wifi_err_count, 2);
        assert!(r.agent_running);
        assert_eq!(r.blackbox_samples.len(), 2);
        assert_eq!(r.blackbox_samples[0].gw_ping, 0);
        assert_eq!(r.blackbox_samples[0].peer_ping, 1);
        let rf = r.rf_bands.get("2.4G").expect("2.4G rf band");
        assert_eq!(rf.clients, 12);
        assert!((rf.busy_pct - 82.0).abs() < 0.1);
        assert!((rf.tx_retry_pct - 15.0).abs() < 0.1);
    }

    #[test]
    fn test_build_deploy_agent_script_no_hardcoded_lab_ip() {
        let gw = infer_gateway_for_ip("192.168.50.25", None);
        assert_eq!(gw, "192.168.50.1");
        let sc = build_deploy_agent_script(&gw, Some("192.168.50.26"));
        assert!(sc.contains("GW_IP=\"192.168.50.1\""));
        assert!(sc.contains("PEER_IP=\"192.168.50.26\""));
        assert!(sc.contains("DEPLOY_OK"));
    }

    #[test]
    fn test_infer_gateway_non24_proc_route() {
        // /22 direct route 10.0.0.0/255.255.252.0 (little-endian hex: 0000000A, mask 00FCFFFF)
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                     br-lan\t0000000A\t00000000\t0001\t0\t0\t0\t00FCFFFF\t0\t0\t0\n";
        let gw = infer_gateway_from_proc_route("10.0.2.75", route);
        assert_eq!(gw.as_deref(), Some("10.0.0.1"));
        // Routed subnet 10.10.0.0/23 via 172.16.254.1 (dest=00000A0A, gw=01FE10AC, mask=00FEFFFF)
        let routed = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                      eth0\t00000A0A\t01FE10AC\t0003\t0\t0\t0\t00FEFFFF\t0\t0\t0\n";
        assert_eq!(
            infer_gateway_from_proc_route("10.10.1.44", routed).as_deref(),
            Some("172.16.254.1")
        );
    }
}
