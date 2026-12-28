/*
 * alqanas-agent v2 — Ultra-lightweight unified monitoring, diagnostic & RAM Black Box C agent for OpenWrt APs
 *
 * Replaces net-snmp + shell polling agents with a single static binary (~60-110 KB musl).
 * Zero flash writes; single-threaded select() loop (zero pthread stack overhead).
 *
 * Protocol (UDP port 16161):
 *   1) "ALQ1:<key>"             -> Compact JSON ("v":2, < 1200B) with health, RF, diag flags, bb_cnt, cli_chunks
 *   2) "ALQ2_CLI:<key>:<idx>"   -> Chunked active Wi-Fi client list (8 clients/packet, < 1200B)
 *   3) "ALQ2_BB:<key>:<idx>"    -> Chunked RAM Black Box samples upon outage/recovery (12 samples/packet)
 *   4) "ALQ2_BB_ACK:<key>"      -> Acknowledges and clears buffered Black Box samples
 *
 * Build (OpenWrt static musl via Zig):
 *   zig cc -Os -s -static -target arm-linux-musleabihf agent/alqanas_agent.c -o alqanas-agent-armv7
 *   zig cc -Os -s -static -target aarch64-linux-musl   agent/alqanas_agent.c -o alqanas-agent-aarch64
 *   zig cc -Os -s -static -target mipsel-linux-musleabi agent/alqanas_agent.c -o alqanas-agent-mipsel
 *   zig cc -Os -s -static -target mips-linux-musleabi   agent/alqanas_agent.c -o alqanas-agent-mips
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_PORT 16161
#define DEFAULT_KEY "net_mon_ro"
#define KEY_FILE_PATH "/etc/alqanas_agent.key"
#define DIAG_CONF_PATH "/etc/alqanas_diag_agent.conf"
#define MAX_CLIENTS 64
#define CLI_PER_CHUNK 8
#define BB_FIRST_CAP 10
#define BB_LAST_CAP 50
#define BB_PER_CHUNK 12

static volatile sig_atomic_t g_running = 1;

static void handle_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static int ct_equal(const char *a, const char *b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t maxl = la > lb ? la : lb;
    unsigned char diff = (unsigned char)(la ^ lb);
    for (size_t i = 0; i < maxl; i++) {
        unsigned char ca = i < la ? (unsigned char)a[i] : 0;
        unsigned char cb = i < lb ? (unsigned char)b[i] : 0;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static int read_first_line(const char *path, char *buf, size_t sz) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    if (!fgets(buf, (int)sz, f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return 1;
}

static long long read_ll_file(const char *path, long long defv) {
    char buf[64];
    if (!read_first_line(path, buf, sizeof(buf))) return defv;
    char *end = NULL;
    long long v = strtoll(buf, &end, 10);
    return (end && end != buf) ? v : defv;
}

static void json_escape(const char *in, char *out, size_t out_sz) {
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 2 < out_sz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= out_sz) break;
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c >= 0x20 && c != 0x7f) {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static int is_safe_token(const char *s) {
    if (!s || !s[0]) return 0;
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '.' && c != '-' && c != '_' && c != ':') return 0;
    }
    return 1;
}

static int run_cmd_first_line(const char *cmd, char *buf, size_t sz) {
    FILE *p = popen(cmd, "r");
    if (!p) return 0;
    int ok = 0;
    if (fgets(buf, (int)sz, p)) {
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
            buf[--n] = '\0';
        }
        ok = (n > 0);
    }
    pclose(p);
    return ok;
}

static void get_hostname_smart(char *out, size_t sz) {
    if (run_cmd_first_line("uci -q get system.@system[0].description 2>/dev/null", out, sz)) return;
    if (run_cmd_first_line("uci -q get system.@system[0].hostname 2>/dev/null", out, sz)) return;
    if (gethostname(out, sz - 1) == 0) {
        out[sz - 1] = '\0';
        if (out[0]) return;
    }
    snprintf(out, sz, "openwrt");
}

/* CPU% computed from /proc/stat delta across polls */
static unsigned long long g_prev_idle = 0, g_prev_tot = 0;
static int g_has_prev_cpu = 0;

static int read_cpu_pct(void) {
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return -1;
    char line[256];
    int pct = -1;
    if (fgets(line, sizeof(line), f)) {
        unsigned long long u = 0, n = 0, s = 0, id = 0, io = 0, irq = 0, sirq = 0, st = 0;
        if (sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &u, &n, &s, &id, &io, &irq, &sirq, &st) >= 4) {
            unsigned long long idle_all = id + io;
            unsigned long long tot = u + n + s + id + io + irq + sirq + st;
            if (g_has_prev_cpu && tot > g_prev_tot) {
                unsigned long long dt = tot - g_prev_tot;
                unsigned long long di = idle_all >= g_prev_idle ? (idle_all - g_prev_idle) : 0;
                if (dt > 0) {
                    long long used = (long long)((dt - di) * 100 / dt);
                    if (used < 0) used = 0;
                    if (used > 100) used = 100;
                    pct = (int)used;
                }
            }
            g_prev_idle = idle_all;
            g_prev_tot = tot;
            g_has_prev_cpu = 1;
        }
    }
    fclose(f);
    return pct;
}

static void read_mem_info(double *tot_mb, double *avail_mb, int *used_pct) {
    *tot_mb = 0.0;
    *avail_mb = 0.0;
    *used_pct = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return;
    char line[128];
    long long tot = 0, avail = -1, free_k = 0, buf_k = 0, cache_k = 0;
    while (fgets(line, sizeof(line), f)) {
        long long v = 0;
        if (sscanf(line, "MemTotal: %lld kB", &v) == 1) tot = v;
        else if (sscanf(line, "MemAvailable: %lld kB", &v) == 1) avail = v;
        else if (sscanf(line, "MemFree: %lld kB", &v) == 1) free_k = v;
        else if (sscanf(line, "Buffers: %lld kB", &v) == 1) buf_k = v;
        else if (sscanf(line, "Cached: %lld kB", &v) == 1) cache_k = v;
    }
    fclose(f);
    if (tot <= 0) return;
    if (avail < 0) avail = free_k + buf_k + cache_k;
    if (avail > tot) avail = tot;
    *tot_mb = (double)tot / 1024.0;
    *avail_mb = (double)avail / 1024.0;
    *used_pct = (int)(((tot - avail) * 100 + tot / 2) / tot);
    if (*used_pct < 0) *used_pct = 0;
    if (*used_pct > 100) *used_pct = 100;
}

static int read_flash_pct(void) {
    struct statvfs st;
    if (statvfs("/overlay", &st) != 0 || st.f_blocks == 0) {
        if (statvfs("/", &st) != 0 || st.f_blocks == 0) return -1;
    }
    unsigned long long total = (unsigned long long)st.f_blocks;
    unsigned long long avail = (unsigned long long)st.f_bavail;
    if (avail > total) avail = total;
    int pct = (int)(((total - avail) * 100 + total / 2) / total);
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    return pct;
}

/* ==================== Generic Route, Bridge & Uplink Detection ==================== */

static char g_conf_gw[64] = {0};
static char g_conf_peer[64] = {0};
static char g_conf_uplink[32] = {0};

static void load_diag_conf(void) {
    FILE *f = fopen(DIAG_CONF_PATH, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *k = line;
        char *v = eq + 1;
        while (*k == ' ' || *k == '\t') k++;
        size_t n = strlen(v);
        while (n > 0 && (v[n - 1] == '\n' || v[n - 1] == '\r' || v[n - 1] == '"' || v[n - 1] == '\'' || v[n - 1] == ' ')) {
            v[--n] = '\0';
        }
        while (*v == '"' || *v == '\'' || *v == ' ') v++;
        if (strcmp(k, "GW_IP") == 0 && is_safe_token(v)) snprintf(g_conf_gw, sizeof(g_conf_gw), "%s", v);
        else if (strcmp(k, "PEER_IP") == 0 && is_safe_token(v)) snprintf(g_conf_peer, sizeof(g_conf_peer), "%s", v);
        else if (strcmp(k, "UPLINK_IFACE") == 0 && strcmp(v, "auto") != 0 && is_safe_token(v)) snprintf(g_conf_uplink, sizeof(g_conf_uplink), "%s", v);
    }
    fclose(f);
}

static int is_wifi_name(const char *n) {
    return (strncmp(n, "wlan", 4) == 0) ||
           (strncmp(n, "phy", 3) == 0 && (strstr(n, "-ap") != NULL || strstr(n, "-sta") != NULL)) ||
           (strncmp(n, "ath", 3) == 0) ||
           (strncmp(n, "ra", 2) == 0);
}

static int is_virtual_non_uplink(const char *n) {
    if (strcmp(n, "lo") == 0 || strncmp(n, "br-", 3) == 0 || is_wifi_name(n)) return 1;
    if (strncmp(n, "sit", 3) == 0 || strncmp(n, "gre", 3) == 0 || strncmp(n, "tun", 3) == 0 ||
        strncmp(n, "wg", 2) == 0 || strncmp(n, "teql", 4) == 0 || strncmp(n, "ip6", 3) == 0 ||
        strncmp(n, "erspan", 6) == 0 || strcmp(n, "bonding_masters") == 0 || strcmp(n, "vlan") == 0) return 1;
    char brif[128];
    struct stat st;
    snprintf(brif, sizeof(brif), "/sys/class/net/%.31s/brif", n);
    if (stat(brif, &st) == 0 && S_ISDIR(st.st_mode)) return 1;
    return 0;
}

static int net_exists(const char *ifn) {
    char p[128];
    struct stat st;
    snprintf(p, sizeof(p), "/sys/class/net/%s", ifn);
    return stat(p, &st) == 0;
}

static void read_default_route(char *def_if, size_t if_sz, char *gw_ip, size_t gw_sz) {
    def_if[0] = '\0';
    gw_ip[0] = '\0';
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return;
    char line[256];
    int row = 0;
    while (fgets(line, sizeof(line), f)) {
        if (row++ == 0) continue;
        char ifn[32] = {0};
        unsigned long dest = 0, gw = 0;
        if (sscanf(line, "%31s %lx %lx", ifn, &dest, &gw) == 3) {
            if (dest == 0 && strcmp(ifn, "lo") != 0) {
                snprintf(def_if, if_sz, "%s", ifn);
                if (gw != 0) {
                    struct in_addr a;
                    a.s_addr = (uint32_t)gw;
                    snprintf(gw_ip, gw_sz, "%s", inet_ntoa(a));
                }
                break;
            }
        }
    }
    fclose(f);
}

static void resolve_physical_uplink(const char *def_if, char *out, size_t out_sz) {
    if (g_conf_uplink[0] && net_exists(g_conf_uplink)) {
        snprintf(out, out_sz, "%s", g_conf_uplink);
        return;
    }

    char cand[32] = {0};
    if (def_if && def_if[0]) {
        /* 1. If default route is on a bridge (e.g. br-lan / br-mgmt), inspect bridge member ports */
        char brif_dir[128];
        snprintf(brif_dir, sizeof(brif_dir), "/sys/class/net/%s/brif", def_if);
        DIR *d = opendir(brif_dir);
        if (d) {
            long long best_pkts = -1;
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                const char *n = ent->d_name;
                if (n[0] == '.' || is_virtual_non_uplink(n)) continue;
                char p[320];
                snprintf(p, sizeof(p), "/sys/class/net/%.31s/carrier", n);
                long long car = read_ll_file(p, 0);
                snprintf(p, sizeof(p), "/sys/class/net/%.31s/statistics/rx_packets", n);
                long long pkts = read_ll_file(p, 0);
                if (car == 1 && pkts > best_pkts) {
                    best_pkts = pkts;
                    snprintf(cand, sizeof(cand), "%.31s", n);
                } else if (!cand[0]) {
                    snprintf(cand, sizeof(cand), "%.31s", n);
                }
            }
            closedir(d);
        } else {
            snprintf(cand, sizeof(cand), "%s", def_if);
        }

        /* 2. Follow lower_* symlink (handles DSA or VLAN subinterfaces like eth0.1 -> eth0) */
        if (cand[0]) {
            char netdir[128];
            snprintf(netdir, sizeof(netdir), "/sys/class/net/%s", cand);
            DIR *nd = opendir(netdir);
            if (nd) {
                struct dirent *ent;
                while ((ent = readdir(nd)) != NULL) {
                    if (strncmp(ent->d_name, "lower_", 6) == 0 && !is_virtual_non_uplink(ent->d_name + 6)) {
                        snprintf(cand, sizeof(cand), "%s", ent->d_name + 6);
                        break;
                    }
                }
                closedir(nd);
            }
            char *dot = strchr(cand, '.');
            if (dot) {
                char base[32];
                size_t len = (size_t)(dot - cand);
                if (len > 0 && len < sizeof(base)) {
                    memcpy(base, cand, len);
                    base[len] = '\0';
                    if (net_exists(base)) snprintf(cand, sizeof(cand), "%s", base);
                }
            }
        }
    }

    if (cand[0] && net_exists(cand)) {
        snprintf(out, out_sz, "%s", cand);
        return;
    }

    /* 3. Fallback scan across all non-virtual interfaces */
    DIR *d = opendir("/sys/class/net");
    long long best_pkts = -1;
    char fallback[32] = "eth0";
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            const char *n = ent->d_name;
            if (n[0] == '.' || is_virtual_non_uplink(n)) continue;
            if (strchr(n, '.')) continue;
            char p[320], op[32];
            snprintf(p, sizeof(p), "/sys/class/net/%.31s/operstate", n);
            if (read_first_line(p, op, sizeof(op)) && strcmp(op, "up") == 0) {
                snprintf(p, sizeof(p), "/sys/class/net/%.31s/statistics/rx_packets", n);
                long long pkts = read_ll_file(p, 0);
                if (pkts > best_pkts) {
                    best_pkts = pkts;
                    snprintf(cand, sizeof(cand), "%.31s", n);
                }
            } else if (strcmp(n, "eth0") == 0 || strcmp(fallback, "eth0") == 0) {
                snprintf(fallback, sizeof(fallback), "%.31s", n);
            }
        }
        closedir(d);
    }
    snprintf(out, out_sz, "%s", cand[0] ? cand : fallback);
}

static void find_active_bridge(const char *def_if, char *br_out, size_t br_sz, int *br_ok, int *stp_ev) {
    br_out[0] = '\0';
    *br_ok = 0;
    *stp_ev = 0;
    int any_wifi_iface = 0;
    int wifi_in_any_up_bridge = 0;
    int any_bridge_up = 0;

    DIR *d = opendir("/sys/class/net");
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (is_wifi_name(ent->d_name)) any_wifi_iface = 1;
    }
    rewinddir(d);

    char best_br[32] = {0};
    int best_score = -1;
    while ((ent = readdir(d)) != NULL) {
        const char *n = ent->d_name;
        if (n[0] == '.') continue;
        char brif_dir[320];
        snprintf(brif_dir, sizeof(brif_dir), "/sys/class/net/%.31s/brif", n);
        DIR *bd = opendir(brif_dir);
        if (!bd) continue;

        int has_wifi = 0, has_wire = 0;
        struct dirent *be;
        while ((be = readdir(bd)) != NULL) {
            if (be->d_name[0] == '.') continue;
            if (is_wifi_name(be->d_name)) has_wifi = 1;
            else has_wire = 1;
        }
        closedir(bd);

        char p[320], op[32];
        snprintf(p, sizeof(p), "/sys/class/net/%.31s/operstate", n);
        int op_up = read_first_line(p, op, sizeof(op)) && (strcmp(op, "up") == 0 || strcmp(op, "unknown") == 0);
        if (op_up) {
            any_bridge_up = 1;
            if (has_wifi && has_wire) wifi_in_any_up_bridge = 1;
        }

        snprintf(p, sizeof(p), "/sys/class/net/%.31s/bridge/topology_change", n);
        long long tc1 = read_ll_file(p, 0);
        snprintf(p, sizeof(p), "/sys/class/net/%.31s/bridge/topology_change_detected", n);
        long long tc2 = read_ll_file(p, 0);
        if (tc1 > 0 || tc2 > 0) *stp_ev = 1;

        int score = 1;
        if (def_if && strcmp(n, def_if) == 0) score += 10;
        if (has_wifi && has_wire) score += 20;
        else if (has_wifi) score += 5;
        if (op_up) score += 3;
        if (score > best_score) {
            best_score = score;
            snprintf(best_br, sizeof(best_br), "%.31s", n);
        }
    }
    closedir(d);

    if (best_br[0]) {
        snprintf(br_out, br_sz, "%s", best_br);
        *br_ok = (!any_wifi_iface) ? (any_bridge_up ? 1 : 0) : (wifi_in_any_up_bridge ? 1 : 0);
    } else if (!any_wifi_iface) {
        *br_ok = 1;
    }
}

typedef struct {
    char iface[32];
    int carrier;
    long long speed;
    long long errors;
    long long rx_bytes;
    long long tx_bytes;
    long long rx_dropped;
    int bcast_pps;
    char w_iface[32];
    long long w_rx_bytes;
    long long w_tx_bytes;
} eth_stats_t;

static long long g_prev_mcast_pkts = -1;
static time_t g_prev_mcast_ts = 0;

static void read_eth_stats(const char *def_if, eth_stats_t *es) {
    memset(es, 0, sizeof(*es));
    resolve_physical_uplink(def_if, es->iface, sizeof(es->iface));
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", es->iface);
    long long c = read_ll_file(path, -1);
    if (c < 0) {
        char op[32];
        snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", es->iface);
        c = (read_first_line(path, op, sizeof(op)) && strcmp(op, "up") == 0) ? 1 : 0;
    }
    es->carrier = (c == 1) ? 1 : 0;
    snprintf(path, sizeof(path), "/sys/class/net/%s/speed", es->iface);
    long long spd = read_ll_file(path, 0);
    es->speed = spd > 0 ? spd : 0;
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_errors", es->iface);
    long long rxe = read_ll_file(path, 0);
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_errors", es->iface);
    long long txe = read_ll_file(path, 0);
    es->errors = (rxe > 0 ? rxe : 0) + (txe > 0 ? txe : 0);
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", es->iface);
    es->rx_bytes = read_ll_file(path, 0);
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", es->iface);
    es->tx_bytes = read_ll_file(path, 0);
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_dropped", es->iface);
    es->rx_dropped = read_ll_file(path, 0);

    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/multicast", es->iface);
    long long mc = read_ll_file(path, 0);
    time_t now = time(NULL);
    if (g_prev_mcast_pkts >= 0 && mc >= g_prev_mcast_pkts && now > g_prev_mcast_ts) {
        long long dt = (long long)(now - g_prev_mcast_ts);
        es->bcast_pps = (int)((mc - g_prev_mcast_pkts) / dt);
    }
    g_prev_mcast_pkts = mc;
    g_prev_mcast_ts = now;

    /* Measure wireless repeater / client-facing link traffic (immune to MAC roaming) */
    char best_sta[32] = {0};
    long long best_sta_tot = -1, best_sta_rx = 0, best_sta_tx = 0;
    long long ap_dl_sum = 0, ap_ul_sum = 0;
    int ap_cnt = 0;
    DIR *wd = opendir("/sys/class/net");
    if (wd) {
        struct dirent *ent;
        while ((ent = readdir(wd)) != NULL) {
            const char *wn = ent->d_name;
            if (wn[0] == '.' || !is_wifi_name(wn) || !is_safe_token(wn)) continue;
            if (strstr(wn, "mon") != NULL) continue;
            char op_p[128], op_s[32] = {0};
            snprintf(op_p, sizeof(op_p), "/sys/class/net/%.31s/operstate", wn);
            int is_up = read_first_line(op_p, op_s, sizeof(op_s)) &&
                        (strcmp(op_s, "up") == 0 || strcmp(op_s, "unknown") == 0);
            if (!is_up) continue;

            snprintf(op_p, sizeof(op_p), "/sys/class/net/%.31s/statistics/rx_bytes", wn);
            long long rx = read_ll_file(op_p, 0);
            snprintf(op_p, sizeof(op_p), "/sys/class/net/%.31s/statistics/tx_bytes", wn);
            long long tx = read_ll_file(op_p, 0);

            int is_sta = (strstr(wn, "-sta") != NULL || strstr(wn, "sta") != NULL);
            if (!is_sta && strstr(wn, "-ap") == NULL) {
                char iwcmd[96], iwln[160];
                snprintf(iwcmd, sizeof(iwcmd), "iw dev '%.31s' info 2>/dev/null", wn);
                FILE *ip = popen(iwcmd, "r");
                if (ip) {
                    while (fgets(iwln, sizeof(iwln), ip)) {
                        if (strstr(iwln, "type managed")) { is_sta = 1; break; }
                    }
                    pclose(ip);
                }
            }
            if (is_sta) {
                if (rx + tx > best_sta_tot) {
                    best_sta_tot = rx + tx;
                    best_sta_rx = rx;
                    best_sta_tx = tx;
                    snprintf(best_sta, sizeof(best_sta), "%.31s", wn);
                }
            } else {
                /* On client-facing AP radio: tx_bytes = DL to clients, rx_bytes = UL from clients */
                ap_dl_sum += tx;
                ap_ul_sum += rx;
                ap_cnt++;
            }
        }
        closedir(wd);
    }
    if (best_sta[0]) {
        snprintf(es->w_iface, sizeof(es->w_iface), "%s", best_sta);
        es->w_rx_bytes = best_sta_rx;
        es->w_tx_bytes = best_sta_tx;
    } else if (ap_cnt > 0) {
        snprintf(es->w_iface, sizeof(es->w_iface), "wifi-ap");
        es->w_rx_bytes = ap_dl_sum;
        es->w_tx_bytes = ap_ul_sum;
    }
}

/* ==================== RAM Black Box Ring Buffer (10s tick) ==================== */

typedef struct {
    long long uptime;
    int car;
    int gw;
    int peer;
} bb_sample_t;

static bb_sample_t g_bb_first10[BB_FIRST_CAP];
static int g_bb_first_n = 0;
static bb_sample_t g_bb_last50[BB_LAST_CAP];
static int g_bb_last_n = 0;
static int g_bb_last_pos = 0;
static char g_bb_last_if[32] = "eth0";
static time_t g_last_bb_tick = 0;

static void push_bb_sample(long long up, int car, int gw, int peer, const char *iface) {
    snprintf(g_bb_last_if, sizeof(g_bb_last_if), "%s", iface);
    bb_sample_t s = {up, car, gw, peer};
    if (g_bb_first_n < BB_FIRST_CAP) {
        g_bb_first10[g_bb_first_n++] = s;
    } else {
        g_bb_last50[g_bb_last_pos] = s;
        g_bb_last_pos = (g_bb_last_pos + 1) % BB_LAST_CAP;
        if (g_bb_last_n < BB_LAST_CAP) g_bb_last_n++;
    }
}

static int total_bb_count(void) {
    return g_bb_first_n + g_bb_last_n;
}

static int run_ping_one(const char *ip) {
    if (!is_safe_token(ip)) return 0;
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ping -c 1 -W 1 '%s' >/dev/null 2>&1", ip);
    return system(cmd) == 0 ? 1 : 0;
}

static void maybe_run_bb_tick(void) {
    time_t now = time(NULL);
    if (g_last_bb_tick > 0 && (now - g_last_bb_tick) < 10) return;
    g_last_bb_tick = now;

    char def_if[32], gw_route[64];
    read_default_route(def_if, sizeof(def_if), gw_route, sizeof(gw_route));
    const char *gw = g_conf_gw[0] ? g_conf_gw : gw_route;

    char uplink[32];
    resolve_physical_uplink(def_if, uplink, sizeof(uplink));
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", uplink);
    int car = (read_ll_file(path, -1) == 1) ? 1 : 0;

    int gw_ok = gw[0] ? run_ping_one(gw) : 1;
    int peer_ok = -1;
    if (gw_ok == 0 && g_conf_peer[0]) {
        peer_ok = run_ping_one(g_conf_peer);
    }

    if (car == 0 || gw_ok == 0) {
        char line[64];
        long long up_sec = 0;
        if (read_first_line("/proc/uptime", line, sizeof(line))) {
            double u = 0.0;
            if (sscanf(line, "%lf", &u) == 1) up_sec = (long long)u;
        }
        push_bb_sample(up_sec, car, gw_ok, peer_ok, uplink);
    }
}

/* ==================== Diagnostic Flags + RF + Chunked Client Dump ==================== */

typedef struct {
    int ch;
    int tx;
    int noise;
    int busy;
    int clients;
    int width;
    int self_tx;
    int tx_retry;
    int survey_ok;
    int valid;
} wifi_band_t;

typedef struct {
    char mac[18];
    long long conn_sec;
    long long rx_bytes;
    long long tx_bytes;
    long long tx_pkts;
    long long tx_retries;
    int signal_dbm;
} wifi_client_t;

static time_t g_last_rf_ts = 0;
static wifi_band_t g_cached_w2 = {0};
static wifi_band_t g_cached_w5 = {0};
static wifi_client_t g_clients[MAX_CLIENTS];
static int g_client_cnt = 0;

/* Track deltas per band for survey active/busy/tx and station tx_pkts/retries */
typedef struct {
    int valid;
    long long active_ms;
    long long busy_ms;
    long long tx_ms;
    long long sta_pkts;
    long long sta_retries;
} rf_prev_t;

static rf_prev_t g_prev_2g = {0};
static rf_prev_t g_prev_5g = {0};

static void compute_cfg_hash(char *out, size_t sz) {
    static const char *files[] = {
        "/etc/config/network", "/etc/config/wireless", "/etc/config/dhcp",
        "/etc/config/firewall", "/etc/config/dropbear", NULL
    };
    uint64_t h = 14695981039346656037ULL;
    for (int i = 0; files[i]; i++) {
        FILE *f = fopen(files[i], "rb");
        if (!f) continue;
        unsigned char buf[512];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
            for (size_t k = 0; k < n; k++) {
                h ^= buf[k];
                h *= 1099511628211ULL;
            }
        }
        fclose(f);
    }
    snprintf(out, sz, "%012llx", (unsigned long long)(h & 0xFFFFFFFFFFFFULL));
}

static int check_dhcp_server_active(void) {
    char ign[32] = {0};
    int dnsmasq_running = 0;
    DIR *pd = opendir("/proc");
    if (pd) {
        struct dirent *ent;
        while ((ent = readdir(pd)) != NULL) {
            if (!isdigit((unsigned char)ent->d_name[0])) continue;
            char p[320], comm[64];
            snprintf(p, sizeof(p), "/proc/%.31s/comm", ent->d_name);
            if (read_first_line(p, comm, sizeof(comm))) {
                if (strcmp(comm, "dnsmasq") == 0) {
                    dnsmasq_running = 1;
                    break;
                }
            }
        }
        closedir(pd);
    }
    if (!dnsmasq_running) return 0;
    if (run_cmd_first_line("uci -q get dhcp.lan.ignore 2>/dev/null", ign, sizeof(ign)) && strcmp(ign, "1") == 0) {
        /* Double check if any non-lan section has dhcp-range= in generated dnsmasq.conf */
        char out[64] = {0};
        if (run_cmd_first_line("grep -h '^dhcp-range=' /var/etc/dnsmasq.conf* 2>/dev/null | head -n1", out, sizeof(out))) {
            return 1;
        }
        return 0;
    }
    /* If /var/etc/dnsmasq.conf* exists, verify dhcp-range= is present */
    char conf_check[64] = {0};
    if (run_cmd_first_line("ls /var/etc/dnsmasq.conf* 2>/dev/null | head -n1", conf_check, sizeof(conf_check))) {
        char rng[64] = {0};
        if (run_cmd_first_line("grep -h '^dhcp-range=' /var/etc/dnsmasq.conf* 2>/dev/null | head -n1", rng, sizeof(rng))) {
            return 1;
        }
        return 0;
    }
    return 1;
}

static int check_sched_reboot(void) {
    FILE *f = fopen("/etc/crontabs/root", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (line[0] == '#') continue;
            if (strstr(line, "reboot")) {
                fclose(f);
                return 1;
            }
        }
        fclose(f);
    }
    char out[64] = {0};
    if (run_cmd_first_line("uci -q get watchcat.@watchcat[0].mode 2>/dev/null", out, sizeof(out))) {
        if (strstr(out, "periodic_reboot") || strstr(out, "reboot")) return 1;
    }
    return 0;
}

static void scan_dmesg_events(int *w_err, int *dfs_hit, int *stp_dmesg) {
    *w_err = 0;
    *dfs_hit = 0;
    *stp_dmesg = 0;
    FILE *p = popen("dmesg 2>/dev/null | tail -n 100", "r");
    if (!p) return;
    char line[256];
    while (fgets(line, sizeof(line), p)) {
        for (size_t i = 0; line[i]; i++) line[i] = (char)tolower((unsigned char)line[i]);
        if (strstr(line, "tx fail") || strstr(line, "tx timeout") || strstr(line, "beacon stuck") ||
            strstr(line, "phy error") || strstr(line, "firmware crash") ||
            (strstr(line, "mt76") && strstr(line, "timeout")) ||
            (strstr(line, "ath") && strstr(line, "reset"))) {
            (*w_err)++;
        }
        if (strstr(line, "dfs") && strstr(line, "radar")) *dfs_hit = 1;
        if (strstr(line, "topology change") || strstr(line, "loop detected")) *stp_dmesg = 1;
    }
    pclose(p);
}

static void add_or_flush_client(wifi_client_t *cur, int *has_cur) {
    if (!*has_cur || !cur->mac[0]) return;
    if (g_client_cnt < MAX_CLIENTS) {
        g_clients[g_client_cnt++] = *cur;
    }
    memset(cur, 0, sizeof(*cur));
    *has_cur = 0;
}

static void probe_wifi_dev(const char *dev, wifi_band_t *w2, wifi_band_t *w5,
                           long long *sum_act2, long long *sum_busy2, long long *sum_tx2,
                           long long *sum_pkts2, long long *sum_ret2, int *surv2_ok,
                           long long *sum_act5, long long *sum_busy5, long long *sum_tx5,
                           long long *sum_pkts5, long long *sum_ret5, int *surv5_ok) {
    char cmd[320], line[256];
    snprintf(cmd, sizeof(cmd), "iwinfo '%.31s' info 2>/dev/null", dev);
    FILE *p = popen(cmd, "r");
    int ch = 0, tx = 0, noise = 0, is_2g = 0, is_5g = 0, got_any = 0;
    if (p) {
        while (fgets(line, sizeof(line), p)) {
            got_any = 1;
            char *cptr = strstr(line, "Channel:");
            if (cptr) {
                int tmp = 0;
                if (sscanf(cptr + 8, "%d", &tmp) == 1) ch = tmp;
                if (strstr(line, "(2.4")) is_2g = 1;
                if (strstr(line, "(5.")) is_5g = 1;
            }
            char *tptr = strstr(line, "Tx-Power:");
            if (tptr) {
                int tmp = 0;
                if (sscanf(tptr + 9, "%d", &tmp) == 1) tx = tmp;
            }
            char *nptr = strstr(line, "Noise:");
            if (nptr) {
                int tmp = 0;
                if (sscanf(nptr + 6, "%d", &tmp) == 1) noise = tmp;
            }
        }
        pclose(p);
    }

    int width = 20;
    snprintf(cmd, sizeof(cmd), "iw dev '%.31s' info 2>/dev/null", dev);
    p = popen(cmd, "r");
    if (p) {
        while (fgets(line, sizeof(line), p)) {
            got_any = 1;
            char *wp = strstr(line, "width:");
            if (wp) {
                int wv = 20;
                if (sscanf(wp + 6, "%d", &wv) == 1 && wv > 0) width = wv;
            }
            if (ch == 0) {
                char *cp = strstr(line, "channel ");
                if (cp) {
                    int cv = 0;
                    if (sscanf(cp + 8, "%d", &cv) == 1) ch = cv;
                }
            }
        }
        pclose(p);
    }

    if (!got_any) return;
    if (!is_2g && !is_5g) {
        if (ch > 0 && ch <= 14) is_2g = 1;
        else if (ch >= 32) is_5g = 1;
        else return;
    }

    int clients = 0;
    long long band_pkts = 0, band_retries = 0;
    snprintf(cmd, sizeof(cmd), "iw dev '%.31s' station dump 2>/dev/null", dev);
    p = popen(cmd, "r");
    if (p) {
        wifi_client_t cur;
        memset(&cur, 0, sizeof(cur));
        int has_cur = 0;
        while (fgets(line, sizeof(line), p)) {
            if (strncmp(line, "Station ", 8) == 0) {
                add_or_flush_client(&cur, &has_cur);
                clients++;
                has_cur = 1;
                char mac[32] = {0};
                if (sscanf(line + 8, "%17s", mac) == 1) {
                    for (int k = 0; mac[k]; k++) mac[k] = (char)toupper((unsigned char)mac[k]);
                    snprintf(cur.mac, sizeof(cur.mac), "%.17s", mac);
                }
            } else if (has_cur) {
                long long v = 0;
                int iv = 0;
                char *ptr;
                if ((ptr = strstr(line, "rx bytes:")) != NULL && sscanf(ptr + 9, "%lld", &v) == 1) cur.rx_bytes = v;
                else if ((ptr = strstr(line, "tx bytes:")) != NULL && sscanf(ptr + 9, "%lld", &v) == 1) cur.tx_bytes = v;
                else if ((ptr = strstr(line, "tx packets:")) != NULL && sscanf(ptr + 11, "%lld", &v) == 1) { cur.tx_pkts = v; band_pkts += v; }
                else if ((ptr = strstr(line, "tx retries:")) != NULL && sscanf(ptr + 11, "%lld", &v) == 1) { cur.tx_retries = v; band_retries += v; }
                else if ((ptr = strstr(line, "connected time:")) != NULL && sscanf(ptr + 15, "%lld", &v) == 1) cur.conn_sec = v;
                else if ((ptr = strstr(line, "signal:")) != NULL && sscanf(ptr + 7, "%d", &iv) == 1 && cur.signal_dbm == 0) cur.signal_dbm = iv;
                else if ((ptr = strstr(line, "signal avg:")) != NULL && sscanf(ptr + 11, "%d", &iv) == 1) cur.signal_dbm = iv;
            }
        }
        add_or_flush_client(&cur, &has_cur);
        pclose(p);
    }
    if (clients == 0) {
        snprintf(cmd, sizeof(cmd), "iwinfo '%.31s' assoclist 2>/dev/null", dev);
        p = popen(cmd, "r");
        if (p) {
            while (fgets(line, sizeof(line), p)) {
                char mac[32] = {0};
                int sig = 0;
                if (sscanf(line, "%17s %d dBm", mac, &sig) >= 1 && strchr(mac, ':') != NULL && strlen(mac) == 17) {
                    clients++;
                    wifi_client_t cur;
                    memset(&cur, 0, sizeof(cur));
                    for (int k = 0; mac[k]; k++) mac[k] = (char)toupper((unsigned char)mac[k]);
                    snprintf(cur.mac, sizeof(cur.mac), "%.17s", mac);
                    cur.signal_dbm = sig;
                    cur.conn_sec = 30;
                    int has_c = 1;
                    add_or_flush_client(&cur, &has_c);
                }
            }
            pclose(p);
        }
    }

    int busy = 0, surv_ok = 0;
    long long active_ms = 0, busy_ms = 0, tx_ms = 0;
    snprintf(cmd, sizeof(cmd), "iw dev '%.31s' survey dump 2>/dev/null", dev);
    p = popen(cmd, "r");
    if (p) {
        int in_use = 0;
        long long a_ms = 0, b_ms = 0, t_ms = 0;
        while (fgets(line, sizeof(line), p)) {
            if (strstr(line, "frequency:")) {
                if (in_use && a_ms > 0) break;
                in_use = strstr(line, "[in use]") != NULL;
                a_ms = 0; b_ms = 0; t_ms = 0;
            } else if (in_use) {
                char *ap = strstr(line, "channel active time:");
                if (ap) sscanf(ap + 20, "%lld", &a_ms);
                char *bp = strstr(line, "channel busy time:");
                if (bp) sscanf(bp + 18, "%lld", &b_ms);
                char *tp = strstr(line, "channel transmit time:");
                if (tp) sscanf(tp + 22, "%lld", &t_ms);
            }
        }
        pclose(p);
        if (in_use && a_ms > 0) {
            surv_ok = 1;
            active_ms = a_ms;
            busy_ms = b_ms;
            tx_ms = t_ms;
            busy = (int)((b_ms * 100 + a_ms / 2) / a_ms);
            if (busy < 0) busy = 0;
            if (busy > 100) busy = 100;
        }
    }

    wifi_band_t *dst = is_2g ? w2 : w5;
    if (!dst->valid) {
        dst->ch = ch;
        dst->tx = tx;
        dst->noise = noise;
        dst->busy = busy;
        dst->width = width;
        dst->clients = clients;
        dst->survey_ok = surv_ok;
        dst->valid = 1;
    } else {
        dst->clients += clients;
    }
    if (is_2g) {
        *sum_act2 += active_ms; *sum_busy2 += busy_ms; *sum_tx2 += tx_ms;
        *sum_pkts2 += band_pkts; *sum_ret2 += band_retries;
        if (surv_ok) *surv2_ok = 1;
    } else {
        *sum_act5 += active_ms; *sum_busy5 += busy_ms; *sum_tx5 += tx_ms;
        *sum_pkts5 += band_pkts; *sum_ret5 += band_retries;
        if (surv_ok) *surv5_ok = 1;
    }
}

static void apply_band_deltas(wifi_band_t *b, rf_prev_t *prev,
                              long long act_ms, long long busy_ms, long long tx_ms,
                              long long pkts, long long retries) {
    if (!b->valid) return;
    if (prev->valid) {
        long long da = act_ms - prev->active_ms;
        long long db = busy_ms - prev->busy_ms;
        long long dt = tx_ms - prev->tx_ms;
        if (da > 0 && db >= 0 && dt >= 0) {
            int pct_b = (int)((db * 100) / da);
            int pct_t = (int)((dt * 100) / da);
            if (pct_b >= 0 && pct_b <= 100) b->busy = pct_b;
            if (pct_t >= 0 && pct_t <= 100) b->self_tx = pct_t;
        }
        long long dp = pkts - prev->sta_pkts;
        long long dr = retries - prev->sta_retries;
        if (dp >= 50 && dr >= 0) {
            int rpct = (int)((dr * 100) / dp);
            if (rpct > 100) rpct = 100;
            b->tx_retry = rpct;
        }
    } else if (act_ms > 0) {
        b->self_tx = (int)((tx_ms * 100) / act_ms);
        if (b->self_tx > 100) b->self_tx = 100;
    }
    prev->valid = 1;
    prev->active_ms = act_ms;
    prev->busy_ms = busy_ms;
    prev->tx_ms = tx_ms;
    prev->sta_pkts = pkts;
    prev->sta_retries = retries;
}

static void read_wifi_cached(wifi_band_t *w2, wifi_band_t *w5) {
    time_t now = time(NULL);
    if (g_last_rf_ts > 0 && (now - g_last_rf_ts) < 12) {
        *w2 = g_cached_w2;
        *w5 = g_cached_w5;
        return;
    }
    memset(&g_cached_w2, 0, sizeof(g_cached_w2));
    memset(&g_cached_w5, 0, sizeof(g_cached_w5));
    g_client_cnt = 0;

    long long a2 = 0, b2 = 0, t2 = 0, p2 = 0, r2 = 0;
    long long a5 = 0, b5 = 0, t5 = 0, p5 = 0, r5 = 0;
    int s2 = 0, s5 = 0;

    DIR *d = opendir("/sys/class/net");
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            const char *name = ent->d_name;
            if (!is_wifi_name(name) || !is_safe_token(name)) continue;
            probe_wifi_dev(name, &g_cached_w2, &g_cached_w5,
                           &a2, &b2, &t2, &p2, &r2, &s2,
                           &a5, &b5, &t5, &p5, &r5, &s5);
        }
        closedir(d);
    }
    apply_band_deltas(&g_cached_w2, &g_prev_2g, a2, b2, t2, p2, r2);
    apply_band_deltas(&g_cached_w5, &g_prev_5g, a5, b5, t5, p5, r5);
    g_cached_w2.survey_ok = s2;
    g_cached_w5.survey_ok = s5;
    g_last_rf_ts = now;
    *w2 = g_cached_w2;
    *w5 = g_cached_w5;
}

static time_t g_last_sysdiag_ts = 0;
static char g_cached_cfgh[24] = "000000000000";
static int g_cached_dhcp_act = 0;
static int g_cached_sched_reb = 0;
static int g_cached_w_err = 0;
static int g_cached_dfs = 0;
static int g_cached_stp_dm = 0;

static void read_diag_cached(const char *def_if, int *dhcp_act, int *br_ok, int *stp_ev,
                             int *dfs, int *w_err, int *sched_reb, const char **cfg_h) {
    char br_name[32];
    int stp_br = 0;
    find_active_bridge(def_if, br_name, sizeof(br_name), br_ok, &stp_br);

    time_t now = time(NULL);
    if (g_last_sysdiag_ts == 0 || (now - g_last_sysdiag_ts) >= 20) {
        compute_cfg_hash(g_cached_cfgh, sizeof(g_cached_cfgh));
        g_cached_dhcp_act = check_dhcp_server_active();
        g_cached_sched_reb = check_sched_reboot();
        scan_dmesg_events(&g_cached_w_err, &g_cached_dfs, &g_cached_stp_dm);
        g_last_sysdiag_ts = now;
    }

    *dhcp_act = g_cached_dhcp_act;
    *stp_ev = (stp_br || g_cached_stp_dm) ? 1 : 0;
    *dfs = g_cached_dfs;
    *w_err = g_cached_w_err;
    *sched_reb = g_cached_sched_reb;
    *cfg_h = g_cached_cfgh;
}

static size_t build_json_payload(char *out, size_t out_sz) {
    char host_raw[96], host_esc[192], line[128];
    char def_if[32], gw_route[64];
    get_hostname_smart(host_raw, sizeof(host_raw));
    json_escape(host_raw, host_esc, sizeof(host_esc));
    read_default_route(def_if, sizeof(def_if), gw_route, sizeof(gw_route));

    long long uptime_sec = 0;
    if (read_first_line("/proc/uptime", line, sizeof(line))) {
        double u = 0.0;
        if (sscanf(line, "%lf", &u) == 1) uptime_sec = (long long)u;
    }
    double load1 = 0.0;
    if (read_first_line("/proc/loadavg", line, sizeof(line))) sscanf(line, "%lf", &load1);

    int cpu_pct = read_cpu_pct();
    double mem_tot = 0.0, mem_avail = 0.0;
    int mem_pct = 0;
    read_mem_info(&mem_tot, &mem_avail, &mem_pct);
    int flash_pct = read_flash_pct();

    eth_stats_t es;
    read_eth_stats(def_if, &es);

    wifi_band_t w2, w5;
    read_wifi_cached(&w2, &w5);

    int dhcp_act = 0, br_ok = 1, stp_ev = 0, dfs = 0, w_err = 0, sched_reb = 0;
    const char *cfg_h = "";
    read_diag_cached(def_if, &dhcp_act, &br_ok, &stp_ev, &dfs, &w_err, &sched_reb, &cfg_h);

    int bb_cnt = total_bb_count();
    int cli_chunks = (g_client_cnt + CLI_PER_CHUNK - 1) / CLI_PER_CHUNK;

    int n = snprintf(
        out, out_sz,
        "{\"v\":2,\"host\":\"%s\",\"up\":%lld,\"load\":%.2f,\"cpu\":%d,"
        "\"mem_tot\":%.1f,\"mem_avail\":%.1f,\"mem_pct\":%d,\"flash_pct\":%d,"
        "\"eth\":\"%s\",\"eth_car\":%d,\"eth_spd\":%lld,\"eth_err\":%lld,\"rx_b\":%lld,\"tx_b\":%lld,"
        "\"w_if\":\"%s\",\"w_rx_b\":%lld,\"w_tx_b\":%lld,"
        "\"rx_drop\":%lld,\"bcast_pps\":%d,"
        "\"w2\":[%d,%d,%d,%d,%d,%d,%d,%d,%d],\"w5\":[%d,%d,%d,%d,%d,%d,%d,%d,%d],"
        "\"cfg_h\":\"%s\",\"dhcp_act\":%d,\"br_ok\":%d,\"stp_ev\":%d,\"dfs\":%d,"
        "\"w_err\":%d,\"sched_reb\":%d,\"bb_cnt\":%d,\"cli_chunks\":%d}",
        host_esc, uptime_sec, load1, cpu_pct,
        mem_tot, mem_avail, mem_pct, flash_pct,
        es.iface, es.carrier, es.speed, es.errors, es.rx_bytes, es.tx_bytes,
        es.w_iface, es.w_rx_bytes, es.w_tx_bytes,
        es.rx_dropped, es.bcast_pps,
        w2.ch, w2.tx, w2.noise, w2.busy, w2.clients, w2.width, w2.self_tx, w2.tx_retry, w2.survey_ok,
        w5.ch, w5.tx, w5.noise, w5.busy, w5.clients, w5.width, w5.self_tx, w5.tx_retry, w5.survey_ok,
        cfg_h, dhcp_act, br_ok, stp_ev, dfs, w_err, sched_reb, bb_cnt, cli_chunks
    );
    if (n < 0) return 0;
    return (size_t)n < out_sz ? (size_t)n : out_sz - 1;
}

static size_t build_clients_chunk(int chunk_idx, char *out, size_t out_sz) {
    int tot_chunks = (g_client_cnt + CLI_PER_CHUNK - 1) / CLI_PER_CHUNK;
    if (chunk_idx < 0) chunk_idx = 0;
    int start = chunk_idx * CLI_PER_CHUNK;
    int end = start + CLI_PER_CHUNK;
    if (end > g_client_cnt) end = g_client_cnt;

    size_t pos = (size_t)snprintf(out, out_sz, "{\"v\":2,\"idx\":%d,\"tot\":%d,\"c\":[", chunk_idx, tot_chunks);
    for (int i = start; i < end && pos + 80 < out_sz; i++) {
        wifi_client_t *c = &g_clients[i];
        int n = snprintf(
            out + pos, out_sz - pos,
            "%s[\"%s\",%lld,%lld,%lld,%lld,%lld,%d]",
            (i > start ? "," : ""),
            c->mac, c->conn_sec, c->rx_bytes, c->tx_bytes, c->tx_pkts, c->tx_retries, c->signal_dbm
        );
        if (n > 0) pos += (size_t)n;
    }
    if (pos + 3 < out_sz) {
        out[pos++] = ']';
        out[pos++] = '}';
        out[pos] = '\0';
    }
    return pos;
}

static size_t build_blackbox_chunk(int chunk_idx, char *out, size_t out_sz) {
    bb_sample_t all[BB_FIRST_CAP + BB_LAST_CAP];
    int total = 0;
    for (int i = 0; i < g_bb_first_n; i++) all[total++] = g_bb_first10[i];
    if (g_bb_last_n > 0) {
        int start_ring = (g_bb_last_n == BB_LAST_CAP) ? g_bb_last_pos : 0;
        for (int i = 0; i < g_bb_last_n; i++) {
            all[total++] = g_bb_last50[(start_ring + i) % BB_LAST_CAP];
        }
    }

    int tot_chunks = (total + BB_PER_CHUNK - 1) / BB_PER_CHUNK;
    if (chunk_idx < 0) chunk_idx = 0;
    int start = chunk_idx * BB_PER_CHUNK;
    int end = start + BB_PER_CHUNK;
    if (end > total) end = total;

    size_t pos = (size_t)snprintf(
        out, out_sz,
        "{\"v\":2,\"idx\":%d,\"tot\":%d,\"if\":\"%s\",\"b\":[",
        chunk_idx, tot_chunks, g_bb_last_if
    );
    for (int i = start; i < end && pos + 48 < out_sz; i++) {
        int n = snprintf(
            out + pos, out_sz - pos,
            "%s[%lld,%d,%d,%d]",
            (i > start ? "," : ""),
            all[i].uptime, all[i].car, all[i].gw, all[i].peer
        );
        if (n > 0) pos += (size_t)n;
    }
    if (pos + 3 < out_sz) {
        out[pos++] = ']';
        out[pos++] = '}';
        out[pos] = '\0';
    }
    return pos;
}

int main(int argc, char **argv) {
    int port = DEFAULT_PORT;
    int once = 0;
    char key[128];
    snprintf(key, sizeof(key), "%s", DEFAULT_KEY);

    if (read_first_line(KEY_FILE_PATH, key, sizeof(key)) && key[0] == '\0') {
        snprintf(key, sizeof(key), "%s", DEFAULT_KEY);
    }
    load_diag_conf();

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--once") == 0) {
            once = 1;
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
            if (port < 1 || port > 65535) port = DEFAULT_PORT;
        } else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) {
            snprintf(key, sizeof(key), "%s", argv[++i]);
        }
    }

    read_cpu_pct();

    if (once) {
        usleep(120000);
        char payload[1400];
        build_json_payload(payload, sizeof(payload));
        puts(payload);
        return 0;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }
    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sock);
        return 1;
    }

    char exp_alq1[160], exp_cli_pfx[160], exp_bb_pfx[160], exp_bb_ack[160];
    snprintf(exp_alq1, sizeof(exp_alq1), "ALQ1:%s", key);
    snprintf(exp_cli_pfx, sizeof(exp_cli_pfx), "ALQ2_CLI:%s:", key);
    snprintf(exp_bb_pfx, sizeof(exp_bb_pfx), "ALQ2_BB:%s:", key);
    snprintf(exp_bb_ack, sizeof(exp_bb_ack), "ALQ2_BB_ACK:%s", key);
    size_t cli_pfx_len = strlen(exp_cli_pfx);
    size_t bb_pfx_len = strlen(exp_bb_pfx);

    char rxbuf[256];
    char txbuf[1400];
    while (g_running) {
        maybe_run_bb_tick();

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;

        int sel = select(sock + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (sel == 0) continue;

        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t rlen = recvfrom(sock, rxbuf, sizeof(rxbuf) - 1, 0,
                                (struct sockaddr *)&peer, &peer_len);
        if (rlen <= 0) {
            if (errno == EINTR) continue;
            break;
        }
        rxbuf[rlen] = '\0';
        while (rlen > 0 && (rxbuf[rlen - 1] == '\n' || rxbuf[rlen - 1] == '\r')) {
            rxbuf[--rlen] = '\0';
        }

        size_t tlen = 0;
        if (ct_equal(rxbuf, exp_alq1)) {
            tlen = build_json_payload(txbuf, sizeof(txbuf));
        } else if ((size_t)rlen > cli_pfx_len && strncmp(rxbuf, exp_cli_pfx, cli_pfx_len) == 0) {
            int idx = atoi(rxbuf + cli_pfx_len);
            tlen = build_clients_chunk(idx, txbuf, sizeof(txbuf));
        } else if ((size_t)rlen > bb_pfx_len && strncmp(rxbuf, exp_bb_pfx, bb_pfx_len) == 0) {
            int idx = atoi(rxbuf + bb_pfx_len);
            tlen = build_blackbox_chunk(idx, txbuf, sizeof(txbuf));
        } else if (ct_equal(rxbuf, exp_bb_ack)) {
            g_bb_first_n = 0;
            g_bb_last_n = 0;
            g_bb_last_pos = 0;
            tlen = (size_t)snprintf(txbuf, sizeof(txbuf), "{\"v\":2,\"ack\":1}");
        } else {
            continue;
        }

        if (tlen > 0) {
            sendto(sock, txbuf, tlen, 0, (struct sockaddr *)&peer, peer_len);
        }
    }

    close(sock);
    return 0;
}
