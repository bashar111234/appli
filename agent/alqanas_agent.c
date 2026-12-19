/*
 * alqanas-agent — Ultra-lightweight static C monitoring agent for OpenWrt APs
 *
 * Size: ~30-50 KB static musl binary (replaces ~1.5 MB net-snmp + libraries).
 * Protocol: UDP Pull (default port 16161).
 *   Request:  "ALQ1:<monitor_key>"
 *   Response: Single compact JSON datagram (< 1400 bytes) with CPU, RAM,
 *             Flash (/overlay), Ethernet speed/errors/RX/TX, and 2.4/5GHz RF.
 *
 * Build (OpenWrt static musl via Zig):
 *   zig cc -Os -s -static -target arm-linux-musleabihf agent/alqanas_agent.c -o alqanas-agent-armv7
 *   zig cc -Os -s -static -target aarch64-linux-musl   agent/alqanas_agent.c -o alqanas-agent-aarch64
 *   zig cc -Os -s -static -target mipsel-linux-musl    agent/alqanas_agent.c -o alqanas-agent-mipsel
 *   zig cc -Os -s -static -target mips-linux-musl      agent/alqanas_agent.c -o alqanas-agent-mips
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
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_PORT 16161
#define DEFAULT_KEY "net_mon_ro"
#define KEY_FILE_PATH "/etc/alqanas_agent.key"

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

typedef struct {
    char iface[32];
    long long speed;
    long long errors;
    long long rx_bytes;
    long long tx_bytes;
} eth_stats_t;

static void read_eth_stats(eth_stats_t *es) {
    static const char *cands[] = {
        "lan1", "lan2", "lan3", "lan4", "wan",
        "eth1", "eth2", "eth3", "eth4", "eth0", "br-lan", NULL
    };
    memset(es, 0, sizeof(*es));
    strcpy(es->iface, "none");
    char path[128], st[32];
    for (int i = 0; cands[i]; i++) {
        snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", cands[i]);
        if (read_first_line(path, st, sizeof(st)) && strcmp(st, "up") == 0) {
            snprintf(es->iface, sizeof(es->iface), "%s", cands[i]);
            snprintf(path, sizeof(path), "/sys/class/net/%s/speed", cands[i]);
            long long spd = read_ll_file(path, 0);
            if (spd < 0) spd = 0;
            es->speed = spd;
            snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_errors", cands[i]);
            long long rxe = read_ll_file(path, 0);
            snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_errors", cands[i]);
            long long txe = read_ll_file(path, 0);
            es->errors = (rxe > 0 ? rxe : 0) + (txe > 0 ? txe : 0);
            snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", cands[i]);
            es->rx_bytes = read_ll_file(path, 0);
            snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", cands[i]);
            es->tx_bytes = read_ll_file(path, 0);
            return;
        }
    }
}

typedef struct {
    int ch;
    int tx;
    int noise;
    int busy;
    int clients;
    int valid;
} wifi_band_t;

static time_t g_last_rf_ts = 0;
static wifi_band_t g_cached_w2 = {0};
static wifi_band_t g_cached_w5 = {0};

static void probe_wifi_dev(const char *dev, wifi_band_t *w2, wifi_band_t *w5) {
    char cmd[192], line[256];
    snprintf(cmd, sizeof(cmd), "iwinfo '%s' info 2>/dev/null", dev);
    FILE *p = popen(cmd, "r");
    if (!p) return;

    int ch = 0, tx = 0, noise = 0, is_2g = 0, is_5g = 0;
    int got_any = 0;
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
    if (!got_any) return;

    if (!is_2g && !is_5g) {
        if (ch > 0 && ch <= 14) is_2g = 1;
        else if (ch >= 32) is_5g = 1;
        else return;
    }

    int clients = 0;
    snprintf(cmd, sizeof(cmd), "iw dev '%s' station dump 2>/dev/null", dev);
    p = popen(cmd, "r");
    if (p) {
        while (fgets(line, sizeof(line), p)) {
            if (strncmp(line, "Station ", 8) == 0) clients++;
        }
        pclose(p);
    }

    int busy = 0;
    snprintf(cmd, sizeof(cmd), "iw dev '%s' survey dump 2>/dev/null", dev);
    p = popen(cmd, "r");
    if (p) {
        int in_use = 0;
        long long active_ms = 0, busy_ms = 0;
        while (fgets(line, sizeof(line), p)) {
            if (strstr(line, "frequency:")) {
                in_use = strstr(line, "[in use]") != NULL;
                active_ms = 0;
                busy_ms = 0;
            } else if (in_use) {
                char *ap = strstr(line, "channel active time:");
                if (ap) sscanf(ap + 20, "%lld", &active_ms);
                char *bp = strstr(line, "channel busy time:");
                if (bp) {
                    sscanf(bp + 18, "%lld", &busy_ms);
                    if (active_ms > 0) {
                        busy = (int)((busy_ms * 100 + active_ms / 2) / active_ms);
                        if (busy < 0) busy = 0;
                        if (busy > 100) busy = 100;
                    }
                    break;
                }
            }
        }
        pclose(p);
    }

    wifi_band_t *dst = is_2g ? w2 : w5;
    if (!dst->valid) {
        dst->ch = ch;
        dst->tx = tx;
        dst->noise = noise;
        dst->busy = busy;
        dst->clients = clients;
        dst->valid = 1;
    } else {
        dst->clients += clients;
    }
}

static void read_wifi_cached(wifi_band_t *w2, wifi_band_t *w5) {
    time_t now = time(NULL);
    if (g_last_rf_ts > 0 && (now - g_last_rf_ts) < 10) {
        *w2 = g_cached_w2;
        *w5 = g_cached_w5;
        return;
    }
    memset(&g_cached_w2, 0, sizeof(g_cached_w2));
    memset(&g_cached_w5, 0, sizeof(g_cached_w5));
    DIR *d = opendir("/sys/class/net");
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            const char *name = ent->d_name;
            int is_wifi = (strncmp(name, "wlan", 4) == 0) ||
                          (strncmp(name, "phy", 3) == 0 && strstr(name, "-ap") != NULL) ||
                          (strncmp(name, "ath", 3) == 0);
            if (!is_wifi) continue;
            /* Strict character filter before passing to shell */
            int safe = 1;
            for (size_t i = 0; name[i]; i++) {
                char c = name[i];
                if (!isalnum((unsigned char)c) && c != '-' && c != '_' && c != '.') {
                    safe = 0;
                    break;
                }
            }
            if (safe) probe_wifi_dev(name, &g_cached_w2, &g_cached_w5);
        }
        closedir(d);
    }
    g_last_rf_ts = now;
    *w2 = g_cached_w2;
    *w5 = g_cached_w5;
}

static size_t build_json_payload(char *out, size_t out_sz) {
    char host_raw[96], host_esc[192], line[128];
    get_hostname_smart(host_raw, sizeof(host_raw));
    json_escape(host_raw, host_esc, sizeof(host_esc));

    long long uptime_sec = 0;
    if (read_first_line("/proc/uptime", line, sizeof(line))) {
        double u = 0.0;
        if (sscanf(line, "%lf", &u) == 1) uptime_sec = (long long)u;
    }

    double load1 = 0.0;
    if (read_first_line("/proc/loadavg", line, sizeof(line))) {
        sscanf(line, "%lf", &load1);
    }

    int cpu_pct = read_cpu_pct();
    double mem_tot = 0.0, mem_avail = 0.0;
    int mem_pct = 0;
    read_mem_info(&mem_tot, &mem_avail, &mem_pct);
    int flash_pct = read_flash_pct();

    eth_stats_t es;
    read_eth_stats(&es);

    wifi_band_t w2, w5;
    read_wifi_cached(&w2, &w5);

    int n = snprintf(
        out, out_sz,
        "{\"v\":1,\"host\":\"%s\",\"up\":%lld,\"load\":%.2f,\"cpu\":%d,"
        "\"mem_tot\":%.1f,\"mem_avail\":%.1f,\"mem_pct\":%d,\"flash_pct\":%d,"
        "\"eth\":\"%s\",\"eth_spd\":%lld,\"eth_err\":%lld,\"rx_b\":%lld,\"tx_b\":%lld,"
        "\"w2\":[%d,%d,%d,%d,%d],\"w5\":[%d,%d,%d,%d,%d]}",
        host_esc, uptime_sec, load1, cpu_pct,
        mem_tot, mem_avail, mem_pct, flash_pct,
        es.iface, es.speed, es.errors, es.rx_bytes, es.tx_bytes,
        w2.ch, w2.tx, w2.noise, w2.busy, w2.clients,
        w5.ch, w5.tx, w5.noise, w5.busy, w5.clients
    );
    if (n < 0) return 0;
    return (size_t)n < out_sz ? (size_t)n : out_sz - 1;
}

int main(int argc, char **argv) {
    int port = DEFAULT_PORT;
    int once = 0;
    char key[128];
    snprintf(key, sizeof(key), "%s", DEFAULT_KEY);

    if (read_first_line(KEY_FILE_PATH, key, sizeof(key)) && key[0] == '\0') {
        snprintf(key, sizeof(key), "%s", DEFAULT_KEY);
    }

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

    /* Prime CPU baseline */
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

    char expected_req[160];
    snprintf(expected_req, sizeof(expected_req), "ALQ1:%s", key);

    char rxbuf[256];
    char txbuf[1400];
    while (g_running) {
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
        if (!ct_equal(rxbuf, expected_req)) {
            continue;
        }
        size_t tlen = build_json_payload(txbuf, sizeof(txbuf));
        if (tlen > 0) {
            sendto(sock, txbuf, tlen, 0, (struct sockaddr *)&peer, peer_len);
        }
    }

    close(sock);
    return 0;
}
