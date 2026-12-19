#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# ALQANAS Isolated WireGuard Hub Setup (Debian i5 Server)
# Security Guarantees:
#   1. Dedicated isolated subnet: 10.99.0.0/24 (Server = 10.99.0.1)
#   2. FORWARD = DROP for all traffic entering/leaving wg-alqanas
#      -> Client boxes CANNOT reach 172.16.255.0/24, 10.0.2.0/24, internet,
#         or any other customer box.
#   3. INPUT = DROP for all NEW connections from client boxes to the i5 server
#      -> Client boxes CANNOT connect to SSH, HTTP, DB, or any port on i5.
#      -> ONLY ESTABLISHED/RELATED replies to reverse-proxy requests initiated
#         BY the i5 server (Cloudflare/Nginx -> 10.99.0.X:80) are allowed.
# ==============================================================================

if [ "$(id -u)" -ne 0 ]; then
	echo "Please run as root: sudo $0"
	exit 1
fi

WG_IF="wg-alqanas"
WG_PORT="51829"
WG_SUBNET="10.99.0.1/24"
WG_CONF="/etc/wireguard/${WG_IF}.conf"

echo "[1/4] Installing wireguard-tools and iptables..."
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools iptables

mkdir -p /etc/wireguard
chmod 700 /etc/wireguard

if [ ! -f /etc/wireguard/server_private.key ]; then
	echo "[2/4] Generating server WireGuard keypair..."
	umask 077
	wg genkey | tee /etc/wireguard/server_private.key | wg pubkey > /etc/wireguard/server_public.key
else
	echo "[2/4] Reusing existing /etc/wireguard/server_private.key"
fi

SERVER_PRIV="$(cat /etc/wireguard/server_private.key)"
SERVER_PUB="$(cat /etc/wireguard/server_public.key)"

if [ ! -f "${WG_CONF}" ]; then
	echo "[3/4] Writing strictly isolated ${WG_CONF}..."
	umask 077
	cat << EOF > "${WG_CONF}"
[Interface]
Address = ${WG_SUBNET}
ListenPort = ${WG_PORT}
PrivateKey = ${SERVER_PRIV}

# === STRICT ONE-WAY ISOLATION FIREWALL ===
# 1) Block ALL forwarding from/to client boxes (zero access to LAN/WAN/other boxes)
PostUp = iptables -I FORWARD 1 -i %i -j DROP
PostUp = iptables -I FORWARD 1 -o %i -j DROP
# 2) Allow ONLY replies to connections initiated BY this i5 server (reverse proxy)
PostUp = iptables -I INPUT 1 -i %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# 3) Drop ALL new connections initiated by client boxes toward this i5 server
PostUp = iptables -I INPUT 2 -i %i -j DROP

PostDown = iptables -D FORWARD -i %i -j DROP || true
PostDown = iptables -D FORWARD -o %i -j DROP || true
PostDown = iptables -D INPUT -i %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || true
PostDown = iptables -D INPUT -i %i -j DROP || true
EOF
else
	echo "[3/4] ${WG_CONF} already exists — keeping existing peers intact."
fi

echo "[4/4] Enabling and starting wg-quick@${WG_IF}..."
systemctl enable "wg-quick@${WG_IF}" >/dev/null
systemctl restart "wg-quick@${WG_IF}"

echo ""
echo "================================================================"
echo " ALQANAS Isolated WireGuard Hub is LIVE!"
echo " Interface : ${WG_IF} (${WG_SUBNET}) | UDP Port: ${WG_PORT}"
echo " PublicKey : ${SERVER_PUB}"
echo " Isolation : FORWARD=DROP | INPUT(NEW from clients)=DROP"
echo "================================================================"
wg show "${WG_IF}"
