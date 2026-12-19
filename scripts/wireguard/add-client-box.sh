#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Register a new ALQANAS KT-9200TI client box on the isolated WireGuard hub
# Usage:
#   sudo ./add-client-box.sh <box_name> <host_octet_2_to_254> <server_endpoint_host:51829> <subdomain>
# Example:
#   sudo ./add-client-box.sh box-sanaa-01 2 tunnel.alqanas.net:51829 box01.alqanas.net
# ==============================================================================

if [ "$(id -u)" -ne 0 ]; then
	echo "Please run as root: sudo $0 <box_name> <octet_2_to_254> <endpoint:51829> <subdomain>"
	exit 1
fi

BOX_NAME="${1:?Missing box_name (e.g. box-01)}"
OCTET="${2:?Missing IP last octet (2..254)}"
ENDPOINT="${3:?Missing server public endpoint (e.g. tunnel.example.com:51829)}"
SUBDOMAIN="${4:?Missing customer subdomain (e.g. c1.example.com)}"

if ! [[ "${OCTET}" =~ ^[0-9]+$ ]] || [ "${OCTET}" -lt 2 ] || [ "${OCTET}" -gt 254 ]; then
	echo "Error: host_octet must be an integer between 2 and 254."
	exit 1
fi

WG_IF="wg-alqanas"
WG_CONF="/etc/wireguard/${WG_IF}.conf"
SERVER_PUB_FILE="/etc/wireguard/server_public.key"

if [ ! -f "${WG_CONF}" ] || [ ! -f "${SERVER_PUB_FILE}" ]; then
	echo "Error: Run setup-i5-server.sh first."
	exit 1
fi

CLIENT_IP="10.99.0.${OCTET}"
if grep -q "${CLIENT_IP}/32" "${WG_CONF}"; then
	echo "Error: ${CLIENT_IP}/32 is already assigned in ${WG_CONF}."
	exit 1
fi

SERVER_PUB="$(cat "${SERVER_PUB_FILE}")"
ENDPOINT_HOST="${ENDPOINT%:*}"
ENDPOINT_PORT="${ENDPOINT##*:}"

umask 077
CLIENT_PRIV="$(wg genkey)"
CLIENT_PUB="$(printf '%s' "${CLIENT_PRIV}" | wg pubkey)"
PSK="$(wg genpsk)"

# Append peer to server config
cat << EOF >> "${WG_CONF}"

# Box: ${BOX_NAME} (${SUBDOMAIN})
[Peer]
PublicKey = ${CLIENT_PUB}
PresharedKey = ${PSK}
AllowedIPs = ${CLIENT_IP}/32
EOF

# Live-reload WireGuard without dropping other connected boxes
wg syncconf "${WG_IF}" <(wg-quick strip "${WG_IF}")

echo "================================================================"
echo " Registered Box: ${BOX_NAME}"
echo " Tunnel IP     : ${CLIENT_IP}/32"
echo " Subdomain     : https://${SUBDOMAIN}"
echo "================================================================"
echo ""
echo "--- [1] Paste into KT-9200TI Root Terminal (#rtab-4) ---"
cat << EOF
uci -q delete network.wg0
uci -q delete network.wg0_hub
uci set network.wg0=interface
uci set network.wg0.proto='wireguard'
uci set network.wg0.private_key='${CLIENT_PRIV}'
uci add_list network.wg0.addresses='${CLIENT_IP}/32'
uci set network.wg0_hub=wireguard_wg0
uci set network.wg0_hub.public_key='${SERVER_PUB}'
uci set network.wg0_hub.preshared_key='${PSK}'
uci set network.wg0_hub.endpoint_host='${ENDPOINT_HOST}'
uci set network.wg0_hub.endpoint_port='${ENDPOINT_PORT}'
uci add_list network.wg0_hub.allowed_ips='10.99.0.1/32'
uci set network.wg0_hub.persistent_keepalive='25'
uci set network.wg0_hub.route_allowed_ips='1'
uci commit network
uci add_list firewall.@zone[0].network='wg0'
uci commit firewall
/etc/init.d/network reload
/etc/init.d/firewall reload
EOF

echo ""
echo "--- [2] Nginx / Cloudflare Reverse Proxy Snippet (on i5 server) ---"
cat << EOF
server {
    listen 80;
    server_name ${SUBDOMAIN};

    location / {
        proxy_pass http://${CLIENT_IP}:80;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 3600s;
    }
}
EOF
