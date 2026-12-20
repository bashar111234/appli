#!/usr/bin/env bash
set -euo pipefail

# Injects kt,kt9200ti board definition into an OpenWrt 23.05 source tree.
# Usage: ./inject_board.sh <openwrt_src_dir> <firmware_dir>

OPENWRT_DIR="${1:?Usage: $0 <openwrt_src_dir> <firmware_dir>}"
FW_DIR="${2:?Usage: $0 <openwrt_src_dir> <firmware_dir>}"

DTS_DEST="${OPENWRT_DIR}/target/linux/ipq40xx/files/arch/arm/boot/dts/qcom-ipq4019-kt9200ti.dts"
GENERIC_MK="${OPENWRT_DIR}/target/linux/ipq40xx/image/generic.mk"
BOARD_NET="${OPENWRT_DIR}/target/linux/ipq40xx/base-files/etc/board.d/02_network"
UPGRADE_SH="${OPENWRT_DIR}/target/linux/ipq40xx/base-files/lib/upgrade/platform.sh"

echo "[1/4] Installing qcom-ipq4019-kt9200ti.dts ..."
cp "${FW_DIR}/qcom-ipq4019-kt9200ti.dts" "${DTS_DEST}"

echo "[2/4] Registering Device/kt_kt9200ti in image/generic.mk ..."
if ! grep -q "define Device/kt_kt9200ti" "${GENERIC_MK}"; then
cat << 'EOF' >> "${GENERIC_MK}"

define Device/kt_kt9200ti
	$(call Device/FitImage)
	$(call Device/UbiFit)
	DEVICE_VENDOR := KT
	DEVICE_MODEL := KT9200TI (ALQANAS Appliance)
	DEVICE_COMPAT_VERSION := 1.1
	SOC := qcom-ipq4019
	BLOCKSIZE := 128k
	PAGESIZE := 2048
	DEVICE_DTS_CONFIG := config@ap.dk04.1-c1
	DEVICE_PACKAGES := kmod-usb3 kmod-usb2 kmod-usb-storage kmod-usb-storage-uas kmod-fs-ext4 e2fsprogs block-mount kmod-wireguard wireguard-tools
	IMAGES := sysupgrade.bin
	IMAGE/sysupgrade.bin := sysupgrade-tar | append-metadata
endef
TARGET_DEVICES += kt_kt9200ti
EOF
fi

echo "[3/4] Registering WAN-only board network in 02_network ..."
if ! grep -q "kt,kt9200ti" "${BOARD_NET}"; then
	python3 - "${BOARD_NET}" << 'PYEOF'
import sys
p = sys.argv[1]
txt = open(p, "r", encoding="utf-8").read()
anchor = 'case "$board" in'
insert = anchor + '\n\tkt,kt9200ti)\n\t\tucidef_set_interface_wan "wan"\n\t\t;;'
assert anchor in txt, f"Anchor not found in {p}"
open(p, "w", encoding="utf-8").write(txt.replace(anchor, insert, 1))
PYEOF
fi

echo "[4/4] Registering nand_do_upgrade in platform.sh ..."
if ! grep -q "kt,kt9200ti" "${UPGRADE_SH}"; then
	python3 - "${UPGRADE_SH}" << 'PYEOF'
import re, sys
p = sys.argv[1]
txt = open(p, "r", encoding="utf-8").read()
pat = r'(platform_do_upgrade\(\)\s*\{\s*\n\s*case\s+"(?:\$\(board_name\)|\$board)"\s+in)'
m = re.search(pat, txt)
assert m, f"platform_do_upgrade case anchor not found in {p}"
insert = m.group(1) + '\n\tkt,kt9200ti)\n\t\tnand_do_upgrade "$1"\n\t\t;;'
txt = txt[:m.start(1)] + insert + txt[m.end(1):]
open(p, "w", encoding="utf-8").write(txt)
PYEOF
fi

echo "Done: kt,kt9200ti injected cleanly into ${OPENWRT_DIR}"
