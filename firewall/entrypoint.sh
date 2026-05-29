#!/bin/bash
# Firewall (ASA) SNMP Simulator Entrypoint
set -e
export SNMPSIM_ALLOW_ROOT=true

echo "=============================================="
echo "  Cisco ASA Firewall SNMP Simulator Starting"
echo "=============================================="

SNMP_DATA_DIR="/usr/local/share/snmpsim/data"

# Generate dynamic SNMP data if not already present or if REGENERATE=true
if [ "$REGENERATE_DATA" = "true" ] || [ ! "$(ls -A $SNMP_DATA_DIR/*.snmprec 2>/dev/null)" ]; then
    echo "[INFO] Generating dynamic Cisco ASA SNMP data..."
    python /app/generate_firewall_snmprec.py --output-dir "$SNMP_DATA_DIR"
    echo "[INFO] SNMP data generation complete."
else
    echo "[INFO] Using existing SNMP data in $SNMP_DATA_DIR"
fi

# Copy any volume-mounted snmprec overrides
if [ -d "/app/snmp_data" ] && [ "$(ls -A /app/snmp_data/*.snmprec 2>/dev/null)" ]; then
    echo "[INFO] Copying mounted static SNMP data files..."
    cp /app/snmp_data/*.snmprec "$SNMP_DATA_DIR/"
fi

# Rename the chosen device file → public.snmprec (community=public)
DEVICE_FILE="${SNMP_DATA_DIR}/${DEVICE_PROFILE:-firewall1}.snmprec"
if [ -f "$DEVICE_FILE" ]; then
    cp "$DEVICE_FILE" "${SNMP_DATA_DIR}/public.snmprec"
    echo "[INFO] Loaded profile: ${DEVICE_PROFILE:-firewall1}"
fi

echo "[INFO] SNMP data files:"
ls -la "$SNMP_DATA_DIR/"

rm -rf /tmp/snmpsim-cache && mkdir -p /tmp/snmpsim-cache

echo "[INFO] Starting snmpsim on port ${SNMP_PORT:-161}..."
echo "=============================================="

exec snmpsim-command-responder \
    --process-user=snmpsim \
    --process-group=snmpsim \
    --log-level="${LOG_LEVEL:-info}" \
    --cache-dir=/tmp/snmpsim-cache \
    --force-index-rebuild \
    --variation-modules-dir=/usr/local/lib/python3.11/site-packages/snmpsim/variation \
    --transport-id-offset=0 \
    --agent-udpv4-endpoint="0.0.0.0:${SNMP_PORT:-161}" \
    --data-dir="$SNMP_DATA_DIR"
