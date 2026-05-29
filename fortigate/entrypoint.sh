#!/bin/bash
set -e
export SNMPSIM_ALLOW_ROOT=true

DATA_DIR="/usr/local/share/snmpsim/data"
PROFILE="${DEVICE_PROFILE:-fortigate1}"

# Optional: regenerate SNMP data at container start (slower, but latest state)
if [ "${REGENERATE_DATA:-false}" = "true" ]; then
    echo "[entrypoint] Regenerating SNMP data for profile: ${PROFILE}"
    python /app/generate_fortigate_snmprec.py --output-dir "${DATA_DIR}"
fi

# Select profile data file
PROFILE_FILE="${DATA_DIR}/${PROFILE}.snmprec"
PUBLIC_FILE="${DATA_DIR}/public.snmprec"

if [ -f "${PROFILE_FILE}" ]; then
    echo "[entrypoint] Using profile: ${PROFILE} (${PROFILE_FILE})"
    cp "${PROFILE_FILE}" "${PUBLIC_FILE}"
else
    echo "[entrypoint] WARNING: profile file not found: ${PROFILE_FILE}"
    echo "[entrypoint] Falling back to first available .snmprec"
    FIRST_FILE=$(ls "${DATA_DIR}"/*.snmprec 2>/dev/null | head -1)
    if [ -n "${FIRST_FILE}" ]; then
        cp "${FIRST_FILE}" "${PUBLIC_FILE}"
    else
        echo "[entrypoint] ERROR: No .snmprec files found in ${DATA_DIR}" >&2
        exit 1
    fi
fi

echo "[entrypoint] Starting snmpsim-command-responder on UDP/161"
exec snmpsim-command-responder \
    --process-user=snmpsim \
    --process-group=snmpsim \
    --agent-udpv4-endpoint=0.0.0.0:161 \
    --data-dir="${DATA_DIR}" \
    --log-level=error \
    --variation-modules-dir=/usr/local/lib/python3.11/site-packages/snmpsim/variation
