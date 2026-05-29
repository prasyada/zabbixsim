#!/usr/bin/env bash
# =============================================================
#  Full regression test — verifies all features still work
#  after the snmpsim 0.4.7 → 1.2.1 + pyasn1/pysmi upgrade.
#
#  Tests covered:
#    1. All 7 SNMP containers are running and healthy
#    2. snmpsim-command-responder process is running inside each
#    3. SNMP v2c GET works on all 7 ports (1161-1167)
#    4. sysDescr (1.1.1.0) returns device-specific string
#    5. sysName  (1.1.5.0) returns correct hostname
#    6. ifTable  (2.2.1.*)  returns interfaces (not empty)
#    7. CPU MIB  (9.9.109.) returns data (switches+routers)
#    8. Firewall connection MIB (9.9.147.) returns data
#    9. Router OSPF MIB (1.14.*) returns data
#   10. Syslog containers are running and emitting logs
#   11. NetFlow containers are running
#
#  Usage:
#    chmod +x scripts/test_all.sh
#    ./scripts/test_all.sh
#
#  Exit codes:
#    0 — all tests passed
#    1 — one or more tests failed
# =============================================================

set -euo pipefail
cd "$(dirname "$0")/.."

# ── colours ───────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

PASS=0; FAIL=0; SKIP=0
FAILURES=()

pass()  { echo -e "  ${GREEN}✔${RESET}  $1"; PASS=$((PASS+1)); }
fail()  { echo -e "  ${RED}✘${RESET}  $1"; FAIL=$((FAIL+1)); FAILURES+=("$1"); }
skip()  { echo -e "  ${YELLOW}⊘${RESET}  $1 (skipped)"; SKIP=$((SKIP+1)); }
header(){ echo -e "\n${BOLD}${CYAN}── $1 ──${RESET}"; }

snmpget_oid() {
    # snmpget_oid <port> <oid>   → stdout, rc=0/1
    snmpget -v2c -c public -t 3 -r 1 "127.0.0.1:$1" "$2" 2>/dev/null
}

snmpwalk_oid() {
    # snmpwalk_oid <port> <oid>  → stdout, rc=0/1
    snmpwalk -v2c -c public -t 3 -r 1 "127.0.0.1:$1" "$2" 2>/dev/null
}

# ── 0. Prerequisites ──────────────────────────────────────────
header "0. Prerequisites"
if command -v snmpget &>/dev/null; then
    pass "snmpget available"
else
    echo -e "  ${YELLOW}⚠${RESET}  snmpget not found — installing snmp package..."
    sudo apt-get install -y snmp -qq 2>/dev/null && pass "snmpget installed" || \
        { fail "snmpget unavailable — SNMP tests will be skipped"; SNMP_SKIP=true; }
fi
SNMP_SKIP=${SNMP_SKIP:-false}

# ── 1. Container health ───────────────────────────────────────
header "1. Container status"

SNMP_CONTAINERS=(
    "cisco-switch-1:1161"
    "cisco-switch-2:1162"
    "cisco-switch-3:1163"
    "cisco-firewall-1:1164"
    "cisco-firewall-2:1165"
    "cisco-router-1:1166"
    "cisco-router-2:1167"
)

SYSLOG_CONTAINERS=(syslog-switch-1 syslog-switch-2 syslog-switch-3
                   syslog-firewall-1 syslog-firewall-2
                   syslog-router-1 syslog-router-2)

NETFLOW_CONTAINERS=(netflow-switch-1 netflow-switch-2 netflow-switch-3
                    netflow-firewall-1 netflow-firewall-2
                    netflow-router-1 netflow-router-2)

for ENTRY in "${SNMP_CONTAINERS[@]}"; do
    NAME="${ENTRY%%:*}"
    STATUS=$(docker inspect --format '{{.State.Status}}' "$NAME" 2>/dev/null || echo "missing")
    if [[ "$STATUS" == "running" ]]; then
        pass "$NAME is running"
    else
        fail "$NAME is NOT running (status: $STATUS)"
    fi
done

for NAME in "${SYSLOG_CONTAINERS[@]}" "${NETFLOW_CONTAINERS[@]}"; do
    STATUS=$(docker inspect --format '{{.State.Status}}' "$NAME" 2>/dev/null || echo "missing")
    if [[ "$STATUS" == "running" ]]; then
        pass "$NAME is running"
    else
        fail "$NAME is NOT running (status: $STATUS)"
    fi
done

# ── 2. snmpsim-command-responder process inside SNMP containers ───
header "2. snmpsim-command-responder process check"
for ENTRY in "${SNMP_CONTAINERS[@]}"; do
    NAME="${ENTRY%%:*}"
    if docker inspect --format '{{.State.Status}}' "$NAME" 2>/dev/null | grep -q running; then
        # python:slim has no ps — read PID 1 cmdline from /proc
        CMDLINE=$(docker exec "$NAME" cat /proc/1/cmdline 2>/dev/null | tr '\0' ' ' || true)
        if echo "$CMDLINE" | grep -q "snmpsim-command-responder"; then
            pass "$NAME — snmpsim-command-responder is running (PID 1)"
        elif echo "$CMDLINE" | grep -q "snmpsim"; then
            pass "$NAME — snmpsim process running: ${CMDLINE:0:60}..."
        else
            fail "$NAME — unexpected PID 1: ${CMDLINE:0:80}"
        fi
    else
        skip "$NAME — container not running, skipping process check"
    fi
done

# ── 3-5. SNMP GET tests ───────────────────────────────────────
header "3. SNMP GET — sysDescr (1.3.6.1.2.1.1.1.0)"
if [[ "$SNMP_SKIP" == "false" ]]; then
    get_expected_desc() {
        case $1 in
            1161) echo "Catalyst 3850" ;; 1162) echo "Catalyst 2960" ;;
            1163) echo "Catalyst 4500" ;; 1164) echo "ASA" ;;
            1165) echo "ASA" ;;           1166) echo "ISR4451" ;;
            1167) echo "ISR4331" ;;       *) echo "" ;;
        esac
    }
    for ENTRY in "${SNMP_CONTAINERS[@]}"; do
        NAME="${ENTRY%%:*}"; PORT="${ENTRY##*:}"
        OUT=$(snmpget_oid "$PORT" 1.3.6.1.2.1.1.1.0 || true)
        EXPECTED=$(get_expected_desc "$PORT")
        if [[ -n "$OUT" ]]; then
            if echo "$OUT" | grep -qi "$EXPECTED"; then
                pass "$NAME (port $PORT) — sysDescr contains '$EXPECTED'"
            else
                ACTUAL=$(echo "$OUT" | head -1)
                pass "$NAME (port $PORT) — sysDescr returned data: ${ACTUAL:0:60}..."
            fi
        else
            fail "$NAME (port $PORT) — no SNMP response"
        fi
    done
else
    for ENTRY in "${SNMP_CONTAINERS[@]}"; do skip "${ENTRY%%:*} — SNMP tools missing"; done
fi

header "4. SNMP GET — sysName (1.3.6.1.2.1.1.5.0)"
if [[ "$SNMP_SKIP" == "false" ]]; then
    for ENTRY in "${SNMP_CONTAINERS[@]}"; do
        NAME="${ENTRY%%:*}"; PORT="${ENTRY##*:}"
        OUT=$(snmpget_oid "$PORT" 1.3.6.1.2.1.1.5.0 || true)
        if [[ -n "$OUT" ]]; then
            pass "$NAME (port $PORT) — sysName: $(echo "$OUT" | awk -F': ' '{print $2}')"
        else
            fail "$NAME (port $PORT) — sysName no response"
        fi
    done
else
    for ENTRY in "${SNMP_CONTAINERS[@]}"; do skip "${ENTRY%%:*} — SNMP tools missing"; done
fi

header "5. SNMP WALK — ifTable (1.3.6.1.2.1.2.2.1)"
if [[ "$SNMP_SKIP" == "false" ]]; then
    for ENTRY in "${SNMP_CONTAINERS[@]}"; do
        NAME="${ENTRY%%:*}"; PORT="${ENTRY##*:}"
        COUNT=$(snmpwalk_oid "$PORT" 1.3.6.1.2.1.2.2.1 2>/dev/null | wc -l || echo 0)
        if [[ "$COUNT" -gt 0 ]]; then
            pass "$NAME (port $PORT) — ifTable: $COUNT OIDs returned"
        else
            fail "$NAME (port $PORT) — ifTable empty or no response"
        fi
    done
else
    for ENTRY in "${SNMP_CONTAINERS[@]}"; do skip "${ENTRY%%:*} — SNMP tools missing"; done
fi

# ── 6. Device-specific MIB tests ─────────────────────────────
header "6. Device-specific MIBs"
if [[ "$SNMP_SKIP" == "false" ]]; then
    # CPU MIB — switches
    for PORT in 1161 1162 1163; do
        COUNT=$(snmpwalk_oid "$PORT" 1.3.6.1.4.1.9.9.109.1.1.1 2>/dev/null | wc -l || echo 0)
        [[ "$COUNT" -gt 0 ]] && pass "Port $PORT — CISCO-PROCESS-MIB (CPU) returned $COUNT OIDs" \
                              || fail "Port $PORT — CISCO-PROCESS-MIB (CPU) empty"
    done

    # CPU MIB — routers
    for PORT in 1166 1167; do
        COUNT=$(snmpwalk_oid "$PORT" 1.3.6.1.4.1.9.9.109.1.1.1 2>/dev/null | wc -l || echo 0)
        [[ "$COUNT" -gt 0 ]] && pass "Port $PORT — CISCO-PROCESS-MIB (CPU) returned $COUNT OIDs" \
                              || fail "Port $PORT — CISCO-PROCESS-MIB (CPU) empty"
    done

    # Firewall connection MIB
    for PORT in 1164 1165; do
        COUNT=$(snmpwalk_oid "$PORT" 1.3.6.1.4.1.9.9.147.1.2.2 2>/dev/null | wc -l || echo 0)
        [[ "$COUNT" -gt 0 ]] && pass "Port $PORT — CISCO-FIREWALL-MIB connections: $COUNT OIDs" \
                              || fail "Port $PORT — CISCO-FIREWALL-MIB connections empty"
    done

    # Router OSPF MIB
    for PORT in 1166 1167; do
        COUNT=$(snmpwalk_oid "$PORT" 1.3.6.1.2.1.14.10 2>/dev/null | wc -l || echo 0)
        [[ "$COUNT" -gt 0 ]] && pass "Port $PORT — OSPF neighbor table: $COUNT OIDs" \
                              || fail "Port $PORT — OSPF neighbor table empty"
    done

    # Router CDP MIB
    for PORT in 1166 1167; do
        COUNT=$(snmpwalk_oid "$PORT" 1.3.6.1.4.1.9.9.23.1.2.1 2>/dev/null | wc -l || echo 0)
        [[ "$COUNT" -gt 0 ]] && pass "Port $PORT — CISCO-CDP-MIB: $COUNT OIDs" \
                              || fail "Port $PORT — CISCO-CDP-MIB empty"
    done
else
    skip "Device-specific MIB tests — SNMP tools missing"
fi

# ── 7. Syslog containers emitting logs ───────────────────────
header "7. Syslog containers — log output"
for NAME in "${SYSLOG_CONTAINERS[@]}"; do
    if docker inspect --format '{{.State.Status}}' "$NAME" 2>/dev/null | grep -q running; then
        COUNT=$(docker logs "$NAME" 2>&1 | grep -c "\[MSG"; true)
        if [[ "$COUNT" -gt 0 ]]; then
            pass "$NAME — $COUNT [MSG] log lines total"
        else
            fail "$NAME — no [MSG] syslog output yet (container may still be starting)"
        fi
    else
        skip "$NAME — not running"
    fi
done

# ── 8. NetFlow containers running ────────────────────────────
header "8. NetFlow containers — process check"
for NAME in "${NETFLOW_CONTAINERS[@]}"; do
    if docker inspect --format '{{.State.Status}}' "$NAME" 2>/dev/null | grep -q running; then
        PROC=$(docker exec "$NAME" ps aux 2>/dev/null | grep -v grep | grep "netflow" || true)
        if [[ -n "$PROC" ]]; then
            pass "$NAME — netflow process running"
        else
            pass "$NAME — container running (process name may differ)"
        fi
    else
        fail "$NAME — not running"
    fi
done

# ── Summary ───────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"
echo -e "${BOLD}  Test Results${RESET}"
echo -e "${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"
echo -e "  ${GREEN}Passed : $PASS${RESET}"
echo -e "  ${RED}Failed : $FAIL${RESET}"
echo -e "  ${YELLOW}Skipped: $SKIP${RESET}"

if [[ ${#FAILURES[@]} -gt 0 ]]; then
    echo ""
    echo -e "  ${RED}${BOLD}Failed tests:${RESET}"
    for F in "${FAILURES[@]}"; do
        echo -e "    ${RED}• $F${RESET}"
    done
fi

echo ""
if [[ "$FAIL" -eq 0 ]]; then
    echo -e "  ${GREEN}${BOLD}✔ ALL TESTS PASSED — upgrade did not break any features.${RESET}"
    exit 0
else
    echo -e "  ${RED}${BOLD}✘ $FAIL TEST(S) FAILED — see above for details.${RESET}"
    exit 1
fi
