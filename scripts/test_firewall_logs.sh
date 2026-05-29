#!/usr/bin/env bash
# =============================================================
#  Firewall Log Test Script
#  Tests syslog output from syslog-firewall-1 and syslog-firewall-2
#
#  Usage:
#    chmod +x scripts/test_firewall_logs.sh
#    ./scripts/test_firewall_logs.sh [--live] [--snmp] [--filter <pattern>]
#
#  Modes:
#    (no flag)         → Show last 50 log lines from both firewall syslog containers
#    --live            → Stream live logs from both containers (Ctrl+C to stop)
#    --permit          → Filter only PERMIT traffic logs (106015, 106100 permitted)
#    --deny            → Filter only DENY traffic logs (106001,106006,106014,106021,106023,106100 denied)
#    --acl             → Filter all ACL-related logs (both permit + deny)
#    --attack          → Filter attack/burst events (733100, 733101, 106017, 419002, 507003)
#    --vpn             → Filter VPN/IPSec events
#    --snmp            → Run SNMP walk against both firewall containers (ACL MIB + policy MIB)
#    --filter <regex>  → Filter logs by custom grep regex
# =============================================================

set -euo pipefail

HOST_IP="$(hostname -I | awk '{print $1}')"
FW1_CONTAINER="syslog-firewall-1"
FW2_CONTAINER="syslog-firewall-2"
FW1_SNMP_PORT=1164
FW2_SNMP_PORT=1165

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

usage() {
  grep '^#  ' "$0" | sed 's/^#  //'
  exit 0
}

header() {
  echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"
  echo -e "${BOLD}${CYAN}  $1${RESET}"
  echo -e "${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"
}

# ── Parse args ────────────────────────────────────────────────
MODE="summary"
FILTER_PATTERN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --live)    MODE="live" ;;
    --permit)  MODE="filter"; FILTER_PATTERN="106015\|106100.*permitted" ;;
    --deny)    MODE="filter"; FILTER_PATTERN="106001\|106006\|106014\|106021\|106023\|106100.*denied" ;;
    --acl)     MODE="filter"; FILTER_PATTERN="106015\|106100\|106023\|106001\|106006\|106014\|106021" ;;
    --attack)  MODE="filter"; FILTER_PATTERN="733100\|733101\|106017\|419002\|507003\|BURST\|Land Attack" ;;
    --vpn)     MODE="filter"; FILTER_PATTERN="722033\|722037\|713228\|713049\|113019\|IPSec\|IKE\|VPN" ;;
    --snmp)    MODE="snmp" ;;
    --filter)  MODE="filter"; FILTER_PATTERN="$2"; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown flag: $1"; usage ;;
  esac
  shift
done

# ── Helper: coloured log line ─────────────────────────────────
colorize() {
  sed \
    -e "s/%ASA-6-106015[^$]*/${GREEN}&${RESET}/g" \
    -e "s/%ASA-6-106100.*permitted[^$]*/${GREEN}&${RESET}/g" \
    -e "s/%ASA-4-106023[^$]*/${RED}&${RESET}/g" \
    -e "s/%ASA-4-106100.*denied[^$]*/${RED}&${RESET}/g" \
    -e "s/%ASA-4-106001[^$]*/${RED}&${RESET}/g" \
    -e "s/%ASA-4-106006[^$]*/${RED}&${RESET}/g" \
    -e "s/%ASA-4-106014[^$]*/${RED}&${RESET}/g" \
    -e "s/%ASA-4-106021[^$]*/${RED}&${RESET}/g" \
    -e "s/%ASA-4-733[0-9]*[^$]*/${YELLOW}&${RESET}/g" \
    -e "s/%ASA-2-[0-9]*[^$]*/${RED}${BOLD}&${RESET}/g"
}

# ══════════════════════════════════════════════════════════════
#  MODE: summary — last 50 lines from each container
# ══════════════════════════════════════════════════════════════
if [[ "$MODE" == "summary" ]]; then
  header "FIREWALL SYSLOG SUMMARY (last 50 lines per container)"
  for CTR in "$FW1_CONTAINER" "$FW2_CONTAINER"; do
    echo -e "\n${BOLD}── Container: $CTR ──${RESET}"
    docker logs --tail=50 "$CTR" 2>&1 \
      | grep "\[MSG\]" \
      | sed 's/.*\[MSG\] //' \
      | colorize
  done

  echo ""
  header "LOG STATISTICS"
  for CTR in "$FW1_CONTAINER" "$FW2_CONTAINER"; do
    echo -e "\n${BOLD}$CTR:${RESET}"
    LOGS=$(docker logs "$CTR" 2>&1 | grep "\[MSG\]")
    TOTAL=$(echo "$LOGS" | wc -l)
    PERMIT=$(echo "$LOGS" | grep -c "106015\|permitted" || true)
    DENY=$(echo "$LOGS" | grep -c "106023\|106001\|106006\|106014\|106021\|denied" || true)
    ATTACK=$(echo "$LOGS" | grep -c "733100\|733101\|106017\|419002" || true)
    VPN=$(echo "$LOGS" | grep -c "722\|713\|IPSec\|IKE" || true)
    echo -e "  Total messages : ${BOLD}$TOTAL${RESET}"
    echo -e "  ${GREEN}Permit logs    : $PERMIT${RESET}"
    echo -e "  ${RED}Deny logs      : $DENY${RESET}"
    echo -e "  ${YELLOW}Attack events  : $ATTACK${RESET}"
    echo -e "  VPN events     : $VPN"
  done

# ══════════════════════════════════════════════════════════════
#  MODE: live — stream logs in real time
# ══════════════════════════════════════════════════════════════
elif [[ "$MODE" == "live" ]]; then
  header "LIVE LOG STREAM (Ctrl+C to stop)"
  echo -e "${GREEN}GREEN${RESET} = Permit  |  ${RED}RED${RESET} = Deny  |  ${YELLOW}YELLOW${RESET} = Attack/Threat\n"
  docker logs -f "$FW1_CONTAINER" "$FW2_CONTAINER" 2>&1 \
    | grep --line-buffered "\[MSG\]" \
    | sed 's/.*\[MSG\] //' \
    | colorize

# ══════════════════════════════════════════════════════════════
#  MODE: filter — grep specific message types
# ══════════════════════════════════════════════════════════════
elif [[ "$MODE" == "filter" ]]; then
  header "FILTERED LOGS: $FILTER_PATTERN"
  for CTR in "$FW1_CONTAINER" "$FW2_CONTAINER"; do
    echo -e "\n${BOLD}── $CTR ──${RESET}"
    docker logs "$CTR" 2>&1 \
      | grep "\[MSG\]" \
      | grep -i "$FILTER_PATTERN" \
      | sed 's/.*\[MSG\] //' \
      | colorize \
      || echo "  (no matches yet — wait for more log cycles)"
  done

# ══════════════════════════════════════════════════════════════
#  MODE: snmp — walk ACL and policy MIBs
# ══════════════════════════════════════════════════════════════
elif [[ "$MODE" == "snmp" ]]; then
  if ! command -v snmpwalk &>/dev/null; then
    echo -e "${YELLOW}snmpwalk not found. Installing snmp tools...${RESET}"
    sudo apt-get install -y snmp 2>/dev/null || true
  fi

  header "SNMP TEST — ACL MIB (CISCO-ACL-MIB 9.9.278)"
  echo -e "${BOLD}Firewall 1 (ASA-FW-01) — port $FW1_SNMP_PORT${RESET}"
  echo "── caclCfgTable (ACL names + interface bindings) ──"
  snmpwalk -v2c -c public -On "127.0.0.1:$FW1_SNMP_PORT" 1.3.6.1.4.1.9.9.278.1.1 2>/dev/null \
    | head -30 || echo "  (no response — check container is healthy)"

  echo ""
  echo "── caclStatTable (per-rule hit counters) ──"
  snmpwalk -v2c -c public -On "127.0.0.1:$FW1_SNMP_PORT" 1.3.6.1.4.1.9.9.278.2 2>/dev/null \
    | head -30 || echo "  (no response)"

  echo ""
  header "SNMP TEST — FIREWALL POLICY MIB (9.9.491)"
  echo -e "${BOLD}Firewall 1 (ASA-FW-01) — port $FW1_SNMP_PORT${RESET}"
  echo "── cfwPolicyTable (service-policy names) ──"
  snmpwalk -v2c -c public -On "127.0.0.1:$FW1_SNMP_PORT" 1.3.6.1.4.1.9.9.491.1.1 2>/dev/null \
    | head -30 || echo "  (no response)"

  echo ""
  echo "── cfwClassMapStatTable (per-class hit/drop counters) ──"
  snmpwalk -v2c -c public -On "127.0.0.1:$FW1_SNMP_PORT" 1.3.6.1.4.1.9.9.491.2.1 2>/dev/null \
    | head -30 || echo "  (no response)"

  echo ""
  header "SNMP TEST — CONNECTION TABLE (CISCO-FIREWALL-MIB 9.9.147)"
  echo "── Active TCP/UDP/ICMP connections ──"
  snmpwalk -v2c -c public -On "127.0.0.1:$FW1_SNMP_PORT" 1.3.6.1.4.1.9.9.147.1.2.2 2>/dev/null \
    | head -20 || echo "  (no response)"
fi

echo ""
