#!/bin/bash
# =============================================================
#  Network Device Simulator - Management Script
#  Manages: Switches, Firewalls, Routers, Juniper,
#           FortiGate, Palo Alto, F5 BIG-IP
#           SNMP (snmpsim) + NetFlow v9 + Syslog (RFC 3164)
#  Usage: ./manage.sh [command]
# =============================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.yml"
DATA_DIR="$SCRIPT_DIR/snmp_data"

if command -v docker >/dev/null 2>&1; then
    CONTAINER_CLI="docker"
elif command -v podman >/dev/null 2>&1; then
    CONTAINER_CLI="podman"
else
    echo "[ERR]  Neither docker nor podman is installed/in PATH."
    exit 1
fi

compose_cmd() {
    "$CONTAINER_CLI" compose -f "$COMPOSE_FILE" "$@"
}

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()    { echo -e "${CYAN}[INFO]${NC} $1"; }
success() { echo -e "${GREEN}[OK]${NC}   $1"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $1"; }
error()   { echo -e "${RED}[ERR]${NC}  $1"; }

banner() {
cat <<'EOF'
  _   _      _                      _      ____  _
 | \ | | ___| |___      _____  _ __| | __ |  _ \(_) ___ _  _
 |  \| |/ _ \ __\ \ /\ / / _ \| '__| |/ / | | | | |/ __| \/ |
 | |\  |  __/ |_ \ V  V / (_) | |  |   <  | |_| | | (__ >  <
 |_| \_|\___|\__| \_/\_/ \___/|_|  |_|\_\ |____/|_|\___/_/\_\
 Simulator — Switch · Firewall · Router · Juniper · FortiGate · Palo Alto · F5 BIG-IP | SNMP + NetFlow + Syslog
EOF
echo ""
}

generate_data() {
    info "Generating dynamic Cisco SNMP data..."
    mkdir -p "$DATA_DIR"
    python3 generate_snmprec.py --output-dir "$DATA_DIR"
    success "SNMP data generated in $DATA_DIR"
}

build() {
    info "Building all Docker images (SNMP, NetFlow, Syslog)..."
    compose_cmd build
    success "Build complete."
}

start() {
    info "Starting ALL simulators (Switches + Firewalls + Routers + Juniper + FortiGate + Palo Alto + F5 BIG-IP)..."
    compose_cmd up -d \
        cisco-switch-1   cisco-switch-2   cisco-switch-3 \
        netflow-switch-1 netflow-switch-2 netflow-switch-3 \
        syslog-switch-1  syslog-switch-2  syslog-switch-3 \
        cisco-firewall-1   cisco-firewall-2 \
        netflow-firewall-1 netflow-firewall-2 \
        syslog-firewall-1  syslog-firewall-2 \
        cisco-router-1   cisco-router-2 \
        netflow-router-1 netflow-router-2 \
        syslog-router-1  syslog-router-2 \
        juniper-switch-1   juniper-switch-2 \
        netflow-juniper-1  netflow-juniper-2 \
        syslog-juniper-1   syslog-juniper-2 \
        fortigate-1        fortigate-2 \
        netflow-fortigate-1 netflow-fortigate-2 \
        syslog-fortigate-1  syslog-fortigate-2 \
        paloalto-1         paloalto-2 \
        netflow-paloalto-1 netflow-paloalto-2 \
        syslog-paloalto-1  syslog-paloalto-2 \
        f5bigip-1          f5bigip-2 \
        netflow-f5bigip-1  netflow-f5bigip-2 \
        syslog-f5bigip-1   syslog-f5bigip-2
    echo ""
    success "All simulators running! (45 containers)"
    echo ""
    show_status
}

start_snmp() {
    info "Starting SNMP simulators only..."
    compose_cmd up -d \
        cisco-switch-1 cisco-switch-2 cisco-switch-3 \
        cisco-firewall-1 cisco-firewall-2 \
        cisco-router-1 cisco-router-2 \
        juniper-switch-1 juniper-switch-2 \
        fortigate-1 fortigate-2 \
        paloalto-1 paloalto-2 \
        f5bigip-1 f5bigip-2
    success "SNMP simulators running."
}

start_netflow() {
    info "Starting NetFlow exporters only..."
    compose_cmd up -d \
        netflow-switch-1 netflow-switch-2 netflow-switch-3 \
        netflow-firewall-1 netflow-firewall-2 \
        netflow-router-1 netflow-router-2 \
        netflow-juniper-1 netflow-juniper-2 \
        netflow-fortigate-1 netflow-fortigate-2 \
        netflow-paloalto-1 netflow-paloalto-2 \
        netflow-f5bigip-1 netflow-f5bigip-2
    success "NetFlow exporters running."
}

start_syslog() {
    info "Starting Syslog emitters only..."
    compose_cmd up -d \
        syslog-switch-1 syslog-switch-2 syslog-switch-3 \
        syslog-firewall-1 syslog-firewall-2 \
        syslog-router-1 syslog-router-2 \
        syslog-juniper-1 syslog-juniper-2 \
        syslog-fortigate-1 syslog-fortigate-2 \
        syslog-paloalto-1 syslog-paloalto-2 \
        syslog-f5bigip-1 syslog-f5bigip-2
    success "Syslog emitters running."
}

start_switches() {
    info "Starting Switch simulators only (SNMP + NetFlow + Syslog)..."
    compose_cmd up -d \
        cisco-switch-1 cisco-switch-2 cisco-switch-3 \
        netflow-switch-1 netflow-switch-2 netflow-switch-3 \
        syslog-switch-1 syslog-switch-2 syslog-switch-3
    success "Switch simulators running."
}

start_firewalls() {
    info "Starting Firewall simulators only (SNMP + NetFlow + Syslog)..."
    compose_cmd up -d \
        cisco-firewall-1 cisco-firewall-2 \
        netflow-firewall-1 netflow-firewall-2 \
        syslog-firewall-1 syslog-firewall-2
    success "Firewall simulators running."
}

start_routers() {
    info "Starting Router simulators only (SNMP + NetFlow + Syslog)..."
    compose_cmd up -d \
        cisco-router-1 cisco-router-2 \
        netflow-router-1 netflow-router-2 \
        syslog-router-1 syslog-router-2
    success "Router simulators running."
}

start_juniper() {
    info "Starting Juniper simulators only (SNMP + NetFlow + Syslog)..."
    compose_cmd up -d \
        juniper-switch-1 juniper-switch-2 \
        netflow-juniper-1 netflow-juniper-2 \
        syslog-juniper-1 syslog-juniper-2
    success "Juniper simulators running."
}

start_fortigate() {
    info "Starting FortiGate simulators only (SNMP + NetFlow + Syslog)..."
    compose_cmd up -d \
        fortigate-1 fortigate-2 \
        netflow-fortigate-1 netflow-fortigate-2 \
        syslog-fortigate-1 syslog-fortigate-2
    success "FortiGate simulators running."
}

start_paloalto() {
    info "Starting Palo Alto simulators only (SNMP + NetFlow + Syslog)..."
    compose_cmd up -d \
        paloalto-1 paloalto-2 \
        netflow-paloalto-1 netflow-paloalto-2 \
        syslog-paloalto-1 syslog-paloalto-2
    success "Palo Alto simulators running."
}

start_f5bigip() {
    info "Starting F5 BIG-IP simulators only (SNMP + NetFlow + Syslog)..."
    compose_cmd up -d \
        f5bigip-1 f5bigip-2 \
        netflow-f5bigip-1 netflow-f5bigip-2 \
        syslog-f5bigip-1 syslog-f5bigip-2
    success "F5 BIG-IP simulators running."
}

stop() {
    info "Stopping all simulators..."
    compose_cmd down
    success "Stopped."
}

restart() {
    stop
    start
}

logs() {
    compose_cmd logs -f "${2:-}"
}

show_status() {
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  Network Device Simulator — Endpoints (45 containers)${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "Container" "Model / Role" "Protocol" "Port / Target"
    echo "  ────────────────────────────────────────────────────────────────────────────"

    echo -e "\n  ${YELLOW}── Cisco Catalyst Switches ──${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "cisco-switch-1"     "WS-C3850-48P (Core)"      "SNMP v2c"    "1161/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "cisco-switch-2"     "WS-C2960X-48FPD-L (Acc)"  "SNMP v2c"    "1162/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "cisco-switch-3"     "WS-C4500X-16 (Dist)"      "SNMP v2c"    "1163/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-switch-1"   "WS-C3850-48P"             "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-switch-2"   "WS-C2960X-48FPD-L"        "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-switch-3"   "WS-C4500X-16"             "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-switch-1"    "WS-C3850-48P"             "Syslog 3164" "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-switch-2"    "WS-C2960X-48FPD-L"        "Syslog 3164" "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-switch-3"    "WS-C4500X-16"             "Syslog 3164" "→ collector"

    echo -e "\n  ${YELLOW}── Cisco ASA Firewalls ──${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "cisco-firewall-1"   "ASA 5525-X (Active)"      "SNMP v2c"    "1164/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "cisco-firewall-2"   "ASA 5545-X (Standby)"     "SNMP v2c"    "1165/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-firewall-1" "ASA 5525-X"               "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-firewall-2" "ASA 5545-X"               "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-firewall-1"  "ASA 5525-X"               "Syslog 3164" "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-firewall-2"  "ASA 5545-X"               "Syslog 3164" "→ collector"

    echo -e "\n  ${YELLOW}── Cisco ISR Routers ──${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "cisco-router-1"     "ISR4451-X (WAN/OSPF/BGP)" "SNMP v2c"    "1166/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "cisco-router-2"     "ISR4331 (WAN/MPLS/BGP)"   "SNMP v2c"    "1167/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-router-1"   "ISR4451-X"                "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-router-2"   "ISR4331 (MPLS)"           "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-router-1"    "ISR4451-X"                "Syslog 3164" "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-router-2"    "ISR4331 (MPLS)"           "Syslog 3164" "→ collector"

    echo -e "\n  ${YELLOW}── Juniper EX4300 Switches ──${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "juniper-switch-1"   "EX4300-48P (JNX-SW-01)"   "SNMP v2c"    "1168/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "juniper-switch-2"   "EX4300-24T (JNX-SW-02)"   "SNMP v2c"    "1169/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-juniper-1"  "EX4300-48P"               "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-juniper-2"  "EX4300-24T"               "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-juniper-1"   "EX4300-48P"               "Syslog 3164" "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-juniper-2"   "EX4300-24T"               "Syslog 3164" "→ collector"

    echo -e "\n  ${YELLOW}── FortiGate Firewalls ──${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "fortigate-1"        "FGT-100F (Standalone)"    "SNMP v2c"    "1170/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "fortigate-2"        "FGT-200F (HA Backup)"     "SNMP v2c"    "1171/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-fortigate-1" "FGT-100F"                "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-fortigate-2" "FGT-200F"                "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-fortigate-1" "FGT-100F"                 "Syslog 3164" "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-fortigate-2" "FGT-200F"                 "Syslog 3164" "→ collector"

    echo -e "\n  ${YELLOW}── Palo Alto Networks NGFWs ──${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "paloalto-1"         "PA-3220 (HA Active)"      "SNMP v2c"    "1172/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "paloalto-2"         "PA-3260 (HA Passive)"     "SNMP v2c"    "1173/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-paloalto-1" "PA-3220"                  "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-paloalto-2" "PA-3260"                  "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-paloalto-1"  "PA-3220"                  "PAN-OS CSV"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-paloalto-2"  "PA-3260"                  "PAN-OS CSV"  "→ collector"

    echo -e "\n  ${YELLOW}── F5 BIG-IP LTM ──${NC}"
    printf "  %-26s %-27s %-12s %-12s\n" "f5bigip-1"          "BIG-IP 2000s / 4 pools"   "SNMP v2c"    "1174/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "f5bigip-2"          "BIG-IP 4000s / 6 pools"   "SNMP v2c"    "1175/udp"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-f5bigip-1"  "BIG-IP 2000s"             "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "netflow-f5bigip-2"  "BIG-IP 4000s"             "NetFlow v9"  "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-f5bigip-1"   "BIG-IP 2000s"             "Syslog 3164" "→ collector"
    printf "  %-26s %-27s %-12s %-12s\n" "syslog-f5bigip-2"   "BIG-IP 4000s"             "Syslog 3164" "→ collector"

    echo ""
    echo -e "  ${YELLOW}SNMP tests:${NC}"
    echo "    snmpget -v2c -c public localhost:1161 1.3.6.1.2.1.1.5.0   # CORE-SW-01"
    echo "    snmpget -v2c -c public localhost:1164 1.3.6.1.2.1.1.5.0   # ASA-FW-01"
    echo "    snmpget -v2c -c public localhost:1166 1.3.6.1.2.1.1.5.0   # ROUTER-01"
    echo "    snmpget -v2c -c public localhost:1168 1.3.6.1.2.1.1.5.0   # JNX-SW-01"
    echo "    snmpget -v2c -c public localhost:1170 1.3.6.1.2.1.1.5.0   # FGT-FW-01"
    echo "    snmpget -v2c -c public localhost:1172 1.3.6.1.2.1.1.5.0   # PA-NGFW-01"
    echo "    snmpget -v2c -c public localhost:1174 1.3.6.1.2.1.1.5.0   # BIGIP-LTM-01"
    echo "    snmpget -v2c -c public localhost:1175 1.3.6.1.2.1.1.5.0   # BIGIP-LTM-02"
    echo ""
    echo -e "  ${YELLOW}F5 BIG-IP LTM pool/member stats:${NC}"
    echo "    snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.5    # ltmPoolTable"
    echo "    snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.5.6  # ltmPoolStatTable"
    echo "    snmpwalk -v2c -c public localhost:1174 1.3.6.1.4.1.3375.2.2.10   # ltmVirtualServTable"
    echo ""
    echo -e "  ${YELLOW}NetFlow capture:${NC}"
    echo "    sudo tcpdump -i any -n udp port 2055 -X"
    echo ""
    echo -e "  ${YELLOW}Syslog capture:${NC}"
    echo "    sudo tcpdump -i any -n udp port 514 -A"
    echo ""
    echo -e "  ${YELLOW}Collector host override:${NC}"
    echo "    COLLECTOR_HOST=10.0.0.50 NETFLOW_PORT=2055 SYSLOG_PORT=514 ./manage.sh start"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

test_snmp() {
    local HOST="${1:-localhost}"
    info "Testing SNMP connectivity to all simulators..."
    echo ""
    for PORT in 1161 1162 1163 1164 1165 1166 1167 1168 1169 1170 1171 1172 1173 1174 1175; do
        case $PORT in
            1161) LABEL="cisco-switch-1   (CORE-SW-01)"      ;;
            1162) LABEL="cisco-switch-2   (ACCESS-SW-01)"    ;;
            1163) LABEL="cisco-switch-3   (DIST-SW-01)"      ;;
            1164) LABEL="cisco-firewall-1 (ASA-FW-01)"       ;;
            1165) LABEL="cisco-firewall-2 (ASA-FW-02)"       ;;
            1166) LABEL="cisco-router-1   (ROUTER-01)"       ;;
            1167) LABEL="cisco-router-2   (ROUTER-02)"       ;;
            1168) LABEL="juniper-switch-1 (JNX-SW-01)"       ;;
            1169) LABEL="juniper-switch-2 (JNX-SW-02)"       ;;
            1170) LABEL="fortigate-1      (FGT-FW-01)"       ;;
            1171) LABEL="fortigate-2      (FGT-FW-02)"       ;;
            1172) LABEL="paloalto-1       (PA-NGFW-01)"      ;;
            1173) LABEL="paloalto-2       (PA-NGFW-02)"      ;;
            1174) LABEL="f5bigip-1        (BIGIP-LTM-01)"    ;;
            1175) LABEL="f5bigip-2        (BIGIP-LTM-02)"    ;;
        esac
        echo -e "  ${CYAN}$LABEL — port $PORT:${NC}"
        if command -v snmpget &>/dev/null; then
            snmpget -v2c -c public "$HOST:$PORT" 1.3.6.1.2.1.1.5.0 2>/dev/null && \
            snmpget -v2c -c public "$HOST:$PORT" 1.3.6.1.2.1.1.1.0 2>/dev/null || \
            warn "SNMP get failed — is the container running?"
        else
            warn "snmpget not found. Install with: sudo apt-get install snmp"
        fi
        echo ""
    done
}

test_netflow() {
    local PORT="${1:-2055}"
    info "Listening for NetFlow datagrams on UDP port $PORT (Ctrl-C to stop)..."
    if command -v tcpdump &>/dev/null; then
        sudo tcpdump -i any -n udp port "$PORT" -X
    else
        warn "tcpdump not found. Install with: sudo apt-get install tcpdump"
    fi
}

test_syslog() {
    local PORT="${1:-514}"
    info "Listening for Syslog messages on UDP port $PORT (Ctrl-C to stop)..."
    if command -v tcpdump &>/dev/null; then
        sudo tcpdump -i any -n udp port "$PORT" -A
    else
        warn "tcpdump not found. Install with: sudo apt-get install tcpdump"
    fi
}

oid_list() {
    echo -e "${CYAN}Supported OID Groups (all device types):${NC}"
    cat <<'EOF'

  ── Switches + Routers + Firewalls (common) ──────────────────────────────────
  System MIB                   1.3.6.1.2.1.1.*             Hostname, sysDescr, uptime
  IF-MIB (Interfaces)          1.3.6.1.2.1.2.*             Port stats, speed, status
  IF-MIB (Extended)            1.3.6.1.2.1.31.1.1.1.*      HC counters, ifAlias, ifName
  IP-MIB                       1.3.6.1.2.1.4.*             IP addressing, routing
  SNMP-MIB                     1.3.6.1.2.1.11.*            SNMP engine stats
  ENTITY-MIB                   1.3.6.1.2.1.47.*            Physical inventory
  CISCO-ENVMON-MIB             1.3.6.1.4.1.9.9.13.*        Temperature/Fan/Power
  CISCO-PROCESS-MIB            1.3.6.1.4.1.9.9.109.*       CPU utilization
  CISCO-MEMORY-POOL-MIB        1.3.6.1.4.1.9.9.48.*        Memory utilization
  CISCO-CDP-MIB                1.3.6.1.4.1.9.9.23.*        Cisco Discovery Protocol
  CISCO-NTP-MIB                1.3.6.1.4.1.9.9.168.*       NTP synchronization
  CISCO-FLASH-MIB              1.3.6.1.4.1.9.9.10.*        Flash memory/IOS image

  ── Switches only ────────────────────────────────────────────────────────────
  TCP-MIB                      1.3.6.1.2.1.6.*             TCP connection stats
  UDP-MIB                      1.3.6.1.2.1.7.*             UDP stats
  BRIDGE-MIB (STP)             1.3.6.1.2.1.17.*            Spanning Tree Protocol
  EtherLike-MIB                1.3.6.1.2.1.10.7.*          Ethernet error counters
  RMON-MIB                     1.3.6.1.2.1.16.*            Remote monitoring stats
  LLDP-MIB                     1.0.8802.1.1.2.*            Link Layer Discovery
  CISCO-VTP-MIB                1.3.6.1.4.1.9.9.46.*        VLAN Trunking Protocol
  CISCO-POE-EXT-MIB            1.3.6.1.4.1.9.9.402.*       Power over Ethernet
  CISCO-PORT-SECURITY-MIB      1.3.6.1.4.1.9.9.315.*       Port security
  CISCO-STACKWISE-MIB          1.3.6.1.4.1.9.9.500.*       Stack members (3850)
  CISCO-CBQoS-MIB              1.3.6.1.4.1.9.9.166.*       QoS policy/class stats
  CISCO-SYSLOG-MIB             1.3.6.1.4.1.9.9.41.*        Syslog configuration

  ── Routers only ─────────────────────────────────────────────────────────────
  OSPF-MIB                     1.3.6.1.2.1.14.*            OSPF adjacency/LSA/interface
  BGP4-MIB                     1.3.6.1.2.1.15.*            BGP peer state/prefixes
  MPLS-LSR-MIB                 1.3.6.1.2.1.10.166.*        MPLS LSP/label table (R2)
  CISCO-CEF-MIB                1.3.6.1.4.1.9.9.492.*       Cisco CEF forwarding table

  ── Firewalls only ───────────────────────────────────────────────────────────
  CISCO-FIREWALL-MIB           1.3.6.1.4.1.9.9.147.*       Connection stats / ACL hits
  CISCO-REMOTE-ACCESS-MON-MIB  1.3.6.1.4.1.9.9.392.*       VPN tunnel counts
  CISCO-CRYPTO-MAP-MIB         1.3.6.1.4.1.9.9.171.*       IPSec SA / crypto map
  CISCO-ASA-FAIL-OVER-MIB      1.3.6.1.4.1.9.9.147.1.2.*   HA / failover state
EOF
}

usage() {
    banner
    echo "Usage: $0 <command>"
    echo ""
    echo "Commands:"
    echo "  generate            Regenerate dynamic SNMP data files (switches)"
    echo "  build               Build all Docker images"
    echo "  start               Start ALL simulators (45 containers)"
    echo "  start-snmp          Start all SNMP containers only (15 containers)"
    echo "  start-netflow       Start all NetFlow containers only (14 containers)"
    echo "  start-syslog        Start all Syslog containers only (14 containers)"
    echo "  start-switches      Start Cisco Catalyst simulators only (9 containers)"
    echo "  start-firewalls     Start Cisco ASA simulators only (6 containers)"
    echo "  start-routers       Start Cisco ISR simulators only (6 containers)"
    echo "  start-juniper       Start Juniper EX4300 simulators only (6 containers)"
    echo "  start-fortigate     Start FortiGate simulators only (6 containers)"
    echo "  start-paloalto      Start Palo Alto NGFW simulators only (6 containers)"
    echo "  start-f5bigip       Start F5 BIG-IP LTM simulators only (6 containers)"
    echo "  stop                Stop all simulators"
    echo "  restart             Restart all simulators"
    echo "  logs [name]         Show logs (optionally filter by container name)"
    echo "  status              Show endpoint summary"
    echo "  test [host]         Run SNMP test queries against all 15 devices"
    echo "  test-netflow [port] Capture NetFlow datagrams with tcpdump (default: 2055)"
    echo "  test-syslog [port]  Capture Syslog messages with tcpdump (default: 514)"
    echo "  oids                List all supported OID groups by device type"
    echo "  help                Show this help"
    echo ""
    echo "Collector override (pass before the command):"
    echo "  COLLECTOR_HOST=10.0.0.50 NETFLOW_PORT=2055 SYSLOG_PORT=514 $0 start"
    echo ""
}

banner

case "${1:-help}" in
    generate)        generate_data ;;
    build)           build ;;
    start)           start ;;
    start-snmp)      start_snmp ;;
    start-netflow)   start_netflow ;;
    start-syslog)    start_syslog ;;
    start-switches)  start_switches ;;
    start-firewalls) start_firewalls ;;
    start-routers)   start_routers ;;
    start-juniper)   start_juniper ;;
    start-fortigate) start_fortigate ;;
    start-paloalto)  start_paloalto ;;
    start-f5bigip)   start_f5bigip ;;
    stop)            stop ;;
    restart)         restart ;;
    logs)            logs "$@" ;;
    status)          show_status ;;
    test)            test_snmp "$2" ;;
    test-netflow)    test_netflow "$2" ;;
    test-syslog)     test_syslog "$2" ;;
    oids)            oid_list ;;
    help|--help)     usage ;;
    *)               error "Unknown command: $1"; usage; exit 1 ;;
esac
