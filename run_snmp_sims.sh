#!/bin/bash
# Direct podman-run launcher for the 15 SNMP simulators.
# Bypasses podman-compose (which is unreliable on this host).
set +e

NET="snmpsim-docker_snmp-net"

# name | port | ip | hostname | DEVICE_PROFILE (or "-" if none)
SPECS=(
  "cisco-switch-1|1161|172.28.0.10|NYC-CORE-SW-01|-"
  "cisco-switch-2|1162|172.28.0.11|NYC-ACC-SW-01|-"
  "cisco-switch-3|1163|172.28.0.12|NYC-DIST-SW-01|-"
  "cisco-firewall-1|1164|172.28.0.19|NYC-ASA-FW-01|firewall1"
  "cisco-firewall-2|1165|172.28.0.20|NYC-ASA-FW-02|firewall2"
  "cisco-router-1|1166|172.28.0.25|NYC-WAN-RTR-01|router1"
  "cisco-router-2|1167|172.28.0.26|NYC-WAN-RTR-02|router2"
  "juniper-switch-1|1168|172.28.0.31|NYC-JNX-SW-01|juniper1"
  "juniper-switch-2|1169|172.28.0.32|NYC-JNX-SW-02|juniper2"
  "fortigate-1|1170|172.28.0.37|NYC-FGT-FW-01|fortigate1"
  "fortigate-2|1171|172.28.0.38|NYC-FGT-FW-02|fortigate2"
  "paloalto-1|1172|172.28.0.48|NYC-PA-FW-01|paloalto1"
  "paloalto-2|1173|172.28.0.49|NYC-PA-FW-02|paloalto2"
  "f5bigip-1|1174|172.28.0.54|NYC-F5-LTM-01|bigip1"
  "f5bigip-2|1175|172.28.0.55|NYC-F5-LTM-02|bigip2"
)

cmd_clean() {
  echo "==> Cleaning stale SNMP simulator containers..."
  for spec in "${SPECS[@]}"; do
    name="${spec%%|*}"
    if podman container exists "$name"; then
      podman update --restart=no "$name" >/dev/null 2>&1
      podman rm -f "$name" >/dev/null 2>&1 &
    fi
  done
  wait
  echo "    cleanup done."
}

cmd_build() {
  echo "==> Rebuilding family images and tagging sibling services..."
  for fam in cisco-switch firewall router juniper fortigate paloalto f5bigip; do
    echo "    building $fam"
    img=$(podman build -q -f "$fam/Dockerfile" "$fam") || { echo "    FAIL $fam"; continue; }
    case "$fam" in
      cisco-switch) services="cisco-switch-1 cisco-switch-2 cisco-switch-3" ;;
      firewall)     services="cisco-firewall-1 cisco-firewall-2" ;;
      router)       services="cisco-router-1 cisco-router-2" ;;
      juniper)      services="juniper-switch-1 juniper-switch-2" ;;
      fortigate)    services="fortigate-1 fortigate-2" ;;
      paloalto)     services="paloalto-1 paloalto-2" ;;
      f5bigip)      services="f5bigip-1 f5bigip-2" ;;
    esac
    for s in $services; do
      podman tag "$img" "localhost/snmpsim-docker_${s}:latest" \
        && echo "      tagged $s"
    done
  done
}

cmd_up() {
  echo "==> Creating SNMP simulator containers via podman run..."
  for spec in "${SPECS[@]}"; do
    IFS='|' read -r name port ip hostname profile <<<"$spec"
    extra=()
    if [ "$profile" != "-" ]; then
      extra+=(-e "DEVICE_PROFILE=$profile")
    fi
    out=$(podman run -d \
      --name "$name" \
      --hostname "$hostname" \
      --network "$NET" \
      --ip "$ip" \
      --user 0:0 \
      -p "${port}:161/udp" \
      -e REGENERATE_DATA=false \
      -e SNMP_PORT=161 \
      -e LOG_LEVEL=info \
      -e SNMPSIM_ALLOW_ROOT=true \
      "${extra[@]}" \
      --restart unless-stopped \
      "localhost/snmpsim-docker_${name}:latest" 2>&1)
    if [ $? -eq 0 ]; then
      echo "    ok   $name  ($ip:161  host:$port)"
    else
      echo "    FAIL $name"
      echo "         $out" | head -n 3
    fi
  done
}

cmd_status() {
  echo "==> Status:"
  podman ps --format '{{.Names}} | {{.Status}} | {{.Ports}}' \
    | grep -E '^(cisco-switch-[123]|cisco-firewall-[12]|cisco-router-[12]|juniper-switch-[12]|fortigate-[12]|paloalto-[12]|f5bigip-[12])\b' \
    | sort
}

cmd_test() {
  echo "==> SNMP polling check (sysName.0 from host):"
  for spec in "${SPECS[@]}"; do
    IFS='|' read -r name port _ _ _ <<<"$spec"
    res=$(snmpget -v2c -c public -t 2 -r 0 "localhost:$port" 1.3.6.1.2.1.1.5.0 2>&1)
    printf "    %-18s port %-5s -> %s\n" "$name" "$port" "$res"
  done
}

case "${1:-all}" in
  clean)  cmd_clean ;;
  build)  cmd_build ;;
  up)     cmd_up ;;
  status) cmd_status ;;
  test)   cmd_test ;;
  all)    cmd_clean && cmd_build && cmd_up && sleep 5 && cmd_status && cmd_test ;;
  *) echo "usage: $0 {clean|build|up|status|test|all}"; exit 2 ;;
esac
