#!/usr/bin/env bash
# Bulk-add 15 SNMP simulator hosts to Zabbix (safe to re-run)
set -euo pipefail

ZABBIX_URL="${ZABBIX_URL:-http://localhost:8081/api_jsonrpc.php}"
ZABBIX_USER="${ZABBIX_USER:-Admin}"
ZABBIX_PASS="${ZABBIX_PASS:-zabbix}"
GROUP_NAME="${GROUP_NAME:-Network devices}"
SNMP_COMMUNITY="${SNMP_COMMUNITY:-public}"

api_call() {
  local payload="$1"
  local token="${2:-}"

  if [[ -n "$token" ]]; then
    curl -sS -X POST "$ZABBIX_URL" \
      -H "Content-Type: application/json" \
      -H "Authorization: Bearer $token" \
      -d "$payload"
  else
    curl -sS -X POST "$ZABBIX_URL" \
      -H "Content-Type: application/json" \
      -d "$payload"
  fi
}

extract_result() {
  python3 -c 'import sys, json; r = json.load(sys.stdin); err = r.get("error"); assert not err, "ERROR: " + str(err.get("data", err)); print(r["result"])'
}

echo "Authenticating to $ZABBIX_URL as $ZABBIX_USER ..."
TOKEN=$(api_call "{\"jsonrpc\":\"2.0\",\"method\":\"user.login\",\"params\":{\"username\":\"$ZABBIX_USER\",\"password\":\"$ZABBIX_PASS\"},\"id\":1}" | extract_result)
echo "Auth OK"

GROUPID=$(api_call "{\"jsonrpc\":\"2.0\",\"method\":\"hostgroup.get\",\"params\":{\"filter\":{\"name\":[\"$GROUP_NAME\"]}},\"id\":2}" "$TOKEN" \
  | python3 -c 'import sys, json; r = json.load(sys.stdin); err = r.get("error"); assert not err, "ERROR: " + str(err.get("data", err)); print(r["result"][0]["groupid"] if r["result"] else "")')

if [[ -z "$GROUPID" ]]; then
  GROUPID=$(api_call "{\"jsonrpc\":\"2.0\",\"method\":\"hostgroup.create\",\"params\":{\"name\":\"$GROUP_NAME\"},\"id\":3}" "$TOKEN" \
    | python3 -c 'import sys, json; r = json.load(sys.stdin); err = r.get("error"); assert not err, "ERROR: " + str(err.get("data", err)); print(r["result"]["groupids"][0])')
  echo "Created host group '$GROUP_NAME' (groupid=$GROUPID)"
else
  echo "Using host group '$GROUP_NAME' (groupid=$GROUPID)"
fi

add_host() {
  local host_name="$1"
  local host_ip="$2"
  local visible_name="$3"

  local existing
  existing=$(api_call "{\"jsonrpc\":\"2.0\",\"method\":\"host.get\",\"params\":{\"filter\":{\"host\":[\"$host_name\"]},\"output\":[\"hostid\"]},\"id\":4}" "$TOKEN" \
    | python3 -c 'import sys, json; r = json.load(sys.stdin); err = r.get("error"); assert not err, "ERROR: " + str(err.get("data", err)); print(r["result"][0]["hostid"] if r["result"] else "")')

  if [[ -n "$existing" ]]; then
    echo "SKIP  $host_name already exists (hostid=$existing)"
    return
  fi

  local payload
  payload=$(cat <<EOF
{"jsonrpc":"2.0","method":"host.create","params":{"host":"$host_name","name":"$visible_name","groups":[{"groupid":"$GROUPID"}],"interfaces":[{"type":2,"main":1,"useip":1,"ip":"$host_ip","dns":"","port":"161","details":{"version":2,"community":"$SNMP_COMMUNITY","bulk":1}}]},"id":5}
EOF
)

  api_call "$payload" "$TOKEN" \
    | python3 -c "import sys, json; r = json.load(sys.stdin); err = r.get('error'); assert not err, 'ERROR creating $host_name: ' + str(err.get('data', err)); print('ADDED $host_name (hostid=' + r['result']['hostids'][0] + ')')"
}

add_host "NYC-CORE-SW-01" "172.28.0.10" "Cisco Catalyst 3850 - NYC-CORE-SW-01"
add_host "NYC-ACC-SW-01" "172.28.0.11" "Cisco Catalyst 2960X - NYC-ACC-SW-01"
add_host "NYC-DIST-SW-01" "172.28.0.12" "Cisco Catalyst 4500X - NYC-DIST-SW-01"
add_host "NYC-ASA-FW-01" "172.28.0.19" "Cisco ASA 5525-X - NYC-ASA-FW-01"
add_host "NYC-ASA-FW-02" "172.28.0.20" "Cisco ASA 5545-X - NYC-ASA-FW-02"
add_host "NYC-WAN-RTR-01" "172.28.0.25" "Cisco ISR 4451-X - NYC-WAN-RTR-01"
add_host "NYC-WAN-RTR-02" "172.28.0.26" "Cisco ISR 4331 - NYC-WAN-RTR-02"
add_host "NYC-JNX-SW-01" "172.28.0.31" "Juniper EX4300-48P - NYC-JNX-SW-01"
add_host "NYC-JNX-SW-02" "172.28.0.32" "Juniper EX4300-24T - NYC-JNX-SW-02"
add_host "NYC-FGT-FW-01" "172.28.0.37" "FortiGate FGT-100F - NYC-FGT-FW-01"
add_host "NYC-FGT-FW-02" "172.28.0.38" "FortiGate FGT-200F - NYC-FGT-FW-02"
add_host "NYC-PA-FW-01" "172.28.0.48" "Palo Alto PA-3220 - NYC-PA-FW-01"
add_host "NYC-PA-FW-02" "172.28.0.49" "Palo Alto PA-3260 - NYC-PA-FW-02"
add_host "NYC-F5-LTM-01" "172.28.0.54" "F5 BIG-IP 2000s - NYC-F5-LTM-01"
add_host "NYC-F5-LTM-02" "172.28.0.55" "F5 BIG-IP 4000s - NYC-F5-LTM-02"

# ---------------------------------------------------------------------------
# Patch the built-in "Zabbix server" host so its agent interface points at the
# zabbix-agent container (DNS name "zabbix-agent") instead of the default
# 127.0.0.1 — which fails because the agent runs in a separate container.
# Idempotent: re-runs cleanly even if already patched.
# ---------------------------------------------------------------------------
ZBX_SELF_HOST="${ZBX_SELF_HOST:-Zabbix server}"
ZBX_AGENT_DNS="${ZBX_AGENT_DNS:-zabbix-agent}"
ZBX_AGENT_PORT="${ZBX_AGENT_PORT:-10050}"

SELF_INTERFACE=$(api_call "{\"jsonrpc\":\"2.0\",\"method\":\"host.get\",\"params\":{\"filter\":{\"host\":[\"$ZBX_SELF_HOST\"]},\"output\":[\"hostid\"],\"selectInterfaces\":[\"interfaceid\",\"type\",\"dns\",\"ip\",\"port\",\"useip\"]},\"id\":10}" "$TOKEN" \
  | python3 -c 'import sys, json
r = json.load(sys.stdin)
err = r.get("error"); assert not err, "ERROR: " + str(err.get("data", err))
hosts = r["result"]
if not hosts:
    sys.exit(0)
for i in hosts[0]["interfaces"]:
    if i["type"] == "1":
        print("|".join([i["interfaceid"], i.get("dns",""), i.get("ip",""), i.get("port",""), i.get("useip","")]))
        break')

if [[ -z "$SELF_INTERFACE" ]]; then
  echo "SKIP  '$ZBX_SELF_HOST' host not found; cannot patch agent interface"
else
  IFS='|' read -r IFACE_ID IFACE_DNS IFACE_IP IFACE_PORT IFACE_USEIP <<<"$SELF_INTERFACE"
  if [[ "$IFACE_DNS" == "$ZBX_AGENT_DNS" && "$IFACE_PORT" == "$ZBX_AGENT_PORT" && "$IFACE_USEIP" == "0" ]]; then
    echo "OK    '$ZBX_SELF_HOST' agent interface already -> $ZBX_AGENT_DNS:$ZBX_AGENT_PORT"
  else
    api_call "{\"jsonrpc\":\"2.0\",\"method\":\"hostinterface.update\",\"params\":{\"interfaceid\":\"$IFACE_ID\",\"useip\":\"0\",\"dns\":\"$ZBX_AGENT_DNS\",\"ip\":\"\",\"port\":\"$ZBX_AGENT_PORT\"},\"id\":11}" "$TOKEN" \
      | python3 -c "import sys, json; r = json.load(sys.stdin); err = r.get('error'); assert not err, 'ERROR patching $ZBX_SELF_HOST interface: ' + str(err.get('data', err)); print(\"PATCH '$ZBX_SELF_HOST' agent interface $IFACE_ID -> $ZBX_AGENT_DNS:$ZBX_AGENT_PORT\")"
  fi
fi

echo "Done - check http://localhost:8081/zabbix/hosts.php"
