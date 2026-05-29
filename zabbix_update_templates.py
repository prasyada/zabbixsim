#!/usr/bin/env python3
"""Update Zabbix templates linked to the 15 NYC SNMP simulator hosts.

Replaces all currently-linked templates with the vendor-specific SNMP template
that best matches each device. Safe to re-run.
"""
import json
import os
import sys
import urllib.request

URL  = os.environ.get("ZABBIX_URL",  "http://localhost:8081/api_jsonrpc.php")
USER = os.environ.get("ZABBIX_USER", "Admin")
PASS = os.environ.get("ZABBIX_PASS", "zabbix")

# host -> Zabbix template name
HOST_TEMPLATES = {
    "NYC-CORE-SW-01":  "Cisco IOS by SNMP",
    "NYC-ACC-SW-01":   "Cisco IOS by SNMP",
    "NYC-DIST-SW-01":  "Cisco IOS by SNMP",
    "NYC-ASA-FW-01":   "Cisco ASAv by SNMP",
    "NYC-ASA-FW-02":   "Cisco ASAv by SNMP",
    "NYC-WAN-RTR-01":  "Cisco IOS by SNMP",
    "NYC-WAN-RTR-02":  "Cisco IOS by SNMP",
    "NYC-JNX-SW-01":   "Juniper by SNMP",
    "NYC-JNX-SW-02":   "Juniper by SNMP",
    "NYC-FGT-FW-01":   "FortiGate by SNMP",
    "NYC-FGT-FW-02":   "FortiGate by SNMP",
    "NYC-PA-FW-01":    "Generic by SNMP",   # no dedicated PA SNMP template ships
    "NYC-PA-FW-02":    "Generic by SNMP",
    "NYC-F5-LTM-01":   "F5 Big-IP by SNMP",
    "NYC-F5-LTM-02":   "F5 Big-IP by SNMP",
}


def call(method, params, token=None):
    req = urllib.request.Request(
        URL,
        data=json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
        headers={"Content-Type": "application/json"},
    )
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    r = json.load(urllib.request.urlopen(req, timeout=15))
    if "error" in r:
        sys.exit(f"API error on {method}: {r['error']}")
    return r["result"]


def main():
    tok = call("user.login", {"username": USER, "password": PASS})

    # Resolve template names -> ids
    names = sorted(set(HOST_TEMPLATES.values()))
    tmpls = call("template.get", {"output": ["templateid", "host", "name"],
                                  "filter": {"name": names}}, tok)
    name_to_id = {t["name"]: t["templateid"] for t in tmpls}
    missing = [n for n in names if n not in name_to_id]
    if missing:
        sys.exit(f"Templates not found in Zabbix: {missing}")

    # Resolve host names -> ids
    host_names = list(HOST_TEMPLATES.keys())
    hosts = call("host.get", {"output": ["hostid", "host"],
                              "filter": {"host": host_names}}, tok)
    host_to_id = {h["host"]: h["hostid"] for h in hosts}
    missing = [h for h in host_names if h not in host_to_id]
    if missing:
        sys.exit(f"Hosts not found in Zabbix (run zabbix_add_hosts.sh first): {missing}")

    # Link templates (replaces any existing links and unlinks/clears the rest)
    for host_name, tmpl_name in HOST_TEMPLATES.items():
        hostid = host_to_id[host_name]
        tmplid = name_to_id[tmpl_name]
        call("host.update", {
            "hostid": hostid,
            "templates": [{"templateid": tmplid}],
            "templates_clear": [],
        }, tok)
        print(f"linked  {host_name:18s} -> {tmpl_name}")


if __name__ == "__main__":
    main()
