#!/usr/bin/env python3
"""Print Zabbix interface availability for the NYC SNMP simulator hosts."""
import json
import os
import sys
import urllib.request

URL = os.environ.get("ZABBIX_URL", "http://localhost:8081/api_jsonrpc.php")
USER = os.environ.get("ZABBIX_USER", "Admin")
PASS = os.environ.get("ZABBIX_PASS", "zabbix")


def call(method, params, token=None):
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
    req = urllib.request.Request(
        URL,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=10) as r:
        body = json.load(r)
    if "error" in body:
        sys.exit(f"API error: {body['error']}")
    return body["result"]


token = call("user.login", {"username": USER, "password": PASS})
hosts = call(
    "host.get",
    {
        "output": ["host"],
        "selectInterfaces": ["ip", "port", "available", "error"],
        "search": {"host": "NYC-"},
    },
    token,
)
av = {"0": "unknown", "1": "available", "2": "unavailable"}
for h in sorted(hosts, key=lambda x: x["host"]):
    for i in h["interfaces"]:
        status = av.get(str(i.get("available", "")), str(i.get("available", "")))
        err = i.get("error", "") or ""
        print(f"{h['host']:18s} {i['ip']:13s}:{i['port']:>5s}  {status:11s}  {err}")
