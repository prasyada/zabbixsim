#!/usr/bin/env python3
"""
F5 BIG-IP LTM SNMP Data Generator
Generates .snmprec files for snmpsim simulating real F5 BIG-IP Local Traffic Manager.

MIBs covered:
  - RFC 1213 / SNMPv2-MIB       sysDescr, sysObjectID, sysUpTime, etc.
  - IF-MIB (RFC 2863)            interfaces (external/internal/mgmt/HA/trunk)
  - IP-MIB                       routing / addressing
  - HOST-RESOURCES-MIB           hrSystemUptime, hrProcessorLoad
  - ENTITY-MIB (RFC 2737)        physical inventory (chassis, blades, PSUs, fans)
  - F5-BIGIP-SYSTEM-MIB          CPU, memory, disk, SSL TPS, connections
    enterprise OID:  1.3.6.1.4.1.3375.2.1
  - F5-BIGIP-LOCAL-MIB           Virtual Servers, Pools, Pool Members, Nodes, iRules
    enterprise OID:  1.3.6.1.4.1.3375.2.2
  - F5-BIGIP-NETWORK-MIB         Self-IPs, VLANs, trunks, ARP
    enterprise OID:  1.3.6.1.4.1.3375.2.3

Profiles:
  bigip1 — F5 BIG-IP 2000s  (BIGIP-LTM-01, 172.28.0.54) — 4 pools / 16 members
  bigip2 — F5 BIG-IP 4000s  (BIGIP-LTM-02, 172.28.0.55) — 6 pools / 24 members
"""

import argparse
import math
import os
import random
import sys

# ─────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────

def rand_mac():
    return ":".join(f"{random.randint(0, 255):02x}" for _ in range(6))

def mac_hex(mac_str):
    return bytes(int(x, 16) for x in mac_str.split(":"))

def hex_str(b: bytes) -> str:
    return "0x" + b.hex().upper()

def timeticks(seconds: int) -> int:
    return seconds * 100

def rand_serial():
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
    return "".join(random.choices(chars, k=10))

def rand_counter32():
    return random.randint(100_000, 3_500_000_000)

def rand_counter64():
    return random.randint(1_000_000, 9_999_999_999_999)

def uptime_ticks(days=None):
    if days is None:
        days = random.randint(30, 600)
    return timeticks(days * 86400 + random.randint(0, 86399))

# ─────────────────────────────────────────────────────────────
#  SNMP type codes (snmprec)
# ─────────────────────────────────────────────────────────────
TYPE_INTEGER      = "2"
TYPE_OCTET_STRING = "4"
TYPE_OID          = "6"
TYPE_IPADDRESS    = "64"
TYPE_COUNTER32    = "65"
TYPE_GAUGE32      = "66"
TYPE_TIMETICKS    = "67"
TYPE_COUNTER64    = "70"

# ─────────────────────────────────────────────────────────────
#  Static record helpers
# ─────────────────────────────────────────────────────────────
def rec(oid, tc, value):       return f"{oid}|{tc}|{value}"
def rec_str(oid, v):           return rec(oid, TYPE_OCTET_STRING, v)
def rec_int(oid, v):           return rec(oid, TYPE_INTEGER,      str(v))
def rec_oid(oid, v):           return rec(oid, TYPE_OID,          v)
def rec_ip(oid, v):            return rec(oid, TYPE_IPADDRESS,    v)
def rec_ticks(oid, v):         return rec(oid, TYPE_TIMETICKS,    str(v))
def rec_counter32(oid, v):     return rec(oid, TYPE_COUNTER32,    str(v))
def rec_gauge(oid, v):         return rec(oid, TYPE_GAUGE32,      str(v))
def rec_counter64(oid, v):     return rec(oid, TYPE_COUNTER64,    str(v))

# ─────────────────────────────────────────────────────────────
#  Dynamic (numeric variation) helpers
# ─────────────────────────────────────────────────────────────
def _numeric(oid, tc, initial, **kw):
    kw = {"initial": initial, **kw}
    args = ",".join(f"{k}={v}" for k, v in kw.items())
    return f"{oid}|{tc}:numeric|{args}"

def dyn_timeticks(oid, initial):
    return _numeric(oid, TYPE_TIMETICKS, initial,
                    min=0, max=4294967295, offset=100, cumulative=1, wrap=1)

def dyn_counter32(oid, initial, rate=500):
    return _numeric(oid, TYPE_COUNTER32, initial,
                    min=0, max=4294967295, offset=rate, cumulative=1, wrap=1)

def dyn_counter64(oid, initial, rate=2000):
    return _numeric(oid, TYPE_COUNTER64, initial,
                    min=0, max=18446744073709551615, offset=rate, cumulative=1, wrap=1)

def dyn_gauge_sin(oid, initial, midpoint, amplitude, period_s=60, noise=0):
    rate = round(2 * math.pi / period_s, 6)
    lo   = max(0, midpoint - amplitude)
    hi   = midpoint + amplitude
    kw   = dict(function="sin", scale=amplitude, offset=0, rate=rate, min=lo, max=hi)
    if noise:
        kw["deviation"] = noise
    return _numeric(oid, TYPE_GAUGE32, midpoint, **kw)

def dyn_gauge_steady(oid, low, high, period_s=300):
    midpoint  = (low + high) // 2
    amplitude = max(1, (high - low) // 4)
    rate = round(2 * math.pi / period_s, 6)
    return _numeric(oid, TYPE_GAUGE32, midpoint,
                    function="sin", scale=amplitude, offset=0,
                    rate=rate, min=low, max=high)

def dyn_integer_sin(oid, midpoint, amplitude, period_s=120, noise=0):
    rate = round(2 * math.pi / period_s, 6)
    kw   = dict(function="sin", scale=amplitude, offset=0,
                rate=rate, min=midpoint - amplitude, max=midpoint + amplitude)
    if noise:
        kw["deviation"] = noise
    return _numeric(oid, TYPE_INTEGER, midpoint, **kw)

# ─────────────────────────────────────────────────────────────
#  Pool & member definitions  (production-realistic)
# ─────────────────────────────────────────────────────────────
# Availability state:  1=available, 2=not-available, 3=unknown, 4=offline, 5=forced-offline
# Status detail codes: 0=none, 1=green, 2=yellow, 3=red, 4=blue
# Member state:        1=enabled, 2=disabled, 3=forced-offline
# LB methods:         1=roundRobin, 2=ratioMember, 3=leastConnections, 4=observedMember,
#                     5=predictiveMember, 6=ratioNodeAddress, 7=fastestNode, 8=leastSessionsNode,
#                     9=dynamicRatioMember, 10=weightedLeastConnections, 11=nodeAddress,
#                     12=fastestAppResponse, 13=leastPending, 14=dynamicRatioNodeAddress

BIGIP_PROFILES = [
    # ─────────────────────────────────────────────────
    #  Profile 1 — BIG-IP 2000s  (4 pools, 16 members)
    # ─────────────────────────────────────────────────
    {
        "name":        "bigip1",
        "model":       "BIG-IP 2000s",
        "platform":    "C113",
        "hostname":    "NYC-F5-LTM-01",
        "location":    "NYC-DC1-Row-B-Rack-07",
        "contact":     "netops@kyndryl.com",
        "mgmt_ip":     "192.168.1.54",
        "self_ext":    "203.0.113.30",   # External self-IP (VLAN external)
        "self_int":    "10.30.10.254",   # Internal self-IP (VLAN internal)
        "serial":      rand_serial(),
        "version":     "16.1.4.1",
        "build":       "0.0.11",
        "ha_state":    "active",         # active|standby

        # ── Interfaces ──────────────────────────────────
        # F5 uses TMM (Traffic Management Module) interfaces
        "interfaces": [
            {"idx": 1,  "name": "mgmt",        "alias": "Management",       "ip": "192.168.1.54", "speed": 1000,  "mac": rand_mac()},
            {"idx": 2,  "name": "1.1",          "alias": "External",         "ip": "203.0.113.30", "speed": 10000, "mac": rand_mac()},
            {"idx": 3,  "name": "1.2",          "alias": "Internal",         "ip": "10.30.10.254", "speed": 10000, "mac": rand_mac()},
            {"idx": 4,  "name": "1.3",          "alias": "HA-Interconnect",  "ip": "10.30.99.1",   "speed": 1000,  "mac": rand_mac()},
        ],

        # ── Virtual Servers ──────────────────────────────
        # F5-BIGIP-LOCAL-MIB ltmVirtualServTable / ltmVsStatTable
        "virtual_servers": [
            {
                "name":       "/Common/vs_http_prod",
                "ip":         "203.0.113.100",
                "port":       80,
                "protocol":   6,   # TCP
                "pool":       "/Common/pool_http_prod",
                "enabled":    1,   # 1=enabled, 2=disabled, 3=forced-offline
                "conn_limit": 100000,
            },
            {
                "name":       "/Common/vs_https_prod",
                "ip":         "203.0.113.100",
                "port":       443,
                "protocol":   6,
                "pool":       "/Common/pool_https_prod",
                "enabled":    1,
                "conn_limit": 100000,
            },
            {
                "name":       "/Common/vs_api_gateway",
                "ip":         "203.0.113.101",
                "port":       8443,
                "protocol":   6,
                "pool":       "/Common/pool_api_servers",
                "enabled":    1,
                "conn_limit": 50000,
            },
            {
                "name":       "/Common/vs_internal_ldap",
                "ip":         "10.30.10.10",
                "port":       389,
                "protocol":   6,
                "pool":       "/Common/pool_ldap_servers",
                "enabled":    1,
                "conn_limit": 10000,
            },
        ],

        # ── Pools ────────────────────────────────────────
        # F5-BIGIP-LOCAL-MIB ltmPoolTable / ltmPoolStatTable
        "pools": [
            {
                "name":       "/Common/pool_http_prod",
                "lb_method":  3,   # leastConnections
                "min_up":     1,
                "members": [
                    {"node": "web-01", "ip": "10.30.10.11", "port": 80,  "state": 1, "priority": 0},
                    {"node": "web-02", "ip": "10.30.10.12", "port": 80,  "state": 1, "priority": 0},
                    {"node": "web-03", "ip": "10.30.10.13", "port": 80,  "state": 1, "priority": 0},
                    {"node": "web-04", "ip": "10.30.10.14", "port": 80,  "state": 1, "priority": 0},
                ],
            },
            {
                "name":       "/Common/pool_https_prod",
                "lb_method":  10,  # weightedLeastConnections
                "min_up":     2,
                "members": [
                    {"node": "web-01", "ip": "10.30.10.11", "port": 443, "state": 1, "priority": 0},
                    {"node": "web-02", "ip": "10.30.10.12", "port": 443, "state": 1, "priority": 0},
                    {"node": "web-03", "ip": "10.30.10.13", "port": 443, "state": 1, "priority": 0},
                    {"node": "web-04", "ip": "10.30.10.14", "port": 443, "state": 2, "priority": 0},  # disabled
                ],
            },
            {
                "name":       "/Common/pool_api_servers",
                "lb_method":  12,  # fastestAppResponse
                "min_up":     1,
                "members": [
                    {"node": "api-01", "ip": "10.30.10.21", "port": 8443, "state": 1, "priority": 1},
                    {"node": "api-02", "ip": "10.30.10.22", "port": 8443, "state": 1, "priority": 1},
                    {"node": "api-03", "ip": "10.30.10.23", "port": 8443, "state": 1, "priority": 0},
                    {"node": "api-04", "ip": "10.30.10.24", "port": 8443, "state": 1, "priority": 0},
                ],
            },
            {
                "name":       "/Common/pool_ldap_servers",
                "lb_method":  1,   # roundRobin
                "min_up":     1,
                "members": [
                    {"node": "ldap-01", "ip": "10.30.10.31", "port": 389, "state": 1, "priority": 0},
                    {"node": "ldap-02", "ip": "10.30.10.32", "port": 389, "state": 1, "priority": 0},
                    {"node": "ldap-03", "ip": "10.30.10.33", "port": 636, "state": 5, "priority": 0},  # forced-offline
                    {"node": "ldap-04", "ip": "10.30.10.34", "port": 389, "state": 1, "priority": 0},
                ],
            },
        ],

        # ── iRules ───────────────────────────────────────
        "irules": [
            "/Common/irule_http_redirect",
            "/Common/irule_persistence_cookie",
            "/Common/irule_uri_routing",
            "/Common/irule_xff_insert",
        ],
    },

    # ─────────────────────────────────────────────────
    #  Profile 2 — BIG-IP 4000s  (6 pools, 24 members)
    # ─────────────────────────────────────────────────
    {
        "name":        "bigip2",
        "model":       "BIG-IP 4000s",
        "platform":    "C114",
        "hostname":    "NYC-F5-LTM-02",
        "location":    "NYC-DC1-Row-B-Rack-08",
        "contact":     "netops@kyndryl.com",
        "mgmt_ip":     "192.168.1.55",
        "self_ext":    "203.0.113.31",
        "self_int":    "10.30.20.254",
        "serial":      rand_serial(),
        "version":     "17.1.1",
        "build":       "0.0.4",
        "ha_state":    "active",

        "interfaces": [
            {"idx": 1,  "name": "mgmt",  "alias": "Management",       "ip": "192.168.1.55", "speed": 1000,  "mac": rand_mac()},
            {"idx": 2,  "name": "1.1",   "alias": "External",         "ip": "203.0.113.31", "speed": 10000, "mac": rand_mac()},
            {"idx": 3,  "name": "1.2",   "alias": "Internal",         "ip": "10.30.20.254", "speed": 10000, "mac": rand_mac()},
            {"idx": 4,  "name": "1.3",   "alias": "DMZ",              "ip": "172.16.30.254","speed": 10000, "mac": rand_mac()},
            {"idx": 5,  "name": "1.4",   "alias": "HA-Interconnect",  "ip": "10.30.99.2",   "speed": 1000,  "mac": rand_mac()},
        ],

        "virtual_servers": [
            {"name": "/Common/vs_web_http",          "ip": "203.0.113.110", "port": 80,   "protocol": 6,  "pool": "/Common/pool_web_http",    "enabled": 1, "conn_limit": 200000},
            {"name": "/Common/vs_web_https",         "ip": "203.0.113.110", "port": 443,  "protocol": 6,  "pool": "/Common/pool_web_https",   "enabled": 1, "conn_limit": 200000},
            {"name": "/Common/vs_app_tier1",         "ip": "203.0.113.111", "port": 8080, "protocol": 6,  "pool": "/Common/pool_app_tier1",   "enabled": 1, "conn_limit": 80000},
            {"name": "/Common/vs_app_tier2",         "ip": "203.0.113.111", "port": 9090, "protocol": 6,  "pool": "/Common/pool_app_tier2",   "enabled": 1, "conn_limit": 80000},
            {"name": "/Common/vs_db_proxy",          "ip": "10.30.20.10",   "port": 3306, "protocol": 6,  "pool": "/Common/pool_db_primary",  "enabled": 1, "conn_limit": 20000},
            {"name": "/Common/vs_sip_udp",           "ip": "203.0.113.112", "port": 5060, "protocol": 17, "pool": "/Common/pool_sip_servers", "enabled": 1, "conn_limit": 50000},
        ],

        "pools": [
            {
                "name":      "/Common/pool_web_http",
                "lb_method": 3,   # leastConnections
                "min_up":    2,
                "members": [
                    {"node": "web-a1", "ip": "10.30.20.11", "port": 80, "state": 1, "priority": 0},
                    {"node": "web-a2", "ip": "10.30.20.12", "port": 80, "state": 1, "priority": 0},
                    {"node": "web-a3", "ip": "10.30.20.13", "port": 80, "state": 1, "priority": 0},
                    {"node": "web-a4", "ip": "10.30.20.14", "port": 80, "state": 1, "priority": 0},
                ],
            },
            {
                "name":      "/Common/pool_web_https",
                "lb_method": 10,  # weightedLeastConnections
                "min_up":    2,
                "members": [
                    {"node": "web-a1", "ip": "10.30.20.11", "port": 443, "state": 1, "priority": 0},
                    {"node": "web-a2", "ip": "10.30.20.12", "port": 443, "state": 1, "priority": 0},
                    {"node": "web-a3", "ip": "10.30.20.13", "port": 443, "state": 1, "priority": 0},
                    {"node": "web-a4", "ip": "10.30.20.14", "port": 443, "state": 1, "priority": 0},
                ],
            },
            {
                "name":      "/Common/pool_app_tier1",
                "lb_method": 9,   # dynamicRatioMember
                "min_up":    1,
                "members": [
                    {"node": "app-b1", "ip": "10.30.20.21", "port": 8080, "state": 1, "priority": 1},
                    {"node": "app-b2", "ip": "10.30.20.22", "port": 8080, "state": 1, "priority": 1},
                    {"node": "app-b3", "ip": "10.30.20.23", "port": 8080, "state": 1, "priority": 0},
                    {"node": "app-b4", "ip": "10.30.20.24", "port": 8080, "state": 2, "priority": 0},  # disabled
                ],
            },
            {
                "name":      "/Common/pool_app_tier2",
                "lb_method": 9,
                "min_up":    1,
                "members": [
                    {"node": "app-c1", "ip": "10.30.20.31", "port": 9090, "state": 1, "priority": 1},
                    {"node": "app-c2", "ip": "10.30.20.32", "port": 9090, "state": 1, "priority": 1},
                    {"node": "app-c3", "ip": "10.30.20.33", "port": 9090, "state": 1, "priority": 0},
                    {"node": "app-c4", "ip": "10.30.20.34", "port": 9090, "state": 1, "priority": 0},
                    {"node": "app-c5", "ip": "10.30.20.35", "port": 9090, "state": 1, "priority": 0},
                    {"node": "app-c6", "ip": "10.30.20.36", "port": 9090, "state": 4, "priority": 0},  # offline
                ],
            },
            {
                "name":      "/Common/pool_db_primary",
                "lb_method": 1,   # roundRobin
                "min_up":    1,
                "members": [
                    {"node": "db-01",  "ip": "10.30.20.41", "port": 3306, "state": 1, "priority": 2},
                    {"node": "db-02",  "ip": "10.30.20.42", "port": 3306, "state": 1, "priority": 1},
                    {"node": "db-03",  "ip": "10.30.20.43", "port": 3306, "state": 1, "priority": 0},
                    {"node": "db-04",  "ip": "10.30.20.44", "port": 3306, "state": 5, "priority": 0},  # forced-offline
                ],
            },
            {
                "name":      "/Common/pool_sip_servers",
                "lb_method": 8,   # leastSessionsNode
                "min_up":    2,
                "members": [
                    {"node": "sip-01", "ip": "172.16.30.11", "port": 5060, "state": 1, "priority": 0},
                    {"node": "sip-02", "ip": "172.16.30.12", "port": 5060, "state": 1, "priority": 0},
                    {"node": "sip-03", "ip": "172.16.30.13", "port": 5060, "state": 1, "priority": 0},
                    {"node": "sip-04", "ip": "172.16.30.14", "port": 5060, "state": 1, "priority": 0},
                ],
            },
        ],

        "irules": [
            "/Common/irule_http_redirect",
            "/Common/irule_persistence_cookie",
            "/Common/irule_uri_routing",
            "/Common/irule_xff_insert",
            "/Common/irule_rate_limit",
            "/Common/irule_content_routing",
        ],
    },
]


# ─────────────────────────────────────────────────────────────
#  OID base addresses (F5 enterprise = 1.3.6.1.4.1.3375)
# ─────────────────────────────────────────────────────────────
F5  = "1.3.6.1.4.1.3375"
SYS = f"{F5}.2.1"            # F5-BIGIP-SYSTEM-MIB
LTM = f"{F5}.2.2"            # F5-BIGIP-LOCAL-MIB
NET = f"{F5}.2.3"            # F5-BIGIP-NETWORK-MIB

# F5-BIGIP-SYSTEM-MIB subtrees
SYS_PRODUCT      = f"{SYS}.1"    # sysProduct*
SYS_GLOBAL_STATS = f"{SYS}.1.0"  # sysGlobalStats*  (aggregate counters)
SYS_MULTIHOST    = f"{SYS}.2"    # sysMultiHost* (CPU/Mem per TMM)
SYS_TMSTATS      = f"{SYS}.3"    # sysTmStats* (TMM per-blade)
SYS_FAILOVER     = f"{SYS}.5"    # sysAttrFail*
SYS_HARDWARE     = f"{SYS}.6"    # chassis, blade, PSU, fan (ENTITY-like)
SYS_DISK         = f"{SYS}.7"    # sysDisk*

# F5-BIGIP-LOCAL-MIB subtrees
LTM_POOL     = f"{LTM}.5"   # ltmPool*
LTM_POOLMEM  = f"{LTM}.6"   # ltmPoolMember*
LTM_NODE     = f"{LTM}.7"   # ltmNode*
LTM_VS       = f"{LTM}.10"  # ltmVirtualServ*
LTM_RULE     = f"{LTM}.8"   # ltmRule*
LTM_PROFILE  = f"{LTM}.9"   # ltmProfile*

# F5-BIGIP-NETWORK-MIB subtrees
NET_SELF     = f"{NET}.3"   # netSelfTable
NET_VLAN     = f"{NET}.1"   # netVlan*
NET_TRUNK    = f"{NET}.4"   # netTrunk*


def _oid_index_from_name(name: str) -> str:
    """
    Convert an ASCII name to SNMP dotted-decimal OID index.
    F5 uses length-prefixed ASCII OID indices for string-keyed tables.
    E.g.  "/Common/pool_http_prod"  →  "22.47.67.111.109.109.111.110.47.112.111.111.108.95.104.116.116.112.95.112.114.111.100"
    """
    octets = [ord(c) for c in name]
    return f"{len(octets)}." + ".".join(str(o) for o in octets)


def _ip_oid(ip: str) -> str:
    """Dot-notation IP as OID fragment  e.g. 10.30.10.11"""
    return ip


def _port_oid(port: int) -> str:
    return str(port)


# ─────────────────────────────────────────────────────────────
#  Section generators
# ─────────────────────────────────────────────────────────────

def gen_system_mib(p: dict) -> list:
    """RFC 1213 System MIB + SNMPv2 scalar extensions."""
    recs = []
    ut = uptime_ticks()
    # sysDescr
    descr = (
        f"BIG-IP {p['version']} Build {p['build']} "
        f"Final. {p['model']} running BIG-IP software."
    )
    recs.append(rec_str("1.3.6.1.2.1.1.1.0", descr))
    # sysObjectID — F5 BIG-IP LTM
    recs.append(rec_oid("1.3.6.1.2.1.1.2.0", f"{F5}.1.1.1"))
    # sysUpTime
    recs.append(dyn_timeticks("1.3.6.1.2.1.1.3.0", ut))
    # sysContact
    recs.append(rec_str("1.3.6.1.2.1.1.4.0", p["contact"]))
    # sysName
    recs.append(rec_str("1.3.6.1.2.1.1.5.0", p["hostname"]))
    # sysLocation
    recs.append(rec_str("1.3.6.1.2.1.1.6.0", p["location"]))
    # sysServices = 79  (layer 4 = 8 + layer 7 = 64 + routing = 4 + local = 2 + physical = 1)
    recs.append(rec_int("1.3.6.1.2.1.1.7.0", 79))
    # sysORLastChange
    recs.append(rec_ticks("1.3.6.1.2.1.1.8.0", ut - random.randint(100, 10000)))
    # SNMP stats
    recs.append(dyn_counter32("1.3.6.1.2.1.11.1.0",  random.randint(10000, 500000),  rate=20))   # snmpInPkts
    recs.append(dyn_counter32("1.3.6.1.2.1.11.2.0",  random.randint(10000, 400000),  rate=18))   # snmpOutPkts
    recs.append(dyn_counter32("1.3.6.1.2.1.11.30.0", random.randint(0, 100),          rate=0))   # snmpInGetRequests
    recs.append(rec_int("1.3.6.1.2.1.11.31.0", 1))                                               # snmpEnableAuthenTraps
    return recs


def gen_if_mib(p: dict) -> list:
    """IF-MIB RFC 2863 — per interface."""
    recs = []
    ifaces = p["interfaces"]
    recs.append(rec_int("1.3.6.1.2.1.2.1.0", len(ifaces)))   # ifNumber
    for iface in ifaces:
        idx = iface["idx"]
        base = f"1.3.6.1.2.1.2.2.1"
        # ifDescr
        recs.append(rec_str(f"{base}.2.{idx}",  iface["name"]))
        # ifType = 6 (ethernetCsmacd)
        recs.append(rec_int(f"{base}.3.{idx}",  6))
        # ifMtu = 1500 (or 9000 for internal jumbo)
        mtu = 9000 if "Internal" in iface.get("alias", "") or "1." in iface["name"] else 1500
        recs.append(rec_int(f"{base}.4.{idx}",  mtu))
        # ifSpeed (Mbps → bps)
        recs.append(rec_gauge(f"{base}.5.{idx}", iface["speed"] * 1_000_000))
        # ifPhysAddress
        mac_b = mac_hex(iface["mac"])
        recs.append(rec_str(f"{base}.6.{idx}",  hex_str(mac_b)))
        # ifAdminStatus = 1 (up)
        recs.append(rec_int(f"{base}.7.{idx}",  1))
        # ifOperStatus = 1 (up)
        recs.append(rec_int(f"{base}.8.{idx}",  1))
        # ifLastChange
        recs.append(rec_ticks(f"{base}.9.{idx}", random.randint(0, uptime_ticks(30))))
        # Counters — rate proportional to interface speed
        rate = iface["speed"] * 125 // 100    # ~1% utilisation baseline
        recs.append(dyn_counter32(f"{base}.10.{idx}", rand_counter32(), rate=rate))   # ifInOctets
        recs.append(dyn_counter32(f"{base}.11.{idx}", rand_counter32(), rate=rate//2)) # ifInUcastPkts
        recs.append(rec_counter32(f"{base}.13.{idx}", random.randint(0, 5000)))       # ifInDiscards
        recs.append(rec_counter32(f"{base}.14.{idx}", random.randint(0, 100)))        # ifInErrors
        recs.append(dyn_counter32(f"{base}.16.{idx}", rand_counter32(), rate=rate))   # ifOutOctets
        recs.append(dyn_counter32(f"{base}.17.{idx}", rand_counter32(), rate=rate//2)) # ifOutUcastPkts
        recs.append(rec_counter32(f"{base}.19.{idx}", random.randint(0, 5000)))       # ifOutDiscards
        recs.append(rec_counter32(f"{base}.20.{idx}", random.randint(0, 50)))         # ifOutErrors

    # ifXTable (HIGH-CAPACITY counters)
    for iface in ifaces:
        idx = iface["idx"]
        xbase = "1.3.6.1.2.1.31.1.1.1"
        rate64 = iface["speed"] * 125 * 10   # ~10% utilisation
        recs.append(rec_str(f"{xbase}.1.{idx}",   iface["name"]))              # ifName
        recs.append(dyn_counter64(f"{xbase}.6.{idx}",  rand_counter64(), rate=rate64))  # ifHCInOctets
        recs.append(dyn_counter64(f"{xbase}.7.{idx}",  rand_counter64(), rate=rate64//3)) # ifHCInUcastPkts
        recs.append(dyn_counter64(f"{xbase}.10.{idx}", rand_counter64(), rate=rate64))  # ifHCOutOctets
        recs.append(dyn_counter64(f"{xbase}.11.{idx}", rand_counter64(), rate=rate64//3)) # ifHCOutUcastPkts
        recs.append(rec_gauge(f"{xbase}.15.{idx}", iface["speed"]))                     # ifHighSpeed (Mbps)
        recs.append(rec_int(f"{xbase}.16.{idx}",  0))                                   # ifPromiscuousMode (off)
        recs.append(rec_int(f"{xbase}.17.{idx}",  1))                                   # ifConnectorPresent
        recs.append(rec_str(f"{xbase}.18.{idx}",  iface.get("alias", iface["name"])))   # ifAlias
    return recs


def gen_ip_mib(p: dict) -> list:
    """IP-MIB scalars."""
    recs = []
    recs.append(rec_int("1.3.6.1.2.1.4.1.0",   1))     # ipForwarding (1=forwarding)
    recs.append(rec_int("1.3.6.1.2.1.4.2.0",   64))    # ipDefaultTTL
    recs.append(dyn_counter32("1.3.6.1.2.1.4.3.0",  rand_counter32(), rate=3000))  # ipInReceives
    recs.append(dyn_counter32("1.3.6.1.2.1.4.9.0",  rand_counter32(), rate=200))   # ipInDelivers
    recs.append(dyn_counter32("1.3.6.1.2.1.4.10.0", rand_counter32(), rate=3000))  # ipOutRequests
    recs.append(rec_counter32("1.3.6.1.2.1.4.11.0", random.randint(0, 500)))       # ipOutDiscards
    recs.append(rec_counter32("1.3.6.1.2.1.4.14.0", random.randint(0, 100)))       # ipReasmReqds
    recs.append(rec_counter32("1.3.6.1.2.1.4.17.0", random.randint(0, 50000)))     # ipFragOKs
    return recs


def gen_entity_mib(p: dict) -> list:
    """ENTITY-MIB — F5 chassis hardware inventory."""
    recs = []
    entities = [
        # (entPhysicalIndex, class, name, descr, serial, model, firmware, software, hw_rev)
        (1,  3, "Chassis",        f"F5 {p['model']} Chassis", p["serial"],  p["model"],    "", p["version"], "2.0"),
        (2,  9, "System Board",   "BIG-IP System Blade",      rand_serial(), "System",      "", p["version"], "1.0"),
        (3, 10, "CPU Module",     "Intel Xeon Processor",     rand_serial(), "PROC",        "", "",            "1.0"),
        (4, 10, "CPU Module",     "Intel Xeon Processor",     rand_serial(), "PROC",        "", "",            "1.0"),
        (5,  6, "PSU-1",          "Power Supply 1",            rand_serial(), "PSU",         "", "",            "1.0"),
        (6,  6, "PSU-2",          "Power Supply 2",            rand_serial(), "PSU",         "", "",            "1.0"),
        (7,  7, "FAN-1",          "Cooling Fan 1",             rand_serial(), "FAN",         "", "",            "1.0"),
        (8,  7, "FAN-2",          "Cooling Fan 2",             rand_serial(), "FAN",         "", "",            "1.0"),
        (9,  7, "FAN-3",          "Cooling Fan 3",             rand_serial(), "FAN",         "", "",            "1.0"),
    ]
    for (eidx, eclass, ename, edescr, eserial, emodel, efirm, esoft, ehw) in entities:
        b = f"1.3.6.1.2.1.47.1.1.1.1"
        recs.append(rec_str(f"{b}.2.{eidx}",  ename))
        recs.append(rec_str(f"{b}.3.{eidx}",  "F5 Networks"))
        recs.append(rec_str(f"{b}.4.{eidx}",  emodel))
        recs.append(rec_str(f"{b}.5.{eidx}",  ehw))
        recs.append(rec_str(f"{b}.6.{eidx}",  efirm))
        recs.append(rec_str(f"{b}.7.{eidx}",  esoft))
        recs.append(rec_str(f"{b}.8.{eidx}",  eserial))
        recs.append(rec_str(f"{b}.9.{eidx}",  ""))
        recs.append(rec_int(f"{b}.10.{eidx}", 0))
        recs.append(rec_int(f"{b}.11.{eidx}", eidx - 1))  # parent
        recs.append(rec_str(f"{b}.12.{eidx}", str(eidx)))
        recs.append(rec_int(f"{b}.13.{eidx}", eclass))
        recs.append(rec_int(f"{b}.14.{eidx}", 1))  # entPhysicalIsFRU
        recs.append(rec_str(f"{b}.16.{eidx}", edescr))
        recs.append(rec_str(f"{b}.17.{eidx}", ""))
    return recs


def gen_f5_system_mib(p: dict) -> list:
    """
    F5-BIGIP-SYSTEM-MIB  (1.3.6.1.4.1.3375.2.1)

    Subtrees:
      .1  sysProduct*        — version, platform, host name
      .1.0 sysGlobalStats*   — aggregate counters
      .2  sysMultiHost*      — per-TMM CPU/Memory
      .3  sysTm*             — TMM statistics
      .5  sysAttrFail*       — failover
      .6  sysHardware*       — hardware sensor data
      .7  sysDisk*           — disk usage
    """
    recs = []

    # ── sysProduct* scalars (legacy subtree .1) ────────────
    SP = f"{SYS}.1"
    recs.append(rec_str(f"{SP}.1.0",  p["version"]))         # sysProductVersion
    recs.append(rec_str(f"{SP}.2.0",  p["build"]))           # sysProductBuild
    recs.append(rec_str(f"{SP}.3.0",  "BIG-IP"))             # sysProductTitle
    recs.append(rec_str(f"{SP}.4.0",  p["hostname"]))        # sysProductHostname (duplicate in F5 MIB)
    recs.append(rec_str(f"{SP}.5.0",  p["platform"]))        # sysProductPlatformId
    recs.append(rec_str(f"{SP}.6.0",  p["model"]))           # sysProductFamily
    recs.append(rec_str(f"{SP}.7.0",  p["serial"]))          # sysProductChassisId
    recs.append(rec_int(f"{SP}.8.0",  1))                    # sysProductRegistrationStatus 1=registered

    # ── sysProduct* scalars (subtree .4 — used by Zabbix F5 Big-IP by SNMP template)
    # OID: 1.3.6.1.4.1.3375.2.1.4.*
    SP4 = f"{SYS}.4"
    recs.append(rec_str(f"{SP4}.1.0", "BIG-IP"))             # sysProductName
    recs.append(rec_str(f"{SP4}.2.0", p["version"]))         # sysProductVersion
    recs.append(rec_str(f"{SP4}.3.0", p["build"]))           # sysProductBuild
    recs.append(rec_str(f"{SP4}.4.0", "Final"))              # sysProductEdition
    recs.append(rec_str(f"{SP4}.5.0", "2024-01-15"))         # sysProductDate

    # ── sysChassisSerial (subtree .3.3 — used by Zabbix for bigip.serialnumber)
    # OID: 1.3.6.1.4.1.3375.2.1.3.3.3.0
    recs.append(rec_str(f"{SYS}.3.3.3.0", p["serial"]))     # sysChassisSerialNum

    # ── sysUptime (subtree .6.6.0 — used by Zabbix for bigip.uptime)
    # OID: 1.3.6.1.4.1.3375.2.1.6.6.0
    recs.append(dyn_timeticks(f"{SYS}.6.6.0", uptime_ticks()))  # sysSystemUptime

    # ── sysGlobalStats* aggregate counters ──────────────
    # OID:  1.3.6.1.4.1.3375.2.1.1.2.*
    SG = f"{SYS}.1.2"
    #   Connection counters
    recs.append(dyn_counter64(f"{SG}.1.1.0",  rand_counter64(), rate=5000))    # sysStatClientTotConns
    recs.append(dyn_gauge_sin(f"{SG}.1.2.0",  12000, 15000, 3000, period_s=120, noise=200))  # sysStatClientCurConns
    recs.append(dyn_counter64(f"{SG}.1.3.0",  rand_counter64(), rate=4500))    # sysStatServerTotConns
    recs.append(dyn_gauge_sin(f"{SG}.1.4.0",  10000, 12000, 2500, period_s=120, noise=150))  # sysStatServerCurConns
    recs.append(dyn_gauge_steady(f"{SG}.1.5.0", 8000, 11000, period_s=300))    # sysStatPvaClientCurConns
    #   HTTP request/response
    recs.append(dyn_counter64(f"{SG}.1.6.0",  rand_counter64(), rate=8000))    # sysStatHttpRequests
    recs.append(dyn_counter64(f"{SG}.1.7.0",  rand_counter64(), rate=7950))    # sysStatHttpResponses
    #   SSL TPS
    recs.append(dyn_gauge_sin(f"{SG}.1.8.0",  4500, 5000, 1000, period_s=90, noise=50))  # sysStatSslTotCompatConns (TPS proxy)
    recs.append(dyn_counter64(f"{SG}.1.9.0",  rand_counter64(), rate=4000))    # sysStatSslTotNativeConns
    #   Throughput bytes
    recs.append(dyn_counter64(f"{SG}.1.10.0", rand_counter64(), rate=125_000_000))  # sysStatClientBytesIn (1Gbps)
    recs.append(dyn_counter64(f"{SG}.1.11.0", rand_counter64(), rate=250_000_000))  # sysStatClientBytesOut (2Gbps)
    recs.append(dyn_counter64(f"{SG}.1.12.0", rand_counter64(), rate=120_000_000))  # sysStatServerBytesIn
    recs.append(dyn_counter64(f"{SG}.1.13.0", rand_counter64(), rate=240_000_000))  # sysStatServerBytesOut
    #   CPU (global average across TMMs + host)
    recs.append(dyn_gauge_sin(f"{SG}.1.20.0", 35, 40, 15, period_s=60, noise=3))   # sysStatTmmTotalCycles (proxy for CPU%)
    recs.append(dyn_gauge_sin(f"{SG}.1.21.0", 35, 40, 15, period_s=60, noise=3))   # sysStatTmmIdleCycles
    recs.append(dyn_gauge_sin(f"{SG}.1.22.0", 10, 12, 8,  period_s=60, noise=2))   # sysStatTmmSleepCycles
    #   Memory
    recs.append(rec_gauge(f"{SG}.1.44.0", 16 * 1024 * 1024 * 1024 // 1024))        # sysStatMemoryTotal (KB)
    recs.append(dyn_gauge_steady(f"{SG}.1.45.0", 8 * 1024 * 1024, 10 * 1024 * 1024, period_s=600))  # sysStatMemoryUsed (KB)

    # ── sysStatTcp* — TCP connection state counters (Zabbix F5 template OIDs) ──
    # OID:  1.3.6.1.4.1.3375.2.1.1.2.12.*   (sysStatTcp subtree)
    TCP = f"{SG}.12"
    recs.append(dyn_gauge_sin(f"{TCP}.2.0",  4000, 6000,  800, period_s=60, noise=50))   # sysStatTcpOpen
    recs.append(dyn_gauge_sin(f"{TCP}.3.0",   200,  400,   80, period_s=60, noise=10))   # sysStatTcpCloseWait
    recs.append(dyn_gauge_sin(f"{TCP}.4.0",    50,  150,   30, period_s=30, noise=5))    # sysStatTcpFinWait
    recs.append(dyn_gauge_sin(f"{TCP}.5.0",   300,  600,  100, period_s=60, noise=20))   # sysStatTcpTimeWait
    recs.append(dyn_gauge_sin(f"{TCP}.20.0",   10,   50,   10, period_s=30, noise=3))    # sysStatTcpFin2Wait

    # ── sysStatUdp* — UDP connection state counters (Zabbix F5 template OIDs) ──
    # OID:  1.3.6.1.4.1.3375.2.1.1.2.13.*   (sysStatUdp subtree)
    UDP = f"{SG}.13"
    recs.append(dyn_gauge_sin(f"{UDP}.2.0",  1000, 2000,  300, period_s=60, noise=30))   # sysStatUdpOpen

    # ── sysMultiHost — per-TMM CPU/Memory table ─────────
    # OID:  1.3.6.1.4.1.3375.2.1.7.*
    SMH = f"{SYS}.7"
    for tmm_idx in range(1, 5):   # 4 TMMs on 2000s/4000s
        tmm_base = f"{SMH}.2.1"
        recs.append(rec_int(f"{tmm_base}.1.{tmm_idx}", tmm_idx))   # sysMultiHostIndex
        recs.append(dyn_gauge_sin(f"{tmm_base}.2.{tmm_idx}", 30, 35, 12, period_s=60+tmm_idx*10, noise=2))  # sysMultiHostCpuUsageRatio (%)
        recs.append(dyn_gauge_sin(f"{tmm_base}.3.{tmm_idx}", 35, 40, 15, period_s=60+tmm_idx*10, noise=3))  # sysMultiHostCpuUsageRatio5s
        recs.append(dyn_gauge_sin(f"{tmm_base}.4.{tmm_idx}", 33, 37, 10, period_s=300,           noise=2))  # sysMultiHostCpuUsageRatio1m
        recs.append(rec_gauge(f"{tmm_base}.5.{tmm_idx}",  4 * 1024 * 1024))                                 # sysMultiHostMemoryTotal (KB)
        recs.append(dyn_gauge_steady(f"{tmm_base}.6.{tmm_idx}", 2 * 1024 * 1024, 3 * 1024 * 1024, period_s=300))  # sysMultiHostMemoryUsed (KB)

    # ── sysTm stats (per-TMM counters) ──────────────────
    # OID:  1.3.6.1.4.1.3375.2.1.8.2.1
    STM = f"{SYS}.8.2.1"
    for tmm_idx in range(1, 5):
        recs.append(dyn_counter64(f"{STM}.1.{tmm_idx}", rand_counter64(), rate=1250))  # sysTmStatClientTotConns
        recs.append(dyn_counter64(f"{STM}.2.{tmm_idx}", rand_counter64(), rate=1200))  # sysTmStatServerTotConns
        recs.append(dyn_counter64(f"{STM}.3.{tmm_idx}", rand_counter64(), rate=2000))  # sysTmStatHttpRequests
        recs.append(dyn_counter64(f"{STM}.4.{tmm_idx}", rand_counter64(), rate=1000))  # sysTmStatSslTotConns

    # ── sysAttrFail (failover state) ────────────────────
    # OID:  1.3.6.1.4.1.3375.2.1.14.1.*  (sysAttrFailover legacy subtree)
    # OID:  1.3.6.1.4.1.3375.2.1.14.3.*  (sysAttrFailover current subtree — Zabbix F5 template)
    SF = f"{SYS}.14.1"
    ha_val = 4 if p["ha_state"] == "active" else 5  # 4=active 5=standby
    recs.append(rec_int(f"{SF}.1.0",  ha_val))    # sysAttrFailoverStatus 4=active 5=standby
    recs.append(rec_int(f"{SF}.3.0",  1))         # sysAttrFailoverUnitMask 1=active/standby
    recs.append(rec_str(f"{SF}.4.0",  p["ha_state"].upper()))  # sysAttrFailoverStatusStr
    recs.append(rec_int(f"{SF}.30.0", 1))         # sysAttrSyncStatus 1=synced

    # Zabbix bigip.failover uses OID 1.3.6.1.4.1.3375.2.1.14.3.1.0
    SF3 = f"{SYS}.14.3"
    recs.append(rec_int(f"{SF3}.1.0",  ha_val))   # sysAttrFailoverActiveStatus (current subtree)

    # ── sysHardware — environment / sensor table ─────────
    # OID: 1.3.6.1.4.1.3375.2.1.3.2.*
    SH = f"{SYS}.3.2.1"
    #  Chassis temperature (°C * 10, e.g. 420 = 42.0°C)
    recs.append(dyn_gauge_sin(f"{SH}.1.1",  420, 435, 20, period_s=300, noise=5))  # inlet temp
    recs.append(dyn_gauge_sin(f"{SH}.1.2",  480, 495, 25, period_s=300, noise=5))  # exhaust temp
    #  PSU status: 1=good, 2=bad, 3=not-present
    recs.append(rec_int(f"{SH}.2.1",  1))   # PSU-1 good
    recs.append(rec_int(f"{SH}.2.2",  1))   # PSU-2 good
    #  Fan RPM
    recs.append(dyn_gauge_sin(f"{SH}.3.1",  5800, 6000, 400, period_s=120, noise=50))  # fan-1 RPM
    recs.append(dyn_gauge_sin(f"{SH}.3.2",  5800, 6000, 400, period_s=120, noise=50))  # fan-2 RPM
    recs.append(dyn_gauge_sin(f"{SH}.3.3",  5800, 6000, 400, period_s=120, noise=50))  # fan-3 RPM

    # ── sysDisk — disk usage table ──────────────────────
    # OID: 1.3.6.1.4.1.3375.2.1.9.2.1
    SD = f"{SYS}.9.2.1"
    disks = [
        (1, "/", 30 * 1024, 12 * 1024),         # root 30GB / 12GB used
        (2, "/var", 60 * 1024, 28 * 1024),       # var  60GB / 28GB used
        (3, "/shared", 100 * 1024, 40 * 1024),   # shared 100GB / 40GB used
        (4, "/config", 2 * 1024, 512),            # config 2GB / 512MB used
    ]
    for (didx, dmount, dtotal_mb, dused_mb) in disks:
        recs.append(rec_str(f"{SD}.1.{didx}",   dmount))
        recs.append(rec_gauge(f"{SD}.2.{didx}",  dtotal_mb))
        recs.append(dyn_gauge_steady(f"{SD}.3.{didx}", dused_mb, dused_mb + 512, period_s=3600))
        recs.append(rec_gauge(f"{SD}.4.{didx}",  dtotal_mb - dused_mb))  # free

    return recs


def gen_ltm_pool(p: dict) -> list:
    """
    F5-BIGIP-LOCAL-MIB  ltmPoolTable + ltmPoolStatTable
    OID: 1.3.6.1.4.1.3375.2.2.5.*

    ltmPoolTable (config):
        .1.2.1.1 — ltmPoolIndex (integer)
        .1.2.1.2 — ltmPoolName  (string)
        .1.2.1.3 — ltmPoolLbMode
        .1.2.1.4 — ltmPoolMinUpMembers (min-active-members)
        .1.2.1.5 — ltmPoolMinUpMembersAction
        .1.2.1.19 — ltmPoolAvailabilityState
        .1.2.1.20 — ltmPoolEnabledState
        .1.2.1.21 — ltmPoolStatusReason

    ltmPoolStatTable (statistics per pool):
        .2.3.1.*  — counters
    """
    recs = []
    for pidx, pool in enumerate(p["pools"], start=1):
        pname     = pool["name"]
        pname_idx = _oid_index_from_name(pname)
        nmem = len(pool["members"])
        n_up = sum(1 for m in pool["members"] if m["state"] == 1)

        # ── ltmPoolTable (config) ──
        PT = f"{LTM_POOL}.1.2.1"
        recs.append(rec_int(f"{PT}.1.{pname_idx}",  pidx))              # ltmPoolIndex
        recs.append(rec_str(f"{PT}.2.{pname_idx}",  pname))             # ltmPoolName
        recs.append(rec_int(f"{PT}.3.{pname_idx}",  pool["lb_method"])) # ltmPoolLbMode
        recs.append(rec_int(f"{PT}.4.{pname_idx}",  pool["min_up"]))    # ltmPoolMinUpMembers
        recs.append(rec_int(f"{PT}.5.{pname_idx}",  2))                 # ltmPoolMinUpMembersAction=2(reboot)
        recs.append(rec_int(f"{PT}.16.{pname_idx}", nmem))              # ltmPoolMemberCnt
        recs.append(rec_int(f"{PT}.19.{pname_idx}", 1 if n_up >= pool["min_up"] else 2))   # ltmPoolAvailabilityState
        recs.append(rec_int(f"{PT}.20.{pname_idx}", 1))                 # ltmPoolEnabledState=1(enabled)
        recs.append(rec_str(f"{PT}.21.{pname_idx}", "The pool is available" if n_up >= pool["min_up"] else "The pool has no available members"))

        # ── ltmPoolStatTable (stats) ──
        PS = f"{LTM_POOL}.2.3.1"
        recs.append(dyn_counter64(f"{PS}.2.{pname_idx}", rand_counter64(), rate=n_up * 200))   # ltmPoolStatServerTotConns
        recs.append(dyn_gauge_sin(f"{PS}.3.{pname_idx}", n_up * 80, n_up * 100, n_up * 20, period_s=120, noise=5))  # ltmPoolStatServerCurConns
        recs.append(dyn_counter64(f"{PS}.4.{pname_idx}", rand_counter64(), rate=n_up * 180))   # ltmPoolStatTotRequests
        recs.append(dyn_counter64(f"{PS}.5.{pname_idx}", rand_counter64(), rate=n_up * 2000))  # ltmPoolStatBytesIn
        recs.append(dyn_counter64(f"{PS}.6.{pname_idx}", rand_counter64(), rate=n_up * 4000))  # ltmPoolStatBytesOut
        recs.append(rec_gauge(f"{PS}.7.{pname_idx}",    n_up))                                 # ltmPoolStatActiveMemberCnt
        recs.append(rec_counter32(f"{PS}.8.{pname_idx}", random.randint(0, 200)))              # ltmPoolStatConnqDepth
        recs.append(dyn_counter64(f"{PS}.9.{pname_idx}", rand_counter64(), rate=5))            # ltmPoolStatConnqServiced (queue overflows)
    return recs


def gen_ltm_pool_member(p: dict) -> list:
    """
    F5-BIGIP-LOCAL-MIB  ltmPoolMemberTable + ltmPoolMbrStatTable
    OID: 1.3.6.1.4.1.3375.2.2.6.*

    Index: ltmPoolMbrStatusPoolName + ltmPoolMbrStatusAddr + ltmPoolMbrStatusPort
    """
    recs = []
    for pool in p["pools"]:
        pname     = pool["name"]
        pname_idx = _oid_index_from_name(pname)

        for midx, mem in enumerate(pool["members"], start=1):
            mip   = mem["ip"]
            mport = mem["port"]
            mkey  = f"{pname_idx}.{_ip_oid(mip)}.{_port_oid(mport)}"

            # ── ltmPoolMemberTable (config) ──
            PM = f"{LTM_POOLMEM}.1.2.1"
            recs.append(rec_str(f"{PM}.1.{mkey}",  pname))              # ltmPoolMbrStatusPoolName
            recs.append(rec_ip(f"{PM}.2.{mkey}",   mip))                # ltmPoolMbrStatusAddr
            recs.append(rec_int(f"{PM}.3.{mkey}",  mport))              # ltmPoolMbrStatusPort
            recs.append(rec_str(f"{PM}.4.{mkey}",  mem["node"]))        # ltmPoolMbrStatusNodeName
            recs.append(rec_int(f"{PM}.5.{mkey}",  mem["state"]))       # ltmPoolMbrStatusAvailState
            recs.append(rec_int(f"{PM}.6.{mkey}",  1 if mem["state"] == 1 else 2))  # ltmPoolMbrStatusEnabledState
            recs.append(rec_str(f"{PM}.7.{mkey}",  _member_status_reason(mem["state"])))
            recs.append(rec_int(f"{PM}.8.{mkey}",  mem.get("priority", 0)))          # ltmPoolMbrStatusPriority
            recs.append(rec_int(f"{PM}.17.{mkey}", 0))                               # ltmPoolMbrStatusSessionStatus
            recs.append(rec_int(f"{PM}.18.{mkey}", 1))                               # ltmPoolMbrStatusMonitorRule

            # ── ltmPoolMbrStatTable (statistics per member) ──
            MS = f"{LTM_POOLMEM}.2.3.1"
            is_up = mem["state"] == 1
            rate_mul = 1 if is_up else 0
            recs.append(dyn_counter64(f"{MS}.1.{mkey}", rand_counter64(),            rate=rate_mul * 150))   # ltmPoolMbrStatServerTotConns
            recs.append(dyn_gauge_sin(f"{MS}.2.{mkey}", 50 * rate_mul, 80 * rate_mul, 20 * rate_mul, period_s=120))   # ltmPoolMbrStatServerCurConns
            recs.append(dyn_counter64(f"{MS}.3.{mkey}", rand_counter64(),            rate=rate_mul * 1500))  # ltmPoolMbrStatBytesIn
            recs.append(dyn_counter64(f"{MS}.4.{mkey}", rand_counter64(),            rate=rate_mul * 3000))  # ltmPoolMbrStatBytesOut
            recs.append(dyn_counter64(f"{MS}.5.{mkey}", rand_counter64(),            rate=rate_mul * 130))   # ltmPoolMbrStatTotRequests
            recs.append(rec_gauge(f"{MS}.6.{mkey}",     rate_mul * random.randint(1, 50)))                   # ltmPoolMbrStatConnqDepth
            recs.append(rec_counter32(f"{MS}.7.{mkey}", random.randint(0, 20)))                              # ltmPoolMbrStatConnqServiced
            recs.append(dyn_gauge_sin(f"{MS}.8.{mkey}", rate_mul * 5, rate_mul * 8, 3 * rate_mul, period_s=60, noise=1))  # ltmPoolMbrStatCurrentSessions
    return recs


def _member_status_reason(state: int) -> str:
    return {
        1: "Pool member is available",
        2: "Pool member has been disabled",
        3: "Pool member availability is unknown",
        4: "Pool member is offline",
        5: "Pool member has been forced offline",
    }.get(state, "Unknown state")


def gen_ltm_node(p: dict) -> list:
    """
    F5-BIGIP-LOCAL-MIB  ltmNodeAddrTable + ltmNodeAddrStatTable
    OID: 1.3.6.1.4.1.3375.2.2.4.*
    Index by node IP address.
    """
    recs = []
    # Collect unique nodes
    seen = {}
    for pool in p["pools"]:
        for mem in pool["members"]:
            if mem["ip"] not in seen:
                seen[mem["ip"]] = mem
    for node_ip, mem in seen.items():
        nkey = _ip_oid(node_ip)
        is_up = mem["state"] == 1

        NA = f"{LTM_NODE}.2.1"
        recs.append(rec_ip(f"{NA}.1.{nkey}",  node_ip))         # ltmNodeAddrAddr
        recs.append(rec_str(f"{NA}.2.{nkey}",  mem["node"]))    # ltmNodeAddrName
        recs.append(rec_int(f"{NA}.3.{nkey}",  mem["state"]))   # ltmNodeAddrAvailabilityState
        recs.append(rec_int(f"{NA}.4.{nkey}",  1 if is_up else 2))  # ltmNodeAddrEnabledState
        recs.append(rec_str(f"{NA}.5.{nkey}",  _member_status_reason(mem["state"])))
        recs.append(rec_int(f"{NA}.17.{nkey}", 0))               # ltmNodeAddrConnLimit

        NAS = f"{LTM_NODE}.3.1"
        recs.append(dyn_counter64(f"{NAS}.1.{nkey}", rand_counter64(), rate=50 if is_up else 0))    # ltmNodeAddrStatServerTotConns
        recs.append(dyn_gauge_sin(f"{NAS}.2.{nkey}", 20 if is_up else 0, 30 if is_up else 0, 10, period_s=120))  # ltmNodeAddrStatServerCurConns
        recs.append(dyn_counter64(f"{NAS}.3.{nkey}", rand_counter64(), rate=500 if is_up else 0))   # ltmNodeAddrStatBytesIn
        recs.append(dyn_counter64(f"{NAS}.4.{nkey}", rand_counter64(), rate=1000 if is_up else 0))  # ltmNodeAddrStatBytesOut
    return recs


def gen_ltm_virtual_server(p: dict) -> list:
    """
    F5-BIGIP-LOCAL-MIB  ltmVirtualServTable + ltmVirtualServStatTable
    OID: 1.3.6.1.4.1.3375.2.2.10.*
    Index: ltmVirtualServName (length-prefixed ASCII)
    """
    recs = []
    for vs in p["virtual_servers"]:
        vname     = vs["name"]
        vname_idx = _oid_index_from_name(vname)

        # ── ltmVirtualServTable (config) ──
        VT = f"{LTM_VS}.1.2.1"
        recs.append(rec_str(f"{VT}.1.{vname_idx}",  vname))             # ltmVirtualServName
        recs.append(rec_ip(f"{VT}.2.{vname_idx}",   vs["ip"]))          # ltmVirtualServAddr
        recs.append(rec_int(f"{VT}.3.{vname_idx}",  vs["port"]))        # ltmVirtualServPort
        recs.append(rec_int(f"{VT}.4.{vname_idx}",  vs["protocol"]))    # ltmVirtualServIpProtocol
        recs.append(rec_str(f"{VT}.6.{vname_idx}",  vs["pool"]))        # ltmVirtualServDefaultPool
        recs.append(rec_int(f"{VT}.7.{vname_idx}",  vs["enabled"]))     # ltmVirtualServEnabled
        recs.append(rec_int(f"{VT}.9.{vname_idx}",  vs["conn_limit"])) # ltmVirtualServConnLimit
        recs.append(rec_int(f"{VT}.10.{vname_idx}", 1))                 # ltmVirtualServAvailabilityState=available
        recs.append(rec_int(f"{VT}.11.{vname_idx}", vs["enabled"]))     # ltmVirtualServEnabledState
        recs.append(rec_str(f"{VT}.12.{vname_idx}", "The virtual server is available"))

        # ── ltmVirtualServStatTable (stats) ──
        # Column mapping (per F5-BIGIP-LOCAL-MIB / Zabbix F5 Big-IP by SNMP template):
        #  .1  = ltmVirtualServStatClientTotConns
        #  .2  = ltmVirtualServStatClientCurConns
        #  .3  = ltmVirtualServStatTotRequests
        #  .4  = (not used by Zabbix template)
        #  .5  = (not used by Zabbix template)
        #  .6  = ltmVirtualServStatPktsIn          <- bigip.vserver.net.in.pkts.rate
        #  .7  = ltmVirtualServStatBytesIn         <- bigip.vserver.net.in.bytes.rate
        #  .8  = ltmVirtualServStatPktsOut         <- bigip.vserver.net.out.pkts.rate
        #  .9  = ltmVirtualServStatBytesOut        <- bigip.vserver.net.out.bytes.rate
        #  .12 = ltmVirtualServStatClientCurConns  <- bigip.vserver.net.conn
        #  .31 = ltmVirtualServStatVsUsageRatio5s  <- bigip.vserver.usage.5s
        #  .32 = ltmVirtualServStatVsUsageRatio1m  <- bigip.vserver.usage.1m
        #  .33 = ltmVirtualServStatVsUsageRatio5m  <- bigip.vserver.usage.5m
        #  .34 = ltmVirtualServStatTotRequestsExceeded <- bigip.vserver.overlimit
        #  .35 = ltmVirtualServStatTotRequestsTimedOut <- bigip.vserver.overtime
        VS_STAT = f"{LTM_VS}.2.3.1"
        conn_cur = random.randint(2000, 3500)
        throughput_in  = vs["conn_limit"] * 1000   # ~1KB per conn
        throughput_out = vs["conn_limit"] * 2000   # ~2KB per conn
        pkts_in  = throughput_in  // 1400
        pkts_out = throughput_out // 1400
        # NOTE: col 1 = ltmVirtualServStatName (OctetString) — Zabbix discovery walks
        # this column to get {#VSERVER.NAME}; must be the string name, not a counter!
        recs.append(rec_str(f"{VS_STAT}.1.{vname_idx}",  vname))                                          # ltmVirtualServStatName  ← {#VSERVER.NAME}
        recs.append(dyn_gauge_sin(f"{VS_STAT}.2.{vname_idx}",  conn_cur, int(conn_cur*1.3), 500, period_s=120, noise=50))  # ltmVirtualServStatClientCurConns
        recs.append(dyn_counter64(f"{VS_STAT}.3.{vname_idx}",  rand_counter64(), rate=1800))              # ltmVirtualServStatTotRequests
        recs.append(dyn_counter64(f"{VS_STAT}.6.{vname_idx}",  rand_counter64(), rate=pkts_in))           # ltmVirtualServStatPktsIn
        recs.append(dyn_counter64(f"{VS_STAT}.7.{vname_idx}",  rand_counter64(), rate=throughput_in))     # ltmVirtualServStatBytesIn
        recs.append(dyn_counter64(f"{VS_STAT}.8.{vname_idx}",  rand_counter64(), rate=pkts_out))          # ltmVirtualServStatPktsOut
        recs.append(dyn_counter64(f"{VS_STAT}.9.{vname_idx}",  rand_counter64(), rate=throughput_out))    # ltmVirtualServStatBytesOut
        recs.append(dyn_gauge_sin(f"{VS_STAT}.12.{vname_idx}", conn_cur, int(conn_cur*1.3), 500, period_s=120, noise=50))  # ltmVirtualServStatClientCurConns (Zabbix bigip.vserver.net.conn)
        recs.append(dyn_gauge_sin(f"{VS_STAT}.31.{vname_idx}", 30, 40, 15, period_s=60, noise=3))         # ltmVirtualServStatVsUsageRatio5s
        recs.append(dyn_gauge_sin(f"{VS_STAT}.32.{vname_idx}", 28, 38, 10, period_s=300, noise=2))        # ltmVirtualServStatVsUsageRatio1m
        recs.append(dyn_gauge_sin(f"{VS_STAT}.33.{vname_idx}", 27, 36, 8,  period_s=900, noise=2))        # ltmVirtualServStatVsUsageRatio5m
        recs.append(rec_counter32(f"{VS_STAT}.34.{vname_idx}", random.randint(0, 50)))                    # ltmVirtualServStatTotRequestsExceeded
        recs.append(rec_counter32(f"{VS_STAT}.35.{vname_idx}", random.randint(0, 20)))                    # ltmVirtualServStatTotRequestsTimedOut
    return recs


def gen_ltm_rule(p: dict) -> list:
    """
    F5-BIGIP-LOCAL-MIB  ltmRuleTable + ltmRuleStatTable
    OID: 1.3.6.1.4.1.3375.2.2.8.*
    """
    recs = []
    for ridx, rname in enumerate(p.get("irules", []), start=1):
        rname_idx = _oid_index_from_name(rname)
        RT = f"{LTM_RULE}.1.2.1"
        recs.append(rec_str(f"{RT}.1.{rname_idx}", rname))      # ltmRuleName
        recs.append(rec_int(f"{RT}.2.{rname_idx}", ridx))        # ltmRuleIndex

        RS = f"{LTM_RULE}.2.3.1"
        recs.append(dyn_counter64(f"{RS}.1.{rname_idx}", rand_counter64(), rate=500))    # ltmRuleStatEventType (executions)
        recs.append(dyn_counter64(f"{RS}.2.{rname_idx}", rand_counter64(), rate=490))    # ltmRuleStatEventExecutions
        recs.append(dyn_counter64(f"{RS}.3.{rname_idx}", rand_counter64(), rate=2))      # ltmRuleStatEventFailures
        recs.append(dyn_gauge_sin(f"{RS}.4.{rname_idx}", 50, 60, 20, period_s=60, noise=5))  # ltmRuleStatEventAvgCycles
    return recs


def gen_network_mib(p: dict) -> list:
    """
    F5-BIGIP-NETWORK-MIB  netSelf* / netVlan* / netTrunk*
    OID: 1.3.6.1.4.1.3375.2.3.*
    """
    recs = []

    # ── netSelfTable — Self-IP addresses ────────────────
    # OID: 1.3.6.1.4.1.3375.2.3.3.1.2.1
    self_ips = [
        {"ip": p["self_ext"], "vlan": "external", "mask": "255.255.255.0", "floating": 0},
        {"ip": p["self_int"], "vlan": "internal",  "mask": "255.255.255.0", "floating": 0},
    ]
    for sidx, self_ip in enumerate(self_ips, start=1):
        skey = _oid_index_from_name(self_ip["ip"])
        NFS = f"{NET_SELF}.1.2.1"
        recs.append(rec_str(f"{NFS}.1.{skey}",  self_ip["ip"]))       # netSelfAddr
        recs.append(rec_ip(f"{NFS}.2.{skey}",   self_ip["ip"]))        # netSelfIpAddress
        recs.append(rec_ip(f"{NFS}.3.{skey}",   self_ip["mask"]))      # netSelfNetmask
        recs.append(rec_str(f"{NFS}.4.{skey}",  self_ip["vlan"]))      # netSelfVlan
        recs.append(rec_int(f"{NFS}.5.{skey}",  self_ip["floating"]))  # netSelfFloating (0=non-floating)
        recs.append(rec_int(f"{NFS}.6.{skey}",  6))                    # netSelfUnit=6(IPv4)

    # ── netVlanTable — VLAN definitions ─────────────────
    # OID: 1.3.6.1.4.1.3375.2.3.1.1.2.1
    vlans = [
        {"name": "external", "tag": 10, "mtu": 1500},
        {"name": "internal", "tag": 20, "mtu": 9000},
        {"name": "ha",       "tag": 99, "mtu": 1500},
    ]
    for vidx, vlan in enumerate(vlans, start=1):
        vkey = _oid_index_from_name(vlan["name"])
        NVT = f"{NET_VLAN}.1.2.1"
        recs.append(rec_str(f"{NVT}.1.{vkey}",  vlan["name"]))   # netVlanName
        recs.append(rec_int(f"{NVT}.2.{vkey}",  vlan["tag"]))    # netVlanTag
        recs.append(rec_int(f"{NVT}.3.{vkey}",  vlan["mtu"]))    # netVlanMtu
        recs.append(rec_int(f"{NVT}.5.{vkey}",  vidx))           # netVlanIndex
        recs.append(dyn_counter64(f"{NVT}.10.{vkey}", rand_counter64(), rate=50_000))  # netVlanStatRxPkts
        recs.append(dyn_counter64(f"{NVT}.11.{vkey}", rand_counter64(), rate=50_000))  # netVlanStatTxPkts
        recs.append(dyn_counter64(f"{NVT}.12.{vkey}", rand_counter64(), rate=50_000_000))  # netVlanStatRxBytes
        recs.append(dyn_counter64(f"{NVT}.13.{vkey}", rand_counter64(), rate=50_000_000))  # netVlanStatTxBytes
        recs.append(rec_counter32(f"{NVT}.14.{vkey}", random.randint(0, 200)))             # netVlanStatRxErrors
        recs.append(rec_counter32(f"{NVT}.15.{vkey}", random.randint(0, 100)))             # netVlanStatTxErrors

    return recs


# ─────────────────────────────────────────────────────────────
#  Master generator
# ─────────────────────────────────────────────────────────────

def generate_profile(profile: dict, output_dir: str) -> None:
    records = []

    records += gen_system_mib(profile)
    records += gen_if_mib(profile)
    records += gen_ip_mib(profile)
    records += gen_entity_mib(profile)
    records += gen_f5_system_mib(profile)
    records += gen_ltm_pool(profile)
    records += gen_ltm_pool_member(profile)
    records += gen_ltm_node(profile)
    records += gen_ltm_virtual_server(profile)
    records += gen_ltm_rule(profile)
    records += gen_network_mib(profile)

    # Sort all records by OID (required by snmpsim)
    def oid_key(line: str):
        oid_part = line.split("|")[0]
        try:
            return tuple(int(x) for x in oid_part.split("."))
        except ValueError:
            return (0,)

    records.sort(key=oid_key)

    # De-duplicate (last writer wins per OID — snmpsim requires unique OIDs)
    seen_oids: dict = {}
    for rec_line in records:
        oid_part = rec_line.split("|")[0]
        seen_oids[oid_part] = rec_line

    final = list(seen_oids.values())
    final.sort(key=oid_key)

    outfile = os.path.join(output_dir, f"{profile['name']}.snmprec")
    with open(outfile, "w") as fh:
        fh.write("\n".join(final) + "\n")

    print(f"[INFO] Generated {outfile}  ({len(final)} OID records)", flush=True)


def main():
    parser = argparse.ArgumentParser(description="F5 BIG-IP LTM SNMP data generator")
    parser.add_argument("--output-dir", default="/usr/local/share/snmpsim/data",
                        help="Directory to write .snmprec files")
    parser.add_argument("--profile", choices=["bigip1", "bigip2", "all"], default="all",
                        help="Which device profile to generate (default: all)")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    for profile in BIGIP_PROFILES:
        if args.profile == "all" or args.profile == profile["name"]:
            print(f"[INFO] Generating profile: {profile['name']} ({profile['hostname']})", flush=True)
            generate_profile(profile, args.output_dir)

    print("[INFO] F5 BIG-IP SNMP data generation complete.", flush=True)


if __name__ == "__main__":
    main()
