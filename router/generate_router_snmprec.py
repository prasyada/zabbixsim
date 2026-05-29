#!/usr/bin/env python3
"""
Dynamic Cisco Router SNMP Data Generator
Generates .snmprec files for snmpsim simulating real Cisco IOS-XE / IOS-XR routers.

Covers:
  - System MIB (RFC 1213)
  - IF-MIB  (RFC 2863) — WAN/LAN/Loopback interfaces
  - IP-MIB  — routing table, forwarding
  - OSPF-MIB — adjacencies, LSA counts, area info
  - BGP4-MIB — BGP peers, prefix counts
  - MPLS-MIB — label switching (router2 only)
  - CISCO-PROCESS-MIB  — CPU %
  - CISCO-MEMORY-POOL-MIB — memory
  - CISCO-ENVMON-MIB  — temperature, fans, PSU, voltage
  - ENTITY-MIB — physical inventory
  - CISCO-CDP-MIB — CDP neighbors (switches + other router)
  - CISCO-FLASH-MIB — IOS image
  - SNMP-MIB
  - CISCO-NTP-MIB
  - CISCO-CEF-MIB — CEF switching stats

Routers are neighbored with the existing switches:
  ROUTER-01 (router1):
    - gi0/0/0 → uplink to CORE-SW-01  (192.168.1.10)
    - gi0/0/1 → uplink to DIST-SW-01  (192.168.1.12)
    - gi0/0/2 → WAN / ISP uplink
    - lo0      → 10.0.0.1/32  (router-id)
    - OSPF area 0, BGP AS 65001

  ROUTER-02 (router2):
    - gi0/0/0 → uplink to DIST-SW-01  (192.168.1.12)
    - gi0/0/1 → WAN / ISP uplink
    - gi0/0/2 → inter-router link to ROUTER-01
    - lo0      → 10.0.0.2/32  (router-id)
    - OSPF area 0, BGP AS 65001, MPLS enabled
"""

import argparse
import math
import os
import random
import time

# ─────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────

def rand_serial():
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
    return "".join(random.choices(chars, k=11))

def rand_mac():
    return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))

def hex_str(b: bytes) -> str:
    return "0x" + b.hex().upper()

def mac_bytes(mac_str):
    return bytes(int(x, 16) for x in mac_str.split(":"))

def timeticks(seconds):
    return seconds * 100

def uptime_ticks(days=None):
    if days is None:
        days = random.randint(30, 600)
    return timeticks(days * 86400 + random.randint(0, 86399))

# ─────────────────────────────────────────────
#  SNMP type codes
# ─────────────────────────────────────────────
TYPE_INTEGER        = "2"
TYPE_OCTET_STRING   = "4"
TYPE_OID            = "6"
TYPE_IPADDRESS      = "64"
TYPE_COUNTER32      = "65"
TYPE_GAUGE32        = "66"
TYPE_TIMETICKS      = "67"
TYPE_COUNTER64      = "70"

# ─────────────────────────────────────────────
#  Router device profiles
# ─────────────────────────────────────────────
ROUTER_PROFILES = [
    {
        "name":        "router1",
        "model":       "ISR4451-X/K9",
        "model_descr": "Cisco ISR4451-X Integrated Services Router",
        "ios_version": "16.12.6",
        "ios_full":    "Cisco IOS XE Software, Version 16.12.06, RELEASE SOFTWARE (fc2)",
        "hw_version":  "V02",
        "serial":      rand_serial(),
        "hostname":    "NYC-WAN-RTR-01",
        "location":    "NYC-DC1-Row-A-Rack-02",
        "contact":     "netops@kyndryl.com",
        "mgmt_ip":     "192.168.1.1",
        "loopback_ip": "10.0.0.1",
        "bgp_as":      65001,
        "ospf_rid":    "10.0.0.1",
        "mpls_enabled": False,
        "community":   "public",
        # Interfaces: index → {name, ip, mask, speed, desc, peer}
        "interfaces": [
            {"idx": 1, "name": "GigabitEthernet0/0/0", "ip": "192.168.1.1",  "mask": "255.255.255.0", "speed": 1000000000, "desc": "LAN -> NYC-CORE-SW-01",  "peer_ip": "192.168.1.10", "peer_name": "NYC-CORE-SW-01"},
            {"idx": 2, "name": "GigabitEthernet0/0/1", "ip": "192.168.1.2",  "mask": "255.255.255.0", "speed": 1000000000, "desc": "LAN -> NYC-DIST-SW-01",  "peer_ip": "192.168.1.12", "peer_name": "NYC-DIST-SW-01"},
            {"idx": 3, "name": "GigabitEthernet0/0/2", "ip": "203.0.113.1",  "mask": "255.255.255.252","speed":1000000000, "desc": "WAN -> ISP uplink",       "peer_ip": "203.0.113.2",  "peer_name": "ISP-GW"},
            {"idx": 4, "name": "GigabitEthernet0/0/3", "ip": "10.1.0.1",     "mask": "255.255.255.252","speed":1000000000, "desc": "P2P -> NYC-WAN-RTR-02",   "peer_ip": "10.1.0.2",     "peer_name": "NYC-WAN-RTR-02"},
            {"idx": 5, "name": "Loopback0",             "ip": "10.0.0.1",     "mask": "255.255.255.255","speed":8000000000,"desc": "Router-ID Loopback",      "peer_ip": None,            "peer_name": None},
        ],
        # CDP neighbors (device → interface)
        "cdp_neighbors": [
            {"local_if": "GigabitEthernet0/0/0", "remote_device": "NYC-CORE-SW-01", "remote_if": "GigabitEthernet1/0/1", "remote_ip": "192.168.1.10", "platform": "cisco WS-C3850-48P", "version": "Cisco IOS Software [Fuji], Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M), Version 16.12.5"},
            {"local_if": "GigabitEthernet0/0/1", "remote_device": "NYC-DIST-SW-01", "remote_if": "GigabitEthernet1/0/1", "remote_ip": "192.168.1.12", "platform": "cisco WS-C4500X-16",  "version": "Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch Software Version 03.10.03.E"},
            {"local_if": "GigabitEthernet0/0/3", "remote_device": "NYC-WAN-RTR-02",  "remote_if": "GigabitEthernet0/0/2", "remote_ip": "10.1.0.2",    "platform": "cisco ISR4331/K9",    "version": "Cisco IOS XE Software, Version 16.12.05"},
        ],
        # OSPF neighbors
        "ospf_neighbors": [
            {"router_id": "10.0.0.2", "neighbor_ip": "10.1.0.2",     "if_name": "GigabitEthernet0/0/3", "state": 8},  # full
            {"router_id": "10.0.1.1", "neighbor_ip": "192.168.1.10",  "if_name": "GigabitEthernet0/0/0", "state": 8},
            {"router_id": "10.0.1.3", "neighbor_ip": "192.168.1.12",  "if_name": "GigabitEthernet0/0/1", "state": 8},
        ],
        # BGP peers
        "bgp_peers": [
            {"peer_ip": "10.1.0.2",    "remote_as": 65001, "state": 6, "prefixes_rx": 12, "prefixes_tx": 15},  # iBGP ROUTER-02
            {"peer_ip": "203.0.113.2", "remote_as": 65000, "state": 6, "prefixes_rx": 850, "prefixes_tx": 5},  # eBGP ISP
        ],
    },
    {
        "name":        "router2",
        "model":       "ISR4331/K9",
        "model_descr": "Cisco ISR4331 Integrated Services Router",
        "ios_version": "16.12.5",
        "ios_full":    "Cisco IOS XE Software, Version 16.12.05, RELEASE SOFTWARE (fc4)",
        "hw_version":  "V04",
        "serial":      rand_serial(),
        "hostname":    "NYC-WAN-RTR-02",
        "location":    "NYC-DC1-Row-B-Rack-02",
        "contact":     "netops@kyndryl.com",
        "mgmt_ip":     "192.168.1.2",
        "loopback_ip": "10.0.0.2",
        "bgp_as":      65001,
        "ospf_rid":    "10.0.0.2",
        "mpls_enabled": True,
        "community":   "public",
        "interfaces": [
            {"idx": 1, "name": "GigabitEthernet0/0/0", "ip": "192.168.1.2",  "mask": "255.255.255.0",  "speed": 1000000000, "desc": "LAN -> NYC-DIST-SW-01",  "peer_ip": "192.168.1.12", "peer_name": "NYC-DIST-SW-01"},
            {"idx": 2, "name": "GigabitEthernet0/0/1", "ip": "198.51.100.1", "mask": "255.255.255.252","speed": 1000000000, "desc": "WAN -> ISP-2 uplink",    "peer_ip": "198.51.100.2",  "peer_name": "ISP2-GW"},
            {"idx": 3, "name": "GigabitEthernet0/0/2", "ip": "10.1.0.2",    "mask": "255.255.255.252","speed": 1000000000, "desc": "P2P -> NYC-WAN-RTR-01",   "peer_ip": "10.1.0.1",     "peer_name": "NYC-WAN-RTR-01"},
            {"idx": 4, "name": "Loopback0",             "ip": "10.0.0.2",    "mask": "255.255.255.255","speed": 8000000000,"desc": "Router-ID Loopback",      "peer_ip": None,            "peer_name": None},
        ],
        "cdp_neighbors": [
            {"local_if": "GigabitEthernet0/0/0", "remote_device": "NYC-DIST-SW-01", "remote_if": "GigabitEthernet1/0/2", "remote_ip": "192.168.1.12", "platform": "cisco WS-C4500X-16",  "version": "Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch Software Version 03.10.03.E"},
            {"local_if": "GigabitEthernet0/0/2", "remote_device": "NYC-WAN-RTR-01",  "remote_if": "GigabitEthernet0/0/3", "remote_ip": "10.1.0.1",    "platform": "cisco ISR4451-X/K9",  "version": "Cisco IOS XE Software, Version 16.12.06"},
        ],
        "ospf_neighbors": [
            {"router_id": "10.0.0.1", "neighbor_ip": "10.1.0.1",    "if_name": "GigabitEthernet0/0/2", "state": 8},
            {"router_id": "10.0.1.3", "neighbor_ip": "192.168.1.12", "if_name": "GigabitEthernet0/0/0", "state": 8},
        ],
        "bgp_peers": [
            {"peer_ip": "10.1.0.1",    "remote_as": 65001, "state": 6, "prefixes_rx": 15,  "prefixes_tx": 12},  # iBGP ROUTER-01
            {"peer_ip": "198.51.100.2","remote_as": 64999, "state": 6, "prefixes_rx": 320, "prefixes_tx": 5},   # eBGP ISP-2
        ],
    },
]


# ─────────────────────────────────────────────
#  Record builders
# ─────────────────────────────────────────────
def rec(oid, type_code, value):
    return f"{oid}|{type_code}|{value}"

def rec_str(oid, value):   return rec(oid, TYPE_OCTET_STRING, value)
def rec_int(oid, value):   return rec(oid, TYPE_INTEGER, str(value))
def rec_oid(oid, value):   return rec(oid, TYPE_OID, value)
def rec_ip(oid, value):    return rec(oid, TYPE_IPADDRESS, value)
def rec_ticks(oid, value): return rec(oid, TYPE_TIMETICKS, str(value))
def rec_c32(oid, value):   return rec(oid, TYPE_COUNTER32, str(value))
def rec_g32(oid, value):   return rec(oid, TYPE_GAUGE32, str(value))
def rec_c64(oid, value):   return rec(oid, TYPE_COUNTER64, str(value))

# ─────────────────────────────────────────────
#  Dynamic (numeric variation) builders
# ─────────────────────────────────────────────
def _numeric(oid, type_code, initial, **kw):
    args = {"initial": initial}
    args.update(kw)
    args_str = ",".join(f"{k}={v}" for k, v in args.items())
    return f"{oid}|{type_code}:numeric|{args_str}"

def dyn_timeticks(oid, initial):
    return _numeric(oid, TYPE_TIMETICKS, initial,
                    min=0, max=4294967295, offset=100, cumulative=1, wrap=1)

def dyn_counter32(oid, initial, rate=1000):
    return _numeric(oid, TYPE_COUNTER32, initial,
                    min=0, max=4294967295, offset=rate, cumulative=1, wrap=1)

def dyn_counter64(oid, initial, rate=5000):
    return _numeric(oid, TYPE_COUNTER64, initial,
                    min=0, max=18446744073709551615, offset=rate, cumulative=1, wrap=1)

def dyn_gauge_sin(oid, initial, midpoint, amplitude, period_s=60, noise=0):
    rate = round(2 * math.pi / period_s, 6)
    lo   = max(0, midpoint - amplitude)
    hi   = midpoint + amplitude
    args = dict(function="sin", scale=amplitude, offset=0,
                rate=rate, min=lo, max=hi)
    if noise:
        args["deviation"] = noise
    return _numeric(oid, TYPE_GAUGE32, midpoint, **args)

def dyn_integer_sin(oid, initial, midpoint, amplitude, period_s=120, noise=0):
    rate = round(2 * math.pi / period_s, 6)
    args = dict(function="sin", scale=amplitude, offset=0,
                rate=rate, min=midpoint - amplitude, max=midpoint + amplitude)
    if noise:
        args["deviation"] = noise
    return _numeric(oid, TYPE_INTEGER, midpoint, **args)


# ─────────────────────────────────────────────
#  MIB generators
# ─────────────────────────────────────────────

def gen_system_mib(p, lines):
    """1.3.6.1.2.1.1  — System MIB"""
    uptime = uptime_ticks()
    # hrSystemUptime (.25.1.1.0) must be >= sysUpTime — OS boots before SNMP agent starts
    hw_uptime = uptime + timeticks(random.randint(60, 300))
    oid_base = "1.3.6.1.2.1.1"
    sys_descr = (
        f"Cisco IOS XE Software, Version {p['ios_version']}, "
        f"RELEASE SOFTWARE (fc2) Technical Support: http://www.cisco.com/techsupport "
        f"Compiled by {p['model']}"
    )
    lines += [
        rec_str(f"{oid_base}.1.0", sys_descr),
        rec_oid(f"{oid_base}.2.0", "1.3.6.1.4.1.9.1.1861"),   # ciscoISR4451
        dyn_timeticks(f"{oid_base}.3.0", uptime),
        rec_str(f"{oid_base}.4.0", p["contact"]),
        rec_str(f"{oid_base}.5.0", p["hostname"]),
        rec_str(f"{oid_base}.6.0", p["location"]),
        rec_int(f"{oid_base}.7.0", 78),  # routing + ospf + bgp
    ]
    # HOST-RESOURCES-MIB — hrSystemUptime (hardware uptime, slightly ahead of sysUpTime)
    lines += [
        dyn_timeticks("1.3.6.1.2.1.25.1.1.0", hw_uptime),   # hrSystemUptime
    ]


def gen_interfaces_mib(p, lines):
    """1.3.6.1.2.1.2 and 1.3.6.1.2.1.31 — IF-MIB"""
    ifaces = p["interfaces"]
    num_ifaces = len(ifaces)

    # ifNumber
    lines.append(rec_int("1.3.6.1.2.1.2.1.0", num_ifaces))

    for iface in ifaces:
        i   = iface["idx"]
        spd = iface["speed"]
        is_lo = "Loopback" in iface["name"]
        is_wan = "WAN" in iface["desc"] or "ISP" in iface["desc"]

        # Traffic rates (bytes/sec) — WAN interfaces busier
        if is_lo:
            tx_rate, rx_rate = 100, 100
        elif is_wan:
            tx_rate = random.randint(500_000, 5_000_000)
            rx_rate = random.randint(200_000, 3_000_000)
        else:
            tx_rate = random.randint(50_000, 500_000)
            rx_rate = random.randint(50_000, 500_000)

        mac = rand_mac()
        mac_b = mac_bytes(mac)
        init_in  = random.randint(10_000_000, 4_000_000_000)
        init_out = random.randint(10_000_000, 4_000_000_000)
        init_hc_in  = random.randint(100_000_000, 9_000_000_000_000)
        init_hc_out = random.randint(100_000_000, 9_000_000_000_000)

        b = "1.3.6.1.2.1.2.2.1"
        lines += [
            rec_int(f"{b}.1.{i}",  i),
            rec_str(f"{b}.2.{i}",  iface["name"]),
            rec_int(f"{b}.3.{i}",  24 if is_lo else 6),   # 24=softwareLoopback / 6=ethernet
            rec_int(f"{b}.4.{i}",  65535 if is_lo else 1500),
            rec_g32(f"{b}.5.{i}",  min(spd, 4294967295)),
            rec_str(f"{b}.6.{i}",  hex_str(b"\x00" * 6) if is_lo else hex_str(mac_b)),
            rec_int(f"{b}.7.{i}",  1),  # up
            rec_int(f"{b}.8.{i}",  1),  # up
            rec_int(f"{b}.9.{i}",  1),
            dyn_counter32(f"{b}.10.{i}", init_in,   rx_rate),
            rec_c32(f"{b}.11.{i}", 0),
            rec_c32(f"{b}.12.{i}", 0),
            rec_c32(f"{b}.13.{i}", random.randint(0, 50)),
            rec_c32(f"{b}.14.{i}", random.randint(0, 5)),
            rec_c32(f"{b}.15.{i}", 0),
            rec_c32(f"{b}.16.{i}", 0),
            dyn_counter32(f"{b}.17.{i}", init_out,  tx_rate),
            rec_c32(f"{b}.18.{i}", 0),
            rec_c32(f"{b}.19.{i}", 0),
            rec_c32(f"{b}.20.{i}", random.randint(0, 20)),
            rec_c32(f"{b}.21.{i}", random.randint(0, 5)),
        ]

        # IF-MIB extended (1.3.6.1.2.1.31.1.1.1)
        e = "1.3.6.1.2.1.31.1.1.1"
        lines += [
            rec_str(f"{e}.1.{i}",  iface["name"]),
            dyn_counter64(f"{e}.6.{i}",  init_hc_in,  rx_rate * 2),
            dyn_counter64(f"{e}.10.{i}", init_hc_out, tx_rate * 2),
            rec_g32(f"{e}.15.{i}", spd // 1_000_000),   # ifHighSpeed in Mbps
            rec_int(f"{e}.16.{i}", 0),                   # ifPromiscuousMode (off)
            rec_int(f"{e}.17.{i}", 1),                   # ifConnectorPresent
            rec_str(f"{e}.18.{i}", iface["desc"]),       # ifAlias
        ]


def gen_ip_mib(p, lines):
    """1.3.6.1.2.1.4 — IP-MIB"""
    b = "1.3.6.1.2.1.4"
    lines += [
        rec_int(f"{b}.1.0",  1),    # ipForwarding = forwarding(1)
        rec_int(f"{b}.2.0",  64),   # ipDefaultTTL
        dyn_counter32(f"{b}.3.0",  random.randint(1_000_000, 100_000_000), 800),   # ipInReceives
        rec_c32(f"{b}.4.0",  0),
        rec_c32(f"{b}.5.0",  random.randint(0, 100)),
        dyn_counter32(f"{b}.6.0",  random.randint(500_000, 50_000_000), 600),     # ipInDelivers
        dyn_counter32(f"{b}.10.0", random.randint(500_000, 50_000_000), 700),     # ipOutRequests
        rec_c32(f"{b}.11.0", 0),
        rec_c32(f"{b}.12.0", 0),
        dyn_counter32(f"{b}.14.0", random.randint(100_000, 10_000_000), 200),     # ipReasmReqds
        dyn_counter32(f"{b}.17.0", random.randint(200_000, 20_000_000), 300),     # ipFragCreates
    ]
    # ipAddrTable — one row per interface with an IP
    a = "1.3.6.1.2.1.4.20.1"
    for iface in p["interfaces"]:
        ip = iface["ip"]
        lines += [
            rec_ip(f"{a}.1.{ip}",  ip),
            rec_int(f"{a}.2.{ip}", iface["idx"]),
            rec_ip(f"{a}.3.{ip}",  iface["mask"]),
            rec_int(f"{a}.4.{ip}", 1),
            rec_int(f"{a}.5.{ip}", 65535 if "Loopback" in iface["name"] else 1500),
        ]


def gen_snmp_mib(p, lines):
    """1.3.6.1.2.1.11 — SNMP-MIB"""
    b = "1.3.6.1.2.1.11"
    lines += [
        dyn_counter32(f"{b}.1.0",  random.randint(10000, 5000000), 5),
        dyn_counter32(f"{b}.2.0",  random.randint(0, 100), 0),
        dyn_counter32(f"{b}.3.0",  random.randint(0, 50), 0),
        dyn_counter32(f"{b}.4.0",  random.randint(0, 50), 0),
        dyn_counter32(f"{b}.5.0",  random.randint(0, 10), 0),
        dyn_counter32(f"{b}.6.0",  random.randint(10000, 5000000), 5),
        dyn_counter32(f"{b}.28.0", random.randint(0, 1000), 1),
        dyn_counter32(f"{b}.29.0", random.randint(0, 1000), 1),
        dyn_counter32(f"{b}.30.0", random.randint(0, 500), 1),
    ]


def gen_cpu_mib(p, lines):
    """1.3.6.1.4.1.9.9.109 — CISCO-PROCESS-MIB (CPU)"""
    b = "1.3.6.1.4.1.9.9.109.1.1.1.1"
    cpu_mid = random.randint(18, 28)  # routers typically 15–35%
    lines += [
        dyn_gauge_sin(f"{b}.2.1",  cpu_mid + 5, cpu_mid + 5, 8,  period_s=10,  noise=2),  # 5s
        dyn_gauge_sin(f"{b}.3.1",  cpu_mid,     cpu_mid,     5,  period_s=60,  noise=1),  # 1min
        dyn_gauge_sin(f"{b}.4.1",  cpu_mid - 2, cpu_mid - 2, 3,  period_s=300, noise=1),  # 5min
        dyn_gauge_sin(f"{b}.5.1",  cpu_mid - 2, cpu_mid - 2, 3,  period_s=300, noise=1),  # 5minRev (cpmCPUTotal5minRev)
        dyn_gauge_sin(f"{b}.8.1",  cpu_mid - 2, cpu_mid - 2, 3,  period_s=300, noise=1),  # 5minRevHW (cpmCPUTotal5minRevHW — Zabbix walk)
    ]


def gen_memory_mib(p, lines):
    """1.3.6.1.4.1.9.9.48 — CISCO-MEMORY-POOL-MIB
    Values in bytes; must stay within Gauge32 max (4,294,967,295).
    Using 2 GB total so all values fit safely.
    """
    b = "1.3.6.1.4.1.9.9.48.1.1.1"
    total_mem   = 2048 * 1024 * 1024   # 2 GB  (fits in Gauge32)
    free_mid    = total_mem // 2        # ~1 GB free
    free_amp    = total_mem // 8        # ±256 MB swing
    used_mid    = total_mem - free_mid

    lines += [
        rec_int(f"{b}.1.1",  1),
        rec_str(f"{b}.2.1",  "Processor"),
        rec_int(f"{b}.3.1",  1),
        dyn_gauge_sin(f"{b}.4.1", used_mid, used_mid, free_amp // 2, period_s=90, noise=0),  # ciscoMemoryPoolUsed
        dyn_gauge_sin(f"{b}.5.1", free_mid, free_mid, free_amp,      period_s=90, noise=0),  # ciscoMemoryPoolFree
        dyn_gauge_sin(f"{b}.6.1", free_mid - 32*1024*1024, free_mid - 32*1024*1024, free_amp // 4, period_s=300),  # ciscoMemoryPoolLargestFree
    ]


def gen_envmon_mib(p, lines):
    """1.3.6.1.4.1.9.9.13 — CISCO-ENVMON-MIB"""
    b = "1.3.6.1.4.1.9.9.13.1"
    # Temperature sensors
    temps = [
        ("CPU Temperature",    55, 8),
        ("Inlet Temperature",  32, 4),
        ("Outlet Temperature", 40, 5),
    ]
    for i, (name, mid, amp) in enumerate(temps, 1):
        lines += [
            rec_str(f"{b}.3.1.2.{i}", name),
            dyn_integer_sin(f"{b}.3.1.3.{i}", mid, mid, amp, period_s=180, noise=1),
            rec_int(f"{b}.3.1.4.{i}", 75),   # threshold
            rec_int(f"{b}.3.1.6.{i}", 1),    # ciscoEnvMonTemperatureState: normal (Zabbix walk uses col 6)
        ]
    # Fan entries
    fans = ["Fan 0/0", "Fan 0/1"]
    for i, fname in enumerate(fans, 1):
        lines += [
            rec_str(f"{b}.4.1.2.{i}", fname),
            rec_int(f"{b}.4.1.3.{i}", 1),  # normal
        ]
    # PSU entries
    psus = ["PSU0", "PSU1"]
    for i, pname in enumerate(psus, 1):
        lines += [
            rec_str(f"{b}.5.1.2.{i}", pname),
            rec_int(f"{b}.5.1.3.{i}", 1),  # normal
        ]
    # Voltage sensors
    voltages = [
        ("+5V",   5000, 200),
        ("+3.3V", 3300, 100),
        ("+12V", 12000, 400),
    ]
    for i, (vname, mid, amp) in enumerate(voltages, 1):
        lines += [
            rec_str(f"{b}.2.1.2.{i}", vname),
            dyn_integer_sin(f"{b}.2.1.3.{i}", mid, mid, amp, period_s=300, noise=20),
            rec_int(f"{b}.2.1.4.{i}", mid + amp + 100),
            rec_int(f"{b}.2.1.5.{i}", mid - amp - 100),
            rec_int(f"{b}.2.1.6.{i}", 1),  # normal
        ]


def gen_entity_mib(p, lines):
    """1.3.6.1.2.1.47 — ENTITY-MIB (physical inventory)"""
    b = "1.3.6.1.2.1.47.1.1.1.1"
    components = [
        (1, "Chassis",   p["model"],        p["serial"],    3),  # chassis
        (2, "CPU",       "NIM-VAB-A",       rand_serial(),  9),  # module
        (3, "NIM slot0", "NIM-2T",          rand_serial(),  9),
        (4, "PSU0",      "PWR-4450-AC",     rand_serial(),  6),  # powerSupply
        (5, "PSU1",      "PWR-4450-AC",     rand_serial(),  6),
        (6, "Fan Tray",  "FAN-T1",          rand_serial(),  7),  # fan
    ]
    for idx, descr, model, serial, cls in components:
        lines += [
            rec_str(f"{b}.2.{idx}",  descr),
            rec_int(f"{b}.4.{idx}",  1),
            rec_str(f"{b}.5.{idx}",  "" if idx == 1 else str(idx)),
            rec_str(f"{b}.7.{idx}",  p["hw_version"] if idx == 1 else "V01"),
            rec_str(f"{b}.8.{idx}",  p["ios_version"] if idx <= 2 else ""),
            rec_str(f"{b}.9.{idx}",  p["serial"] if idx == 1 else serial),
            rec_str(f"{b}.10.{idx}", model),
            rec_str(f"{b}.11.{idx}", p["serial"] if idx == 1 else serial),  # entPhysicalSerialNum → system.hw.serialnumber
            rec_str(f"{b}.13.{idx}", model),                                 # entPhysicalModelName → system.hw.model
            rec_int(f"{b}.15.{idx}", cls),
        ]


def gen_ospf_mib(p, lines):
    """1.3.6.1.2.1.14 — OSPF-MIB"""
    b = "1.3.6.1.2.1.14"
    rid = p["ospf_rid"]
    lines += [
        rec_ip(f"{b}.1.1.0",  rid),           # ospfRouterId
        rec_int(f"{b}.1.2.0", 1),             # ospfAdminStat = enabled
        rec_int(f"{b}.1.3.0", 2),             # ospfVersionNumber = version2
        rec_int(f"{b}.1.4.0", 1),             # ospfAreaBdrRtrStatus
        rec_int(f"{b}.1.5.0", 1),             # ospfASBdrRtrStatus
        dyn_counter32(f"{b}.1.12.0", random.randint(100, 10000), 1),    # ospfOriginateNewLsas
        dyn_counter32(f"{b}.1.13.0", random.randint(1000, 50000), 3),   # ospfRxNewLsas
    ]

    # ospfAreaTable — area 0
    a = "1.3.6.1.2.1.14.2.1"
    lines += [
        rec_ip(f"{a}.1.0.0.0.0",  "0.0.0.0"),
        rec_int(f"{a}.2.0.0.0.0", 0),
        dyn_counter32(f"{a}.7.0.0.0.0", random.randint(10, 500), 1),    # spfRuns
        rec_int(f"{a}.8.0.0.0.0",  random.randint(5, 30)),              # areaBdrRtrCount
        rec_int(f"{a}.9.0.0.0.0",  random.randint(2, 10)),              # asBdrRtrCount
        rec_int(f"{a}.10.0.0.0.0", len(p["ospf_neighbors"]) * 3 + 5),  # lsaCount
    ]

    # ospfNbrTable — one row per neighbor
    nb = "1.3.6.1.2.1.14.10.1"
    for idx, nbr in enumerate(p["ospf_neighbors"], 1):
        ip = nbr["neighbor_ip"]
        rid_n = nbr["router_id"]
        lines += [
            rec_ip(f"{nb}.1.{ip}.0",  ip),
            rec_int(f"{nb}.2.{ip}.0", 0),
            rec_ip(f"{nb}.3.{ip}.0",  rid_n),
            rec_int(f"{nb}.4.{ip}.0", nbr["state"]),  # 8=full
            dyn_counter32(f"{nb}.5.{ip}.0", random.randint(0, 50), 0),
            dyn_counter32(f"{nb}.7.{ip}.0", random.randint(100, 5000), 1),
        ]

    # ospfIfTable — one row per interface
    ni = "1.3.6.1.2.1.14.7.1"
    for iface in p["interfaces"]:
        if "Loopback" in iface["name"]:
            continue
        ip = iface["ip"]
        lines += [
            rec_ip(f"{ni}.1.{ip}.0",  ip),
            rec_int(f"{ni}.2.{ip}.0", 0),
            rec_str(f"{ni}.3.{ip}.0", iface["name"]),
            rec_int(f"{ni}.4.{ip}.0", 1),   # ospfIfAdminStat enabled
            rec_int(f"{ni}.5.{ip}.0", 2),   # ospfIfAreaId
            rec_int(f"{ni}.7.{ip}.0", 1),   # ospfIfType broadcast
            rec_int(f"{ni}.9.{ip}.0", 10),  # ospfIfHelloInterval
            rec_int(f"{ni}.10.{ip}.0",40),  # ospfIfRtrDeadInterval
            dyn_counter32(f"{ni}.14.{ip}.0", random.randint(0, 1000), 1),
        ]


def gen_bgp_mib(p, lines):
    """1.3.6.1.2.1.15 — BGP4-MIB"""
    b = "1.3.6.1.2.1.15"
    lines += [
        rec_ip(f"{b}.4.0",  p["loopback_ip"]),   # bgpIdentifier
        rec_int(f"{b}.2.0", p["bgp_as"]),         # bgpLocalAs
    ]

    # bgpPeerTable
    pt = "1.3.6.1.2.1.15.3.1"
    for peer in p["bgp_peers"]:
        pip = peer["peer_ip"]
        lines += [
            rec_int(f"{pt}.1.{pip}",  peer["state"]),     # bgpPeerState (6=established)
            rec_int(f"{pt}.2.{pip}",  1),                  # bgpPeerAdminStatus
            rec_int(f"{pt}.3.{pip}",  4),                  # bgpPeerNegotiatedVersion
            rec_ip( f"{pt}.5.{pip}",  p["loopback_ip"]),  # bgpPeerLocalAddr
            rec_int(f"{pt}.6.{pip}",  179),                # bgpPeerLocalPort
            rec_ip( f"{pt}.7.{pip}",  pip),                # bgpPeerRemoteAddr
            rec_int(f"{pt}.8.{pip}",  179),                # bgpPeerRemotePort
            rec_int(f"{pt}.9.{pip}",  peer["remote_as"]), # bgpPeerRemoteAs
            dyn_counter32(f"{pt}.10.{pip}", random.randint(1000, 100000), 1),  # InUpdates
            dyn_counter32(f"{pt}.11.{pip}", random.randint(1000, 100000), 1),  # OutUpdates
            dyn_counter32(f"{pt}.12.{pip}", random.randint(10000, 1000000), 5),# InTotalMessages
            dyn_counter32(f"{pt}.13.{pip}", random.randint(10000, 1000000), 5),# OutTotalMessages
            rec_int(f"{pt}.16.{pip}", peer["prefixes_rx"]),  # bgpPeerInPrefixes
        ]


def gen_mpls_mib(p, lines):
    """1.3.6.1.2.1.10.166 — MPLS-LSR-MIB (router2 only)"""
    if not p.get("mpls_enabled"):
        return
    b = "1.3.6.1.2.1.10.166.1"
    lines += [
        rec_int(f"{b}.1.1.0", 1),   # mplsInterfaceConfCount
        rec_int(f"{b}.1.2.0", 1),   # mplsInterfaceUpCount
        rec_g32(f"{b}.2.1.0", 20),  # mplsInSegmentTableLastChanged
        rec_g32(f"{b}.3.1.0", 20),  # mplsOutSegmentTableLastChanged
    ]
    # mplsXCTable — 3 simulated label swaps
    xc = "1.3.6.1.2.1.10.166.1.7.1"
    for i in range(1, 4):
        label_in  = 100 + i * 16
        label_out = 200 + i * 16
        lines += [
            rec_int(f"{xc}.2.{i}", label_in),
            rec_int(f"{xc}.5.{i}", label_out),
            rec_int(f"{xc}.7.{i}", 1),   # active
            dyn_counter64(f"{xc}.8.{i}", random.randint(10000, 9999999), 500),
        ]


def gen_cef_mib(p, lines):
    """1.3.6.1.4.1.9.9.492 — CISCO-CEF-MIB (switching stats)"""
    b = "1.3.6.1.4.1.9.9.492.1"
    lines += [
        rec_int(f"{b}.1.1.0", 1),   # cefSwitchingEnabled
        dyn_counter64(f"{b}.2.1.1.1.4.1", random.randint(10_000_000, 9_000_000_000), 50000),  # cefPktSwitched
        dyn_counter64(f"{b}.2.1.1.1.5.1", random.randint(10_000_000, 9_000_000_000), 50000),  # cefByteSwitched
    ]


def gen_cdp_mib(p, lines):
    """1.3.6.1.4.1.9.9.23 — CISCO-CDP-MIB"""
    b = "1.3.6.1.4.1.9.9.23.1"
    # cdpGlobal
    lines += [
        rec_int(f"{b}.1.1.0", 1),    # cdpRun
        rec_int(f"{b}.1.2.0", 60),   # cdpMessageInterval
        rec_int(f"{b}.1.3.0", 180),  # cdpHoldTime
    ]
    # cdpCacheTable — one row per neighbor
    ct = "1.3.6.1.4.1.9.9.23.1.2.1.1"
    for idx, nbr in enumerate(p["cdp_neighbors"], 1):
        if_idx = next((i["idx"] for i in p["interfaces"] if i["name"] == nbr["local_if"]), idx)
        lines += [
            rec_str(f"{ct}.6.{if_idx}.{idx}",   nbr["remote_device"]),
            rec_str(f"{ct}.7.{if_idx}.{idx}",   nbr["remote_if"]),
            rec_ip( f"{ct}.4.{if_idx}.{idx}",   nbr["remote_ip"]),
            rec_str(f"{ct}.8.{if_idx}.{idx}",   nbr["platform"]),
            rec_str(f"{ct}.10.{if_idx}.{idx}",  nbr["version"]),
            rec_int(f"{ct}.11.{if_idx}.{idx}",  64),   # capabilities: Router(0x40)
            rec_str(f"{ct}.17.{if_idx}.{idx}",  nbr["local_if"]),
        ]


def gen_ntp_mib(p, lines):
    """1.3.6.1.4.1.9.9.168 — CISCO-NTP-MIB"""
    b = "1.3.6.1.4.1.9.9.168.1.1"
    lines += [
        rec_int(f"{b}.1.0",  1),    # cntpSysSrvStatus = sync
        rec_str(f"{b}.2.0",  "192.168.1.1"),  # cntpSysRefId
        rec_int(f"{b}.3.0",  3),    # cntpSysStratum
        rec_int(f"{b}.4.0",  6),    # cntpSysPrecision
        rec_int(f"{b}.6.0",  1),    # cntpSysLeap = noWarning
    ]


def gen_flash_mib(p, lines):
    """1.3.6.1.4.1.9.9.10 — CISCO-FLASH-MIB"""
    b = "1.3.6.1.4.1.9.9.10.1.1"
    lines += [
        rec_int(f"{b}.1.1.1",  1),
        rec_str(f"{b}.1.1.2",  "bootflash:"),
        rec_g32(f"{b}.1.1.3",  8388608),    # 8 GB total in KB
        rec_g32(f"{b}.1.1.4",  4500000),    # available KB
        rec_str(f"{b}.2.1.3.1.1", f"isr4400-universalk9.{p['ios_version']}.SPA.bin"),
    ]


# ─────────────────────────────────────────────
#  Top-level generator
# ─────────────────────────────────────────────

def generate_router_snmprec(profile: dict, output_dir: str):
    random.seed(profile["name"])
    lines = []

    gen_system_mib(profile, lines)
    gen_interfaces_mib(profile, lines)
    gen_ip_mib(profile, lines)
    gen_snmp_mib(profile, lines)
    gen_cpu_mib(profile, lines)
    gen_memory_mib(profile, lines)
    gen_envmon_mib(profile, lines)
    gen_entity_mib(profile, lines)
    gen_ospf_mib(profile, lines)
    gen_bgp_mib(profile, lines)
    gen_mpls_mib(profile, lines)
    gen_cef_mib(profile, lines)
    gen_cdp_mib(profile, lines)
    gen_ntp_mib(profile, lines)
    gen_flash_mib(profile, lines)

    # Sort by OID numerically
    def oid_key(line):
        try:
            oid_part = line.split("|")[0]
            return tuple(int(x) for x in oid_part.split(".") if x)
        except Exception:
            return (999,)

    lines.sort(key=oid_key)

    os.makedirs(output_dir, exist_ok=True)
    out_path = os.path.join(output_dir, f"{profile['name']}.snmprec")
    with open(out_path, "w") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[OK] Written {len(lines)} OIDs → {out_path}  "
          f"({profile['hostname']} / {profile['model']})")


def main():
    parser = argparse.ArgumentParser(description="Generate Cisco Router SNMP data")
    parser.add_argument("--output-dir", default="./snmp_data",
                        help="Directory to write .snmprec files")
    parser.add_argument("--profile",    default=None,
                        help="Generate only this profile name (router1 or router2)")
    args = parser.parse_args()

    profiles = ROUTER_PROFILES
    if args.profile:
        profiles = [p for p in ROUTER_PROFILES if p["name"] == args.profile]
        if not profiles:
            print(f"[ERROR] Profile '{args.profile}' not found.")
            raise SystemExit(1)

    for profile in profiles:
        generate_router_snmprec(profile, args.output_dir)


if __name__ == "__main__":
    main()
