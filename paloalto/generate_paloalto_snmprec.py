#!/usr/bin/env python3
"""
Palo Alto Networks NGFW SNMP Data Generator
Generates .snmprec files for snmpsim simulating PAN-OS Next-Generation Firewalls.

Covers:
  - System MIB (SNMPv2-MIB)
  - IF-MIB (RFC 2863) + ifXTable
  - IP-MIB (RFC 1213)
  - ENTITY-MIB (RFC 2737)
  - PANW-COMMON-MIB (1.3.6.1.4.1.25461.2.1.2)
      panSys*      — CPU, memory, sessions, disk, HA
      panGP*       — GlobalProtect gateway stats
      panVsys*     — Virtual system resource stats
  - OSPF-MIB / BGP4-MIB (PAN-OS supports dynamic routing)

Profiles:
  paloalto1 — PA-3220 (PA-NGFW-01, 172.28.0.48) — Active HA pair
  paloalto2 — PA-3260 (PA-NGFW-02, 172.28.0.49) — Passive HA pair

Network integration:
  PA-NGFW-01: ethernet1/1→ISP (203.0.113.40/30), ethernet1/2→Trust (10.0.40.0/24)
              ethernet1/3→DMZ (10.0.50.0/24), mgmt→192.168.1.48
  PA-NGFW-02: ethernet1/1→ISP2 (203.0.113.50/30), HA pair backup for NGFW-01

PAN-OS Enterprise MIB OID root: 1.3.6.1.4.1.25461
  panCommonMib:    1.3.6.1.4.1.25461.2.1
  panSys:          1.3.6.1.4.1.25461.2.1.2.1
  panSession:      1.3.6.1.4.1.25461.2.1.2.3
  panGlobalProtect:1.3.6.1.4.1.25461.2.1.2.5
  panVsys:         1.3.6.1.4.1.25461.2.1.2.14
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
    prefix = random.choice(["PA3220", "PA3260"])
    suffix = "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", k=8))
    return f"{prefix}{suffix}"

def rand_mac():
    return ":".join(f"{random.randint(0, 255):02x}" for _ in range(6))

def hex_str(b: bytes) -> str:
    return "0x" + b.hex().upper()

def mac_bytes(mac_str):
    return bytes(int(x, 16) for x in mac_str.split(":"))

def timeticks(seconds):
    return seconds * 100

def uptime_ticks(days=None):
    if days is None:
        days = random.randint(10, 300)
    return timeticks(days * 86400 + random.randint(0, 86399))

def rand_counter32():
    return random.randint(100_000, 2_000_000_000)

def rand_counter64():
    return random.randint(1_000_000, 9_999_999_999_999)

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

def rec(oid, tc, value):   return f"{oid}|{tc}|{value}"
def rec_str(oid, v):       return rec(oid, TYPE_OCTET_STRING, v)
def rec_int(oid, v):       return rec(oid, TYPE_INTEGER, str(v))
def rec_oid(oid, v):       return rec(oid, TYPE_OID, v)
def rec_ip(oid, v):        return rec(oid, TYPE_IPADDRESS, v)
def rec_ticks(oid, v):     return rec(oid, TYPE_TIMETICKS, str(v))
def rec_c32(oid, v):       return rec(oid, TYPE_COUNTER32, str(v))
def rec_g32(oid, v):       return rec(oid, TYPE_GAUGE32, str(v))
def rec_c64(oid, v):       return rec(oid, TYPE_COUNTER64, str(v))

# ─────────────────────────────────────────────
#  Dynamic (numeric variation) builders
# ─────────────────────────────────────────────
def _numeric(oid, tc, initial, **kw):
    args = {"initial": initial}
    args.update(kw)
    return f"{oid}|{tc}:numeric|" + ",".join(f"{k}={v}" for k, v in args.items())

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
#  Device profiles
# ─────────────────────────────────────────────
PALOALTO_PROFILES = [
    {
        "name":         "paloalto1",
        "model":        "PA-3220",
        "model_descr":  "Palo Alto Networks PA-3220 series firewall PAN-OS 11.1.2",
        "panos_ver":    "11.1.2",
        "serial":       rand_serial(),
        "hostname":     "NYC-PA-FW-01",
        "location":     "NYC-DC1-Row-A-Rack-06",
        "contact":      "secops@kyndryl.com",
        "mgmt_ip":      "192.168.1.48",
        # sysObjectID: 1.3.6.1.4.1.25461.1.1.3  (PA-3220)
        "sys_oid":      "1.3.6.1.4.1.25461.1.1.3",
        "ha_state":     1,    # 1=active
        "ha_mode":      2,    # 2=active-passive
        "vsys_count":   2,
        "cpu_count":    4,               # PA-3220 has 4 CPUs
        "mem_total_kb": 8 * 1024 * 1024, # PA-3220 8 GB RAM
        "interfaces": [
            {"name": "ethernet1/1", "idx": 1, "ip": "203.0.113.40", "mask": "255.255.255.252", "speed": 1000,  "type": "WAN",  "zone": "untrust"},
            {"name": "ethernet1/2", "idx": 2, "ip": "10.0.40.1",    "mask": "255.255.255.0",   "speed": 1000,  "type": "LAN",  "zone": "trust"},
            {"name": "ethernet1/3", "idx": 3, "ip": "10.0.50.1",    "mask": "255.255.255.0",   "speed": 1000,  "type": "DMZ",  "zone": "dmz"},
            {"name": "ethernet1/4", "idx": 4, "ip": "169.254.1.1",  "mask": "255.255.255.252", "speed": 10000, "type": "HA",   "zone": "ha"},
            {"name": "mgmt",        "idx": 5, "ip": "192.168.1.48", "mask": "255.255.255.0",   "speed": 1000,  "type": "MGMT", "zone": "mgmt"},
        ],
        "gp_gateways": [
            {"name": "GP-Gateway-Primary",  "idx": 1, "connected": random.randint(20, 150)},
            {"name": "GP-Gateway-External", "idx": 2, "connected": random.randint(5, 50)},
        ],
        "security_policies": [
            {"id": 1, "name": "Trust-to-Untrust",  "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 2, "name": "DMZ-to-Untrust",    "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 3, "name": "Trust-to-DMZ",      "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 4, "name": "Intrazone-Trust",    "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 5, "name": "Deny-All",           "hits": rand_counter32(), "bytes": rand_counter32()},
        ],
        "ospf_neighbors": [
            {"neighbor_ip": "10.0.40.10", "router_id": "10.0.0.2", "state": 8},
        ],
        "bgp_peers": [
            {"peer_ip": "203.0.113.41", "local_as": 65100, "remote_as": 65200, "state": 6},
        ],
    },
    {
        "name":         "paloalto2",
        "model":        "PA-3260",
        "model_descr":  "Palo Alto Networks PA-3260 series firewall PAN-OS 11.1.2",
        "panos_ver":    "11.1.2",
        "serial":       rand_serial(),
        "hostname":     "NYC-PA-FW-02",
        "location":     "NYC-DC1-Row-B-Rack-06",
        "contact":      "secops@kyndryl.com",
        "mgmt_ip":      "192.168.1.49",
        # sysObjectID: 1.3.6.1.4.1.25461.1.1.8  (PA-3260)
        "sys_oid":      "1.3.6.1.4.1.25461.1.1.8",
        "ha_state":     2,    # 2=passive
        "ha_mode":      2,    # 2=active-passive
        "vsys_count":   2,
        "cpu_count":    8,                # PA-3260 has 8 CPUs
        "mem_total_kb": 16 * 1024 * 1024, # PA-3260 16 GB RAM
        "interfaces": [
            {"name": "ethernet1/1", "idx": 1, "ip": "203.0.113.50", "mask": "255.255.255.252", "speed": 1000,  "type": "WAN",  "zone": "untrust"},
            {"name": "ethernet1/2", "idx": 2, "ip": "10.0.41.1",    "mask": "255.255.255.0",   "speed": 1000,  "type": "LAN",  "zone": "trust"},
            {"name": "ethernet1/3", "idx": 3, "ip": "10.0.51.1",    "mask": "255.255.255.0",   "speed": 1000,  "type": "DMZ",  "zone": "dmz"},
            {"name": "ethernet1/4", "idx": 4, "ip": "169.254.1.2",  "mask": "255.255.255.252", "speed": 10000, "type": "HA",   "zone": "ha"},
            {"name": "mgmt",        "idx": 5, "ip": "192.168.1.49", "mask": "255.255.255.0",   "speed": 1000,  "type": "MGMT", "zone": "mgmt"},
        ],
        "gp_gateways": [
            {"name": "GP-Gateway-Backup", "idx": 1, "connected": random.randint(0, 10)},
        ],
        "security_policies": [
            {"id": 1, "name": "Trust-to-Untrust",  "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 2, "name": "DMZ-to-Untrust",    "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 3, "name": "Deny-All",           "hits": rand_counter32(), "bytes": rand_counter32()},
        ],
        "ospf_neighbors": [],
        "bgp_peers": [
            {"peer_ip": "203.0.113.51", "local_as": 65100, "remote_as": 65201, "state": 2},
        ],
    },
]


# ─────────────────────────────────────────────
#  MIB generators
# ─────────────────────────────────────────────

def gen_system_mib(p, lines):
    """1.3.6.1.2.1.1 — System MIB"""
    uptime = uptime_ticks()
    # hrSystemUptime (.25.1.1.0) must be >= sysUpTime — OS boots before SNMP agent starts
    hw_uptime = uptime + timeticks(random.randint(60, 300))
    b = "1.3.6.1.2.1.1"
    lines += [
        rec_str(f"{b}.1.0", p["model_descr"]),
        rec_oid(f"{b}.2.0", p["sys_oid"]),
        dyn_timeticks(f"{b}.3.0", uptime),
        rec_str(f"{b}.4.0", p["contact"]),
        rec_str(f"{b}.5.0", p["hostname"]),
        rec_str(f"{b}.6.0", p["location"]),
        rec_int(f"{b}.7.0", 78),   # services: routing + application layer
    ]
    # HOST-RESOURCES-MIB — hrSystemUptime (hardware uptime, slightly ahead of sysUpTime)
    lines += [
        dyn_timeticks("1.3.6.1.2.1.25.1.1.0", hw_uptime),   # hrSystemUptime
    ]


def gen_interfaces_mib(p, lines):
    """IF-MIB 1.3.6.1.2.1.2 + ifXTable 1.3.6.1.2.1.31"""
    ifaces = p["interfaces"]
    lines.append(rec_int("1.3.6.1.2.1.2.1.0", len(ifaces)))

    for iface in ifaces:
        i          = iface["idx"]
        name       = iface["name"]
        speed_mbps = iface["speed"]
        speed_bps  = min(speed_mbps * 1_000_000, 4294967295)
        mac        = rand_mac()
        mac_b      = mac_bytes(mac)

        is_wan  = (iface["type"] == "WAN")
        is_ha   = (iface["type"] == "HA")
        rx_rate = random.randint(500_000, 8_000_000) if is_wan else (
                  random.randint(10_000, 200_000) if is_ha else
                  random.randint(50_000, 2_000_000))
        tx_rate = rx_rate

        b  = "1.3.6.1.2.1.2.2.1"
        xt = "1.3.6.1.2.1.31.1.1.1"

        lines += [
            rec_int(f"{b}.1.{i}",  i),
            rec_str(f"{b}.2.{i}",  name),
            rec_int(f"{b}.3.{i}",  6),       # ethernetCsmacd
            rec_int(f"{b}.4.{i}",  1518),
            rec_g32(f"{b}.5.{i}",  speed_bps),
            rec_str(f"{b}.6.{i}",  hex_str(mac_b)),
            rec_int(f"{b}.7.{i}",  1),        # adminStatus up
            rec_int(f"{b}.8.{i}",  1),        # operStatus up
            rec_int(f"{b}.9.{i}",  1),
            dyn_counter32(f"{b}.10.{i}", rand_counter32(), rx_rate),
            rec_c32(f"{b}.11.{i}", 0),
            rec_c32(f"{b}.12.{i}", 0),
            rec_c32(f"{b}.13.{i}", random.randint(0, 20)),
            rec_c32(f"{b}.14.{i}", random.randint(0, 5)),
            rec_c32(f"{b}.15.{i}", 0),
            rec_c32(f"{b}.16.{i}", 0),
            dyn_counter32(f"{b}.17.{i}", rand_counter32(), tx_rate),
            rec_c32(f"{b}.18.{i}", 0),
            rec_c32(f"{b}.19.{i}", random.randint(0, 5)),
            rec_c32(f"{b}.20.{i}", random.randint(0, 3)),
            rec_c32(f"{b}.21.{i}", 0),
            # ifXTable
            rec_str(f"{xt}.1.{i}",  name),
            dyn_counter64(f"{xt}.6.{i}",  rand_counter64(), rx_rate * 10),
            dyn_counter64(f"{xt}.7.{i}",  random.randint(0, 5_000_000), rx_rate // 5),
            dyn_counter64(f"{xt}.8.{i}",  random.randint(0, 500_000),   rx_rate // 50),
            dyn_counter64(f"{xt}.9.{i}",  random.randint(0, 200_000),   rx_rate // 100),
            dyn_counter64(f"{xt}.10.{i}", rand_counter64(), tx_rate * 10),
            dyn_counter64(f"{xt}.11.{i}", random.randint(0, 5_000_000), tx_rate // 5),
            dyn_counter64(f"{xt}.12.{i}", random.randint(0, 500_000),   tx_rate // 50),
            dyn_counter64(f"{xt}.13.{i}", random.randint(0, 200_000),   tx_rate // 100),
            rec_int(f"{xt}.14.{i}", 1),
            rec_g32(f"{xt}.15.{i}", speed_mbps),
            rec_int(f"{xt}.16.{i}", 0),
            rec_int(f"{xt}.17.{i}", 1),
            rec_str(f"{xt}.18.{i}", f"{iface['zone'].upper()} zone — {name}"),
            dyn_timeticks(f"{xt}.19.{i}", timeticks(random.randint(0, 86400))),
        ]


def gen_pan_sys_mib(p, lines):
    """PANW-COMMON-MIB panSys (1.3.6.1.4.1.25461.2.1.2.1)"""
    pb = "1.3.6.1.4.1.25461.2.1.2.1"

    cpu_mid      = random.randint(15, 40)
    mem_total_kb = 16 * 1024 * 1024      # 16 GB in KB
    mem_used_mid = int(mem_total_kb * 0.52)
    disk_cap_kb  = 256 * 1024 * 1024     # 256 GB SSD in KB
    disk_used_mid= int(disk_cap_kb * 0.18)

    lines += [
        # panSysSwVersion (1.3.6.1.4.1.25461.2.1.2.1.1)
        rec_str(f"{pb}.1.0",  p["panos_ver"]),
        # panSysHwVersion (1.3.6.1.4.1.25461.2.1.2.1.2)
        rec_str(f"{pb}.2.0",  "Rev B"),
        # panSysSerialNumber (1.3.6.1.4.1.25461.2.1.2.1.3)
        rec_str(f"{pb}.3.0",  p["serial"]),
        # panSysTimeZoneOffset (1.3.6.1.4.1.25461.2.1.2.1.4)
        rec_int(f"{pb}.4.0",  0),
        # panSysDaylightSaving (1.3.6.1.4.1.25461.2.1.2.1.5)
        rec_int(f"{pb}.5.0",  0),

        # panSysCpuUtilMgmt   (1.3.6.1.4.1.25461.2.1.2.1.10) — management plane CPU %
        dyn_gauge_sin(f"{pb}.10.0", cpu_mid, cpu_mid, 10, period_s=60, noise=3),
        # panSysCpuUtilData   (1.3.6.1.4.1.25461.2.1.2.1.11) — dataplane CPU %
        dyn_gauge_sin(f"{pb}.11.0", cpu_mid + 5, cpu_mid + 5, 15, period_s=45, noise=5),

        # panSysMemUsage      (1.3.6.1.4.1.25461.2.1.2.1.12) — total mem used (KB)
        dyn_gauge_sin(f"{pb}.12.0", mem_used_mid, mem_used_mid,
                      int(mem_total_kb * 0.05), period_s=300, noise=1024),
        # panSysMemAvail      (1.3.6.1.4.1.25461.2.1.2.1.13) — mem available (KB)
        dyn_gauge_sin(f"{pb}.13.0", mem_total_kb - mem_used_mid,
                      mem_total_kb - mem_used_mid,
                      int(mem_total_kb * 0.05), period_s=300, noise=1024),

        # panSysDiskUsage     (1.3.6.1.4.1.25461.2.1.2.1.14) — disk used (KB)
        dyn_gauge_sin(f"{pb}.14.0", disk_used_mid, disk_used_mid,
                      int(disk_cap_kb * 0.01), period_s=600),
        # panSysDiskAvail     (1.3.6.1.4.1.25461.2.1.2.1.15) — disk available (KB)
        dyn_gauge_sin(f"{pb}.15.0", disk_cap_kb - disk_used_mid,
                      disk_cap_kb - disk_used_mid,
                      int(disk_cap_kb * 0.01), period_s=600),

        # panSysVsysCount     (1.3.6.1.4.1.25461.2.1.2.1.18)
        rec_int(f"{pb}.18.0", p["vsys_count"]),
        # panSysVsysCapacity  (1.3.6.1.4.1.25461.2.1.2.1.19)
        rec_int(f"{pb}.19.0", 4),

        # panSysHighAvailability state (1.3.6.1.4.1.25461.2.1.2.1.20)
        rec_int(f"{pb}.20.0", p["ha_state"]),   # 1=active, 2=passive, 3=standalone
    ]

    # panSysEnvironment — temperature sensors (1.3.6.1.4.1.25461.2.1.2.1.16)
    env_b = f"{pb}.16.1"
    for i, (name, mid) in enumerate([
        ("CPU0", 52), ("CPU1", 48), ("Inlet", 35), ("Outlet", 42)
    ], start=1):
        lines += [
            rec_str(f"{env_b}.2.{i}", name),
            dyn_gauge_sin(f"{env_b}.3.{i}", mid, mid, 5, period_s=300, noise=1),
            rec_int(f"{env_b}.4.{i}", 75),   # alarm threshold °C
            rec_int(f"{env_b}.5.{i}", 1),    # 1=OK
        ]

    # panSysFanSpeed — fan trays (1.3.6.1.4.1.25461.2.1.2.1.17)
    fan_b = f"{pb}.17.1"
    for i, (name, rpm) in enumerate([
        ("FanTray1", 4500), ("FanTray2", 4600)
    ], start=1):
        lines += [
            rec_str(f"{fan_b}.2.{i}", name),
            dyn_gauge_sin(f"{fan_b}.3.{i}", rpm, rpm, 200, period_s=180, noise=50),
            rec_int(f"{fan_b}.4.{i}", 1),   # 1=OK
        ]


def gen_pan_session_mib(p, lines):
    """PANW-COMMON-MIB panSession (1.3.6.1.4.1.25461.2.1.2.3)"""
    sb = "1.3.6.1.4.1.25461.2.1.2.3"

    session_mid  = random.randint(60_000, 200_000)
    session_rate = random.randint(200, 2000)
    tcp_mid      = int(session_mid * 0.55)
    udp_mid      = int(session_mid * 0.35)
    other_mid    = session_mid - tcp_mid - udp_mid

    lines += [
        # panSessionMax         (1.3.6.1.4.1.25461.2.1.2.3.1) — max sessions capacity
        rec_int(f"{sb}.1.0",  500_000),
        # panSessionActive      (1.3.6.1.4.1.25461.2.1.2.3.2) — active sessions
        dyn_gauge_sin(f"{sb}.2.0",  session_mid, session_mid,
                      int(session_mid * 0.15), period_s=120, noise=500),
        # panSessionActiveTcp   (1.3.6.1.4.1.25461.2.1.2.3.3)
        dyn_gauge_sin(f"{sb}.3.0",  tcp_mid, tcp_mid,
                      int(tcp_mid * 0.15), period_s=120, noise=200),
        # panSessionActiveUdp   (1.3.6.1.4.1.25461.2.1.2.3.4)
        dyn_gauge_sin(f"{sb}.4.0",  udp_mid, udp_mid,
                      int(udp_mid * 0.15), period_s=90, noise=100),
        # panSessionActiveICMP  (1.3.6.1.4.1.25461.2.1.2.3.5)
        dyn_gauge_sin(f"{sb}.5.0",  other_mid, other_mid,
                      int(other_mid * 0.2), period_s=180, noise=50),
        # panSessionActiveSslProxy (1.3.6.1.4.1.25461.2.1.2.3.6)
        dyn_gauge_sin(f"{sb}.6.0",  int(tcp_mid * 0.3), int(tcp_mid * 0.3),
                      500, period_s=180, noise=100),

        # panSessionUtilization  (1.3.6.1.4.1.25461.2.1.2.3.7) — % of max used
        dyn_gauge_sin(f"{sb}.7.0",
                      int(session_mid / 5000),
                      int(session_mid / 5000), 5, period_s=120, noise=1),

        # panSessionThroughput   (1.3.6.1.4.1.25461.2.1.2.3.8) — Kbps throughput
        dyn_gauge_sin(f"{sb}.8.0",
                      random.randint(100_000, 500_000),
                      300_000, 80_000, period_s=60, noise=5000),

        # panSessionConnectedGP  (1.3.6.1.4.1.25461.2.1.2.3.10) — GP users
        dyn_gauge_sin(f"{sb}.10.0",
                      sum(gw["connected"] for gw in p["gp_gateways"]),
                      sum(gw["connected"] for gw in p["gp_gateways"]),
                      20, period_s=300, noise=5),
    ]


def gen_pan_globalprotect_mib(p, lines):
    """PANW-COMMON-MIB panGlobalProtect (1.3.6.1.4.1.25461.2.1.2.5)"""
    gp_b = "1.3.6.1.4.1.25461.2.1.2.5.1.1"
    for gw in p["gp_gateways"]:
        idx = gw["idx"]
        con = gw["connected"]
        lines += [
            rec_str(f"{gp_b}.2.{idx}",  gw["name"]),           # panGPGatewayName
            dyn_gauge_sin(f"{gp_b}.3.{idx}", con, con, max(2, con // 10),
                          period_s=300, noise=2),                # panGPGatewayCurrentUsers
            rec_int(f"{gp_b}.4.{idx}",  1000),                  # panGPGatewayMaxUsers
            dyn_counter32(f"{gp_b}.5.{idx}", rand_counter32(), rate=1),  # panGPGatewayTotalUsers
        ]


def gen_pan_vsys_mib(p, lines):
    """PANW-COMMON-MIB panVsys (1.3.6.1.4.1.25461.2.1.2.14)"""
    vs_b = "1.3.6.1.4.1.25461.2.1.2.14.1.1"
    for vsys_id in range(1, p["vsys_count"] + 1):
        session_mid = random.randint(20_000, 80_000)
        lines += [
            rec_int(f"{vs_b}.1.{vsys_id}",  vsys_id),
            rec_str(f"{vs_b}.2.{vsys_id}",  f"vsys{vsys_id}"),
            dyn_gauge_sin(f"{vs_b}.3.{vsys_id}",  session_mid, session_mid,
                          int(session_mid * 0.1), period_s=120, noise=200),
            rec_int(f"{vs_b}.4.{vsys_id}",  200_000),     # panVsysSessionMax
            dyn_gauge_sin(f"{vs_b}.5.{vsys_id}",
                          int(session_mid / 2000), int(session_mid / 2000),
                          3, period_s=60, noise=1),        # CPU util %
        ]


def gen_pan_threat_mib(p, lines):
    """PANW-COMMON-MIB threat/URL/WildFire counters (1.3.6.1.4.1.25461.2.1.2.9)"""
    tb = "1.3.6.1.4.1.25461.2.1.2.9"
    lines += [
        # panThreatCount     — total threat events detected
        dyn_counter64(f"{tb}.1.0", rand_counter64(), rate=2),
        # panThreatCVE       — CVE-matched threats
        dyn_counter32(f"{tb}.2.0", random.randint(0, 500), rate=0),
        # panUrlCount        — URL filtering events
        dyn_counter64(f"{tb}.3.0", rand_counter64(), rate=20),
        # panWildfireSubmissions — WildFire cloud submissions
        dyn_counter32(f"{tb}.4.0", random.randint(0, 2000), rate=1),
        # panWildfireMalware — malware verdicts from WildFire
        dyn_counter32(f"{tb}.5.0", random.randint(0, 100), rate=0),
        # panIpsSignatureVersion
        rec_str(f"{tb}.6.0",  "8834-8442"),
        # panUrlDbVersion
        rec_str(f"{tb}.7.0",  "20240315.20002"),
        # panWildfireVersion
        rec_str(f"{tb}.8.0",  "834582-84424"),
    ]


def gen_pan_ha_mib(p, lines):
    """PANW-COMMON-MIB HA counters (1.3.6.1.4.1.25461.2.1.2.6)"""
    ha_b = "1.3.6.1.4.1.25461.2.1.2.6"
    lines += [
        # panHAMode         1=active-passive, 2=active-active, 3=none
        rec_int(f"{ha_b}.1.0",  p["ha_mode"]),
        # panHAState        1=active, 2=passive, 3=init, 4=non-functional
        rec_int(f"{ha_b}.2.0",  p["ha_state"]),
        # panHAPeerState
        rec_int(f"{ha_b}.3.0",  3 - p["ha_state"]),   # peer is opposite state
        # panHALinkMonitoringStatus 1=up
        rec_int(f"{ha_b}.4.0",  1),
        # panHAPathMonitoringStatus 1=up
        rec_int(f"{ha_b}.5.0",  1),
        # panHAConfigSyncEnabled
        rec_int(f"{ha_b}.6.0",  1),
        # panHALastStateChange
        rec_ticks(f"{ha_b}.7.0", timeticks(random.randint(3600, 86400 * 30))),
    ]


def gen_entity_mib(p, lines):
    """ENTITY-MIB (1.3.6.1.2.1.47)"""
    et = "1.3.6.1.2.1.47.1.1.1.1"
    lines += [
        rec_str(f"{et}.2.1",   p["model_descr"]),
        rec_str(f"{et}.5.1",   "Palo Alto Networks"),
        rec_str(f"{et}.7.1",   p["model"]),
        rec_str(f"{et}.8.1",   "Rev B"),
        rec_str(f"{et}.11.1",  p["serial"]),
        rec_str(f"{et}.13.1",  p["panos_ver"]),
        rec_int(f"{et}.16.1",  3),    # chassis
    ]
    # Power supplies
    for i, name in enumerate(["PSU0", "PSU1"], start=2):
        lines += [
            rec_str(f"{et}.2.{i}",   name),
            rec_str(f"{et}.7.{i}",   f"PA-PWR-AC-{p['model']}"),
            rec_int(f"{et}.16.{i}",  6),    # powerSupply
        ]


def gen_ip_mib(p, lines):
    """IP-MIB 1.3.6.1.2.1.4"""
    b = "1.3.6.1.2.1.4"
    lines += [
        rec_int(f"{b}.1.0",  1),
        rec_int(f"{b}.2.0",  64),
        dyn_counter32(f"{b}.3.0",  rand_counter32(), rate=5000),
        rec_c32(f"{b}.4.0",  0),
        rec_c32(f"{b}.5.0",  0),
        dyn_counter32(f"{b}.6.0",  rand_counter32(), rate=4000),
        rec_c32(f"{b}.7.0",  0),
        rec_c32(f"{b}.8.0",  random.randint(0, 50)),
        dyn_counter32(f"{b}.9.0",  rand_counter32(), rate=4500),
        dyn_counter32(f"{b}.10.0", rand_counter32(), rate=3000),
        rec_c32(f"{b}.11.0", random.randint(0, 100)),
        rec_c32(f"{b}.12.0", 0),
        rec_int(f"{b}.13.0", 15),
        rec_c32(f"{b}.14.0", 0),
        rec_c32(f"{b}.15.0", 0),
        rec_c32(f"{b}.16.0", 0),
    ]


def gen_ucd_snmp_mib(p, lines):
    """UCD-SNMP-MIB (1.3.6.1.4.1.2021) — required for 'Linux by SNMP' Zabbix template compatibility.
    PA-NGFW hosts use the Linux by SNMP template which queries UCD-SNMP OIDs for memory,
    CPU load averages, disk usage, and system stats."""
    # Memory (1.3.6.1.4.1.2021.4) — values in KB
    mem_total_kb  = p.get("mem_total_kb",  16 * 1024 * 1024)   # default 16 GB
    mem_free_kb   = int(mem_total_kb * 0.40)
    mem_buf_kb    = int(mem_total_kb * 0.05)
    mem_cached_kb = int(mem_total_kb * 0.15)
    swap_total_kb = 1 * 1024 * 1024   # 1 GB swap

    lines += [
        rec_g32("1.3.6.1.4.1.2021.4.3.0",  swap_total_kb),        # memTotalSwap (KB)
        rec_g32("1.3.6.1.4.1.2021.4.4.0",  swap_total_kb),        # memAvailSwap (KB)
        rec_g32("1.3.6.1.4.1.2021.4.5.0",  mem_total_kb),         # memTotalReal (KB)
        dyn_gauge_sin("1.3.6.1.4.1.2021.4.6.0",
                      mem_free_kb, mem_free_kb, int(mem_total_kb * 0.08),
                      period_s=300, noise=10000),                   # memAvailReal (KB)
        rec_g32("1.3.6.1.4.1.2021.4.14.0", mem_buf_kb),           # memBuffer (KB)
        dyn_gauge_sin("1.3.6.1.4.1.2021.4.15.0",
                      mem_cached_kb, mem_cached_kb, int(mem_total_kb * 0.03),
                      period_s=600, noise=5000),                    # memCached (KB)
    ]

    # System stats (1.3.6.1.4.1.2021.11)
    lines += [
        dyn_counter32("1.3.6.1.4.1.2021.11.59.0", rand_counter32(), rate=500),  # ssRawInterrupts
        dyn_counter32("1.3.6.1.4.1.2021.11.60.0", rand_counter32(), rate=200),  # ssRawContexts
        # UCD-SNMP raw CPU counters — needed for Linux by SNMP template CPU time items
        # Zabbix "Linux by SNMP" template collects these via a master walk item and
        # dependent items extract individual OIDs via SNMP JSON path preprocessing.
        dyn_counter32("1.3.6.1.4.1.2021.11.50.0", rand_counter32(), rate=4000), # ssCpuRawUser
        dyn_counter32("1.3.6.1.4.1.2021.11.51.0", rand_counter32(), rate=500),  # ssCpuRawNice
        dyn_counter32("1.3.6.1.4.1.2021.11.52.0", rand_counter32(), rate=1500), # ssCpuRawSystem
        dyn_counter32("1.3.6.1.4.1.2021.11.53.0", rand_counter32(), rate=3000), # ssCpuRawIdle
        dyn_counter32("1.3.6.1.4.1.2021.11.54.0", rand_counter32(), rate=200),  # ssCpuRawWait
        dyn_counter32("1.3.6.1.4.1.2021.11.56.0", rand_counter32(), rate=100),  # ssCpuRawInterrupt
        dyn_counter32("1.3.6.1.4.1.2021.11.61.0", rand_counter32(), rate=800),  # ssCpuRawSoftIRQ
        dyn_counter32("1.3.6.1.4.1.2021.11.64.0", random.randint(0, 1000), rate=0),  # ssCpuRawSteal
        dyn_counter32("1.3.6.1.4.1.2021.11.65.0", random.randint(0, 1000), rate=0),  # ssCpuRawGuest
        dyn_counter32("1.3.6.1.4.1.2021.11.66.0", random.randint(0, 100), rate=0),   # ssCpuRawGuestNice
    ]

    # Load average table (1.3.6.1.4.1.2021.10)
    cpu_count = p.get("cpu_count", 4)
    lines += [
        # laIndex column
        rec_int("1.3.6.1.4.1.2021.10.1.1.1", 1),
        rec_int("1.3.6.1.4.1.2021.10.1.1.2", 2),
        rec_int("1.3.6.1.4.1.2021.10.1.1.3", 3),
        # laNames column
        rec_str("1.3.6.1.4.1.2021.10.1.2.1", "Load-1"),
        rec_str("1.3.6.1.4.1.2021.10.1.2.2", "Load-5"),
        rec_str("1.3.6.1.4.1.2021.10.1.2.3", "Load-15"),
        # laLoad column (string float) — Zabbix system.cpu.load[percpu,avg1/5/15]
        rec_str("1.3.6.1.4.1.2021.10.1.3.1", f"{round(random.uniform(0.8, 1.8), 2):.2f}"),  # 1-min
        rec_str("1.3.6.1.4.1.2021.10.1.3.2", f"{round(random.uniform(0.6, 1.5), 2):.2f}"),  # 5-min
        rec_str("1.3.6.1.4.1.2021.10.1.3.3", f"{round(random.uniform(0.4, 1.2), 2):.2f}"),  # 15-min
        # laLoadInt column (integer x 100)
        rec_int("1.3.6.1.4.1.2021.10.1.5.1", random.randint(80, 180)),
        rec_int("1.3.6.1.4.1.2021.10.1.5.2", random.randint(60, 150)),
        rec_int("1.3.6.1.4.1.2021.10.1.5.3", random.randint(40, 120)),
    ]

    # Disk table (1.3.6.1.4.1.2021.9) — root filesystem entry
    # Zabbix vfs.fs.walk queries columns 1-16 of this table
    disk_total_kb = 50 * 1024 * 1024    # 50 GB in KB
    disk_used_kb  = int(disk_total_kb * 0.65)
    disk_avail_kb = disk_total_kb - disk_used_kb
    lines += [
        rec_int("1.3.6.1.4.1.2021.9.1.1.1",    1),                 # dskIndex
        rec_str("1.3.6.1.4.1.2021.9.1.2.1",    "/"),               # dskPath
        rec_str("1.3.6.1.4.1.2021.9.1.3.1",    "/dev/sda1"),       # dskDevice
        rec_int("1.3.6.1.4.1.2021.9.1.4.1",    0),                 # dskMinimumSpace
        rec_int("1.3.6.1.4.1.2021.9.1.5.1",    0),                 # dskMinPercent
        rec_g32("1.3.6.1.4.1.2021.9.1.6.1",    disk_total_kb),     # dskTotal (KB)
        rec_g32("1.3.6.1.4.1.2021.9.1.7.1",    disk_avail_kb),     # dskAvail (KB)
        rec_g32("1.3.6.1.4.1.2021.9.1.8.1",    disk_used_kb),      # dskUsed (KB)
        rec_int("1.3.6.1.4.1.2021.9.1.9.1",    65),                # dskPercent
        rec_int("1.3.6.1.4.1.2021.9.1.10.1",   0),                 # dskPercentNode
        rec_g32("1.3.6.1.4.1.2021.9.1.11.1",   disk_total_kb),     # dskTotalLow
        rec_g32("1.3.6.1.4.1.2021.9.1.12.1",   0),                 # dskTotalHigh
        rec_g32("1.3.6.1.4.1.2021.9.1.13.1",   disk_avail_kb),     # dskAvailLow
        rec_g32("1.3.6.1.4.1.2021.9.1.14.1",   0),                 # dskAvailHigh
        rec_g32("1.3.6.1.4.1.2021.9.1.15.1",   disk_used_kb),      # dskUsedLow
        rec_g32("1.3.6.1.4.1.2021.9.1.16.1",   0),                 # dskUsedHigh
    ]

    # CPU count for system.cpu.num — hrProcessorTable (1.3.6.1.2.1.25.3.3)
    # hrProcessorFrwID (.1) = OID type pointing to processor product ID
    for i in range(1, cpu_count + 1):
        lines.append(rec_oid(f"1.3.6.1.2.1.25.3.3.1.1.{i}", "0.0"))


def gen_ospf_mib(p, lines):
    """OSPF-MIB 1.3.6.1.2.1.14"""
    if not p["ospf_neighbors"]:
        return
    ob = "1.3.6.1.2.1.14"
    lines += [
        rec_ip(f"{ob}.1.1.0",  p["mgmt_ip"]),
        rec_int(f"{ob}.1.2.0", 1),
        rec_int(f"{ob}.1.7.0", 2),
    ]
    for nb in p["ospf_neighbors"]:
        nb_b = f"{ob}.10.1"
        lines += [
            rec_ip(f"{nb_b}.1.{nb['neighbor_ip']}.0",  nb["neighbor_ip"]),
            rec_int(f"{nb_b}.3.{nb['neighbor_ip']}.0", nb["state"]),
            rec_ip(f"{nb_b}.6.{nb['neighbor_ip']}.0",  nb["router_id"]),
        ]


def gen_bgp_mib(p, lines):
    """BGP4-MIB 1.3.6.1.2.1.15"""
    bgp_b = "1.3.6.1.2.1.15"
    if not p["bgp_peers"]:
        return
    peer = p["bgp_peers"][0]
    lines += [
        rec_int(f"{bgp_b}.2.0",  peer["local_as"]),   # bgpLocalAs
    ]
    pt = f"{bgp_b}.3.1"
    lines += [
        rec_ip(f"{pt}.1.{peer['peer_ip']}",  peer["peer_ip"]),
        rec_int(f"{pt}.2.{peer['peer_ip']}",  peer["state"]),    # bgpPeerState 6=established
        rec_int(f"{pt}.9.{peer['peer_ip']}",  peer["remote_as"]),
        dyn_gauge_sin(f"{pt}.11.{peer['peer_ip']}", 1200, 1200, 20, period_s=300, noise=5),
        dyn_gauge_sin(f"{pt}.12.{peer['peer_ip']}", 800, 800, 15, period_s=300, noise=5),
    ]


def gen_snmp_mib(p, lines):
    """SNMPv2-MIB stats"""
    sb = "1.3.6.1.2.1.11"
    lines += [
        dyn_counter32(f"{sb}.1.0",  rand_counter32(), rate=15),
        dyn_counter32(f"{sb}.2.0",  rand_counter32(), rate=5),
        dyn_counter32(f"{sb}.19.0", rand_counter32(), rate=12),
        dyn_counter32(f"{sb}.20.0", rand_counter32(), rate=12),
        dyn_counter32(f"{sb}.29.0", rand_counter32(), rate=10),
        dyn_counter32(f"{sb}.30.0", rand_counter32(), rate=10),
    ]


# ─────────────────────────────────────────────
#  File writer
# ─────────────────────────────────────────────
def write_snmprec(lines, path, profile_name, model):
    def oid_key(line):
        oid_part = line.split("|")[0].lstrip(".")
        return tuple(int(x) for x in oid_part.split(".") if x.isdigit())

    sorted_lines = sorted(lines, key=oid_key)

    with open(path, "w") as f:
        f.write(f"# Palo Alto Networks {model} SNMP simulation data\n")
        f.write(f"# Profile: {profile_name}\n")
        f.write(f"# Generated: {__import__('datetime').datetime.utcnow().isoformat()}Z\n")
        f.write("#\n")
        f.write("# MIBs: System, IF-MIB, IP-MIB, ENTITY-MIB, OSPF-MIB, BGP4-MIB,\n")
        f.write("#   PANW-COMMON-MIB (panSys/panSession/panGlobalProtect/panVsys/panThreat/panHA)\n")
        f.write("#\n")
        for line in sorted_lines:
            f.write(line + "\n")

    print(f"[OK] Written {len(sorted_lines)} OIDs → {path}  ({profile_name} / {model})")


def main():
    ap = argparse.ArgumentParser(description="Generate Palo Alto Networks SNMP .snmprec files")
    ap.add_argument("--output-dir", default="./snmp_data", help="Output directory")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    for profile in PALOALTO_PROFILES:
        lines = []
        gen_system_mib(profile, lines)
        gen_interfaces_mib(profile, lines)
        gen_ip_mib(profile, lines)
        gen_entity_mib(profile, lines)
        gen_ucd_snmp_mib(profile, lines)
        gen_pan_sys_mib(profile, lines)
        gen_pan_session_mib(profile, lines)
        gen_pan_globalprotect_mib(profile, lines)
        gen_pan_vsys_mib(profile, lines)
        gen_pan_threat_mib(profile, lines)
        gen_pan_ha_mib(profile, lines)
        gen_ospf_mib(profile, lines)
        gen_bgp_mib(profile, lines)
        gen_snmp_mib(profile, lines)

        out_path = os.path.join(args.output_dir, f"{profile['name']}.snmprec")
        write_snmprec(lines, out_path, profile["name"], profile["model"])


if __name__ == "__main__":
    main()
