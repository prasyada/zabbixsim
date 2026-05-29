#!/usr/bin/env python3
"""
Dynamic Cisco Switch SNMP Data Generator
Generates .snmprec files for snmpsim simulating real Cisco switch MIBs.

Covers:
  - System MIB (RFC 1213) + HOST-RESOURCES-MIB (hrSystemUptime)
  - IF-MIB (RFC 2863) + ifXTable
  - IP-MIB
  - ENTITY-MIB (physical inventory)
  - CISCO-VTP-MIB (VLANs)
  - BRIDGE-MIB (Spanning Tree)
  - CISCO-CDP-MIB
  - LLDP-MIB
  - EtherLike-MIB
  - RMON-MIB
  - CISCO-POWER-ETHERNET-EXT-MIB   (PoE)
  - CISCO-ENVMON-MIB                (temperature, voltage, fans, PSU)
  - CISCO-PROCESS-MIB + CISCO-MEMORY-POOL-MIB  (CPU & memory)
  - CISCO-PORT-SECURITY-MIB
  - CISCO-STACKWISE-MIB
  - CISCO-CLASS-BASED-QOS-MIB
  - SNMP-MIB, TCP-MIB, UDP-MIB
  - OSPF-MIB, BGP4-MIB
  - CISCO-NTP-MIB, CISCO-SYSLOG-MIB, CISCO-FLASH-MIB

Profiles:
  device1 -- Cisco Catalyst 3850 48-Port PoE     (CORE-SW-01,   172.28.0.10)
  device2 -- Cisco Catalyst 2960-X 48-Port PoE+  (ACCESS-SW-01, 172.28.0.11)
  device3 -- Cisco Catalyst 4500-X 16-Port 10GE  (DIST-SW-01,   172.28.0.12)
"""

import argparse
import math
import os
import random
from datetime import datetime

# -----------------------------------------------------------------------------
#  Helpers
# -----------------------------------------------------------------------------

def rand_mac():
    return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))

def mac_hex(mac_str):
    """Convert AA:BB:CC:DD:EE:FF -> hex bytes for SNMP octet-string."""
    return bytes(int(x, 16) for x in mac_str.split(":"))

def hex_str(b: bytes) -> str:
    return "0x" + b.hex().upper()

def timeticks(seconds: int) -> int:
    return seconds * 100

def rand_serial():
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
    return "".join(random.choices(chars, k=11))

def rand_counter32():
    return random.randint(100_000, 4_000_000_000)

def rand_counter64():
    return random.randint(1_000_000, 9_999_999_999_999)

def uptime_ticks(days=None):
    if days is None:
        days = random.randint(10, 730)
    return timeticks(days * 86400 + random.randint(0, 86399))

def iface_speed(port_num, num_ports, num_uplinks, is_10g=False):
    if port_num > num_ports:
        return 10000 if is_10g else 1000  # uplink speed in Mbps
    return 1000                            # 1G access port


# -----------------------------------------------------------------------------
#  SNMP record type codes (snmprec format)
# -----------------------------------------------------------------------------
TYPE_INTEGER      = "2"
TYPE_OCTET_STRING = "4"
TYPE_OID          = "6"
TYPE_IPADDRESS    = "64"
TYPE_COUNTER32    = "65"
TYPE_GAUGE32      = "66"
TYPE_TIMETICKS    = "67"
TYPE_COUNTER64    = "70"


# -----------------------------------------------------------------------------
#  Static record helpers
# -----------------------------------------------------------------------------
def rec(oid, type_code, value):  return f"{oid}|{type_code}|{value}"
def rec_str(oid, v):             return rec(oid, TYPE_OCTET_STRING, v)
def rec_int(oid, v):             return rec(oid, TYPE_INTEGER,      str(v))
def rec_oid(oid, v):             return rec(oid, TYPE_OID,          v)
def rec_ip(oid, v):              return rec(oid, TYPE_IPADDRESS,    v)
def rec_counter32(oid, v):       return rec(oid, TYPE_COUNTER32,    str(v))
def rec_gauge(oid, v):           return rec(oid, TYPE_GAUGE32,      str(v))
def rec_counter64(oid, v):       return rec(oid, TYPE_COUNTER64,    str(v))


# -----------------------------------------------------------------------------
#  Dynamic record builders  (numeric variation module)
# -----------------------------------------------------------------------------

def _numeric(oid, type_code, initial, **kwargs):
    args_dict = {"initial": initial}
    args_dict.update(kwargs)
    args_str = ",".join(f"{k}={v}" for k, v in args_dict.items())
    return f"{oid}|{type_code}:numeric|{args_str}"

def dyn_timeticks(oid, initial):
    """TimeTicks counting up at 100 ticks/sec (real time)."""
    return _numeric(oid, TYPE_TIMETICKS, initial,
                    min=0, max=4294967295, offset=100, cumulative=1, wrap=1)

def dyn_counter32(oid, initial, rate=1000):
    """COUNTER32 incrementing at rate units/second."""
    return _numeric(oid, TYPE_COUNTER32, initial,
                    min=0, max=4294967295, offset=rate, cumulative=1, wrap=1)

def dyn_counter64(oid, initial, rate=5000):
    """COUNTER64 incrementing at rate units/second."""
    return _numeric(oid, TYPE_COUNTER64, initial,
                    min=0, max=18446744073709551615, offset=rate, cumulative=1, wrap=1)

def dyn_gauge_sin(oid, initial, midpoint, amplitude, period_s=60, noise=0):
    """GAUGE32 oscillating sinusoidally around midpoint."""
    rate = round(2 * math.pi / period_s, 6)
    args = dict(function="sin", scale=amplitude, offset=0,
                rate=rate, min=max(0, midpoint - amplitude), max=midpoint + amplitude)
    if noise:
        args["deviation"] = noise
    return _numeric(oid, TYPE_GAUGE32, midpoint, **args)

def dyn_integer_sin(oid, initial, midpoint, amplitude, period_s=120, noise=0):
    """INTEGER oscillating sinusoidally (temperature, voltage, etc.)."""
    rate = round(2 * math.pi / period_s, 6)
    args = dict(function="sin", scale=amplitude, offset=0,
                rate=rate, min=midpoint - amplitude, max=midpoint + amplitude)
    if noise:
        args["deviation"] = noise
    return _numeric(oid, TYPE_INTEGER, midpoint, **args)

def dyn_gauge_steady(oid, initial, low, high, noise=0):
    """GAUGE32 staying roughly steady with slow sinusoidal drift."""
    midpoint  = (low + high) // 2
    amplitude = max(1, (high - low) // 4)
    rate      = round(2 * math.pi / 300, 6)   # 5-minute cycle
    args = dict(function="sin", scale=amplitude, offset=0,
                rate=rate, min=low, max=high)
    if noise:
        args["deviation"] = noise
    return _numeric(oid, TYPE_GAUGE32, midpoint, **args)


# -----------------------------------------------------------------------------
#  Device profiles
# -----------------------------------------------------------------------------

DEVICE_PROFILES = [
    {
        "name":              "device1",
        "model":             "WS-C3850-48P",
        "model_descr":       "Cisco Catalyst 3850 48-Port PoE Switch",
        "ios_version":       "16.12.5",
        "hw_version":        "V07",
        "serial":            rand_serial(),
        "hostname":          "NYC-CORE-SW-01",
        "location":          "NYC-DC1-Row-A-Rack-01",
        "contact":           "netops@kyndryl.com",
        "ip":                "192.168.1.10",
        "num_ports":         48,
        "num_uplinks":       4,
        "num_vlans":         20,
        "poe_capable":       True,
        "stack_capable":     True,
        "num_stack_members": 2,
        "community":         "public",
    },
    {
        "name":              "device2",
        "model":             "WS-C2960X-48FPD-L",
        "model_descr":       "Cisco Catalyst 2960-X 48-Port PoE+ Switch",
        "ios_version":       "15.2.7E4",
        "hw_version":        "V03",
        "serial":            rand_serial(),
        "hostname":          "NYC-ACC-SW-01",
        "location":          "NYC-BLDG-B-FL2-IDF-01",
        "contact":           "netops@kyndryl.com",
        "ip":                "192.168.1.11",
        "num_ports":         48,
        "num_uplinks":       2,
        "num_vlans":         10,
        "poe_capable":       True,
        "stack_capable":     False,
        "num_stack_members": 1,
        "community":         "public",
    },
    {
        "name":              "device3",
        "model":             "WS-C4500X-16",
        "model_descr":       "Cisco Catalyst 4500-X 16-Port 10GE Switch",
        "ios_version":       "03.10.03.E",
        "hw_version":        "V01",
        "serial":            rand_serial(),
        "hostname":          "NYC-DIST-SW-01",
        "location":          "NYC-DC1-Row-B-Rack-03",
        "contact":           "netops@kyndryl.com",
        "ip":                "192.168.1.12",
        "num_ports":         16,
        "num_uplinks":       4,
        "num_vlans":         50,
        "poe_capable":       False,
        "stack_capable":     False,
        "num_stack_members": 1,
        "community":         "public",
    },
]


# -----------------------------------------------------------------------------
#  MIB section generators  (p = profile dict, lines = list accumulator)
# -----------------------------------------------------------------------------

def gen_system_mib(p, lines):
    """RFC 1213 System MIB -- 1.3.6.1.2.1.1.* + hrSystemUptime"""
    base = "1.3.6.1.2.1.1"
    sys_desc = (
        f"Cisco IOS Software, {p['model_descr']}, "
        f"Version {p['ios_version']}, RELEASE SOFTWARE (fc1) "
        f"Technical Support: http://www.cisco.com/techsupport "
        f"Copyright (c) 1986-2024 by Cisco Systems, Inc. "
        f"Compiled Tue 15-Jan-24 12:00 by prod_rel_team"
    )
    uptime    = uptime_ticks()
    hw_uptime = uptime + timeticks(random.randint(60, 300))
    lines += [
        rec_str(f"{base}.1.0", sys_desc),
        rec_oid(f"{base}.2.0", "1.3.6.1.4.1.9.1.516"),     # sysObjectID -> Cisco enterprise
        dyn_timeticks(f"{base}.3.0", uptime),                 # sysUpTime
        rec_str(f"{base}.4.0", p["contact"]),
        rec_str(f"{base}.5.0", p["hostname"]),
        rec_str(f"{base}.6.0", p["location"]),
        rec_int(f"{base}.7.0", 72),                           # sysServices: 72 = switching
    ]
    # HOST-RESOURCES-MIB -- hrSystemUptime (hardware/OS uptime, slightly ahead of sysUpTime)
    lines += [
        dyn_timeticks("1.3.6.1.2.1.25.1.1.0", hw_uptime),
    ]


def gen_interfaces_mib(p, lines):
    """IF-MIB -- 1.3.6.1.2.1.2.* and ifXTable 1.3.6.1.2.1.31.*"""
    total_ifaces = p["num_ports"] + p["num_uplinks"]
    base  = "1.3.6.1.2.1.2"
    is_10g = "4500" in p["model"] or "3850" in p["model"]
    lines.append(rec_int(f"{base}.1.0", total_ifaces))

    for i in range(1, total_ifaces + 1):
        is_uplink  = i > p["num_ports"]
        port_type  = ("TenGigabitEthernet" if is_10g and is_uplink else
                      "GigabitEthernet"    if is_uplink             else
                      "FastEthernet")
        slot       = 1
        port       = i if i <= p["num_ports"] else i - p["num_ports"]
        if_name    = f"{port_type}{slot}/0/{port}"
        speed      = iface_speed(i, p["num_ports"], p["num_uplinks"], is_10g)
        oper_status = 1 if random.random() > 0.1 else 2
        mac        = rand_mac()

        t = f"{base}.2.1"
        lines += [
            rec_int(f"{t}.1.{i}",   i),
            rec_str(f"{t}.2.{i}",   if_name),
            rec_int(f"{t}.3.{i}",   6),                                             # ethernetCsmacd
            rec_int(f"{t}.4.{i}",   1500),
            rec_gauge(f"{t}.5.{i}", min(speed * 1_000_000, 4_294_967_295)),         # ifSpeed (bps)
            rec_str(f"{t}.6.{i}",   hex_str(mac_hex(mac))),
            rec_int(f"{t}.7.{i}",   1),                                             # ifAdminStatus: up
            rec_int(f"{t}.8.{i}",   oper_status),
            dyn_timeticks(f"{t}.9.{i}", timeticks(random.randint(0, 3600 * 24 * 30))),
            dyn_counter32(f"{t}.10.{i}", rand_counter32(),              rate=random.randint(500,   50_000)),
            dyn_counter32(f"{t}.11.{i}", random.randint(0, 1_000_000),  rate=random.randint(50,    5_000)),
            dyn_counter32(f"{t}.12.{i}", random.randint(0, 5_000),      rate=random.randint(0,        50)),
            dyn_counter32(f"{t}.13.{i}", random.randint(0, 100),        rate=random.randint(0,         2)),
            dyn_counter32(f"{t}.14.{i}", random.randint(0, 50),         rate=random.randint(0,         1)),
            rec_counter32(f"{t}.15.{i}", 0),
            dyn_counter32(f"{t}.16.{i}", rand_counter32(),              rate=random.randint(500,   50_000)),
            dyn_counter32(f"{t}.17.{i}", random.randint(0, 1_000_000),  rate=random.randint(50,    5_000)),
            dyn_counter32(f"{t}.18.{i}", random.randint(0, 5_000),      rate=random.randint(0,        50)),
            dyn_counter32(f"{t}.19.{i}", random.randint(0, 100),        rate=random.randint(0,         2)),
            dyn_counter32(f"{t}.20.{i}", random.randint(0, 50),         rate=random.randint(0,         1)),
            rec_gauge(f"{t}.21.{i}", 0),
            rec_oid(f"{t}.22.{i}",  "0.0"),
        ]

        xt         = "1.3.6.1.2.1.31.1.1.1"
        short_name = (f"Te{slot}/0/{port}" if is_uplink else f"Gi{slot}/0/{port}")
        lines += [
            rec_str(f"{xt}.1.{i}",   short_name),
            dyn_counter32(f"{xt}.2.{i}",  random.randint(0, 50_000),    rate=random.randint(0, 200)),
            dyn_counter32(f"{xt}.3.{i}",  random.randint(0, 10_000),    rate=random.randint(0,  50)),
            dyn_counter32(f"{xt}.4.{i}",  random.randint(0, 50_000),    rate=random.randint(0, 200)),
            dyn_counter32(f"{xt}.5.{i}",  random.randint(0, 10_000),    rate=random.randint(0,  50)),
            dyn_counter64(f"{xt}.6.{i}",  rand_counter64(),              rate=random.randint(1_000, 100_000)),
            dyn_counter64(f"{xt}.7.{i}",  random.randint(0, 10_000_000), rate=random.randint(100,  10_000)),
            dyn_counter64(f"{xt}.8.{i}",  random.randint(0, 500_000),   rate=random.randint(0,    500)),
            dyn_counter64(f"{xt}.9.{i}",  random.randint(0, 100_000),   rate=random.randint(0,    100)),
            dyn_counter64(f"{xt}.10.{i}", rand_counter64(),              rate=random.randint(1_000, 100_000)),
            dyn_counter64(f"{xt}.11.{i}", random.randint(0, 10_000_000), rate=random.randint(100,  10_000)),
            dyn_counter64(f"{xt}.12.{i}", random.randint(0, 500_000),   rate=random.randint(0,    500)),
            dyn_counter64(f"{xt}.13.{i}", random.randint(0, 100_000),   rate=random.randint(0,    100)),
            rec_int(f"{xt}.14.{i}",  1),        # ifLinkUpDownTrapEnable
            rec_gauge(f"{xt}.15.{i}", speed),   # ifHighSpeed (Mbps)
            rec_int(f"{xt}.16.{i}",  1),        # ifPromiscuousMode
            rec_int(f"{xt}.17.{i}",  1),        # ifConnectorPresent
            rec_str(f"{xt}.18.{i}",  if_name),  # ifAlias
            dyn_timeticks(f"{xt}.19.{i}", timeticks(random.randint(0, 86_400))),
        ]


def gen_ip_mib(p, lines):
    """IP-MIB -- 1.3.6.1.2.1.4.*"""
    base = "1.3.6.1.2.1.4"
    lines += [
        rec_int(f"{base}.1.0",   1),
        rec_int(f"{base}.2.0",   64),
        dyn_counter32(f"{base}.3.0",  rand_counter32(),          rate=random.randint(100, 5_000)),
        dyn_counter32(f"{base}.4.0",  random.randint(0, 100),    rate=0),
        dyn_counter32(f"{base}.5.0",  random.randint(0, 100),    rate=0),
        dyn_counter32(f"{base}.6.0",  rand_counter32(),          rate=random.randint(100, 5_000)),
        dyn_counter32(f"{base}.7.0",  random.randint(0, 50),     rate=0),
        dyn_counter32(f"{base}.8.0",  random.randint(0, 50),     rate=0),
        dyn_counter32(f"{base}.9.0",  rand_counter32(),          rate=random.randint(100, 5_000)),
        dyn_counter32(f"{base}.10.0", rand_counter32(),          rate=random.randint(100, 5_000)),
        dyn_counter32(f"{base}.11.0", random.randint(0, 50),     rate=0),
        dyn_counter32(f"{base}.12.0", random.randint(0, 10),     rate=0),
        rec_int(f"{base}.13.0",  0),
        dyn_counter32(f"{base}.14.0", random.randint(0, 1_000),  rate=random.randint(0, 5)),
        dyn_counter32(f"{base}.15.0", random.randint(0, 1_000),  rate=random.randint(0, 5)),
        dyn_counter32(f"{base}.16.0", random.randint(0, 10),     rate=0),
        dyn_counter32(f"{base}.17.0", random.randint(0, 1_000),  rate=random.randint(0, 10)),
        dyn_counter32(f"{base}.18.0", random.randint(0, 10),     rate=0),
        dyn_counter32(f"{base}.19.0", random.randint(0, 2_000),  rate=random.randint(0, 20)),
    ]
    s = p["ip"]
    lines += [
        rec_ip(f"{base}.20.1.1.{s}",  s),
        rec_int(f"{base}.20.1.2.{s}", 1),
        rec_ip(f"{base}.20.1.3.{s}",  "255.255.255.0"),
        rec_int(f"{base}.20.1.4.{s}", 0),
        rec_int(f"{base}.20.1.5.{s}", 576),
    ]
    lines += [
        rec_ip("1.3.6.1.2.1.4.21.1.1.0.0.0.0",  "0.0.0.0"),
        rec_int("1.3.6.1.2.1.4.21.1.2.0.0.0.0", 1),
        rec_int("1.3.6.1.2.1.4.21.1.3.0.0.0.0", 1),
        rec_ip("1.3.6.1.2.1.4.21.1.7.0.0.0.0",  "192.168.1.1"),
        rec_ip("1.3.6.1.2.1.4.21.1.11.0.0.0.0", "0.0.0.0"),
        rec_int("1.3.6.1.2.1.4.21.1.12.0.0.0.0", 4),
    ]


def gen_entity_mib(p, lines):
    """ENTITY-MIB -- Physical inventory 1.3.6.1.2.1.47.1.1.1.1.*"""
    base = "1.3.6.1.2.1.47.1.1.1.1"
    entities = [
        (1,  p["model_descr"],    3,  "Chassis",       p["hw_version"], "1.0", p["ios_version"], p["serial"],   "Cisco Systems", p["model"],        1),
        (2,  "Supervisor Module", 9,  "Supervisor",     "V01",           "2.1", p["ios_version"], rand_serial(), "Cisco Systems", "SUP-720",          1),
        (3,  "Power Supply 1",    6,  "PowerSupply1",   "V02",           "N/A", "N/A",            rand_serial(), "Cisco Systems", "PWR-750W",         1),
        (4,  "Power Supply 2",    6,  "PowerSupply2",   "V02",           "N/A", "N/A",            rand_serial(), "Cisco Systems", "PWR-750W",         1),
        (5,  "Fan Tray",          7,  "FanTray",        "V01",           "N/A", "N/A",            rand_serial(), "Cisco Systems", "FAN-MOD-4",        1),
        (6,  "Flash Memory",      10, "Flash",          "V01",           "N/A", "N/A",            rand_serial(), "Cisco Systems", "MEM-256M",         0),
        (7,  "DRAM Memory",       10, "DRAM",           "V01",           "N/A", "N/A",            rand_serial(), "Cisco Systems", "MEM-2G",           0),
        (8,  "Line Card 1",       9,  "LineCard1",      "V03",           "1.0", p["ios_version"], rand_serial(), "Cisco Systems", "WS-X6748",         1),
        (9,  "SFP Module 1",      10, "SFP-Gi1/0/49",  "V01",           "N/A", "N/A",            rand_serial(), "Finisar Corp",  "FTRJ8519P1BNL",    0),
        (10, "SFP Module 2",      10, "SFP-Gi1/0/50",  "V01",           "N/A", "N/A",            rand_serial(), "Finisar Corp",  "FTRJ8519P1BNL",    0),
    ]
    for idx, descr, cls, name, hw, fw, sw, sn, mfg, model, fru in entities:
        lines += [
            rec_int(f"{base}.1.{idx}",  idx),
            rec_str(f"{base}.2.{idx}",  descr),
            rec_int(f"{base}.3.{idx}",  cls),
            rec_oid(f"{base}.4.{idx}",  "0.0"),
            rec_int(f"{base}.5.{idx}",  -1),
            rec_str(f"{base}.7.{idx}",  name),
            rec_str(f"{base}.8.{idx}",  hw),
            rec_str(f"{base}.9.{idx}",  fw),
            rec_str(f"{base}.10.{idx}", sw),
            rec_str(f"{base}.11.{idx}", sn),
            rec_str(f"{base}.12.{idx}", mfg),
            rec_str(f"{base}.13.{idx}", model),
            rec_str(f"{base}.14.{idx}", ""),
            rec_str(f"{base}.15.{idx}", ""),
            rec_int(f"{base}.16.{idx}", fru),
        ]


def gen_vlan_mib(p, lines):
    """Cisco VTP / VLAN MIB -- 1.3.6.1.4.1.9.9.46.*"""
    vtp = "1.3.6.1.4.1.9.9.46.1"
    lines += [
        rec_int(f"{vtp}.1.0",      1),
        rec_int(f"{vtp}.2.0",      1500),
        rec_int(f"{vtp}.6.1.1.1",  1),
        rec_str(f"{vtp}.6.1.1.2",  "MAIN"),
        rec_int(f"{vtp}.6.1.1.3",  2),
        rec_int(f"{vtp}.6.1.1.4",  random.randint(1, 100)),
        rec_str(f"{vtp}.6.1.1.5",  p["hostname"]),
        rec_int(f"{vtp}.6.1.1.8",  1),
        rec_int(f"{vtp}.6.1.1.12", 1),
    ]
    vlan_names = {
        1:    "default",     10:   "MGMT",         20:   "USERS",
        30:   "SERVERS",     40:   "VOIP",          50:   "PRINTERS",
        100:  "WIFI_GUEST",  110:  "WIFI_CORP",     200:  "STORAGE",
        999:  "NATIVE",      1002: "fddi-default",  1003: "token-ring-default",
        1004: "fddinet-default",   1005: "trnet-default",
    }
    vt = f"{vtp}.3.1.1"
    for vlan_id in sorted(list(vlan_names.keys())[:p["num_vlans"]]):
        name = vlan_names.get(vlan_id, f"VLAN{vlan_id:04d}")
        lines += [
            rec_int(f"{vt}.2.1.{vlan_id}", vlan_id),
            rec_str(f"{vt}.3.1.{vlan_id}", name),
            rec_int(f"{vt}.4.1.{vlan_id}", 1),
            rec_int(f"{vt}.5.1.{vlan_id}", 1),
            rec_int(f"{vt}.6.1.{vlan_id}", 1500),
        ]


def gen_spanning_tree_mib(p, lines):
    """BRIDGE-MIB STP -- 1.3.6.1.2.1.17.*"""
    base = "1.3.6.1.2.1.17"
    lines += [
        rec_int(f"{base}.1.0",  1),
        rec_int(f"{base}.2.0",  32768),
        dyn_timeticks(f"{base}.3.0", timeticks(random.randint(0, 86400))),
        dyn_counter32(f"{base}.4.0", random.randint(0, 50), rate=0),
        rec_str(f"{base}.5.0",  hex_str(mac_hex(rand_mac()))),
        rec_int(f"{base}.6.0",  0),
        rec_int(f"{base}.7.0",  1),
        rec_int(f"{base}.8.0",  2000),
        rec_int(f"{base}.9.0",  1500),
        rec_int(f"{base}.10.0", 1500),
        rec_int(f"{base}.11.0", 3000),
        rec_int(f"{base}.12.0", 2000),
        rec_int(f"{base}.13.0", 200),
        rec_int(f"{base}.14.0", 1500),
    ]
    pt = f"{base}.4.1"
    for i in range(1, min(p["num_ports"] + 1, 9)):
        lines += [
            rec_int(f"{pt}.1.{i}", i),
            rec_int(f"{pt}.2.{i}", random.choice([1, 2, 3, 4, 5])),
            rec_int(f"{pt}.3.{i}", 1),
            rec_int(f"{pt}.4.{i}", 128),
            rec_int(f"{pt}.5.{i}", random.randint(4, 200)),
            rec_int(f"{pt}.6.{i}", 1),
            rec_int(f"{pt}.7.{i}", 0),
            rec_str(f"{pt}.8.{i}", hex_str(mac_hex(rand_mac()))),
            rec_int(f"{pt}.9.{i}", i),
            dyn_counter32(f"{pt}.10.{i}", random.randint(0, 100), rate=0),
        ]


def gen_cdp_mib(p, lines):
    """Cisco CDP MIB -- 1.3.6.1.4.1.9.9.23.*"""
    base = "1.3.6.1.4.1.9.9.23.1"
    lines += [
        rec_int(f"{base}.1.0", 1),
        rec_int(f"{base}.2.0", 60),
        rec_int(f"{base}.3.0", 180),
        rec_str(f"{base}.4.0", p["hostname"]),
    ]
    ROUTER01_IOS = "Cisco IOS XE Software, Version 16.12.6"
    ROUTER02_IOS = "Cisco IOS XE Software, Version 16.12.5"
    CORE_IOS     = "Cisco IOS Software [Fuji], Catalyst L3 Switch (CAT3K_CAA-UNIVERSALK9-M) 16.12.5"
    ACCESS_IOS   = "C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4"
    per_device = {
        "NYC-CORE-SW-01":   [
            ("NYC-WAN-RTR-01", "192.168.1.1",  "GigabitEthernet0/0/0",  "GigabitEthernet1/0/49", "cisco ISR4451-X/K9",      ROUTER01_IOS, 40),
            ("NYC-ACC-SW-01",  "192.168.1.11", "GigabitEthernet1/0/49", "GigabitEthernet1/0/50", "cisco WS-C2960X-48FPD-L", ACCESS_IOS,   8),
        ],
        "NYC-ACC-SW-01": [
            ("NYC-CORE-SW-01", "192.168.1.10", "GigabitEthernet1/0/50", "GigabitEthernet1/0/49", "cisco WS-C3850-48P",      CORE_IOS,     8),
        ],
        "NYC-DIST-SW-01":   [
            ("NYC-WAN-RTR-01", "192.168.1.1",  "GigabitEthernet0/0/1",  "GigabitEthernet1/0/15", "cisco ISR4451-X/K9",      ROUTER01_IOS, 40),
            ("NYC-WAN-RTR-02", "192.168.1.2",  "GigabitEthernet0/0/0",  "GigabitEthernet1/0/16", "cisco ISR4331/K9",        ROUTER02_IOS, 40),
        ],
    }
    ct = f"{base}.2.1.1"
    for idx, (nbr_host, nbr_ip, nbr_port, local_port, platform, ios, caps) in \
            enumerate(per_device.get(p["hostname"], []), 1):
        lines += [
            rec_str(f"{ct}.1.{idx}.{idx}",  nbr_host),
            rec_ip( f"{ct}.4.{idx}.{idx}",  nbr_ip),
            rec_str(f"{ct}.6.{idx}.{idx}",  nbr_port),
            rec_str(f"{ct}.7.{idx}.{idx}",  local_port),
            rec_int(f"{ct}.5.{idx}.{idx}",  caps),
            rec_str(f"{ct}.8.{idx}.{idx}",  platform),
            rec_str(f"{ct}.10.{idx}.{idx}", ios),
            rec_int(f"{ct}.11.{idx}.{idx}", 1),
        ]


def gen_lldp_mib(p, lines):
    """LLDP-MIB -- 1.0.8802.1.1.2.*"""
    base = "1.0.8802.1.1.2.1"
    lines += [
        rec_int(f"{base}.1.1.0", 2),
        rec_int(f"{base}.1.2.0", 120),
        rec_int(f"{base}.1.3.0", 5),
        rec_int(f"{base}.1.4.0", 1),
        rec_int(f"{base}.1.5.0", 30),
        rec_str(f"{base}.2.1.0", p["hostname"]),
        rec_str(f"{base}.2.2.0", f"{p['model_descr']} IOS {p['ios_version']}"),
        rec_int(f"{base}.2.3.0", 4),
        rec_int(f"{base}.2.4.0", 4),
    ]
    for i in range(1, 5):
        lines += [
            rec_int(f"{base}.2.6.1.1.{i}", i),
            rec_int(f"{base}.2.6.1.2.{i}", 5),
            rec_str(f"{base}.2.6.1.3.{i}", f"Gi1/0/{i}"),
            rec_str(f"{base}.2.6.1.4.{i}", f"GigabitEthernet1/0/{i}"),
        ]


def gen_cisco_envmon_mib(p, lines):
    """CISCO-ENVMON-MIB -- temperature, voltage, fans, PSU  1.3.6.1.4.1.9.9.13.*"""
    base = "1.3.6.1.4.1.9.9.13.1"
    # Temperature sensors
    tt = f"{base}.3.1"
    for idx, descr, temp, low, high, noise in [
        (1, "Inlet",      random.randint(20, 30), 18, 32, 2),
        (2, "Outlet",     random.randint(30, 45), 28, 48, 3),
        (3, "CPU",        random.randint(45, 65), 42, 68, 4),
        (4, "Supervisor", random.randint(40, 60), 38, 63, 3),
    ]:
        mid = (low + high) // 2
        amp = max(1, (high - low) // 2 - noise)
        lines += [
            rec_int(f"{tt}.1.{idx}", idx),
            rec_str(f"{tt}.2.{idx}", descr),
            dyn_integer_sin(f"{tt}.3.{idx}", mid, midpoint=mid, amplitude=amp, period_s=120, noise=noise),
            rec_int(f"{tt}.4.{idx}", 70),
            rec_int(f"{tt}.6.{idx}", 1 if temp < 70 else 2),
        ]
    # Voltage sensors
    vt = f"{base}.2.1"
    for idx, descr, val, hi, lo in [
        (1, "+3.3V",   3300,  3465,  3135),
        (2, "+5.0V",   5000,  5250,  4750),
        (3, "+12.0V",  12000, 12600, 11400),
        (4, "-12.0V", -12000,-11400,-12600),
    ]:
        mid = (hi + lo) // 2
        amp = abs(hi - lo) // 20
        lines += [
            rec_int(f"{vt}.1.{idx}", idx),
            rec_str(f"{vt}.2.{idx}", descr),
            dyn_integer_sin(f"{vt}.3.{idx}", val + random.randint(-50, 50), midpoint=mid, amplitude=amp, period_s=300, noise=abs(val) // 500),
            rec_int(f"{vt}.4.{idx}", hi),
            rec_int(f"{vt}.5.{idx}", lo),
            rec_int(f"{vt}.7.{idx}", 1),
        ]
    # Fan status
    ft = f"{base}.4.1"
    for idx in range(1, 4):
        lines += [
            rec_int(f"{ft}.1.{idx}", idx),
            rec_str(f"{ft}.2.{idx}", f"Fan_{idx}"),
            rec_int(f"{ft}.3.{idx}", 1),
        ]
    # Power supply
    pst = f"{base}.5.1"
    for idx in range(1, 3):
        lines += [
            rec_int(f"{pst}.1.{idx}", idx),
            rec_str(f"{pst}.2.{idx}", f"PowerSupply{idx}"),
            rec_int(f"{pst}.3.{idx}", 1),
        ]


def gen_cisco_process_mib(p, lines):
    """CISCO-PROCESS-MIB + CISCO-MEMORY-POOL-MIB -- 1.3.6.1.4.1.9.9.109.* / 48.*"""
    base     = "1.3.6.1.4.1.9.9.109.1"
    cpu_5s   = random.randint(5, 30)
    cpu_1m   = random.randint(5, 25)
    cpu_5m   = random.randint(5, 20)
    mem_total = 4_294_967_295
    mem_used  = random.randint(500_000_000, 2_000_000_000)
    mem_free  = mem_total - mem_used

    lines += [
        rec_int(f"{base}.1.1.1.1.1",   1),
        dyn_gauge_sin(f"{base}.1.1.1.2.1", cpu_5s, midpoint=cpu_5s, amplitude=10, period_s=30,  noise=3),
        dyn_gauge_sin(f"{base}.1.1.1.3.1", cpu_1m, midpoint=cpu_1m, amplitude=8,  period_s=60,  noise=2),
        dyn_gauge_sin(f"{base}.1.1.1.4.1", cpu_5m, midpoint=cpu_5m, amplitude=5,  period_s=300, noise=1),
        dyn_gauge_sin(f"{base}.1.1.1.5.1", cpu_5s, midpoint=cpu_5s, amplitude=10, period_s=30,  noise=3),
        dyn_gauge_sin(f"{base}.1.1.1.6.1", cpu_1m, midpoint=cpu_1m, amplitude=8,  period_s=60,  noise=2),
        dyn_gauge_sin(f"{base}.1.1.1.7.1", cpu_5m, midpoint=cpu_5m, amplitude=5,  period_s=300, noise=1),
        dyn_gauge_sin(f"{base}.1.1.1.8.1", cpu_5m, midpoint=cpu_5m, amplitude=5,  period_s=300, noise=1),
    ]
    pt = "1.3.6.1.4.1.9.9.109.1.2.1.1"
    for pid, name, cpu, mem, runtime in [
        (1,  "Chunk Manager",      0, 1024,  100),
        (2,  "Load Meter",         0, 2048,  200),
        (3,  "Exec",               1, 4096,  500),
        (4,  "Spanning Tree",      2, 8192,  1000),
        (5,  "ARP Input",          1, 2048,  300),
        (6,  "IP Input",           3, 16384, 2000),
        (7,  "DHCP Snooping",      1, 4096,  500),
        (8,  "CDP Protocol",       1, 4096,  400),
        (9,  "BGP Router",         0, 32768, 5000),
        (10, "OSPF Hello",         1, 8192,  1000),
        (11, "STP Listener",       1, 4096,  300),
        (12, "SNMP ENGINE",        2, 16384, 3000),
        (13, "SSH Process",        1, 8192,  1000),
        (14, "HTTP Secure Server", 0, 8192,  800),
        (15, "NetFlow Export",     1, 4096,  200),
    ]:
        lines += [
            rec_int(f"{pt}.1.1.{pid}", 1),
            rec_int(f"{pt}.2.1.{pid}", pid),
            rec_str(f"{pt}.3.1.{pid}", name),
            rec_int(f"{pt}.4.1.{pid}", cpu),
            rec_int(f"{pt}.5.1.{pid}", mem),
            dyn_counter32(f"{pt}.6.1.{pid}", runtime, rate=random.randint(1, 20)),
        ]
    # CISCO-MEMORY-POOL-MIB
    mp      = "1.3.6.1.4.1.9.9.48.1.1.1"
    mem_amp = min(50_000_000, abs(mem_free - mem_used) // 8)
    lines += [
        rec_int(f"{mp}.1.1",  1),
        rec_str(f"{mp}.2.1",  "Processor"),
        dyn_gauge_sin(f"{mp}.5.1", mem_used,      midpoint=mem_used,      amplitude=mem_amp,     period_s=60, noise=2_000_000),
        dyn_gauge_sin(f"{mp}.6.1", mem_free,      midpoint=mem_free,      amplitude=mem_amp,     period_s=60, noise=2_000_000),
        dyn_gauge_sin(f"{mp}.7.1", mem_free // 2, midpoint=mem_free // 2, amplitude=mem_amp // 2, period_s=60),
        rec_int(f"{mp}.1.2",  2),
        rec_str(f"{mp}.2.2",  "I/O"),
        dyn_gauge_steady(f"{mp}.5.2", random.randint(50_000_000,  200_000_000),  50_000_000,  200_000_000,  5_000_000),
        dyn_gauge_steady(f"{mp}.6.2", random.randint(100_000_000, 500_000_000), 100_000_000, 500_000_000, 10_000_000),
        dyn_gauge_steady(f"{mp}.7.2", random.randint(50_000_000,  200_000_000),  50_000_000,  200_000_000,  5_000_000),
    ]


def gen_poe_mib(p, lines):
    """CISCO-POWER-ETHERNET-EXT-MIB -- 1.3.6.1.4.1.9.9.402.*"""
    if not p["poe_capable"]:
        return
    base = "1.3.6.1.4.1.9.9.402.1"
    for i in range(1, p["num_ports"] + 1):
        power_mw = random.randint(0, 30_000) if random.random() > 0.3 else 0
        status   = 3 if power_mw > 0 else 1
        lines += [
            rec_int(f"{base}.2.1.1.{i}", i),
            rec_int(f"{base}.2.1.3.{i}", status),
            rec_int(f"{base}.2.1.6.{i}", power_mw),
            rec_int(f"{base}.2.1.7.{i}", 30_000),
            rec_int(f"{base}.2.1.8.{i}", power_mw + random.randint(-100, 100)),
            rec_int(f"{base}.2.1.4.{i}", random.choice([0, 1, 2, 3])),
        ]
    total_power = random.randint(0, 720_000)
    lines += [
        rec_int(f"{base}.3.1.1.1", 1),
        rec_int(f"{base}.3.1.2.1", 740_000),
        rec_int(f"{base}.3.1.3.1", total_power),
        rec_int(f"{base}.3.1.4.1", 740_000 - total_power),
    ]


def gen_etherlike_mib(p, lines):
    """EtherLike-MIB -- 1.3.6.1.2.1.10.7.2.1.*"""
    base = "1.3.6.1.2.1.10.7.2.1"
    for i in range(1, p["num_ports"] + 1):
        lines += [
            rec_int(f"{base}.1.{i}",  i),
            dyn_counter32(f"{base}.2.{i}",  random.randint(0, 100), rate=0),
            dyn_counter32(f"{base}.3.{i}",  random.randint(0, 100), rate=0),
            dyn_counter32(f"{base}.4.{i}",  random.randint(0, 500), rate=random.randint(0, 2)),
            dyn_counter32(f"{base}.5.{i}",  random.randint(0, 200), rate=random.randint(0, 1)),
            dyn_counter32(f"{base}.6.{i}",  random.randint(0, 50),  rate=0),
            dyn_counter32(f"{base}.7.{i}",  random.randint(0, 100), rate=random.randint(0, 1)),
            dyn_counter32(f"{base}.8.{i}",  random.randint(0, 50),  rate=0),
            dyn_counter32(f"{base}.9.{i}",  random.randint(0, 20),  rate=0),
            dyn_counter32(f"{base}.10.{i}", random.randint(0, 50),  rate=0),
            dyn_counter32(f"{base}.11.{i}", random.randint(0, 20),  rate=0),
            dyn_counter32(f"{base}.13.{i}", random.randint(0, 20),  rate=0),
            rec_int(f"{base}.14.{i}", 3),   # dot3StatsDuplexStatus (legacy)
            rec_int(f"{base}.19.{i}", 3),   # dot3StatsDuplexStatus (RFC 3635)
        ]


def gen_rmon_mib(p, lines):
    """RMON-MIB -- Statistics 1.3.6.1.2.1.16.1.1.1.*"""
    base = "1.3.6.1.2.1.16.1.1.1"
    for i in range(1, min(p["num_ports"] + 1, 9)):
        lines += [
            rec_int(f"{base}.1.{i}",  i),
            rec_int(f"{base}.2.{i}",  i),
            dyn_counter32(f"{base}.3.{i}",  rand_counter32(),           rate=random.randint(1_000, 80_000)),
            dyn_counter32(f"{base}.4.{i}",  rand_counter32(),           rate=random.randint(100,   8_000)),
            dyn_counter32(f"{base}.5.{i}",  random.randint(0, 100),     rate=random.randint(0,        50)),
            dyn_counter32(f"{base}.6.{i}",  random.randint(0, 5_000),   rate=random.randint(0,       200)),
            dyn_counter32(f"{base}.7.{i}",  random.randint(0, 50),      rate=0),
            dyn_counter32(f"{base}.8.{i}",  random.randint(0, 20),      rate=0),
            dyn_counter32(f"{base}.9.{i}",  random.randint(0, 20),      rate=0),
            dyn_counter32(f"{base}.10.{i}", random.randint(0, 10),      rate=0),
            dyn_counter32(f"{base}.11.{i}", random.randint(0, 10),      rate=0),
            dyn_counter32(f"{base}.12.{i}", random.randint(0, 50),      rate=0),
            dyn_counter32(f"{base}.13.{i}", rand_counter32(),           rate=random.randint(500,  5_000)),
            dyn_counter32(f"{base}.14.{i}", rand_counter32(),           rate=random.randint(200,  3_000)),
            dyn_counter32(f"{base}.15.{i}", random.randint(0, 500_000), rate=random.randint(50,   1_000)),
            dyn_counter32(f"{base}.16.{i}", random.randint(0, 100_000), rate=random.randint(10,     500)),
            dyn_counter32(f"{base}.17.{i}", random.randint(0, 50_000),  rate=random.randint(5,      200)),
            dyn_counter32(f"{base}.18.{i}", random.randint(0, 10_000),  rate=random.randint(2,      100)),
            rec_str(f"{base}.19.{i}", p["hostname"]),
            rec_int(f"{base}.20.{i}", 1),
        ]


def gen_cisco_port_security(p, lines):
    """CISCO-PORT-SECURITY-MIB -- 1.3.6.1.4.1.9.9.315.1.2.1.1.*"""
    base = "1.3.6.1.4.1.9.9.315.1.2.1.1"
    for i in range(1, p["num_ports"] + 1):
        lines += [
            rec_int(f"{base}.1.{i}", i),
            rec_int(f"{base}.2.{i}", random.choice([1, 2])),
            rec_int(f"{base}.3.{i}", 1),
            rec_int(f"{base}.4.{i}", random.randint(1, 10)),
            rec_int(f"{base}.5.{i}", random.randint(0, 5)),
            rec_int(f"{base}.6.{i}", random.randint(0, 2)),
            rec_int(f"{base}.7.{i}", random.choice([1, 2, 3])),
        ]


def gen_cisco_stack_mib(p, lines):
    """CISCO-STACKWISE-MIB -- 1.3.6.1.4.1.9.9.500.*"""
    if not p["stack_capable"]:
        return
    base = "1.3.6.1.4.1.9.9.500.1"
    lines += [rec_int(f"{base}.1.0", p["num_stack_members"])]
    st = f"{base}.2.1.1"
    for idx in range(1, p["num_stack_members"] + 1):
        lines += [
            rec_int(f"{st}.1.{idx}", idx),
            rec_int(f"{st}.2.{idx}", 1 if idx == 1 else 2),
            rec_int(f"{st}.3.{idx}", 1),
            rec_str(f"{st}.4.{idx}", p["model"]),
            rec_str(f"{st}.5.{idx}", rand_serial()),
            rec_str(f"{st}.6.{idx}", p["hw_version"]),
            rec_str(f"{st}.7.{idx}", p["ios_version"]),
            rec_int(f"{st}.8.{idx}", 1),
        ]


def gen_cisco_qos_mib(p, lines):
    """CISCO-CLASS-BASED-QOS-MIB -- 1.3.6.1.4.1.9.9.166.*"""
    base = "1.3.6.1.4.1.9.9.166.1"
    for pm_idx, pm_name in [(1, "NETWORK-QOS-IN"), (2, "NETWORK-QOS-OUT")]:
        lines += [
            rec_int(f"{base}.2.1.1.{pm_idx}", pm_idx),
            rec_str(f"{base}.2.1.2.{pm_idx}", pm_name),
        ]
        for cm_idx, cm_name, pkts in [
            (1, "VOICE",        random.randint(1_000,   50_000)),
            (2, "VIDEO",        random.randint(5_000,  100_000)),
            (3, "CRITICAL-APP", random.randint(10_000, 500_000)),
            (4, "SCAVENGER",    random.randint(1_000,   10_000)),
            (5, "DEFAULT",      rand_counter32()),
        ]:
            key      = f"{pm_idx}.{cm_idx}"
            pkt_rate = random.randint(10, 500)
            byt_rate = pkt_rate * random.randint(64, 1500)
            lines += [
                rec_int(f"{base}.5.1.1.{key}",   cm_idx),
                rec_str(f"{base}.5.1.2.{key}",   cm_name),
                dyn_counter64(f"{base}.5.1.11.{key}", pkts * random.randint(100, 1000), rate=pkt_rate),
                dyn_counter64(f"{base}.5.1.12.{key}", pkts * random.randint(64, 1500),  rate=byt_rate),
                dyn_counter64(f"{base}.5.1.13.{key}", random.randint(0, 1_000),         rate=0),
                dyn_counter64(f"{base}.5.1.14.{key}", random.randint(0, 500),           rate=0),
            ]


def gen_snmp_mib(p, lines):
    """SNMP-MIB -- 1.3.6.1.2.1.11.*"""
    base = "1.3.6.1.2.1.11"
    lines += [
        dyn_counter32(f"{base}.1.0",  rand_counter32(), rate=random.randint(1, 10)),
        dyn_counter32(f"{base}.2.0",  rand_counter32(), rate=random.randint(1, 10)),
        dyn_counter32(f"{base}.3.0",  random.randint(0, 100),  rate=0),
        dyn_counter32(f"{base}.4.0",  random.randint(0, 50),   rate=0),
        dyn_counter32(f"{base}.5.0",  random.randint(0, 50),   rate=0),
        dyn_counter32(f"{base}.6.0",  random.randint(0, 20),   rate=0),
        dyn_counter32(f"{base}.8.0",  rand_counter32(), rate=random.randint(1, 5)),
        dyn_counter32(f"{base}.13.0", rand_counter32(), rate=random.randint(1, 10)),
        dyn_counter32(f"{base}.14.0", rand_counter32(), rate=random.randint(1, 10)),
        dyn_counter32(f"{base}.15.0", random.randint(0, 1_000), rate=0),
        dyn_counter32(f"{base}.18.0", rand_counter32(), rate=random.randint(1, 10)),
        dyn_counter32(f"{base}.19.0", random.randint(0, 100),   rate=0),
        dyn_counter32(f"{base}.20.0", rand_counter32(), rate=random.randint(1, 5)),
        dyn_counter32(f"{base}.22.0", rand_counter32(), rate=random.randint(1, 10)),
        dyn_counter32(f"{base}.24.0", rand_counter32(), rate=random.randint(1, 5)),
        dyn_counter32(f"{base}.27.0", rand_counter32(), rate=random.randint(1, 10)),
        dyn_counter32(f"{base}.28.0", random.randint(0, 100),   rate=0),
        rec_int(f"{base}.30.0", 1),
        dyn_counter32(f"{base}.31.0", random.randint(0, 50), rate=0),
        dyn_counter32(f"{base}.32.0", random.randint(0, 50), rate=0),
    ]


def gen_tcp_udp_mib(p, lines):
    """TCP-MIB / UDP-MIB -- 1.3.6.1.2.1.6.* / 1.3.6.1.2.1.7.*"""
    tb = "1.3.6.1.2.1.6"
    lines += [
        rec_int(f"{tb}.1.0",  4),
        rec_int(f"{tb}.2.0",  200),
        rec_int(f"{tb}.3.0",  120_000),
        rec_int(f"{tb}.4.0",  256),
        dyn_counter32(f"{tb}.5.0",  random.randint(0, 5_000),  rate=random.randint(0, 5)),
        dyn_counter32(f"{tb}.6.0",  random.randint(0, 2_000),  rate=random.randint(0, 3)),
        dyn_counter32(f"{tb}.7.0",  random.randint(0, 100),    rate=0),
        dyn_counter32(f"{tb}.8.0",  random.randint(0, 100),    rate=0),
        dyn_gauge_steady(f"{tb}.9.0", random.randint(1, 50), 1, 100, 5),
        dyn_counter32(f"{tb}.10.0", rand_counter32(), rate=random.randint(50, 2_000)),
        dyn_counter32(f"{tb}.11.0", rand_counter32(), rate=random.randint(50, 2_000)),
        dyn_counter32(f"{tb}.12.0", random.randint(0, 500),    rate=random.randint(0, 2)),
        dyn_counter32(f"{tb}.14.0", random.randint(0, 100),    rate=0),
        dyn_counter32(f"{tb}.15.0", random.randint(0, 100),    rate=0),
    ]
    ub = "1.3.6.1.2.1.7"
    lines += [
        dyn_counter32(f"{ub}.1.0", rand_counter32(), rate=random.randint(50, 2_000)),
        dyn_counter32(f"{ub}.2.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{ub}.3.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{ub}.4.0", rand_counter32(), rate=random.randint(50, 2_000)),
    ]


def gen_ospf_mib(p, lines):
    """OSPF-MIB -- 1.3.6.1.2.1.14.*"""
    base = "1.3.6.1.2.1.14"
    lines += [
        rec_ip(f"{base}.1.1.0",   p["ip"]),
        rec_int(f"{base}.1.2.0",  1),
        rec_int(f"{base}.1.3.0",  2),
        rec_int(f"{base}.1.4.0",  0),
        rec_int(f"{base}.1.5.0",  0),
        dyn_counter32(f"{base}.1.7.0", random.randint(0, 1_000), rate=random.randint(0, 3)),
        dyn_counter32(f"{base}.1.8.0", random.randint(0, 5_000), rate=random.randint(0, 5)),
        rec_int(f"{base}.1.9.0",  1000),
        rec_int(f"{base}.1.11.0", 0),
    ]


def gen_bgp_mib(p, lines):
    """BGP4-MIB -- 1.3.6.1.2.1.15.*"""
    base = "1.3.6.1.2.1.15"
    lines += [
        rec_int(f"{base}.1.0", 4),          # bgpVersion
        rec_ip(f"{base}.2.0",  p["ip"]),    # bgpIdentifier (router-id)
    ]


def gen_cisco_acl_mib(p, lines):
    """CISCO-IP-TAP-MIB / ACL counters -- 1.3.6.1.4.1.9.9.278.1.1.1.1.*"""
    base = "1.3.6.1.4.1.9.9.278.1.1.1.1"
    for i in range(1, 6):
        lines += [
            rec_int(f"{base}.1.{i}", i),
            rec_str(f"{base}.2.{i}", f"ACL-{i*10}"),
            rec_counter64(f"{base}.3.{i}", rand_counter64()),
            rec_counter64(f"{base}.4.{i}", rand_counter64()),
        ]


def gen_cisco_ntp_mib(p, lines):
    """CISCO-NTP-MIB -- 1.3.6.1.4.1.9.9.168.1.1.*"""
    base = "1.3.6.1.4.1.9.9.168.1.1"
    lines += [
        rec_int(f"{base}.1.0", 1),
        rec_str(f"{base}.2.0", "192.168.1.100"),
        rec_int(f"{base}.3.0", 2),
        rec_int(f"{base}.4.0", 0),
        rec_int(f"{base}.5.0", 64),
        rec_int(f"{base}.6.0", 100),
        rec_int(f"{base}.7.0", 1),
    ]


def gen_cisco_syslog_mib(p, lines):
    """CISCO-SYSLOG-MIB -- 1.3.6.1.4.1.9.9.41.1.*"""
    base = "1.3.6.1.4.1.9.9.41.1"
    lines += [
        rec_int(f"{base}.1.0", 6),
        rec_int(f"{base}.2.0", 500),
        rec_int(f"{base}.3.0", 50),
        rec_int(f"{base}.4.0", 200),
    ]


def gen_cisco_flash_mib(p, lines):
    """CISCO-FLASH-MIB -- 1.3.6.1.4.1.9.9.10.1.*"""
    base = "1.3.6.1.4.1.9.9.10.1"
    lines += [
        rec_int(f"{base}.1.0",       1),
        rec_int(f"{base}.1.1.1.1.1", 1),
        rec_str(f"{base}.1.1.1.2.1", "flash0"),
        rec_gauge(f"{base}.1.1.1.3.1", 268_435_456),
        rec_gauge(f"{base}.1.1.1.4.1", 134_217_728),
        rec_int(f"{base}.1.1.1.5.1",  1),
        rec_str(f"{base}.1.1.1.6.1",  f"{p['model']}-universalk9.{p['ios_version']}.bin"),
        rec_str(f"{base}.1.1.1.10.1", p["model"]),
        rec_str(f"{base}.1.1.1.11.1", p["serial"]),
    ]


# -----------------------------------------------------------------------------
#  Main generator
# -----------------------------------------------------------------------------

def generate_device_snmprec(device: dict, output_dir: str):
    random.seed(hash(device["name"]) % 2**31)   # deterministic per device

    lines = []
    gen_system_mib(device, lines)
    gen_interfaces_mib(device, lines)
    gen_ip_mib(device, lines)
    gen_entity_mib(device, lines)
    gen_vlan_mib(device, lines)
    gen_spanning_tree_mib(device, lines)
    gen_cdp_mib(device, lines)
    gen_lldp_mib(device, lines)
    gen_cisco_envmon_mib(device, lines)
    gen_cisco_process_mib(device, lines)
    gen_poe_mib(device, lines)
    gen_etherlike_mib(device, lines)
    gen_rmon_mib(device, lines)
    gen_cisco_port_security(device, lines)
    gen_cisco_stack_mib(device, lines)
    gen_cisco_qos_mib(device, lines)
    gen_snmp_mib(device, lines)
    gen_tcp_udp_mib(device, lines)
    gen_ospf_mib(device, lines)
    gen_bgp_mib(device, lines)
    gen_cisco_acl_mib(device, lines)
    gen_cisco_ntp_mib(device, lines)
    gen_cisco_syslog_mib(device, lines)
    gen_cisco_flash_mib(device, lines)

    # Sort by OID
    def oid_key(r):
        try:
            return tuple(int(x) for x in r.split("|")[0].split("."))
        except ValueError:
            return (999,)

    lines.sort(key=oid_key)

    out_path = os.path.join(output_dir, f"{device['name']}.snmprec")
    with open(out_path, "w") as f:
        f.write(f"# ============================================================\n")
        f.write(f"# Cisco Switch SNMP Simulator Data\n")
        f.write(f"# Device  : {device['model_descr']}\n")
        f.write(f"# Hostname: {device['hostname']}\n")
        f.write(f"# Serial  : {device['serial']}\n")
        f.write(f"# IOS     : {device['ios_version']}\n")
        f.write(f"# IP      : {device['ip']}\n")
        f.write(f"# Generated: {datetime.utcnow().isoformat()}Z\n")
        f.write(f"# Community: {device['community']}\n")
        f.write(f"# MIBs covered:\n")
        f.write(f"#   RFC1213 System, IF-MIB, IP-MIB, SNMP-MIB, TCP-MIB, UDP-MIB\n")
        f.write(f"#   ENTITY-MIB, HOST-RESOURCES-MIB (hrSystemUptime)\n")
        f.write(f"#   BRIDGE-MIB (STP), EtherLike-MIB, RMON-MIB\n")
        f.write(f"#   CISCO-VTP-MIB, CISCO-CDP-MIB, LLDP-MIB\n")
        f.write(f"#   CISCO-ENVMON-MIB, CISCO-PROCESS-MIB, CISCO-MEMORY-POOL-MIB\n")
        f.write(f"#   CISCO-POWER-ETHERNET-EXT-MIB, CISCO-PORT-SECURITY-MIB\n")
        f.write(f"#   CISCO-STACKWISE-MIB, CISCO-CLASS-BASED-QOS-MIB\n")
        f.write(f"#   OSPF-MIB, BGP4-MIB, CISCO-NTP-MIB\n")
        f.write(f"#   CISCO-SYSLOG-MIB, CISCO-FLASH-MIB\n")
        f.write(f"# ============================================================\n")
        for line in lines:
            f.write(line + "\n")

    print(f"  [OK] {out_path}  ({len(lines)} OIDs)")
    return out_path


def main():
    parser = argparse.ArgumentParser(description="Generate Cisco Switch .snmprec files")
    parser.add_argument("--output-dir", default="./snmp_data",
                        help="Output directory for .snmprec files")
    parser.add_argument("--devices", nargs="*",
                        help="Device names to generate (default: all)")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    devices = DEVICE_PROFILES
    if args.devices:
        devices = [d for d in DEVICE_PROFILES if d["name"] in args.devices]

    print(f"\nGenerating SNMP data for {len(devices)} Cisco switch(es)...")
    for device in devices:
        print(f"\n  -> {device['name']} ({device['model_descr']})")
        generate_device_snmprec(device, args.output_dir)

    print(f"\nDone! Files written to: {args.output_dir}")


if __name__ == "__main__":
    main()
