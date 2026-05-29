#!/usr/bin/env python3
"""
Juniper EX4300 Switch SNMP Data Generator
Generates .snmprec files for snmpsim simulating Juniper EX-series switches.

Covers:
  - System MIB (RFC 1213 / SNMPv2-MIB)
  - IF-MIB (RFC 2863) + ifXTable (RFC 2863)
  - ENTITY-MIB (RFC 2737) — chassis/FPC/PIC/ports
  - JUNIPER-MIB (1.3.6.1.4.1.2636.3) — Junos system OIDs
  - JUNIPER-CHASSIS-MIB (1.3.6.1.4.1.2636.3.1) — routing-engine, FPC, PIC
  - JUNIPER-MIB operating (1.3.6.1.4.1.2636.3.1.13) — RE CPU/memory
  - JUNIPER-ALARM-MIB (1.3.6.1.4.1.2636.3.4) — chassis alarms
  - JUNIPER-IF-MIB (1.3.6.1.4.1.2636.3.3) — interface input/output
  - JUNIPER-DOM-MIB (1.3.6.1.4.1.2636.3.60) — optical transceiver data
  - JUNIPER-MAC-MIB (1.3.6.1.4.1.2636.3.40) — MAC table
  - LLDP-MIB (1.0.8802.1.1.2) — neighbour discovery (replaces CDP on Juniper)
  - OSPF-MIB — adjacencies (EX4300 runs OSPF in IRB/L3 mode)
  - BGP4-MIB — optional iBGP to core router
  - IP-MIB — routing/forwarding
  - JUNIPER-RSVP-MIB (1.3.6.1.4.1.2636.3.2) — minimal placeholder

Profiles:
  juniper1 — EX4300-48P  (JNX-SW-01, 172.28.0.31)  48×GE + 4×SFP+ uplinks
  juniper2 — EX4300-24T  (JNX-SW-02, 172.28.0.32)  24×GE + 4×SFP+ uplinks

Network integration:
  JNX-SW-01 uplinks to CORE-SW-01 (via LLDP)
  JNX-SW-02 uplinks to DIST-SW-01 (via LLDP)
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
    return "".join(random.choices(chars, k=10))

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
        days = random.randint(20, 400)
    return timeticks(days * 86400 + random.randint(0, 86399))

def rand_counter32():
    return random.randint(100_000, 3_000_000_000)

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

def rec(oid, type_code, value):    return f"{oid}|{type_code}|{value}"
def rec_str(oid, v):               return rec(oid, TYPE_OCTET_STRING, v)
def rec_int(oid, v):               return rec(oid, TYPE_INTEGER, str(v))
def rec_oid(oid, v):               return rec(oid, TYPE_OID, v)
def rec_ip(oid, v):                return rec(oid, TYPE_IPADDRESS, v)
def rec_ticks(oid, v):             return rec(oid, TYPE_TIMETICKS, str(v))
def rec_c32(oid, v):               return rec(oid, TYPE_COUNTER32, str(v))
def rec_g32(oid, v):               return rec(oid, TYPE_GAUGE32, str(v))
def rec_c64(oid, v):               return rec(oid, TYPE_COUNTER64, str(v))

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
#  Device profiles
# ─────────────────────────────────────────────
JUNIPER_PROFILES = [
    {
        "name":         "juniper1",
        "model":        "EX4300-48P",
        "model_descr":  "Juniper Networks EX4300-48P Ethernet Switch",
        "junos_ver":    "21.4R3.15",
        "hw_rev":       "REV 19",
        "serial":       rand_serial(),
        "hostname":     "NYC-JNX-SW-01",
        "location":     "NYC-DC1-Row-A-Rack-03",
        "contact":      "netops@kyndryl.com",
        "mgmt_ip":      "192.168.1.31",
        "loopback_ip":  "10.0.1.31",
        "community":    "public",
        "num_ge_ports": 48,
        "num_uplinks":  4,   # SFP+ 10G uplinks
        # LLDP neighbors (uplink ports xe-0/0/0..3)
        "lldp_neighbors": [
            {"local_port": "xe-0/0/0", "local_idx": 49, "remote_sysname": "NYC-CORE-SW-01", "remote_port": "Te1/0/49", "remote_ip": "192.168.1.10"},
            {"local_port": "xe-0/0/1", "local_idx": 50, "remote_sysname": "NYC-CORE-SW-01", "remote_port": "Te1/0/50", "remote_ip": "192.168.1.10"},
        ],
        # OSPF adjacencies (IRB0 — L3 vlan interface)
        "ospf_neighbors": [
            {"router_id": "10.0.1.1",  "neighbor_ip": "192.168.1.10", "if_name": "irb.0", "state": 8},
        ],
        # IRB (L3 interfaces)
        "irb_interfaces": [
            {"vlan": 10, "ip": "10.10.10.1", "mask": "255.255.255.0", "desc": "User-VLAN10"},
            {"vlan": 20, "ip": "10.10.20.1", "mask": "255.255.255.0", "desc": "Server-VLAN20"},
        ],
    },
    {
        "name":         "juniper2",
        "model":        "EX4300-24T",
        "model_descr":  "Juniper Networks EX4300-24T Ethernet Switch",
        "junos_ver":    "21.4R3.15",
        "hw_rev":       "REV 14",
        "serial":       rand_serial(),
        "hostname":     "NYC-JNX-SW-02",
        "location":     "NYC-DC1-Row-B-Rack-03",
        "contact":      "netops@kyndryl.com",
        "mgmt_ip":      "192.168.1.32",
        "loopback_ip":  "10.0.1.32",
        "community":    "public",
        "num_ge_ports": 24,
        "num_uplinks":  4,
        "lldp_neighbors": [
            {"local_port": "xe-0/0/0", "local_idx": 25, "remote_sysname": "NYC-DIST-SW-01", "remote_port": "Te1/0/25", "remote_ip": "192.168.1.12"},
        ],
        "ospf_neighbors": [
            {"router_id": "10.0.1.3",  "neighbor_ip": "192.168.1.12", "if_name": "irb.0", "state": 8},
        ],
        "irb_interfaces": [
            {"vlan": 30, "ip": "10.10.30.1", "mask": "255.255.255.0", "desc": "User-VLAN30"},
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
    sys_descr = (
        f"Juniper Networks, Inc. {p['model']} internet router, "
        f"kernel JUNOS {p['junos_ver']}, Build date: 2022-01-15 09:44:35 UTC "
        f"Copyright (c) 1996-2022 Juniper Networks, Inc."
    )
    lines += [
        rec_str(f"{b}.1.0", sys_descr),
        rec_oid(f"{b}.2.0", "1.3.6.1.4.1.2636.1.1.1.2.137"),   # jnxProductNameEX4300-48P
        dyn_timeticks(f"{b}.3.0", uptime),
        rec_str(f"{b}.4.0", p["contact"]),
        rec_str(f"{b}.5.0", p["hostname"]),
        rec_str(f"{b}.6.0", p["location"]),
        rec_int(f"{b}.7.0", 78),   # routing + switching
    ]
    # HOST-RESOURCES-MIB — hrSystemUptime (hardware uptime, slightly ahead of sysUpTime)
    lines += [
        dyn_timeticks("1.3.6.1.2.1.25.1.1.0", hw_uptime),   # hrSystemUptime
    ]


def gen_interfaces_mib(p, lines):
    """IF-MIB — standard 1.3.6.1.2.1.2 + ifXTable 1.3.6.1.2.1.31"""
    num_ge   = p["num_ge_ports"]
    num_up   = p["num_uplinks"]
    total    = num_ge + num_up

    lines.append(rec_int("1.3.6.1.2.1.2.1.0", total))

    for i in range(1, total + 1):
        is_uplink = (i > num_ge)
        speed_mbps = 10000 if is_uplink else 1000
        speed_bps  = min(speed_mbps * 1_000_000, 4294967295)

        if is_uplink:
            up_idx = i - num_ge - 1
            name = f"xe-0/0/{up_idx}"
            desc = f"Uplink xe-0/0/{up_idx}"
        else:
            ge_idx = i - 1
            name = f"ge-0/0/{ge_idx}"
            desc = f"Access ge-0/0/{ge_idx}"

        mac   = rand_mac()
        mac_b = mac_bytes(mac)
        rx_rate = random.randint(10_000, 500_000) if not is_uplink else random.randint(500_000, 5_000_000)
        tx_rate = random.randint(10_000, 500_000) if not is_uplink else random.randint(500_000, 5_000_000)

        b  = "1.3.6.1.2.1.2.2.1"
        xt = "1.3.6.1.2.1.31.1.1.1"

        oper_status = 1 if random.random() > 0.1 else 2   # 90% up
        lines += [
            rec_int(f"{b}.1.{i}",  i),
            rec_str(f"{b}.2.{i}",  name),
            rec_int(f"{b}.3.{i}",  6),    # ethernetCsmacd
            rec_int(f"{b}.4.{i}",  1514),
            rec_g32(f"{b}.5.{i}",  speed_bps),
            rec_str(f"{b}.6.{i}",  hex_str(mac_b)),
            rec_int(f"{b}.7.{i}",  1),    # adminStatus up
            rec_int(f"{b}.8.{i}",  oper_status),
            rec_int(f"{b}.9.{i}",  1),
            dyn_counter32(f"{b}.10.{i}", rand_counter32(), rx_rate),
            rec_c32(f"{b}.11.{i}", 0),
            rec_c32(f"{b}.12.{i}", 0),
            rec_c32(f"{b}.13.{i}", random.randint(0, 50)),
            rec_c32(f"{b}.14.{i}", random.randint(0, 5)),
            rec_c32(f"{b}.15.{i}", 0),
            rec_c32(f"{b}.16.{i}", 0),
            dyn_counter32(f"{b}.17.{i}", rand_counter32(), tx_rate),
            rec_c32(f"{b}.18.{i}", 0),
            rec_c32(f"{b}.19.{i}", random.randint(0, 10)),
            rec_c32(f"{b}.20.{i}", random.randint(0, 5)),
            rec_c32(f"{b}.21.{i}", 0),
            # ifXTable
            rec_str(f"{xt}.1.{i}",  name),
            dyn_counter64(f"{xt}.6.{i}",   rand_counter64(), rx_rate * 10),
            dyn_counter64(f"{xt}.7.{i}",   random.randint(0, 10_000_000), rx_rate // 10),
            dyn_counter64(f"{xt}.8.{i}",   random.randint(0, 1_000_000),  rx_rate // 100),
            dyn_counter64(f"{xt}.9.{i}",   random.randint(0, 500_000),    rx_rate // 200),
            dyn_counter64(f"{xt}.10.{i}",  rand_counter64(), tx_rate * 10),
            dyn_counter64(f"{xt}.11.{i}",  random.randint(0, 10_000_000), tx_rate // 10),
            dyn_counter64(f"{xt}.12.{i}",  random.randint(0, 1_000_000),  tx_rate // 100),
            dyn_counter64(f"{xt}.13.{i}",  random.randint(0, 500_000),    tx_rate // 200),
            rec_int(f"{xt}.14.{i}", 1),     # link-up/down traps enabled
            rec_g32(f"{xt}.15.{i}", speed_mbps),   # ifHighSpeed in Mbps
            rec_int(f"{xt}.16.{i}", 0),
            rec_int(f"{xt}.17.{i}", 1),
            rec_str(f"{xt}.18.{i}", desc),
            dyn_timeticks(f"{xt}.19.{i}", timeticks(random.randint(0, 86400))),
        ]


def gen_ip_mib(p, lines):
    """IP-MIB — 1.3.6.1.2.1.4"""
    b = "1.3.6.1.2.1.4"
    lines += [
        rec_int(f"{b}.1.0",  1),   # ipForwarding
        rec_int(f"{b}.2.0",  64),
        dyn_counter32(f"{b}.3.0",  rand_counter32(), rate=1500),
        rec_c32(f"{b}.4.0",  random.randint(0, 100)),
        rec_c32(f"{b}.5.0",  random.randint(0, 50)),
        dyn_counter32(f"{b}.6.0",  rand_counter32(), rate=800),
        rec_c32(f"{b}.7.0",  0),
        rec_c32(f"{b}.8.0",  random.randint(0, 100)),
        dyn_counter32(f"{b}.9.0",  rand_counter32(), rate=1200),
        dyn_counter32(f"{b}.10.0", rand_counter32(), rate=1000),
        rec_c32(f"{b}.11.0", random.randint(0, 50)),
        rec_c32(f"{b}.12.0", 0),
        rec_int(f"{b}.13.0", 15),
        rec_c32(f"{b}.14.0", 0),
        rec_c32(f"{b}.15.0", 0),
        rec_c32(f"{b}.16.0", 0),
    ]


def gen_juniper_system_mib(p, lines):
    """JUNIPER-CHASSIS-MIB 1.3.6.1.4.1.2636.3.1 — Routing Engine, FPC, PIC"""
    jb = "1.3.6.1.4.1.2636"

    # jnxBoxInfo (1.3.6.1.4.1.2636.3.1)
    # jnxBoxDescr (.2.0) → hw.model, jnxBoxSerialNo (.3.0) → hw.serialnumber
    lines += [
        rec_str(f"{jb}.3.1.1.0",  p["model_descr"]),              # jnxBoxDescription
        rec_str(f"{jb}.3.1.2.0",  p["model"]),                    # jnxBoxDescr → system.hw.model
        rec_str(f"{jb}.3.1.3.0",  p["serial"]),                   # jnxBoxSerialNo → system.hw.serialnumber
        rec_str(f"{jb}.3.1.4.0",  p["hw_rev"]),                   # jnxBoxRevision
        rec_oid(f"{jb}.3.1.5.0",  "1.3.6.1.4.1.2636.1.1.1.2.137"),  # jnxProductName EX4300-48P
        rec_str(f"{jb}.3.1.6.0",  p["hostname"]),                 # jnxBoxInstalled
        rec_str(f"{jb}.3.1.7.0",  f"JUNOS {p['junos_ver']}"),    # jnxBoxOSVersion
    ]

    # jnxOperatingTable (1.3.6.1.4.1.2636.3.1.13) — Routing Engine CPU/Memory/Temp
    # RE0
    re_b = f"{jb}.3.1.13.1"
    cpu_mid = random.randint(12, 25)
    mem_total = 2 * 1024 * 1024  # 2 GB in KB
    mem_used_mid = int(mem_total * 0.45)
    lines += [
        rec_str(f"{re_b}.1.1",   "Routing Engine 0"),              # jnxOperatingDescr
        dyn_gauge_sin(f"{re_b}.6.1", cpu_mid, cpu_mid, 8,          # jnxOperatingCPU
                      period_s=120, noise=2),
        rec_g32(f"{re_b}.7.1",   mem_total),                       # jnxOperatingMemory (total KB)
        dyn_gauge_sin(f"{re_b}.15.1", mem_used_mid, mem_used_mid,  # jnxOperatingMemoryUsed (KB)
                      int(mem_total * 0.1), period_s=300, noise=5000),
        dyn_integer_sin(f"{re_b}.8.1", 48, 48, 6, period_s=180,    # jnxOperatingTemp (°C)
                        noise=1),
        rec_int(f"{re_b}.2.1",   7),   # jnxOperatingState: running
        rec_int(f"{re_b}.18.1",  0),   # jnxOperatingUpTime
    ]

    # FPC0 (line card / switch fabric)
    fpc_b = f"{jb}.3.1.13.2"
    fpc_cpu_mid = random.randint(5, 18)
    lines += [
        rec_str(f"{fpc_b}.1.1",  "FPC 0"),
        dyn_gauge_sin(f"{fpc_b}.6.1", fpc_cpu_mid, fpc_cpu_mid, 5,
                      period_s=90, noise=1),
        rec_int(f"{fpc_b}.2.1",  7),
        dyn_integer_sin(f"{fpc_b}.8.1", 42, 42, 5, period_s=240, noise=1),
    ]

    # jnxYellowAlarmState / jnxRedAlarmState (1.3.6.1.4.1.2636.3.4.2.x)
    # Zabbix queries jnxRedAlarmState at 1.3.6.1.4.1.2636.3.4.2.3.1.0
    alarm_b = f"{jb}.3.4.2"
    lines += [
        rec_int(f"{alarm_b}.1.0",   2),   # jnxYellowAlarms: off (2=off)
        rec_int(f"{alarm_b}.2.0",   2),   # jnxYellowAlarmState: off
        rec_int(f"{alarm_b}.3.1.0", 2),   # jnxRedAlarmState: off (2=off, 1=on) — Zabbix queries this
        rec_str(f"{alarm_b}.3.2.0", ""),  # jnxRedAlarmLastChange
    ]

    # jnxLEDTable  (1.3.6.1.4.1.2636.3.1.12)
    led_b = f"{jb}.3.1.12.1"
    lines += [
        rec_str(f"{led_b}.2.1.0",   "Power LED"),
        rec_int(f"{led_b}.3.1.0",   3),   # green (on)
        rec_str(f"{led_b}.2.2.0",   "Master LED"),
        rec_int(f"{led_b}.3.2.0",   3),
        rec_str(f"{led_b}.2.3.0",   "Alarm LED"),
        rec_int(f"{led_b}.3.3.0",   1),   # off
    ]


def gen_juniper_fan_psu(p, lines):
    """JUNIPER-MIB — fans and power supply units"""
    jb = "1.3.6.1.4.1.2636.3.1"

    # jnxFruTable (1.3.6.1.4.1.2636.3.1.15) — Field Replaceable Units
    # EX4300 has 2 fans + 2 PSUs
    fru_b = f"{jb}.15.1"
    frus = [
        (1, "Fan Tray 0",      6, 1),   # type=6 (fan), state=1 (online)
        (2, "Fan Tray 1",      6, 1),
        (3, "Power Supply 0",  2, 1),   # type=2 (pem)
        (4, "Power Supply 1",  2, 1),
    ]
    for idx, name, fru_type, state in frus:
        lines += [
            rec_str(f"{fru_b}.2.{idx}",  name),           # jnxFruName
            rec_int(f"{fru_b}.3.{idx}",  fru_type),        # jnxFruType
            rec_int(f"{fru_b}.4.{idx}",  state),           # jnxFruState
            rec_str(f"{fru_b}.5.{idx}",  rand_serial()),   # jnxFruSerial
        ]

    # jnxFanTable (1.3.6.1.4.1.2636.3.1.6) — fan speeds
    fan_b = f"{jb}.6.1"
    for fi in range(1, 3):
        speed_mid = random.randint(4800, 5200)
        lines += [
            rec_str(f"{fan_b}.2.{fi}",  f"Fan Tray {fi-1}"),
            dyn_gauge_sin(f"{fan_b}.3.{fi}", speed_mid, speed_mid, 200,
                          period_s=120, noise=50),           # jnxFanRPM
            rec_int(f"{fan_b}.4.{fi}",  1),                  # jnxFanOK: true
        ]

    # jnxPowerSupplyTable (1.3.6.1.4.1.2636.3.1.14) — PSU
    psu_b = f"{jb}.14.1"
    for pi in range(1, 3):
        lines += [
            rec_str(f"{psu_b}.2.{pi}",  f"Power Supply {pi-1}"),
            rec_int(f"{psu_b}.3.{pi}",  1),    # jnxPowerSupplyOK: true
            rec_int(f"{psu_b}.4.{pi}",  1),    # jnxPowerSupplyType: AC
            dyn_gauge_sin(f"{psu_b}.5.{pi}",
                          random.randint(48, 52), 50, 2,
                          period_s=180, noise=1),             # voltage (V×10)
            dyn_gauge_sin(f"{psu_b}.6.{pi}",
                          random.randint(28, 32), 30, 2,
                          period_s=180, noise=1),             # current (A×10)
        ]


def gen_juniper_dom(p, lines):
    """JUNIPER-DOM-MIB (1.3.6.1.4.1.2636.3.60.1) — optical transceiver diagnostics for uplinks"""
    dom_b = "1.3.6.1.4.1.2636.3.60.1.1.1"
    num_ge = p["num_ge_ports"]
    for up_idx in range(p["num_uplinks"]):
        i = num_ge + up_idx + 1   # interface index

        rx_mid  = random.randint(-5, -2)     # dBm ×100 (i.e. -300 = -3.00 dBm)
        tx_mid  = random.randint(-2,  1)
        lines += [
            # jnxDomCurrentTxLaserBiasCurrent  (.2)
            dyn_gauge_sin(f"{dom_b}.2.{i}", 3500, 3500, 200, period_s=300, noise=20),
            # jnxDomCurrentTxLaserOutputPower  (.3) in 0.01 dBm
            dyn_integer_sin(f"{dom_b}.3.{i}", tx_mid * 100, tx_mid * 100, 50,
                            period_s=300, noise=5),
            # jnxDomCurrentRxLaserPower  (.4)
            dyn_integer_sin(f"{dom_b}.4.{i}", rx_mid * 100, rx_mid * 100, 50,
                            period_s=300, noise=5),
            # jnxDomCurrentModuleTemperature  (.5) in 0.001°C
            dyn_integer_sin(f"{dom_b}.5.{i}", 35000, 35000, 3000,
                            period_s=180, noise=200),
        ]


def gen_juniper_mac_mib(p, lines):
    """JUNIPER-MAC-MIB — MAC address table (sampling only)"""
    mac_b = "1.3.6.1.4.1.2636.3.40.1.4.1.2.1"
    # Simulate ~20 MAC entries per access port spread across first 10 ports
    for port_idx in range(1, 11):
        for mac_entry in range(1, 4):
            entry_idx = (port_idx - 1) * 3 + mac_entry
            mac  = rand_mac()
            vlan = 10
            lines += [
                rec_int(f"{mac_b}.{entry_idx}.1",  vlan),
                rec_str(f"{mac_b}.{entry_idx}.2",  hex_str(mac_bytes(mac))),
                rec_int(f"{mac_b}.{entry_idx}.3",  port_idx),
                rec_int(f"{mac_b}.{entry_idx}.4",  1),    # dynamic
            ]


def gen_lldp_mib(p, lines):
    """LLDP-MIB (1.0.8802.1.1.2) — neighbor discovery for uplinks"""
    b = "1.0.8802.1.1.2.1"

    # lldpStatsTxPortTable
    for nb in p["lldp_neighbors"]:
        i = nb["local_idx"]
        lines += [
            dyn_counter32(f"{b}.2.6.1.2.{i}", rand_counter32(), rate=1),
            dyn_counter32(f"{b}.2.7.1.2.{i}", rand_counter32(), rate=1),
        ]

    # lldpRemTable (1.0.8802.1.1.2.1.4.1.1)
    rem_b = f"{b}.4.1.1"
    for ni, nb in enumerate(p["lldp_neighbors"], 1):
        i = nb["local_idx"]
        lines += [
            rec_int(f"{rem_b}.4.0.{i}.{ni}",   i),
            rec_str(f"{rem_b}.7.0.{i}.{ni}",   nb["remote_sysname"]),
            rec_str(f"{rem_b}.8.0.{i}.{ni}",   nb["remote_sysname"]),
            rec_str(f"{rem_b}.10.0.{i}.{ni}",  nb["remote_port"]),
            rec_str(f"{rem_b}.12.0.{i}.{ni}",  "Cisco IOS/Junos neighbor"),
        ]


def gen_ospf_mib(p, lines):
    """OSPF-MIB (1.3.6.1.2.1.14) — adjacencies via IRB"""
    ob = "1.3.6.1.2.1.14"
    lines += [
        rec_ip(f"{ob}.1.1.0",  p["loopback_ip"]),     # ospfRouterId
        rec_int(f"{ob}.1.2.0", 1),                     # ospfAdminStat: enabled
        rec_int(f"{ob}.1.4.0", 0),                     # ospfASBdrRtrStatus
        rec_int(f"{ob}.1.7.0", 2),                     # ospfVersionNumber
    ]
    for ni, nb in enumerate(p["ospf_neighbors"], 1):
        nb_b = f"{ob}.10.1"
        lines += [
            rec_ip(f"{nb_b}.1.{nb['neighbor_ip']}.0",  nb["neighbor_ip"]),
            rec_int(f"{nb_b}.3.{nb['neighbor_ip']}.0", nb["state"]),
            rec_ip(f"{nb_b}.6.{nb['neighbor_ip']}.0",  nb["router_id"]),
            dyn_counter32(f"{ob}.11.1.5.{nb['neighbor_ip']}.0",
                          random.randint(100, 5000), rate=1),
        ]


def gen_entity_mib(p, lines):
    """ENTITY-MIB (1.3.6.1.2.1.47) — physical inventory"""
    et = "1.3.6.1.2.1.47.1.1.1.1"
    # Chassis entry
    lines += [
        rec_str(f"{et}.2.1",   p["model_descr"]),
        rec_str(f"{et}.5.1",   "Juniper Networks"),
        rec_str(f"{et}.7.1",   p["model"]),
        rec_str(f"{et}.8.1",   p["hw_rev"]),
        rec_str(f"{et}.11.1",  p["serial"]),
        rec_str(f"{et}.13.1",  f"JUNOS {p['junos_ver']}"),
        rec_int(f"{et}.16.1",  3),   # physicalClass: chassis
    ]
    # RE entry
    lines += [
        rec_str(f"{et}.2.2",   "Routing Engine 0"),
        rec_str(f"{et}.7.2",   "RE-EX4300"),
        rec_str(f"{et}.11.2",  rand_serial()),
        rec_int(f"{et}.16.2",  6),   # module
    ]
    # Power Supply entries
    for pi in range(1, 3):
        lines += [
            rec_str(f"{et}.2.{2+pi}", f"Power Supply {pi-1}"),
            rec_str(f"{et}.7.{2+pi}", "EX-PWR3-930-AC"),
            rec_str(f"{et}.11.{2+pi}", rand_serial()),
            rec_int(f"{et}.16.{2+pi}", 6),
        ]


def gen_snmp_mib(p, lines):
    """SNMPv2-MIB stats"""
    sb = "1.3.6.1.2.1.11"
    lines += [
        dyn_counter32(f"{sb}.1.0",  rand_counter32(), rate=10),
        dyn_counter32(f"{sb}.2.0",  rand_counter32(), rate=5),
        dyn_counter32(f"{sb}.3.0",  random.randint(0, 100), rate=0),
        dyn_counter32(f"{sb}.4.0",  random.randint(0, 50),  rate=0),
        dyn_counter32(f"{sb}.19.0", rand_counter32(), rate=8),
        dyn_counter32(f"{sb}.20.0", rand_counter32(), rate=8),
        dyn_counter32(f"{sb}.21.0", random.randint(0, 10),  rate=0),
        dyn_counter32(f"{sb}.22.0", random.randint(0, 10),  rate=0),
        dyn_counter32(f"{sb}.29.0", rand_counter32(), rate=6),
        dyn_counter32(f"{sb}.30.0", rand_counter32(), rate=6),
    ]


# ─────────────────────────────────────────────
#  File writer
# ─────────────────────────────────────────────
def write_snmprec(lines, path, profile_name, model):
    # Sort by OID (lexicographic on dot-separated integers)
    def oid_key(line):
        oid_part = line.split("|")[0]
        # Strip leading dot
        oid_part = oid_part.lstrip(".")
        return tuple(int(x) for x in oid_part.split(".") if x.isdigit())

    sorted_lines = sorted(lines, key=oid_key)

    with open(path, "w") as f:
        f.write(f"# Juniper {model} SNMP simulation data\n")
        f.write(f"# Profile: {profile_name}\n")
        f.write(f"# Generated: {__import__('datetime').datetime.utcnow().isoformat()}Z\n")
        f.write("#\n")
        f.write(f"# MIBs: System, IF-MIB, IP-MIB, ENTITY-MIB,\n")
        f.write(f"#   JUNIPER-CHASSIS-MIB, JUNIPER-DOM-MIB,\n")
        f.write(f"#   LLDP-MIB, OSPF-MIB, SNMP-MIB\n")
        f.write("#\n")
        for line in sorted_lines:
            f.write(line + "\n")

    print(f"[OK] Written {len(sorted_lines)} OIDs → {path}  ({profile_name} / {model})")


def main():
    ap = argparse.ArgumentParser(description="Generate Juniper EX4300 SNMP .snmprec files")
    ap.add_argument("--output-dir", default="./snmp_data", help="Output directory")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    for profile in JUNIPER_PROFILES:
        lines = []
        gen_system_mib(profile, lines)
        gen_interfaces_mib(profile, lines)
        gen_ip_mib(profile, lines)
        gen_entity_mib(profile, lines)
        gen_juniper_system_mib(profile, lines)
        gen_juniper_fan_psu(profile, lines)
        gen_juniper_dom(profile, lines)
        gen_juniper_mac_mib(profile, lines)
        gen_lldp_mib(profile, lines)
        gen_ospf_mib(profile, lines)
        gen_snmp_mib(profile, lines)

        out_path = os.path.join(args.output_dir, f"{profile['name']}.snmprec")
        write_snmprec(lines, out_path, profile["name"], profile["model"])


if __name__ == "__main__":
    main()
