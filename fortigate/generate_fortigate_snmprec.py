#!/usr/bin/env python3
"""
FortiGate Firewall SNMP Data Generator
Generates .snmprec files for snmpsim simulating Fortinet FortiGate firewalls.

Covers:
  - System MIB (SNMPv2-MIB)
  - IF-MIB (RFC 2863) + ifXTable
  - ENTITY-MIB (RFC 2737)
  - FORTINET-FORTIGATE-MIB (1.3.6.1.4.1.12356.101)
      fgSys*      — CPU, memory, sessions, disk, HA
      fgVpn*      — VPN tunnels (IPsec & SSL)
      fgFw*       — firewall policy counters
      fgLog*      — logging statistics
      fgMgmt*     — management plane
      fgIps*      — IPS/UTM engine stats
      fgAv*       — antivirus engine stats
  - OSPF-MIB / BGP4-MIB (FortiGate can run dynamic routing)
  - IP-MIB

Profiles:
  fortigate1 — FortiGate-100F (FGT-FW-01, 172.28.0.37)
  fortigate2 — FortiGate-200F (FGT-FW-02, 172.28.0.38)

Network integration:
  FGT-FW-01: WAN1→ISP, LAN→10.0.10.0/24, DMZ→10.0.30.0/24
  FGT-FW-02: WAN1→ISP2, LAN→10.0.20.0/24, HA active-passive pair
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
    prefix = random.choice(["FGT100F", "FGT200F"])
    suffix = "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", k=8))
    return f"{prefix}{suffix}"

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
FORTIGATE_PROFILES = [
    {
        "name":         "fortigate1",
        "model":        "FortiGate-100F",
        "model_descr":  "Fortinet FortiGate-100F v7.2.5 build1517",
        "firmware":     "v7.2.5,build1517,230228",
        "serial":       rand_serial(),
        "hostname":     "NYC-FGT-FW-01",
        "location":     "NYC-DC1-Row-A-Rack-05",
        "contact":      "secops@kyndryl.com",
        "mgmt_ip":      "192.168.1.37",
        # sysObjectID: 1.3.6.1.4.1.12356.101.1.10104 (FGT-100F)
        "sys_oid":      "1.3.6.1.4.1.12356.101.1.10104",
        "ha_mode":      1,    # 1=standalone
        "ha_role":      0,    # 0=master
        "interfaces": [
            {"name": "wan1",      "idx": 1, "ip": "203.0.113.10", "mask": "255.255.255.252", "speed": 1000, "type": "WAN"},
            {"name": "wan2",      "idx": 2, "ip": "198.51.100.10","mask": "255.255.255.252", "speed": 1000, "type": "WAN"},
            {"name": "internal1", "idx": 3, "ip": "10.0.10.1",    "mask": "255.255.255.0",   "speed": 1000, "type": "LAN"},
            {"name": "internal2", "idx": 4, "ip": "10.0.11.1",    "mask": "255.255.255.0",   "speed": 1000, "type": "LAN"},
            {"name": "dmz",       "idx": 5, "ip": "10.0.30.1",    "mask": "255.255.255.0",   "speed": 1000, "type": "DMZ"},
            {"name": "mgmt",      "idx": 6, "ip": "192.168.1.37", "mask": "255.255.255.0",   "speed": 1000, "type": "MGMT"},
        ],
        "vpn_tunnels": [
            {"name": "VPN-HQ-Branch1",  "status": 1, "ndx": 1, "remote": "198.51.100.20"},
            {"name": "VPN-HQ-Branch2",  "status": 1, "ndx": 2, "remote": "198.51.100.21"},
            {"name": "VPN-HQ-DR",       "status": 1, "ndx": 3, "remote": "203.0.113.30"},
        ],
        "fw_policies": [
            {"id": 1, "name": "LAN-to-WAN",   "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 2, "name": "DMZ-to-LAN",   "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 3, "name": "WAN-to-DMZ",   "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 4, "name": "DENY-ALL",      "hits": rand_counter32(), "bytes": rand_counter32()},
        ],
        "ospf_neighbors": [
            {"neighbor_ip": "10.0.10.10", "router_id": "10.0.0.1", "state": 8},
        ],
    },
    {
        "name":         "fortigate2",
        "model":        "FortiGate-200F",
        "model_descr":  "Fortinet FortiGate-200F v7.2.5 build1517",
        "firmware":     "v7.2.5,build1517,230228",
        "serial":       rand_serial(),
        "hostname":     "NYC-FGT-FW-02",
        "location":     "NYC-DC1-Row-B-Rack-05",
        "contact":      "secops@kyndryl.com",
        "mgmt_ip":      "192.168.1.38",
        "sys_oid":      "1.3.6.1.4.1.12356.101.1.10157",  # FGT-200F
        "ha_mode":      2,    # 2=active-passive cluster
        "ha_role":      1,    # 1=slave/backup
        "interfaces": [
            {"name": "wan1",      "idx": 1, "ip": "203.0.113.20", "mask": "255.255.255.252", "speed": 1000, "type": "WAN"},
            {"name": "wan2",      "idx": 2, "ip": "198.51.100.30","mask": "255.255.255.252", "speed": 1000, "type": "WAN"},
            {"name": "internal1", "idx": 3, "ip": "10.0.20.1",    "mask": "255.255.255.0",   "speed": 1000, "type": "LAN"},
            {"name": "internal2", "idx": 4, "ip": "10.0.21.1",    "mask": "255.255.255.0",   "speed": 1000, "type": "LAN"},
            {"name": "dmz",       "idx": 5, "ip": "10.0.31.1",    "mask": "255.255.255.0",   "speed": 1000, "type": "DMZ"},
            {"name": "ha1",       "idx": 6, "ip": "169.254.0.1",  "mask": "255.255.0.0",     "speed": 10000,"type": "HA"},
            {"name": "mgmt",      "idx": 7, "ip": "192.168.1.38", "mask": "255.255.255.0",   "speed": 1000, "type": "MGMT"},
        ],
        "vpn_tunnels": [
            {"name": "VPN-DR-Branch1",  "status": 1, "ndx": 1, "remote": "198.51.100.20"},
            {"name": "VPN-DR-HQ",       "status": 1, "ndx": 2, "remote": "203.0.113.10"},
        ],
        "fw_policies": [
            {"id": 1, "name": "LAN-to-WAN",  "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 2, "name": "DMZ-to-LAN",  "hits": rand_counter64(), "bytes": rand_counter64()},
            {"id": 3, "name": "DENY-ALL",     "hits": rand_counter32(), "bytes": rand_counter32()},
        ],
        "ospf_neighbors": [],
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
        rec_int(f"{b}.7.0", 78),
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
        i     = iface["idx"]
        name  = iface["name"]
        speed_mbps = iface["speed"]
        speed_bps  = min(speed_mbps * 1_000_000, 4294967295)
        mac   = rand_mac()
        mac_b = mac_bytes(mac)

        is_wan = (iface["type"] == "WAN")
        rx_rate = random.randint(500_000, 8_000_000) if is_wan else random.randint(50_000, 2_000_000)
        tx_rate = random.randint(500_000, 8_000_000) if is_wan else random.randint(50_000, 2_000_000)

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
            rec_str(f"{xt}.18.{i}", f"{iface['type']} interface {name}"),
            dyn_timeticks(f"{xt}.19.{i}", timeticks(random.randint(0, 86400))),
        ]


def gen_fortigate_sys_mib(p, lines):
    """FORTINET-FORTIGATE-MIB fgSys* (1.3.6.1.4.1.12356.101.4.1)"""
    fb = "1.3.6.1.4.1.12356.101"

    # fgSysVersion, fgSysSerial, fgSysLicContract
    lines += [
        rec_str(f"{fb}.1.1.0",  p["firmware"]),       # fgSysVersion
        rec_str(f"{fb}.1.2.0",  p["serial"]),          # fgSysSerial
        rec_str(f"{fb}.1.3.0",  "FGVMULTM22000000"),   # fgSysLicContract
        rec_int(f"{fb}.1.4.0",  1),                    # fgSysLicFortiCare: 1=valid
        rec_int(f"{fb}.1.5.0",  1),                    # fgSysLicIPS
    ]

    # fgSysInfo extended (1.3.6.1.4.1.12356.101.4.2)
    # fgSysVersionIps (1.3.6.1.4.1.12356.101.4.2.2.0) — IPS engine version string
    lines += [
        rec_str(f"{fb}.4.2.2.0",  "14.00741"),         # fgSysVersionIps
    ]

    # fgSysResources (1.3.6.1.4.1.12356.101.4.1)
    # Zabbix template OID mapping:
    #   vm.memory.util  → .4.1.4.0  = fgSysMemCapacity → PERCENT used (0-100)
    #   vm.memory.total → .4.1.5.0  = fgSysMemUsed     → value in KB (×1000 → bytes)
    #   vfs.fs.used     → .4.1.6.0  = fgSysDiskUsage   → value in MB (×1048576 → bytes)
    #   vfs.fs.total    → .4.1.7.0  = fgSysDiskCapacity → value in MB (×1048576 → bytes)
    #   vfs.fs.free     → calculated: total - used (both bytes after multiplier)
    #   vm.memory.available → calculated: total*(1-util/100)
    sys_b = f"{fb}.4.1"
    cpu_mid = random.randint(15, 35)
    mem_pct_mid  = random.randint(40, 70)        # memory used %
    mem_cap_kb   = 16 * 1024 * 1024              # 16 GB in KB (for .4.1.5.0 total)
    disk_cap_mb  = 120 * 1024                    # 120 GB in MB
    disk_used_mb = int(disk_cap_mb * 0.65)       # 65% used
    session_mid  = random.randint(5000, 50000)
    session_rate = random.randint(50, 500)
    cpu_num = p.get("cpu_num", 4)
    lines += [
        rec_int(f"{sys_b}.1.0",  0),   # fgSysCpuUsage — deprecated
        dyn_gauge_sin(f"{sys_b}.2.0", cpu_mid, cpu_mid, 12,              # fgSysCpuUsage (%)
                      period_s=90, noise=3),
        dyn_gauge_sin(f"{sys_b}.3.0", cpu_mid, cpu_mid, 12,              # fgSysCpuUsage2
                      period_s=90, noise=3),
        dyn_gauge_sin(f"{sys_b}.4.0", mem_pct_mid, mem_pct_mid, 8,       # fgSysMemCapacity → memoryUsedPercentage (%)
                      period_s=300, noise=2),
        rec_g32(f"{sys_b}.5.0",   mem_cap_kb),                           # fgSysMemUsed → Total memory in KB (×1000 = bytes)
        dyn_gauge_sin(f"{sys_b}.6.0", disk_used_mb, disk_used_mb,        # fgSysDiskUsage → used disk in MB (×1048576 = bytes)
                      int(disk_cap_mb * 0.02), period_s=600, noise=100),
        rec_g32(f"{sys_b}.7.0",   disk_cap_mb),                          # fgSysDiskCapacity → total disk in MB (×1048576 = bytes)
        dyn_gauge_sin(f"{sys_b}.8.0", session_mid, session_mid,           # fgSysSessionCount
                      int(session_mid * 0.2), period_s=120, noise=100),
        dyn_gauge_sin(f"{sys_b}.9.0", session_rate, session_rate,         # fgSysSessionRate
                      int(session_rate * 0.3), period_s=60, noise=10),
        rec_int(f"{sys_b}.10.0",  0),                                     # fgSysLowMemFlag
        dyn_counter32(f"{sys_b}.11.0", rand_counter32(), rate=50),        # fgSysUpTime (ms ticks)
    ]

    # fgSysUpTime timeticks — Zabbix template queries .4.1.20.0
    lines += [
        dyn_timeticks(f"{sys_b}.20.0",  timeticks(random.randint(86400, 2592000))),  # fgSysUpTime (timeticks)
    ]

    # fgSysCpuNum — Zabbix template queries 1.3.6.1.4.1.12356.101.4.4.1.0
    lines += [
        rec_int(f"{fb}.4.4.1.0",  cpu_num),  # fgSysCpuNum (correct path for Zabbix template)
    ]

    # fgSysNpu (1.3.6.1.4.1.12356.101.4.2)
    npu_b = f"{fb}.4.2.1"
    lines += [
        rec_str(f"{npu_b}.1.1",  "NP6XLite"),      # fgNpuName
        dyn_gauge_sin(f"{npu_b}.2.1", 20, 20, 8,
                      period_s=60, noise=2),          # fgNpuCapacityRatio
        dyn_counter64(f"{npu_b}.3.1", rand_counter64(), rate=5000),  # fgNpuNpuTransmit
        dyn_counter64(f"{npu_b}.4.1", rand_counter64(), rate=5000),  # fgNpuNpuReceive
    ]


def gen_fortigate_vpn_mib(p, lines):
    """FORTINET-FORTIGATE-MIB fgVpn* (1.3.6.1.4.1.12356.101.12)"""
    vpn_b = "1.3.6.1.4.1.12356.101.12"

    # fgVpnInfo (1.3.6.1.4.1.12356.101.12.1)
    ssl_sessions = random.randint(5, 50)
    lines += [
        rec_int(f"{vpn_b}.1.1.0",  len(p["vpn_tunnels"])),  # fgVpnTunEntTotal
        dyn_gauge_sin(f"{vpn_b}.1.2.0", ssl_sessions, ssl_sessions, 10,
                      period_s=120, noise=2),                # fgVpnSslStatsLoginUsers (old path)
        rec_int(f"{vpn_b}.1.3.0",  200),                     # fgVpnSslStatsMaxUsers (old path)
    ]

    # fgVpnSsl (1.3.6.1.4.1.12356.101.12.2.3) — what Zabbix template queries
    lines += [
        rec_int(f"{vpn_b}.2.3.1.1.1",  1),                  # fgVpnSslState (1=enabled)
        dyn_gauge_sin(f"{vpn_b}.2.3.1.2.1", ssl_sessions, ssl_sessions, 10,
                      period_s=120, noise=2),                # fgVpnSslStatsLoginUsers
        rec_int(f"{vpn_b}.2.3.1.3.1",  200),                 # fgVpnSslStatsMaxUsers
    ]

    # fgVpnTunEntTable (1.3.6.1.4.1.12356.101.12.2.1.1)
    tun_b = f"{vpn_b}.2.1.1"
    for tun in p["vpn_tunnels"]:
        ndx = tun["ndx"]
        bps_in  = random.randint(100_000, 5_000_000)
        bps_out = random.randint(100_000, 5_000_000)
        lines += [
            rec_str(f"{tun_b}.2.{ndx}",  tun["name"]),          # fgVpnTunEntPhase1Name
            rec_int(f"{tun_b}.3.{ndx}",  tun["status"]),         # fgVpnTunEntStatus 1=up
            rec_ip (f"{tun_b}.4.{ndx}",  tun["remote"]),         # fgVpnTunEntRemGwy
            rec_int(f"{tun_b}.5.{ndx}",  1),                     # fgVpnTunEntType: 1=ipsec
            dyn_counter64(f"{tun_b}.9.{ndx}",  rand_counter64(), bps_in),   # fgVpnTunEntInOctets
            dyn_counter64(f"{tun_b}.10.{ndx}", rand_counter64(), bps_out),  # fgVpnTunEntOutOctets
            dyn_counter32(f"{tun_b}.11.{ndx}", rand_counter32(), rate=10),  # fgVpnTunEntInPkts
            dyn_counter32(f"{tun_b}.12.{ndx}", rand_counter32(), rate=10),  # fgVpnTunEntOutPkts
            rec_ticks(f"{tun_b}.13.{ndx}", timeticks(random.randint(3600, 86400))),  # uptime
        ]


def gen_fortigate_fw_mib(p, lines):
    """FORTINET-FORTIGATE-MIB fgFw* (1.3.6.1.4.1.12356.101.5)"""
    fw_b = "1.3.6.1.4.1.12356.101.5.1"

    # fgFwPolTable (1.3.6.1.4.1.12356.101.5.1.2.1)
    pol_b = f"{fw_b}.2.1"
    for pol in p["fw_policies"]:
        pid  = pol["id"]
        rate = random.randint(100, 5000)
        lines += [
            rec_int(f"{pol_b}.1.{pid}",  pid),
            rec_str(f"{pol_b}.2.{pid}",  pol["name"]),            # fgFwPolName
            dyn_counter64(f"{pol_b}.3.{pid}", pol["hits"],  rate), # fgFwPolHits
            dyn_counter64(f"{pol_b}.4.{pid}", pol["bytes"], rate * 1000),  # fgFwPolBytes
            rec_int(f"{pol_b}.5.{pid}",  1),                      # fgFwPolStatus 1=enable
        ]

    # fgFwUserAuth counters
    auth_b = f"{fw_b}.3"
    lines += [
        dyn_counter32(f"{auth_b}.1.0", rand_counter32(), rate=5),   # fgFwUserAuthSuccess
        dyn_counter32(f"{auth_b}.2.0", random.randint(0, 1000), rate=1), # fgFwUserAuthFail
    ]


def gen_fortigate_ips_av_mib(p, lines):
    """FORTINET-FORTIGATE-MIB fgIps* + fgAv* UTM stats"""
    fb = "1.3.6.1.4.1.12356.101"

    # IPS scalar stats (1.3.6.1.4.1.12356.101.9.2.1) — old-style scalar OIDs
    ips_b = f"{fb}.9.2.1"
    lines += [
        rec_int(f"{ips_b}.1.0",   1),                                    # fgIpsEngineEnabled
        rec_str(f"{ips_b}.2.0",   "14.00741"),                           # fgIpsVersion
        dyn_counter32(f"{ips_b}.3.0", rand_counter32(), rate=2),         # fgIpsDetections
        dyn_counter32(f"{ips_b}.4.0", rand_counter32(), rate=1),         # fgIpsIntrusionsBlocked
        dyn_counter32(f"{ips_b}.5.0", rand_counter32(), rate=5),         # fgIpsPacketInspected
    ]

    # IPS per-sensor table (1.3.6.1.4.1.12356.101.9.2.1.1) — Zabbix queries index .1
    # fgIpsSensorTable columns: .1=total, .2=blocked, .3=crit, .4=high, .5=med,
    #                            .6=low, .7=info, .8=sign, .9=anomaly
    ips_tbl = f"{fb}.9.2.1.1"
    lines += [
        dyn_counter32(f"{ips_tbl}.1.1",  rand_counter32(), rate=2),     # fgIpsIntrusionsDetected.1
        dyn_counter32(f"{ips_tbl}.2.1",  rand_counter32(), rate=1),     # fgIpsIntrusionsBlocked.1
        dyn_counter32(f"{ips_tbl}.3.1",  random.randint(0, 500), rate=0),   # fgIpsCritSevDetections.1
        dyn_counter32(f"{ips_tbl}.4.1",  random.randint(0, 2000), rate=1),  # fgIpsHighSevDetections.1
        dyn_counter32(f"{ips_tbl}.5.1",  random.randint(0, 5000), rate=2),  # fgIpsMedSevDetections.1
        dyn_counter32(f"{ips_tbl}.6.1",  random.randint(0, 8000), rate=3),  # fgIpsLowSevDetections.1
        dyn_counter32(f"{ips_tbl}.7.1",  random.randint(0, 3000), rate=1),  # fgIpsInfoSevDetections.1
        dyn_counter32(f"{ips_tbl}.8.1",  random.randint(0, 10000), rate=4), # fgIpsSignatureDetections.1
        dyn_counter32(f"{ips_tbl}.9.1",  random.randint(0, 200), rate=0),   # fgIpsAnomalyDetections.1
    ]

    # Antivirus (1.3.6.1.4.1.12356.101.8.2)
    av_b = f"{fb}.8.2.1"
    lines += [
        rec_int(f"{av_b}.1.0",   1),   # fgAvEnabled
        rec_str(f"{av_b}.2.0",   "91.08720"),  # fgAvDBVersion
        dyn_counter32(f"{av_b}.3.0", rand_counter32(), rate=30),   # fgAvFilesScanned
        dyn_counter32(f"{av_b}.4.0", random.randint(0, 500), rate=0),  # fgAvVirusDetected
        dyn_counter32(f"{av_b}.5.0", random.randint(0, 500), rate=0),  # fgAvVirusBlocked
    ]


def gen_fortigate_ha_mib(p, lines):
    """FORTINET-FORTIGATE-MIB fgHa* HA cluster stats"""
    ha_b = "1.3.6.1.4.1.12356.101.13"

    # fgHaSystem scalars (1.3.6.1.4.1.12356.101.13.1)
    # Zabbix template OID mapping (from item.get snmp_oid output):
    #   ha.cluster.override  → .13.1.4.0
    #   ha.auto.sync         → .13.1.5.0
    #   ha.cluster.group_name→ .13.1.7.0
    #   ha.schedule          → .13.1.6.0
    lines += [
        rec_int(f"{ha_b}.1.1.0",  p["ha_mode"]),    # fgHaSystemMode (1=standalone,2=a-a,3=a-p)
        rec_int(f"{ha_b}.1.2.0",  p["ha_role"]),    # fgHaUnitRole (1=primary,2=secondary)
        rec_int(f"{ha_b}.1.3.0",  p["ha_mode"]),    # fgHaGroupId
        rec_int(f"{ha_b}.1.4.0",  1),               # fgHaOverride: 1=enable
        rec_int(f"{ha_b}.1.5.0",  1),               # fgHaAutoSync: 1=enable
        rec_int(f"{ha_b}.1.6.0",  0),               # fgHaSchedule: 0=none
        rec_str(f"{ha_b}.1.7.0",  p.get("ha_group_name", "FGT-HA-GROUP")),  # fgHaGroupName
    ]

    if p["ha_mode"] != 1:
        # fgHaStatsTable (1.3.6.1.4.1.12356.101.13.2.1.1) — row index 1
        ha_stats_b = f"{ha_b}.2.1.1"
        lines += [
            rec_int(f"{ha_stats_b}.1.1",   1),                              # fgHaStatsSerial (index)
            rec_str(f"{ha_stats_b}.2.1",   p["serial"]),                    # fgHaStatsMasterSerial
            rec_int(f"{ha_stats_b}.3.1",   p["ha_role"]),                   # fgHaStatsState
            dyn_gauge_sin(f"{ha_stats_b}.4.1",  30, 30, 10,
                          period_s=60, noise=2),                             # fgHaStatsCpuUsage
            dyn_gauge_sin(f"{ha_stats_b}.5.1",  55, 55, 10,
                          period_s=300, noise=5),                            # fgHaStatsMemUsage
            dyn_gauge_sin(f"{ha_stats_b}.6.1",  random.randint(1000, 50000),
                          random.randint(1000, 50000), 1000,
                          period_s=120, noise=200),                          # fgHaStatsSesCount
            dyn_counter32(f"{ha_stats_b}.7.1",  rand_counter32(), rate=10), # fgHaStatsPktCount
            dyn_counter64(f"{ha_stats_b}.8.1",  rand_counter64(), rate=5000), # fgHaStatsByteCount
            dyn_counter32(f"{ha_stats_b}.9.1",  rand_counter32(), rate=2),  # fgHaStatsIdsCount
            dyn_counter32(f"{ha_stats_b}.10.1", rand_counter32(), rate=5),  # fgHaStatsAvCount
            rec_int(f"{ha_stats_b}.11.1",  1),                              # fgHaStatsActivityStatus: 1=active
            rec_int(f"{ha_stats_b}.12.1",  1),                              # fgHaStatsSyncStatus: 1=synced
            rec_str(f"{ha_stats_b}.13.1",  "0x" + "ab" * 16),              # fgHaStatsGlobalChecksum
            rec_int(f"{ha_stats_b}.14.1",  1),                              # fgHaStatsActivity: 1=active
            rec_str(f"{ha_stats_b}.15.1",  "0x" + "cd" * 8),               # fgHaStatsGlobalChecksumEx (alt path)
            rec_str(f"{ha_stats_b}.16.1",  p["serial"]),                    # fgHaStatsMasterSerial (primary serial)
            rec_str(f"{ha_stats_b}.17.1",  p["hostname"]),                  # fgHaStatsHostname
        ]


def gen_fortigate_log_mib(p, lines):
    """FORTINET-FORTIGATE-MIB fgLog* logging stats"""
    log_b = "1.3.6.1.4.1.12356.101.16.1"
    lines += [
        dyn_counter32(f"{log_b}.1.0", rand_counter32(), rate=20),  # fgLogEventCount
        dyn_counter32(f"{log_b}.2.0", rand_counter32(), rate=50),  # fgLogTrafficCount
        dyn_counter32(f"{log_b}.3.0", rand_counter32(), rate=10),  # fgLogVirusCount
        dyn_counter32(f"{log_b}.4.0", rand_counter32(), rate=5),   # fgLogIntrussionCount
        dyn_counter32(f"{log_b}.5.0", rand_counter32(), rate=2),   # fgLogEmailCount
        rec_int(f"{log_b}.10.0",  1),   # fgLogFortiGuardEnabled
    ]


def gen_entity_mib(p, lines):
    """ENTITY-MIB (1.3.6.1.2.1.47)"""
    # entPhysicalTable (1.3.6.1.2.1.47.1.1.1.1) — Zabbix hw.model queries .47.1.2.1.1.2.1
    et = "1.3.6.1.2.1.47.1.1.1.1"
    lines += [
        rec_str(f"{et}.2.1",   p["model_descr"]),   # entPhysicalDescr
        rec_str(f"{et}.5.1",   "Fortinet"),          # entPhysicalClass manufacturer
        rec_str(f"{et}.7.1",   p["model"]),          # entPhysicalName
        rec_str(f"{et}.8.1",   "Rev. B"),            # entPhysicalHardwareRev
        rec_str(f"{et}.11.1",  p["serial"]),         # entPhysicalSerialNum
        rec_str(f"{et}.13.1",  p["firmware"]),       # entPhysicalSoftwareRev
        rec_int(f"{et}.16.1",  3),                   # entPhysicalClass: chassis
    ]
    lines += [
        rec_str(f"{et}.2.2",   "Power Supply 0"),
        rec_str(f"{et}.7.2",   "SP-FG100F-PA"),
        rec_int(f"{et}.16.2",  6),    # powerSupply
    ]

    # entLogicalTable (1.3.6.1.2.1.47.1.2.1.1) — Zabbix system.hw.model queries .47.1.2.1.1.2.1
    el = "1.3.6.1.2.1.47.1.2.1.1"
    lines += [
        rec_str(f"{el}.2.1",   p["model"]),          # entLogicalDescr (model name)
        rec_str(f"{el}.3.1",   "1.3.6.1.4.1.12356.101"),  # entLogicalType (FORTINET OID)
    ]


def gen_ip_mib(p, lines):
    """IP-MIB 1.3.6.1.2.1.4"""
    b = "1.3.6.1.2.1.4"
    lines += [
        rec_int(f"{b}.1.0",  1),
        rec_int(f"{b}.2.0",  64),
        dyn_counter32(f"{b}.3.0",  rand_counter32(), rate=3000),
        rec_c32(f"{b}.4.0",  0),
        rec_c32(f"{b}.5.0",  0),
        dyn_counter32(f"{b}.6.0",  rand_counter32(), rate=2000),
        rec_c32(f"{b}.7.0",  0),
        rec_c32(f"{b}.8.0",  random.randint(0, 50)),
        dyn_counter32(f"{b}.9.0",  rand_counter32(), rate=2500),
        dyn_counter32(f"{b}.10.0", rand_counter32(), rate=2000),
        rec_c32(f"{b}.11.0", random.randint(0, 100)),
        rec_c32(f"{b}.12.0", 0),
        rec_int(f"{b}.13.0", 15),
        rec_c32(f"{b}.14.0", 0),
        rec_c32(f"{b}.15.0", 0),
        rec_c32(f"{b}.16.0", 0),
    ]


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
        f.write(f"# FortiGate {model} SNMP simulation data\n")
        f.write(f"# Profile: {profile_name}\n")
        f.write(f"# Generated: {__import__('datetime').datetime.utcnow().isoformat()}Z\n")
        f.write("#\n")
        f.write("# MIBs: System, IF-MIB, IP-MIB, ENTITY-MIB,\n")
        f.write("#   FORTINET-FORTIGATE-MIB (fgSys/fgVpn/fgFw/fgIps/fgAv/fgHa/fgLog),\n")
        f.write("#   OSPF-MIB, SNMPv2-MIB\n")
        f.write("#\n")
        for line in sorted_lines:
            f.write(line + "\n")

    print(f"[OK] Written {len(sorted_lines)} OIDs → {path}  ({profile_name} / {model})")


def main():
    ap = argparse.ArgumentParser(description="Generate FortiGate SNMP .snmprec files")
    ap.add_argument("--output-dir", default="./snmp_data", help="Output directory")
    args = ap.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    for profile in FORTIGATE_PROFILES:
        lines = []
        gen_system_mib(profile, lines)
        gen_interfaces_mib(profile, lines)
        gen_ip_mib(profile, lines)
        gen_entity_mib(profile, lines)
        gen_fortigate_sys_mib(profile, lines)
        gen_fortigate_vpn_mib(profile, lines)
        gen_fortigate_fw_mib(profile, lines)
        gen_fortigate_ips_av_mib(profile, lines)
        gen_fortigate_ha_mib(profile, lines)
        gen_fortigate_log_mib(profile, lines)
        gen_ospf_mib(profile, lines)
        gen_snmp_mib(profile, lines)

        out_path = os.path.join(args.output_dir, f"{profile['name']}.snmprec")
        write_snmprec(lines, out_path, profile["name"], profile["model"])


if __name__ == "__main__":
    main()
