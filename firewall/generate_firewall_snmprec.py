#!/usr/bin/env python3
"""
Cisco ASA Firewall SNMP Data Generator
Generates .snmprec files for snmpsim simulating Cisco ASA 5525-X / 5545-X firewalls.

Covers:
  - System MIB (RFC 1213)
  - IF-MIB (interfaces: inside/outside/dmz/mgmt/failover)
  - IP-MIB (routing/addressing)
  - CISCO-FIREWALL-MIB         (1.3.6.1.4.1.9.9.147)
  - CISCO-REMOTE-ACCESS-MONITOR-MIB / VPN stats (1.3.6.1.4.1.9.9.392)
  - CISCO-ASA-IPSEC-FLOW-MONITOR-MIB (1.3.6.1.4.1.9.9.171)
  - CISCO-PROCESS-MIB (CPU)    (1.3.6.1.4.1.9.9.109)
  - CISCO-MEMORY-POOL-MIB      (1.3.6.1.4.1.9.9.48)
  - CISCO-ENVMON-MIB            (1.3.6.1.4.1.9.9.13)
  - ENTITY-MIB                  (1.3.6.1.2.1.47)
  - CISCO-NAT-EXT-MIB           (1.3.6.1.4.1.9.9.266)
  - CISCO-ACL-MIB               (1.3.6.1.4.1.9.9.278)  ← ACL rule hit counters
  - CISCO-FIREWALL-POLICY-MIB   (1.3.6.1.4.1.9.9.491)  ← class-map/policy-map/service-policy
  - SNMP-MIB stats
"""

import argparse
import math
import os
import random
import sys

# ─────────────────────────────────────────────
#  Helpers  (mirror of main generator)
# ─────────────────────────────────────────────

def rand_mac():
    return ":".join(f"{random.randint(0,255):02x}" for _ in range(6))

def mac_hex(mac_str):
    return bytes(int(x, 16) for x in mac_str.split(":"))

def hex_str(b: bytes) -> str:
    return "0x" + b.hex().upper()

def timeticks(seconds: int) -> int:
    return seconds * 100

def rand_serial():
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
    return "".join(random.choices(chars, k=11))

def rand_counter32():
    return random.randint(100_000, 3_000_000_000)

def rand_counter64():
    return random.randint(1_000_000, 9_999_999_999_999)

def uptime_ticks(days=None):
    if days is None:
        days = random.randint(30, 500)
    return timeticks(days * 86400 + random.randint(0, 86399))

# ─────────────────────────────────────────────
#  SNMP type codes
# ─────────────────────────────────────────────
TYPE_INTEGER      = "2"
TYPE_OCTET_STRING = "4"
TYPE_OID          = "6"
TYPE_IPADDRESS    = "64"
TYPE_COUNTER32    = "65"
TYPE_GAUGE32      = "66"
TYPE_TIMETICKS    = "67"
TYPE_COUNTER64    = "70"

# ─────────────────────────────────────────────
#  Static record helpers
# ─────────────────────────────────────────────

def rec(oid, tc, value):         return f"{oid}|{tc}|{value}"
def rec_str(oid, v):             return rec(oid, TYPE_OCTET_STRING, v)
def rec_int(oid, v):             return rec(oid, TYPE_INTEGER,      str(v))
def rec_oid(oid, v):             return rec(oid, TYPE_OID,          v)
def rec_ip(oid, v):              return rec(oid, TYPE_IPADDRESS,    v)
def rec_ticks(oid, v):           return rec(oid, TYPE_TIMETICKS,    str(v))
def rec_counter32(oid, v):       return rec(oid, TYPE_COUNTER32,    str(v))
def rec_gauge(oid, v):           return rec(oid, TYPE_GAUGE32,      str(v))
def rec_counter64(oid, v):       return rec(oid, TYPE_COUNTER64,    str(v))

# ─────────────────────────────────────────────
#  Dynamic (numeric variation) helpers
# ─────────────────────────────────────────────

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

def dyn_integer_sin(oid, midpoint, amplitude, period_s=120, noise=0):
    rate = round(2 * math.pi / period_s, 6)
    lo   = midpoint - amplitude
    hi   = midpoint + amplitude
    kw   = dict(function="sin", scale=amplitude, offset=0, rate=rate, min=lo, max=hi)
    if noise:
        kw["deviation"] = noise
    return _numeric(oid, TYPE_INTEGER, midpoint, **kw)

def dyn_gauge_steady(oid, low, high, period_s=300):
    midpoint  = (low + high) // 2
    amplitude = max(1, (high - low) // 4)
    rate = round(2 * math.pi / period_s, 6)
    return _numeric(oid, TYPE_GAUGE32, midpoint,
                    function="sin", scale=amplitude, offset=0,
                    rate=rate, min=low, max=high)

# ─────────────────────────────────────────────
#  ASA device profiles (2 firewalls)
# ─────────────────────────────────────────────

FIREWALL_PROFILES = [
    {
        "name":        "firewall1",
        "model":       "ASA5525",
        "model_descr": "Cisco Adaptive Security Appliance",
        "asa_version": "9.16(4)27",
        "hw_version":  "1.0",
        "serial":      rand_serial(),
        "hostname":    "NYC-ASA-FW-01",
        "location":    "NYC-DC1-Row-A-Rack-04",
        "contact":     "secops@kyndryl.com",
        "mgmt_ip":     "192.168.1.20",
        "outside_ip":  "203.0.113.10",
        "inside_ip":   "10.10.10.1",
        "dmz_ip":      "172.16.50.1",
        # interface layout: outside, inside, dmz, mgmt, failover
        "interfaces": [
            {"name": "GigabitEthernet0/0", "alias": "outside",  "ip": "203.0.113.10",  "sec": 0,   "speed": 1000},
            {"name": "GigabitEthernet0/1", "alias": "inside",   "ip": "10.10.10.1",    "sec": 100, "speed": 1000},
            {"name": "GigabitEthernet0/2", "alias": "dmz",      "ip": "172.16.50.1",   "sec": 50,  "speed": 1000},
            {"name": "GigabitEthernet0/3", "alias": "mgmt",     "ip": "192.168.1.20",  "sec": 100, "speed": 1000},
            {"name": "GigabitEthernet0/4", "alias": "failover", "ip": "169.254.1.1",   "sec": 100, "speed": 1000},
        ],
        "community":   "public",
        "failover":    True,
        "failover_role": "primary",
        "vpn_tunnels": 45,
        "xlate_count": 8500,
        "conn_count":  62000,
        "max_conn":    250000,
        # ── ACL definitions ──────────────────────────────────────────────────
        # Each ACL entry: name, interface it is applied to, direction,
        # and a list of rules: (seq, action, protocol, src, dst, dport, description)
        "acls": [
            {
                "name":      "OUTSIDE-IN",
                "interface": "outside",
                "direction": "in",   # 1=in, 2=out
                "rules": [
                    (10,  "permit", "tcp",  "any",           "10.10.10.0/24", "443",  "Allow HTTPS inbound to inside"),
                    (20,  "permit", "tcp",  "any",           "10.10.10.0/24", "80",   "Allow HTTP inbound to inside"),
                    (30,  "permit", "tcp",  "any",           "172.16.50.0/24","443",  "Allow HTTPS inbound to DMZ"),
                    (40,  "permit", "tcp",  "any",           "172.16.50.0/24","25",   "Allow SMTP inbound to DMZ mail"),
                    (50,  "permit", "udp",  "any",           "any",           "53",   "Allow DNS responses"),
                    (60,  "permit", "icmp", "any",           "any",           "0",    "Allow ICMP echo-reply"),
                    (70,  "permit", "esp",  "any",           "203.0.113.10",  "0",    "Allow IPSec ESP inbound"),
                    (80,  "permit", "udp",  "any",           "203.0.113.10",  "500",  "Allow IKE inbound"),
                    (90,  "permit", "udp",  "any",           "203.0.113.10",  "4500", "Allow IKE NAT-T inbound"),
                    (100, "deny",   "tcp",  "any",           "any",           "23",   "Block Telnet"),
                    (110, "deny",   "tcp",  "any",           "any",           "21",   "Block FTP"),
                    (120, "deny",   "ip",   "10.0.0.0/8",    "any",           "0",    "Block RFC1918 spoofed src"),
                    (130, "deny",   "ip",   "172.16.0.0/12", "any",           "0",    "Block RFC1918 spoofed src"),
                    (140, "deny",   "ip",   "192.168.0.0/16","any",           "0",    "Block RFC1918 spoofed src"),
                    (150, "deny",   "ip",   "any",           "any",           "0",    "Implicit deny all"),
                ],
            },
            {
                "name":      "INSIDE-OUT",
                "interface": "inside",
                "direction": "out",
                "rules": [
                    (10,  "permit", "ip",   "10.10.10.0/24", "any",           "0",    "Allow all inside to outside"),
                    (20,  "permit", "tcp",  "10.10.10.0/24", "172.16.50.0/24","0",    "Allow inside to DMZ"),
                    (30,  "deny",   "tcp",  "10.10.10.0/24", "172.16.50.0/24","22",   "Block SSH inside→DMZ"),
                    (40,  "deny",   "ip",   "any",           "any",           "0",    "Implicit deny all"),
                ],
            },
            {
                "name":      "DMZ-IN",
                "interface": "dmz",
                "direction": "in",
                "rules": [
                    (10,  "permit", "tcp",  "172.16.50.0/24","10.10.10.0/24", "1433", "Allow SQL from DMZ to inside DB"),
                    (20,  "permit", "udp",  "172.16.50.0/24","any",           "53",   "Allow DNS from DMZ"),
                    (30,  "permit", "tcp",  "172.16.50.0/24","any",           "443",  "Allow DMZ HTTPS outbound"),
                    (40,  "deny",   "ip",   "172.16.50.0/24","10.10.10.0/24", "0",    "Block all other DMZ→inside"),
                    (50,  "deny",   "ip",   "any",           "any",           "0",    "Implicit deny all"),
                ],
            },
        ],
        # ── MPF / service-policy definitions ────────────────────────────────
        "service_policies": [
            {
                "name":        "global_policy",
                "policy_map":  "global_policy_map",
                "interface":   "global",
                "class_maps": [
                    {"name": "inspection_default", "action": "inspect",  "protocol": "dns",   "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "ftp",   "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "http",  "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "https", "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "smtp",  "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "icmp",  "priority": 0},
                ],
            },
            {
                "name":        "outside_policy",
                "policy_map":  "outside_policy_map",
                "interface":   "outside",
                "class_maps": [
                    {"name": "class-high-priority", "action": "police",  "protocol": "voip",  "priority": 1},
                    {"name": "class-bulk-traffic",  "action": "police",  "protocol": "ftp",   "priority": 3},
                ],
            },
        ],
    },
    {
        "name":        "firewall2",
        "model":       "ASA5545",
        "model_descr": "Cisco Adaptive Security Appliance",
        "asa_version": "9.18(3)21",
        "hw_version":  "1.0",
        "serial":      rand_serial(),
        "hostname":    "NYC-ASA-FW-02",
        "location":    "NYC-DC1-Row-C-Rack-01",
        "contact":     "secops@kyndryl.com",
        "mgmt_ip":     "192.168.1.21",
        "outside_ip":  "203.0.113.20",
        "inside_ip":   "10.20.10.1",
        "dmz_ip":      "172.16.60.1",
        "interfaces": [
            {"name": "GigabitEthernet0/0", "alias": "outside",  "ip": "203.0.113.20",  "sec": 0,   "speed": 1000},
            {"name": "GigabitEthernet0/1", "alias": "inside",   "ip": "10.20.10.1",    "sec": 100, "speed": 1000},
            {"name": "GigabitEthernet0/2", "alias": "dmz",      "ip": "172.16.60.1",   "sec": 50,  "speed": 1000},
            {"name": "GigabitEthernet0/3", "alias": "mgmt",     "ip": "192.168.1.21",  "sec": 100, "speed": 1000},
            {"name": "GigabitEthernet0/4", "alias": "failover", "ip": "169.254.1.2",   "sec": 100, "speed": 1000},
            {"name": "GigabitEthernet0/5", "alias": "voice-dmz","ip": "172.16.70.1",   "sec": 30,  "speed": 1000},
        ],
        "community":   "public",
        "failover":    True,
        "failover_role": "secondary",
        "vpn_tunnels": 72,
        "xlate_count": 12000,
        "conn_count":  95000,
        "max_conn":    500000,
        # ── ACL definitions ──────────────────────────────────────────────────
        "acls": [
            {
                "name":      "OUTSIDE-IN",
                "interface": "outside",
                "direction": "in",
                "rules": [
                    (10,  "permit", "tcp",  "any",           "10.20.10.0/24", "443",  "Allow HTTPS inbound to inside"),
                    (20,  "permit", "tcp",  "any",           "10.20.10.0/24", "80",   "Allow HTTP inbound to inside"),
                    (30,  "permit", "tcp",  "any",           "172.16.60.0/24","443",  "Allow HTTPS inbound to DMZ"),
                    (40,  "permit", "tcp",  "any",           "172.16.60.0/24","25",   "Allow SMTP inbound to DMZ mail"),
                    (50,  "permit", "tcp",  "any",           "172.16.70.0/24","5060", "Allow SIP inbound to voice-DMZ"),
                    (60,  "permit", "udp",  "any",           "172.16.70.0/24","5060", "Allow SIP UDP inbound to voice-DMZ"),
                    (70,  "permit", "udp",  "any",           "any",           "53",   "Allow DNS responses"),
                    (80,  "permit", "icmp", "any",           "any",           "0",    "Allow ICMP echo-reply"),
                    (90,  "permit", "esp",  "any",           "203.0.113.20",  "0",    "Allow IPSec ESP inbound"),
                    (100, "permit", "udp",  "any",           "203.0.113.20",  "500",  "Allow IKE inbound"),
                    (110, "permit", "udp",  "any",           "203.0.113.20",  "4500", "Allow IKE NAT-T inbound"),
                    (120, "deny",   "tcp",  "any",           "any",           "23",   "Block Telnet"),
                    (130, "deny",   "tcp",  "any",           "any",           "21",   "Block FTP"),
                    (140, "deny",   "ip",   "10.0.0.0/8",    "any",           "0",    "Block RFC1918 spoofed src"),
                    (150, "deny",   "ip",   "172.16.0.0/12", "any",           "0",    "Block RFC1918 spoofed src"),
                    (160, "deny",   "ip",   "192.168.0.0/16","any",           "0",    "Block RFC1918 spoofed src"),
                    (170, "deny",   "ip",   "any",           "any",           "0",    "Implicit deny all"),
                ],
            },
            {
                "name":      "INSIDE-OUT",
                "interface": "inside",
                "direction": "out",
                "rules": [
                    (10,  "permit", "ip",   "10.20.10.0/24", "any",           "0",    "Allow all inside to outside"),
                    (20,  "permit", "tcp",  "10.20.10.0/24", "172.16.60.0/24","0",    "Allow inside to DMZ"),
                    (30,  "deny",   "tcp",  "10.20.10.0/24", "172.16.60.0/24","22",   "Block SSH inside→DMZ"),
                    (40,  "deny",   "ip",   "any",           "any",           "0",    "Implicit deny all"),
                ],
            },
            {
                "name":      "DMZ-IN",
                "interface": "dmz",
                "direction": "in",
                "rules": [
                    (10,  "permit", "tcp",  "172.16.60.0/24","10.20.10.0/24", "1433", "Allow SQL from DMZ to inside DB"),
                    (20,  "permit", "udp",  "172.16.60.0/24","any",           "53",   "Allow DNS from DMZ"),
                    (30,  "permit", "tcp",  "172.16.60.0/24","any",           "443",  "Allow DMZ HTTPS outbound"),
                    (40,  "deny",   "ip",   "172.16.60.0/24","10.20.10.0/24", "0",    "Block all other DMZ→inside"),
                    (50,  "deny",   "ip",   "any",           "any",           "0",    "Implicit deny all"),
                ],
            },
            {
                "name":      "VOICE-DMZ-IN",
                "interface": "voice-dmz",
                "direction": "in",
                "rules": [
                    (10,  "permit", "udp",  "172.16.70.0/24","any",           "5060", "Allow SIP outbound"),
                    (20,  "permit", "udp",  "172.16.70.0/24","any",           "10000","Allow RTP media outbound"),
                    (30,  "deny",   "ip",   "any",           "any",           "0",    "Implicit deny all"),
                ],
            },
        ],
        # ── MPF / service-policy definitions ────────────────────────────────
        "service_policies": [
            {
                "name":        "global_policy",
                "policy_map":  "global_policy_map",
                "interface":   "global",
                "class_maps": [
                    {"name": "inspection_default", "action": "inspect",  "protocol": "dns",   "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "ftp",   "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "http",  "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "https", "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "smtp",  "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "icmp",  "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "sip",   "priority": 0},
                    {"name": "inspection_default", "action": "inspect",  "protocol": "skinny","priority": 0},
                ],
            },
            {
                "name":        "outside_policy",
                "policy_map":  "outside_policy_map",
                "interface":   "outside",
                "class_maps": [
                    {"name": "class-high-priority", "action": "police",  "protocol": "voip",  "priority": 1},
                    {"name": "class-bulk-traffic",  "action": "police",  "protocol": "ftp",   "priority": 3},
                ],
            },
            {
                "name":        "voice_policy",
                "policy_map":  "voice_policy_map",
                "interface":   "voice-dmz",
                "class_maps": [
                    {"name": "class-voice-rtp",  "action": "police",  "protocol": "rtp",  "priority": 1},
                    {"name": "class-voice-sip",  "action": "inspect", "protocol": "sip",  "priority": 1},
                ],
            },
        ],
    },
]

# ─────────────────────────────────────────────
#  MIB generators
# ─────────────────────────────────────────────

def gen_system_mib(d):
    """RFC 1213 System MIB — 1.3.6.1.2.1.1.*"""
    base     = "1.3.6.1.2.1.1"
    sys_desc = (
        f"Cisco Adaptive Security Appliance Version {d['asa_version']} "
        f"Hardware: {d['model']}, 8192 MB RAM, CPU Pentium D 3000 MHz, "
        f"Built by builders on Fri 05-Jan-24 12:00 PST"
    )
    uptime = uptime_ticks()
    hw_uptime = uptime + timeticks(random.randint(60, 300))
    return [
        rec_str(f"{base}.1.0", sys_desc),
        rec_oid(f"{base}.2.0", "1.3.6.1.4.1.9.1.1277"),  # ciscoASA5525 OID
        dyn_timeticks(f"{base}.3.0", uptime),
        rec_str(f"{base}.4.0", d["contact"]),
        rec_str(f"{base}.5.0", d["hostname"]),
        rec_str(f"{base}.6.0", d["location"]),
        rec_int(f"{base}.7.0", 78),   # sysServices: 64(application)+8(end-to-end)+4(internet)+2(datalink) = 78
        dyn_timeticks("1.3.6.1.2.1.25.1.1.0", hw_uptime),  # hrSystemUptime
    ]

def gen_interfaces_mib(d):
    """IF-MIB — 1.3.6.1.2.1.2.* and 1.3.6.1.2.1.31.*"""
    records = []
    ifaces   = d["interfaces"]
    base     = "1.3.6.1.2.1.2"
    records.append(rec_int(f"{base}.1.0", len(ifaces)))

    for idx, iface in enumerate(ifaces, start=1):
        speed_bps = iface["speed"] * 1_000_000
        mac = rand_mac()
        # High-traffic on outside/inside, low on mgmt/failover
        if iface["alias"] in ("outside", "inside"):
            in_rate  = random.randint(50_000, 500_000)
            out_rate = random.randint(50_000, 500_000)
        elif iface["alias"] == "dmz":
            in_rate  = random.randint(5_000, 50_000)
            out_rate = random.randint(5_000, 50_000)
        else:
            in_rate  = random.randint(100, 2_000)
            out_rate = random.randint(100, 2_000)

        t = f"{base}.2.1"
        records += [
            rec_int(f"{t}.1.{idx}",   idx),
            rec_str(f"{t}.2.{idx}",   iface["name"]),
            rec_int(f"{t}.3.{idx}",   6),        # ethernetCsmacd
            rec_int(f"{t}.4.{idx}",   1500),
            rec_gauge(f"{t}.5.{idx}", min(speed_bps, 4294967295)),
            rec_str(f"{t}.6.{idx}",   hex_str(mac_hex(mac))),
            rec_int(f"{t}.7.{idx}",   1),        # admin up
            rec_int(f"{t}.8.{idx}",   1),        # oper up
            dyn_timeticks(f"{t}.9.{idx}", timeticks(random.randint(0, 86400*30))),
            dyn_counter32(f"{t}.10.{idx}", rand_counter32(), rate=in_rate),   # ifInOctets
            dyn_counter32(f"{t}.11.{idx}", random.randint(0, 1_000_000), rate=in_rate // 100),
            dyn_counter32(f"{t}.12.{idx}", random.randint(0, 5_000),    rate=1),
            dyn_counter32(f"{t}.13.{idx}", random.randint(0, 500),      rate=0),
            dyn_counter32(f"{t}.14.{idx}", random.randint(0, 100),      rate=0),
            rec_counter32(f"{t}.15.{idx}", 0),
            dyn_counter32(f"{t}.16.{idx}", rand_counter32(), rate=out_rate),  # ifOutOctets
            dyn_counter32(f"{t}.17.{idx}", random.randint(0, 1_000_000), rate=out_rate // 100),
            dyn_counter32(f"{t}.18.{idx}", random.randint(0, 5_000),    rate=1),
            dyn_counter32(f"{t}.19.{idx}", random.randint(0, 500),      rate=0),
            dyn_counter32(f"{t}.20.{idx}", random.randint(0, 100),      rate=0),
            rec_gauge(f"{t}.21.{idx}", 0),
            rec_oid(f"{t}.22.{idx}",   "0.0"),
        ]

        xt = "1.3.6.1.2.1.31.1.1.1"
        records += [
            rec_str(f"{xt}.1.{idx}",  iface["alias"]),
            dyn_counter64(f"{xt}.6.{idx}",  rand_counter64(), rate=in_rate * 10),
            dyn_counter64(f"{xt}.7.{idx}",  random.randint(0, 10_000_000), rate=in_rate // 10),
            dyn_counter64(f"{xt}.8.{idx}",  random.randint(0, 1_000_000),  rate=in_rate // 100),   # ifHCInMulticastPkts
            dyn_counter64(f"{xt}.9.{idx}",  random.randint(0, 500_000),    rate=in_rate // 200),   # ifHCInBroadcastPkts
            dyn_counter64(f"{xt}.10.{idx}", rand_counter64(), rate=out_rate * 10),
            dyn_counter64(f"{xt}.11.{idx}", random.randint(0, 10_000_000), rate=out_rate // 10),
            dyn_counter64(f"{xt}.12.{idx}", random.randint(0, 1_000_000),  rate=out_rate // 100),  # ifHCOutMulticastPkts
            dyn_counter64(f"{xt}.13.{idx}", random.randint(0, 500_000),    rate=out_rate // 200),  # ifHCOutBroadcastPkts
            rec_int(f"{xt}.14.{idx}", 1),
            rec_gauge(f"{xt}.15.{idx}", iface["speed"]),   # ifHighSpeed in Mbps
            rec_int(f"{xt}.16.{idx}", 0),
            rec_int(f"{xt}.17.{idx}", 1),
            rec_str(f"{xt}.18.{idx}", iface["alias"]),
            dyn_timeticks(f"{xt}.19.{idx}", timeticks(random.randint(0, 86400))),
        ]

    return records

def gen_ip_mib(d):
    """IP-MIB — 1.3.6.1.2.1.4.*"""
    base = "1.3.6.1.2.1.4"
    records = [
        rec_int(f"{base}.1.0",  1),   # ipForwarding (forwarding=1)
        rec_int(f"{base}.2.0",  64),  # ipDefaultTTL
        dyn_counter32(f"{base}.3.0",  rand_counter32(), rate=2000),   # ipInReceives
        dyn_counter32(f"{base}.4.0",  random.randint(0, 500),  rate=0),   # ipInHdrErrors
        dyn_counter32(f"{base}.5.0",  random.randint(0, 100),  rate=0),   # ipInAddrErrors
        dyn_counter32(f"{base}.6.0",  rand_counter32(), rate=1000),   # ipForwDatagrams
        dyn_counter32(f"{base}.7.0",  random.randint(0, 50),   rate=0),   # ipInUnknownProtos
        dyn_counter32(f"{base}.8.0",  random.randint(0, 200),  rate=0),   # ipInDiscards
        dyn_counter32(f"{base}.9.0",  rand_counter32(), rate=1800),   # ipInDelivers
        dyn_counter32(f"{base}.10.0", rand_counter32(), rate=1500),   # ipOutRequests
        dyn_counter32(f"{base}.11.0", random.randint(0, 100),  rate=0),   # ipOutDiscards
        dyn_counter32(f"{base}.12.0", random.randint(0, 50),   rate=0),   # ipOutNoRoutes
        rec_int(f"{base}.13.0", 15),  # ipReasmTimeout
        dyn_counter32(f"{base}.14.0", random.randint(0, 100),  rate=0),   # ipReasmReqds
        dyn_counter32(f"{base}.15.0", random.randint(0, 100),  rate=0),   # ipReasmOKs
        dyn_counter32(f"{base}.16.0", random.randint(0, 10),   rate=0),   # ipReasmFails
        dyn_counter32(f"{base}.17.0", random.randint(0, 500),  rate=1),   # ipFragOKs
        dyn_counter32(f"{base}.18.0", random.randint(0, 50),   rate=0),   # ipFragFails
        dyn_counter32(f"{base}.19.0", random.randint(0, 1000), rate=2),   # ipFragCreates
    ]

    # ipAddrTable — one entry per interface
    for idx, iface in enumerate(d["interfaces"], start=1):
        ip = iface["ip"]
        # Derive subnet mask from interface type
        if iface["alias"] == "outside":
            mask = "255.255.255.0"
            bcast= ip.rsplit(".", 1)[0] + ".255"
        elif iface["alias"] in ("inside", "dmz", "voice-dmz"):
            mask = "255.255.255.0"
            bcast= ip.rsplit(".", 1)[0] + ".255"
        else:
            mask = "255.255.255.0"
            bcast= ip.rsplit(".", 1)[0] + ".255"
        t = f"{base}.20.1"
        records += [
            rec_ip(f"{t}.1.{ip}", ip),
            rec_int(f"{t}.2.{ip}", idx),
            rec_ip(f"{t}.3.{ip}", mask),
            rec_ip(f"{t}.4.{ip}", bcast),
            rec_int(f"{t}.5.{ip}", 65535),
        ]
    return records

def gen_snmp_mib():
    """SNMP-MIB — 1.3.6.1.2.1.11.*"""
    base = "1.3.6.1.2.1.11"
    return [
        dyn_counter32(f"{base}.1.0",  rand_counter32(), rate=20),
        dyn_counter32(f"{base}.2.0",  random.randint(0, 200), rate=0),
        dyn_counter32(f"{base}.3.0",  random.randint(0, 50),  rate=0),
        dyn_counter32(f"{base}.4.0",  random.randint(0, 10),  rate=0),
        dyn_counter32(f"{base}.5.0",  random.randint(0, 5),   rate=0),
        dyn_counter32(f"{base}.6.0",  rand_counter32(), rate=15),
        dyn_counter32(f"{base}.8.0",  random.randint(0, 100), rate=0),
        dyn_counter32(f"{base}.9.0",  random.randint(0, 20),  rate=0),
        dyn_counter32(f"{base}.10.0", random.randint(0, 5),   rate=0),
        dyn_counter32(f"{base}.11.0", rand_counter32(), rate=5),
        dyn_counter32(f"{base}.12.0", random.randint(0, 500), rate=2),
        dyn_counter32(f"{base}.13.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{base}.14.0", random.randint(0, 20),  rate=0),
        dyn_counter32(f"{base}.15.0", random.randint(0, 50),  rate=0),
        rec_int(f"{base}.16.0",  2),  # snmpEnableAuthenTraps disabled
        dyn_counter32(f"{base}.17.0", random.randint(0, 500), rate=1),
        dyn_counter32(f"{base}.18.0", random.randint(0, 200), rate=1),
        dyn_counter32(f"{base}.19.0", random.randint(0, 50),  rate=0),
        dyn_counter32(f"{base}.20.0", random.randint(0, 5),   rate=0),
        dyn_counter32(f"{base}.21.0", random.randint(0, 2),   rate=0),
        dyn_counter32(f"{base}.22.0", random.randint(0, 2),   rate=0),
        dyn_counter32(f"{base}.24.0", random.randint(0, 500), rate=2),
        dyn_counter32(f"{base}.25.0", random.randint(0, 200), rate=1),
        dyn_counter32(f"{base}.26.0", random.randint(0, 50),  rate=0),
        dyn_counter32(f"{base}.27.0", random.randint(0, 5),   rate=0),
        dyn_counter32(f"{base}.28.0", random.randint(0, 2),   rate=0),
        dyn_counter32(f"{base}.29.0", random.randint(0, 2),   rate=0),
        dyn_counter32(f"{base}.30.0", random.randint(0, 2),   rate=0),
    ]

def gen_cpu_mib(d):
    """CISCO-PROCESS-MIB — 1.3.6.1.4.1.9.9.109.*
    CPU utilization: 1min/5min/5sec oscillates realistically.
    """
    base = "1.3.6.1.4.1.9.9.109.1.1.1.1"
    # Firewall CPU is typically higher than switches
    return [
        rec_str(f"{base}.2.1",  "cp0"),                                     # cpmCPUTotalPhysicalIndex
        dyn_gauge_sin(f"{base}.3.1",  35, 35, 20, period_s=45,  noise=5),   # 5sec CPU%
        dyn_gauge_sin(f"{base}.4.1",  30, 30, 15, period_s=60,  noise=3),   # 1min CPU%
        dyn_gauge_sin(f"{base}.5.1",  28, 28, 12, period_s=120, noise=2),   # 5min CPU%
        rec_gauge(f"{base}.6.1",   8),                                       # cpmCPUMonIntervalValue
        rec_gauge(f"{base}.7.1",   1),                                       # cpmCPUTotalMonIntervalValue
        rec_int(f"{base}.8.1",     2),                                       # cpmCPUInterruptMonIntervalValue
        rec_gauge(f"{base}.9.1",   8192),                                    # total mem (MB)
        rec_gauge(f"{base}.10.1",  4096),                                    # used mem (MB)
        rec_gauge(f"{base}.11.1",  4096),                                    # free mem (MB)
    ]

def gen_memory_mib(d):
    """CISCO-MEMORY-POOL-MIB — 1.3.6.1.4.1.9.9.48.1.1.1.*
    Values in bytes; must stay within Gauge32 max (4,294,967,295).
    Using 2 GB total so all values fit safely.
    """
    base = "1.3.6.1.4.1.9.9.48.1.1.1"
    total_mem   = 2048 * 1024 * 1024   # 2 GB  (fits in Gauge32)
    free_mid    = 900  * 1024 * 1024   # ~900 MB free
    free_amp    = 200  * 1024 * 1024   # ±200 MB swing
    records = []
    for pool_idx, pool_name in [(1, "System memory"), (3, "I/O memory")]:
        used_mid = total_mem - free_mid
        records += [
            rec_int(f"{base}.1.{pool_idx}",   pool_idx),
            rec_str(f"{base}.2.{pool_idx}",   pool_name),
            rec_int(f"{base}.3.{pool_idx}",   1),          # valid=true
            dyn_gauge_sin(f"{base}.4.{pool_idx}", used_mid, used_mid, free_amp // 2, period_s=90, noise=0),   # ciscoMemoryPoolUsed
            dyn_gauge_sin(f"{base}.5.{pool_idx}", free_mid, free_mid, free_amp // 2, period_s=90, noise=0),   # ciscoMemoryPoolFree
            dyn_gauge_sin(f"{base}.6.{pool_idx}", free_mid - 50*1024*1024, free_mid - 50*1024*1024, int(free_amp * 0.3), period_s=300),  # ciscoMemoryPoolLargestFree
        ]
    return records

def gen_envmon_mib(d):
    """CISCO-ENVMON-MIB — 1.3.6.1.4.1.9.9.13.*
    Temperature sensors, fans, power supplies for ASA.
    """
    records = []

    # Temperature (1.3.6.1.4.1.9.9.13.1.3.1.*)
    temps = [
        (1, "Processor"),
        (2, "I/O"),
        (3, "Chassis Ambient"),
    ]
    for idx, name in temps:
        t = "1.3.6.1.4.1.9.9.13.1.3.1"
        mid    = 48 + idx * 3
        amp    =  8
        records += [
            rec_int(f"{t}.1.{idx}", idx),
            rec_str(f"{t}.2.{idx}", name),
            dyn_integer_sin(f"{t}.3.{idx}", mid, amp, period_s=180, noise=2),
            rec_int(f"{t}.4.{idx}", mid + amp + 10),   # threshold
            rec_int(f"{t}.5.{idx}", 1),                 # state: normal
            rec_int(f"{t}.6.{idx}", 1),                 # lastShutdown: normal
        ]

    # Fan status (1.3.6.1.4.1.9.9.13.1.4.1.*)
    for fan_idx in range(1, 4):
        ft = "1.3.6.1.4.1.9.9.13.1.4.1"
        records += [
            rec_int(f"{ft}.1.{fan_idx}", fan_idx),
            rec_str(f"{ft}.2.{fan_idx}", f"FAN-{fan_idx}"),
            rec_int(f"{ft}.3.{fan_idx}", 1),   # normal
        ]

    # Power supply (1.3.6.1.4.1.9.9.13.1.5.1.*)
    for ps_idx in range(1, 3):
        pt = "1.3.6.1.4.1.9.9.13.1.5.1"
        records += [
            rec_int(f"{pt}.1.{ps_idx}", ps_idx),
            rec_str(f"{pt}.2.{ps_idx}", f"Power Supply {ps_idx}"),
            rec_int(f"{pt}.3.{ps_idx}", 1),   # normal
            rec_int(f"{pt}.4.{ps_idx}", 1),   # source: AC
        ]

    # Voltage (1.3.6.1.4.1.9.9.13.1.2.1.*)
    voltages = [(1, "+5V", 5000, 200), (2, "+3.3V", 3300, 150), (3, "+12V", 12000, 300)]
    for vidx, vname, vmid, vamp in voltages:
        vt = "1.3.6.1.4.1.9.9.13.1.2.1"
        records += [
            rec_int(f"{vt}.1.{vidx}", vidx),
            rec_str(f"{vt}.2.{vidx}", vname),
            dyn_integer_sin(f"{vt}.3.{vidx}", vmid, vamp // 4, period_s=240),
            rec_int(f"{vt}.4.{vidx}", vmid - vamp),
            rec_int(f"{vt}.5.{vidx}", vmid + vamp),
            rec_int(f"{vt}.6.{vidx}", 1),   # normal
        ]

    return records

def gen_cisco_firewall_mib(d):
    """CISCO-FIREWALL-MIB — 1.3.6.1.4.1.9.9.147.*
    Connection table, half-open connections, embryonic connections.
    """
    base = "1.3.6.1.4.1.9.9.147.1.2.2.2.1"
    records = []
    # cfwConnectionStatTable — stat entries for TCP/UDP/ICMP
    proto_map = {
        1: ("TCP",   d["conn_count"],        d["conn_count"] // 10,  d["max_conn"]),
        2: ("UDP",   d["conn_count"] // 3,   d["conn_count"] // 30,  d["max_conn"] // 2),
        3: ("ICMP",  d["conn_count"] // 20,  d["conn_count"] // 200, d["max_conn"] // 10),
    }
    # cfwConnectionStatTable: .1.3.6.1.4.1.9.9.147.1.2.2.2.1.*
    for proto_idx, (name, cur, halfopen, maxconn) in proto_map.items():
        amp      = max(1000, cur // 5)
        ho_amp   = max(100, halfopen // 5)
        records += [
            # cfwConnectionStatService (type)
            rec_int(f"{base}.1.{proto_idx}.40", proto_idx),
            # cfwConnectionStatType: 40=currentActive 41=high-water 42=halfOpen 43=maxActive
            dyn_gauge_sin(f"{base}.2.{proto_idx}.40", cur, cur, amp, period_s=60, noise=500),          # currentActive
            rec_gauge(f"{base}.2.{proto_idx}.41", int(cur * 1.2)),                                     # high-water mark
            dyn_gauge_sin(f"{base}.2.{proto_idx}.42", halfopen, halfopen, ho_amp, period_s=30, noise=50),  # half-open
            rec_gauge(f"{base}.2.{proto_idx}.43", maxconn),                                            # maxActive
        ]
    return records

def gen_nat_mib(d):
    """CISCO-IP-NAT-MIB — 1.3.6.1.4.1.9.9.266.1.1.*
    NAT translation table statistics (xlate).
    """
    base = "1.3.6.1.4.1.9.9.266.1"
    xlate   = d["xlate_count"]
    xlate_a = max(500, xlate // 10)
    return [
        dyn_gauge_sin(f"{base}.1.1.0",  xlate, xlate, xlate_a, period_s=120, noise=200),  # cnatAddrBindNumberOfEntries (active xlates)
        dyn_counter32(f"{base}.2.1.0",  rand_counter32(), rate=50),   # total translations created
        dyn_counter32(f"{base}.2.2.0",  rand_counter32(), rate=50),   # translations expired
        dyn_counter32(f"{base}.2.3.0",  random.randint(0, 500), rate=0),  # no-translate hits
        dyn_counter32(f"{base}.2.4.0",  random.randint(0, 100), rate=0),  # translation failures
        dyn_gauge_sin(f"{base}.3.1.0",  xlate // 2, xlate // 2, xlate_a // 2, period_s=90),   # PAT translations active
        rec_gauge(f"{base}.4.1.0",  d["max_conn"]),  # max translations limit
    ]

def gen_vpn_mib(d):
    """CISCO-IPSEC-FLOW-MONITOR-MIB — 1.3.6.1.4.1.9.9.171.*
    IPSec SA tunnel statistics, IKE phase 1/2 counts.
    """
    base_ike  = "1.3.6.1.4.1.9.9.171.1.2"
    base_ipsec= "1.3.6.1.4.1.9.9.171.1.3"
    tunnels   = d["vpn_tunnels"]
    t_amp     = max(2, tunnels // 10)
    records   = []

    # IKE global stats (1.3.6.1.4.1.9.9.171.1.2.1.*)
    records += [
        dyn_gauge_sin(f"{base_ike}.1.1.0",  tunnels, tunnels, t_amp, period_s=120),  # cikeActiveTunnels
        rec_gauge(f"{base_ike}.1.2.0",  int(tunnels * 1.5)),   # cikePreviousTunnels
        dyn_counter32(f"{base_ike}.1.3.0",  rand_counter32(),        rate=5),     # cikeInOctets
        dyn_counter32(f"{base_ike}.1.4.0",  rand_counter32(),        rate=5),     # cikeInPkts
        dyn_counter32(f"{base_ike}.1.5.0",  random.randint(0, 500),  rate=0),     # cikeInDropPkts
        dyn_counter32(f"{base_ike}.1.6.0",  random.randint(0, 200),  rate=0),     # cikeInNotifys
        dyn_counter32(f"{base_ike}.1.7.0",  rand_counter32(),        rate=3),     # cikeInP2Exchgs
        dyn_counter32(f"{base_ike}.1.8.0",  random.randint(0, 50),   rate=0),     # cikeInP2ExchgInvalids
        dyn_counter32(f"{base_ike}.1.9.0",  random.randint(0, 100),  rate=0),     # cikeInP2ExchgRejects
        dyn_counter32(f"{base_ike}.1.10.0", random.randint(0, 200),  rate=1),     # cikeInP2SaDelRequests
        dyn_counter32(f"{base_ike}.1.11.0", rand_counter32(),        rate=5),     # cikeOutOctets
        dyn_counter32(f"{base_ike}.1.12.0", rand_counter32(),        rate=5),     # cikeOutPkts
        dyn_counter32(f"{base_ike}.1.13.0", random.randint(0, 100),  rate=0),     # cikeOutDropPkts
        dyn_counter32(f"{base_ike}.1.14.0", random.randint(0, 50),   rate=0),     # cikeOutNotifys
        dyn_counter32(f"{base_ike}.1.15.0", rand_counter32(),        rate=3),     # cikeOutP2Exchgs
        dyn_counter32(f"{base_ike}.1.16.0", random.randint(0, 30),   rate=0),     # cikeOutP2ExchgInvalids
        dyn_counter32(f"{base_ike}.1.17.0", random.randint(0, 50),   rate=0),     # cikeOutP2ExchgRejects
        dyn_counter32(f"{base_ike}.1.18.0", random.randint(0, 200),  rate=1),     # cikeOutP2SaDelRequests
        dyn_counter32(f"{base_ike}.1.19.0", random.randint(0, 500),  rate=0),     # cikeInitTunnels
        dyn_counter32(f"{base_ike}.1.20.0", random.randint(0, 100),  rate=0),     # cikeInitTunnelFails
        dyn_counter32(f"{base_ike}.1.21.0", random.randint(0, 200),  rate=0),     # cikeRespTunnels
        dyn_counter32(f"{base_ike}.1.22.0", random.randint(0, 50),   rate=0),     # cikeRespTunnelFails
        dyn_counter32(f"{base_ike}.1.23.0", random.randint(0, 300),  rate=0),     # cikeSysCapFails
        dyn_counter32(f"{base_ike}.1.24.0", random.randint(0, 200),  rate=0),     # cikeAuthFails
        dyn_counter32(f"{base_ike}.1.25.0", random.randint(0, 100),  rate=0),     # cikeDecryptFails
        dyn_counter32(f"{base_ike}.1.26.0", random.randint(0, 50),   rate=0),     # cikeHashValidFails
        dyn_counter32(f"{base_ike}.1.27.0", random.randint(0, 100),  rate=0),     # cikeNoSaFails
    ]

    # IPSec global stats (1.3.6.1.4.1.9.9.171.1.3.1.*)
    records += [
        dyn_gauge_sin(f"{base_ipsec}.1.1.0",  tunnels * 2, tunnels * 2, t_amp * 2, period_s=120),  # cipSecActiveTunnels
        rec_gauge(f"{base_ipsec}.1.2.0",  tunnels * 3),              # cipSecPreviousTunnels
        dyn_counter64(f"{base_ipsec}.1.3.0",  rand_counter64(), rate=10000),  # cipSecInOctets
        dyn_counter32(f"{base_ipsec}.1.5.0",  rand_counter32(), rate=500),    # cipSecInPkts
        dyn_counter32(f"{base_ipsec}.1.6.0",  random.randint(0, 200), rate=0),
        dyn_counter32(f"{base_ipsec}.1.7.0",  random.randint(0, 100), rate=0),
        dyn_counter32(f"{base_ipsec}.1.8.0",  random.randint(0, 200), rate=0),
        dyn_counter32(f"{base_ipsec}.1.9.0",  random.randint(0, 100), rate=0),
        dyn_counter64(f"{base_ipsec}.1.10.0", rand_counter64(), rate=10000),  # cipSecOutOctets
        dyn_counter32(f"{base_ipsec}.1.12.0", rand_counter32(), rate=500),   # cipSecOutPkts
        dyn_counter32(f"{base_ipsec}.1.13.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{base_ipsec}.1.14.0", random.randint(0, 50),  rate=0),
        dyn_counter32(f"{base_ipsec}.1.15.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{base_ipsec}.1.16.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{base_ipsec}.1.17.0", random.randint(0, 500), rate=0),
        dyn_counter32(f"{base_ipsec}.1.18.0", random.randint(0, 200), rate=0),
        dyn_counter32(f"{base_ipsec}.1.19.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{base_ipsec}.1.20.0", random.randint(0, 50),  rate=0),
        dyn_counter32(f"{base_ipsec}.1.21.0", random.randint(0, 100), rate=0),
        dyn_counter32(f"{base_ipsec}.1.22.0", random.randint(0, 300), rate=0),
        dyn_counter32(f"{base_ipsec}.1.23.0", random.randint(0, 200), rate=0),
    ]

    # Per-tunnel IKE table entries (first 3 tunnels as sample)
    for tn in range(1, min(4, tunnels + 1)):
        peer_ip = f"203.0.113.{50 + tn}"
        t = f"{base_ike}.2.1"
        records += [
            rec_int(f"{t}.1.{tn}",   tn),                              # cikeTunIndex
            rec_ip(f"{t}.2.{tn}",    d["outside_ip"]),                 # local IP
            rec_int(f"{t}.3.{tn}",   4),                               # local type (IPv4)
            rec_ip(f"{t}.4.{tn}",    peer_ip),                         # remote IP
            rec_int(f"{t}.5.{tn}",   4),                               # remote type
            rec_int(f"{t}.6.{tn}",   2),                               # encryptAlgo: 3DES
            rec_int(f"{t}.7.{tn}",   2),                               # hashAlgo: SHA
            rec_int(f"{t}.8.{tn}",   1),                               # authMethod: preshared
            rec_int(f"{t}.9.{tn}",   2),                               # lifetimeType: seconds
            rec_int(f"{t}.10.{tn}",  86400),                           # lifetime
            dyn_gauge_sin(f"{t}.11.{tn}", 3600, 3600, 1800, period_s=3600),  # activeTime
            rec_int(f"{t}.12.{tn}",  2),                               # DH group: 2
            rec_int(f"{t}.13.{tn}",  1),                               # role: initiator
            rec_int(f"{t}.14.{tn}",  1),                               # state: ready
            dyn_counter32(f"{t}.15.{tn}", rand_counter32(), rate=5),   # inOctets
            dyn_counter32(f"{t}.16.{tn}", rand_counter32(), rate=5),   # inPkts
            dyn_counter32(f"{t}.17.{tn}", random.randint(0, 50), rate=0),
            dyn_counter32(f"{t}.18.{tn}", random.randint(0, 20), rate=0),
            dyn_counter32(f"{t}.19.{tn}", random.randint(0, 5),  rate=0),
            dyn_counter32(f"{t}.20.{tn}", rand_counter32(), rate=5),   # outOctets
            dyn_counter32(f"{t}.21.{tn}", rand_counter32(), rate=5),   # outPkts
            dyn_counter32(f"{t}.22.{tn}", random.randint(0, 50), rate=0),
            dyn_counter32(f"{t}.23.{tn}", random.randint(0, 20), rate=0),
            dyn_counter32(f"{t}.24.{tn}", random.randint(0, 5),  rate=0),
        ]

    return records

def gen_remote_access_vpn_mib(d):
    """CISCO-REMOTE-ACCESS-MONITOR-MIB — 1.3.6.1.4.1.9.9.392.*
    AnyConnect / SSL VPN / IPSec remote-access sessions.
    """
    base = "1.3.6.1.4.1.9.9.392.1"
    sessions = d["vpn_tunnels"] // 2  # half the tunnels are RA-VPN
    s_amp    = max(2, sessions // 8)
    return [
        dyn_gauge_sin(f"{base}.1.1.0", sessions, sessions, s_amp, period_s=180),  # active sessions
        rec_gauge(f"{base}.1.2.0",  sessions * 2),                  # max sessions ever
        rec_gauge(f"{base}.1.3.0",  5000),                          # max sessions allowed
        dyn_counter32(f"{base}.1.4.0", rand_counter32(), rate=1),   # total sessions since boot
        dyn_gauge_sin(f"{base}.1.5.0", sessions // 3, sessions // 3, s_amp // 2, period_s=90),  # WebVPN sessions
        dyn_gauge_sin(f"{base}.1.6.0", sessions // 5, sessions // 5, s_amp // 3, period_s=120), # IPSec RA sessions
        dyn_counter64(f"{base}.3.1.0", rand_counter64(), rate=50000),  # total bytes in
        dyn_counter64(f"{base}.3.2.0", rand_counter64(), rate=50000),  # total bytes out
        dyn_counter32(f"{base}.3.3.0", rand_counter32(), rate=1000),   # total pkts in
        dyn_counter32(f"{base}.3.4.0", rand_counter32(), rate=1000),   # total pkts out
    ]

def gen_entity_mib(d):
    """ENTITY-MIB — 1.3.6.1.2.1.47.*  (physical inventory)"""
    base = "1.3.6.1.2.1.47.1.1.1.1"
    components = [
        (1, "Chassis",     "Chassis",           d["model"],    d["serial"],     "CISCO",   "V01", 3),
        (2, "CPU module",  "Module",             "ASA-SSP-10",  rand_serial(),   "CISCO",   "V01", 9),
        (3, "Power supply 1","PowerSupply",      "ASA-PWR-AC",  rand_serial(),   "CISCO",   "V01", 6),
        (4, "Power supply 2","PowerSupply",      "ASA-PWR-AC",  rand_serial(),   "CISCO",   "V01", 6),
        (5, "Fan tray",    "Fan",                "ASA-FAN",     rand_serial(),   "CISCO",   "V01", 7),
    ]
    records = []
    for idx, desc, cls, model, serial, mfr, hw, etype in components:
        records += [
            rec_str(f"{base}.2.{idx}",   desc),
            rec_int(f"{base}.5.{idx}",   idx),     # entPhysicalContainedIn
            rec_int(f"{base}.6.{idx}",   etype),   # entPhysicalClass
            rec_str(f"{base}.7.{idx}",   ""),
            rec_str(f"{base}.8.{idx}",   model),   # entPhysicalModelName
            rec_str(f"{base}.10.{idx}",  serial),  # entPhysicalSerialNum
            rec_str(f"{base}.11.{idx}",  mfr),     # entPhysicalMfgName
            rec_str(f"{base}.12.{idx}",  f"V{hw}"),
            rec_str(f"{base}.13.{idx}",  hw),      # entPhysicalHardwareRev
            rec_str(f"{base}.14.{idx}",  d["asa_version"]),
            rec_str(f"{base}.15.{idx}",  ""),
            rec_int(f"{base}.16.{idx}",  1),       # entPhysicalIsFRU: true
        ]
    return records

def gen_failover_mib(d):
    """CISCO-FIREWALL-MIB failover group — 1.3.6.1.4.1.9.9.147.1.1.*"""
    base = "1.3.6.1.4.1.9.9.147.1.1"
    role_val = 1 if d["failover_role"] == "primary" else 2
    return [
        rec_int(f"{base}.1.1.0",  1),             # failover enabled: true
        rec_int(f"{base}.1.2.0",  role_val),       # role: 1=primary, 2=secondary
        rec_int(f"{base}.1.3.0",  1),             # state: active
        rec_int(f"{base}.1.4.0",  2),             # failover link state: up
        dyn_counter32(f"{base}.1.5.0", random.randint(0, 10), rate=0),  # failover count
        dyn_timeticks(f"{base}.1.6.0", uptime_ticks()),                   # time since last failover
        rec_str(f"{base}.1.7.0",  d["hostname"]),
        rec_str(f"{base}.1.8.0",  d["hostname"].replace("01", "02") if "01" in d["hostname"] else d["hostname"]),
        rec_int(f"{base}.1.9.0",  1),             # peer state: standby ready
        rec_int(f"{base}.1.10.0", 1),             # config sync: in sync
    ]


def gen_acl_mib(d):
    """CISCO-ACL-MIB — 1.3.6.1.4.1.9.9.278.*
    Simulates per-rule ACL hit counters (permit + deny) for each ACL
    applied to firewall interfaces.

    Key tables:
      caclCfgTable     (.1.1.1.1.*) — ACL name, type, interface binding
      caclCfgAceTable  (.1.2.1.1.*) — per-rule entries: seq, action, protocol,
                                       src/dst address, port, description
      caclStatTable    (.2.1.1.1.*) — per-rule hit counters (permit + deny)
    """
    records = []
    acl_base  = "1.3.6.1.4.1.9.9.278"
    cfg_table  = f"{acl_base}.1.1.1.1"   # caclCfgTable
    ace_table  = f"{acl_base}.1.2.1.1"   # caclCfgAceTable
    stat_table = f"{acl_base}.2.1.1.1"   # caclStatTable

    # caclCfgTable — one row per ACL
    # .1 = caclCfgIndex, .2 = caclCfgName, .3 = caclCfgType (1=standard,2=extended),
    # .4 = caclCfgInterfaceName, .5 = caclCfgIfDirection (1=in,2=out),
    # .6 = caclCfgRowStatus (1=active)
    dir_map = {"in": 1, "out": 2}
    for acl_idx, acl in enumerate(d["acls"], start=1):
        records += [
            rec_int(f"{cfg_table}.1.{acl_idx}", acl_idx),
            rec_str(f"{cfg_table}.2.{acl_idx}", acl["name"]),
            rec_int(f"{cfg_table}.3.{acl_idx}", 2),                           # extended ACL
            rec_str(f"{cfg_table}.4.{acl_idx}", acl["interface"]),
            rec_int(f"{cfg_table}.5.{acl_idx}", dir_map.get(acl["direction"], 1)),
            rec_int(f"{cfg_table}.6.{acl_idx}", 1),                           # rowStatus: active
        ]

        # caclCfgAceTable — one row per rule
        # .1=aclIdx .2=aceSeq .3=aceAction(1=permit,2=deny) .4=aceProtocol
        # .5=aceSrcAddr .6=aceDstAddr .7=aceDstPort .8=aceDescription .9=aceRowStatus
        proto_num = {"ip": 0, "tcp": 6, "udp": 17, "icmp": 1, "esp": 50}
        action_num = {"permit": 1, "deny": 2}
        for (seq, action, proto, src, dst, dport, desc) in acl["rules"]:
            ace_key = f"{acl_idx}.{seq}"
            records += [
                rec_int(f"{ace_table}.1.{ace_key}", acl_idx),
                rec_int(f"{ace_table}.2.{ace_key}", seq),
                rec_int(f"{ace_table}.3.{ace_key}", action_num.get(action, 2)),
                rec_int(f"{ace_table}.4.{ace_key}", proto_num.get(proto, 0)),
                rec_str(f"{ace_table}.5.{ace_key}", src),
                rec_str(f"{ace_table}.6.{ace_key}", dst),
                rec_str(f"{ace_table}.7.{ace_key}", dport),
                rec_str(f"{ace_table}.8.{ace_key}", desc),
                rec_int(f"{ace_table}.9.{ace_key}", 1),                        # rowStatus: active
            ]

        # caclStatTable — per-rule hit counters
        # .1=aclIdx .2=aceSeq .3=caclStatPermitPkts .4=caclStatPermitBytes
        #           .5=caclStatDenyPkts  .6=caclStatDenyBytes
        #           .7=caclStatMatchPkts .8=caclStatMatchBytes
        for (seq, action, proto, src, dst, dport, desc) in acl["rules"]:
            ace_key = f"{acl_idx}.{seq}"
            is_deny = (action == "deny")
            is_implicit = ("Implicit deny" in desc or "deny all" in desc.lower())

            if is_implicit:
                # Implicit deny — lower hit rate, occasional matches
                pkt_base  = random.randint(500, 5_000)
                byte_base = pkt_base * random.randint(60, 200)
                pkt_rate  = 2
            elif action == "permit":
                # High-traffic permit rules
                pkt_base  = random.randint(500_000, 50_000_000)
                byte_base = pkt_base * random.randint(200, 1500)
                pkt_rate  = random.randint(200, 2000)
            else:
                # Explicit deny rules — moderate hit rate
                pkt_base  = random.randint(1_000, 500_000)
                byte_base = pkt_base * random.randint(60, 300)
                pkt_rate  = random.randint(5, 100)

            permit_pkts  = pkt_base  if not is_deny else 0
            permit_bytes = byte_base if not is_deny else 0
            deny_pkts    = pkt_base  if is_deny     else 0
            deny_bytes   = byte_base if is_deny      else 0

            records += [
                rec_int(f"{stat_table}.1.{ace_key}", acl_idx),
                rec_int(f"{stat_table}.2.{ace_key}", seq),
                dyn_counter64(f"{stat_table}.3.{ace_key}", permit_pkts,  rate=pkt_rate if not is_deny else 0),
                dyn_counter64(f"{stat_table}.4.{ace_key}", permit_bytes, rate=pkt_rate * 800 if not is_deny else 0),
                dyn_counter64(f"{stat_table}.5.{ace_key}", deny_pkts,   rate=pkt_rate if is_deny else 0),
                dyn_counter64(f"{stat_table}.6.{ace_key}", deny_bytes,  rate=pkt_rate * 200 if is_deny else 0),
                dyn_counter64(f"{stat_table}.7.{ace_key}", pkt_base,    rate=pkt_rate),        # total match pkts
                dyn_counter64(f"{stat_table}.8.{ace_key}", byte_base,   rate=pkt_rate * 600),  # total match bytes
            ]

    return records


def gen_firewall_policy_mib(d):
    """CISCO-FIREWALL-POLICY-MIB — 1.3.6.1.4.1.9.9.491.*
    Simulates Modular Policy Framework (MPF) service-policy stats:
      - cfwPolicyTable      (.1.1.1.1.*) — policy name, interface, direction
      - cfwClassMapTable    (.1.2.1.1.*) — class-map entries under each policy
      - cfwClassMapStatTable(.2.1.1.1.*) — per-class-map hit/drop/byte counters
      - cfwPolicyStatTable  (.2.2.1.1.*) — per-policy aggregate counters

    This mirrors what 'show service-policy' reports on a real ASA.
    """
    records = []
    pol_base       = "1.3.6.1.4.1.9.9.491"
    pol_cfg_table  = f"{pol_base}.1.1.1.1"    # cfwPolicyTable
    cls_cfg_table  = f"{pol_base}.1.2.1.1"    # cfwClassMapTable
    cls_stat_table = f"{pol_base}.2.1.1.1"    # cfwClassMapStatTable
    pol_stat_table = f"{pol_base}.2.2.1.1"    # cfwPolicyStatTable

    # Direction encoding: 1=in, 2=out, 3=global
    dir_enc = {"in": 1, "out": 2, "global": 3}

    for pol_idx, sp in enumerate(d["service_policies"], start=1):
        iface_dir = dir_enc.get(sp["interface"], 3)

        # cfwPolicyTable — policy metadata
        # .1=polIdx .2=polName .3=polMapName .4=polInterface .5=polDirection .6=polRowStatus
        records += [
            rec_int(f"{pol_cfg_table}.1.{pol_idx}", pol_idx),
            rec_str(f"{pol_cfg_table}.2.{pol_idx}", sp["name"]),
            rec_str(f"{pol_cfg_table}.3.{pol_idx}", sp["policy_map"]),
            rec_str(f"{pol_cfg_table}.4.{pol_idx}", sp["interface"]),
            rec_int(f"{pol_cfg_table}.5.{pol_idx}", iface_dir),
            rec_int(f"{pol_cfg_table}.6.{pol_idx}", 1),                         # rowStatus: active
        ]

        # cfwPolicyStatTable — per-policy aggregate stats
        # .1=polIdx .2=cfwPolPktIn .3=cfwPolPktOut .4=cfwPolByteIn .5=cfwPolByteOut
        # .6=cfwPolDropPkts .7=cfwPolDropBytes
        total_pkts  = random.randint(1_000_000, 500_000_000)
        drop_pkts   = random.randint(0, total_pkts // 200)
        total_bytes = total_pkts * random.randint(300, 1200)
        drop_bytes  = drop_pkts * random.randint(60, 300)
        pol_rate    = random.randint(500, 5000)
        records += [
            rec_int(f"{pol_stat_table}.1.{pol_idx}", pol_idx),
            dyn_counter64(f"{pol_stat_table}.2.{pol_idx}", total_pkts,  rate=pol_rate),
            dyn_counter64(f"{pol_stat_table}.3.{pol_idx}", total_pkts,  rate=pol_rate),
            dyn_counter64(f"{pol_stat_table}.4.{pol_idx}", total_bytes, rate=pol_rate * 800),
            dyn_counter64(f"{pol_stat_table}.5.{pol_idx}", total_bytes, rate=pol_rate * 800),
            dyn_counter64(f"{pol_stat_table}.6.{pol_idx}", drop_pkts,   rate=max(1, pol_rate // 200)),
            dyn_counter64(f"{pol_stat_table}.7.{pol_idx}", drop_bytes,  rate=max(1, pol_rate // 200) * 150),
        ]

        # cfwClassMapTable + cfwClassMapStatTable — per class-map
        for cls_idx, cm in enumerate(sp["class_maps"], start=1):
            cls_key = f"{pol_idx}.{cls_idx}"

            # action encoding: 1=inspect, 2=police, 3=priority, 4=drop
            action_enc = {"inspect": 1, "police": 2, "priority": 3, "drop": 4}

            # cfwClassMapTable — class-map configuration
            # .1=polIdx .2=clsIdx .3=clsName .4=clsAction .5=clsProtocol .6=clsPriority .7=rowStatus
            records += [
                rec_int(f"{cls_cfg_table}.1.{cls_key}", pol_idx),
                rec_int(f"{cls_cfg_table}.2.{cls_key}", cls_idx),
                rec_str(f"{cls_cfg_table}.3.{cls_key}", cm["name"]),
                rec_int(f"{cls_cfg_table}.4.{cls_key}", action_enc.get(cm["action"], 1)),
                rec_str(f"{cls_cfg_table}.5.{cls_key}", cm["protocol"]),
                rec_int(f"{cls_cfg_table}.6.{cls_key}", cm["priority"]),
                rec_int(f"{cls_cfg_table}.7.{cls_key}", 1),                     # rowStatus: active
            ]

            # cfwClassMapStatTable — per-class-map counters
            # .1=polIdx .2=clsIdx .3=clsMatchPkts .4=clsMatchBytes
            # .5=clsDropPkts .6=clsDropBytes .7=clsXmitPkts .8=clsXmitBytes
            # .9=clsInspectConnInit .10=clsInspectConnHalfOpen .11=clsInspectConnClose
            cls_pkts  = random.randint(10_000, 50_000_000)
            cls_drops = random.randint(0, cls_pkts // 500)
            cls_bytes = cls_pkts * random.randint(100, 1000)
            cls_rate  = random.randint(100, 2000)

            # Inspection-specific conn counters
            if cm["action"] == "inspect":
                conn_init      = random.randint(10_000, 5_000_000)
                conn_half_open = random.randint(0, 5000)
                conn_close     = random.randint(conn_init // 2, conn_init)
            else:
                conn_init = conn_half_open = conn_close = 0

            records += [
                rec_int(f"{cls_stat_table}.1.{cls_key}", pol_idx),
                rec_int(f"{cls_stat_table}.2.{cls_key}", cls_idx),
                dyn_counter64(f"{cls_stat_table}.3.{cls_key}", cls_pkts,       rate=cls_rate),
                dyn_counter64(f"{cls_stat_table}.4.{cls_key}", cls_bytes,      rate=cls_rate * 600),
                dyn_counter64(f"{cls_stat_table}.5.{cls_key}", cls_drops,      rate=max(0, cls_rate // 300)),
                dyn_counter64(f"{cls_stat_table}.6.{cls_key}", cls_drops * 200,rate=max(0, cls_rate // 300) * 200),
                dyn_counter64(f"{cls_stat_table}.7.{cls_key}", cls_pkts - cls_drops,  rate=cls_rate),
                dyn_counter64(f"{cls_stat_table}.8.{cls_key}", cls_bytes - cls_drops * 200, rate=cls_rate * 600),
                dyn_counter32(f"{cls_stat_table}.9.{cls_key}",  conn_init,      rate=cls_rate // 10),
                dyn_gauge_steady(f"{cls_stat_table}.10.{cls_key}", 0, max(1, conn_half_open), period_s=60),
                dyn_counter32(f"{cls_stat_table}.11.{cls_key}", conn_close,    rate=cls_rate // 10),
            ]

    return records


# ─────────────────────────────────────────────
#  Main: assemble and write .snmprec
# ─────────────────────────────────────────────

def generate_firewall(d, output_dir):
    records = []
    records += gen_system_mib(d)
    records += gen_interfaces_mib(d)
    records += gen_ip_mib(d)
    records += gen_snmp_mib()
    records += gen_cpu_mib(d)
    records += gen_memory_mib(d)
    records += gen_envmon_mib(d)
    records += gen_cisco_firewall_mib(d)
    records += gen_nat_mib(d)
    records += gen_vpn_mib(d)
    records += gen_remote_access_vpn_mib(d)
    records += gen_entity_mib(d)
    records += gen_failover_mib(d)
    records += gen_acl_mib(d)
    records += gen_firewall_policy_mib(d)

    # Sort by OID (numeric tuple sort)
    def oid_key(rec_line):
        oid_part = rec_line.split("|")[0]
        try:
            return tuple(int(x) for x in oid_part.split(".") if x)
        except ValueError:
            return (999,)

    sorted_records = sorted(set(records), key=oid_key)

    out_path = os.path.join(output_dir, f"{d['name']}.snmprec")
    with open(out_path, "w") as f:
        f.write("\n".join(sorted_records) + "\n")
    print(f"[OK] Written {len(sorted_records)} OIDs → {out_path}  ({d['hostname']} / {d['model']})")

def main():
    parser = argparse.ArgumentParser(description="Generate Cisco ASA firewall .snmprec files")
    parser.add_argument("--output-dir", default="/output", help="Directory to write .snmprec files")
    args = parser.parse_args()
    os.makedirs(args.output_dir, exist_ok=True)
    for profile in FIREWALL_PROFILES:
        generate_firewall(profile, args.output_dir)

if __name__ == "__main__":
    main()
