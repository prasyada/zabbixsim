#!/usr/bin/env python3
"""
FortiGate NetFlow v9 Simulator
Emits NetFlow v9 records mimicking a FortiGate 100F/200F firewall.

Flow mix (realistic FortiGate traffic patterns):
  - LAN → WAN (internet browsing, HTTPS, HTTP, DNS)
  - LAN → DMZ (web server access, DB connections)
  - WAN → DMZ (inbound to published services)
  - VPN traffic (ESP/IKE tunnel setup, IPsec encapsulated flows)
  - Denied traffic (hits DENY-ALL policy — simulate blocked flows)
  - Management (SSH, HTTPS to mgmt interface, SNMP polling)
  - IPS-flagged suspicious flows (high port scanning signatures)

Environment variables:
  DEVICE_NAME         FGT-FW-01
  DEVICE_IP           172.28.0.37
  COLLECTOR_HOST      172.28.0.41
  COLLECTOR_PORT      2055
  FLOW_INTERVAL       30
  FLOWS_PER_EXPORT    20
  NF9_SOURCE_ID       37
"""

import os
import random
import socket
import struct
import time

# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────
DEVICE_NAME      = os.environ.get("DEVICE_NAME",      "FGT-FW-01")
DEVICE_IP        = os.environ.get("DEVICE_IP",        "172.28.0.37")
COLLECTOR_HOST   = os.environ.get("COLLECTOR_HOST",   "172.28.0.41")
COLLECTOR_PORT   = int(os.environ.get("COLLECTOR_PORT", "2055"))
FLOW_INTERVAL    = int(os.environ.get("FLOW_INTERVAL",  "30"))
FLOWS_PER_EXPORT = int(os.environ.get("FLOWS_PER_EXPORT", "20"))
NF9_SOURCE_ID    = int(os.environ.get("NF9_SOURCE_ID",   "37"))

NF9_TEMPLATE_ID  = 260    # FortiGate firewall template

# ─────────────────────────────────────────────
#  NetFlow v9 field type IDs
# ─────────────────────────────────────────────
NF9_IN_BYTES        =  1
NF9_IN_PKTS         =  2
NF9_PROTOCOL        =  4
NF9_SRC_TOS         =  5
NF9_TCP_FLAGS       =  6
NF9_L4_SRC_PORT     =  7
NF9_IPV4_SRC_ADDR   =  8
NF9_SRC_MASK        =  9
NF9_INPUT_SNMP      = 10
NF9_L4_DST_PORT     = 11
NF9_IPV4_DST_ADDR   = 12
NF9_DST_MASK        = 13
NF9_OUTPUT_SNMP     = 14
NF9_IPV4_NEXT_HOP   = 15
NF9_SRC_AS          = 16
NF9_DST_AS          = 17
NF9_LAST_SWITCHED   = 21
NF9_FIRST_SWITCHED  = 22
NF9_OUT_BYTES       = 23
NF9_OUT_PKTS        = 24
NF9_DIRECTION       = 61
NF9_FW_EVENT        = 233   # FortiGate firewall event field (NETFLOW_FW_EVENT)

TEMPLATE_FIELDS = [
    (NF9_IPV4_SRC_ADDR,   4),
    (NF9_IPV4_DST_ADDR,   4),
    (NF9_PROTOCOL,        1),
    (NF9_L4_SRC_PORT,     2),
    (NF9_L4_DST_PORT,     2),
    (NF9_IN_BYTES,        4),
    (NF9_IN_PKTS,         4),
    (NF9_INPUT_SNMP,      2),
    (NF9_OUTPUT_SNMP,     2),
    (NF9_IPV4_NEXT_HOP,   4),
    (NF9_SRC_AS,          2),
    (NF9_DST_AS,          2),
    (NF9_TCP_FLAGS,       1),
    (NF9_SRC_TOS,         1),
    (NF9_FW_EVENT,        1),  # 0=ignore, 1=flow created, 2=flow deleted, 3=flow denied
    (NF9_FIRST_SWITCHED,  4),
    (NF9_LAST_SWITCHED,   4),
    (NF9_DIRECTION,       1),
]

# ─────────────────────────────────────────────
#  Network topology
# ─────────────────────────────────────────────
LAN_HOSTS   = [f"10.0.10.{h}" for h in range(10, 80)] + [f"10.0.11.{h}" for h in range(10, 50)]
DMZ_HOSTS   = [f"10.0.30.{h}" for h in range(10, 30)]
WAN_GW      = "203.0.113.1"
INTERNET    = [f"203.0.113.{x}" for x in range(10, 200)] + [f"198.51.100.{x}" for x in range(1, 100)]
VPN_REMOTES = ["198.51.100.20", "198.51.100.21", "203.0.113.30"]
MGMT_HOSTS  = ["192.168.1.1", "192.168.1.10", "192.168.1.5"]

WELL_KNOWN_PORTS = {
    6:  [22, 80, 443, 8443, 3389, 3306, 5432, 6443, 8080, 8888],
    17: [53, 123, 161, 162, 500, 4500, 514, 1514],
    50: [0],   # ESP
    51: [0],   # AH
    1:  [0],   # ICMP
}

def rip(pool):
    return random.choice(pool)

def pack_ip(ip):
    return socket.inet_aton(ip)

def rand_port(proto, known=False):
    if known and proto in WELL_KNOWN_PORTS:
        return random.choice(WELL_KNOWN_PORTS[proto])
    return random.randint(1024, 65535)

def rand_flags():
    return random.choice([0x02, 0x12, 0x18, 0x10, 0x04, 0x11])

def rand_bytes_pkts(scale=1):
    pkts  = random.randint(10, 3000) * scale
    bytes_ = pkts * random.randint(64, 1460)
    return bytes_, pkts

def sysuptime():
    return int(time.monotonic() * 1000) % 0xFFFFFFFF

# ─────────────────────────────────────────────
#  NetFlow v9 packet builders
# ─────────────────────────────────────────────
def build_template_flowset():
    body = struct.pack(">HH", NF9_TEMPLATE_ID, len(TEMPLATE_FIELDS))
    for ft, fl in TEMPLATE_FIELDS:
        body += struct.pack(">HH", ft, fl)
    pad    = (4 - (len(body) + 4) % 4) % 4
    length = 4 + len(body) + pad
    return struct.pack(">HH", 0, length) + body + b"\x00" * pad


def build_data_flowset(flows):
    body = b""
    for f in flows:
        body += struct.pack(
            ">4s4sBHHIIHH4sHHBBBIIB",
            pack_ip(f["src_ip"]),
            pack_ip(f["dst_ip"]),
            f["proto"],
            f["src_port"],
            f["dst_port"],
            f["bytes"],
            f["pkts"],
            f["in_snmp"],
            f["out_snmp"],
            pack_ip(f["next_hop"]),
            f["src_as"],
            f["dst_as"],
            f["tcp_flags"],
            0,                  # TOS
            f["fw_event"],
            f["first_ts"],
            f["last_ts"],
            f["direction"],
        )
    pad    = (4 - (len(body) + 4) % 4) % 4
    length = 4 + len(body) + pad
    return struct.pack(">HH", NF9_TEMPLATE_ID, length) + body + b"\x00" * pad


def build_nf9_packet(seq_num, tmpl, data):
    uptime   = sysuptime()
    unix_ts  = int(time.time())
    nfs      = 2 if tmpl else 1
    hdr      = struct.pack(">HHIIII", 9, nfs, uptime, unix_ts, seq_num, NF9_SOURCE_ID)
    payload  = (tmpl or b"") + data
    return hdr + payload


# ─────────────────────────────────────────────
#  Flow scenario generators
# ─────────────────────────────────────────────
def flow_lan_to_wan():
    proto = random.choice([6, 6, 6, 17, 1])
    byt, pkt = rand_bytes_pkts()
    ts = sysuptime()
    return {
        "src_ip":    rip(LAN_HOSTS),
        "dst_ip":    rip(INTERNET),
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  rand_port(proto, known=True),
        "bytes":     byt,
        "pkts":      pkt,
        "in_snmp":   3,    # internal1 (LAN)
        "out_snmp":  1,    # wan1
        "next_hop":  WAN_GW,
        "src_as":    65001,
        "dst_as":    random.randint(1, 65534),
        "tcp_flags": rand_flags(),
        "fw_event":  2,    # flow created
        "first_ts":  max(0, ts - random.randint(1000, 60000)),
        "last_ts":   ts,
        "direction": 0,
    }

def flow_lan_to_dmz():
    proto = 6
    byt, pkt = rand_bytes_pkts()
    ts = sysuptime()
    dst_port = random.choice([80, 443, 8080, 3306, 5432])
    return {
        "src_ip":    rip(LAN_HOSTS),
        "dst_ip":    rip(DMZ_HOSTS),
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  dst_port,
        "bytes":     byt,
        "pkts":      pkt,
        "in_snmp":   3,    # internal1
        "out_snmp":  5,    # dmz
        "next_hop":  rip(DMZ_HOSTS),
        "src_as":    0,
        "dst_as":    0,
        "tcp_flags": rand_flags(),
        "fw_event":  2,
        "first_ts":  max(0, ts - random.randint(500, 30000)),
        "last_ts":   ts,
        "direction": 0,
    }

def flow_wan_to_dmz():
    proto = 6
    byt, pkt = rand_bytes_pkts()
    ts = sysuptime()
    return {
        "src_ip":    rip(INTERNET),
        "dst_ip":    rip(DMZ_HOSTS),
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  random.choice([80, 443, 8443]),
        "bytes":     byt * 2,
        "pkts":      pkt * 2,
        "in_snmp":   1,    # wan1
        "out_snmp":  5,    # dmz
        "next_hop":  rip(DMZ_HOSTS),
        "src_as":    random.randint(1, 65534),
        "dst_as":    65001,
        "tcp_flags": rand_flags(),
        "fw_event":  2,
        "first_ts":  max(0, ts - random.randint(500, 20000)),
        "last_ts":   ts,
        "direction": 1,
    }

def flow_vpn_tunnel():
    """IPsec ESP flow through VPN tunnel"""
    ts = sysuptime()
    byt, pkt = rand_bytes_pkts(scale=3)
    return {
        "src_ip":    DEVICE_IP,
        "dst_ip":    rip(VPN_REMOTES),
        "proto":     50,    # ESP
        "src_port":  0,
        "dst_port":  0,
        "bytes":     byt,
        "pkts":      pkt,
        "in_snmp":   1,    # wan1
        "out_snmp":  1,    # wan1 (re-encap)
        "next_hop":  WAN_GW,
        "src_as":    65001,
        "dst_as":    65002,
        "tcp_flags": 0,
        "fw_event":  2,
        "first_ts":  max(0, ts - random.randint(60000, 3600000)),
        "last_ts":   ts,
        "direction": 0,
    }

def flow_denied():
    """Traffic denied by DENY-ALL policy (firewall event 3)"""
    proto = random.choice([6, 17, 1])
    ts = sysuptime()
    return {
        "src_ip":    rip(INTERNET),
        "dst_ip":    rip(LAN_HOSTS),
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  random.choice([23, 3389, 135, 137, 445, 8080, 9200, 6379]),
        "bytes":     random.randint(40, 150),
        "pkts":      random.randint(1, 3),
        "in_snmp":   1,    # wan1
        "out_snmp":  0,
        "next_hop":  "0.0.0.0",
        "src_as":    random.randint(1, 65534),
        "dst_as":    65001,
        "tcp_flags": 0x02,
        "fw_event":  3,    # denied
        "first_ts":  max(0, ts - 100),
        "last_ts":   ts,
        "direction": 1,
    }

def flow_management():
    proto = random.choice([6, 17])
    ts = sysuptime()
    byt, pkt = rand_bytes_pkts(scale=1)
    return {
        "src_ip":    rip(MGMT_HOSTS),
        "dst_ip":    DEVICE_IP,
        "proto":     proto,
        "src_port":  rand_port(proto),
        "dst_port":  random.choice([22, 443, 161]),
        "bytes":     byt // 20,
        "pkts":      max(1, pkt // 20),
        "in_snmp":   6,    # mgmt
        "out_snmp":  0,
        "next_hop":  "0.0.0.0",
        "src_as":    0,
        "dst_as":    0,
        "tcp_flags": 0x18,
        "fw_event":  2,
        "first_ts":  max(0, ts - random.randint(100, 5000)),
        "last_ts":   ts,
        "direction": 1,
    }

def flow_ike():
    """IKE negotiation for VPN (UDP/500 or UDP/4500)"""
    ts = sysuptime()
    return {
        "src_ip":    DEVICE_IP,
        "dst_ip":    rip(VPN_REMOTES),
        "proto":     17,
        "src_port":  500,
        "dst_port":  500,
        "bytes":     random.randint(200, 800),
        "pkts":      random.randint(4, 12),
        "in_snmp":   1,
        "out_snmp":  1,
        "next_hop":  WAN_GW,
        "src_as":    65001,
        "dst_as":    65002,
        "tcp_flags": 0,
        "fw_event":  1,
        "first_ts":  max(0, ts - random.randint(100, 5000)),
        "last_ts":   ts,
        "direction": 0,
    }

FLOW_GENERATORS = [
    (flow_lan_to_wan,  5),
    (flow_lan_to_dmz,  3),
    (flow_wan_to_dmz,  3),
    (flow_vpn_tunnel,  2),
    (flow_denied,      2),
    (flow_management,  1),
    (flow_ike,         1),
]

def pick_flow():
    pool = [g for g, w in FLOW_GENERATORS for _ in range(w)]
    return random.choice(pool)()


# ─────────────────────────────────────────────
#  Main loop
# ─────────────────────────────────────────────
def main():
    sock     = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    seq_num  = random.randint(1, 1000)
    export_n = 0

    print(f"[NF9] {DEVICE_NAME} ({DEVICE_IP}) → {COLLECTOR_HOST}:{COLLECTOR_PORT} "
          f"every {FLOW_INTERVAL}s, {FLOWS_PER_EXPORT} flows/export", flush=True)

    while True:
        flows = [pick_flow() for _ in range(FLOWS_PER_EXPORT)]

        include_tmpl = (export_n % 20 == 0)
        tmpl   = build_template_flowset() if include_tmpl else None
        data   = build_data_flowset(flows)
        packet = build_nf9_packet(seq_num, tmpl, data)

        try:
            sock.sendto(packet, (COLLECTOR_HOST, COLLECTOR_PORT))
            print(f"[NF9] seq={seq_num} sent {len(flows)} flows "
                  f"({len(packet)} bytes) tmpl={'yes' if tmpl else 'no'}", flush=True)
        except Exception as exc:
            print(f"[NF9] send error: {exc}", flush=True)

        seq_num  += 1
        export_n += 1
        time.sleep(FLOW_INTERVAL)


if __name__ == "__main__":
    main()
